//! Requirements: REL-001, REL-002, REL-003, QUAL-001, QUAL-003
//!
//! The 24-hour soak (spec section 20, design 24.2). `tests/soak/mix.toml`
//! declares the schedule: long-running load actions (per-service traffic
//! rates, executed as lab actions from the environment file), timed events
//! (the IDS→IPS mode change at hour 12), periodic GUI-equivalent API
//! activity and the resource sampling interval (10 s). Every sample is
//! appended to the evidence as JSON lines. The soak passes only if every
//! load and event action succeeds, no sample shows an unexplained
//! non-operational state, an unreachable controller or an active critical
//! alarm outside the declared grace windows, and the final state is
//! operational.

use crate::api_checks::StepRun;
use crate::env::QualEnv;
use crate::model::EndpointKind;
use crate::remote::{CommandRunner, Prepared, classify, prepare, render_log};
use crate::results::StepOutcome;
use crate::uds::ApiTransport;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time::Instant;
use vop_contracts::api::{API_PREFIX, HttpMethod, find_endpoint, paths};
use vop_domain::alarm::AlarmSeverity;
use vop_domain::state::{AppState, StateSnapshot};

/// Schema identifier of the mix file.
pub const MIX_SCHEMA: &str = "vop-qual/soak-mix/v1";

/// Minimum qualifying soak duration (REL-001: 24 hours).
pub const QUALIFYING_DURATION_SECS: u64 = 24 * 3600;

/// Extra time a load action gets beyond the end of the window.
pub const LOAD_GRACE_SECS: u64 = 600;

/// Errors loading a mix file.
#[derive(Debug, thiserror::Error)]
pub enum MixError {
    /// The file could not be read.
    #[error("cannot read soak mix {path}: {source}")]
    Read {
        /// Path.
        path: String,
        /// Cause.
        source: std::io::Error,
    },
    /// TOML syntax or schema error.
    #[error("soak mix is not valid TOML for {MIX_SCHEMA}: {0}")]
    Parse(String),
    /// Semantic validation failed.
    #[error("soak mix is invalid: {}", .0.join("; "))]
    Invalid(Vec<String>),
}

/// A long-running load generator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Load {
    /// Lab action id (`soak.*`) in the environment file.
    pub action: String,
    /// Offset from the soak start.
    #[serde(default)]
    pub start_secs: u64,
    /// Traffic rate and mix, recorded in the evidence.
    pub rate: String,
    /// What the load exercises.
    pub description: String,
}

/// A timed event.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Event {
    /// Lab action id (`soak.*`) in the environment file.
    pub action: String,
    /// Offset from the soak start.
    pub at_secs: u64,
    /// What the event does.
    pub description: String,
    /// Time after the event during which a non-operational state is an
    /// explained consequence of the event.
    #[serde(default)]
    pub grace_secs: u64,
}

/// The mix file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SoakMix {
    /// Must equal [`MIX_SCHEMA`].
    pub schema: String,
    /// Total duration.
    pub duration_secs: u64,
    /// Resource sampling interval.
    pub sample_interval_secs: u64,
    /// Additional GET endpoints recorded with every sample.
    #[serde(default)]
    pub sample_paths: Vec<String>,
    /// Interval of the GUI-equivalent API activity.
    pub gui_activity_interval_secs: u64,
    /// GET endpoints the GUI-equivalent activity reads.
    pub gui_activity_paths: Vec<String>,
    /// Loads.
    #[serde(default, rename = "load")]
    pub loads: Vec<Load>,
    /// Events.
    #[serde(default, rename = "event")]
    pub events: Vec<Event>,
}

impl SoakMix {
    /// Reads, parses and validates a file.
    pub fn load(path: &Path) -> Result<SoakMix, MixError> {
        let text = std::fs::read_to_string(path).map_err(|source| MixError::Read {
            path: path.display().to_string(),
            source,
        })?;
        SoakMix::parse(&text)
    }

    /// Parses and validates TOML text.
    pub fn parse(text: &str) -> Result<SoakMix, MixError> {
        let mix: SoakMix = toml::from_str(text).map_err(|e| MixError::Parse(e.to_string()))?;
        let problems = mix.validate();
        if problems.is_empty() {
            Ok(mix)
        } else {
            Err(MixError::Invalid(problems))
        }
    }

    /// Every problem in the mix (empty when valid).
    pub fn validate(&self) -> Vec<String> {
        let mut p = Vec::new();
        if self.schema != MIX_SCHEMA {
            p.push(format!("schema must be \"{MIX_SCHEMA}\""));
        }
        if self.duration_secs < QUALIFYING_DURATION_SECS {
            p.push(format!(
                "duration_secs must be at least {QUALIFYING_DURATION_SECS} (24 h, REL-001)"
            ));
        }
        if self.sample_interval_secs == 0 || self.sample_interval_secs > 10 {
            p.push("sample_interval_secs must be within 1..=10 (design 24.2)".into());
        }
        if self.gui_activity_interval_secs == 0 {
            p.push("gui_activity_interval_secs must be positive".into());
        }
        if self.gui_activity_paths.is_empty() {
            p.push("gui_activity_paths must not be empty".into());
        }
        for path in self.sample_paths.iter().chain(&self.gui_activity_paths) {
            if find_endpoint(HttpMethod::Get, path).is_none() || path.contains('{') {
                p.push(format!(
                    "{path:?} is not a concrete GET endpoint of the controller API"
                ));
            }
        }
        if self.loads.is_empty() {
            p.push("at least one [[load]] is required".into());
        }
        let mut seen = BTreeSet::new();
        for l in &self.loads {
            if !l.action.starts_with("soak.") {
                p.push(format!(
                    "load action {:?} must be a soak.* action",
                    l.action
                ));
            }
            if !seen.insert(l.action.as_str()) {
                p.push(format!("action {:?} is used twice", l.action));
            }
            if l.start_secs >= self.duration_secs {
                p.push(format!("load {:?} starts after the soak ends", l.action));
            }
        }
        for e in &self.events {
            if !e.action.starts_with("soak.") {
                p.push(format!(
                    "event action {:?} must be a soak.* action",
                    e.action
                ));
            }
            if !seen.insert(e.action.as_str()) {
                p.push(format!("action {:?} is used twice", e.action));
            }
            if e.at_secs >= self.duration_secs {
                p.push(format!(
                    "event {:?} is scheduled after the soak ends",
                    e.action
                ));
            }
        }
        p
    }

    /// The executable plan.
    pub fn plan(&self) -> SoakPlan {
        SoakPlan {
            duration: Duration::from_secs(self.duration_secs),
            sample_interval: Duration::from_secs(self.sample_interval_secs),
            sample_paths: self.sample_paths.clone(),
            gui_interval: Duration::from_secs(self.gui_activity_interval_secs),
            gui_paths: self.gui_activity_paths.clone(),
            loads: self
                .loads
                .iter()
                .map(|l| PlannedAction {
                    action: l.action.clone(),
                    start: Duration::from_secs(l.start_secs),
                    grace: Duration::ZERO,
                    timeout: Duration::from_secs(
                        self.duration_secs - l.start_secs + LOAD_GRACE_SECS,
                    ),
                })
                .collect(),
            events: self
                .events
                .iter()
                .map(|e| PlannedAction {
                    action: e.action.clone(),
                    start: Duration::from_secs(e.at_secs),
                    grace: Duration::from_secs(e.grace_secs),
                    timeout: Duration::from_secs(e.grace_secs.max(LOAD_GRACE_SECS)),
                })
                .collect(),
        }
    }
}

/// A scheduled lab action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedAction {
    /// Action id.
    pub action: String,
    /// Offset from the start.
    pub start: Duration,
    /// Explained-degradation window after `start` (events only).
    pub grace: Duration,
    /// Command timeout.
    pub timeout: Duration,
}

/// The executable soak plan (durations already resolved).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SoakPlan {
    /// Total duration.
    pub duration: Duration,
    /// Sampling interval.
    pub sample_interval: Duration,
    /// Extra sampled endpoints.
    pub sample_paths: Vec<String>,
    /// GUI-equivalent activity interval.
    pub gui_interval: Duration,
    /// GUI-equivalent endpoints.
    pub gui_paths: Vec<String>,
    /// Loads.
    pub loads: Vec<PlannedAction>,
    /// Events.
    pub events: Vec<PlannedAction>,
}

impl SoakPlan {
    fn actions(&self) -> impl Iterator<Item = &PlannedAction> {
        self.loads.iter().chain(&self.events)
    }

    fn in_grace(&self, t: Duration) -> bool {
        self.events
            .iter()
            .any(|e| t >= e.start && t <= e.start + e.grace)
    }
}

/// Resolves every action of the plan against the environment, or lists the
/// missing ones.
pub fn prepare_all(
    env: &QualEnv,
    plan: &SoakPlan,
) -> Result<Vec<(PlannedAction, Prepared)>, Vec<String>> {
    let mut ok = Vec::new();
    let mut missing = Vec::new();
    for a in plan.actions() {
        let endpoint = env
            .action(&a.action)
            .map(|x| x.endpoint.as_str())
            .unwrap_or_default();
        let kind = endpoint_kind_for(env, endpoint);
        match prepare(env, &a.action, kind) {
            Ok(p) => ok.push((a.clone(), p)),
            Err(e) => missing.push(e),
        }
    }
    if missing.is_empty() {
        Ok(ok)
    } else {
        Err(missing)
    }
}

fn endpoint_kind_for(env: &QualEnv, endpoint: &str) -> EndpointKind {
    match endpoint {
        crate::env::APPLIANCE_ENDPOINT => EndpointKind::Appliance,
        crate::env::WAN_SERVER_ENDPOINT => EndpointKind::WanServer,
        name if env.client(name).is_some() => EndpointKind::AnyClient,
        _ => EndpointKind::Appliance,
    }
}

/// Result of one scheduled action.
#[derive(Debug, Clone, PartialEq)]
struct ActionResult {
    action: String,
    outcome: StepOutcome,
    log: Vec<u8>,
    argv: Vec<String>,
}

async fn run_action(
    runner: Arc<dyn CommandRunner>,
    planned: PlannedAction,
    prepared: Prepared,
    t0: Instant,
) -> ActionResult {
    tokio::time::sleep_until(t0 + planned.start).await;
    let via_ssh = prepared.target.ssh.is_some();
    match runner.run(&prepared.argv, planned.timeout).await {
        Ok(out) => ActionResult {
            action: planned.action,
            outcome: classify(&out, via_ssh),
            log: render_log(&prepared.argv, &out),
            argv: prepared.argv,
        },
        Err(e) => ActionResult {
            action: planned.action,
            outcome: StepOutcome::blocked(format!("cannot execute: {e}")),
            log: format!("cannot execute {:?}: {e}\n", prepared.argv).into_bytes(),
            argv: prepared.argv,
        },
    }
}

async fn get_raw(api: &dyn ApiTransport, path: &str) -> Value {
    match api
        .request("GET", &format!("{API_PREFIX}{path}"), None)
        .await
    {
        Ok(r) => {
            let body = serde_json::from_slice::<Value>(&r.body).unwrap_or(Value::Null);
            json!({ "status": r.status, "body": body })
        }
        Err(e) => json!({ "error": e.to_string() }),
    }
}

/// Problems observed in one sample (empty when healthy).
fn sample_problems(snapshot: Option<&StateSnapshot>, error: Option<&str>) -> Vec<String> {
    let mut p = Vec::new();
    match snapshot {
        None => p.push(format!(
            "controller API unavailable: {}",
            error.unwrap_or("no state")
        )),
        Some(s) => {
            if s.state != AppState::Operational {
                p.push(format!("state {:?} ({})", s.state, s.reason));
            }
            for a in &s.alarms {
                if a.cleared_at.is_none() && a.severity == AlarmSeverity::Critical {
                    p.push(format!("critical alarm {}", a.code));
                }
            }
        }
    }
    p
}

/// Executes the soak. `sink` receives every sample as one JSON line.
pub async fn run(
    api: Arc<dyn ApiTransport>,
    runner: Arc<dyn CommandRunner>,
    plan: &SoakPlan,
    prepared: Vec<(PlannedAction, Prepared)>,
    sink: &mut (dyn FnMut(&[u8]) + Send),
) -> StepRun {
    let t0 = Instant::now();
    let mut set = JoinSet::new();
    for (planned, prep) in prepared {
        set.spawn(run_action(Arc::clone(&runner), planned, prep, t0));
    }
    let end = t0 + plan.duration;
    let mut next_sample = t0;
    let mut next_gui = t0;
    let mut samples = 0u64;
    let mut gui_reads = 0u64;
    let mut unexplained: Vec<String> = Vec::new();
    while Instant::now() < end {
        let now = Instant::now();
        if now >= next_sample {
            let t = now - t0;
            let (snapshot, error) = match api
                .request("GET", &format!("{API_PREFIX}{}", paths::STATE), None)
                .await
            {
                Ok(r) if r.is_success() => match serde_json::from_slice::<StateSnapshot>(&r.body) {
                    Ok(s) => (Some(s), None),
                    Err(e) => (
                        None,
                        Some(format!("state does not match the contract: {e}")),
                    ),
                },
                Ok(r) => (None, Some(format!("GET /state returned HTTP {}", r.status))),
                Err(e) => (None, Some(e.to_string())),
            };
            let mut extra = serde_json::Map::new();
            for path in &plan.sample_paths {
                extra.insert(path.clone(), get_raw(api.as_ref(), path).await);
            }
            let problems = sample_problems(snapshot.as_ref(), error.as_deref());
            let explained = plan.in_grace(t);
            if !problems.is_empty() && !explained && unexplained.len() < 100 {
                unexplained.push(format!(
                    "t={:.0}s: {}",
                    t.as_secs_f64(),
                    problems.join(", ")
                ));
            }
            let line = json!({
                "t_ms": t.as_millis() as u64,
                "state": snapshot.as_ref().map(|s| serde_json::to_value(s.state).unwrap_or(Value::Null)),
                "error": error,
                "problems": problems,
                "explained_by_event": explained && !problems.is_empty(),
                "resources": extra,
            });
            let mut bytes = serde_json::to_vec(&line).unwrap_or_default();
            bytes.push(b'\n');
            sink(&bytes);
            samples += 1;
            next_sample += plan.sample_interval;
        }
        if now >= next_gui {
            for path in &plan.gui_paths {
                let _ = get_raw(api.as_ref(), path).await;
                gui_reads += 1;
            }
            next_gui += plan.gui_interval;
        }
        let wake = next_sample.min(next_gui).min(end);
        tokio::time::sleep_until(wake).await;
    }
    let mut actions = Vec::new();
    let mut log = Vec::new();
    while let Some(joined) = set.join_next().await {
        match joined {
            Ok(r) => {
                log.extend_from_slice(format!("=== {} ===\n", r.action).as_bytes());
                log.extend_from_slice(&r.log);
                log.push(b'\n');
                actions.push(r);
            }
            Err(e) => actions.push(ActionResult {
                action: "<task>".into(),
                outcome: StepOutcome::blocked(format!("action task failed: {e}")),
                log: Vec::new(),
                argv: Vec::new(),
            }),
        }
    }
    actions.sort_by(|a, b| a.action.cmp(&b.action));
    let final_state = get_raw(api.as_ref(), paths::STATE).await;
    let final_ok = final_state["body"]["state"] == json!("operational");
    let raw = json!({
        "duration_ms": plan.duration.as_millis() as u64,
        "samples": samples,
        "gui_reads": gui_reads,
        "unexplained": unexplained,
        "actions": actions.iter().map(|a| json!({
            "action": a.action, "argv": a.argv, "outcome": a.outcome,
        })).collect::<Vec<_>>(),
        "final_state": final_state,
    });
    let failed: Vec<String> = actions
        .iter()
        .filter_map(|a| match &a.outcome {
            StepOutcome::Fail { reason } => Some(format!("{}: {reason}", a.action)),
            _ => None,
        })
        .collect();
    let blocked: Vec<String> = actions
        .iter()
        .filter_map(|a| match &a.outcome {
            StepOutcome::Blocked { reason } => Some(format!("{}: {reason}", a.action)),
            _ => None,
        })
        .collect();
    let summary = format!(
        "{samples} samples, {gui_reads} GUI-equivalent reads, {} actions",
        actions.len()
    );
    let (outcome, observed) = if !failed.is_empty() {
        (
            StepOutcome::fail(failed.join("; ")),
            format!("{summary}; failed actions"),
        )
    } else if !unexplained.is_empty() {
        (
            StepOutcome::fail(format!("unexplained failures: {}", unexplained.join("; "))),
            format!("{summary}; {} unexplained sample(s)", unexplained.len()),
        )
    } else if !blocked.is_empty() {
        (
            StepOutcome::blocked(blocked.join("; ")),
            format!("{summary}; blocked actions"),
        )
    } else if !final_ok {
        (
            StepOutcome::fail("the final state is not operational"),
            format!("{summary}; final state not operational"),
        )
    } else {
        (
            StepOutcome::Pass,
            format!("{summary}; no unexplained failure, final state operational"),
        )
    };
    StepRun {
        outcome,
        observed,
        raw,
        log: Some(log),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo_mix() -> String {
        std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/../soak/mix.toml")).unwrap()
    }

    #[test]
    fn repository_mix_is_valid() {
        let mix = SoakMix::parse(&repo_mix()).unwrap();
        assert_eq!(mix.duration_secs, 86_400);
        assert_eq!(mix.sample_interval_secs, 10);
        let ips = mix
            .events
            .iter()
            .find(|e| e.action == "soak.ids-to-ips")
            .unwrap();
        assert_eq!(ips.at_secs, 12 * 3600);
        let plan = mix.plan();
        assert_eq!(plan.loads.len(), mix.loads.len());
        assert!(plan.in_grace(Duration::from_secs(12 * 3600 + 1)));
        assert!(!plan.in_grace(Duration::from_secs(3600)));
        for l in &plan.loads {
            assert!(l.timeout >= plan.duration - l.start);
        }
    }

    #[test]
    fn invalid_mix_reports_everything() {
        let bad = r#"
schema = "x"
duration_secs = 60
sample_interval_secs = 30
sample_paths = ["/nope", "/operations/{id}"]
gui_activity_interval_secs = 0
gui_activity_paths = []
[[load]]
action = "routed"
start_secs = 100
rate = "r"
description = "d"
[[event]]
action = "routed"
at_secs = 100
description = "d"
"#;
        let MixError::Invalid(p) = SoakMix::parse(bad).unwrap_err() else {
            panic!("expected Invalid")
        };
        let joined = p.join("\n");
        for needle in [
            "schema",
            "at least 86400",
            "sample_interval_secs",
            "gui_activity_interval_secs",
            "gui_activity_paths must not be empty",
            "\"/nope\"",
            "\"/operations/{id}\"",
            "must be a soak.* action",
            "used twice",
            "starts after",
            "scheduled after",
        ] {
            assert!(joined.contains(needle), "missing {needle}: {joined}");
        }
        let no_loads = repo_mix().split("[[load]]").next().unwrap().to_owned();
        let MixError::Invalid(p) = SoakMix::parse(&no_loads).unwrap_err() else {
            panic!()
        };
        assert!(p.iter().any(|s| s.contains("at least one [[load]]")));
        assert!(matches!(
            SoakMix::parse("bogus = = 1"),
            Err(MixError::Parse(_))
        ));
        let dir = tempfile::tempdir().unwrap();
        let e = SoakMix::load(&dir.path().join("missing.toml")).unwrap_err();
        assert!(e.to_string().contains("missing.toml"));
        let path = dir.path().join("mix.toml");
        std::fs::write(&path, repo_mix()).unwrap();
        assert!(SoakMix::load(&path).is_ok());
    }

    #[test]
    fn problems_of_samples() {
        assert_eq!(
            sample_problems(None, Some("down")),
            vec!["controller API unavailable: down".to_owned()]
        );
        assert_eq!(
            sample_problems(None, None),
            vec!["controller API unavailable: no state".to_owned()]
        );
    }
}
