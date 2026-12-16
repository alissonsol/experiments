//! Requirements: QUAL-001, QUAL-002, QUAL-003, QUAL-004, REL-001, REL-003, PERF-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f88697-fd50-49e9-acec-bf20357efbe0
//!
//! Executes registered tests. Order of decisions for every test:
//!
//! 1. Operator exclusion (`--skip`) → `Skipped`.
//! 2. No explicit authorization (the `--authorized-test-environment` flag
//!    *and* an environment file declaring an approved, described
//!    authorization) → `Blocked`; nothing is contacted.
//! 3. Pre-flight: every lab action, origin, performance evidence location
//!    and soak mix the procedure needs must be declared; otherwise
//!    `Blocked` listing what is missing, before any step runs (a procedure
//!    is never started half-equipped).
//! 4. Steps run in order; the first step that does not pass ends the
//!    procedure and the remaining steps are recorded as not executed.
//!
//! The verdict is computed by [`crate::results::combine`]: only a complete
//! list of passed steps is a `Pass` (QUAL-003).

use crate::api_checks::{self, StepRun, TestCtx};
use crate::env::QualEnv;
use crate::evidence::{EvidenceError, EvidenceRun, TestDir};
use crate::inventory;
use crate::loadgen;
use crate::model::{EndpointKind, Step, TestDef, TestKind};
use crate::origin::OriginClient;
use crate::remote::{self, CommandRunner};
use crate::resources::{self, Window};
use crate::results::{StepOutcome, StepRecord, TestResult, Verdict, combine};
use crate::soak::{self, SoakMix};
use crate::uds::ApiTransport;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use vop_contracts::api::{API_PREFIX, paths};
use vop_domain::UtcTimestamp;

/// Timeout of the `vop-loadgen matrix` evaluation.
pub const LOADGEN_TIMEOUT: Duration = Duration::from_secs(600);

/// Endpoints captured into `appliance/` at the start of an authorized run
/// (configuration snapshot and versions, QUAL-003).
pub const SNAPSHOT_PATHS: &[(&str, &str)] = &[
    ("state", paths::STATE),
    ("versions", paths::VERSIONS),
    ("advisories", paths::ADVISORIES),
    ("capabilities", paths::CAPABILITIES),
    ("config", paths::CONFIG),
    ("host-inventory", paths::HOST_INVENTORY),
    ("failure", paths::FAILURE),
    ("ca", paths::CA),
    ("av-limits", paths::AV_LIMITS),
    ("updates", paths::UPDATES),
];

/// Tunables (shortened in tests).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Timing {
    /// Poll interval of `WaitForState`.
    pub poll: Duration,
    /// HTTP timeout of origin requests.
    pub origin_timeout: Duration,
}

impl Default for Timing {
    fn default() -> Self {
        Timing {
            poll: Duration::from_secs(1),
            origin_timeout: Duration::from_secs(300),
        }
    }
}

/// The execution context of one run.
pub struct Harness {
    env: Arc<QualEnv>,
    cli_authorized: bool,
    api: Arc<dyn ApiTransport>,
    commands: Arc<dyn CommandRunner>,
    timing: Timing,
    run_id: String,
    env_sha256: String,
    /// Raw snapshot responses captured by [`Harness::snapshot`], by name.
    snapshot: Mutex<BTreeMap<String, Value>>,
}

impl std::fmt::Debug for Harness {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Harness")
            .field("run_id", &self.run_id)
            .field("cli_authorized", &self.cli_authorized)
            .finish_non_exhaustive()
    }
}

/// Inputs of a harness.
pub struct HarnessConfig {
    /// Validated environment.
    pub env: QualEnv,
    /// SHA-256 of the environment file as read.
    pub env_sha256: String,
    /// `--authorized-test-environment` was given.
    pub cli_authorized: bool,
    /// Controller API transport.
    pub api: Arc<dyn ApiTransport>,
    /// Command runner for lab actions and `vop-loadgen`.
    pub commands: Arc<dyn CommandRunner>,
    /// Tunables.
    pub timing: Timing,
    /// Run id.
    pub run_id: String,
}

impl Harness {
    /// Builds a harness.
    pub fn new(cfg: HarnessConfig) -> Self {
        Harness {
            env: Arc::new(cfg.env),
            cli_authorized: cfg.cli_authorized,
            api: cfg.api,
            commands: cfg.commands,
            timing: cfg.timing,
            run_id: cfg.run_id,
            env_sha256: cfg.env_sha256,
            snapshot: Mutex::new(BTreeMap::new()),
        }
    }

    /// Run id.
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// SHA-256 of the environment file.
    pub fn env_sha256(&self) -> &str {
        &self.env_sha256
    }

    /// The environment.
    pub fn env(&self) -> &QualEnv {
        &self.env
    }

    /// `Ok` only with both the CLI flag and a declared authorization.
    pub fn authorization(&self) -> Result<(), String> {
        match (self.cli_authorized, self.env.declares_authorization()) {
            (true, true) => Ok(()),
            (false, _) => Err("not authorized: --authorized-test-environment was not given".into()),
            (true, false) => Err(
                "not authorized: the environment file does not declare authorized_test_environment = true with approved_by and statement"
                    .into(),
            ),
        }
    }

    /// What the procedure needs but the environment does not declare.
    pub fn preflight(&self, def: &TestDef) -> Vec<String> {
        let mut missing = Vec::new();
        for step in def.steps {
            match step {
                Step::Api(_) => {}
                Step::Origin(_) => {
                    if self.env.origins.is_empty() {
                        push_unique(
                            &mut missing,
                            "no [[origin]] (vop-origin) is declared".into(),
                        );
                    }
                }
                Step::Remote {
                    action, endpoint, ..
                } => {
                    if let Err(e) = remote::prepare(&self.env, action, *endpoint) {
                        push_unique(&mut missing, e);
                    }
                }
                Step::PackageInventory { action } => {
                    if let Err(e) = remote::prepare(&self.env, action, EndpointKind::Appliance) {
                        push_unique(&mut missing, e);
                    }
                }
                Step::LoadgenMatrix => {
                    if self.env.tools.loadgen_evidence_root.is_none()
                        || self.env.tools.loadgen_run_id.is_none()
                    {
                        push_unique(
                            &mut missing,
                            "tools.loadgen_evidence_root and tools.loadgen_run_id must name the recorded TEST-P01..P04 trials"
                                .into(),
                        );
                    }
                }
                Step::Soak => match self.soak_plan() {
                    Ok((plan, _)) => {
                        if let Err(errs) = soak::prepare_all(&self.env, &plan) {
                            for e in errs {
                                push_unique(&mut missing, e);
                            }
                        }
                    }
                    Err(e) => push_unique(&mut missing, e),
                },
            }
        }
        missing
    }

    fn soak_plan(&self) -> Result<(soak::SoakPlan, String), String> {
        let path = self
            .env
            .tools
            .soak_mix
            .as_ref()
            .ok_or_else(|| "tools.soak_mix (tests/soak/mix.toml) is not declared".to_owned())?;
        let mix = SoakMix::load(path).map_err(|e| e.to_string())?;
        Ok((mix.plan(), path.display().to_string()))
    }

    /// Captures the appliance configuration snapshot into `appliance/`.
    /// Only runs when authorized; failures are recorded, not fatal.
    pub async fn snapshot(&self, run: &EvidenceRun) -> Result<Vec<String>, EvidenceError> {
        if self.authorization().is_err() {
            return Ok(Vec::new());
        }
        let mut files = Vec::new();
        for (name, path) in SNAPSHOT_PATHS {
            let full = format!("{API_PREFIX}{path}");
            let value = match self.api.request("GET", &full, None).await {
                Ok(r) => json!({
                    "request": format!("GET {full}"),
                    "status": r.status,
                    "body": serde_json::from_slice::<Value>(&r.body)
                        .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&r.body).into_owned())),
                }),
                Err(e) => json!({ "request": format!("GET {full}"), "error": e.to_string() }),
            };
            let rel = format!("appliance/{name}.json");
            run.write_json(&rel, &value)?;
            if let Ok(mut cache) = self.snapshot.lock() {
                cache.insert((*name).to_owned(), value);
            }
            files.push(rel);
        }
        Ok(files)
    }

    /// The body of a snapshot response captured at the start of this run,
    /// or (when no snapshot was taken) read now. `Err` explains why no
    /// usable body exists.
    async fn snapshot_body(&self, name: &str, path: &str) -> Result<Value, String> {
        let cached = self.snapshot.lock().ok().and_then(|c| c.get(name).cloned());
        let value = match cached {
            Some(v) => v,
            None => {
                let full = format!("{API_PREFIX}{path}");
                match self.api.request("GET", &full, None).await {
                    Ok(r) => json!({
                        "status": r.status,
                        "body": serde_json::from_slice::<Value>(&r.body).unwrap_or(Value::Null),
                    }),
                    Err(e) => json!({ "error": e.to_string() }),
                }
            }
        };
        match value["status"].as_u64() {
            Some(200..=299) => Ok(value["body"].clone()),
            Some(s) => Err(format!("GET {path} returned HTTP {s}")),
            None => Err(format!(
                "GET {path} failed: {}",
                value["error"].as_str().unwrap_or("no response")
            )),
        }
    }

    /// Records an operator exclusion.
    pub fn skipped(&self, def: &TestDef, reason: &str) -> TestResult {
        let now = UtcTimestamp::now().to_rfc3339();
        self.result(
            def,
            not_executed(def),
            Verdict::Skipped {
                reason: reason.to_owned(),
            },
            now.clone(),
            now,
            Value::Null,
        )
    }

    /// Runs one test and writes its evidence.
    pub async fn run_test(
        &self,
        def: &TestDef,
        dir: &TestDir,
        snapshot: &[String],
    ) -> Result<TestResult, EvidenceError> {
        let started = UtcTimestamp::now().to_rfc3339();
        let config =
            json!({ "environment_sha256": self.env_sha256, "appliance_snapshot": snapshot });
        if let Err(reason) = self.authorization() {
            let ended = UtcTimestamp::now().to_rfc3339();
            let r = self.result(
                def,
                not_executed(def),
                Verdict::Blocked { reason },
                started,
                ended,
                config,
            );
            dir.finish(def, &r)?;
            return Ok(r);
        }
        let missing = self.preflight(def);
        if !missing.is_empty() {
            let reason = format!(
                "required endpoints are not declared: {}",
                missing.join("; ")
            );
            let ended = UtcTimestamp::now().to_rfc3339();
            let r = self.result(
                def,
                not_executed(def),
                Verdict::Blocked { reason },
                started,
                ended,
                config,
            );
            dir.finish(def, &r)?;
            return Ok(r);
        }
        let mut ctx = TestCtx::default();
        let mut records = Vec::new();
        let mut stop = false;
        for (i, step) in def.steps.iter().enumerate() {
            let index = i + 1;
            if stop {
                records.push(record(
                    index,
                    step,
                    None,
                    None,
                    StepOutcome::NotExecuted,
                    String::new(),
                    Value::Null,
                    None,
                ));
                continue;
            }
            let t0 = UtcTimestamp::now().to_rfc3339();
            let run = self.run_step(step, &mut ctx, dir).await?;
            let t1 = UtcTimestamp::now().to_rfc3339();
            let log = match &run.log {
                Some(bytes) => Some(dir.write_log(&format!("step-{index:02}.log"), bytes)?),
                None => None,
            };
            stop = run.outcome != StepOutcome::Pass;
            records.push(record(
                index,
                step,
                Some(t0),
                Some(t1),
                run.outcome,
                run.observed,
                run.raw,
                log,
            ));
        }
        let verdict = combine(&records);
        tracing::info!(test = def.id, verdict = verdict.label(), "test finished");
        let ended = UtcTimestamp::now().to_rfc3339();
        let r = self.result(def, records, verdict, started, ended, config);
        dir.finish(def, &r)?;
        Ok(r)
    }

    async fn run_step(
        &self,
        step: &Step,
        ctx: &mut TestCtx,
        dir: &TestDir,
    ) -> Result<StepRun, EvidenceError> {
        Ok(match step {
            Step::Api(check) => {
                api_checks::run(self.api.as_ref(), check, ctx, self.timing.poll).await
            }
            Step::Origin(check) => match self.env.origins.first() {
                Some(o) => match OriginClient::new(o, self.timing.origin_timeout) {
                    Ok(client) => client.run(check, ctx).await,
                    Err(e) => blocked_run(e),
                },
                None => blocked_run("no origin declared".into()),
            },
            Step::Remote {
                action, endpoint, ..
            } => {
                match remote::prepare(&self.env, action, *endpoint) {
                    Ok(p) => {
                        let via_ssh = p.target.ssh.is_some();
                        let raw = json!({ "action": action, "endpoint": p.target.endpoint, "argv": p.argv });
                        match self
                            .commands
                            .run(&p.argv, Duration::from_secs(p.action.timeout_secs))
                            .await
                        {
                            Ok(out) => {
                                let outcome = remote::classify(&out, via_ssh);
                                let observed = match &outcome {
                                    StepOutcome::Pass => {
                                        format!("`{action}` on {} exited 0", p.target.endpoint)
                                    }
                                    StepOutcome::Fail { reason }
                                    | StepOutcome::Blocked { reason } => reason.clone(),
                                    StepOutcome::NotExecuted => String::new(),
                                };
                                let mut raw = raw;
                                raw["status"] = json!(out.status);
                                raw["timed_out"] = json!(out.timed_out);
                                StepRun {
                                    outcome,
                                    observed,
                                    raw,
                                    log: Some(remote::render_log(&p.argv, &out)),
                                }
                            }
                            Err(e) => StepRun {
                                outcome: StepOutcome::blocked(format!(
                                    "cannot execute `{action}`: {e}"
                                )),
                                observed: format!("cannot execute: {e}"),
                                raw,
                                log: None,
                            },
                        }
                    }
                    Err(e) => blocked_run(e),
                }
            }
            Step::PackageInventory { action } => {
                match remote::prepare(&self.env, action, EndpointKind::Appliance) {
                    Ok(p) => inventory::run(self.api.as_ref(), self.commands.as_ref(), &p).await,
                    Err(e) => blocked_run(e),
                }
            }
            Step::LoadgenMatrix => match (
                &self.env.tools.loadgen_evidence_root,
                &self.env.tools.loadgen_run_id,
            ) {
                (Some(root), Some(id)) => {
                    let run = loadgen::run_matrix(
                        self.commands.as_ref(),
                        &self.env.tools.loadgen,
                        root,
                        id,
                        LOADGEN_TIMEOUT,
                    )
                    .await;
                    let config = self.snapshot_body("config", paths::CONFIG).await;
                    let versions = self.snapshot_body("versions", paths::VERSIONS).await;
                    let run_dir = root.join(id);
                    let run = loadgen::bind_to_appliance(run, &run_dir, config, versions);
                    let trials = loadgen::trial_windows(&run_dir, &run.raw["matrix"]);
                    let span = Window::span("trials", &trials);
                    self.with_host_resources(run, span, &trials, dir).await?
                }
                _ => blocked_run("performance evidence location not declared".into()),
            },
            Step::Soak => match self.soak_plan() {
                Ok((plan, mix_path)) => match soak::prepare_all(&self.env, &plan) {
                    Ok(prepared) => {
                        let mut io_error = None;
                        let mut sink = |bytes: &[u8]| {
                            if io_error.is_none()
                                && let Err(e) = dir.append_log("soak-samples.jsonl", bytes)
                            {
                                io_error = Some(e);
                            }
                        };
                        let mut run = soak::run(
                            Arc::clone(&self.api),
                            Arc::clone(&self.commands),
                            &plan,
                            prepared,
                            &mut sink,
                        )
                        .await;
                        if let Some(e) = io_error {
                            return Err(e);
                        }
                        run.raw["mix"] = json!(mix_path);
                        let span = soak_window(&run.raw, UtcTimestamp::now());
                        self.with_host_resources(run, span, &[], dir).await?
                    }
                    Err(errs) => blocked_run(errs.join("; ")),
                },
                Err(e) => blocked_run(e),
            },
        })
    }

    /// Adds the host resource record of `span` (and its `parts`) to a
    /// step that ran: `raw.host_resources`, a sentence in the observed
    /// text and `logs/host-resources.jsonl`. The outcome is unchanged
    /// (PERF-003 and REL-001 evidence, [`crate::resources`]).
    async fn with_host_resources(
        &self,
        mut run: StepRun,
        span: Option<Window>,
        parts: &[Window],
        dir: &TestDir,
    ) -> Result<StepRun, EvidenceError> {
        let rec = match span {
            Some(span) => {
                resources::record(
                    self.api.as_ref(),
                    &span,
                    parts,
                    self.timing.poll,
                    resources::EXPORT_TIMEOUT,
                )
                .await
            }
            None => resources::Recording {
                raw: json!({ "error": "no time window: no trial or soak start and end times were recorded" }),
                observed: "host resources not recorded: no trial or soak start and end times"
                    .into(),
                log: None,
            },
        };
        let mut raw = rec.raw;
        if let Some(bytes) = &rec.log {
            raw["log"] = json!(dir.write_log(resources::LOG_NAME, bytes)?);
        }
        if run.raw.is_null() {
            run.raw = json!({});
        }
        run.raw["host_resources"] = raw;
        run.observed = if run.observed.is_empty() {
            rec.observed
        } else {
            format!("{}; {}", run.observed, rec.observed)
        };
        Ok(run)
    }

    fn result(
        &self,
        def: &TestDef,
        steps: Vec<StepRecord>,
        verdict: Verdict,
        started_at: String,
        ended_at: String,
        configuration: Value,
    ) -> TestResult {
        let observed = observed_summary(&steps, &verdict);
        let origin = self.env.origins.first().map(|o| o.name.clone());
        TestResult {
            run_id: self.run_id.clone(),
            test_id: def.id.to_owned(),
            kind: match def.kind {
                TestKind::Acceptance => "acceptance".into(),
                TestKind::Feasibility => "feasibility".into(),
            },
            title: def.title.to_owned(),
            requirements: def.requirements.iter().map(|s| (*s).to_owned()).collect(),
            configuration,
            inputs: json!({ "actions": def.actions(), "origin": origin }),
            procedure: def.procedure(),
            expected: def.expected.to_owned(),
            observed,
            started_at,
            ended_at,
            steps,
            verdict,
        }
    }
}

/// The soak's window: `wall_start` of its raw evidence until `now`.
pub fn soak_window(raw: &Value, now: UtcTimestamp) -> Option<Window> {
    let from = UtcTimestamp::parse_rfc3339(raw["wall_start"].as_str()?).ok()?;
    (now >= from).then(|| Window {
        label: "soak".into(),
        from,
        to: now,
    })
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}

fn blocked_run(reason: String) -> StepRun {
    StepRun {
        outcome: StepOutcome::blocked(reason.clone()),
        observed: reason,
        raw: Value::Null,
        log: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn record(
    index: usize,
    step: &Step,
    started_at: Option<String>,
    ended_at: Option<String>,
    outcome: StepOutcome,
    observed: String,
    raw: Value,
    log: Option<String>,
) -> StepRecord {
    StepRecord {
        index,
        description: step.describe(),
        step: serde_json::to_value(step).unwrap_or(Value::Null),
        started_at,
        ended_at,
        outcome,
        observed,
        raw,
        log,
    }
}

fn not_executed(def: &TestDef) -> Vec<StepRecord> {
    def.steps
        .iter()
        .enumerate()
        .map(|(i, s)| {
            record(
                i + 1,
                s,
                None,
                None,
                StepOutcome::NotExecuted,
                String::new(),
                Value::Null,
                None,
            )
        })
        .collect()
}

fn observed_summary(steps: &[StepRecord], verdict: &Verdict) -> String {
    let executed = steps
        .iter()
        .filter(|s| s.outcome != StepOutcome::NotExecuted)
        .count();
    let passed = steps
        .iter()
        .filter(|s| s.outcome == StepOutcome::Pass)
        .count();
    match verdict {
        Verdict::Pass => format!("all {} steps executed and passed", steps.len()),
        _ if executed == 0 => format!("not executed: {}", verdict.reason()),
        _ => format!(
            "{executed} of {} steps executed, {passed} passed; {}",
            steps.len(),
            verdict.reason()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observed_summaries() {
        let def = crate::catalog::find("FG-03").unwrap();
        let steps = not_executed(def);
        let v = Verdict::Blocked { reason: "r".into() };
        assert_eq!(observed_summary(&steps, &v), "not executed: r");
        let mut steps2 = steps.clone();
        steps2[0].outcome = StepOutcome::Pass;
        steps2[1].outcome = StepOutcome::fail("x");
        assert!(
            observed_summary(
                &steps2,
                &Verdict::Fail {
                    reason: "step 2: x".into()
                }
            )
            .starts_with("2 of 4 steps executed, 1 passed")
        );
        assert_eq!(
            observed_summary(&steps, &Verdict::Pass),
            "all 4 steps executed and passed"
        );
        let mut v = Vec::new();
        push_unique(&mut v, "a".into());
        push_unique(&mut v, "a".into());
        assert_eq!(v.len(), 1);
        assert_eq!(Timing::default().poll, Duration::from_secs(1));
    }
}
