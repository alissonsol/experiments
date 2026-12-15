//! Requirements: REL-001, REL-002, REL-003, QUAL-001, QUAL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42330a0a-01cc-42b4-9a62-9fdde23653e6
//!
//! The 24-hour soak (spec section 20, design 24.2). `tests/soak/mix.toml`
//! declares the schedule: long-running load actions (per-service traffic
//! rates, executed as lab actions from the environment file), timed events
//! (the IDS→IPS mode change at hour 12), periodic GUI-equivalent API
//! activity and the resource sampling interval (10 s). Every sample is
//! appended to the evidence as JSON lines.
//!
//! Besides the sampled current state, every sample reads the history of the
//! soak window: `GET /events?since=<cursor>` (state, alarm and operation
//! kinds, cursor taken at the start), `GET /alarms` including cleared alarms
//! and `GET /failure/events`. A crash that recovered between two samples
//! therefore still leaves a finding (REL-002: "any unexpected termination
//! fails the soak even if automatic recovery succeeds").
//!
//! The soak passes only if
//!
//! * every load action runs until the window ends (an early exit removes a
//!   traffic type, REL-001) and every load and event action succeeds;
//! * no finding is unexplained. An event's grace window excuses only what
//!   the event declares (`expected_states`, `expected_alarm_codes`,
//!   `expected_failed_operations`). Controller unavailability, history
//!   unavailability and termination/restart evidence are never excused;
//! * the final state is operational.

use crate::api_checks::StepRun;
use crate::env::QualEnv;
use crate::model::EndpointKind;
use crate::remote::{CommandRunner, Prepared, classify, prepare, render_log};
use crate::results::StepOutcome;
use crate::uds::ApiTransport;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinSet;
use tokio::time::Instant;
use vop_contracts::api::{
    API_PREFIX, AlarmList, EventsPage, FailureEventList, HttpMethod, OperationList, find_endpoint,
    paths,
};
use vop_domain::UtcTimestamp;
use vop_domain::alarm::{Alarm, AlarmSeverity};
use vop_domain::events::DomainEvent;
use vop_domain::operation::OperationState;
use vop_domain::policy::FailurePolicy;
use vop_domain::state::{AppState, StateSnapshot};

/// Schema identifier of the mix file.
pub const MIX_SCHEMA: &str = "vop-qual/soak-mix/v1";

/// Minimum qualifying soak duration (REL-001: 24 hours).
pub const QUALIFYING_DURATION_SECS: u64 = 24 * 3600;

/// Extra time a load action gets beyond the end of the window.
pub const LOAD_GRACE_SECS: u64 = 600;

/// A load action that ends more than this before the window end has
/// removed its traffic type from the soak (REL-001).
pub const LOAD_END_TOLERANCE_SECS: u64 = 60;

/// Event kinds read from `GET /events` for the history of the window.
pub const HISTORY_EVENT_KINDS: &str = "state,alarm,operation";

/// Page size of history reads.
pub const HISTORY_PAGE_LIMIT: u32 = 1000;

/// Upper bound of pages read in one history poll (or while locating the
/// start cursor).
pub const HISTORY_MAX_PAGES: usize = 1000;

/// Alarm code fragments that are evidence of an unexpected termination or
/// restart, whatever the alarm's severity. Never excused by a grace window.
pub const TERMINATION_MARKERS: &[&str] = &[
    "restart",
    "crash",
    "relapse",
    "terminat",
    "exited",
    "killed",
    "oom",
    "watchdog",
    "unexpected",
];

/// Maximum findings listed in the verdict text and the evidence.
const MAX_LISTED: usize = 100;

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
    /// Time after the event during which the declared expectations are
    /// explained consequences of the event.
    #[serde(default)]
    pub grace_secs: u64,
    /// Application states the event is expected to cause (e.g. `updating`).
    #[serde(default)]
    pub expected_states: Vec<AppState>,
    /// Alarm code prefixes the event is expected to raise.
    #[serde(default)]
    pub expected_alarm_codes: Vec<String>,
    /// Operation kind prefixes the event may fail by design (a controlled
    /// denial).
    #[serde(default)]
    pub expected_failed_operations: Vec<String>,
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
            validate_expectations(e, &mut p);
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
            load_end_tolerance: Duration::from_secs(LOAD_END_TOLERANCE_SECS),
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
                    expect: Expectations::default(),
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
                    expect: Expectations {
                        states: e.expected_states.clone(),
                        alarm_codes: e.expected_alarm_codes.clone(),
                        failed_operations: e.expected_failed_operations.clone(),
                    },
                })
                .collect(),
        }
    }
}

fn validate_expectations(e: &Event, p: &mut Vec<String>) {
    let declares = !e.expected_states.is_empty()
        || !e.expected_alarm_codes.is_empty()
        || !e.expected_failed_operations.is_empty();
    if e.grace_secs > 0 && !declares {
        p.push(format!(
            "event {:?} has a grace window but declares no expected_states, expected_alarm_codes or expected_failed_operations (a grace window never excuses arbitrary failures, REL-002)",
            e.action
        ));
    }
    if e.grace_secs == 0 && declares {
        p.push(format!(
            "event {:?} declares expectations without a grace window (grace_secs = 0)",
            e.action
        ));
    }
    for s in &e.expected_states {
        if matches!(s, AppState::Operational | AppState::Error) {
            p.push(format!(
                "event {:?}: expected_states must not list {} (operational needs no excuse; an unrecoverable error is never expected)",
                e.action,
                state_name(*s)
            ));
        }
    }
    for code in &e.expected_alarm_codes {
        if code.trim().is_empty() {
            p.push(format!(
                "event {:?}: an empty expected_alarm_codes prefix would excuse every alarm",
                e.action
            ));
        } else if is_termination_code(code) {
            p.push(format!(
                "event {:?}: alarm code prefix {code:?} denotes a termination or restart, which is never an expected consequence (REL-002)",
                e.action
            ));
        }
    }
    for kind in &e.expected_failed_operations {
        if kind.trim().is_empty() {
            p.push(format!(
                "event {:?}: an empty expected_failed_operations prefix would excuse every failed operation",
                e.action
            ));
        }
    }
}

/// What an event's grace window excuses.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Expectations {
    /// Expected (non-operational) states.
    pub states: Vec<AppState>,
    /// Expected alarm code prefixes.
    pub alarm_codes: Vec<String>,
    /// Operation kind prefixes whose failure is expected.
    pub failed_operations: Vec<String>,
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
    /// What the grace window excuses (events only).
    pub expect: Expectations,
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
    /// How much earlier than the window end a load may finish.
    pub load_end_tolerance: Duration,
    /// Loads.
    pub loads: Vec<PlannedAction>,
    /// Events.
    pub events: Vec<PlannedAction>,
}

impl SoakPlan {
    fn actions(&self) -> impl Iterator<Item = &PlannedAction> {
        self.loads.iter().chain(&self.events)
    }

    fn in_grace(&self, t: Duration) -> impl Iterator<Item = &PlannedAction> {
        self.events
            .iter()
            .filter(move |e| e.grace > Duration::ZERO && t >= e.start && t <= e.start + e.grace)
    }

    /// The event whose declared expectations explain `problem` at offset
    /// `t`, if any.
    pub fn explaining_event(&self, problem: &Problem, t: Duration) -> Option<&str> {
        self.in_grace(t)
            .find(|e| problem.matches(&e.expect))
            .map(|e| e.action.as_str())
    }
}

/// One observed deviation from an operational, undisturbed appliance.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Problem {
    /// `GET /state` failed or did not match the contract.
    ApiUnavailable(String),
    /// A history endpoint failed; terminations could go unnoticed.
    HistoryUnavailable(String),
    /// A non-operational state (sampled or from the event history).
    State {
        /// State.
        state: AppState,
        /// Reason or source.
        detail: String,
    },
    /// A critical alarm (active, or raised in the window).
    CriticalAlarm {
        /// Alarm code.
        code: String,
    },
    /// Evidence of an unexpected termination or restart.
    Termination(String),
    /// A failed or rolled-back operation.
    FailedOperation {
        /// Operation kind.
        kind: String,
        /// Detail.
        detail: String,
    },
}

impl Problem {
    fn matches(&self, x: &Expectations) -> bool {
        match self {
            Problem::State { state, .. } => x.states.contains(state),
            Problem::CriticalAlarm { code } => x
                .alarm_codes
                .iter()
                .any(|p| !p.is_empty() && code.starts_with(p.as_str())),
            Problem::FailedOperation { kind, .. } => x
                .failed_operations
                .iter()
                .any(|p| !p.is_empty() && kind.starts_with(p.as_str())),
            Problem::ApiUnavailable(_)
            | Problem::HistoryUnavailable(_)
            | Problem::Termination(_) => false,
        }
    }
}

impl std::fmt::Display for Problem {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Problem::ApiUnavailable(e) => write!(f, "controller API unavailable: {e}"),
            Problem::HistoryUnavailable(e) => write!(f, "history unavailable: {e}"),
            Problem::State { state, detail } => {
                write!(f, "state {} ({detail})", state_name(*state))
            }
            Problem::CriticalAlarm { code } => write!(f, "critical alarm {code}"),
            Problem::Termination(d) => write!(f, "unexpected termination or restart: {d}"),
            Problem::FailedOperation { kind, detail } => {
                write!(f, "failed operation {kind} ({detail})")
            }
        }
    }
}

fn state_name(s: AppState) -> String {
    serde_json::to_value(s)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{s:?}"))
}

/// True if an alarm code denotes a termination or restart.
pub fn is_termination_code(code: &str) -> bool {
    let c = code.to_ascii_lowercase();
    TERMINATION_MARKERS.iter().any(|m| c.contains(m))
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
    is_load: bool,
    outcome: StepOutcome,
    log: Vec<u8>,
    argv: Vec<String>,
    started: Duration,
    ended: Duration,
}

async fn run_action(
    runner: Arc<dyn CommandRunner>,
    planned: PlannedAction,
    prepared: Prepared,
    is_load: bool,
    t0: Instant,
) -> ActionResult {
    tokio::time::sleep_until(t0 + planned.start).await;
    let started = t0.elapsed();
    let via_ssh = prepared.target.ssh.is_some();
    let result = runner.run(&prepared.argv, planned.timeout).await;
    let ended = t0.elapsed();
    let (outcome, log) = match result {
        Ok(out) => (classify(&out, via_ssh), render_log(&prepared.argv, &out)),
        Err(e) => (
            StepOutcome::blocked(format!("cannot execute: {e}")),
            format!("cannot execute {:?}: {e}\n", prepared.argv).into_bytes(),
        ),
    };
    ActionResult {
        action: planned.action,
        is_load,
        outcome,
        log,
        argv: prepared.argv,
        started,
        ended,
    }
}

/// A load that "passed" but ended before the window end removed its
/// traffic type from the soak (REL-001).
fn check_load_duration(r: &mut ActionResult, plan: &SoakPlan) {
    if r.is_load
        && r.outcome == StepOutcome::Pass
        && r.ended + plan.load_end_tolerance < plan.duration
    {
        r.outcome = StepOutcome::fail(format!(
            "load ended after {:.1} s, {:.1} s before the window end; its traffic type was not exercised throughout (REL-001)",
            r.ended.as_secs_f64(),
            (plan.duration - r.ended).as_secs_f64()
        ));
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

/// GET with a typed body; the raw JSON is returned alongside for evidence.
async fn get_typed<T: DeserializeOwned>(
    api: &dyn ApiTransport,
    target: &str,
) -> Result<(T, Value), String> {
    let r = api
        .request("GET", &format!("{API_PREFIX}{target}"), None)
        .await
        .map_err(|e| format!("GET {target}: {e}"))?;
    if !r.is_success() {
        return Err(format!("GET {target} returned HTTP {}", r.status));
    }
    let raw = serde_json::from_slice::<Value>(&r.body).unwrap_or(Value::Null);
    let typed = serde_json::from_slice::<T>(&r.body)
        .map_err(|e| format!("GET {target}: response does not match the contract: {e}"))?;
    Ok((typed, raw))
}

/// Problems observed in one sample of `GET /state` (empty when healthy).
fn sample_problems(snapshot: Option<&StateSnapshot>, error: Option<&str>) -> Vec<Problem> {
    let mut p = Vec::new();
    match snapshot {
        None => p.push(Problem::ApiUnavailable(
            error.unwrap_or("no state").to_owned(),
        )),
        Some(s) => {
            if s.state != AppState::Operational {
                p.push(Problem::State {
                    state: s.state,
                    detail: s.reason.clone(),
                });
            }
            for a in &s.alarms {
                if a.cleared_at.is_none() && a.severity == AlarmSeverity::Critical {
                    p.push(Problem::CriticalAlarm {
                        code: a.code.clone(),
                    });
                }
            }
        }
    }
    p
}

/// Findings of an alarm raised inside the window (active or cleared).
fn alarm_problems(a: &Alarm) -> Vec<Problem> {
    let mut p = Vec::new();
    if is_termination_code(&a.code) {
        p.push(Problem::Termination(format!(
            "alarm {} ({:?}, cleared: {}): {}",
            a.code,
            a.severity,
            a.cleared_at.is_some(),
            a.message
        )));
    } else if a.severity == AlarmSeverity::Critical {
        p.push(Problem::CriticalAlarm {
            code: a.code.clone(),
        });
    }
    p
}

fn operation_failed(s: OperationState) -> bool {
    matches!(s, OperationState::Failed | OperationState::RolledBack)
}

/// Reads the history of the soak window: events after the start cursor,
/// alarms raised in the window (including cleared ones), failure-policy
/// events and failed operations.
struct History {
    wall_t0: UtcTimestamp,
    cursor: Option<u64>,
    seen: BTreeSet<String>,
}

/// Findings of one history poll.
struct HistoryPoll {
    findings: Vec<(Duration, Problem)>,
    raw: Value,
}

impl History {
    fn new(wall_t0: UtcTimestamp) -> Self {
        History {
            wall_t0,
            cursor: None,
            seen: BTreeSet::new(),
        }
    }

    fn offset(&self, at: UtcTimestamp) -> Duration {
        let ms = at.as_millis().saturating_sub(self.wall_t0.as_millis());
        Duration::from_millis(u64::try_from(ms).unwrap_or(0))
    }

    fn in_window(&self, at: UtcTimestamp) -> bool {
        at >= self.wall_t0
    }

    fn first(&mut self, key: String) -> bool {
        self.seen.insert(key)
    }

    /// Pages through `GET /events` up to the newest event and returns the
    /// cursor after it, so events from before the soak are not judged.
    async fn locate_cursor(api: &dyn ApiTransport) -> Result<(u64, Value), String> {
        let mut since: Option<u64> = None;
        for _ in 0..HISTORY_MAX_PAGES {
            let target = events_target(since);
            let (page, _) = get_typed::<EventsPage>(api, &target).await?;
            let next = page.next_since.max(since.unwrap_or(0));
            if !page.more || since == Some(next) {
                return Ok((next, json!({ "start_cursor": next })));
            }
            since = Some(next);
        }
        Err(format!(
            "GET /events did not reach the newest event within {HISTORY_MAX_PAGES} pages"
        ))
    }

    async fn start(&mut self, api: &dyn ApiTransport) -> Result<Value, String> {
        let (cursor, raw) = History::locate_cursor(api).await?;
        self.cursor = Some(cursor);
        Ok(raw)
    }

    async fn poll(&mut self, api: &dyn ApiTransport, now: Duration) -> HistoryPoll {
        let mut findings = Vec::new();
        let mut raw = serde_json::Map::new();
        // Events after the cursor.
        match self.cursor {
            None => match self.start(api).await {
                Ok(r) => {
                    raw.insert("events".into(), r);
                }
                Err(e) => findings.push((now, Problem::HistoryUnavailable(e))),
            },
            Some(cursor) => match self.read_events(api, cursor, &mut findings).await {
                Ok(pages) => {
                    raw.insert("events".into(), pages);
                }
                Err(e) => findings.push((now, Problem::HistoryUnavailable(e))),
            },
        }
        // Alarms, including cleared ones.
        match get_typed::<AlarmList>(api, paths::ALARMS).await {
            Ok((list, body)) => {
                let mut new = false;
                for a in &list.alarms {
                    if self.in_window(a.raised_at) && self.first(format!("alarm:{}", a.id)) {
                        let ps = alarm_problems(a);
                        new |= !ps.is_empty();
                        findings.extend(ps.into_iter().map(|p| (self.offset(a.raised_at), p)));
                    }
                }
                if new {
                    raw.insert("alarms".into(), body);
                }
            }
            Err(e) => findings.push((now, Problem::HistoryUnavailable(e))),
        }
        // Failure-policy events: every activation is a failure.
        match get_typed::<FailureEventList>(api, paths::FAILURE_EVENTS).await {
            Ok((list, body)) => {
                let mut new = false;
                for f in &list.events {
                    let class = enum_name(&f.class);
                    if self.in_window(f.started_at)
                        && self.first(format!("failure:{}:{class}", f.started_at.as_millis()))
                    {
                        new = true;
                        let state = match f.policy {
                            FailurePolicy::FailOpen => AppState::FailOpen,
                            FailurePolicy::FailClosed => AppState::FailClosed,
                        };
                        findings.push((
                            self.offset(f.started_at),
                            Problem::State {
                                state,
                                detail: format!("failure event {class}: {}", f.reason),
                            },
                        ));
                    }
                }
                if new {
                    raw.insert("failure_events".into(), body);
                }
            }
            Err(e) => findings.push((now, Problem::HistoryUnavailable(e))),
        }
        HistoryPoll {
            findings,
            raw: Value::Object(raw),
        }
    }

    async fn read_events(
        &mut self,
        api: &dyn ApiTransport,
        mut cursor: u64,
        findings: &mut Vec<(Duration, Problem)>,
    ) -> Result<Value, String> {
        let mut pages = Vec::new();
        for _ in 0..HISTORY_MAX_PAGES {
            let (page, body) = get_typed::<EventsPage>(api, &events_target(Some(cursor))).await?;
            let mut fresh = false;
            for ev in &page.events {
                if ev.seq <= cursor {
                    // Already judged: the controller repeated it.
                    continue;
                }
                fresh = true;
                let t = self.offset(ev.at);
                match &ev.event {
                    DomainEvent::State(s) if s.state != AppState::Operational => findings.push((
                        t,
                        Problem::State {
                            state: s.state,
                            detail: format!("event #{}: {}", ev.seq, s.reason),
                        },
                    )),
                    DomainEvent::Alarm(a)
                        if self.in_window(a.raised_at) && self.first(format!("alarm:{}", a.id)) =>
                    {
                        findings.extend(alarm_problems(a).into_iter().map(|p| (t, p)));
                    }
                    DomainEvent::Operation(o)
                        if operation_failed(o.state)
                            && self.first(format!("op:{}", o.operation_id)) =>
                    {
                        findings.push((
                            t,
                            Problem::FailedOperation {
                                kind: o.kind.clone(),
                                detail: o.message.clone().unwrap_or_else(|| enum_name(&o.state)),
                            },
                        ));
                    }
                    _ => {}
                }
            }
            if fresh {
                pages.push(body);
            }
            let next = page.next_since.max(cursor);
            let advanced = next > cursor;
            cursor = next;
            self.cursor = Some(cursor);
            if !page.more || !advanced {
                return Ok(Value::Array(pages));
            }
        }
        Ok(Value::Array(pages))
    }

    /// Failed operations recorded in `GET /operations` that ended inside
    /// the window (catches failures whose events were not observed).
    async fn operations(
        &mut self,
        api: &dyn ApiTransport,
        now: Duration,
    ) -> (Vec<(Duration, Problem)>, Value) {
        match get_typed::<OperationList>(api, paths::OPERATIONS).await {
            Ok((list, body)) => {
                let mut f = Vec::new();
                for o in &list.operations {
                    let at = o.ended_at.unwrap_or(o.requested_at);
                    if operation_failed(o.state)
                        && self.in_window(at)
                        && self.first(format!("op:{}", o.id))
                    {
                        f.push((
                            self.offset(at),
                            Problem::FailedOperation {
                                kind: o.kind.clone(),
                                detail: o.message.clone().unwrap_or_else(|| enum_name(&o.state)),
                            },
                        ));
                    }
                }
                (f, body)
            }
            Err(e) => (
                vec![(now, Problem::HistoryUnavailable(e.clone()))],
                json!({ "error": e }),
            ),
        }
    }
}

fn events_target(since: Option<u64>) -> String {
    let base = format!(
        "{}?kind={HISTORY_EVENT_KINDS}&limit={HISTORY_PAGE_LIMIT}",
        paths::EVENTS
    );
    match since {
        Some(s) => format!("{base}&since={s}"),
        None => base,
    }
}

fn enum_name<T: Serialize + std::fmt::Debug>(x: &T) -> String {
    serde_json::to_value(x)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| format!("{x:?}"))
}

/// Explained/unexplained bookkeeping.
#[derive(Default)]
struct Findings {
    unexplained: Vec<String>,
    unexplained_total: u64,
    explained: Vec<String>,
    explained_total: u64,
}

impl Findings {
    /// Records one finding; returns whether an event explained it.
    fn record(&mut self, plan: &SoakPlan, t: Duration, p: &Problem) -> bool {
        match plan.explaining_event(p, t) {
            Some(event) => {
                self.explained_total += 1;
                if self.explained.len() < MAX_LISTED {
                    self.explained.push(format!(
                        "t={:.0}s: {p} (expected after {event})",
                        t.as_secs_f64()
                    ));
                }
                true
            }
            None => {
                self.unexplained_total += 1;
                if self.unexplained.len() < MAX_LISTED {
                    self.unexplained
                        .push(format!("t={:.0}s: {p}", t.as_secs_f64()));
                }
                false
            }
        }
    }
}

async fn sample_state(api: &dyn ApiTransport) -> (Option<StateSnapshot>, Option<String>) {
    match api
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
    }
}

/// Executes the soak. `sink` receives every sample as one JSON line.
pub async fn run(
    api: Arc<dyn ApiTransport>,
    runner: Arc<dyn CommandRunner>,
    plan: &SoakPlan,
    prepared: Vec<(PlannedAction, Prepared)>,
    sink: &mut (dyn FnMut(&[u8]) + Send),
) -> StepRun {
    let wall_t0 = UtcTimestamp::now();
    let mut history = History::new(wall_t0);
    let mut findings = Findings::default();
    let start_raw = match history.start(api.as_ref()).await {
        Ok(r) => r,
        Err(e) => {
            findings.record(
                plan,
                Duration::ZERO,
                &Problem::HistoryUnavailable(e.clone()),
            );
            json!({ "error": e })
        }
    };
    let t0 = Instant::now();
    let loads: BTreeSet<String> = plan.loads.iter().map(|l| l.action.clone()).collect();
    let mut set = JoinSet::new();
    for (planned, prep) in prepared {
        let is_load = loads.contains(&planned.action);
        set.spawn(run_action(Arc::clone(&runner), planned, prep, is_load, t0));
    }
    let end = t0 + plan.duration;
    let mut next_sample = t0;
    let mut next_gui = t0;
    let mut samples = 0u64;
    let mut gui_reads = 0u64;
    while Instant::now() < end {
        let now = Instant::now();
        if now >= next_sample {
            let t = now - t0;
            let (snapshot, error) = sample_state(api.as_ref()).await;
            let mut extra = serde_json::Map::new();
            for path in &plan.sample_paths {
                extra.insert(path.clone(), get_raw(api.as_ref(), path).await);
            }
            let poll = history.poll(api.as_ref(), t).await;
            let mut problems = Vec::new();
            let mut explained_flags = Vec::new();
            let observed = sample_problems(snapshot.as_ref(), error.as_deref())
                .into_iter()
                .map(|p| (t, p))
                .chain(poll.findings);
            for (at, p) in observed {
                explained_flags.push(findings.record(plan, at, &p));
                problems.push(json!({ "t_ms": at.as_millis() as u64, "problem": p.to_string() }));
            }
            let line = json!({
                "t_ms": t.as_millis() as u64,
                "state": snapshot.as_ref().map(|s| state_name(s.state)),
                "error": error,
                "problems": problems,
                "explained": explained_flags,
                "explained_by_event": !explained_flags.is_empty() && explained_flags.iter().all(|e| *e),
                "history": poll.raw,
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
            Ok(mut r) => {
                check_load_duration(&mut r, plan);
                log.extend_from_slice(format!("=== {} ===\n", r.action).as_bytes());
                log.extend_from_slice(&r.log);
                log.push(b'\n');
                actions.push(r);
            }
            Err(e) => actions.push(ActionResult {
                action: "<task>".into(),
                is_load: false,
                outcome: StepOutcome::blocked(format!("action task failed: {e}")),
                log: Vec::new(),
                argv: Vec::new(),
                started: Duration::ZERO,
                ended: t0.elapsed(),
            }),
        }
    }
    actions.sort_by(|a, b| a.action.cmp(&b.action));

    // Final history pass over the whole window, then the final state.
    let t_end = t0.elapsed();
    let final_poll = history.poll(api.as_ref(), t_end).await;
    let (op_findings, final_operations) = history.operations(api.as_ref(), t_end).await;
    for (at, p) in final_poll.findings.iter().chain(&op_findings) {
        findings.record(plan, *at, p);
    }
    let final_alarms = get_raw(api.as_ref(), paths::ALARMS).await;
    let final_failure_events = get_raw(api.as_ref(), paths::FAILURE_EVENTS).await;
    let final_state = get_raw(api.as_ref(), paths::STATE).await;
    let final_ok = final_state["body"]["state"] == json!("operational");

    let raw = json!({
        "duration_ms": plan.duration.as_millis() as u64,
        "wall_start": wall_t0.to_rfc3339(),
        "samples": samples,
        "gui_reads": gui_reads,
        "history_start": start_raw,
        "history_end_cursor": history.cursor,
        "unexplained": findings.unexplained,
        "unexplained_total": findings.unexplained_total,
        "explained": findings.explained,
        "explained_total": findings.explained_total,
        "actions": actions.iter().map(|a| json!({
            "action": a.action,
            "kind": if a.is_load { "load" } else { "event" },
            "argv": a.argv,
            "outcome": a.outcome,
            "started_ms": a.started.as_millis() as u64,
            "ended_ms": a.ended.as_millis() as u64,
        })).collect::<Vec<_>>(),
        "final_history": final_poll.raw,
        "final_alarms": final_alarms,
        "final_failure_events": final_failure_events,
        "final_operations": final_operations,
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
        "{samples} samples, {gui_reads} GUI-equivalent reads, {} actions, {} explained finding(s)",
        actions.len(),
        findings.explained_total
    );
    let (outcome, observed) = if !failed.is_empty() {
        (
            StepOutcome::fail(failed.join("; ")),
            format!("{summary}; failed actions"),
        )
    } else if findings.unexplained_total > 0 {
        (
            StepOutcome::fail(format!(
                "unexplained failures ({}): {}",
                findings.unexplained_total,
                findings.unexplained.join("; ")
            )),
            format!(
                "{summary}; {} unexplained finding(s)",
                findings.unexplained_total
            ),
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
        assert!(!ips.expected_states.is_empty());
        let plan = mix.plan();
        assert_eq!(plan.loads.len(), mix.loads.len());
        assert_eq!(
            plan.load_end_tolerance,
            Duration::from_secs(LOAD_END_TOLERANCE_SECS)
        );
        let during = Duration::from_secs(12 * 3600 + 1);
        let expected = Problem::State {
            state: ips.expected_states[0],
            detail: "applying".into(),
        };
        assert_eq!(
            plan.explaining_event(&expected, during),
            Some("soak.ids-to-ips")
        );
        // the IPS change never excuses an outage, a termination or an
        // unrelated critical alarm
        for p in [
            Problem::ApiUnavailable("down".into()),
            Problem::HistoryUnavailable("x".into()),
            Problem::Termination("squid restarted".into()),
            Problem::CriticalAlarm {
                code: "squid-unreachable".into(),
            },
            Problem::State {
                state: AppState::Error,
                detail: "x".into(),
            },
        ] {
            assert_eq!(plan.explaining_event(&p, during), None, "{p}");
        }
        assert_eq!(
            plan.explaining_event(&expected, Duration::from_secs(3600)),
            None
        );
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
[[event]]
action = "soak.a"
at_secs = 1
grace_secs = 10
description = "d"
[[event]]
action = "soak.b"
at_secs = 1
description = "d"
expected_states = ["operational", "error"]
expected_alarm_codes = ["", "squid-restart"]
expected_failed_operations = [" "]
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
            "\"soak.a\" has a grace window but declares no",
            "\"soak.b\" declares expectations without a grace window",
            "must not list operational",
            "must not list error",
            "would excuse every alarm",
            "denotes a termination",
            "would excuse every failed operation",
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
            vec![Problem::ApiUnavailable("down".into())]
        );
        assert_eq!(
            sample_problems(None, None)[0].to_string(),
            "controller API unavailable: no state"
        );
        assert!(is_termination_code("squid-Restarted"));
        assert!(is_termination_code("vm-crash"));
        assert!(!is_termination_code("ids-mode-change"));
        let x = Expectations {
            states: vec![AppState::Updating],
            alarm_codes: vec!["ids-".into()],
            failed_operations: vec!["config.".into()],
        };
        assert!(
            Problem::FailedOperation {
                kind: "config.apply".into(),
                detail: "d".into()
            }
            .matches(&x)
        );
        assert!(
            !Problem::FailedOperation {
                kind: "vm.start".into(),
                detail: "d".into()
            }
            .matches(&x)
        );
        assert!(
            Problem::CriticalAlarm {
                code: "ids-reload".into()
            }
            .matches(&x)
        );
        for (p, text) in [
            (
                Problem::FailedOperation {
                    kind: "k".into(),
                    detail: "d".into(),
                },
                "failed operation k (d)",
            ),
            (
                Problem::Termination("t".into()),
                "unexpected termination or restart: t",
            ),
            (
                Problem::HistoryUnavailable("h".into()),
                "history unavailable: h",
            ),
            (
                Problem::State {
                    state: AppState::FailOpen,
                    detail: "r".into(),
                },
                "state fail_open (r)",
            ),
        ] {
            assert_eq!(p.to_string(), text);
        }
        assert_eq!(
            events_target(Some(5)),
            "/events?kind=state,alarm,operation&limit=1000&since=5"
        );
        assert_eq!(enum_name(&OperationState::RolledBack), "rolled_back");
    }
}
