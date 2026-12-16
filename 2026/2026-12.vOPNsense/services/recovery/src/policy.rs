//! Requirements: FAIL-001, FAIL-002, FAIL-003, FAIL-004, FAIL-005, FAIL-006, VM-005, APP-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42389458-74c5-4e6a-a179-395cdf7c1f7f
//!
//! The recovery engine: a pure, deterministic state machine. It consumes
//! [`Event`]s stamped by the caller and returns [`Action`]s for the runtime
//! to execute through the ports. It never performs I/O and never reads a
//! clock.
//!
//! Modes:
//!
//! * **Boot** (design 4.4): the VM was started with its links down and the
//!   boot guard on; once guest health is independently verified the links
//!   go up, the boot guard is released and routing is verified. A guest
//!   that is *live* (running, heartbeat, pf enabled) but whose inspection
//!   services do not come up within `inspection_grace_ms` is an
//!   inspection outage, not a VM failure: the outage tables of the selected
//!   policy are applied first, then the links go up and the guard is
//!   released. Only missing liveness becomes a VM failure (after
//!   `boot_health_timeout_ms`).
//! * **Normal**: every probe is evaluated; a classified failure starts an
//!   episode.
//! * **Outage** (design 13.2): service-wide inspection outage with the VM
//!   alive. The selected policy is expressed as guest pf tables; recovery
//!   happens when every inspection capability has been verified for 10 s.
//!   An enforcement loss during an outage *suspends* the outage inside the
//!   episode; when the episode ends the outage resumes (tables re-sent,
//!   restored only once inspection is verified), so no outage table change
//!   is ever left behind in normal mode.
//! * **Episode** (design 13.3): VM failure or guest firewall/routing failure.
//!   Fail-closed: boot guard + verified no host forwarding. Fail-open:
//!   `FallbackActivate` + verification. VM failures restart through the
//!   VM-005 limiter (3 per rolling 10 minutes); after the limit the engine
//!   reports `Error` and keeps the policy. Exit: wait for independent guest
//!   health, (`FallbackDeactivate`, lease copy,) links up, verify routing.
//!   A guest that is live again (enforcing) but whose inspection stays
//!   incomplete for `inspection_grace_ms` ends the episode (the restart
//!   counts as successful) and continues as an inspection outage, brought
//!   up with the outage tables in place first.
//!
//! Report-only classes (GUI/control/telemetry, link loss, IDS-mode
//! network IDS outage, cache, runtime storage while the guest is healthy)
//! never trigger a forwarding action, and per-object denials, malware
//! blocks and IPS drops never are failures at all.

use crate::classify::{ClassifiedFailure, classify_all, invokes_policy};
use crate::clock::Stamp;
use crate::events::{
    Action, ActionResult, AlarmRequest, EnrolledSet, Event, NftPurpose, NftTable, Readiness,
    RecoveryEvent, RestartOutcome,
};
use crate::failclosed::ProtectedNetworks;
use crate::health::{
    HealthAssessment, HealthConfig, HealthMonitor, Observation, ServiceStatus, VmRunState,
};
use crate::tables::{TABLE_NAMES, TableChange, TableState, change, diff};
use crate::timing::Reentry;
use crate::timing::{BootTiming, DeadlineReport, FailureEventRecord, evaluate};
use crate::{failclosed, failopen};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use vop_contracts::guest::Leases;
use vop_domain::UtcTimestamp;
use vop_domain::alarm::AlarmSeverity;
use vop_domain::capability::CapabilityId;
use vop_domain::config::{DesiredConfig, IdsMode};
use vop_domain::policy::{
    FailureAction, FailureClass, FailurePolicy, GuestService, ObservedFailure, absent_protections,
};
use vop_domain::security::Component;
use vop_domain::state::{ActiveFailure, StateInputs};

/// Number of finished failure records kept in memory.
pub const HISTORY_LEN: usize = 64;

/// Configuration error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConfigError {
    /// An nft table name is not a `vopnsense_*` name.
    #[error("nft table {0:?} must be named vopnsense_*")]
    TableName(String),
    /// An nft ruleset is empty.
    #[error("nft table {0:?} has an empty ruleset")]
    EmptyRuleset(String),
    /// A timing parameter is zero.
    #[error("timing parameter {0} must be positive")]
    ZeroTiming(&'static str),
}

/// Engine configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryConfig {
    /// Selected failure policy (FAIL-001; default fail-closed).
    pub policy: FailurePolicy,
    /// IDS mode (decides whether a network IDS outage invokes the policy).
    pub ids_mode: IdsMode,
    /// Probe thresholds.
    pub health: HealthConfig,
    /// Inspection must verify this long before an outage ends (10 s).
    pub inspection_recovery_hold_ms: u64,
    /// A restart attempt succeeds only if the guest is healthy within this
    /// window (300 s, design 10.3).
    pub restart_success_window_ms: u64,
    /// Backoff before retrying a failed port action or restart request.
    pub retry_backoff_ms: u64,
    /// Guest *liveness* must verify within this time after controller
    /// start, otherwise boot is treated as a VM failure.
    pub boot_health_timeout_ms: u64,
    /// A live guest (boot, or the held phase of an enforcement-loss
    /// episode) whose inspection services are still not verified this long
    /// after liveness was first verified is brought up under the
    /// inspection-outage policy (design 13.2) instead of waiting: an
    /// inspection outage is never treated as a VM failure (FAIL-002).
    pub inspection_grace_ms: u64,
    /// Protected network prefixes (blocked during a fail-closed network
    /// IPS outage).
    #[serde(default)]
    pub protected: ProtectedNetworks,
    /// `FallbackActivate` attempts before the episode stays closed.
    pub fallback_max_attempts: u32,
    /// Alarm if fallback verification has not passed this long after
    /// detection (design 13.3: ≤ t0+30 s).
    pub fallback_verify_alarm_ms: u64,
    /// Exit routing verification gives up (and re-enters the policy) after
    /// this long from the health verification (120 s objective).
    pub exit_verify_deadline_ms: u64,
    /// Upper bound of the exit backoff after a relapse (hysteresis).
    pub max_exit_backoff_ms: u64,
    /// Boot-guard bridge table.
    pub boot_guard: NftTable,
    /// Table applied when the boot guard is released. The controller
    /// passes the boot guard removal (`vop-network` `boot_guard_off`); no
    /// `vopnsense_bridge` confinement table is loaded in normal operation.
    pub bridge_normal: NftTable,
    /// Route guard table `inet vopnsense_failclosed` (applied after the
    /// boot guard on every fail-closed entry; never released by the
    /// engine).
    #[serde(default = "default_route_guard")]
    pub route_guard: NftTable,
    /// Start in boot mode (controller start) instead of normal mode.
    pub start_in_boot: bool,
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        RecoveryConfig {
            policy: FailurePolicy::FailClosed,
            ids_mode: IdsMode::Ids,
            health: HealthConfig::default(),
            inspection_recovery_hold_ms: 10_000,
            restart_success_window_ms: 300_000,
            retry_backoff_ms: 5_000,
            boot_health_timeout_ms: 300_000,
            inspection_grace_ms: 60_000,
            protected: ProtectedNetworks::default(),
            fallback_max_attempts: 3,
            fallback_verify_alarm_ms: 30_000,
            exit_verify_deadline_ms: 120_000,
            max_exit_backoff_ms: 300_000,
            boot_guard: NftTable {
                table: "vopnsense_bridge".into(),
                ruleset: String::new(),
            },
            bridge_normal: NftTable {
                table: "vopnsense_bridge".into(),
                ruleset: String::new(),
            },
            route_guard: default_route_guard(),
            start_in_boot: true,
        }
    }
}

/// The route guard table name with an empty ruleset (fails validation
/// until the controller supplies the rendered table).
fn default_route_guard() -> NftTable {
    NftTable {
        table: vop_contracts::privileged::NFT_ROUTE_GUARD_TABLE.into(),
        ruleset: String::new(),
    }
}

impl RecoveryConfig {
    /// Configuration for a desired configuration, with the boot-guard,
    /// guard-release and route guard tables rendered by `vop-network`.
    pub fn from_desired(
        cfg: &DesiredConfig,
        boot_guard: NftTable,
        bridge_normal: NftTable,
        route_guard: NftTable,
    ) -> Self {
        RecoveryConfig {
            policy: cfg.failure.policy,
            ids_mode: cfg.ids.mode,
            health: HealthConfig::from_desired(cfg),
            protected: ProtectedNetworks::from_desired(cfg),
            boot_guard,
            bridge_normal,
            route_guard,
            ..RecoveryConfig::default()
        }
    }

    /// Validates table names, rulesets and timings.
    pub fn validate(&self) -> Result<(), ConfigError> {
        for t in [&self.boot_guard, &self.bridge_normal, &self.route_guard] {
            if !t.table.starts_with("vopnsense_") {
                return Err(ConfigError::TableName(t.table.clone()));
            }
            if t.ruleset.trim().is_empty() {
                return Err(ConfigError::EmptyRuleset(t.table.clone()));
            }
        }
        let timings = [
            (
                "inspection_recovery_hold_ms",
                self.inspection_recovery_hold_ms,
            ),
            ("restart_success_window_ms", self.restart_success_window_ms),
            ("retry_backoff_ms", self.retry_backoff_ms),
            ("boot_health_timeout_ms", self.boot_health_timeout_ms),
            ("inspection_grace_ms", self.inspection_grace_ms),
            ("exit_verify_deadline_ms", self.exit_verify_deadline_ms),
            ("heartbeat_interval_ms", self.health.heartbeat_interval_ms),
            ("probe_interval_ms", self.health.probe_interval_ms),
            ("service_freshness_ms", self.health.service_freshness_ms),
        ];
        for (name, v) in timings {
            if v == 0 {
                return Err(ConfigError::ZeroTiming(name));
            }
        }
        if self.fallback_max_attempts == 0 {
            return Err(ConfigError::ZeroTiming("fallback_max_attempts"));
        }
        Ok(())
    }
}

/// One step of an enforcement, fallback or bring-up sequence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Step {
    /// VM links down.
    CutLinks,
    /// Apply the boot-guard bridge table.
    Guard,
    /// Apply the route guard (`inet vopnsense_failclosed`), so the host
    /// does not route whatever the forwarding sysctls say.
    RouteGuard,
    /// Verify that nothing on the host forwards.
    VerifyClosed,
    /// `FallbackActivate`.
    Activate,
    /// Verify the fallback.
    VerifyOpen,
    /// `FallbackDeactivate`.
    Deactivate,
    /// Copy fallback leases into the guest.
    ImportLeases,
    /// VM links up.
    LinksUp,
    /// Apply the normal bridge table (boot guard off).
    ReleaseGuard,
    /// Verify routing through the probe netns.
    VerifyRouting,
}

/// Sequential step executor with retry backoff.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Runner {
    steps: Vec<Step>,
    idx: usize,
    issued: bool,
    retry_at: Option<Stamp>,
    attempts: u32,
}

impl Runner {
    fn new(steps: Vec<Step>) -> Self {
        Runner {
            steps,
            idx: 0,
            issued: false,
            retry_at: None,
            attempts: 0,
        }
    }

    fn current(&self) -> Option<Step> {
        self.steps.get(self.idx).copied()
    }

    fn is_done(&self) -> bool {
        self.idx >= self.steps.len()
    }

    fn in_flight(&self) -> bool {
        self.issued
    }

    fn due(&mut self, now: Stamp) -> Option<Step> {
        let s = self.current()?;
        if self.issued || self.retry_at.is_some_and(|t| now < t) {
            return None;
        }
        self.issued = true;
        Some(s)
    }

    fn matches(&self, step: Step) -> bool {
        self.issued && self.current() == Some(step)
    }

    fn ok(&mut self) {
        self.idx += 1;
        self.issued = false;
        self.retry_at = None;
        self.attempts = 0;
    }

    fn fail(&mut self, now: Stamp, backoff_ms: u64) {
        self.issued = false;
        self.attempts = self.attempts.saturating_add(1);
        self.retry_at = Some(now.plus_ms(backoff_ms));
    }

    fn rewind_to(&mut self, step: Step) {
        if let Some(i) = self.steps.iter().position(|s| *s == step) {
            self.idx = i;
        }
        self.issued = false;
    }
}

/// Restart tracking for VM episodes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum RestartState {
    /// No restart for this episode class.
    NotNeeded,
    /// A restart will be requested at `not_before`.
    Pending {
        /// Earliest request time.
        not_before: Stamp,
    },
    /// Requested; waiting for the limiter/VM result.
    Requested,
    /// Restart issued; waiting for guest health.
    Awaiting {
        /// When the restart was issued.
        since: Stamp,
        /// Attempt number.
        attempt: u32,
    },
    /// The guest became healthy within the window.
    Succeeded,
    /// The limiter refused: operator intervention required.
    LimitReached,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    Entering,
    Held,
    Exiting,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Episode {
    record: FailureEventRecord,
    stage: Stage,
    runner: Runner,
    fallback_active: bool,
    fallback_failures: u32,
    restart: RestartState,
    leases: Option<Leases>,
    exit_not_before: Option<Stamp>,
    exit_backoff_ms: u64,
    verify_alarm: bool,
    /// Inspection outage interrupted by this episode; resumed at exit.
    suspended: Option<Box<Outage>>,
    /// Start of the current continuous guest liveness period (Held).
    live_since: Option<Stamp>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Links {
    Up,
    Cutting,
    Cut,
    Restoring,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Outage {
    record: FailureEventRecord,
    classes: Vec<FailureClass>,
    exiting: bool,
    requested: TableState,
    confirmed: TableState,
    inflight: Vec<String>,
    kill_pending: Vec<IpNet>,
    kill_sent: Vec<IpNet>,
    retry_at: Option<Stamp>,
    links: Links,
    announced: bool,
    /// Tables whose guest content is not known (boot, resume after an
    /// episode, failed update): sent even if `requested` matches.
    unknown: Vec<String>,
    /// Bring-up after the tables are in place (outage entered at boot).
    bringup: Option<Runner>,
    /// Entered at boot: full protection (boot completion) is reached when
    /// the outage ends.
    from_boot: bool,
    /// Host fallback still active (outage continued from a fail-open
    /// episode; deactivated by the bring-up).
    fallback_active: bool,
    /// Leases returned by `FallbackDeactivate`, copied by the bring-up.
    leases: Option<Leases>,
}

impl Outage {
    /// The guest's tables are no longer known (an episode intervened):
    /// every table is re-sent, pending kills are kept.
    fn suspend(&mut self) {
        self.unknown = TABLE_NAMES.iter().map(|n| (*n).to_owned()).collect();
        self.inflight.clear();
        let mut sent = std::mem::take(&mut self.kill_sent);
        sent.append(&mut self.kill_pending);
        self.kill_pending = sent;
        self.retry_at = None;
        self.requested = self.confirmed.clone();
    }

    /// Resumes after the suspending episode restored links and guard.
    fn resume(&mut self, now: Stamp, episode: &str) {
        self.links = Links::Up;
        self.bringup = None;
        self.exiting = false;
        self.record.exit_start = None;
        self.record.health_verified = None;
        self.record.notes.push(format!(
            "resumed at {} after episode {episode}",
            now.utc.to_rfc3339()
        ));
    }

    fn settled(&self, desired: &TableState) -> bool {
        self.inflight.is_empty()
            && self.unknown.is_empty()
            && self.kill_pending.is_empty()
            && self.kill_sent.is_empty()
            && self.confirmed == *desired
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Boot {
    started: Stamp,
    runner: Option<Runner>,
    /// First instant of the current continuous liveness period.
    live_since: Option<Stamp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Mode {
    Boot(Boot),
    Normal,
    Outage(Box<Outage>),
    Episode(Box<Episode>),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Reported {
    record: FailureEventRecord,
    alarm_code: &'static str,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CacheAdmission {
    wanted: bool,
    applied: bool,
    inflight: bool,
    retry_at: Option<Stamp>,
}

/// Coarse recovery phase for display.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecoveryPhase {
    /// Boot bring-up.
    Boot,
    /// No policy active.
    Normal,
    /// In-guest inspection outage policy active.
    InspectionOutage,
    /// VM or guest firewall/routing failure policy active.
    EnforcementLoss,
}

/// Recovery's contribution to the APP-006 state and the GUIs (FAIL-001:
/// selection, state, reason, unavailable capabilities, timestamps).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryStatus {
    /// Operator-selected policy (for new episodes).
    pub selected_policy: FailurePolicy,
    /// Phase.
    pub phase: RecoveryPhase,
    /// Unrecoverable condition (restart limit reached).
    pub unrecoverable: Option<String>,
    /// Policy in effect, with reason.
    pub active_failure: Option<ActiveFailure>,
    /// Recovery activity (restart attempt, restoration).
    pub recovering: Option<String>,
    /// Current episode.
    pub failure_id: Option<String>,
    /// Current episode class.
    pub failure_class: Option<FailureClass>,
    /// Unavailable protections.
    pub absent_protections: Vec<CapabilityId>,
    /// Detection time of the current episode.
    pub detected_at: Option<UtcTimestamp>,
    /// Time the policy was verified in effect.
    pub entered_at: Option<UtcTimestamp>,
    /// Active report-only failures.
    pub reported: Vec<FailureClass>,
    /// Configuration changes blocked (runtime storage failure).
    pub config_changes_blocked: bool,
    /// Cache admission disabled (cache failure).
    pub cache_admission_disabled: bool,
    /// Host fallback active.
    pub fallback_active: bool,
    /// Restart tracking of the current VM episode.
    pub restart: Option<RestartState>,
    /// Recovery is the only writer of `vop_enrolled4/6` (an inspection
    /// outage is active or suspended). The integrator must hold back the
    /// proxy crate's own enrolled-table pushes while this is true and feed
    /// enrollment changes to recovery ([`Event::EnrolledChanged`]) instead.
    pub owns_enrolled_tables: bool,
    /// Inspection outage suspended by the current enforcement-loss episode
    /// (resumed when it ends).
    pub suspended_outage: Option<String>,
}

impl RecoveryStatus {
    /// Writes recovery's inputs into the controller's state derivation
    /// (design 7.1 precedence: Error, then FailOpen/FailClosed, then
    /// Recovering).
    pub fn apply_to(&self, inputs: &mut StateInputs) {
        if let Some(u) = &self.unrecoverable {
            inputs.unrecoverable = Some(u.clone());
        }
        if let Some(f) = &self.active_failure {
            inputs.failure = Some(f.clone());
        }
        if let Some(r) = &self.recovering {
            inputs.recovering = Some(r.clone());
        }
    }
}

/// Parameters of [`RecoveryEngine::outage_with_bringup`].
struct BringUp {
    steps: Vec<Step>,
    suspended: Option<Box<Outage>>,
    fallback_active: bool,
    from_boot: bool,
    note: String,
}

/// The recovery engine.
#[derive(Debug, Clone)]
pub struct RecoveryEngine {
    cfg: RecoveryConfig,
    policy: FailurePolicy,
    ids_mode: IdsMode,
    monitor: HealthMonitor,
    enrolled: EnrolledSet,
    fallback_profile: Option<String>,
    protected: ProtectedNetworks,
    /// The boot-guard bridge table is (believed to be) loaded.
    guard_on: bool,
    mode: Mode,
    reported: Vec<Reported>,
    cache: CacheAdmission,
    storage_failed: bool,
    error: Option<String>,
    seq: u64,
    history: Vec<FailureEventRecord>,
    boot: BootTiming,
    /// Last firewall/routing episode end and its exit backoff (cross-episode
    /// hysteresis).
    last_routing_exit: Option<(Stamp, u64)>,
}

fn alarm(
    code: &str,
    severity: AlarmSeverity,
    component: Component,
    msg: impl Into<String>,
) -> Action {
    Action::Emit(RecoveryEvent::Alarm(AlarmRequest::new(
        code, severity, component, msg,
    )))
}

/// Actions for one step. Empty when the step has nothing to do (no leases
/// to copy) or cannot be performed (no fallback profile).
fn step_actions(
    cfg: &RecoveryConfig,
    profile: Option<&str>,
    leases: Option<&Leases>,
    step: Step,
) -> Vec<Action> {
    match step {
        Step::CutLinks => vec![Action::SetVmLinks { up: false }],
        Step::Guard => vec![Action::NftApply {
            purpose: NftPurpose::BootGuard,
            table: cfg.boot_guard.clone(),
        }],
        Step::RouteGuard => vec![Action::NftApply {
            purpose: NftPurpose::RouteGuard,
            table: cfg.route_guard.clone(),
        }],
        Step::VerifyClosed => vec![Action::VerifyHostForwarding],
        Step::Activate => profile
            .map(|p| {
                vec![Action::FallbackActivate {
                    profile_id: p.to_owned(),
                }]
            })
            .unwrap_or_default(),
        Step::VerifyOpen => vec![Action::FallbackVerify],
        Step::Deactivate => vec![Action::FallbackDeactivate],
        Step::ImportLeases => leases
            .map(|l| vec![Action::ImportLeases(Box::new(l.clone()))])
            .unwrap_or_default(),
        Step::LinksUp => vec![Action::SetVmLinks { up: true }],
        Step::ReleaseGuard => vec![Action::NftApply {
            purpose: NftPurpose::BridgeNormal,
            table: cfg.bridge_normal.clone(),
        }],
        Step::VerifyRouting => vec![Action::VerifyRouting],
    }
}

fn absent_union(classes: &[FailureClass]) -> Vec<CapabilityId> {
    let mut v: Vec<CapabilityId> = classes
        .iter()
        .flat_map(|c| absent_protections(*c))
        .collect();
    v.sort();
    v.dedup();
    v
}

impl RecoveryEngine {
    /// A new engine. With `start_in_boot` the engine starts in boot mode at
    /// `now` (VM started with links down, boot guard on).
    pub fn new(cfg: RecoveryConfig, now: Stamp) -> Self {
        let mut monitor = HealthMonitor::new(cfg.health.clone(), cfg.ids_mode);
        let (mode, boot) = if cfg.start_in_boot {
            monitor.set_arp_enabled(false);
            (
                Mode::Boot(Boot {
                    started: now,
                    runner: None,
                    live_since: None,
                }),
                BootTiming {
                    started: Some(now),
                    ..BootTiming::default()
                },
            )
        } else {
            (Mode::Normal, BootTiming::default())
        };
        RecoveryEngine {
            policy: cfg.policy,
            ids_mode: cfg.ids_mode,
            monitor,
            enrolled: EnrolledSet::default(),
            fallback_profile: None,
            protected: cfg.protected.clone(),
            guard_on: cfg.start_in_boot,
            mode,
            reported: Vec::new(),
            cache: CacheAdmission {
                wanted: true,
                applied: true,
                inflight: false,
                retry_at: None,
            },
            storage_failed: false,
            error: None,
            seq: 0,
            history: Vec::new(),
            boot,
            last_routing_exit: None,
            cfg,
        }
    }

    /// Configuration.
    pub fn config(&self) -> &RecoveryConfig {
        &self.cfg
    }

    /// Current health assessment at `now` (pure).
    pub fn assess(&self, now: Stamp) -> HealthAssessment {
        self.monitor.assess(now)
    }

    /// Finished episodes (most recent last, bounded by [`HISTORY_LEN`]).
    pub fn history(&self) -> &[FailureEventRecord] {
        &self.history
    }

    /// The current episode record, if any.
    pub fn current_record(&self) -> Option<&FailureEventRecord> {
        match &self.mode {
            Mode::Outage(o) => Some(&o.record),
            Mode::Episode(e) => Some(&e.record),
            Mode::Boot(_) | Mode::Normal => None,
        }
    }

    /// Boot timing (AT-28).
    pub fn boot_timing(&self) -> BootTiming {
        self.boot
    }

    /// FAIL-005 deadline report for an episode (current or finished).
    pub fn deadline_report(
        &self,
        failure_id: &str,
        injected: Option<UtcTimestamp>,
    ) -> Option<DeadlineReport> {
        let suspended = match &self.mode {
            Mode::Episode(e) => e.suspended.as_ref().map(|o| &o.record),
            _ => None,
        };
        self.current_record()
            .into_iter()
            .chain(suspended)
            .chain(self.history.iter())
            .chain(self.reported.iter().map(|r| &r.record))
            .find(|r| r.id == failure_id)
            .map(|r| evaluate(r, injected))
    }

    /// Status for APP-006 and the GUIs.
    pub fn status(&self) -> RecoveryStatus {
        let mut s = RecoveryStatus {
            selected_policy: self.policy,
            phase: RecoveryPhase::Normal,
            unrecoverable: self.error.clone(),
            active_failure: None,
            recovering: None,
            failure_id: None,
            failure_class: None,
            absent_protections: Vec::new(),
            detected_at: None,
            entered_at: None,
            reported: self.reported.iter().map(|r| r.record.class).collect(),
            config_changes_blocked: self.storage_failed,
            cache_admission_disabled: !self.cache.wanted,
            fallback_active: false,
            restart: None,
            owns_enrolled_tables: false,
            suspended_outage: None,
        };
        match &self.mode {
            Mode::Boot(_) => s.phase = RecoveryPhase::Boot,
            Mode::Normal => {}
            Mode::Outage(o) => {
                s.phase = RecoveryPhase::InspectionOutage;
                let what = o
                    .classes
                    .iter()
                    .map(|c| format!("{c:?}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                let reason = match o.record.effective {
                    FailurePolicy::FailClosed => {
                        format!("service-wide inspection outage ({what}): enrolled clients blocked")
                    }
                    FailurePolicy::FailOpen => format!(
                        "service-wide inspection outage ({what}): enrolled clients routed without inspection"
                    ),
                };
                s.active_failure = Some(ActiveFailure {
                    policy: o.record.effective,
                    reason,
                });
                if o.exiting {
                    s.recovering = Some("restoring inspection tables".into());
                }
                s.owns_enrolled_tables = true;
                s.fallback_active = o.fallback_active;
                if o.bringup.is_some() {
                    s.recovering =
                        Some("bringing the guest links up under the outage policy".into());
                }
                self.fill_record(&mut s, &o.record);
            }
            Mode::Episode(e) => {
                s.phase = RecoveryPhase::EnforcementLoss;
                let what = match e.record.class {
                    FailureClass::Vm => "VM failure",
                    _ => "guest firewall/routing failure",
                };
                let reason = match (e.record.effective, e.stage) {
                    (FailurePolicy::FailClosed, _)
                        if e.record.policy == FailurePolicy::FailOpen =>
                    {
                        format!("{what}: fail-open fallback unavailable, nothing forwards")
                    }
                    (FailurePolicy::FailClosed, _) => format!("{what}: nothing forwards"),
                    (FailurePolicy::FailOpen, Stage::Entering) => {
                        format!("{what}: activating host fallback")
                    }
                    (FailurePolicy::FailOpen, _) => {
                        format!("{what}: host fallback routing without inspection")
                    }
                };
                s.active_failure = Some(ActiveFailure {
                    policy: e.record.effective,
                    reason,
                });
                s.recovering = match (e.stage, e.restart) {
                    (Stage::Exiting, _) => Some("restoring normal routing and inspection".into()),
                    (_, RestartState::Awaiting { attempt, .. }) => {
                        Some(format!("VM restart attempt {attempt} in progress"))
                    }
                    (_, RestartState::Requested) => Some("VM restart requested".into()),
                    _ => None,
                };
                s.fallback_active = e.fallback_active;
                s.restart = Some(e.restart);
                s.owns_enrolled_tables = e.suspended.is_some();
                s.suspended_outage = e.suspended.as_ref().map(|o| o.record.id.clone());
                self.fill_record(&mut s, &e.record);
            }
        }
        s
    }

    fn fill_record(&self, s: &mut RecoveryStatus, r: &FailureEventRecord) {
        s.failure_id = Some(r.id.clone());
        s.failure_class = Some(r.class);
        s.absent_protections.clone_from(&r.absent_protections);
        s.detected_at = Some(r.detected.utc);
        s.entered_at = r.verified.map(|v| v.utc);
    }

    /// Processes one event at `now` and returns the actions to execute.
    pub fn handle(&mut self, event: Event, now: Stamp) -> Vec<Action> {
        let mut out = Vec::new();
        match event {
            Event::Tick => {}
            Event::Heartbeat { ok } => self.monitor.observe(Observation::Heartbeat { ok }, now),
            Event::ArpProbe { ok } => self.monitor.observe(Observation::ArpProbe { ok }, now),
            Event::Libvirt(ev) => self.monitor.observe(Observation::Libvirt(ev), now),
            Event::GuestHealth(h) => self.monitor.observe(Observation::GuestHealth(h), now),
            Event::Condition { failure, active } => {
                self.monitor
                    .observe(Observation::Condition { failure, active }, now);
            }
            Event::Signal(signal) => out.push(Action::Emit(RecoveryEvent::NotAFailure { signal })),
            Event::EnrolledChanged(e) => self.enrolled = e,
            Event::ProtectedNetworksChanged(p) => self.protected = p,
            Event::FallbackProfileReady { profile_id } => self.fallback_profile = Some(profile_id),
            Event::PolicyChanged(p) => self.policy = p,
            Event::IdsModeChanged(m) => {
                self.ids_mode = m;
                self.monitor.set_ids_mode(m);
            }
            Event::Readiness(r) => {
                let slot = match r {
                    Readiness::UbuntuReady => &mut self.boot.ubuntu_ready,
                    Readiness::WanReady => &mut self.boot.wan_ready,
                };
                if slot.is_none() {
                    *slot = Some(now);
                }
            }
            Event::OperatorRestart => self.on_operator_restart(now, &mut out),
            Event::Result(r) => self.on_result(r, now, &mut out),
        }
        self.evaluate(now, &mut out);
        out
    }

    fn next_id(&mut self, now: Stamp) -> String {
        self.seq += 1;
        format!("fe-{}-{}", now.utc.as_millis(), self.seq)
    }

    fn push_history(&mut self, rec: FailureEventRecord) {
        self.history.push(rec);
        if self.history.len() > HISTORY_LEN {
            let excess = self.history.len() - HISTORY_LEN;
            self.history.drain(..excess);
        }
    }

    fn on_operator_restart(&mut self, now: Stamp, out: &mut Vec<Action>) {
        if let Mode::Episode(e) = &mut self.mode
            && e.record.class == FailureClass::Vm
            && e.restart != RestartState::Requested
        {
            self.error = None;
            e.restart = RestartState::Requested;
            e.record
                .notes
                .push(format!("operator restart at {}", now.utc.to_rfc3339()));
            let reason = "operator-initiated restart".to_owned();
            out.push(Action::Emit(RecoveryEvent::RestartRequested {
                automatic: false,
                reason: reason.clone(),
            }));
            out.push(Action::RestartVm {
                automatic: false,
                reason,
            });
            out.push(Action::Emit(RecoveryEvent::AlarmCleared {
                code: "restart-limit-reached".into(),
            }));
        }
    }

    // ---------------------------------------------------------------- results

    fn on_result(&mut self, r: ActionResult, now: Stamp, out: &mut Vec<Action>) {
        let backoff = self.cfg.retry_backoff_ms;
        match r {
            ActionResult::CacheAdmissionSet { enabled, result } => {
                self.cache.inflight = false;
                match result {
                    Ok(()) => {
                        self.cache.applied = enabled;
                        self.cache.retry_at = None;
                    }
                    Err(e) => {
                        self.cache.retry_at = Some(now.plus_ms(backoff));
                        out.push(alarm(
                            "cache-admission-change-failed",
                            AlarmSeverity::Warning,
                            Component::Proxy,
                            format!("could not set cache admission to {enabled}: {e}"),
                        ));
                    }
                }
            }
            ActionResult::Restart(o) => self.on_restart_result(o, now, out),
            ActionResult::AliasUpdated { name, result } => {
                self.on_alias_result(&name, result.map_err(|e| e.to_string()), now, out)
            }
            ActionResult::StatesKilled(result) => {
                if let Mode::Outage(o) = &mut self.mode {
                    match result {
                        Ok(()) => o.kill_sent.clear(),
                        Err(e) => {
                            let mut sent = std::mem::take(&mut o.kill_sent);
                            sent.append(&mut o.kill_pending);
                            o.kill_pending = sent;
                            o.retry_at = Some(now.plus_ms(backoff));
                            out.push(alarm(
                                "state-kill-failed",
                                AlarmSeverity::Warning,
                                Component::Firewall,
                                format!("pf state kill failed: {e}"),
                            ));
                        }
                    }
                }
            }
            ActionResult::LinksSet { up, result } => {
                let bringup = matches!(&self.mode, Mode::Outage(o) if o.bringup.as_ref().is_some_and(|r| r.matches(Step::LinksUp)) && up);
                let handled = if let Mode::Outage(o) = &mut self.mode
                    && !bringup
                {
                    match (o.links, up, &result) {
                        (Links::Cutting, false, Ok(())) => o.links = Links::Cut,
                        (Links::Cutting, false, Err(_)) => {
                            o.links = Links::Up;
                            o.retry_at = Some(now.plus_ms(backoff));
                        }
                        (Links::Restoring, true, Ok(())) => {
                            o.links = Links::Up;
                            self.monitor.set_arp_enabled(true);
                        }
                        (Links::Restoring, true, Err(_)) => {
                            o.links = Links::Cut;
                            o.retry_at = Some(now.plus_ms(backoff));
                        }
                        _ => {}
                    }
                    true
                } else {
                    false
                };
                if !handled {
                    let step = if up { Step::LinksUp } else { Step::CutLinks };
                    self.step_result(
                        step,
                        result.is_ok(),
                        result.err().map(|e| e.to_string()),
                        now,
                        out,
                    );
                }
            }
            ActionResult::FallbackActivated(r) => {
                self.step_result(
                    Step::Activate,
                    r.is_ok(),
                    r.err().map(|e| e.to_string()),
                    now,
                    out,
                );
            }
            ActionResult::FallbackVerified(r) => {
                let (ok, detail) = match r {
                    Ok(c) if c.passed() => (true, None),
                    Ok(c) => (
                        false,
                        Some(format!(
                            "fallback checks failed: {}",
                            crate::ports::report_failures(&c)
                        )),
                    ),
                    Err(e) => (false, Some(e.to_string())),
                };
                self.step_result(Step::VerifyOpen, ok, detail, now, out);
            }
            ActionResult::FallbackDeactivated(r) => {
                match (&r, &mut self.mode) {
                    (Ok(Some(l)), Mode::Episode(e)) => e.leases = Some(l.clone()),
                    (Ok(Some(l)), Mode::Outage(o)) => o.leases = Some(l.clone()),
                    _ => {}
                }
                self.step_result(
                    Step::Deactivate,
                    r.is_ok(),
                    r.err().map(|e| e.to_string()),
                    now,
                    out,
                );
            }
            ActionResult::NftApplied { purpose, result } => {
                if result.is_ok() {
                    match purpose {
                        NftPurpose::BootGuard => self.guard_on = true,
                        NftPurpose::BridgeNormal => self.guard_on = false,
                        // the route guard is not the bridge boot guard
                        NftPurpose::RouteGuard => {}
                    }
                }
                let step = match purpose {
                    NftPurpose::BootGuard => Step::Guard,
                    NftPurpose::RouteGuard => Step::RouteGuard,
                    NftPurpose::BridgeNormal => Step::ReleaseGuard,
                };
                self.step_result(
                    step,
                    result.is_ok(),
                    result.err().map(|e| e.to_string()),
                    now,
                    out,
                );
            }
            ActionResult::HostForwarding(r) => {
                let (ok, detail) = match r {
                    Ok(s) if s.forwarding_disabled() => (true, None),
                    Ok(s) => (false, Some(format!("host forwarding not disabled: {s:?}"))),
                    Err(e) => (false, Some(e.to_string())),
                };
                self.step_result(Step::VerifyClosed, ok, detail, now, out);
            }
            ActionResult::LeasesImported(r) => {
                if let Err(e) = &r {
                    out.push(alarm(
                        "lease-import-failed",
                        AlarmSeverity::Warning,
                        Component::GuestAgent,
                        format!("fallback leases could not be copied to the guest: {e}"),
                    ));
                }
                // Lease copy is best effort: clients renew anyway.
                self.step_result(Step::ImportLeases, true, None, now, out);
            }
            ActionResult::RoutingVerified(r) => {
                let (ok, detail) = match r {
                    Ok(true) => (true, None),
                    Ok(false) => (false, Some("routing probe failed".to_owned())),
                    Err(e) => (false, Some(e.to_string())),
                };
                self.step_result(Step::VerifyRouting, ok, detail, now, out);
            }
        }
    }

    fn step_result(
        &mut self,
        step: Step,
        ok: bool,
        detail: Option<String>,
        now: Stamp,
        out: &mut Vec<Action>,
    ) {
        let backoff = self.cfg.retry_backoff_ms;
        let vm_running = self.monitor.libvirt().state() == VmRunState::Running;
        match &mut self.mode {
            Mode::Boot(b) => {
                if let Some(r) = b.runner.as_mut().filter(|r| r.matches(step)) {
                    if ok {
                        r.ok();
                    } else {
                        r.fail(now, backoff);
                    }
                }
            }
            Mode::Episode(e) => {
                if !e.runner.matches(step) {
                    return;
                }
                if ok {
                    e.runner.ok();
                    match step {
                        Step::Activate => {
                            e.fallback_active = true;
                            e.record.activation_end = Some(now);
                        }
                        // the closed state is in place once the route
                        // guard (the last guard step) is loaded
                        Step::RouteGuard => e.record.activation_end = Some(now),
                        Step::VerifyOpen | Step::VerifyClosed => {
                            if let Some(re) = e
                                .record
                                .reentries
                                .last_mut()
                                .filter(|r| r.verified.is_none())
                            {
                                re.verified = Some(now);
                            } else if e.record.verified.is_none() {
                                e.record.verified = Some(now);
                            }
                        }
                        Step::Deactivate => e.fallback_active = false,
                        Step::LinksUp => self.monitor.set_arp_enabled(true),
                        _ => {}
                    }
                    return;
                }
                let detail = detail.unwrap_or_default();
                match step {
                    Step::Activate => {
                        e.fallback_failures += 1;
                        if e.fallback_failures >= self.cfg.fallback_max_attempts {
                            e.record.effective = FailurePolicy::FailClosed;
                            e.record
                                .notes
                                .push(format!("fallback activation failed: {detail}"));
                            e.runner = Runner::new(vec![
                                Step::Guard,
                                Step::RouteGuard,
                                Step::VerifyClosed,
                            ]);
                            out.push(alarm(
                                "fallback-activation-failed",
                                AlarmSeverity::Critical,
                                Component::Fallback,
                                format!("fail-open fallback could not be activated ({detail}); nothing forwards"),
                            ));
                        } else {
                            e.runner.fail(now, backoff);
                        }
                    }
                    Step::VerifyClosed => {
                        out.push(alarm(
                            "host-forwarding-not-disabled",
                            AlarmSeverity::Critical,
                            Component::Host,
                            format!("fail-closed verification failed: {detail}; re-applying the boot guard"),
                        ));
                        e.runner.fail(now, backoff);
                        e.runner.rewind_to(Step::Guard);
                    }
                    Step::CutLinks if e.record.class == FailureClass::Vm && !vm_running => {
                        // Best effort: a domain that is not running has no
                        // live links; the restart replaces it with links
                        // down anyway.
                        e.record.notes.push(format!(
                            "link cut not confirmed ({detail}); domain not running"
                        ));
                        e.runner.ok();
                    }
                    Step::VerifyOpen => {
                        e.runner.fail(now, backoff);
                        if !e.verify_alarm
                            && now.since(e.record.detected) >= self.cfg.fallback_verify_alarm_ms
                        {
                            e.verify_alarm = true;
                            out.push(alarm(
                                "fallback-unverified",
                                AlarmSeverity::Critical,
                                Component::Fallback,
                                format!(
                                    "fail-open fallback not verified after {} s: {detail}",
                                    self.cfg.fallback_verify_alarm_ms / 1000
                                ),
                            ));
                        }
                    }
                    _ => e.runner.fail(now, backoff),
                }
            }
            Mode::Outage(o) => {
                if let Some(r) = o.bringup.as_mut().filter(|r| r.matches(step)) {
                    if ok {
                        r.ok();
                        match step {
                            Step::LinksUp => {
                                o.links = Links::Up;
                                self.monitor.set_arp_enabled(true);
                            }
                            Step::Deactivate => o.fallback_active = false,
                            _ => {}
                        }
                    } else {
                        r.fail(now, backoff);
                    }
                }
            }
            Mode::Normal => {}
        }
    }

    fn on_restart_result(&mut self, o: RestartOutcome, now: Stamp, out: &mut Vec<Action>) {
        let backoff = self.cfg.retry_backoff_ms;
        let Mode::Episode(e) = &mut self.mode else {
            return;
        };
        if e.restart != RestartState::Requested {
            return;
        }
        match o {
            RestartOutcome::Started { attempt } => {
                e.restart = RestartState::Awaiting {
                    since: now,
                    attempt,
                };
                e.record.notes.push(format!(
                    "restart attempt {attempt} at {}",
                    now.utc.to_rfc3339()
                ));
                self.monitor.forget_guest();
            }
            RestartOutcome::LimitReached => {
                e.restart = RestartState::LimitReached;
                let reason = "VM restart limit reached (3 attempts in 10 minutes); operator intervention required".to_owned();
                self.error = Some(reason.clone());
                e.record.notes.push(reason.clone());
                out.push(Action::Emit(RecoveryEvent::RestartLimitReached {
                    reason: reason.clone(),
                }));
                out.push(alarm(
                    "restart-limit-reached",
                    AlarmSeverity::Critical,
                    Component::Hypervisor,
                    reason,
                ));
                out.push(Action::RecordFailureEvent(Box::new(e.record.clone())));
            }
            RestartOutcome::Failed { detail } => {
                e.restart = RestartState::Pending {
                    not_before: now.plus_ms(backoff),
                };
                out.push(alarm(
                    "restart-attempt-failed",
                    AlarmSeverity::Warning,
                    Component::Hypervisor,
                    format!("VM restart failed: {detail}"),
                ));
            }
        }
    }

    fn on_alias_result(
        &mut self,
        name: &str,
        result: Result<(), String>,
        now: Stamp,
        out: &mut Vec<Action>,
    ) {
        let backoff = self.cfg.retry_backoff_ms;
        let Mode::Outage(o) = &mut self.mode else {
            return;
        };
        let Some(pos) = o.inflight.iter().position(|n| n == name) else {
            return;
        };
        o.inflight.remove(pos);
        match result {
            Ok(()) => {
                let entries = o.requested.get(name).to_vec();
                o.confirmed.set(name, entries);
            }
            Err(e) => {
                let entries = o.confirmed.get(name).to_vec();
                o.requested.set(name, entries);
                // The guest may or may not have applied it: re-send.
                if !o.unknown.iter().any(|n| n == name) {
                    o.unknown.push(name.to_owned());
                }
                o.retry_at = Some(now.plus_ms(backoff));
                let closed_block = o.record.effective == FailurePolicy::FailClosed && !o.exiting;
                if closed_block && o.links == Links::Up {
                    // The guest cannot apply the block: cut the VM links so
                    // that nothing forwards without enforcement (FAIL-003).
                    o.links = Links::Cutting;
                    if let Some(r) = o.bringup.as_mut() {
                        r.rewind_to(Step::LinksUp);
                    }
                    self.monitor.set_arp_enabled(false);
                    o.record
                        .notes
                        .push(format!("{name} update failed ({e}); VM links cut"));
                    out.push(Action::SetVmLinks { up: false });
                }
                out.push(alarm(
                    "guest-table-update-failed",
                    if closed_block {
                        AlarmSeverity::Critical
                    } else {
                        AlarmSeverity::Warning
                    },
                    Component::GuestAgent,
                    format!("guest table {name} could not be updated: {e}"),
                ));
            }
        }
    }

    // ------------------------------------------------------------- evaluation

    fn evaluate(&mut self, now: Stamp, out: &mut Vec<Action>) {
        let a = self.monitor.assess(now);
        let classified = classify_all(&a.observed, self.ids_mode);
        self.update_reported(&a, &classified, now, out);
        self.drive_cache(now, out);
        // A transition may need a second pass to issue its first steps.
        for _ in 0..4 {
            let before = self.mode_kind();
            match before {
                RecoveryPhase::Boot => self.eval_boot(&a, &classified, now, out),
                RecoveryPhase::Normal => self.eval_normal(&classified, now, out),
                RecoveryPhase::InspectionOutage => self.eval_outage(&a, &classified, now, out),
                RecoveryPhase::EnforcementLoss => self.eval_episode(&a, now, out),
            }
            if self.mode_kind() == before {
                break;
            }
        }
    }

    fn mode_kind(&self) -> RecoveryPhase {
        match &self.mode {
            Mode::Boot(_) => RecoveryPhase::Boot,
            Mode::Normal => RecoveryPhase::Normal,
            Mode::Outage(_) => RecoveryPhase::InspectionOutage,
            Mode::Episode(_) => RecoveryPhase::EnforcementLoss,
        }
    }

    fn report_meta(c: &ClassifiedFailure) -> Option<&'static str> {
        match c.action {
            FailureAction::ReportOnly => Some("control-plane-fault"),
            FailureAction::DisableCacheAdmission => Some("cache-failed"),
            FailureAction::DegradedAlertOnly => Some("ids-degraded"),
            FailureAction::ReportNoFallback => Some("link-loss"),
            FailureAction::RuntimeStorageProcedure => Some("runtime-storage-failed"),
            FailureAction::ApplyPolicy | FailureAction::ApplyPolicyAndRestart => None,
        }
    }

    fn update_reported(
        &mut self,
        a: &HealthAssessment,
        classified: &[ClassifiedFailure],
        now: Stamp,
        out: &mut Vec<Action>,
    ) {
        // While booting or during a VM episode the guest-side observations
        // are consequences of the guest not running; only host-side
        // conditions are reported then.
        let guest_down = matches!(self.mode, Mode::Boot(_) | Mode::Episode(_));
        let current: Vec<&ClassifiedFailure> = classified
            .iter()
            .filter(|c| Self::report_meta(c).is_some())
            .filter(|c| !(guest_down && !a.conditions.contains(&c.observed)))
            .collect();

        // Cleared.
        let mut i = 0;
        while i < self.reported.len() {
            if current
                .iter()
                .any(|c| c.observed == self.reported[i].record.observed)
            {
                i += 1;
                continue;
            }
            let mut r = self.reported.remove(i);
            r.record.exit_start = Some(now);
            r.record.exit_end = Some(now);
            out.push(Action::Emit(RecoveryEvent::Cleared {
                failure_id: r.record.id.clone(),
                class: r.record.class,
                observed: r.record.observed.clone(),
            }));
            out.push(Action::Emit(RecoveryEvent::AlarmCleared {
                code: r.alarm_code.to_owned(),
            }));
            out.push(Action::RecordFailureEvent(Box::new(r.record.clone())));
            match r.record.class {
                FailureClass::Cache => self.cache.wanted = true,
                FailureClass::RuntimeStorage => {
                    self.storage_failed = false;
                    out.push(Action::BlockConfigChanges {
                        blocked: false,
                        reason: "runtime storage available again".into(),
                    });
                }
                _ => {}
            }
            self.push_history(r.record);
        }

        // New.
        for c in current {
            if self
                .reported
                .iter()
                .any(|r| r.record.observed == c.observed)
            {
                continue;
            }
            let Some(code) = Self::report_meta(c) else {
                continue;
            };
            let id = self.next_id(now);
            let mut record = FailureEventRecord::new(
                id,
                c.class,
                c.observed.clone(),
                c.action,
                self.policy,
                now,
            );
            record.absent_protections = match c.action {
                FailureAction::DisableCacheAdmission => vec![CapabilityId::Cache],
                FailureAction::DegradedAlertOnly => vec![CapabilityId::IdsNetwork],
                _ => Vec::new(),
            };
            out.push(Action::Emit(RecoveryEvent::Reported {
                failure_id: record.id.clone(),
                class: c.class,
                observed: c.observed.clone(),
                action: c.action,
            }));
            let (severity, component, msg) = match c.action {
                FailureAction::DisableCacheAdmission => (
                    AlarmSeverity::Warning,
                    Component::Proxy,
                    "cache store failed: cache admission disabled, proxied traffic stays fully inspected".to_owned(),
                ),
                FailureAction::DegradedAlertOnly => (
                    AlarmSeverity::Warning,
                    Component::NetworkSuricata,
                    "network IDS (detection-only mode) is down: alerts unavailable, forwarding continues".to_owned(),
                ),
                FailureAction::ReportNoFallback => (
                    AlarmSeverity::Warning,
                    Component::Host,
                    format!("physical link loss ({:?}): reported, no fallback", c.observed),
                ),
                FailureAction::RuntimeStorageProcedure => (
                    AlarmSeverity::Critical,
                    Component::Host,
                    "runtime storage missing or unwritable: configuration changes blocked".to_owned(),
                ),
                _ => (
                    AlarmSeverity::Warning,
                    Component::Controller,
                    format!("{:?} fault: reported only, forwarding continues", c.observed),
                ),
            };
            out.push(alarm(code, severity, component, msg));
            match c.class {
                FailureClass::Cache => self.cache.wanted = false,
                FailureClass::RuntimeStorage => {
                    self.storage_failed = true;
                    out.push(Action::BlockConfigChanges {
                        blocked: true,
                        reason: "runtime storage missing or unwritable".into(),
                    });
                }
                _ => {}
            }
            out.push(Action::RecordFailureEvent(Box::new(record.clone())));
            self.reported.push(Reported {
                record,
                alarm_code: code,
            });
        }
    }

    fn drive_cache(&mut self, now: Stamp, out: &mut Vec<Action>) {
        let c = &mut self.cache;
        if c.wanted != c.applied && !c.inflight && c.retry_at.is_none_or(|t| now >= t) {
            c.inflight = true;
            out.push(Action::SetCacheAdmission { enabled: c.wanted });
        }
    }

    fn policy_failures(
        classified: &[ClassifiedFailure],
    ) -> (Option<&ClassifiedFailure>, Vec<&ClassifiedFailure>) {
        let enforcement = classified.iter().find(|c| {
            invokes_policy(c.action)
                && matches!(c.class, FailureClass::Vm | FailureClass::FirewallRouting)
        });
        let inspection = classified
            .iter()
            .filter(|c| {
                invokes_policy(c.action)
                    && matches!(
                        c.class,
                        FailureClass::ProxyInspection | FailureClass::IdsIps
                    )
            })
            .collect();
        (enforcement, inspection)
    }

    fn eval_normal(&mut self, classified: &[ClassifiedFailure], now: Stamp, out: &mut Vec<Action>) {
        let (enforcement, inspection) = Self::policy_failures(classified);
        if let Some(c) = enforcement {
            let c = c.clone();
            self.start_episode(&c, now, out, None);
        } else if !inspection.is_empty() {
            let owned: Vec<ClassifiedFailure> = inspection.into_iter().cloned().collect();
            self.start_outage(&owned, now, out);
        }
    }

    // ------------------------------------------------------------------ boot

    fn eval_boot(
        &mut self,
        a: &HealthAssessment,
        classified: &[ClassifiedFailure],
        now: Stamp,
        out: &mut Vec<Action>,
    ) {
        let timeout = self.cfg.boot_health_timeout_ms;
        let grace = self.cfg.inspection_grace_ms;
        let (enforcement, _) = Self::policy_failures(classified);
        let vm_failure = enforcement.filter(|c| c.class == FailureClass::Vm).cloned();
        let gaps = self.inspection_gaps(a);
        let Mode::Boot(b) = &mut self.mode else {
            return;
        };
        let in_flight = b.runner.as_ref().is_some_and(Runner::in_flight);
        if let Some(c) = vm_failure.filter(|_| !in_flight) {
            self.start_episode(
                &c,
                now,
                out,
                Some("boot: VM failed before full protection".into()),
            );
            return;
        }
        if b.runner.is_none() {
            if a.guest_live {
                b.live_since.get_or_insert(now);
            } else {
                b.live_since = None;
            }
            if a.guest_healthy {
                self.boot.guest_healthy = Some(now);
                b.runner = Some(Runner::new(failclosed::exit_steps()));
            } else if let Some(since) = b.live_since {
                // Live but inspection incomplete: an inspection outage
                // (FAIL-002), never a VM failure.
                if now.since(since) >= grace && !gaps.is_empty() {
                    let note = format!(
                        "boot: guest live but inspection not verified within {} s",
                        grace / 1000
                    );
                    self.outage_with_bringup(
                        &gaps,
                        BringUp {
                            steps: failclosed::exit_steps(),
                            suspended: None,
                            fallback_active: false,
                            from_boot: true,
                            note,
                        },
                        now,
                        out,
                    );
                }
                return;
            } else if now.since(b.started) >= timeout {
                let c = ClassifiedFailure {
                    observed: ObservedFailure::Vm,
                    class: FailureClass::Vm,
                    action: FailureAction::ApplyPolicyAndRestart,
                };
                self.start_episode(
                    &c,
                    now,
                    out,
                    Some(format!("boot: guest not live within {} s", timeout / 1000)),
                );
                return;
            }
        }
        let Some(r) = b.runner.as_mut() else { return };
        if r.is_done() {
            self.boot.operational = Some(now);
            self.monitor.set_arp_enabled(true);
            out.push(Action::Emit(RecoveryEvent::BootCompleted {
                timing: self.boot,
            }));
            self.mode = Mode::Normal;
            return;
        }
        // Links up and boot guard release only while the guest is verified.
        let needs_health = matches!(r.current(), Some(Step::LinksUp | Step::ReleaseGuard));
        if needs_health && !a.guest_healthy {
            return;
        }
        if let Some(step) = r.due(now) {
            out.extend(step_actions(
                &self.cfg,
                self.fallback_profile.as_deref(),
                None,
                step,
            ));
        }
    }

    /// Inspection classes not verified at this instant (one entry per
    /// class), used when a live guest has to be brought up without full
    /// inspection.
    fn inspection_gaps(&self, a: &HealthAssessment) -> Vec<ClassifiedFailure> {
        let mut v: Vec<ClassifiedFailure> = Vec::new();
        for (svc, st) in &a.services {
            if matches!(st, ServiceStatus::Up { .. }) {
                continue;
            }
            let class = if crate::health::INSPECTION_SERVICES.contains(svc) {
                FailureClass::ProxyInspection
            } else if *svc == GuestService::NetworkSuricata && self.ids_mode == IdsMode::Ips {
                FailureClass::IdsIps
            } else {
                continue;
            };
            if !v.iter().any(|c| c.class == class) {
                v.push(ClassifiedFailure {
                    observed: ObservedFailure::ServiceDown { service: *svc },
                    class,
                    action: FailureAction::ApplyPolicy,
                });
            }
        }
        v.sort_by_key(|c| c.class != FailureClass::ProxyInspection);
        v
    }

    /// Enters (or resumes) an inspection outage whose guest links are still
    /// down: the outage tables are applied first, then `steps` bring the
    /// guest up (only while it is live).
    fn outage_with_bringup(
        &mut self,
        gaps: &[ClassifiedFailure],
        b: BringUp,
        now: Stamp,
        out: &mut Vec<Action>,
    ) {
        match b.suspended {
            Some(mut o) => {
                for c in gaps {
                    if !o.classes.contains(&c.class) {
                        o.classes.push(c.class);
                        out.push(Action::Emit(RecoveryEvent::FailureDetected {
                            failure_id: o.record.id.clone(),
                            class: c.class,
                            observed: c.observed.clone(),
                            action: c.action,
                            policy: o.record.policy,
                        }));
                    }
                }
                o.record.absent_protections = absent_union(&o.classes);
                o.exiting = false;
                o.record.exit_start = None;
                o.record.health_verified = None;
                self.mode = Mode::Outage(o);
            }
            None => self.start_outage(gaps, now, out),
        }
        if let Mode::Outage(o) = &mut self.mode {
            o.links = Links::Cut;
            o.bringup = Some(Runner::new(b.steps));
            o.from_boot |= b.from_boot;
            o.fallback_active = b.fallback_active;
            o.unknown = TABLE_NAMES.iter().map(|n| (*n).to_owned()).collect();
            o.record.notes.push(b.note);
            out.push(Action::RecordFailureEvent(Box::new(o.record.clone())));
        }
    }

    // --------------------------------------------------------------- outages

    fn start_outage(&mut self, classes: &[ClassifiedFailure], now: Stamp, out: &mut Vec<Action>) {
        let Some(first) = classes.first() else { return };
        let id = self.next_id(now);
        let mut record = FailureEventRecord::new(
            id,
            first.class,
            first.observed.clone(),
            first.action,
            self.policy,
            now,
        );
        let class_list: Vec<FailureClass> = {
            let mut v: Vec<FailureClass> = classes.iter().map(|c| c.class).collect();
            v.dedup();
            v
        };
        record.absent_protections = absent_union(&class_list);
        record.activation_start = Some(now);
        for c in classes {
            out.push(Action::Emit(RecoveryEvent::FailureDetected {
                failure_id: record.id.clone(),
                class: c.class,
                observed: c.observed.clone(),
                action: c.action,
                policy: self.policy,
            }));
        }
        out.push(Action::RecordFailureEvent(Box::new(record.clone())));
        let normal = TableState::normal(&self.enrolled);
        self.mode = Mode::Outage(Box::new(Outage {
            record,
            classes: class_list,
            exiting: false,
            requested: normal.clone(),
            confirmed: normal,
            inflight: Vec::new(),
            kill_pending: Vec::new(),
            kill_sent: Vec::new(),
            retry_at: None,
            links: Links::Up,
            announced: false,
            unknown: Vec::new(),
            bringup: None,
            from_boot: false,
            fallback_active: false,
            leases: None,
        }));
    }

    fn eval_outage(
        &mut self,
        a: &HealthAssessment,
        classified: &[ClassifiedFailure],
        now: Stamp,
        out: &mut Vec<Action>,
    ) {
        let (enforcement, inspection) = Self::policy_failures(classified);
        if let Some(c) = enforcement {
            let c = c.clone();
            let prev = std::mem::replace(&mut self.mode, Mode::Normal);
            let suspended = match prev {
                Mode::Outage(mut o) => {
                    o.record.notes.push(format!(
                        "suspended by {:?} at {}",
                        c.class,
                        now.utc.to_rfc3339()
                    ));
                    o.suspend();
                    out.push(Action::RecordFailureEvent(Box::new(o.record.clone())));
                    Some(o)
                }
                other => {
                    self.mode = other;
                    None
                }
            };
            self.start_episode(&c, now, out, None);
            if let Mode::Episode(e) = &mut self.mode
                && let Some(mut o) = suspended
            {
                // A fallback still active from an earlier episode (bring-up
                // not finished) belongs to the new episode.
                if std::mem::take(&mut o.fallback_active) {
                    e.fallback_active = true;
                    if e.record.effective == FailurePolicy::FailOpen {
                        e.runner.steps.retain(|s| *s != Step::Activate);
                    } else {
                        // Fail-closed now: nothing may forward on the host.
                        e.runner.steps.insert(0, Step::Deactivate);
                    }
                }
                e.suspended = Some(o);
            }
            return;
        }
        let hold = self.cfg.inspection_recovery_hold_ms;
        let enrolled = self.enrolled.clone();
        let protected = self.protected.clone();
        let Mode::Outage(o) = &mut self.mode else {
            return;
        };

        // Sticky classes: an outage only ends through verification.
        for c in &inspection {
            if !o.classes.contains(&c.class) {
                o.classes.push(c.class);
                o.record.absent_protections = absent_union(&o.classes);
                out.push(Action::Emit(RecoveryEvent::FailureDetected {
                    failure_id: o.record.id.clone(),
                    class: c.class,
                    observed: c.observed.clone(),
                    action: c.action,
                    policy: o.record.policy,
                }));
            }
        }
        let inspection_set: Vec<GuestService> = {
            let mut v = crate::health::INSPECTION_SERVICES.to_vec();
            if self.ids_mode == IdsMode::Ips {
                v.push(GuestService::NetworkSuricata);
            }
            v
        };
        let failing_now = !inspection.is_empty() || a.any_down(&inspection_set);
        if o.exiting && failing_now {
            o.exiting = false;
            o.record.exit_start = None;
            o.record.health_verified = None;
            o.record
                .notes
                .push(format!("relapse during exit at {}", now.utc.to_rfc3339()));
        } else if !o.exiting
            && !failing_now
            && a.inspection_verified_for(hold)
            && (o.links == Links::Up || a.guest_healthy)
        {
            o.exiting = true;
            o.record.health_verified = Some(now);
            o.record.exit_start = Some(now);
            out.push(Action::RecordFailureEvent(Box::new(o.record.clone())));
        }

        let desired = if o.exiting {
            TableState::normal(&enrolled)
        } else {
            match o.record.policy {
                FailurePolicy::FailClosed => failclosed::tables(&o.classes, &enrolled, &protected),
                FailurePolicy::FailOpen => failopen::tables(&o.classes, &enrolled),
            }
        };
        // Restoring the tables relaxes the policy: only while inspection
        // is verified at this very moment.
        let restore_ok = !o.exiting || a.inspection_verified_since.is_some();
        let retry_ok = o.retry_at.is_none_or(|t| now >= t) && restore_ok;
        if retry_ok {
            o.retry_at = None;
            let mut changes: Vec<TableChange> = diff(&o.requested, &desired);
            for name in &o.unknown {
                if !changes.iter().any(|c| c.update.name == *name) {
                    changes.push(change(name, &o.confirmed, &desired));
                }
            }
            changes.sort_by_key(|c| TABLE_NAMES.iter().position(|n| *n == c.update.name));
            for change in changes {
                let name = change.update.name.clone();
                if o.inflight.contains(&name) {
                    continue;
                }
                o.requested.set(&name, change.update.entries.clone());
                o.unknown.retain(|n| *n != name);
                o.inflight.push(name);
                for k in change.kill {
                    if !o.kill_pending.contains(&k) {
                        o.kill_pending.push(k);
                    }
                }
                out.push(Action::UpdateAlias(change.update));
            }
            if !o.kill_pending.is_empty() && o.kill_sent.is_empty() {
                o.kill_sent = std::mem::take(&mut o.kill_pending);
                out.push(Action::KillStates {
                    sources: o.kill_sent.clone(),
                });
            }
            if o.bringup.is_none()
                && o.links == Links::Cut
                && o.exiting
                && o.inflight.is_empty()
                && o.unknown.is_empty()
                && o.confirmed == desired
                && a.guest_healthy
            {
                o.links = Links::Restoring;
                out.push(Action::SetVmLinks { up: true });
            }
        }
        let tables_settled = o.settled(&desired);
        // Bring-up of an outage entered at boot: only once the policy's
        // tables are confirmed, and only while the guest is live (healthy
        // if the outage is already ending).
        if let Some(r) = o.bringup.as_mut() {
            if r.is_done() {
                o.bringup = None;
            } else {
                let health_ok = if o.exiting {
                    a.guest_healthy
                } else {
                    a.guest_live
                };
                if tables_settled && health_ok {
                    for _ in 0..r.steps.len() {
                        let Some(step) = r.due(now) else { break };
                        let actions = step_actions(&self.cfg, None, o.leases.as_ref(), step);
                        if actions.is_empty() {
                            // No leases to copy.
                            r.ok();
                            continue;
                        }
                        out.extend(actions);
                        break;
                    }
                }
            }
        }
        if o.links == Links::Cutting || o.links == Links::Restoring {
            return;
        }
        if !o.exiting && tables_settled && !o.announced {
            o.announced = true;
            o.record.activation_end = Some(now);
            o.record.verified = Some(now);
            out.push(Action::Emit(RecoveryEvent::PolicyEntered {
                failure_id: o.record.id.clone(),
                class: o.record.class,
                policy: o.record.policy,
                effective: o.record.effective,
                absent: o.record.absent_protections.clone(),
                reason: "service-wide inspection outage".into(),
            }));
            out.push(Action::RecordFailureEvent(Box::new(o.record.clone())));
        } else if o.exiting && tables_settled && o.links == Links::Up && o.bringup.is_none() {
            o.record.exit_end = Some(now);
            let rec = o.record.clone();
            if o.from_boot && self.boot.operational.is_none() {
                self.boot.guest_healthy.get_or_insert(now);
                self.boot.operational = Some(now);
                out.push(Action::Emit(RecoveryEvent::BootCompleted {
                    timing: self.boot,
                }));
            }
            out.push(Action::Emit(RecoveryEvent::PolicyExited {
                failure_id: rec.id.clone(),
                class: rec.class,
                effective: rec.effective,
                absent: rec.absent_protections.clone(),
                duration_ms: now.since(rec.detected),
            }));
            out.push(Action::RecordFailureEvent(Box::new(rec.clone())));
            self.push_history(rec);
            self.mode = Mode::Normal;
        }
    }

    // -------------------------------------------------------------- episodes

    fn start_episode(
        &mut self,
        c: &ClassifiedFailure,
        now: Stamp,
        out: &mut Vec<Action>,
        note: Option<String>,
    ) {
        let id = self.next_id(now);
        let policy = self.policy;
        let mut record =
            FailureEventRecord::new(id, c.class, c.observed.clone(), c.action, policy, now);
        record.absent_protections = absent_protections(c.class);
        record.activation_start = Some(now);
        if let Some(n) = note {
            record.notes.push(n);
        }
        let steps = match policy {
            FailurePolicy::FailClosed => failclosed::entry_steps(c.class),
            FailurePolicy::FailOpen if self.fallback_profile.is_some() => {
                failopen::entry_steps(c.class)
            }
            FailurePolicy::FailOpen => {
                record.effective = FailurePolicy::FailClosed;
                record.notes.push("no fallback profile available".into());
                out.push(alarm(
                    "fallback-profile-missing",
                    AlarmSeverity::Critical,
                    Component::Fallback,
                    "fail-open selected but no verified fallback profile exists; nothing forwards",
                ));
                failclosed::entry_steps(c.class)
            }
        };
        let restart = if c.class == FailureClass::Vm {
            RestartState::Pending { not_before: now }
        } else {
            RestartState::NotNeeded
        };
        // A guest firewall/routing failure cannot be verified with the links
        // down, so its exit waits for a stable guest; a recurrence shortly
        // after the previous exit doubles the wait (flapping hysteresis).
        let hold = self.cfg.inspection_recovery_hold_ms;
        let (exit_backoff_ms, exit_not_before) = match (c.class, self.last_routing_exit) {
            (FailureClass::FirewallRouting, Some((t, prev)))
                if now.since(t) < self.cfg.max_exit_backoff_ms =>
            {
                let b = prev
                    .saturating_mul(2)
                    .clamp(hold, self.cfg.max_exit_backoff_ms);
                (b, Some(now.plus_ms(b)))
            }
            (FailureClass::FirewallRouting, _) => (hold, Some(now.plus_ms(hold))),
            _ => (0, None),
        };
        out.push(Action::Emit(RecoveryEvent::FailureDetected {
            failure_id: record.id.clone(),
            class: c.class,
            observed: c.observed.clone(),
            action: c.action,
            policy,
        }));
        out.push(Action::RecordFailureEvent(Box::new(record.clone())));
        self.monitor.set_arp_enabled(false);
        self.mode = Mode::Episode(Box::new(Episode {
            record,
            stage: Stage::Entering,
            runner: Runner::new(steps),
            fallback_active: false,
            fallback_failures: 0,
            restart,
            leases: None,
            exit_not_before,
            exit_backoff_ms,
            verify_alarm: false,
            suspended: None,
            live_since: None,
        }));
    }

    fn eval_restart(&mut self, a: &HealthAssessment, now: Stamp, out: &mut Vec<Action>) {
        let window = self.cfg.restart_success_window_ms;
        let backoff = self.cfg.retry_backoff_ms;
        let storage_failed = self.storage_failed;
        let error = self.error.is_some();
        let libvirt_changed = self.monitor.libvirt().changed_at();
        let Mode::Episode(e) = &mut self.mode else {
            return;
        };
        match e.restart {
            RestartState::Pending { not_before }
                if now >= not_before && !storage_failed && !error =>
            {
                let reason = format!("automatic recovery of {}", e.record.id);
                e.restart = RestartState::Requested;
                out.push(Action::Emit(RecoveryEvent::RestartRequested {
                    automatic: true,
                    reason: reason.clone(),
                }));
                out.push(Action::RestartVm {
                    automatic: true,
                    reason,
                });
            }
            RestartState::Awaiting { since, attempt } => {
                if a.guest_healthy {
                    e.restart = RestartState::Succeeded;
                    out.push(Action::RecordRestartOutcome { success: true });
                } else if now.since(since) >= window
                    || (a.vm_failure.is_some() && libvirt_changed.is_some_and(|t| t > since))
                {
                    e.record
                        .notes
                        .push(format!("restart attempt {attempt} unsuccessful"));
                    e.restart = RestartState::Pending {
                        not_before: now.plus_ms(backoff),
                    };
                    out.push(Action::RecordRestartOutcome { success: false });
                    out.push(alarm(
                        "restart-attempt-failed",
                        AlarmSeverity::Warning,
                        Component::Hypervisor,
                        format!("VM restart attempt {attempt} did not produce a healthy guest"),
                    ));
                }
            }
            _ => {}
        }
    }

    fn relapse(&mut self, now: Stamp, reason: &str, out: &mut Vec<Action>) {
        let max_backoff = self.cfg.max_exit_backoff_ms;
        let hold = self.cfg.inspection_recovery_hold_ms;
        let has_profile = self.fallback_profile.is_some();
        let Mode::Episode(e) = &mut self.mode else {
            return;
        };
        e.exit_backoff_ms = (e.exit_backoff_ms.saturating_mul(2)).clamp(hold, max_backoff);
        e.exit_not_before = Some(now.plus_ms(e.exit_backoff_ms));
        e.record.exit_start = None;
        e.record.health_verified = None;
        e.record.reentries.push(Reentry {
            at: now,
            verified: None,
        });
        e.record
            .notes
            .push(format!("relapse at {}: {reason}", now.utc.to_rfc3339()));
        let mut steps = vec![Step::CutLinks];
        if e.record.effective == FailurePolicy::FailOpen && has_profile {
            if !e.fallback_active {
                steps.push(Step::Activate);
            }
            steps.push(Step::VerifyOpen);
        } else {
            e.record.effective = FailurePolicy::FailClosed;
            steps.push(Step::Guard);
            steps.push(Step::RouteGuard);
            steps.push(Step::VerifyClosed);
        }
        e.runner = Runner::new(steps);
        e.stage = Stage::Entering;
        if e.record.class == FailureClass::Vm
            && matches!(e.restart, RestartState::Succeeded | RestartState::NotNeeded)
        {
            e.restart = RestartState::Pending { not_before: now };
        }
        self.monitor.set_arp_enabled(false);
        out.push(alarm(
            "recovery-relapse",
            AlarmSeverity::Warning,
            Component::Hypervisor,
            format!("restoration interrupted: {reason}; policy re-applied"),
        ));
        out.push(Action::RecordFailureEvent(Box::new(e.record.clone())));
    }

    /// Ends a held enforcement-loss episode whose guest is live but whose
    /// inspection is incomplete, continuing as an inspection outage.
    fn episode_to_outage(&mut self, a: &HealthAssessment, now: Stamp, out: &mut Vec<Action>) {
        let gaps = self.inspection_gaps(a);
        let guard_on = self.guard_on;
        let prev = std::mem::replace(&mut self.mode, Mode::Normal);
        let Mode::Episode(mut e) = prev else {
            self.mode = prev;
            return;
        };
        if let RestartState::Awaiting { .. } = e.restart {
            // The restarted VM runs and enforces: the attempt succeeded.
            e.restart = RestartState::Succeeded;
            out.push(Action::RecordRestartOutcome { success: true });
        }
        let mut steps = Vec::new();
        if e.fallback_active {
            steps.extend([Step::Deactivate, Step::ImportLeases]);
        }
        steps.push(Step::LinksUp);
        if guard_on || !e.fallback_active {
            steps.push(Step::ReleaseGuard);
        }
        steps.push(Step::VerifyRouting);
        e.record.exit_end = Some(now);
        e.record.notes.push(format!(
            "guest live with inspection incomplete at {}: continued as an inspection outage",
            now.utc.to_rfc3339()
        ));
        let rec = e.record.clone();
        out.push(Action::Emit(RecoveryEvent::PolicyExited {
            failure_id: rec.id.clone(),
            class: rec.class,
            effective: rec.effective,
            absent: rec.absent_protections.clone(),
            duration_ms: now.since(rec.detected),
        }));
        out.push(Action::RecordFailureEvent(Box::new(rec.clone())));
        if self.error.take().is_some() {
            out.push(Action::Emit(RecoveryEvent::AlarmCleared {
                code: "restart-limit-reached".into(),
            }));
        }
        if rec.class == FailureClass::FirewallRouting {
            self.last_routing_exit = Some((now, e.exit_backoff_ms));
        }
        self.push_history(rec.clone());
        let note = format!(
            "continued from episode {} with the guest links down",
            rec.id
        );
        self.outage_with_bringup(
            &gaps,
            BringUp {
                steps,
                suspended: e.suspended.take(),
                fallback_active: e.fallback_active,
                from_boot: false,
                note,
            },
            now,
            out,
        );
        if let Mode::Outage(o) = &mut self.mode {
            o.leases = e.leases.take();
        }
    }

    fn eval_episode(&mut self, a: &HealthAssessment, now: Stamp, out: &mut Vec<Action>) {
        let exit_deadline = self.cfg.exit_verify_deadline_ms;
        let Mode::Episode(e) = &mut self.mode else {
            return;
        };

        // Relapse while exiting: the guest failed again (no step in flight,
        // so the fallback state is known).
        if e.stage == Stage::Exiting && !e.runner.in_flight() {
            let severe = a.vm_failure.is_some()
                || a.confirmed_down()
                    .iter()
                    .any(|s| matches!(s, GuestService::Pf | GuestService::Routing));
            let verify_timeout = e.runner.current() == Some(Step::VerifyRouting)
                && e.runner.attempts > 0
                && e.record
                    .health_verified
                    .or(e.record.exit_start)
                    .is_some_and(|t| now.since(t) >= exit_deadline);
            if severe || verify_timeout {
                let reason = if severe {
                    a.vm_failure
                        .clone()
                        .unwrap_or_else(|| "guest firewall/routing down".to_owned())
                } else {
                    "routing not verified within the restore deadline".to_owned()
                };
                self.relapse(now, &reason, out);
                return;
            }
        }

        let Mode::Episode(e) = &mut self.mode else {
            return;
        };
        match e.stage {
            Stage::Entering if e.runner.is_done() => {
                e.stage = Stage::Held;
                if let Some(re) = e
                    .record
                    .reentries
                    .last_mut()
                    .filter(|r| r.verified.is_none())
                {
                    re.verified = Some(now);
                } else if e.record.verified.is_none() {
                    e.record.verified = Some(now);
                }
                out.push(Action::Emit(RecoveryEvent::PolicyEntered {
                    failure_id: e.record.id.clone(),
                    class: e.record.class,
                    policy: e.record.policy,
                    effective: e.record.effective,
                    absent: e.record.absent_protections.clone(),
                    reason: match e.record.class {
                        FailureClass::Vm => "VM failure".into(),
                        _ => "guest firewall/routing failure".into(),
                    },
                }));
                out.push(Action::RecordFailureEvent(Box::new(e.record.clone())));
            }
            Stage::Held => {
                let restart_ok = !matches!(
                    e.restart,
                    RestartState::Requested | RestartState::Pending { .. }
                );
                let not_before_ok = e.exit_not_before.is_none_or(|t| now >= t);
                // FAIL-005 restore reference: the first instant guest health
                // is independently verified, before the exit hysteresis.
                if a.guest_healthy {
                    e.record.health_verified.get_or_insert(now);
                } else {
                    e.record.health_verified = None;
                }
                if a.guest_live {
                    e.live_since.get_or_insert(now);
                } else {
                    e.live_since = None;
                }
                let live_long = e
                    .live_since
                    .is_some_and(|t| now.since(t) >= self.cfg.inspection_grace_ms);
                if !a.guest_healthy && live_long && restart_ok && not_before_ok {
                    // The guest enforces again but inspection is incomplete:
                    // an inspection outage (FAIL-002), not a VM failure.
                    self.episode_to_outage(a, now, out);
                    return;
                }
                if a.guest_healthy && restart_ok && not_before_ok {
                    e.stage = Stage::Exiting;
                    e.record.exit_start = Some(now);
                    e.runner = Runner::new(if e.fallback_active {
                        let mut steps = failopen::exit_steps();
                        if self.guard_on {
                            // Guard loaded at boot or by an earlier closed
                            // phase: release it after the links are up.
                            let at = steps
                                .iter()
                                .position(|s| *s == Step::VerifyRouting)
                                .unwrap_or(steps.len());
                            steps.insert(at, Step::ReleaseGuard);
                        }
                        steps
                    } else {
                        failclosed::exit_steps()
                    });
                    out.push(Action::RecordFailureEvent(Box::new(e.record.clone())));
                }
            }
            Stage::Exiting if e.runner.is_done() => {
                e.record.exit_end = Some(now);
                let rec = e.record.clone();
                out.push(Action::Emit(RecoveryEvent::PolicyExited {
                    failure_id: rec.id.clone(),
                    class: rec.class,
                    effective: rec.effective,
                    absent: rec.absent_protections.clone(),
                    duration_ms: now.since(rec.detected),
                }));
                out.push(Action::RecordFailureEvent(Box::new(rec.clone())));
                if self.error.take().is_some() {
                    out.push(Action::Emit(RecoveryEvent::AlarmCleared {
                        code: "restart-limit-reached".into(),
                    }));
                }
                if rec.class == FailureClass::FirewallRouting {
                    self.last_routing_exit = Some((now, e.exit_backoff_ms));
                }
                let suspended = e.suspended.take();
                self.push_history(rec.clone());
                self.monitor.set_arp_enabled(true);
                self.mode = match suspended {
                    // The interrupted outage's table changes are still in
                    // the guest (runtime tables survive a firewall/routing
                    // episode, persisted copies survive a VM restart):
                    // resume it, it restores the tables once inspection is
                    // verified (FAIL-004 resume).
                    Some(mut o) => {
                        o.resume(now, &rec.id);
                        out.push(Action::RecordFailureEvent(Box::new(o.record.clone())));
                        Mode::Outage(o)
                    }
                    None => Mode::Normal,
                };
                return;
            }
            _ => {}
        }

        // Issue the next step. Bring-up steps need verified guest health at
        // the moment they are issued (fail-closed invariant).
        let backoff = self.cfg.retry_backoff_ms;
        let Mode::Episode(e) = &mut self.mode else {
            return;
        };
        for _ in 0..e.runner.steps.len().max(1) {
            let needs_health =
                matches!(e.runner.current(), Some(Step::LinksUp | Step::ReleaseGuard));
            if e.stage == Stage::Held || (needs_health && !a.guest_healthy) {
                break;
            }
            let Some(step) = e.runner.due(now) else { break };
            let actions = step_actions(
                &self.cfg,
                self.fallback_profile.as_deref(),
                e.leases.as_ref(),
                step,
            );
            if !actions.is_empty() {
                out.extend(actions);
                break;
            }
            // No leases to copy: the step is done. No profile any more:
            // the activation attempt failed.
            if step == Step::ImportLeases {
                e.runner.ok();
            } else {
                e.runner.fail(now, backoff);
                break;
            }
        }
        // Restart once the first enforcement/fallback step completed (or
        // after 30 s), so that activation is not delayed by the restart.
        let Mode::Episode(e) = &mut self.mode else {
            return;
        };
        if e.stage != Stage::Entering
            || e.record.activation_end.is_some()
            || now.since(e.record.detected) >= 30_000
        {
            self.eval_restart(a, now, out);
        }
    }
}
