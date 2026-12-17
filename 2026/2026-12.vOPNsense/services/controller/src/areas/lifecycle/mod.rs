//! Requirements: APP-001, APP-005, APP-006, PRE-001, PRE-002, PRE-003, VM-001, VM-002, VM-003, VM-004, VM-005, NET-001, NET-002, NET-009, NET-010, FAIL-001, FAIL-002, FAIL-003, FAIL-004, FAIL-005, FAIL-006, IMG-001, IMG-002, DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425a62fa-fb14-4702-ada1-8b8288c701b9
//!
//! Lifecycle area (design 4.4, 5.1, 9–13, D09): everything that brings the
//! appliance up, keeps it up and takes it down again.
//!
//! * [`host`]: discovery and prerequisites (`/host/*`, design 9);
//! * [`activation`]: runtime root and the activation plan, an operation
//!   with rollback (`/setup/runtime-root`, `/setup/activate`, D09);
//! * [`exclusivity`]: the VM-002 approval flow (one approval per foreign
//!   VM, graceful shutdown, re-check);
//! * [`admin_path`]: the host administration path (HW-01) at activation
//!   and at a change of the interface roles, with its acknowledgement;
//! * [`vm`]: VM controls with confirmations, console tail, foreign VMs,
//!   the shared bring-up sequence and VM-003 detection (`/vm/*`, design 10);
//! * [`network`]: interfaces, management proposal, captures and
//!   deactivate-and-restore (`/network/*`, design 12);
//! * [`failure`]: failure policy and events (`/failure/*`, design 13);
//! * [`recovery`]: the `vop-recovery` runtime and its ports (health
//!   trackers, policy, fallback, restart limiter), the state inputs it
//!   drives, the libvirt event pump, the heartbeat/health feeder and the
//!   `owns_enrolled_tables` coordination flag for the proxy area;
//! * [`startup`]: the startup sequence (design 4.4: prerequisites →
//!   identities → boot guard → VM with links down → guest health → links
//!   up) and the supervision tasks;
//! * [`capabilities`]: the capability set and its verification;
//! * [`hooks`]: the facts and actions the configuration pipeline asks the
//!   lifecycle for (NIC names, guest MACs, VM redefinition);
//! * [`store`], [`support`]: persisted lifecycle facts and shared helpers;
//! * [`provision`]: unattended guest provisioning (package preflight,
//!   console bootstrap, guestd/API links, plugins; design 11.1–11.2);
//! * [`ports`], [`fakes`], `sys`: side-effect ports, fakes (and the
//!   integration-test [`fakes::Harness`]) and production adapters.
//!
//! `GET /setup/status` and `PUT /startup` are served by the core
//! (`api::core`); this area maintains `ctx.setup`, which the former reads.

pub mod activation;
pub mod admin_path;
pub mod capabilities;
pub mod exclusivity;
pub mod failure;
pub mod fakes;
pub mod hooks;
pub mod host;
pub mod network;
pub mod ports;
pub mod provision;
pub mod recovery;
pub mod rogue_dhcp;
pub mod startup;
pub mod store;
pub mod support;
pub mod sys;
pub mod vm;

use crate::app::AppState;
use axum::Router;
use axum::routing::{get, post, put};
use parking_lot::{Mutex, RwLock};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use tokio::sync::watch;
use tokio::task::JoinHandle;
use vop_contracts::api::paths;
use vop_recovery::{EnrolledSet, Event, RecoveryHandle, RecoveryStatus};

pub use ports::LifecyclePorts;

/// Timings of `vop-recovery` the controller passes through (design 13;
/// defaults are the design values).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecoveryTimings {
    /// Wait before an automatic restart.
    pub retry_backoff_ms: u64,
    /// Continuous verification before an inspection outage ends.
    pub inspection_recovery_hold_ms: u64,
    /// Restart attempt success window (VM-005: 300 s).
    pub restart_success_window_ms: u64,
    /// Boot health timeout.
    pub boot_health_timeout_ms: u64,
    /// Grace for inspection services at boot.
    pub inspection_grace_ms: u64,
    /// Exit verification deadline.
    pub exit_verify_deadline_ms: u64,
    /// Engine tick.
    pub tick: Duration,
    /// Timeout of one port call.
    pub action_timeout: Duration,
}

impl Default for RecoveryTimings {
    fn default() -> Self {
        let c = vop_recovery::RecoveryConfig::default();
        let o = vop_recovery::RuntimeOptions::default();
        RecoveryTimings {
            retry_backoff_ms: c.retry_backoff_ms,
            inspection_recovery_hold_ms: c.inspection_recovery_hold_ms,
            restart_success_window_ms: c.restart_success_window_ms,
            boot_health_timeout_ms: c.boot_health_timeout_ms,
            inspection_grace_ms: c.inspection_grace_ms,
            exit_verify_deadline_ms: c.exit_verify_deadline_ms,
            tick: o.tick,
            action_timeout: o.action_timeout,
        }
    }
}

/// Intervals and limits of the area (design values by default; tests
/// shorten them).
#[derive(Clone)]
pub struct Tuning {
    /// guestd heartbeat interval (design 13.1: 1 s).
    pub heartbeat: Duration,
    /// Heartbeat timeout (1 s).
    pub heartbeat_timeout: Duration,
    /// Guest service health every n heartbeats (2 s).
    pub health_every: u32,
    /// Foreign VM detection interval (VM-003: 30 s).
    pub foreign_poll: Duration,
    /// Fallback profile re-render interval (design 13.3: 60 s).
    pub fallback_render: Duration,
    /// Wait per foreign VM after its shutdown (VM-002: 180 s).
    pub exclusivity_vm_timeout: Duration,
    /// Re-check interval while waiting for a foreign VM.
    pub exclusivity_recheck: Duration,
    /// How long activation waits for an operator decision per approval.
    pub approval_wait: Duration,
    /// Poll interval while waiting for approvals and operations.
    pub poll: Duration,
    /// Graceful VM shutdown timeout (design 10.3: 120 s).
    pub shutdown_timeout: Duration,
    /// Guest health wait during activation (design 11.2: 600 s per stage).
    pub activation_health_timeout: Duration,
    /// Delay before re-subscribing to libvirt events.
    pub libvirt_resubscribe: Duration,
    /// Window in which libvirt transitions count as initiated by the
    /// controller.
    pub expected_window: Duration,
    /// Setup mode: delay between a successful handover and this
    /// controller's stop (lets the GUI read the operation result).
    pub handover_grace: Duration,
    /// Recovery timings.
    pub recovery: RecoveryTimings,
    /// Recovery clock (default: tokio monotonic clock anchored at the
    /// controller clock).
    pub recovery_clock: Option<Arc<dyn vop_recovery::Clock>>,
}

impl std::fmt::Debug for Tuning {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Tuning")
            .field("heartbeat", &self.heartbeat)
            .field("recovery", &self.recovery)
            .finish_non_exhaustive()
    }
}

impl Default for Tuning {
    fn default() -> Self {
        Tuning {
            heartbeat: Duration::from_secs(1),
            heartbeat_timeout: Duration::from_secs(1),
            health_every: 2,
            foreign_poll: Duration::from_secs(30),
            fallback_render: Duration::from_secs(60),
            exclusivity_vm_timeout: Duration::from_secs(180),
            exclusivity_recheck: Duration::from_secs(2),
            approval_wait: Duration::from_secs(300),
            poll: Duration::from_millis(500),
            shutdown_timeout: Duration::from_secs(120),
            activation_health_timeout: Duration::from_secs(600),
            libvirt_resubscribe: Duration::from_secs(2),
            expected_window: Duration::from_secs(60),
            handover_grace: Duration::from_secs(3),
            recovery: RecoveryTimings::default(),
            recovery_clock: None,
        }
    }
}

impl Tuning {
    /// Short intervals for tests (milliseconds instead of seconds).
    pub fn fast() -> Self {
        Tuning {
            heartbeat: Duration::from_millis(20),
            heartbeat_timeout: Duration::from_millis(500),
            health_every: 1,
            foreign_poll: Duration::from_millis(50),
            fallback_render: Duration::from_millis(200),
            exclusivity_vm_timeout: Duration::from_millis(500),
            exclusivity_recheck: Duration::from_millis(10),
            approval_wait: Duration::from_secs(5),
            poll: Duration::from_millis(10),
            shutdown_timeout: Duration::from_millis(200),
            activation_health_timeout: Duration::from_secs(10),
            libvirt_resubscribe: Duration::from_millis(20),
            expected_window: Duration::from_millis(500),
            handover_grace: Duration::from_millis(50),
            recovery: RecoveryTimings {
                retry_backoff_ms: 10,
                inspection_recovery_hold_ms: 50,
                restart_success_window_ms: 300_000,
                boot_health_timeout_ms: 300_000,
                inspection_grace_ms: 200,
                exit_verify_deadline_ms: 120_000,
                tick: Duration::from_millis(20),
                action_timeout: Duration::from_secs(5),
            },
            recovery_clock: None,
        }
    }
}

/// Lifecycle area state.
#[derive(Default)]
pub struct Lifecycle {
    ports: RwLock<Option<LifecyclePorts>>,
    tuning: RwLock<Tuning>,
    store: OnceLock<store::Store>,
    host: Mutex<host::HostCache>,
    recovery: RwLock<Option<RecoveryHandle>>,
    /// Stopped runtimes may still be finishing queued VM and host actions.
    draining: Mutex<Vec<watch::Receiver<RecoveryStatus>>>,
    status: RwLock<Option<RecoveryStatus>>,
    owns_enrolled: AtomicBool,
    /// Serializes the claim of the enrolled tables with the status
    /// watcher's update of `owns_enrolled` ([`Lifecycle::claim_enrolled_tables`]).
    owns_lock: Mutex<()>,
    /// Serializes guest writes of the recovery-relevant tables between
    /// recovery's guest port and the proxy area's push
    /// ([`Lifecycle::enrolled_tables_writer`]).
    tables_writer: tokio::sync::Mutex<()>,
    /// The enrolled set last forwarded by the proxy area (re-sent to every
    /// new recovery runtime; persisted, see [`Lifecycle::load_enrolled`]).
    enrolled: Mutex<Option<EnrolledSet>>,
    /// Serializes the forward of the enrolled set
    /// ([`Lifecycle::enrolled_changed`]) with the installation of a new
    /// recovery runtime ([`recovery::start`]), so the newest set is always
    /// the last one a runtime receives.
    forward_lock: tokio::sync::Mutex<()>,
    config_block: RwLock<Option<String>>,
    expected_stops: Mutex<Vec<std::time::Instant>>,
    fallback_profile: RwLock<Option<String>>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    limiter: OnceLock<Arc<recovery::Limiter>>,
    supervising: AtomicBool,
    nics: Mutex<Option<NicCache>>,
    startup_error: RwLock<Option<String>>,
    /// The activation whose "host administration path" step checked the
    /// interface roles it applies ([`admin_path::record_checked`]).
    admin_path_checked: Mutex<Option<admin_path::Checked>>,
}

/// Role NICs resolved for a pair of stable identities (WAN, LAN).
type NicCache = ((String, String), vop_network::HostNics);

impl std::fmt::Debug for Lifecycle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Lifecycle")
            .field("recovery_running", &self.recovery.read().is_some())
            .field("owns_enrolled_tables", &self.owns_enrolled_tables())
            .finish_non_exhaustive()
    }
}

impl Lifecycle {
    /// The unrecoverable reason set by the startup sequence (restart
    /// limit, failed bring-up), if any.
    pub fn startup_error(&self) -> Option<String> {
        self.startup_error.read().clone()
    }

    /// Sets or clears the startup reason and recomputes the state's
    /// unrecoverable condition: recovery's own reason, else the startup
    /// one (neither writer clears the other's).
    pub fn set_startup_error(&self, ctx: &AppState, reason: Option<String>) {
        *self.startup_error.write() = reason;
        refresh_unrecoverable(ctx);
    }

    /// Installs the ports (tests install fakes before using the area).
    pub fn install_ports(&self, ports: LifecyclePorts) {
        *self.ports.write() = Some(ports);
    }

    /// The installed ports, or the production adapters (installed on first
    /// use).
    pub fn ports(&self, ctx: &AppState) -> LifecyclePorts {
        if let Some(p) = self.ports.read().clone() {
            return p;
        }
        let p = sys::production_ports(ctx);
        *self.ports.write() = Some(p.clone());
        p
    }

    /// Replaces the timings.
    pub fn set_tuning(&self, tuning: Tuning) {
        *self.tuning.write() = tuning;
    }

    /// Current timings.
    pub fn tuning(&self) -> Tuning {
        self.tuning.read().clone()
    }

    /// The persisted lifecycle facts (next to the state database).
    pub fn store(&self, ctx: &AppState) -> &store::Store {
        self.store.get_or_init(|| {
            let dir = ctx.settings.db_path.parent().map_or_else(
                || std::path::PathBuf::from("."),
                std::path::Path::to_path_buf,
            );
            store::Store::in_dir(&dir)
        })
    }

    /// True while recovery owns the `vop_enrolled4/6` tables (an inspection
    /// outage is active or suspended). The proxy area must not push its own
    /// enrolled-table updates meanwhile; it forwards the enrolled set with
    /// [`Lifecycle::enrolled_changed`] instead and pushes its tables once
    /// when this turns false.
    pub fn owns_enrolled_tables(&self) -> bool {
        self.owns_enrolled.load(Ordering::SeqCst)
    }

    /// The latest recovery status, once the runtime runs.
    pub fn recovery_status(&self) -> Option<RecoveryStatus> {
        self.status.read().clone()
    }

    /// A receiver of recovery status changes, once the runtime runs.
    pub fn subscribe_recovery(&self) -> Option<watch::Receiver<RecoveryStatus>> {
        self.recovery.read().as_ref().map(|h| h.status.clone())
    }

    /// Why configuration changes are blocked by recovery (runtime storage
    /// failure, design 5.1), if they are.
    pub fn config_changes_blocked(&self) -> Option<String> {
        self.config_block.read().clone()
    }

    /// Forwards the enrolled client set to recovery when it differs from
    /// the last one (a new runtime gets the current set at start, see
    /// [`recovery::start`], so an outage started later uses it), remembers
    /// it and persists it (`lifecycle.json`) for the recovery runtime of
    /// the next controller start. Returns true when the set was delivered
    /// to a running runtime.
    pub async fn enrolled_changed(&self, ctx: &AppState, set: EnrolledSet) -> bool {
        let _fwd = self.forward_lock.lock().await;
        if self.load_enrolled(ctx).as_ref() == Some(&set) {
            return false;
        }
        self.remember_enrolled(ctx, &set);
        self.send(Event::EnrolledChanged(set)).await
    }

    /// Keeps `set` as the current enrolled set, in memory and persisted.
    fn remember_enrolled(&self, ctx: &AppState, set: &EnrolledSet) {
        *self.enrolled.lock() = Some(set.clone());
        if let Err(e) = self.store(ctx).update(|p| p.enrolled = Some(set.clone())) {
            tracing::warn!(error = %e, "enrolled set not persisted");
        }
    }

    /// The enrolled set last forwarded with [`Lifecycle::enrolled_changed`]
    /// in this process.
    pub fn last_enrolled(&self) -> Option<EnrolledSet> {
        self.enrolled.lock().clone()
    }

    /// The enrolled set last forwarded, in this process or (after a
    /// controller restart) persisted by the previous one: the content the
    /// guest's persisted `vop_enrolled4/6` hold.
    pub fn load_enrolled(&self, ctx: &AppState) -> Option<EnrolledSet> {
        let mut m = self.enrolled.lock();
        if m.is_none() {
            match self.store(ctx).load() {
                Ok(p) => m.clone_from(&p.enrolled),
                Err(e) => tracing::warn!(error = %e, "persisted enrolled set not readable"),
            }
        }
        m.clone()
    }

    /// Serializes guest writes of `vop_enrolled4/6` (and the other
    /// recovery tables): recovery's guest port holds the guard while it
    /// claims the tables ([`Lifecycle::claim_enrolled_tables`]) and writes
    /// one; the proxy area holds it while it checks
    /// [`Lifecycle::owns_enrolled_tables`] and pushes its own. Either the
    /// proxy push lands before recovery's write (which then replaces it),
    /// or the proxy sees the claim and holds its push back.
    pub async fn enrolled_tables_writer(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.tables_writer.lock().await
    }

    /// Marks the enrolled tables as owned by recovery at once, before the
    /// status watcher reports it (recovery's guest port calls this before
    /// it writes a recovery table; the runtime publishes the status that
    /// owns the tables before it dispatches the writes, so the watcher
    /// never clears the claim with an older status, see
    /// [`recovery::apply_status`]).
    pub fn claim_enrolled_tables(&self) {
        let _g = self.owns_lock.lock();
        self.owns_enrolled.store(true, Ordering::SeqCst);
    }

    /// Sends one input to the recovery runtime.
    pub async fn send(&self, ev: Event) -> bool {
        let tx = self.recovery.read().as_ref().map(|h| h.events.clone());
        match tx {
            Some(tx) => tx.send(ev).await.is_ok(),
            None => false,
        }
    }

    /// Announces a stop of the managed domain initiated by the controller
    /// (operator stop, automatic restart, deactivation): the next
    /// non-crash `Stopped` event within the expected window is reported to
    /// recovery as expected. Crashes are never expected.
    pub fn expect_stop(&self) -> std::time::Instant {
        let now = std::time::Instant::now();
        let deadline = now + self.tuning.read().expected_window;
        let mut stops = self.expected_stops.lock();
        stops.retain(|t| *t >= now);
        stops.push(deadline);
        deadline
    }

    /// An unsuccessful shutdown generates no expected stop. Leave any
    /// earlier pending events alone, including one already consumed.
    fn cancel_expected_stop(&self, deadline: std::time::Instant) {
        let mut stops = self.expected_stops.lock();
        if let Some(index) = stops.iter().rposition(|t| *t == deadline) {
            stops.remove(index);
        }
    }

    /// Consumes one announced stop, if any is still pending.
    fn take_expected_stop(&self) -> bool {
        let now = std::time::Instant::now();
        let mut v = self.expected_stops.lock();
        v.retain(|t| *t >= now);
        if v.is_empty() {
            false
        } else {
            v.remove(0);
            true
        }
    }

    /// Remembers the kernel names resolved for the role NIC identities
    /// `key` (WAN, LAN).
    pub fn remember_nics(&self, key: (String, String), nics: vop_network::HostNics) {
        *self.nics.lock() = Some((key, nics));
    }

    /// The kernel names last resolved for `key`, if any.
    pub fn cached_nics(&self, key: &(String, String)) -> Option<vop_network::HostNics> {
        self.nics
            .lock()
            .as_ref()
            .filter(|(k, _)| k == key)
            .map(|(_, n)| n.clone())
    }

    /// The VM-005 restart limiter over the controller database.
    pub fn limiter(&self, ctx: &AppState) -> Arc<recovery::Limiter> {
        self.limiter
            .get_or_init(|| Arc::new(recovery::Limiter::new(ctx.db.clone())))
            .clone()
    }

    fn spawn_task(&self, t: JoinHandle<()>) {
        let mut tasks = self.tasks.lock();
        tasks.retain(|t| !t.is_finished());
        tasks.push(t);
    }

    /// Stops the background tasks and the recovery runtime (tests and
    /// shutdown).
    pub fn stop(&self) {
        for t in self.tasks.lock().drain(..) {
            t.abort();
        }
        self.supervising.store(false, Ordering::SeqCst);
        self.owns_enrolled.store(false, Ordering::SeqCst);
        *self.status.write() = None;
        *self.recovery.write() = None;
    }
}

/// Recomputes the state's unrecoverable condition from the recovery
/// status and the startup reason.
pub fn refresh_unrecoverable(ctx: &AppState) {
    let l = &ctx.areas.lifecycle;
    let recovery = l
        .status
        .read()
        .as_ref()
        .and_then(|s| s.unrecoverable.clone());
    ctx.state
        .set_unrecoverable(recovery.or_else(|| l.startup_error()));
}

/// Lifecycle endpoints.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(paths::HOST_INVENTORY, get(host::inventory))
        .route(paths::HOST_REDISCOVER, post(host::rediscover))
        .route(paths::HOST_PREREQUISITES, get(host::prerequisites))
        .route(
            paths::HOST_PREREQUISITES_INSTALL,
            post(host::install_prerequisites),
        )
        .route(paths::SETUP_RUNTIME_ROOT, post(activation::runtime_root))
        .route(paths::SETUP_ACTIVATE, post(activation::activate))
        .route(paths::VM, get(vm::status))
        .route(paths::VM_START, post(vm::start))
        .route(paths::VM_STOP, post(vm::stop))
        .route(paths::VM_RESTART, post(vm::restart))
        .route(paths::VM_FORCE_STOP, post(vm::force_stop))
        .route(paths::VM_CONSOLE_TAIL, get(vm::console_tail))
        .route(paths::VM_FOREIGN, get(vm::foreign))
        .route(paths::NETWORK_INTERFACES, get(network::interfaces))
        .route(paths::NETWORK_MGMT_PROPOSAL, get(network::mgmt_proposal))
        .route(
            paths::NETWORK_DEACTIVATE_RESTORE,
            post(network::deactivate_restore),
        )
        .route(paths::NETWORK_HOST_CAPTURES, get(network::host_captures))
        .route(paths::FAILURE, get(failure::status))
        .route(paths::FAILURE_POLICY, put(failure::set_policy))
        .route(paths::FAILURE_EVENTS, get(failure::events))
}

/// Starts the lifecycle background work (normal mode): the startup
/// sequence, VM and network supervision. The core has already moved the
/// state to `Starting`; the area drives it from here.
pub async fn start(ctx: AppState) {
    hooks::install(&ctx);
    let c = ctx.clone();
    let t = tokio::spawn(async move { startup::run(c).await });
    ctx.areas.lifecycle.spawn_task(t);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn defaults_and_flags() {
        let t = Tuning::default();
        assert_eq!(t.heartbeat, Duration::from_secs(1));
        assert!(format!("{t:?}").contains("Tuning"));
        assert_eq!(Tuning::fast().health_every, 1);
        let l = Lifecycle::default();
        assert!(!l.owns_enrolled_tables());
        assert!(l.recovery_status().is_none());
        assert!(l.subscribe_recovery().is_none());
        assert!(l.config_changes_blocked().is_none());
        assert!(l.last_enrolled().is_none());
        {
            let _w = l.enrolled_tables_writer().await;
            assert!(l.tables_writer.try_lock().is_err(), "serialized");
            l.claim_enrolled_tables();
        }
        assert!(l.owns_enrolled_tables());
        assert!(!l.take_expected_stop());
        l.set_tuning(Tuning::fast());
        l.expect_stop();
        assert!(l.take_expected_stop());
        assert!(!l.take_expected_stop(), "consumed");
        assert!(format!("{l:?}").contains("Lifecycle"));
        l.spawn_task(tokio::spawn(async {}));
        l.stop();
        assert!(!l.owns_enrolled_tables(), "released on stop");
        assert_eq!(RecoveryTimings::default().retry_backoff_ms, 5_000);
    }

    #[tokio::test]
    async fn enrolled_set_is_kept_persisted_and_deduplicated() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = crate::app::AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let l = &ctx.areas.lifecycle;
        assert!(l.last_enrolled().is_none());
        assert!(l.load_enrolled(ctx).is_none(), "nothing persisted yet");
        let set = EnrolledSet {
            v4: vec!["192.168.1.10/32".parse().expect("v4")],
            v6: Vec::new(),
        };
        assert!(!l.enrolled_changed(ctx, set.clone()).await, "no runtime");
        assert_eq!(
            l.last_enrolled(),
            Some(set.clone()),
            "kept for the next runtime"
        );
        assert_eq!(
            l.store(ctx).load().expect("load").enrolled,
            Some(set.clone()),
            "persisted for the next controller start"
        );
        // A controller restart: nothing in memory, the persisted set is
        // loaded (the content of the guest's persisted tables).
        *l.enrolled.lock() = None;
        l.store(ctx).invalidate();
        assert_eq!(l.load_enrolled(ctx), Some(set.clone()));
        assert_eq!(l.last_enrolled(), Some(set.clone()));
        // Unchanged: neither sent nor written again.
        let written = std::fs::metadata(l.store(ctx).path())
            .and_then(|m| m.modified())
            .expect("mtime");
        assert!(!l.enrolled_changed(ctx, set).await);
        assert_eq!(
            std::fs::metadata(l.store(ctx).path())
                .and_then(|m| m.modified())
                .expect("mtime"),
            written
        );
        // An unreadable store is reported, not fatal.
        *l.enrolled.lock() = None;
        l.store(ctx).invalidate();
        std::fs::write(l.store(ctx).path(), b"{not json").expect("corrupt");
        assert!(l.load_enrolled(ctx).is_none());
        assert!(!l.enrolled_changed(ctx, EnrolledSet::default()).await);
        assert_eq!(
            l.last_enrolled(),
            Some(EnrolledSet::default()),
            "kept in memory"
        );
    }

    #[tokio::test]
    async fn startup_reasons_survive_recovery_status_updates() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = crate::app::AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let mut st = vop_recovery::RecoveryEngine::new(
            vop_recovery::RecoveryConfig::default(),
            vop_recovery::Stamp {
                mono_ms: 0,
                utc: vop_domain::UtcTimestamp::from_millis(0),
            },
        )
        .status();
        let reason = || ctx.state.snapshot().reason;
        ctx.areas
            .lifecycle
            .set_startup_error(ctx, Some("restart limit reached".into()));
        assert_eq!(
            ctx.areas.lifecycle.startup_error().as_deref(),
            Some("restart limit reached")
        );
        recovery::apply_status(ctx, &st);
        assert!(reason().contains("restart limit reached"), "{}", reason());
        // Recovery's own reason takes precedence while it holds.
        st.unrecoverable = Some("fallback unverifiable".into());
        recovery::apply_status(ctx, &st);
        assert!(reason().contains("fallback unverifiable"), "{}", reason());
        st.unrecoverable = None;
        recovery::apply_status(ctx, &st);
        assert!(reason().contains("restart limit reached"), "{}", reason());
        // A successful start clears it.
        ctx.areas.lifecycle.set_startup_error(ctx, None);
        assert!(!reason().contains("restart limit reached"), "{}", reason());
    }
}
