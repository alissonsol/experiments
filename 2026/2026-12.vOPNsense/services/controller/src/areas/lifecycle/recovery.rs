//! Requirements: FAIL-001, FAIL-002, FAIL-003, FAIL-004, FAIL-005, FAIL-006, VM-005, APP-006, NET-010
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421900c8-8fbf-4fa6-beec-ef063f4610d3
//!
//! The `vop-recovery` runtime wired into the controller (design 13):
//!
//! * ports: the privileged helper (boot guard/bridge tables, fallback
//!   activate/verify/deactivate with a policy grant of the applied
//!   revision, forwarding status), the guestd link (aliases, state kills,
//!   lease import, cache admission), the hypervisor (restart with links
//!   down, `domif-setlink`, routing verification), the VM-005 restart
//!   limiter over the `restart_attempt` table and the event sink (alarms,
//!   `failure_event` rows, configuration change block);
//! * inputs: the libvirt event pump, the guestd heartbeat and health feed
//!   (which also verifies capabilities) and the fallback profile renderer;
//! * outputs: the status watcher drives the state service (unrecoverable,
//!   active failure, recovering, selected policy, the `Starting` phase) and
//!   the `owns_enrolled_tables` flag the proxy area reads.
//!
//! Adapters hold the application weakly so a stopped controller is never
//! kept alive by its own runtime.

use super::capabilities;
use super::store;
use super::support;
use crate::app::{AppContext, AppState};
use async_trait::async_trait;
use parking_lot::Mutex;
use reqwest::Method;
use std::sync::{Arc, Weak};
use std::time::Duration;
use uuid::Uuid;
use vop_contracts::guest::{
    AliasUpdate, CacheAdmission, CacheAdmissionState, Leases, PfKillStates, PfKillStatesResult,
    paths as gpaths,
};
use vop_contracts::privileged::{PrivOp, PrivOutput, PrivRequest};
use vop_domain::UtcTimestamp;
use vop_domain::config::DesiredConfig;
use vop_domain::policy::FailurePolicy;
use vop_domain::state::LifecyclePhase;
use vop_network::HostNics;
use vop_recovery::events::NftTable;
use vop_recovery::health::{LibvirtEvent, VmRunState};
use vop_recovery::policy::RecoveryPhase;
use vop_recovery::ports::{
    EventSink, FallbackVerifyReport, GuestPort, HostForwardingStatus, PortError, PrivilegedPort,
    RestartLimiter, RestartPermit, VmPort,
};
use vop_recovery::timing::FailureEventRecord;
use vop_recovery::{
    Clock, Event, Ports, RecoveryConfig, RecoveryEngine, RecoveryEvent, RecoveryRuntime,
    RecoveryStatus, RuntimeOptions,
};
use vop_storage::db::Database;
use vop_virt::domain_xml::{LinkState, TAP_LAN, TAP_WAN};
use vop_virt::events::ObservedTransition;
use vop_virt::restart_limiter::{RestartDecision, RestartStore};
use vop_virt::{DomainState, StopAuthorization, VirtResult};

fn up(ctx: &Weak<AppContext>) -> Result<AppState, PortError> {
    ctx.upgrade()
        .ok_or_else(|| PortError::Unavailable("controller stopped".into()))
}

fn failed(e: impl std::fmt::Display) -> PortError {
    PortError::Failed(e.to_string())
}

/// Privileged port of the runtime.
#[derive(Debug, Clone)]
pub struct HelperPort {
    ctx: Weak<AppContext>,
}

impl HelperPort {
    async fn call(&self, op: PrivOp, grant: bool) -> Result<PrivOutput, PortError> {
        let ctx = up(&self.ctx)?;
        let mut req = PrivRequest::new(op, None);
        if grant {
            let rev = support::applied(&ctx)
                .map(|(id, _)| id.0)
                .ok_or_else(|| PortError::Unavailable("no applied configuration".into()))?;
            req = req.with_policy_grant(
                ctx.approvals
                    .policy_grant(rev)
                    .map_err(|e| failed(e.message))?,
            );
        }
        ctx.ports.privileged.call(req).await.map_err(|e| match e {
            crate::privileged_client::PrivError::Unavailable(m) => PortError::Unavailable(m),
            other => failed(other),
        })
    }
}

fn unexpected(op: &str, out: &PrivOutput) -> PortError {
    PortError::Failed(format!("unexpected answer to {op}: {out:?}"))
}

#[async_trait]
impl PrivilegedPort for HelperPort {
    async fn fallback_activate(&self, profile_id: &str) -> Result<(), PortError> {
        self.call(
            PrivOp::FallbackActivate {
                profile_id: profile_id.to_owned(),
            },
            true,
        )
        .await
        .map(|_| ())
    }

    async fn fallback_verify(&self) -> Result<FallbackVerifyReport, PortError> {
        match self.call(PrivOp::FallbackVerify, false).await? {
            PrivOutput::FallbackChecks { report } => Ok(report),
            other => Err(unexpected("fallback_verify", &other)),
        }
    }

    async fn fallback_deactivate(&self) -> Result<Option<Leases>, PortError> {
        match self.call(PrivOp::FallbackDeactivate, true).await? {
            PrivOutput::FallbackDeactivated { leases, .. } => Ok(leases),
            PrivOutput::Done { .. } => Ok(None),
            other => Err(unexpected("fallback_deactivate", &other)),
        }
    }

    async fn nft_apply(&self, table: &str, ruleset: &str) -> Result<(), PortError> {
        let op = PrivOp::NftApply {
            table: table.to_owned(),
            ruleset: ruleset.to_owned(),
        };
        if op.approval_required() {
            return Err(failed(format!("table {table} is not approval-exempt")));
        }
        self.call(op, false).await.map(|_| ())
    }

    async fn host_forwarding_status(&self) -> Result<HostForwardingStatus, PortError> {
        match self.call(PrivOp::HostForwardingStatus, false).await? {
            PrivOutput::ForwardingStatus { status } => Ok(status),
            other => Err(unexpected("host_forwarding_status", &other)),
        }
    }
}

/// Guest port of the runtime.
#[derive(Debug, Clone)]
pub struct GuestAdapter {
    ctx: Weak<AppContext>,
}

fn guest_err(e: impl std::fmt::Display) -> PortError {
    PortError::Unavailable(e.to_string())
}

#[async_trait]
impl GuestPort for GuestAdapter {
    async fn update_alias(&self, update: &AliasUpdate) -> Result<(), PortError> {
        let ctx = up(&self.ctx)?;
        // The proxy area's push of `vop_enrolled4/6` cannot interleave:
        // the tables are claimed under the writer guard, so a push either
        // landed before this write or sees the claim and holds back.
        let l = &ctx.areas.lifecycle;
        let _writer = l.enrolled_tables_writer().await;
        l.claim_enrolled_tables();
        // Link-layer tags of enrolled MACs follow recovery's tables
        // (withdrawn before a fail-open outage empties them).
        crate::areas::proxy_ca_cache::link_layer::before_recovery_tables(&ctx, &update.name).await;
        let c = ctx.ports.guest.client().map_err(guest_err)?;
        c.put_alias(update).await.map_err(failed)
    }

    async fn kill_states(&self, request: &PfKillStates) -> Result<u64, PortError> {
        let ctx = up(&self.ctx)?;
        let body = serde_json::to_value(request).map_err(failed)?;
        let v = ctx
            .ports
            .guest
            .call_json(Method::POST, gpaths::PF_KILL_STATES, Some(&body))
            .await
            .map_err(failed)?;
        let r: PfKillStatesResult = serde_json::from_value(v).map_err(failed)?;
        Ok(r.killed)
    }

    async fn import_leases(&self, leases: &Leases) -> Result<(), PortError> {
        let ctx = up(&self.ctx)?;
        let c = ctx.ports.guest.client().map_err(guest_err)?;
        c.import_leases(leases).await.map_err(failed)
    }

    async fn set_cache_admission(&self, enabled: bool) -> Result<(), PortError> {
        let ctx = up(&self.ctx)?;
        let body = serde_json::to_value(CacheAdmission {
            state: if enabled {
                CacheAdmissionState::Allow
            } else {
                CacheAdmissionState::Stop
            },
            since: ctx.clock.now(),
        })
        .map_err(failed)?;
        ctx.ports
            .guest
            .call_json(Method::POST, gpaths::CACHE_ADMISSION, Some(&body))
            .await
            .map(|_| ())
            .map_err(failed)
    }
}

/// Sets the WAN and LAN links of the managed domain.
pub async fn set_links(ctx: &AppState, uuid: Uuid, up: bool) -> Result<(), String> {
    let st = if up { LinkState::Up } else { LinkState::Down };
    for tap in [TAP_WAN, TAP_LAN] {
        ctx.ports
            .hypervisor
            .set_link_state(uuid, tap, st)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

/// True when both forwarding links of a running domain are up.
pub async fn links_up(ctx: &AppState, uuid: Uuid) -> bool {
    let hv = &ctx.ports.hypervisor;
    for tap in [TAP_WAN, TAP_LAN] {
        if !matches!(hv.link_state(uuid, tap).await, Ok(LinkState::Up)) {
            return false;
        }
    }
    true
}

/// Starts the managed domain (its definition keeps the forwarding links
/// down) after force-stopping it when it is still active.
pub async fn restart_links_down(ctx: &AppState, uuid: Uuid, attempt: u32) -> Result<(), String> {
    let hv = &ctx.ports.hypervisor;
    let state = hv.domain_state(uuid).await.map_err(|e| e.to_string())?;
    if state.is_active() {
        super::vm::shutdown(
            ctx,
            uuid,
            Some(&StopAuthorization::AutomaticRecovery { attempt }),
        )
        .await?;
    }
    hv.start(uuid).await.map_err(|e| e.to_string())?;
    if let Err(e) = set_links(ctx, uuid, false).await {
        tracing::warn!(error = %e, "links could not be confirmed down after start");
    }
    Ok(())
}

/// VM port of the runtime.
#[derive(Debug, Clone)]
pub struct VmAdapter {
    ctx: Weak<AppContext>,
}

impl VmAdapter {
    fn target(&self) -> Result<(AppState, Uuid), PortError> {
        let ctx = up(&self.ctx)?;
        let uuid = support::vm_uuid(&ctx)
            .ok_or_else(|| PortError::Unavailable("the VM is not defined".into()))?;
        Ok((ctx, uuid))
    }
}

#[async_trait]
impl VmPort for VmAdapter {
    async fn restart_links_down(&self) -> Result<(), PortError> {
        let (ctx, uuid) = self.target()?;
        capabilities::guest_lost(&ctx, "VM restarting");
        restart_links_down(&ctx, uuid, 0).await.map_err(failed)
    }

    async fn set_links(&self, up: bool) -> Result<(), PortError> {
        let (ctx, uuid) = self.target()?;
        let state = ctx
            .ports
            .hypervisor
            .domain_state(uuid)
            .await
            .map_err(failed)?;
        if !state.is_active() {
            // A stopped domain forwards nothing; links come up with the
            // next start, always down.
            return if up {
                Err(PortError::Failed("the VM is not running".into()))
            } else {
                Ok(())
            };
        }
        set_links(&ctx, uuid, up).await.map_err(failed)
    }

    async fn verify_routing(&self) -> Result<bool, PortError> {
        let (ctx, uuid) = self.target()?;
        if !links_up(&ctx, uuid).await {
            return Ok(false);
        }
        let c = ctx.ports.guest.client().map_err(guest_err)?;
        let h = c.health().await.map_err(failed)?;
        Ok(ctx.ports.guest.is_current(&c) && h.pf_enabled)
    }
}

/// The `restart_attempt` table through the shared database handle.
#[derive(Debug, Clone)]
pub struct DbRestartStore(pub crate::db::Db);

impl RestartStore for DbRestartStore {
    fn record_attempt(&mut self, at: UtcTimestamp, reason: &str) -> VirtResult<()> {
        self.0.with(|d| RestartStore::record_attempt(d, at, reason))
    }
    fn count_attempts(&self, now: UtcTimestamp, window: Duration) -> VirtResult<u32> {
        self.0
            .with(|d: &mut Database| RestartStore::count_attempts(d, now, window))
    }
    fn mark_open_failed(&mut self) -> VirtResult<()> {
        self.0.with(RestartStore::mark_open_failed)
    }
    fn mark_healthy(&mut self) -> VirtResult<()> {
        self.0.with(RestartStore::mark_healthy)
    }
    fn unsuccessful_streak(&self) -> VirtResult<u32> {
        self.0
            .with(|d: &mut Database| RestartStore::unsuccessful_streak(d))
    }
    fn prune(&mut self, before: UtcTimestamp) -> VirtResult<()> {
        self.0.with(|d| RestartStore::prune(d, before))
    }
    fn clear(&mut self) -> VirtResult<()> {
        self.0.with(RestartStore::clear)
    }
}

/// VM-005 limiter port.
#[derive(Debug)]
pub struct Limiter {
    inner: Mutex<vop_virt::restart_limiter::RestartLimiter<DbRestartStore>>,
}

impl Limiter {
    /// A limiter over the controller database.
    pub fn new(db: crate::db::Db) -> Self {
        Limiter {
            inner: Mutex::new(vop_virt::restart_limiter::RestartLimiter::new(
                DbRestartStore(db),
            )),
        }
    }

    /// True when the persisted streak requires an operator restart.
    pub fn requires_intervention(&self) -> Result<bool, String> {
        self.inner
            .lock()
            .requires_intervention()
            .map_err(|e| e.to_string())
    }

    /// Clears the attempt history (operator restart after the limit).
    pub fn reset(&self) -> Result<(), String> {
        self.inner
            .lock()
            .operator_reset()
            .map_err(|e| e.to_string())
    }
}

#[async_trait]
impl RestartLimiter for Limiter {
    async fn try_begin(&self, now: UtcTimestamp, reason: &str) -> Result<RestartPermit, PortError> {
        match self.inner.lock().on_failure(now, reason).map_err(failed)? {
            RestartDecision::Restart { attempt } => Ok(RestartPermit::Allowed { attempt }),
            RestartDecision::Exhausted { .. } => Ok(RestartPermit::LimitReached),
        }
    }

    async fn record_outcome(&self, _now: UtcTimestamp, success: bool) -> Result<(), PortError> {
        if success {
            self.inner.lock().on_healthy().map_err(failed)?;
        }
        Ok(())
    }
}

/// Event sink of the runtime.
#[derive(Debug, Clone)]
pub struct Sink {
    ctx: Weak<AppContext>,
}

#[async_trait]
impl EventSink for Sink {
    async fn emit(&self, event: &RecoveryEvent) -> Result<(), PortError> {
        let ctx = up(&self.ctx)?;
        match event {
            RecoveryEvent::Alarm(a) => {
                ctx.state
                    .raise_alarm(&a.code, a.severity, a.component, &a.message);
            }
            RecoveryEvent::AlarmCleared { code } => {
                ctx.state.clear_alarm(code);
            }
            other => tracing::info!(event = ?other, "recovery"),
        }
        Ok(())
    }

    async fn record_failure_event(&self, record: &FailureEventRecord) -> Result<(), PortError> {
        let ctx = up(&self.ctx)?;
        store::upsert_failure_event(&ctx.db, &record.to_row()).map_err(|e| failed(e.message))
    }

    async fn set_config_changes_blocked(
        &self,
        blocked: bool,
        reason: &str,
    ) -> Result<(), PortError> {
        let ctx = up(&self.ctx)?;
        *ctx.areas.lifecycle.config_block.write() = blocked.then(|| reason.to_owned());
        Ok(())
    }
}

fn table(t: &vop_network::NftTable) -> NftTable {
    NftTable {
        table: t.name.clone(),
        ruleset: t.ruleset.clone(),
    }
}

/// The boot guard and its release for `nics`.
pub fn guard_tables(nics: &HostNics) -> Result<(NftTable, NftTable), String> {
    let on = vop_network::nft::boot_guard_on(nics).map_err(|e| e.to_string())?;
    let off = vop_network::nft::boot_guard_off().map_err(|e| e.to_string())?;
    Ok((table(&on), table(&off)))
}

/// Loads the boot guard (approval-exempt, design 4.4).
pub async fn boot_guard_on(ctx: &AppState, nics: &HostNics) -> Result<(), String> {
    let (on, _) = guard_tables(nics)?;
    support::priv_call(
        ctx,
        PrivOp::NftApply {
            table: on.table,
            ruleset: on.ruleset,
        },
    )
    .await
    .map(|_| ())
}

/// Removes the boot guard.
pub async fn boot_guard_off(ctx: &AppState) -> Result<(), String> {
    let off = vop_network::nft::boot_guard_off().map_err(|e| e.to_string())?;
    support::priv_call(ctx, off.priv_op()).await.map(|_| ())
}

/// The route guard `inet vopnsense_failclosed` (HW-04): the host does not
/// route to or from br-wan, br-lan, their VLAN devices, vop-ppp0 or
/// vopmgmt0, whatever the forwarding sysctls say.
pub fn route_guard_table() -> Result<NftTable, String> {
    vop_network::nft::route_guard()
        .map(|t| table(&t))
        .map_err(|e| e.to_string())
}

/// Loads the route guard (approval-exempt; the helper persists it to
/// `/etc/nftables.d/vopnsense_failclosed.nft`, which the boot-guard unit
/// and the helper's start load again at boot).
pub async fn route_guard_on(ctx: &AppState) -> Result<(), String> {
    let on = vop_network::nft::route_guard().map_err(|e| e.to_string())?;
    support::priv_call(ctx, on.priv_op()).await.map(|_| ())
}

/// The helper's host forwarding state (`HostForwardingStatus`, read-only,
/// approval-exempt): guards loaded, fallback table, forwarding sysctls.
pub async fn forwarding_status(ctx: &AppState) -> Result<HostForwardingStatus, String> {
    match support::priv_call(ctx, PrivOp::HostForwardingStatus).await? {
        PrivOutput::ForwardingStatus { status } => Ok(status),
        other => Err(unexpected("host_forwarding_status", &other).to_string()),
    }
}

/// Loads the route guard when the helper reports it missing, unless the
/// fail-open fallback table is loaded (the fallback removes the guard
/// while it routes and loads it again when it is deactivated; a guard
/// loaded behind it would drop everything it routes). Returns whether the
/// guard was loaded. [`super::vm::bring_up`] calls it, so a controller
/// start loads the guard on an installation activated before the guard
/// existed, and after `nft flush ruleset` (a stop or restart of
/// `nftables.service`) removed it. It never touches the boot guard.
pub async fn ensure_route_guard(ctx: &AppState) -> Result<bool, String> {
    let s = forwarding_status(ctx).await?;
    if s.route_guard_loaded || s.fallback_loaded {
        return Ok(false);
    }
    route_guard_on(ctx).await?;
    Ok(true)
}

/// True when the boot guard is loaded and no fail-open fallback is: a
/// running VM that is adopted then forwards nothing until someone releases
/// the guard. It was loaded by a helper that restarted without its release
/// marker, or by an earlier controller run that ended before the release.
/// An unreadable state counts as "no" (nothing is released blindly).
pub async fn boot_guard_blocks(ctx: &AppState) -> bool {
    match forwarding_status(ctx).await {
        Ok(s) => {
            let blocks = s.boot_guard_loaded && !s.fallback_loaded;
            if blocks {
                tracing::warn!(
                    "the running VM was found behind the boot guard; it is released once the guest is verified healthy"
                );
            }
            blocks
        }
        Err(e) => {
            tracing::warn!(error = %e, "boot guard state unknown; left as it is");
            false
        }
    }
}

/// Removes the route guard and its persisted file.
pub async fn route_guard_off(ctx: &AppState) -> Result<(), String> {
    let off = vop_network::nft::route_guard_off().map_err(|e| e.to_string())?;
    support::priv_call(ctx, off.priv_op()).await.map(|_| ())
}

fn recovery_config(
    ctx: &AppState,
    cfg: &DesiredConfig,
    nics: &HostNics,
    boot: bool,
) -> Result<RecoveryConfig, String> {
    let (bg, bn) = guard_tables(nics)?;
    let t = ctx.areas.lifecycle.tuning().recovery;
    let mut rc = RecoveryConfig::from_desired(cfg, bg, bn, route_guard_table()?);
    rc.retry_backoff_ms = t.retry_backoff_ms;
    rc.inspection_recovery_hold_ms = t.inspection_recovery_hold_ms;
    rc.restart_success_window_ms = t.restart_success_window_ms;
    rc.boot_health_timeout_ms = t.boot_health_timeout_ms;
    rc.inspection_grace_ms = t.inspection_grace_ms;
    rc.exit_verify_deadline_ms = t.exit_verify_deadline_ms;
    rc.start_in_boot = boot;
    rc.validate().map_err(|e| e.to_string())?;
    Ok(rc)
}

fn libvirt_state(s: DomainState) -> VmRunState {
    match s {
        DomainState::Running | DomainState::Blocked => VmRunState::Running,
        DomainState::Paused | DomainState::PmSuspended => VmRunState::Paused,
        DomainState::ShutOff | DomainState::NoState | DomainState::ShuttingDown => {
            VmRunState::ShutOff
        }
        DomainState::Crashed => VmRunState::Crashed,
        DomainState::Unknown => VmRunState::Unknown,
    }
}

/// A successful libvirt query verifies the hypervisor. Only a definite
/// domain state verifies or fails the VM. Sampling never drives recovery
/// transitions or consumes expected stops.
pub(crate) fn observe_domain(
    ctx: &AppState,
    runtime: &tokio::sync::watch::Receiver<RecoveryStatus>,
    state: Option<DomainState>,
) {
    use vop_domain::capability::CapabilityId;

    // A slow probe can outlive the runtime it was taken for.
    if !ctx
        .areas
        .lifecycle
        .subscribe_recovery()
        .is_some_and(|active| active.same_channel(runtime))
    {
        return;
    }
    capabilities::mark(ctx, CapabilityId::Hypervisor, true, "libvirt answers");
    match state {
        None | Some(DomainState::Unknown | DomainState::NoState) => {}
        Some(state) => capabilities::mark(
            ctx,
            CapabilityId::Vm,
            libvirt_state(state) == VmRunState::Running,
            &format!("libvirt domain state: {state:?}"),
        ),
    }
}

/// Applies a recovery status to the state service and the area flags.
pub fn apply_status(ctx: &AppState, s: &RecoveryStatus) {
    let l = &ctx.areas.lifecycle;
    *l.status.write() = Some(s.clone());
    {
        // The latest published status, not `s` (which may predate a claim
        // made by the guest port since): the runtime publishes the status
        // that owns the tables before it dispatches their writes, so any
        // status read after a claim still owns them until the outage ends.
        let _g = l.owns_lock.lock();
        let owns = l
            .recovery
            .read()
            .as_ref()
            .map_or(s.owns_enrolled_tables, |h| {
                h.status.borrow().owns_enrolled_tables
            });
        l.owns_enrolled
            .store(owns, std::sync::atomic::Ordering::SeqCst);
    }
    super::refresh_unrecoverable(ctx);
    ctx.state.set_failure(s.active_failure.clone());
    ctx.state.set_recovering(s.recovering.clone());
    ctx.state.set_failure_policy(s.selected_policy);
    if s.phase != RecoveryPhase::Boot {
        ctx.state.set_phase(LifecyclePhase::Starting, None);
    }
}

/// Starts (or restarts) the recovery runtime for `cfg`. `boot`: the boot
/// guard is on and the VM was just started with its links down (or was
/// found running behind the guard); recovery raises the links and releases the guard once the guest is verified.
pub async fn start(ctx: &AppState, cfg: &DesiredConfig, boot: bool) -> Result<(), String> {
    stop(ctx);
    let nics = support::host_nics(ctx, cfg).await?;
    let rc = recovery_config(ctx, cfg, &nics, boot)?;
    let tuning = ctx.areas.lifecycle.tuning();
    let clock: Arc<dyn Clock> = tuning
        .recovery_clock
        .clone()
        .unwrap_or_else(|| Arc::new(vop_recovery::sys::TokioClock::new()));
    let engine = RecoveryEngine::new(rc, clock.now());
    let weak = Arc::downgrade(ctx);
    let ports = Ports {
        privileged: Arc::new(HelperPort { ctx: weak.clone() }),
        guest: Arc::new(GuestAdapter { ctx: weak.clone() }),
        vm: Arc::new(VmAdapter { ctx: weak.clone() }),
        limiter: ctx.areas.lifecycle.limiter(ctx),
        sink: Arc::new(Sink { ctx: weak.clone() }),
    };
    let opts = RuntimeOptions {
        tick: tuning.recovery.tick,
        action_timeout: tuning.recovery.action_timeout,
        ..RuntimeOptions::default()
    };
    let (handle, join) = RecoveryRuntime::new(engine, ports, clock, opts).spawn();
    let mut rx = handle.status.clone();
    let events = handle.events.clone();
    // The new engine starts with an empty enrolled set: hand it the
    // current one before any health input can reach it, so an outage
    // detected at start (an already-failed guest) blocks or routes the
    // enrolled clients (FAIL-003/005). The current set is the one the
    // proxy area last forwarded in this process, else the one the previous
    // controller run persisted (what the guest's persisted
    // `vop_enrolled4/6` hold; at process start the proxy area has not
    // classified yet), else a classification of the guest's leases read
    // now. Under the forward lock until the runtime is installed: a set
    // forwarded meanwhile waits and then reaches this runtime.
    let l = &ctx.areas.lifecycle;
    let forward = l.forward_lock.lock().await;
    let set = match l.load_enrolled(ctx) {
        Some(set) => Some(set),
        None => {
            let set = crate::areas::proxy_ca_cache::clients::enrolled_now(ctx).await;
            if let Some(s) = &set {
                l.remember_enrolled(ctx, s);
            }
            set
        }
    };
    if let Some(set) = set {
        let _ = events.send(Event::EnrolledChanged(set)).await;
    } else {
        tracing::warn!(
            "recovery starts without an enrolled set (none forwarded or persisted yet, guest leases not readable); an inspection outage before the first classification does not block or route the enrolled clients"
        );
    }
    apply_status(ctx, &rx.borrow());
    *l.recovery.write() = Some(handle);
    drop(forward);
    let initial = rx.clone();
    let w = weak.clone();
    let watcher = tokio::spawn(async move {
        while rx.changed().await.is_ok() {
            let s = rx.borrow_and_update().clone();
            let Some(ctx) = w.upgrade() else { break };
            if !ctx
                .areas
                .lifecycle
                .subscribe_recovery()
                .is_some_and(|active| active.same_channel(&rx))
            {
                break;
            }
            apply_status(&ctx, &s);
        }
    });
    let runtime = tokio::spawn(async move {
        let summary = join.await;
        tracing::info!(?summary, "recovery runtime ended");
    });
    ctx.areas.lifecycle.spawn_task(watcher);
    ctx.areas.lifecycle.spawn_task(runtime);
    // Initial libvirt state (the pump reports only transitions).
    if let Some(uuid) = support::vm_uuid(ctx) {
        let observed = ctx.ports.hypervisor.domain_state(uuid).await;
        if let Ok(state) = observed {
            observe_domain(ctx, &initial, Some(state));
        }
        let _ = events
            .send(Event::Libvirt(LibvirtEvent {
                state: libvirt_state(observed.unwrap_or(DomainState::Unknown)),
                expected: true,
                detail: "initial state".into(),
            }))
            .await;
    }
    if cfg.failure.policy == FailurePolicy::FailOpen {
        render_fallback(ctx, cfg).await;
    }
    Ok(())
}

/// Stops the recovery runtime (the background feeders keep running and
/// find no runtime).
pub fn stop(ctx: &AppState) {
    let l = &ctx.areas.lifecycle;
    if let Some(handle) = l.recovery.write().take() {
        let mut draining = l.draining.lock();
        draining.retain(|rx| rx.has_changed().is_ok());
        draining.push(handle.status);
    }
    *l.status.write() = None;
    l.owns_enrolled
        .store(false, std::sync::atomic::Ordering::SeqCst);
}

/// The runtime closes its status channel after the last queued action
/// finishes. Keep receivers across timeouts so a retry cannot race an old
/// restart or fallback activation.
pub(super) async fn stop_and_wait(ctx: &AppState) -> Result<(), String> {
    let l = &ctx.areas.lifecycle;
    stop(ctx);
    let pending = l.draining.lock().clone();
    tokio::time::timeout(l.tuning().shutdown_timeout, async move {
        for mut rx in pending {
            while rx.changed().await.is_ok() {}
        }
    })
    .await
    .map_err(|_| {
        "Automatic recovery is still finishing. Retry restoration once it has stopped.".to_owned()
    })?;
    l.draining.lock().retain(|rx| rx.has_changed().is_ok());
    Ok(())
}

/// Marks the fallback capability failed and raises the profile alarm.
fn fallback_failed(ctx: &AppState, reason: &str) {
    tracing::warn!(reason, "fail-open fallback path is not usable");
    ctx.state.raise_alarm(
        "fallback-profile",
        vop_domain::alarm::AlarmSeverity::Warning,
        vop_domain::security::Component::Fallback,
        &format!("the fail-open fallback path is not usable: {reason}"),
    );
    capabilities::mark(
        ctx,
        vop_domain::capability::CapabilityId::Fallback,
        false,
        reason,
    );
}

/// Renders, stores and validates the fail-open fallback profile and
/// announces it to recovery (design 13.3: pre-rendered, refreshed
/// periodically). FAIL-001: the profile counts as operational only after
/// the privileged helper's dry run (`FallbackValidate`: profile checks,
/// `nft -c`, `dnsmasq --test`, pppd for PPPoE) passed; every failure marks
/// the capability failed (it is mandatory under fail-open) and only a
/// validated profile is announced.
pub async fn render_fallback(ctx: &AppState, cfg: &DesiredConfig) -> Option<String> {
    let root = ctx.runtime_root()?;
    let uuid = support::vm_uuid(ctx)?;
    let nics = match support::host_nics(ctx, cfg).await {
        Ok(n) => n,
        Err(e) => {
            fallback_failed(ctx, &format!("host NICs unknown: {e}"));
            return None;
        }
    };
    let leases = match ctx.ports.guest.client() {
        Ok(c) => c.leases().await.unwrap_or_default(),
        Err(_) => Leases::default(),
    };
    let macs = vop_virt::domain_xml::NicMacs::generated(uuid, cfg.wan.mac);
    let fctx = vop_network::FallbackContext {
        nics,
        guest_wan_mac: macs.wan,
        guest_lan_mac: macs.lan,
        probe_port: None,
        now: ctx.clock.now(),
    };
    let profile = match vop_network::render_fallback_profile(cfg, &leases, &fctx) {
        Ok(p) => p,
        Err(e) => {
            fallback_failed(ctx, &format!("profile could not be rendered: {e}"));
            return None;
        }
    };
    use vop_network::sys::profile_store::ProfileStore;
    let store = vop_network::sys::profile_store::FsProfileStore::new(root.path());
    if let Err(e) = store.save(&profile) {
        fallback_failed(ctx, &format!("profile could not be stored: {e}"));
        return None;
    }
    let id = profile.profile_id.clone();
    if let Err(e) = support::priv_call(
        ctx,
        vop_contracts::privileged::PrivOp::FallbackValidate {
            profile_id: id.clone(),
        },
    )
    .await
    {
        fallback_failed(ctx, &format!("profile {id} failed validation: {e}"));
        return None;
    }
    ctx.state.clear_alarm("fallback-profile");
    *ctx.areas.lifecycle.fallback_profile.write() = Some(id.clone());
    capabilities::mark(
        ctx,
        vop_domain::capability::CapabilityId::Fallback,
        true,
        "fallback profile rendered and validated by the privileged helper",
    );
    ctx.areas
        .lifecycle
        .send(Event::FallbackProfileReady {
            profile_id: id.clone(),
        })
        .await;
    Some(id)
}

/// libvirt does not replay events missed during a disconnect. Sample the
/// domain after subscribing, and between retries if the stream stays down.
/// An ambiguous answer is not evidence of a crash.
async fn reconcile_domain(ctx: &AppState) {
    let l = &ctx.areas.lifecycle;
    let Some(runtime) = l.subscribe_recovery() else {
        return;
    };
    let Some(uuid) = support::vm_uuid(ctx) else {
        return;
    };
    let state = match ctx.ports.hypervisor.domain_state(uuid).await {
        Err(_) | Ok(DomainState::NoState | DomainState::Unknown | DomainState::ShuttingDown) => {
            return;
        }
        Ok(state) => libvirt_state(state),
    };
    let events = l
        .recovery
        .read()
        .as_ref()
        .filter(|h| h.status.same_channel(&runtime))
        .map(|h| h.events.clone());
    let Some(events) = events else { return };
    let running = state == VmRunState::Running;
    // The actual stop event may already be queued on the new stream.
    // Only that event should consume the expected-stop marker.
    let expected = running
        || (state == VmRunState::ShutOff
            && l.expected_stops
                .lock()
                .iter()
                .any(|t| *t >= std::time::Instant::now()));
    let detail = format!("libvirt state after subscription attempt: {state:?}");
    if !expected {
        capabilities::guest_lost(ctx, &detail);
    }
    capabilities::mark(
        ctx,
        vop_domain::capability::CapabilityId::Vm,
        running,
        &detail,
    );
    let _ = events
        .send(Event::Libvirt(LibvirtEvent {
            state,
            expected,
            detail,
        }))
        .await;
}

/// libvirt event pump: forwards transitions of the managed domain.
pub async fn libvirt_pump(ctx: Weak<AppContext>) {
    loop {
        let Some(c) = ctx.upgrade() else { return };
        let resub = c.areas.lifecycle.tuning().libvirt_resubscribe;
        let stream = c.ports.hypervisor.events().await;
        reconcile_domain(&c).await;
        drop(c);
        let mut stream = match stream {
            Ok(s) => s,
            Err(e) => {
                tracing::warn!(error = %e, "libvirt events unavailable");
                tokio::time::sleep(resub).await;
                continue;
            }
        };
        while let Some(ev) = stream.next().await {
            let Some(c) = ctx.upgrade() else { return };
            if ev.domain != vop_virt::domain_xml::DOMAIN_NAME {
                continue;
            }
            let Some(t) = ev.transition() else { continue };
            let lev = match t {
                ObservedTransition::Started | ObservedTransition::Resumed => LibvirtEvent {
                    state: VmRunState::Running,
                    expected: true,
                    detail: format!("{t:?}"),
                },
                ObservedTransition::Stopped { crashed } => {
                    let expected = !crashed && c.areas.lifecycle.take_expected_stop();
                    if !expected {
                        capabilities::guest_lost(&c, "VM stopped");
                    }
                    LibvirtEvent {
                        state: if crashed {
                            VmRunState::Crashed
                        } else {
                            VmRunState::ShutOff
                        },
                        expected,
                        detail: if crashed {
                            "crashed".into()
                        } else {
                            "stopped".into()
                        },
                    }
                }
                ObservedTransition::Paused => LibvirtEvent {
                    state: VmRunState::Paused,
                    expected: false,
                    detail: "paused".into(),
                },
                ObservedTransition::WatchdogFired | ObservedTransition::Rebooted => continue,
            };
            capabilities::mark(
                &c,
                vop_domain::capability::CapabilityId::Vm,
                lev.state == VmRunState::Running,
                &lev.detail,
            );
            c.areas.lifecycle.send(Event::Libvirt(lev)).await;
        }
        tokio::time::sleep(resub).await;
    }
}

/// Heartbeat and health feeder (design 13.1): every heartbeat interval a
/// `/v1/health` call with the heartbeat timeout; every `health_every`
/// heartbeats the service health is forwarded too. Capabilities are
/// verified from the same observations.
pub async fn health_feeder(ctx: Weak<AppContext>) {
    let mut n: u32 = 0;
    loop {
        let Some(c) = ctx.upgrade() else { return };
        let t = c.areas.lifecycle.tuning();
        if c.areas.lifecycle.recovery.read().is_some() {
            n = n.wrapping_add(1);
            feed_once(&c, &t, n).await;
        }
        drop(c);
        tokio::time::sleep(t.heartbeat).await;
    }
}

async fn feed_once(c: &AppState, t: &super::Tuning, n: u32) {
    let l = &c.areas.lifecycle;
    let Some(runtime) = l.subscribe_recovery() else {
        return;
    };
    let client = c.ports.guest.client().ok();
    let health = match &client {
        Some(client) => tokio::time::timeout(t.heartbeat_timeout, client.health())
            .await
            .ok()
            .and_then(Result::ok),
        None => None,
    };
    // A slow response can outlive both a guest connection and an entire
    // recovery runtime. Never send it to the replacement or mark the new
    // guest healthy. Do not keep the old runtime alive during the probe.
    let current = || {
        let same_guest = match &client {
            Some(client) => c.ports.guest.is_current(client),
            None => !c.ports.guest.is_connected(),
        };
        l.recovery
            .read()
            .as_ref()
            .filter(|h| same_guest && h.status.same_channel(&runtime))
            .map(|h| h.events.clone())
    };
    let Some(events) = current() else { return };
    if events
        .send(Event::Heartbeat {
            ok: health.is_some(),
        })
        .await
        .is_err()
    {
        return;
    }
    drop(events);
    match health {
        Some(h) => {
            let links = match support::vm_uuid(c) {
                Some(u) => links_up(c, u).await,
                None => false,
            };
            let Some(events) = current() else { return };
            capabilities::heartbeat(c, true);
            capabilities::from_guest_health(c, &h, links);
            capabilities::mark(
                c,
                vop_domain::capability::CapabilityId::Wan,
                links,
                if links {
                    "WAN link up"
                } else {
                    "WAN link down"
                },
            );
            capabilities::mark(
                c,
                vop_domain::capability::CapabilityId::Lan,
                links,
                if links {
                    "LAN link up"
                } else {
                    "LAN link down"
                },
            );
            if n.is_multiple_of(t.health_every.max(1)) {
                let _ = events.send(Event::GuestHealth(Box::new(h))).await;
            }
        }
        None if current().is_some() => capabilities::heartbeat(c, false),
        None => {}
    }
}

/// Periodic fallback profile refresh while fail-open is selected.
pub async fn fallback_renderer(ctx: Weak<AppContext>) {
    loop {
        let Some(c) = ctx.upgrade() else { return };
        let every = c.areas.lifecycle.tuning().fallback_render;
        if c.areas.lifecycle.recovery.read().is_some()
            && let Some((_, cfg)) = support::applied(&c)
            && cfg.failure.policy == FailurePolicy::FailOpen
        {
            render_fallback(&c, &cfg).await;
        }
        drop(c);
        tokio::time::sleep(every).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppContext;
    use crate::areas::lifecycle::fakes;
    use crate::areas::lifecycle::ports::Provisioner;

    fn isolated_runtime() -> (
        vop_recovery::RecoveryHandle,
        tokio::sync::mpsc::Receiver<Event>,
    ) {
        let status = RecoveryEngine::new(
            RecoveryConfig::default(),
            vop_recovery::Stamp {
                mono_ms: 0,
                utc: UtcTimestamp::from_millis(0),
            },
        )
        .status();
        let (events, receiver) = tokio::sync::mpsc::channel(4);
        let (_, status) = tokio::sync::watch::channel(status);
        (vop_recovery::RecoveryHandle { events, status }, receiver)
    }

    #[tokio::test]
    async fn libvirt_stats_refresh_capabilities_without_replaying_events() {
        use crate::wiring::metrics;
        use vop_domain::capability::{CapStatus, CapabilityId};

        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let l = &ctx.areas.lifecycle;
        let uuid = Uuid::new_v4();
        l.store(ctx)
            .update(|p| {
                p.vm = Some(store::VmRecord {
                    uuid,
                    install_id: Uuid::new_v4(),
                })
            })
            .expect("vm");
        capabilities::register(ctx, &crate::testkit::valid_config());
        let (runtime, mut events) = isolated_runtime();
        *l.recovery.write() = Some(runtime);
        app.hypervisor.add_foreign_domain(
            vop_virt::domain_xml::DOMAIN_NAME,
            uuid,
            DomainState::Running,
        );
        let cap = |id| ctx.state.capability(id).expect("registered");
        let window = crate::state::DEFAULT_HEALTH_TICK_MS + vop_domain::state::FRESHNESS_GRACE_MS;
        for state in [DomainState::Running, DomainState::Blocked] {
            app.clock.advance_ms(window + 1);
            app.hypervisor.set_state(uuid, state);
            metrics::tick(ctx).await;
            for id in [CapabilityId::Hypervisor, CapabilityId::Vm] {
                assert!(cap(id).is_fresh_verified(ctx.clock.now(), window));
            }
        }

        app.clock.advance_ms(window + 1);
        app.hypervisor
            .fail_next("domstats", 1, "libvirt unavailable");
        metrics::tick(ctx).await;
        assert!(!cap(CapabilityId::Hypervisor).is_fresh_verified(ctx.clock.now(), window));
        app.hypervisor.set_state(uuid, DomainState::Unknown);
        metrics::tick(ctx).await;
        assert!(cap(CapabilityId::Hypervisor).is_fresh_verified(ctx.clock.now(), window));
        assert!(!cap(CapabilityId::Vm).is_fresh_verified(ctx.clock.now(), window));
        app.hypervisor.set_state(uuid, DomainState::Paused);
        metrics::tick(ctx).await;
        assert_eq!(cap(CapabilityId::Vm).status, CapStatus::Failed);
        assert!(events.try_recv().is_err());

        let old = l.subscribe_recovery().expect("runtime");
        *l.recovery.write() = Some(isolated_runtime().0);
        observe_domain(ctx, &old, Some(DomainState::Running));
        assert_eq!(cap(CapabilityId::Vm).status, CapStatus::Failed);
    }

    #[tokio::test]
    async fn missing_libvirt_events_are_reconciled_only_on_definite_evidence() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        let l = &ctx.areas.lifecycle;
        let uuid = Uuid::new_v4();
        l.store(ctx)
            .update(|p| {
                p.vm = Some(store::VmRecord {
                    uuid,
                    install_id: Uuid::new_v4(),
                })
            })
            .expect("vm");
        let (runtime, mut events) = isolated_runtime();
        *l.recovery.write() = Some(runtime);
        app.hypervisor.add_foreign_domain(
            vop_virt::domain_xml::DOMAIN_NAME,
            uuid,
            DomainState::Running,
        );
        app.hypervisor
            .fail_next("domain_state", 1, "temporary virsh error");
        reconcile_domain(ctx).await;
        for state in [
            DomainState::Unknown,
            DomainState::NoState,
            DomainState::ShuttingDown,
        ] {
            app.hypervisor.set_state(uuid, state);
            reconcile_domain(ctx).await;
        }
        assert!(events.try_recv().is_err());
        for (state, expected) in [
            (DomainState::Running, true),
            (DomainState::ShutOff, false),
            (DomainState::Paused, false),
            (DomainState::Crashed, false),
            (DomainState::ShutOff, true),
        ] {
            if state == DomainState::ShutOff && expected {
                l.expect_stop();
            }
            app.hypervisor.set_state(uuid, state);
            reconcile_domain(ctx).await;
            let Event::Libvirt(ev) = events.try_recv().expect("observed state") else {
                unreachable!()
            };
            assert_eq!(ev.state, libvirt_state(state));
            assert_eq!(ev.expected, expected);
        }
        assert!(
            l.take_expected_stop(),
            "queued events still consume their own marker"
        );
        stop(ctx);
        reconcile_domain(ctx).await;
        assert!(events.try_recv().is_err());
    }

    #[tokio::test]
    async fn a_previous_connection_or_runtime_cannot_report_guest_health() {
        use vop_domain::capability::CapabilityId;
        use wiremock::{Mock, MockServer, ResponseTemplate, matchers::method};

        for replace_guest in [true, false] {
            let dir = tempfile::tempdir().expect("tmp");
            let app = AppContext::fake(dir.path()).expect("fake");
            let ctx = &app.ctx;
            let l = &ctx.areas.lifecycle;
            let (old, mut previous) = isolated_runtime();
            *l.recovery.write() = Some(old);
            let (next, mut replacement) = isolated_runtime();
            let server = MockServer::start().await;
            let base = reqwest::Url::parse(&server.uri()).expect("url");
            let http = reqwest::Client::new();
            ctx.ports.guest.set(base.clone(), http.clone());
            let c = ctx.clone();
            Mock::given(method("GET"))
                .respond_with(move |_: &wiremock::Request| {
                    if replace_guest {
                        c.ports.guest.set(base.clone(), http.clone());
                    } else {
                        *c.areas.lifecycle.recovery.write() = Some(next.clone());
                    }
                    ResponseTemplate::new(200).set_body_json(fakes::healthy_guest())
                })
                .up_to_n_times(1)
                .expect(1)
                .mount(&server)
                .await;
            Mock::given(method("GET"))
                .respond_with(ResponseTemplate::new(200).set_body_json(fakes::healthy_guest()))
                .mount(&server)
                .await;
            let tuning = super::super::Tuning::fast();
            let before = ctx.state.capability(CapabilityId::GuestAgent);
            feed_once(ctx, &tuning, 1).await;
            assert_eq!(ctx.state.capability(CapabilityId::GuestAgent), before);
            assert!(previous.try_recv().is_err());
            assert!(replacement.try_recv().is_err());
            feed_once(ctx, &tuning, 2).await;
            let active = if replace_guest {
                &mut previous
            } else {
                &mut replacement
            };
            assert!(matches!(
                active.try_recv(),
                Ok(Event::Heartbeat { ok: true })
            ));
            assert!(matches!(active.try_recv(), Ok(Event::GuestHealth(_))));
        }
    }

    #[tokio::test]
    async fn a_set_forwarded_while_a_runtime_starts_reaches_it() {
        let dir = tempfile::tempdir().expect("tmp");
        let h = fakes::Harness::new(dir.path(), crate::app::Mode::Normal)
            .await
            .expect("harness");
        let cfg = crate::testkit::valid_config();
        let op = h
            .activate(&dir.path().join("root"), cfg.clone())
            .await
            .expect("activate");
        assert_eq!(
            op.state,
            vop_domain::operation::OperationState::Succeeded,
            "{op:?}"
        );
        let ctx = h.ctx().clone();
        let l = &ctx.areas.lifecycle;
        let set = |ip: &str| vop_recovery::EnrolledSet {
            v4: vec![ip.parse().expect("v4")],
            v6: Vec::new(),
        };
        assert!(l.enrolled_changed(&ctx, set("192.168.1.10/32")).await);
        // A forward waits while a runtime is being installed (`start`
        // holds the lock from reading the set until the handle is in
        // place), then reaches the installed runtime.
        let guard = l.forward_lock.lock().await;
        let pending = {
            let ctx = ctx.clone();
            let s = set("192.168.1.11/32");
            tokio::spawn(async move { ctx.areas.lifecycle.enrolled_changed(&ctx, s).await })
        };
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        assert!(!pending.is_finished());
        assert_eq!(l.last_enrolled(), Some(set("192.168.1.10/32")));
        drop(guard);
        assert!(pending.await.expect("join"), "delivered");
        // A runtime started concurrently with a forward ends up with the
        // newest set, whichever goes first.
        let newest = set("192.168.1.12/32");
        let (started, _) = tokio::join!(start(&ctx, &cfg, false), async {
            tokio::task::yield_now().await;
            ctx.areas
                .lifecycle
                .enrolled_changed(&ctx, newest.clone())
                .await
        });
        started.expect("started");
        h.fakes
            .guest
            .set_service(vop_contracts::guest::GuestServiceName::Squid, false);
        assert!(
            h.until(20, |h| h
                .last_alias("vop_inspect_down4")
                .is_some_and(|a| a.entries == newest.all()))
                .await,
            "{:?}",
            h.fakes.guest.aliases()
        );
        ctx.areas.lifecycle.stop();
    }

    #[tokio::test]
    async fn route_guard_is_loaded_only_when_missing_outside_fail_open() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let _f = fakes::install(&ctx).await.expect("fakes");
        let loads = || {
            app.privileged
                .requests()
                .iter()
                .filter(|r| {
                    matches!(&r.op, PrivOp::NftApply { table, ruleset }
                        if table == vop_contracts::privileged::NFT_ROUTE_GUARD_TABLE
                            && ruleset.contains("chain"))
                })
                .count()
        };
        let status = |boot, fallback, route| {
            app.privileged.script(
                PrivOp::HostForwardingStatus.name(),
                Ok(PrivOutput::ForwardingStatus {
                    status: fakes::forwarding(boot, fallback, route),
                }),
            );
        };
        status(false, false, true);
        assert_eq!(ensure_route_guard(&ctx).await, Ok(false), "loaded");
        status(false, true, false);
        assert_eq!(
            ensure_route_guard(&ctx).await,
            Ok(false),
            "fail-open removed it on purpose"
        );
        assert_eq!(loads(), 0);
        status(false, false, false);
        assert_eq!(ensure_route_guard(&ctx).await, Ok(true), "missing");
        assert_eq!(loads(), 1);
        // The boot guard is never part of it.
        assert!(app.privileged.requests().iter().all(|r| !matches!(
            &r.op,
            PrivOp::NftApply { table, .. } if table == vop_contracts::privileged::NFT_BOOT_GUARD_TABLE
        )));
        // An answer that is not a status: an error, nothing loaded.
        assert!(ensure_route_guard(&ctx).await.is_err());
        assert_eq!(loads(), 1);
    }

    #[tokio::test]
    async fn adapters_without_runtime() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let f = fakes::install(&ctx).await.expect("fakes");
        let w = Arc::downgrade(&ctx);
        let helper = HelperPort { ctx: w.clone() };
        // No applied revision: no policy grant.
        assert!(matches!(
            helper.fallback_activate("p").await,
            Err(PortError::Unavailable(_))
        ));
        assert!(
            helper.fallback_verify().await.is_err(),
            "unscripted answer is not a report"
        );
        fakes::script_helper_queries(&app.privileged, 1);
        assert!(helper.fallback_verify().await.expect("verify").passed());
        assert!(
            helper
                .host_forwarding_status()
                .await
                .expect("status")
                .forwarding_disabled()
        );
        assert!(helper.nft_apply("vopnsense_fallback", "x").await.is_err());
        let off = vop_network::nft::boot_guard_off().expect("off");
        helper
            .nft_apply(&off.name, &off.ruleset)
            .await
            .expect("exempt");
        let guest = GuestAdapter { ctx: w.clone() };
        assert!(guest.import_leases(&Leases::default()).await.is_err());
        let p = crate::areas::lifecycle::fakes::FakeProvisioner::new(Some(&f.guest));
        p.reconnect(
            dir.path(),
            &crate::testkit::valid_config(),
            &ctx.ports.guest,
            &ctx.ports.opn_api,
        )
        .await
        .expect("connect");
        guest
            .import_leases(&Leases::default())
            .await
            .expect("import");
        guest.set_cache_admission(false).await.expect("admission");
        assert_eq!(
            guest
                .kill_states(&PfKillStates {
                    addrs: vec!["10.0.0.0/24".parse().expect("net")]
                })
                .await
                .expect("kill"),
            1
        );
        guest
            .update_alias(&AliasUpdate {
                name: "vop_enrolled4".into(),
                entries: vec![],
                persist: true,
                kill_removed_states: false,
            })
            .await
            .expect("alias");
        assert_eq!(f.guest.admission().len(), 1);
        let vm = VmAdapter { ctx: w.clone() };
        assert!(matches!(
            vm.set_links(true).await,
            Err(PortError::Unavailable(_))
        ));
        let sink = Sink { ctx: w.clone() };
        sink.set_config_changes_blocked(true, "storage")
            .await
            .expect("block");
        assert_eq!(
            ctx.areas.lifecycle.config_changes_blocked().as_deref(),
            Some("storage")
        );
        sink.emit(&RecoveryEvent::Alarm(
            vop_recovery::events::AlarmRequest::new(
                "x",
                vop_domain::alarm::AlarmSeverity::Warning,
                vop_domain::security::Component::Fallback,
                "m",
            ),
        ))
        .await
        .expect("alarm");
        assert!(ctx.state.alarms().iter().any(|a| a.code == "x"));
        sink.emit(&RecoveryEvent::AlarmCleared { code: "x".into() })
            .await
            .expect("clear");
        sink.emit(&RecoveryEvent::RestartRequested {
            automatic: true,
            reason: "x".into(),
        })
        .await
        .expect("other");
        let lim = Limiter::new(ctx.db.clone());
        let now = UtcTimestamp::now();
        for i in 1..=3 {
            assert_eq!(
                lim.try_begin(now, "crash").await.expect("begin"),
                RestartPermit::Allowed { attempt: i }
            );
        }
        assert_eq!(
            lim.try_begin(now, "crash").await.expect("begin"),
            RestartPermit::LimitReached
        );
        lim.record_outcome(now, true).await.expect("healthy");
        lim.record_outcome(now, false).await.expect("noop");
        lim.reset().expect("reset");
        assert_eq!(
            lim.try_begin(now, "crash").await.expect("begin"),
            RestartPermit::Allowed { attempt: 1 }
        );
        for s in [
            DomainState::Running,
            DomainState::Paused,
            DomainState::ShutOff,
            DomainState::Crashed,
            DomainState::Unknown,
        ] {
            let _ = libvirt_state(s);
        }
        drop(ctx);
        drop(app);
        assert!(matches!(
            helper.fallback_verify().await,
            Err(PortError::Unavailable(_))
        ));
    }
}
