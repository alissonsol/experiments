//! Requirements: VM-001, VM-002, VM-003, VM-004, VM-005, FAIL-006, APP-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bf248a-53fb-4205-a2c3-f788303b795b
//!
//! VM controls (design 10): `GET /vm`, `POST /vm/{start,stop,restart,
//! force-stop}`, `GET /vm/console-tail`, `GET /vm/foreign`, the shared
//! bring-up sequence (boot guard → VM with links down → guest link →
//! recovery in boot mode, design 4.4) and the VM-003 foreign hypervisor
//! watch.
//!
//! Every control is an operation in the `Vm` resource domain (APP-004: no
//! concurrent VM transitions). Stops initiated here are announced to the
//! libvirt pump so recovery does not treat them as failures. A forced stop
//! requires the typed phrase `FORCE STOP`. Stop and restart are
//! confirmed by the clients before the request (VM-005: the GUI's
//! confirmation dialog discloses the forwarding interruption;
//! `vopnsensectl` has no VM commands); the shared phrase table
//! (`vop_contracts::confirm`, generated into
//! `ui/shared/src/generated/constants.ts`) defines no typed phrase for
//! them. The optional agent installation requires UPDATE before the
//! restart. After the VM-005 limit a
//! restart clears the attempt history and hands the restart to recovery.

use super::support::{self, invalid_state, step, step_fn};
use super::{capabilities, recovery};
use crate::api::{self, extract::Json as JsonBody, extract::Operator};
use crate::app::{AppContext, AppState};
use crate::confirm;
use crate::error::{ApiFailure, ApiResult};
use crate::ops::{OpSpec, StepError};
use axum::Json;
use axum::extract::State;
use axum::response::Response;
use std::path::Path;
use std::sync::Weak;
use uuid::Uuid;
use vop_contracts::api::{ConsoleTail, ForeignVmReport, VmActionRequest, VmState, VmStatus};
use vop_contracts::errors::ApiErrorCode;
use vop_domain::Bytes;
use vop_domain::alarm::AlarmSeverity;
use vop_domain::capability::{CapStatus, CapabilityId};
use vop_domain::config::{DesiredConfig, VmResources};
use vop_domain::ids::Actor;
use vop_domain::network::MacAddr;
use vop_domain::operation::ResourceDomain;
use vop_domain::security::Component;
use vop_recovery::Event;
use vop_virt::domain_xml::{DomainIdentity, DomainSpec, render_domain_xml};
use vop_virt::identity::DefineOutcome;
use vop_virt::{ConfirmableAction, OperatorConfirmation, ShutdownOutcome, StopAuthorization};

/// Alarm code of a foreign running VM (VM-003).
pub const FOREIGN_VM_ALARM: &str = "foreign-vm";
/// Console lines returned.
pub const CONSOLE_LINES: usize = 200;

/// `GET /vm`.
pub async fn status(State(ctx): State<AppState>) -> ApiResult<Json<VmStatus>> {
    let autostart = support::current_config(&ctx).is_some_and(|c| c.startup.autostart);
    let Some(uuid) = support::vm_uuid(&ctx) else {
        return Ok(Json(VmStatus {
            state: VmState::Undefined,
            vcpus: 0,
            memory: Bytes::ZERO,
            memory_actual: None,
            guest_agent: false,
            uptime_secs: None,
            autostart,
        }));
    };
    let info = ctx
        .ports
        .hypervisor
        .dominfo(uuid)
        .await
        .map_err(|e| ApiFailure::new(ApiErrorCode::ServiceUnavailable, e.to_string()))?;
    let guest_agent = ctx
        .state
        .capability(CapabilityId::GuestAgent)
        .is_some_and(|c| c.status == CapStatus::Verified);
    Ok(Json(VmStatus {
        state: info.state.map_or(VmState::Undefined, |s| s.to_api()),
        vcpus: info.vcpus.unwrap_or(0),
        memory: Bytes::from_kib(info.max_memory_kib.unwrap_or(0)),
        memory_actual: info.used_memory_kib.map(Bytes::from_kib),
        guest_agent,
        uptime_secs: None,
        autostart,
    }))
}

fn defined(ctx: &AppState) -> Result<Uuid, ApiFailure> {
    support::vm_uuid(ctx)
        .ok_or_else(|| invalid_state("the VM has not been created; activate first"))
}

fn applied_config(ctx: &AppState) -> Result<DesiredConfig, ApiFailure> {
    support::applied(ctx)
        .map(|(_, c)| c)
        .ok_or_else(|| invalid_state("no configuration has been applied"))
}

/// Brings the appliance up (design 4.4): boot guard on, the VM started
/// with its forwarding links down (unless it already runs), the guest
/// link reconnected and recovery started in boot mode; recovery raises the
/// links and releases the guard once the guest is verified healthy. An
/// already running VM is adopted: recovery starts in normal mode and the
/// links are left as they are, unless the boot guard is loaded and blocks
/// its traffic ([`recovery::boot_guard_blocks`]); recovery then starts in
/// boot mode, which releases the guard once the guest is verified healthy
/// (FAIL-003). In both cases the route guard is loaded
/// when the helper reports it missing and the fail-open fallback is not
/// loaded ([`recovery::ensure_route_guard`]); the boot guard is never
/// loaded for an adopted VM.
pub async fn bring_up(ctx: &AppState, cfg: &DesiredConfig) -> Result<(), String> {
    let uuid = support::vm_uuid(ctx).ok_or("the VM is not defined")?;
    let state = ctx
        .ports
        .hypervisor
        .domain_state(uuid)
        .await
        .map_err(|e| e.to_string())?;
    capabilities::mark(ctx, CapabilityId::Hypervisor, true, "libvirt answers");
    let adopt = state.is_active();
    if !adopt {
        let nics = support::host_nics(ctx, cfg).await?;
        recovery::boot_guard_on(ctx, &nics).await?;
    }
    // The route guard, when the helper reports it missing (an installation
    // activated before it existed, or `nft flush ruleset` from a stop or
    // restart of nftables.service); never during fail-open. Best effort:
    // recovery's fail-closed steps load it as well, and the prerequisites
    // view warns while it is missing (`forwarding.route_guard`).
    match recovery::ensure_route_guard(ctx).await {
        Ok(true) => tracing::info!("route guard inet vopnsense_failclosed was missing: loaded"),
        Ok(false) => {}
        Err(e) => tracing::warn!(error = %e, "route guard not checked or not loaded"),
    }
    if !adopt {
        ensure_disks(ctx, cfg).await;
        ctx.ports
            .hypervisor
            .start(uuid)
            .await
            .map_err(|e| e.to_string())?;
    }
    ctx.state.set_operator_stopped(None);
    reconnect_guest(ctx, cfg).await;
    let closed = !adopt || recovery::boot_guard_blocks(ctx).await;
    recovery::start(ctx, cfg, closed).await?;
    ctx.areas.lifecycle.set_startup_error(ctx, None);
    Ok(())
}

/// Alarm code of VM disks that do not have their approved sizes.
pub const DISKS_ALARM: &str = "vm-disks";

/// Grows the disks of the stopped VM to the approved sizes before it
/// starts (VM-004). A failure raises an alarm only: the router still works
/// with its present disks.
async fn ensure_disks(ctx: &AppState, cfg: &DesiredConfig) {
    let Some(root) = ctx.runtime_root() else {
        return;
    };
    let report: super::ports::Reporter =
        std::sync::Arc::new(|m: String| tracing::info!(message = %m, "VM disks"));
    // The live resource change may have scheduled growth days ago.
    let result = match crate::areas::proxy_ca_cache::cache::validate_cache_allocation(ctx, cfg) {
        Ok(()) => {
            ctx.areas
                .lifecycle
                .ports(ctx)
                .provisioner
                .ensure_disks(root.path(), &cfg.resources, false, report)
                .await
        }
        Err(reason) => Err(reason),
    };
    match result {
        Ok(()) => {
            ctx.state.clear_alarm(DISKS_ALARM);
        }
        Err(e) => {
            ctx.state.raise_alarm(
                DISKS_ALARM,
                AlarmSeverity::Warning,
                Component::Hypervisor,
                &format!("the VM disks could not be brought to the approved sizes: {e}"),
            );
        }
    }
}

/// The managed domain identity, once activation generated it (VM-001).
pub fn identity(ctx: &AppState) -> Option<DomainIdentity> {
    let p = ctx.areas.lifecycle.store(ctx).load().ok()?;
    p.vm.map(|v| DomainIdentity {
        uuid: v.uuid,
        install_id: v.install_id,
    })
}

/// Renders the managed domain for `resources` and defines it, or updates
/// the existing managed definition in place (VM-001, VM-004). A running
/// domain picks the new resources up at its next start.
pub async fn define_domain(
    ctx: &AppState,
    root: &Path,
    id: DomainIdentity,
    resources: &VmResources,
    wan_mac: Option<MacAddr>,
) -> Result<DefineOutcome, String> {
    let spec = DomainSpec::standard(id, resources.clone(), root, wan_mac);
    let xml = render_domain_xml(&spec).map_err(|e| e.to_string())?;
    vop_virt::identity::ensure_defined(ctx.ports.hypervisor.as_ref(), &id, &xml)
        .await
        .map_err(|e| e.to_string())
}

/// Reconnects the guest link with the stored credentials (best effort).
pub async fn reconnect_guest(ctx: &AppState, cfg: &DesiredConfig) {
    if ctx.ports.guest.is_connected() {
        return;
    }
    let Some(root) = ctx.runtime_root() else {
        return;
    };
    let ports = ctx.areas.lifecycle.ports(ctx);
    match ports
        .provisioner
        .reconnect(root.path(), cfg, &ctx.ports.guest, &ctx.ports.opn_api)
        .await
    {
        Ok(true) => tracing::info!("guest link reconnected"),
        Ok(false) => tracing::warn!("no stored guest credentials"),
        Err(e) => tracing::warn!(error = %e, "guest link not reconnected"),
    }
}

/// Only confirmed transitions may suppress a later libvirt stop event.
pub(super) async fn shutdown(
    ctx: &AppState,
    uuid: Uuid,
    force: Option<&StopAuthorization>,
) -> Result<ShutdownOutcome, String> {
    let l = &ctx.areas.lifecycle;
    let expected = l.expect_stop();
    let hv = &ctx.ports.hypervisor;
    let outcome = match force {
        Some(auth) => hv
            .destroy(uuid, auth)
            .await
            .map(|()| ShutdownOutcome::Stopped),
        None => {
            hv.shutdown_graceful(uuid, l.tuning().shutdown_timeout)
                .await
        }
    };
    if !matches!(outcome, Ok(ShutdownOutcome::Stopped)) {
        l.cancel_expected_stop(expected);
    }
    outcome.map_err(|e| e.to_string())
}

/// Disconnect both management clients together after a confirmed stop.
pub(super) fn disconnect_guest(ctx: &AppState) {
    ctx.ports.guest.clear();
    ctx.ports.opn_api.clear();
    capabilities::guest_lost(ctx, "VM stopped by the operator");
}

/// Drain outstanding recovery actions before an operator stop. A refused
/// stop can leave a running router that still needs supervision.
pub(super) async fn operator_stop(
    ctx: &AppState,
    action: impl Future<Output = Result<(), String>>,
) -> Result<(), String> {
    let supervised = ctx.areas.lifecycle.subscribe_recovery().is_some();
    recovery::stop_and_wait(ctx).await?;
    if let Err(error) = action.await {
        if supervised {
            let Some((_, cfg)) = support::applied(ctx) else {
                return Err(format!(
                    "{error}. Cannot resume recovery without the applied configuration"
                ));
            };
            if let Err(e) = recovery::start(ctx, &cfg, false).await {
                return Err(format!("{error}. Automatic recovery could not resume: {e}"));
            }
        }
        return Err(error);
    }
    disconnect_guest(ctx);
    Ok(())
}

pub(super) async fn graceful_shutdown(ctx: &AppState, uuid: Uuid) -> Result<(), String> {
    match shutdown(ctx, uuid, None).await? {
        ShutdownOutcome::Stopped | ShutdownOutcome::AlreadyStopped => Ok(()),
        ShutdownOutcome::TimedOut => Err(format!(
            "the VM did not shut down within {} s; use force stop",
            ctx.areas.lifecycle.tuning().shutdown_timeout.as_secs()
        )),
    }
}

/// Stops the VM gracefully with recovery suspended.
pub async fn stop_vm(ctx: &AppState, uuid: Uuid) -> Result<(), String> {
    operator_stop(ctx, graceful_shutdown(ctx, uuid)).await
}

async fn guard_after_stop(ctx: &AppState) {
    if let Some((_, cfg)) = support::applied(ctx)
        && let Ok(nics) = support::host_nics(ctx, &cfg).await
        && let Err(e) = recovery::boot_guard_on(ctx, &nics).await
    {
        tracing::warn!(error = %e, "boot guard not applied after stop");
    }
}

fn spec(kind: &str, op: &Operator) -> OpSpec {
    OpSpec::new(kind, ResourceDomain::Vm).by(Some(op.actor.clone()), op.origin)
}

fn start_steps(ctx: &AppState, mut spec: OpSpec) -> OpSpec {
    let c = ctx.clone();
    spec = spec.step(step("start VM with links down", move |_| {
        let c = c.clone();
        async move {
            let cfg = support::applied(&c)
                .map(|(_, cfg)| cfg)
                .ok_or_else(|| StepError::new("no applied configuration"))?;
            bring_up(&c, &cfg).await.map_err(StepError::new)
        }
    }));
    spec
}

fn ensure_busy_free(ctx: &AppState) -> Result<(), ApiFailure> {
    if let Some(id) = ctx.ops.busy(ResourceDomain::Vm) {
        return Err(ApiFailure::new(
            ApiErrorCode::OperationInProgress,
            format!("operation {id} is changing the VM"),
        ));
    }
    Ok(())
}

/// `POST /vm/start`.
pub async fn start(
    State(ctx): State<AppState>,
    op: Operator,
    _req: JsonBody<VmActionRequest>,
) -> ApiResult<Response> {
    let uuid = defined(&ctx)?;
    applied_config(&ctx)?;
    ensure_busy_free(&ctx)?;
    if ctx
        .ports
        .hypervisor
        .domain_state(uuid)
        .await
        .is_ok_and(|s| s.is_active())
    {
        return Err(invalid_state("the VM is already running"));
    }
    let s = start_steps(&ctx, spec("vm.start", &op));
    Ok(api::accepted(ctx.ops.submit(s)?))
}

/// `POST /vm/stop`.
pub async fn stop(
    State(ctx): State<AppState>,
    op: Operator,
    _req: JsonBody<VmActionRequest>,
) -> ApiResult<Response> {
    let uuid = defined(&ctx)?;
    ensure_busy_free(&ctx)?;
    let c = ctx.clone();
    let s = spec("vm.stop", &op).step(step("stop VM", move |_| {
        let c = c.clone();
        async move {
            stop_vm(&c, uuid).await.map_err(StepError::new)?;
            guard_after_stop(&c).await;
            c.state
                .set_operator_stopped(Some("the VM was stopped by an operator".into()));
            Ok(())
        }
    }));
    Ok(api::accepted(ctx.ops.submit(s)?))
}

/// `POST /vm/restart`.
pub async fn restart(
    State(ctx): State<AppState>,
    op: Operator,
    JsonBody(req): JsonBody<VmActionRequest>,
) -> ApiResult<Response> {
    let uuid = defined(&ctx)?;
    let cfg = applied_config(&ctx)?;
    let update = req.update_cache_agent.unwrap_or(false);
    if update && !confirm::matches(req.confirmation.as_deref(), confirm::UPDATE) {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "type UPDATE to install the guest agent and ICAP responder and restart the VM",
        ));
    }
    ensure_busy_free(&ctx)?;
    let limit_reached = ctx
        .areas
        .lifecycle
        .recovery_status()
        .is_some_and(|s| s.unrecoverable.is_some());
    let c = ctx.clone();
    if limit_reached {
        if update {
            return Err(invalid_state(
                "recover the VM before updating the guest agent",
            ));
        }
        // VM-005: the operator restart clears the history and recovery
        // restarts the VM with its links down.
        let s = spec("vm.restart", &op).step(step("operator restart", move |_| {
            let c = c.clone();
            async move {
                c.areas
                    .lifecycle
                    .limiter(&c)
                    .reset()
                    .map_err(StepError::new)?;
                if !c.areas.lifecycle.send(Event::OperatorRestart).await {
                    return Err(StepError::new("recovery is not running"));
                }
                Ok(())
            }
        }));
        return Ok(api::accepted(ctx.ops.submit(s)?));
    }
    let mut s = spec("vm.restart", &op);
    if update {
        let ctx = ctx.clone();
        s = s.step(step("stage guest agent and ICAP responder", move |cx| {
            let (ctx, cfg) = (ctx.clone(), cfg.clone());
            async move {
                let root = ctx
                    .runtime_root()
                    .ok_or_else(|| StepError::new("no runtime root"))?;
                let client = ctx
                    .ports
                    .guest
                    .client()
                    .map_err(|e| StepError::new(e.to_string()))?;
                let health = client
                    .health()
                    .await
                    .map_err(|e| StepError::new(e.to_string()))?;
                cx.report("checking guest compatibility and staging the verified guest services");
                ctx.areas
                    .lifecycle
                    .ports(&ctx)
                    .provisioner
                    .stage_cache_agent(root.path(), &cfg, &health)
                    .await
                    .map_err(StepError::new)?;
                cx.note_step("guest agent and ICAP responder staged for the next VM start");
                Ok(())
            }
        }));
    }
    let s = s.step(step("stop VM", move |_| {
        let c = c.clone();
        async move { stop_vm(&c, uuid).await.map_err(StepError::new) }
    }));
    let s = start_steps(&ctx, s);
    Ok(api::accepted(ctx.ops.submit(s)?))
}

/// The operator confirmation of a forced stop (`FORCE STOP` typed in the
/// GUI, mapped to the hypervisor's own phrase).
pub fn force_confirmation(
    actor: &Actor,
    typed: Option<&str>,
) -> Result<OperatorConfirmation, ApiFailure> {
    if !confirm::matches(typed, confirm::FORCE_STOP) {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            format!("type {} to force-stop the VM", confirm::FORCE_STOP),
        ));
    }
    OperatorConfirmation::verify(
        &actor.user,
        ConfirmableAction::ForceStop,
        ConfirmableAction::ForceStop.confirmation_phrase(),
    )
    .map_err(|e| ApiFailure::new(ApiErrorCode::ValidationFailed, e.to_string()))
}

/// `POST /vm/force-stop`.
pub async fn force_stop(
    State(ctx): State<AppState>,
    op: Operator,
    JsonBody(req): JsonBody<VmActionRequest>,
) -> ApiResult<Response> {
    let typed = req.confirmation;
    let conf = force_confirmation(&op.actor, typed.as_deref())?;
    let uuid = defined(&ctx)?;
    let c = ctx.clone();
    let s = spec("vm.force-stop", &op)
        .not_cancellable()
        .step(crate::ops::FnStep::new(
            "force-stop VM",
            step_fn(move |_| {
                let c = c.clone();
                let conf = conf.clone();
                async move {
                    operator_stop(&c, async {
                        shutdown(&c, uuid, Some(&StopAuthorization::Operator(conf)))
                            .await
                            .map(|_| ())
                    })
                    .await
                    .map_err(StepError::new)?;
                    guard_after_stop(&c).await;
                    c.state.set_operator_stopped(Some(
                        "the VM was force-stopped by an operator".into(),
                    ));
                    Ok(())
                }
            }),
        ));
    Ok(api::accepted(ctx.ops.submit(s)?))
}

/// `GET /vm/console-tail`.
pub async fn console_tail(State(ctx): State<AppState>) -> ApiResult<Json<ConsoleTail>> {
    let ports = ctx.areas.lifecycle.ports(&ctx);
    ports
        .console
        .tail(CONSOLE_LINES)
        .await
        .map(Json)
        .map_err(|e| ApiFailure::new(ApiErrorCode::ServiceUnavailable, e))
}

/// `GET /vm/foreign`.
pub async fn foreign(State(ctx): State<AppState>) -> ApiResult<Json<ForeignVmReport>> {
    let ports = ctx.areas.lifecycle.ports(&ctx);
    Ok(Json(
        ports
            .host
            .exclusivity(support::vm_uuid(&ctx))
            .await
            .to_api(),
    ))
}

/// One VM-003 check: a running foreign VM raises an alarm (cleared when
/// none runs any more).
pub async fn check_foreign(ctx: &AppState) -> usize {
    let ports = ctx.areas.lifecycle.ports(ctx);
    let r = ports.host.exclusivity(support::vm_uuid(ctx)).await;
    if r.conflicts.is_empty() {
        ctx.state.clear_alarm(FOREIGN_VM_ALARM);
    } else {
        let names: Vec<&str> = r.conflicts.iter().map(|v| v.name.as_str()).collect();
        ctx.state.raise_alarm(
            FOREIGN_VM_ALARM,
            AlarmSeverity::Critical,
            Component::Hypervisor,
            &format!(
                "another VM is running and may disturb vOPNsense: {}",
                names.join(", ")
            ),
        );
    }
    r.conflicts.len()
}

/// VM-003 watch loop.
pub async fn foreign_watch(ctx: Weak<AppContext>) {
    loop {
        let Some(c) = ctx.upgrade() else { return };
        let every = c.areas.lifecycle.tuning().foreign_poll;
        check_foreign(&c).await;
        drop(c);
        tokio::time::sleep(every).await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppContext;
    use crate::areas::lifecycle::fakes;

    #[tokio::test]
    async fn status_console_foreign_and_confirmations() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let f = fakes::install(&ctx).await.expect("fakes");
        let Json(s) = status(State(ctx.clone())).await.expect("status");
        assert_eq!(s.state, VmState::Undefined);
        assert!(console_tail(State(ctx.clone())).await.is_err());
        f.console.lines.lock().push("login:".into());
        let Json(t) = console_tail(State(ctx.clone())).await.expect("tail");
        assert_eq!(t.lines, vec!["login:"]);
        assert_eq!(check_foreign(&ctx).await, 0);
        f.host
            .queue_exclusivity(vec![fakes::exclusivity_with(vec![fakes::foreign_vm(
                "win11",
            )])]);
        assert_eq!(check_foreign(&ctx).await, 1);
        assert!(
            ctx.state
                .alarms()
                .iter()
                .any(|a| a.code == FOREIGN_VM_ALARM && a.is_active())
        );
        let Json(r) = foreign(State(ctx.clone())).await.expect("foreign");
        assert_eq!(r.vms.len(), 1);
        let a = crate::testkit::operator();
        assert!(force_confirmation(&a, None).is_err());
        assert!(force_confirmation(&a, Some("force stop")).is_err());
        assert!(force_confirmation(&a, Some("FORCE STOP")).is_ok());
        let op = Operator {
            actor: a,
            via: crate::auth::Via::Socket,
            origin: crate::ops::Origin::Gui,
        };
        assert!(
            start(
                State(ctx.clone()),
                op.clone(),
                JsonBody(VmActionRequest::default())
            )
            .await
            .is_err(),
            "not defined"
        );
        assert!(
            stop(
                State(ctx.clone()),
                op.clone(),
                JsonBody(VmActionRequest::default())
            )
            .await
            .is_err()
        );
        assert!(
            restart(
                State(ctx.clone()),
                op.clone(),
                JsonBody(VmActionRequest::default())
            )
            .await
            .is_err()
        );
        let bad = JsonBody(VmActionRequest {
            confirmation: Some("FORCE STOP".into()),
            ..Default::default()
        });
        assert!(
            force_stop(State(ctx.clone()), op, bad).await.is_err(),
            "not defined"
        );
    }
}
