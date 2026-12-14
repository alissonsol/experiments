//! Requirements: APP-005, APP-006, PRE-003, VM-001, VM-003, VM-005, FAIL-006, NET-010
//!
//! Startup sequence of the system service (design 4.4):
//!
//! 1. nothing activated → `ConfigurationRequired`;
//! 2. prerequisites (DEV-001 gate, packages, services) → blocking reasons
//!    keep the controller in `CheckingPrerequisites` with an alarm;
//! 3. the persisted VM identity and the capability set of the applied
//!    configuration; a persisted VM-005 limit keeps the VM down (`Error`)
//!    until an operator restart;
//! 4. boot guard → VM started with its links down → guest link →
//!    recovery in boot mode, which raises the links and releases the guard
//!    only once guest health is independently verified (an already running
//!    VM is adopted without interrupting it);
//! 5. supervision: libvirt event pump, heartbeat/health feeder, fallback
//!    profile renderer, VM-003 foreign VM watch.
//!
//! The `Starting` phase ends when recovery leaves boot mode (or when the
//! sequence stops with a reason).

use super::{capabilities, host, recovery, support, vm};
use crate::app::AppState;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use vop_domain::alarm::AlarmSeverity;
use vop_domain::security::Component;
use vop_domain::state::LifecyclePhase;

/// Alarm code of unmet prerequisites at startup.
pub const PREREQ_ALARM: &str = "prerequisites";
/// Alarm code of a failed startup.
pub const STARTUP_ALARM: &str = "startup";

/// Starts the supervision tasks once.
pub fn supervise(ctx: &AppState) {
    let l = &ctx.areas.lifecycle;
    if l.supervising.swap(true, Ordering::SeqCst) {
        return;
    }
    let w = Arc::downgrade(ctx);
    l.spawn_task(tokio::spawn(recovery::libvirt_pump(w.clone())));
    l.spawn_task(tokio::spawn(recovery::health_feeder(w.clone())));
    l.spawn_task(tokio::spawn(recovery::fallback_renderer(w.clone())));
    l.spawn_task(tokio::spawn(vm::foreign_watch(w)));
}

fn stop_with(ctx: &AppState, phase: LifecyclePhase, reason: String) {
    ctx.state.set_phase(phase, Some(reason));
    ctx.state.set_phase(LifecyclePhase::Starting, None);
}

/// The startup sequence.
pub async fn run(ctx: AppState) {
    let Some((_, cfg)) = support::applied(&ctx) else {
        stop_with(&ctx, LifecyclePhase::ConfigurationRequired, "vOPNsense has not been activated".into());
        return;
    };
    if support::vm_uuid(&ctx).is_none() {
        stop_with(&ctx, LifecyclePhase::ConfigurationRequired, "activation has not completed (no VM)".into());
        return;
    }
    ctx.setup.write().activated = true;
    ctx.state
        .set_phase(LifecyclePhase::CheckingPrerequisites, Some("checking host prerequisites".into()));
    let p = host::evaluate_prerequisites(&ctx).await;
    if p.blocks() {
        let why = p.blocking.join("; ");
        ctx.state
            .raise_alarm(PREREQ_ALARM, AlarmSeverity::Critical, Component::Host, &why);
        stop_with(&ctx, LifecyclePhase::CheckingPrerequisites, why);
        return;
    }
    ctx.state.clear_alarm(PREREQ_ALARM);
    ctx.state.set_phase(LifecyclePhase::CheckingPrerequisites, None);
    capabilities::register(&ctx, &cfg);
    ctx.state.set_failure_policy(cfg.failure.policy);
    supervise(&ctx);
    match ctx.areas.lifecycle.limiter(&ctx).requires_intervention() {
        Ok(true) => {
            ctx.state.set_unrecoverable(Some(
                "the VM restart limit was reached; restart the VM to continue (VM-005)".into(),
            ));
            ctx.state.set_phase(LifecyclePhase::Starting, None);
            return;
        }
        Ok(false) => {}
        Err(e) => tracing::warn!(error = %e, "restart history unreadable"),
    }
    match vm::bring_up(&ctx, &cfg).await {
        Ok(()) => {
            ctx.state.clear_alarm(STARTUP_ALARM);
        }
        Err(e) => {
            let why = format!("startup failed: {e}");
            ctx.state
                .raise_alarm(STARTUP_ALARM, AlarmSeverity::Critical, Component::Controller, &why);
            ctx.state.set_unrecoverable(Some(why));
            ctx.state.set_phase(LifecyclePhase::Starting, None);
        }
    };
}
