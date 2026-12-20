//! Requirements: APP-005, NET-002, PRE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d537b4-9f99-4b45-bd9c-212a83637bc1
//!
//! Small helpers shared by the lifecycle modules: operation steps from
//! closures, the configuration the area acts on, NIC role resolution
//! against the discovered inventory, privileged calls and API errors.

use crate::app::AppState;
use crate::error::ApiFailure;
use crate::ops::{FnStep, StepCx, StepError, StepFn};
use crate::privileged_client::run_approved;
use std::collections::BTreeMap;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use uuid::Uuid;
use vop_contracts::api::RevisionStatus;
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_contracts::privileged::{ApprovalRequirement, PrivOp, PrivOutput, PrivRequest};
use vop_domain::approval::ApprovalKind;
use vop_domain::config::DesiredConfig;
use vop_domain::ids::{Actor, RevisionId};
use vop_network::HostNics;

/// A step function from an async closure.
pub fn step_fn<F, Fut>(f: F) -> StepFn
where
    F: Fn(StepCx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), StepError>> + Send + 'static,
{
    Arc::new(move |cx| Box::pin(f(cx)))
}

/// An operation step from an async closure.
pub fn step<F, Fut>(name: &str, f: F) -> FnStep
where
    F: Fn(StepCx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), StepError>> + Send + 'static,
{
    FnStep::new(name, step_fn(f))
}

/// A step whose undo has nothing to revert (read-only checks).
pub fn read_only<F, Fut>(name: &str, f: F) -> FnStep
where
    F: Fn(StepCx) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Result<(), StepError>> + Send + 'static,
{
    step(name, f).with_undo(step_fn(|_| async { Ok(()) }))
}

/// `InvalidState` API failure.
pub fn invalid_state(msg: impl Into<String>) -> ApiFailure {
    ApiFailure::new(ApiErrorCode::InvalidState, msg)
}

/// `ServiceUnavailable` API error.
pub fn unavailable(msg: impl Into<String>) -> ApiError {
    ApiError::new(ApiErrorCode::ServiceUnavailable, msg)
}

/// The applied configuration and its revision.
pub fn applied(ctx: &AppState) -> Option<(RevisionId, DesiredConfig)> {
    match ctx.config_txn.applied() {
        Ok(a) => a.map(|(id, cfg, _)| (id, cfg)),
        Err(e) => {
            tracing::warn!(error = %e, "applied configuration unreadable");
            None
        }
    }
}

/// The applied configuration, or the current proposal during setup.
/// A discarded or failed revision is history, not a choice of role NICs.
pub fn current_config(ctx: &AppState) -> Option<DesiredConfig> {
    if let Some((_, c)) = applied(ctx) {
        return Some(c);
    }
    let list = ctx.config_txn.revisions().ok()?;
    let latest = list.revisions.iter().max_by_key(|r| r.id)?;
    let id = match latest.status {
        RevisionStatus::Approved | RevisionStatus::Applying => latest.id,
        _ => ctx.open_draft().ok()??,
    };
    ctx.config_txn.draft(id).ok().map(|d| d.config)
}

/// The configuration whose interface roles the host checks evaluate
/// (`GET /host/prerequisites`, the review step of the setup wizard). While
/// vOPNsense is activated, the applied one. Otherwise the newest open
/// draft, the one the setup wizard activates, and without one
/// [`current_config`]: deactivate-and-restore keeps the applied revision,
/// but the next activation applies the draft and moves its role NICs.
pub fn host_check_config(ctx: &AppState) -> Option<DesiredConfig> {
    if !ctx.setup.read().activated
        && let Some(c) = ctx
            .open_draft()
            .ok()
            .flatten()
            .and_then(|id| ctx.config_txn.draft(id).ok())
    {
        return Some(c.config);
    }
    current_config(ctx)
}

/// NIC stable id → role of the configuration.
pub fn roles(cfg: Option<&DesiredConfig>) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    if let Some(c) = cfg {
        if let Some(w) = &c.interfaces.wan {
            m.insert(w.stable_id(), "wan".to_owned());
        }
        if let Some(l) = &c.interfaces.lan {
            m.insert(l.stable_id(), "lan".to_owned());
        }
    }
    m
}

/// The managed domain UUID, once defined.
pub fn vm_uuid(ctx: &AppState) -> Option<Uuid> {
    ctx.areas
        .lifecycle
        .store(ctx)
        .load()
        .ok()
        .and_then(|p| p.vm.map(|v| v.uuid))
}

/// Current kernel names of the role NICs (resolved by stable identity
/// against a fresh inventory, NET-002).
pub async fn host_nics(ctx: &AppState, cfg: &DesiredConfig) -> Result<HostNics, String> {
    let ports = ctx.areas.lifecycle.ports(ctx);
    let inv = ports
        .host
        .inventory(None, vm_uuid(ctx), &roles(Some(cfg)))
        .await;
    let res = vop_network::validate::resolve_roles(cfg, &inv.nics);
    if let (Some(n), Some(key)) = (res.host_nics(), super::hooks::nic_key(cfg)) {
        ctx.areas.lifecycle.remember_nics(key, n);
    }
    res.host_nics().ok_or_else(|| {
        let failed: Vec<String> = res
            .failed_capabilities()
            .iter()
            .map(|c| format!("{c:?}"))
            .collect();
        format!(
            "the WAN/LAN NICs of the configuration were not found on this host ({})",
            failed.join(", ")
        )
    })
}

/// Calls the privileged helper for an operation that needs no approval
/// (captures, status queries, boot-guard/fail-closed tables).
pub async fn priv_call(ctx: &AppState, op: PrivOp) -> Result<PrivOutput, String> {
    if op.approval_required() {
        return Err(format!("{} requires an operator approval", op.name()));
    }
    ctx.ports
        .privileged
        .call(PrivRequest::new(op, None))
        .await
        .map_err(|e| e.to_string())
}

/// Calls the privileged helper with an approval authorized by `actor`.
pub async fn priv_approved(
    ctx: &AppState,
    actor: &Actor,
    kind: ApprovalKind,
    op: PrivOp,
    summary: &str,
) -> Result<PrivOutput, String> {
    run_approved(
        ctx.ports.privileged.as_ref(),
        &ctx.approvals,
        actor,
        kind,
        op,
        summary,
    )
    .await
    .map_err(|e| e.message)
}

/// Runs any privileged operation: approval-bound ones are authorized by
/// `actor`, policy pre-approved ones (fallback) carry a policy grant of the
/// applied revision, the rest need nothing.
pub async fn priv_run(
    ctx: &AppState,
    actor: Option<&Actor>,
    kind: ApprovalKind,
    op: PrivOp,
    summary: &str,
) -> Result<PrivOutput, String> {
    match op.approval_requirement() {
        ApprovalRequirement::NotRequired => priv_call(ctx, op).await,
        ApprovalRequirement::Required => {
            let actor = actor.ok_or_else(|| format!("{} needs an operator approval", op.name()))?;
            priv_approved(ctx, actor, kind, op, summary).await
        }
        ApprovalRequirement::PreApprovedByPolicy => {
            let (rev, _) = applied(ctx).ok_or("no applied configuration (policy grant)")?;
            let grant = ctx.approvals.policy_grant(rev.0).map_err(|e| e.message)?;
            ctx.ports
                .privileged
                .call(PrivRequest::new(op, None).with_policy_grant(grant))
                .await
                .map_err(|e| e.to_string())
        }
    }
}

/// The actor of a step (operations started by the controller itself have
/// none and cannot authorize approval-bound privileged operations).
pub fn actor_of(cx: &StepCx) -> Result<Actor, StepError> {
    cx.actor
        .clone()
        .ok_or_else(|| StepError::new("this step needs an operator"))
}

/// Polls `f` every `poll` until it returns true or `timeout` passes.
pub async fn wait_until<F, Fut>(timeout: Duration, poll: Duration, mut f: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: Future<Output = bool>,
{
    // Include the probe itself in the budget. A stalled guest response
    // must not extend the activation or shutdown stage indefinitely.
    tokio::time::timeout(timeout, async {
        while !f().await {
            tokio::time::sleep(poll).await;
        }
    })
    .await
    .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppContext;

    #[tokio::test]
    async fn polling_deadline_bounds_hung_probes_and_long_intervals() {
        let deadline = Duration::from_millis(15);
        for hung in [false, true] {
            let calls = std::cell::Cell::new(0);
            let result = tokio::time::timeout(
                Duration::from_secs(2),
                wait_until(deadline, Duration::from_secs(60), || {
                    calls.set(calls.get() + 1);
                    async move {
                        if hung {
                            std::future::pending::<()>().await;
                        }
                        false
                    }
                }),
            )
            .await
            .expect("polling respects the deadline");
            assert!(!result);
            assert_eq!(calls.get(), 1);
        }
    }

    #[tokio::test]
    async fn helpers() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        assert!(applied(ctx).is_none());
        assert!(current_config(ctx).is_none());
        let cfg = crate::testkit::valid_config();
        let r = roles(Some(&cfg));
        assert_eq!(r.values().cloned().collect::<Vec<_>>(), vec!["wan", "lan"]);
        assert!(roles(None).is_empty());
        assert!(vm_uuid(ctx).is_none());
        let err = priv_call(
            ctx,
            PrivOp::RestoreHostNetwork {
                capture_id: "c".into(),
            },
        )
        .await
        .expect_err("needs approval");
        assert!(err.contains("approval"));
        assert!(priv_call(ctx, PrivOp::CaptureHostNetwork).await.is_ok());
        let ok = priv_approved(
            ctx,
            &crate::testkit::operator(),
            ApprovalKind::Restore,
            PrivOp::RestoreHostNetwork {
                capture_id: "cap-1".into(),
            },
            "restore",
        )
        .await;
        assert!(ok.is_ok(), "{ok:?}");
        assert!(
            wait_until(
                Duration::from_millis(50),
                Duration::from_millis(5),
                || async { true }
            )
            .await
        );
        assert!(
            !wait_until(
                Duration::from_millis(20),
                Duration::from_millis(5),
                || async { false }
            )
            .await
        );
        assert_eq!(invalid_state("x").code(), ApiErrorCode::InvalidState);
        assert_eq!(unavailable("y").code, ApiErrorCode::ServiceUnavailable);
        let cx = crate::ops::StepCx::detached(vop_domain::ids::OperationId::new());
        assert!(actor_of(&cx).is_err());
        let s = read_only("r", |_| async { Ok(()) });
        assert!(crate::ops::OpStep::undoable(&s));
    }
}
