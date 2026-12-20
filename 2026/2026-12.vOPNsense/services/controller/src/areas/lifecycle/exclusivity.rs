//! Requirements: VM-002, VM-003, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42411415-43d6-4c6c-bce2-571d9603d2a5
//!
//! Hypervisor exclusivity before activation (VM-002, design 10.2):
//!
//! 1. detect foreign VMs; an inaccessible detector blocks (exclusivity
//!    cannot be verified), and a host verified only by the process scan
//!    needs an explicit acknowledgement (refused outright for the
//!    qualification profile);
//! 2. a VM without a supported graceful shutdown blocks with the manual
//!    hint;
//! 3. one approval per foreign VM, all requested before any shutdown; a
//!    denial or expiry aborts with nothing shut down;
//! 4. each approved VM is shut down gracefully through the privileged
//!    helper with its own token;
//! 5. detection is repeated until no foreign VM runs, within the per-VM
//!    timeout.

use super::support;
use crate::app::AppState;
use crate::approvals::{ApprovalRequest, ApprovalSubject, Continuation};
use crate::ops::{StepCx, StepError};
use parking_lot::Mutex;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use vop_contracts::privileged::{ApprovalToken, PrivOp, PrivRequest};
use vop_domain::approval::{ApprovalDecision, ApprovalKind};
use vop_domain::ids::{Actor, ApprovalId};
use vop_host::hypervisors::{ExclusivityReport, ForeignVmEntry};

/// One pending approval and the channel its continuation answers on.
/// Also used by the host administration path acknowledgement
/// ([`super::admin_path`]).
pub(super) struct Pending {
    pub(super) id: ApprovalId,
    rx: oneshot::Receiver<ApprovalToken>,
}

fn continuation(tx: oneshot::Sender<ApprovalToken>) -> Continuation {
    let slot = Arc::new(Mutex::new(Some(tx)));
    Box::new(move |token| {
        Box::pin(async move {
            if let Some(tx) = slot.lock().take() {
                let _ = tx.send(token);
            }
            Ok(None)
        })
    })
}

/// Requests an approval answered through a continuation; `disruptive`
/// approvals need the typed `APPROVE`.
pub(super) fn request(
    ctx: &AppState,
    actor: &Actor,
    kind: ApprovalKind,
    subject: ApprovalSubject,
    summary: String,
    impact: String,
    disruptive: bool,
) -> Result<Pending, StepError> {
    let (tx, rx) = oneshot::channel();
    let a = ctx
        .approvals
        .request(
            ApprovalRequest {
                kind,
                subject,
                summary,
                disruptive,
                impact: Some(impact),
                requested_by: Some(actor.clone()),
                ttl_ms: None,
            },
            Some(continuation(tx)),
        )
        .map_err(|e| StepError::new(e.message))?;
    Ok(Pending { id: a.id, rx })
}

/// Waits for the decision of `p`; returns the token when approved. A
/// denial, an expiry or no decision within `wait` is an error.
pub(super) async fn decided(
    ctx: &AppState,
    p: &mut Pending,
    wait: Duration,
    poll: Duration,
) -> Result<ApprovalToken, StepError> {
    let deadline = tokio::time::Instant::now() + wait;
    loop {
        if let Ok(t) = p.rx.try_recv() {
            return Ok(t);
        }
        let a = ctx
            .approvals
            .get(p.id)
            .ok_or_else(|| StepError::new(format!("approval {} vanished", p.id)))?;
        match a.decision {
            Some(ApprovalDecision::Denied) => {
                return Err(StepError::new(format!("{} was denied", a.summary)));
            }
            Some(ApprovalDecision::Expired) => {
                return Err(StepError::new(format!("{} expired", a.summary)));
            }
            Some(ApprovalDecision::Approved) | None => {}
        }
        if a.decision.is_none() && a.expires_at < ctx.clock.now() {
            return Err(StepError::new(format!("{} expired", a.summary)));
        }
        if tokio::time::Instant::now() >= deadline {
            return Err(StepError::new(format!(
                "no decision on \"{}\" within {} s",
                a.summary,
                wait.as_secs()
            )));
        }
        tokio::time::sleep(poll).await;
    }
}

fn blocking_reasons(r: &ExclusivityReport) -> Vec<String> {
    let mut v: Vec<String> = r
        .inaccessible()
        .iter()
        .map(|d| match &d.status {
            vop_host::hypervisors::DetectionStatus::Inaccessible { reason } => {
                format!("{} cannot be inspected: {reason}", d.scope)
            }
            _ => format!("{} cannot be inspected", d.scope),
        })
        .collect();
    for (vm, op) in r.shutdown_plan() {
        if op.is_none() {
            v.push(vm.manual_shutdown_hint());
        }
    }
    v
}

/// Runs the VM-002 flow. Returns the disclosed limitations of the check.
pub async fn ensure_exclusive(
    ctx: &AppState,
    cx: &StepCx,
    actor: &Actor,
    qualification: bool,
) -> Result<Vec<String>, StepError> {
    let ports = ctx.areas.lifecycle.ports(ctx);
    let tuning = ctx.areas.lifecycle.tuning();
    let own = support::vm_uuid(ctx);
    let report = ports.host.exclusivity(own).await;
    let blocking = blocking_reasons(&report);
    if !blocking.is_empty() {
        return Err(StepError::new(format!(
            "hypervisor exclusivity cannot be established: {}",
            blocking.join("; ")
        )));
    }
    if report.conflicts.is_empty() {
        if report.verified_by_scan_only {
            if qualification {
                return Err(StepError::new(
                    "exclusivity verified only by the process scan; the qualification profile requires every hypervisor CLI",
                ));
            }
            let mut p = request(
                ctx,
                actor,
                ApprovalKind::Activation,
                ApprovalSubject::Other {
                    kind: ApprovalKind::Activation,
                    value: serde_json::json!({ "exclusivity": "scan-only", "limitations": report.limitations }),
                },
                "acknowledge exclusivity verified by process scan only".to_owned(),
                report.limitations.join("; "),
                false,
            )?;
            cx.waiting_for_approval(
                p.id,
                "Waiting for approval of a scan-only exclusivity check",
            );
            decided(ctx, &mut p, tuning.approval_wait, tuning.poll).await?;
        }
        return Ok(report.limitations);
    }
    let plan: Vec<(ForeignVmEntry, PrivOp)> = report
        .shutdown_plan()
        .into_iter()
        .filter_map(|(vm, op)| op.map(|o| (vm, o)))
        .collect();
    // Every approval first; nothing is shut down unless all are granted.
    let mut pending = Vec::with_capacity(plan.len());
    for (vm, op) in &plan {
        let p = request(
            ctx,
            actor,
            ApprovalKind::VmShutdown,
            ApprovalSubject::PrivOp { op: op.clone() },
            format!("shut down the {} VM \"{}\"", vm.kind.label(), vm.name),
            "the VM is shut down gracefully so vOPNsense has the host to itself (VM-002)"
                .to_owned(),
            true,
        )?;
        pending.push(p);
    }
    let mut tokens = Vec::with_capacity(pending.len());
    for (i, p) in pending.iter_mut().enumerate() {
        cx.waiting_for_approval(
            p.id,
            format!(
                "Waiting for approval to shut down foreign VM {} of {}",
                i + 1,
                plan.len()
            ),
        );
        tokens.push(decided(ctx, p, tuning.approval_wait, tuning.poll).await?);
    }
    for ((vm, op), token) in plan.into_iter().zip(tokens) {
        cx.report(format!("shutting down {}", vm.name));
        ctx.ports
            .privileged
            .call(PrivRequest::new(op, Some(token)))
            .await
            .map_err(|e| StepError::new(format!("{}: {e}", vm.name)))?;
    }
    let host = ports.host.clone();
    let ok = support::wait_until(
        tuning.exclusivity_vm_timeout,
        tuning.exclusivity_recheck,
        || {
            let host = host.clone();
            async move { host.exclusivity(own).await.conflicts.is_empty() }
        },
    )
    .await;
    if !ok {
        let left = ports.host.exclusivity(own).await;
        let names: Vec<&str> = left.conflicts.iter().map(|v| v.name.as_str()).collect();
        return Err(StepError::new(format!(
            "foreign VMs still running after shutdown: {}",
            names.join(", ")
        )));
    }
    Ok(report.limitations)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppContext;
    use crate::areas::lifecycle::fakes;
    use vop_contracts::api::ApprovalDecisionRequest;
    use vop_domain::ids::OperationId;

    async fn decide_all(ctx: &AppState, d: ApprovalDecision) -> usize {
        let mut n = 0;
        for _ in 0..200 {
            let pend = ctx.approvals.pending();
            if !pend.is_empty() {
                for a in pend {
                    let req = ApprovalDecisionRequest {
                        confirmation: Some(crate::confirm::APPROVE.into()),
                        comment: None,
                    };
                    ctx.approvals
                        .decide(a.id, d, &crate::testkit::operator(), &req)
                        .await
                        .expect("decide");
                    n += 1;
                }
                return n;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        n
    }

    #[tokio::test]
    async fn approval_flow() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let f = fakes::install(&ctx).await.expect("fakes");
        let cx = StepCx::detached(OperationId::new());
        let actor = crate::testkit::operator();
        // Nothing foreign.
        assert!(
            ensure_exclusive(&ctx, &cx, &actor, false)
                .await
                .expect("ok")
                .is_empty()
        );
        // Inaccessible detector blocks.
        f.host
            .queue_exclusivity(vec![fakes::exclusivity_inaccessible()]);
        assert!(ensure_exclusive(&ctx, &cx, &actor, false).await.is_err());
        // A foreign VM: denial aborts with nothing shut down.
        f.host
            .queue_exclusivity(vec![fakes::exclusivity_with(vec![fakes::foreign_vm(
                "win11",
            )])]);
        let c = ctx.clone();
        let denier = tokio::spawn(async move { decide_all(&c, ApprovalDecision::Denied).await });
        let e = ensure_exclusive(&ctx, &cx, &actor, false)
            .await
            .expect_err("denied");
        assert!(e.0.contains("denied"), "{e:?}");
        assert_eq!(denier.await.expect("join"), 1);
        assert!(
            !app.privileged
                .requests()
                .iter()
                .any(|r| r.op.name() == "shutdown_foreign_vm")
        );
        // Approval: shut down, then re-checked clean.
        f.host.queue_exclusivity(vec![
            fakes::exclusivity_with(vec![fakes::foreign_vm("win11"), fakes::foreign_vm("lab")]),
            fakes::exclusivity_with(vec![]),
        ]);
        let c = ctx.clone();
        let approver =
            tokio::spawn(async move { decide_all(&c, ApprovalDecision::Approved).await });
        ensure_exclusive(&ctx, &cx, &actor, false)
            .await
            .expect("approved");
        assert_eq!(approver.await.expect("join"), 2);
        let shut = app
            .privileged
            .requests()
            .iter()
            .filter(|r| r.op.name() == "shutdown_foreign_vm")
            .count();
        assert_eq!(shut, 2);
        // Still running after the shutdown: timeout.
        f.host
            .queue_exclusivity(vec![fakes::exclusivity_with(vec![fakes::foreign_vm(
                "stuck",
            )])]);
        let c = ctx.clone();
        let approver =
            tokio::spawn(async move { decide_all(&c, ApprovalDecision::Approved).await });
        let e = ensure_exclusive(&ctx, &cx, &actor, false)
            .await
            .expect_err("still running");
        assert!(e.0.contains("still running"), "{e:?}");
        approver.await.expect("join");
        // Scan-only verification: refused for qualification, acknowledged otherwise.
        let mut scan = fakes::exclusivity_with(vec![]);
        scan.verified_by_scan_only = true;
        scan.limitations = vec!["VirtualBox CLI missing".into()];
        f.host.queue_exclusivity(vec![scan.clone()]);
        assert!(ensure_exclusive(&ctx, &cx, &actor, true).await.is_err());
        let c = ctx.clone();
        let approver =
            tokio::spawn(async move { decide_all(&c, ApprovalDecision::Approved).await });
        let lim = ensure_exclusive(&ctx, &cx, &actor, false)
            .await
            .expect("acknowledged");
        assert_eq!(lim, vec!["VirtualBox CLI missing".to_owned()]);
        approver.await.expect("join");
    }
}
