//! Requirements: FAIL-001, FAIL-002, FAIL-003, FAIL-004, FAIL-005, FAIL-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d63c67-e624-464c-a2cf-0f32b505ed8b
//!
//! Failure policy endpoints (design 13): `GET /failure`, `PUT
//! /failure/policy` and `GET /failure/events`.
//!
//! The policy is part of the desired configuration, so a change is a
//! configuration transaction (draft → plan → approve → apply) made on the
//! operator's behalf; selecting fail-open requires every disclosure to be
//! acknowledged (FAIL-005). When the apply succeeds the selection reaches
//! the recovery runtime (`PolicyChanged`), the state service and the
//! capability set (the fallback capability follows fail-open).

use super::{capabilities, recovery, store, support};
use crate::api::{self, extract::Json as JsonBody, extract::Operator};
use crate::app::AppState;
use crate::confirm;
use crate::error::{ApiFailure, ApiResult};
use axum::Json;
use axum::extract::State;
use axum::response::Response;
use vop_contracts::api::{
    ApplyDraft, ApproveDraft, CreateDraft, FailureEvent, FailureEventList, FailureStatus,
    SetFailurePolicyRequest,
};
use vop_contracts::errors::ApiErrorCode;
use vop_domain::config::DesiredConfig;
use vop_domain::operation::OperationState;
use vop_domain::policy::FailurePolicy;
use vop_recovery::{Event, RecoveryStatus};

/// Events returned by `GET /failure/events`.
pub const EVENTS_LIMIT: u32 = 200;

fn active_event(s: &RecoveryStatus) -> Option<FailureEvent> {
    let f = s.active_failure.as_ref()?;
    Some(FailureEvent {
        class: s.failure_class?,
        policy: f.policy,
        reason: f.reason.clone(),
        started_at: s.detected_at.or(s.entered_at)?,
        ended_at: None,
        absent_protections: s
            .absent_protections
            .iter()
            .map(|c| {
                serde_json::to_value(c)
                    .ok()
                    .and_then(|v| v.as_str().map(str::to_owned))
                    .unwrap_or_else(|| format!("{c:?}"))
            })
            .collect(),
    })
}

/// `GET /failure`.
pub async fn status(State(ctx): State<AppState>) -> ApiResult<Json<FailureStatus>> {
    let cfg = support::current_config(&ctx).unwrap_or_default();
    let rs = ctx.areas.lifecycle.recovery_status();
    Ok(Json(FailureStatus {
        policy: rs
            .as_ref()
            .map_or(cfg.failure.policy, |s| s.selected_policy),
        disclosures: cfg.failure.disclosures_acknowledged.clone(),
        active: rs.as_ref().and_then(active_event),
    }))
}

/// `GET /failure/events`.
pub async fn events(State(ctx): State<AppState>) -> ApiResult<Json<FailureEventList>> {
    Ok(Json(FailureEventList {
        events: store::failure_events(&ctx.db, EVENTS_LIMIT)?,
    }))
}

/// Makes a new policy effective in the running controller.
pub async fn policy_applied(ctx: &AppState, cfg: &DesiredConfig) {
    let p = cfg.failure.policy;
    ctx.state.set_failure_policy(p);
    capabilities::register(ctx, cfg);
    ctx.areas.lifecycle.send(Event::PolicyChanged(p)).await;
    if p == FailurePolicy::FailOpen {
        recovery::render_fallback(ctx, cfg).await;
    }
}

/// `PUT /failure/policy`.
pub async fn set_policy(
    State(ctx): State<AppState>,
    op: Operator,
    JsonBody(req): JsonBody<SetFailurePolicyRequest>,
) -> ApiResult<Response> {
    if !req.is_complete() {
        return Err(ApiFailure::new(
            ApiErrorCode::ValidationFailed,
            "fail-open requires acknowledging every disclosure (absent protections, explicit-proxy clients)",
        ));
    }
    if let Some(why) = ctx.areas.lifecycle.config_changes_blocked() {
        return Err(support::invalid_state(format!(
            "configuration changes are blocked: {why}"
        )));
    }
    let (rev, mut cfg) = support::applied(&ctx)
        .ok_or_else(|| support::invalid_state("no configuration has been applied"))?;
    cfg.failure.policy = req.policy;
    cfg.failure.disclosures_acknowledged = req.acknowledged.clone();
    cfg.failure.acknowledged_at = Some(ctx.clock.now());
    cfg.failure.acknowledged_by = Some(op.actor.user.clone());
    let draft = ctx.config_txn.create_draft(
        &op.actor,
        CreateDraft {
            base: Some(rev),
            config: Some(cfg.clone()),
            ..CreateDraft::default()
        },
    )?;
    let plan = ctx.config_txn.plan(draft.id).await?;
    ctx.config_txn.approve(
        &op.actor,
        draft.id,
        &ApproveDraft {
            plan_hash: plan.plan_hash.clone(),
            confirmation: Some(confirm::APPLY.to_owned()),
        },
    )?;
    let id = ctx
        .config_txn
        .apply(
            &op.actor,
            op.origin,
            draft.id,
            &ApplyDraft {
                plan_hash: plan.plan_hash,
            },
        )
        .await?;
    let c = ctx.clone();
    let t = tokio::spawn(async move {
        if c.ops
            .wait(id)
            .await
            .is_some_and(|o| o.state == OperationState::Succeeded)
        {
            policy_applied(&c, &cfg).await;
        }
    });
    ctx.areas.lifecycle.spawn_task(t);
    Ok(api::accepted(id))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::app::AppContext;
    use vop_domain::config::FailOpenDisclosure;
    use vop_recovery::timing::FailureEventRow;

    #[tokio::test]
    async fn policy_and_events() {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = app.ctx.clone();
        let Json(s) = status(State(ctx.clone())).await.expect("status");
        assert_eq!(s.policy, FailurePolicy::FailClosed);
        assert!(s.active.is_none());
        let op = Operator {
            actor: crate::testkit::operator(),
            via: crate::auth::Via::Socket,
            origin: crate::ops::Origin::Gui,
        };
        let partial = SetFailurePolicyRequest {
            policy: FailurePolicy::FailOpen,
            acknowledged: vec![FailOpenDisclosure::AbsentProtections],
        };
        assert!(
            set_policy(State(ctx.clone()), op.clone(), JsonBody(partial))
                .await
                .is_err()
        );
        let full = SetFailurePolicyRequest {
            policy: FailurePolicy::FailOpen,
            acknowledged: FailOpenDisclosure::ALL.to_vec(),
        };
        let e = set_policy(State(ctx.clone()), op.clone(), JsonBody(full.clone()))
            .await
            .expect_err("no applied config");
        assert_eq!(e.code(), ApiErrorCode::InvalidState);
        *ctx.areas.lifecycle.config_block.write() = Some("storage".into());
        assert!(
            set_policy(State(ctx.clone()), op, JsonBody(full))
                .await
                .is_err()
        );
        store::upsert_failure_event(
            &ctx.db,
            &FailureEventRow {
                id: "fe-1".into(),
                entered_at: 1_000,
                exited_at: Some(2_000),
                policy: "fail_closed".into(),
                class: "vm".into(),
                absent_protections_json: "[]".into(),
            },
        )
        .expect("row");
        let Json(l) = events(State(ctx.clone())).await.expect("events");
        assert_eq!(l.events.len(), 1);
        let mut rs = RecoveryStatus {
            selected_policy: FailurePolicy::FailClosed,
            ..ctx_status()
        };
        assert!(active_event(&rs).is_none());
        rs.active_failure = Some(vop_domain::state::ActiveFailure {
            policy: FailurePolicy::FailClosed,
            reason: "VM crashed".into(),
        });
        rs.failure_class = Some(vop_domain::policy::FailureClass::Vm);
        rs.detected_at = Some(vop_domain::UtcTimestamp::from_millis(5));
        rs.absent_protections = vec![vop_domain::capability::CapabilityId::Proxy];
        let ev = active_event(&rs).expect("active");
        assert_eq!(ev.reason, "VM crashed");
        assert_eq!(ev.absent_protections.len(), 1);
    }

    fn ctx_status() -> RecoveryStatus {
        let rc = vop_recovery::RecoveryConfig::default();
        vop_recovery::RecoveryEngine::new(
            rc,
            vop_recovery::Stamp {
                mono_ms: 0,
                utc: vop_domain::UtcTimestamp::from_millis(0),
            },
        )
        .status()
    }
}
