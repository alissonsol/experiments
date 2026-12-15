//! Requirements: FLT-001, FLT-002, FLT-003, SEC-004, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e79a7f-19f5-4120-8e4c-7b25c222afd0
//!
//! Filtering, IDS and exception endpoints (design 20.2 "Filtering"):
//! security event search and statistics over the telemetry store, the
//! coverage statement, the IDS inventory with its review queue, the rule
//! review and mode switch, and the exceptions. Review and exception
//! changes are recorded at once and pushed to the guest by an
//! `ids.policy` operation (`202`) that re-delivers only the IDS section
//! and files; the mode switch is a configuration change through the
//! normal draft → plan → approve → apply path (a disruptive plan needs
//! the typed confirmation `APPLY` bound to the plan hash shown in the
//! refusal; a refused switch leaves no draft).

use super::pipeline::refresh_steps;
use super::{ConfigSecurity, exceptions};
use crate::api::accepted;
use crate::api::extract::{Json, Operator, Path, Query};
use crate::app::{AppContext, AppState};
use crate::approvals::ApprovalSubject;
use crate::confirm;
use crate::error::ApiResult;
use crate::ops::{OpSpec, OpStep, Origin, StepCx, StepError};
use async_trait::async_trait;
use axum::extract::State;
use axum::response::Response;
use vop_contracts::api::{
    ApplyDraft, ApproveDraft, CoverageReport, CreateDraft, CreateExceptionRequest, ExceptionList,
    FilteringStats, IdsInventory, IdsRuleReview, Plan, SecurityEventPage, SecurityEventQuery,
    SetIdsMode,
};
use vop_contracts::errors::{ApiError, ApiErrorCode, ConfirmationRequired};
use vop_contracts::guest::GuestServiceName;
use vop_contracts::privileged::canonical_hash;
use vop_domain::UtcTimestamp;
use vop_domain::approval::ApprovalKind;
use vop_domain::config::DesiredConfig;
use vop_domain::ids::{Actor, ExceptionId, OperationId, RevisionId};
use vop_domain::operation::ResourceDomain;
use vop_filtering::coverage::{CoverageInputs, ServiceState, build_statement};
use vop_telemetry::TelemetryError;
use vop_telemetry::query::{EventFilter, security_events};
use vop_telemetry::stats::filtering_stats;

/// Default statistics window: the last 24 hours.
pub const DEFAULT_STATS_WINDOW_MS: i64 = 24 * 3600 * 1000;
/// Entries of the statistics top lists.
pub const STATS_TOP_N: usize = 10;

/// Maps a telemetry failure to the API error.
pub fn telemetry_error(e: &TelemetryError) -> ApiError {
    match e {
        TelemetryError::InvalidCursor => ApiError::new(ApiErrorCode::BadRequest, "invalid cursor"),
        TelemetryError::InvalidQuery(m) => ApiError::new(ApiErrorCode::BadRequest, m.clone()),
        TelemetryError::TimestampOutOfRange(_) => {
            ApiError::new(ApiErrorCode::BadRequest, e.to_string())
        }
        other => ApiError::new(ApiErrorCode::Internal, format!("telemetry: {other}")),
    }
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> Result<T, TelemetryError> + Send + 'static,
) -> Result<T, ApiError> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| ApiError::new(ApiErrorCode::Internal, format!("query task: {e}")))?
        .map_err(|e| telemetry_error(&e))
}

/// `GET /filtering/events`.
pub async fn events(
    State(ctx): State<AppState>,
    Query(q): Query<SecurityEventQuery>,
) -> ApiResult<axum::Json<SecurityEventPage>> {
    let store = ctx.areas.config_security.query_store(&ctx)?;
    let (f, p) = EventFilter::from_api(&q);
    Ok(axum::Json(
        blocking(move || security_events(&store, &f, &p)).await?,
    ))
}

/// `GET /filtering/stats` (optional `from`/`to` and the event filters;
/// default window: the last 24 hours).
pub async fn stats(
    State(ctx): State<AppState>,
    Query(q): Query<SecurityEventQuery>,
) -> ApiResult<axum::Json<FilteringStats>> {
    let store = ctx.areas.config_security.query_store(&ctx)?;
    let now = ctx.clock.now();
    let (mut f, _) = EventFilter::from_api(&q);
    let to = f.range.to.unwrap_or(now);
    if f.range.from.is_none() {
        f.range.from = Some(UtcTimestamp::from_millis(
            to.as_millis() - DEFAULT_STATS_WINDOW_MS,
        ));
    }
    f.range.to = Some(to);
    let s = blocking(move || filtering_stats(&store, &f, STATS_TOP_N, now)).await?;
    Ok(axum::Json(s.stats))
}

fn applied_config(ctx: &AppContext) -> Result<DesiredConfig, ApiError> {
    Ok(ctx
        .config_txn
        .applied()?
        .map(|(_, c, _)| c)
        .unwrap_or_default())
}

fn service_state(
    h: Option<&vop_contracts::guest::GuestHealth>,
    names: &[GuestServiceName],
) -> ServiceState {
    let Some(h) = h else {
        return ServiceState::Unavailable {
            reason: "the guest agent is not reachable".to_owned(),
        };
    };
    let reported: Vec<_> = names
        .iter()
        .filter(|n| h.services.iter().any(|s| s.name == **n))
        .collect();
    if reported.is_empty() {
        return ServiceState::NotConfigured;
    }
    match reported.iter().find(|n| !h.is_running(***n)) {
        Some(n) => ServiceState::Unavailable {
            reason: format!("{n:?} is not running"),
        },
        None => ServiceState::Available,
    }
}

fn count_clients(ctx: &AppContext, status: &str) -> Result<u32, ApiError> {
    let n: i64 = ctx
        .db
        .with(|d| {
            d.conn().query_row(
                "SELECT count(*) FROM client WHERE status = ?1",
                [status],
                |r| r.get(0),
            )
        })
        .map_err(crate::error::internal)?;
    Ok(u32::try_from(n).unwrap_or(u32::MAX))
}

/// The coverage inputs from the applied configuration, the guest health,
/// the clients and the exceptions.
pub async fn coverage_inputs(
    ctx: &AppContext,
    area: &ConfigSecurity,
) -> Result<CoverageInputs, ApiError> {
    let cfg = applied_config(ctx)?;
    let health = area.ports().guest_health().await.ok();
    let now = ctx.clock.now();
    let mut unavailable = Vec::new();
    if health.is_none() {
        unavailable.push("guest service health".to_owned());
    }
    if area.telemetry().is_none() {
        unavailable.push("live guest stream ingestion".to_owned());
    }
    let exceptions = exceptions::list(&ctx.db)?;
    let mut known_limitations = Vec::new();
    if area.ids.inventory().is_none() {
        known_limitations.push(
            "no IDS rule inventory has been received from the guest: the network IDS runs alert-only and \
             payload inspection rules are not rendered"
                .to_owned(),
        );
    }
    if exceptions
        .iter()
        .any(|e| e.control != vop_domain::policy::ControlKind::IdsRule)
    {
        known_limitations.push(
            "exceptions for controls other than IDS rules are stored but not enforced".to_owned(),
        );
    }
    Ok(CoverageInputs {
        ids_mode: cfg.ids.mode,
        network_ids: service_state(health.as_ref(), &[GuestServiceName::SuricataNetwork]),
        payload_ids: service_state(
            health.as_ref(),
            &[GuestServiceName::SuricataPayload, GuestServiceName::Icapd],
        ),
        antivirus: service_state(
            health.as_ref(),
            &[GuestServiceName::Clamd, GuestServiceName::CIcap],
        ),
        enrolled_clients: count_clients(ctx, "active")?,
        direct_clients: count_clients(ctx, "direct")?,
        approved_exclusions: if cfg.exclusions.is_approved() {
            u32::try_from(cfg.exclusions.entries.len()).unwrap_or(u32::MAX)
        } else {
            0
        },
        active_exceptions: exceptions::active_count(&exceptions, now),
        failure_fallback: ctx
            .areas
            .lifecycle
            .recovery_status()
            .filter(|s| s.active_failure.is_some())
            .map(|s| s.selected_policy),
        unavailable_measurements: unavailable,
        known_limitations,
    })
}

/// `GET /filtering/coverage`.
pub async fn coverage(State(ctx): State<AppState>) -> ApiResult<axum::Json<CoverageReport>> {
    let inputs = coverage_inputs(&ctx, &ctx.areas.config_security).await?;
    Ok(axum::Json(
        build_statement(&inputs).to_report(ctx.clock.now()),
    ))
}

/// `GET /ids/inventory`.
pub async fn ids_inventory(State(ctx): State<AppState>) -> ApiResult<axum::Json<IdsInventory>> {
    let mode = applied_config(&ctx)?.ids.mode;
    Ok(axum::Json(ctx.areas.config_security.ids.view(
        &ctx.db,
        mode,
        ctx.clock.now(),
    )?))
}

/// A step without external effect (the change is already recorded).
struct Noted {
    name: &'static str,
    message: String,
}

#[async_trait]
impl OpStep for Noted {
    fn name(&self) -> String {
        self.name.to_owned()
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        cx.report(self.message.clone());
        Ok(())
    }
}

/// Submits the `ids.policy` operation: re-delivers the IDS part of the
/// applied revision with the current inventory, policy and exceptions.
pub async fn submit_policy_push(
    ctx: &AppContext,
    actor: Option<&Actor>,
    origin: Origin,
    what: &str,
) -> Result<OperationId, ApiError> {
    let mut steps: Vec<Box<dyn OpStep>> = vec![Box::new(Noted {
        name: "record",
        message: what.to_owned(),
    })];
    let push = refresh_steps(ctx, actor).await?;
    if push.is_empty() {
        steps.push(Box::new(Noted {
            name: "guest-push",
            message: "no configuration applied yet; the next apply carries the policy".to_owned(),
        }));
    }
    steps.extend(push);
    let mut spec = OpSpec::new("ids.policy", ResourceDomain::GuestConfig)
        .by(actor.cloned(), origin)
        .steps(steps);
    // Only a succeeded push clears the pending state of this inventory
    // version (`sync_ids_rules` retries otherwise).
    if let Some(version) = ctx.areas.config_security.ids.inventory().map(|i| i.version) {
        let marker = ctx.areas.config_security.ids.push_marker();
        spec = spec.on_finish(move |op| {
            if op.state == vop_domain::operation::OperationState::Succeeded {
                marker.mark(&version);
            }
        });
    }
    ctx.ops.submit(spec)
}

/// Submits the `proxy.ca` operation: re-delivers the proxy model of the
/// applied revision after the signing CA changed (its `refid` is part of
/// the section). `Ok(None)` before the first apply (the next apply
/// carries it).
pub async fn submit_proxy_refresh(ctx: &AppContext) -> Result<Option<OperationId>, ApiError> {
    let push =
        super::pipeline::scoped_refresh_steps(ctx, None, super::pipeline::Scope::Proxy).await?;
    if push.is_empty() {
        return Ok(None);
    }
    let mut steps: Vec<Box<dyn OpStep>> = vec![Box::new(Noted {
        name: "record",
        message: "the signing inspection CA changed; re-delivering the proxy model".to_owned(),
    })];
    steps.extend(push);
    ctx.ops
        .submit(
            OpSpec::new("proxy.ca", ResourceDomain::GuestConfig)
                .by(None, Origin::System)
                .steps(steps),
        )
        .map(Some)
}

/// `POST /ids/rules/review`: the operator's decisions are the approval
/// (audited); new drops never come from anywhere else (FLT-003).
pub async fn ids_review(
    State(ctx): State<AppState>,
    op: Operator,
    Json(review): Json<IdsRuleReview>,
) -> ApiResult<Response> {
    let subject = ApprovalSubject::Other {
        kind: ApprovalKind::IdsRules,
        value: serde_json::to_value(&review).map_err(crate::error::internal)?,
    };
    let summary = format!(
        "IDS rule review of inventory {} ({} decision(s))",
        review.version,
        review.decisions.len()
    );
    let area = &ctx.areas.config_security;
    // Validate first (a stale or invalid review records nothing), then
    // record the audited authorization, then the decisions: every stored
    // decision has its approval and no approval names a rejected review.
    let prepared = area
        .ids
        .prepare_review(&op.actor.user, &review, ctx.clock.now())?;
    ctx.approvals
        .authorize_action(&op.actor, ApprovalKind::IdsRules, &subject, &summary)?;
    let (records, created) = super::ids::IdsState::commit_review(&ctx.db, prepared)?;
    let what = format!(
        "{} rule decision(s) recorded, {} rule(s) disabled by exception",
        records.len(),
        created.len()
    );
    let id = submit_policy_push(&ctx, Some(&op.actor), op.origin, &what).await?;
    Ok(accepted(id))
}

/// `PUT /ids/mode`: a configuration change (`ids.mode`) planned, approved
/// by this request and applied.
pub async fn ids_mode(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<SetIdsMode>,
) -> ApiResult<Response> {
    let id = set_ids_mode(&ctx, &op.actor, op.origin, &req).await?;
    Ok(accepted(id))
}

/// Draft → plan → approve → apply of an IDS mode change.
///
/// A busy configuration (an apply or another guest-config operation
/// running) is refused first with its own error, before any draft exists.
/// A disruptive plan is approved only with the typed confirmation
/// [`confirm::APPLY`] together with the hash of that very plan
/// ([`confirmation_hash`]); otherwise the request fails with `409`
/// carrying [`ConfirmationRequired`] (the plan's steps, impact and hash)
/// so the operator sees the impact before confirming (CFG-001). Whenever
/// the switch is not started, the draft created for it is discarded so no
/// orphan draft is left behind.
pub async fn set_ids_mode(
    ctx: &AppContext,
    actor: &Actor,
    origin: Origin,
    req: &SetIdsMode,
) -> Result<OperationId, ApiError> {
    ctx.config_txn.ensure_idle()?;
    let applied = ctx.config_txn.applied()?;
    let mut cfg = applied
        .as_ref()
        .map(|(_, c, _)| c.clone())
        .unwrap_or_default();
    cfg.ids.mode = req.mode;
    let draft = ctx.config_txn.create_draft(
        actor,
        CreateDraft {
            base: applied.as_ref().map(|(id, ..)| *id),
            config: Some(cfg),
            secrets: Default::default(),
        },
    )?;
    let result = plan_approve_apply(ctx, actor, origin, draft.id, req).await;
    if result.is_err() {
        // Best effort: the original error is what the operator needs; a
        // failing discard leaves only a draft the GUI can discard.
        if let Err(e) = ctx.config_txn.abandon(draft.id) {
            tracing::warn!(draft = %draft.id, error = %e, "discarding the IDS mode draft failed");
        }
    }
    result
}

/// Hash binding a typed confirmation to a plan's content: its base
/// revision, diff and steps (not the draft id, which is new on every
/// request).
pub fn confirmation_hash(plan: &Plan) -> Result<String, ApiError> {
    canonical_hash(&(plan.base, &plan.diff, &plan.steps)).map_err(crate::error::internal)
}

async fn plan_approve_apply(
    ctx: &AppContext,
    actor: &Actor,
    origin: Origin,
    draft: RevisionId,
    req: &SetIdsMode,
) -> Result<OperationId, ApiError> {
    let plan = ctx.config_txn.plan(draft).await?;
    if plan.is_disruptive() {
        let hash = confirmation_hash(&plan)?;
        let confirmed = confirm::matches(req.confirmation.as_deref(), confirm::APPLY)
            && req.plan_hash.as_deref() == Some(hash.as_str());
        if !confirmed {
            let changed = req.plan_hash.is_some();
            return Err(ApiError::needs_confirmation(
                format!(
                    "{}this IDS mode change interrupts forwarding; review the plan and confirm it \
                     with the typed confirmation {} and its plan_hash; nothing was changed",
                    if changed {
                        "the plan changed since it was shown: "
                    } else {
                        ""
                    },
                    confirm::APPLY
                ),
                ConfirmationRequired {
                    phrase: confirm::APPLY.to_owned(),
                    plan_hash: hash,
                    steps: plan.steps.clone(),
                },
            ));
        }
    }
    ctx.config_txn.approve(
        actor,
        draft,
        &ApproveDraft {
            plan_hash: plan.plan_hash.clone(),
            confirmation: req.confirmation.clone(),
        },
    )?;
    ctx.config_txn
        .apply(
            actor,
            origin,
            draft,
            &ApplyDraft {
                plan_hash: plan.plan_hash,
            },
        )
        .await
}

/// `GET /exceptions`.
pub async fn list_exceptions(State(ctx): State<AppState>) -> ApiResult<axum::Json<ExceptionList>> {
    Ok(axum::Json(ExceptionList {
        exceptions: exceptions::list(&ctx.db)?,
    }))
}

/// `POST /exceptions`.
pub async fn create_exception(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<CreateExceptionRequest>,
) -> ApiResult<Response> {
    let now = ctx.clock.now();
    let inv = ctx.areas.config_security.ids.inventory();
    exceptions::validate(&req, now, inv.as_ref())?;
    let e = exceptions::create(&ctx.db, &op.actor.user, &req, now)?;
    let id = submit_policy_push(
        &ctx,
        Some(&op.actor),
        op.origin,
        &format!("exception {} recorded", e.id),
    )
    .await?;
    Ok(accepted(id))
}

/// `DELETE /exceptions/{id}`.
pub async fn delete_exception(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<ExceptionId>,
) -> ApiResult<Response> {
    exceptions::delete(&ctx.db, id)?;
    let opid = submit_policy_push(
        &ctx,
        Some(&op.actor),
        op.origin,
        &format!("exception {id} removed"),
    )
    .await?;
    Ok(accepted(opid))
}
