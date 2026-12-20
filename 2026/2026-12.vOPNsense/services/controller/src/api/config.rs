//! Requirements: CFG-001, CFG-002, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c27119-8d66-423f-b6a3-b61b86293c98
//!
//! Configuration transaction endpoints (design 20.2 `/config/*`): the
//! applied configuration, revisions, drafts (create, patch, validate,
//! plan, approve, apply, discard), import and plain export. Validation
//! adds the host-dependent warnings of the lifecycle area
//! (`lifecycle::host::draft_host_warnings`) to its answer. The protected
//! export (`POST /config/export`) belongs to the configuration & security
//! area.

use super::extract::{Json, Operator, Path, Query};
use super::{accepted, ack};
use crate::app::AppState;
use crate::areas::lifecycle::{admin_path, support};
use crate::error::ApiResult;
use axum::Router;
use axum::extract::State;
use axum::http::HeaderValue;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, patch, post};
use vop_contracts::api::{
    ApplyDraft, ApproveDraft, ConfigFormat, ConfigView, CreateDraft, DraftView, ExportConfigQuery,
    ImportConfig, PatchDraft, Plan, RevisionList, ValidationReport, paths,
};
use vop_domain::ids::RevisionId;

/// Configuration routes.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(paths::CONFIG, get(view))
        .route(paths::CONFIG_REVISIONS, get(revisions))
        .route(paths::CONFIG_DRAFTS, post(create))
        .route(paths::CONFIG_DRAFT, patch(patch_draft).get(draft))
        .route(paths::CONFIG_DRAFT_VALIDATE, post(validate))
        .route(paths::CONFIG_DRAFT_PLAN, post(plan))
        .route(paths::CONFIG_DRAFT_APPROVE, post(approve))
        .route(paths::CONFIG_DRAFT_APPLY, post(apply))
        .route(paths::CONFIG_DRAFT_DISCARD, post(discard))
        .route(paths::CONFIG_IMPORT, post(import))
        .route(paths::CONFIG_EXPORT, get(export))
}

async fn view(State(ctx): State<AppState>) -> ApiResult<axum::Json<ConfigView>> {
    Ok(axum::Json(ctx.config_txn.view()?))
}

async fn revisions(State(ctx): State<AppState>) -> ApiResult<axum::Json<RevisionList>> {
    Ok(axum::Json(ctx.config_txn.revisions()?))
}

async fn draft(
    State(ctx): State<AppState>,
    Path(id): Path<RevisionId>,
) -> ApiResult<axum::Json<DraftView>> {
    Ok(axum::Json(ctx.config_txn.draft(id)?))
}

async fn create(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<CreateDraft>,
) -> ApiResult<axum::Json<DraftView>> {
    Ok(axum::Json(ctx.config_txn.create_draft(&op.actor, req)?))
}

async fn patch_draft(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<RevisionId>,
    Json(req): Json<PatchDraft>,
) -> ApiResult<axum::Json<DraftView>> {
    Ok(axum::Json(ctx.config_txn.patch_draft(&op.actor, id, req)?))
}

async fn validate(
    State(ctx): State<AppState>,
    Path(id): Path<RevisionId>,
) -> ApiResult<axum::Json<ValidationReport>> {
    let mut report = ctx.config_txn.validate(id)?;
    // Host-dependent warnings (role NICs as the host uses them today;
    // HW-01, HW-05) are added to this answer only: they never change
    // validity and are not stored with the draft, because host facts
    // change.
    let cfg = ctx.config_txn.draft(id)?.config;
    report
        .issues
        .extend(crate::areas::lifecycle::host::draft_host_warnings(&ctx, &cfg).await);
    Ok(axum::Json(report))
}

async fn plan(
    State(ctx): State<AppState>,
    Path(id): Path<RevisionId>,
) -> ApiResult<axum::Json<Plan>> {
    // Use this immutable revision's roles even when another draft is newer.
    // Host facts are advisory and volatile, so keep them out of the stored
    // plan and its hash. Activation checks them again before changing a NIC.
    let cfg = ctx.config_txn.draft(id)?.config;
    let ports = ctx.areas.lifecycle.ports(&ctx);
    let checks = ports.host.advisories(&support::roles(Some(&cfg))).await;
    let mut plan = ctx.config_txn.plan(id).await?;
    plan.host_access = Some(
        admin_path::access_warnings(&checks.advisories)
            .into_iter()
            .cloned()
            .collect(),
    );
    Ok(axum::Json(plan))
}

async fn approve(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<RevisionId>,
    Json(req): Json<ApproveDraft>,
) -> ApiResult<Response> {
    ctx.config_txn.approve(&op.actor, id, &req)?;
    Ok(ack())
}

async fn apply(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<RevisionId>,
    Json(req): Json<ApplyDraft>,
) -> ApiResult<Response> {
    let opid = ctx.config_txn.apply(&op.actor, op.origin, id, &req).await?;
    Ok(accepted(opid))
}

async fn discard(State(ctx): State<AppState>, Path(id): Path<RevisionId>) -> ApiResult<Response> {
    let activation = ctx.setup.read().activation;
    ctx.config_txn.discard(id)?;
    // Closing the last recovery draft also closes its failed wizard run.
    // Never detach a running or newly submitted activation.
    if let Some(operation) = activation
        && ctx
            .ops
            .get(operation)?
            .is_some_and(|op| op.state.is_terminal())
        && ctx.open_draft()?.is_none()
    {
        let mut setup = ctx.setup.write();
        if !setup.activated && setup.activation == activation {
            setup.activation = None;
        }
    }
    Ok(ack())
}

async fn import(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<ImportConfig>,
) -> ApiResult<axum::Json<DraftView>> {
    Ok(axum::Json(ctx.config_txn.import(&op.actor, &req)?))
}

async fn export(
    State(ctx): State<AppState>,
    Query(q): Query<ExportConfigQuery>,
) -> ApiResult<Response> {
    let format = q.format.unwrap_or(ConfigFormat::Toml);
    let text = ctx.config_txn.export(format)?;
    let (ctype, name) = match format {
        ConfigFormat::Toml => ("application/toml", "vopnsense-config.toml"),
        ConfigFormat::Json => ("application/json", "vopnsense-config.json"),
    };
    let mut resp = text.into_response();
    let h = resp.headers_mut();
    h.insert(header::CONTENT_TYPE, HeaderValue::from_static(ctype));
    if let Ok(v) = HeaderValue::from_str(&format!("attachment; filename=\"{name}\"")) {
        h.insert(header::CONTENT_DISPOSITION, v);
    }
    Ok(resp)
}
