//! Requirements: UPD-001, UPD-003, PRE-004, REQ-005
//!
//! Version inventory, advisories and the qualification badge (design 11.3,
//! 22). The badge is `vop_maintenance::versions::running_qualification`:
//! the matrix status of the running combination, capped at
//! `functionally_verified` whenever the advisory gate does not pass
//! (unresolved critical, unassessed or stale evidence, or a deployed
//! matrix component never checked against an advisory source).

use crate::app::{AppContext, AppState};
use crate::error::ApiResult;
use axum::extract::State;
use vop_contracts::api::{AdvisoryList, VersionsReport};
use vop_domain::UtcTimestamp;
use vop_domain::versions::QualificationRecord;
use vop_maintenance::advisories::{
    ComponentEvidence, DEFAULT_MAX_EVIDENCE_AGE_MS, GateResult, qualification_gate,
};
use vop_maintenance::versions::{MATRIX_COMPONENTS, matrix_field, running_qualification};

/// The advisory gate for the running combination at `now`.
pub fn gate(ctx: &AppContext, now: UtcTimestamp) -> (Option<QualificationRecord>, GateResult) {
    let (_, running) = ctx.areas.maintenance.backend().qualification(ctx);
    let data = ctx.areas.maintenance.persisted(ctx);
    let mut components: Vec<ComponentEvidence> = Vec::new();
    if let Some(r) = &running {
        for name in MATRIX_COMPONENTS {
            let version = matrix_field(r, name).unwrap_or_default().to_owned();
            let checked = data
                .evidence
                .iter()
                .find(|e| e.component == name && e.version == version)
                .map(|e| e.checked.clone())
                .unwrap_or_default();
            components.push(ComponentEvidence {
                component: name.to_owned(),
                version,
                checked,
            });
        }
    }
    let g = qualification_gate(
        &components,
        &data.advisories,
        now,
        DEFAULT_MAX_EVIDENCE_AGE_MS,
    );
    (running, g)
}

/// The version report with the effective qualification badge.
pub fn report(ctx: &AppContext) -> VersionsReport {
    let now = ctx.clock.now();
    let (running, g) = gate(ctx, now);
    let qualification = running.map(|mut r| {
        r.status = running_qualification(Some(&r), &g);
        r
    });
    VersionsReport {
        inventory: ctx.areas.maintenance.persisted(ctx).inventory,
        qualification,
    }
}

/// `GET /versions`.
pub async fn get_versions(State(ctx): State<AppState>) -> ApiResult<axum::Json<VersionsReport>> {
    Ok(axum::Json(report(&ctx)))
}

/// `GET /advisories`.
pub async fn get_advisories(State(ctx): State<AppState>) -> ApiResult<axum::Json<AdvisoryList>> {
    let data = ctx.areas.maintenance.persisted(&ctx);
    Ok(axum::Json(AdvisoryList {
        advisories: data.advisories,
        fetched_at: data.advisories_fetched_at,
    }))
}
