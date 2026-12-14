//! Requirements: LOG-001, LOG-002, MON-001
//!
//! Telemetry export jobs and the telemetry maintenance task (design 19).
//!
//! * `POST /telemetry/export {dataset, format, from, to}` starts an
//!   operation that streams the dataset through `vop_telemetry::export`
//!   (the same redaction as ingest) into `<root>/telemetry/exports/`.
//!   `GET /telemetry/exports/{id}` reports the job; with `?download=true`
//!   it returns the file through the authenticated API. Nothing is sent
//!   anywhere else (LOG-002).
//! * Retention runs hourly and metric rollup every 5 minutes
//!   (`vop_telemetry::retention::spawn_maintenance`); the policy follows
//!   the applied configuration (30 days and 20 GiB by default, LOG-001).

use super::{ExportJob, exports_dir, fn_step};
use crate::api::extract::{Json, Operator, Path, Query};
use crate::app::{AppContext, AppState};
use crate::error::{ApiFailure, ApiResult, not_found};
use crate::ops::{OpSpec, StepError};
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use parking_lot::RwLock;
use std::sync::Arc;
use std::time::Duration;
use vop_contracts::api::{TelemetryExportRequest, TelemetryExportStatus};
use vop_contracts::errors::ApiErrorCode;
use vop_domain::config::TelemetryCfg;
use vop_domain::ids::OperationId;
use vop_domain::operation::ResourceDomain;
use vop_domain::{Bytes, UtcTimestamp};
use vop_telemetry::RetentionPolicy;
use vop_telemetry::export::{ExportQuery, export_from_api};
use vop_telemetry::retention::{MaintenanceSchedule, spawn_maintenance};

/// How often the retention policy is refreshed from the configuration.
pub const POLICY_REFRESH: Duration = Duration::from_secs(300);

/// The controller clock as a telemetry clock.
#[derive(Debug, Clone)]
pub struct TelemetryClock(pub Arc<dyn crate::clock::Clock>);

impl vop_telemetry::Clock for TelemetryClock {
    fn now(&self) -> UtcTimestamp {
        self.0.now()
    }
}

/// The retention policy of the applied configuration (defaults without).
pub fn policy(ctx: &AppContext) -> RetentionPolicy {
    match ctx.config_txn.applied() {
        Ok(Some((_, cfg, _))) => RetentionPolicy::from(&cfg.telemetry),
        _ => RetentionPolicy::from(&TelemetryCfg::default()),
    }
}

/// Starts telemetry rollup (5 min) and retention (hourly) until shutdown.
pub fn start_retention(ctx: &AppState) {
    let store = match ctx.areas.maintenance.telemetry_store(ctx) {
        Ok(s) => s,
        Err(e) => {
            tracing::warn!(error = %e, "telemetry store unavailable; retention not started");
            return;
        }
    };
    let pol = Arc::new(RwLock::new(policy(ctx)));
    let (join, _status) = spawn_maintenance(
        store,
        pol.clone(),
        Arc::new(TelemetryClock(ctx.clock.clone())),
        MaintenanceSchedule::default(),
    );
    let c = ctx.clone();
    tokio::spawn(async move {
        loop {
            tokio::select! {
                () = c.shutdown.cancelled() => break,
                () = tokio::time::sleep(POLICY_REFRESH) => *pol.write() = policy(&c),
            }
        }
        join.abort();
    });
}

/// `POST /telemetry/export`.
pub async fn create(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<TelemetryExportRequest>,
) -> ApiResult<Response> {
    ExportQuery::from_api(&req).map_err(|e| {
        ApiFailure::new(
            ApiErrorCode::Unsupported,
            format!("{e}; the cache inventory and the audit log are exported from their own pages"),
        )
    })?;
    let c = ctx.clone();
    let step = fn_step("Export telemetry", move |cx| {
        let (c, req) = (c.clone(), req.clone());
        async move {
            let job = run_export(&c, &req, cx.operation_id).await?;
            cx.report(format!("{} row(s) exported", job.rows));
            c.areas
                .maintenance
                .jobs()
                .exports
                .insert(cx.operation_id, job);
            Ok(())
        }
    });
    let id = ctx.ops.submit(
        OpSpec::new("telemetry.export", ResourceDomain::Independent)
            .step(step)
            .by(Some(op.actor), op.origin),
    )?;
    Ok(crate::api::accepted(id))
}

/// Writes the export file of operation `id`.
pub async fn run_export(
    ctx: &AppContext,
    req: &TelemetryExportRequest,
    id: OperationId,
) -> Result<ExportJob, StepError> {
    let store = ctx
        .areas
        .maintenance
        .telemetry_store(ctx)
        .map_err(StepError::new)?;
    let dir = exports_dir(ctx);
    std::fs::create_dir_all(&dir).map_err(super::step_err)?;
    let (req, stem) = (req.clone(), id.to_string());
    let summary = tokio::task::spawn_blocking(move || export_from_api(&store, &req, &dir, &stem))
        .await
        .map_err(super::step_err)?
        .map_err(super::step_err)?;
    Ok(ExportJob {
        path: summary.path,
        rows: summary.rows,
        bytes: summary.bytes.0,
    })
}

/// `GET /telemetry/exports/{id}` query.
#[derive(Debug, Clone, Copy, Default, serde::Deserialize)]
pub struct ExportItemQuery {
    /// Return the file instead of the status.
    #[serde(default)]
    pub download: bool,
}

/// `GET /telemetry/exports/{id}`.
pub async fn get_export(
    State(ctx): State<AppState>,
    Path(id): Path<uuid::Uuid>,
    Query(q): Query<ExportItemQuery>,
) -> ApiResult<Response> {
    let id = OperationId::from_uuid(id);
    let job = ctx.areas.maintenance.jobs().exports.get(&id).cloned();
    if let Some(j) = job {
        if q.download {
            let bytes = std::fs::read(&j.path)
                .map_err(|e| ApiFailure(crate::error::internal(e)))?;
            let csv = j.path.extension().is_some_and(|e| e == "csv");
            let name = j
                .path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("export")
                .to_owned();
            return Ok((
                [
                    (
                        header::CONTENT_TYPE,
                        if csv { "text/csv" } else { "application/json" }.to_owned(),
                    ),
                    (
                        header::CONTENT_DISPOSITION,
                        format!("attachment; filename=\"{name}\""),
                    ),
                ],
                bytes,
            )
                .into_response());
        }
        return Ok(axum::Json(TelemetryExportStatus {
            operation_id: id,
            ready: true,
            size: Some(Bytes(j.bytes)),
            rows: Some(j.rows),
            download: Some(format!("/telemetry/exports/{id}?download=true")),
        })
        .into_response());
    }
    match ctx.ops.get(id)? {
        Some(op) if op.kind == "telemetry.export" && !op.state.is_terminal() => {
            Ok(axum::Json(TelemetryExportStatus {
                operation_id: id,
                ready: false,
                size: None,
                rows: None,
                download: None,
            })
            .into_response())
        }
        Some(op) if op.kind == "telemetry.export" => Err(ApiFailure::new(
            ApiErrorCode::InvalidState,
            format!(
                "the export failed: {}",
                op.message.unwrap_or_else(|| "no file was produced".to_owned())
            ),
        )),
        _ => Err(not_found(format!("export {id}"))),
    }
}
