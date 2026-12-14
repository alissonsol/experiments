//! Requirements: CFG-002, DAT-003, LOG-002
//!
//! Diagnostics bundles (design 22): a zip with versions, the inventory, the
//! state snapshot, guest versions, recent operations, diagnostic logs, and
//! on request the privileged journal, the VM console tail and the applied
//! configuration (secret references only). Everything is redacted, then
//! the secret scanner runs over the zipped files with the values of the
//! secret store as known secrets; any finding blocks the bundle and only
//! the finding locations are reported. A clean bundle is written to
//! `<state>/diagnostics/` (mode 0600, the newest 5 are kept) and offered
//! through `GET /diagnostics/{id}` and `GET /diagnostics/{id}/download`.

use super::{DiagnosticsJob, diagnostics_dir, fn_step, step_err};
use crate::api::extract::{Json, Operator, Path};
use crate::app::{AppContext, AppState};
use crate::error::{ApiFailure, ApiResult, not_found};
use crate::ops::{OpSpec, StepError};
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use vop_contracts::api::{DiagnosticsRequest, DiagnosticsResult};
use vop_contracts::errors::ApiErrorCode;
use vop_contracts::privileged::{PrivOp, PrivOutput, PrivRequest};
use vop_domain::ids::OperationId;
use vop_domain::operation::ResourceDomain;
use vop_domain::{Bytes, Secret};
use vop_maintenance::MaintenanceError;
use vop_maintenance::diagnostics::{BundleFile, DiagnosticsSources, build_bundle};

/// Bundles kept on disk.
pub const KEEP_BUNDLES: usize = 5;
/// Operations included in the bundle.
pub const OPERATIONS_IN_BUNDLE: u32 = 200;

fn json_value<T: serde::Serialize>(v: &T) -> serde_json::Value {
    serde_json::to_value(v).unwrap_or(serde_json::Value::Null)
}

async fn privileged_journal(ctx: &AppContext, req: &DiagnosticsRequest) -> Option<String> {
    let op = PrivOp::ReadJournal {
        since: req.events_since,
    };
    match ctx.ports.privileged.call(PrivRequest::new(op, None)).await {
        Ok(PrivOutput::Journal { entries }) => Some(
            entries
                .iter()
                .map(|e| serde_json::to_string(e).unwrap_or_default())
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        Ok(_) => Some("unexpected answer from the privileged helper".to_owned()),
        Err(e) => Some(format!("privileged journal unavailable: {e}")),
    }
}

/// Gathers the bundle sources.
pub async fn gather(ctx: &AppContext, req: &DiagnosticsRequest) -> DiagnosticsSources {
    let m = &ctx.areas.maintenance;
    let backend = m.backend();
    let data = m.persisted(ctx);
    let mut logs = backend.diagnostic_logs(ctx).await;
    if let Ok(ops) = ctx.ops.list(OPERATIONS_IN_BUNDLE) {
        logs.push(BundleFile {
            path: "operations.json".to_owned(),
            content: serde_json::to_vec_pretty(&ops).unwrap_or_default(),
        });
    }
    let guest_health = match backend.guest_versions(ctx).await {
        Ok(v) => Some(json_value(&v)),
        Err(e) => Some(serde_json::json!({"unavailable": e})),
    };
    let config_toml = if req.config {
        match ctx.config_txn.applied() {
            Ok(Some(_)) => ctx
                .config_txn
                .export(vop_contracts::api::ConfigFormat::Toml)
                .ok(),
            _ => None,
        }
    } else {
        None
    };
    DiagnosticsSources {
        versions: super::backups::component_versions(ctx),
        inventory: data.inventory,
        state: json_value(&ctx.state.snapshot()),
        guest_health,
        logs,
        privileged_journal: if req.privileged_journal {
            privileged_journal(ctx, req).await
        } else {
            None
        },
        console_tail: if req.console_tail {
            backend.console_tail(ctx).await
        } else {
            None
        },
        config_toml,
    }
}

/// Secret values that must never appear in a bundle.
pub fn known_secrets(ctx: &AppContext) -> Vec<Secret<String>> {
    let Ok(Some(store)) = ctx.areas.maintenance.backend().secret_store(ctx) else {
        return Vec::new();
    };
    store
        .ids()
        .iter()
        .filter_map(|id| store.get(id))
        .filter_map(|v| std::str::from_utf8(v).ok())
        .map(|s| Secret::new(s.to_owned()))
        .collect()
}

fn blocked_message(e: &MaintenanceError) -> String {
    match e {
        MaintenanceError::DiagnosticsBlocked { count, findings } => format!(
            "the secret scanner blocked the bundle ({count} finding(s): {}); nothing was offered",
            findings
                .iter()
                .map(|f| format!("{}:{} {:?}", f.file, f.line, f.kind))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        other => format!("diagnostics bundle failed: {other}"),
    }
}

/// Builds, scans and writes the bundle of operation `id`.
pub async fn run(
    ctx: &AppContext,
    req: &DiagnosticsRequest,
    id: OperationId,
) -> Result<DiagnosticsJob, String> {
    let sources = gather(ctx, req).await;
    let known = known_secrets(ctx);
    let now = ctx.clock.now();
    let r = req.clone();
    let bytes = tokio::task::spawn_blocking(move || build_bundle(&r, &sources, now, &known))
        .await
        .map_err(|e| format!("diagnostics task failed: {e}"))?
        .map_err(|e| blocked_message(&e))?;
    let dir = diagnostics_dir(ctx);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let file_name = format!("vopnsense-diagnostics-{id}.zip");
    let path = dir.join(&file_name);
    vop_storage::atomic::atomic_write_mode(&path, &bytes, 0o600).map_err(|e| e.to_string())?;
    prune(ctx, &file_name);
    let result = DiagnosticsResult {
        operation_id: id,
        file_name,
        size: Bytes(bytes.len() as u64),
        sha256: vop_maintenance::backup::sha256_hex(&bytes),
        download: format!("/diagnostics/{id}/download"),
    };
    Ok(DiagnosticsJob { result, path })
}

/// Keeps the newest [`KEEP_BUNDLES`] bundles (and always `keep`).
fn prune(ctx: &AppContext, keep: &str) {
    let dir = diagnostics_dir(ctx);
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut files: Vec<(std::time::SystemTime, std::path::PathBuf)> = rd
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("vopnsense-diagnostics-") && n != keep)
        })
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    files.sort_by_key(|f| std::cmp::Reverse(f.0));
    for (_, p) in files.into_iter().skip(KEEP_BUNDLES.saturating_sub(1)) {
        if let Err(e) = std::fs::remove_file(&p) {
            tracing::warn!(error = %e, path = %p.display(), "old diagnostics bundle not removed");
        }
    }
}

/// `POST /diagnostics`.
pub async fn create(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<DiagnosticsRequest>,
) -> ApiResult<Response> {
    let c = ctx.clone();
    let step = fn_step("Collect, redact and scan", move |cx| {
        let (c, req) = (c.clone(), req.clone());
        async move {
            let job = run(&c, &req, cx.operation_id).await.map_err(StepError::new)?;
            cx.report(format!("bundle {}", job.path.display()));
            c.areas
                .maintenance
                .jobs()
                .diagnostics
                .insert(cx.operation_id, job);
            Ok(())
        }
    });
    let id = ctx.ops.submit(
        OpSpec::new("diagnostics.bundle", ResourceDomain::Independent)
            .step(step)
            .by(Some(op.actor), op.origin),
    )?;
    Ok(crate::api::accepted(id))
}

fn job(ctx: &AppContext, id: uuid::Uuid) -> ApiResult<DiagnosticsJob> {
    let id = OperationId::from_uuid(id);
    if let Some(j) = ctx.areas.maintenance.jobs().diagnostics.get(&id) {
        return Ok(j.clone());
    }
    match ctx.ops.get(id)? {
        Some(op) if !op.state.is_terminal() => Err(ApiFailure::new(
            ApiErrorCode::InvalidState,
            "the diagnostics bundle is not ready yet",
        )),
        Some(op) => Err(ApiFailure::new(
            ApiErrorCode::InvalidState,
            format!(
                "no bundle: {}",
                op.message.unwrap_or_else(|| "the operation produced none".to_owned())
            ),
        )),
        None => Err(not_found(format!("diagnostics {id}"))),
    }
}

/// `GET /diagnostics/{id}` body: the contract result plus the bundle file
/// on the controller host (used by `vopnsensectl diagnostics --output`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DiagnosticsItem {
    /// Contract fields.
    #[serde(flatten)]
    pub result: DiagnosticsResult,
    /// Bundle file on the controller host.
    pub path: String,
}

/// `GET /diagnostics/{id}` (non-contract).
pub async fn get_result(
    State(ctx): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<axum::Json<DiagnosticsItem>> {
    let j = job(&ctx, id)?;
    Ok(axum::Json(DiagnosticsItem {
        result: j.result,
        path: j.path.display().to_string(),
    }))
}

/// `GET /diagnostics/{id}/download` (non-contract).
pub async fn download(
    State(ctx): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<Response> {
    let j = job(&ctx, id)?;
    let bytes = std::fs::read(&j.path).map_err(|e| ApiFailure(crate::error::internal(step_err(e))))?;
    Ok((
        [
            (header::CONTENT_TYPE, "application/zip".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", j.result.file_name),
            ),
        ],
        bytes,
    )
        .into_response())
}
