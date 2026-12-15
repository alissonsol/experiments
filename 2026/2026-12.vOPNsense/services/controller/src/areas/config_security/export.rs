//! Requirements: DAT-003, CFG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421c8b33-ccd2-4fbb-9acf-c94b181bbbfa
//!
//! Protected configuration export (`POST /config/export`, design 7.3):
//! the applied configuration together with the secret values it
//! references, encrypted with a key derived from an operator passphrase
//! (Argon2id). It needs a separate approval: the request records a
//! [`ApprovalKind::ProtectedExport`] approval and the export operation
//! waits for it; nothing is written before it is granted, and a denied or
//! expired approval fails the operation. The plain export
//! (`GET /config/export`) stays secret-free.
//!
//! The sealed file is named after the export operation and delivered once
//! by `GET /config/exports/{operation_id}` ([`download`],
//! `application/octet-stream`); it is deleted after the download and, if
//! never fetched, after [`EXPORT_TTL`] (checked before every new export
//! and at start).

use crate::api::accepted;
use crate::api::extract::{Json, Operator, Path};
use crate::app::{AppContext, AppState};
use crate::approvals::{ApprovalRequest, ApprovalSubject, Continuation};
use crate::error::ApiResult;
use crate::ops::{OpSpec, OpStep, StepCx, StepError};
use async_trait::async_trait;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::oneshot;
use vop_contracts::api::{
    ConfigFormat, MIN_PASSPHRASE_LEN, ProtectedExportRequest, passphrase_acceptable,
};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_domain::approval::ApprovalKind;
use vop_domain::ids::{OperationId, RevisionId};
use vop_domain::operation::ResourceDomain;
use vop_domain::secret::SecretInput;
use vop_domain::validation::{IssueSeverity, ValidationIssue};
use vop_storage::runtime_root::Subdir;
use vop_storage::secrets::{KdfParams, protect_with_passphrase};

/// How long the export waits for its approval.
pub const APPROVAL_WAIT: Duration = Duration::from_secs(15 * 60);
/// How long an undownloaded protected export is kept.
pub const EXPORT_TTL: Duration = Duration::from_secs(60 * 60);
/// Download path of a protected export (`vop_contracts::api`).
pub use vop_contracts::api::paths::CONFIG_EXPORT_ITEM;
/// Extension of protected export files.
pub const EXPORT_EXT: &str = "vopx";

/// Path of the export written by operation `id`.
pub fn export_path(dir: &std::path::Path, id: OperationId) -> PathBuf {
    dir.join(format!("{id}.{EXPORT_EXT}"))
}

/// Deletes protected exports in `dir` older than `ttl` (by modification
/// time at `now`). Returns the number removed.
pub fn prune_exports(dir: &std::path::Path, ttl: Duration, now: SystemTime) -> usize {
    let Ok(rd) = std::fs::read_dir(dir) else {
        return 0;
    };
    let mut removed = 0;
    for entry in rd.filter_map(Result::ok) {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some(EXPORT_EXT) {
            continue;
        }
        let expired = entry
            .metadata()
            .and_then(|m| m.modified())
            .ok()
            .and_then(|m| now.duration_since(m).ok())
            .is_some_and(|age| age >= ttl);
        if expired {
            match std::fs::remove_file(&path) {
                Ok(()) => removed += 1,
                Err(e) => {
                    tracing::warn!(file = %path.display(), error = %e, "expired protected export not removed")
                }
            }
        }
    }
    removed
}

/// Plaintext of a protected export (before encryption).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportBundle {
    /// Bundle format version.
    pub version: u32,
    /// Exported revision.
    pub revision: Option<RevisionId>,
    /// Configuration format.
    pub format: ConfigFormat,
    /// Configuration text.
    pub config: String,
    /// Secret values by reference id.
    pub secrets: BTreeMap<String, String>,
}

/// Directory of protected exports.
pub fn export_dir(ctx: &AppContext) -> PathBuf {
    ctx.runtime_root().map_or_else(
        || crate::areas::maintenance::state_dir(ctx).join("config-exports"),
        |r| r.dir(Subdir::ConfigRevisions).join("exports"),
    )
}

/// Encrypts `bundle` with `passphrase`.
pub fn seal(bundle: &ExportBundle, passphrase: &str, kdf: KdfParams) -> Result<Vec<u8>, String> {
    let plain = serde_json::to_vec(bundle).map_err(|e| e.to_string())?;
    protect_with_passphrase(&plain, passphrase.as_bytes(), kdf).map_err(|e| e.to_string())
}

struct AwaitApproval {
    rx: Mutex<Option<oneshot::Receiver<()>>>,
    wait: Duration,
}

#[async_trait]
impl OpStep for AwaitApproval {
    fn name(&self) -> String {
        "await-approval".into()
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        let rx = self
            .rx
            .lock()
            .take()
            .ok_or_else(|| StepError::new("the approval wait already ran"))?;
        cx.report("waiting for the protected export approval");
        tokio::select! {
            r = rx => r.map_err(|_| StepError::new("the protected export was not approved")),
            () = cx.cancelled() => Err(StepError::new("cancelled")),
            () = tokio::time::sleep(self.wait) => Err(StepError::new("the protected export approval expired")),
        }
    }
    // Waiting has no effect to revert.
    fn undoable(&self) -> bool {
        true
    }
    async fn undo(&self, _cx: &StepCx) -> Result<(), StepError> {
        Ok(())
    }
}

struct WriteExport {
    ctx: std::sync::Weak<AppContext>,
    format: ConfigFormat,
    passphrase: SecretInput<String>,
    dir: PathBuf,
}

#[async_trait]
impl OpStep for WriteExport {
    fn name(&self) -> String {
        "write-export".into()
    }
    async fn run(&self, cx: &StepCx) -> Result<(), StepError> {
        let ctx = self
            .ctx
            .upgrade()
            .ok_or_else(|| StepError::new("the controller is shutting down"))?;
        let config = ctx
            .config_txn
            .export(self.format)
            .map_err(StepError::from)?;
        let applied = ctx.config_txn.applied().map_err(StepError::from)?;
        let area = &ctx.areas.config_security;
        let ports = area.ports();
        let mut secrets = BTreeMap::new();
        if let Some((_, cfg, _)) = &applied {
            for (path, r) in cfg.secret_refs() {
                match ports.secret(r).await {
                    Some(v) => {
                        secrets.insert(r.as_str().to_owned(), v.expose().clone());
                    }
                    None => cx.report(format!(
                        "secret for {path} is not stored; exported as a reference only"
                    )),
                }
            }
        }
        let bundle = ExportBundle {
            version: 1,
            revision: applied.map(|(id, ..)| id),
            format: self.format,
            config,
            secrets,
        };
        let pass = self.passphrase.expose().clone();
        let kdf = area.kdf_params();
        let dir = self.dir.clone();
        let path = export_path(&dir, cx.operation_id);
        cx.report("encrypting the export");
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let pruned = prune_exports(&dir, EXPORT_TTL, SystemTime::now());
            if pruned > 0 {
                tracing::info!(pruned, "expired protected exports removed");
            }
            let sealed = seal(&bundle, &pass, kdf)?;
            std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            vop_storage::atomic::atomic_write_mode(&path, &sealed, 0o600).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| StepError::new(e.to_string()))?
        .map_err(StepError::new)?;
        cx.report(format!(
            "protected export ready: GET {} (operation {}); it is deleted after the download or after {} minutes",
            CONFIG_EXPORT_ITEM.replace("{id}", &cx.operation_id.to_string()),
            cx.operation_id,
            EXPORT_TTL.as_secs() / 60
        ));
        Ok(())
    }
}

/// `POST /config/export`: protected export (approval + passphrase).
pub async fn protected_export(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<ProtectedExportRequest>,
) -> ApiResult<Response> {
    let id = start_protected_export(&ctx, &op, req, APPROVAL_WAIT)?;
    Ok(accepted(id))
}

/// Records the approval request and submits the export operation.
pub fn start_protected_export(
    ctx: &AppState,
    op: &Operator,
    req: ProtectedExportRequest,
    wait: Duration,
) -> Result<vop_domain::ids::OperationId, ApiError> {
    if !passphrase_acceptable(&req.passphrase) {
        return Err(ApiError::validation(vec![ValidationIssue {
            path: "passphrase".to_owned(),
            severity: IssueSeverity::Error,
            message: format!("the passphrase needs at least {MIN_PASSPHRASE_LEN} characters"),
            req: "DAT-003".to_owned(),
        }]));
    }
    let format = req.format.unwrap_or(ConfigFormat::Toml);
    let revision = ctx.config_txn.applied()?.map(|(id, ..)| id);
    let (tx, rx) = oneshot::channel::<()>();
    let tx = Arc::new(Mutex::new(Some(tx)));
    let cont: Continuation = Box::new(move |_token| {
        Box::pin(async move {
            if let Some(t) = tx.lock().take() {
                // The operation may have ended (cancelled, expired).
                let _ = t.send(());
            }
            Ok(None)
        })
    });
    ctx.approvals.request(
        ApprovalRequest {
            kind: ApprovalKind::ProtectedExport,
            subject: ApprovalSubject::Other {
                kind: ApprovalKind::ProtectedExport,
                value: serde_json::json!({ "revision": revision, "format": format }),
            },
            summary: format!(
                "protected export of revision {} including secret values",
                revision.map_or_else(|| "none".to_owned(), |r| r.to_string())
            ),
            disruptive: false,
            impact: Some(
                "the export file contains the secret values, encrypted with the passphrase"
                    .to_owned(),
            ),
            requested_by: Some(op.actor.clone()),
            ttl_ms: i64::try_from(wait.as_millis()).ok(),
        },
        Some(cont),
    )?;
    let steps: Vec<Box<dyn OpStep>> = vec![
        Box::new(AwaitApproval {
            rx: Mutex::new(Some(rx)),
            wait,
        }),
        Box::new(WriteExport {
            ctx: Arc::downgrade(ctx),
            format,
            passphrase: req.passphrase,
            dir: export_dir(ctx),
        }),
    ];
    ctx.ops.submit(
        OpSpec::new("config.export", ResourceDomain::Independent)
            .by(Some(op.actor.clone()), op.origin)
            .steps(steps),
    )
}

/// `GET /config/exports/{id}`: the sealed export of operation `id`,
/// delivered once (the file is deleted after it was read).
pub async fn download(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<Response> {
    let id = OperationId::from_uuid(id);
    match ctx.ops.get(id)? {
        Some(o) if o.kind == "config.export" && !o.state.is_terminal() => {
            return Err(ApiError::new(
                ApiErrorCode::InvalidState,
                format!("export {id} is not ready yet"),
            )
            .into());
        }
        Some(o) if o.kind == "config.export" => {}
        _ => return Err(ApiError::new(ApiErrorCode::NotFound, format!("export {id}")).into()),
    }
    let bytes = take_export(&export_dir(&ctx), id).await?;
    tracing::info!(export = %id, by = %op.actor, "protected configuration export downloaded");
    Ok((
        [
            (
                axum::http::header::CONTENT_TYPE,
                "application/octet-stream".to_owned(),
            ),
            (
                axum::http::header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"vopnsense-config-{id}.{EXPORT_EXT}\""),
            ),
        ],
        bytes,
    )
        .into_response())
}

/// Takes the export of operation `id` out of `dir` exactly once: the file
/// is first renamed to a name unique to this request (atomic, so two
/// concurrent downloads cannot both get it), then read and deleted.
pub async fn take_export(dir: &std::path::Path, id: OperationId) -> Result<Vec<u8>, ApiError> {
    let path = export_path(dir, id);
    let taken = dir.join(format!(".{id}.{}.taking", uuid::Uuid::new_v4().simple()));
    match tokio::fs::rename(&path, &taken).await {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(ApiError::new(
                ApiErrorCode::NotFound,
                format!("export {id} is not available (failed, already downloaded or expired)"),
            ));
        }
        Err(e) => return Err(crate::error::internal(e)),
    }
    let read = tokio::fs::read(&taken).await;
    if let Err(e) = tokio::fs::remove_file(&taken).await {
        tracing::warn!(export = %id, error = %e, "downloaded protected export not removed");
    }
    read.map_err(crate::error::internal)
}

/// Maps a failure while unsealing (tests and tooling).
pub fn unseal(blob: &[u8], passphrase: &str) -> Result<ExportBundle, ApiError> {
    let plain = vop_storage::secrets::unprotect_with_passphrase(blob, passphrase.as_bytes())
        .map_err(|e| ApiError::new(ApiErrorCode::BadRequest, e.to_string()))?;
    serde_json::from_slice(&plain)
        .map_err(|e| ApiError::new(ApiErrorCode::BadRequest, e.to_string()))
}
