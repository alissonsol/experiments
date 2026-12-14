//! Requirements: DAT-003, CFG-002
//!
//! Protected configuration export (`POST /config/export`, design 7.3):
//! the applied configuration together with the secret values it
//! references, encrypted with a key derived from an operator passphrase
//! (Argon2id). It needs a separate approval: the request records a
//! [`ApprovalKind::ProtectedExport`] approval and the export operation
//! waits for it; nothing is written before it is granted, and a denied or
//! expired approval fails the operation. The plain export
//! (`GET /config/export`) stays secret-free.

use crate::api::accepted;
use crate::api::extract::{Json, Operator};
use crate::app::{AppContext, AppState};
use crate::approvals::{ApprovalRequest, ApprovalSubject, Continuation};
use crate::error::ApiResult;
use crate::ops::{OpSpec, OpStep, StepCx, StepError};
use async_trait::async_trait;
use axum::extract::State;
use axum::response::Response;
use parking_lot::Mutex;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::oneshot;
use vop_contracts::api::{ConfigFormat, ProtectedExportRequest, passphrase_acceptable, MIN_PASSPHRASE_LEN};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_domain::approval::ApprovalKind;
use vop_domain::ids::RevisionId;
use vop_domain::operation::ResourceDomain;
use vop_domain::secret::SecretInput;
use vop_domain::validation::{IssueSeverity, ValidationIssue};
use vop_storage::runtime_root::Subdir;
use vop_storage::secrets::{KdfParams, protect_with_passphrase};

/// How long the export waits for its approval.
pub const APPROVAL_WAIT: Duration = Duration::from_secs(15 * 60);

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
        let config = ctx.config_txn.export(self.format).map_err(StepError::from)?;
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
                    None => cx.report(format!("secret for {path} is not stored; exported as a reference only")),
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
        let name = format!(
            "config-{}-{}.vopx",
            bundle.revision.map_or_else(|| "none".to_owned(), |r| r.to_string()),
            ctx.clock.now().as_millis()
        );
        cx.report("encrypting the export");
        let path = tokio::task::spawn_blocking(move || -> Result<PathBuf, String> {
            let sealed = seal(&bundle, &pass, kdf)?;
            std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
            let path = dir.join(name);
            vop_storage::atomic::atomic_write_mode(&path, &sealed, 0o600).map_err(|e| e.to_string())?;
            Ok(path)
        })
        .await
        .map_err(|e| StepError::new(e.to_string()))?
        .map_err(StepError::new)?;
        cx.report(format!("protected export written to {}", path.display()));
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
            impact: Some("the export file contains the secret values, encrypted with the passphrase".to_owned()),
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

/// Maps a failure while unsealing (tests and tooling).
pub fn unseal(blob: &[u8], passphrase: &str) -> Result<ExportBundle, ApiError> {
    let plain = vop_storage::secrets::unprotect_with_passphrase(blob, passphrase.as_bytes())
        .map_err(|e| ApiError::new(ApiErrorCode::BadRequest, e.to_string()))?;
    serde_json::from_slice(&plain).map_err(|e| ApiError::new(ApiErrorCode::BadRequest, e.to_string()))
}
