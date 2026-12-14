//! Requirements: DAT-004, UPD-004, CERT-005, CFG-002, DAT-003
//!
//! Backups (design 5.4): `.vopbak` creation (configuration revision TOML,
//! guest `config.xml`, online database snapshot, inspection CA certificate,
//! and, only with a passphrase, the secrets and the CA key encrypted under
//! it), listing, retention (newest 10 plus one per day for 7 days) and
//! restore.
//!
//! Restore validates the archive (sizes, hashes, sealed manifest, versions,
//! CA fingerprint) and needs the typed confirmation. When the backup's CA
//! differs from the active one, the confirmation is
//! `RESTORE AND CHANGE CA IDENTITY` and a separate approval request shows
//! the CA identity change (CERT-005); the restore starts once it is
//! approved. The restore operation first takes an automatic backup of the
//! current state, stages the restored files, imports the secrets, installs
//! the CA (with its key) and turns the restored revision into a
//! configuration draft, which the operator plans and applies through the
//! normal approval path (CFG-001). The live database is not swapped; its
//! snapshot is staged with the other files.

use super::{backups_dir, fn_step, restore_dir, step_err, step_fn};
use crate::api::extract::{Json, Operator, Path};
use crate::app::{AppContext, AppState};
use crate::approvals::{ApprovalRequest, ApprovalSubject};
use crate::error::{ApiFailure, ApiResult, internal};
use crate::ops::{OpSpec, Origin, StepError};
use axum::extract::State;
use axum::response::Response;
use parking_lot::Mutex;
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use vop_contracts::api::{BackupInfo, ConfigFormat, CreateBackup, ImportConfig, RestoreBackup};
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_domain::approval::ApprovalKind;
use vop_domain::ids::{Actor, OperationId, RevisionId};
use vop_domain::operation::ResourceDomain;
use vop_domain::units::Bytes;
use vop_domain::validation::{IssueSeverity, ValidationIssue};
use vop_domain::{Secret, UtcTimestamp};
use vop_maintenance::MaintenanceError;
use vop_maintenance::backup::{
    BackupInput, BackupKind, BackupRef, EXTENSION, Manifest, backup_file_name,
    parse_backup_file_name, select_retention, write_backup,
};
use vop_maintenance::restore::{RestoreContext, RestorePlan, read_manifest, stage_files, validate_restore};

/// Configuration member holding the applied revision.
pub const REVISION_MEMBER: &str = "revision.toml";
/// Configuration member holding the guest `config.xml`.
pub const GUEST_CONFIG_MEMBER: &str = "opnsense/config.xml";

/// A listed backup: the contract fields plus the file path.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ListedBackup {
    /// Contract fields.
    #[serde(flatten)]
    pub info: BackupInfo,
    /// File on the controller host.
    pub path: String,
}

/// `GET /backups` body (newest first).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct ListedBackups {
    /// Backups.
    pub backups: Vec<ListedBackup>,
}

fn file_of(ctx: &AppContext, id: &str) -> Option<PathBuf> {
    let name = format!("{id}.{EXTENSION}");
    parse_backup_file_name(&name)?;
    Some(backups_dir(ctx).join(name))
}

/// Component versions recorded in backups and diagnostics.
pub fn component_versions(ctx: &AppContext) -> BTreeMap<String, String> {
    let mut v: BTreeMap<String, String> = ctx
        .areas
        .maintenance
        .persisted(ctx)
        .inventory
        .into_iter()
        .filter(|e| !e.component.starts_with("ubuntu:"))
        .filter_map(|e| e.installed.map(|i| (e.component, i)))
        .collect();
    v.insert("vopnsense".to_owned(), env!("CARGO_PKG_VERSION").to_owned());
    v
}

/// Takes a backup now; returns its path and manifest. `pinned` backups
/// (file names) survive the retention run that follows.
pub async fn create_now(
    ctx: &AppContext,
    kind: BackupKind,
    note: Option<String>,
    passphrase: Option<Secret<String>>,
    pinned: Vec<String>,
) -> Result<(PathBuf, Manifest), String> {
    let m = &ctx.areas.maintenance;
    let _guard = m.backup_lock().lock().await;
    let backend = m.backend();
    let now = ctx.clock.now();
    let dir = backups_dir(ctx);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut config_files = Vec::new();
    let mut revision = None;
    if let Some((id, _, _)) = ctx.config_txn.applied().map_err(|e| e.message)? {
        revision = Some(id.0);
        let toml = ctx
            .config_txn
            .export(ConfigFormat::Toml)
            .map_err(|e| e.message)?;
        config_files.push((REVISION_MEMBER.to_owned(), toml.into_bytes()));
    }
    match backend.guest_config_xml(ctx).await {
        Ok(Some(xml)) => config_files.push((GUEST_CONFIG_MEMBER.to_owned(), xml)),
        Ok(None) => {}
        Err(e) => tracing::warn!(error = %e, "guest config.xml not included in the backup"),
    }
    let ca = backend.inspection_ca(ctx)?;
    let store = match passphrase {
        Some(_) => backend.secret_store(ctx)?,
        None => None,
    };
    let versions = component_versions(ctx);
    let schema = ctx.db.with(|d| d.schema_version()).ok();
    let kdf = m.kdf_params();
    let db_path = ctx.settings.db_path.clone();
    let path = dir.join(backup_file_name(now, kind));
    if path.exists() {
        return Err(format!(
            "a {} backup was already taken at this time; retry in a second",
            kind.as_str()
        ));
    }
    let written = tokio::task::spawn_blocking(move || -> Result<(PathBuf, Manifest), String> {
        let conn = rusqlite::Connection::open_with_flags(
            &db_path,
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )
        .map_err(|e| format!("database snapshot: {e}"))?;
        let ca_key = ca
            .as_ref()
            .and_then(|c| c.key_pem.as_ref())
            .map(|k| k.expose().clone());
        let input = BackupInput {
            kind,
            created_at: now,
            note,
            revision,
            versions,
            config_files,
            db: Some(&conn),
            db_schema_version: schema,
            ca_cert: ca.map(|c| c.cert_pem),
            include_ca_key: passphrase.is_some() && ca_key.is_some(),
            ca_key: ca_key.as_deref(),
            secrets: store.as_ref(),
            passphrase: passphrase.as_ref(),
            kdf,
        };
        write_backup(&dir, &input).map_err(|e| e.to_string())
    })
    .await
    .map_err(|e| format!("backup task failed: {e}"))??;
    apply_retention(ctx, now, &pinned);
    Ok(written)
}

/// Deletes backups outside the retention policy (DAT-004: specified
/// retention); returns the deleted file names.
pub fn apply_retention(ctx: &AppContext, now: UtcTimestamp, pinned: &[String]) -> Vec<String> {
    let dir = backups_dir(ctx);
    let refs: Vec<BackupRef> = backup_files(ctx)
        .into_iter()
        .map(|(name, created_at, _)| BackupRef {
            id: name,
            created_at,
        })
        .collect();
    let decision = select_retention(&refs, pinned, now);
    let mut deleted = Vec::new();
    for name in decision.delete {
        match std::fs::remove_file(dir.join(&name)) {
            Ok(()) => deleted.push(name),
            Err(e) => tracing::warn!(error = %e, backup = %name, "expired backup not deleted"),
        }
    }
    deleted
}

/// Backup files (name, time, kind), newest first.
fn backup_files(ctx: &AppContext) -> Vec<(String, UtcTimestamp, BackupKind)> {
    let Ok(rd) = std::fs::read_dir(backups_dir(ctx)) else {
        return Vec::new();
    };
    let mut out: Vec<(String, UtcTimestamp, BackupKind)> = rd
        .filter_map(Result::ok)
        .filter_map(|e| {
            let name = e.file_name().into_string().ok()?;
            let (t, k) = parse_backup_file_name(&name)?;
            Some((name, t, k))
        })
        .collect();
    out.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| b.0.cmp(&a.0)));
    out
}

/// The listed backups (newest first).
pub fn list_backups(ctx: &AppContext) -> ListedBackups {
    let dir = backups_dir(ctx);
    let backups = backup_files(ctx)
        .into_iter()
        .filter_map(|(name, created_at, kind)| {
            let path = dir.join(&name);
            let bytes = std::fs::read(&path).ok()?;
            let manifest = match read_manifest(&bytes) {
                Ok(m) => m,
                Err(e) => {
                    tracing::warn!(error = %e, backup = %name, "unreadable backup manifest");
                    return None;
                }
            };
            Some(ListedBackup {
                info: BackupInfo {
                    id: name.trim_end_matches(&format!(".{EXTENSION}")).to_owned(),
                    created_at,
                    size: Bytes(bytes.len() as u64),
                    revision: manifest.revision.map(RevisionId),
                    encrypted: manifest.encrypted,
                    reason: kind.as_str().to_owned(),
                },
                path: path.display().to_string(),
            })
        })
        .collect();
    ListedBackups { backups }
}

/// `GET /backups`.
pub async fn list(State(ctx): State<AppState>) -> ApiResult<axum::Json<ListedBackups>> {
    Ok(axum::Json(list_backups(&ctx)))
}

fn passphrase_of(p: Option<&vop_domain::secret::SecretInput<String>>) -> Option<Secret<String>> {
    p.filter(|p| !p.expose().is_empty())
        .map(|p| Secret::new(p.expose().clone()))
}

/// `POST /backups`: a manual backup (secrets and CA key only with a
/// passphrase).
pub async fn create(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<CreateBackup>,
) -> ApiResult<Response> {
    let pass = passphrase_of(req.passphrase.as_ref());
    if let Some(p) = &pass
        && p.expose().chars().count() < MIN_PASSPHRASE_CHARS
    {
        return Err(issue(
            "passphrase",
            &format!("use at least {MIN_PASSPHRASE_CHARS} characters"),
        ));
    }
    let c = ctx.clone();
    let note = req.note;
    let step = fn_step("Create the backup", move |cx| {
        let (c, note, pass) = (c.clone(), note.clone(), pass.clone());
        async move {
            let (path, _) = create_now(&c, BackupKind::Manual, note, pass, Vec::new())
                .await
                .map_err(StepError::new)?;
            cx.report(format!("backup written to {}", path.display()));
            Ok(())
        }
    });
    let id = ctx.ops.submit(
        OpSpec::new("backup.create", ResourceDomain::Independent)
            .step(step)
            .by(Some(op.actor), op.origin),
    )?;
    Ok(crate::api::accepted(id))
}

/// Minimum passphrase length.
pub const MIN_PASSPHRASE_CHARS: usize = 12;

fn issue(path: &str, message: &str) -> ApiFailure {
    ApiFailure(ApiError::validation(vec![ValidationIssue {
        path: path.to_owned(),
        severity: IssueSeverity::Error,
        message: message.to_owned(),
        req: "DAT-004".to_owned(),
    }]))
}

fn restore_error(e: MaintenanceError) -> ApiError {
    match e {
        MaintenanceError::WrongPassphrase => issue("passphrase", "wrong passphrase").0,
        MaintenanceError::PassphraseRequired(_) => {
            issue("passphrase", "this backup is encrypted; enter its passphrase").0
        }
        MaintenanceError::Incompatible(m) => ApiError::new(
            ApiErrorCode::Conflict,
            format!("the backup is incompatible with this installation: {m}"),
        ),
        e @ (MaintenanceError::InvalidBackup(_)
        | MaintenanceError::HashMismatch { .. }
        | MaintenanceError::Zip(_)) => ApiError::new(
            ApiErrorCode::BadRequest,
            format!("the backup is damaged or invalid: {e}"),
        ),
        other => internal(other),
    }
}

/// Reads and validates backup `id` against this installation.
pub async fn validate(
    ctx: &AppContext,
    id: &str,
    passphrase: Option<Secret<String>>,
) -> Result<RestorePlan, ApiError> {
    let path = file_of(ctx, id)
        .filter(|p| p.is_file())
        .ok_or_else(|| ApiError::new(ApiErrorCode::NotFound, format!("backup {id} not found")))?;
    let active = ctx
        .areas
        .maintenance
        .backend()
        .inspection_ca(ctx)
        .map_err(internal)?
        .map(|c| vop_maintenance::pem::certificate_fingerprint(&c.cert_pem))
        .transpose()
        .map_err(internal)?;
    let rctx = RestoreContext {
        vopnsense_version: env!("CARGO_PKG_VERSION").to_owned(),
        supported_db_schema: ctx.db.with(|d| d.schema_version()).map_err(internal)?,
        active_ca_fingerprint: active,
    };
    tokio::task::spawn_blocking(move || {
        let bytes = std::fs::read(&path).map_err(|e| MaintenanceError::io(&path, e))?;
        validate_restore(&bytes, passphrase.as_ref(), &rctx)
    })
    .await
    .map_err(internal)?
    .map_err(restore_error)
}

/// `POST /backups/{id}/restore`.
pub async fn restore(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<String>,
    Json(req): Json<RestoreBackup>,
) -> ApiResult<Response> {
    let pass = passphrase_of(req.passphrase.as_ref());
    let plan = validate(&ctx, &id, pass.clone()).await?;
    plan.check_confirmation(&req.confirmation)
        .map_err(|_| issue("confirmation", &format!("type {} to confirm", plan.required_confirmation())))?;
    let ca_change = plan.ca_change.clone();
    drop(plan);
    match ca_change {
        None => {
            let subject = ApprovalSubject::Other {
                kind: ApprovalKind::Restore,
                value: serde_json::json!({"backup": id}),
            };
            ctx.approvals.authorize_action(
                &op.actor,
                ApprovalKind::Restore,
                &subject,
                &format!("restore backup {id}"),
            )?;
            let opid = submit_restore(&ctx, &id, pass, None, &op.actor, op.origin)?;
            Ok(crate::api::accepted(opid))
        }
        Some(change) => {
            let impact = format!(
                "CA identity change: the inspection CA {} is replaced by {} from backup {id}; \
                 every enrolled client must trust the restored CA again",
                change.active.as_deref().unwrap_or("(none)"),
                change.restored
            );
            let subject = ApprovalSubject::Other {
                kind: ApprovalKind::Restore,
                value: serde_json::json!({"backup": id, "ca_fingerprint": change.restored}),
            };
            let weak = Arc::downgrade(&ctx);
            let (bid, actor, origin, fp) = (id.clone(), op.actor.clone(), op.origin, change.restored);
            let approval = ctx.approvals.request(
                ApprovalRequest {
                    kind: ApprovalKind::Restore,
                    subject,
                    summary: format!("restore backup {id} with a CA identity change"),
                    disruptive: true,
                    impact: Some(impact),
                    requested_by: Some(op.actor.clone()),
                    ttl_ms: None,
                },
                Some(Box::new(move |_token| {
                    Box::pin(async move {
                        let ctx = weak.upgrade().ok_or_else(|| {
                            ApiError::new(ApiErrorCode::ServiceUnavailable, "controller stopping")
                        })?;
                        submit_restore(&ctx, &bid, pass, Some(fp), &actor, origin).map(Some)
                    })
                })),
            )?;
            Err(ApiFailure::new(
                ApiErrorCode::ApprovalRequired,
                format!(
                    "restoring backup {id} changes the CA identity; approval {} must be granted first",
                    approval.id
                ),
            ))
        }
    }
}

type PlanSlot = Arc<Mutex<Option<RestorePlan>>>;

/// Submits the restore operation of backup `id`. `allowed_ca` is the
/// approved fingerprint of a CA identity change.
pub fn submit_restore(
    ctx: &AppState,
    id: &str,
    pass: Option<Secret<String>>,
    allowed_ca: Option<String>,
    actor: &Actor,
    origin: Origin,
) -> Result<OperationId, ApiError> {
    let slot: PlanSlot = Arc::new(Mutex::new(None));
    let noop = step_fn(|_| async { Ok(()) });
    let validate_step = {
        let (c, s, bid) = (ctx.clone(), slot.clone(), id.to_owned());
        fn_step("Validate the backup", move |cx| {
            let (c, s, bid, pass, allowed) =
                (c.clone(), s.clone(), bid.clone(), pass.clone(), allowed_ca.clone());
            async move {
                let plan = validate(&c, &bid, pass).await.map_err(StepError::from)?;
                if let Some(ch) = &plan.ca_change
                    && allowed.as_deref() != Some(ch.restored.as_str())
                {
                    return Err(StepError::new(
                        "the CA identity change of this backup was not approved",
                    ));
                }
                cx.report(format!(
                    "backup {bid} valid ({} configuration file(s))",
                    plan.config_files.len()
                ));
                *s.lock() = Some(plan);
                Ok(())
            }
        })
        .with_undo(noop.clone())
    };
    let pre_backup = {
        let (c, bid) = (ctx.clone(), id.to_owned());
        fn_step("Back up the current state", move |cx| {
            let (c, bid) = (c.clone(), bid.clone());
            async move {
                let (path, _) = create_now(
                    &c,
                    BackupKind::PreUpdate,
                    Some(format!("before restoring {bid}")),
                    None,
                    vec![format!("{bid}.{EXTENSION}")],
                )
                .await
                .map_err(StepError::new)?;
                cx.report(format!("current state saved to {}", path.display()));
                Ok(())
            }
        })
        .with_undo(noop.clone())
    };
    let stage = {
        let (c, s, bid) = (ctx.clone(), slot.clone(), id.to_owned());
        fn_step("Stage the restored files", move |cx| {
            let (c, s, bid) = (c.clone(), s.clone(), bid.clone());
            async move {
                let dir = restore_dir(&c).join(&bid);
                if dir.exists() {
                    std::fs::remove_dir_all(&dir).map_err(step_err)?;
                }
                std::fs::create_dir_all(&dir).map_err(step_err)?;
                let guard = s.lock();
                let plan = guard
                    .as_ref()
                    .ok_or_else(|| StepError::new("no validated backup"))?;
                let files = stage_files(plan, &dir).map_err(step_err)?;
                cx.report(format!("{} file(s) staged in {}", files.len(), dir.display()));
                Ok(())
            }
        })
    };
    let secrets = {
        let (c, s) = (ctx.clone(), slot.clone());
        fn_step("Restore the secrets", move |cx| {
            let (c, s) = (c.clone(), s.clone());
            async move {
                let entries = s.lock().as_mut().and_then(|p| p.secrets.take());
                match entries {
                    Some(e) => {
                        let n = c
                            .areas
                            .maintenance
                            .backend()
                            .import_secrets(&c, e)
                            .map_err(StepError::new)?;
                        cx.report(format!("{n} secret(s) restored"));
                    }
                    None => cx.report("the backup holds no secrets; current secrets kept"),
                }
                Ok(())
            }
        })
    };
    let ca = {
        let (c, s) = (ctx.clone(), slot.clone());
        fn_step("Restore the inspection CA", move |cx| {
            let (c, s) = (c.clone(), s.clone());
            async move {
                let (change, cert, key) = {
                    let mut g = s.lock();
                    let p = g.as_mut().ok_or_else(|| StepError::new("no validated backup"))?;
                    (p.ca_change.clone(), p.ca_cert.clone(), p.ca_key.take())
                };
                match (change, cert, key) {
                    (Some(_), Some(cert), Some(key)) => {
                        c.areas
                            .maintenance
                            .backend()
                            .install_ca(&c, &cert, key.expose())
                            .map_err(StepError::new)?;
                        cx.report("restored inspection CA installed (CA identity changed)");
                    }
                    (Some(_), _, _) => cx.report(
                        "the backup holds no CA key; the active inspection CA is kept",
                    ),
                    (None, _, _) => cx.report("the inspection CA is unchanged"),
                }
                Ok(())
            }
        })
    };
    let draft = {
        let (c, s, a) = (ctx.clone(), slot, actor.clone());
        fn_step("Create a configuration draft from the backup", move |cx| {
            let (c, s, a) = (c.clone(), s.clone(), a.clone());
            async move {
                let toml = s
                    .lock()
                    .as_ref()
                    .and_then(|p| p.config_files.get(REVISION_MEMBER).cloned());
                let Some(toml) = toml else {
                    cx.report("the backup holds no configuration revision");
                    return Ok(());
                };
                let content = String::from_utf8(toml).map_err(step_err)?;
                let view = c
                    .config_txn
                    .import(
                        &a,
                        &ImportConfig {
                            content,
                            format: ConfigFormat::Toml,
                        },
                    )
                    .map_err(StepError::from)?;
                cx.report(format!(
                    "configuration draft {} created; plan and apply it to restore the configuration",
                    view.id
                ));
                Ok(())
            }
        })
    };
    ctx.ops.submit(
        OpSpec::new("backup.restore", ResourceDomain::Updates)
            .step(validate_step)
            .step(pre_backup)
            .step(stage)
            .step(secrets)
            .step(ca)
            .step(draft)
            .by(Some(actor.clone()), origin)
            .not_cancellable(),
    )
}

#[cfg(test)]
mod tests;
