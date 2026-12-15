//! Requirements: DAT-004, CFG-002
//!
//! `PUT /backups/{id}`: imports an external `.vopbak` (a copy kept off the
//! host, design 5.4) into `<root>/backups/` under its original file name,
//! so it can be listed and restored like any other backup. The operator's
//! file is usually not readable by the controller user, so the client
//! uploads its bytes (`vopnsensectl backup restore <file>` does this when
//! the controller does not know the backup yet).
//!
//! The body is streamed into a hidden partial file (at most
//! [`MAX_IMPORT_BYTES`]), its manifest must parse, and only then is it
//! linked under the final name without replacing anything: an existing
//! backup with the same id and identical content is accepted
//! (idempotent), a different one is refused with 409. The full validation
//! (hashes, sealed manifest, versions, passphrase) runs at restore, as for
//! every backup. An imported backup is subject to the normal retention.

use super::backups::list_backups;
use super::backups_dir;
use crate::api::extract::{Operator, Path};
use crate::app::AppState;
use crate::error::{ApiFailure, ApiResult, internal};
use axum::body::Body;
use axum::extract::State;
use http_body_util::BodyExt;
use std::path::{Path as FsPath, PathBuf};
use tokio::io::AsyncWriteExt;
use vop_contracts::api::BackupInfo;
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_maintenance::backup::{EXTENSION, parse_backup_file_name};
use vop_maintenance::restore::read_manifest;

/// Largest backup accepted (the controller database snapshot dominates).
pub const MAX_IMPORT_BYTES: u64 = 4 << 30;

fn fail(code: ApiErrorCode, message: impl Into<String>) -> ApiFailure {
    ApiFailure(ApiError::new(code, message.into()))
}

/// Removes the partial file when dropped (every early return).
struct Partial(PathBuf);

impl Drop for Partial {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

async fn receive(body: Body, partial: &FsPath, limit: u64) -> Result<(), ApiFailure> {
    let mut file = tokio::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o640)
        .open(partial)
        .await
        .map_err(|e| ApiFailure(internal(format!("{}: {e}", partial.display()))))?;
    let mut body = body;
    let mut total: u64 = 0;
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| {
            fail(
                ApiErrorCode::BadRequest,
                format!("the upload was interrupted: {e}"),
            )
        })?;
        if let Ok(data) = frame.into_data() {
            total += data.len() as u64;
            if total > limit {
                return Err(fail(
                    ApiErrorCode::PayloadTooLarge,
                    format!("a backup may be at most {limit} bytes"),
                ));
            }
            file.write_all(&data)
                .await
                .map_err(|e| ApiFailure(internal(e)))?;
        }
    }
    if total == 0 {
        return Err(fail(ApiErrorCode::BadRequest, "the upload is empty"));
    }
    file.sync_all().await.map_err(|e| ApiFailure(internal(e)))?;
    Ok(())
}

/// Places the received `partial` as `target`, never replacing a file:
/// `Ok(true)` when it was placed, `Ok(false)` when `target` already holds
/// the same bytes.
fn place(partial: &FsPath, target: &FsPath) -> Result<bool, ApiFailure> {
    let bytes = std::fs::read(partial).map_err(|e| ApiFailure(internal(e)))?;
    if let Err(e) = read_manifest(&bytes) {
        return Err(fail(
            ApiErrorCode::BadRequest,
            format!("not a vOPNsense backup: {e}"),
        ));
    }
    match std::fs::hard_link(partial, target) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            let existing = std::fs::read(target).map_err(|e| ApiFailure(internal(e)))?;
            if existing == bytes {
                Ok(false)
            } else {
                Err(fail(
                    ApiErrorCode::Conflict,
                    format!(
                        "a different backup named {} already exists; nothing was changed",
                        target
                            .file_name()
                            .map_or_else(String::new, |n| n.to_string_lossy().into_owned())
                    ),
                ))
            }
        }
        Err(e) => Err(ApiFailure(internal(format!("{}: {e}", target.display())))),
    }
}

/// `PUT /backups/{id}` (body: the `.vopbak` bytes).
pub async fn put_backup(
    State(ctx): State<AppState>,
    op: Operator,
    Path(id): Path<String>,
    body: Body,
) -> ApiResult<axum::Json<BackupInfo>> {
    import(&ctx, &op, &id, body, MAX_IMPORT_BYTES).await
}

/// Imports `body` as backup `id` (at most `limit` bytes).
pub async fn import(
    ctx: &AppState,
    op: &Operator,
    id: &str,
    body: Body,
    limit: u64,
) -> ApiResult<axum::Json<BackupInfo>> {
    let name = format!("{id}.{EXTENSION}");
    if parse_backup_file_name(&name).is_none() {
        return Err(fail(
            ApiErrorCode::BadRequest,
            format!(
                "{name} is not a vOPNsense backup file name (<UTC time>-<kind>.{EXTENSION}, for example 20261214T101500Z-manual.{EXTENSION}); import the file under its original name"
            ),
        ));
    }
    let dir = backups_dir(ctx);
    std::fs::create_dir_all(&dir).map_err(|e| ApiFailure(internal(e)))?;
    let partial = Partial(dir.join(format!(".import-{}.partial", uuid::Uuid::new_v4())));
    receive(body, &partial.0, limit).await?;
    let target = dir.join(&name);
    let placed = {
        let (p, t) = (partial.0.clone(), target.clone());
        tokio::task::spawn_blocking(move || place(&p, &t))
            .await
            .map_err(|e| ApiFailure(internal(e)))??
    };
    drop(partial);
    if placed {
        tracing::info!(backup = %name, by = %op.actor.user, "external backup imported");
    }
    let c = ctx.clone();
    let id = id.to_owned();
    let info = tokio::task::spawn_blocking(move || {
        list_backups(&c).backups.into_iter().find(|b| b.id == id)
    })
    .await
    .map_err(|e| ApiFailure(internal(e)))?;
    info.map(axum::Json)
        .ok_or_else(|| ApiFailure(internal(format!("imported backup {name} is not listed"))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Via;
    use crate::ops::Origin;
    use vop_domain::ids::Actor;

    fn operator() -> Operator {
        Operator {
            actor: Actor {
                uid: 1000,
                user: "operator".into(),
            },
            via: Via::Socket,
            origin: Origin::Ctl,
        }
    }

    async fn backup_bytes(app: &crate::app::FakeApp) -> (String, Vec<u8>) {
        let (path, _) = super::super::backups::create_now(
            &app.ctx,
            vop_maintenance::backup::BackupKind::Manual,
            Some("external".into()),
            None,
            Vec::new(),
        )
        .await
        .expect("backup");
        let bytes = std::fs::read(&path).expect("read");
        let id = path
            .file_stem()
            .and_then(|s| s.to_str())
            .expect("stem")
            .to_owned();
        std::fs::remove_file(&path).expect("rm");
        (id, bytes)
    }

    fn partials(dir: &FsPath) -> usize {
        std::fs::read_dir(dir)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .filter(|e| e.file_name().to_string_lossy().ends_with(".partial"))
                    .count()
            })
            .unwrap_or(0)
    }

    #[tokio::test]
    async fn imports_lists_is_idempotent_and_refuses_bad_input() {
        let d = tempfile::tempdir().expect("dir");
        let app = crate::app::AppContext::fake(d.path()).expect("fake");
        let ctx = app.ctx.clone();
        let (id, bytes) = backup_bytes(&app).await;
        let dir = backups_dir(&ctx);
        assert!(!list_backups(&ctx).backups.iter().any(|b| b.id == id));

        let info = put_backup(
            State(ctx.clone()),
            operator(),
            Path(id.clone()),
            Body::from(bytes.clone()),
        )
        .await
        .expect("import")
        .0;
        assert_eq!(info.id, id);
        assert_eq!(info.note.as_deref(), Some("external"));
        assert!(list_backups(&ctx).backups.iter().any(|b| b.id == id));
        {
            use std::os::unix::fs::PermissionsExt;
            let m = std::fs::metadata(dir.join(format!("{id}.{EXTENSION}"))).expect("meta");
            assert_eq!(m.permissions().mode() & 0o777, 0o640);
        }
        // the same bytes again: accepted, nothing changes
        let again = import(&ctx, &operator(), &id, Body::from(bytes.clone()), 1 << 30)
            .await
            .expect("idempotent")
            .0;
        assert_eq!(again, info);
        // different bytes under the same id: 409
        let mut other = bytes.clone();
        other.extend_from_slice(b"trailing");
        let e = import(&ctx, &operator(), &id, Body::from(other), 1 << 30)
            .await
            .expect_err("conflict");
        assert_eq!(e.0.code, ApiErrorCode::Conflict, "{e:?}");
        // not a backup name
        let e = import(
            &ctx,
            &operator(),
            "../etc",
            Body::from(bytes.clone()),
            1 << 30,
        )
        .await
        .expect_err("name");
        assert_eq!(e.0.code, ApiErrorCode::BadRequest);
        // not a backup
        let name2 = "20200101T000000Z-manual";
        let e = import(&ctx, &operator(), name2, Body::from("garbage"), 1 << 30)
            .await
            .expect_err("garbage");
        assert_eq!(e.0.code, ApiErrorCode::BadRequest);
        assert!(e.0.message.contains("not a vOPNsense backup"), "{e:?}");
        // empty and too large
        let e = import(&ctx, &operator(), name2, Body::empty(), 1 << 30)
            .await
            .expect_err("empty");
        assert_eq!(e.0.code, ApiErrorCode::BadRequest);
        let e = import(&ctx, &operator(), name2, Body::from(bytes), 16)
            .await
            .expect_err("too large");
        assert_eq!(e.0.code, ApiErrorCode::PayloadTooLarge);
        assert!(!dir.join(format!("{name2}.{EXTENSION}")).exists());
        assert_eq!(partials(&dir), 0, "partial files are removed");
    }
}
