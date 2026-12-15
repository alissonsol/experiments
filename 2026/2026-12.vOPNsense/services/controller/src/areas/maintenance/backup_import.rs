//! Requirements: DAT-004, CFG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a1dc15-5f14-4f52-8fbc-dd97c17d5511
//!
//! `PUT /backups/{id}`: imports an external `.vopbak` (a copy kept off the
//! host, design 5.4) into `<root>/backups/` under its original file name,
//! so it can be listed and restored like any other backup. The operator's
//! file is usually not readable by the controller user, so the client
//! uploads its bytes (`vopnsensectl backup restore <file>` does this when
//! the controller does not know the backup yet).
//!
//! The body is streamed into a hidden partial file (at most
//! [`MAX_IMPORT_BYTES`]), its manifest must parse (read from the file, never
//! the whole upload in memory), and only then is it linked under the final
//! name without replacing anything: an existing backup with the same id and
//! identical content (compared in chunks) is accepted (idempotent), a
//! different one is refused with 409. The full validation (hashes, sealed
//! manifest, versions, passphrase) runs at restore, as for every backup. An
//! imported backup is subject to the normal retention. The answer is built
//! from the manifest just read, not by re-reading every stored backup.

use super::backups::{PRE_RESTORE_NOTE, PRE_RESTORE_REASON, backup_changes_ca, ca_restore_blocked};
use super::backups_dir;
use crate::api::extract::{Operator, Path};
use crate::app::{AppContext, AppState};
use crate::error::{ApiFailure, ApiResult, internal};
use axum::body::Body;
use axum::extract::State;
use http_body_util::BodyExt;
use std::io::{BufReader, Read};
use std::path::{Path as FsPath, PathBuf};
use tokio::io::AsyncWriteExt;
use vop_contracts::api::BackupInfo;
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_domain::UtcTimestamp;
use vop_domain::ids::RevisionId;
use vop_domain::units::Bytes;
use vop_maintenance::backup::{
    BackupKind, EXTENSION, FORMAT, MANIFEST, Manifest, normalize_fingerprint,
    parse_backup_file_name,
};
use vop_maintenance::restore::MAX_MANIFEST_SIZE;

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

/// Reads and parses the manifest of the backup file at `path` without
/// loading the archive (the same checks as `restore::read_manifest`).
fn manifest_of(path: &FsPath) -> Result<Manifest, String> {
    let file = std::fs::File::open(path).map_err(|e| e.to_string())?;
    let mut zip = zip::ZipArchive::new(BufReader::new(file)).map_err(|e| e.to_string())?;
    let member = zip
        .by_name(MANIFEST)
        .map_err(|_| format!("missing member {MANIFEST}"))?;
    if member.size() > MAX_MANIFEST_SIZE {
        return Err(format!("member {MANIFEST} is too large"));
    }
    let mut raw = Vec::new();
    member
        .take(MAX_MANIFEST_SIZE + 1)
        .read_to_end(&mut raw)
        .map_err(|e| e.to_string())?;
    if raw.len() as u64 > MAX_MANIFEST_SIZE {
        return Err(format!("member {MANIFEST} is too large"));
    }
    let m: Manifest = serde_json::from_slice(&raw).map_err(|e| format!("manifest: {e}"))?;
    if m.format != FORMAT {
        return Err(format!("unsupported format {}", m.format));
    }
    Ok(m)
}

/// Whether the files `a` and `b` hold the same bytes (lengths first, then
/// chunk by chunk; neither file is loaded whole).
fn same_content(a: &FsPath, b: &FsPath) -> std::io::Result<bool> {
    const CHUNK: usize = 64 * 1024;
    let (mut fa, mut fb) = (std::fs::File::open(a)?, std::fs::File::open(b)?);
    let len = fa.metadata()?.len();
    if len != fb.metadata()?.len() {
        return Ok(false);
    }
    let (mut ba, mut bb) = (vec![0u8; CHUNK], vec![0u8; CHUNK]);
    let mut left = len;
    while left > 0 {
        let n = usize::try_from(left).map_or(CHUNK, |l| l.min(CHUNK));
        fa.read_exact(&mut ba[..n])?;
        fb.read_exact(&mut bb[..n])?;
        if ba[..n] != bb[..n] {
            return Ok(false);
        }
        left -= n as u64;
    }
    Ok(true)
}

/// Places the received `partial` as `target`, never replacing a file:
/// `(true, manifest)` when it was placed, `(false, manifest)` when `target`
/// already holds the same bytes.
fn place(partial: &FsPath, target: &FsPath) -> Result<(bool, Manifest), ApiFailure> {
    let manifest = manifest_of(partial).map_err(|e| {
        fail(
            ApiErrorCode::BadRequest,
            format!("not a vOPNsense backup: {e}"),
        )
    })?;
    match std::fs::hard_link(partial, target) {
        Ok(()) => Ok((true, manifest)),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if same_content(partial, target).map_err(|e| ApiFailure(internal(e)))? {
                Ok((false, manifest))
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

/// The listing entry of the backup `id` stored at `path` (the same fields
/// `backups::list_backups` reports for it).
fn info_of(
    ctx: &AppContext,
    id: &str,
    (created_at, kind): (UtcTimestamp, BackupKind),
    path: &FsPath,
    size: u64,
    manifest: Manifest,
) -> BackupInfo {
    let active = ctx
        .areas
        .maintenance
        .backend()
        .inspection_ca(ctx)
        .and_then(|ca| {
            ca.map(|c| {
                vop_maintenance::pem::certificate_fingerprint(&c.cert_pem)
                    .map(|fp| normalize_fingerprint(&fp))
                    .map_err(|e| e.to_string())
            })
            .transpose()
        });
    let ca_fingerprint = manifest
        .ca_fingerprint_sha256
        .as_deref()
        .map(normalize_fingerprint);
    let ca_change = backup_changes_ca(ca_fingerprint.as_deref(), manifest.includes_ca_key, &active);
    let reason = match manifest.note.as_deref() {
        Some(n) if kind == BackupKind::PreUpdate && n.starts_with(PRE_RESTORE_NOTE) => {
            PRE_RESTORE_REASON
        }
        _ => kind.as_str(),
    };
    BackupInfo {
        id: id.to_owned(),
        created_at,
        size: Bytes(size),
        revision: manifest.revision.map(RevisionId),
        encrypted: manifest.encrypted,
        reason: reason.to_owned(),
        ca_change,
        ca_restore_blocked: ca_change
            .then(|| ca_restore_blocked(ctx, ca_fingerprint.as_deref()))
            .flatten(),
        includes_ca_key: manifest.includes_ca_key,
        ca_fingerprint,
        path: path.display().to_string(),
        note: manifest.note,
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
    let Some(stamp) = parse_backup_file_name(&name) else {
        return Err(fail(
            ApiErrorCode::BadRequest,
            format!(
                "{name} is not a vOPNsense backup file name (<UTC time>-<kind>.{EXTENSION}, for example 20261214T101500Z-manual.{EXTENSION}); import the file under its original name"
            ),
        ));
    };
    let dir = backups_dir(ctx);
    std::fs::create_dir_all(&dir).map_err(|e| ApiFailure(internal(e)))?;
    let partial = Partial(dir.join(format!(".import-{}.partial", uuid::Uuid::new_v4())));
    receive(body, &partial.0, limit).await?;
    let target = dir.join(&name);
    let (placed, manifest) = {
        let (p, t) = (partial.0.clone(), target.clone());
        tokio::task::spawn_blocking(move || place(&p, &t))
            .await
            .map_err(|e| ApiFailure(internal(e)))??
    };
    drop(partial);
    if placed {
        tracing::info!(backup = %name, by = %op.actor.user, "external backup imported");
    }
    let size = std::fs::metadata(&target)
        .map_err(|e| ApiFailure(internal(format!("{}: {e}", target.display()))))?
        .len();
    Ok(axum::Json(info_of(ctx, id, stamp, &target, size, manifest)))
}

#[cfg(test)]
mod tests {
    use super::super::backups::list_backups;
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
        // The answer is what the listing reports for it.
        let listed = list_backups(&ctx);
        assert_eq!(listed.backups.iter().find(|b| b.id == id), Some(&info));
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

    #[tokio::test]
    async fn the_answer_matches_the_listing_for_a_ca_changing_backup() {
        let d = tempfile::tempdir().expect("dir");
        let app = crate::app::AppContext::fake(d.path()).expect("fake");
        let ctx = app.ctx.clone();
        let b = crate::areas::maintenance::backend::FakeBackend::healthy(d.path());
        ctx.areas.maintenance.set_backend(b.clone());
        ctx.areas
            .maintenance
            .set_kdf_params(vop_storage::secrets::KdfParams {
                m_cost_kib: vop_storage::secrets::KdfParams::MIN_PROTECT_M_COST_KIB,
                t_cost: vop_storage::secrets::KdfParams::MIN_PROTECT_T_COST,
                p_cost: 1,
            });
        let (path, _) = super::super::backups::create_now(
            &ctx,
            BackupKind::Manual,
            None,
            Some(vop_domain::Secret::new("correct horse battery".to_owned())),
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
        {
            let mut s = b.script.lock();
            s.ca = Some(crate::areas::maintenance::backend::InspectionCa {
                cert_pem: crate::areas::maintenance::testing::ca_pem(b"inspection CA two"),
                key_pem: None,
            });
            s.ca_install_unsupported = true;
        }
        let info = import(&ctx, &operator(), &id, Body::from(bytes), 1 << 30)
            .await
            .expect("import")
            .0;
        assert!(
            info.encrypted && info.includes_ca_key && info.ca_change,
            "{info:?}"
        );
        assert!(info.ca_restore_blocked.is_some(), "{info:?}");
        let listed = list_backups(&ctx);
        assert_eq!(listed.backups.iter().find(|b| b.id == id), Some(&info));
    }

    fn zip_with(members: &[(&str, &[u8])]) -> Vec<u8> {
        use std::io::Write;
        let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
        for (name, data) in members {
            w.start_file(*name, zip::write::SimpleFileOptions::default())
                .expect("start");
            w.write_all(data).expect("write");
        }
        w.finish().expect("finish").into_inner()
    }

    #[test]
    fn manifest_is_read_from_the_file_with_the_restore_checks() {
        let d = tempfile::tempdir().expect("dir");
        let f = d.path().join("b");
        let check = |bytes: &[u8]| {
            std::fs::write(&f, bytes).expect("write");
            manifest_of(&f)
        };
        assert!(check(b"not a zip").is_err());
        let e = check(&zip_with(&[("other", b"x")])).expect_err("no manifest");
        assert!(e.contains("missing member"), "{e}");
        let e = check(&zip_with(&[(MANIFEST, b"{")])).expect_err("json");
        assert!(e.starts_with("manifest:"), "{e}");
        let big = vec![b' '; usize::try_from(MAX_MANIFEST_SIZE).expect("usize") + 1];
        let e = check(&zip_with(&[(MANIFEST, &big)])).expect_err("big");
        assert!(e.contains("too large"), "{e}");
        let e = manifest_of(&d.path().join("missing")).expect_err("missing");
        assert!(!e.is_empty());
    }

    #[tokio::test]
    async fn manifest_format_is_checked() {
        let d = tempfile::tempdir().expect("dir");
        let app = crate::app::AppContext::fake(d.path()).expect("fake");
        let (_, bytes) = backup_bytes(&app).await;
        let f = d.path().join("good");
        std::fs::write(&f, &bytes).expect("write");
        let mut m = manifest_of(&f).expect("manifest");
        assert_eq!(m.format, FORMAT);
        m.format = "vopbak/99".into();
        let raw = serde_json::to_vec(&m).expect("json");
        std::fs::write(&f, zip_with(&[(MANIFEST, &raw)])).expect("write");
        let e = manifest_of(&f).expect_err("format");
        assert!(e.contains("unsupported format vopbak/99"), "{e}");
    }

    #[test]
    fn content_is_compared_in_chunks() {
        let d = tempfile::tempdir().expect("dir");
        let (a, b) = (d.path().join("a"), d.path().join("b"));
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        std::fs::write(&a, &data).expect("a");
        std::fs::write(&b, &data).expect("b");
        assert!(same_content(&a, &b).expect("same"));
        let mut other = data.clone();
        other[150_000] ^= 1;
        std::fs::write(&b, &other).expect("b");
        assert!(!same_content(&a, &b).expect("differs late"));
        std::fs::write(&b, &data[..10]).expect("b");
        assert!(!same_content(&a, &b).expect("length"));
        assert!(same_content(&a, &d.path().join("none")).is_err());
    }
}
