//! Requirements: DAT-004, CERT-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42591732-267b-418b-9391-f2e664c45eb9
//!
//! Backup internals: retention, listing of damaged files, error mapping,
//! same-second refusal, identifiers and restore validation failures.

use super::*;
use crate::app::{AppContext, FakeApp};
use crate::areas::maintenance::backend::FakeBackend;

fn fx() -> (tempfile::TempDir, FakeApp, Arc<FakeBackend>) {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(dir.path()).expect("fake");
    let b = FakeBackend::healthy(dir.path());
    app.ctx.areas.maintenance.set_backend(b.clone());
    (dir, app, b)
}

const DAY: i64 = 86_400_000;

#[tokio::test]
async fn create_refuses_a_second_backup_in_the_same_second() {
    let (_d, app, _b) = fx();
    let ctx = &app.ctx;
    let (path, manifest) = create_now(ctx, BackupKind::Manual, None, None, Vec::new())
        .await
        .expect("backup");
    assert!(path.is_file());
    assert!(!manifest.encrypted);
    let err = create_now(ctx, BackupKind::Manual, None, None, Vec::new())
        .await
        .expect_err("same second");
    assert!(err.contains("already taken"), "{err}");
    let listed = list_backups(ctx);
    assert_eq!(listed.backups.len(), 1);
    assert_eq!(listed.backups[0].reason, "manual");
    assert!(listed.backups[0].revision.is_none());
    let v = component_versions(ctx);
    assert_eq!(
        v.get("vopnsense").map(String::as_str),
        Some(env!("CARGO_PKG_VERSION"))
    );
}

#[tokio::test]
async fn listing_skips_foreign_and_damaged_files() {
    let (_d, app, _b) = fx();
    let ctx = &app.ctx;
    assert!(list_backups(ctx).backups.is_empty());
    create_now(ctx, BackupKind::Scheduled, None, None, Vec::new())
        .await
        .expect("backup");
    let dir = backups_dir(ctx);
    std::fs::write(dir.join("notes.txt"), b"x").expect("write");
    let damaged = backup_file_name(
        UtcTimestamp(ctx.clock.now().as_millis() - DAY),
        BackupKind::Manual,
    );
    std::fs::write(dir.join(&damaged), b"not a zip").expect("write");
    let listed = list_backups(ctx);
    assert_eq!(listed.backups.len(), 1);
    assert_eq!(listed.backups[0].reason, "scheduled");
    // The damaged file is still a backup file for retention and lookup.
    assert_eq!(backup_files(ctx).len(), 2);
    let id = damaged.trim_end_matches(".vopbak");
    let err = validate(ctx, id, None).await.expect_err("damaged");
    assert_eq!(err.code, ApiErrorCode::BadRequest, "{err:?}");
    assert!(file_of(ctx, "../etc/passwd").is_none());
    let err = validate(ctx, "nonsense", None).await.expect_err("unknown");
    assert_eq!(err.code, ApiErrorCode::NotFound);
}

#[tokio::test]
async fn retention_keeps_recent_daily_and_pinned_backups() {
    let (_d, app, _b) = fx();
    let ctx = &app.ctx;
    let dir = backups_dir(ctx);
    std::fs::create_dir_all(&dir).expect("dir");
    let now = ctx.clock.now().as_millis();
    let mut names = Vec::new();
    // 15 backups an hour apart today plus one 30 days ago.
    for i in 0..15 {
        let n = backup_file_name(UtcTimestamp(now - i * 3_600_000), BackupKind::Scheduled);
        std::fs::write(dir.join(&n), b"x").expect("write");
        names.push(n);
    }
    let old = backup_file_name(UtcTimestamp(now - 30 * DAY), BackupKind::Manual);
    std::fs::write(dir.join(&old), b"x").expect("write");
    let deleted = apply_retention(ctx, ctx.clock.now(), std::slice::from_ref(&old));
    assert!(!deleted.contains(&old));
    assert!(dir.join(&old).exists());
    for n in &names[..10] {
        assert!(dir.join(n).exists(), "{n}");
    }
    assert!(!deleted.is_empty());
    for n in &deleted {
        assert!(!dir.join(n).exists());
    }
    let deleted = apply_retention(ctx, ctx.clock.now(), &[]);
    assert!(deleted.contains(&old));
}

#[test]
fn restore_errors_map_to_api_codes() {
    let cases = [
        (
            MaintenanceError::WrongPassphrase,
            ApiErrorCode::ValidationFailed,
        ),
        (
            MaintenanceError::PassphraseRequired("secrets"),
            ApiErrorCode::ValidationFailed,
        ),
        (
            MaintenanceError::Incompatible("newer schema".into()),
            ApiErrorCode::Conflict,
        ),
        (
            MaintenanceError::InvalidBackup("bad".into()),
            ApiErrorCode::BadRequest,
        ),
    ];
    for (e, code) in cases {
        assert_eq!(restore_error(e).code, code);
    }
    let other = restore_error(MaintenanceError::io(
        std::path::Path::new("/x"),
        std::io::Error::other("boom"),
    ));
    assert_eq!(other.code, ApiErrorCode::Internal);
    assert!(passphrase_of(None).is_none());
}

fn fast_kdf(ctx: &AppContext) {
    ctx.areas
        .maintenance
        .set_kdf_params(vop_storage::secrets::KdfParams {
            m_cost_kib: vop_storage::secrets::KdfParams::MIN_PROTECT_M_COST_KIB,
            t_cost: vop_storage::secrets::KdfParams::MIN_PROTECT_T_COST,
            p_cost: 1,
        });
}

#[tokio::test]
async fn restore_fails_when_the_ca_change_was_not_approved() {
    let (_d, app, b) = fx();
    let ctx = &app.ctx;
    fast_kdf(ctx);
    let pass = || Some(Secret::new("correct horse battery".to_owned()));
    create_now(ctx, BackupKind::Manual, None, pass(), Vec::new())
        .await
        .expect("backup");
    let id = list_backups(ctx).backups[0].id.clone();
    b.script.lock().ca = Some(crate::areas::maintenance::backend::InspectionCa {
        cert_pem: crate::areas::maintenance::testing::ca_pem(b"another CA"),
        key_pem: None,
    });
    let plan = validate(ctx, &id, pass()).await.expect("plan");
    assert!(changes_ca(&plan, false));
    assert!(!changes_ca(&plan, true));
    assert_eq!(required_confirmation(true), RESTORE_CA_CHANGE_CONFIRMATION);
    assert_eq!(required_confirmation(false), RESTORE_CONFIRMATION);
    app.clock.advance_ms(2_000);
    let op = submit_restore(
        ctx,
        &id,
        pass(),
        Some("a different fingerprint".into()),
        &crate::testkit::operator(),
        Origin::System,
    )
    .expect("submit");
    let op = crate::areas::maintenance::testing::wait_op(ctx, op).await;
    assert!(
        op.message.unwrap_or_default().contains("not approved"),
        "{:?}",
        op.state
    );
    // Without an approved change the active CA is kept.
    app.clock.advance_ms(2_000);
    let op = submit_restore(
        ctx,
        &id,
        pass(),
        None,
        &crate::testkit::operator(),
        Origin::System,
    )
    .expect("submit");
    let op = crate::areas::maintenance::testing::wait_op(ctx, op).await;
    assert_eq!(
        op.state,
        vop_domain::operation::OperationState::Succeeded,
        "{:?}",
        op.message
    );
    assert!(b.script.lock().installed_cas.is_empty());
}

#[tokio::test]
async fn pre_restore_backups_are_labelled() {
    assert_eq!(reason_of(BackupKind::Manual, None), "manual");
    assert_eq!(
        reason_of(BackupKind::PreUpdate, Some("before updates")),
        "pre-update"
    );
    assert_eq!(
        reason_of(
            BackupKind::PreUpdate,
            Some("pre-restore: before restoring x")
        ),
        PRE_RESTORE_REASON
    );
    assert_eq!(
        reason_of(BackupKind::Manual, Some("pre-restore: x")),
        "manual"
    );
}

#[tokio::test]
async fn secret_store_copies_and_undo() {
    let (dir, app, _b) = fx();
    let ctx = &app.ctx;
    // No store file known: nothing to undo.
    assert!(save_secret_store(ctx, None, "b").expect("save").is_none());
    assert!(undo_secrets(None).is_ok());
    // A store that did not exist is removed again (and a missing one is fine).
    let fresh = dir.path().join("fresh.enc");
    let undo = save_secret_store(ctx, Some(fresh.clone()), "b").expect("save");
    std::fs::write(&fresh, b"new").expect("write");
    undo_secrets(undo.clone()).expect("undo");
    assert!(!fresh.exists());
    undo_secrets(undo).expect("undo twice");
    let blocked = dir.path().join("blocked");
    std::fs::create_dir_all(blocked.join("x")).expect("dir");
    assert!(undo_secrets(Some(SecretsUndo::Remove(blocked))).is_err());
    // An existing store is copied and put back.
    let store = dir.path().join("store.enc");
    std::fs::write(&store, b"sealed-before").expect("write");
    let undo = save_secret_store(ctx, Some(store.clone()), "b").expect("save");
    std::fs::write(&store, b"sealed-after").expect("write");
    undo_secrets(undo.clone()).expect("undo");
    assert_eq!(std::fs::read(&store).expect("read"), b"sealed-before");
    // A lost copy is reported with its path.
    if let Some(SecretsUndo::Restore { saved, .. }) = &undo {
        std::fs::remove_file(saved).expect("rm");
    }
    let e = undo_secrets(undo).expect_err("copy lost");
    assert!(e.0.contains("could not be put back"), "{}", e.0);
    // An unreadable store cannot be saved.
    let e = save_secret_store(ctx, Some(dir.path().to_path_buf()), "b").expect_err("dir");
    assert!(e.0.contains("could not be saved"), "{}", e.0);
}

#[test]
fn ca_change_needs_a_different_ca_with_its_key() {
    let active: Result<Option<String>, String> = Ok(Some("aa".repeat(32)));
    assert!(!backup_changes_ca(Some(&"AA".repeat(32)), true, &active));
    assert!(backup_changes_ca(Some(&"bb".repeat(32)), true, &active));
    assert!(!backup_changes_ca(Some(&"bb".repeat(32)), false, &active));
    assert!(!backup_changes_ca(None, true, &active));
    assert!(backup_changes_ca(Some(&"bb".repeat(32)), true, &Ok(None)));
    let unreadable: Result<Option<String>, String> = Err("store".into());
    assert!(!backup_changes_ca(
        Some(&"bb".repeat(32)),
        true,
        &unreadable
    ));
}
