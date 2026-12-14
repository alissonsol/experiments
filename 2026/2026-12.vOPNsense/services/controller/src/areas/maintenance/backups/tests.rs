//! Requirements: DAT-004, CERT-005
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
    assert_eq!(listed.backups[0].info.reason, "manual");
    assert!(listed.backups[0].info.revision.is_none());
    let v = component_versions(ctx);
    assert_eq!(v.get("vopnsense").map(String::as_str), Some(env!("CARGO_PKG_VERSION")));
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
    let damaged = backup_file_name(UtcTimestamp(ctx.clock.now().as_millis() - DAY), BackupKind::Manual);
    std::fs::write(dir.join(&damaged), b"not a zip").expect("write");
    let listed = list_backups(ctx);
    assert_eq!(listed.backups.len(), 1);
    assert_eq!(listed.backups[0].info.reason, "scheduled");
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
        (MaintenanceError::WrongPassphrase, ApiErrorCode::ValidationFailed),
        (
            MaintenanceError::PassphraseRequired("secrets"),
            ApiErrorCode::ValidationFailed,
        ),
        (MaintenanceError::Incompatible("newer schema".into()), ApiErrorCode::Conflict),
        (MaintenanceError::InvalidBackup("bad".into()), ApiErrorCode::BadRequest),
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

#[tokio::test]
async fn restore_fails_when_the_ca_change_was_not_approved() {
    let (_d, app, b) = fx();
    let ctx = &app.ctx;
    create_now(ctx, BackupKind::Manual, None, None, Vec::new())
        .await
        .expect("backup");
    let id = list_backups(ctx).backups[0].info.id.clone();
    b.script.lock().ca = Some(crate::areas::maintenance::backend::InspectionCa {
        cert_pem: crate::areas::maintenance::testing::ca_pem(b"another CA"),
        key_pem: None,
    });
    app.clock.advance_ms(2_000);
    let op = submit_restore(ctx, &id, None, None, &crate::testkit::operator(), Origin::System)
        .expect("submit");
    let op = crate::areas::maintenance::testing::wait_op(ctx, op).await;
    assert!(
        op.message.unwrap_or_default().contains("not approved"),
        "{:?}",
        op.state
    );
    // An approved change without a CA key in the backup keeps the CA.
    let plan = validate(ctx, &id, None).await.expect("plan");
    let fp = plan.ca_change.clone().expect("change").restored;
    let op = submit_restore(ctx, &id, None, Some(fp), &crate::testkit::operator(), Origin::System)
        .expect("submit");
    let op = crate::areas::maintenance::testing::wait_op(ctx, op).await;
    assert_eq!(op.state, vop_domain::operation::OperationState::Succeeded, "{:?}", op.message);
    assert!(b.script.lock().installed_cas.is_empty());
}
