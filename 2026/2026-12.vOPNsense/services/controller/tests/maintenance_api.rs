//! Requirements: DAT-004, CERT-005, CFG-002, LOG-001, LOG-002, LOG-003, UPD-001, UPD-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4249eac6-1276-43e6-9e11-6a81a9df32a1
//!
//! Maintenance endpoints through the real router with a fake application
//! and the scripted maintenance backend: backup/restore round trip,
//! CA identity change behind an approval, diagnostics blocked by a planted
//! secret, telemetry export job lifecycle and the update check.

use axum::body::Body;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;
use vop_domain::UtcTimestamp;
use vop_domain::ids::OperationId;
use vop_domain::operation::OperationState;
use vopnsensed::app::{AppContext, FakeApp};
use vopnsensed::areas::maintenance::backend::FakeBackend;
use vopnsensed::areas::maintenance::testing::{ca_pem, wait_op};
use vopnsensed::auth::ConnInfo;

struct Fx {
    _dir: tempfile::TempDir,
    app: FakeApp,
    backend: Arc<FakeBackend>,
}

fn fx() -> Fx {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(dir.path()).expect("fake");
    let backend = FakeBackend::healthy(dir.path());
    app.ctx.areas.maintenance.set_backend(backend.clone());
    app.ctx
        .areas
        .maintenance
        .set_kdf_params(vop_storage::secrets::KdfParams {
            m_cost_kib: vop_storage::secrets::KdfParams::MIN_PROTECT_M_COST_KIB,
            t_cost: vop_storage::secrets::KdfParams::MIN_PROTECT_T_COST,
            p_cost: 1,
        });
    Fx {
        _dir: dir,
        app,
        backend,
    }
}

async fn raw(f: &Fx, method: &str, path: &str, body: Option<Value>) -> (u16, Vec<u8>, String) {
    let mut b = axum::http::Request::builder()
        .method(method)
        .uri(format!("/api/v1{path}"));
    if body.is_some() {
        b = b.header("content-type", "application/json");
    }
    let mut req = b
        .body(body.map_or_else(Body::empty, |v| Body::from(v.to_string())))
        .expect("request");
    req.extensions_mut().insert(ConnInfo::Uds {
        uid: 1000,
        gid: 1000,
        pid: Some(1),
    });
    let resp = vopnsensed::api::router(f.app.ctx.clone())
        .oneshot(req)
        .await
        .expect("infallible");
    let status = resp.status().as_u16();
    let ct = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (status, bytes.to_vec(), ct)
}

async fn call(f: &Fx, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
    let (st, bytes, _) = raw(f, method, path, body).await;
    (st, serde_json::from_slice(&bytes).unwrap_or(Value::Null))
}

fn op_id(v: &Value) -> OperationId {
    let s = v["operation_id"].as_str().expect("operation id");
    OperationId::from_uuid(uuid::Uuid::parse_str(s).expect("uuid"))
}

async fn run_op(f: &Fx, method: &str, path: &str, body: Value) -> vop_domain::operation::Operation {
    let (st, v) = call(f, method, path, Some(body)).await;
    assert_eq!(st, 202, "{path}: {v}");
    wait_op(&f.app.ctx, op_id(&v)).await
}

/// Records an applied configuration revision (empty configuration).
fn applied_revision(f: &Fx) -> u64 {
    let ctx = &f.app.ctx;
    let draft = ctx
        .config_txn
        .create_draft(
            &vopnsensed::testkit::operator(),
            serde_json::from_value(json!({})).expect("draft request"),
        )
        .expect("draft");
    let id = draft.id.0;
    ctx.db
        .with(|d| {
            d.record_applied_state(
                "config",
                i64::try_from(id).expect("id"),
                "applied",
                None,
                time::OffsetDateTime::now_utc(),
            )
        })
        .expect("applied");
    id
}

fn revisions(f: &Fx) -> usize {
    f.app
        .ctx
        .config_txn
        .revisions()
        .expect("revisions")
        .revisions
        .len()
}

async fn newest_backup(f: &Fx) -> Value {
    let (st, v) = call(f, "GET", "/backups", None).await;
    assert_eq!(st, 200);
    v["backups"][0].clone()
}

#[tokio::test]
async fn backup_and_restore_round_trip() {
    let f = fx();
    let ctx = &f.app.ctx;
    let rev = applied_revision(&f);
    f.backend
        .put_secret("pppoe", "original-pppoe-secret")
        .expect("secret");
    // Too short a passphrase is refused.
    let (st, v) = call(&f, "POST", "/backups", Some(json!({"passphrase": "short"}))).await;
    assert_eq!(st, 422, "{v}");
    let op = run_op(
        &f,
        "POST",
        "/backups",
        json!({"passphrase": "correct horse battery", "note": "before change"}),
    )
    .await;
    assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
    let b = newest_backup(&f).await;
    assert_eq!(b["reason"], "manual");
    assert_eq!(b["encrypted"], true);
    assert_eq!(b["revision"], rev);
    assert!(b["path"].as_str().expect("path").ends_with(".vopbak"));
    let id = b["id"].as_str().expect("id").to_owned();

    // The secret changes after the backup.
    f.backend.put_secret("pppoe", "changed").expect("secret");
    let restore = format!("/backups/{id}/restore");
    for (body, code) in [
        (json!({"confirmation": "RESTORE"}), 422),
        (
            json!({"confirmation": "RESTORE", "passphrase": "wrong passphrase!"}),
            422,
        ),
        (
            json!({"confirmation": "nope", "passphrase": "correct horse battery"}),
            422,
        ),
    ] {
        let (st, v) = call(&f, "POST", &restore, Some(body)).await;
        assert_eq!(st, code, "{v}");
    }
    let (st, _) = call(
        &f,
        "POST",
        "/backups/vopnsense-backup-nonsense/restore",
        Some(json!({"confirmation": "RESTORE"})),
    )
    .await;
    assert_eq!(st, 404);
    f.app.clock.advance_ms(2_000);
    let op = run_op(
        &f,
        "POST",
        &restore,
        json!({"confirmation": "RESTORE", "passphrase": "correct horse battery"}),
    )
    .await;
    assert_eq!(
        op.state,
        OperationState::Succeeded,
        "{:?} {:?}",
        op.message,
        op.steps
    );
    assert_eq!(
        f.backend.secret("pppoe").as_deref(),
        Some(b"original-pppoe-secret".as_slice())
    );
    // The CA is unchanged; the restored revision became a draft; the
    // current state was backed up first and the restored backup was kept.
    assert!(f.backend.script.lock().installed_cas.is_empty());
    let (_, list) = call(&f, "GET", "/backups", None).await;
    let reasons: Vec<&str> = list["backups"]
        .as_array()
        .expect("list")
        .iter()
        .filter_map(|b| b["reason"].as_str())
        .collect();
    assert_eq!(reasons, vec!["pre-restore", "manual"]);
    // The pre-restore backup is protected with the same passphrase and
    // holds the secret the restore replaced.
    let pre = &list["backups"][0];
    assert_eq!(pre["encrypted"], true);
    assert!(pre["note"].as_str().expect("note").contains(&id));
    let pre_id = pre["id"].as_str().expect("id");
    let plan = vopnsensed::areas::maintenance::backups::validate(
        ctx,
        pre_id,
        Some(vop_domain::Secret::new("correct horse battery".to_owned())),
    )
    .await
    .expect("pre-restore backup");
    let replaced = plan
        .secrets
        .as_ref()
        .and_then(|m| m.get("pppoe"))
        .expect("secret");
    assert_eq!(replaced.as_slice(), b"changed");
    let staged = vopnsensed::areas::maintenance::restore_dir(ctx).join(&id);
    assert!(staged.is_dir());
    // The applied revision plus the draft created from the backup.
    assert_eq!(revisions(&f), 2);
}

#[tokio::test]
async fn restore_with_a_ca_identity_change_needs_an_approval() {
    let f = fx();
    let ctx = &f.app.ctx;
    let op = run_op(
        &f,
        "POST",
        "/backups",
        json!({"passphrase": "correct horse battery"}),
    )
    .await;
    assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
    let id = newest_backup(&f).await["id"]
        .as_str()
        .expect("id")
        .to_owned();
    // A new CA identity is active now.
    f.backend.script.lock().ca = Some(vopnsensed::areas::maintenance::backend::InspectionCa {
        cert_pem: ca_pem(b"inspection CA two"),
        key_pem: None,
    });
    let restore = format!("/backups/{id}/restore");
    let (st, v) = call(
        &f,
        "POST",
        &restore,
        Some(json!({"confirmation": "RESTORE", "passphrase": "correct horse battery"})),
    )
    .await;
    assert_eq!(st, 422, "{v}");
    assert!(v.to_string().contains("RESTORE AND CHANGE CA IDENTITY"));
    let (st, v) = call(
        &f,
        "POST",
        &restore,
        Some(json!({
            "confirmation": "RESTORE AND CHANGE CA IDENTITY",
            "passphrase": "correct horse battery"
        })),
    )
    .await;
    assert_eq!(st, 428, "{v}");
    let pending = ctx.approvals.pending();
    let approval = pending
        .iter()
        .find(|a| a.summary.contains(&id))
        .expect("approval");
    assert!(approval.disruptive);
    assert!(
        approval
            .impact
            .as_deref()
            .unwrap_or_default()
            .contains("CA identity change")
    );
    f.app.clock.advance_ms(2_000);
    let (st, v) = call(
        &f,
        "POST",
        &format!("/approvals/{}/approve", approval.id),
        Some(json!({"confirmation": "APPROVE"})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let op = wait_op(ctx, op_id(&v)).await;
    assert_eq!(
        op.state,
        OperationState::Succeeded,
        "{:?} {:?}",
        op.message,
        op.steps
    );
    let installed = f.backend.script.lock().installed_cas.clone();
    assert_eq!(installed.len(), 1);
    assert_eq!(installed[0], ca_pem(b"inspection CA one"));
}

#[tokio::test]
async fn restore_of_an_unprotected_backup_keeps_secrets() {
    let f = fx();
    f.backend
        .put_secret("pppoe", "kept-secret")
        .expect("secret");
    let op = run_op(&f, "POST", "/backups", json!({})).await;
    assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
    let b = newest_backup(&f).await;
    assert_eq!(b["encrypted"], false);
    assert!(b["revision"].is_null());
    let id = b["id"].as_str().expect("id").to_owned();
    f.app.clock.advance_ms(2_000);
    let op = run_op(
        &f,
        "POST",
        &format!("/backups/{id}/restore"),
        json!({"confirmation": "RESTORE"}),
    )
    .await;
    assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
    assert_eq!(
        f.backend.secret("pppoe").as_deref(),
        Some(b"kept-secret".as_slice())
    );
    // No configuration revision in the backup: no draft.
    assert_eq!(revisions(&f), 0);
}

#[tokio::test]
async fn diagnostics_are_blocked_by_a_planted_secret() {
    let f = fx();
    f.backend
        .put_secret("pppoe", "Pl4nted-S3cret-Value")
        .expect("secret");
    let op = run_op(
        &f,
        "POST",
        "/diagnostics",
        json!({"note": "the password is Pl4nted-S3cret-Value"}),
    )
    .await;
    assert_eq!(op.state, OperationState::Failed);
    let msg = op.message.clone().unwrap_or_default();
    assert!(msg.contains("secret scanner blocked"), "{msg}");
    assert!(!msg.contains("Pl4nted-S3cret-Value"));
    let (st, v) = call(&f, "GET", &format!("/diagnostics/{}", op.id), None).await;
    assert_eq!(st, 409, "{v}");
    let (st, _) = call(&f, "GET", &format!("/diagnostics/{}/download", op.id), None).await;
    assert_eq!(st, 409);
    assert!(
        std::fs::read_dir(vopnsensed::areas::maintenance::diagnostics_dir(&f.app.ctx))
            .map(|d| d.count())
            .unwrap_or(0)
            == 0
    );
    let (st, _) = call(
        &f,
        "GET",
        &format!("/diagnostics/{}", uuid::Uuid::nil()),
        None,
    )
    .await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn clean_diagnostics_bundle_is_downloadable() {
    let f = fx();
    f.backend
        .put_secret("pppoe", "Pl4nted-S3cret-Value")
        .expect("secret");
    {
        let mut s = f.backend.script.lock();
        s.console = Some("boot ok\n".to_owned());
    }
    let mut ids = Vec::new();
    for _ in 0..7 {
        let op = run_op(
            &f,
            "POST",
            "/diagnostics",
            json!({"console_tail": true, "privileged_journal": true, "config": true, "note": "slow DNS"}),
        )
        .await;
        assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
        ids.push(op.id);
    }
    let last = ids[ids.len() - 1];
    let (st, v) = call(&f, "GET", &format!("/diagnostics/{last}"), None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["download"], format!("/diagnostics/{last}/download"));
    assert!(v["path"].as_str().expect("path").ends_with(".zip"));
    let (st, bytes, ct) = raw(&f, "GET", &format!("/diagnostics/{last}/download"), None).await;
    assert_eq!(st, 200);
    assert_eq!(ct, "application/zip");
    assert_eq!(bytes.len() as u64, v["size"].as_u64().expect("size"));
    let mut zip = zip::ZipArchive::new(std::io::Cursor::new(bytes)).expect("zip");
    let names: Vec<String> = (0..zip.len())
        .map(|i| {
            zip.by_index(i)
                .expect("entry")
                .name()
                .expect("name")
                .to_string()
        })
        .collect();
    assert!(
        names.iter().any(|n| n == "logs/operations.json"),
        "{names:?}"
    );
    for i in 0..zip.len() {
        let mut e = zip.by_index(i).expect("entry");
        let mut s = Vec::new();
        std::io::Read::read_to_end(&mut e, &mut s).expect("read");
        assert!(
            !String::from_utf8_lossy(&s).contains("Pl4nted-S3cret-Value"),
            "{:?}",
            e.name()
        );
    }
    // Old bundles are pruned (newest 5 kept).
    let count = std::fs::read_dir(vopnsensed::areas::maintenance::diagnostics_dir(&f.app.ctx))
        .expect("dir")
        .count();
    assert_eq!(count, 5);
}

#[tokio::test]
async fn telemetry_export_job_lifecycle() {
    let f = fx();
    let ctx = &f.app.ctx;
    let now = ctx.clock.now();
    let store = ctx.areas.maintenance.telemetry_store(ctx).expect("store");
    let samples: Vec<vop_telemetry::IngestRecord> = (0..3)
        .map(|i| vop_telemetry::IngestRecord {
            record: vop_telemetry::TelemetryRecord::Metric(vop_domain::events::MetricSample {
                name: "host.cpu.util".into(),
                ts: UtcTimestamp(now.as_millis() - 10_000 + i * 1000),
                value: Some(12.5),
                unit: vop_domain::events::MetricUnit::Percent,
                interval_ms: 1000,
                labels: Default::default(),
            }),
            ingest_ts: now,
        })
        .collect();
    store.write_batch(&samples).expect("write");
    let (st, v) = call(
        &f,
        "POST",
        "/telemetry/export",
        Some(json!({"dataset": "metrics", "format": "csv"})),
    )
    .await;
    assert_eq!(st, 202, "{v}");
    let id = op_id(&v);
    let op = wait_op(ctx, id).await;
    assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
    let (st, v) = call(&f, "GET", &format!("/telemetry/exports/{id}"), None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["ready"], true);
    assert_eq!(v["rows"], 3);
    let (st, bytes, ct) = raw(
        &f,
        "GET",
        &format!("/telemetry/exports/{id}?download=true"),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(ct, "text/csv");
    let text = String::from_utf8(bytes).expect("utf8");
    assert!(text.contains("host.cpu.util"), "{text}");
    assert_eq!(text.lines().count(), 4);
    // JSON Lines.
    let op = run_op(
        &f,
        "POST",
        "/telemetry/export",
        json!({"dataset": "metrics", "format": "jsonl"}),
    )
    .await;
    assert_eq!(op.state, OperationState::Succeeded);
    let (_, _, ct) = raw(
        &f,
        "GET",
        &format!("/telemetry/exports/{}?download=true", op.id),
        None,
    )
    .await;
    assert_eq!(ct, "application/json");
    // The metric-name filter (vop-qual's host resource record).
    let op = run_op(
        &f,
        "POST",
        "/telemetry/export",
        json!({"dataset": "metrics", "format": "jsonl", "metrics": ["host.cpu.util"]}),
    )
    .await;
    assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
    let (_, v) = call(&f, "GET", &format!("/telemetry/exports/{}", op.id), None).await;
    assert_eq!(v["rows"], 3, "{v}");
    // More names than one export selects: refused synchronously, no
    // operation is started.
    let ops_before = ctx.ops.list(1000).expect("ops").len();
    let names: Vec<String> = (0..=vop_telemetry::export::MAX_EXPORT_NAMES)
        .map(|i| format!("host.m{i}"))
        .collect();
    let (st, v) = call(
        &f,
        "POST",
        "/telemetry/export",
        Some(json!({"dataset": "metrics", "format": "jsonl", "metrics": names})),
    )
    .await;
    assert_eq!(st, 400, "{v}");
    assert!(v.to_string().contains("at most 64 metric names"), "{v}");
    assert_eq!(ctx.ops.list(1000).expect("ops").len(), ops_before);
    // Unsupported datasets and unknown jobs.
    let (st, v) = call(
        &f,
        "POST",
        "/telemetry/export",
        Some(json!({"dataset": "audit", "format": "csv"})),
    )
    .await;
    assert_eq!(st, 501, "{v}");
    let (st, _) = call(
        &f,
        "GET",
        &format!("/telemetry/exports/{}", uuid::Uuid::nil()),
        None,
    )
    .await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn update_check_reports_items_versions_and_advisories() {
    let f = fx();
    let ctx = &f.app.ctx;
    let op = run_op(&f, "POST", "/updates/check", json!({})).await;
    assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
    let (st, v) = call(&f, "GET", "/updates", None).await;
    assert_eq!(st, 200);
    assert_eq!(v["items"][0]["id"], "ubuntu:openssl");
    let (st, v) = call(&f, "GET", "/versions", None).await;
    assert_eq!(st, 200, "{v}");
    assert!(v.to_string().contains("26.7.2"));
    let (st, v) = call(&f, "GET", "/advisories", None).await;
    assert_eq!(st, 200, "{v}");
    let sched = ctx.areas.maintenance.schedule(ctx);
    assert!(!sched.is_due(ctx.clock.now()));
}

#[tokio::test]
async fn failed_ca_install_puts_the_previous_secrets_back() {
    let f = fx();
    let ctx = &f.app.ctx;
    applied_revision(&f);
    f.backend
        .put_secret("pppoe", "from-the-backup")
        .expect("secret");
    let op = run_op(
        &f,
        "POST",
        "/backups",
        json!({"passphrase": "correct horse battery"}),
    )
    .await;
    assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
    let id = newest_backup(&f).await["id"]
        .as_str()
        .expect("id")
        .to_owned();
    // Later: another secret value and another CA; installing fails.
    f.backend
        .put_secret("pppoe", "current-value")
        .expect("secret");
    {
        let mut s = f.backend.script.lock();
        s.ca = Some(vopnsensed::areas::maintenance::backend::InspectionCa {
            cert_pem: ca_pem(b"inspection CA two"),
            key_pem: None,
        });
        s.install_ca_error = Some("CA store read-only".into());
    }
    let restore = format!("/backups/{id}/restore");
    let (st, v) = call(
        &f,
        "POST",
        &restore,
        Some(json!({"confirmation": "RESTORE AND CHANGE CA IDENTITY", "passphrase": "correct horse battery"})),
    )
    .await;
    assert_eq!(st, 428, "{v}");
    let approval = ctx
        .approvals
        .pending()
        .into_iter()
        .find(|a| a.summary.contains(&id))
        .expect("approval");
    f.app.clock.advance_ms(2_000);
    let drafts_before = revisions(&f);
    let (st, v) = call(
        &f,
        "POST",
        &format!("/approvals/{}/approve", approval.id),
        Some(json!({"confirmation": "APPROVE"})),
    )
    .await;
    assert_eq!(st, 200, "{v}");
    let op = wait_op(ctx, op_id(&v)).await;
    assert_eq!(
        op.state,
        OperationState::RolledBack,
        "{:?} {:?}",
        op.message,
        op.rollback
    );
    assert!(
        op.message
            .unwrap_or_default()
            .contains("CA store read-only")
    );
    // The secret imported before the CA step is back to its current value,
    // and the draft created from the backup is discarded.
    assert_eq!(
        f.backend.secret("pppoe").as_deref(),
        Some(b"current-value".as_slice())
    );
    assert!(f.backend.script.lock().installed_cas.is_empty());
    let list = ctx.config_txn.revisions().expect("revisions").revisions;
    assert_eq!(list.len(), drafts_before + 1);
    let discarded = list
        .iter()
        .filter(|r| r.status == vop_contracts::api::RevisionStatus::Discarded)
        .count();
    assert_eq!(discarded, 1, "{list:?}");
}

#[tokio::test]
async fn unsupported_ca_restore_is_refused_before_any_approval() {
    let f = fx();
    let ctx = &f.app.ctx;
    let op = run_op(
        &f,
        "POST",
        "/backups",
        json!({"passphrase": "correct horse battery"}),
    )
    .await;
    assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
    let b = newest_backup(&f).await;
    let id = b["id"].as_str().expect("id").to_owned();
    // Taken with the active CA: same identity, key included.
    let fp = b["ca_fingerprint"]
        .as_str()
        .expect("fingerprint")
        .to_owned();
    assert_eq!(fp.len(), 64, "{b}");
    assert_eq!(b["includes_ca_key"], true, "{b}");
    assert_eq!(b["ca_change"], false, "{b}");
    assert!(b["ca_restore_blocked"].is_null(), "{b}");
    {
        let mut s = f.backend.script.lock();
        s.ca = Some(vopnsensed::areas::maintenance::backend::InspectionCa {
            cert_pem: ca_pem(b"inspection CA two"),
            key_pem: None,
        });
    }
    // The active CA changed: the backup now restores another CA identity,
    // which this installation supports.
    let b = newest_backup(&f).await;
    assert_eq!(b["ca_change"], true, "{b}");
    assert!(b["ca_restore_blocked"].is_null(), "{b}");
    f.backend.script.lock().ca_install_unsupported = true;
    // Unsupported: the list says why "Restore with its CA" is refused.
    let b = newest_backup(&f).await;
    assert_eq!(b["ca_fingerprint"], fp.as_str());
    assert_eq!(b["ca_change"], true, "{b}");
    assert!(
        b["ca_restore_blocked"]
            .as_str()
            .is_some_and(|r| r.contains("not supported")),
        "{b}"
    );
    let (st, v) = call(
        &f,
        "POST",
        &format!("/backups/{id}/restore"),
        Some(json!({"confirmation": "RESTORE AND CHANGE CA IDENTITY", "passphrase": "correct horse battery"})),
    )
    .await;
    assert_eq!(st, 409, "{v}");
    assert!(
        v["message"]
            .as_str()
            .expect("message")
            .contains("keep_ca=true"),
        "{v}"
    );
    assert!(ctx.approvals.pending().is_empty());
    // Keeping the active CA restores the rest with the plain confirmation.
    f.app.clock.advance_ms(2_000);
    let op = run_op(
        &f,
        "POST",
        &format!("/backups/{id}/restore?keep_ca=true"),
        json!({"confirmation": "RESTORE", "passphrase": "correct horse battery"}),
    )
    .await;
    assert_eq!(
        op.state,
        OperationState::Succeeded,
        "{:?} {:?}",
        op.message,
        op.steps
    );
    assert!(f.backend.script.lock().installed_cas.is_empty());
}

#[tokio::test]
async fn backup_files_download_through_the_api() {
    let f = fx();
    let op = run_op(&f, "POST", "/backups", json!({})).await;
    assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
    let b = newest_backup(&f).await;
    let id = b["id"].as_str().expect("id");
    let (st, bytes, ct) = raw(&f, "GET", &format!("/backups/{id}/download"), None).await;
    assert_eq!(st, 200);
    assert_eq!(ct, "application/octet-stream");
    assert_eq!(
        bytes,
        std::fs::read(b["path"].as_str().expect("path")).expect("read")
    );
    for bad in ["vopnsense-backup-nonsense", "..%2Fx"] {
        let (st, _, _) = raw(&f, "GET", &format!("/backups/{bad}/download"), None).await;
        assert_eq!(st, 404, "{bad}");
    }
    // A listed name whose file is gone.
    std::fs::remove_file(b["path"].as_str().expect("path")).expect("rm");
    let (st, _, _) = raw(&f, "GET", &format!("/backups/{id}/download"), None).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn job_results_survive_a_restart_and_pruned_bundles_are_gone() {
    let f = fx();
    let ctx = &f.app.ctx;
    let mut ids = Vec::new();
    for _ in 0..6 {
        let op = run_op(&f, "POST", "/diagnostics", json!({})).await;
        assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
        ids.push(op.id);
    }
    // The oldest bundle was pruned: its job is forgotten and it is gone.
    assert!(
        !ctx.areas
            .maintenance
            .jobs()
            .diagnostics
            .contains_key(&ids[0])
    );
    let (st, _) = call(
        &f,
        "GET",
        &format!("/diagnostics/{}/download", ids[0]),
        None,
    )
    .await;
    assert_eq!(st, 404);
    let op = run_op(
        &f,
        "POST",
        "/telemetry/export",
        json!({"dataset": "metrics", "format": "csv"}),
    )
    .await;
    assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
    // A controller restart forgets the in-memory jobs.
    {
        let mut j = ctx.areas.maintenance.jobs();
        j.diagnostics.clear();
        j.exports.clear();
    }
    let last = ids[ids.len() - 1];
    let (st, v) = call(&f, "GET", &format!("/diagnostics/{last}"), None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["known_secret_scan"], "complete");
    let (st, bytes, _) = raw(&f, "GET", &format!("/diagnostics/{last}/download"), None).await;
    assert_eq!(st, 200);
    assert_eq!(bytes.len() as u64, v["size"].as_u64().expect("size"));
    let (st, v) = call(&f, "GET", &format!("/telemetry/exports/{}", op.id), None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(v["ready"], true);
    assert!(v["rows"].is_null());
    let (st, bytes, ct) = raw(
        &f,
        "GET",
        &format!("/telemetry/exports/{}?download=true", op.id),
        None,
    )
    .await;
    assert_eq!(st, 200);
    assert_eq!(ct, "text/csv");
    assert!(!bytes.is_empty());
    // A removed export file is not found.
    let dir = vopnsensed::areas::maintenance::exports_dir(ctx);
    std::fs::remove_file(dir.join(format!("{}-metrics.csv", op.id))).expect("rm");
    let (st, _) = call(&f, "GET", &format!("/telemetry/exports/{}", op.id), None).await;
    assert_eq!(st, 404);
    // Another operation is not an export.
    let (st, _) = call(&f, "GET", &format!("/telemetry/exports/{last}"), None).await;
    assert_eq!(st, 404);
}
