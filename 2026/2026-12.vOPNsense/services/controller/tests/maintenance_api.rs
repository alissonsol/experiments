//! Requirements: DAT-004, CERT-005, CFG-002, LOG-001, LOG-002, LOG-003, UPD-001, UPD-002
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
    f.app.ctx.config_txn.revisions().expect("revisions").revisions.len()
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
    f.backend.put_secret("pppoe", "original-pppoe-secret").expect("secret");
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
        (json!({"confirmation": "RESTORE", "passphrase": "wrong passphrase!"}), 422),
        (json!({"confirmation": "nope", "passphrase": "correct horse battery"}), 422),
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
    assert_eq!(op.state, OperationState::Succeeded, "{:?} {:?}", op.message, op.steps);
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
    assert_eq!(reasons, vec!["pre-update", "manual"]);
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
    assert_eq!(op.state, OperationState::Succeeded, "{:?} {:?}", op.message, op.steps);
    let installed = f.backend.script.lock().installed_cas.clone();
    assert_eq!(installed.len(), 1);
    assert_eq!(installed[0], ca_pem(b"inspection CA one"));
}

#[tokio::test]
async fn restore_of_an_unprotected_backup_keeps_secrets() {
    let f = fx();
    f.backend.put_secret("pppoe", "kept-secret").expect("secret");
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
    assert_eq!(f.backend.secret("pppoe").as_deref(), Some(b"kept-secret".as_slice()));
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
    let (st, _) = call(&f, "GET", &format!("/diagnostics/{}", uuid::Uuid::nil()), None).await;
    assert_eq!(st, 404);
}

#[tokio::test]
async fn clean_diagnostics_bundle_is_downloadable() {
    let f = fx();
    f.backend.put_secret("pppoe", "Pl4nted-S3cret-Value").expect("secret");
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
        .map(|i| zip.by_index(i).expect("entry").name().expect("name").to_string())
        .collect();
    assert!(names.iter().any(|n| n == "logs/operations.json"), "{names:?}");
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
    let (st, bytes, ct) = raw(&f, "GET", &format!("/telemetry/exports/{id}?download=true"), None).await;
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
    let (_, _, ct) = raw(&f, "GET", &format!("/telemetry/exports/{}?download=true", op.id), None).await;
    assert_eq!(ct, "application/json");
    // Unsupported datasets and unknown jobs.
    let (st, v) = call(
        &f,
        "POST",
        "/telemetry/export",
        Some(json!({"dataset": "audit", "format": "csv"})),
    )
    .await;
    assert_eq!(st, 501, "{v}");
    let (st, _) = call(&f, "GET", &format!("/telemetry/exports/{}", uuid::Uuid::nil()), None).await;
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
