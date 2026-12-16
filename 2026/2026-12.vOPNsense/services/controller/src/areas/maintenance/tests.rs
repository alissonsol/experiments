//! Requirements: UPD-001, DAT-004, LOG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42614d5f-be3f-4707-adc0-6853bb318483
//!
//! Area state: persistence, directories, injected RNG and KDF, the shared
//! telemetry store, routes and background start/stop.

use super::*;
use crate::app::{AppContext, FakeApp};
use backend::FakeBackend;

fn app() -> (tempfile::TempDir, FakeApp) {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(dir.path()).expect("fake");
    (dir, app)
}

#[tokio::test]
async fn state_persists_across_loads() {
    let (dir, app) = app();
    let ctx = &app.ctx;
    let m = &ctx.areas.maintenance;
    assert!(format!("{m:?}").contains("Maintenance"));
    assert_eq!(m.persisted(ctx), Persisted::default());
    m.with_state(ctx, |s| {
        s.data.last_success = Some(UtcTimestamp(42));
        s.data.alert_codes.push("x".into());
    });
    m.save(ctx).expect("save");
    let loaded = load_persisted(dir.path());
    assert_eq!(loaded.last_success, Some(UtcTimestamp(42)));
    // A corrupt file starts empty instead of failing.
    std::fs::write(dir.path().join(STATE_FILE), b"{not json").expect("write");
    assert_eq!(load_persisted(dir.path()), Persisted::default());
    // The schedule is due at start.
    let fresh = AppContext::fake(&dir.path().join("other")).expect("fake");
    let sched = fresh.ctx.areas.maintenance.schedule(&fresh.ctx);
    assert!(sched.is_due(fresh.ctx.clock.now()));
}

#[tokio::test]
async fn directories_follow_the_state_dir_without_runtime_root() {
    let (dir, app) = app();
    let ctx = &app.ctx;
    assert_eq!(state_dir(ctx), dir.path());
    assert_eq!(backups_dir(ctx), dir.path().join("backups"));
    assert_eq!(telemetry_dir(ctx), dir.path().join("telemetry"));
    assert_eq!(exports_dir(ctx), dir.path().join("telemetry/exports"));
    assert_eq!(diagnostics_dir(ctx), dir.path().join("diagnostics"));
    assert_eq!(restore_dir(ctx), dir.path().join("restore"));
    let probe = Arc::new(vop_storage::fsprobe::FakeFsProbe::ext4(
        dir.path(),
        u64::MAX / 4,
    ));
    let policy = vop_storage::runtime_root::RootPolicy::new(None, None, 0);
    let root = vop_storage::runtime_root::RuntimeRoot::initialize_new_with(
        dir.path().join("root"),
        probe,
        policy,
    )
    .expect("root");
    ctx.set_runtime_root(root.clone());
    assert_eq!(backups_dir(ctx), root.dir(Subdir::Backups));
    assert_eq!(exports_dir(ctx), root.dir(Subdir::TelemetryExports));
}

#[tokio::test]
async fn rng_kdf_backend_and_telemetry_store() {
    let (_dir, app) = app();
    let ctx = &app.ctx;
    let m = &ctx.areas.maintenance;
    m.set_rng_seed(9);
    let a = m.with_rng(vop_maintenance::updates::schedule::jittered_interval_ms);
    m.set_rng_seed(9);
    let b = m.with_rng(vop_maintenance::updates::schedule::jittered_interval_ms);
    assert_eq!(a, b);
    assert_eq!(m.kdf_params(), KdfParams::default());
    let fast = KdfParams {
        m_cost_kib: KdfParams::MIN_PROTECT_M_COST_KIB,
        t_cost: KdfParams::MIN_PROTECT_T_COST,
        p_cost: 1,
    };
    m.set_kdf_params(fast);
    assert_eq!(m.kdf_params(), fast);
    assert!(format!("{:?}", m.backend()).contains("Unavailable"));
    m.set_backend(Arc::new(FakeBackend::new()));
    assert!(format!("{:?}", m.backend()).contains("FakeBackend"));
    let s1 = m.telemetry_store(ctx).expect("store");
    let s2 = m.telemetry_store(ctx).expect("store");
    assert!(Arc::ptr_eq(&s1, &s2));
    assert!(m.jobs().exports.is_empty());
}

#[tokio::test]
async fn start_runs_the_startup_check_and_stops_on_shutdown() {
    let (dir, app) = app();
    let ctx = app.ctx.clone();
    let b = FakeBackend::healthy(dir.path());
    ctx.areas.maintenance.set_backend(b.clone());
    ctx.areas.maintenance.set_rng_seed(1);
    start(ctx.clone()).await;
    // A second start is a no-op.
    start(ctx.clone()).await;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while ctx.areas.maintenance.persisted(&ctx).report.is_none() {
        assert!(
            std::time::Instant::now() < deadline,
            "startup check did not run"
        );
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let sched = ctx.areas.maintenance.schedule(&ctx);
    assert!(!sched.is_due(ctx.clock.now()));
    assert!(
        ctx.state
            .capability(vop_domain::capability::CapabilityId::Updates)
            .is_some()
    );
    assert!(dir.path().join(STATE_FILE).exists());
    ctx.shutdown.cancel();
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
}

#[tokio::test]
async fn install_backend_selects_the_production_backend_without_background_work() {
    let (_dir, app) = app();
    let ctx = app.ctx.clone();
    install_backend(&ctx);
    assert!(format!("{:?}", ctx.areas.maintenance.backend()).contains("SystemBackend"));
    assert!(
        ctx.state
            .capability(vop_domain::capability::CapabilityId::Updates)
            .is_some()
    );
    // A set backend is kept.
    let (_dir2, app2) = self::app();
    app2.ctx
        .areas
        .maintenance
        .set_backend(Arc::new(FakeBackend::new()));
    install_backend(&app2.ctx);
    assert!(format!("{:?}", app2.ctx.areas.maintenance.backend()).contains("FakeBackend"));
}

#[tokio::test]
async fn start_after_shutdown_spawns_nothing() {
    let (_dir, app) = app();
    let ctx = app.ctx.clone();
    let b = Arc::new(FakeBackend::new());
    ctx.areas.maintenance.set_backend(b.clone());
    ctx.shutdown.cancel();
    start(ctx.clone()).await;
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    // No check ran: neither apt nor anything else was called.
    assert!(b.runner.calls().is_empty());
    assert!(ctx.areas.maintenance.persisted(&ctx).report.is_none());
}

#[test]
fn step_helpers() {
    let e = step_err("boom");
    assert_eq!(e.0, "boom");
    let s = fn_step("x", |_| async { Ok(()) });
    let _ = s;
    let f = step_fn(|_| async { Ok(()) });
    let _ = f;
}

#[tokio::test]
async fn unavailable_backend_answers_without_side_effects() {
    let (_dir, app) = app();
    let ctx = &app.ctx;
    let b = UnavailableBackend;
    assert!(
        b.runner()
            .run(&vop_maintenance::sys::CommandSpec::new(
                "true",
                &[],
                std::time::Duration::from_secs(1)
            ))
            .await
            .is_err()
    );
    assert!(b.ubuntu_release().is_err());
    assert!(b.qualification(ctx).0.is_empty());
    assert!(b.firmware_status(ctx).await.is_err());
    assert!(b.firmware_update(ctx, None).await.is_err());
    assert!(b.install_guest_bundle(ctx).await.is_err());
    assert!(b.guest_versions(ctx).await.is_err());
    assert!(b.components(ctx).await.is_empty());
    assert!(b.advisories(ctx, &[]).await.is_empty());
    assert_eq!(b.guest_config_xml(ctx).await, Ok(None));
    assert!(b.snapshot_target(ctx).is_none());
    assert!(b.secret_store(ctx).expect("store").is_none());
    assert!(b.secret_store_file(ctx).is_none());
    assert!(!b.ca_install_supported());
    assert!(b.import_secrets(ctx, Default::default()).is_err());
    assert!(b.inspection_ca(ctx).expect("ca").is_none());
    assert!(b.install_ca(ctx, b"c", b"k").is_err());
    assert!(b.diagnostic_logs(ctx).await.is_empty());
    assert!(b.console_tail(ctx).await.is_none());
    let ca = backend::InspectionCa {
        cert_pem: b"cert".to_vec(),
        key_pem: Some(vop_domain::Secret::new(b"SECRET KEY".to_vec())),
    };
    let dbg = format!("{ca:?}");
    assert!(dbg.contains("***") && !dbg.contains("SECRET"));
    let fake = FakeBackend::new();
    assert!(fake.put_secret("x", "y").is_err());
    assert!(fake.secret("x").is_none());
}

#[tokio::test]
async fn diagnostics_without_a_backend_still_build_a_bundle() {
    let (_dir, app) = app();
    let ctx = &app.ctx;
    let req = vop_contracts::api::DiagnosticsRequest {
        console_tail: true,
        privileged_journal: true,
        config: true,
        events_since: None,
        note: None,
    };
    let src = diagnostics::gather(ctx, &req).await;
    assert!(src.config_toml.is_none());
    let journal = src.privileged_journal.clone().unwrap_or_default();
    assert!(!journal.is_empty());
    let job = diagnostics::run(ctx, &req, OperationId::new())
        .await
        .expect("bundle");
    assert!(job.path.is_file());
    assert!(diagnostics::known_secrets(ctx).expect("known").is_empty());
}

#[tokio::test]
async fn telemetry_policy_and_failed_export() {
    let (dir, app) = app();
    let ctx = &app.ctx;
    let p = telemetry::policy(ctx);
    assert_eq!(p, telemetry::policy(ctx));
    // The exports directory cannot be created: the job fails.
    std::fs::create_dir_all(dir.path().join("telemetry")).expect("dir");
    std::fs::write(exports_dir(ctx), b"file").expect("block");
    let req = vop_contracts::api::TelemetryExportRequest {
        dataset: vop_contracts::api::ExportDataset::Metrics,
        format: vop_contracts::api::ExportFormat::Csv,
        from: None,
        to: None,
        metrics: None,
    };
    let err = telemetry::run_export(ctx, &req, OperationId::new())
        .await
        .expect_err("blocked");
    assert!(!err.0.is_empty());
}
