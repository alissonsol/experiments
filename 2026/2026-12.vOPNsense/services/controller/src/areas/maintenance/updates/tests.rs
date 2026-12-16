//! Requirements: UPD-001, UPD-002, UPD-003, UPD-004, PRE-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d05b16-a9f7-43a9-b1f3-b98f6e33a18e
//!
//! Discovery schedule (deterministic with an injected RNG and the manual
//! clock), source failures, advisory alarms and badge, and the apply flow:
//! refusals, Ubuntu packages, guest firmware with snapshot commit and
//! rollback, guest bundle and release.

use super::*;
use crate::app::{AppContext, FakeApp};
use crate::areas::maintenance::backend::{ComponentVersions, FakeBackend};
use crate::areas::maintenance::testing::{
    APT_LIST, APT_LIST_EMPTY, APT_SIM, firmware, record, wait_op,
};
use crate::auth::ConnInfo;
use axum::body::Body;
use http_body_util::BodyExt;
use rand::SeedableRng;
use rand::rngs::StdRng;
use serde_json::{Value, json};
use tower::ServiceExt;
use vop_contracts::api::UpdateItem;
use vop_domain::operation::OperationState;
use vop_domain::versions::{
    Advisory, AdvisorySeverity, AdvisorySource, Applicability, CheckStatus, QualificationRecord,
    QualificationStatus, RemediationStatus,
};
use vop_maintenance::updates::DISRUPTIVE_CONFIRMATION;
use vop_maintenance::updates::schedule::{CheckReason, jittered_interval_ms};

const HOUR: i64 = 3_600_000;

struct Fx {
    dir: tempfile::TempDir,
    app: FakeApp,
    backend: Arc<FakeBackend>,
}

fn fx() -> Fx {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(dir.path()).expect("fake");
    fx_with(dir, app)
}

fn fx_with(dir: tempfile::TempDir, app: FakeApp) -> Fx {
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
    Fx { dir, app, backend }
}

async fn call(f: &Fx, method: &str, path: &str, body: Option<Value>) -> (u16, Value) {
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
    let resp = crate::api::router(f.app.ctx.clone())
        .oneshot(req)
        .await
        .expect("infallible");
    let status = resp.status().as_u16();
    let bytes = resp.into_body().collect().await.expect("body").to_bytes();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

fn op_id(v: &Value) -> OperationId {
    let s = v["operation_id"].as_str().expect("operation id");
    OperationId::from_uuid(uuid::Uuid::parse_str(s).expect("uuid"))
}

fn advisory(id: &str, severity: AdvisorySeverity, now: UtcTimestamp) -> Advisory {
    Advisory {
        id: id.to_owned(),
        source: AdvisorySource::Vuxml,
        component: "guest:squid".to_owned(),
        severity,
        cvss: Some(9.8),
        applicable: Applicability::Applicable,
        affected_versions: "< 7.2".to_owned(),
        remediation: RemediationStatus::Unresolved,
        assessed_at: Some(now),
    }
}

#[tokio::test]
async fn schedule_is_deterministic_with_injected_rng_and_clock() {
    let mut next = Vec::new();
    for _ in 0..2 {
        let f = fx();
        let ctx = &f.app.ctx;
        f.app.clock.set(UtcTimestamp(1_800_000_000_000));
        ctx.areas.maintenance.set_rng_seed(7);
        let now = ctx.clock.now();
        let s = run_check(ctx).await;
        assert!(s.failed.is_empty(), "{s:?}");
        let sched = ctx.areas.maintenance.schedule(ctx);
        let expected = jittered_interval_ms(&mut StdRng::seed_from_u64(7));
        assert_eq!(sched.next_due, UtcTimestamp(now.as_millis() + expected));
        assert!((23 * HOUR..=24 * HOUR).contains(&expected));
        assert_eq!(sched.reason, CheckReason::Periodic);
        assert_eq!(sched.last_success, Some(now));
        assert_eq!(ctx.areas.maintenance.persisted(ctx).last_success, Some(now));
        next.push(sched.next_due);
    }
    assert_eq!(next[0], next[1]);
}

#[tokio::test]
async fn failed_check_retries_in_about_an_hour() {
    let mut next = Vec::new();
    for _ in 0..2 {
        let dir = tempfile::tempdir().expect("tmp");
        let app = AppContext::fake(dir.path()).expect("fake");
        let ctx = &app.ctx;
        app.clock.set(UtcTimestamp(1_800_000_000_000));
        ctx.areas.maintenance.set_rng_seed(3);
        let now = ctx.clock.now();
        let s = run_check(ctx).await;
        assert!(s.succeeded.is_empty());
        assert!(!s.failed.is_empty());
        let sched = ctx.areas.maintenance.schedule(ctx);
        let delay = sched.next_due.as_millis() - now.as_millis();
        assert!((55 * 60_000..=65 * 60_000).contains(&delay), "{delay}");
        assert_eq!(sched.reason, CheckReason::Retry);
        assert_eq!(sched.consecutive_failures, 1);
        let cap = ctx.state.capability(CapabilityId::Updates).expect("cap");
        assert_eq!(cap.status, CapStatus::Degraded);
        next.push(sched.next_due);
    }
    assert_eq!(next[0], next[1]);
}

#[tokio::test]
async fn check_records_report_inventory_and_database() {
    let f = fx();
    let ctx = &f.app.ctx;
    let s = run_check(ctx).await;
    assert!(s.failed.is_empty(), "{s:?}");
    let data = ctx.areas.maintenance.persisted(ctx);
    let report = data.report.expect("report");
    assert_eq!(report.checked_at, Some(ctx.clock.now()));
    let ids: Vec<&str> = report.items.iter().map(|i| i.id.as_str()).collect();
    assert_eq!(ids, vec!["ubuntu:openssl"]);
    let comps: Vec<&str> = data
        .inventory
        .iter()
        .map(|e| e.component.as_str())
        .collect();
    for c in ["guest_bundle", "opnsense", "ubuntu:openssl", "vopnsense"] {
        assert!(comps.contains(&c), "{comps:?}");
    }
    let opn = data
        .inventory
        .iter()
        .find(|e| e.component == "opnsense")
        .expect("opn");
    assert_eq!(opn.installed.as_deref(), Some("26.7.2"));
    assert!(opn.qualified);
    assert_eq!(data.evidence.len(), 7);
    let rows: i64 = ctx
        .db
        .with(|d| {
            d.conn()
                .query_row("SELECT count(*) FROM version_inventory", [], |r| r.get(0))
        })
        .expect("count");
    assert_eq!(rows as usize, data.inventory.len());
    let cap = ctx.state.capability(CapabilityId::Updates).expect("cap");
    assert_eq!(cap.status, CapStatus::Verified);
    assert_eq!(kind_names(UpdateKind::UbuntuPackage).0, "ubuntu");
    assert_eq!(kind_names(UpdateKind::OpnsenseMajorUpgrade).0, "opnsense");
    assert_eq!(kind_names(UpdateKind::IdsRules).1, "ids:rules");
    assert_eq!(kind_names(UpdateKind::AvSignatures).1, "av:signatures");
    assert_eq!(
        kind_names(UpdateKind::VopnsenseRelease).1,
        "vopnsense:release"
    );
}

#[tokio::test]
async fn failed_sources_keep_previous_versions_as_check_failed() {
    let f = fx();
    let ctx = &f.app.ctx;
    run_check(ctx).await;
    {
        let mut s = f.backend.script.lock();
        s.firmware.clear();
        s.firmware.push_back(Err("guest API down".into()));
        s.components = vec![ComponentReport {
            kind: UpdateKind::IdsRules,
            result: Err("rules unknown".into()),
        }];
        s.advisories[0].outcome = Err("pkg audit failed".into());
    }
    let s = run_check(ctx).await;
    assert!(
        s.failed.iter().any(|e| e.contains("guest API down")),
        "{s:?}"
    );
    assert!(s.failed.iter().any(|e| e.contains("pkg audit failed")));
    let data = ctx.areas.maintenance.persisted(ctx);
    let opn = data
        .inventory
        .iter()
        .find(|e| e.component == "opnsense")
        .expect("opn");
    assert_eq!(opn.installed.as_deref(), Some("26.7.2"));
    assert!(matches!(
        &opn.status,
        CheckStatus::CheckFailed {
            last_success: Some(_),
            ..
        }
    ));
    assert!(
        data.inventory
            .iter()
            .any(|e| e.component == "ids-rules"
                && matches!(e.status, CheckStatus::CheckFailed { .. }))
    );
    let cap = ctx.state.capability(CapabilityId::Updates).expect("cap");
    assert_eq!(cap.status, CapStatus::Degraded);
    assert!(cap.detail.contains("guest API down"));
}

#[tokio::test]
async fn critical_advisory_raises_alarm_and_caps_the_badge() {
    let f = fx();
    let ctx = &f.app.ctx;
    let now = ctx.clock.now();
    run_check(ctx).await;
    let badge = super::super::versions::report(ctx)
        .qualification
        .expect("badge");
    assert_eq!(badge.status, QualificationStatus::Qualified);
    f.backend.script.lock().advisories[0].outcome = Ok(vec![
        advisory("VUX-1", AdvisorySeverity::Critical, now),
        advisory("VUX-2", AdvisorySeverity::Low, now),
    ]);
    f.backend.queue_apt(APT_LIST, APT_SIM);
    run_check(ctx).await;
    let code = format!("{ADVISORY_ALARM_PREFIX}VUX-1");
    assert!(
        ctx.state
            .alarms()
            .iter()
            .any(|a| a.code == code && a.is_active())
    );
    let badge = super::super::versions::report(ctx)
        .qualification
        .expect("badge");
    assert_eq!(badge.status, QualificationStatus::FunctionallyVerified);
    let (_, gate) = super::super::versions::gate(ctx, now);
    assert!(!gate.passes());
    // Resolved: the alarm clears and the badge returns.
    f.backend.script.lock().advisories[0].outcome = Ok(Vec::new());
    f.backend.queue_apt(APT_LIST, APT_SIM);
    run_check(ctx).await;
    assert!(
        !ctx.state
            .alarms()
            .iter()
            .any(|a| a.code == code && a.is_active())
    );
    let badge = super::super::versions::report(ctx)
        .qualification
        .expect("badge");
    assert_eq!(badge.status, QualificationStatus::Qualified);
    let (st, v) = call(&f, "GET", "/advisories", None).await;
    assert_eq!(st, 200);
    assert!(v["fetched_at"].is_number());
    let (st, v) = call(&f, "GET", "/versions", None).await;
    assert_eq!(st, 200);
    assert_eq!(v["qualification"]["status"], "qualified");
}

#[tokio::test]
async fn check_endpoint_runs_an_operation() {
    let f = fx();
    let ctx = &f.app.ctx;
    let (st, v) = call(&f, "GET", "/updates", None).await;
    assert_eq!(st, 200);
    assert!(v["checked_at"].is_null());
    let (st, v) = call(&f, "POST", "/updates/check", Some(json!({}))).await;
    assert_eq!(st, 202);
    let op = wait_op(ctx, op_id(&v)).await;
    assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
    let (_, v) = call(&f, "GET", "/updates", None).await;
    assert_eq!(v["items"][0]["id"], "ubuntu:openssl");
    // Without any source the check operation fails with the reasons.
    let dir = tempfile::tempdir().expect("tmp");
    let bare = AppContext::fake(dir.path()).expect("fake");
    let id = submit_check(&bare.ctx, None, Origin::System).expect("submit");
    let op = wait_op(&bare.ctx, id).await;
    assert_eq!(op.state, OperationState::Failed);
    assert!(op.message.unwrap_or_default().contains("no update source"));
}

#[tokio::test]
async fn apply_refusals_keep_the_current_combination() {
    let f = fx();
    let ctx = &f.app.ctx;
    let (st, v) = call(
        &f,
        "POST",
        "/updates/apply",
        Some(json!({"items": ["ubuntu:openssl"]})),
    )
    .await;
    assert_eq!(st, 409, "{v}");
    {
        let mut s = f.backend.script.lock();
        s.firmware.clear();
        s.firmware.push_back(Ok(firmware("26.7.2", Some("26.7.3"))));
    }
    run_check(ctx).await;
    let data = ctx.areas.maintenance.persisted(ctx);
    let item = data
        .report
        .as_ref()
        .and_then(|r| r.items.iter().find(|i| i.id == "opnsense:firmware"))
        .expect("firmware item");
    assert_eq!(item.entry.compatible, Some(false));
    let (st, v) = call(
        &f,
        "POST",
        "/updates/apply",
        Some(json!({"items": ["opnsense:firmware"], "confirmation": DISRUPTIVE_CONFIRMATION})),
    )
    .await;
    assert_eq!(st, 409, "{v}");
    assert_eq!(v["code"], "conflict");
    assert!(
        v["message"]
            .as_str()
            .unwrap_or_default()
            .contains("current combination is kept")
    );
    assert!(f.backend.script.lock().firmware_calls.is_empty());
    assert!(f.app.privileged.requests().is_empty());
    let after = ctx.areas.maintenance.persisted(ctx);
    let opn = after
        .inventory
        .iter()
        .find(|e| e.component == "opnsense")
        .expect("opn");
    assert_eq!(opn.installed.as_deref(), Some("26.7.2"));
    for (body, path) in [
        (json!({"items": []}), "items"),
        (json!({"items": ["ubuntu:nothere"]}), "items"),
    ] {
        let (st, v) = call(&f, "POST", "/updates/apply", Some(body)).await;
        assert_eq!(st, 422, "{v}");
        assert_eq!(v["issues"][0]["path"], path);
    }
    // A compatible disruptive item without the typed confirmation.
    f.backend
        .script
        .lock()
        .matrix
        .push(record("26.7.3", QualificationStatus::Qualified));
    f.backend.queue_apt(APT_LIST, APT_SIM);
    run_check(ctx).await;
    let (st, v) = call(
        &f,
        "POST",
        "/updates/apply",
        Some(json!({"items": ["opnsense:firmware"]})),
    )
    .await;
    assert_eq!(st, 422, "{v}");
    assert_eq!(v["issues"][0]["path"], "confirmation");
    let automatic = format!(
        "{:?}",
        apply_error(&ApplyError::Automatic("ids:rules".into()))
    );
    assert!(automatic.contains("items"), "{automatic}");
    // A plan whose item disappeared is refused by the re-check.
    let plan = validate_apply(
        &ApplyUpdates {
            items: vec!["ubuntu:openssl".into()],
            confirmation: None,
        },
        &after.report.clone().map(|r| r.items).unwrap_or_default(),
        &after.offer,
    )
    .expect("plan");
    ctx.areas.maintenance.with_state(ctx, |s| {
        if let Some(r) = s.data.report.as_mut() {
            r.items.clear();
        }
    });
    assert!(recheck_compatibility(ctx, &plan).is_err());
}

#[tokio::test]
async fn ubuntu_packages_are_applied_and_verified() {
    let f = fx();
    let ctx = &f.app.ctx;
    run_check(ctx).await;
    let sim = apt_simulate_command(false).argv();
    let list = apt_list_command().argv();
    let r = &f.backend.runner;
    r.answer(&sim.iter().map(String::as_str).collect::<Vec<_>>(), APT_SIM);
    r.answer(
        &list.iter().map(String::as_str).collect::<Vec<_>>(),
        APT_LIST_EMPTY,
    );
    let (st, v) = call(
        &f,
        "POST",
        "/updates/apply",
        Some(json!({"items": ["ubuntu:openssl"]})),
    )
    .await;
    assert_eq!(st, 202, "{v}");
    let op = wait_op(ctx, op_id(&v)).await;
    assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
    let names: Vec<&str> = f
        .app
        .privileged
        .requests()
        .iter()
        .map(|q| q.op.name())
        .collect::<Vec<_>>()
        .into_iter()
        .collect();
    assert_eq!(names, vec!["apt_upgrade"]);
    // A recheck is requested once the apply finished.
    assert!(ctx.areas.maintenance.schedule(ctx).is_due(ctx.clock.now()));
    // Not applied: the package is still listed at its old version.
    f.backend.queue_apt(APT_LIST, APT_SIM);
    run_check(ctx).await;
    r.answer(&sim.iter().map(String::as_str).collect::<Vec<_>>(), APT_SIM);
    r.answer(
        &list.iter().map(String::as_str).collect::<Vec<_>>(),
        APT_LIST,
    );
    let (_, v) = call(
        &f,
        "POST",
        "/updates/apply",
        Some(json!({"items": ["ubuntu:openssl"]})),
    )
    .await;
    let op = wait_op(ctx, op_id(&v)).await;
    assert_eq!(op.state, OperationState::RolledBack);
    assert!(
        op.message
            .unwrap_or_default()
            .contains("packages not applied: openssl")
    );
    // The release guard refuses a simulation from another release.
    f.backend.queue_apt(APT_LIST, APT_SIM);
    run_check(ctx).await;
    let foreign = APT_SIM.replace(
        "Ubuntu:26.04/resolute-security",
        "Ubuntu:26.10/stonking-security",
    );
    r.answer(
        &sim.iter().map(String::as_str).collect::<Vec<_>>(),
        &foreign,
    );
    let (_, v) = call(
        &f,
        "POST",
        "/updates/apply",
        Some(json!({"items": ["ubuntu:openssl"]})),
    )
    .await;
    let op = wait_op(ctx, op_id(&v)).await;
    assert_eq!(op.state, OperationState::RolledBack, "{:?}", op.message);
    // A failing simulation is reported too.
    f.backend.queue_apt(APT_LIST, APT_SIM);
    run_check(ctx).await;
    r.push(
        &sim.iter().map(String::as_str).collect::<Vec<_>>(),
        Ok(vop_maintenance::sys::CommandOutput {
            status: Some(100),
            stdout: String::new(),
            stderr: "E: lock".into(),
        }),
    );
    let (_, v) = call(
        &f,
        "POST",
        "/updates/apply",
        Some(json!({"items": ["ubuntu:openssl"]})),
    )
    .await;
    let op = wait_op(ctx, op_id(&v)).await;
    assert!(
        op.message
            .unwrap_or_default()
            .contains("apt-get -s upgrade failed")
    );
}

fn snapshot_answers(f: &Fx, target: &vop_maintenance::snapshot::SnapshotTarget, commit: bool) {
    let plan = snapshot::plan_firmware_snapshot(target, f.app.ctx.clock.now()).expect("plan");
    let r = &f.backend.runner;
    let ans = |argv: Vec<String>, out: &str| {
        r.answer(&argv.iter().map(String::as_str).collect::<Vec<_>>(), out);
    };
    for st in &plan.create {
        match st {
            snapshot::Step::SaveOutput(spec, _, _) => ans(spec.argv(), "<domain/>"),
            snapshot::Step::RunWithFallback(spec, _, _) => ans(spec.argv(), ""),
            other => panic!("unexpected create step {other:?}"),
        }
    }
    let virsh = |args: &[&str]| {
        let mut v = vec![
            snapshot::VIRSH.to_owned(),
            "-c".into(),
            snapshot::LIBVIRT_URI.into(),
        ];
        v.extend(args.iter().map(|s| (*s).to_owned()));
        v
    };
    if commit {
        // Checked by the controller, then by vop-maintenance.
        ans(virsh(&["domstate", &target.domain]), "running\n");
        ans(virsh(&["domstate", &target.domain]), "running\n");
        ans(
            virsh(&[
                "blockcommit",
                &target.domain,
                &target.system_disk,
                "--active",
                "--pivot",
                "--wait",
                "--verbose",
            ]),
            "",
        );
    } else {
        // Checked by the controller, then by the stop step; the start
        // goes through the lifecycle, never `virsh start`.
        ans(virsh(&["domstate", &target.domain]), "shut off\n");
        ans(virsh(&["domstate", &target.domain]), "shut off\n");
        let saved = plan.saved_domain_xml.display().to_string();
        ans(virsh(&["define", &saved]), "");
    }
}

fn firmware_fx() -> (Fx, vop_maintenance::snapshot::SnapshotTarget) {
    firmware_setup(fx())
}

/// Like [`firmware_fx`] on an activated appliance (lifecycle fakes, managed
/// VM running, recovery up): the revert starts the VM through the
/// lifecycle.
async fn firmware_fx_activated() -> (
    Fx,
    vop_maintenance::snapshot::SnapshotTarget,
    crate::areas::lifecycle::fakes::Harness,
) {
    let dir = tempfile::tempdir().expect("tmp");
    let h = crate::areas::lifecycle::fakes::Harness::new(dir.path(), crate::app::Mode::Normal)
        .await
        .expect("harness");
    let op = h
        .activate(&dir.path().join("root"), crate::testkit::valid_config())
        .await
        .expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    let app = h.app.clone();
    let (f, target) = firmware_setup(fx_with(dir, app));
    (f, target, h)
}

fn firmware_setup(f: Fx) -> (Fx, vop_maintenance::snapshot::SnapshotTarget) {
    let target = vop_maintenance::snapshot::SnapshotTarget {
        domain: "vopnsense".into(),
        system_disk: "vda".into(),
        excluded_disks: vec!["vdb".into()],
        vm_dir: f.dir.path().join("vm"),
        guest_config_backup: f.dir.path().join("guest/config-before.xml"),
    };
    std::fs::create_dir_all(&target.vm_dir).expect("vm dir");
    {
        let mut s = f.backend.script.lock();
        s.firmware.clear();
        s.firmware.push_back(Ok(firmware("26.7.2", Some("26.7.3"))));
        s.matrix
            .push(record("26.7.3", QualificationStatus::Qualified));
        s.snapshot = Some(target.clone());
        s.config_xml = Some(b"<opnsense><system/></opnsense>".to_vec());
    }
    (f, target)
}

#[tokio::test]
async fn firmware_update_snapshots_backs_up_and_commits() {
    let (f, target) = firmware_fx();
    let ctx = &f.app.ctx;
    run_check(ctx).await;
    snapshot_answers(&f, &target, true);
    let (st, v) = call(
        &f,
        "POST",
        "/updates/apply",
        Some(json!({"items": ["opnsense:firmware"], "confirmation": DISRUPTIVE_CONFIRMATION})),
    )
    .await;
    assert_eq!(st, 202, "{v}");
    let op = wait_op(ctx, op_id(&v)).await;
    assert_eq!(
        op.state,
        OperationState::Succeeded,
        "{:?} {:?}",
        op.message,
        op.steps
    );
    assert_eq!(f.backend.script.lock().firmware_calls, vec![None]);
    assert!(target.guest_config_backup.exists());
    let backups = super::super::backups::list_backups(ctx);
    assert_eq!(backups.backups.len(), 1);
    assert_eq!(backups.backups[0].reason, "pre-update");
}

#[tokio::test]
async fn unwritable_vm_dir_fails_before_the_snapshot_with_a_remedy() {
    use std::os::unix::fs::PermissionsExt;
    let (f, target) = firmware_fx();
    let ctx = &f.app.ctx;
    run_check(ctx).await;
    snapshot_answers(&f, &target, true);
    let mode = |m| std::fs::set_permissions(&target.vm_dir, std::fs::Permissions::from_mode(m));
    mode(0o550).expect("chmod");
    if std::fs::write(target.vm_dir.join("probe"), b"").is_ok() {
        mode(0o750).expect("chmod");
        return; // running as root: the directory mode is not enforced
    }
    let (st, v) = call(
        &f,
        "POST",
        "/updates/apply",
        Some(json!({"items": ["opnsense:firmware"], "confirmation": DISRUPTIVE_CONFIRMATION})),
    )
    .await;
    assert_eq!(st, 202, "{v}");
    let op = wait_op(ctx, op_id(&v)).await;
    mode(0o750).expect("chmod");
    assert_ne!(op.state, OperationState::Succeeded);
    let m = op.message.unwrap_or_default();
    assert!(
        m.contains("cannot write")
            && m.contains("install-service.sh")
            && m.contains("nothing was changed"),
        "{m}"
    );
    assert!(
        !f.backend
            .runner
            .calls()
            .iter()
            .any(|c| c.iter().any(|a| a == "snapshot-create-as")),
        "no snapshot was attempted: {:?}",
        f.backend.runner.calls()
    );
    assert!(
        f.backend.script.lock().firmware_calls.is_empty(),
        "no update ran"
    );
}

#[tokio::test]
async fn failed_firmware_update_reverts_the_snapshot() {
    let (f, target, h) = firmware_fx_activated().await;
    let uuid = h.vm().expect("vm");
    let starts = h.app.hypervisor.domain(uuid).map_or(0, |d| d.starts);
    let ctx = &f.app.ctx;
    run_check(ctx).await;
    snapshot_answers(&f, &target, false);
    f.backend
        .script
        .lock()
        .firmware_updates
        .push_back(Err("pkg failed".into()));
    let (_, v) = call(
        &f,
        "POST",
        "/updates/apply",
        Some(json!({"items": ["opnsense:firmware"], "confirmation": DISRUPTIVE_CONFIRMATION})),
    )
    .await;
    let op = wait_op(ctx, op_id(&v)).await;
    assert_eq!(
        op.state,
        OperationState::RolledBack,
        "{:?} {:?}",
        op.message,
        op.rollback
    );
    assert!(op.message.unwrap_or_default().contains("pkg failed"));
    // The revert started the VM again through the lifecycle (adopted: it
    // runs in this fake), never with a bare `virsh start`.
    assert!(
        !f.backend
            .runner
            .calls()
            .iter()
            .any(|c| c.get(3).is_some_and(|a| a == "start")),
        "{:?}",
        f.backend.runner.calls()
    );
    assert!(h.vm_running());
    assert_eq!(
        h.app.hypervisor.domain(uuid).map_or(0, |d| d.starts),
        starts
    );
    // Without a snapshot target the firmware plan cannot start.
    f.backend.script.lock().snapshot = None;
    f.app.clock.advance_ms(2_000);
    f.backend.queue_apt(APT_LIST, APT_SIM);
    run_check(ctx).await;
    let (_, v) = call(
        &f,
        "POST",
        "/updates/apply",
        Some(json!({"items": ["opnsense:firmware"], "confirmation": DISRUPTIVE_CONFIRMATION})),
    )
    .await;
    let op = wait_op(ctx, op_id(&v)).await;
    let m = op.message.unwrap_or_default();
    assert!(m.contains("no snapshot"), "{m} {:?}", op.state);
    h.ctx().areas.lifecycle.stop();
}

#[tokio::test]
async fn commit_failing_after_it_started_is_not_reverted() {
    // snapshot-2 through the apply operation: the undo of the snapshot step
    // refuses, the operation fails (not rolled back) and asks for
    // intervention; the overlay is kept.
    let (f, target) = firmware_fx();
    let ctx = &f.app.ctx;
    run_check(ctx).await;
    let plan = snapshot::plan_firmware_snapshot(&target, ctx.clock.now()).expect("plan");
    let r = &f.backend.runner;
    for st in &plan.create {
        if let snapshot::Step::SaveOutput(spec, _, _)
        | snapshot::Step::RunWithFallback(spec, _, _) = st
        {
            let argv = spec.argv();
            r.answer(
                &argv.iter().map(String::as_str).collect::<Vec<_>>(),
                "<domain/>",
            );
        }
    }
    let domstate = [
        snapshot::VIRSH,
        "-c",
        snapshot::LIBVIRT_URI,
        "domstate",
        &target.domain,
    ];
    r.answer(&domstate, "running\n");
    r.answer(&domstate, "running\n");
    r.push(
        &[
            snapshot::VIRSH,
            "-c",
            snapshot::LIBVIRT_URI,
            "blockcommit",
            &target.domain,
            &target.system_disk,
            "--active",
            "--pivot",
            "--wait",
            "--verbose",
        ],
        Ok(vop_maintenance::sys::CommandOutput {
            status: Some(1),
            stdout: String::new(),
            stderr: "error: QEMU monitor closed".into(),
        }),
    );
    let (st, v) = call(
        &f,
        "POST",
        "/updates/apply",
        Some(json!({"items": ["opnsense:firmware"], "confirmation": DISRUPTIVE_CONFIRMATION})),
    )
    .await;
    assert_eq!(st, 202, "{v}");
    let op = wait_op(ctx, op_id(&v)).await;
    assert_eq!(op.state, OperationState::Failed, "{:?}", op.message);
    let m = op.message.clone().unwrap_or_default();
    assert!(m.contains("Intervention required"), "{m}");
    let rb = format!("{:?}", op.rollback);
    assert!(rb.contains("not reverted"), "{rb}");
    let overlay = target.vm_dir.join(format!("system.{}.qcow2", plan.name));
    assert_eq!(overlay, plan.overlay);
    // No stop / define of the revert ran.
    assert!(
        !r.calls().iter().any(|c| c
            .get(3)
            .is_some_and(|a| ["define", "shutdown", "destroy"].contains(&a.as_str()))),
        "{:?}",
        r.calls()
    );
}

#[tokio::test]
async fn guest_bundle_and_release_are_applied() {
    let f = fx();
    let ctx = &f.app.ctx;
    f.backend.script.lock().components = vec![
        ComponentReport {
            kind: UpdateKind::GuestBundle,
            result: Ok(ComponentVersions {
                installed: Some("0.1.0".into()),
                available: Some("0.2.0".into()),
                compatible: Some(true),
            }),
        },
        ComponentReport {
            kind: UpdateKind::VopnsenseRelease,
            result: Ok(ComponentVersions {
                installed: Some("0.1.0".into()),
                available: Some("20261214T000000Z-abc1234".into()),
                compatible: Some(true),
            }),
        },
    ];
    run_check(ctx).await;
    let (st, v) = call(
        &f,
        "POST",
        "/updates/apply",
        Some(json!({"items": ["guest:bundle", "vopnsense:release"], "confirmation": DISRUPTIVE_CONFIRMATION})),
    )
    .await;
    assert_eq!(st, 202, "{v}");
    let op = wait_op(ctx, op_id(&v)).await;
    assert_eq!(op.state, OperationState::Succeeded, "{:?}", op.message);
    assert!(
        f.app
            .privileged
            .requests()
            .iter()
            .any(|q| q.op.name() == "install_release")
    );
    // A failing bundle installation is reported.
    f.backend.script.lock().bundle_install = Some(Err("no bundle".into()));
    f.app.clock.advance_ms(2_000);
    f.backend.queue_apt(APT_LIST, APT_SIM);
    run_check(ctx).await;
    let (_, v) = call(
        &f,
        "POST",
        "/updates/apply",
        Some(json!({"items": ["guest:bundle"], "confirmation": DISRUPTIVE_CONFIRMATION})),
    )
    .await;
    let op = wait_op(ctx, op_id(&v)).await;
    let m = op.message.unwrap_or_default();
    assert!(m.contains("no bundle"), "{m} {:?}", op.state);
    // The release step needs an offered release.
    ctx.areas
        .maintenance
        .with_state(ctx, |s| s.data.report = None);
    let err = install_release(ctx, &crate::testkit::operator())
        .await
        .expect_err("none");
    assert!(err.0.contains("no vOPNsense release"));
}

#[tokio::test]
async fn schedule_loop_runs_due_checks_until_shutdown() {
    let f = fx();
    let ctx = f.app.ctx.clone();
    ctx.areas.maintenance.set_rng_seed(5);
    let h = tokio::spawn(schedule_loop(ctx.clone()));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while ctx.areas.maintenance.persisted(&ctx).report.is_none() {
        assert!(std::time::Instant::now() < deadline);
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    ctx.shutdown.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(5), h)
        .await
        .expect("loop stops")
        .expect("join");
}

#[tokio::test]
async fn schedule_loop_backs_off_when_the_check_cannot_start() {
    let f = fx();
    let ctx = f.app.ctx.clone();
    // An operator-held updates operation that never finishes keeps the
    // scheduled check queued; shutdown ends the loop while it waits.
    let blocker = crate::ops::OpSpec::new("block", ResourceDomain::Updates).step(fn_step(
        "block",
        |cx| async move {
            cx.cancelled().await;
            Ok(())
        },
    ));
    let bid = ctx.ops.submit(blocker).expect("submit");
    let h = tokio::spawn(schedule_loop(ctx.clone()));
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    ctx.shutdown.cancel();
    tokio::time::timeout(std::time::Duration::from_secs(5), h)
        .await
        .expect("loop stops")
        .expect("join");
    ctx.ops.cancel(bid).expect("cancel");
}

#[tokio::test]
async fn missing_config_xml_export_stops_the_firmware_update_unless_snapshot_only() {
    let (f, target) = firmware_fx();
    let ctx = &f.app.ctx;
    f.backend.script.lock().config_xml_error = Some("no export endpoint".into());
    run_check(ctx).await;
    let body = json!({"items": ["opnsense:firmware"], "confirmation": DISRUPTIVE_CONFIRMATION});
    let (st, v) = call(&f, "POST", "/updates/apply", Some(body.clone())).await;
    assert_eq!(st, 202, "{v}");
    let op = wait_op(ctx, op_id(&v)).await;
    let m = op.message.clone().unwrap_or_default();
    assert_ne!(op.state, OperationState::Succeeded);
    assert!(
        m.contains("no export endpoint") && m.contains("snapshot_only"),
        "{m}"
    );
    assert!(f.backend.script.lock().firmware_calls.is_empty());
    // An unavailable export (no error, no document) is treated the same.
    {
        let mut s = f.backend.script.lock();
        s.config_xml_error = None;
        s.config_xml = None;
    }
    f.app.clock.advance_ms(2_000);
    let (_, v) = call(&f, "POST", "/updates/apply", Some(body.clone())).await;
    let op = wait_op(ctx, op_id(&v)).await;
    assert!(
        op.message
            .unwrap_or_default()
            .contains("no guest config.xml export")
    );
    // The operator accepts the snapshot alone.
    f.app.clock.advance_ms(2_000);
    snapshot_answers(&f, &target, true);
    let (st, v) = call(&f, "POST", "/updates/apply?snapshot_only=true", Some(body)).await;
    assert_eq!(st, 202, "{v}");
    let op = wait_op(ctx, op_id(&v)).await;
    assert_eq!(
        op.state,
        OperationState::Succeeded,
        "{:?} {:?}",
        op.message,
        op.steps
    );
    assert_eq!(f.backend.script.lock().firmware_calls, vec![None]);
    assert!(!target.guest_config_backup.exists());
}

const APT_LIST_QEMU: &str = "Listing... Done\n\
qemu-system-x86/resolute-updates 1:10.1+ds-1ubuntu2 amd64 [upgradable from: 1:10.1+ds-1ubuntu1]\n\
openssl/resolute-security 3.5.3-1ubuntu1.2 amd64 [upgradable from: 3.5.3-1ubuntu1.1]\n";
const APT_SIM_QEMU: &str = "Reading package lists... Done\n\
Inst qemu-system-x86 [1:10.1+ds-1ubuntu1] (1:10.1+ds-1ubuntu2 Ubuntu:26.04/resolute-updates [amd64])\n\
Inst openssl [3.5.3-1ubuntu1.1] (3.5.3-1ubuntu1.2 Ubuntu:26.04/resolute-security [amd64])\n";

#[tokio::test]
async fn virtualization_packages_are_flagged() {
    let f = fx();
    let ctx = &f.app.ctx;
    // A backend whose apt offers a QEMU update.
    let fresh = Arc::new(FakeBackend::new());
    {
        let src = f.backend.script.lock();
        let mut s = fresh.script.lock();
        s.ubuntu = src.ubuntu.clone();
        s.matrix = src.matrix.clone();
        s.running = src.running.clone();
        s.firmware = src.firmware.clone();
    }
    fresh.queue_apt(APT_LIST_QEMU, APT_SIM_QEMU);
    ctx.areas.maintenance.set_backend(fresh);
    run_check(ctx).await;
    let (st, v) = call(&f, "GET", "/updates", None).await;
    assert_eq!(st, 200, "{v}");
    assert_eq!(
        v["virtualization"],
        json!(["ubuntu:qemu-system-x86"]),
        "{v}"
    );
    let ids: Vec<&str> = v["items"]
        .as_array()
        .expect("items")
        .iter()
        .filter_map(|i| i["id"].as_str())
        .collect();
    assert!(ids.contains(&"ubuntu:openssl"), "{ids:?}");
}

#[tokio::test]
async fn automatic_rule_and_signature_status_is_recorded() {
    let f = fx();
    let ctx = &f.app.ctx;
    f.backend.script.lock().components = vec![
        crate::areas::maintenance::sources::ids_rules_report(Ok(true)),
        crate::areas::maintenance::sources::av_signatures_report(Err("guest down".into())),
        crate::areas::maintenance::sources::release_report("20261201T000000Z-aaaa".into(), None),
    ];
    let s = run_check(ctx).await;
    assert!(
        s.failed.iter().any(|e| e.contains("clamav-signatures")),
        "{s:?}"
    );
    let inv = ctx.areas.maintenance.persisted(ctx).inventory;
    let ids = inv
        .iter()
        .find(|e| e.component == "ids-rules")
        .expect("ids");
    assert!(
        ids.installed
            .as_deref()
            .unwrap_or_default()
            .starts_with("automatic")
    );
    let av = inv
        .iter()
        .find(|e| e.component == "clamav-signatures")
        .expect("av");
    assert!(
        matches!(av.status, CheckStatus::CheckFailed { .. }),
        "{av:?}"
    );
    let rel = inv
        .iter()
        .find(|e| e.component == "vopnsense")
        .expect("release");
    assert_eq!(rel.installed.as_deref(), Some("20261201T000000Z-aaaa"));
}

#[test]
fn ids_rule_updates_are_detected_by_version() {
    let entry = |v: Option<&str>| VersionInventoryEntry {
        component: "ids-rules".to_owned(),
        installed: v.map(str::to_owned),
        available: None,
        compatible: None,
        qualified: false,
        checked_at: UtcTimestamp::from_millis(0),
        source: "ids:rules".to_owned(),
        status: vop_domain::versions::CheckStatus::Ok,
    };
    assert!(ids_rules_changed(&[], &[entry(Some("1"))]));
    assert!(ids_rules_changed(&[entry(Some("1"))], &[entry(Some("2"))]));
    assert!(!ids_rules_changed(&[entry(Some("2"))], &[entry(Some("2"))]));
    assert!(!ids_rules_changed(&[entry(Some("2"))], &[entry(None)]));
    assert!(!ids_rules_changed(&[], &[]));
}

/// Sets the matrix, the running record and one firmware status, then runs
/// a check and returns the `opnsense` firmware item and inventory entry.
async fn check_series(
    f: &Fx,
    matrix: Vec<QualificationRecord>,
    running: Option<QualificationRecord>,
    status: vop_maintenance::updates::opnsense::FirmwareStatus,
) -> (Option<UpdateItem>, Option<VersionInventoryEntry>) {
    {
        let mut s = f.backend.script.lock();
        s.matrix = matrix;
        s.running = running;
        s.firmware.clear();
        s.firmware.push_back(Ok(status));
    }
    f.backend.queue_apt(APT_LIST_EMPTY, APT_SIM);
    run_check(&f.app.ctx).await;
    let data = f.app.ctx.areas.maintenance.persisted(&f.app.ctx);
    let item = data
        .report
        .and_then(|r| r.items.into_iter().find(|i| i.id == "opnsense:firmware"));
    let entry = data
        .inventory
        .into_iter()
        .find(|e| e.component == "opnsense");
    (item, entry)
}

#[tokio::test]
async fn series_records_qualify_the_patch_level_and_admit_in_series_updates() {
    let f = fx();
    let ctx = &f.app.ctx;
    let series = record("26.7", QualificationStatus::Qualified);
    // No update offered: a qualified `26.7` record qualifies `26.7.11_1`.
    let (item, entry) = check_series(
        &f,
        vec![series.clone()],
        Some(series.clone()),
        firmware("26.7.11_1", None),
    )
    .await;
    assert!(item.is_none());
    let entry = entry.expect("opnsense entry");
    assert_eq!(entry.installed.as_deref(), Some("26.7.11_1"));
    assert_eq!(entry.compatible, Some(true));
    assert!(entry.qualified, "{entry:?}");

    // An in-series update is compatible and the plan accepts it.
    let (item, _) = check_series(
        &f,
        vec![series.clone()],
        Some(series.clone()),
        firmware("26.7.11_1", Some("26.7.12")),
    )
    .await;
    let item = item.expect("firmware item");
    assert_eq!(item.entry.compatible, Some(true));
    assert!(item.entry.qualified, "{item:?}");
    let data = ctx.areas.maintenance.persisted(ctx);
    let offered = data.report.map(|r| r.items).unwrap_or_default();
    let plan = validate_apply(
        &ApplyUpdates {
            items: vec!["opnsense:firmware".into()],
            confirmation: Some(DISRUPTIVE_CONFIRMATION.into()),
        },
        &offered,
        &data.offer,
    )
    .expect("plan");
    assert!(plan.opnsense_firmware);
    assert!(recheck_compatibility(ctx, &plan).is_ok());
    // The matrix itself is not rewritten.
    assert_eq!(f.backend.script.lock().matrix, vec![series.clone()]);

    // Another series covers neither the installed nor the offered version.
    let other = record("26.1", QualificationStatus::Qualified);
    let (item, _) = check_series(
        &f,
        vec![other.clone()],
        Some(other),
        firmware("26.7.11_1", Some("26.7.12")),
    )
    .await;
    let item = item.expect("firmware item");
    assert_eq!(item.entry.compatible, Some(false));
    assert!(!item.entry.qualified);
    let data = ctx.areas.maintenance.persisted(ctx);
    let offered = data.report.map(|r| r.items).unwrap_or_default();
    assert!(matches!(
        validate_apply(
            &ApplyUpdates {
                items: vec!["opnsense:firmware".into()],
                confirmation: Some(DISRUPTIVE_CONFIRMATION.into()),
            },
            &offered,
            &data.offer,
        ),
        Err(ApplyError::Incompatible(_))
    ));

    // An incompatible series record never admits the update.
    let bad = record("26.7", QualificationStatus::Incompatible);
    let (item, _) = check_series(&f, vec![bad], None, firmware("26.7.11_1", Some("26.7.12"))).await;
    assert_eq!(item.expect("firmware item").entry.compatible, Some(false));
}
