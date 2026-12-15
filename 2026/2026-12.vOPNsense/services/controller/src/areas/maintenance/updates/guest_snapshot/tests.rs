//! Requirements: UPD-004, IMG-003, VM-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4220cf8f-9ec7-4fd1-8da5-7f396a740aa2
//!
//! Snapshot commit and revert against the lifecycle: a shut-off VM is
//! started through the lifecycle for the commit and the revert announces
//! its stop, with recovery recording no VM failure and restarting nothing
//! (snapshot-1, driven through the fake hypervisor's libvirt events); the
//! three commit states decide whether the undo may revert (snapshot-2).

use super::*;
use crate::app::{AppContext, Mode};
use crate::areas::lifecycle::fakes::Harness;
use async_trait::async_trait;
use std::path::Path;
use std::time::Duration;
use uuid::Uuid;
use vop_domain::operation::OperationState;
use vop_maintenance::error::MaintenanceResult;
use vop_maintenance::snapshot::{SnapshotTarget, Step};
use vop_maintenance::sys::{CommandOutput, CommandSpec, FakeCommandRunner};
use vop_virt::fake::FakeHypervisor;
use vop_virt::{DomainState, Hypervisor};

fn target(dir: &Path) -> SnapshotTarget {
    let vm_dir = dir.join("vm");
    std::fs::create_dir_all(&vm_dir).expect("vm dir");
    SnapshotTarget {
        domain: vop_virt::domain_xml::DOMAIN_NAME.to_owned(),
        system_disk: "vda".into(),
        excluded_disks: vec!["vdb".into()],
        vm_dir,
        guest_config_backup: dir.join("guest/config-before.xml"),
    }
}

/// A taken snapshot: plan, overlay and saved XML on disk.
fn taken(dir: &Path) -> SnapshotPlan {
    let plan = snapshot::plan_firmware_snapshot(&target(dir), vop_domain::UtcTimestamp::now())
        .expect("plan");
    std::fs::write(&plan.overlay, b"overlay").expect("overlay");
    std::fs::write(&plan.saved_domain_xml, b"<domain/>").expect("xml");
    plan
}

fn slot_with(plan: &SnapshotPlan) -> SnapshotSlot {
    let s = new_slot();
    *s.lock() = SlotState::Taken(plan.clone());
    s
}

fn virsh(args: &[&str]) -> Vec<String> {
    let mut v = vec![
        snapshot::VIRSH.to_owned(),
        "-c".into(),
        snapshot::LIBVIRT_URI.into(),
    ];
    v.extend(args.iter().map(|s| (*s).to_owned()));
    v
}

fn domstate(plan: &SnapshotPlan) -> Vec<String> {
    virsh(&["domstate", &plan.domain])
}

fn blockcommit(plan: &SnapshotPlan) -> Vec<String> {
    virsh(&[
        "blockcommit",
        &plan.domain,
        &plan.disk,
        "--active",
        "--pivot",
        "--wait",
        "--verbose",
    ])
}

fn define(plan: &SnapshotPlan) -> Vec<String> {
    virsh(&["define", &plan.saved_domain_xml.display().to_string()])
}

fn answer(f: &FakeCommandRunner, argv: &[String], out: &str) {
    f.answer(&argv.iter().map(String::as_str).collect::<Vec<_>>(), out);
}

fn fail(f: &FakeCommandRunner, argv: &[String], stderr: &str) {
    f.push(
        &argv.iter().map(String::as_str).collect::<Vec<_>>(),
        Ok(CommandOutput {
            status: Some(1),
            stdout: String::new(),
            stderr: stderr.into(),
        }),
    );
}

fn is_taken(s: &SnapshotSlot) -> bool {
    matches!(&*s.lock(), SlotState::Taken(_))
}

#[tokio::test]
async fn empty_slot_is_a_no_op() {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(dir.path()).expect("fake");
    let f = FakeCommandRunner::new();
    let s = new_slot();
    assert!(commit(&app.ctx, &s, &f).await.expect("commit").is_empty());
    assert!(revert(&app.ctx, &s, &f).await.expect("revert").is_empty());
    assert!(f.calls().is_empty());
}

#[tokio::test]
async fn failed_commit_after_it_started_is_never_reverted() {
    // snapshot-2: blockcommit was issued and failed midway: the base may
    // be partly merged; intervention instead of a revert.
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(dir.path()).expect("fake");
    let ctx = &app.ctx;
    let plan = taken(dir.path());
    let s = slot_with(&plan);
    let f = FakeCommandRunner::new();
    answer(&f, &domstate(&plan), "running\n");
    answer(&f, &domstate(&plan), "running\n");
    fail(&f, &blockcommit(&plan), "error: No space left on device");
    let e = commit(ctx, &s, &f).await.expect_err("attempted");
    assert!(e.0.contains("No space left"), "{}", e.0);
    assert!(e.0.contains("Intervention required"), "{}", e.0);
    assert!(e.0.contains("not reverted"), "{}", e.0);
    assert!(matches!(&*s.lock(), SlotState::Committing(_)));
    let alarm = ctx
        .state
        .alarms()
        .into_iter()
        .find(|a| a.code == INTERVENTION_ALARM)
        .expect("intervention alarm");
    assert_eq!(alarm.severity, AlarmSeverity::Critical);
    // The undo refuses: nothing is stopped, defined or removed.
    let calls = f.calls().len();
    let e = revert(ctx, &s, &f).await.expect_err("refused");
    assert!(e.0.contains("not reverted"), "{}", e.0);
    assert_eq!(f.calls().len(), calls);
    assert!(plan.overlay.exists() && plan.saved_domain_xml.exists());
    assert!(matches!(&*s.lock(), SlotState::Committing(_)));
    // A later commit call does not retry behind the operator's back.
    assert!(commit(ctx, &s, &f).await.expect("no-op").is_empty());
}

#[tokio::test]
async fn cleanup_failure_after_the_pivot_is_a_committed_warning() {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(dir.path()).expect("fake");
    let plan = taken(dir.path());
    // The overlay cannot be unlinked (a non-empty directory in its place).
    std::fs::remove_file(&plan.overlay).expect("rm");
    std::fs::create_dir(&plan.overlay).expect("dir");
    std::fs::write(plan.overlay.join("busy"), b"x").expect("busy");
    let s = slot_with(&plan);
    let f = FakeCommandRunner::new();
    answer(&f, &domstate(&plan), "running\n");
    answer(&f, &domstate(&plan), "running\n");
    answer(&f, &blockcommit(&plan), "Successfully pivoted\n");
    let notes = commit(&app.ctx, &s, &f).await.expect("committed");
    assert!(
        notes
            .iter()
            .any(|n| n.contains("committed") && n.contains("by hand")),
        "{notes:?}"
    );
    assert!(matches!(&*s.lock(), SlotState::Empty));
    // Nothing left to revert.
    assert!(revert(&app.ctx, &s, &f).await.expect("no-op").is_empty());
}

#[tokio::test]
async fn commit_failures_before_blockcommit_keep_the_revert_possible() {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(dir.path()).expect("fake");
    let ctx = &app.ctx;
    let plan = taken(dir.path());

    // The state cannot be read.
    let s = slot_with(&plan);
    let f = FakeCommandRunner::new();
    fail(&f, &domstate(&plan), "error: failed to connect");
    let e = commit(ctx, &s, &f).await.expect_err("unknown state");
    assert!(e.0.contains("state is unknown"), "{}", e.0);
    assert!(is_taken(&s));

    // The domain is shut off and cannot be started (nothing applied).
    let f = FakeCommandRunner::new();
    answer(&f, &domstate(&plan), "shut off\n");
    let e = commit(ctx, &s, &f).await.expect_err("not started");
    assert!(e.0.contains("could not be started"), "{}", e.0);
    assert!(e.0.contains("nothing was committed"), "{}", e.0);
    assert!(is_taken(&s));
    assert_eq!(f.calls(), vec![domstate(&plan)]);

    // The domain stops between the check and the commit: refused by
    // vop-maintenance before blockcommit.
    let f = FakeCommandRunner::new();
    answer(&f, &domstate(&plan), "running\n");
    answer(&f, &domstate(&plan), "shut off\n");
    let e = commit(ctx, &s, &f).await.expect_err("refused");
    assert!(e.0.contains("not running"), "{}", e.0);
    assert!(is_taken(&s));
    assert!(!f.calls().contains(&blockcommit(&plan)));
    assert!(plan.overlay.exists());
}

#[tokio::test]
async fn revert_reports_a_failed_restart() {
    let dir = tempfile::tempdir().expect("tmp");
    let app = AppContext::fake(dir.path()).expect("fake");
    let ctx = &app.ctx;
    let plan = taken(dir.path());

    // Reverted, but there is no managed VM to start.
    let s = slot_with(&plan);
    let f = FakeCommandRunner::new();
    answer(&f, &domstate(&plan), "shut off\n");
    answer(&f, &domstate(&plan), "shut off\n");
    answer(&f, &define(&plan), "");
    let e = revert(ctx, &s, &f).await.expect_err("no start");
    assert!(e.0.contains("reverted, but"), "{}", e.0);
    assert!(!plan.overlay.exists());
    assert!(matches!(&*s.lock(), SlotState::Empty));
    assert!(
        !f.calls().iter().any(|c| c[3] == "start"),
        "never a bare virsh start: {:?}",
        f.calls()
    );

    // The revert itself fails (define refused) and the start too.
    let plan = taken(dir.path());
    let s = slot_with(&plan);
    let f = FakeCommandRunner::new();
    answer(&f, &domstate(&plan), "shut off\n");
    answer(&f, &domstate(&plan), "shut off\n");
    fail(&f, &define(&plan), "error: XML invalid");
    let e = revert(ctx, &s, &f).await.expect_err("failed");
    assert!(e.0.contains("snapshot revert failed"), "{}", e.0);
    assert!(e.0.contains("could not be started either"), "{}", e.0);
    assert!(plan.overlay.exists(), "overlay kept when define failed");
}

/// virsh against the fake hypervisor: `domstate` and `shutdown` act on the
/// managed domain (so its libvirt events reach recovery); everything else
/// is scripted. Every call is recorded.
#[derive(Debug)]
struct LibvirtRunner {
    hv: Arc<FakeHypervisor>,
    uuid: Uuid,
    inner: FakeCommandRunner,
    calls: Mutex<Vec<Vec<String>>>,
}

impl LibvirtRunner {
    fn new(hv: Arc<FakeHypervisor>, uuid: Uuid) -> Self {
        LibvirtRunner {
            hv,
            uuid,
            inner: FakeCommandRunner::new(),
            calls: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().clone()
    }
}

#[async_trait]
impl CommandRunner for LibvirtRunner {
    async fn run(&self, spec: &CommandSpec) -> MaintenanceResult<CommandOutput> {
        let argv = spec.argv();
        self.calls.lock().push(argv.clone());
        let ok = |stdout: &str| {
            Ok(CommandOutput {
                status: Some(0),
                stdout: stdout.to_owned(),
                stderr: String::new(),
            })
        };
        match argv.get(3).map(String::as_str) {
            Some("domstate") => {
                let active = self
                    .hv
                    .domain(self.uuid)
                    .is_some_and(|d| d.state.is_active());
                ok(if active { "running\n" } else { "shut off\n" })
            }
            Some("shutdown") => {
                let _ = self
                    .hv
                    .shutdown_graceful(self.uuid, Duration::from_secs(1))
                    .await;
                ok("")
            }
            _ => self.inner.run(spec).await,
        }
    }
}

async fn activated(dir: &Path) -> (Harness, Uuid) {
    let h = Harness::new(dir, Mode::Normal).await.expect("harness");
    let op = h
        .activate(&dir.join("root"), crate::testkit::valid_config())
        .await
        .expect("activate");
    assert_eq!(op.state, OperationState::Succeeded, "{op:?}");
    assert!(h.until(20, |h| h.links_up()).await, "links raised");
    let uuid = h.vm().expect("vm");
    (h, uuid)
}

fn failures(h: &Harness) -> usize {
    crate::areas::lifecycle::store::failure_events(&h.ctx().db, 200)
        .expect("events")
        .len()
}

fn starts(h: &Harness, uuid: Uuid) -> u32 {
    h.app.hypervisor.domain(uuid).map_or(0, |d| d.starts)
}

/// No VM failure recorded or active, no destroy and exactly `started`
/// lifecycle starts since `before`, links up again.
async fn assert_quiet(h: &Harness, uuid: Uuid, before: (usize, u32), started: u32) {
    assert!(h.until(20, |h| h.links_up()).await, "links raised again");
    tokio::time::sleep(Duration::from_millis(400)).await;
    assert_eq!(failures(h), before.0, "no VM failure recorded");
    assert!(
        h.ctx()
            .areas
            .lifecycle
            .recovery_status()
            .is_some_and(|s| s.active_failure.is_none()),
        "{:?}",
        h.ctx().areas.lifecycle.recovery_status()
    );
    assert_eq!(starts(h, uuid), before.1 + started, "no automatic restart");
    let calls = h.app.hypervisor.calls();
    assert!(!calls.iter().any(|c| c.starts_with("destroy")), "{calls:?}");
}

#[tokio::test]
async fn shut_off_vm_is_started_through_the_lifecycle_for_the_commit() {
    let dir = tempfile::tempdir().expect("tmp");
    let (h, uuid) = activated(dir.path()).await;
    let ctx = h.ctx().clone();
    let plan = taken(dir.path());
    let s = slot_with(&plan);
    let r = LibvirtRunner::new(h.app.hypervisor.clone(), uuid);
    answer(&r.inner, &blockcommit(&plan), "Successfully pivoted\n");
    // The guest went down after the update.
    h.app.hypervisor.set_state(uuid, DomainState::ShutOff);
    let before = (failures(&h), starts(&h, uuid));
    h.app.hypervisor.clear_calls();

    let notes = commit(&ctx, &s, &r).await.expect("commit");
    assert!(
        notes.iter().any(|n| n.contains("through the lifecycle")),
        "{notes:?}"
    );
    assert!(matches!(&*s.lock(), SlotState::Empty));
    assert!(!plan.overlay.exists() && !plan.saved_domain_xml.exists());
    // Only the online commit ran through virsh: no paused start, no
    // destroy, no define behind recovery's back.
    assert_eq!(
        r.calls(),
        vec![domstate(&plan), domstate(&plan), blockcommit(&plan)]
    );
    assert_quiet(&h, uuid, before, 1).await;

    // Control: a real crash is still a VM failure in this setup.
    h.app.hypervisor.inject_crash(uuid);
    assert!(
        h.until(20, |h| failures(h) > before.0
            || h.ctx()
                .areas
                .lifecycle
                .recovery_status()
                .is_some_and(|s| s.active_failure.is_some()))
            .await,
        "a crash is detected"
    );
    ctx.areas.lifecycle.stop();
}

#[tokio::test]
async fn revert_stops_and_starts_through_the_lifecycle() {
    let dir = tempfile::tempdir().expect("tmp");
    let (h, uuid) = activated(dir.path()).await;
    let ctx = h.ctx().clone();
    let plan = taken(dir.path());
    let s = slot_with(&plan);
    let r = LibvirtRunner::new(h.app.hypervisor.clone(), uuid);
    answer(&r.inner, &define(&plan), "Domain defined\n");
    let before = (failures(&h), starts(&h, uuid));
    h.app.hypervisor.clear_calls();

    let notes = revert(&ctx, &s, &r).await.expect("revert");
    assert!(
        notes.iter().any(|n| n.contains("config.xml backup kept")),
        "{notes:?}"
    );
    assert!(!plan.overlay.exists());
    let calls = r.calls();
    assert!(calls.contains(&define(&plan)), "{calls:?}");
    assert!(
        !calls.iter().any(|c| c[3] == "start" || c[3] == "destroy"),
        "{calls:?}"
    );
    assert!(
        plan.rollback
            .iter()
            .any(|st| matches!(st, Step::StartDomain(d) if *d == plan.domain))
    );
    assert_quiet(&h, uuid, before, 1).await;
    ctx.areas.lifecycle.stop();
}
