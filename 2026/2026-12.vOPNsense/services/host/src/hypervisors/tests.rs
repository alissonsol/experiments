//! Requirements: VM-002, VM-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42275f48-6450-4372-bfe5-860353e9cd61
//!
//! Detector aggregation tests over fixture `/proc` trees and canned CLI
//! outputs.

use super::procscan::tests::{OWN_UUID, add_proc, busy_proc, self_status_text};
use super::*;
use crate::source::{CommandOutput, FakeCommands, FakeFiles};

const MOUNTS: &str = include_str!("../../tests/fixtures/mountinfo.desktop");
const HIDEPID: &str = "53 48 0:25 / /proc rw,nosuid,nodev,noexec,relatime shared:12 - proc proc rw,hidepid=invisible\n48 1 259:4 / / rw - ext4 /dev/nvme0n1p4 rw\n";

const LXD_SOCKET: &str = "/var/snap/lxd/common/lxd/unix.socket";

/// A minimal host: init plus the controller (uid 998) in the initial PID
/// namespace.
fn minimal_host() -> FakeFiles {
    add_proc(FakeFiles::new(), 1, "systemd", 0, 0, &["/sbin/init"])
        .file("/proc/self/status", self_status_text(998, "998"))
        .file(
            "/etc/group",
            "lxd:x:990:\nincus-admin:x:997:\nvopnsense:x:998:\n",
        )
}

fn installed(f: FakeFiles, tools_present: &[&str]) -> FakeFiles {
    tools_present.iter().fold(f, |f, t| f.file(t, "ELF"))
}

fn virsh_sys() -> &'static str {
    "/usr/bin/virsh -c qemu:///system list --all"
}

fn busy_commands() -> FakeCommands {
    FakeCommands::new()
        .ok(virsh_sys(), include_str!("../../tests/fixtures/virsh-list-system.txt"))
        .ok("/usr/bin/loginctl list-users --no-legend", "1000 alice no active\n")
        .ok("/usr/bin/virsh -c qemu:///session list --all", " Id   Name     State\n------------------------\n 1    fedora   running\n")
        .ok("/usr/bin/VBoxManage list runningvms", "\"win10\" {7c1e2d3f-1111-4222-8333-444455556666}\n")
        .ok("/usr/bin/vmrun list", "Total running VMs: 1\n/home/alice/vmware/Win 11/Win 11.vmx\n")
        .ok("/snap/bin/lxc list --all-projects --format json", include_str!("../../tests/fixtures/lxc-list.json"))
        .respond(
            "/snap/bin/multipass list --format json",
            Ok(CommandOutput::failed(2, "list failed: cannot connect to the multipass socket\nPlease ensure multipassd is running")),
        )
}

fn report_of(r: &ExclusivityReport, kind: HypervisorKind) -> &DetectorReport {
    r.detectors.iter().find(|d| d.kind == kind).unwrap()
}

fn names(d: &DetectorReport) -> Vec<String> {
    match &d.status {
        DetectionStatus::Detected { vms } => vms.iter().map(|v| v.name.clone()).collect(),
        _ => vec![],
    }
}

#[tokio::test]
async fn busy_host_reports_every_foreign_vm() {
    let files = installed(
        busy_proc(FakeFiles::new())
            .file("/proc/self/mountinfo", MOUNTS)
            .file(LXD_SOCKET, ""),
        &[
            tools::VIRSH,
            tools::LOGINCTL,
            tools::VBOXMANAGE,
            tools::VMRUN,
            tools::LXC,
            tools::MULTIPASS,
        ],
    );
    let cmds = busy_commands();
    let r = detect_foreign_vms(&files, &cmds, &OwnVm::new(Some(OWN_UUID.into()))).await;
    assert!(!r.verified && !r.verified_by_scan_only && !r.fully_verified());
    assert!(r.inaccessible().is_empty(), "{:?}", r.inaccessible());
    assert_eq!(
        names(report_of(&r, HypervisorKind::LibvirtSystem)),
        vec!["win11", "build server", "going"]
    );
    assert_eq!(
        names(report_of(&r, HypervisorKind::LibvirtSession)),
        vec!["fedora"]
    );
    assert_eq!(
        names(report_of(&r, HypervisorKind::VirtualBox)),
        vec!["win10"]
    );
    assert_eq!(
        names(report_of(&r, HypervisorKind::Vmware)),
        vec!["/home/alice/vmware/Win 11/Win 11.vmx"]
    );
    assert_eq!(
        names(report_of(&r, HypervisorKind::Lxd)),
        vec!["web1", "ci-runner (project ci)"]
    );
    assert_eq!(
        report_of(&r, HypervisorKind::Incus).status,
        DetectionStatus::NotPresent
    );
    let mp = report_of(&r, HypervisorKind::Multipass);
    assert_eq!(names(mp), vec!["primary"]);
    assert!(mp.notes[0].contains("cannot connect"));
    // the scan entry `ci_ci-runner` (LXD's QEMU name for project ci) is
    // deduplicated against the CLI entry
    assert_eq!(
        report_of(&r, HypervisorKind::Lxd).methods,
        vec!["cli", "process scan"]
    );
    assert_eq!(
        names(report_of(&r, HypervisorKind::RawProcess)),
        vec!["test,vm", "pid 4100", "pid 4200", "pid 6200"]
    );
    assert_eq!(r.conflicts.len(), 13);
    assert!(r.conflicts.iter().all(|v| v.name != "vOPNsense"));
    // the LXD installer stub is never used; every command is an allowed tool
    assert!(cmds.calls().iter().all(|c| !c.starts_with("/usr/sbin/lxc")));
    assert!(!cmds.calls().iter().any(|c| c.contains("incus")));

    // shutdown plan
    let plan = r.shutdown_plan();
    let op_for = |name: &str| {
        plan.iter()
            .find(|(v, _)| v.name == name)
            .and_then(|(_, op)| op.clone())
    };
    assert_eq!(
        op_for("win11"),
        Some(PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Libvirt,
            id: "win11".into(),
            uri: Some("qemu:///system".into()),
            owner: None,
            project: None
        })
    );
    assert_eq!(
        op_for("fedora"),
        Some(PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Libvirt,
            id: "fedora".into(),
            uri: Some("qemu:///session".into()),
            owner: Some("alice".into()),
            project: None
        })
    );
    assert_eq!(
        op_for("win10"),
        Some(PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Virtualbox,
            id: "7c1e2d3f-1111-4222-8333-444455556666".into(),
            uri: None,
            owner: Some("alice".into()),
            project: None
        })
    );
    assert!(matches!(
        op_for("/home/alice/vmware/Win 11/Win 11.vmx"),
        Some(PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Vmware,
            ..
        })
    ));
    assert_eq!(
        op_for("web1"),
        Some(PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Lxd,
            id: "web1".into(),
            uri: None,
            owner: None,
            project: Some("default".into())
        })
    );
    // LXD VM outside the default project: stopped in its project
    assert_eq!(
        op_for("ci-runner (project ci)"),
        Some(PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Lxd,
            id: "ci-runner".into(),
            uri: None,
            owner: None,
            project: Some("ci".into())
        })
    );
    let ci = r
        .conflicts
        .iter()
        .find(|v| v.name == "ci-runner (project ci)")
        .unwrap();
    assert_eq!(
        ci.manual_shutdown_hint(),
        "shut it down manually: lxc stop --project ci ci-runner"
    );
    let raw = r.conflicts.iter().find(|v| v.name == "pid 4200").unwrap();
    assert!(raw.manual_shutdown_hint().contains("(VMM process 4200)"));
    assert!(matches!(
        op_for("primary"),
        Some(PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Multipass,
            ..
        })
    ));
    assert_eq!(
        op_for("test,vm"),
        None,
        "raw QEMU must be stopped by the operator"
    );
    // "build server" contains a space: not a valid libvirt identifier for the helper
    assert_eq!(op_for("build server"), None);

    let api = r.to_api();
    assert_eq!(api.vms.len(), 13);
    let bs = api.vms.iter().find(|v| v.name == "build server").unwrap();
    assert!(!bs.running && bs.conflicts);
    assert_eq!(bs.hypervisor, "libvirt (qemu:///system)");
    let json = serde_json::to_value(&r).unwrap();
    assert_eq!(json["detectors"][0]["status"]["status"], "detected");
}

#[tokio::test]
async fn clean_host_is_verified() {
    let files = installed(
        minimal_host().file("/proc/self/mountinfo", MOUNTS),
        &[tools::VIRSH],
    );
    let cmds = FakeCommands::new().ok(virsh_sys(), " Id   Name   State\n--------------------\n\n");
    let r = detect_foreign_vms(&files, &cmds, &OwnVm::new(None)).await;
    assert!(r.verified, "{:?}", r.limitations);
    assert!(r.fully_verified() && !r.verified_by_scan_only);
    assert!(r.detectors.iter().all(|d| !d.scan_only));
    assert!(r.conflicts.is_empty());
    assert!(
        r.detectors
            .iter()
            .all(|d| d.status == DetectionStatus::NotPresent)
    );
    // no logged-in users → no session detector
    assert!(
        r.detectors
            .iter()
            .all(|d| d.kind != HypervisorKind::LibvirtSession)
    );
    assert_eq!(
        report_of(&r, HypervisorKind::LibvirtSystem).methods,
        vec!["cli", "process scan"]
    );
    assert_eq!(
        report_of(&r, HypervisorKind::VirtualBox).methods,
        vec!["cli (not installed)", "process scan"]
    );
    assert!(
        r.limitations
            .iter()
            .all(|l| l.contains("containers are excluded"))
    );
    assert!(r.to_api().vms.is_empty());
}

#[tokio::test]
async fn hidden_proc_makes_failed_cli_inaccessible() {
    let files = installed(
        minimal_host()
            .file("/proc/self/mountinfo", HIDEPID)
            .file(LXD_SOCKET, ""),
        &[
            tools::VIRSH,
            tools::LXC,
            tools::LOGINCTL,
            tools::VBOXMANAGE,
            tools::VMRUN,
        ],
    );
    let cmds = FakeCommands::new()
        .ok(virsh_sys(), " Id   Name   State\n--------------------\n")
        .ok(
            "/usr/bin/loginctl list-users --no-legend",
            "1001 bob no active\n",
        )
        .respond(
            "/usr/bin/vmrun list",
            Ok(CommandOutput::failed(
                255,
                "Error: Unable to connect to host.",
            )),
        );
    let r = detect_foreign_vms(&files, &cmds, &OwnVm::new(None)).await;
    assert!(!r.verified && !r.verified_by_scan_only);
    let kinds: Vec<_> = r.inaccessible().iter().map(|d| d.kind).collect();
    assert_eq!(
        kinds,
        vec![
            HypervisorKind::LibvirtSession,
            HypervisorKind::VirtualBox,
            HypervisorKind::Vmware,
            HypervisorKind::Lxd,
            HypervisorKind::RawProcess
        ]
    );
    let reason = |k| match &report_of(&r, k).status {
        DetectionStatus::Inaccessible { reason } => reason.clone(),
        other => panic!("{other:?}"),
    };
    assert!(reason(HypervisorKind::Lxd).contains("hidepid"));
    assert!(
        reason(HypervisorKind::Vmware).contains("Unable to connect")
            && reason(HypervisorKind::Vmware).contains("hidepid")
    );
    assert!(reason(HypervisorKind::VirtualBox).contains("other users' VMs cannot be seen"));
    assert!(
        r.limitations
            .iter()
            .any(|l| l.contains("of bob: cannot be verified"))
    );
    // neither the LXD client nor VBoxManage ran (side effects)
    assert!(
        !cmds
            .calls()
            .iter()
            .any(|c| c.starts_with("/snap/bin/lxc") || c.contains("VBoxManage"))
    );
    // the system CLI succeeded and covers the whole system instance
    assert_eq!(
        report_of(&r, HypervisorKind::LibvirtSystem).status,
        DetectionStatus::NotPresent
    );
}

#[tokio::test]
async fn failed_cli_is_inaccessible_even_with_clean_scan() {
    let files = installed(
        add_proc(
            minimal_host(),
            900,
            "VBoxSVC",
            1,
            998,
            &["/usr/lib/virtualbox/VBoxSVC", "--auto-shutdown"],
        )
        .file("/proc/self/mountinfo", MOUNTS),
        &[
            tools::VIRSH,
            tools::VBOXMANAGE,
            tools::VMRUN,
            tools::LOGINCTL,
        ],
    );
    let cmds = FakeCommands::new()
        .ok(virsh_sys(), "error: failed to connect to the hypervisor")
        .respond(
            "/usr/bin/VBoxManage list runningvms",
            Err(CommandError::Timeout {
                program: tools::VBOXMANAGE.into(),
                secs: 20,
            }),
        )
        .ok("/usr/bin/vmrun list", "Total running VMs: 0\n")
        .ok(
            "/usr/bin/loginctl list-users --no-legend",
            "1001 bob no active\n",
        );
    let r = detect_foreign_vms(&files, &cmds, &OwnVm::new(None)).await;
    assert!(!r.verified, "{:?}", r.detectors);
    let sys = report_of(&r, HypervisorKind::LibvirtSystem);
    assert_eq!(sys.methods, vec!["cli (failed)", "process scan"]);
    assert!(
        matches!(&sys.status, DetectionStatus::Inaccessible { reason } if reason.contains("could not confirm"))
    );
    let vb = report_of(&r, HypervisorKind::VirtualBox);
    assert!(vb.notes[0].contains("timed out"));
    assert!(matches!(vb.status, DetectionStatus::Inaccessible { .. }));
    assert_eq!(
        report_of(&r, HypervisorKind::Vmware).status,
        DetectionStatus::NotPresent
    );
    let bob = report_of(&r, HypervisorKind::LibvirtSession);
    assert!(bob.scope.ends_with("of bob"));
    assert_eq!(bob.status, DetectionStatus::NotPresent);
    assert!(bob.scan_only && bob.notes.iter().any(|n| n.contains("another user's")));
    assert!(r.limitations.iter().any(|l| l.contains("timed out")));
    assert!(!r.verified_by_scan_only, "only set when verified");
}

#[tokio::test]
async fn other_users_session_is_verified_by_scan_only() {
    let files = installed(
        minimal_host().file("/proc/self/mountinfo", MOUNTS),
        &[tools::VIRSH, tools::LOGINCTL],
    );
    let cmds = FakeCommands::new()
        .ok(virsh_sys(), " Id   Name   State\n---\n")
        .ok(
            "/usr/bin/loginctl list-users --no-legend",
            "1001 bob no active\n998 vopnsense no lingering\n",
        )
        .ok(
            "/usr/bin/virsh -c qemu:///session list --all",
            " Id   Name   State\n---\n",
        );
    let r = detect_foreign_vms(&files, &cmds, &OwnVm::new(None)).await;
    assert!(r.verified && r.verified_by_scan_only && !r.fully_verified());
    let scan_only: Vec<_> = r
        .detectors
        .iter()
        .filter(|d| d.scan_only)
        .map(|d| d.scope.as_str())
        .collect();
    assert_eq!(scan_only, vec!["libvirt (qemu:///session) of bob"]);
    assert!(
        r.limitations
            .iter()
            .any(|l| l.contains("of bob: verified by the process scan only"))
    );
    // the controller's own session is queried through the CLI
    let own = r
        .detectors
        .iter()
        .find(|d| d.scope.ends_with("of vopnsense"))
        .unwrap();
    assert_eq!(own.methods, vec!["cli", "process scan"]);
}

#[tokio::test]
async fn lxd_incus_and_virtualbox_clients_avoid_side_effects() {
    let base = || {
        installed(
            minimal_host().file("/proc/self/mountinfo", MOUNTS),
            &[tools::LXC, tools::INCUS, tools::VBOXMANAGE],
        )
    };
    // daemons not running: clients not run, conclusive
    let cmds = FakeCommands::new();
    let r = detect_foreign_vms(&base(), &cmds, &OwnVm::new(None)).await;
    assert!(r.fully_verified(), "{:?}", r.detectors);
    assert!(cmds.calls().is_empty(), "{:?}", cmds.calls());
    let lxd = report_of(&r, HypervisorKind::Lxd);
    assert_eq!(lxd.methods, vec!["cli (not needed)", "process scan"]);
    assert!(lxd.notes[0].contains("does not run"));
    assert!(report_of(&r, HypervisorKind::VirtualBox).notes[0].contains("no VBoxSVC"));

    // daemons running, but the controller may not use the sockets: scan only
    let files = add_proc(base(), 50, "lxd", 1, 0, &["lxd", "--group", "lxd"]);
    let files = add_proc(
        files,
        51,
        "incusd",
        1,
        0,
        &["/usr/libexec/incus/incusd", "--group", "incus-admin"],
    )
    .file(LXD_SOCKET, "");
    let files = files.file("/proc/self/status", self_status_text(998, "996"));
    let cmds = FakeCommands::new();
    let r = detect_foreign_vms(&files, &cmds, &OwnVm::new(None)).await;
    assert!(r.verified_by_scan_only);
    assert!(cmds.calls().is_empty(), "{:?}", cmds.calls());
    for k in [HypervisorKind::Lxd, HypervisorKind::Incus] {
        let d = report_of(&r, k);
        assert!(
            d.scan_only && d.notes[0].contains("per-user socket"),
            "{d:?}"
        );
    }

    // root with the incus socket: incus runs (no VMs)
    let files = files
        .file("/proc/self/status", self_status_text(0, "0"))
        .file("/var/lib/incus/unix.socket", "");
    let cmds = FakeCommands::new().ok("/usr/bin/incus list --all-projects --format json", "[]").respond(
        "/snap/bin/lxc list --all-projects --format json",
        Ok(CommandOutput::failed(1, "Error: LXD unix socket \"/var/snap/lxd/common/lxd/unix.socket\" not accessible: permission denied")),
    );
    let r = detect_foreign_vms(&files, &cmds, &OwnVm::new(None)).await;
    assert_eq!(
        cmds.calls(),
        vec![
            "/snap/bin/lxc list --all-projects --format json",
            "/usr/bin/incus list --all-projects --format json"
        ]
    );
    assert_eq!(
        report_of(&r, HypervisorKind::Incus).methods,
        vec!["cli", "process scan"]
    );
    // root may use the LXD socket too, but the client failed: inaccessible
    assert!(matches!(
        report_of(&r, HypervisorKind::Lxd).status,
        DetectionStatus::Inaccessible { .. }
    ));
}

#[tokio::test]
async fn nested_pid_namespace_and_unreadable_entries_are_inconclusive() {
    let nested = minimal_host().file("/proc/self/mountinfo", MOUNTS).file(
        "/proc/self/status",
        "Name:\tvopnsensed\nPPid:\t0\nUid:\t998\t998\t998\t998\nNSpid:\t81234\t1\n",
    );
    let r = detect_foreign_vms(&nested, &FakeCommands::new(), &OwnVm::new(None)).await;
    assert!(!r.verified);
    assert!(
        matches!(&report_of(&r, HypervisorKind::RawProcess).status, DetectionStatus::Inaccessible { reason } if reason.contains("nested PID namespace"))
    );

    let denied = minimal_host()
        .file("/proc/self/mountinfo", MOUNTS)
        .file(
            "/proc/77/status",
            "Name:\tsomething\nPPid:\t1\nUid:\t1001\t1001\t1001\t1001\n",
        )
        .error("/proc/77/cmdline", std::io::ErrorKind::PermissionDenied);
    let r = detect_foreign_vms(&denied, &FakeCommands::new(), &OwnVm::new(None)).await;
    assert!(!r.verified);
    assert!(
        matches!(&report_of(&r, HypervisorKind::RawProcess).status, DetectionStatus::Inaccessible { reason } if reason.contains("1 process entry could not be read"))
    );
}

#[tokio::test]
async fn unreadable_proc_and_mounts() {
    let files = FakeFiles::new().file("/usr/bin/virsh", "ELF");
    let cmds = FakeCommands::new().ok(virsh_sys(), " Id   Name   State\n---\n");
    let r = detect_foreign_vms(&files, &cmds, &OwnVm::new(None)).await;
    assert!(!r.verified);
    match &report_of(&r, HypervisorKind::RawProcess).status {
        DetectionStatus::Inaccessible { reason } => {
            assert!(reason.contains("mount table unreadable"))
        }
        other => panic!("{other:?}"),
    }
    let files = FakeFiles::new().file("/proc/self/mountinfo", "garbage\n");
    let r = detect_foreign_vms(&files, &FakeCommands::new(), &OwnVm::new(None)).await;
    assert!(
        matches!(&report_of(&r, HypervisorKind::RawProcess).status, DetectionStatus::Inaccessible { reason } if reason.contains("malformed"))
    );
    let files = FakeFiles::new()
        .file("/proc/self/mountinfo", MOUNTS)
        .error("/proc", std::io::ErrorKind::PermissionDenied);
    let r = detect_foreign_vms(&files, &FakeCommands::new(), &OwnVm::new(None)).await;
    assert!(
        matches!(&report_of(&r, HypervisorKind::RawProcess).status, DetectionStatus::Inaccessible { reason } if reason.contains("cannot be listed"))
    );
}

#[tokio::test]
async fn own_vm_excluded_by_name_without_uuid() {
    let files = busy_proc(FakeFiles::new()).file("/proc/self/mountinfo", MOUNTS);
    let r = detect_foreign_vms(&files, &FakeCommands::new(), &OwnVm::new(None)).await;
    assert!(r.conflicts.iter().all(|v| v.name != "vOPNsense"));
    // CLIs are not installed: every VM comes from the scan
    assert!(
        r.conflicts
            .iter()
            .all(|v| v.source == EvidenceSource::ProcessScan
                && v.state == VmRunState::RunningOrPaused)
    );
    let sess = report_of(&r, HypervisorKind::LibvirtSession);
    assert_eq!(sess.scope, "libvirt (qemu:///session) of alice");
    // a different UUID does not exclude the same-named domain (VM-001 conflict)
    let other = OwnVm {
        name: "vOPNsense".into(),
        uuid: Some("00000000-0000-4000-8000-000000000000".into()),
    };
    let r = detect_foreign_vms(&files, &FakeCommands::new(), &other).await;
    assert!(r.conflicts.iter().any(|v| v.name == "vOPNsense"));
}

#[test]
fn kinds_and_labels() {
    assert_eq!(
        kind_of(&VmmOwner::OtherVmm("crosvm".into())),
        HypervisorKind::RawProcess
    );
    assert_eq!(kind_of(&VmmOwner::Incus), HypervisorKind::Incus);
    assert_eq!(kind_of(&VmmOwner::RawQemu).label(), "QEMU/KVM process");
    for k in [
        HypervisorKind::LibvirtSession,
        HypervisorKind::Vmware,
        HypervisorKind::Lxd,
        HypervisorKind::Multipass,
        HypervisorKind::VirtualBox,
    ] {
        assert!(!k.label().is_empty());
        assert_eq!(
            kind_of(&match k {
                HypervisorKind::LibvirtSession => VmmOwner::LibvirtSession,
                HypervisorKind::Vmware => VmmOwner::Vmware,
                HypervisorKind::Lxd => VmmOwner::Lxd,
                HypervisorKind::Multipass => VmmOwner::Multipass,
                _ => VmmOwner::VirtualBox,
            }),
            k
        );
    }
    assert_eq!(virsh_state("idle"), VmRunState::Running);
    assert_eq!(virsh_state("pmsuspended"), VmRunState::Paused);
    let e = ForeignVmEntry {
        kind: HypervisorKind::Incus,
        name: "x".into(),
        id: "x".into(),
        state: VmRunState::Running,
        owner: None,
        pid: None,
        source: EvidenceSource::Cli,
        project: Some("default".into()),
    };
    assert_eq!(
        e.shutdown_op(),
        Some(PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Incus,
            id: "x".into(),
            uri: None,
            owner: None,
            project: Some("default".into())
        })
    );
    assert_eq!(
        e.manual_shutdown_hint(),
        "shut it down manually: incus stop --project default x"
    );
    let no_project = ForeignVmEntry {
        project: None,
        ..e.clone()
    };
    assert!(
        matches!(no_project.shutdown_op(), Some(PrivOp::ShutdownForeignVm { project: Some(p), .. }) if p == "default")
    );
    let bad_project = ForeignVmEntry {
        project: Some("a b".into()),
        ..e.clone()
    };
    assert_eq!(
        bad_project.shutdown_op(),
        None,
        "a project the helper rejects gets no op"
    );
    let lxd_scan = ForeignVmEntry {
        kind: HypervisorKind::Lxd,
        source: EvidenceSource::ProcessScan,
        project: None,
        ..e.clone()
    };
    assert_eq!(
        lxd_scan.shutdown_op(),
        None,
        "the QEMU name is not the instance name"
    );
    assert_eq!(
        lxd_scan.manual_shutdown_hint(),
        "shut down x manually with LXD"
    );
    let lxd_default = ForeignVmEntry {
        source: EvidenceSource::Cli,
        project: Some("default".into()),
        ..lxd_scan
    };
    assert!(lxd_default.shutdown_op().is_some());
}
