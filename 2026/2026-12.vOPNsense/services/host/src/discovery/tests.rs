//! Requirements: PRE-001, PRE-002, DEV-001, VM-002, QUAL-001, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4258e3a7-77a7-4099-a950-90328e9b1d85
//!
//! End-to-end discovery over a fake Ubuntu 26.04 appliance (fixture files
//! and canned command outputs), including the golden inventory JSON.

use std::collections::BTreeMap;
use std::sync::Arc;

use super::*;
use crate::hypervisors::procscan::tests::busy_proc;
use crate::nics::tests::{appliance_files, appliance_probe};
use crate::prereq::PlanOptions;
use crate::source::{CommandError, CommandOutput, FakeCommands, FakeFiles};
use crate::storage::FakeFsStats;
use vop_contracts::privileged::PrivOp;

/// Fixture text, embedded at compile time (Bazel: compile_data).
macro_rules! fixture {
    ($name:literal) => {
        include_str!(concat!("../../tests/fixtures/", $name))
    };
}

fn host_files() -> FakeFiles {
    appliance_files()
        .file("/etc/os-release", fixture!("os-release.ubuntu-26.04"))
        .file("/proc/sys/kernel/arch", "x86_64\n")
        .file("/proc/sys/kernel/osrelease", "7.0.0-48-generic\n")
        .file("/proc/cpuinfo", fixture!("cpuinfo.amd-ryzen"))
        .file("/proc/meminfo", fixture!("meminfo.32g"))
        .file("/proc/self/mountinfo", fixture!("mountinfo.desktop"))
        .file("/dev/kvm", "")
        .dir("/sys/module/kvm_amd")
        .file("/sys/module/kvm_amd/parameters/nested", "1\n")
        .dir("/sys/kernel/iommu_groups/0")
        .file("/sys/block/nvme0n1/size", "2000409264\n")
        .file("/sys/block/nvme0n1/queue/rotational", "0\n")
        .file(
            "/sys/block/nvme0n1/device/model",
            "KINGSTON OM8TAP41024K1-A00\n",
        )
        .file("/sys/block/nvme0n1/wwid", "eui.0026b7683c5a1e25\n")
        .file("/sys/block/loop0/size", "8\n")
}

fn host_commands() -> FakeCommands {
    let dpkg = format!(
        "/usr/bin/dpkg-query -W --showformat={}",
        crate::packages::DPKG_SHOWFORMAT
    );
    let apt = format!(
        "/usr/bin/apt-cache policy {}",
        crate::packages::required_packages()
            .iter()
            .map(|r| r.name.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    );
    let systemctl = format!(
        "/usr/bin/systemctl show {} {}",
        crate::services::SHOW_PROPERTIES,
        crate::services::QUERIED_UNITS.join(" ")
    );
    FakeCommands::new()
        .ok("/usr/bin/ip -j addr show", fixture!("ip-addr.json"))
        .ok(
            "/usr/bin/ip -j route show default",
            fixture!("ip-route-default.json"),
        )
        .ok("/usr/bin/ip -j -6 route show default", "[]\n")
        .ok("/usr/sbin/ethtool enp3s0", fixture!("ethtool.enp3s0"))
        .ok(
            "/usr/sbin/ethtool enp5s0f0np0",
            fixture!("ethtool.enp5s0f0np0"),
        )
        .ok("/usr/sbin/ethtool -k enp3s0", fixture!("ethtool-k.enp3s0"))
        .ok(
            "/usr/sbin/ethtool -k enp5s0f0np0",
            fixture!("ethtool-k.enp5s0f0np0"),
        )
        .ok("/usr/sbin/ethtool -k enp5s0f1np1", "garbage\n")
        .respond(
            "/usr/sbin/ethtool -k enp4s0",
            Ok(CommandOutput::failed(
                75,
                "netlink error: no device matches name",
            )),
        )
        .respond(
            "/usr/sbin/ethtool enp4s0",
            Ok(CommandOutput::failed(
                75,
                "netlink error: no device matches name",
            )),
        )
        .ok(&dpkg, fixture!("dpkg-query.fresh-server"))
        .ok(&apt, fixture!("apt-cache-policy.fresh-server"))
        .ok(&systemctl, fixture!("systemctl-show.txt"))
}

fn discovery(files: FakeFiles, cmds: FakeCommands) -> (HostDiscovery, Arc<FakeCommands>) {
    let cmds = Arc::new(cmds);
    let d = HostDiscovery::new(HostDeps {
        files: Arc::new(files),
        commands: cmds.clone(),
        fs_stats: Arc::new(FakeFsStats::new().with("/", 1_000_000_000_000, 400_000_000_000)),
        nic_probe: Arc::new(appliance_probe()),
    });
    (d, cmds)
}

#[tokio::test]
async fn gate_passes_on_fixture_host() {
    let (d, cmds) = discovery(host_files(), FakeCommands::new());
    let g = d.gate().await;
    assert!(g.passed, "{:?}", g.reasons());
    assert!(
        cmds.calls().is_empty(),
        "arch comes from /proc/sys/kernel/arch"
    );
    assert_eq!(d.kvm().nested, Some(true));
    assert!(d.iommu());
}

#[tokio::test]
async fn gate_fails_actionably_and_uses_uname_fallback() {
    let files = FakeFiles::new()
        .file("/usr/lib/os-release", fixture!("os-release.ubuntu-24.04"))
        .file("/proc/cpuinfo", "processor\t: 0\nflags\t\t: fpu sse2\n");
    let (d, cmds) = discovery(
        files,
        FakeCommands::new().ok("/usr/bin/uname -m", "x86_64\n"),
    );
    let g = d.gate().await;
    assert!(!g.passed);
    let failed: Vec<_> = g.failures().iter().map(|c| c.id).collect();
    use crate::os::GateCheckId::*;
    assert_eq!(
        failed,
        vec![OsVersion, CpuVirtualization, KvmDevice, KvmModule]
    );
    assert!(g.failures().iter().all(|c| !c.remedy.is_empty()));
    assert_eq!(cmds.calls(), vec!["/usr/bin/uname -m"]);
    let (d, _) = discovery(FakeFiles::new(), FakeCommands::new());
    let g = d.gate().await;
    assert!(g.failures().len() == 6);
    assert!(d.kernel().is_none() && d.arch().await.is_none());
}

#[tokio::test]
async fn prerequisites_on_fresh_server() {
    let (d, _) = discovery(host_files(), host_commands());
    let r = d.prerequisites(&crate::packages::required_packages()).await;
    assert!(r.blocks_activation());
    assert!(r.candidates_known);
    let plan = r.install_plan(PlanOptions::default()).unwrap();
    let PrivOp::InstallPackages { names } = &plan else {
        panic!()
    };
    // ovmf is missing too but optional with the default BIOS boot; pkexec
    // is a separate package that a fresh server does not have.
    assert_eq!(names.len(), 6);
    assert!(names.contains(&"pkexec".to_owned()));
    assert!(!names.contains(&"ovmf".to_owned()));
    let uefi = d
        .prerequisites(&crate::packages::required_packages_for(
            crate::packages::GuestFirmware::Uefi,
        ))
        .await;
    let Some(PrivOp::InstallPackages { names }) = uefi.install_plan(PlanOptions::default()) else {
        panic!()
    };
    assert_eq!(names.len(), 7);
    assert!(names.contains(&"ovmf".to_owned()));
    // masked networkd from the fixture is blocking
    assert!(
        r.conditions
            .iter()
            .any(|c| c.id == "service.networkd_masked" && c.blocking)
    );
    assert!(r.notes.is_empty(), "{:?}", r.notes);
}

#[tokio::test]
async fn prerequisites_when_tools_fail() {
    let cmds = FakeCommands::new();
    let (d, _) = discovery(host_files(), cmds);
    let r = d.prerequisites(&crate::packages::required_packages()).await;
    assert!(r.blocks_activation());
    assert!(!r.candidates_known);
    assert!(
        r.notes
            .iter()
            .any(|n| n.contains("dpkg-query is not installed"))
    );
    let bad = vec![crate::packages::RequiredPackage {
        name: "Bad Name".into(),
        blocking: true,
        min_version: None,
        purpose: String::new(),
    }];
    assert!(matches!(
        d.apt_candidates(&["Bad Name".into()]).await,
        Err(HostError::InvalidArgument(_))
    ));
    let r = d.prerequisites(&bad).await;
    assert_eq!(r.packages.len(), 1);
}

#[tokio::test]
async fn nics_merge_everything() {
    let (d, _) = discovery(host_files(), host_commands());
    let (nics, errors) = d.nics(true).await.unwrap();
    assert!(errors.is_empty(), "{errors:?}");
    let get = |n: &str| nics.iter().find(|x| x.name == n).unwrap();
    assert_eq!(get("enp3s0").max_link_speed_mbps, Some(2500));
    assert_eq!(get("enp5s0f0np0").max_link_speed_mbps, Some(25000));
    assert!(get("enp4s0").default_route);
    assert!(
        get("enp4s0")
            .notes
            .iter()
            .any(|n| n.contains("link modes unavailable"))
    );
    assert!(
        get("enx001122334455")
            .notes
            .iter()
            .any(|n| n.contains("link modes unavailable"))
    );
    assert_eq!(
        get("enp5s0f1np1").identity.as_ref().unwrap().stable_id(),
        "pci:0000:05:00.1+b8:ce:f6:10:20:31"
    );
    // offloads (QUAL-001)
    assert_eq!(
        get("enp3s0").offloads.get("generic-receive-offload"),
        Some(&true)
    );
    assert_eq!(
        get("enp5s0f0np0").offloads.get("tcp-segmentation-offload"),
        Some(&true)
    );
    let off_note = |n: &str| {
        get(n)
            .notes
            .iter()
            .any(|x| x.contains("offload settings unavailable"))
    };
    assert!(off_note("enp4s0") && off_note("enp5s0f1np1") && off_note("enx001122334455"));
    // iproute2 failures are collection errors, sysfs is mandatory
    let (d, _) = discovery(
        host_files(),
        FakeCommands::new().ok("/usr/bin/ip -j addr show", "{bad"),
    );
    let (_, errors) = d.nics(false).await.unwrap();
    let comps: Vec<_> = errors.iter().map(|e| e.component.as_str()).collect();
    assert_eq!(comps, vec!["addresses", "routes", "routes"]);
    let (d, _) = discovery(FakeFiles::new(), FakeCommands::new());
    assert!(matches!(d.nics(false).await, Err(HostError::Io { .. })));
}

#[tokio::test]
async fn bad_interface_name_is_not_passed_to_ethtool() {
    let files = FakeFiles::new()
        .link(
            "/sys/class/net/-evil",
            "../../devices/pci0000:00/0000:00:03.1/0000:03:00.0/net/-evil",
        )
        .dir("/sys/class/net/-evil/device")
        .file("/sys/class/net/-evil/type", "1\n");
    let (d, cmds) = discovery(files, FakeCommands::new());
    let (nics, _) = d.nics(true).await.unwrap();
    assert!(nics[0].notes.iter().any(|n| n.contains("not queried")));
    assert!(!cmds.calls().iter().any(|c| c.contains("ethtool")));
}

fn golden_path() -> String {
    concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/golden/inventory.appliance.json"
    )
    .to_owned()
}

#[tokio::test]
async fn full_inventory_matches_golden() {
    let files = busy_proc(host_files());
    let mut cmds = host_commands();
    cmds = cmds.respond(
        "/usr/bin/virsh -c qemu:///system list --all",
        Err(CommandError::Io {
            program: "virsh".into(),
            message: "x".into(),
        }),
    );
    let (d, _) = discovery(files, cmds);
    let req = InventoryRequest::full(
        UtcTimestamp(1_765_670_400_000),
        Some("/var/lib/vopnsense".into()),
        OwnVm::new(None),
    );
    let inv = d.inventory(&req).await;
    assert!(inv.gate.passed);
    assert!(inv.errors.is_empty(), "{:?}", inv.errors);
    assert_eq!(inv.cpu.as_ref().unwrap().threads, 4);
    assert_eq!(inv.package_version("ethtool"), Some("1:6.19-1"));
    assert_eq!(inv.package_version("ppp"), None);
    let rr = inv.runtime_root.as_ref().unwrap();
    assert_eq!(
        (rr.mount_point.as_str(), rr.fs_type.as_str()),
        ("/", "ext4")
    );
    let ex = inv.hypervisors.as_ref().unwrap();
    assert!(!ex.verified && !ex.conflicts.is_empty());

    // semantic checks on the API view
    let mut roles = BTreeMap::new();
    roles.insert(
        "pci:0000:04:00.0+38:05:25:36:a6:86".to_owned(),
        "wan".to_owned(),
    );
    let api = inv.to_api(&roles);
    assert_eq!(api.os, "Ubuntu 26.04.1 LTS");
    assert_eq!(api.kernel, "7.0.0-48-generic");
    assert_eq!(api.cpus, 4);
    assert!(api.kvm && api.iommu);
    assert_eq!(api.fs_free, Some(vop_domain::Bytes(400_000_000_000)));
    assert_eq!(api.nics.len(), 6, "physical NICs only");
    assert_eq!(
        api.nics
            .iter()
            .find(|n| n.identity.name == "enp4s0")
            .unwrap()
            .role
            .as_deref(),
        Some("wan")
    );

    // golden JSON (regenerate with UPDATE_GOLDEN=1)
    let json = serde_json::to_string_pretty(&inv).unwrap() + "\n";
    if std::env::var_os("UPDATE_GOLDEN").is_some() {
        std::fs::create_dir_all(concat!(env!("CARGO_MANIFEST_DIR"), "/tests/golden")).unwrap();
        std::fs::write(golden_path(), &json).unwrap();
    }
    let golden = include_str!("../../tests/golden/inventory.appliance.json");
    assert_eq!(
        json, golden,
        "inventory JSON differs from the golden file (UPDATE_GOLDEN=1 regenerates it)"
    );
    let back: HostInventory = serde_json::from_str(golden).unwrap();
    assert_eq!(back, inv);

    // qualification profile
    let p = inv.qualification_profile();
    assert_eq!(p.items["cpu.model"], "AMD Ryzen 9 9955HX 16-Core Processor");
    assert_eq!(
        p.items["nic.pci:0000:03:00.0+38:05:25:36:a6:85.max_speed_mbps"],
        "2500"
    );
    assert_eq!(
        p.items["nic.pci:0000:03:00.0+38:05:25:36:a6:85.model"],
        "Realtek Semiconductor Co., Ltd. RTL8125 2.5GbE Controller"
    );
    assert_eq!(
        p.items["nic.pci:0000:03:00.0+38:05:25:36:a6:85.subsystem"],
        "0x1462:0x7d78"
    );
    assert!(
        p.items["nic.pci:0000:03:00.0+38:05:25:36:a6:85.offloads"]
            .contains("generic-receive-offload=on")
    );
    assert!(
        p.items.contains_key("disk.wwid:eui.0026b7683c5a1e25"),
        "disks keyed by a stable ID"
    );
    assert!(!p.items.keys().any(|k| k.starts_with("disk.nvme")));
    assert_eq!(p.fingerprint().len(), 64);
    let mut changed = p.clone();
    changed
        .items
        .insert("kernel".into(), "7.0.0-50-generic".into());
    changed.items.remove("iommu");
    changed.items.insert("new".into(), "x".into());
    let c = changed.changes_since(&p);
    let keys: Vec<_> = c.iter().map(|x| x.key.as_str()).collect();
    assert_eq!(keys, vec!["iommu", "kernel", "new"]);
    assert_ne!(changed.fingerprint(), p.fingerprint());
    assert!(p.changes_since(&p).is_empty());
}

#[tokio::test]
async fn inventory_on_empty_host_reports_errors() {
    let (d, _) = discovery(FakeFiles::new(), FakeCommands::new());
    let req = InventoryRequest {
        collected_at: UtcTimestamp(0),
        runtime_root: Some("/x".into()),
        hypervisors: None,
        link_modes: false,
    };
    let inv = d.inventory(&req).await;
    let comps: Vec<_> = inv.errors.iter().map(|e| e.component.as_str()).collect();
    assert_eq!(
        comps,
        vec![
            "os",
            "cpu",
            "memory",
            "nics",
            "filesystems",
            "block_devices",
            "packages",
            "services"
        ]
    );
    assert!(inv.runtime_root.is_none() && inv.hypervisors.is_none());
    let api = inv.to_api(&BTreeMap::new());
    assert_eq!(
        (api.os.as_str(), api.kernel.as_str(), api.cpus),
        ("unknown", "unknown", 0)
    );
    assert!(api.fs_total.is_none());
    assert!(inv.qualification_profile().items.contains_key("os"));
}

#[test]
fn deps_debug() {
    let (d, _) = discovery(FakeFiles::new(), FakeCommands::new());
    assert!(format!("{d:?}").contains("HostDeps"));
}
