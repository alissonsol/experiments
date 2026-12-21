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
    let files = appliance_files()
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
        // partitions with their udev record (filesystem and GPT type)
        .file("/sys/block/nvme0n1/nvme0n1p1/partition", "1\n")
        .file("/sys/block/nvme0n1/nvme0n1p1/size", "2097152\n")
        .file("/sys/block/nvme0n1/nvme0n1p1/dev", "259:1\n")
        .file(
            "/run/udev/data/b259:1",
            "E:ID_FS_TYPE=vfat\nE:ID_PART_ENTRY_TYPE=c12a7328-f81f-11d2-ba4b-00a0c93ec93b\n",
        )
        .file("/sys/block/nvme0n1/nvme0n1p2/partition", "2\n")
        .file("/sys/block/nvme0n1/nvme0n1p2/size", "1994000000\n")
        .file("/sys/block/nvme0n1/nvme0n1p2/dev", "259:2\n")
        .file(
            "/run/udev/data/b259:2",
            "E:ID_FS_TYPE=LVM2_member\nE:ID_PART_ENTRY_TYPE=0fc63daf-8483-4772-8e79-3d69d8477de4\n",
        );
    // the MS-A2's host firewall (ufw installed, ENABLED=no; user.rules is
    // root 0640), forwarding, network management, sockets and platform
    let files = files
        .file(crate::firewall::UFW_CONF, fixture!("ufw.conf.ms-a2"))
        .file(crate::firewall::UFW_DEFAULTS, fixture!("default-ufw.ms-a2"))
        .error(
            crate::firewall::UFW_USER_RULES,
            std::io::ErrorKind::PermissionDenied,
        )
        .file(
            crate::firewall::NFTABLES_CONF,
            fixture!("nftables.conf.ms-a2"),
        )
        .file("/proc/net/tcp", fixture!("proc-net-tcp.ms-a2"))
        .file("/proc/net/tcp6", fixture!("proc-net-tcp6.ms-a2"))
        .file("/proc/net/udp", fixture!("proc-net-udp.ms-a2"))
        .file("/proc/net/udp6", fixture!("proc-net-udp6.ms-a2"));
    // SMBIOS entry types of the MS-A2: no IPMI (38), no Redfish (42)
    let files = [0, 1, 2, 4, 7, 9, 16, 17, 32, 127]
        .iter()
        .fold(files, |f, t| {
            f.dir(&format!("/sys/firmware/dmi/entries/{t}-0"))
        });
    let files = crate::forwarding::tests::ms_a2_files(files);
    let files = crate::netmgmt::tests::ms_a2_files(files);
    crate::platform::tests::ms_a2_files(files)
}

/// `systemctl show` output with `unit` switched to `active`.
fn show_with_active(unit: &str) -> String {
    let text = fixture!("systemctl-show.txt");
    text.split("\n\n")
        .map(|block| {
            if block.starts_with(&format!("Id={unit}\n")) {
                format!(
                    "Id={unit}\nLoadState=loaded\nActiveState=active\nSubState=running\nUnitFileState=enabled"
                )
            } else {
                block.to_owned()
            }
        })
        .collect::<Vec<_>>()
        .join("\n\n")
}

/// `systemctl show` output with `unit` switched to `inactive`.
fn show_with_inactive(unit: &str) -> String {
    show_with_active(unit).replace(
        &format!("Id={unit}\nLoadState=loaded\nActiveState=active\nSubState=running"),
        &format!("Id={unit}\nLoadState=loaded\nActiveState=inactive\nSubState=dead"),
    )
}

fn systemctl_display() -> String {
    format!(
        "/usr/bin/systemctl show {} {}",
        crate::services::SHOW_PROPERTIES,
        crate::services::QUERIED_UNITS.join(" ")
    )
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
    let systemctl = systemctl_display();
    let gone = || {
        Ok(CommandOutput::failed(
            75,
            "netlink error: no device matches name",
        ))
    };
    let c = FakeCommands::new()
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
        .respond(
            "/usr/sbin/ethtool --show-priv-flags enp3s0",
            Ok(CommandOutput::failed(
                1,
                "netlink error: Operation not supported",
            )),
        )
        .ok(
            "/usr/sbin/ethtool --show-priv-flags enp5s0f0np0",
            fixture!("ethtool-priv-flags.enp5s0f0np0"),
        )
        .respond("/usr/sbin/ethtool --show-priv-flags enp4s0", gone())
        .ok("/usr/sbin/ethtool -i enp3s0", fixture!("ethtool-i.enp3s0"))
        .ok(
            "/usr/sbin/ethtool -i enp5s0f0np0",
            fixture!("ethtool-i.enp5s0f0np0"),
        )
        .respond("/usr/sbin/ethtool -i enp4s0", gone())
        .ok(&dpkg, fixture!("dpkg-query.fresh-server"))
        .ok(&apt, fixture!("apt-cache-policy.fresh-server"))
        .ok(&systemctl, fixture!("systemctl-show.txt"));
    let c = crate::forwarding::tests::ms_a2_commands(c);
    let c = crate::netmgmt::tests::ms_a2_commands(c);
    crate::platform::tests::busctl_ok(c)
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
async fn ipv6_default_does_not_prove_ipv4_recovery() {
    let cmds = host_commands().ok(
        "/usr/bin/ip -j -6 route show default",
        r#"[{"dst":"default","dev":"wlp6s0"}]"#,
    );
    let (d, _) = discovery(host_files(), cmds);
    let (nics, errors) = d.nics(false).await.expect("NICs");
    assert!(errors.is_empty(), "{errors:?}");
    let wifi = nics.iter().find(|n| n.name == "wlp6s0").expect("Wi-Fi");
    assert!(wifi.default_route);
    assert_eq!(wifi.default_ipv4_route, Some(false));
    assert_eq!(
        nics.iter()
            .find(|n| n.name == "enp4s0")
            .expect("WAN")
            .default_ipv4_route,
        Some(true)
    );
}

#[tokio::test]
async fn nics_merge_everything() {
    let (d, _) = discovery(host_files(), host_commands());
    let (nics, errors) = d.nics(true).await.unwrap();
    assert!(errors.is_empty(), "{errors:?}");
    let get = |n: &str| nics.iter().find(|x| x.name == n).unwrap();
    assert_eq!(get("enp3s0").max_link_speed_mbps, Some(2500));
    assert_eq!(get("enp5s0f0np0").max_link_speed_mbps, Some(10000));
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
    // X710: fixed VLAN filter, private flags, firmware (QUAL-001, HW-02)
    let x710 = get("enp5s0f0np0");
    assert!(x710.fixed_offloads.contains("rx-vlan-filter"));
    assert_eq!(x710.private_flags.get("disable-fw-lldp"), Some(&false));
    assert_eq!(
        x710.firmware_version.as_deref(),
        Some("9.20 0x8000d8c5 1.3602.0")
    );
    // r8169 has no private flags: EOPNOTSUPP is not worth a note
    assert!(get("enp3s0").private_flags.is_empty());
    assert!(
        !get("enp3s0")
            .notes
            .iter()
            .any(|n| n.contains("private flags"))
    );
    assert_eq!(
        get("enp3s0").firmware_version.as_deref(),
        Some("rtl8125b-2_0.0.2 07/13/20")
    );
    assert!(
        get("enp4s0")
            .notes
            .iter()
            .any(|n| n.contains("private flags unavailable"))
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
    // QUAL-001 evidence: the advisories of the inventory, the profile and
    // its fingerprint, and the network management facts of each NIC.
    assert_eq!(api.advisories, inv.advisories(&roles));
    let profile = inv.qualification_profile();
    assert_eq!(api.qualification_fingerprint, profile.fingerprint());
    assert_eq!(api.qualification_fingerprint.len(), 64);
    assert_eq!(api.qualification_profile, profile.items);
    assert!(api.qualification_profile.contains_key("system.firmware"));
    let enp4s0 = api
        .nics
        .iter()
        .find(|n| n.identity.name == "enp4s0")
        .unwrap();
    let host_enp4s0 = inv.nics.iter().find(|n| n.name == "enp4s0").unwrap();
    assert_eq!(enp4s0.networkd_file, host_enp4s0.networkd_file);
    assert_eq!(enp4s0.nm_state, host_enp4s0.nm_state);
    assert_eq!(enp4s0.nm_connection, host_enp4s0.nm_connection);
    assert_eq!(enp4s0.master, host_enp4s0.master);

    // advisories that need the full inventory (ethtool, runtime root)
    {
        use vop_contracts::api::HostAdvisoryLevel::{Note, Warning};
        let ids = |a: &[vop_contracts::api::HostAdvisory]| {
            a.iter()
                .map(|x| (x.level, x.id.clone(), x.subject.clone().unwrap_or_default()))
                .collect::<Vec<_>>()
        };
        let no_roles = inv.advisories(&BTreeMap::new());
        assert_eq!(
            ids(&no_roles),
            vec![
                (Note, "nic.fw_lldp".into(), "enp5s0f0np0".into()),
                (Note, "nic.vlan_filter_fixed".into(), "enp5s0f0np0".into()),
                (
                    Note,
                    "storage.runtime_root_shared".into(),
                    "/var/lib/vopnsense".into()
                ),
            ]
        );
        assert!(no_roles[2].message.contains("/home, /root"));
        let mut lan = roles.clone();
        lan.insert(
            "pci:0000:05:00.0+b8:ce:f6:10:20:30".to_owned(),
            "lan".to_owned(),
        );
        let with_lan = inv.advisories(&lan);
        assert_eq!(
            ids(&with_lan)[0],
            (
                Warning,
                "nic.vlan_filter_fixed".into(),
                "enp5s0f0np0".into()
            )
        );
        assert!(with_lan[0].message.contains("this is the LAN NIC"));
        // r8169 has rx-vlan-filter off [fixed]: nothing
        assert!(
            !with_lan
                .iter()
                .any(|a| a.subject.as_deref() == Some("enp3s0"))
        );
    }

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
    let x710 = "nic.pci:0000:05:00.0+b8:ce:f6:10:20:30";
    assert!(p.items[&format!("{x710}.private_flags")].contains("disable-fw-lldp=off"));
    assert_eq!(
        p.items[&format!("{x710}.firmware")],
        "9.20 0x8000d8c5 1.3602.0"
    );
    assert_eq!(
        p.items["system.model"],
        "Micro Computer (HK) Tech Limited MS-A2 1.0"
    );
    assert_eq!(
        p.items["system.firmware"],
        "American Megatrends International, LLC. 1.02 06/16/2025"
    );
    assert_eq!(p.items["power.scaling_driver"], "amd-pstate-epp");
    assert_eq!(p.items["power.governor"], "powersave");
    assert_eq!(p.items["power.profile"], "balanced");
    assert_eq!(
        p.items["boot.grub"],
        "default=0 timeout=0 style=hidden recordfail=unset"
    );
    assert_eq!(p.items["boot.efi_first"], "Ubuntu");
    assert_eq!(p.items["boot.other_os"], "");
    assert_eq!(p.items["host.network_services"], "avahi-daemon");
    assert_eq!(p.items["host.wifi_up"], "");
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
async fn runtime_root_on_its_own_filesystem_shares_nothing() {
    // The MS-A2 since the 2026-12-16 reinstall: the runtime root on its
    // own volume. The fixture's separate mount is `/srv/vm data` (xfs,
    // 259:5); `/home` and `/root` are on `/` (259:4).
    let req = |root: &str| InventoryRequest {
        collected_at: UtcTimestamp(0),
        runtime_root: Some(root.into()),
        hypervisors: None,
        link_modes: false,
    };
    let (d, _) = discovery(host_files(), host_commands());
    let inv = d.inventory(&req("/srv/vm data/vopnsense")).await;
    let rr = inv.runtime_root.as_ref().expect("runtime root");
    assert_eq!(
        (
            rr.mount_point.as_str(),
            rr.fs_type.as_str(),
            rr.source.as_str()
        ),
        ("/srv/vm data", "xfs", "/dev/nvme0n1p5")
    );
    assert!(rr.shared_with.is_empty(), "{:?}", rr.shared_with);
    assert!(
        inv.advisories(&BTreeMap::new())
            .iter()
            .all(|a| a.id != "storage.runtime_root_shared")
    );
    // A bind mount of `/` (`/mnt/bind`, same device 259:4) is a different
    // mount point on the same filesystem: shared.
    let inv = d.inventory(&req("/mnt/bind/vopnsense")).await;
    let rr = inv.runtime_root.as_ref().expect("runtime root");
    assert_eq!(rr.mount_point, "/mnt/bind");
    assert_eq!(rr.shared_with, vec!["/home", "/root"]);
    assert!(
        inv.advisories(&BTreeMap::new())
            .iter()
            .any(|a| a.id == "storage.runtime_root_shared")
    );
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
    assert!(api.advisories.is_empty());
    assert_eq!(
        api.qualification_fingerprint,
        inv.qualification_profile().fingerprint()
    );
}

#[tokio::test]
async fn host_check_uses_cheap_facts_only() {
    use vop_contracts::api::HostAdvisoryLevel::{Note, Warning};
    let (d, cmds) = discovery(host_files(), host_commands());
    let c = d.host_check(&BTreeMap::new()).await;
    assert!(c.notes.is_empty(), "{:?}", c.notes);
    // The MS-A2 as captured on 2026-12-16 (networkd masked in this
    // fixture), no configuration yet.
    let ids: Vec<_> = c
        .advisories
        .iter()
        .map(|a| (a.level, a.id.as_str(), a.subject.as_deref()))
        .collect();
    assert_eq!(
        ids,
        vec![
            (
                Warning,
                "desktop.network_service",
                Some("avahi-daemon.service")
            ),
            (Warning, "forwarding.ipv4_on", None),
            (
                Warning,
                "forwarding.libvirt_network.default",
                Some("default")
            ),
            (Note, "access.admin_interfaces", None),
            (Note, "access.oob_console", None),
            (Note, "access.session", Some("enp4s0")),
            (Note, "access.session", Some("enp4s0")),
            (Note, "boot.grub", None),
            (
                Note,
                "desktop.network_service",
                Some("cups-browsed.service")
            ),
            (Note, "desktop.network_service", Some("cups.service")),
            (Note, "desktop.service", Some("ModemManager.service")),
            (Note, "desktop.service", Some("bluetooth.service")),
            (Note, "firewall.ufw", Some("ufw")),
            (Note, "memory.oomd", Some("systemd-oomd.service")),
            (Note, "network.initrd_networkd", None),
            (Note, "power.profile", None),
        ]
    );
    assert!(c.advisories.iter().all(|a| !a.ack_required));
    let calls = cmds.calls();
    assert!(
        calls.iter().all(|x| !x.contains("ethtool")),
        "no ethtool: {calls:?}"
    );
    assert_eq!(
        calls
            .iter()
            .filter(|x| x.starts_with(crate::source::tools::SYSTEMCTL))
            .count(),
        1
    );
    // libvirtd, NetworkManager and power-profiles-daemon run; networkd is
    // masked, so networkctl is not asked.
    for prefix in [
        "/usr/bin/virsh -r -c qemu:///system net-list",
        "/usr/bin/nmcli ",
        "/usr/bin/busctl --system --auto-start=no ",
    ] {
        assert!(calls.iter().any(|x| x.starts_with(prefix)), "{prefix}");
    }
    assert!(!calls.iter().any(|x| x.contains("networkctl")));
    // With roles, the session on the WAN NIC needs an acknowledgement.
    let mut roles = BTreeMap::new();
    roles.insert(
        "pci:0000:04:00.0+38:05:25:36:a6:86".to_owned(),
        "wan".to_owned(),
    );
    let c = d.host_check(&roles).await;
    assert!(
        c.advisories
            .iter()
            .any(|a| a.id == "access.role_nic_session" && a.ack_required)
    );

    // Unreadable facts become notes, never advisories.
    let (d, cmds) = discovery(FakeFiles::new(), FakeCommands::new());
    let c = d.host_check(&BTreeMap::new()).await;
    assert!(c.advisories.is_empty(), "{:?}", c.advisories);
    let prefixes: Vec<_> = c
        .notes
        .iter()
        .map(|n| n.split(':').next().unwrap_or_default())
        .collect();
    assert_eq!(
        prefixes,
        vec![
            "network interfaces",
            "systemd unit state",
            "memory",
            "block devices (other operating systems not checked)"
        ],
        "{:?}",
        c.notes
    );
    // sysfs failed before iproute2, and no unit is known to run: only
    // systemctl was asked (no virsh, networkctl, nmcli or busctl)
    assert_eq!(cmds.calls().len(), 1, "{:?}", cmds.calls());
}

#[tokio::test]
async fn host_check_asks_networkctl_only_while_networkd_runs() {
    use vop_contracts::api::HostAdvisoryLevel::Warning;
    // The MS-A2 as it really is: networkd and NetworkManager both active.
    let cmds = host_commands().ok(
        &systemctl_display(),
        show_with_active("systemd-networkd.service"),
    );
    let (d, cmds) = discovery(host_files(), cmds);
    let c = d.host_check(&BTreeMap::new()).await;
    assert!(c.notes.is_empty(), "{:?}", c.notes);
    let dual: Vec<_> = c
        .advisories
        .iter()
        .filter(|a| a.id == "network.dual_managed")
        .collect();
    let subjects: Vec<_> = dual.iter().map(|a| a.subject.as_deref()).collect();
    assert_eq!(subjects, vec![Some("enp3s0"), Some("enp4s0")]);
    assert!(dual.iter().all(|a| a.level == Warning));
    assert!(
        dual[1]
            .remedy
            .as_deref()
            .is_some_and(|r| r.contains("dracut"))
    );
    assert!(
        !c.advisories
            .iter()
            .any(|a| a.id == "network.initrd_networkd"),
        "folded into the dual-managed warning"
    );
    assert!(cmds.calls().iter().any(|x| x.contains("networkctl")));

    // libvirtd and power-profiles-daemon stopped: neither virsh (the
    // libvirt state files are read instead) nor busctl, so nothing is
    // started by asking.
    let show = show_with_inactive("libvirtd.service");
    let show = show.replace(
        "Id=power-profiles-daemon.service\nLoadState=loaded\nActiveState=active",
        "Id=power-profiles-daemon.service\nLoadState=loaded\nActiveState=inactive",
    );
    let (d, cmds) = discovery(host_files(), host_commands().ok(&systemctl_display(), show));
    let c = d.host_check(&BTreeMap::new()).await;
    assert!(c.notes.is_empty(), "{:?}", c.notes);
    let calls = cmds.calls();
    assert!(
        !calls
            .iter()
            .any(|x| x.contains("virsh") || x.contains("busctl")),
        "{calls:?}"
    );
    // the autostart link and the runtime state file still show the
    // network
    assert!(
        c.advisories
            .iter()
            .any(|a| a.id == "forwarding.libvirt_network.default")
    );
    let p = c
        .advisories
        .iter()
        .find(|a| a.id == "power.profile")
        .unwrap();
    assert!(!p.message.contains("profile balanced"));
}

#[tokio::test]
async fn managed_nics_add_the_network_managers_without_ethtool() {
    let manager_fields = |nics: &[HostNic]| {
        nics.iter()
            .filter(|n| n.is_physical())
            .map(|n| {
                (
                    n.name.clone(),
                    n.networkd_file.clone(),
                    n.nm_state.clone(),
                    n.nm_connection.clone(),
                    n.master.clone(),
                )
            })
            .collect::<Vec<_>>()
    };
    let req = InventoryRequest::full(UtcTimestamp(1_765_670_400_000), None, OwnVm::new(None));
    // NetworkManager only (networkd masked in this fixture), then both
    // active as on the MS-A2: the same facts as the full inventory.
    for cmds in [
        host_commands(),
        host_commands().ok(
            &systemctl_display(),
            show_with_active("systemd-networkd.service"),
        ),
    ] {
        let (d, calls) = discovery(host_files(), cmds);
        let (nics, errors) = d.managed_nics().await.unwrap();
        assert!(errors.is_empty(), "{errors:?}");
        assert!(
            calls.calls().iter().all(|x| !x.contains("ethtool")),
            "{:?}",
            calls.calls()
        );
        let inv = d.inventory(&req).await;
        assert_eq!(manager_fields(&nics), manager_fields(&inv.nics));
        // Both planned role NICs (HW-01: WAN enp4s0, LAN enp3s0) have an
        // active netplan connection, so draft validation warns for both.
        for name in ["enp4s0", "enp3s0"] {
            let n = nics.iter().find(|n| n.name == name).unwrap();
            assert_eq!(n.nm_state.as_deref(), Some("connected"), "{name}");
            assert_eq!(
                n.nm_connection.as_deref(),
                Some(format!("netplan-{name}").as_str()),
                "{name}"
            );
        }
    }
    // Unit states unreadable: the NIC list still comes back, without the
    // network-manager fields.
    let (d, _) = discovery(host_files(), FakeCommands::new());
    let (nics, errors) = d.managed_nics().await.unwrap();
    assert!(!nics.is_empty());
    assert!(
        errors.iter().any(|e| e.component == "services"),
        "{errors:?}"
    );
    assert!(
        nics.iter()
            .all(|n| n.nm_state.is_none() && n.networkd_file.is_none())
    );
    // nmcli failing while NetworkManager runs: a collection error with
    // the same component id as in the full inventory.
    let failing = || {
        host_commands().respond(
            "/usr/bin/nmcli -g DEVICE,STATE,CONNECTION device status",
            Ok(crate::source::CommandOutput::failed(
                8,
                "Error: NetworkManager is not running.",
            )),
        )
    };
    let (d, _) = discovery(host_files(), failing());
    let (_, errors) = d.managed_nics().await.unwrap();
    let nm: Vec<_> = errors
        .iter()
        .filter(|e| e.message.contains("NetworkManager device state unknown"))
        .collect();
    assert!(!nm.is_empty(), "{errors:?}");
    assert!(
        nm.iter()
            .all(|e| e.component == crate::inventory::COMPONENT_NETWORK_MANAGEMENT),
        "{errors:?}"
    );
    let (d, _) = discovery(host_files(), failing());
    let inv = d.inventory(&req).await;
    let components: Vec<_> = inv
        .errors
        .iter()
        .filter(|e| e.message.contains("NetworkManager device state unknown"))
        .map(|e| e.component.as_str())
        .collect();
    assert_eq!(
        components,
        vec![crate::inventory::COMPONENT_NETWORK_MANAGEMENT],
        "{:?}",
        inv.errors
    );
    assert_eq!(
        crate::inventory::COMPONENT_NETWORK_MANAGEMENT,
        "network_management"
    );
}

#[tokio::test]
async fn local_check_is_gate_plus_host_check() {
    let (d, _) = discovery(host_files(), host_commands());
    let c = d.local_check().await;
    assert!(c.gate.passed);
    let hc = d.host_check(&BTreeMap::new()).await;
    assert_eq!((&c.advisories, &c.notes), (&hc.advisories, &hc.notes));
    let v = serde_json::to_value(&c).unwrap();
    // check-prerequisites.sh reads `passed` and `checks` at the top level.
    assert_eq!(v["passed"], true);
    assert!(v["checks"].is_array());
    assert!(v["advisories"].is_array() && v["notes"].is_array());
    assert_eq!(v["advisories"][0]["level"], "warning");
}

#[test]
fn deps_debug() {
    let (d, _) = discovery(FakeFiles::new(), FakeCommands::new());
    assert!(format!("{d:?}").contains("HostDeps"));
}
