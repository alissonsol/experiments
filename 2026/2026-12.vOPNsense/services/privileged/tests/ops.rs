//! Requirements: APP-002, PRE-002, UPD-002, NET-010, VM-002, DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42001431-878e-49a9-a530-1b8833b37608
//!
//! Every non-fallback operation through the fake executor, asserting the
//! exact argv and the filesystem effects inside the tempdir.

mod common;

use common::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use vop_contracts::privileged::{
    AptMode, ForeignVmKind, HostTopologySpec, PrivErrorCode, PrivOp, PrivOutcome, PrivOutput,
    REQUIRED_FALLBACK_CHECKS, ServiceAction,
};
use vop_domain::network::{NicIdentity, NicKind};
use vopnsense_privileged::CommandOutput;
use vopnsense_privileged::commands::*;
use vopnsense_privileged::server::BootGuardStatus;

fn topo() -> HostTopologySpec {
    HostTopologySpec {
        wan_nic: "enp1s0".into(),
        lan_nic: "enp2s0".into(),
        vlan_ids: vec![20],
        lan_untagged: true,
        host_client: None,
        wan_mac: None,
        wan_identity: None,
        lan_identity: None,
    }
}

fn networkd_is(query: &str) -> Vec<String> {
    v(&[
        SYSTEMCTL,
        "--no-ask-password",
        query,
        "--",
        "systemd-networkd.service",
    ])
}

#[tokio::test]
async fn create_runtime_root_new_existing_and_refused() {
    use std::os::unix::fs::MetadataExt;
    let h = Harness::new();
    let r = h
        .approved(PrivOp::CreateRuntimeRoot {
            path: "/srv/newroot".into(),
        })
        .await;
    assert!(ok_message(&r).contains("created"), "{r:?}");
    // no external program runs: everything goes through descriptors
    assert!(h.argvs().is_empty());
    let m = fs::metadata(h.root().join("srv/newroot")).expect("m");
    assert!(m.is_dir());
    assert_eq!(m.mode() & 0o7777, 0o750);
    assert_eq!(m.uid(), my_uid());
    assert_eq!(m.gid(), my_gid());
    // missing ancestors are created 0755
    let r = h
        .approved(PrivOp::CreateRuntimeRoot {
            path: "/data/vop/root".into(),
        })
        .await;
    assert!(ok_message(&r).contains("created"), "{r:?}");
    assert_eq!(
        fs::metadata(h.root().join("data/vop")).expect("m").mode() & 0o7777,
        0o755
    );
    // existing empty directory: adopted, mode corrected
    fs::create_dir_all(h.root().join("srv/empty")).expect("mkdir");
    fs::set_permissions(
        h.root().join("srv/empty"),
        fs::Permissions::from_mode(0o700),
    )
    .expect("chmod");
    let r = h
        .approved(PrivOp::CreateRuntimeRoot {
            path: "/srv/empty".into(),
        })
        .await;
    assert!(ok_message(&r).contains("adopted"));
    assert_eq!(
        fs::metadata(h.root().join("srv/empty")).expect("m").mode() & 0o7777,
        0o750
    );
    // non-empty without marker: refused, mode untouched
    fs::create_dir_all(h.root().join("srv/full")).expect("mkdir");
    fs::set_permissions(h.root().join("srv/full"), fs::Permissions::from_mode(0o700))
        .expect("chmod");
    fs::write(h.root().join("srv/full/data"), "x").expect("w");
    let r = h
        .approved(PrivOp::CreateRuntimeRoot {
            path: "/srv/full".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    assert_eq!(
        fs::metadata(h.root().join("srv/full")).expect("m").mode() & 0o7777,
        0o700
    );
    // with the marker it is accepted
    fs::write(h.root().join("srv/full/.vopnsense-root"), "{}").expect("w");
    let r = h
        .approved(PrivOp::CreateRuntimeRoot {
            path: "/srv/full".into(),
        })
        .await;
    assert!(ok_message(&r).contains("adopted"));
    // symlink and file are refused
    std::os::unix::fs::symlink(h.root().join("srv/full"), h.root().join("srv/link")).expect("ln");
    let r = h
        .approved(PrivOp::CreateRuntimeRoot {
            path: "/srv/link".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    fs::write(h.root().join("srv/file"), "x").expect("w");
    let r = h
        .approved(PrivOp::CreateRuntimeRoot {
            path: "/srv/file".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    // a file as an ancestor is refused as well
    let r = h
        .approved(PrivOp::CreateRuntimeRoot {
            path: "/srv/file/sub".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
}

#[tokio::test]
async fn create_runtime_root_never_follows_symlinked_ancestors() {
    let h = Harness::new();
    // the controller plants `<runtime root>/l -> <victim>` (e.g.
    // /etc/systemd/system) and asks for `<runtime root>/l/x.service.d`
    let victim = h.root().join("etc/systemd/system");
    fs::create_dir_all(&victim).expect("victim");
    std::os::unix::fs::symlink(&victim, h.runtime_root().join("l")).expect("ln");
    let r = h
        .approved(PrivOp::CreateRuntimeRoot {
            path: "/srv/vopnsense/l/vopnsense-privileged.service.d".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied, "{r:?}");
    assert!(err_message(&r).contains("symlink"), "{r:?}");
    assert!(!victim.join("vopnsense-privileged.service.d").exists());
    // a symlink higher up (the first component) is refused too
    std::os::unix::fs::symlink(&victim, h.root().join("opt2")).expect("ln");
    let r = h
        .approved(PrivOp::CreateRuntimeRoot {
            path: "/opt2/x".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    assert!(!victim.join("x").exists());
}

#[tokio::test]
async fn create_runtime_root_refuses_untrusted_ancestors() {
    let h = Harness::new();
    // a group/other-writable ancestor without the sticky bit
    let open = h.root().join("shared");
    fs::create_dir_all(&open).expect("mkdir");
    fs::set_permissions(&open, fs::Permissions::from_mode(0o777)).expect("chmod");
    let r = h
        .approved(PrivOp::CreateRuntimeRoot {
            path: "/shared/root".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied, "{r:?}");
    assert!(err_message(&r).contains("writable by group or others"));
    assert!(!open.join("root").exists());
    // sticky is accepted
    fs::set_permissions(&open, fs::Permissions::from_mode(0o1777)).expect("chmod");
    let r = h
        .approved(PrivOp::CreateRuntimeRoot {
            path: "/shared/root".into(),
        })
        .await;
    assert!(ok_message(&r).contains("created"), "{r:?}");
    // the controller-owned runtime root is an untrusted ancestor when the
    // controller is not the helper user (this test runs as one user, so
    // use a group-writable runtime root to model it)
    fs::set_permissions(h.runtime_root(), fs::Permissions::from_mode(0o770)).expect("chmod");
    let r = h
        .approved(PrivOp::CreateRuntimeRoot {
            path: "/srv/vopnsense/sub".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    assert!(!h.runtime_root().join("sub").exists());
}

#[tokio::test]
async fn create_runtime_root_needs_the_controller_group() {
    let h = Harness::with_gid(None);
    let r = h
        .approved(PrivOp::CreateRuntimeRoot {
            path: "/srv/newroot".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    assert!(!h.root().join("srv/newroot").exists());
}

#[tokio::test]
async fn install_packages_exact_argv() {
    let h = Harness::new();
    let r = h
        .approved_id(
            "req-1",
            PrivOp::InstallPackages {
                names: vec!["qemu-utils".into(), "ovmf".into()],
            },
        )
        .await;
    assert!(ok_message(&r).contains("qemu-utils ovmf"));
    let head = [
        SYSTEMD_RUN,
        "--wait",
        "--pipe",
        "--collect",
        "--quiet",
        "--setenv=DEBIAN_FRONTEND=noninteractive",
        "--",
        APT_GET,
    ];
    let mut update = vec![
        SYSTEMD_RUN.to_owned(),
        "--unit=vopnsense-apt-req-1-update".into(),
    ];
    update.extend(v(&head[1..]));
    update.extend(v(&["-q", "update"]));
    let mut install = vec![SYSTEMD_RUN.to_owned(), "--unit=vopnsense-apt-req-1".into()];
    install.extend(v(&head[1..]));
    install.extend(v(&[
        "-y",
        "-o",
        "Dpkg::Options::=--force-confdef",
        "-o",
        "Dpkg::Options::=--force-confold",
        "install",
        "--no-install-recommends",
        "qemu-utils",
        "ovmf",
    ]));
    assert_eq!(h.argvs(), vec![update, install]);
    // a failed update is only a warning
    h.exec.clear_calls();
    h.exec.once(
        &[SYSTEMD_RUN, "--unit=vopnsense-apt-req-2-update"],
        CommandOutput::fail(100, "offline"),
    );
    let r = h
        .approved_id(
            "req-2",
            PrivOp::InstallPackages {
                names: vec!["zstd".into()],
            },
        )
        .await;
    assert!(ok_message(&r).contains("warnings"));
}

#[tokio::test]
async fn package_allowlist_and_upgradable() {
    let h = Harness::new();
    // not a prerequisite and not upgradable
    let r = h
        .approved(PrivOp::InstallPackages {
            names: vec!["netcat-openbsd".into()],
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument);
    assert_eq!(h.argvs(), vec![v(&[APT, "list", "--upgradable"])]);
    assert!(
        h.exec.calls()[0]
            .env
            .contains(&("LC_ALL".to_owned(), "C".to_owned()))
    );
    // invalid names never reach apt
    h.exec.clear_calls();
    let r = h
        .approved(PrivOp::InstallPackages {
            names: vec!["-oAPT::Update=x".into()],
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument);
    let r = h
        .approved(PrivOp::InstallPackages {
            names: vec!["qemu-utils; rm -rf /".into()],
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument);
    assert!(h.argvs().is_empty());
    // upgradable packages are allowed
    h.exec.on(
        &[APT, "list"],
        CommandOutput::ok(
            "Listing... Done\nnetcat-openbsd/resolute-updates 1.2 amd64 [upgradable from: 1.1]\n",
        ),
    );
    let r = h
        .approved(PrivOp::InstallPackages {
            names: vec!["netcat-openbsd".into()],
        })
        .await;
    assert!(ok_message(&r).contains("netcat-openbsd"));
    // apt list failing means nothing extra is allowed
    let h2 = Harness::new();
    h2.exec.on(&[APT, "list"], CommandOutput::fail(1, "lock"));
    let r = h2
        .approved(PrivOp::InstallPackages {
            names: vec!["netcat-openbsd".into()],
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument);
}

#[tokio::test]
async fn apt_upgrade_exact_argv_and_no_release_upgrade() {
    let h = Harness::new();
    let r = h
        .approved_id(
            "u1",
            PrivOp::AptUpgrade {
                mode: AptMode::Full,
                phased: true,
            },
        )
        .await;
    assert!(ok_message(&r).contains("dist-upgrade completed (phased updates included)"));
    let argvs = h.argvs();
    assert_eq!(argvs.len(), 2);
    assert_eq!(argvs[0][1], "--unit=vopnsense-apt-u1-update");
    assert_eq!(
        argvs[1],
        v(&[
            SYSTEMD_RUN,
            "--unit=vopnsense-apt-u1",
            "--wait",
            "--pipe",
            "--collect",
            "--quiet",
            "--setenv=DEBIAN_FRONTEND=noninteractive",
            "--",
            APT_GET,
            "-y",
            "-o",
            "APT::Get::Always-Include-Phased-Updates=true",
            "-o",
            "Dpkg::Options::=--force-confdef",
            "-o",
            "Dpkg::Options::=--force-confold",
            "dist-upgrade",
        ])
    );
    h.exec.clear_calls();
    let r = h
        .approved_id(
            "u2",
            PrivOp::AptUpgrade {
                mode: AptMode::Safe,
                phased: false,
            },
        )
        .await;
    assert!(ok_message(&r).contains("excluded"));
    let last = h.argvs().pop().expect("argv");
    assert!(last.contains(&"APT::Get::Always-Include-Phased-Updates=false".to_owned()));
    assert_eq!(last.last().map(String::as_str), Some("upgrade"));
    assert!(
        h.argvs()
            .iter()
            .flatten()
            .all(|a| !a.contains("release-upgrade"))
    );
    // update failure aborts the upgrade
    h.exec.clear_calls();
    h.exec.on(
        &[SYSTEMD_RUN, "--unit=vopnsense-apt-u3-update"],
        CommandOutput::fail(100, "x"),
    );
    let r = h
        .approved_id(
            "u3",
            PrivOp::AptUpgrade {
                mode: AptMode::Safe,
                phased: false,
            },
        )
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    assert_eq!(h.argvs().len(), 1);
}

#[tokio::test]
async fn capture_apply_restore_cycle() {
    let h = Harness::new();
    fs::create_dir_all(&h.paths.nm_conf_dir).expect("NetworkManager installed");
    let netplan = h.root().join("etc/netplan");
    fs::create_dir_all(netplan.join("sub")).expect("mkdir");
    fs::write(netplan.join("01-wifi.yaml"), "password: wifi-secret\n").expect("w");
    fs::set_permissions(
        netplan.join("01-wifi.yaml"),
        fs::Permissions::from_mode(0o600),
    )
    .expect("chmod");
    fs::write(netplan.join("sub/x.yaml"), "x").expect("w");
    std::os::unix::fs::symlink("01-wifi.yaml", netplan.join("link.yaml")).expect("ln");
    h.exec.once(
        &[IP, "-j", "addr"],
        CommandOutput::ok("[{\"ifname\":\"lo\"}]"),
    );
    h.exec
        .on(&[NFT], CommandOutput::fail(1, "nft missing table"));
    h.exec.on(
        &[SYSCTL, "-e", "-n", "net/ipv4/ip_forward"],
        CommandOutput::ok("0\n"),
    );

    let r = h.unapproved(PrivOp::CaptureHostNetwork).await;
    let (id, path) = match &r.outcome {
        PrivOutcome::Ok {
            output: PrivOutput::Captured { capture_id, path },
        } => (capture_id.clone(), path.clone()),
        o => panic!("unexpected {o:?}"),
    };
    assert_eq!(id, "20261213T102500123Z");
    assert!(path.starts_with(h.runtime_root().join("host-capture")));
    assert_eq!(
        fs::metadata(&path).expect("m").permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::read_to_string(path.join("ip-addr.json")).expect("addr"),
        "[{\"ifname\":\"lo\"}]"
    );
    let manifest: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(path.join("manifest.json")).expect("manifest"))
            .expect("json");
    assert_eq!(manifest["sysctls"]["net.ipv4.ip_forward"], "0");
    assert!(
        manifest["commands"][4]["error"]
            .as_str()
            .is_some_and(|e| e.contains("nft missing table"))
    );
    let copied = path.join("files/0/01-wifi.yaml");
    assert_eq!(
        fs::metadata(&copied).expect("m").permissions().mode() & 0o777,
        0o600
    );
    let mut expected = vec![
        v(&[IP, "-j", "addr", "show"]),
        v(&[IP, "-j", "link", "show"]),
        v(&[IP, "-j", "route", "show", "table", "all"]),
        v(&[IP, "-j", "-6", "route", "show", "table", "all"]),
        v(&[NFT, "list", "ruleset"]),
    ];
    for k in [
        "net.ipv4.ip_forward",
        "net.ipv6.conf.all.forwarding",
        "net.ipv6.conf.default.forwarding",
        "net.bridge.bridge-nf-call-iptables",
        "net.bridge.bridge-nf-call-ip6tables",
        "net.bridge.bridge-nf-call-arptables",
    ] {
        expected.push(v(&[SYSCTL, "-e", "-n", &k.replace('.', "/")]));
    }
    expected.push(v(&[
        NMCLI,
        "-t",
        "--fields",
        "UUID,TYPE,DEVICE",
        "connection",
        "show",
        "--active",
    ]));
    assert_eq!(h.argvs(), expected);
    // a second capture in the same millisecond gets a distinct id
    let r2 = h.unapproved(PrivOp::CaptureHostNetwork).await;
    assert!(
        matches!(&r2.outcome, PrivOutcome::Ok { output: PrivOutput::Captured { capture_id, .. } } if capture_id == "20261213T102500123Z-1")
    );

    // apply the topology
    h.script_ports("enp1s0", "enp2s0");
    h.exec
        .on(&[NMCLI, "-g"], CommandOutput::ok("10 (unmanaged)"));
    h.exec.clear_calls();
    let nd = h.root().join("etc/systemd/network");
    fs::create_dir_all(&nd).expect("mkdir");
    fs::write(nd.join("90-vopnsense-stale.network"), "old").expect("w");
    fs::write(nd.join("90-vopnsense-port-enp1s0.network"), "old naming").expect("w");
    fs::write(nd.join("90-vopnsense-fallback-x.network"), "keep").expect("w");
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    assert!(ok_message(&r).starts_with("host topology applied"));
    assert_eq!(
        h.argvs(),
        vec![
            networkd_is("is-active"),
            networkd_is("is-enabled"),
            // networkd can start changing addresses on reload itself.
            v(&[NMCLI, "general", "reload", "conf"]),
            v(&[NETWORKCTL, "reload"]),
            v(&[NETWORKCTL, "reconfigure", "enp1s0", "enp2s0"]),
            v(&[IP, "-j", "link", "show", "dev", "enp1s0"]),
            v(&[IP, "-j", "link", "show", "dev", "enp2s0"]),
            v(&[NMCLI, "-g", "GENERAL.STATE", "device", "show", "enp1s0"]),
            v(&[NMCLI, "-g", "GENERAL.STATE", "device", "show", "enp2s0"]),
            v(&[IP, "-j", "addr", "show", "dev", "enp1s0"]),
            v(&[IP, "-j", "addr", "show", "dev", "enp2s0"]),
        ]
    );
    assert!(!nd.join("90-vopnsense-stale.network").exists());
    assert!(!nd.join("90-vopnsense-port-enp1s0.network").exists());
    assert!(nd.join("00-vopnsense-port-enp1s0.network").exists());
    assert!(nd.join("90-vopnsense-fallback-x.network").exists());
    assert!(nd.join("90-vopnsense-br-lan.netdev").exists());
    let tap = fs::read_to_string(nd.join("90-vopnsense-vm-lan.network")).expect("tap file");
    assert!(tap.contains("Name=vop-lan") && tap.contains("VLAN=20"));
    let nm = fs::read_to_string(
        h.root()
            .join("etc/NetworkManager/conf.d/90-vopnsense-unmanaged.conf"),
    )
    .expect("nm");
    assert!(nm.contains("interface-name:enp1s0;interface-name:enp2s0"));
    // idempotent: unchanged and enslaved → only the read-only check runs
    h.exec.clear_calls();
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    assert_eq!(ok_message(&r), "host topology unchanged");
    assert_eq!(
        h.argvs(),
        vec![
            networkd_is("is-active"),
            networkd_is("is-enabled"),
            v(&[IP, "-j", "link", "show", "dev", "enp1s0"]),
            v(&[IP, "-j", "link", "show", "dev", "enp2s0"])
        ]
    );
    // a fallback drop-in left behind is removed by the restore
    fs::create_dir_all(nd.join("90-vopnsense-br-wan.network.d")).expect("mkdir");
    fs::write(
        nd.join("90-vopnsense-br-wan.network.d/50-vopnsense-fallback.conf"),
        "[Network]\nDHCP=yes\n",
    )
    .expect("w");

    // the boot guard persisted at activation (its live table is removed
    // before the restore; the file stays until the restore succeeded)
    let boot_guard = h.root().join("etc/nftables.d/vopnsense_boot_guard.nft");
    fs::create_dir_all(boot_guard.parent().expect("dir")).expect("mkdir");
    fs::write(&boot_guard, "table bridge vopnsense_boot_guard { }\n").expect("w");

    // modify captured config and restore
    fs::write(netplan.join("01-wifi.yaml"), "changed").expect("w");
    fs::write(netplan.join("99-new.yaml"), "added later").expect("w");
    fs::remove_file(netplan.join("link.yaml")).expect("rm");
    h.exec.clear_calls();
    let r = h
        .approved(PrivOp::RestoreHostNetwork {
            capture_id: id.clone(),
        })
        .await;
    let msg = ok_message(&r);
    assert!(msg.contains("restored from 20261213T102500123Z"), "{msg}");
    assert!(msg.contains("99-new.yaml was added after the capture"));
    // deactivated: no boot guard at the next boot, uninstall not refused
    assert!(!boot_guard.exists());
    assert!(msg.contains("persisted boot guard"), "{msg}");
    assert_eq!(
        fs::read_to_string(netplan.join("01-wifi.yaml")).expect("r"),
        "password: wifi-secret\n"
    );
    assert_eq!(
        fs::metadata(netplan.join("01-wifi.yaml"))
            .expect("m")
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        fs::read_link(netplan.join("link.yaml")).expect("link"),
        std::path::PathBuf::from("01-wifi.yaml")
    );
    assert!(!nd.join("90-vopnsense-br-lan.netdev").exists());
    assert!(!nd.join("90-vopnsense-vm-wan.network").exists());
    assert!(!nd.join("90-vopnsense-vm-lan.network").exists());
    assert!(!nd.join("00-vopnsense-port-enp1s0.network").exists());
    assert!(!nd.join("90-vopnsense-br-wan.network.d").exists());
    assert!(
        !h.root()
            .join("etc/NetworkManager/conf.d/90-vopnsense-unmanaged.conf")
            .exists()
    );
    assert_eq!(
        h.argvs(),
        vec![
            v(&[
                SYSTEMCTL,
                "--no-ask-password",
                "is-active",
                "--",
                "systemd-networkd.service"
            ]),
            v(&[NETWORKCTL, "delete", "br-wan", "br-lan"]),
            v(&[
                SYSTEMD_RUN,
                "--wait",
                "--pipe",
                "--collect",
                "--quiet",
                "--property=RuntimeMaxSec=60s",
                "--",
                NETPLAN,
                "generate"
            ]),
            v(&[NETWORKCTL, "reload"]),
            v(&[NETWORKCTL, "reconfigure", "enp1s0", "enp2s0"]),
            v(&[NMCLI, "connection", "reload"]),
            v(&[NMCLI, "general", "reload"]),
            v(&[SYSCTL, "-w", "net/ipv4/ip_forward=0"]),
        ]
    );
    assert!(!h.paths.topology_file().exists());
}

/// Design 12.1: bridge netfilter is off for the topology. With
/// `br_netfilter` loaded, `ApplyHostTopology` sets every
/// `bridge-nf-call-*` that is not already 0 (before any file is written,
/// and on the idempotent path too); the restore puts back the values the
/// capture recorded.
#[tokio::test]
async fn topology_turns_bridge_netfilter_off_and_restore_puts_it_back() {
    let h = Harness::new();
    h.exec
        .on(&[NMCLI, "-g"], CommandOutput::ok("10 (unmanaged)"));
    // without the module nothing is written
    h.script_ports("enp1s0", "enp2s0");
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    assert_eq!(ok_message(&r), "host topology applied");
    assert!(!h.argvs().iter().any(|a| a[0] == SYSCTL));
    // the module is loaded with two of the three keys on
    let nf = h.root().join("proc/sys/net/bridge");
    fs::create_dir_all(&nf).expect("mkdir");
    fs::write(nf.join("bridge-nf-call-iptables"), "1\n").expect("w");
    fs::write(nf.join("bridge-nf-call-ip6tables"), "1\n").expect("w");
    fs::write(nf.join("bridge-nf-call-arptables"), "0\n").expect("w");
    h.exec.on(
        &[SYSCTL, "-e", "-n", "net/bridge/bridge-nf-call-iptables"],
        CommandOutput::ok("1\n"),
    );
    h.exec.on(
        &[SYSCTL, "-e", "-n", "net/bridge/bridge-nf-call-ip6tables"],
        CommandOutput::ok("1\n"),
    );
    h.exec.on(
        &[SYSCTL, "-e", "-n", "net/bridge/bridge-nf-call-arptables"],
        CommandOutput::ok("0\n"),
    );
    let r = h.unapproved(PrivOp::CaptureHostNetwork).await;
    let PrivOutcome::Ok {
        output: PrivOutput::Captured { capture_id, .. },
    } = r.outcome
    else {
        panic!("capture failed")
    };
    h.exec.clear_calls();
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    assert_eq!(
        ok_message(&r),
        "host topology unchanged; bridge netfilter turned off (net.bridge.bridge-nf-call-iptables=0, net.bridge.bridge-nf-call-ip6tables=0)"
    );
    assert_eq!(
        h.argvs()[2..4],
        [
            v(&[SYSCTL, "-w", "net/bridge/bridge-nf-call-iptables=0"]),
            v(&[SYSCTL, "-w", "net/bridge/bridge-nf-call-ip6tables=0"]),
        ]
    );
    // a changed topology writes them before networkd sees the bridges
    fs::remove_file(
        h.root()
            .join("etc/systemd/network/90-vopnsense-br-lan.netdev"),
    )
    .expect("rm");
    h.exec.clear_calls();
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    assert!(
        ok_message(&r).starts_with("host topology applied; bridge netfilter turned off"),
        "{r:?}"
    );
    let argvs = h.argvs();
    let at = |a: Vec<String>| argvs.iter().position(|x| *x == a).expect("argv");
    assert!(
        at(v(&[SYSCTL, "-w", "net/bridge/bridge-nf-call-ip6tables=0"]))
            < at(v(&[NETWORKCTL, "reload"]))
    );
    // a failing write fails the operation before any file is written
    let h2 = Harness::new();
    let nf2 = h2.root().join("proc/sys/net/bridge");
    fs::create_dir_all(&nf2).expect("mkdir");
    fs::write(nf2.join("bridge-nf-call-iptables"), "1\n").expect("w");
    h2.exec
        .on(&[SYSCTL, "-w"], CommandOutput::fail(1, "permission denied"));
    let r = h2
        .approved(PrivOp::ApplyHostTopology { spec: topo() })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    assert!(err_message(&r).contains("cannot turn bridge netfilter off"));
    assert!(
        !h2.root()
            .join("etc/systemd/network/90-vopnsense-br-lan.netdev")
            .exists()
    );
    // deactivate-and-restore puts back what the capture recorded
    h.exec.clear_calls();
    let r = h.approved(PrivOp::RestoreHostNetwork { capture_id }).await;
    assert!(ok_message(&r).contains("restored from"), "{r:?}");
    let argvs = h.argvs();
    for (key, value) in [
        ("net/bridge/bridge-nf-call-iptables", "1"),
        ("net/bridge/bridge-nf-call-ip6tables", "1"),
        ("net/bridge/bridge-nf-call-arptables", "0"),
    ] {
        assert!(
            argvs.contains(&v(&[SYSCTL, "-w", &format!("{key}={value}")])),
            "{key}: {argvs:?}"
        );
    }
}

/// `sysctl -w` does not survive a reboot: `br_netfilter` loaded at boot
/// comes back with `bridge-nf-call-*=1`, and the route guard would then
/// drop every bridged frame. The helper's start turns the keys off again
/// while a topology is applied; a failing write is logged, not an error
/// (both guards are loaded); without a topology nothing is written.
#[tokio::test]
async fn helper_start_turns_bridge_netfilter_off_again_after_a_reboot() {
    let h = Harness::new();
    h.exec
        .on(&[NMCLI, "-g"], CommandOutput::ok("10 (unmanaged)"));
    h.script_ports("enp1s0", "enp2s0");
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    assert_eq!(ok_message(&r), "host topology applied");
    // the reboot: the module is loaded again with its defaults
    let nf = h.root().join("proc/sys/net/bridge");
    fs::create_dir_all(&nf).expect("mkdir");
    fs::write(nf.join("bridge-nf-call-iptables"), "1\n").expect("w");
    fs::write(nf.join("bridge-nf-call-ip6tables"), "1\n").expect("w");
    fs::write(nf.join("bridge-nf-call-arptables"), "0\n").expect("w");
    h.exec.clear_calls();
    assert!(!h.helper.apply_boot_guard().await.expect("no boot guard"));
    assert_eq!(
        h.argvs(),
        vec![
            v(&[SYSCTL, "-w", "net/bridge/bridge-nf-call-iptables=0"]),
            v(&[SYSCTL, "-w", "net/bridge/bridge-nf-call-ip6tables=0"]),
        ]
    );
    // a failing write does not fail the start-up re-apply
    h.exec
        .on(&[SYSCTL, "-w"], CommandOutput::fail(1, "permission denied"));
    assert!(!h.helper.apply_boot_guard().await.expect("still applied"));
    assert_eq!(h.helper.boot_guard_status(), BootGuardStatus::Absent);
    // no topology (never activated, or restored): nothing is written
    let h2 = Harness::new();
    let nf2 = h2.root().join("proc/sys/net/bridge");
    fs::create_dir_all(&nf2).expect("mkdir");
    fs::write(nf2.join("bridge-nf-call-iptables"), "1\n").expect("w");
    assert!(!h2.helper.apply_boot_guard().await.expect("none"));
    assert!(h2.argvs().is_empty(), "{:?}", h2.argvs());
}

/// HW-05 G3: NetworkManager still managing a role NIC, or an address left
/// on it, is a warning in the result, not a failure (promoted to an error
/// only after the live check confirms nmcli's report).
#[tokio::test]
async fn topology_warns_when_networkmanager_keeps_a_nic_or_an_address_stays() {
    let h = Harness::new();
    h.exec.on(
        &[NMCLI, "-g", "GENERAL.STATE", "device", "show", "enp1s0"],
        CommandOutput::ok("100 (connected)\n"),
    );
    h.exec.on(
        &[NMCLI, "-g", "GENERAL.STATE", "device", "show", "enp2s0"],
        CommandOutput::ok("10 (unmanaged)\n"),
    );
    h.exec.on(
        &[IP, "-j", "addr", "show", "dev", "enp2s0"],
        CommandOutput::ok(
            r#"[{"ifname":"enp2s0","addr_info":[{"local":"192.168.7.50","prefixlen":24,"scope":"global"},{"local":"fe80::1","prefixlen":64,"scope":"link"}]}]"#,
        ),
    );
    h.script_ports("enp1s0", "enp2s0");
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    let msg = ok_message(&r);
    assert!(
        msg.starts_with("host topology applied (warnings: "),
        "{msg}"
    );
    assert!(
        msg.contains("NetworkManager still manages enp1s0 (state 100 (connected))"),
        "{msg}"
    );
    assert!(!msg.contains("manages enp2s0"), "{msg}");
    assert!(
        msg.contains("enp2s0 still carries 192.168.7.50/24 from before activation"),
        "{msg}"
    );
    assert!(
        !msg.contains("fe80::1"),
        "link-local addresses are expected"
    );
    // polled like the port check (3 attempts in the harness)
    assert_eq!(
        h.argvs()
            .iter()
            .filter(|a| **a == v(&[NMCLI, "-g", "GENERAL.STATE", "device", "show", "enp1s0"]))
            .count(),
        3
    );
    // NetworkManager not running (exit 8) or nmcli missing: no warning
    let h = Harness::new();
    h.script_ports("enp1s0", "enp2s0");
    h.exec.on(
        &[NMCLI, "-g"],
        CommandOutput::fail(8, "Error: NetworkManager is not running."),
    );
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    assert_eq!(ok_message(&r), "host topology applied");
}

async fn backup(h: &Harness) -> (String, std::path::PathBuf) {
    let r = h.unapproved(PrivOp::CaptureHostNetwork).await;
    match r.outcome {
        PrivOutcome::Ok {
            output: PrivOutput::Captured { capture_id, path },
        } => (capture_id, path),
        o => panic!("capture failed: {o:?}"),
    }
}

#[tokio::test]
async fn validate_and_restore_check_the_whole_backup_before_the_first_change() {
    let h = Harness::new();
    let missing = h
        .unapproved(PrivOp::ValidateHostCapture {
            capture_id: "missing".into(),
        })
        .await;
    assert_eq!(err_code(&missing), PrivErrorCode::ExecutionFailed);
    assert!(!h.runtime_root().join("host-capture").exists());
    let netplan = h.root().join("etc/netplan");
    let nd = &h.paths.networkd_dir;
    fs::create_dir_all(&netplan).expect("mkdir");
    fs::create_dir_all(nd).expect("mkdir");
    let yaml = netplan.join("01.yaml");
    fs::write(&yaml, "before").expect("write");
    fs::write(nd.join("99.network"), "before").expect("write");
    let (id, path) = backup(&h).await;
    let validate = PrivOp::ValidateHostCapture {
        capture_id: id.clone(),
    };
    let restore = PrivOp::RestoreHostNetwork { capture_id: id };
    h.exec.clear_calls();
    assert!(ok_message(&h.unapproved(validate.clone()).await).contains("validated"));
    fs::write(&yaml, "current").expect("write");
    let owned = nd.join("00-vopnsense-port-enp1s0.network");
    fs::write(&owned, "keep").expect("write");
    let last = path.join("files/3/99.network");
    fs::write(&last, "corrupt").expect("write");
    assert!(err_message(&h.unapproved(validate.clone()).await).contains("checksum"));
    assert!(err_message(&h.approved(restore.clone()).await).contains("checksum"));
    fs::remove_file(last).expect("remove");
    assert!(err_message(&h.unapproved(validate).await).contains("99.network"));
    assert!(err_message(&h.approved(restore).await).contains("99.network"));
    assert_eq!(fs::read_to_string(yaml).expect("read"), "current");
    assert!(owned.exists());
    assert!(h.argvs().is_empty());
}

#[tokio::test]
async fn restoring_a_legacy_pre_change_capture_removes_appliance_files() {
    let h = Harness::new();
    h.script_ports("enp1s0", "enp2s0");
    ok_message(&h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await);
    let nd = &h.paths.networkd_dir;
    let dropin = nd.join("90-vopnsense-br-wan.network.d");
    fs::create_dir_all(&dropin).expect("mkdir");
    fs::write(dropin.join("50-vopnsense-fallback.conf"), "remove").expect("write");
    fs::write(dropin.join("other.conf"), "preserve").expect("write");
    fs::write(nd.join("90-vopnsense-fallback-wan.network"), "remove").expect("write");
    let (id, path) = backup(&h).await;
    let mp = path.join("manifest.json");
    let mut m: serde_json::Value =
        serde_json::from_slice(&fs::read(&mp).expect("read")).expect("json");
    m["schema"] = 1.into();
    m.as_object_mut()
        .expect("manifest")
        .remove("nm_connections");
    for src in m["sources"].as_array_mut().expect("sources") {
        for f in src["files"].as_array_mut().expect("files") {
            f.as_object_mut().expect("file").remove("sha256");
        }
    }
    fs::write(mp, serde_json::to_vec(&m).expect("encode")).expect("write");
    fs::write(dropin.join("other.conf"), "newer").expect("write");
    h.exec.on_error(
        &[NMCLI],
        vopnsense_privileged::ExecError::NotFound(NMCLI.into()),
    );
    let msg = ok_message(
        &h.approved(PrivOp::RestoreHostNetwork { capture_id: id })
            .await,
    );
    assert!(!msg.contains("warnings"), "{msg}");
    assert!(!nd.join("90-vopnsense-br-wan.network").exists());
    assert!(!nd.join("00-vopnsense-port-enp1s0.network").exists());
    assert!(!nd.join("90-vopnsense-fallback-wan.network").exists());
    assert!(!dropin.join("50-vopnsense-fallback.conf").exists());
    assert_eq!(
        fs::read_to_string(dropin.join("other.conf")).expect("read"),
        "preserve"
    );
    assert!(
        !h.paths
            .nm_conf_dir
            .join("90-vopnsense-unmanaged.conf")
            .exists()
    );
}

#[tokio::test]
async fn networkd_only_server_never_needs_a_network_manager_directory() {
    let h = Harness::new();
    let networkd = &h.paths.networkd_dir;
    fs::create_dir_all(networkd).expect("networkd");
    let profile = networkd.join("10-uplink.network");
    let contents = "[Match]\nName=enp1s0\n[Network]\nDHCP=yes\n";
    fs::write(&profile, contents).expect("networkd profile");
    h.exec.on(&[NMCLI], CommandOutput::fail(8, "not running"));
    let (capture_id, _) = backup(&h).await;
    h.script_ports("enp1s0", "enp2s0");
    ok_message(&h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await);
    assert!(!h.root().join("etc/NetworkManager").exists());
    fs::write(&profile, "changed").expect("change");
    h.exec.clear_calls();
    ok_message(&h.approved(PrivOp::RestoreHostNetwork { capture_id }).await);
    assert_eq!(fs::read_to_string(profile).expect("restored"), contents);
    assert!(
        h.argvs()
            .contains(&v(&[NETWORKCTL, "reconfigure", "enp1s0", "enp2s0"]))
    );
    assert!(!h.root().join("etc/NetworkManager").exists());
}

#[tokio::test]
async fn network_manager_desktop_reconnects_only_previous_wired_role_profiles() {
    let h = Harness::new();
    let profile = h
        .root()
        .join("etc/NetworkManager/system-connections/uplink.nmconnection");
    fs::create_dir_all(profile.parent().expect("dir")).expect("mkdir");
    fs::write(&profile, "original").expect("write");
    let uuid = "24698b92-96f3-4cd4-8dd3-d06a9623de31";
    h.exec.once(&[NMCLI, "-t"], CommandOutput::ok(format!(
        "{uuid}:802-3-ethernet:enp1s0\n{uuid}:ethernet:enp4s0\n{uuid}:wifi:enp2s0\nbad:ethernet:enp2s0\n{uuid}:ethernet:--invalid"
    )));
    let (capture_id, _) = backup(&h).await;
    h.script_ports("enp1s0", "enp2s0");
    ok_message(&h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await);
    h.exec.clear_calls();
    fs::remove_file(&profile).expect("remove");
    h.exec.on(&[SYSTEMCTL], CommandOutput::fail(3, "inactive"));
    h.exec
        .on(&[NETWORKCTL], CommandOutput::fail(1, "networkd inactive"));
    h.exec
        .once(&[NMCLI, "--wait"], CommandOutput::fail(3, "no carrier"));
    let restore = PrivOp::RestoreHostNetwork { capture_id };
    let msg = ok_message(&h.approved(restore.clone()).await);
    assert!(msg.contains("could not reconnect enp1s0"), "{msg}");
    assert_eq!(fs::read_to_string(profile).expect("read"), "original");
    assert!(!h.argvs().iter().any(|a| a[0] == NETWORKCTL));
    let nm: Vec<_> = h.argvs().into_iter().filter(|a| a[0] == NMCLI).collect();
    assert_eq!(
        nm,
        vec![
            v(&[NMCLI, "connection", "reload"]),
            v(&[NMCLI, "general", "reload"]),
            nmcli_active_connections().argv(),
            v(&[
                NMCLI,
                "--wait",
                "10",
                "connection",
                "up",
                "uuid",
                uuid,
                "ifname",
                "enp1s0"
            ]),
            nmcli_active_connections().argv(),
        ]
    );
    assert!(!h.paths.topology_file().exists());
    assert!(h.paths.reconnect_file().exists());
    // Restoring again after reconnecting the cable retries only the
    // failed profile. No marker can trigger another bridge deletion.
    h.exec.clear_calls();
    let msg = ok_message(&h.approved(restore.clone()).await);
    assert!(!msg.contains("could not reconnect"), "{msg}");
    assert!(h.argvs().contains(&nm[3]));
    assert!(!h.argvs().iter().any(|a| a.contains(&"delete".to_owned())));
    assert!(!h.paths.reconnect_file().exists());
    h.exec.clear_calls();
    ok_message(&h.approved(restore).await);
    assert!(!h.argvs().contains(&nm[3]));
}

#[tokio::test]
async fn reconnect_retry_respects_the_selected_backup_and_current_connection() {
    for same_capture in [true, false] {
        let h = Harness::new();
        let original = "24698b92-96f3-4cd4-8dd3-d06a9623de31:ethernet:enp1s0\n";
        h.exec.once(&[NMCLI, "-t"], CommandOutput::ok(original));
        h.exec.once(&[NMCLI, "-t"], CommandOutput::ok(original));
        let (capture_id, _) = backup(&h).await;
        let (other, _) = backup(&h).await;
        h.script_ports("enp1s0", "enp2s0");
        ok_message(&h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await);
        h.exec
            .once(&[NMCLI, "--wait"], CommandOutput::fail(3, "no carrier"));
        ok_message(
            &h.approved(PrivOp::RestoreHostNetwork {
                capture_id: capture_id.clone(),
            })
            .await,
        );
        assert!(h.paths.reconnect_file().exists());
        h.exec.clear_calls();
        let capture_id = if same_capture {
            h.exec.once(
                &[NMCLI, "-t"],
                CommandOutput::ok("02195d3b-639a-4cc5-b549-fefca66f0c6c:ethernet:enp1s0\n"),
            );
            capture_id
        } else {
            other
        };
        let msg = ok_message(&h.approved(PrivOp::RestoreHostNetwork { capture_id }).await);
        assert_eq!(msg.contains("Another connection"), same_capture, "{msg}");
        assert!(
            !h.argvs()
                .iter()
                .any(|a| a.starts_with(&v(&[NMCLI, "--wait"])))
        );
        assert!(!h.paths.reconnect_file().exists());
    }
}

#[tokio::test]
async fn restore_waits_briefly_for_captured_default_routes_and_warns_only_if_missing() {
    let h = Harness::new();
    let v4 = r#"[{"dst":"default","dev":"enp1s0","gateway":"192.0.2.1"}]"#;
    let v6 = r#"[{"dst":"::/0","table":"main","dev":"enp1s0"}]"#;
    h.exec.once(&[IP, "-j", "route"], CommandOutput::ok(v4));
    h.exec
        .once(&[IP, "-j", "-6", "route"], CommandOutput::ok(v6));
    let (capture_id, _) = backup(&h).await;
    h.exec.clear_calls();
    h.exec.once(&[IP, "-j", "-4"], CommandOutput::ok("[]"));
    h.exec.on(&[IP, "-j", "-4"], CommandOutput::ok(v4));
    h.exec.on(&[IP, "-j", "-6"], CommandOutput::ok("[]"));
    let msg = ok_message(&h.approved(PrivOp::RestoreHostNetwork { capture_id }).await);
    assert!(!msg.contains("IPv4 default route"), "{msg}");
    assert!(msg.contains("IPv6 default route"), "{msg}");
    let probes: Vec<_> = h.argvs().into_iter().filter(|a| a[0] == IP).collect();
    assert_eq!(
        probes
            .iter()
            .filter(|a| **a == ip_route_default(false).argv())
            .count(),
        2
    );
    assert_eq!(
        probes
            .iter()
            .filter(|a| **a == ip_route_default(true).argv())
            .count(),
        3
    );
    assert_eq!(probes.len(), 5);
}

#[tokio::test]
async fn restore_skips_missing_diagnostics_and_non_main_or_unusable_routes() {
    let h = Harness::new();
    h.exec.once(&[IP, "-j", "route"], CommandOutput::ok(
        r#"[{"dst":"default","table":100},{"type":"blackhole","dst":"default"},{"dst":"default","flags":["linkdown"]},{"dst":"192.0.2.0/24"}]"#,
    ));
    h.exec.once(
        &[IP, "-j", "-6", "route"],
        CommandOutput::fail(1, "unavailable"),
    );
    let (capture_id, _) = backup(&h).await;
    h.exec.clear_calls();
    let msg = ok_message(&h.approved(PrivOp::RestoreHostNetwork { capture_id }).await);
    assert!(!msg.contains("default route"), "{msg}");
    assert!(!h.argvs().iter().any(|a| a[0] == IP));
}

#[tokio::test]
async fn mixed_managers_keep_the_active_profile_and_reconfigure_the_networkd_port() {
    let h = Harness::new();
    h.exec.on(
        &[NMCLI, "-t"],
        CommandOutput::ok("02195d3b-639a-4cc5-b549-fefca66f0c6c:ethernet:enp1s0\n"),
    );
    let (capture_id, _) = backup(&h).await;
    h.script_ports("enp1s0", "enp2s0");
    ok_message(&h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await);
    h.exec.clear_calls();
    let restore = PrivOp::RestoreHostNetwork { capture_id };
    let bridge = h.root().join("sys/class/net/br-wan/bridge");
    fs::create_dir_all(&bridge).expect("bridge");
    h.exec.once(
        &[IP, "link", "delete"],
        CommandOutput::fail(1, "bridge still in use"),
    );
    assert!(err_message(&h.approved(restore.clone()).await).contains("bridge still in use"));
    h.exec.clear_calls();
    assert!(
        err_message(&h.approved(restore.clone()).await).contains("still reports bridge br-wan")
    );
    assert_eq!(
        h.argvs()
            .iter()
            .filter(|a| **a == ip_delete_bridge("br-wan").argv())
            .count(),
        1
    );
    assert!(h.paths.topology_file().exists());
    fs::remove_dir(bridge).expect("bridge gone");
    ok_message(&h.approved(restore.clone()).await);
    assert!(
        h.argvs()
            .contains(&v(&[NETWORKCTL, "reconfigure", "enp2s0"]))
    );
    assert!(
        !h.argvs()
            .iter()
            .any(|a| a.starts_with(&v(&[NMCLI, "--wait"])))
    );
    h.exec.clear_calls();
    ok_message(&h.approved(restore).await);
    assert!(!h.argvs().iter().any(|a| a.contains(&"delete".to_owned())));
}

#[tokio::test]
async fn unreliable_capture_probes_preserve_the_original_profile_and_sysctl_or_refuse_backup() {
    let h = Harness::new();
    let key = &[SYSCTL, "-e", "-n", "net/ipv4/ip_forward"];
    h.exec.once(key, CommandOutput::ok("1\n0\n"));
    h.exec.once(
        key,
        CommandOutput::fail(1, "resource temporarily unavailable"),
    );
    h.exec.on(key, CommandOutput::ok("1\n"));
    h.exec.once(&[NMCLI, "-t"], CommandOutput::fail(1, "busy"));
    h.exec.once(&[NMCLI, "-t"], CommandOutput::ok("partial"));
    h.exec.on(
        &[NMCLI, "-t"],
        CommandOutput::ok("24698b92-96f3-4cd4-8dd3-d06a9623de31:ethernet:enp1s0\n"),
    );
    let (_, dir) = backup(&h).await;
    let manifest: serde_json::Value =
        serde_json::from_slice(&fs::read(dir.join("manifest.json")).expect("manifest"))
            .expect("JSON");
    assert_eq!(manifest["sysctls"]["net.ipv4.ip_forward"], "1");
    assert_eq!(
        manifest["nm_connections"]["enp1s0"],
        "24698b92-96f3-4cd4-8dd3-d06a9623de31"
    );
    for query in [&key[..], &[NMCLI, "-t"]] {
        let h = Harness::new();
        h.exec.on_error(
            query,
            vopnsense_privileged::ExecError::Timeout(query[0].into()),
        );
        let r = h.unapproved(PrivOp::CaptureHostNetwork).await;
        assert!(err_message(&r).contains("timed out"), "{r:?}");
        let reads: Vec<_> = h
            .exec
            .calls()
            .into_iter()
            .filter(|c| c.argv().starts_with(&v(query)))
            .collect();
        assert_eq!(reads.len(), 3);
        assert!(
            reads
                .iter()
                .all(|c| c.timeout == std::time::Duration::from_secs(2))
        );
        assert!(!h.paths.topology_file().exists());
    }
}

#[tokio::test]
async fn transient_link_queries_do_not_repeat_network_changes_or_hide_manager_warnings() {
    let h = Harness::new();
    let link = &[IP, "-j", "link", "show", "dev", "enp1s0"];
    h.exec.once(link, CommandOutput::fail(1, "netlink busy"));
    h.exec.once(
        link,
        CommandOutput::ok(r#"[{"ifname":"other","master":"br-wan"}]"#),
    );
    h.exec.on(
        &[IP, "-j", "addr", "show", "dev", "enp1s0"],
        CommandOutput::ok(r#"[{"ifname":"other","addr_info":[]}]"#),
    );
    h.script_ports("enp1s0", "enp2s0");
    h.exec.on(
        &[NMCLI, "-g", "GENERAL.STATE", "device", "show", "enp1s0"],
        CommandOutput::ok("100 (connected)"),
    );
    h.exec.on_error(
        &[NMCLI, "-g", "GENERAL.STATE", "device", "show", "enp2s0"],
        vopnsense_privileged::ExecError::Timeout(NMCLI.into()),
    );
    let msg = ok_message(&h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await);
    assert!(
        msg.contains("still manages enp1s0")
            && msg.contains("whether NetworkManager released enp2s0")
            && msg.contains("remaining addresses on enp1s0"),
        "{msg}"
    );
    assert_eq!(h.argvs().iter().filter(|a| **a == v(link)).count(), 3);
    for command in [
        networkctl_reload(),
        networkctl_reconfigure(&["enp1s0".into(), "enp2s0".into()]),
        nmcli_reload_conf(),
    ] {
        assert_eq!(
            h.argvs().iter().filter(|a| **a == command.argv()).count(),
            1
        );
    }
}

#[tokio::test]
async fn networkd_stopping_during_reload_requires_recovery_for_any_networkd_role() {
    for all_nm in [true, false] {
        let h = Harness::new();
        let mut profiles = "24698b92-96f3-4cd4-8dd3-d06a9623de31:ethernet:enp1s0\n".to_owned();
        if all_nm {
            profiles.push_str("02195d3b-639a-4cc5-b549-fefca66f0c6c:ethernet:enp2s0\n");
        }
        h.exec.on(&[NMCLI, "-t"], CommandOutput::ok(profiles));
        let (capture_id, _) = backup(&h).await;
        h.script_ports("enp1s0", "enp2s0");
        ok_message(&h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await);
        h.exec.clear_calls();
        h.exec.once(&[SYSTEMCTL], CommandOutput::ok("active\n"));
        h.exec.on(&[SYSTEMCTL], CommandOutput::fail(3, "inactive"));
        h.exec.on(
            &[NETWORKCTL, "reload"],
            CommandOutput::fail(1, "service exited"),
        );
        let r = h.approved(PrivOp::RestoreHostNetwork { capture_id }).await;
        if all_nm {
            assert!(ok_message(&r).contains("networkd stopped"));
        } else {
            assert!(err_message(&r).contains("service exited"));
        }
        assert_eq!(h.paths.topology_file().exists(), !all_nm);
        assert!(h.argvs().contains(&nmcli_connection_reload().argv()));
        assert_eq!(
            h.argvs()
                .iter()
                .filter(|a| **a == networkctl_reload().argv())
                .count(),
            1
        );
    }
}

#[tokio::test]
async fn wrong_device_or_ambiguous_probe_never_authorizes_a_link_change() {
    for reply in [
        r#"[{"ifname":"other","master":"br-wan"}]"#,
        r#"[{"ifname":"vnet3","master":"br-wan"},{"ifname":"other"}]"#,
        "not-json",
    ] {
        let h = Harness::new();
        h.exec.on(&[IP, "-j", "link"], CommandOutput::ok(reply));
        let response = h
            .unapproved(PrivOp::SetLinkState {
                iface: "vnet3".into(),
                up: false,
            })
            .await;
        assert_eq!(err_code(&response), PrivErrorCode::ExecutionFailed);
        assert_eq!(h.argvs(), vec![ip_link_show("vnet3").argv(); 3]);
    }
}

#[tokio::test]
async fn uncertain_active_profiles_and_late_nm_success_never_duplicate_connection_up() {
    let h = Harness::new();
    let original = "24698b92-96f3-4cd4-8dd3-d06a9623de31:ethernet:enp1s0\n";
    h.exec.once(&[NMCLI, "-t"], CommandOutput::ok(original));
    let (capture_id, _) = backup(&h).await;
    h.script_ports("enp1s0", "enp2s0");
    ok_message(&h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await);
    h.exec.clear_calls();
    for _ in 0..3 {
        h.exec.once(
            &[NMCLI, "-t"],
            CommandOutput::ok("broken:ethernet:enp1s0\n"),
        );
    }
    let restore = PrivOp::RestoreHostNetwork { capture_id };
    let msg = ok_message(&h.approved(restore.clone()).await);
    assert!(msg.contains("could not list active"), "{msg}");
    assert!(h.paths.reconnect_file().exists());
    assert!(
        !h.argvs()
            .iter()
            .any(|a| a.starts_with(&v(&[NMCLI, "--wait"])))
    );
    h.exec.once(&[NMCLI, "-t"], CommandOutput::ok(""));
    h.exec
        .once(&[NMCLI, "--wait"], CommandOutput::fail(3, "timeout"));
    h.exec.once(&[NMCLI, "-t"], CommandOutput::ok(original));
    let msg = ok_message(&h.approved(restore).await);
    assert!(!msg.contains("could not reconnect"), "{msg}");
    assert!(!h.paths.reconnect_file().exists());
    assert_eq!(
        h.argvs()
            .iter()
            .filter(|a| a.starts_with(&v(&[NMCLI, "--wait"])))
            .count(),
        1
    );
}

#[tokio::test]
async fn transient_networkd_states_are_rechecked_before_skipping_a_renderer() {
    for active in [true, false] {
        let h = Harness::new();
        let (capture_id, _) = backup(&h).await;
        h.exec
            .once(&[SYSTEMCTL], CommandOutput::fail(1, "bus busy"));
        h.exec.once(
            &[SYSTEMCTL],
            CommandOutput {
                status: 3,
                ..CommandOutput::ok("activating\n")
            },
        );
        h.exec.once(
            &[SYSTEMCTL],
            if active {
                CommandOutput::ok("active\n")
            } else {
                CommandOutput::fail(3, "inactive")
            },
        );
        h.exec.clear_calls();
        ok_message(&h.approved(PrivOp::RestoreHostNetwork { capture_id }).await);
        assert_eq!(h.argvs().iter().filter(|a| a[0] == SYSTEMCTL).count(), 3);
        assert_eq!(h.argvs().contains(&networkctl_reload().argv()), active);
        assert!(h.argvs().contains(&nmcli_connection_reload().argv()));
    }
}

#[tokio::test]
async fn invalid_source_or_symlinked_destination_cannot_hide_a_missing_backup() {
    let h = Harness::new();
    let netplan = h.root().join("etc/netplan");
    std::os::unix::fs::symlink("other", &netplan).expect("link");
    assert_eq!(
        err_code(&h.unapproved(PrivOp::CaptureHostNetwork).await),
        PrivErrorCode::ExecutionFailed
    );
    fs::remove_file(&netplan).expect("unlink");
    fs::create_dir_all(netplan.join("sub/a")).expect("mkdir");
    fs::write(netplan.join("sub/a/01.yaml"), "saved").expect("file");
    let (capture_id, _) = backup(&h).await;
    fs::rename(netplan.join("sub"), h.root().join("other")).expect("move");
    std::os::unix::fs::symlink(h.root().join("other"), netplan.join("sub")).expect("link");
    h.exec.clear_calls();
    let r = h
        .unapproved(PrivOp::ValidateHostCapture { capture_id })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    assert!(h.argvs().is_empty());
}

#[tokio::test]
async fn restore_reports_generation_and_manager_failures_and_keeps_recovery_state() {
    let h = Harness::new();
    let netplan = h.root().join("etc/netplan");
    fs::create_dir_all(&netplan).expect("mkdir");
    fs::write(netplan.join("01.yaml"), "original").expect("write");
    let (capture_id, _) = backup(&h).await;
    let restore = PrivOp::RestoreHostNetwork { capture_id };
    h.script_ports("enp1s0", "enp2s0");
    ok_message(&h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await);
    fs::create_dir_all(&h.paths.nft_dir).expect("mkdir");
    let guard = h.paths.nft_dir.join("vopnsense_boot_guard.nft");
    fs::write(&guard, "guard").expect("write");
    h.exec.once(
        &[SYSTEMD_RUN],
        CommandOutput::fail(1, "invalid YAML: wifi-secret"),
    );
    assert!(err_message(&h.approved(restore.clone()).await).contains("Netplan"));
    assert!(!h.journal_text().contains("wifi-secret"));
    h.exec
        .once(&[SYSTEMCTL], CommandOutput::fail(3, "inactive"));
    h.exec
        .once(&[NMCLI, "connection"], CommandOutput::fail(8, "inactive"));
    assert!(err_message(&h.approved(restore.clone()).await).contains("neither"));
    h.exec.once(
        &[NETWORKCTL, "reload"],
        CommandOutput::fail(1, "cannot reload"),
    );
    assert!(err_message(&h.approved(restore.clone()).await).contains("cannot reload"));
    assert!(guard.exists());
    assert!(h.paths.topology_file().exists());
    ok_message(&h.approved(restore).await);
    assert!(!guard.exists());
}

#[tokio::test]
async fn invalid_or_interrupted_backups_leave_live_networking_untouched() {
    use serde_json::json;
    let h = Harness::new();
    let netplan = h.root().join("etc/netplan");
    fs::create_dir_all(&netplan).expect("netplan");
    let live = netplan.join("01.yaml");
    fs::write(&live, "original").expect("save");
    let (capture_id, dir) = backup(&h).await;
    let path = dir.join("manifest.json");
    let intact: serde_json::Value =
        serde_json::from_slice(&fs::read(&path).expect("read")).expect("manifest");
    fs::write(&live, "current").expect("modify");
    h.exec.clear_calls();
    let restore = PrivOp::RestoreHostNetwork {
        capture_id: capture_id.clone(),
    };
    let verify = PrivOp::ValidateHostCapture { capture_id };
    let file = intact["sources"][0]["files"][0].clone();
    for (field, value, expected) in [
        ("/sources", json!([]), "incomplete capture source list"),
        (
            "/sources/0/files/0/rel",
            json!("../outside"),
            "unsafe captured path",
        ),
        (
            "/sources/0/files/0/mode",
            json!(0o10000),
            "invalid captured file",
        ),
        (
            "/sources/0/files",
            json!([file, file]),
            "invalid captured file",
        ),
        (
            "/sources/0/files",
            json!([
                {"rel":"extra", "mode":511, "link_target":"other"},
                {"rel":"extra/name", "mode":511, "link_target":"target"}
            ]),
            "conflicting captured paths",
        ),
        (
            "/sysctls",
            json!({"net.ipv4.ip_forward":"2"}),
            "invalid captured sysctl",
        ),
        (
            "/sysctls",
            json!({"kernel.sysrq":"1"}),
            "invalid captured sysctl",
        ),
        (
            "/nm_connections",
            json!({"--invalid":"24698b92-96f3-4cd4-8dd3-d06a9623de31"}),
            "invalid NetworkManager interface",
        ),
    ] {
        let mut damaged = intact.clone();
        *damaged.pointer_mut(field).expect("field") = value;
        fs::write(&path, damaged.to_string()).expect("modify manifest");
        let check = h.unapproved(verify.clone()).await;
        let attempt = h.approved(restore.clone()).await;
        for reply in [check, attempt] {
            assert_eq!(err_code(&reply), PrivErrorCode::InvalidArgument);
            assert!(err_message(&reply).contains(expected), "{field}: {reply:?}");
        }
        assert_eq!(fs::read_to_string(&live).expect("profile"), "current");
    }
    fs::write(&path, "{").expect("interrupted write");
    assert!(err_message(&h.approved(restore.clone()).await).contains("capture manifest"));
    fs::remove_file(&path).expect("missing manifest");
    assert!(err_message(&h.approved(restore.clone()).await).contains("manifest.json"));
    fs::write(&path, intact.to_string()).expect("repair");
    fs::rename(&live, netplan.join("save")).expect("move profile");
    fs::create_dir(&live).expect("directory conflict");
    assert!(err_message(&h.approved(restore.clone()).await).contains("over directory"));
    assert!(live.is_dir());
    fs::remove_dir(&live).expect("clear conflict");
    let moved = dir.with_extension("temporarily-offline");
    fs::rename(&dir, &moved).expect("unmount backup");
    assert_eq!(
        err_code(&h.approved(restore).await),
        PrivErrorCode::ExecutionFailed
    );
    assert!(h.argvs().is_empty());
}

#[tokio::test]
async fn networkd_restore_skips_invalid_role_and_validates_multipath_default() {
    let h = Harness::new();
    h.exec.on_error(
        &[NMCLI],
        vopnsense_privileged::ExecError::NotFound(NMCLI.into()),
    );
    h.exec.once(
        &[IP, "-j", "route"],
        CommandOutput::ok(
            r#"[{"dst":"default","nexthops":[{"dev":"enp2s0","gateway":"192.0.2.1"}]}]"#,
        ),
    );
    let (capture_id, _) = backup(&h).await;
    fs::write(
        h.paths.topology_file(),
        r#"{"wan_nic":"--invalid","lan_nic":"enp2s0"}"#,
    )
    .expect("topology");
    h.exec.clear_calls();
    h.exec.on(
        &[IP, "-j", "-4"],
        CommandOutput::ok(r#"[{"dst":"default","nexthops":[]}]"#),
    );
    let msg = ok_message(&h.approved(PrivOp::RestoreHostNetwork { capture_id }).await);
    assert!(
        msg.contains("invalid NIC name") && msg.contains("IPv4 default route"),
        "{msg}"
    );
    assert!(
        h.argvs()
            .contains(&v(&[NETWORKCTL, "reconfigure", "enp2s0"]))
    );
    assert!(!h.argvs().iter().flatten().any(|a| a == "--invalid"));
}

#[tokio::test]
async fn restore_rejects_bad_ids_and_tampered_manifests() {
    let h = Harness::new();
    for bad in ["../etc", "a/b", ""] {
        let r = h
            .approved(PrivOp::RestoreHostNetwork {
                capture_id: bad.into(),
            })
            .await;
        assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument, "{bad}");
    }
    let r = h
        .approved(PrivOp::RestoreHostNetwork {
            capture_id: "missing".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    // a capture whose manifest points outside the capture sources
    let r = h.unapproved(PrivOp::CaptureHostNetwork).await;
    let PrivOutcome::Ok {
        output: PrivOutput::Captured { capture_id, path },
    } = r.outcome
    else {
        panic!("capture failed")
    };
    let mp = path.join("manifest.json");
    let mut m: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&mp).expect("r")).expect("json");
    m["sources"][0]["path"] = serde_json::Value::String("/etc/cron.d".into());
    fs::write(&mp, serde_json::to_string(&m).expect("s")).expect("w");
    let r = h
        .approved(PrivOp::RestoreHostNetwork {
            capture_id: capture_id.clone(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    // traversal inside the manifest
    m["sources"][0]["path"] = serde_json::Value::String(h.p("etc/netplan"));
    m["sources"][0]["files"] = serde_json::json!([{"rel": "../../shadow", "mode": 420}]);
    fs::write(&mp, serde_json::to_string(&m).expect("s")).expect("w");
    let r = h
        .approved(PrivOp::RestoreHostNetwork {
            capture_id: capture_id.clone(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument);
    // id mismatch
    m["capture_id"] = serde_json::Value::String("other".into());
    fs::write(&mp, serde_json::to_string(&m).expect("s")).expect("w");
    let r = h
        .approved(PrivOp::RestoreHostNetwork {
            capture_id: capture_id.clone(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument);
    // a group-writable capture directory is not trusted
    fs::set_permissions(&path, fs::Permissions::from_mode(0o770)).expect("chmod");
    let r = h.approved(PrivOp::RestoreHostNetwork { capture_id }).await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
}

#[tokio::test]
async fn capture_without_runtime_root_fails() {
    let h = Harness::new();
    fs::remove_file(&h.paths.install_toml).expect("rm");
    let r = h.unapproved(PrivOp::CaptureHostNetwork).await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    assert!(err_message(&r).contains("runtime root is not configured"));
}

#[tokio::test]
async fn topology_command_failure_and_missing_nm() {
    let h = Harness::new();
    h.script_ports("enp1s0", "enp2s0");
    h.exec.on_error(
        &[NMCLI],
        vopnsense_privileged::ExecError::NotFound(NMCLI.into()),
    );
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    assert_eq!(ok_message(&r), "host topology applied");
    let h = Harness::new();
    h.exec.on(
        &[NETWORKCTL, "reload"],
        CommandOutput::fail(1, "networkd down"),
    );
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    let mut bad = topo();
    bad.lan_nic = "enp1s0".into();
    let r = h.approved(PrivOp::ApplyHostTopology { spec: bad }).await;
    assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument);
}

const BRIDGE_RULESET: &str = "table bridge vopnsense_bridge {\n chain forward { type filter hook forward priority 0; policy drop; }\n}\n";

#[tokio::test]
async fn nft_apply_check_then_apply_and_persist() {
    let h = Harness::new();
    let op = PrivOp::NftApply {
        table: "vopnsense_bridge".into(),
        ruleset: BRIDGE_RULESET.into(),
    };
    let r = h.unapproved(op.clone()).await;
    assert_eq!(err_code(&r), PrivErrorCode::ApprovalInvalid);
    assert!(h.argvs().is_empty());
    let r = h.approved(op).await;
    assert_eq!(ok_message(&r), "nftables table vopnsense_bridge applied");
    let scratch = h.p("var/lib/vopnsense/privileged/privileged-scratch/vopnsense_bridge.nft");
    assert_eq!(
        h.argvs(),
        vec![v(&[NFT, "-c", "-f", &scratch]), v(&[NFT, "-f", &scratch])]
    );
    assert!(!std::path::Path::new(&scratch).exists());
    let persisted = h.root().join("etc/nftables.d/vopnsense_bridge.nft");
    assert_eq!(
        fs::read_to_string(&persisted).expect("persisted"),
        BRIDGE_RULESET
    );
    assert_eq!(
        fs::metadata(&persisted).expect("m").permissions().mode() & 0o777,
        0o600
    );

    // only vopnsense_* tables; foreign tables inside the script are refused
    for (table, ruleset) in [
        ("filter", "table inet filter { }"),
        ("vopnsense_x", "table inet filter { }"),
        ("vopnsense_x", "flush ruleset"),
        (
            "vopnsense_x",
            "table inet vopnsense_x { }\ninclude \"/etc/x\"",
        ),
    ] {
        let r = h
            .approved(PrivOp::NftApply {
                table: table.into(),
                ruleset: ruleset.into(),
            })
            .await;
        assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument, "{ruleset}");
    }
    // nft -c failure: never applied
    h.exec.clear_calls();
    h.exec
        .on(&[NFT, "-c"], CommandOutput::fail(1, "syntax error"));
    let r = h
        .approved(PrivOp::NftApply {
            table: "vopnsense_bridge".into(),
            ruleset: BRIDGE_RULESET.into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    assert_eq!(h.argvs().len(), 1);
}

/// A helper that restarts under a running VM (upgrade, crash) must not cut
/// its traffic, and every doubt about the marker loads the guard (FAIL-003).
#[tokio::test]
async fn released_boot_guard_stays_released_until_the_next_boot() {
    let guard = "table bridge vopnsense_boot_guard {\n chain forward { type filter hook forward priority -100; policy drop; }\n}\n";
    let route_guard = "table inet vopnsense_failclosed {\n chain forward { type filter hook forward priority -200; policy accept; iifname \"br-wan\" counter drop; }\n}\n";
    let apply = |table: &str, ruleset: &str| PrivOp::NftApply {
        table: table.into(),
        ruleset: ruleset.into(),
    };
    let release = apply(
        "vopnsense_boot_guard",
        "delete table bridge vopnsense_boot_guard\n",
    );
    let h = Harness::new();
    let marker = h.paths.guard_released_file();
    ok_message(&h.unapproved(apply("vopnsense_boot_guard", guard)).await);
    ok_message(
        &h.unapproved(apply("vopnsense_failclosed", route_guard))
            .await,
    );
    let loads = |h: &Harness, table: &str| {
        h.argvs()
            .iter()
            .filter(|a| a[0] == NFT && a[1] == "-f" && a[2].contains(table))
            .count()
    };
    // a release that nft refuses leaves no marker
    h.exec
        .once(&[NFT, "-c"], CommandOutput::fail(1, "no such table"));
    err_code(&h.unapproved(release.clone()).await);
    assert!(!marker.exists());

    ok_message(&h.unapproved(release.clone()).await);
    assert_eq!(fs::read_to_string(&marker).expect("marker"), "released\n");
    assert_eq!(
        fs::metadata(&marker).expect("meta").permissions().mode() & 0o777,
        0o600
    );
    h.exec.clear_calls();
    assert!(!h.helper.apply_boot_guard().await.expect("released"));
    assert_eq!(h.helper.boot_guard_status(), BootGuardStatus::Released);
    assert_eq!(loads(&h, "vopnsense_boot_guard"), 0);
    assert_eq!(
        loads(&h, "vopnsense_failclosed"),
        1,
        "the route guard is always loaded"
    );
    assert!(h.journal_text().contains("released since this boot"));

    // doubtful markers
    let elsewhere = h.root().join("elsewhere");
    fs::write(&elsewhere, "released\n").expect("w");
    for doubt in ["content", "empty", "symlink", "directory", "open run dir"] {
        let _ = fs::remove_file(&marker);
        match doubt {
            "content" => fs::write(&marker, "released? \n").expect("w"),
            "empty" => fs::write(&marker, "").expect("w"),
            "symlink" => std::os::unix::fs::symlink(&elsewhere, &marker).expect("link"),
            "directory" => fs::create_dir(&marker).expect("mkdir"),
            _ => {
                fs::remove_dir(&marker).expect("rmdir");
                fs::write(&marker, "released\n").expect("w");
                fs::set_permissions(&h.paths.run_dir, fs::Permissions::from_mode(0o777))
                    .expect("chmod");
            }
        }
        h.exec.clear_calls();
        assert!(
            h.helper.apply_boot_guard().await.expect("applied"),
            "{doubt}"
        );
        assert_eq!(loads(&h, "vopnsense_boot_guard"), 1, "{doubt}");
    }
    fs::set_permissions(&h.paths.run_dir, fs::Permissions::from_mode(0o700)).expect("chmod");

    // loading the guard (activation, recovery) withdraws the release
    ok_message(&h.unapproved(release.clone()).await);
    assert!(marker.exists());
    ok_message(&h.unapproved(apply("vopnsense_boot_guard", guard)).await);
    assert!(!marker.exists());
    assert!(h.helper.apply_boot_guard().await.expect("applied"));

    // the marker cannot be written: released now, closed at the next start
    fs::create_dir(&marker).expect("block");
    fs::write(marker.join("x"), "").expect("w");
    let r = h.unapproved(release).await;
    assert!(ok_message(&r).contains("release not recorded"), "{r:?}");
    assert!(h.helper.apply_boot_guard().await.expect("applied"));
}

#[tokio::test]
async fn boot_guard_needs_no_approval_and_is_reapplied() {
    let h = Harness::new();
    assert!(!h.helper.apply_boot_guard().await.expect("none"));
    let guard = "table bridge vopnsense_boot_guard {\n chain forward { type filter hook forward priority -100; policy drop; }\n}\n";
    let r = h
        .unapproved(PrivOp::NftApply {
            table: "vopnsense_boot_guard".into(),
            ruleset: guard.into(),
        })
        .await;
    assert!(ok_message(&r).contains("vopnsense_boot_guard"));
    h.exec.clear_calls();
    let marker = h.paths.guard_released_file();
    assert!(!marker.exists());
    assert!(h.helper.apply_boot_guard().await.expect("applied"));
    assert_eq!(h.argvs().len(), 2);
    assert_eq!(h.argvs()[1][1], "-f");
    assert_eq!(h.helper.boot_guard_status(), BootGuardStatus::Applied);
    // turning the guard off deletes the table but keeps the persisted
    // definition, so the next boot is guarded again
    h.exec.clear_calls();
    let r = h
        .unapproved(PrivOp::NftApply {
            table: "vopnsense_boot_guard".into(),
            ruleset: "delete table bridge vopnsense_boot_guard\n".into(),
        })
        .await;
    assert!(ok_message(&r).contains("persisted boot guard definition kept"));
    let persisted = h.root().join("etc/nftables.d/vopnsense_boot_guard.nft");
    assert_eq!(fs::read_to_string(&persisted).expect("kept"), guard);
    assert!(marker.exists());
    // gone after a reboot, like everything in /run
    fs::remove_file(&marker).expect("reboot");
    assert!(h.helper.apply_boot_guard().await.expect("applied again"));
    // a persisted file that only deletes the table is a failure, journaled
    fs::write(&persisted, "delete table bridge vopnsense_boot_guard\n").expect("w");
    assert!(h.helper.apply_boot_guard().await.is_err());
    assert!(
        matches!(h.helper.boot_guard_status(), BootGuardStatus::Failed(m) if m.contains("does not declare"))
    );
    fs::write(&persisted, "flush ruleset").expect("w");
    assert!(h.helper.apply_boot_guard().await.is_err());
    let entries = h
        .helper
        .context()
        .journal
        .read_since(None, 100)
        .expect("journal");
    let last = entries.last().expect("entry");
    assert_eq!(last.op, "boot_guard");
    assert_eq!(
        last.outcome,
        vop_contracts::privileged::JournalOutcome::Failed
    );
    assert!(
        entries
            .iter()
            .any(|e| e.op == "boot_guard" && e.detail == "boot guard applied")
    );
    // the route guard is approval-exempt, persisted, and re-applied at
    // start after the boot guard
    fs::write(
        &persisted,
        "table bridge vopnsense_boot_guard {\n chain forward { type filter hook forward priority -100; policy drop; }\n}\n",
    )
    .expect("w");
    let route_guard = "table inet vopnsense_failclosed {\n chain forward { type filter hook forward priority -200; policy accept; iifname \"br-wan\" counter drop; }\n}\n";
    let r = h
        .unapproved(PrivOp::NftApply {
            table: "vopnsense_failclosed".into(),
            ruleset: route_guard.into(),
        })
        .await;
    assert_eq!(
        ok_message(&r),
        "nftables table vopnsense_failclosed applied"
    );
    let guard_file = h.root().join("etc/nftables.d/vopnsense_failclosed.nft");
    assert_eq!(
        fs::read_to_string(&guard_file).expect("persisted"),
        route_guard
    );
    h.exec.clear_calls();
    assert!(h.helper.apply_boot_guard().await.expect("both applied"));
    let scratch = |t: &str| {
        h.p(&format!(
            "var/lib/vopnsense/privileged/privileged-scratch/{t}.nft"
        ))
    };
    assert_eq!(
        h.argvs(),
        vec![
            v(&[NFT, "-c", "-f", &scratch("vopnsense_boot_guard")]),
            v(&[NFT, "-f", &scratch("vopnsense_boot_guard")]),
            v(&[NFT, "-c", "-f", &scratch("vopnsense_failclosed")]),
            v(&[NFT, "-f", &scratch("vopnsense_failclosed")]),
        ]
    );
    // a persisted route guard that does not declare its table fails the
    // start-up check like a broken boot guard
    fs::write(&guard_file, "delete table inet vopnsense_failclosed\n").expect("w");
    assert!(h.helper.apply_boot_guard().await.is_err());
    assert!(
        matches!(h.helper.boot_guard_status(), BootGuardStatus::Failed(m) if m.contains("vopnsense_failclosed"))
    );
    // deactivate-and-restore removes the route guard with its file
    let r = h
        .unapproved(PrivOp::NftApply {
            table: "vopnsense_failclosed".into(),
            ruleset:
                "table inet vopnsense_failclosed {\n}\ndelete table inet vopnsense_failclosed\n"
                    .into(),
        })
        .await;
    assert_eq!(
        ok_message(&r),
        "nftables table vopnsense_failclosed applied (not persisted)"
    );
    assert!(!guard_file.exists());
    // other tables: a deleting script removes the persisted file
    let r = h
        .approved(PrivOp::NftApply {
            table: "vopnsense_bridge".into(),
            ruleset: BRIDGE_RULESET.into(),
        })
        .await;
    assert_eq!(ok_message(&r), "nftables table vopnsense_bridge applied");
    let r = h
        .approved(PrivOp::NftApply {
            table: "vopnsense_bridge".into(),
            ruleset: "delete table bridge vopnsense_bridge\n".into(),
        })
        .await;
    assert_eq!(
        ok_message(&r),
        "nftables table vopnsense_bridge applied (not persisted)"
    );
    assert!(
        !h.root()
            .join("etc/nftables.d/vopnsense_bridge.nft")
            .exists()
    );
}

#[tokio::test]
async fn topology_that_does_not_take_effect_fails() {
    let h = Harness::new();
    // netplan (or another earlier file) keeps enp1s0 out of br-wan
    h.exec.on(
        &[IP, "-j", "link", "show", "dev", "enp1s0"],
        CommandOutput::ok(r#"[{"ifname":"enp1s0"}]"#),
    );
    h.exec.on(
        &[IP, "-j", "link", "show", "dev", "enp2s0"],
        CommandOutput::ok(r#"[{"ifname":"enp2s0","master":"br-lan"}]"#),
    );
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    let msg = err_message(&r);
    assert!(
        msg.contains("enp1s0 is not a port of br-wan (master: none)"),
        "{msg}"
    );
    // three attempts (harness), each checking both NICs
    let checks = h
        .argvs()
        .iter()
        .filter(|a| a.get(1).is_some_and(|x| x == "-j"))
        .count();
    assert_eq!(checks, 6);
    // a retry with unchanged files re-runs reload/reconfigure instead of
    // reporting "unchanged"
    h.exec.clear_calls();
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    assert!(h.argvs().contains(&v(&[NETWORKCTL, "reload"])));
    // ip itself failing is an error too
    let h = Harness::new();
    h.exec.on(
        &[IP, "-j", "link", "show"],
        CommandOutput::fail(1, "Device does not exist"),
    );
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
}

#[tokio::test]
async fn capture_refuses_foreign_capture_base_and_pins_directories() {
    let h = Harness::new();
    // host-capture replaced by a symlink to a directory the controller chose
    let elsewhere = h.root().join("elsewhere");
    fs::create_dir_all(&elsewhere).expect("mkdir");
    std::os::unix::fs::symlink(&elsewhere, h.runtime_root().join("host-capture")).expect("ln");
    let r = h.unapproved(PrivOp::CaptureHostNetwork).await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    assert!(fs::read_dir(&elsewhere).expect("rd").next().is_none());
    let r = h
        .approved(PrivOp::RestoreHostNetwork {
            capture_id: "x".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    // a group-writable host-capture is not trusted
    fs::remove_file(h.runtime_root().join("host-capture")).expect("rm");
    fs::create_dir(h.runtime_root().join("host-capture")).expect("mkdir");
    fs::set_permissions(
        h.runtime_root().join("host-capture"),
        fs::Permissions::from_mode(0o777),
    )
    .expect("chmod");
    let r = h.unapproved(PrivOp::CaptureHostNetwork).await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    // a symlinked stored file inside a capture is not followed on restore
    fs::set_permissions(
        h.runtime_root().join("host-capture"),
        fs::Permissions::from_mode(0o700),
    )
    .expect("chmod");
    let netplan = h.root().join("etc/netplan");
    fs::create_dir_all(&netplan).expect("mkdir");
    fs::write(netplan.join("a.yaml"), "orig").expect("w");
    let r = h.unapproved(PrivOp::CaptureHostNetwork).await;
    let PrivOutcome::Ok {
        output: PrivOutput::Captured { capture_id, path },
    } = r.outcome
    else {
        panic!("capture failed")
    };
    let stored = path.join("files/0/a.yaml");
    fs::remove_file(&stored).expect("rm");
    std::os::unix::fs::symlink("/etc/hostname", &stored).expect("ln");
    let r = h.approved(PrivOp::RestoreHostNetwork { capture_id }).await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    assert_eq!(
        fs::read_to_string(netplan.join("a.yaml")).expect("r"),
        "orig"
    );
}

#[tokio::test]
async fn link_state_only_for_vopnsense_ports() {
    let h = Harness::new();
    let r = h
        .unapproved(PrivOp::SetLinkState {
            iface: "br-lan".into(),
            up: true,
        })
        .await;
    assert_eq!(ok_message(&r), "br-lan set up");
    assert_eq!(
        h.argvs(),
        vec![v(&[IP, "link", "set", "dev", "br-lan", "up"])]
    );
    h.exec.clear_calls();
    h.exec.on(
        &[IP, "-j", "link", "show", "dev", "vnet3"],
        CommandOutput::ok(r#"[{"ifname":"vnet3","master":"br-wan"}]"#),
    );
    let r = h
        .unapproved(PrivOp::SetLinkState {
            iface: "vnet3".into(),
            up: false,
        })
        .await;
    assert_eq!(ok_message(&r), "vnet3 set down");
    assert_eq!(
        h.argvs(),
        vec![
            v(&[IP, "-j", "link", "show", "dev", "vnet3"]),
            v(&[IP, "link", "set", "dev", "vnet3", "down"])
        ]
    );
    h.exec.on(
        &[IP, "-j", "link", "show", "dev", "vnet4"],
        CommandOutput::ok(r#"[{"ifname":"vnet4","master":"virbr0"}]"#),
    );
    let r = h
        .unapproved(PrivOp::SetLinkState {
            iface: "vnet4".into(),
            up: false,
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    let r = h
        .unapproved(PrivOp::SetLinkState {
            iface: "eth0".into(),
            up: false,
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument);
}

#[tokio::test]
async fn service_control_and_sysctl() {
    let h = Harness::new();
    let r = h
        .approved(PrivOp::ServiceControl {
            unit: "vopnsensed.service".into(),
            action: ServiceAction::Restart,
        })
        .await;
    assert!(ok_message(&r).contains("Restart"));
    assert_eq!(
        h.argvs(),
        vec![v(&[
            SYSTEMCTL,
            "--no-ask-password",
            "restart",
            "--",
            "vopnsensed.service"
        ])]
    );
    for unit in ["ssh.service", "vopnsense-x;reboot", "-vopnsensed"] {
        let r = h
            .approved(PrivOp::ServiceControl {
                unit: unit.into(),
                action: ServiceAction::Disable,
            })
            .await;
        assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument, "{unit}");
    }
    h.exec.clear_calls();
    let r = h
        .approved(PrivOp::SetSysctl {
            key: "net.ipv6.conf.br-lan.forwarding".into(),
            value: "1".into(),
        })
        .await;
    assert_eq!(ok_message(&r), "net.ipv6.conf.br-lan.forwarding = 1");
    assert_eq!(
        h.argvs(),
        vec![v(&[SYSCTL, "-w", "net/ipv6/conf/br-lan/forwarding=1"])]
    );
    // VLAN devices keep their dot: procps must not turn br-lan.20 into br-lan/20
    h.exec.clear_calls();
    let r = h
        .approved(PrivOp::SetSysctl {
            key: "net.ipv6.conf.br-lan.20.forwarding".into(),
            value: "1".into(),
        })
        .await;
    assert_eq!(ok_message(&r), "net.ipv6.conf.br-lan.20.forwarding = 1");
    assert_eq!(
        h.argvs(),
        vec![v(&[SYSCTL, "-w", "net/ipv6/conf/br-lan.20/forwarding=1"])]
    );
    for (k, val) in [
        ("kernel.core_pattern", "1"),
        ("net.ipv6.conf.eth0.forwarding", "1"),
        ("net.ipv4.ip_forward", "2"),
    ] {
        let r = h
            .approved(PrivOp::SetSysctl {
                key: k.into(),
                value: val.into(),
            })
            .await;
        assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument, "{k}");
    }
}

#[tokio::test]
async fn foreign_vm_graceful_only() {
    let h = Harness::new();
    let cases: Vec<(PrivOp, Vec<String>)> = vec![
        (
            PrivOp::ShutdownForeignVm {
                kind: ForeignVmKind::Libvirt,
                id: "win11".into(),
                uri: Some("qemu:///system".into()),
                owner: None,
                project: None,
            },
            v(&[
                VIRSH,
                "-c",
                "qemu:///system",
                "shutdown",
                "--domain",
                "win11",
            ]),
        ),
        (
            PrivOp::ShutdownForeignVm {
                kind: ForeignVmKind::Libvirt,
                id: "boxes1".into(),
                uri: Some("qemu:///session".into()),
                owner: Some("alice".into()),
                project: None,
            },
            v(&[
                RUNUSER,
                "-u",
                "alice",
                "--",
                VIRSH,
                "-c",
                "qemu:///session",
                "shutdown",
                "--domain",
                "boxes1",
            ]),
        ),
        (
            PrivOp::ShutdownForeignVm {
                kind: ForeignVmKind::Virtualbox,
                id: "vb".into(),
                uri: None,
                owner: Some("alice".into()),
                project: None,
            },
            v(&[
                RUNUSER,
                "-u",
                "alice",
                "--",
                VBOXMANAGE,
                "controlvm",
                "vb",
                "acpipowerbutton",
            ]),
        ),
        (
            PrivOp::ShutdownForeignVm {
                kind: ForeignVmKind::Vmware,
                id: "/home/alice/vm/x.vmx".into(),
                uri: None,
                owner: Some("root".into()),
                project: None,
            },
            v(&[VMRUN, "-T", "ws", "stop", "/home/alice/vm/x.vmx", "soft"]),
        ),
        (
            PrivOp::ShutdownForeignVm {
                kind: ForeignVmKind::Lxd,
                id: "vm1".into(),
                uri: None,
                owner: None,
                project: None,
            },
            v(&[LXC, "stop", "vm1"]),
        ),
        (
            PrivOp::ShutdownForeignVm {
                kind: ForeignVmKind::Lxd,
                id: "ci-runner".into(),
                uri: None,
                owner: None,
                project: Some("ci".into()),
            },
            v(&[LXC, "stop", "--project", "ci", "ci-runner"]),
        ),
        (
            PrivOp::ShutdownForeignVm {
                kind: ForeignVmKind::Incus,
                id: "win".into(),
                uri: None,
                owner: None,
                project: Some("default".into()),
            },
            v(&[INCUS, "stop", "--project", "default", "win"]),
        ),
        (
            PrivOp::ShutdownForeignVm {
                kind: ForeignVmKind::Multipass,
                id: "mp".into(),
                uri: None,
                owner: None,
                project: None,
            },
            v(&[MULTIPASS, "stop", "mp"]),
        ),
    ];
    for (op, argv) in cases {
        h.exec.clear_calls();
        let r = h.approved(op).await;
        assert!(ok_message(&r).contains("graceful shutdown requested"));
        assert_eq!(h.argvs(), vec![argv]);
    }
    assert_eq!(
        h.exec.calls()[0].env,
        Vec::<(String, String)>::new(),
        "system multipass runs without a user environment"
    );
    // invalid: option injection, missing owner for session, unknown user
    for op in [
        PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Lxd,
            id: "--force".into(),
            uri: None,
            owner: None,
            project: None,
        },
        PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Libvirt,
            id: "x".into(),
            uri: Some("qemu:///session".into()),
            owner: None,
            project: None,
        },
        PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Virtualbox,
            id: "x".into(),
            uri: None,
            owner: Some("mallory".into()),
            project: None,
        },
        PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Libvirt,
            id: "x".into(),
            uri: Some("qemu+ssh://h/system".into()),
            owner: None,
            project: None,
        },
        PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Incus,
            id: "x".into(),
            uri: None,
            owner: None,
            project: Some("--force".into()),
        },
        PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Multipass,
            id: "x".into(),
            uri: None,
            owner: None,
            project: Some("p".into()),
        },
    ] {
        let r = h.approved(op).await;
        assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument);
    }
    // a VM shutdown without its own approval is refused
    let r = h
        .unapproved(PrivOp::ShutdownForeignVm {
            kind: ForeignVmKind::Lxd,
            id: "vm1".into(),
            uri: None,
            owner: None,
            project: None,
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ApprovalInvalid);
}

/// Writes a release with its `SHA256SUMS` below `base/<id>` (what
/// `vopnsense-install` leaves in `/opt/vopnsense/releases`, or what the
/// controller stages).
fn write_release(h: &Harness, base: &std::path::Path, id: &str, tamper: bool, extra: bool) {
    use sha2::{Digest, Sha256};
    let dir = base.join(id);
    fs::create_dir_all(dir.join("bin")).expect("mkdir");
    fs::create_dir_all(dir.join("packaging/systemd")).expect("mkdir");
    let files = [
        ("bin/vopnsensed", "ELF"),
        ("packaging/systemd/vopnsensed.service", "[Service]\n"),
        ("packaging/systemd/other.service", "[Service]\n"),
    ];
    let mut sums = String::new();
    for (rel, content) in files {
        fs::write(dir.join(rel), content).expect("w");
        sums.push_str(&format!(
            "{}  {rel}\n",
            hex::encode(Sha256::digest(content.as_bytes()))
        ));
    }
    fs::write(dir.join("SHA256SUMS"), sums).expect("w");
    if tamper {
        fs::write(dir.join("bin/vopnsensed"), "EVIL").expect("w");
    }
    if extra {
        fs::write(dir.join("bin/extra"), "x").expect("w");
    }
    strip_group_other_write(h.root());
}

fn installed(h: &Harness) -> std::path::PathBuf {
    h.root().join("opt/vopnsense/releases")
}

#[tokio::test]
async fn install_release_activates_root_installed_and_uninstall_keeps_data() {
    let h = Harness::new();
    write_release(&h, &installed(&h), "2026.12.1", false, false);
    let r = h
        .approved(PrivOp::InstallRelease {
            release_id: "2026.12.1".into(),
        })
        .await;
    let msg = ok_message(&r);
    assert!(
        msg.contains("activated (3 files verified, units: vopnsensed.service)"),
        "{msg}"
    );
    let rel = installed(&h).join("2026.12.1");
    assert_eq!(
        fs::read_link(h.root().join("opt/vopnsense/current")).expect("current"),
        std::path::PathBuf::from("releases/2026.12.1")
    );
    assert!(
        h.root()
            .join("etc/systemd/system/vopnsensed.service")
            .exists()
    );
    assert!(!h.root().join("etc/systemd/system/other.service").exists());
    assert_eq!(
        h.argvs(),
        vec![v(&[SYSTEMCTL, "--no-ask-password", "daemon-reload"])]
    );
    // activating again is idempotent
    let r = h
        .approved(PrivOp::InstallRelease {
            release_id: "2026.12.1".into(),
        })
        .await;
    assert!(ok_message(&r).contains("activated"));
    // a corrupted or extended installed copy is refused; current stays
    write_release(&h, &installed(&h), "bad1", true, false);
    let r = h
        .approved(PrivOp::InstallRelease {
            release_id: "bad1".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument);
    assert!(err_message(&r).contains("SHA-256 mismatch"));
    write_release(&h, &installed(&h), "bad2", false, true);
    let r = h
        .approved(PrivOp::InstallRelease {
            release_id: "bad2".into(),
        })
        .await;
    assert!(err_message(&r).contains("not listed"));
    assert_eq!(
        fs::read_link(h.root().join("opt/vopnsense/current")).expect("current"),
        std::path::PathBuf::from("releases/2026.12.1")
    );
    for bad in ["../x", "/abs", "a b"] {
        let r = h
            .approved(PrivOp::InstallRelease {
                release_id: bad.into(),
            })
            .await;
        assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument);
    }
    // daemon-reload failure is reported
    h.exec.once(&[SYSTEMCTL], CommandOutput::fail(1, "dbus"));
    let r = h
        .approved(PrivOp::InstallRelease {
            release_id: "2026.12.1".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);

    // uninstall
    h.exec.clear_calls();
    fs::write(h.runtime_root().join("data.db"), "keep").expect("w");
    let r = h
        .approved(PrivOp::UninstallService { keep_data: false })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument);
    let r = h
        .approved(PrivOp::UninstallService { keep_data: true })
        .await;
    assert!(ok_message(&r).contains("removed units: vopnsensed.service"));
    assert_eq!(
        h.argvs(),
        vec![
            v(&[
                SYSTEMCTL,
                "--no-ask-password",
                "disable",
                "--now",
                "--",
                "vopnsensed.service"
            ]),
            v(&[
                SYSTEMCTL,
                "--no-ask-password",
                "disable",
                "--",
                "vopnsense-privileged.socket"
            ]),
            v(&[SYSTEMCTL, "--no-ask-password", "daemon-reload"]),
        ]
    );
    assert!(
        !h.root()
            .join("etc/systemd/system/vopnsensed.service")
            .exists()
    );
    assert!(!h.root().join("opt/vopnsense/current").exists());
    assert!(rel.exists());
    assert_eq!(
        fs::read_to_string(h.runtime_root().join("data.db")).expect("data"),
        "keep"
    );
}

#[tokio::test]
async fn install_release_never_installs_controller_staged_code() {
    let h = Harness::new();
    // the controller can write a release and a matching manifest into its
    // staging directory: the helper must not turn that into root code
    let staged = h.root().join("var/lib/vopnsense/staged-releases");
    write_release(&h, &staged, "evil", false, false);
    let r = h
        .approved(PrivOp::InstallRelease {
            release_id: "evil".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied, "{r:?}");
    assert!(err_message(&r).contains("pkexec vopnsense-install"));
    assert!(!installed(&h).join("evil").exists());
    assert!(!h.root().join("opt/vopnsense/current").exists());
    assert!(
        !h.root()
            .join("etc/systemd/system/vopnsensed.service")
            .exists()
    );
    assert!(h.argvs().is_empty());
}

#[tokio::test]
async fn install_release_refuses_untrusted_installed_copies() {
    let h = Harness::new();
    // a symlink in place of the release directory
    write_release(&h, &h.root().join("elsewhere"), "r0", false, false);
    fs::create_dir_all(installed(&h)).expect("mkdir");
    std::os::unix::fs::symlink(h.root().join("elsewhere/r0"), installed(&h).join("lnk"))
        .expect("ln");
    let r = h
        .approved(PrivOp::InstallRelease {
            release_id: "lnk".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    // a file in place of the release directory
    fs::write(installed(&h).join("file"), "x").expect("w");
    let r = h
        .approved(PrivOp::InstallRelease {
            release_id: "file".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    // a release directory writable by group or others
    write_release(&h, &installed(&h), "r1", false, false);
    fs::set_permissions(installed(&h).join("r1"), fs::Permissions::from_mode(0o775))
        .expect("chmod");
    let r = h
        .approved(PrivOp::InstallRelease {
            release_id: "r1".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    assert!(err_message(&r).contains("writable by group or others"));
    // an empty manifest is invalid
    fs::set_permissions(installed(&h).join("r1"), fs::Permissions::from_mode(0o755))
        .expect("chmod");
    fs::write(installed(&h).join("r1/SHA256SUMS"), "").expect("w");
    let r = h
        .approved(PrivOp::InstallRelease {
            release_id: "r1".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument);
    assert!(!h.root().join("opt/vopnsense/current").exists());
}

#[tokio::test]
async fn read_journal_returns_entries() {
    let h = Harness::new();
    let _ = h
        .unapproved(PrivOp::SetLinkState {
            iface: "br-wan".into(),
            up: true,
        })
        .await;
    let r = h.unapproved(PrivOp::ReadJournal { since: None }).await;
    match r.outcome {
        PrivOutcome::Ok {
            output: PrivOutput::Journal { entries },
        } => {
            assert_eq!(entries.len(), 1);
            assert_eq!(entries[0].op, "set_link_state");
            assert_eq!(entries[0].peer_uid, my_uid());
        }
        o => panic!("unexpected {o:?}"),
    }
    let r = h
        .unapproved(PrivOp::ReadJournal {
            since: Some(vop_domain::units::UtcTimestamp::from_millis(NOW_MS + 1)),
        })
        .await;
    assert!(
        matches!(r.outcome, PrivOutcome::Ok { output: PrivOutput::Journal { entries } } if entries.is_empty())
    );
}

fn nic(pci: &str, mac: &str, name: &str) -> NicIdentity {
    NicIdentity {
        pci_path: pci.into(),
        perm_mac: mac.parse().expect("mac"),
        name: name.into(),
        kind: NicKind::Ethernet,
    }
}

#[tokio::test]
async fn topology_identities_are_verified_and_matched() {
    let h = Harness::new();
    let spec = HostTopologySpec {
        wan_identity: Some(nic("0000:01:00.0", "00:11:22:33:44:01", "enp1s0")),
        lan_identity: Some(nic("0000:02:00.0", "00:11:22:33:44:02", "enp2s0")),
        ..topo()
    };
    // the LAN NIC name now belongs to another device: refused, nothing written
    h.exec.on(
        &[UDEVADM, "info", "--query=property", "/sys/class/net/enp1s0"],
        CommandOutput::ok("ID_PATH=pci-0000:01:00.0\n"),
    );
    h.exec.once(
        &[UDEVADM, "info", "--query=property", "/sys/class/net/enp2s0"],
        CommandOutput::ok("ID_PATH=pci-0000:03:00.0\n"),
    );
    h.exec.on(
        &[UDEVADM, "info", "--query=property", "/sys/class/net/enp2s0"],
        CommandOutput::ok("ID_PATH=pci-0000:02:00.0\n"),
    );
    h.exec.on(
        &[IP, "-j", "link", "show", "dev", "enp1s0"],
        CommandOutput::ok(
            r#"[{"ifname":"enp1s0","address":"00:11:22:33:44:01","master":"br-wan"}]"#,
        ),
    );
    h.exec.on(
        &[IP, "-j", "link", "show", "dev", "enp2s0"],
        CommandOutput::ok(r#"[{"ifname":"enp2s0","address":"02:aa:00:00:00:02","permaddr":"00:11:22:33:44:02","master":"br-lan"}]"#),
    );
    let r = h
        .approved(PrivOp::ApplyHostTopology { spec: spec.clone() })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    assert!(
        err_message(&r).contains("enp2s0 is not the selected NIC"),
        "{r:?}"
    );
    let nd = h.root().join("etc/systemd/network");
    assert!(!nd.join("00-vopnsense-port-enp2s0.network").exists());
    // the right devices: applied, port files matched by identity too
    let r = h.approved(PrivOp::ApplyHostTopology { spec }).await;
    assert!(ok_message(&r).starts_with("host topology applied"), "{r:?}");
    let lan = fs::read_to_string(nd.join("00-vopnsense-port-enp2s0.network")).expect("lan port");
    assert!(
        lan.contains("Name=enp2s0\nPath=pci-0000:02:00.0\nPermanentMACAddress=00:11:22:33:44:02\n"),
        "{lan}"
    );
    // a wrong permanent MAC is refused as well
    let other = HostTopologySpec {
        wan_identity: Some(nic("0000:01:00.0", "00:11:22:33:44:09", "enp1s0")),
        ..topo()
    };
    let r = h.approved(PrivOp::ApplyHostTopology { spec: other }).await;
    assert!(
        err_message(&r).contains("enp1s0 is not the selected NIC"),
        "{r:?}"
    );
}

#[tokio::test]
async fn unknown_forwarding_readings_and_failed_nft_queries_never_prove_isolation() {
    let h = Harness::new();
    h.loaded_table("bridge", "vopnsense_boot_guard");
    h.loaded_table("bridge", "vopnsense_bridge");
    h.exec.on(
        &[SYSCTL, "-e", "-n", "net/ipv4/conf/br-lan/forwarding"],
        CommandOutput::fail(1, "access denied"),
    );
    h.exec.on(&[SYSCTL, "-e"], CommandOutput::ok("0"));
    h.exec.on(
        &[NFT, "list", "table", "inet"],
        CommandOutput::fail(1, "No such file or directory"),
    );
    let reply = h.unapproved(PrivOp::HostForwardingStatus).await;
    let PrivOutcome::Ok {
        output: PrivOutput::ForwardingStatus { status },
    } = reply.outcome
    else {
        panic!("{reply:?}")
    };
    assert!(
        status.forwarding_unknown() && !status.forwarding_disabled(),
        "{status:?}"
    );
    assert!(
        status
            .forwarding
            .iter()
            .any(|r| r.key == "net.ipv4.conf.br-lan.forwarding" && r.value.is_none())
    );

    for response in [
        CommandOutput::fail(1, "Operation not permitted"),
        CommandOutput::ok("table inet another {}"),
    ] {
        let h = Harness::new();
        h.loaded_table("bridge", "vopnsense_boot_guard");
        h.loaded_table("bridge", "vopnsense_bridge");
        h.exec.on(
            &[NFT, "list", "table", "inet", "vopnsense_fallback"],
            response,
        );
        let r = h.unapproved(PrivOp::HostForwardingStatus).await;
        assert!(err_message(&r).contains("vopnsense_fallback"), "{r:?}");
        assert_eq!(
            h.argvs()
                .iter()
                .filter(|a| a.ends_with(&["vopnsense_fallback".to_owned()]))
                .count(),
            3
        );
    }
}

#[tokio::test]
async fn status_queries_without_fallback() {
    let h = Harness::new();
    h.loaded_table("bridge", "vopnsense_boot_guard");
    h.loaded_table("bridge", "vopnsense_bridge");
    h.exec.on(
        &[NFT, "list", "table", "inet"],
        CommandOutput::fail(1, "No such file or directory"),
    );
    h.exec.on(
        &[SYSCTL, "-e", "-n", "net/ipv4/ip_forward"],
        CommandOutput::ok("1\n"),
    );
    h.exec.on(
        &[SYSCTL, "-e", "-n", "net/ipv6/conf/all/forwarding"],
        CommandOutput::ok("0\n"),
    );
    h.exec.on(
        &[SYSCTL, "-e", "-n", "net/ipv4/conf/br-wan/forwarding"],
        CommandOutput::ok("0\n"),
    );
    h.exec.on(
        &[SYSCTL, "-e", "-n", "net/ipv4/conf/br-lan/forwarding"],
        CommandOutput::ok("0\n"),
    );
    // read-only: no approval needed
    let r = h.unapproved(PrivOp::HostForwardingStatus).await;
    let PrivOutcome::Ok {
        output: PrivOutput::ForwardingStatus { status },
    } = &r.outcome
    else {
        panic!("{r:?}")
    };
    assert!(status.boot_guard_loaded && status.bridge_table_loaded && !status.fallback_loaded);
    assert!(!status.route_guard_loaded);
    assert!(
        h.argvs()
            .contains(&v(&[NFT, "list", "table", "inet", "vopnsense_failclosed"]))
    );
    assert_eq!(
        status.forwarding.len(),
        4,
        "absent per-interface keys are left out: {:?}",
        status.forwarding
    );
    assert!(!status.forwarding_unknown());
    assert!(
        status.forwarding_disabled(),
        "ip_forward=1 but the bridges do not forward"
    );
    assert!(h.argvs().contains(&v(&[
        NFT,
        "list",
        "table",
        "bridge",
        "vopnsense_boot_guard"
    ])));

    let r = h.unapproved(PrivOp::FallbackVerify).await;
    let PrivOutcome::Ok {
        output: PrivOutput::FallbackChecks { report },
    } = &r.outcome
    else {
        panic!("{r:?}")
    };
    assert_eq!(report.checks.len(), REQUIRED_FALLBACK_CHECKS.len());
    assert!(
        report
            .checks
            .iter()
            .all(|c| !c.passed && c.detail == "fallback is not active")
    );
    assert!(!report.passed());

    let r = h.with_grant(PrivOp::FallbackDeactivate, 1).await;
    assert_eq!(ok_message(&r), "fallback not active");
    assert_eq!(deactivated_leases(&r), None);

    // HW-04: libvirt's ip_forward 0->1 write turned forwarding on for the
    // bridges; with the route guard loaded the host still does not route
    let h = Harness::new();
    h.loaded_table("bridge", "vopnsense_boot_guard");
    h.loaded_table("bridge", "vopnsense_bridge");
    h.loaded_table("inet", "vopnsense_failclosed");
    h.exec.on(
        &[NFT, "list", "table", "inet", "vopnsense_fallback"],
        CommandOutput::fail(1, "No such file or directory"),
    );
    h.exec.on(&[SYSCTL, "-e", "-n"], CommandOutput::ok("1\n"));
    let r = h.unapproved(PrivOp::HostForwardingStatus).await;
    let PrivOutcome::Ok {
        output: PrivOutput::ForwardingStatus { status },
    } = &r.outcome
    else {
        panic!("{r:?}")
    };
    assert!(status.route_guard_loaded && status.bridge_forwarding_enabled());
    assert!(status.forwarding_disabled(), "{status:?}");
}

#[tokio::test]
async fn dhcp_probe_is_read_only_and_needs_no_approval() {
    use std::sync::Arc;
    use vop_contracts::privileged::{DhcpFamily, DhcpOffer, DhcpProbeSpec};
    use vopnsense_privileged::dhcp_probe::ScriptedProber;
    let op = PrivOp::DhcpProbe {
        nic: "enp2s0".into(),
        probes: vec![
            DhcpProbeSpec {
                vlan: None,
                families: [DhcpFamily::V4, DhcpFamily::V6].into(),
            },
            DhcpProbeSpec {
                vlan: Some(20),
                families: [DhcpFamily::V4].into(),
            },
        ],
        listen_ms: 5_000,
    };
    // the default helper has no prober: every segment is incomplete
    let h = Harness::new();
    let r = h.unapproved(op.clone()).await;
    let PrivOutcome::Ok {
        output: PrivOutput::DhcpProbe { results },
    } = &r.outcome
    else {
        panic!("{r:?}");
    };
    assert_eq!(results.len(), 2);
    assert!(results.iter().all(|o| !o.completed && o.error.is_some()));
    assert_eq!(
        h.argvs(),
        vec![ip_link_show("enp2s0").argv()],
        "only the state of the link is read"
    );
    assert!(h.journal_text().contains("dhcp_probe"));
    // with a prober: offers per VLAN, in request order
    let offer = DhcpOffer {
        family: DhcpFamily::V4,
        server: "192.168.20.1".parse().expect("ip"),
        server_mac: Some("00:11:22:33:44:55".parse().expect("mac")),
    };
    let prober = Arc::new(ScriptedProber::new(vec![(Some(20), offer.clone())]));
    let h = Harness::with_prober(prober.clone());
    let r = h.unapproved(op).await;
    let PrivOutcome::Ok {
        output: PrivOutput::DhcpProbe { results },
    } = &r.outcome
    else {
        panic!("{r:?}");
    };
    assert!(results.iter().all(|o| o.completed));
    assert!(results[0].offers.is_empty());
    assert_eq!(results[1].offers, vec![offer]);
    let calls = prober.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "enp2s0");
    assert_eq!(calls[0].2, std::time::Duration::from_secs(5));
    assert!(
        h.journal_text().contains("1 offer(s)"),
        "{}",
        h.journal_text()
    );
    // invalid arguments are refused at admission
    let r = h
        .unapproved(PrivOp::DhcpProbe {
            nic: "enp2s0".into(),
            probes: vec![],
            listen_ms: 5_000,
        })
        .await;
    assert!(
        matches!(
            r.outcome,
            PrivOutcome::Err {
                code: PrivErrorCode::InvalidArgument,
                ..
            }
        ),
        "{r:?}"
    );
}

/// A NIC that no network manager configures is down before activation: it is
/// set up for the probe and down again afterwards, on every path.
#[tokio::test]
async fn dhcp_probe_raises_a_down_nic_and_puts_it_back() {
    use std::sync::Arc;
    use vop_contracts::privileged::{DhcpFamily, DhcpProbeOutcome, DhcpProbeSpec};
    use vopnsense_privileged::dhcp_probe::ScriptedProber;
    let op = PrivOp::DhcpProbe {
        nic: "enp2s0".into(),
        probes: vec![DhcpProbeSpec {
            vlan: None,
            families: [DhcpFamily::V4].into(),
        }],
        listen_ms: 5_000,
    };
    let flags = |f: &str| {
        CommandOutput::ok(format!(
            r#"[{{"ifname":"enp2s0","flags":["BROADCAST"{f}]}}]"#
        ))
    };
    let show = ["-j", "link", "show", "dev", "enp2s0"];
    let show: Vec<&str> = std::iter::once(IP).chain(show).collect();
    let set = |up: bool| ip_link_state("enp2s0", up).argv();
    let changes = |h: &Harness| -> Vec<Vec<String>> {
        h.argvs()
            .into_iter()
            .filter(|a| !a.contains(&"show".to_owned()))
            .collect()
    };
    let outcomes = |r: &vop_contracts::privileged::PrivResponse| -> Vec<DhcpProbeOutcome> {
        match &r.outcome {
            PrivOutcome::Ok {
                output: PrivOutput::DhcpProbe { results },
            } => results.clone(),
            o => panic!("{o:?}"),
        }
    };
    for (name, physical, first, up_fails, carrier, probed, changed) in [
        ("carrier after a while", true, "", false, true, 1, true),
        ("no carrier", true, "", false, false, 1, true),
        ("cannot be set up", true, "", true, false, 0, true),
        ("already up", true, r#","UP""#, false, false, 1, false),
        ("not a physical NIC", false, "", false, false, 1, false),
    ] {
        let prober = Arc::new(ScriptedProber::new(vec![]));
        let h = Harness::with_prober(prober.clone());
        if physical {
            fs::create_dir_all(h.root().join("sys/class/net/enp2s0/device")).expect("sysfs");
        }
        h.exec.once(&show, flags(first));
        h.exec.once(&show, flags(r#","UP""#));
        h.exec.on(
            &show,
            flags(if carrier {
                r#","UP","LOWER_UP""#
            } else {
                r#","UP""#
            }),
        );
        if up_fails {
            let up = set(true);
            let up: Vec<&str> = up.iter().map(String::as_str).collect();
            h.exec
                .on(&up, CommandOutput::fail(2, "Operation not permitted"));
        }
        let results = outcomes(&h.unapproved(op.clone()).await);
        assert_eq!(prober.calls().len(), probed, "{name}");
        assert_eq!(results.len(), 1, "{name}");
        assert_eq!(results[0].completed, probed == 1, "{name}");
        assert_eq!(results[0].error.is_some(), probed == 0, "{name}");
        let expected = if changed {
            vec![set(true), set(false)]
        } else {
            vec![]
        };
        assert_eq!(changes(&h), expected, "{name}");
    }
}

/// PRE-002: on an Ubuntu Desktop host only NetworkManager runs. Activation
/// turns systemd-networkd on, and the restore turns it off again.
#[tokio::test]
async fn topology_starts_a_disabled_networkd_and_the_restore_stops_it() {
    let systemctl =
        |action: &str, unit: &str| v(&[SYSTEMCTL, "--no-ask-password", action, "--", unit]);
    let on = |h: &Harness, argv: Vec<String>, out: CommandOutput, once: bool| {
        let prefix: Vec<&str> = argv.iter().map(String::as_str).collect();
        if once {
            h.exec.once(&prefix, out);
        } else {
            h.exec.on(&prefix, out);
        }
    };
    const NETWORKD: &str = "systemd-networkd.service";
    const WAIT: &str = "systemd-networkd-wait-online.service";
    const SOCKET: &str = "systemd-networkd.socket";
    let h = Harness::new();
    h.exec
        .on(&[NMCLI, "-g"], CommandOutput::ok("10 (unmanaged)"));
    h.script_ports("enp1s0", "enp2s0");
    let (capture_id, _) = backup(&h).await;
    // stopped until the start; `enabled` in /run only does not last
    on(
        &h,
        systemctl("is-active", NETWORKD),
        CommandOutput::fail(3, "inactive"),
        true,
    );
    let h_out = |status, text: &str| {
        let mut out = CommandOutput::fail(status, "");
        out.stdout = text.as_bytes().to_vec();
        out
    };
    on(
        &h,
        systemctl("is-enabled", NETWORKD),
        h_out(0, "enabled-runtime\n"),
        true,
    );
    for unit in [
        SOCKET,
        "systemd-networkd-varlink.socket",
        "systemd-networkd-resolve-hook.socket",
    ] {
        on(
            &h,
            systemctl("is-enabled", unit),
            h_out(1, "disabled\n"),
            false,
        );
        on(
            &h,
            systemctl("is-active", unit),
            h_out(3, "inactive\n"),
            true,
        );
    }
    // this one the host uses for itself
    on(
        &h,
        systemctl("is-enabled", "systemd-network-generator.service"),
        h_out(0, "enabled\n"),
        false,
    );
    on(
        &h,
        systemctl("is-enabled", WAIT),
        h_out(1, "disabled\n"),
        false,
    );
    h.exec.clear_calls();
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    assert!(ok_message(&r).starts_with("host topology applied"), "{r:?}");
    let argvs = h.argvs();
    let at = |a: &[String]| {
        argvs
            .iter()
            .position(|x| x == a)
            .unwrap_or_else(|| panic!("{a:?} missing in {argvs:?}"))
    };
    let order = [
        at(&v(&[NMCLI, "general", "reload", "conf"])),
        at(&systemctl("enable", NETWORKD)),
        at(&systemctl("disable", WAIT)),
        at(&systemctl("start", NETWORKD)),
        at(&v(&[NETWORKCTL, "reload"])),
    ];
    assert!(order.is_sorted(), "{order:?}");
    let record = || fs::read_to_string(h.paths.topology_file()).expect("record");
    let recorded: serde_json::Value = serde_json::from_str(&record()).expect("json");
    assert_eq!(
        recorded["networkd_before"],
        serde_json::json!({"enabled": ["systemd-network-generator.service"], "active": []})
    );
    // applying again does not take the appliance's own state for the host's
    let before = record();
    h.exec.clear_calls();
    let r = h.approved(PrivOp::ApplyHostTopology { spec: topo() }).await;
    assert_eq!(ok_message(&r), "host topology unchanged");
    assert_eq!(record(), before);
    assert!(!h.argvs().contains(&systemctl("start", NETWORKD)));

    // the restore: bridges first, then the service, its sockets before it
    on(
        &h,
        systemctl("is-active", NETWORKD),
        h_out(0, "active\n"),
        true,
    );
    on(
        &h,
        systemctl("is-active", NETWORKD),
        h_out(3, "inactive\n"),
        false,
    );
    h.exec.clear_calls();
    ok_message(&h.approved(PrivOp::RestoreHostNetwork { capture_id }).await);
    let argvs = h.argvs();
    let at = |a: &[String]| {
        argvs
            .iter()
            .position(|x| x == a)
            .unwrap_or_else(|| panic!("{a:?} missing in {argvs:?}"))
    };
    let order = [
        at(&v(&[NETWORKCTL, "delete", "br-wan", "br-lan"])),
        at(&systemctl("disable", NETWORKD)),
        at(&systemctl("enable", "systemd-network-generator.service")),
        at(&systemctl("stop", SOCKET)),
        at(&systemctl("stop", NETWORKD)),
        at(&v(&[NMCLI, "connection", "reload"])),
    ];
    assert!(order.is_sorted(), "{order:?}");
    assert!(
        !argvs.contains(&v(&[NETWORKCTL, "reload"])),
        "it would start the stopped service again"
    );
    assert!(!h.paths.topology_file().exists());
}

/// NET-006: a changed VLAN list reaches the taps of a running VM, but taps
/// detached for fail-open stay detached.
#[tokio::test]
async fn topology_reconfigures_the_taps_of_a_running_vm() {
    let h = Harness::new();
    h.exec
        .on(&[NMCLI, "-g"], CommandOutput::ok("10 (unmanaged)"));
    h.script_ports("enp1s0", "enp2s0");
    let taps = v(&[NETWORKCTL, "reconfigure", "vop-wan", "vop-lan"]);
    let mut spec = topo();
    ok_message(
        &h.approved(PrivOp::ApplyHostTopology { spec: spec.clone() })
            .await,
    );
    assert!(!h.argvs().contains(&taps), "no VM, no taps");
    for tap in ["vop-wan", "vop-lan"] {
        fs::create_dir_all(h.root().join("sys/class/net").join(tap)).expect("sysfs");
    }
    spec.vlan_ids = vec![20, 30];
    h.exec.clear_calls();
    ok_message(
        &h.approved(PrivOp::ApplyHostTopology { spec: spec.clone() })
            .await,
    );
    assert!(h.argvs().contains(&taps));
    // unknown or active fail-open state: hands off
    fs::create_dir_all(h.paths.fallback_state_file().parent().expect("dir")).expect("mkdir");
    fs::write(h.paths.fallback_state_file(), "{").expect("w");
    spec.vlan_ids = vec![20];
    h.exec.clear_calls();
    ok_message(&h.approved(PrivOp::ApplyHostTopology { spec }).await);
    assert!(!h.argvs().contains(&taps));
}
