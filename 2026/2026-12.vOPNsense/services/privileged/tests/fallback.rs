//! Requirements: FAIL-004, FAIL-005, APP-002, LOG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b9d3a6-0796-46fa-b502-da29022b65ad
//!
//! Fail-open fallback activation/deactivation through the fake executor:
//! exact argv order, policy grant handling, resumption, profile validation,
//! networkd first-match precedence, lease export without symlink races,
//! forged state records and PPPoE secret redaction.

mod common;

use common::*;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use vop_contracts::privileged::{JournalOutcome, PrivErrorCode, PrivOp};
use vopnsense_privileged::CommandOutput;
use vopnsense_privileged::commands::*;

const NFT_TEXT: &str = "table inet vopnsense_fallback {\n chain forward { type filter hook forward priority 0; policy drop; }\n}\n";
const ROUTE_GUARD_TEXT: &str = "table inet vopnsense_failclosed {\n chain forward { type filter hook forward priority -200; policy accept; iifname \"br-lan\" counter drop; }\n}\n";
const PPPOE_PASSWORD: &str = "Sup3r-S3cret-PPPoE";
const WAN_DROPIN_DIR: &str = "90-vopnsense-br-wan.network.d";
const LAN_DROPIN_DIR: &str = "90-vopnsense-br-lan.network.d";
const DROPIN: &str = "50-vopnsense-fallback.conf";
const VLAN_NETDEV: &str = "90-vopnsense-fallback-br-lan.20.netdev";
const VLAN_NETWORK: &str = "90-vopnsense-fallback-br-lan.20.network";

fn write_profile(h: &Harness, id: &str, pppoe: bool) -> PathBuf {
    let dir = h.runtime_root().join("fallback").join(id);
    fs::create_dir_all(dir.join("networkd")).expect("mkdir");
    let wan = if pppoe {
        serde_json::json!({"mode": "pppoe", "user": "user@isp", "mtu": 1492})
    } else {
        serde_json::json!({"mode": "dhcp"})
    };
    let profile = serde_json::json!({
        "schema": 1,
        "vm_taps": ["vnet-wan", "vnet-lan"],
        "bridge_macs": [
            {"iface": "br-wan", "mac": "02:00:00:00:00:01"},
            {"iface": "br-lan", "mac": "02:00:00:00:00:02"}
        ],
        "addresses": [
            {"iface": "br-lan", "cidr": "192.168.1.1/24"},
            {"iface": "br-lan", "cidr": "fd00:1::1/64"},
            {"iface": "br-lan.20", "cidr": "10.0.20.1/24"}
        ],
        "announce": [
            {"iface": "br-lan", "ip": "192.168.1.1", "mac": "02:00:00:00:00:02"},
            {"iface": "br-lan", "ip": "fd00:1::1", "mac": "02:00:00:00:00:02"}
        ],
        "wan": wan,
        "sysctls": [
            {"key": "net.ipv4.ip_forward", "value": "1"},
            {"key": "net.ipv6.conf.br-lan.forwarding", "value": "1"},
            {"key": "net.ipv6.conf.br-lan.20.forwarding", "value": "1"}
        ]
    });
    fs::write(dir.join("profile.json"), profile.to_string()).expect("profile");
    fs::write(dir.join("nftables.nft"), NFT_TEXT).expect("nft");
    fs::write(
        dir.join("dnsmasq.conf"),
        "interface=br-lan\nbind-interfaces\ndhcp-range=192.168.1.100,192.168.1.200,12h\nenable-ra\n",
    )
    .expect("dnsmasq");
    fs::write(
        dir.join("dnsmasq.leases"),
        "1797157000 aa:bb:cc:dd:ee:ff 192.168.1.150 pc *\n",
    )
    .expect("leases");
    let nd = dir.join("networkd");
    fs::create_dir_all(nd.join(WAN_DROPIN_DIR)).expect("mkdir");
    fs::create_dir_all(nd.join(LAN_DROPIN_DIR)).expect("mkdir");
    fs::write(
        nd.join(WAN_DROPIN_DIR).join(DROPIN),
        "[Network]\nDHCP=ipv4\n\n[DHCPv4]\nClientIdentifier=duid\nDUIDType=link-layer\n",
    )
    .expect("wan drop-in");
    fs::write(
        nd.join(LAN_DROPIN_DIR).join(DROPIN),
        "[Network]\nVLAN=br-lan.20\n",
    )
    .expect("lan drop-in");
    fs::write(
        nd.join(VLAN_NETDEV),
        "[NetDev]\nName=br-lan.20\nKind=vlan\n\n[VLAN]\nId=20\n",
    )
    .expect("netdev");
    fs::write(
        nd.join(VLAN_NETWORK),
        "[Match]\nName=br-lan.20\n\n[Network]\nLinkLocalAddressing=no\nConfigureWithoutCarrier=yes\n",
    )
    .expect("vlan network");
    if pppoe {
        fs::write(dir.join("pppoe.secret"), format!("{PPPOE_PASSWORD}\n")).expect("secret");
    }
    dir
}

fn script_host(h: &Harness) {
    h.exec.on(
        &[IP, "-j", "link", "show", "dev", "br-wan"],
        CommandOutput::ok(r#"[{"ifname":"br-wan","address":"aa:00:00:00:00:01"}]"#),
    );
    h.exec.on(
        &[IP, "-j", "link", "show", "dev", "br-lan"],
        CommandOutput::ok(r#"[{"ifname":"br-lan","address":"aa:00:00:00:00:02"}]"#),
    );
    h.exec.on(
        &[IP, "-j", "link", "show", "dev", "vnet-wan"],
        CommandOutput::ok(r#"[{"ifname":"vnet-wan","master":"br-wan"}]"#),
    );
    h.exec.on(
        &[IP, "-j", "link", "show", "dev", "vnet-lan"],
        CommandOutput::fail(1, "Device does not exist"),
    );
    h.exec.on(&[SYSCTL, "-e", "-n"], CommandOutput::ok("0\n"));
}

#[tokio::test]
async fn ambiguous_tap_or_sysctl_never_enables_forwarding() {
    for (command, output) in [
        (
            v(&[SYSCTL, "-e", "-n", "net/ipv4/ip_forward"]),
            CommandOutput::ok("invalid"),
        ),
        (
            ip_link_show("vnet-wan").argv(),
            CommandOutput::fail(1, "netlink unavailable"),
        ),
        (
            ip_link_show("vnet-wan").argv(),
            CommandOutput::ok(r#"[{"ifname":"other","master":"br-wan"}]"#),
        ),
    ] {
        let h = Harness::new();
        write_profile(&h, "r12", false);
        let prefix: Vec<_> = command.iter().map(String::as_str).collect();
        h.exec.on(&prefix, output);
        script_host(&h);
        let r = h
            .with_grant(
                PrivOp::FallbackActivate {
                    profile_id: "r12".into(),
                },
                5,
            )
            .await;
        assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
        assert_eq!(h.argvs().iter().filter(|argv| **argv == command).count(), 3);
        assert!(
            h.argvs()
                .iter()
                .all(|argv| argv.starts_with(&v(&[IP, "-j"]))
                    || argv.starts_with(&v(&[SYSCTL, "-e"])))
        );
    }
}

#[tokio::test]
async fn activate_and_deactivate_exact_sequence() {
    let h = Harness::new();
    let dir = write_profile(&h, "r12", false);
    fs::write(dir.join("failclosed.nft"), ROUTE_GUARD_TEXT).expect("route guard");
    // attached at the activation, detached since
    for reply in [
        r#"[{"ifname":"vnet-wan","master":"br-wan"}]"#,
        r#"[{"ifname":"vnet-wan"}]"#,
    ] {
        h.exec.once(
            &[IP, "-j", "link", "show", "dev", "vnet-wan"],
            CommandOutput::ok(reply),
        );
    }
    script_host(&h);

    // policy grant required
    let r = h
        .unapproved(PrivOp::FallbackActivate {
            profile_id: "r12".into(),
        })
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ApprovalInvalid);
    assert!(err_message(&r).contains("fail-open policy grant required"));
    assert!(h.argvs().is_empty());

    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r12".into(),
            },
            5,
        )
        .await;
    assert_eq!(ok_message(&r), "fallback profile r12 active");
    let scratch = h.p("var/lib/vopnsense/privileged/privileged-scratch/vopnsense_fallback.nft");
    let guard_scratch =
        h.p("var/lib/vopnsense/privileged/privileged-scratch/vopnsense_failclosed.nft");
    let run = h.p("run/vopnsense-privileged/fallback");
    let expected = vec![
        v(&[IP, "-j", "link", "show", "dev", "br-wan"]),
        v(&[IP, "-j", "link", "show", "dev", "br-lan"]),
        v(&[SYSCTL, "-e", "-n", "net/ipv4/ip_forward"]),
        v(&[SYSCTL, "-e", "-n", "net/ipv6/conf/br-lan/forwarding"]),
        v(&[SYSCTL, "-e", "-n", "net/ipv6/conf/br-lan.20/forwarding"]),
        // every tap is read (and its bridge recorded) before one is detached
        v(&[IP, "-j", "link", "show", "dev", "vnet-wan"]),
        v(&[IP, "-j", "link", "show", "dev", "vnet-lan"]),
        v(&[IP, "link", "set", "dev", "vnet-wan", "nomaster"]),
        v(&[NFT, "-c", "-f", &scratch]),
        v(&[NFT, "-f", &scratch]),
        // the route guard goes once the fallback policy filters
        v(&[NFT, "-c", "-f", &guard_scratch]),
        v(&[NFT, "-f", &guard_scratch]),
        v(&[
            IP,
            "link",
            "set",
            "dev",
            "br-wan",
            "address",
            "02:00:00:00:00:01",
        ]),
        v(&[
            IP,
            "link",
            "set",
            "dev",
            "br-lan",
            "address",
            "02:00:00:00:00:02",
        ]),
        v(&[NETWORKCTL, "reload"]),
        v(&[IP, "-j", "link", "show", "dev", "br-lan.20"]),
        v(&[IP, "addr", "replace", "192.168.1.1/24", "dev", "br-lan"]),
        v(&[
            IP,
            "addr",
            "replace",
            "fd00:1::1/64",
            "dev",
            "br-lan",
            "nodad",
        ]),
        v(&[IP, "addr", "replace", "10.0.20.1/24", "dev", "br-lan.20"]),
        v(&[
            SYSTEMCTL,
            "--no-ask-password",
            "stop",
            "--",
            "vopnsense-fallback-dnsmasq.service",
        ]),
        v(&[
            SYSTEMCTL,
            "--no-ask-password",
            "reset-failed",
            "--",
            "vopnsense-fallback-dnsmasq",
        ]),
        v(&[
            SYSTEMD_RUN,
            "--unit=vopnsense-fallback-dnsmasq",
            "--collect",
            "--quiet",
            "--property=Restart=on-failure",
            "--",
            DNSMASQ,
            "--keep-in-foreground",
            &format!("--conf-file={run}/dnsmasq.conf"),
            &format!("--dhcp-leasefile={run}/dnsmasq.leases"),
            &format!("--pid-file={run}/dnsmasq.pid"),
        ]),
        v(&[NETWORKCTL, "reconfigure", "br-wan"]),
        v(&[SYSCTL, "-w", "net/ipv4/ip_forward=1"]),
        v(&[SYSCTL, "-w", "net/ipv6/conf/br-lan/forwarding=1"]),
        v(&[SYSCTL, "-w", "net/ipv6/conf/br-lan.20/forwarding=1"]),
    ];
    assert_eq!(h.argvs(), expected);
    let sent = h.announcer.sent();
    assert_eq!(sent.len(), 2);
    assert_eq!(sent[0].0, "br-lan");
    assert_eq!(sent[1].1.to_string(), "fd00:1::1");
    let nd = h.root().join("etc/systemd/network");
    assert!(nd.join(WAN_DROPIN_DIR).join(DROPIN).exists());
    assert!(nd.join(LAN_DROPIN_DIR).join(DROPIN).exists());
    assert!(nd.join(VLAN_NETDEV).exists());
    assert!(nd.join(VLAN_NETWORK).exists());
    let conf = format!("{run}/dnsmasq.conf");
    assert_eq!(
        fs::metadata(&conf).expect("conf").permissions().mode() & 0o777,
        0o600
    );
    assert!(
        fs::read_to_string(format!("{run}/dnsmasq.leases"))
            .expect("leases")
            .contains("192.168.1.150")
    );

    // idempotent while active
    h.exec.clear_calls();
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r12".into(),
            },
            5,
        )
        .await;
    assert_eq!(ok_message(&r), "fallback profile r12 already active");
    assert!(h.argvs().is_empty());
    // another profile while active is refused
    write_profile(&h, "r13", false);
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r13".into(),
            },
            6,
        )
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    // an older grant is superseded (floor is now 6)
    let r = h.with_grant(PrivOp::FallbackDeactivate, 5).await;
    assert_eq!(err_code(&r), PrivErrorCode::ApprovalInvalid);
    assert!(err_message(&r).contains("superseded"));

    // deactivate
    fs::write(
        format!("{run}/dnsmasq.leases"),
        "1797157999 aa:bb:cc:dd:ee:ff 192.168.1.150 pc *\n",
    )
    .expect("w");
    h.exec.clear_calls();
    let r = h.with_grant(PrivOp::FallbackDeactivate, 6).await;
    assert_eq!(ok_message(&r), "fallback profile r12 deactivated");
    assert_eq!(
        h.argvs(),
        vec![
            v(&[
                SYSTEMCTL,
                "--no-ask-password",
                "stop",
                "--",
                "vopnsense-fallback-dnsmasq.service"
            ]),
            v(&[IP, "addr", "del", "192.168.1.1/24", "dev", "br-lan"]),
            v(&[IP, "addr", "del", "fd00:1::1/64", "dev", "br-lan"]),
            v(&[IP, "addr", "del", "10.0.20.1/24", "dev", "br-lan.20"]),
            v(&[
                IP,
                "link",
                "set",
                "dev",
                "br-wan",
                "address",
                "aa:00:00:00:00:01"
            ]),
            v(&[
                IP,
                "link",
                "set",
                "dev",
                "br-lan",
                "address",
                "aa:00:00:00:00:02"
            ]),
            v(&[NETWORKCTL, "reload"]),
            v(&[NETWORKCTL, "delete", "br-lan.20"]),
            // the route guard returns before the fallback table goes
            v(&[NFT, "-c", "-f", &guard_scratch]),
            v(&[NFT, "-f", &guard_scratch]),
            v(&[NFT, "delete", "table", "inet", "vopnsense_fallback"]),
            v(&[SYSCTL, "-w", "net/ipv4/ip_forward=0"]),
            v(&[SYSCTL, "-w", "net/ipv6/conf/br-lan/forwarding=0"]),
            v(&[SYSCTL, "-w", "net/ipv6/conf/br-lan.20/forwarding=0"]),
            // the VM gets its network back, VLANs included
            v(&[IP, "-j", "link", "show", "dev", "vnet-wan"]),
            v(&[IP, "link", "set", "dev", "vnet-wan", "master", "br-wan"]),
            v(&[NETWORKCTL, "reconfigure", "vnet-wan"]),
        ]
    );
    assert!(
        fs::read_to_string(dir.join("dnsmasq.leases.final"))
            .expect("exported leases")
            .contains("1797157999")
    );
    assert!(!nd.join(WAN_DROPIN_DIR).exists());
    assert!(!nd.join(LAN_DROPIN_DIR).exists());
    assert!(!nd.join(VLAN_NETDEV).exists());
    assert!(!nd.join(VLAN_NETWORK).exists());
    let exported = fs::metadata(dir.join("dnsmasq.leases.final")).expect("exported");
    assert_eq!(std::os::unix::fs::MetadataExt::uid(&exported), my_uid());
    assert!(!std::path::Path::new(&conf).exists());
    assert!(!h.paths.fallback_state_file().exists());
    // deactivating again is a no-op
    h.exec.clear_calls();
    let r = h.with_grant(PrivOp::FallbackDeactivate, 6).await;
    assert_eq!(ok_message(&r), "fallback not active");
    assert!(h.argvs().is_empty());
}

/// FAIL-005: a VM that was not restarted during fail-open has its taps
/// again after the deactivation; a failure keeps the record for a retry.
#[tokio::test]
async fn taps_return_to_their_bridges_and_a_failure_is_retried() {
    let show = |tap: &str| v(&[IP, "-j", "link", "show", "dev", tap]);
    let attached = |tap: &str, br: &str| {
        CommandOutput::ok(format!(r#"[{{"ifname":"{tap}","master":"{br}"}}]"#))
    };
    let detached = |tap: &str| CommandOutput::ok(format!(r#"[{{"ifname":"{tap}"}}]"#));
    let gone = || CommandOutput::fail(1, "Cannot find device");
    let once = |h: &Harness, argv: Vec<String>, out: CommandOutput| {
        let prefix: Vec<&str> = argv.iter().map(String::as_str).collect();
        h.exec.once(&prefix, out);
    };
    let h = Harness::new();
    write_profile(&h, "r1", false);
    let activate = PrivOp::FallbackActivate {
        profile_id: "r1".into(),
    };
    once(&h, show("vnet-wan"), attached("vnet-wan", "br-wan"));
    once(&h, show("vnet-lan"), attached("vnet-lan", "br-lan"));
    // interrupted after the detach: the second attempt finds no master and
    // must keep what the first one recorded
    h.exec.once(
        &[NETWORKCTL, "reconfigure"],
        CommandOutput::fail(1, "wan failed"),
    );
    once(&h, show("vnet-wan"), detached("vnet-wan"));
    once(&h, show("vnet-lan"), detached("vnet-lan"));
    h.exec.on(
        &[IP, "-j", "link", "show", "dev", "br-wan"],
        CommandOutput::ok(r#"[{"ifname":"br-wan","address":"aa:00:00:00:00:01"}]"#),
    );
    h.exec.on(
        &[IP, "-j", "link", "show", "dev", "br-lan"],
        CommandOutput::ok(r#"[{"ifname":"br-lan","address":"aa:00:00:00:00:02"}]"#),
    );
    h.exec.on(&[SYSCTL, "-e", "-n"], CommandOutput::ok("0\n"));
    let r = h.with_grant(activate.clone(), 1).await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    ok_message(&h.with_grant(activate.clone(), 1).await);
    let record = |h: &Harness| -> serde_json::Value {
        serde_json::from_str(&fs::read_to_string(h.paths.fallback_state_file()).expect("state"))
            .expect("json")
    };
    let taps = serde_json::json!([["vnet-wan", "br-wan"], ["vnet-lan", "br-lan"]]);
    assert_eq!(record(&h)["prev_taps"], taps);

    // the LAN tap cannot be attached: reported, and the record is kept
    once(&h, show("vnet-wan"), detached("vnet-wan"));
    once(&h, show("vnet-lan"), detached("vnet-lan"));
    once(&h, show("vnet-lan"), detached("vnet-lan"));
    let master = |tap: &str, br: &str| v(&[IP, "link", "set", "dev", tap, "master", br]);
    once(
        &h,
        master("vnet-lan", "br-lan"),
        CommandOutput::fail(2, "busy"),
    );
    h.exec.clear_calls();
    let r = h.with_grant(PrivOp::FallbackDeactivate, 1).await;
    assert!(
        err_message(&r).contains("VM taps not attached"),
        "{}",
        err_message(&r)
    );
    assert!(h.argvs().contains(&master("vnet-wan", "br-wan")));
    assert_eq!(record(&h)["prev_taps"], taps);

    // the retry: one tap is already back, the other one follows
    once(&h, show("vnet-wan"), attached("vnet-wan", "br-wan"));
    once(&h, show("vnet-lan"), detached("vnet-lan"));
    h.exec.clear_calls();
    ok_message(&h.with_grant(PrivOp::FallbackDeactivate, 1).await);
    assert!(!h.argvs().contains(&master("vnet-wan", "br-wan")));
    assert!(h.argvs().contains(&master("vnet-lan", "br-lan")));
    assert!(
        h.argvs()
            .contains(&v(&[NETWORKCTL, "reconfigure", "vnet-wan", "vnet-lan"]))
    );
    assert!(!h.paths.fallback_state_file().exists());

    // a stopped VM has no taps, and one that disappears meanwhile is fine
    once(&h, show("vnet-wan"), attached("vnet-wan", "br-wan"));
    once(&h, show("vnet-lan"), attached("vnet-lan", "br-lan"));
    ok_message(&h.with_grant(activate, 1).await);
    once(&h, show("vnet-wan"), gone());
    once(&h, show("vnet-lan"), detached("vnet-lan"));
    once(
        &h,
        master("vnet-lan", "br-lan"),
        CommandOutput::fail(1, "Cannot find device"),
    );
    once(&h, show("vnet-lan"), gone());
    h.exec.clear_calls();
    let r = h.with_grant(PrivOp::FallbackDeactivate, 1).await;
    assert_eq!(ok_message(&r), "fallback profile r1 deactivated");
    assert!(
        !h.argvs()
            .iter()
            .any(|a| a[0] == NETWORKCTL && a[1] == "reconfigure")
    );
}

#[tokio::test]
async fn interrupted_activation_resumes_with_original_state() {
    let h = Harness::new();
    write_profile(&h, "r1", false);
    script_host(&h);
    h.exec.once(
        &[NETWORKCTL, "reconfigure"],
        CommandOutput::fail(1, "wan failed"),
    );
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r1".into(),
            },
            1,
        )
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    assert!(h.paths.fallback_state_file().exists());
    h.exec.clear_calls();
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r1".into(),
            },
            1,
        )
        .await;
    assert_eq!(ok_message(&r), "fallback profile r1 active");
    // the previous MACs were not re-read (they would now be the fallback's)
    assert!(
        !h.argvs()
            .contains(&v(&[IP, "-j", "link", "show", "dev", "br-wan"]))
    );
    let state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(h.paths.fallback_state_file()).expect("state"))
            .expect("json");
    assert_eq!(state["prev_macs"][0][1], "aa:00:00:00:00:01");
    assert_eq!(state["complete"], true);
}

#[tokio::test]
async fn announcement_failure_is_a_warning() {
    let h = Harness::build(
        my_uid(),
        vopnsense_privileged::neighbor::RecordingAnnouncer::failing(),
    );
    write_profile(&h, "r1", false);
    script_host(&h);
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r1".into(),
            },
            1,
        )
        .await;
    assert!(ok_message(&r).contains("warnings: announce 192.168.1.1 on br-lan"));
}

#[tokio::test]
async fn pppoe_secret_never_reaches_journal_or_response() {
    let h = Harness::new();
    write_profile(&h, "p1", true);
    script_host(&h);
    h.exec.once(
        &[SYSTEMD_RUN, "--unit=vopnsense-fallback-pppd"],
        CommandOutput::fail(
            1,
            format!("pppd: CHAP authentication failed (password {PPPOE_PASSWORD})"),
        ),
    );
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "p1".into(),
            },
            1,
        )
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    let msg = err_message(&r);
    assert!(!msg.contains(PPPOE_PASSWORD), "{msg}");
    assert!(msg.contains("***"));
    let journal = h.journal_text();
    assert!(!journal.is_empty());
    assert!(!journal.contains(PPPOE_PASSWORD));
    assert!(journal.contains("***"));
    let entries = h
        .helper
        .context()
        .journal
        .read_since(None, 10)
        .expect("entries");
    assert_eq!(
        entries.last().map(|e| e.outcome),
        Some(JournalOutcome::Failed)
    );

    // the options file is root-only and carries the credentials for pppd
    let opts = h
        .root()
        .join("run/vopnsense-privileged/fallback/pppoe.options");
    assert_eq!(
        fs::metadata(&opts).expect("opts").permissions().mode() & 0o777,
        0o600
    );
    assert!(
        fs::read_to_string(&opts)
            .expect("opts")
            .contains(&format!("password \"{PPPOE_PASSWORD}\""))
    );
    let pppd = h
        .argvs()
        .into_iter()
        .find(|a| {
            a.get(1)
                .is_some_and(|x| x == "--unit=vopnsense-fallback-pppd")
        })
        .expect("pppd argv");
    assert_eq!(
        pppd,
        v(&[
            SYSTEMD_RUN,
            "--unit=vopnsense-fallback-pppd",
            "--collect",
            "--quiet",
            "--",
            PPPD,
            "file",
            &opts.to_string_lossy(),
            "nodetach"
        ])
    );
    assert!(
        h.argvs()
            .iter()
            .flatten()
            .all(|a| !a.contains(PPPOE_PASSWORD))
    );

    // retry succeeds; deactivation stops pppd and removes the credentials
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "p1".into(),
            },
            1,
        )
        .await;
    assert_eq!(ok_message(&r), "fallback profile p1 active");
    h.exec.clear_calls();
    let r = h.with_grant(PrivOp::FallbackDeactivate, 1).await;
    assert!(ok_message(&r).contains("deactivated"));
    assert!(h.argvs().contains(&v(&[
        SYSTEMCTL,
        "--no-ask-password",
        "stop",
        "--",
        "vopnsense-fallback-pppd.service"
    ])));
    assert!(!opts.exists());
    assert!(!h.journal_text().contains(PPPOE_PASSWORD));
}

#[tokio::test]
async fn tampered_profiles_are_rejected_before_any_change() {
    type Tamper = Box<dyn Fn(&PathBuf)>;
    let cases: Vec<(&str, Tamper)> = vec![
        (
            "dhcp-script",
            Box::new(|d| fs::write(d.join("dnsmasq.conf"), "dhcp-script=/tmp/x\n").expect("w")),
        ),
        (
            "foreign table",
            Box::new(|d| fs::write(d.join("nftables.nft"), "table inet filter { }\n").expect("w")),
        ),
        (
            "route guard that only deletes",
            Box::new(|d| {
                fs::write(
                    d.join("failclosed.nft"),
                    "delete table inet vopnsense_failclosed\n",
                )
                .expect("w")
            }),
        ),
        (
            "route guard naming another table",
            Box::new(|d| fs::write(d.join("failclosed.nft"), NFT_TEXT).expect("w")),
        ),
        (
            "networkd name",
            Box::new(|d| fs::write(d.join("networkd/10-evil.network"), "x").expect("w")),
        ),
        (
            "competing bridge file",
            Box::new(|d| {
                fs::write(
                    d.join("networkd/90-vopnsense-fallback-br-wan.network"),
                    "[Match]\nName=br-wan\n",
                )
                .expect("w")
            }),
        ),
        (
            "drop-in with match",
            Box::new(|d| {
                fs::write(
                    d.join("networkd").join(WAN_DROPIN_DIR).join(DROPIN),
                    "[Match]\nName=eth0\n",
                )
                .expect("w")
            }),
        ),
        (
            "foreign drop-in",
            Box::new(|d| {
                fs::write(d.join("networkd").join(WAN_DROPIN_DIR).join("x.conf"), "").expect("w")
            }),
        ),
        (
            "foreign directory",
            Box::new(|d| fs::create_dir_all(d.join("networkd/10-netplan-x.network.d")).expect("w")),
        ),
        (
            "profile symlink",
            Box::new(|d| {
                fs::remove_file(d.join("profile.json")).expect("rm");
                std::os::unix::fs::symlink("/etc/passwd", d.join("profile.json")).expect("ln");
            }),
        ),
        (
            "bad sysctl",
            Box::new(|d| {
                let t = fs::read_to_string(d.join("profile.json")).expect("r");
                fs::write(
                    d.join("profile.json"),
                    t.replace("net.ipv4.ip_forward", "kernel.modprobe"),
                )
                .expect("w");
            }),
        ),
        (
            "garbage json",
            Box::new(|d| fs::write(d.join("profile.json"), "{").expect("w")),
        ),
        (
            "control chars",
            Box::new(|d| fs::write(d.join("dnsmasq.leases"), "a\u{1b}b").expect("w")),
        ),
    ];
    for (name, tamper) in cases {
        let h = Harness::new();
        let d = write_profile(&h, "t1", false);
        tamper(&d);
        let r = h
            .with_grant(
                PrivOp::FallbackActivate {
                    profile_id: "t1".into(),
                },
                1,
            )
            .await;
        assert_ne!(err_code(&r), PrivErrorCode::ApprovalInvalid, "{name}");
        assert!(h.argvs().is_empty(), "{name}: commands ran");
        assert!(!h.paths.fallback_state_file().exists(), "{name}");
    }
    // pppoe secret as a symlink to a host file
    let h = Harness::new();
    let d = write_profile(&h, "t2", true);
    fs::remove_file(d.join("pppoe.secret")).expect("rm");
    std::os::unix::fs::symlink("/etc/hostname", d.join("pppoe.secret")).expect("ln");
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "t2".into(),
            },
            1,
        )
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    assert!(h.argvs().is_empty());
    // missing profile directory
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "absent".into(),
            },
            1,
        )
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    // the fallback directory itself replaced by a symlink
    let h = Harness::new();
    fs::create_dir_all(h.root().join("elsewhere")).expect("mkdir");
    std::os::unix::fs::symlink(
        h.root().join("elsewhere"),
        h.runtime_root().join("fallback"),
    )
    .expect("ln");
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "t3".into(),
            },
            1,
        )
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument);
}

/// A profile without `failclosed.nft` (rendered before the route guard
/// existed): activation still deletes the route guard but keeps its
/// persisted file (a reboot during fail-open comes back closed), the
/// helper's start-up re-apply leaves it out while the fallback is active,
/// and deactivation loads the persisted definition before it removes the
/// fallback table.
#[tokio::test]
async fn route_guard_comes_back_from_the_persisted_file() {
    let h = Harness::new();
    write_profile(&h, "r30", false);
    script_host(&h);
    let persisted = h.root().join("etc/nftables.d/vopnsense_failclosed.nft");
    fs::create_dir_all(persisted.parent().expect("dir")).expect("mkdir");
    fs::write(&persisted, ROUTE_GUARD_TEXT).expect("persisted guard");
    let guard_scratch =
        h.p("var/lib/vopnsense/privileged/privileged-scratch/vopnsense_failclosed.nft");
    let fb_scratch = h.p("var/lib/vopnsense/privileged/privileged-scratch/vopnsense_fallback.nft");
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r30".into(),
            },
            1,
        )
        .await;
    assert_eq!(ok_message(&r), "fallback profile r30 active");
    let argvs = h.argvs();
    let pos = |a: Vec<String>| argvs.iter().position(|x| *x == a);
    let fb = pos(v(&[NFT, "-f", &fb_scratch])).expect("fallback table");
    let gone = pos(v(&[NFT, "-f", &guard_scratch])).expect("route guard removed");
    let fwd = pos(v(&[SYSCTL, "-w", "net/ipv4/ip_forward=1"])).expect("forwarding");
    assert!(fb < gone && gone < fwd, "{argvs:?}");
    assert_eq!(
        fs::read_to_string(&persisted).expect("kept"),
        ROUTE_GUARD_TEXT,
        "the persisted route guard survives fail-open"
    );
    // a helper restart while failed open re-applies the boot guard only
    h.exec.clear_calls();
    assert!(!h.helper.apply_boot_guard().await.expect("no boot guard"));
    assert!(h.argvs().is_empty(), "{:?}", h.argvs());

    h.exec.clear_calls();
    let r = h.with_grant(PrivOp::FallbackDeactivate, 1).await;
    assert_eq!(ok_message(&r), "fallback profile r30 deactivated");
    let argvs = h.argvs();
    let pos = |a: Vec<String>| argvs.iter().position(|x| *x == a);
    let back = pos(v(&[NFT, "-f", &guard_scratch])).expect("route guard loaded");
    let del = pos(v(&[NFT, "delete", "table", "inet", "vopnsense_fallback"])).expect("fallback");
    assert!(back < del, "{argvs:?}");
    // with no fallback active, the start-up re-apply loads it again
    h.exec.clear_calls();
    h.helper.apply_boot_guard().await.expect("applied");
    assert_eq!(
        h.argvs(),
        vec![
            v(&[NFT, "-c", "-f", &guard_scratch]),
            v(&[NFT, "-f", &guard_scratch])
        ]
    );
}

/// Activation fails, before the WAN or forwarding change, when the route
/// guard cannot be removed (the fallback could not route anyway), and what
/// it already did is undone: the fallback table goes, the record is
/// removed, and a later attempt starts from the original host state.
#[tokio::test]
async fn route_guard_removal_failure_stops_activation() {
    let h = Harness::new();
    write_profile(&h, "r31", false);
    script_host(&h);
    let guard_scratch =
        h.p("var/lib/vopnsense/privileged/privileged-scratch/vopnsense_failclosed.nft");
    let fb_scratch = h.p("var/lib/vopnsense/privileged/privileged-scratch/vopnsense_fallback.nft");
    h.exec.once(
        &[NFT, "-f", &guard_scratch],
        CommandOutput::fail(1, "netlink: Error"),
    );
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r31".into(),
            },
            1,
        )
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    assert!(
        err_message(&r).contains("route guard could not be removed")
            && err_message(&r).contains("the activation was undone"),
        "{r:?}"
    );
    let argvs = h.argvs();
    assert!(
        !argvs
            .iter()
            .any(|a| a[0] == SYSCTL && a[1] == "-w" && a[2].ends_with("=1")),
        "no forwarding after a failed removal: {argvs:?}"
    );
    assert!(
        !argvs.iter().any(|a| a[0] == SYSTEMD_RUN),
        "nothing started: {argvs:?}"
    );
    let pos = |a: Vec<String>| argvs.iter().position(|x| *x == a);
    let loaded = pos(v(&[NFT, "-f", &fb_scratch])).expect("fallback table loaded");
    let removed = pos(v(&[NFT, "delete", "table", "inet", "vopnsense_fallback"]))
        .expect("fallback table removed by the undo");
    assert!(loaded < removed, "{argvs:?}");
    assert!(!h.paths.fallback_state_file().exists());
    // the next attempt is a fresh activation and succeeds
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r31".into(),
            },
            1,
        )
        .await;
    assert_eq!(ok_message(&r), "fallback profile r31 active");
}

/// Deactivation fails when the route guard cannot be loaded again (an nft
/// error, or a persisted definition that does not declare the table) and
/// keeps the fallback table, the forwarding sysctls and the record: the
/// host never ends up routing with neither table. A retry completes it.
#[tokio::test]
async fn route_guard_reload_failure_keeps_the_fallback_until_a_retry() {
    let h = Harness::new();
    let dir = write_profile(&h, "r32", false);
    fs::write(dir.join("failclosed.nft"), ROUTE_GUARD_TEXT).expect("route guard");
    script_host(&h);
    let guard_scratch =
        h.p("var/lib/vopnsense/privileged/privileged-scratch/vopnsense_failclosed.nft");
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r32".into(),
            },
            1,
        )
        .await;
    assert_eq!(ok_message(&r), "fallback profile r32 active");
    let kept = |h: &Harness| {
        let argvs = h.argvs();
        assert!(
            !argvs.contains(&v(&[NFT, "delete", "table", "inet", "vopnsense_fallback"])),
            "fallback table kept: {argvs:?}"
        );
        assert!(
            !argvs.iter().any(|a| a[0] == SYSCTL && a[1] == "-w"),
            "forwarding sysctls kept: {argvs:?}"
        );
        assert!(h.paths.fallback_state_file().exists(), "record kept");
    };
    h.exec.once(
        &[NFT, "-f", &guard_scratch],
        CommandOutput::fail(1, "netlink: Error"),
    );
    h.exec.clear_calls();
    let r = h.with_grant(PrivOp::FallbackDeactivate, 1).await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    assert!(
        err_message(&r).contains("route guard not restored")
            && err_message(&r).contains("were kept"),
        "{r:?}"
    );
    kept(&h);
    // the retry runs the whole undo again and completes
    h.exec.clear_calls();
    let r = h.with_grant(PrivOp::FallbackDeactivate, 1).await;
    assert_eq!(ok_message(&r), "fallback profile r32 deactivated");
    let argvs = h.argvs();
    let pos = |a: Vec<String>| argvs.iter().position(|x| *x == a);
    let back = pos(v(&[NFT, "-f", &guard_scratch])).expect("route guard loaded");
    let del = pos(v(&[NFT, "delete", "table", "inet", "vopnsense_fallback"])).expect("fallback");
    assert!(back < del, "{argvs:?}");
    assert!(argvs.contains(&v(&[SYSCTL, "-w", "net/ipv4/ip_forward=0"])));
    assert!(!h.paths.fallback_state_file().exists());
    assert!(dir.join("dnsmasq.leases.final").exists());

    // a profile without failclosed.nft and a persisted file that does not
    // declare the table: the same, until the file is fixed
    let h = Harness::new();
    write_profile(&h, "r33", false);
    script_host(&h);
    let persisted = h.root().join("etc/nftables.d/vopnsense_failclosed.nft");
    fs::create_dir_all(persisted.parent().expect("dir")).expect("mkdir");
    fs::write(&persisted, "delete table inet vopnsense_failclosed\n").expect("broken guard");
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r33".into(),
            },
            1,
        )
        .await;
    assert_eq!(ok_message(&r), "fallback profile r33 active");
    h.exec.clear_calls();
    let r = h.with_grant(PrivOp::FallbackDeactivate, 1).await;
    assert!(
        err_message(&r).contains("route guard not restored")
            && err_message(&r).contains("does not declare"),
        "{r:?}"
    );
    kept(&h);
    fs::write(&persisted, ROUTE_GUARD_TEXT).expect("fixed guard");
    let r = h.with_grant(PrivOp::FallbackDeactivate, 1).await;
    assert_eq!(ok_message(&r), "fallback profile r33 deactivated");
    assert!(!h.paths.fallback_state_file().exists());
}

/// Reads every `.network` file of the networkd directory (top level only,
/// as networkd does) for the first-match model.
fn installed_networks(h: &Harness) -> Vec<(String, String)> {
    let nd = h.root().join("etc/systemd/network");
    let mut out = Vec::new();
    for e in fs::read_dir(&nd).expect("rd").filter_map(Result::ok) {
        let name = e.file_name().to_string_lossy().into_owned();
        if name.ends_with(".network") && e.file_type().is_ok_and(|t| t.is_file()) {
            out.push((name, fs::read_to_string(e.path()).expect("r")));
        }
    }
    out
}

#[tokio::test]
async fn fallback_files_apply_next_to_the_topology() {
    use vopnsense_privileged::render::{first_match, match_names};
    let h = Harness::new();
    h.script_ports("enp1s0", "enp2s0");
    let spec = vop_contracts::privileged::HostTopologySpec {
        wan_nic: "enp1s0".into(),
        lan_nic: "enp2s0".into(),
        vlan_ids: vec![20],
        lan_untagged: true,
        host_client: None,
        wan_mac: None,
        wan_identity: None,
        lan_identity: None,
    };
    let r = h.approved(PrivOp::ApplyHostTopology { spec }).await;
    assert!(ok_message(&r).starts_with("host topology applied"));
    write_profile(&h, "r1", false);
    script_host(&h);
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r1".into(),
            },
            1,
        )
        .await;
    assert_eq!(ok_message(&r), "fallback profile r1 active");
    let files = installed_networks(&h);
    // the bridges keep their topology file (the fallback settings are its
    // drop-ins, which networkd merges into it) ...
    assert_eq!(
        first_match(&files, "br-wan"),
        Some("90-vopnsense-br-wan.network")
    );
    assert_eq!(
        first_match(&files, "br-lan"),
        Some("90-vopnsense-br-lan.network")
    );
    // ... and every fallback .network file is the first match for each link
    // it names: none shares a [Match] Name with an earlier topology file
    for (name, content) in files
        .iter()
        .filter(|(n, _)| n.starts_with("90-vopnsense-fallback-"))
    {
        for link in match_names(content) {
            assert_eq!(first_match(&files, &link), Some(name.as_str()), "{link}");
            assert!(
                !files.iter().any(|(other, c)| other < name
                    && !other.starts_with("90-vopnsense-fallback-")
                    && match_names(c).contains(&link)),
                "{name} shares Name={link} with an earlier file"
            );
        }
    }
    let wan_dropin = h
        .root()
        .join("etc/systemd/network")
        .join(WAN_DROPIN_DIR)
        .join(DROPIN);
    assert!(
        fs::read_to_string(wan_dropin)
            .expect("dropin")
            .contains("DHCP=ipv4")
    );
    // the topology re-apply keeps the fallback files (they are not stale)
    let r = h
        .approved(PrivOp::ApplyHostTopology {
            spec: vop_contracts::privileged::HostTopologySpec {
                wan_nic: "enp1s0".into(),
                lan_nic: "enp2s0".into(),
                vlan_ids: vec![20],
                lan_untagged: true,
                host_client: None,
                wan_mac: None,
                wan_identity: None,
                lan_identity: None,
            },
        })
        .await;
    assert_eq!(ok_message(&r), "host topology unchanged");
    assert!(
        h.root()
            .join("etc/systemd/network")
            .join(VLAN_NETWORK)
            .exists()
    );
}

#[tokio::test]
async fn shadowed_fallback_file_is_refused() {
    let h = Harness::new();
    write_profile(&h, "r1", false);
    script_host(&h);
    let nd = h.root().join("etc/systemd/network");
    fs::create_dir_all(&nd).expect("mkdir");
    fs::write(
        nd.join("05-admin.network"),
        "[Match]\nName=br-*\n[Network]\nDHCP=yes\n",
    )
    .expect("w");
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r1".into(),
            },
            1,
        )
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    assert!(
        err_message(&r).contains("05-admin.network matches it first"),
        "{}",
        err_message(&r)
    );
    assert!(h.argvs().is_empty());
    assert!(!h.paths.fallback_state_file().exists());
}

#[tokio::test]
async fn resumed_activation_restarts_transient_units() {
    let h = Harness::new();
    write_profile(&h, "p1", true);
    script_host(&h);
    // the WAN (pppd) fails after dnsmasq was started
    h.exec.once(
        &[SYSTEMD_RUN, "--unit=vopnsense-fallback-pppd"],
        CommandOutput::fail(1, "no carrier"),
    );
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "p1".into(),
            },
            1,
        )
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    let run = h.root().join("run/vopnsense-privileged/fallback");
    // dnsmasq handed out a lease meanwhile: the retry keeps it
    fs::write(
        run.join("dnsmasq.leases"),
        "1797157555 aa:bb:cc:dd:ee:01 192.168.1.151 new *\n",
    )
    .expect("w");
    h.exec.clear_calls();
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "p1".into(),
            },
            1,
        )
        .await;
    assert_eq!(ok_message(&r), "fallback profile p1 active");
    let calls = h.argvs();
    let pos = |a: &[&str]| calls.iter().position(|c| *c == v(a)).expect("call present");
    for unit in ["vopnsense-fallback-dnsmasq", "vopnsense-fallback-pppd"] {
        let stop = pos(&[
            SYSTEMCTL,
            "--no-ask-password",
            "stop",
            "--",
            &format!("{unit}.service"),
        ]);
        let reset = pos(&[SYSTEMCTL, "--no-ask-password", "reset-failed", "--", unit]);
        let start = calls
            .iter()
            .position(|c| c.get(1).is_some_and(|a| *a == format!("--unit={unit}")))
            .expect("start");
        assert!(stop < reset && reset < start, "{unit}: {calls:?}");
    }
    assert!(
        fs::read_to_string(run.join("dnsmasq.leases"))
            .expect("leases")
            .contains("192.168.1.151")
    );
}

#[tokio::test]
async fn newer_profile_replaces_an_interrupted_older_one() {
    let h = Harness::new();
    write_profile(&h, "r1", false);
    write_profile(&h, "r2", false);
    script_host(&h);
    h.exec.once(
        &[NETWORKCTL, "reconfigure"],
        CommandOutput::fail(1, "wan failed"),
    );
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r1".into(),
            },
            1,
        )
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::ExecutionFailed);
    h.exec.clear_calls();
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r2".into(),
            },
            2,
        )
        .await;
    let msg = ok_message(&r);
    assert!(msg.starts_with("fallback profile r2 active"), "{msg}");
    assert!(msg.contains("interrupted activation of profile r1 was undone"));
    let calls = h.argvs();
    // r1 was undone (original MAC restored) before r2 read the MACs again
    let restore = calls
        .iter()
        .position(|c| {
            *c == v(&[
                IP,
                "link",
                "set",
                "dev",
                "br-wan",
                "address",
                "aa:00:00:00:00:01",
            ])
        })
        .expect("restore");
    let reread = calls
        .iter()
        .position(|c| *c == v(&[IP, "-j", "link", "show", "dev", "br-wan"]))
        .expect("reread");
    assert!(restore < reread);
    let state: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(h.paths.fallback_state_file()).expect("state"))
            .expect("json");
    assert_eq!(state["profile_id"], "r2");
    assert_eq!(state["complete"], true);
}

#[tokio::test]
async fn lease_export_never_follows_symlinks() {
    let h = Harness::new();
    let dir = write_profile(&h, "r1", false);
    script_host(&h);
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r1".into(),
            },
            1,
        )
        .await;
    assert_eq!(ok_message(&r), "fallback profile r1 active");
    // the controller plants a symlink where the leases will be exported
    let victim = h.root().join("victim-shadow");
    fs::write(&victim, "root:secret").expect("victim");
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o600)).expect("chmod");
    std::os::unix::fs::symlink(&victim, dir.join("dnsmasq.leases.final")).expect("ln");
    let r = h.with_grant(PrivOp::FallbackDeactivate, 1).await;
    assert_eq!(ok_message(&r), "fallback profile r1 deactivated");
    assert_eq!(fs::read_to_string(&victim).expect("victim"), "root:secret");
    assert_eq!(
        fs::metadata(&victim).expect("m").permissions().mode() & 0o777,
        0o600
    );
    let m = fs::symlink_metadata(dir.join("dnsmasq.leases.final")).expect("final");
    assert!(m.is_file());
    assert_eq!(m.permissions().mode() & 0o777, 0o640);

    // the profile's parent replaced by a symlink: nothing is written there
    let h = Harness::new();
    write_profile(&h, "r1", false);
    script_host(&h);
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r1".into(),
            },
            1,
        )
        .await;
    assert_eq!(ok_message(&r), "fallback profile r1 active");
    let fb = h.runtime_root().join("fallback");
    fs::rename(&fb, h.runtime_root().join("fallback.moved")).expect("mv");
    let elsewhere = h.root().join("elsewhere");
    fs::create_dir_all(elsewhere.join("r1")).expect("mkdir");
    std::os::unix::fs::symlink(&elsewhere, &fb).expect("ln");
    let r = h.with_grant(PrivOp::FallbackDeactivate, 1).await;
    let msg = ok_message(&r);
    assert!(msg.contains("leases not exported"), "{msg}");
    assert!(!elsewhere.join("r1/dnsmasq.leases.final").exists());
}

#[tokio::test]
async fn forged_fallback_records_are_rejected() {
    let cases = [
        serde_json::json!({"profile_id": "../../etc", "prev_macs": [], "prev_sysctls": [], "addresses": [],
                           "networkd_files": [], "pppoe": false}),
        serde_json::json!({"profile_id": "r1", "prev_macs": [["eth0", "02:00:00:00:00:01"]], "prev_sysctls": [],
                           "addresses": [], "networkd_files": [], "pppoe": false}),
        serde_json::json!({"profile_id": "r1", "prev_macs": [], "prev_sysctls": [],
                           "addresses": [["lo", "127.0.0.1/8"]], "networkd_files": [], "pppoe": false}),
        serde_json::json!({"profile_id": "r1", "prev_macs": [], "prev_sysctls": [], "addresses": [],
                           "networkd_files": ["../../../etc/passwd"], "pppoe": false}),
        serde_json::json!({"profile_id": "r1", "prev_macs": [], "prev_sysctls": [], "addresses": [],
                           "networkd_files": [], "pppoe": false, "vlan_devices": ["enp1s0"]}),
    ];
    for (i, c) in cases.iter().enumerate() {
        let h = Harness::new();
        fs::write(h.paths.fallback_state_file(), c.to_string()).expect("forge");
        let r = h.with_grant(PrivOp::FallbackDeactivate, 1).await;
        assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument, "case {i}");
        assert!(h.argvs().is_empty(), "case {i}");
        let r = h
            .with_grant(
                PrivOp::FallbackActivate {
                    profile_id: "r1".into(),
                },
                1,
            )
            .await;
        assert_eq!(err_code(&r), PrivErrorCode::InvalidArgument, "case {i}");
    }
}

#[tokio::test]
async fn insecure_run_directory_is_refused() {
    let h = Harness::new();
    write_profile(&h, "r1", false);
    script_host(&h);
    // /run itself writable by everybody without the sticky bit: the
    // controller could swap the directory dnsmasq reads its config from
    let run = h.root().join("run");
    fs::create_dir_all(&run).expect("mkdir");
    fs::set_permissions(&run, fs::Permissions::from_mode(0o777)).expect("chmod");
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r1".into(),
            },
            1,
        )
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    assert!(err_message(&r).contains("not a safe helper directory"));
    assert!(h.argvs().is_empty());
}

/// Adds `key=1` to the profile's sysctls.
fn add_sysctl(dir: &std::path::Path, key: &str) {
    let path = dir.join("profile.json");
    let mut p: serde_json::Value =
        serde_json::from_str(&fs::read_to_string(&path).expect("read")).expect("json");
    p["sysctls"]
        .as_array_mut()
        .expect("sysctls")
        .push(serde_json::json!({"key": key, "value": "1"}));
    fs::write(&path, p.to_string()).expect("write");
}

#[tokio::test]
async fn kernel_without_force_forwarding_is_refused_before_any_change() {
    let h = Harness::new();
    let dir = write_profile(&h, "r1", false);
    add_sysctl(&dir, "net.ipv6.conf.br-lan.force_forwarding");
    // `sysctl -e -n` of a missing key succeeds with empty output
    h.exec.on(
        &[SYSCTL, "-e", "-n", "net/ipv6/conf/br-lan/force_forwarding"],
        CommandOutput::ok(""),
    );
    script_host(&h);
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r1".into(),
            },
            1,
        )
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    let msg = err_message(&r);
    assert!(msg.contains("needs Linux >= 6.17"), "{msg}");
    assert!(
        msg.contains("net.ipv6.conf.br-lan.force_forwarding"),
        "{msg}"
    );
    // only reads happened: no tap detached, no table loaded, no MAC changed
    for argv in h.argvs() {
        assert!(
            argv.windows(2).any(|w| w == ["-j", "link"]) || argv.iter().any(|a| a == "-e"),
            "unexpected host change {argv:?}"
        );
    }
    assert!(!h.paths.fallback_state_file().exists());
}

#[tokio::test]
async fn missing_global_sysctl_is_refused_but_vlan_keys_may_be_absent() {
    let h = Harness::new();
    let dir = write_profile(&h, "r1", false);
    add_sysctl(&dir, "net.ipv6.conf.br-lan.20.force_forwarding");
    // the VLAN device does not exist before activation: its keys are empty
    for leaf in ["forwarding", "force_forwarding"] {
        let key = format!("net/ipv6/conf/br-lan.20/{leaf}");
        h.exec
            .on(&[SYSCTL, "-e", "-n", &key], CommandOutput::ok(""));
    }
    script_host(&h);
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r1".into(),
            },
            1,
        )
        .await;
    assert_eq!(ok_message(&r), "fallback profile r1 active");

    let h = Harness::new();
    write_profile(&h, "r2", false);
    h.exec.on(
        &[SYSCTL, "-e", "-n", "net/ipv4/ip_forward"],
        CommandOutput::ok("\n"),
    );
    script_host(&h);
    let r = h
        .with_grant(
            PrivOp::FallbackActivate {
                profile_id: "r2".into(),
            },
            1,
        )
        .await;
    assert_eq!(err_code(&r), PrivErrorCode::AuthorizationDenied);
    assert!(
        err_message(&r).contains("sysctl net.ipv4.ip_forward does not exist"),
        "{}",
        err_message(&r)
    );
    assert!(!h.paths.fallback_state_file().exists());
}
