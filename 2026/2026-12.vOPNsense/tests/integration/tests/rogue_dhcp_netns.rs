//! Requirements: NET-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b7d97a-f7ad-445d-bf71-0ba403cdddcc
//!
//! The rogue DHCP check on real kernel interfaces, without root: each
//! scenario re-executes itself in an unprivileged user+network+mount
//! namespace (`vop_itest::netns`) with a veth pair `vop0` ↔ `vop1`
//! (802.1Q sub-interfaces `vop1.<vid>`) and DHCPv4/DHCPv6 responders on
//! the far end. The production prober (`RawDhcpProber`: `AF_PACKET`
//! socket in promiscuous mode, DHCPDISCOVER and DHCPv6 Solicit, Neighbor
//! Advertisements for its link-local address) probes `vop0`:
//!
//! * `prober_on_veth`: no server ⇒ complete without offers after the
//!   listen window; servers on the untagged segment and on VLAN 7 ⇒ the
//!   offers carry their addresses and MAC, per segment; a VLAN without a
//!   server (9) stays quiet. `vop0` has IPv6 disabled, so the DHCPv6
//!   ADVERTISE only arrives because the prober answers the server's
//!   Neighbor Solicitation itself.
//! * `controller_gate_on_veth`: the controller's gate
//!   (`areas::lifecycle::rogue_dhcp::check`) through the real helper over
//!   its socket refuses with the server address and the critical
//!   `rogue-dhcp-server` alarm naming the MAC; with the servers gone the
//!   same operation passes and the alarm clears.
//! * `down_nic_on_veth`: the helper's `DhcpProbe` on a NIC that is down, as
//!   it is before activation on a host that does not configure it: the raw
//!   prober cannot send there, the helper sets the NIC up for the probe,
//!   finds the server and leaves the NIC down.
//!
//! The host's interfaces are never touched. Without unprivileged user
//! namespaces the scenarios are skipped with the reason printed (set
//! `VOP_ITEST_REQUIRE_NETNS=1` to fail instead).

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};
use vop_contracts::privileged::{DhcpFamily, DhcpProbeOutcome, DhcpProbeSpec};
use vop_domain::config::RaMode;
use vop_itest::netns::{self, PROBE_NIC, Responder, VethLab};
use vopnsense_privileged::dhcp_probe::DhcpProber;
use vopnsense_privileged::sys::dhcp_probe::RawDhcpProber;

const BOTH: [DhcpFamily; 2] = [DhcpFamily::V4, DhcpFamily::V6];

fn spec(vlan: Option<u16>) -> DhcpProbeSpec {
    DhcpProbeSpec {
        vlan,
        families: BTreeSet::from(BOTH),
    }
}

fn outcome(out: &[DhcpProbeOutcome], vlan: Option<u16>) -> &DhcpProbeOutcome {
    out.iter()
        .find(|o| o.vlan == vlan)
        .unwrap_or_else(|| panic!("no outcome for {vlan:?}: {out:?}"))
}

/// Starts a DHCPv4 and a DHCPv6 responder on the segment of `vlan`.
fn servers(lab: &VethLab, vlan: Option<u16>) -> (Responder, Responder) {
    let s = lab.segment(vlan).expect("segment");
    let o = s.v4.octets();
    let v4 = Responder::dhcp4(&s.dev, s.v4, Ipv4Addr::new(o[0], o[1], o[2], 50)).expect("dhcp4");
    let v6 = Responder::dhcp6(&s.dev, lab.peer_mac).expect("dhcp6");
    (v4, v6)
}

#[test]
fn rogue_dhcp_prober_on_real_interfaces() {
    if std::env::var_os(netns::CHILD_ENV).is_none() {
        netns::run_child_or_skip("prober_on_veth");
    }
}

#[test]
fn rogue_dhcp_controller_gate_on_real_interfaces() {
    if std::env::var_os(netns::CHILD_ENV).is_none() {
        netns::run_child_or_skip("controller_gate_on_veth");
    }
}

#[test]
fn rogue_dhcp_probe_of_a_down_nic_on_real_interfaces() {
    if std::env::var_os(netns::CHILD_ENV).is_none() {
        netns::run_child_or_skip("down_nic_on_veth");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn down_nic_on_veth() {
    use vop_contracts::privileged::{ApprovalKey, PrivOp, PrivOutcome, PrivOutput, PrivRequest};
    use vopnsense_privileged::{Helper, HelperConfig, HelperPaths};
    if !netns::is_child("down_nic_on_veth") {
        return;
    }
    let lab = VethLab::setup(&[]).expect("lab");
    let _server = servers(&lab, None);
    netns::sh("ip", &["link", "set", PROBE_NIC, "down"]).expect("down");
    let is_up = || {
        let flags =
            std::fs::read_to_string(format!("/sys/class/net/{PROBE_NIC}/flags")).expect("flags");
        let flags = u32::from_str_radix(flags.trim().trim_start_matches("0x"), 16).expect("hex");
        flags & 1 == 1
    };
    assert!(!is_up());
    let window = Duration::from_millis(1_500);
    let raw = RawDhcpProber.probe(PROBE_NIC, &[spec(None)], window).await;
    assert!(!raw[0].completed, "a down NIC cannot be probed: {raw:?}");

    // The helper's state directory needs ancestors owned by root, hence the
    // private root; it keeps the host's programs through a mount below
    // `/dev`, which it takes over.
    let programs = "/dev/shm/usr";
    netns::sh("mount", &["-t", "tmpfs", "vop-itest-usr", "/dev/shm"]).expect("tmpfs");
    std::fs::create_dir(programs).expect("mkdir");
    netns::sh("mount", &["--rbind", "/usr", programs]).expect("bind /usr");
    netns::private_root().expect("private root");
    for (link, target) in [
        ("/usr", programs),
        ("/lib", "/usr/lib"),
        ("/lib64", "/usr/lib64"),
    ] {
        std::os::unix::fs::symlink(target, link).expect("symlink");
    }

    // The helper with the real `ip`; a veth has no `device`, which is how
    // the helper tells a physical NIC, so its sysfs root gets one.
    let dir = tempfile::tempdir().expect("tmp");
    std::fs::set_permissions(
        dir.path(),
        std::os::unix::fs::PermissionsExt::from_mode(0o700),
    )
    .expect("chmod");
    let device = dir.path().join(format!("sys/class/net/{PROBE_NIC}/device"));
    std::fs::create_dir_all(&device).expect("sysfs");
    let uid = nix::unistd::geteuid().as_raw();
    let mut cfg = HelperConfig::new(
        uid,
        ApprovalKey::new(vec![7; 32]).expect("key"),
        HelperPaths::under(dir.path()),
    );
    cfg.link_verify_interval = Duration::from_millis(50);
    let helper = Helper::new(
        cfg,
        Arc::new(vopnsense_privileged::sys::process::TokioExecutor),
        Arc::new(vopnsense_privileged::neighbor::RecordingAnnouncer::new()),
        Arc::new(vopnsense_privileged::ops::StaticAccounts(
            std::collections::HashMap::new(),
        )),
        Arc::new(vop_domain::units::UtcTimestamp::now),
    )
    .expect("helper")
    .with_dhcp_prober(Arc::new(RawDhcpProber));
    let op = PrivOp::DhcpProbe {
        nic: PROBE_NIC.into(),
        probes: vec![spec(None)],
        listen_ms: 1_500,
    };
    let r = helper.handle(uid, PrivRequest::new(op, None)).await;
    let PrivOutcome::Ok {
        output: PrivOutput::DhcpProbe { results },
    } = &r.outcome
    else {
        panic!("{r:?}");
    };
    assert!(results[0].completed, "{results:?}");
    let seg = lab.segment(None).expect("segment");
    assert!(
        results[0]
            .offers
            .iter()
            .any(|o| o.server == IpAddr::V4(seg.v4)),
        "{results:?}"
    );
    assert!(!is_up(), "the NIC is down again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn prober_on_veth() {
    if !netns::is_child("prober_on_veth") {
        return;
    }
    let lab = VethLab::setup(&[7]).expect("lab");
    let prober = RawDhcpProber;
    let window = Duration::from_millis(1_000);

    // 1. Nobody answers: complete, no offers, after the whole window.
    let t = Instant::now();
    let quiet = prober
        .probe(PROBE_NIC, &[spec(None), spec(Some(7))], window)
        .await;
    assert!(t.elapsed() >= window, "returned before the listen window");
    assert_eq!(quiet.len(), 2);
    for o in &quiet {
        assert!(o.completed, "{o:?}");
        assert!(o.offers.is_empty(), "{o:?}");
        assert_eq!(o.error, None);
    }

    // 2. Servers on the untagged segment and on VLAN 7; VLAN 9 is quiet.
    let untagged = servers(&lab, None);
    let tagged = servers(&lab, Some(7));
    let out = prober
        .probe(
            PROBE_NIC,
            &[spec(None), spec(Some(7)), spec(Some(9))],
            Duration::from_millis(1_500),
        )
        .await;
    assert_eq!(out.len(), 3, "{out:?}");
    for vlan in [None, Some(7)] {
        let seg = lab.segment(vlan).expect("segment");
        let o = outcome(&out, vlan);
        assert!(o.completed, "{o:?}");
        let servers: BTreeSet<(DhcpFamily, IpAddr)> =
            o.offers.iter().map(|f| (f.family, f.server)).collect();
        assert_eq!(
            servers,
            BTreeSet::from([
                (DhcpFamily::V4, IpAddr::V4(seg.v4)),
                (DhcpFamily::V6, IpAddr::V6(seg.v6)),
            ]),
            "segment {vlan:?}: {o:?}"
        );
        assert!(
            o.offers.iter().all(|f| f.server_mac == Some(lab.peer_mac)),
            "{o:?}"
        );
    }
    let quiet9 = outcome(&out, Some(9));
    assert!(quiet9.completed && quiet9.offers.is_empty(), "{quiet9:?}");
    for r in [&untagged.0, &untagged.1, &tagged.0, &tagged.1] {
        assert!(r.answered() >= 1, "a responder never answered");
    }

    // 3. A probe of one family is answered only by that family's server.
    let v4_only = DhcpProbeSpec {
        vlan: Some(7),
        families: BTreeSet::from([DhcpFamily::V4]),
    };
    let out = prober.probe(PROBE_NIC, &[v4_only], window).await;
    let o = outcome(&out, Some(7));
    assert!(o.completed);
    assert_eq!(o.offers.len(), 1, "{o:?}");
    assert_eq!(o.offers[0].family, DhcpFamily::V4);

    // 4. A NIC that does not exist: incomplete (fail closed), never clean.
    let out = prober.probe("vop-missing", &[spec(None)], window).await;
    assert!(!out[0].completed && out[0].error.is_some(), "{out:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn controller_gate_on_veth() {
    if !netns::is_child("controller_gate_on_veth") {
        return;
    }
    let lab = VethLab::setup(&[20]).expect("lab");
    netns::private_root().expect("private root");
    let it = vop_itest::Builder::new()
        .dhcp_prober(Arc::new(RawDhcpProber))
        .start()
        .await
        .expect("harness");
    // Untagged LAN with DHCPv4 and DHCPv6 (stateful), VLAN 20 with DHCPv4.
    let mut cfg = vopnsensed::testkit::valid_config();
    if let Some(v6) = cfg.lan.untagged.as_mut().and_then(|n| n.v6.as_mut()) {
        v6.ra = RaMode::Stateful;
    }
    let lan = lab.segment(None).expect("lan").clone();
    let iot = lab.segment(Some(20)).expect("iot").clone();
    let gate = vopnsensed::areas::lifecycle::rogue_dhcp::check;
    let active_alarm = |it: &vop_itest::Itest| {
        it.ctx
            .state
            .alarms()
            .into_iter()
            .find(|a| a.is_active() && a.code == "rogue-dhcp-server")
    };

    {
        let _lan = servers(&lab, None);
        let _iot = Responder::dhcp4(&iot.dev, iot.v4, Ipv4Addr::new(198, 51, 20, 50))
            .expect("dhcp4 vlan 20");
        let refusal = gate(&it.ctx, None, &cfg, PROBE_NIC)
            .await
            .expect_err("a foreign DHCP server must refuse the change");
        for want in [
            "DHCP is not enabled",
            "another DHCP server answers on LAN",
            "another DHCP server answers on IoT",
            &lan.v4.to_string(),
            &lan.v6.to_string(),
            &iot.v4.to_string(),
        ] {
            assert!(refusal.contains(want), "{want:?} missing in {refusal}");
        }
        let alarm = active_alarm(&it).expect("rogue-dhcp-server alarm");
        assert_eq!(
            alarm.severity,
            vop_domain::alarm::AlarmSeverity::Critical,
            "{alarm:?}"
        );
        assert!(
            alarm
                .message
                .contains(&format!("{} ({})", lan.v4, lab.peer_mac)),
            "{}",
            alarm.message
        );
    }

    // The other servers are gone: running the operation again probes
    // again, passes and clears the alarm.
    let ok = gate(&it.ctx, None, &cfg, PROBE_NIC)
        .await
        .expect("no foreign server left");
    assert!(ok.contains("LAN") && ok.contains("IoT"), "{ok}");
    assert!(active_alarm(&it).is_none());
    assert!(
        it.privileged
            .ops()
            .iter()
            .filter(|o| *o == "dhcp_probe")
            .count()
            >= 2,
        "{:?}",
        it.privileged.ops()
    );
    it.stop();
}
