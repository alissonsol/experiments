//! Requirements: NET-003, NET-008
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42622bfc-93c2-473a-80d4-5951c3da89e7
//!
//! Realistic rendering fixtures and golden-file helpers (tests only).

use super::*;
use vop_contracts::pfrules::*;
use vop_domain::config::*;
use vop_domain::network::{PortRange, Proto};

/// A realistic dual-stack configuration: tagged DHCP WAN with PD, untagged
/// LAN plus two VLANs, forwarding DNS over TLS.
pub fn realistic_config() -> DesiredConfig {
    let mut c = DesiredConfig::default();
    c.wan.mode4 = WanMode::Dhcp4 {
        client_id: Some("vop-wan-1".into()),
    };
    c.wan.v6 = Wan6::Dhcp6Pd {
        prefix_len: 56,
        request_na: true,
    };
    c.wan.vlan = Some(7);
    c.wan.mac = Some("02:11:22:33:44:55".parse().expect("mac"));
    c.wan.mtu = Some(1500);
    c.wan.custom_dhcp_options.push(DhcpOption {
        code: 60,
        value: "isp-vendor".into(),
    });
    let lan = c.lan.untagged.as_mut().expect("lan");
    if let Some(d) = lan.dhcp4.as_mut() {
        d.domain = Some("home.arpa".into());
    }
    lan.reservations.push(Reservation {
        mac: "00:11:22:33:44:66".parse().expect("mac"),
        ip: "192.168.1.10".parse().expect("ip"),
        hostname: Some("nas".into()),
        duid: Some("00:01:00:01:2a:2b:2c:2d:00:11:22:33:44:66".into()),
        ipv6: None,
    });
    lan.static_routes.push(StaticRoute {
        dest: "10.50.0.0/16".parse().expect("n"),
        via: "192.168.1.2".parse().expect("a"),
        descr: "lab".into(),
    });
    let mut iot = NetCfg {
        name: "IoT".into(),
        v4: Some("192.168.20.0/24".parse().expect("n")),
        gw4: Some("192.168.20.1".parse().expect("a")),
        dns_servers: vec!["192.168.20.1".parse().expect("a")],
        ..NetCfg::default()
    };
    if let Some(d) = iot.dhcp4.as_mut() {
        d.pool_start = "192.168.20.100".parse().expect("a");
        d.pool_end = "192.168.20.199".parse().expect("a");
        d.lease_secs = 3600;
    }
    iot.v6 = Some(V6NetCfg {
        addressing: V6Addressing::Track { pd_subnet_id: 20 },
        ra: RaMode::Assisted,
        dhcp6_range: Some(Dhcp6Range {
            start: "::1000".parse().expect("a"),
            end: "::1fff".parse().expect("a"),
        }),
    });
    let mut guest = NetCfg {
        name: "Guest".into(),
        v4: Some("192.168.30.0/24".parse().expect("n")),
        gw4: Some("192.168.30.1".parse().expect("a")),
        ..NetCfg::default()
    };
    if let Some(d) = guest.dhcp4.as_mut() {
        d.pool_start = "192.168.30.50".parse().expect("a");
        d.pool_end = "192.168.30.250".parse().expect("a");
    }
    guest.v6 = Some(V6NetCfg {
        addressing: V6Addressing::Static {
            prefix: "2001:db8:30::/64".parse().expect("n"),
            gateway: "2001:db8:30::1".parse().expect("a"),
        },
        ra: RaMode::Stateful,
        dhcp6_range: Some(Dhcp6Range {
            start: "2001:db8:30::100".parse().expect("a"),
            end: "2001:db8:30::1ff".parse().expect("a"),
        }),
    });
    c.vlans.push(VlanCfg { id: 20, net: iot });
    c.vlans.push(VlanCfg { id: 30, net: guest });
    c.mgmt.v6 = Some("fd00:abcd::/64".parse().expect("n"));
    c.dns = DnsCfg {
        mode: DnsMode::Forward,
        upstreams: vec![
            "9.9.9.9".parse().expect("a"),
            "2620:fe::fe".parse().expect("a"),
        ],
        dot: true,
        dot_server_name: Some("dns.quad9.net".into()),
        local_domain: "home.arpa".into(),
    };
    c.firewall.port_forwards.push(PortForward {
        id: "nas-web".into(),
        proto: Proto::Tcp,
        wan_port: PortRange::single(8080),
        dst: "192.168.1.10".parse().expect("a"),
        dst_port: 80,
        src_restrict: None,
        descr: "NAS".into(),
    });
    c
}

fn rule(
    group: RuleGroup,
    descr: &str,
    ifs: &[&str],
    action: RuleAction,
    src: RuleEndpoint,
    dst: RuleEndpoint,
) -> FilterRule {
    FilterRule {
        group,
        descr: descr.into(),
        interfaces: ifs.iter().map(|s| (*s).to_owned()).collect(),
        action,
        quick: true,
        family: IpFamily::Inet46,
        proto: RuleProto::Any,
        source: src,
        source_port: PortSpec::Any,
        destination: dst,
        destination_port: PortSpec::Any,
        log: false,
    }
}

/// A realistic merged rule set (deliberately not sorted by group).
pub fn realistic_rules() -> RuleSet {
    let net = |i: &str| RuleEndpoint::InterfaceNet {
        interface: i.into(),
    };
    let mut dns = rule(
        RuleGroup::Infrastructure,
        "vop:infra:dns:lan",
        &["lan"],
        RuleAction::Pass,
        net("lan"),
        RuleEndpoint::SelfAddr,
    );
    dns.proto = RuleProto::TcpUdp;
    dns.destination_port = PortSpec::Port { port: 53 };
    let mut admin = rule(
        RuleGroup::AdminProtection,
        "vop:admin:block",
        &["lan", "opt2", "opt3"],
        RuleAction::Block,
        RuleEndpoint::Any,
        RuleEndpoint::SelfAddr,
    );
    admin.proto = RuleProto::Tcp;
    admin.destination_port = PortSpec::Alias {
        name: "vop_admin_ports".into(),
    };
    admin.log = true;
    let mut fail = rule(
        RuleGroup::FailurePolicy,
        "vop:fail:inspect-down",
        &[],
        RuleAction::Reject,
        RuleEndpoint::Alias {
            name: "vop_enrolled4".into(),
        },
        RuleEndpoint::Any,
    );
    fail.family = IpFamily::Inet;
    fail.proto = RuleProto::Tcp;
    fail.destination_port = PortSpec::Range { from: 80, to: 443 };
    let mut exc = rule(
        RuleGroup::InterVlanException,
        "vop:exc:printer",
        &["opt2"],
        RuleAction::Pass,
        net("opt2"),
        RuleEndpoint::Addr {
            addr: "192.168.1.20".parse().expect("a"),
        },
    );
    exc.family = IpFamily::Inet;
    exc.proto = RuleProto::Tcp;
    exc.destination_port = PortSpec::Port { port: 631 };
    let iso = rule(
        RuleGroup::InterVlanIsolation,
        "vop:iso:opt2",
        &["opt2"],
        RuleAction::Block,
        net("opt2"),
        RuleEndpoint::Not {
            inner: Box::new(net("opt2")),
        },
    );
    let mut icmp6 = rule(
        RuleGroup::Wan,
        "vop:wan:icmp6",
        &["wan"],
        RuleAction::Pass,
        RuleEndpoint::Any,
        RuleEndpoint::Any,
    );
    icmp6.family = IpFamily::Inet6;
    icmp6.proto = RuleProto::Icmp6;
    let pass = rule(
        RuleGroup::DefaultPass,
        "vop:pass:lan",
        &["lan"],
        RuleAction::Pass,
        net("lan"),
        RuleEndpoint::Any,
    );
    let mut quic = rule(
        RuleGroup::Quic,
        "vop:quic:block",
        &["lan"],
        RuleAction::Block,
        RuleEndpoint::Alias {
            name: "vop_enrolled4".into(),
        },
        RuleEndpoint::Any,
    );
    quic.family = IpFamily::Inet;
    quic.proto = RuleProto::Udp;
    quic.destination_port = PortSpec::Port { port: 443 };
    quic.quick = false;
    RuleSet {
        aliases: vec![
            AliasSpec {
                name: "vop_enrolled4".into(),
                kind: AliasKind::External,
                content: vec![],
                descr: "vop:enrolled IPv4 clients".into(),
                refresh_secs: None,
            },
            AliasSpec {
                name: "vop_admin_ports".into(),
                kind: AliasKind::Port,
                content: vec!["443".into(), "8443".into()],
                descr: "vop:admin ports".into(),
                refresh_secs: None,
            },
            AliasSpec {
                name: "vop_noinspect".into(),
                kind: AliasKind::Host,
                content: vec!["bank.example".into(), "203.0.113.0/24".into()],
                descr: "vop:no-inspect & <sensitive>".into(),
                refresh_secs: Some(300),
            },
        ],
        filter: vec![pass, dns, iso, fail, admin, exc, icmp6, quic],
        rdr: vec![
            RdrRule {
                descr: "vop:pf:nas-web".into(),
                interface: "wan".into(),
                family: IpFamily::Inet,
                proto: RuleProto::Tcp,
                source: RuleEndpoint::Any,
                destination: RuleEndpoint::InterfaceAddr {
                    interface: "wan".into(),
                },
                destination_port: PortSpec::Port { port: 8080 },
                target: "192.168.1.10".parse().expect("a"),
                target_port: 80,
                associated_pass: true,
            },
            RdrRule {
                descr: "vop:proxy:https".into(),
                interface: "lan".into(),
                family: IpFamily::Inet,
                proto: RuleProto::Tcp,
                source: RuleEndpoint::Alias {
                    name: "vop_enrolled4".into(),
                },
                destination: RuleEndpoint::Not {
                    inner: Box::new(RuleEndpoint::Alias {
                        name: "vop_noinspect".into(),
                    }),
                },
                destination_port: PortSpec::Port { port: 443 },
                target: "127.0.0.1".parse().expect("a"),
                target_port: 3130,
                associated_pass: false,
            },
        ],
        outbound_nat: vec![
            OutboundNatRule {
                descr: "vop:nat:lan".into(),
                interface: "wan".into(),
                source: "192.168.1.0/24".parse().expect("n"),
                to_interface_address: true,
            },
            OutboundNatRule {
                descr: "vop:nat:opt2".into(),
                interface: "wan".into(),
                source: "192.168.20.0/24".parse().expect("n"),
                to_interface_address: true,
            },
        ],
        route_to: vec![],
    }
}

/// Owned fixture data for a [`RenderContext`].
pub struct Fixture {
    /// Configuration.
    pub cfg: DesiredConfig,
    /// Map.
    pub map: InterfaceMap,
    /// Rules.
    pub rules: RuleSet,
    /// PPPoE secret.
    pub pppoe: Secret<String>,
}

impl Fixture {
    /// Realistic fixture.
    pub fn new() -> Fixture {
        let cfg = realistic_config();
        let map = InterfaceMap::assign(&cfg, None).expect("map");
        Fixture {
            cfg,
            map,
            rules: realistic_rules(),
            pppoe: Secret::new("pppoe-pass".into()),
        }
    }

    /// Context on 26.7 with the default backend.
    pub fn ctx(&self) -> RenderContext<'_> {
        let caps = crate::compat::lookup("26.7").expect("26.7");
        RenderContext {
            cfg: &self.cfg,
            map: &self.map,
            caps,
            dhcp: caps.dhcp_backend(None),
            rules: &self.rules,
            pppoe_password: Some(&self.pppoe),
            webgui_certref: "vopwebgui0001",
            previous_map: None,
        }
    }
}

/// Compares `actual` with `config_xml/testdata/<name>`; set
/// `VOP_UPDATE_GOLDEN=1` to rewrite the file.
pub fn golden(name: &str, actual: &str) {
    let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("src/config_xml/testdata")
        .join(name);
    if std::env::var_os("VOP_UPDATE_GOLDEN").is_some() {
        std::fs::write(&path, actual).expect("write golden");
        return;
    }
    let expected = std::fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!(
            "missing golden {}: {e} (run with VOP_UPDATE_GOLDEN=1)",
            path.display()
        )
    });
    assert_eq!(actual, expected, "golden mismatch for {name}");
}
