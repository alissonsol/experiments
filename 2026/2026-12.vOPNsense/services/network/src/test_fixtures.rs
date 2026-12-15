//! Requirements: NET-003, NET-004, NET-005, NET-007, NET-008, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42db6881-43ac-429c-9ace-c71ddb1ce2ef
//!
//! Realistic configurations shared by the unit and golden tests:
//! dual-stack (WAN DHCPv4 + DHCPv6-PD, untagged LAN, two VLANs, port
//! forwards, an inter-VLAN exception), PPPoE (WAN VLAN 7) and static WAN
//! (static IPv4/IPv6 with a routed prefix and a public routed VLAN).

#![allow(clippy::expect_used)]

use std::path::PathBuf;
use vop_contracts::guest::{Lease4, Lease6, Leases, StaticMap};
use vop_domain::config::{
    DesiredConfig, Dhcp4Cfg, Dhcp6Range, DnsMode, FailOpenDisclosure, InterVlanException, NetCfg,
    PortForward, RaMode, Reservation, StaticRoute, V6Addressing, V6NetCfg, VlanCfg, Wan6, WanMode,
};
use vop_domain::network::{MacAddr, NicIdentity, NicKind, PortRange, Proto};
use vop_domain::policy::FailurePolicy;
use vop_domain::{RevisionId, SecretRef, UtcTimestamp};

/// Fixed "now" used by the fixtures: 2026-12-13T12:00:00Z.
pub const NOW: UtcTimestamp = UtcTimestamp(1_797_163_200_000);

/// Guest vtnet0 MAC.
pub fn guest_wan_mac() -> MacAddr {
    "52:54:00:aa:00:01".parse().expect("mac")
}

/// Guest vtnet1 MAC.
pub fn guest_lan_mac() -> MacAddr {
    "52:54:00:aa:00:02".parse().expect("mac")
}

fn nic(name: &str, pci: &str, mac: &str) -> NicIdentity {
    NicIdentity {
        pci_path: pci.into(),
        perm_mac: mac.parse().expect("mac"),
        name: name.into(),
        kind: NicKind::Ethernet,
    }
}

fn net(name: &str, third: u8, pool: (u8, u8), lease: u32, v6: Option<V6NetCfg>) -> NetCfg {
    NetCfg {
        name: name.into(),
        v4: Some(format!("192.168.{third}.0/24").parse().expect("net")),
        gw4: Some(format!("192.168.{third}.1").parse().expect("gw")),
        dhcp4: Some(Dhcp4Cfg {
            enabled: true,
            pool_start: format!("192.168.{third}.{}", pool.0).parse().expect("a"),
            pool_end: format!("192.168.{third}.{}", pool.1).parse().expect("a"),
            lease_secs: lease,
            domain: None,
        }),
        v6,
        dns_servers: Vec::new(),
        reservations: Vec::new(),
        static_routes: Vec::new(),
        managed_network: false,
    }
}

/// Dual-stack configuration: WAN DHCPv4 + DHCPv6-PD /56, untagged LAN,
/// VLAN 20 (IoT, stateful DHCPv6) and VLAN 30 (Guest, assisted), two port
/// forwards and one inter-VLAN exception; fail-open selected.
pub fn dual_stack() -> DesiredConfig {
    let mut c = DesiredConfig {
        revision: RevisionId(42),
        ..DesiredConfig::default()
    };
    c.storage.runtime_root = Some(PathBuf::from("/srv/vopnsense"));
    c.interfaces.wan = Some(nic("enp1s0", "0000:01:00.0", "00:11:22:33:44:01"));
    c.interfaces.lan = Some(nic("enp2s0", "0000:02:00.0", "00:11:22:33:44:02"));
    c.wan.mode4 = WanMode::Dhcp4 { client_id: None };
    c.wan.v6 = Wan6::Dhcp6Pd {
        prefix_len: 56,
        request_na: true,
    };
    let mut lan = net(
        "LAN",
        1,
        (100, 199),
        86_400,
        Some(V6NetCfg {
            addressing: V6Addressing::Track { pd_subnet_id: 0 },
            ra: RaMode::Slaac,
            dhcp6_range: None,
        }),
    );
    lan.reservations.push(Reservation {
        mac: "02:00:00:00:10:10".parse().expect("mac"),
        ip: "192.168.1.10".parse().expect("a"),
        hostname: Some("nas".into()),
        duid: Some("00:01:00:01:2c:3d:4e:5f:02:00:00:00:10:10".into()),
        ipv6: Some("::10".parse().expect("a")),
    });
    lan.reservations.push(Reservation {
        mac: "02:00:00:00:10:11".parse().expect("mac"),
        ip: "192.168.1.11".parse().expect("a"),
        hostname: Some("printer".into()),
        duid: None,
        ipv6: None,
    });
    lan.static_routes.push(StaticRoute {
        dest: "10.20.0.0/16".parse().expect("net"),
        via: "192.168.1.254".parse().expect("a"),
        descr: "lab router".into(),
    });
    c.lan.untagged = Some(lan);
    let iot = net(
        "IoT",
        20,
        (100, 199),
        3_600,
        Some(V6NetCfg {
            addressing: V6Addressing::Track { pd_subnet_id: 20 },
            ra: RaMode::Stateful,
            dhcp6_range: Some(Dhcp6Range {
                start: "::1000".parse().expect("a"),
                end: "::1fff".parse().expect("a"),
            }),
        }),
    );
    let mut guest = net(
        "Guest",
        30,
        (50, 250),
        1_800,
        Some(V6NetCfg {
            addressing: V6Addressing::Track { pd_subnet_id: 30 },
            ra: RaMode::Assisted,
            dhcp6_range: Some(Dhcp6Range {
                start: "::100".parse().expect("a"),
                end: "::1ff".parse().expect("a"),
            }),
        }),
    );
    guest.dns_servers = vec![
        "9.9.9.9".parse().expect("a"),
        "2620:fe::fe".parse().expect("a"),
    ];
    if let Some(d) = guest.dhcp4.as_mut() {
        d.domain = Some("guest.home.arpa".into());
    }
    c.vlans = vec![VlanCfg { id: 20, net: iot }, VlanCfg { id: 30, net: guest }];
    c.firewall.port_forwards = vec![
        PortForward {
            id: "nas-web".into(),
            proto: Proto::Tcp,
            wan_port: PortRange::single(8443),
            dst: "192.168.1.10".parse().expect("a"),
            dst_port: 443,
            src_restrict: None,
            descr: "NAS web".into(),
        },
        PortForward {
            id: "game".into(),
            proto: Proto::TcpUdp,
            wan_port: PortRange {
                start: 27015,
                end: 27016,
            },
            dst: "192.168.20.50".parse().expect("a"),
            dst_port: 27015,
            src_restrict: Some("198.51.100.0/24".parse().expect("net")),
            descr: "game server".into(),
        },
    ];
    c.firewall.inter_vlan_exceptions = vec![InterVlanException {
        id: "lan-cast".into(),
        src_net: "LAN".into(),
        dst_net: "IoT".into(),
        proto: Proto::Tcp,
        ports: vec![
            PortRange {
                start: 8008,
                end: 8009,
            },
            PortRange::single(8443),
        ],
        descr: "LAN to IoT casting".into(),
    }];
    c.failure.policy = FailurePolicy::FailOpen;
    c.failure.disclosures_acknowledged = FailOpenDisclosure::ALL.to_vec();
    c.failure.acknowledged_at = Some(NOW);
    c.failure.acknowledged_by = Some("operator".into());
    c
}

/// PPPoE on WAN VLAN 7 with DHCPv6-PD (no NA), otherwise as
/// [`dual_stack`].
pub fn pppoe() -> DesiredConfig {
    let mut c = dual_stack();
    c.wan.mode4 = WanMode::Pppoe {
        user: "user@isp.example".into(),
        secret: SecretRef::new("wan-pppoe"),
        service: Some("internet".into()),
    };
    c.wan.vlan = Some(7);
    c.wan.mtu = Some(1492);
    c.wan.v6 = Wan6::Dhcp6Pd {
        prefix_len: 56,
        request_na: false,
    };
    c
}

/// Static IPv4/IPv6 WAN with a routed /48, WAN MAC override, DNS
/// forwarding, untagged LAN (tracking the routed prefix) and a public
/// routed VLAN 10 with a static IPv6 /64 and no DHCPv4.
pub fn static_wan() -> DesiredConfig {
    let mut c = dual_stack();
    c.wan.mode4 = WanMode::Static4 {
        addr: "203.0.113.10/29".parse().expect("net"),
        gw: "203.0.113.9".parse().expect("a"),
    };
    c.wan.v6 = Wan6::Static6 {
        addr: "2001:db8:ffff::2/64".parse().expect("net"),
        gw: "2001:db8:ffff::1".parse().expect("a"),
        prefix: Some("2001:db8:100::/48".parse().expect("net")),
    };
    c.wan.mac = Some("02:aa:bb:cc:dd:01".parse().expect("mac"));
    c.dns.mode = DnsMode::Forward;
    c.dns.upstreams = vec![
        "1.1.1.1".parse().expect("a"),
        "2606:4700:4700::1111".parse().expect("a"),
    ];
    if let Some(lan) = c.lan.untagged.as_mut() {
        lan.v6 = Some(V6NetCfg {
            addressing: V6Addressing::Track { pd_subnet_id: 1 },
            ra: RaMode::Slaac,
            dhcp6_range: None,
        });
        lan.reservations.truncate(1);
        lan.reservations[0].ipv6 = None;
        lan.reservations[0].duid = None;
        lan.static_routes.clear();
    }
    let lab = NetCfg {
        name: "Lab".into(),
        v4: Some("198.51.100.0/28".parse().expect("net")),
        gw4: Some("198.51.100.1".parse().expect("a")),
        dhcp4: None,
        v6: Some(V6NetCfg {
            addressing: V6Addressing::Static {
                prefix: "2001:db8:100:10::/64".parse().expect("net"),
                gateway: "2001:db8:100:10::1".parse().expect("a"),
            },
            ra: RaMode::Slaac,
            dhcp6_range: None,
        }),
        dns_servers: Vec::new(),
        reservations: Vec::new(),
        static_routes: Vec::new(),
        managed_network: false,
    };
    c.vlans = vec![VlanCfg { id: 10, net: lab }];
    c.firewall.port_forwards.clear();
    c.firewall.inter_vlan_exceptions.clear();
    c
}

/// Guest lease snapshot for [`dual_stack`]: active, expired, foreign and
/// malformed entries.
pub fn leases() -> Leases {
    let l4 =
        |network: &str, mac: &str, ip: &str, host: Option<&str>, cid: Option<&str>, exp: i64| {
            Lease4 {
                network: network.into(),
                mac: mac.parse().expect("mac"),
                ip: ip.parse().expect("ip"),
                hostname: host.map(Into::into),
                client_id: cid.map(Into::into),
                expires_at: NOW.plus_secs(exp),
            }
        };
    Leases {
        collected_at: NOW,
        dhcp4: vec![
            l4(
                "LAN",
                "02:00:00:00:00:21",
                "192.168.1.121",
                Some("laptop"),
                Some("01:02:00:00:00:00:21"),
                3_600,
            ),
            l4(
                "LAN",
                "02:00:00:00:00:20",
                "192.168.1.120",
                None,
                None,
                7_200,
            ),
            l4(
                "IoT",
                "02:00:00:00:00:50",
                "192.168.20.150",
                Some("bulb"),
                Some("zz"),
                600,
            ),
            // Expired: dropped.
            l4(
                "LAN",
                "02:00:00:00:00:22",
                "192.168.1.122",
                Some("old"),
                None,
                -10,
            ),
            // Unknown network and an address outside its subnet: dropped.
            l4("DMZ", "02:00:00:00:00:23", "192.168.1.123", None, None, 600),
            l4(
                "Guest",
                "02:00:00:00:00:24",
                "192.168.1.124",
                None,
                None,
                600,
            ),
            // Host name that would inject a field: replaced by `*`.
            l4(
                "Guest",
                "02:00:00:00:00:25",
                "192.168.30.60",
                Some("bad name\nx"),
                None,
                600,
            ),
        ],
        dhcp6: vec![Lease6 {
            network: "IoT".into(),
            duid: "00:01:00:01:aa:bb:cc:dd:02:00:00:00:00:50".into(),
            iaid: 1,
            ip: "2001:db8:0:14::1001".parse().expect("ip"),
            expires_at: NOW.plus_secs(600),
        }],
        static_maps: vec![
            StaticMap {
                network: "IoT".into(),
                reservation: Reservation {
                    mac: "02:00:00:00:00:51".parse().expect("mac"),
                    ip: "192.168.20.10".parse().expect("a"),
                    hostname: Some("hub".into()),
                    duid: None,
                    ipv6: None,
                },
            },
            // Duplicate of a configured reservation: the configuration wins.
            StaticMap {
                network: "LAN".into(),
                reservation: Reservation {
                    mac: "02:00:00:00:10:10".parse().expect("mac"),
                    ip: "192.168.1.99".parse().expect("a"),
                    hostname: Some("stale".into()),
                    duid: None,
                    ipv6: None,
                },
            },
        ],
        wan_client_id: Some("01:52:54:00:aa:00:01".into()),
        wan_duid: Some("00:01:00:01:2c:3d:4e:5f:52:54:00:aa:00:01".into()),
        wan_iaid_na: 0,
        wan_iaid_pd: 0,
    }
}

#[test]
fn fixtures_are_valid() {
    use vop_domain::validation::has_errors;
    for (name, c) in [
        ("dual", dual_stack()),
        ("pppoe", pppoe()),
        ("static", static_wan()),
    ] {
        let issues = c.validate();
        assert!(!has_errors(&issues), "{name}: {issues:#?}");
    }
}
