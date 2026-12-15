//! Requirements: PRX-002, PRX-003, PRX-005, PRX-006, CERT-002, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427f5555-9334-43a6-8e51-a2c73704ba86
//!
//! Policy properties over generated topologies and table contents:
//! * non-enrolled clients never match any interception (rdr/route-to) or
//!   QUIC rule (PRX-006), for every IPv6 interception form;
//! * every pass rule admits only an rdr target of its own network
//!   (`check_invariants`); with the `RdrGateway` form the IPv6 target is
//!   the network's gateway when it has one and `::1` otherwise;
//! * the QUIC block applies only to enrolled clients (PRX-005);
//! * WAN and management never get an enrollment page pass (16.2.1);
//! * a pending client armed for the probe is only redirected for the
//!   probe address on 443 (CERT-004).

use proptest::prelude::*;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use vop_contracts::pfrules::IpFamily;
use vop_contracts::pfrules::{PortSpec, RuleAction, RuleEndpoint, RuleGroup, RuleProto};
use vop_domain::UtcTimestamp;
use vop_domain::config::{EnrollPageCfg, NetCfg, ProxyCfg};
use vop_proxy::exclusions::{ExclusionArtifacts, ExclusionCatalogue, approve};
use vop_proxy::interception::{
    ENROLLED4, ENROLLED6, InterceptionCapabilities, InterceptionParams, Ipv6InterceptForm,
    PROBE_CLIENTS, check_invariants,
};
use vop_proxy::topology::{FirewallTopology, ProtectedInterface};
use vop_proxy::{enroll_page, proxy_rules};

fn artifacts() -> ExclusionArtifacts {
    let p = ExclusionCatalogue::default_catalogue()
        .expect("c")
        .proposal();
    ExclusionArtifacts::from_policy(&approve(&p, "admin", UtcTimestamp(1)).expect("a")).expect("x")
}

fn topology(n: usize) -> FirewallTopology {
    topology_v6(n, &[])
}

/// `n` networks; network `i` has the static IPv6 prefix `fd00:<i+1>::/64`
/// and gateway `fd00:<i+1>::1` when `gw6[i]` is true (a network without
/// one is IPv4-only or a delegated prefix not learned yet).
fn topology_v6(n: usize, gw6: &[bool]) -> FirewallTopology {
    let protected = (0..n)
        .map(|i| {
            let o = u8::try_from(i + 1).expect("small");
            let net = NetCfg {
                name: format!("NET{i}"),
                v4: Some(format!("10.{o}.0.0/24").parse().expect("n")),
                gw4: Some(Ipv4Addr::new(10, o, 0, 1)),
                v6: None,
                ..NetCfg::default()
            };
            let key = if i == 0 {
                "lan".to_owned()
            } else {
                format!("opt{i}")
            };
            let mut p =
                ProtectedInterface::from_net(&net, &key, &format!("vtnet1_vlan{}", 10 + i), None);
            if gw6.get(i).copied().unwrap_or(false) {
                let o = u16::from(o);
                p.v6 = Some(format!("fd00:{o:x}::/64").parse().expect("n6"));
                p.gw6 = Some(Ipv6Addr::new(0xfd00, o, 0, 0, 0, 0, 0, 1));
            }
            p
        })
        .collect();
    FirewallTopology {
        wan: "wan".into(),
        mgmt: "opt99".into(),
        wan_device: "vtnet0".into(),
        mgmt_device: "vtnet2".into(),
        protected,
    }
}

/// Minimal source matcher over pf tables (every interception rule uses
/// alias sources, any other endpoint is treated as "matches everyone",
/// which would make the property fail loudly).
fn source_matches(e: &RuleEndpoint, tables: &BTreeMap<&str, BTreeSet<IpAddr>>, ip: IpAddr) -> bool {
    match e {
        RuleEndpoint::Alias { name } => tables.get(name.as_str()).is_some_and(|t| t.contains(&ip)),
        RuleEndpoint::Not { inner } => !source_matches(inner, tables, ip),
        _ => true,
    }
}

fn arb_ip() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        (1u8..5, 2u8..250).prop_map(|(n, h)| IpAddr::V4(Ipv4Addr::new(10, n, 0, h))),
        (1u16..5, 2u16..250)
            .prop_map(|(n, h)| IpAddr::V6(Ipv6Addr::new(0xfd00, n, 0, 0, 0, 0, 0, h))),
    ]
}

fn arb_form() -> impl Strategy<Value = Ipv6InterceptForm> {
    prop_oneof![
        Just(Ipv6InterceptForm::RdrGateway),
        Just(Ipv6InterceptForm::RdrLoopback),
        Just(Ipv6InterceptForm::RouteToLoopback),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn non_enrolled_never_intercepted(
        nets in 1usize..5,
        enrolled in proptest::collection::btree_set(arb_ip(), 0..6),
        probing in proptest::collection::btree_set(arb_ip(), 0..3),
        others in proptest::collection::btree_set(arb_ip(), 1..10),
        gw6 in proptest::collection::vec(any::<bool>(), 5),
        form in arb_form(),
        block_quic in any::<bool>(),
    ) {
        let cfg = ProxyCfg { block_quic, ..ProxyCfg::default() };
        let caps = InterceptionCapabilities { ipv6: form };
        let params = InterceptionParams::from_config(&cfg, caps);
        let page = EnrollPageCfg::default();
        let topo = topology_v6(nets, &gw6);
        let r = proxy_rules(&topo, &params, &artifacts(), &page).expect("rules");
        prop_assert!(check_invariants(&r).is_ok(), "{:?}", check_invariants(&r));

        // Every IPv6 rdr and pass of network N targets N's own address:
        // its gateway with RdrGateway (`::1` while it has none), `::1`
        // with the loopback forms.
        for p in &topo.protected {
            let expected = match (form, p.gw6) {
                (Ipv6InterceptForm::RdrGateway, Some(g)) => IpAddr::V6(g),
                _ => IpAddr::V6(Ipv6Addr::LOCALHOST),
            };
            let rdr6: Vec<_> = r.rdr.iter()
                .filter(|x| x.interface == p.key && x.family == IpFamily::Inet6)
                .collect();
            prop_assert_eq!(rdr6.is_empty(), form == Ipv6InterceptForm::RouteToLoopback);
            for x in &rdr6 {
                prop_assert_eq!(x.target, expected, "rdr {}", &x.descr);
            }
            let pass6: Vec<_> = r.filter.iter()
                .filter(|f| f.action == RuleAction::Pass && f.family == IpFamily::Inet6
                    && f.interfaces == vec![p.key.clone()] && f.descr.starts_with("vop:prx:"))
                .collect();
            prop_assert_eq!(pass6.is_empty(), form == Ipv6InterceptForm::RouteToLoopback);
            for f in pass6 {
                let target = RuleEndpoint::Addr { addr: expected };
                prop_assert_eq!(&f.destination, &target, "pass {}", &f.descr);
                let PortSpec::Port { port } = f.destination_port else {
                    return Err(TestCaseError::fail(format!("pass {} without a port", f.descr)));
                };
                prop_assert!(
                    rdr6.iter().any(|x| x.source == f.source && x.target == expected && x.target_port == port),
                    "pass {} names no rdr target of {}", f.descr, p.network
                );
            }
        }

        let e4: BTreeSet<IpAddr> = enrolled.iter().copied().filter(IpAddr::is_ipv4).collect();
        let e6: BTreeSet<IpAddr> = enrolled.iter().copied().filter(IpAddr::is_ipv6).collect();
        let tables: BTreeMap<&str, BTreeSet<IpAddr>> =
            [(ENROLLED4, e4), (ENROLLED6, e6), (PROBE_CLIENTS, probing.clone())].into_iter().collect();

        for ip in others.iter().filter(|ip| !enrolled.contains(ip) && !probing.contains(ip)) {
            for x in &r.rdr {
                prop_assert!(!source_matches(&x.source, &tables, *ip), "rdr {} matched non-enrolled {}", x.descr, ip);
            }
            for x in &r.route_to {
                prop_assert!(!source_matches(&x.source, &tables, *ip), "route-to {} matched {}", x.descr, ip);
            }
            for f in r.filter.iter().filter(|f| f.group == RuleGroup::Quic) {
                prop_assert!(!source_matches(&f.source, &tables, *ip), "QUIC block {} matched {}", f.descr, ip);
            }
            // Pass rules for the redirected traffic never admit non-enrolled clients.
            for f in r.filter.iter().filter(|f| f.action == RuleAction::Pass && f.descr.starts_with("vop:prx:")) {
                prop_assert!(!source_matches(&f.source, &tables, *ip), "pass {} matched {}", f.descr, ip);
            }
        }
        // Probe-only clients: redirected only to the gateway on 443.
        for ip in probing.iter().filter(|ip| !enrolled.contains(ip)) {
            for x in r.rdr.iter().filter(|x| source_matches(&x.source, &tables, *ip)) {
                prop_assert_eq!(&x.destination_port, &PortSpec::Port { port: 443 });
                let narrow = matches!(x.destination, RuleEndpoint::InterfaceAddr { .. }) || x.interface == "lo0";
                prop_assert!(narrow);
            }
            for f in r.filter.iter().filter(|f| f.group == RuleGroup::Quic) {
                prop_assert!(!source_matches(&f.source, &tables, *ip));
            }
        }
        // QUIC block only for enrolled sources, only UDP, only when enabled.
        let quic: Vec<_> = r.filter.iter().filter(|f| f.group == RuleGroup::Quic).collect();
        prop_assert_eq!(quic.is_empty(), !block_quic);
        for f in quic {
            prop_assert_eq!(f.proto, RuleProto::Udp);
            let enrolled_src = matches!(&f.source, RuleEndpoint::Alias { name } if name == ENROLLED4 || name == ENROLLED6);
            prop_assert!(enrolled_src);
        }
    }

    #[test]
    fn wan_and_mgmt_never_get_enroll_page_pass(
        nets in 1usize..6,
        mask in proptest::collection::vec(any::<bool>(), 6),
        port in 1024u16..65000,
    ) {
        let t = topology(nets);
        let selected: Vec<String> = t.protected.iter().zip(&mask).filter(|(_, m)| **m).map(|(p, _)| p.network.clone()).collect();
        let cfg = EnrollPageCfg { enabled_networks: selected.clone(), port, auto_disable_after_hours: Some(24) };
        prop_assume!(!enroll_page::RESERVED_PORTS.contains(&port));
        let set = enroll_page::enroll_page_rules(&t, &cfg).expect("rules");
        for r in &set.filter {
            if r.action == RuleAction::Pass {
                prop_assert!(!r.interfaces.contains(&t.wan) && !r.interfaces.contains(&t.mgmt));
                let net = &t.protected.iter().find(|p| r.interfaces == vec![p.key.clone()]).expect("protected").network;
                prop_assert!(selected.contains(net));
            }
            prop_assert_eq!(&r.destination_port, &PortSpec::Port { port });
        }
        for k in [&t.wan, &t.mgmt] {
            prop_assert!(set.filter.iter().any(|r| r.action == RuleAction::Block && r.interfaces.contains(k)));
        }
        for p in t.protected.iter().filter(|p| !selected.contains(&p.network)) {
            prop_assert!(!set.filter.iter().any(|r| r.action == RuleAction::Pass && r.interfaces.contains(&p.key)));
        }
    }
}
