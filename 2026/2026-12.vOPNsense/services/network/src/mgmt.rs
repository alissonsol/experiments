//! Requirements: NET-009, NET-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4265f3a3-c9a4-456c-836f-cde891cf1471
//!
//! Management network proposal (design 12.1, NET-009): the first IPv4 /30
//! from the candidate list ([`vop_domain::config::MGMT_CANDIDATES`]) and
//! the first ULA /64 (RFC 4193, global ID derived from a host-specific
//! seed) that overlap none of the discovered host routes and addresses and
//! none of the configured LAN, VLAN, WAN and static-route networks. The
//! host is `.1` on `vopmgmt0`, the guest `.2`. The proposal is presented
//! for approval; nothing is applied here.

use crate::model::MGMT_BRIDGE;
use ipnet::{IpNet, Ipv6Net};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::net::Ipv6Addr;
use vop_contracts::api::MgmtProposal;
use vop_domain::config::{DesiredConfig, MGMT_CANDIDATES, MgmtCfg, V6Addressing, Wan6, WanMode};
use vop_domain::network::nets_overlap;

/// Number of ULA subnet IDs tried.
pub const ULA_SUBNET_TRIES: u16 = 16;

/// A discovered host route or address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostNet {
    /// Network (an address is given with its prefix, e.g.
    /// `192.168.1.50/24`).
    pub net: IpNet,
    /// Device, when known.
    pub dev: Option<String>,
}

/// Discovered wired connectivity (from `ip -j addr` / `ip -j route`).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct MgmtDiscovery {
    /// Routes (destinations).
    pub routes: Vec<HostNet>,
    /// Interface addresses.
    pub addresses: Vec<HostNet>,
}

/// True for entries that never conflict: default routes, loopback,
/// link-local, multicast and the existing management link itself.
fn ignorable(h: &HostNet) -> bool {
    if h.dev.as_deref() == Some(MGMT_BRIDGE) || h.net.prefix_len() == 0 {
        return true;
    }
    match h.net {
        IpNet::V4(n) => {
            let a = n.addr();
            a.is_loopback() || a.is_link_local() || a.is_multicast() || a.is_unspecified()
        }
        IpNet::V6(n) => {
            let a = n.addr();
            a.is_loopback()
                || a.is_multicast()
                || a.is_unspecified()
                || (a.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Networks a management proposal must avoid, with their origin.
pub fn in_use_networks(cfg: &DesiredConfig, discovery: &MgmtDiscovery) -> Vec<(IpNet, String)> {
    let mut out = Vec::new();
    for r in discovery.routes.iter().filter(|h| !ignorable(h)) {
        out.push((
            r.net.trunc(),
            format!(
                "host route{}",
                r.dev
                    .as_ref()
                    .map(|d| format!(" via {d}"))
                    .unwrap_or_default()
            ),
        ));
    }
    for a in discovery.addresses.iter().filter(|h| !ignorable(h)) {
        out.push((
            a.net.trunc(),
            format!(
                "host address{}",
                a.dev
                    .as_ref()
                    .map(|d| format!(" on {d}"))
                    .unwrap_or_default()
            ),
        ));
    }
    for n in cfg.protected_networks() {
        if let Some(v4) = n.v4 {
            out.push((IpNet::V4(v4.trunc()), format!("network {}", n.name)));
        }
        if let Some(V6Addressing::Static { prefix, .. }) = n.v6.as_ref().map(|v| &v.addressing) {
            out.push((IpNet::V6(prefix.trunc()), format!("network {}", n.name)));
        }
        for r in &n.static_routes {
            out.push((r.dest.trunc(), format!("static route on {}", n.name)));
        }
    }
    if let WanMode::Static4 { addr, .. } = &cfg.wan.mode4 {
        out.push((IpNet::V4(addr.trunc()), "WAN".into()));
    }
    if let Wan6::Static6 { addr, prefix, .. } = &cfg.wan.v6 {
        out.push((IpNet::V6(addr.trunc()), "WAN".into()));
        if let Some(p) = prefix {
            out.push((IpNet::V6(p.trunc()), "WAN routed prefix".into()));
        }
    }
    out
}

/// RFC 4193 ULA /64: `fd` + 40-bit global ID from SHA-256(`seed`) +
/// 16-bit subnet ID.
pub fn ula_prefix(seed: &[u8], subnet_id: u16) -> Ipv6Net {
    let d = Sha256::digest(seed);
    let mut o = [0u8; 16];
    o[0] = 0xfd;
    o[1..6].copy_from_slice(&d[..5]);
    o[6..8].copy_from_slice(&subnet_id.to_be_bytes());
    Ipv6Net::new(Ipv6Addr::from(o), 64).unwrap_or_default()
}

fn conflict(cand: &IpNet, used: &[(IpNet, String)]) -> Option<String> {
    used.iter()
        .find(|(u, _)| nets_overlap(cand, u))
        .map(|(u, why)| format!("{cand} overlaps {u} ({why})"))
}

/// Proposes the management network (design 12.1). `ula_seed` should be
/// stable per host (e.g. `/etc/machine-id`) so the proposal is
/// reproducible.
pub fn propose(cfg: &DesiredConfig, discovery: &MgmtDiscovery, ula_seed: &[u8]) -> MgmtProposal {
    let used = in_use_networks(cfg, discovery);
    let mut rejected = Vec::new();
    let mut chosen = None;
    for c in MGMT_CANDIDATES {
        let Ok(net) = c.parse::<IpNet>() else {
            continue;
        };
        match conflict(&net, &used) {
            Some(why) => rejected.push(why),
            None => {
                if let IpNet::V4(v4) = net {
                    chosen = Some(MgmtCfg::from_subnet(v4));
                }
                break;
            }
        }
    }
    if let Some(m) = chosen.as_mut() {
        m.opnsense_api_port = cfg.mgmt.opnsense_api_port;
        m.guestd_port = cfg.mgmt.guestd_port;
        for id in 0..ULA_SUBNET_TRIES {
            let p = ula_prefix(ula_seed, id);
            match conflict(&IpNet::V6(p), &used) {
                Some(why) => rejected.push(why),
                None => {
                    m.v6 = Some(p);
                    break;
                }
            }
        }
    }
    MgmtProposal {
        proposal: chosen,
        rejected,
    }
}

/// Conflicts of the currently configured management network with the
/// discovered host networks and configured networks (empty = valid).
pub fn check_current(cfg: &DesiredConfig, discovery: &MgmtDiscovery) -> Vec<String> {
    let used = in_use_networks(cfg, discovery);
    let mut v = Vec::new();
    v.extend(conflict(&IpNet::V4(cfg.mgmt.v4.trunc()), &used));
    if let Some(p) = cfg.mgmt.v6 {
        v.extend(conflict(&IpNet::V6(p.trunc()), &used));
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{dual_stack, static_wan};
    use proptest::prelude::*;
    use std::net::Ipv4Addr;

    fn h(net: &str, dev: Option<&str>) -> HostNet {
        HostNet {
            net: net.parse().expect("net"),
            dev: dev.map(Into::into),
        }
    }

    #[test]
    fn proposal_basics() {
        let cfg = dual_stack();
        let p = propose(&cfg, &MgmtDiscovery::default(), b"machine-id");
        let m = p.proposal.expect("proposal");
        assert_eq!(m.v4.to_string(), "10.255.253.0/30");
        assert_eq!(m.host4, Ipv4Addr::new(10, 255, 253, 1));
        let v6 = m.v6.expect("ula");
        assert_eq!(v6.prefix_len(), 64);
        assert_eq!(v6.addr().segments()[0] >> 8, 0xfd);
        assert!(p.rejected.is_empty());
        assert_eq!(ula_prefix(b"machine-id", 0), v6);
        assert_ne!(ula_prefix(b"other", 0), v6);
        assert!(check_current(&cfg, &MgmtDiscovery::default()).is_empty());
    }

    #[test]
    fn conflicts_and_ignored() {
        let mut cfg = static_wan();
        cfg.lan.untagged.as_mut().expect("lan").static_routes.push(
            vop_domain::config::StaticRoute {
                dest: "172.31.0.0/16".parse().expect("n"),
                via: "192.168.1.254".parse().expect("a"),
                descr: "x".into(),
            },
        );
        let d = MgmtDiscovery {
            routes: vec![
                h("0.0.0.0/0", Some("enp1s0")),
                h("10.0.0.0/8", Some("tun0")),
                h("::/0", None),
                h(&format!("{}/64", ula_prefix(b"seed", 0).addr()), None),
            ],
            addresses: vec![
                h("127.0.0.1/8", Some("lo")),
                h("169.254.1.1/16", None),
                h("fe80::1/64", Some("enp1s0")),
                h("10.255.253.1/30", Some("vopmgmt0")),
                h("::1/128", None),
            ],
        };
        let p = propose(&cfg, &d, b"seed");
        let m = p.proposal.expect("proposal");
        assert_eq!(m.v4.to_string(), "192.168.253.0/30");
        assert_eq!(m.v6, Some(ula_prefix(b"seed", 1)));
        assert_eq!(p.rejected.len(), 3, "{:?}", p.rejected);
        assert!(p.rejected[0].contains("host route via tun0"));
        assert!(p.rejected[1].contains("static route on LAN"));
        let all = MgmtDiscovery {
            routes: vec![
                h("10.0.0.0/8", None),
                h("172.16.0.0/12", None),
                h("192.168.0.0/16", None),
            ],
            addresses: vec![],
        };
        let p = propose(&cfg, &all, b"seed");
        assert!(p.proposal.is_none());
        assert_eq!(p.rejected.len(), 3);
        let used = in_use_networks(&cfg, &MgmtDiscovery::default());
        assert!(used.iter().any(|(_, w)| w == "WAN routed prefix"));
        let mut c = dual_stack();
        c.mgmt.v6 = Some(ula_prefix(b"seed", 0));
        let conflicts = check_current(&c, &d);
        assert_eq!(conflicts.len(), 2, "{conflicts:?}");
        assert!(
            check_current(&c, &all)
                .iter()
                .any(|x| x.starts_with("10.255.253.0/30"))
        );
    }

    fn arb_net() -> impl Strategy<Value = IpNet> {
        prop_oneof![
            (any::<u32>(), 8u8..=32).prop_map(|(a, l)| IpNet::V4(
                ipnet::Ipv4Net::new(Ipv4Addr::from(a), l).unwrap_or_default()
            )),
            (any::<u32>(), 8u8..=32).prop_map(|(a, l)| {
                // Bias towards the candidate ranges.
                let base =
                    [0x0aff_fd00u32, 0xac1f_fd00, 0xc0a8_fd00][(a % 3) as usize] | (a & 0xff);
                IpNet::V4(ipnet::Ipv4Net::new(Ipv4Addr::from(base), l).unwrap_or_default())
            }),
            (any::<u128>(), 7u8..=128).prop_map(|(a, l)| IpNet::V6(
                Ipv6Net::new(Ipv6Addr::from(a), l).unwrap_or_default()
            )),
        ]
    }

    proptest! {
        /// The proposal never overlaps a discovered or configured network,
        /// and a candidate is rejected only when it really overlaps.
        #[test]
        fn prop_no_overlap(routes in proptest::collection::vec(arb_net(), 0..8),
                           addrs in proptest::collection::vec(arb_net(), 0..8),
                           seed in any::<[u8; 8]>()) {
            let cfg = dual_stack();
            let d = MgmtDiscovery {
                routes: routes.iter().map(|n| HostNet { net: *n, dev: None }).collect(),
                addresses: addrs.iter().map(|n| HostNet { net: *n, dev: Some("enp9s0".into()) }).collect(),
            };
            let used = in_use_networks(&cfg, &d);
            let p = propose(&cfg, &d, &seed);
            if let Some(m) = p.proposal {
                let v4 = IpNet::V4(m.v4);
                prop_assert!(!used.iter().any(|(u, _)| nets_overlap(&v4, u)));
                prop_assert_eq!(m.host4, Ipv4Addr::from(u32::from(m.v4.network()) + 1));
                if let Some(v6) = m.v6 {
                    prop_assert!(!used.iter().any(|(u, _)| nets_overlap(&IpNet::V6(v6), u)));
                }
                let with_mgmt = DesiredConfig { mgmt: m.clone(), ..cfg.clone() };
                prop_assert!(check_current(&with_mgmt, &d).is_empty());
            } else {
                for c in MGMT_CANDIDATES {
                    let n: IpNet = c.parse().expect("candidate");
                    prop_assert!(used.iter().any(|(u, _)| nets_overlap(&n, u)));
                }
            }
        }
    }
}
