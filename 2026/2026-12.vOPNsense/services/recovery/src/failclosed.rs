//! Requirements: FAIL-001, FAIL-003, FAIL-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42515d96-e0b3-4070-9ea7-7e85362642f0
//!
//! Fail-closed behavior (design 13.2, 13.3):
//!
//! * in-guest inspection outage, VM alive: every enrolled client address is
//!   put into `vop_inspect_down4` / `vop_inspect_down6` (pre-installed quick
//!   block rule); recovery then kills the pf states of the added entries
//!   (guestd `POST /v1/pf/kill-states`), so neither new nor existing flows of enrolled clients forward until inspection
//!   recovers. Direct (non-enrolled) clients are independently protected
//!   and keep working. A network IPS outage (IPS mode) gates all routed
//!   traffic, so every *protected network prefix* is blocked instead
//!   ([`ProtectedNetworks`]); management and WAN states are untouched;
//! * VM or guest firewall/routing failure: nothing on the host forwards.
//!   The VM links are cut (best effort for a VM that is not running), the
//!   boot-guard bridge table is (re)applied and the host forwarding state
//!   is verified.
//!
//! The functions here are pure; [`crate::policy`] sequences them.

use crate::events::EnrolledSet;
use crate::policy::Step;
use crate::tables::TableState;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
use vop_domain::config::{DesiredConfig, V6Addressing};
use vop_domain::policy::FailureClass;

/// Every IPv4 and IPv6 source (last-resort block when no protected prefix
/// of a family is known).
pub fn all_sources() -> Vec<IpNet> {
    vec![
        IpNet::V4(Ipv4Net::new_assert(Ipv4Addr::UNSPECIFIED, 0)),
        IpNet::V6(Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 0)),
    ]
}

/// The protected network prefixes (untagged LAN, VLANs and the networks
/// statically routed behind them). Used to block every protected source
/// during a fail-closed network IPS outage without touching management or
/// WAN states.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ProtectedNetworks {
    /// IPv4 prefixes.
    pub v4: Vec<Ipv4Net>,
    /// IPv6 prefixes. Delegated (tracked) prefixes are only known at run
    /// time: the controller supplies them with
    /// [`crate::events::Event::ProtectedNetworksChanged`].
    pub v6: Vec<Ipv6Net>,
}

impl ProtectedNetworks {
    /// Prefixes derivable from the configuration (static IPv6 prefixes
    /// only; see [`Self::v6`]).
    pub fn from_desired(cfg: &DesiredConfig) -> Self {
        let mut p = ProtectedNetworks::default();
        for net in cfg.protected_networks() {
            p.v4.extend(net.v4.map(|n| n.trunc()));
            if let Some(V6Addressing::Static { prefix, .. }) =
                net.v6.as_ref().map(|v| &v.addressing)
            {
                p.v6.push(prefix.trunc());
            }
            for r in &net.static_routes {
                match r.dest.trunc() {
                    IpNet::V4(n) => p.v4.push(n),
                    IpNet::V6(n) => p.v6.push(n),
                }
            }
        }
        p.v4.sort();
        p.v4.dedup();
        p.v6.sort();
        p.v6.dedup();
        p
    }

    /// Block entries for a network IPS outage. A family without any known
    /// prefix falls back to the whole family (`0.0.0.0/0` or `::/0`) so
    /// that the policy never fails open for lack of configuration.
    pub fn block_entries(&self) -> Vec<IpNet> {
        let [all4, all6] = [all_sources()[0], all_sources()[1]];
        let mut v: Vec<IpNet> = if self.v4.is_empty() {
            vec![all4]
        } else {
            self.v4.iter().copied().map(IpNet::V4).collect()
        };
        if self.v6.is_empty() {
            v.push(all6);
        } else {
            v.extend(self.v6.iter().copied().map(IpNet::V6));
        }
        v
    }
}

/// Desired tables for a fail-closed inspection outage covering `classes`.
pub fn tables(
    classes: &[FailureClass],
    enrolled: &EnrolledSet,
    protected: &ProtectedNetworks,
) -> TableState {
    let mut t = TableState::normal(enrolled);
    let mut block = Vec::new();
    if classes.contains(&FailureClass::ProxyInspection) {
        block.extend(enrolled.all());
    }
    if classes.contains(&FailureClass::IdsIps) {
        // Enrolled clients outside the configured prefixes stay blocked too.
        block.extend(enrolled.all());
        block.extend(protected.block_entries());
    }
    t.set_inspect_down(block);
    t
}

/// Entry steps for an enforcement loss (VM or guest firewall/routing): the
/// links are cut first (for a VM failure this is best effort, see
/// [`crate::policy`]), then the boot guard and the route guard are applied
/// and the result verified.
pub fn entry_steps(_class: FailureClass) -> Vec<Step> {
    vec![
        Step::CutLinks,
        Step::Guard,
        Step::RouteGuard,
        Step::VerifyClosed,
    ]
}

/// Exit steps once guest health is independently verified: links up, boot
/// guard released (normal bridge confinement), routing verified.
pub fn exit_steps() -> Vec<Step> {
    vec![Step::LinksUp, Step::ReleaseGuard, Step::VerifyRouting]
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_domain::config::{NetCfg, RaMode, StaticRoute, V6NetCfg, VlanCfg};

    fn enrolled() -> EnrolledSet {
        EnrolledSet {
            v4: vec!["10.0.0.9/32".parse().expect("v4")],
            v6: vec!["2001:db8::9/128".parse().expect("v6")],
        }
    }

    fn n(s: &str) -> IpNet {
        s.parse().expect("net")
    }

    #[test]
    fn proxy_outage_blocks_enrolled_only_split_by_family() {
        let t = tables(
            &[FailureClass::ProxyInspection],
            &enrolled(),
            &ProtectedNetworks::default(),
        );
        assert_eq!(t.inspect_down4, vec![n("10.0.0.9/32")]);
        assert_eq!(t.inspect_down6, vec![n("2001:db8::9/128")]);
        assert_eq!(t.enrolled4.len(), 1, "rdr tables untouched");
        assert!(t.failopen.is_empty());
    }

    #[test]
    fn ips_outage_blocks_protected_prefixes_or_whole_family() {
        let p = ProtectedNetworks {
            v4: vec!["192.168.1.0/24".parse().expect("v4")],
            v6: vec![],
        };
        let t = tables(&[FailureClass::IdsIps], &enrolled(), &p);
        assert_eq!(t.inspect_down4, vec![n("10.0.0.9/32"), n("192.168.1.0/24")]);
        assert_eq!(t.inspect_down6, vec![n("::/0"), n("2001:db8::9/128")]);
        assert!(
            !t.inspect_down4.contains(&n("0.0.0.0/0")),
            "management and WAN states untouched"
        );
        let t = tables(
            &[FailureClass::IdsIps],
            &EnrolledSet::default(),
            &ProtectedNetworks::default(),
        );
        assert_eq!(t.inspect_down(), all_sources());
        assert!(tables(&[], &enrolled(), &p).inspect_down().is_empty());
    }

    #[test]
    fn protected_from_desired() {
        let mut cfg = DesiredConfig::default();
        let mut vlan = NetCfg {
            v4: Some("10.20.0.1/24".parse().expect("v4")),
            ..NetCfg::default()
        };
        vlan.v6 = Some(V6NetCfg {
            addressing: V6Addressing::Static {
                prefix: "2001:db8:20::1/64".parse().expect("v6"),
                gateway: "2001:db8:20::1".parse().expect("gw"),
            },
            ra: RaMode::Slaac,
            dhcp6_range: None,
        });
        vlan.static_routes = vec![
            StaticRoute {
                dest: n("172.16.0.0/16"),
                via: "10.20.0.2".parse().expect("ip"),
                descr: String::new(),
            },
            StaticRoute {
                dest: n("2001:db8:99::/48"),
                via: "2001:db8:20::2".parse().expect("ip"),
                descr: String::new(),
            },
        ];
        cfg.vlans = vec![VlanCfg { id: 20, net: vlan }];
        let p = ProtectedNetworks::from_desired(&cfg);
        assert!(p.v4.contains(&"10.20.0.0/24".parse().expect("v4")));
        assert!(p.v4.contains(&"192.168.1.0/24".parse().expect("v4")));
        assert!(p.v4.contains(&"172.16.0.0/16".parse().expect("v4")));
        assert_eq!(
            p.v6,
            vec![
                "2001:db8:20::/64".parse().expect("v6"),
                "2001:db8:99::/48".parse().expect("v6")
            ]
        );
        assert!(!p.block_entries().contains(&n("::/0")));
    }

    #[test]
    fn steps() {
        let closed = vec![
            Step::CutLinks,
            Step::Guard,
            Step::RouteGuard,
            Step::VerifyClosed,
        ];
        assert_eq!(entry_steps(FailureClass::Vm), closed);
        assert_eq!(entry_steps(FailureClass::FirewallRouting), closed);
        assert_eq!(
            exit_steps(),
            vec![Step::LinksUp, Step::ReleaseGuard, Step::VerifyRouting]
        );
    }
}
