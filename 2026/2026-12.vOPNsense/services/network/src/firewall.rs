//! Requirements: NET-005, NET-006, NET-007, NET-008, NET-009
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421f701f-c077-4e00-918c-60d9038c974d
//!
//! Base firewall policy (design 12.4) as a neutral
//! [`vop_contracts::pfrules::RuleSet`], rendered into OPNsense
//! `config.xml` by `vop-opnsense`. Per protected network N, in order:
//!
//! 1. `Infrastructure`: pass DHCP, DNS, NTP and ICMPv6 ND/RA to the
//!    firewall itself (link-scope destinations only, so nothing is
//!    forwarded by these rules);
//! 2. `AdminProtection`: block N -> `vop_admin_ports` on `(self)`, block N
//!    -> the management subnet; on the management interface allow only the
//!    host to the OPNsense API and `vop-guestd`, never forward (NET-009);
//! 3. (proxy rules come from `vop-proxy`);
//! 4. `InterVlanException` passes (`vop:exc:<id>`), then
//!    `InterVlanIsolation` blocks to every other protected network;
//! 5. `DefaultPass`: N -> any, IPv4 and IPv6.
//!
//! Networks reached through a static route of N (NET-004) count as part of
//! N everywhere: they get their own default pass on N, are isolation
//! destinations for the other networks, are covered by N's exceptions and,
//! inside RFC 1918, are outbound-NAT sources (the fail-open nft policy
//! matches by interface and NATs the same sources).
//!
//! On WAN: port forwards (rdr with an associated pass rule; IPv6 targets
//! get a pinhole pass rule because NAT66 is off), a block of DNS to the
//! firewall, and the ICMPv6 needed for ND, PMTU and prefix delegation;
//! everything else inbound stays denied by OPNsense's default. Outbound
//! NAT is hybrid: one rule per RFC 1918 protected subnet to the WAN
//! address. None of this depends on the IDS mode (NET-007).

use crate::error::{NetworkError, Result};
use crate::model::{nat_sources, protected_nets, wan_has_v6};
use ipnet::{IpNet, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use vop_contracts::pfrules::{
    AliasKind, AliasSpec, FilterRule, IpFamily, OutboundNatRule, PortSpec, RdrRule, RuleAction,
    RuleEndpoint, RuleGroup, RuleProto, RuleSet,
};
use vop_domain::config::{DesiredConfig, Wan6};
use vop_domain::network::{PortRange, Proto};

/// Alias of the administrative ports protected on every non-management
/// interface.
pub const ADMIN_PORTS_ALIAS: &str = "vop_admin_ports";

/// OPNsense interface keys for the vOPNsense networks.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InterfaceMap {
    /// WAN key (normally `wan`).
    pub wan: String,
    /// Management (vtnet2) key, if assigned.
    pub mgmt: Option<String>,
    /// Protected network name -> interface key (`lan`, `opt2`, ...).
    pub networks: BTreeMap<String, String>,
}

fn valid_key(k: &str) -> bool {
    (1..=16).contains(&k.len())
        && k.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

impl InterfaceMap {
    /// The default assignment: `wan`; the untagged LAN `lan`; management
    /// `opt1`; VLANs `opt2`, `opt3`, ... in configuration order.
    pub fn standard(cfg: &DesiredConfig) -> InterfaceMap {
        let mut networks = BTreeMap::new();
        if let Some(n) = &cfg.lan.untagged {
            networks.insert(n.name.clone(), "lan".to_owned());
        }
        for (i, v) in cfg.vlans.iter().enumerate() {
            networks.insert(v.net.name.clone(), format!("opt{}", i + 2));
        }
        InterfaceMap {
            wan: "wan".into(),
            mgmt: Some("opt1".into()),
            networks,
        }
    }

    /// Key of a protected network.
    pub fn key_for(&self, network: &str) -> Result<&str> {
        self.networks
            .get(network)
            .map(String::as_str)
            .ok_or_else(|| {
                NetworkError::InterfaceMap(format!("no interface key for network {network:?}"))
            })
    }

    /// Checks key syntax, uniqueness and that every protected network is
    /// mapped.
    pub fn validate(&self, cfg: &DesiredConfig) -> Result<()> {
        let mut seen = BTreeSet::new();
        for k in std::iter::once(&self.wan)
            .chain(self.mgmt.iter())
            .chain(self.networks.values())
        {
            if !valid_key(k) {
                return Err(NetworkError::InterfaceMap(format!(
                    "invalid interface key {k:?}"
                )));
            }
            if !seen.insert(k) {
                return Err(NetworkError::InterfaceMap(format!(
                    "interface key {k:?} is used twice"
                )));
            }
        }
        for n in cfg.protected_networks() {
            self.key_for(&n.name)?;
        }
        Ok(())
    }
}

/// Description-safe form of an operator identifier.
fn descr_id(id: &str) -> String {
    let s: String = id
        .chars()
        .take(64)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.' | ':') {
                c
            } else {
                '_'
            }
        })
        .collect();
    if s.is_empty() { "_".into() } else { s }
}

/// Makes repeated descriptions unique: the first rule of a description
/// keeps it, later ones get `:2`, `:3`, ... in rule order, skipping texts
/// another rule already uses.
///
/// `vop-guestd` merges the OPNsense lists by description and refuses a set
/// with a repeated one, and the rule UUIDs derive from the description. One
/// configured object can expand into several rules (an exception with
/// several ports or routed subnets), and [`descr_id`] can map two operator
/// identifiers to the same text. The result depends only on the rule order,
/// so an unchanged configuration keeps its descriptions and UUIDs.
fn unique_descrs<'a>(descrs: impl Iterator<Item = &'a mut String>) {
    let descrs: Vec<&mut String> = descrs.collect();
    let mut taken: BTreeSet<String> = descrs.iter().map(|d| (**d).clone()).collect();
    let mut first = BTreeSet::new();
    for d in descrs {
        if first.insert(d.clone()) {
            continue;
        }
        let free = (2u32..)
            .map(|n| format!("{d}:{n}"))
            .find(|c| !taken.contains(c));
        if let Some(c) = free {
            taken.insert(c.clone());
            *d = c;
        }
    }
}

fn rproto(p: Proto) -> RuleProto {
    match p {
        Proto::Tcp => RuleProto::Tcp,
        Proto::Udp => RuleProto::Udp,
        Proto::TcpUdp => RuleProto::TcpUdp,
        Proto::Any => RuleProto::Any,
    }
}

fn pspec(r: PortRange) -> PortSpec {
    if r.start == r.end {
        PortSpec::Port { port: r.start }
    } else {
        PortSpec::Range {
            from: r.start,
            to: r.end,
        }
    }
}

fn link_local() -> IpNet {
    IpNet::V6(Ipv6Net::new(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 0), 10).unwrap_or_default())
}

fn link_multicast() -> IpNet {
    IpNet::V6(Ipv6Net::new(Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0), 16).unwrap_or_default())
}

/// Rule builder with the common defaults (quick, no ports, no log).
struct R(FilterRule);

impl R {
    fn new(
        group: RuleGroup,
        descr: String,
        iface: &str,
        action: RuleAction,
        family: IpFamily,
        proto: RuleProto,
    ) -> R {
        R(FilterRule {
            group,
            descr,
            interfaces: vec![iface.to_owned()],
            action,
            quick: true,
            family,
            proto,
            source: RuleEndpoint::Any,
            source_port: PortSpec::Any,
            destination: RuleEndpoint::Any,
            destination_port: PortSpec::Any,
            log: false,
        })
    }
    fn src(mut self, e: RuleEndpoint) -> R {
        self.0.source = e;
        self
    }
    fn sport(mut self, p: PortSpec) -> R {
        self.0.source_port = p;
        self
    }
    fn dst(mut self, e: RuleEndpoint) -> R {
        self.0.destination = e;
        self
    }
    fn dport(mut self, p: PortSpec) -> R {
        self.0.destination_port = p;
        self
    }
    fn log(mut self) -> R {
        self.0.log = true;
        self
    }
}

/// ICMPv6 passes to link-scope destinations and the firewall (ND, RA,
/// MLD); none of these can be forwarded.
fn icmp6_link_rules(group: RuleGroup, prefix: &str, iface: &str) -> Vec<FilterRule> {
    [
        ("self", RuleEndpoint::SelfAddr),
        ("ll", RuleEndpoint::Net { net: link_local() }),
        (
            "mc",
            RuleEndpoint::Net {
                net: link_multicast(),
            },
        ),
    ]
    .into_iter()
    .map(|(n, e)| {
        R::new(
            group,
            format!("{prefix}:icmp6-{n}"),
            iface,
            RuleAction::Pass,
            IpFamily::Inet6,
            RuleProto::Icmp6,
        )
        .dst(e)
        .0
    })
    .collect()
}

/// Family of a rule between two endpoints (`None` = families conflict).
fn pair_family(a: &RuleEndpoint, b: &RuleEndpoint) -> Option<IpFamily> {
    match (a.family(), b.family()) {
        (None, None) => Some(IpFamily::Inet46),
        (Some(f), None) | (None, Some(f)) => Some(f),
        (Some(f), Some(g)) => (f == g).then_some(f),
    }
}

/// The interface subnet of a network followed by its static-route
/// destinations.
fn net_endpoints(key: &str, routed: &[IpNet]) -> Vec<RuleEndpoint> {
    std::iter::once(RuleEndpoint::InterfaceNet {
        interface: key.to_owned(),
    })
    .chain(routed.iter().map(|n| RuleEndpoint::Net { net: *n }))
    .collect()
}

/// Builds the base policy rule set (design 12.4) and validates it against
/// the contract.
pub fn base_policy(cfg: &DesiredConfig, map: &InterfaceMap) -> Result<RuleSet> {
    use RuleAction::{Block, Pass};
    use RuleGroup::*;
    map.validate(cfg)?;
    let nets = protected_nets(cfg);
    let wan = map.wan.as_str();
    let mut filter: Vec<FilterRule> = Vec::new();
    let mut rdr = Vec::new();

    let mut admin_ports: BTreeSet<u16> = [22u16, 80, 443].into_iter().collect();
    admin_ports.insert(cfg.mgmt.opnsense_api_port);
    admin_ports.insert(cfg.mgmt.guestd_port);
    let aliases = vec![AliasSpec {
        name: ADMIN_PORTS_ALIAS.into(),
        kind: AliasKind::Port,
        content: admin_ports.iter().map(ToString::to_string).collect(),
        descr: "vop:admin ports (OPNsense GUI/API, vop-guestd, SSH)".into(),
        refresh_secs: None,
    }];
    let admin_alias = PortSpec::Alias {
        name: ADMIN_PORTS_ALIAS.into(),
    };

    for n in &nets {
        let k = map.key_for(n.name)?;
        let p = format!("vop:infra:{k}");
        // DHCP only to the firewall itself or the link broadcast/multicast
        // destination, so these passes never forward to another network.
        if n.net.dhcp4.as_ref().is_some_and(|d| d.enabled) {
            for (what, dst) in [
                ("dhcp4", RuleEndpoint::SelfAddr),
                (
                    "dhcp4-bcast",
                    RuleEndpoint::Addr {
                        addr: IpAddr::V4(std::net::Ipv4Addr::BROADCAST),
                    },
                ),
            ] {
                filter.push(
                    R::new(
                        Infrastructure,
                        format!("{p}:{what}"),
                        k,
                        Pass,
                        IpFamily::Inet,
                        RuleProto::Udp,
                    )
                    .dst(dst)
                    .dport(PortSpec::Port { port: 67 })
                    .0,
                );
            }
        }
        if n.net.v6.is_some() {
            for (what, dst) in [
                ("dhcp6", RuleEndpoint::SelfAddr),
                (
                    "dhcp6-mc",
                    RuleEndpoint::Net {
                        net: link_multicast(),
                    },
                ),
            ] {
                filter.push(
                    R::new(
                        Infrastructure,
                        format!("{p}:{what}"),
                        k,
                        Pass,
                        IpFamily::Inet6,
                        RuleProto::Udp,
                    )
                    .dst(dst)
                    .dport(PortSpec::Port { port: 547 })
                    .0,
                );
            }
        }
        filter.push(
            R::new(
                Infrastructure,
                format!("{p}:dns"),
                k,
                Pass,
                IpFamily::Inet46,
                RuleProto::TcpUdp,
            )
            .dst(RuleEndpoint::SelfAddr)
            .dport(PortSpec::Port { port: 53 })
            .0,
        );
        filter.push(
            R::new(
                Infrastructure,
                format!("{p}:ntp"),
                k,
                Pass,
                IpFamily::Inet46,
                RuleProto::Udp,
            )
            .dst(RuleEndpoint::SelfAddr)
            .dport(PortSpec::Port { port: 123 })
            .0,
        );
        if n.net.v6.is_some() {
            filter.extend(icmp6_link_rules(Infrastructure, &p, k));
        }

        filter.push(
            R::new(
                AdminProtection,
                format!("vop:admin:{k}"),
                k,
                Block,
                IpFamily::Inet46,
                RuleProto::Tcp,
            )
            .dst(RuleEndpoint::SelfAddr)
            .dport(admin_alias.clone())
            .log()
            .0,
        );
        filter.push(
            R::new(
                AdminProtection,
                format!("vop:mgmt-isolate:{k}"),
                k,
                Block,
                IpFamily::Inet,
                RuleProto::Any,
            )
            .dst(RuleEndpoint::Net {
                net: IpNet::V4(cfg.mgmt.v4.trunc()),
            })
            .log()
            .0,
        );
        if let Some(m6) = cfg.mgmt.v6 {
            filter.push(
                R::new(
                    AdminProtection,
                    format!("vop:mgmt-isolate6:{k}"),
                    k,
                    Block,
                    IpFamily::Inet6,
                    RuleProto::Any,
                )
                .dst(RuleEndpoint::Net {
                    net: IpNet::V6(m6.trunc()),
                })
                .log()
                .0,
            );
        }
        for m in nets.iter().filter(|m| m.name != n.name) {
            let mk = map.key_for(m.name)?;
            for dst in net_endpoints(mk, &m.routed()) {
                let (descr, fam) = match &dst {
                    RuleEndpoint::Net { net } => (
                        format!("vop:isolate:{k}:{mk}:route:{net}"),
                        pair_family(&dst, &RuleEndpoint::Any),
                    ),
                    _ => (format!("vop:isolate:{k}:{mk}"), Some(IpFamily::Inet46)),
                };
                let fam = fam.unwrap_or(IpFamily::Inet46);
                filter.push(
                    R::new(InterVlanIsolation, descr, k, Block, fam, RuleProto::Any)
                        .dst(dst)
                        .0,
                );
            }
        }
        for src in net_endpoints(k, &n.routed()) {
            let (descr, fam) = match &src {
                RuleEndpoint::Net { net } => (
                    format!("vop:pass:{k}:route:{net}"),
                    pair_family(&src, &RuleEndpoint::Any),
                ),
                _ => (format!("vop:pass:{k}"), Some(IpFamily::Inet46)),
            };
            let fam = fam.unwrap_or(IpFamily::Inet46);
            filter.push(
                R::new(DefaultPass, descr, k, Pass, fam, RuleProto::Any)
                    .src(src)
                    .0,
            );
        }
    }

    // Management interface (NET-009).
    if let Some(mk) = map.mgmt.as_deref() {
        let mut hosts = vec![(IpFamily::Inet, "", IpAddr::V4(cfg.mgmt.host4))];
        if let Some(m6) = cfg.mgmt.v6 {
            hosts.push((
                IpFamily::Inet6,
                "6",
                IpAddr::V6(Ipv6Addr::from(u128::from(m6.trunc().network()) | 1)),
            ));
        }
        for (fam, tag, host) in hosts {
            for (what, port) in [
                ("api", cfg.mgmt.opnsense_api_port),
                ("guestd", cfg.mgmt.guestd_port),
            ] {
                filter.push(
                    R::new(
                        AdminProtection,
                        format!("vop:mgmt:{what}{tag}"),
                        mk,
                        Pass,
                        fam,
                        RuleProto::Tcp,
                    )
                    .src(RuleEndpoint::Addr { addr: host })
                    .dst(RuleEndpoint::SelfAddr)
                    .dport(PortSpec::Port { port })
                    .0,
                );
            }
        }
        if cfg.mgmt.v6.is_some() {
            filter.extend(icmp6_link_rules(AdminProtection, "vop:mgmt", mk));
        }
        filter.push(
            R::new(
                AdminProtection,
                "vop:mgmt:no-forward".into(),
                mk,
                Block,
                IpFamily::Inet46,
                RuleProto::Any,
            )
            .dst(RuleEndpoint::Not {
                inner: Box::new(RuleEndpoint::SelfAddr),
            })
            .log()
            .0,
        );
        filter.push(
            R::new(
                AdminProtection,
                "vop:mgmt:deny".into(),
                mk,
                Block,
                IpFamily::Inet46,
                RuleProto::Any,
            )
            .log()
            .0,
        );
    }
    filter.push(
        R::new(
            AdminProtection,
            format!("vop:admin:{wan}"),
            wan,
            Block,
            IpFamily::Inet46,
            RuleProto::Tcp,
        )
        .dst(RuleEndpoint::SelfAddr)
        .dport(admin_alias)
        .log()
        .0,
    );

    // Approved inter-VLAN exceptions (NET-007/008).
    for e in &cfg.firewall.inter_vlan_exceptions {
        let sk = map.key_for(&e.src_net)?;
        let dk = map.key_for(&e.dst_net)?;
        let routed = |name: &str| {
            nets.iter()
                .find(|n| n.name == name)
                .map(|n| n.routed())
                .unwrap_or_default()
        };
        let ports: Vec<PortSpec> = if e.ports.is_empty() || e.proto == Proto::Any {
            vec![PortSpec::Any]
        } else {
            e.ports.iter().map(|r| pspec(*r)).collect()
        };
        for src in net_endpoints(sk, &routed(&e.src_net)) {
            for dst in net_endpoints(dk, &routed(&e.dst_net)) {
                let Some(fam) = pair_family(&src, &dst) else {
                    continue;
                };
                for port in &ports {
                    filter.push(
                        R::new(
                            InterVlanException,
                            format!("vop:exc:{}", descr_id(&e.id)),
                            sk,
                            Pass,
                            fam,
                            rproto(e.proto),
                        )
                        .src(src.clone())
                        .dst(dst.clone())
                        .dport(port.clone())
                        .0,
                    );
                }
            }
        }
    }

    // Port forwards (NET-007).
    for pf in &cfg.firewall.port_forwards {
        let d = format!("vop:pf:{}", descr_id(&pf.id));
        let source = pf
            .src_restrict
            .map_or(RuleEndpoint::Any, |n| RuleEndpoint::Net { net: n.trunc() });
        match pf.dst {
            IpAddr::V4(_) => rdr.push(RdrRule {
                descr: d,
                interface: wan.to_owned(),
                family: IpFamily::Inet,
                proto: rproto(pf.proto),
                source,
                destination: RuleEndpoint::InterfaceAddr {
                    interface: wan.to_owned(),
                },
                destination_port: pspec(pf.wan_port),
                target: pf.dst,
                target_port: pf.dst_port,
                associated_pass: true,
            }),
            IpAddr::V6(_) => {
                if pf.dst_port != pf.wan_port.start {
                    return Err(NetworkError::Unsupported(format!(
                        "port forward {}: IPv6 targets cannot translate ports (no NAT66)",
                        pf.id
                    )));
                }
                filter.push(
                    R::new(PortForward, d, wan, Pass, IpFamily::Inet6, rproto(pf.proto))
                        .src(source)
                        .dst(RuleEndpoint::Addr { addr: pf.dst })
                        .dport(pspec(pf.wan_port))
                        .0,
                );
            }
        }
    }

    // WAN inbound policy (NET-006/007, NET-005).
    filter.push(
        R::new(
            Wan,
            "vop:wan:block-dns".into(),
            wan,
            Block,
            IpFamily::Inet46,
            RuleProto::TcpUdp,
        )
        .dst(RuleEndpoint::SelfAddr)
        .dport(PortSpec::Port { port: 53 })
        .log()
        .0,
    );
    if wan_has_v6(cfg) {
        filter.extend(icmp6_link_rules(Wan, "vop:wan", wan));
    }
    if matches!(cfg.wan.v6, Wan6::Dhcp6Pd { .. }) {
        filter.push(
            R::new(
                Wan,
                "vop:wan:dhcp6-client".into(),
                wan,
                Pass,
                IpFamily::Inet6,
                RuleProto::Udp,
            )
            .src(RuleEndpoint::Net { net: link_local() })
            .sport(PortSpec::Port { port: 547 })
            .dport(PortSpec::Port { port: 546 })
            .0,
        );
    }

    filter.sort_by_key(|r| r.group);
    let mut outbound_nat: Vec<OutboundNatRule> = nat_sources(cfg)
        .into_iter()
        .map(|(name, net)| OutboundNatRule {
            descr: format!("vop:nat:{}", descr_id(&name)),
            interface: wan.to_owned(),
            source: IpNet::V4(net),
            to_interface_address: true,
        })
        .collect();
    unique_descrs(filter.iter_mut().map(|r| &mut r.descr));
    unique_descrs(rdr.iter_mut().map(|r: &mut RdrRule| &mut r.descr));
    unique_descrs(outbound_nat.iter_mut().map(|r| &mut r.descr));
    let set = RuleSet {
        aliases,
        filter,
        rdr,
        outbound_nat,
        route_to: Vec::new(),
    };
    set.validate()
        .map_err(|e| NetworkError::RuleSet(e.to_string()))?;
    Ok(set)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{dual_stack, pppoe, static_wan};

    fn find<'a>(s: &'a RuleSet, d: &str) -> Vec<&'a FilterRule> {
        s.filter.iter().filter(|r| r.descr == d).collect()
    }

    /// The rules of one expanded object: `d`, `d:2`, `d:3`, ...
    fn expanded<'a>(s: &'a RuleSet, d: &str) -> Vec<&'a FilterRule> {
        let numbered = |x: &str| {
            x.strip_prefix(d)
                .and_then(|t| t.strip_prefix(':'))
                .is_some_and(|n| n.parse::<u32>().is_ok())
        };
        s.filter
            .iter()
            .filter(|r| r.descr == d || numbered(&r.descr))
            .collect()
    }

    /// `vop-guestd` refuses a list with a repeated description.
    fn assert_unique(s: &RuleSet) {
        for list in [
            s.filter.iter().map(|r| &r.descr).collect::<Vec<_>>(),
            s.rdr.iter().map(|r| &r.descr).collect(),
            s.outbound_nat.iter().map(|r| &r.descr).collect(),
        ] {
            let unique: BTreeSet<_> = list.iter().collect();
            assert_eq!(unique.len(), list.len(), "{list:?}");
        }
    }

    #[test]
    fn repeated_descriptions_are_numbered_deterministically() {
        let mut d: Vec<String> = ["vop:a", "vop:b", "vop:a", "vop:a:2", "vop:a", "vop:a:2"]
            .map(String::from)
            .to_vec();
        unique_descrs(d.iter_mut());
        assert_eq!(
            d,
            [
                "vop:a",
                "vop:b",
                "vop:a:3",
                "vop:a:2",
                "vop:a:4",
                "vop:a:2:2"
            ]
        );
        let again = d.clone();
        unique_descrs(d.iter_mut());
        assert_eq!(d, again);
    }

    /// Every producer keeps its descriptions unique: an exception over
    /// several ports and routed subnets, identifiers that sanitize to the
    /// same text, a route listed twice, and a dual-stack management link.
    #[test]
    fn expanded_rules_have_unique_descriptions() {
        let mut cfg = dual_stack();
        cfg.mgmt.v6 = Some("fd00:1:2:3::/64".parse().expect("n"));
        let mut twin = cfg.firewall.inter_vlan_exceptions[0].clone();
        twin.id = "lan cast".into();
        let mut other = twin.clone();
        other.id = "lan/cast".into();
        cfg.firewall.inter_vlan_exceptions.extend([twin, other]);
        for id in ["web a", "web/a"] {
            let mut pf = cfg.firewall.port_forwards[0].clone();
            pf.id = id.into();
            cfg.firewall.port_forwards.push(pf);
        }
        let lan = cfg.lan.untagged.as_mut().expect("lan");
        let route = lan.static_routes[0].clone();
        lan.static_routes.push(route);
        let map = InterfaceMap::standard(&cfg);
        let s = base_policy(&cfg, &map).expect("policy");
        assert_unique(&s);
        assert_eq!(s, base_policy(&cfg, &map).expect("again"));
        assert_eq!(find(&s, "vop:mgmt:api6").len(), 1);
        assert_eq!(find(&s, "vop:mgmt:guestd6").len(), 1);
        assert!(s.rdr.iter().any(|r| r.descr == "vop:pf:web_a:2"));
        // The shared fixtures too.
        for cfg in [dual_stack(), static_wan(), pppoe()] {
            assert_unique(&base_policy(&cfg, &InterfaceMap::standard(&cfg)).expect("policy"));
        }
    }

    #[test]
    fn interface_map() {
        let cfg = dual_stack();
        let m = InterfaceMap::standard(&cfg);
        assert_eq!(m.key_for("LAN").expect("lan"), "lan");
        assert_eq!(m.key_for("IoT").expect("iot"), "opt2");
        assert_eq!(m.key_for("Guest").expect("guest"), "opt3");
        assert!(m.key_for("Nope").is_err());
        m.validate(&cfg).expect("valid");
        let mut bad = m.clone();
        bad.networks.insert("IoT".into(), "lan".into());
        assert!(bad.validate(&cfg).is_err());
        let mut bad = m.clone();
        bad.wan = "WAN!".into();
        assert!(bad.validate(&cfg).is_err());
        let mut bad = m;
        bad.networks.remove("Guest");
        assert!(bad.validate(&cfg).is_err());
        assert!(base_policy(&cfg, &bad).is_err());
        assert_eq!(descr_id("a b/c"), "a_b_c");
        assert_eq!(descr_id(""), "_");
        let v4 = RuleEndpoint::Net {
            net: "10.0.0.0/8".parse().expect("n"),
        };
        let v6 = RuleEndpoint::Net {
            net: "2001:db8::/32".parse().expect("n"),
        };
        assert_eq!(pair_family(&v4, &v6), None);
        assert_eq!(pair_family(&v6, &v6), Some(IpFamily::Inet6));
        assert_eq!(pair_family(&RuleEndpoint::Any, &v6), Some(IpFamily::Inet6));
    }

    #[test]
    fn dual_stack_policy() {
        let cfg = dual_stack();
        let s = base_policy(&cfg, &InterfaceMap::standard(&cfg)).expect("policy");
        s.validate().expect("contract");
        // Group order is non-decreasing.
        assert!(s.filter.windows(2).all(|w| w[0].group <= w[1].group));
        let admin = &s.aliases[0];
        assert_eq!(admin.content, vec!["22", "80", "443", "8443"]);
        assert_eq!(find(&s, "vop:admin:lan")[0].action, RuleAction::Block);
        assert_eq!(find(&s, "vop:admin:wan").len(), 1);
        // Isolation both ways between every pair, exception before it.
        for (a, b) in [
            ("lan", "opt2"),
            ("opt2", "lan"),
            ("opt2", "opt3"),
            ("opt3", "lan"),
        ] {
            assert_eq!(
                find(&s, &format!("vop:isolate:{a}:{b}")).len(),
                1,
                "{a}->{b}"
            );
        }
        let exc = expanded(&s, "vop:exc:lan-cast");
        // 2 port ranges x (LAN subnet + LAN's routed 10.20.0.0/16) -> IoT.
        assert_eq!(exc.len(), 4);
        assert_eq!(
            exc[2].source,
            RuleEndpoint::Net {
                net: "10.20.0.0/16".parse().expect("n")
            }
        );
        assert_eq!(exc[2].family, IpFamily::Inet);
        assert_eq!(
            exc[0].destination,
            RuleEndpoint::InterfaceNet {
                interface: "opt2".into()
            }
        );
        assert_eq!(
            exc[0].destination_port,
            PortSpec::Range {
                from: 8008,
                to: 8009
            }
        );
        let pos = |d: &str| s.filter.iter().position(|r| r.descr == d).expect(d);
        assert!(pos("vop:exc:lan-cast") < pos("vop:isolate:lan:opt2"));
        assert!(pos("vop:isolate:lan:opt2") < pos("vop:pass:lan"));
        assert!(pos("vop:admin:lan") < pos("vop:exc:lan-cast"));
        assert_eq!(s.rdr.len(), 2);
        assert!(
            s.rdr
                .iter()
                .all(|r| r.associated_pass && r.interface == "wan")
        );
        assert_eq!(
            s.rdr[1].source,
            RuleEndpoint::Net {
                net: "198.51.100.0/24".parse().expect("n")
            }
        );
        assert_eq!(s.rdr[1].proto, RuleProto::TcpUdp);
        assert_eq!(
            find(&s, "vop:wan:block-dns")[0].destination_port,
            PortSpec::Port { port: 53 }
        );
        assert_eq!(find(&s, "vop:wan:dhcp6-client").len(), 1);
        assert_eq!(find(&s, "vop:wan:icmp6-ll").len(), 1);
        assert_eq!(s.outbound_nat.len(), 4);
        assert!(
            s.outbound_nat
                .iter()
                .any(|n| n.source == "10.20.0.0/16".parse::<IpNet>().expect("n"))
        );
        // Static route 10.20.0.0/16 on LAN (NET-004): own pass on lan,
        // isolated from the other networks.
        let routed: IpNet = "10.20.0.0/16".parse().expect("n");
        let pass = find(&s, "vop:pass:lan:route:10.20.0.0/16");
        assert_eq!(
            (pass[0].source.clone(), pass[0].family),
            (RuleEndpoint::Net { net: routed }, IpFamily::Inet)
        );
        for k in ["opt2", "opt3"] {
            let iso = find(&s, &format!("vop:isolate:{k}:lan:route:10.20.0.0/16"));
            assert_eq!(iso[0].destination, RuleEndpoint::Net { net: routed });
            assert_eq!(iso[0].action, RuleAction::Block);
            assert!(
                pos(&format!("vop:isolate:{k}:lan:route:10.20.0.0/16"))
                    < pos(&format!("vop:pass:{k}"))
            );
        }
        assert!(
            s.outbound_nat
                .iter()
                .all(|n| n.interface == "wan" && n.to_interface_address)
        );
        // Management: host-only API/guestd, no forwarding.
        assert_eq!(
            find(&s, "vop:mgmt:api")[0].source,
            RuleEndpoint::Addr {
                addr: "10.255.253.1".parse().expect("a")
            }
        );
        assert_eq!(find(&s, "vop:mgmt:no-forward").len(), 1);
        // No rule passes WAN inbound to protected networks except port forwards.
        assert!(!s.filter.iter().any(|r| r.interfaces == ["wan"]
            && r.action == RuleAction::Pass
            && r.destination == RuleEndpoint::Any
            && r.destination_port == PortSpec::Any));
    }

    #[test]
    fn variants_and_errors() {
        let mut cfg = static_wan();
        cfg.mgmt.v6 = Some("fd00:1:2:3::/64".parse().expect("n"));
        cfg.firewall
            .port_forwards
            .push(vop_domain::config::PortForward {
                id: "web6".into(),
                proto: Proto::Tcp,
                wan_port: PortRange::single(443),
                dst: "2001:db8:100:10::5".parse().expect("a"),
                dst_port: 443,
                src_restrict: None,
                descr: "x".into(),
            });
        cfg.firewall
            .inter_vlan_exceptions
            .push(vop_domain::config::InterVlanException {
                id: "all".into(),
                src_net: "Lab".into(),
                dst_net: "LAN".into(),
                proto: Proto::Any,
                ports: vec![],
                descr: "x".into(),
            });
        cfg.vlans[0]
            .net
            .static_routes
            .push(vop_domain::config::StaticRoute {
                dest: "2001:db8:100:20::/64".parse().expect("n"),
                via: "2001:db8:100:10::2".parse().expect("a"),
                descr: "v6 lab router".into(),
            });
        if let Some(lan) = cfg.lan.untagged.as_mut() {
            lan.static_routes.push(vop_domain::config::StaticRoute {
                dest: "10.30.0.0/16".parse().expect("n"),
                via: "192.168.1.254".parse().expect("a"),
                descr: "v4 router".into(),
            });
        }
        let s = base_policy(&cfg, &InterfaceMap::standard(&cfg)).expect("policy");
        // Lab -> LAN exception: (opt2 net | v6 route) x (lan net | v4 route),
        // minus the v6 -> v4 pair whose families conflict.
        assert_eq!(expanded(&s, "vop:exc:all").len(), 3);
        assert_eq!(
            find(&s, "vop:pass:opt2:route:2001:db8:100:20::/64")[0].family,
            IpFamily::Inet6
        );
        assert_eq!(find(&s, "vop:pf:web6")[0].family, IpFamily::Inet6);
        assert_eq!(find(&s, "vop:exc:all")[0].destination_port, PortSpec::Any);
        assert_eq!(find(&s, "vop:mgmt:api").len(), 1);
        assert_eq!(find(&s, "vop:mgmt:api6")[0].family, IpFamily::Inet6);
        assert_eq!(find(&s, "vop:mgmt-isolate6:lan").len(), 1);
        assert_eq!(find(&s, "vop:mgmt:icmp6-self").len(), 1);
        assert!(find(&s, "vop:wan:dhcp6-client").is_empty());
        // LAN subnet + its RFC 1918 route; the public Lab subnet and its
        // IPv6 route are not NATed.
        assert_eq!(s.outbound_nat.len(), 2, "public Lab subnet is not NATed");
        cfg.firewall.port_forwards[0].dst_port = 8443;
        assert!(base_policy(&cfg, &InterfaceMap::standard(&cfg)).is_err());
        let p = pppoe();
        let mut m = InterfaceMap::standard(&p);
        m.mgmt = None;
        let s = base_policy(&p, &m).expect("pppoe");
        assert!(find(&s, "vop:mgmt:deny").is_empty());
        let mut c = dual_stack();
        c.firewall.inter_vlan_exceptions[0].dst_net = "Nope".into();
        assert!(base_policy(&c, &InterfaceMap::standard(&c)).is_err());
        let mut c = dual_stack();
        c.wan.v6 = Wan6::None;
        let s = base_policy(&c, &InterfaceMap::standard(&c)).expect("v4 only wan");
        assert!(find(&s, "vop:wan:icmp6-ll").is_empty());
        let mut c = dual_stack();
        c.firewall.port_forwards[0].id = "x".repeat(300);
        assert!(base_policy(&c, &InterfaceMap::standard(&c)).is_ok());
        let mut c = dual_stack();
        c.vlans[0].net.dhcp4 = None;
        c.vlans[0].net.v6 = None;
        let s = base_policy(&c, &InterfaceMap::standard(&c)).expect("no dhcp");
        assert!(find(&s, "vop:infra:opt2:dhcp4").is_empty());
        assert!(find(&s, "vop:infra:opt2:dhcp6").is_empty());
        // Infrastructure passes never target another network.
        let s = base_policy(&dual_stack(), &InterfaceMap::standard(&dual_stack())).expect("dual");
        assert!(
            s.filter
                .iter()
                .filter(|r| r.group == RuleGroup::Infrastructure)
                .all(|r| r.destination != RuleEndpoint::Any)
        );
    }
}
