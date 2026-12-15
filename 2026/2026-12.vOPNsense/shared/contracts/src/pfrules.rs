//! Requirements: NET-007, NET-008, NET-009, PRX-002, PRX-005, PRX-006, FAIL-003, CERT-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4270f9ac-f788-445e-829c-2a64417895f8
//!
//! Neutral firewall model shared by the crates that *produce* rules
//! (`vop-network` base policy, `vop-proxy` interception/QUIC/enrollment
//! page, `vop-recovery` fail-closed tables) and the crate that *renders* them
//! into OPNsense `config.xml` (`vop-opnsense`, design 11.4, 12.4, 15.2,
//! 16.2.1). Every rule produced by vOPNsense carries a description starting
//! with [`VOP_DESCR_PREFIX`] so the guest agent can replace exactly the
//! vOPNsense-owned rules and keep everything else.
//!
//! Ordering is explicit: rules are emitted in [`RuleGroup`] order, then in
//! the order produced within a group. Policy-routing rules
//! ([`RouteToRule`], the IPv6 `RouteToLoopback` interception form of
//! design 15.2 **[FG-04]**) are not grouped: they follow the last filter
//! rule of a group up to [`ROUTE_TO_AFTER`] (after the fail-closed blocks
//! and the QUIC block, before inter-VLAN isolation), see
//! [`RuleSet::ordered_filter`].
//!
//! The link-layer classification of enrolled clients (pf `ether` rules and
//! the L3 rules matching their tag, design 15.3) is a separate document
//! applied by the guest agent into its own anchor, see [`ether`].

pub mod ether;

use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use ts_rs::TS;

/// Description prefix of every vOPNsense-owned rule or alias.
pub const VOP_DESCR_PREFIX: &str = "vop:";
/// Prefix of every vOPNsense-owned alias / pf table name.
pub const VOP_ALIAS_PREFIX: &str = "vop_";

/// Errors of the rule model.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RuleError {
    /// Description lacks the `vop:` prefix or contains control characters.
    #[error("invalid description: {0}")]
    Descr(String),
    /// Alias name invalid.
    #[error("invalid alias name: {0}")]
    AliasName(String),
    /// Port specification invalid.
    #[error("invalid port: {0}")]
    Port(String),
    /// Inconsistent address family.
    #[error("address family mismatch: {0}")]
    Family(String),
    /// Interface name invalid.
    #[error("invalid interface: {0}")]
    Interface(String),
}

/// Group that fixes relative order of rule sets (design 12.4, 15.2, 13.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum RuleGroup {
    /// Fail-closed / inspection-down blocks (must be first).
    FailurePolicy,
    /// Infrastructure services to `(self)` (DHCP, DNS, ND, RA, NTP).
    Infrastructure,
    /// Management isolation and admin-port protection.
    AdminProtection,
    /// Enrollment page (D19) pass/block.
    EnrollPage,
    /// QUIC block for enrolled clients.
    Quic,
    /// Approved inter-VLAN exceptions.
    InterVlanException,
    /// Default inter-VLAN isolation.
    InterVlanIsolation,
    /// Port-forward associated filter rules.
    PortForward,
    /// WAN inbound policy (ICMPv6, DNS-on-WAN block).
    Wan,
    /// Default outbound pass.
    DefaultPass,
}

/// Address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum IpFamily {
    /// IPv4.
    Inet,
    /// IPv6.
    Inet6,
    /// Both.
    Inet46,
}

/// Transport protocol.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum RuleProto {
    /// Any protocol.
    Any,
    /// TCP.
    Tcp,
    /// UDP.
    Udp,
    /// TCP and UDP.
    TcpUdp,
    /// ICMP.
    Icmp,
    /// ICMPv6.
    Icmp6,
}

/// Rule action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum RuleAction {
    /// Pass (stateful).
    Pass,
    /// Block silently.
    Block,
    /// Reject.
    Reject,
}

/// Rule endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum RuleEndpoint {
    /// Any address.
    Any,
    /// The firewall itself.
    SelfAddr,
    /// A network.
    Net {
        /// Network.
        #[ts(type = "string")]
        net: IpNet,
    },
    /// A single address.
    Addr {
        /// Address.
        addr: IpAddr,
    },
    /// The subnet of an OPNsense interface (e.g. `lan`, `opt2`), `<if>net`.
    InterfaceNet {
        /// Interface key.
        interface: String,
    },
    /// The address of an OPNsense interface, `<if>ip`.
    InterfaceAddr {
        /// Interface key.
        interface: String,
    },
    /// An alias / pf table.
    Alias {
        /// Alias name.
        name: String,
    },
    /// Negation of another endpoint.
    Not {
        /// Negated endpoint.
        inner: Box<RuleEndpoint>,
    },
}

/// Port specification.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(tag = "kind", rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum PortSpec {
    /// Any port.
    Any,
    /// One port.
    Port {
        /// Port.
        port: u16,
    },
    /// Inclusive range.
    Range {
        /// From.
        from: u16,
        /// To.
        to: u16,
    },
    /// A port alias.
    Alias {
        /// Alias name.
        name: String,
    },
}

/// A filter rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct FilterRule {
    /// Ordering group.
    pub group: RuleGroup,
    /// Description, starting with `vop:`.
    pub descr: String,
    /// OPNsense interface keys (`wan`, `lan`, `opt1`, ...); empty = floating.
    pub interfaces: Vec<String>,
    /// Action.
    pub action: RuleAction,
    /// Quick.
    pub quick: bool,
    /// Family.
    pub family: IpFamily,
    /// Protocol.
    pub proto: RuleProto,
    /// Source.
    pub source: RuleEndpoint,
    /// Source port.
    pub source_port: PortSpec,
    /// Destination.
    pub destination: RuleEndpoint,
    /// Destination port.
    pub destination_port: PortSpec,
    /// Log matches.
    pub log: bool,
}

/// Route-to rules are placed after the last filter rule of every group up
/// to and including this one.
pub const ROUTE_TO_AFTER: RuleGroup = RuleGroup::Quic;
/// Route-to interface of the IPv6 loopback interception form.
pub const LOOPBACK_IFACE: &str = "lo0";

/// A policy-routing pass rule: `pass in quick on <interface> <family>
/// proto <proto> from <source> to <destination> port <port> route-to
/// (<gateway_interface> <gateway>)`. Used for the IPv6 interception form
/// `RouteToLoopback` (`route-to (lo0 ::1)` towards Squid's IPv6
/// `intercept` listener).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct RouteToRule {
    /// Description, starting with `vop:`.
    pub descr: String,
    /// Inbound (protected) interface key.
    pub interface: String,
    /// Family (`Inet` or `Inet6`, matching the gateway).
    pub family: IpFamily,
    /// Protocol.
    pub proto: RuleProto,
    /// Source (typically the enrolled-clients alias).
    pub source: RuleEndpoint,
    /// Destination (typically `!<vop_noinspect_dst6>`).
    pub destination: RuleEndpoint,
    /// Destination port.
    pub destination_port: PortSpec,
    /// Route-to interface (OPNsense key or `lo0`).
    pub gateway_interface: String,
    /// Route-to next hop (`::1` for the loopback form).
    pub gateway: IpAddr,
}

impl RouteToRule {
    /// The IPv6 loopback interception rule: TCP from the `source_alias`
    /// table to `destination` port `port`, `route-to (lo0 ::1)`.
    pub fn loopback6(
        descr: &str,
        interface: &str,
        source_alias: &str,
        destination: RuleEndpoint,
        port: u16,
    ) -> Self {
        RouteToRule {
            descr: descr.to_owned(),
            interface: interface.to_owned(),
            family: IpFamily::Inet6,
            proto: RuleProto::Tcp,
            source: RuleEndpoint::Alias {
                name: source_alias.to_owned(),
            },
            destination,
            destination_port: PortSpec::Port { port },
            gateway_interface: LOOPBACK_IFACE.to_owned(),
            gateway: IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
        }
    }

    /// Validates description, interface keys, endpoints, ports and that the
    /// family is single and matches the next hop and the endpoints.
    pub fn validate(&self) -> Result<(), RuleError> {
        validate_descr(&self.descr)?;
        validate_iface(&self.interface)?;
        validate_iface(&self.gateway_interface)?;
        self.source.validate()?;
        self.destination.validate()?;
        validate_port(&self.destination_port)?;
        if self.destination_port != PortSpec::Any
            && !matches!(
                self.proto,
                RuleProto::Tcp | RuleProto::Udp | RuleProto::TcpUdp
            )
        {
            return Err(RuleError::Port("ports require tcp/udp".into()));
        }
        let gateway_family = if self.gateway.is_ipv4() {
            IpFamily::Inet
        } else {
            IpFamily::Inet6
        };
        if self.family != gateway_family {
            return Err(RuleError::Family(format!(
                "{:?} does not match next hop {}",
                self.family, self.gateway
            )));
        }
        check_family(self.family, &[&self.source, &self.destination])
    }
}

/// One filter-section item in pf evaluation order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrderedRule<'a> {
    /// A grouped filter rule.
    Filter(&'a FilterRule),
    /// A policy-routing rule.
    RouteTo(&'a RouteToRule),
}

impl OrderedRule<'_> {
    /// Description of the item.
    pub fn descr(&self) -> &str {
        match self {
            OrderedRule::Filter(r) => &r.descr,
            OrderedRule::RouteTo(r) => &r.descr,
        }
    }
}

/// A destination NAT (rdr / port-forward) rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct RdrRule {
    /// Description, starting with `vop:`.
    pub descr: String,
    /// Interface key.
    pub interface: String,
    /// Family (not `Inet46`).
    pub family: IpFamily,
    /// Protocol (TCP/UDP/TcpUdp).
    pub proto: RuleProto,
    /// Source.
    pub source: RuleEndpoint,
    /// Destination.
    pub destination: RuleEndpoint,
    /// Destination port.
    pub destination_port: PortSpec,
    /// Redirect target address.
    pub target: IpAddr,
    /// Redirect target port.
    pub target_port: u16,
    /// Generate an associated pass rule (port forwards); false for proxy rdr.
    pub associated_pass: bool,
}

/// Outbound NAT rule (hybrid mode).
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct OutboundNatRule {
    /// Description, starting with `vop:`.
    pub descr: String,
    /// Outbound interface key.
    pub interface: String,
    /// Source network.
    #[ts(type = "string")]
    pub source: IpNet,
    /// Translate to the interface address (masquerade).
    pub to_interface_address: bool,
}

/// Alias type (OPNsense alias model).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum AliasKind {
    /// Hosts / FQDNs (resolved by OPNsense).
    Host,
    /// Networks.
    Network,
    /// Ports.
    Port,
    /// External (pf table managed by `vop-guestd`, `pfctl -T replace`).
    External,
}

/// An alias definition.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct AliasSpec {
    /// Name, starting with `vop_`.
    pub name: String,
    /// Kind.
    pub kind: AliasKind,
    /// Static content (empty for `External`).
    pub content: Vec<String>,
    /// Description, starting with `vop:`.
    pub descr: String,
    /// Resolve refresh seconds for `Host` aliases with FQDNs.
    pub refresh_secs: Option<u32>,
}

/// A complete rule set contribution of one producer.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct RuleSet {
    /// Aliases.
    pub aliases: Vec<AliasSpec>,
    /// Filter rules.
    pub filter: Vec<FilterRule>,
    /// Destination NAT.
    pub rdr: Vec<RdrRule>,
    /// Outbound NAT.
    pub outbound_nat: Vec<OutboundNatRule>,
    /// Policy-routing rules (only with the `RouteToLoopback` IPv6
    /// interception form), in producer order. Omitted from JSON when
    /// empty, so documents without route-to rules are unchanged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[ts(as = "Option<Vec<RouteToRule>>", optional)]
    pub route_to: Vec<RouteToRule>,
}

/// Validates a `vop:` description.
pub fn validate_descr(d: &str) -> Result<(), RuleError> {
    if d.starts_with(VOP_DESCR_PREFIX) && d.len() <= 255 && !d.chars().any(char::is_control) {
        Ok(())
    } else {
        Err(RuleError::Descr(d.to_owned()))
    }
}

/// Validates an alias / pf table name (`vop_` + `[a-z0-9_]`, ≤ 31 chars).
pub fn validate_alias_name(n: &str) -> Result<(), RuleError> {
    let ok = n.starts_with(VOP_ALIAS_PREFIX)
        && n.len() <= 31
        && n.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(RuleError::AliasName(n.to_owned()))
    }
}

fn validate_iface(i: &str) -> Result<(), RuleError> {
    let ok =
        !i.is_empty() && i.len() <= 16 && i.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
    if ok {
        Ok(())
    } else {
        Err(RuleError::Interface(i.to_owned()))
    }
}

fn validate_port(p: &PortSpec) -> Result<(), RuleError> {
    match p {
        PortSpec::Any => Ok(()),
        PortSpec::Port { port } if *port > 0 => Ok(()),
        PortSpec::Range { from, to } if *from > 0 && from <= to => Ok(()),
        PortSpec::Alias { name } => {
            validate_alias_name(name).map_err(|_| RuleError::Port(name.clone()))
        }
        other => Err(RuleError::Port(format!("{other:?}"))),
    }
}

impl RuleEndpoint {
    /// Address family implied by the endpoint, if fixed.
    pub fn family(&self) -> Option<IpFamily> {
        match self {
            RuleEndpoint::Net { net: IpNet::V4(_) }
            | RuleEndpoint::Addr {
                addr: IpAddr::V4(_),
            } => Some(IpFamily::Inet),
            RuleEndpoint::Net { net: IpNet::V6(_) }
            | RuleEndpoint::Addr {
                addr: IpAddr::V6(_),
            } => Some(IpFamily::Inet6),
            RuleEndpoint::Not { inner } => inner.family(),
            _ => None,
        }
    }

    fn validate(&self) -> Result<(), RuleError> {
        match self {
            RuleEndpoint::Alias { name } => validate_alias_name(name),
            RuleEndpoint::InterfaceNet { interface }
            | RuleEndpoint::InterfaceAddr { interface } => validate_iface(interface),
            RuleEndpoint::Not { inner } => match **inner {
                RuleEndpoint::Not { .. } => Err(RuleError::Descr("double negation".into())),
                _ => inner.validate(),
            },
            _ => Ok(()),
        }
    }
}

fn check_family(f: IpFamily, eps: &[&RuleEndpoint]) -> Result<(), RuleError> {
    for e in eps {
        if let Some(ef) = e.family() {
            if f != IpFamily::Inet46 && ef != f {
                return Err(RuleError::Family(format!("{f:?} vs {ef:?}")));
            }
            if f == IpFamily::Inet46 {
                return Err(RuleError::Family(
                    "inet46 with family-specific address".into(),
                ));
            }
        }
    }
    Ok(())
}

impl FilterRule {
    /// Validates the rule.
    pub fn validate(&self) -> Result<(), RuleError> {
        validate_descr(&self.descr)?;
        self.interfaces.iter().try_for_each(|i| validate_iface(i))?;
        self.source.validate()?;
        self.destination.validate()?;
        validate_port(&self.source_port)?;
        validate_port(&self.destination_port)?;
        let has_ports = self.source_port != PortSpec::Any || self.destination_port != PortSpec::Any;
        if has_ports
            && !matches!(
                self.proto,
                RuleProto::Tcp | RuleProto::Udp | RuleProto::TcpUdp
            )
        {
            return Err(RuleError::Port("ports require tcp/udp".into()));
        }
        check_family(self.family, &[&self.source, &self.destination])
    }
}

impl RdrRule {
    /// Validates the rule.
    pub fn validate(&self) -> Result<(), RuleError> {
        validate_descr(&self.descr)?;
        validate_iface(&self.interface)?;
        self.source.validate()?;
        self.destination.validate()?;
        validate_port(&self.destination_port)?;
        if self.target_port == 0 {
            return Err(RuleError::Port("target port 0".into()));
        }
        if !matches!(
            self.proto,
            RuleProto::Tcp | RuleProto::Udp | RuleProto::TcpUdp
        ) {
            return Err(RuleError::Port("rdr requires tcp/udp".into()));
        }
        let tf = if self.target.is_ipv4() {
            IpFamily::Inet
        } else {
            IpFamily::Inet6
        };
        if self.family != tf {
            return Err(RuleError::Family("target family".into()));
        }
        check_family(self.family, &[&self.source, &self.destination])
    }
}

impl AliasSpec {
    /// Validates the alias.
    pub fn validate(&self) -> Result<(), RuleError> {
        validate_alias_name(&self.name)?;
        validate_descr(&self.descr)?;
        if self.kind == AliasKind::External && !self.content.is_empty() {
            return Err(RuleError::AliasName(format!(
                "{}: external alias with static content",
                self.name
            )));
        }
        if self
            .content
            .iter()
            .any(|c| c.is_empty() || c.chars().any(|ch| ch.is_whitespace() || ch.is_control()))
        {
            return Err(RuleError::AliasName(format!(
                "{}: invalid content",
                self.name
            )));
        }
        Ok(())
    }
}

impl RuleSet {
    /// Validates every element and rejects duplicate alias names.
    pub fn validate(&self) -> Result<(), RuleError> {
        let mut seen = std::collections::BTreeSet::new();
        for a in &self.aliases {
            a.validate()?;
            if !seen.insert(&a.name) {
                return Err(RuleError::AliasName(format!("duplicate {}", a.name)));
            }
        }
        self.filter.iter().try_for_each(FilterRule::validate)?;
        self.rdr.iter().try_for_each(RdrRule::validate)?;
        self.route_to.iter().try_for_each(RouteToRule::validate)?;
        self.outbound_nat.iter().try_for_each(|o| {
            validate_descr(&o.descr)?;
            validate_iface(&o.interface)
        })
    }

    /// The filter section in pf order: filter rules stably sorted by
    /// group, with the route-to rules inserted after the last rule of a
    /// group up to [`ROUTE_TO_AFTER`].
    pub fn ordered_filter(&self) -> Vec<OrderedRule<'_>> {
        let mut filter: Vec<&FilterRule> = self.filter.iter().collect();
        filter.sort_by_key(|r| r.group);
        let split = filter.partition_point(|r| r.group <= ROUTE_TO_AFTER);
        let mut out: Vec<OrderedRule<'_>> = Vec::with_capacity(filter.len() + self.route_to.len());
        out.extend(filter[..split].iter().map(|r| OrderedRule::Filter(r)));
        out.extend(self.route_to.iter().map(OrderedRule::RouteTo));
        out.extend(filter[split..].iter().map(|r| OrderedRule::Filter(r)));
        out
    }

    /// Merges contributions; filter rules are stably sorted by group.
    pub fn merge(sets: impl IntoIterator<Item = RuleSet>) -> RuleSet {
        let mut out = RuleSet::default();
        for s in sets {
            out.aliases.extend(s.aliases);
            out.filter.extend(s.filter);
            out.rdr.extend(s.rdr);
            out.outbound_nat.extend(s.outbound_nat);
            out.route_to.extend(s.route_to);
        }
        out.filter.sort_by_key(|r| r.group);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(group: RuleGroup) -> FilterRule {
        FilterRule {
            group,
            descr: "vop:test".into(),
            interfaces: vec!["lan".into()],
            action: RuleAction::Pass,
            quick: true,
            family: IpFamily::Inet46,
            proto: RuleProto::Any,
            source: RuleEndpoint::InterfaceNet {
                interface: "lan".into(),
            },
            source_port: PortSpec::Any,
            destination: RuleEndpoint::Any,
            destination_port: PortSpec::Any,
            log: false,
        }
    }

    #[test]
    fn valid_rule_and_errors() {
        assert!(rule(RuleGroup::DefaultPass).validate().is_ok());
        let mut r = rule(RuleGroup::DefaultPass);
        r.descr = "x".into();
        assert!(matches!(r.validate(), Err(RuleError::Descr(_))));
        let mut r = rule(RuleGroup::DefaultPass);
        r.destination_port = PortSpec::Port { port: 443 };
        assert!(matches!(r.validate(), Err(RuleError::Port(_))));
        r.proto = RuleProto::Tcp;
        assert!(r.validate().is_ok());
        r.destination_port = PortSpec::Range { from: 10, to: 5 };
        assert!(r.validate().is_err());
        r.destination_port = PortSpec::Port { port: 0 };
        assert!(r.validate().is_err());
        r.destination_port = PortSpec::Alias {
            name: "bad name".into(),
        };
        assert!(r.validate().is_err());
        let mut r = rule(RuleGroup::DefaultPass);
        r.interfaces = vec!["l an".into()];
        assert!(matches!(r.validate(), Err(RuleError::Interface(_))));
        let mut r = rule(RuleGroup::DefaultPass);
        r.destination = RuleEndpoint::Net {
            net: "10.0.0.0/8".parse().unwrap(),
        };
        assert!(matches!(r.validate(), Err(RuleError::Family(_))));
        r.family = IpFamily::Inet;
        assert!(r.validate().is_ok());
        r.family = IpFamily::Inet6;
        assert!(r.validate().is_err());
        r.destination = RuleEndpoint::Not {
            inner: Box::new(RuleEndpoint::Not {
                inner: Box::new(RuleEndpoint::Any),
            }),
        };
        assert!(r.validate().is_err());
        r.destination = RuleEndpoint::Not {
            inner: Box::new(RuleEndpoint::Alias {
                name: "vop_x".into(),
            }),
        };
        assert!(r.validate().is_ok());
        assert_eq!(
            RuleEndpoint::Not {
                inner: Box::new(RuleEndpoint::Addr {
                    addr: "::1".parse().unwrap()
                })
            }
            .family(),
            Some(IpFamily::Inet6)
        );
    }

    #[test]
    fn alias_names() {
        assert!(validate_alias_name("vop_enrolled4").is_ok());
        assert!(validate_alias_name("enrolled").is_err());
        assert!(validate_alias_name("vop_UPPER").is_err());
        assert!(validate_alias_name(&format!("vop_{}", "a".repeat(40))).is_err());
        let a = AliasSpec {
            name: "vop_x".into(),
            kind: AliasKind::External,
            content: vec!["1.2.3.4".into()],
            descr: "vop:x".into(),
            refresh_secs: None,
        };
        assert!(a.validate().is_err());
        let a = AliasSpec {
            kind: AliasKind::Host,
            content: vec!["a b".into()],
            ..a
        };
        assert!(a.validate().is_err());
        let a = AliasSpec {
            content: vec!["example.org".into()],
            ..a
        };
        assert!(a.validate().is_ok());
    }

    #[test]
    fn rdr_validation() {
        let r = RdrRule {
            descr: "vop:rdr".into(),
            interface: "lan".into(),
            family: IpFamily::Inet,
            proto: RuleProto::Tcp,
            source: RuleEndpoint::Alias {
                name: "vop_enrolled4".into(),
            },
            destination: RuleEndpoint::Not {
                inner: Box::new(RuleEndpoint::Alias {
                    name: "vop_noinspect_dst4".into(),
                }),
            },
            destination_port: PortSpec::Port { port: 443 },
            target: "127.0.0.1".parse().unwrap(),
            target_port: 3130,
            associated_pass: false,
        };
        assert!(r.validate().is_ok());
        assert!(
            RdrRule {
                family: IpFamily::Inet6,
                ..r.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            RdrRule {
                target_port: 0,
                ..r.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            RdrRule {
                proto: RuleProto::Any,
                ..r.clone()
            }
            .validate()
            .is_err()
        );
    }

    #[test]
    fn merge_orders_by_group_and_detects_duplicates() {
        let a = RuleSet {
            filter: vec![rule(RuleGroup::DefaultPass), rule(RuleGroup::Quic)],
            ..Default::default()
        };
        let b = RuleSet {
            filter: vec![rule(RuleGroup::FailurePolicy)],
            aliases: vec![AliasSpec {
                name: "vop_a".into(),
                kind: AliasKind::External,
                content: vec![],
                descr: "vop:a".into(),
                refresh_secs: None,
            }],
            outbound_nat: vec![OutboundNatRule {
                descr: "vop:nat".into(),
                interface: "wan".into(),
                source: "192.168.1.0/24".parse().unwrap(),
                to_interface_address: true,
            }],
            ..Default::default()
        };
        let m = RuleSet::merge([a, b.clone(), b]);
        let groups: Vec<_> = m.filter.iter().map(|r| r.group).collect();
        assert_eq!(groups[0], RuleGroup::FailurePolicy);
        assert_eq!(*groups.last().unwrap(), RuleGroup::DefaultPass);
        assert!(m.validate().is_err());
        let ok = RuleSet {
            aliases: m.aliases[..1].to_vec(),
            ..m
        };
        assert!(ok.validate().is_ok());
        let back: RuleSet = serde_json::from_str(&serde_json::to_string(&ok).unwrap()).unwrap();
        assert_eq!(back, ok);
    }

    fn rt() -> RouteToRule {
        RouteToRule::loopback6(
            "vop:prx:rt6:lan:443",
            "lan",
            "vop_enrolled6",
            RuleEndpoint::Not {
                inner: Box::new(RuleEndpoint::Alias {
                    name: "vop_noinspect_dst6".into(),
                }),
            },
            443,
        )
    }

    #[test]
    fn route_to_validation() {
        let r = rt();
        assert!(r.validate().is_ok());
        assert_eq!(r.gateway_interface, LOOPBACK_IFACE);
        assert_eq!(r.gateway, "::1".parse::<IpAddr>().unwrap());
        assert!(matches!(
            RouteToRule {
                family: IpFamily::Inet,
                ..r.clone()
            }
            .validate(),
            Err(RuleError::Family(_))
        ));
        assert!(
            RouteToRule {
                family: IpFamily::Inet46,
                ..r.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            RouteToRule {
                descr: "rt".into(),
                ..r.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            RouteToRule {
                interface: "l an".into(),
                ..r.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            RouteToRule {
                gateway_interface: String::new(),
                ..r.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            RouteToRule {
                proto: RuleProto::Any,
                ..r.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            RouteToRule {
                destination_port: PortSpec::Port { port: 0 },
                ..r.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            RouteToRule {
                source: RuleEndpoint::Alias { name: "bad".into() },
                ..r.clone()
            }
            .validate()
            .is_err()
        );
        assert!(
            RouteToRule {
                destination: RuleEndpoint::Net {
                    net: "10.0.0.0/8".parse().unwrap()
                },
                ..r.clone()
            }
            .validate()
            .is_err()
        );
        let v4 = RouteToRule {
            family: IpFamily::Inet,
            gateway: "127.0.0.1".parse().unwrap(),
            destination: RuleEndpoint::Any,
            ..r.clone()
        };
        assert!(v4.validate().is_ok());
        assert!(
            RouteToRule {
                proto: RuleProto::Any,
                destination_port: PortSpec::Any,
                ..v4
            }
            .validate()
            .is_ok()
        );
        let json = serde_json::to_value(&r).unwrap();
        for k in [
            "descr",
            "interface",
            "family",
            "proto",
            "source",
            "destination",
            "destination_port",
            "gateway_interface",
            "gateway",
        ] {
            assert!(json.get(k).is_some(), "{k}");
        }
        assert_eq!(serde_json::from_value::<RouteToRule>(json).unwrap(), r);
        let bad = RuleSet {
            route_to: vec![RouteToRule {
                descr: "x".into(),
                ..r
            }],
            ..Default::default()
        };
        assert!(bad.validate().is_err());
    }

    #[test]
    fn route_to_merge_and_order() {
        let a = RuleSet {
            filter: vec![
                rule(RuleGroup::DefaultPass),
                rule(RuleGroup::Quic),
                rule(RuleGroup::InterVlanIsolation),
            ],
            route_to: vec![rt()],
            ..Default::default()
        };
        let b = RuleSet {
            filter: vec![rule(RuleGroup::FailurePolicy)],
            ..Default::default()
        };
        let m = RuleSet::merge([a, b]);
        assert_eq!(m.route_to.len(), 1);
        let order: Vec<Option<RuleGroup>> = m
            .ordered_filter()
            .iter()
            .map(|i| match i {
                OrderedRule::Filter(r) => Some(r.group),
                OrderedRule::RouteTo(_) => None,
            })
            .collect();
        assert_eq!(
            order,
            vec![
                Some(RuleGroup::FailurePolicy),
                Some(RuleGroup::Quic),
                None,
                Some(RuleGroup::InterVlanIsolation),
                Some(RuleGroup::DefaultPass)
            ]
        );
        assert_eq!(m.ordered_filter()[2].descr(), "vop:prx:rt6:lan:443");
        assert_eq!(m.ordered_filter()[0].descr(), "vop:test");
        assert!(m.validate().is_ok());
        // Without later groups the route-to rules come last.
        let only = RuleSet {
            filter: vec![rule(RuleGroup::FailurePolicy)],
            route_to: vec![rt()],
            ..Default::default()
        };
        assert!(matches!(
            only.ordered_filter().last(),
            Some(OrderedRule::RouteTo(_))
        ));
        // Older documents without `route_to` still parse.
        let old: RuleSet =
            serde_json::from_str(r#"{"aliases":[],"filter":[],"rdr":[],"outbound_nat":[]}"#)
                .unwrap();
        assert!(old.route_to.is_empty());
        let back: RuleSet = serde_json::from_str(&serde_json::to_string(&m).unwrap()).unwrap();
        assert_eq!(back, m);
    }
}
