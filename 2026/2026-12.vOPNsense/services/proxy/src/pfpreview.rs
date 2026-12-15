//! Requirements: PRX-002, PRX-005, PRX-006, PRX-008, CERT-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425840f8-56d8-4e84-bafe-2279a10ac87b
//!
//! Human-readable pf-like preview of a [`RuleSet`] (design 15.2 notation).
//! Used for golden tests, for the configuration plan/diff shown to the
//! operator and for semantic assertions; the guest renders the authoritative
//! `config.xml` from the neutral model.

use vop_contracts::pfrules::{
    AliasKind, FilterRule, IpFamily, OrderedRule, PortSpec, RdrRule, RouteToRule, RuleAction,
    RuleEndpoint, RuleProto, RuleSet,
};

fn family(f: IpFamily) -> &'static str {
    match f {
        IpFamily::Inet => "inet",
        IpFamily::Inet6 => "inet6",
        IpFamily::Inet46 => "inet46",
    }
}

fn proto(p: RuleProto) -> &'static str {
    match p {
        RuleProto::Any => "any",
        RuleProto::Tcp => "tcp",
        RuleProto::Udp => "udp",
        RuleProto::TcpUdp => "{tcp udp}",
        RuleProto::Icmp => "icmp",
        RuleProto::Icmp6 => "icmp6",
    }
}

/// pf-like text of an endpoint.
pub fn endpoint(e: &RuleEndpoint) -> String {
    match e {
        RuleEndpoint::Any => "any".into(),
        RuleEndpoint::SelfAddr => "(self)".into(),
        RuleEndpoint::Net { net } => net.to_string(),
        RuleEndpoint::Addr { addr } => addr.to_string(),
        RuleEndpoint::InterfaceNet { interface } => format!("{interface}:network"),
        RuleEndpoint::InterfaceAddr { interface } => format!("({interface})"),
        RuleEndpoint::Alias { name } => format!("<{name}>"),
        RuleEndpoint::Not { inner } => format!("!{}", endpoint(inner)),
    }
}

fn port(p: &PortSpec) -> String {
    match p {
        PortSpec::Any => String::new(),
        PortSpec::Port { port } => format!(" port {port}"),
        PortSpec::Range { from, to } => format!(" port {from}:{to}"),
        PortSpec::Alias { name } => format!(" port <{name}>"),
    }
}

/// One filter rule as text.
pub fn filter_line(r: &FilterRule) -> String {
    let action = match r.action {
        RuleAction::Pass => "pass",
        RuleAction::Block => "block",
        RuleAction::Reject => "block return",
    };
    let on = if r.interfaces.is_empty() {
        "floating".to_owned()
    } else {
        format!("on {}", r.interfaces.join(","))
    };
    format!(
        "{action}{quick}{log} {on} {fam} proto {pr} from {src}{sp} to {dst}{dp}  # {group:?} {descr}",
        quick = if r.quick { " quick" } else { "" },
        log = if r.log { " log" } else { "" },
        fam = family(r.family),
        pr = proto(r.proto),
        src = endpoint(&r.source),
        sp = port(&r.source_port),
        dst = endpoint(&r.destination),
        dp = port(&r.destination_port),
        group = r.group,
        descr = r.descr,
    )
}

/// One rdr rule as text.
pub fn rdr_line(r: &RdrRule) -> String {
    format!(
        "rdr on {if_} {fam} proto {pr} from {src} to {dst}{dp} -> {tgt} port {tp}  # {descr}",
        if_ = r.interface,
        fam = family(r.family),
        pr = proto(r.proto),
        src = endpoint(&r.source),
        dst = endpoint(&r.destination),
        dp = port(&r.destination_port),
        tgt = r.target,
        tp = r.target_port,
        descr = r.descr,
    )
}

/// One policy-routing rule as text.
pub fn route_to_line(r: &RouteToRule) -> String {
    format!(
        "pass in quick on {if_} {fam} proto {pr} from {src} to {dst}{dp} route-to ({gif} {gw})  # {descr}",
        if_ = r.interface,
        fam = family(r.family),
        pr = proto(r.proto),
        src = endpoint(&r.source),
        dst = endpoint(&r.destination),
        dp = port(&r.destination_port),
        gif = r.gateway_interface,
        gw = r.gateway,
        descr = r.descr,
    )
}

/// The whole rule set as text: aliases, rdr, then the filter section in pf
/// evaluation order ([`RuleSet::ordered_filter`]: filter rules by group,
/// route-to rules after [`vop_contracts::pfrules::ROUTE_TO_AFTER`]).
pub fn render(set: &RuleSet) -> String {
    let mut out = String::new();
    for a in &set.aliases {
        let kind = match a.kind {
            AliasKind::Host => "host",
            AliasKind::Network => "network",
            AliasKind::Port => "port",
            AliasKind::External => "external",
        };
        let refresh = a
            .refresh_secs
            .map(|s| format!(" refresh {s}s"))
            .unwrap_or_default();
        out.push_str(&format!(
            "table <{}> {kind}{refresh} {{ {} }}  # {}\n",
            a.name,
            a.content.join(" "),
            a.descr
        ));
    }
    for r in &set.rdr {
        out.push_str(&rdr_line(r));
        out.push('\n');
    }
    for r in set.ordered_filter() {
        out.push_str(&match r {
            OrderedRule::Filter(f) => filter_line(f),
            OrderedRule::RouteTo(x) => route_to_line(x),
        });
        out.push('\n');
    }
    for n in &set.outbound_nat {
        out.push_str(&format!(
            "nat on {} from {} -> ({})  # {}\n",
            n.interface, n.source, n.interface, n.descr
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_contracts::pfrules::{AliasSpec, OutboundNatRule, RuleGroup};

    #[test]
    fn renders_every_form() {
        let set = RuleSet {
            aliases: vec![AliasSpec {
                name: "vop_x".into(),
                kind: AliasKind::Host,
                content: vec!["a.example".into()],
                descr: "vop:x".into(),
                refresh_secs: Some(300),
            }],
            filter: vec![FilterRule {
                group: RuleGroup::Quic,
                descr: "vop:t".into(),
                interfaces: vec![],
                action: RuleAction::Reject,
                quick: false,
                family: IpFamily::Inet46,
                proto: RuleProto::TcpUdp,
                source: RuleEndpoint::Net {
                    net: "10.0.0.0/8".parse().expect("n"),
                },
                source_port: PortSpec::Range { from: 1, to: 2 },
                destination: RuleEndpoint::Not {
                    inner: Box::new(RuleEndpoint::InterfaceNet {
                        interface: "lan".into(),
                    }),
                },
                destination_port: PortSpec::Alias {
                    name: "vop_p".into(),
                },
                log: true,
            }],
            rdr: vec![],
            outbound_nat: vec![OutboundNatRule {
                descr: "vop:n".into(),
                interface: "wan".into(),
                source: "10.0.0.0/8".parse().expect("n"),
                to_interface_address: true,
            }],
            route_to: vec![],
        };
        let s = render(&set);
        assert!(s.contains("table <vop_x> host refresh 300s { a.example }"));
        assert!(s.contains("block return log floating inet46 proto {tcp udp} from 10.0.0.0/8 port 1:2 to !lan:network port <vop_p>"));
        assert!(s.contains("nat on wan from 10.0.0.0/8 -> (wan)"));
        for (p, t) in [
            (RuleProto::Any, "any"),
            (RuleProto::Icmp, "icmp"),
            (RuleProto::Icmp6, "icmp6"),
        ] {
            assert_eq!(proto(p), t);
        }
        assert_eq!(
            endpoint(&RuleEndpoint::Addr {
                addr: "::1".parse().expect("a")
            }),
            "::1"
        );
        assert_eq!(endpoint(&RuleEndpoint::SelfAddr), "(self)");
    }
}
