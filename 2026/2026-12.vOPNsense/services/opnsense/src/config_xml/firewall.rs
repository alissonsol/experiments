//! Requirements: NET-007, NET-008, NET-009, PRX-002, PRX-005
//!
//! Firewall sections from the neutral rule model
//! (`vop_contracts::pfrules::RuleSet`, design 12.4, 15.2):
//!
//! * `OPNsense/Firewall/Alias` from [`AliasSpec`]s (`external` aliases are
//!   pf tables that `vop-guestd` fills with `pfctl -T replace`);
//! * `filter/rule`: every vOPNsense rule is rendered as a *floating* rule,
//!   in [`RuleGroup`] order and then producer order, so pf evaluates them
//!   exactly in that order before any operator rule; interface-bound rules
//!   keep `direction in` on their interfaces, empty interface lists apply
//!   to all interfaces in both directions. `quick` is preserved: a quick
//!   rule carries `<quick>1</quick>`, a non-quick rule has no `<quick>`
//!   element at all (how the GUI stores the unchecked box; legacy code
//!   tests the field with `isset()`);
//! * `nat/rule` (rdr / port forwards; `associated-rule-id = pass` adds the
//!   pass for port forwards);
//! * `nat/outbound` in hybrid mode.
//!
//! Every item carries its `vop:` description. Item UUIDs derive from the
//! description (plus its occurrence number when a description repeats), not
//! from the position, so inserting a rule does not change the UUIDs of the
//! following ones ([`item_keys`]).

use super::xml::El;
use super::{stable_uuid, RenderContext, RenderError};
use vop_contracts::pfrules::{AliasKind, AliasSpec, FilterRule, IpFamily, OutboundNatRule, PortSpec, RdrRule, RuleAction, RuleEndpoint, RuleProto};

/// Rendered firewall sections.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FirewallSections {
    /// `<Alias>`.
    pub aliases: El,
    /// `<filter>` with the ordered `<rule>` set.
    pub filter: El,
    /// `<nat>` with the ordered rdr `<rule>` set.
    pub rdr: El,
    /// `<outbound>`.
    pub outbound: El,
}

fn family(f: IpFamily) -> &'static str {
    match f {
        IpFamily::Inet => "inet",
        IpFamily::Inet6 => "inet6",
        IpFamily::Inet46 => "inet46",
    }
}

fn proto(p: RuleProto) -> Option<&'static str> {
    match p {
        RuleProto::Any => None,
        RuleProto::Tcp => Some("tcp"),
        RuleProto::Udp => Some("udp"),
        RuleProto::TcpUdp => Some("tcp/udp"),
        RuleProto::Icmp => Some("icmp"),
        RuleProto::Icmp6 => Some("ipv6-icmp"),
    }
}

fn port(p: &PortSpec) -> Option<String> {
    match p {
        PortSpec::Any => None,
        PortSpec::Port { port } => Some(port.to_string()),
        PortSpec::Range { from, to } => Some(format!("{from}-{to}")),
        PortSpec::Alias { name } => Some(name.clone()),
    }
}

/// Renders an endpoint as `<source>`/`<destination>`.
pub fn endpoint(name: &str, ep: &RuleEndpoint, p: &PortSpec) -> El {
    let mut el = El::new(name);
    let (inner, negated) = match ep {
        RuleEndpoint::Not { inner } => (inner.as_ref(), true),
        other => (other, false),
    };
    el = match inner {
        RuleEndpoint::Any | RuleEndpoint::Not { .. } => el.text("any", "1"),
        RuleEndpoint::SelfAddr => el.text("network", "(self)"),
        RuleEndpoint::Net { net } => el.text("address", net.to_string()),
        RuleEndpoint::Addr { addr } => el.text("address", addr.to_string()),
        RuleEndpoint::InterfaceNet { interface } => el.text("network", interface.as_str()),
        RuleEndpoint::InterfaceAddr { interface } => el.text("network", format!("{interface}ip")),
        RuleEndpoint::Alias { name } => el.text("address", name.as_str()),
    };
    el.flag("not", negated).opt("port", port(p))
}

/// Stable UUID keys for a list of descriptions: the description itself,
/// with `#<n>` appended for its n-th repetition (n ≥ 2).
pub fn item_keys<'a>(descrs: impl IntoIterator<Item = &'a str>) -> Vec<String> {
    let mut seen: std::collections::BTreeMap<&str, usize> = std::collections::BTreeMap::new();
    descrs
        .into_iter()
        .map(|d| {
            let n = seen.entry(d).or_insert(0);
            *n += 1;
            if *n == 1 { d.to_owned() } else { format!("{d}#{n}") }
        })
        .collect()
}

fn filter_rule(r: &FilterRule, key: &str) -> El {
    let action = match r.action {
        RuleAction::Pass => "pass",
        RuleAction::Block => "block",
        RuleAction::Reject => "reject",
    };
    let mut el = El::new("rule")
        .attr("uuid", stable_uuid("filter", key))
        .text("type", action)
        .text("interface", r.interfaces.join(","))
        .text("floating", "yes")
        .text("direction", if r.interfaces.is_empty() { "any" } else { "in" })
        .opt("quick", r.quick.then_some("1"))
        .text("ipprotocol", family(r.family));
    if r.action == RuleAction::Pass {
        el = el.text("statetype", "keep state");
    }
    el.opt("protocol", proto(r.proto))
        .child(endpoint("source", &r.source, &r.source_port))
        .child(endpoint("destination", &r.destination, &r.destination_port))
        .flag("log", r.log)
        .text("descr", r.descr.as_str())
}

fn rdr_rule(r: &RdrRule, key: &str) -> El {
    El::new("rule")
        .attr("uuid", stable_uuid("rdr", key))
        .opt("protocol", proto(r.proto))
        .text("interface", r.interface.as_str())
        .text("ipprotocol", family(r.family))
        .child(endpoint("source", &r.source, &PortSpec::Any))
        .child(endpoint("destination", &r.destination, &r.destination_port))
        .text("target", r.target.to_string())
        .text("local-port", r.target_port.to_string())
        .opt("associated-rule-id", r.associated_pass.then_some("pass"))
        .text("descr", r.descr.as_str())
}

fn outbound_rule(r: &OutboundNatRule, key: &str) -> El {
    El::new("rule")
        .attr("uuid", stable_uuid("outbound", key))
        .text("interface", r.interface.as_str())
        .text("ipprotocol", if r.source.addr().is_ipv4() { "inet" } else { "inet6" })
        .child(El::new("source").text("network", r.source.to_string()))
        .child(El::new("destination").text("any", "1"))
        .child(if r.to_interface_address { El::new("target") } else { El::leaf("target", "none") })
        .flag("nonat", !r.to_interface_address)
        .text("descr", r.descr.as_str())
}

fn alias(a: &AliasSpec) -> El {
    let kind = match a.kind {
        AliasKind::Host => "host",
        AliasKind::Network => "network",
        AliasKind::Port => "port",
        AliasKind::External => "external",
    };
    El::new("alias")
        .attr("uuid", stable_uuid("alias", &a.name))
        .text("enabled", "1")
        .text("name", a.name.as_str())
        .text("type", kind)
        .child(El::new("proto"))
        .text("counters", "0")
        .opt("updatefreq", a.refresh_secs.map(|s| format!("{:.4}", f64::from(s) / 86_400.0)))
        .text("content", a.content.join("\n"))
        .text("description", a.descr.as_str())
}

/// Renders the firewall sections (rules must already be validated).
pub fn render(ctx: &RenderContext<'_>) -> Result<FirewallSections, RenderError> {
    let mut filter = ctx.rules.filter.clone();
    filter.sort_by_key(|r| r.group);
    let aliases = El::new("Alias")
        .attr("version", "1.0.1")
        .child(El::new("geoip").child(El::new("url")))
        .child(El::new("aliases").children(ctx.rules.aliases.iter().map(alias)));
    Ok(FirewallSections {
        aliases,
        filter: El::new("filter").children(filter.iter().zip(item_keys(filter.iter().map(|r| r.descr.as_str()))).map(|(r, k)| filter_rule(r, &k))),
        rdr: El::new("nat").children(ctx.rules.rdr.iter().zip(item_keys(ctx.rules.rdr.iter().map(|r| r.descr.as_str()))).map(|(r, k)| rdr_rule(r, &k))),
        outbound: El::new("outbound").text("mode", "hybrid").children(
            ctx.rules.outbound_nat.iter().zip(item_keys(ctx.rules.outbound_nat.iter().map(|r| r.descr.as_str()))).map(|(r, k)| outbound_rule(r, &k)),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::super::xml::parse;
    use super::*;

    #[test]
    fn golden_firewall_and_order() {
        let f = Fixture::new();
        let s = render(&f.ctx()).expect("render");
        golden("firewall.xml", &format!("{}{}{}{}", s.aliases.render(), s.filter.render(), s.rdr.render(), s.outbound.render()));
        let fl = parse(&s.filter.render(), false).expect("filter");
        let descrs: Vec<_> = fl.all("rule").map(|r| r.text_at("descr").unwrap_or_default().to_owned()).collect();
        assert_eq!(
            descrs,
            vec!["vop:fail:inspect-down", "vop:infra:dns:lan", "vop:admin:block", "vop:quic:block", "vop:exc:printer", "vop:iso:opt2", "vop:wan:icmp6", "vop:pass:lan"]
        );
        assert!(fl.all("rule").all(|r| r.text_at("descr").is_some_and(|d| d.starts_with("vop:")) && r.text_at("floating") == Some("yes")));
        let first = fl.all("rule").next().expect("rule");
        assert_eq!((first.text_at("direction"), first.text_at("type"), first.text_at("interface")), (Some("any"), Some("reject"), Some("")));
        let quic = fl.all("rule").nth(3).expect("quic");
        assert!(quic.path("quick").is_none(), "non-quick rules carry no <quick> element");
        assert_eq!(first.text_at("quick"), Some("1"));
        let iso = fl.all("rule").nth(5).expect("iso");
        assert_eq!((iso.text_at("destination/not"), iso.text_at("destination/network")), (Some("1"), Some("opt2")));
        let admin = fl.all("rule").nth(2).expect("admin");
        assert_eq!(admin.text_at("destination/port"), Some("vop_admin_ports"));
        assert_eq!(admin.text_at("log"), Some("1"));
        let nat = parse(&s.rdr.render(), false).expect("nat");
        let pf = nat.all("rule").next().expect("pf");
        assert_eq!((pf.text_at("destination/network"), pf.text_at("associated-rule-id")), (Some("wanip"), Some("pass")));
        let proxy = nat.all("rule").nth(1).expect("proxy");
        assert!(proxy.path("associated-rule-id").is_none());
        assert_eq!(proxy.text_at("destination/address"), Some("vop_noinspect"));
        let out = parse(&s.outbound.render(), false).expect("outbound");
        assert_eq!(out.text_at("mode"), Some("hybrid"));
        let al = parse(&s.aliases.render(), false).expect("alias");
        let names: Vec<_> = al.path("aliases").expect("a").all("alias").map(|a| (a.text_at("name").unwrap_or_default().to_owned(), a.text_at("type").unwrap_or_default().to_owned())).collect();
        assert_eq!(names[0], ("vop_enrolled4".to_owned(), "external".to_owned()));
        let host = al.path("aliases").expect("a").all("alias").nth(2).expect("host");
        assert_eq!(host.text_at("content"), Some("bank.example\n203.0.113.0/24"));
        assert_eq!(host.text_at("description"), Some("vop:no-inspect & <sensitive>"));
    }

    #[test]
    fn uuids_survive_rule_insertion() {
        let f = Fixture::new();
        let uuids = |rules: &vop_contracts::pfrules::RuleSet| -> Vec<(String, String)> {
            let s = render(&RenderContext { rules, ..f.ctx() }).expect("render");
            s.filter
                .all("rule")
                .map(|r| (r.text_at("descr").unwrap_or_default().to_owned(), r.attr_value("uuid").unwrap_or_default().to_owned()))
                .collect()
        };
        let before = uuids(&f.rules);
        let mut more = f.rules.clone();
        let mut extra = more.filter[0].clone();
        extra.descr = "vop:new:first".into();
        more.filter.insert(0, extra);
        let after = uuids(&more);
        for (d, u) in &before {
            assert!(after.contains(&(d.clone(), u.clone())), "{d} changed UUID");
        }
        // Repeated descriptions still get distinct UUIDs.
        let mut dup = f.rules.clone();
        let copy = dup.filter[0].clone();
        dup.filter.insert(1, copy);
        let u = uuids(&dup);
        let set: std::collections::BTreeSet<_> = u.iter().map(|(_, x)| x.clone()).collect();
        assert_eq!(set.len(), u.len());
        assert_eq!(item_keys(["a", "b", "a", "a"]), vec!["a", "b", "a#2", "a#3"]);
    }

    #[test]
    fn endpoint_and_misc_mappings() {
        let any = endpoint("source", &RuleEndpoint::Any, &PortSpec::Range { from: 1, to: 2 });
        assert_eq!(any.text_at("any"), Some("1"));
        assert_eq!(any.text_at("port"), Some("1-2"));
        let net = endpoint("d", &RuleEndpoint::Net { net: "10.0.0.0/8".parse().expect("n") }, &PortSpec::Any);
        assert_eq!(net.text_at("address"), Some("10.0.0.0/8"));
        let ifip = endpoint("d", &RuleEndpoint::InterfaceAddr { interface: "lan".into() }, &PortSpec::Any);
        assert_eq!(ifip.text_at("network"), Some("lanip"));
        assert_eq!(proto(RuleProto::Icmp), Some("icmp"));
        assert_eq!(proto(RuleProto::Udp), Some("udp"));
        assert_eq!(family(IpFamily::Inet6), "inet6");
        let o = outbound_rule(&OutboundNatRule { descr: "vop:nonat".into(), interface: "wan".into(), source: "2001:db8::/48".parse().expect("n"), to_interface_address: false }, "vop:nonat");
        assert_eq!(o.text_at("nonat"), Some("1"));
        assert_eq!(o.text_at("ipprotocol"), Some("inet6"));
        let a = alias(&AliasSpec { name: "vop_n".into(), kind: AliasKind::Network, content: vec!["10.0.0.0/8".into()], descr: "vop:n".into(), refresh_secs: None });
        assert_eq!(a.text_at("type"), Some("network"));
        assert!(a.path("updatefreq").is_none());
    }
}
