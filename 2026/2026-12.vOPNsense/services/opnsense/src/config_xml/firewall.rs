//! Requirements: NET-007, NET-008, NET-009, PRX-002, PRX-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42906608-6be5-4616-b941-a64d05eaf87a
//!
//! Firewall sections from the neutral rule model
//! (`vop_contracts::pfrules::RuleSet`, design 12.4, 15.2):
//!
//! * `OPNsense/Firewall/Alias` from [`AliasSpec`]s (`external` aliases are
//!   pf tables that `vop-guestd` fills with `pfctl -T replace`);
//! * `filter/rule`: every vOPNsense rule is rendered as a *floating* rule,
//!   in `RuleGroup` order and then producer order, so pf evaluates them
//!   exactly in that order before any operator rule; interface-bound rules
//!   keep `direction in` on their interfaces, empty interface lists apply
//!   to all interfaces in both directions. `quick` is preserved: a quick
//!   rule carries `<quick>1</quick>`, a non-quick rule has no `<quick>`
//!   element at all (how the GUI stores the unchecked box; legacy code
//!   tests the field with `isset()`);
//! * `nat/rule` (rdr / port forwards; `associated-rule-id = pass` adds the
//!   pass for port forwards);
//! * `nat/outbound` in hybrid mode;
//! * policy-routing rules (`RuleSet::route_to`, [`RouteToRule`], `pass in
//!   quick on <if> route-to (lo0 ::1)`, the IPv6 interception form
//!   `RouteToLoopback`, design 15.2 **[FG-04]**). They are placed by
//!   `RuleSet::ordered_filter` right after the `RuleGroup::Quic` group
//!   (after the fail-closed blocks, before inter-VLAN isolation) and
//!   rendered as floating inbound quick pass rules on their protected
//!   interface, with `<gateway>` naming a gateway item
//!   ([`route_to_gateway_name`]) that `interfaces::render` adds to the
//!   `gateways` section.
//!
//! Infrastructure pass rules to the loopback listeners (destination
//! `127.0.0.1` / `::1`, `RuleGroup::Infrastructure`) need no special
//! form: they are ordinary interface-bound rules and render as
//! `direction in` on the protected interface with an `<address>`
//! destination.
//!
//! Every item carries its `vop:` description. Item UUIDs derive from the
//! description (plus its occurrence number when a description repeats), not
//! from the position, so inserting a rule does not change the UUIDs of the
//! following ones ([`item_keys`]).

use super::xml::El;
use super::{InterfaceMap, RenderContext, RenderError, invalid, stable_uuid};
use std::net::IpAddr;
use vop_contracts::pfrules::{
    AliasKind, AliasSpec, FilterRule, IpFamily, OrderedRule, OutboundNatRule, PortSpec, RdrRule,
    RuleAction, RuleEndpoint, RuleProto,
};

/// Policy-routing rule (`vop_contracts::pfrules::RouteToRule`), carried in
/// [`vop_contracts::pfrules::RuleSet::route_to`].
pub use vop_contracts::pfrules::RouteToRule;

/// Name of the gateway item a route-to rule routes to.
pub fn gateway_name(r: &RouteToRule) -> String {
    route_to_gateway_name(&r.gateway_interface, &r.gateway)
}

/// Gateway item name for a route-to next hop: `VOP_RT_<IF>_<4|6>`, e.g.
/// `VOP_RT_LO0_6` for `(lo0 ::1)`.
pub fn route_to_gateway_name(interface: &str, gateway: &IpAddr) -> String {
    format!(
        "VOP_RT_{}_{}",
        interface.to_ascii_uppercase(),
        if gateway.is_ipv4() { 4 } else { 6 }
    )
}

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
            if *n == 1 {
                d.to_owned()
            } else {
                format!("{d}#{n}")
            }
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
        .text(
            "direction",
            if r.interfaces.is_empty() { "any" } else { "in" },
        )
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

fn route_to_rule(r: &RouteToRule, key: &str) -> El {
    El::new("rule")
        .attr("uuid", stable_uuid("filter", key))
        .text("type", "pass")
        .text("interface", r.interface.as_str())
        .text("floating", "yes")
        .text("direction", "in")
        .text("quick", "1")
        .text("ipprotocol", family(r.family))
        .text("statetype", "keep state")
        .opt("protocol", proto(r.proto))
        .child(endpoint("source", &r.source, &PortSpec::Any))
        .child(endpoint("destination", &r.destination, &r.destination_port))
        .text("gateway", gateway_name(r))
        .text("descr", r.descr.as_str())
}

fn ordered_item(item: &OrderedRule<'_>, key: &str) -> El {
    match item {
        OrderedRule::Filter(r) => filter_rule(r, key),
        OrderedRule::RouteTo(r) => route_to_rule(r, key),
    }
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
        .text(
            "ipprotocol",
            if r.source.addr().is_ipv4() {
                "inet"
            } else {
                "inet6"
            },
        )
        .child(El::new("source").text("network", r.source.to_string()))
        .child(El::new("destination").text("any", "1"))
        .child(if r.to_interface_address {
            El::new("target")
        } else {
            El::leaf("target", "none")
        })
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
        .opt(
            "updatefreq",
            a.refresh_secs
                .map(|s| format!("{:.4}", f64::from(s) / 86_400.0)),
        )
        .text("content", a.content.join("\n"))
        .text("description", a.descr.as_str())
}

/// True if `ep` names only loopback addresses (`127.0.0.0/8`, `::1`).
fn is_loopback(ep: &RuleEndpoint) -> bool {
    match ep {
        RuleEndpoint::Addr { addr } => addr.is_loopback(),
        RuleEndpoint::Net { net } => net.network().is_loopback() && net.broadcast().is_loopback(),
        _ => false,
    }
}

/// A pass to a loopback listener (Squid's interception ports, design
/// 15.2) must be bound to its protected interfaces only: rendered without
/// an interface it would be a floating `direction any` rule that also
/// admits the WAN, and bound to the WAN or management interface it would
/// expose the interception listeners to inbound traffic there.
fn check_loopback_passes(rules: &[FilterRule], map: &InterfaceMap) -> Result<(), RenderError> {
    let unprotected = [map.wan.key.as_str(), map.mgmt.key.as_str()];
    for r in rules
        .iter()
        .filter(|r| r.action == RuleAction::Pass && is_loopback(&r.destination))
    {
        if r.interfaces.is_empty() {
            return Err(invalid(
                "firewall",
                format!(
                    "{}: loopback pass rule needs its protected interfaces",
                    r.descr
                ),
            ));
        }
        if let Some(k) = r
            .interfaces
            .iter()
            .find(|k| unprotected.contains(&k.as_str()))
        {
            return Err(invalid(
                "firewall",
                format!(
                    "{}: loopback pass rule must not be bound to the unprotected interface {k}",
                    r.descr
                ),
            ));
        }
    }
    Ok(())
}

/// Renders the firewall sections (rules must already be validated).
pub fn render(ctx: &RenderContext<'_>) -> Result<FirewallSections, RenderError> {
    ctx.rules
        .route_to
        .iter()
        .try_for_each(RouteToRule::validate)
        .map_err(|e| invalid("route_to", e.to_string()))?;
    check_loopback_passes(&ctx.rules.filter, ctx.map)?;
    // pf order: groups, with the route-to rules after `ROUTE_TO_AFTER`.
    let items = ctx.rules.ordered_filter();
    let aliases = El::new("Alias")
        .attr("version", "1.0.1")
        .child(El::new("geoip").child(El::new("url")))
        .child(El::new("aliases").children(ctx.rules.aliases.iter().map(alias)));
    Ok(FirewallSections {
        aliases,
        filter: El::new("filter").children(
            items
                .iter()
                .zip(item_keys(items.iter().map(OrderedRule::descr)))
                .map(|(r, k)| ordered_item(r, &k)),
        ),
        rdr: El::new("nat").children(
            ctx.rules
                .rdr
                .iter()
                .zip(item_keys(ctx.rules.rdr.iter().map(|r| r.descr.as_str())))
                .map(|(r, k)| rdr_rule(r, &k)),
        ),
        outbound: El::new("outbound").text("mode", "hybrid").children(
            ctx.rules
                .outbound_nat
                .iter()
                .zip(item_keys(
                    ctx.rules.outbound_nat.iter().map(|r| r.descr.as_str()),
                ))
                .map(|(r, k)| outbound_rule(r, &k)),
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::super::xml::parse;
    use super::*;
    use vop_contracts::pfrules::RuleGroup;

    #[test]
    fn golden_firewall_and_order() {
        let f = Fixture::new();
        let s = render(&f.ctx()).expect("render");
        golden(
            "firewall.xml",
            &format!(
                "{}{}{}{}",
                s.aliases.render(),
                s.filter.render(),
                s.rdr.render(),
                s.outbound.render()
            ),
        );
        let fl = parse(&s.filter.render(), false).expect("filter");
        let descrs: Vec<_> = fl
            .all("rule")
            .map(|r| r.text_at("descr").unwrap_or_default().to_owned())
            .collect();
        assert_eq!(
            descrs,
            vec![
                "vop:fail:inspect-down",
                "vop:infra:dns:lan",
                "vop:admin:block",
                "vop:quic:block",
                "vop:exc:printer",
                "vop:iso:opt2",
                "vop:wan:icmp6",
                "vop:pass:lan"
            ]
        );
        assert!(fl.all("rule").all(
            |r| r.text_at("descr").is_some_and(|d| d.starts_with("vop:"))
                && r.text_at("floating") == Some("yes")
        ));
        let first = fl.all("rule").next().expect("rule");
        assert_eq!(
            (
                first.text_at("direction"),
                first.text_at("type"),
                first.text_at("interface")
            ),
            (Some("any"), Some("reject"), Some(""))
        );
        let quic = fl.all("rule").nth(3).expect("quic");
        assert!(
            quic.path("quick").is_none(),
            "non-quick rules carry no <quick> element"
        );
        assert_eq!(first.text_at("quick"), Some("1"));
        let iso = fl.all("rule").nth(5).expect("iso");
        assert_eq!(
            (
                iso.text_at("destination/not"),
                iso.text_at("destination/network")
            ),
            (Some("1"), Some("opt2"))
        );
        let admin = fl.all("rule").nth(2).expect("admin");
        assert_eq!(admin.text_at("destination/port"), Some("vop_admin_ports"));
        assert_eq!(admin.text_at("log"), Some("1"));
        let nat = parse(&s.rdr.render(), false).expect("nat");
        let pf = nat.all("rule").next().expect("pf");
        assert_eq!(
            (
                pf.text_at("destination/network"),
                pf.text_at("associated-rule-id")
            ),
            (Some("wanip"), Some("pass"))
        );
        let proxy = nat.all("rule").nth(1).expect("proxy");
        assert!(proxy.path("associated-rule-id").is_none());
        assert_eq!(proxy.text_at("destination/address"), Some("vop_noinspect"));
        let out = parse(&s.outbound.render(), false).expect("outbound");
        assert_eq!(out.text_at("mode"), Some("hybrid"));
        let al = parse(&s.aliases.render(), false).expect("alias");
        let names: Vec<_> = al
            .path("aliases")
            .expect("a")
            .all("alias")
            .map(|a| {
                (
                    a.text_at("name").unwrap_or_default().to_owned(),
                    a.text_at("type").unwrap_or_default().to_owned(),
                )
            })
            .collect();
        assert_eq!(
            names[0],
            ("vop_enrolled4".to_owned(), "external".to_owned())
        );
        let host = al
            .path("aliases")
            .expect("a")
            .all("alias")
            .nth(2)
            .expect("host");
        assert_eq!(
            host.text_at("content"),
            Some("bank.example\n203.0.113.0/24")
        );
        assert_eq!(
            host.text_at("description"),
            Some("vop:no-inspect & <sensitive>")
        );
    }

    #[test]
    fn uuids_survive_rule_insertion() {
        let f = Fixture::new();
        let uuids = |rules: &vop_contracts::pfrules::RuleSet| -> Vec<(String, String)> {
            let s = render(&RenderContext { rules, ..f.ctx() }).expect("render");
            s.filter
                .all("rule")
                .map(|r| {
                    (
                        r.text_at("descr").unwrap_or_default().to_owned(),
                        r.attr_value("uuid").unwrap_or_default().to_owned(),
                    )
                })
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
        assert_eq!(
            item_keys(["a", "b", "a", "a"]),
            vec!["a", "b", "a#2", "a#3"]
        );
    }

    #[test]
    fn endpoint_and_misc_mappings() {
        let any = endpoint(
            "source",
            &RuleEndpoint::Any,
            &PortSpec::Range { from: 1, to: 2 },
        );
        assert_eq!(any.text_at("any"), Some("1"));
        assert_eq!(any.text_at("port"), Some("1-2"));
        let net = endpoint(
            "d",
            &RuleEndpoint::Net {
                net: "10.0.0.0/8".parse().expect("n"),
            },
            &PortSpec::Any,
        );
        assert_eq!(net.text_at("address"), Some("10.0.0.0/8"));
        let ifip = endpoint(
            "d",
            &RuleEndpoint::InterfaceAddr {
                interface: "lan".into(),
            },
            &PortSpec::Any,
        );
        assert_eq!(ifip.text_at("network"), Some("lanip"));
        assert_eq!(proto(RuleProto::Icmp), Some("icmp"));
        assert_eq!(proto(RuleProto::Udp), Some("udp"));
        assert_eq!(family(IpFamily::Inet6), "inet6");
        let o = outbound_rule(
            &OutboundNatRule {
                descr: "vop:nonat".into(),
                interface: "wan".into(),
                source: "2001:db8::/48".parse().expect("n"),
                to_interface_address: false,
            },
            "vop:nonat",
        );
        assert_eq!(o.text_at("nonat"), Some("1"));
        assert_eq!(o.text_at("ipprotocol"), Some("inet6"));
        let a = alias(&AliasSpec {
            name: "vop_n".into(),
            kind: AliasKind::Network,
            content: vec!["10.0.0.0/8".into()],
            descr: "vop:n".into(),
            refresh_secs: None,
        });
        assert_eq!(a.text_at("type"), Some("network"));
        assert!(a.path("updatefreq").is_none());
    }

    fn lo_route(descr: &str, iface: &str, port: u16) -> RouteToRule {
        RouteToRule {
            descr: descr.into(),
            interface: iface.into(),
            family: IpFamily::Inet6,
            proto: RuleProto::Tcp,
            source: RuleEndpoint::Alias {
                name: "vop_enrolled6".into(),
            },
            destination: RuleEndpoint::Not {
                inner: Box::new(RuleEndpoint::Alias {
                    name: "vop_noinspect6".into(),
                }),
            },
            destination_port: PortSpec::Port { port },
            gateway_interface: "lo0".into(),
            gateway: "::1".parse().expect("a"),
        }
    }

    fn loopback_pass(descr: &str, addr: &str, port: u16) -> FilterRule {
        let a: IpAddr = addr.parse().expect("a");
        FilterRule {
            group: RuleGroup::Infrastructure,
            descr: descr.into(),
            interfaces: vec!["lan".into()],
            action: RuleAction::Pass,
            quick: true,
            family: if a.is_ipv4() {
                IpFamily::Inet
            } else {
                IpFamily::Inet6
            },
            proto: RuleProto::Tcp,
            source: RuleEndpoint::Alias {
                name: if a.is_ipv4() {
                    "vop_enrolled4".into()
                } else {
                    "vop_enrolled6".into()
                },
            },
            source_port: PortSpec::Any,
            destination: RuleEndpoint::Addr { addr: a },
            destination_port: PortSpec::Port { port },
            log: false,
        }
    }

    #[test]
    fn golden_route_to_and_loopback_infrastructure() {
        let mut f = Fixture::new();
        f.rules.filter.push(loopback_pass(
            "vop:prx:pass:lan:inet:3130",
            "127.0.0.1",
            3130,
        ));
        f.rules
            .filter
            .push(loopback_pass("vop:prx:pass:lan:inet6:3130", "::1", 3130));
        f.rules.route_to = vec![
            lo_route("vop:prx:rt:lan:443", "lan", 443),
            lo_route("vop:prx:rt:opt2:80", "opt2", 80),
        ];
        let s = render(&f.ctx()).expect("render");
        golden("firewall_route_to.xml", &s.filter.render());
        let fl = parse(&s.filter.render(), false).expect("filter");
        let rules: Vec<_> = fl.all("rule").collect();
        let descrs: Vec<_> = rules
            .iter()
            .map(|r| r.text_at("descr").unwrap_or_default())
            .collect();
        assert_eq!(
            descrs,
            vec![
                "vop:fail:inspect-down",
                "vop:infra:dns:lan",
                "vop:prx:pass:lan:inet:3130",
                "vop:prx:pass:lan:inet6:3130",
                "vop:admin:block",
                "vop:quic:block",
                "vop:prx:rt:lan:443",
                "vop:prx:rt:opt2:80",
                "vop:exc:printer",
                "vop:iso:opt2",
                "vop:wan:icmp6",
                "vop:pass:lan"
            ]
        );
        // Loopback infrastructure passes: inbound on the protected interface.
        for (r, addr, fam) in [(rules[2], "127.0.0.1", "inet"), (rules[3], "::1", "inet6")] {
            assert_eq!(
                (
                    r.text_at("type"),
                    r.text_at("interface"),
                    r.text_at("direction"),
                    r.text_at("quick"),
                    r.text_at("ipprotocol")
                ),
                (Some("pass"), Some("lan"), Some("in"), Some("1"), Some(fam))
            );
            assert_eq!(
                (
                    r.text_at("destination/address"),
                    r.text_at("destination/port")
                ),
                (Some(addr), Some("3130"))
            );
            assert_eq!(r.text_at("statetype"), Some("keep state"));
        }
        // Route-to: inbound quick pass with the loopback gateway.
        let rt = rules[6];
        assert_eq!(
            (
                rt.text_at("type"),
                rt.text_at("interface"),
                rt.text_at("direction"),
                rt.text_at("quick"),
                rt.text_at("ipprotocol"),
                rt.text_at("protocol")
            ),
            (
                Some("pass"),
                Some("lan"),
                Some("in"),
                Some("1"),
                Some("inet6"),
                Some("tcp")
            )
        );
        assert_eq!(rt.text_at("gateway"), Some("VOP_RT_LO0_6"));
        assert_eq!(
            (
                rt.text_at("source/address"),
                rt.text_at("destination/not"),
                rt.text_at("destination/port")
            ),
            (Some("vop_enrolled6"), Some("1"), Some("443"))
        );
        assert_eq!(rules[7].text_at("interface"), Some("opt2"));
        let uuids: std::collections::BTreeSet<_> = rules
            .iter()
            .map(|r| r.attr_value("uuid").unwrap_or_default().to_owned())
            .collect();
        assert_eq!(uuids.len(), rules.len());
        // A loopback pass without interfaces would float on every
        // interface (including WAN): refused.
        let mut floating = f.rules.clone();
        let mut lo = loopback_pass("vop:prx:pass:any", "127.0.0.1", 3128);
        lo.interfaces.clear();
        floating.filter.push(lo.clone());
        assert!(
            render(&RenderContext {
                rules: &floating,
                ..f.ctx()
            })
            .is_err()
        );
        lo.destination = RuleEndpoint::Net {
            net: "127.0.0.0/8".parse().expect("n"),
        };
        floating.filter = vec![lo.clone()];
        assert!(
            render(&RenderContext {
                rules: &floating,
                ..f.ctx()
            })
            .is_err()
        );
        // Bound to the WAN or management interface it would expose the
        // interception listeners there: refused as well.
        for key in [f.map.wan.key.clone(), f.map.mgmt.key.clone()] {
            let mut exposed = loopback_pass("vop:prx:pass:exposed", "::1", 3128);
            exposed.interfaces = vec!["lan".into(), key.clone()];
            floating.filter = vec![exposed];
            let err = render(&RenderContext {
                rules: &floating,
                ..f.ctx()
            })
            .expect_err("exposed");
            assert!(err.to_string().contains(&key), "{err}");
        }
        // Non-loopback or blocking floating rules are fine.
        lo.destination = RuleEndpoint::Net {
            net: "10.0.0.0/8".parse().expect("n"),
        };
        lo.family = IpFamily::Inet;
        let mut blk = loopback_pass("vop:blk:lo", "::1", 1);
        blk.interfaces.clear();
        blk.action = RuleAction::Block;
        floating.filter = vec![lo, blk];
        render(&RenderContext {
            rules: &floating,
            ..f.ctx()
        })
        .expect("allowed");
        // Without route-to rules nothing route-to related is rendered.
        f.rules.route_to.clear();
        let plain = render(&f.ctx()).expect("render").filter.render();
        assert!(!plain.contains("<gateway>"));
    }

    #[test]
    fn route_to_validation() {
        let ok = lo_route("vop:rt", "lan", 443);
        ok.validate().expect("valid");
        assert_eq!(gateway_name(&ok), "VOP_RT_LO0_6");
        assert_eq!(
            route_to_gateway_name("lo0", &"127.0.0.1".parse().expect("a")),
            "VOP_RT_LO0_4"
        );
        let mut bad = ok.clone();
        bad.descr = "rt".into();
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.descr = "vop:\nx".into();
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.interface = "lan; pass all".into();
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.gateway_interface = String::new();
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.family = IpFamily::Inet;
        assert!(bad.validate().is_err());
        let mut bad = ok.clone();
        bad.family = IpFamily::Inet46;
        assert!(bad.validate().is_err());
        let mut v4 = ok.clone();
        v4.family = IpFamily::Inet;
        v4.gateway = "127.0.0.1".parse().expect("a");
        v4.validate().expect("v4 ok");
        // An invalid route-to rule fails the render.
        let mut f = Fixture::new();
        f.rules.route_to = vec![bad];
        assert!(render(&f.ctx()).is_err());
        // Serde form matches vop_proxy::interception::RouteToRule.
        let json = serde_json::to_value(&ok).expect("json");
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
        let back: RouteToRule = serde_json::from_value(json).expect("back");
        assert_eq!(back, ok);
    }
}
