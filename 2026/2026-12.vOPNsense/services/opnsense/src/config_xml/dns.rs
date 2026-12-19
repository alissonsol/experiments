//! Requirements: NET-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422b5fc2-20ab-400b-b682-35f7a6a94652
//!
//! Unbound resolver (design 12.3) through the MVC model
//! `OPNsense/unboundplus`: listens on the protected networks and localhost
//! only (never WAN or mgmt), DNSSEC on, recursive (default) or forwarding
//! to the configured upstreams, optionally over DNS-over-TLS. Clients may
//! use any DNS server: nothing here forces redirection.
//!
//! Local host names (NET-006) depend on the DHCP backend:
//!
//! * [`DhcpBackend::Isc`]: Unbound registers ISC leases and static maps
//!   itself (`regdhcp`, `regdhcpstatic`);
//! * [`DhcpBackend::Dnsmasq`] (26.x default): Unbound's registration only
//!   reads ISC data, so the documented OPNsense pattern is used instead:
//!   dnsmasq answers DNS on `127.0.0.1:`[`DNSMASQ_DNS_PORT`] (DHCP lease
//!   names and `hosts` reservations), and Unbound forwards the local
//!   domain(s) and the reverse zones of the protected networks there with
//!   `vop:local`-tagged query-forwarding entries (`dots/dot`, type
//!   `forward`, domain set);
//! * [`DhcpBackend::Kea`]: no lease registration (compat variant only;
//!   reported in the crate README).

use super::xml::El;
use super::{RenderContext, RenderError, invalid, stable_uuid};
use crate::compat::DhcpBackend;
use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use std::collections::BTreeSet;
use vop_domain::config::{DnsMode, V6Addressing};

/// Loopback port of the dnsmasq DNS listener used for local names.
pub const DNSMASQ_DNS_PORT: u16 = 53053;
/// Description of the Unbound forwarding entries to dnsmasq.
pub const LOCAL_FORWARD_DESCR: &str = "vop:local";

fn dns_name_ok(d: &str) -> bool {
    !d.is_empty()
        && d.len() <= 253
        && d.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.')
}

/// Reverse zone covering an IPv4 subnet, on the enclosing octet boundary
/// (`192.168.20.0/24` → `20.168.192.in-addr.arpa`). `None` below `/8`.
pub fn reverse_zone_v4(net: &Ipv4Net) -> Option<String> {
    let octets = usize::from(net.prefix_len() / 8);
    if octets == 0 {
        return None;
    }
    let o = net.trunc().addr().octets();
    let mut parts: Vec<String> = o[..octets].iter().rev().map(u8::to_string).collect();
    parts.push("in-addr.arpa".into());
    Some(parts.join("."))
}

/// Reverse zone covering an IPv6 prefix, on the enclosing nibble boundary
/// (`2001:db8:30::/64` → `0.0.0.0.0.3.0.0.8.b.d.0.1.0.0.2.ip6.arpa`).
pub fn reverse_zone_v6(net: &Ipv6Net) -> Option<String> {
    let nibbles = usize::from(net.prefix_len() / 4);
    if nibbles == 0 {
        return None;
    }
    let hex = format!("{:032x}", u128::from(net.trunc().addr()));
    let mut parts: Vec<String> = hex[..nibbles].chars().rev().map(String::from).collect();
    parts.push("ip6.arpa".into());
    Some(parts.join("."))
}

/// Zones Unbound forwards to dnsmasq: every local domain (the global one
/// and per-network DHCP domains), then the reverse zones of the protected
/// IPv4 subnets and static IPv6 prefixes. Tracked (delegated) prefixes are
/// not known at render time and are not forwarded.
pub fn local_zones(ctx: &RenderContext<'_>) -> Vec<String> {
    let mut domains = vec![ctx.cfg.dns.local_domain.clone()];
    let mut reverse = BTreeSet::new();
    for n in ctx.cfg.protected_networks() {
        if let Some(d) = n.dhcp4.as_ref().and_then(|d| d.domain.clone())
            && !domains.contains(&d)
        {
            domains.push(d);
        }
        if let Some(z) = n.v4.as_ref().and_then(reverse_zone_v4) {
            reverse.insert(z);
        }
        if let Some(V6Addressing::Static { prefix, .. }) = n.v6.as_ref().map(|v| &v.addressing)
            && let Some(z) = reverse_zone_v6(prefix)
        {
            reverse.insert(z);
        }
    }
    domains.extend(reverse);
    domains
}

fn forward_entry(
    kind: &str,
    domain: Option<&str>,
    server: &str,
    port: &str,
    verify: Option<String>,
    descr: &str,
) -> El {
    let key = format!("{kind}:{}:{server}:{port}", domain.unwrap_or_default());
    El::new("dot")
        .attr("uuid", stable_uuid("unbound-fwd", &key))
        .text("enabled", "1")
        .text("type", kind)
        .child(match domain {
            Some(d) => El::leaf("domain", d),
            None => El::new("domain"),
        })
        .text("server", server)
        .text("port", port)
        .opt("verify", verify)
        .text("description", descr)
}

/// Renders the resolver section as `(xpath, element)`.
pub fn render(ctx: &RenderContext<'_>) -> Result<(String, El), RenderError> {
    let dns = &ctx.cfg.dns;
    // Protected interfaces only: the 26.7 Unbound model refuses `lo0` in
    // `active_interface` ("Option [lo0] not in list", live VM), and
    // OPNsense binds the loopback addresses itself whenever the listen
    // interfaces are restricted.
    let ifaces = ctx.map.protected_keys(ctx.cfg);
    if !dns_name_ok(&dns.local_domain) {
        return Err(invalid("dns.local_domain", "must be a DNS name"));
    }
    let forward = dns.mode == DnsMode::Forward;
    if forward && dns.upstreams.is_empty() {
        return Err(invalid(
            "dns.upstreams",
            "forwarding mode needs at least one upstream",
        ));
    }
    // DNS over TLS applies to the upstreams only: in recursive mode the
    // setting is kept but unused (validation warns about it).
    let dot = forward && dns.dot;
    if dot && dns.dot_server_name.as_deref().is_none_or(str::is_empty) {
        return Err(invalid(
            "dns.dot_server_name",
            "DNS over TLS needs a TLS server name",
        ));
    }
    let isc = ctx.dhcp == DhcpBackend::Isc;
    let mut general = El::new("general")
        .text("enabled", "1")
        .text("port", "53")
        .text("active_interface", ifaces.join(","))
        .text("outgoing_interface", "wan")
        .text("dnssec", "1");
    if isc {
        general = general
            .text("regdhcp", "1")
            .text("regdhcpdomain", dns.local_domain.as_str())
            .text("regdhcpstatic", "1");
    }
    general = general.text("local_zone_type", "transparent");
    let mut dots = El::new("dots");
    if ctx.dhcp == DhcpBackend::Dnsmasq {
        let port = DNSMASQ_DNS_PORT.to_string();
        for zone in local_zones(ctx) {
            if !dns_name_ok(&zone) {
                return Err(invalid("dhcp4.domain", "must be a DNS name"));
            }
            dots = dots.child(forward_entry(
                "forward",
                Some(&zone),
                "127.0.0.1",
                &port,
                None,
                LOCAL_FORWARD_DESCR,
            ));
        }
    }
    if forward {
        for u in &dns.upstreams {
            let (kind, port) = if dot {
                ("dot", "853")
            } else {
                ("forward", "53")
            };
            let verify = if dot {
                dns.dot_server_name.clone()
            } else {
                None
            };
            dots = dots.child(forward_entry(
                kind,
                None,
                &u.to_string(),
                port,
                verify,
                "vop:upstream",
            ));
        }
    }
    Ok((
        "OPNsense/unboundplus".into(),
        El::new("unboundplus")
            .attr("version", "1.0.10")
            .child(general)
            .child(dots),
    ))
}

/// True if `net` is covered by one of the forwarded reverse zones.
pub fn reverse_forwarded(zones: &[String], net: &IpNet) -> bool {
    let z = match net {
        IpNet::V4(n) => reverse_zone_v4(n),
        IpNet::V6(n) => reverse_zone_v6(n),
    };
    z.is_some_and(|z| zones.contains(&z))
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::super::xml::parse;
    use super::*;

    #[test]
    fn golden_unboundplus_dnsmasq_backend() {
        let f = Fixture::new();
        let (path, el) = render(&f.ctx()).expect("render");
        assert_eq!(path, "OPNsense/unboundplus");
        golden("unboundplus.xml", &el.render());
        let p = parse(&el.render(), false).expect("parse");
        assert_eq!(p.text_at("general/active_interface"), Some("lan,opt2,opt3"));
        assert!(
            !p.text_at("general/active_interface")
                .unwrap_or_default()
                .contains("wan")
        );
        // dnsmasq holds the leases: no ISC registration, local names are
        // forwarded to dnsmasq's loopback listener instead.
        assert!(p.path("general/regdhcp").is_none() && p.path("general/regdhcpstatic").is_none());
        let dots: Vec<_> = p.path("dots").expect("dots").all("dot").collect();
        let local: Vec<_> = dots
            .iter()
            .filter(|d| d.text_at("description") == Some(LOCAL_FORWARD_DESCR))
            .collect();
        assert!(local.iter().all(|d| d.text_at("type") == Some("forward")
            && d.text_at("server") == Some("127.0.0.1")
            && d.text_at("port") == Some("53053")));
        let zones: Vec<_> = local
            .iter()
            .map(|d| d.text_at("domain").unwrap_or_default())
            .collect();
        assert_eq!(zones[0], f.cfg.dns.local_domain);
        assert!(zones.contains(&"1.168.192.in-addr.arpa"));
        assert!(zones.contains(&"20.168.192.in-addr.arpa"));
        assert!(zones.contains(&"0.0.0.0.0.3.0.0.8.b.d.0.1.0.0.2.ip6.arpa"));
        let ups: Vec<_> = dots
            .iter()
            .filter(|d| d.text_at("description") == Some("vop:upstream"))
            .map(|d| {
                (
                    d.text_at("type"),
                    d.text_at("port"),
                    d.text_at("verify"),
                    d.text_at("domain"),
                )
            })
            .collect();
        assert_eq!(
            ups,
            vec![(Some("dot"), Some("853"), Some("dns.quad9.net"), Some("")); 2]
        );
        // UUIDs are unique.
        let uuids: BTreeSet<_> = dots.iter().filter_map(|d| d.attr_value("uuid")).collect();
        assert_eq!(uuids.len(), dots.len());
    }

    #[test]
    fn isc_registers_leases_and_kea_has_no_forward() {
        let f = Fixture::new();
        let (_, el) = render(&RenderContext {
            dhcp: DhcpBackend::Isc,
            ..f.ctx()
        })
        .expect("isc");
        let p = parse(&el.render(), false).expect("parse");
        assert_eq!(p.text_at("general/regdhcp"), Some("1"));
        assert_eq!(p.text_at("general/regdhcpstatic"), Some("1"));
        assert_eq!(
            p.text_at("general/regdhcpdomain"),
            Some(f.cfg.dns.local_domain.as_str())
        );
        assert!(!el.render().contains(LOCAL_FORWARD_DESCR));
        let (_, el) = render(&RenderContext {
            dhcp: DhcpBackend::Kea,
            ..f.ctx()
        })
        .expect("kea");
        assert!(!el.render().contains("regdhcp") && !el.render().contains(LOCAL_FORWARD_DESCR));
    }

    #[test]
    fn recursive_default_and_validation() {
        let mut f = Fixture::new();
        f.cfg.dns = vop_domain::config::DnsCfg::default();
        let (_, el) = render(&f.ctx()).expect("render");
        let p = parse(&el.render(), false).expect("parse");
        assert!(
            p.path("dots")
                .expect("dots")
                .all("dot")
                .all(|d| d.text_at("description") == Some(LOCAL_FORWARD_DESCR))
        );
        // Left over from forwarding mode: unused, not an error (validation
        // only warns, so the apply must not fail).
        f.cfg.dns.dot = true;
        assert_eq!(render(&f.ctx()).expect("recursive").1, el);
        f.cfg.dns.mode = DnsMode::Forward;
        f.cfg.dns.upstreams = vec!["1.1.1.1".parse().expect("a")];
        assert!(render(&f.ctx()).is_err(), "no TLS server name");
        f.cfg.dns.upstreams.clear();
        f.cfg.dns.dot = false;
        assert!(render(&f.ctx()).is_err());
        f.cfg.dns.upstreams = vec!["1.1.1.1".parse().expect("a")];
        let (_, el) = render(&f.ctx()).expect("forward");
        let p = parse(&el.render(), false).expect("parse");
        let up = p
            .path("dots")
            .expect("dots")
            .all("dot")
            .find(|d| d.text_at("description") == Some("vop:upstream"))
            .expect("upstream");
        assert_eq!(
            (up.text_at("type"), up.text_at("server"), up.text_at("port")),
            (Some("forward"), Some("1.1.1.1"), Some("53"))
        );
        f.cfg.dns.local_domain = "bad domain".into();
        assert!(render(&f.ctx()).is_err());
        let mut f = Fixture::new();
        f.cfg.vlans[0].net.dhcp4.as_mut().expect("d").domain = Some("bad domain".into());
        assert!(render(&f.ctx()).is_err());
    }

    #[test]
    fn reverse_zones() {
        let z4 = |s: &str| reverse_zone_v4(&s.parse().expect("net"));
        assert_eq!(
            z4("192.168.20.0/24").as_deref(),
            Some("20.168.192.in-addr.arpa")
        );
        assert_eq!(z4("10.1.0.0/16").as_deref(), Some("1.10.in-addr.arpa"));
        assert_eq!(z4("172.16.0.0/12").as_deref(), Some("172.in-addr.arpa"));
        assert_eq!(z4("0.0.0.0/0"), None);
        let z6 = |s: &str| reverse_zone_v6(&s.parse().expect("net"));
        assert_eq!(
            z6("2001:db8::/32").as_deref(),
            Some("8.b.d.0.1.0.0.2.ip6.arpa")
        );
        assert_eq!(z6("::/0"), None);
        let zones = vec!["20.168.192.in-addr.arpa".to_owned()];
        assert!(reverse_forwarded(
            &zones,
            &"192.168.20.0/24".parse().expect("n")
        ));
        assert!(!reverse_forwarded(
            &zones,
            &"2001:db8::/64".parse().expect("n")
        ));
    }
}
