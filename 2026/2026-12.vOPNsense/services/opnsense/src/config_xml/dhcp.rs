//! Requirements: NET-004, NET-005, NET-008
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4208b376-a9d0-4240-a16e-f4cca2c764ed
//!
//! DHCP backend sections (design 11.4, 12.3), selected by the release
//! capability table:
//!
//! * [`DhcpBackend::Dnsmasq`] (26.x default): `dnsmasq` with DHCPv4 ranges,
//!   DHCPv6/RA ranges, host reservations and DNS options. Router
//!   advertisements are enabled (`dhcp/enable_ra`) whenever a protected
//!   network has IPv6, and each range's `ra_mode` selects the flags
//!   ([`dnsmasq_ra_mode`]): `ra-stateless` (SLAAC, O flag) for
//!   [`RaMode::Slaac`], `slaac` (SLAAC plus DHCPv6, A+M) for
//!   [`RaMode::Assisted`], and the dnsmasq default for a DHCPv6 range
//!   (managed: M flag, no A flag, dnsmasq as default router) for
//!   [`RaMode::Stateful`]. Unbound stays the clients' resolver; dnsmasq's
//!   DNS listener only serves local names to Unbound on
//!   `127.0.0.1:`[`DNSMASQ_DNS_PORT`] (see [`super::dns`]), with
//!   `/etc/hosts` ignored. dnsmasq therefore runs whenever there is a
//!   protected network, also with DHCP off everywhere: Unbound forwards the
//!   local zones to it. It then has no `dhcp_ranges`, and dnsmasq offers no
//!   lease (and sends no RA) on an interface without a range. Because that
//!   listener is not on port 53, dnsmasq does not announce itself as the
//!   resolver: a network without configured DNS servers gets its gateway
//!   addresses (where Unbound listens) as DNS options;
//! * [`DhcpBackend::Isc`] (compat): `dhcpd` and `dhcpdv6` (RA mode via
//!   `ramode`);
//! * [`DhcpBackend::Kea`] (compat): `OPNsense/Kea` DHCPv4 with `dhcpdv6`
//!   for RA and DHCPv6.

use super::dns::DNSMASQ_DNS_PORT;
use super::xml::El;
use super::{RenderContext, RenderError, invalid, stable_uuid};
use crate::compat::DhcpBackend;
use std::net::{IpAddr, Ipv6Addr};
use vop_domain::config::{NetCfg, RaMode, V6Addressing};

fn check_name(field: &str, v: &str) -> Result<(), RenderError> {
    let ok = !v.is_empty()
        && v.len() <= 253
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'.');
    if ok {
        Ok(())
    } else {
        Err(invalid(field, "must be a DNS name"))
    }
}

fn validate(net: &NetCfg, backend: DhcpBackend) -> Result<(), RenderError> {
    let n = &net.name;
    if let Some(d) = &net.dhcp4 {
        let v4 = net
            .v4
            .ok_or_else(|| invalid(&format!("{n}.dhcp4"), "DHCPv4 without an IPv4 subnet"))?;
        if !(v4.contains(&d.pool_start) && v4.contains(&d.pool_end) && d.pool_start <= d.pool_end) {
            return Err(invalid(
                &format!("{n}.dhcp4.pool"),
                "pool outside the subnet or reversed",
            ));
        }
        if !(60..=31_536_000).contains(&d.lease_secs) {
            return Err(invalid(
                &format!("{n}.dhcp4.lease_secs"),
                "must be 60 s to 1 year",
            ));
        }
        if let Some(dom) = &d.domain {
            check_name(&format!("{n}.dhcp4.domain"), dom)?;
        }
    }
    for r in &net.reservations {
        if !net.v4.is_some_and(|v| v.contains(&r.ip)) {
            return Err(invalid(
                &format!("{n}.reservations"),
                format!("{} outside the subnet", r.ip),
            ));
        }
        if backend != DhcpBackend::Dnsmasq
            && let Some(d) = &net.dhcp4
            && (d.pool_start..=d.pool_end).contains(&r.ip)
        {
            return Err(invalid(
                &format!("{n}.reservations"),
                format!(
                    "reserve {} outside the DHCP pool when using {backend:?}",
                    r.ip
                ),
            ));
        }
        if let Some(h) = &r.hostname {
            check_name(&format!("{n}.reservations.hostname"), h)?;
        }
        if let Some(duid) = &r.duid
            && !duid.bytes().all(|b| b.is_ascii_hexdigit() || b == b':')
        {
            return Err(invalid(
                &format!("{n}.reservations.duid"),
                "must be hex octets",
            ));
        }
    }
    if let Some(v6) = &net.v6
        && v6.ra != RaMode::Slaac
        && v6.dhcp6_range.is_none()
        && v6.ra == RaMode::Stateful
    {
        return Err(invalid(
            &format!("{n}.v6.dhcp6_range"),
            "stateful DHCPv6 needs a range",
        ));
    }
    Ok(())
}

fn suffix(a: &Ipv6Addr) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(*a) & 0xffff_ffff_ffff_ffff)
}

/// Range bounds as rendered: interface-ID suffixes for tracked prefixes,
/// full addresses for static prefixes.
fn v6_bounds(addr: &V6Addressing, start: &Ipv6Addr, end: &Ipv6Addr) -> (String, String) {
    match addr {
        V6Addressing::Track { .. } => (suffix(start).to_string(), suffix(end).to_string()),
        V6Addressing::Static { .. } => (start.to_string(), end.to_string()),
    }
}

fn nets<'a>(ctx: &'a RenderContext<'a>) -> Result<Vec<(String, &'a NetCfg)>, RenderError> {
    let mut out = Vec::new();
    for n in ctx.cfg.protected_networks() {
        validate(n, ctx.dhcp)?;
        let key = ctx
            .map
            .key_for_network(ctx.cfg, &n.name)
            .ok_or_else(|| invalid("interfaces", format!("network {} has no interface", n.name)))?;
        out.push((key, n));
    }
    Ok(out)
}

/// Renders the DHCP sections for the selected backend as `(xpath, element)`.
pub fn render(ctx: &RenderContext<'_>) -> Result<Vec<(String, El)>, RenderError> {
    let nets = nets(ctx)?;
    Ok(match ctx.dhcp {
        DhcpBackend::Dnsmasq => vec![("dnsmasq".into(), dnsmasq(ctx, &nets))],
        DhcpBackend::Isc => vec![
            ("dhcpd".into(), isc4(ctx, &nets)),
            ("dhcpdv6".into(), isc6(&nets)),
        ],
        DhcpBackend::Kea => vec![
            ("OPNsense/Kea".into(), kea(ctx, &nets)),
            ("dhcpdv6".into(), isc6(&nets)),
        ],
    })
}

fn domain_of<'a>(ctx: &'a RenderContext<'_>, n: &'a NetCfg) -> &'a str {
    n.dhcp4
        .as_ref()
        .and_then(|d| d.domain.as_deref())
        .unwrap_or(&ctx.cfg.dns.local_domain)
}

fn dnsmasq(ctx: &RenderContext<'_>, nets: &[(String, &NetCfg)]) -> El {
    let served: Vec<&str> = nets
        .iter()
        .filter(|(_, n)| n.dhcp4.as_ref().is_some_and(|d| d.enabled) || n.v6.is_some())
        .map(|(k, _)| k.as_str())
        .collect();
    let any_v6 = nets.iter().any(|(_, n)| n.v6.is_some());
    // Local DNS needs dnsmasq even when no network is served. An empty
    // interface list would mean every interface, the WAN included.
    let listen = if served.is_empty() {
        nets.iter().map(|(k, _)| k.as_str()).collect()
    } else {
        served.clone()
    };
    let mut el = El::new("dnsmasq")
        .attr("version", "1.0.8")
        .text("enable", if listen.is_empty() { "0" } else { "1" })
        .text("port", DNSMASQ_DNS_PORT.to_string())
        .text("no_hosts", "1")
        .text("interface", listen.join(","))
        .child(
            El::new("dhcp")
                .text("authoritative", "1")
                .text(
                    "default_fw_rules",
                    if served.is_empty() { "0" } else { "1" },
                )
                .text("domain", ctx.cfg.dns.local_domain.as_str())
                .flag("enable_ra", any_v6),
        );
    let mut ranges = Vec::new();
    let mut hosts = Vec::new();
    let mut options = Vec::new();
    for (key, n) in nets {
        if let Some(d) = n.dhcp4.as_ref().filter(|d| d.enabled) {
            ranges.push(
                El::new("dhcp_ranges")
                    .attr("uuid", stable_uuid("dnsmasq-range4", key))
                    .text("interface", key.as_str())
                    .text("start_addr", d.pool_start.to_string())
                    .text("end_addr", d.pool_end.to_string())
                    .text("lease_time", d.lease_secs.to_string())
                    .text("domain", domain_of(ctx, n))
                    .text("description", format!("vop:{} v4", n.name)),
            );
        }
        if let Some(v6) = &n.v6 {
            let range = v6.dhcp6_range.as_ref().filter(|_| v6.ra != RaMode::Slaac);
            let (start, end) = match range {
                Some(r) => {
                    let (s, e) = v6_bounds(&v6.addressing, &r.start, &r.end);
                    (s, Some(e))
                }
                // Without a range the start address names the prefix: `::`
                // plus a constructor interface, or the static prefix (a
                // plain `::` matches no interface address, so dnsmasq would
                // advertise nothing).
                None => match &v6.addressing {
                    V6Addressing::Track { .. } => ("::".to_owned(), None),
                    V6Addressing::Static { prefix, .. } => (prefix.network().to_string(), None),
                },
            };
            let mode = dnsmasq_ra_mode(v6.ra, range.is_some());
            let mut r = El::new("dhcp_ranges")
                .attr("uuid", stable_uuid("dnsmasq-range6", key))
                .text("interface", key.as_str())
                .text("start_addr", start)
                .opt("end_addr", end);
            if matches!(v6.addressing, V6Addressing::Track { .. }) {
                r = r.text("constructor", key.as_str());
            }
            ranges.push(
                r.text("prefix_len", "64")
                    .text("ra_mode", mode)
                    .text("lease_time", "86400")
                    .text("description", format!("vop:{} v6", n.name)),
            );
        }
        for (i, res) in n.reservations.iter().enumerate() {
            hosts.push(
                El::new("hosts")
                    .attr(
                        "uuid",
                        stable_uuid("dnsmasq-host", &format!("{key}:{}", res.mac)),
                    )
                    .opt("host", res.hostname.clone())
                    .text("domain", domain_of(ctx, n))
                    .text("ip", res.ip.to_string())
                    .text("hwaddr", res.mac.to_string())
                    .text("descr", format!("vop:{}:res{}", n.name, i + 1)),
            );
            if let (Some(duid), Some(ip6)) = (&res.duid, res.ipv6) {
                hosts.push(
                    El::new("hosts")
                        .attr(
                            "uuid",
                            stable_uuid("dnsmasq-host6", &format!("{key}:{duid}")),
                        )
                        .opt("host", res.hostname.clone())
                        .text("domain", domain_of(ctx, n))
                        .text("ip", ip6.to_string())
                        .text("client_id", duid.as_str())
                        .text("descr", format!("vop:{}:res{}:v6", n.name, i + 1)),
                );
            }
        }
        let mut v4dns: Vec<String> = n
            .dns_servers
            .iter()
            .filter(|a| a.is_ipv4())
            .map(IpAddr::to_string)
            .collect();
        if n.dns_servers.is_empty() && n.dhcp4.as_ref().is_some_and(|d| d.enabled) {
            v4dns.extend(n.gw4.map(|g| g.to_string()));
        }
        let mut v6dns: Vec<String> = n
            .dns_servers
            .iter()
            .filter(|a| a.is_ipv6())
            .map(|a| format!("[{a}]"))
            .collect();
        // The gateway of a delegated prefix is not known here; those
        // clients learn the resolver through DHCPv4.
        if n.dns_servers.is_empty()
            && let Some(V6Addressing::Static { gateway, .. }) = n.v6.as_ref().map(|v| &v.addressing)
        {
            v6dns.push(format!("[{gateway}]"));
        }
        if !v4dns.is_empty() {
            options.push(dns_option(key, "option", "6", &v4dns, &n.name));
        }
        if !v6dns.is_empty() {
            options.push(dns_option(key, "option6", "23", &v6dns, &n.name));
        }
    }
    el = el.children(ranges).children(options).children(hosts);
    el
}

/// dnsmasq `ra_mode` of a DHCPv6/RA range.
///
/// * SLAAC only: `ra-stateless` (A flag plus O flag for DNS options);
/// * assisted, or any mode without a DHCPv6 range: `slaac` (A flag, plus M
///   when a range exists);
/// * stateful with a range: empty, which is dnsmasq's managed default for a
///   DHCPv6 range with `enable-ra` (M flag set, A flag clear, the router
///   advertises itself as the default router).
pub fn dnsmasq_ra_mode(ra: RaMode, has_range: bool) -> &'static str {
    match (ra, has_range) {
        (RaMode::Slaac, _) => "ra-stateless",
        (RaMode::Stateful, true) => "",
        (RaMode::Assisted, _) | (RaMode::Stateful, false) => "slaac",
    }
}

fn dns_option(key: &str, kind: &str, code: &str, servers: &[String], name: &str) -> El {
    El::new("dhcp_options")
        .attr("uuid", stable_uuid("dnsmasq-opt", &format!("{key}:{kind}")))
        .text("type", "set")
        .text(kind, code)
        .text("interface", key)
        .text("value", servers.join(","))
        .text("description", format!("vop:{name} dns"))
}

fn isc4(ctx: &RenderContext<'_>, nets: &[(String, &NetCfg)]) -> El {
    let mut el = El::new("dhcpd");
    for (key, n) in nets {
        let Some(d) = &n.dhcp4 else { continue };
        let mut e = El::new(key)
            .flag("enable", d.enabled)
            .child(
                El::new("range")
                    .text("from", d.pool_start.to_string())
                    .text("to", d.pool_end.to_string()),
            )
            .text("defaultleasetime", d.lease_secs.to_string())
            .text("domain", domain_of(ctx, n))
            .opt("gateway", n.gw4.map(|g| g.to_string()));
        for s in n.dns_servers.iter().filter(|a| a.is_ipv4()) {
            e = e.text("dnsserver", s.to_string());
        }
        for (i, r) in n.reservations.iter().enumerate() {
            e = e.child(
                El::new("staticmap")
                    .text("mac", r.mac.to_string())
                    .text("ipaddr", r.ip.to_string())
                    .opt("hostname", r.hostname.clone())
                    .text("descr", format!("vop:{}:res{}", n.name, i + 1)),
            );
        }
        el = el.child(e);
    }
    el
}

fn isc6(nets: &[(String, &NetCfg)]) -> El {
    let mut el = El::new("dhcpdv6");
    for (key, n) in nets {
        let Some(v6) = &n.v6 else { continue };
        let ramode = match v6.ra {
            RaMode::Slaac => "unmanaged",
            RaMode::Assisted => "assist",
            RaMode::Stateful => "managed",
        };
        let mut e = El::new(key);
        if let (Some(r), true) = (&v6.dhcp6_range, v6.ra != RaMode::Slaac) {
            let (s, t) = v6_bounds(&v6.addressing, &r.start, &r.end);
            e = e
                .text("enable", "1")
                .child(El::new("range").text("from", s).text("to", t));
        }
        e = e.text("ramode", ramode).text("rapriority", "medium");
        for (i, r) in n.reservations.iter().enumerate() {
            if let (Some(duid), Some(ip6)) = (&r.duid, r.ipv6) {
                e = e.child(
                    El::new("staticmap")
                        .text("duid", duid.as_str())
                        .text("ipaddrv6", ip6.to_string())
                        .opt("hostname", r.hostname.clone())
                        .text("descr", format!("vop:{}:res{}:v6", n.name, i + 1)),
                );
            }
        }
        el = el.child(e);
    }
    el
}

fn kea(ctx: &RenderContext<'_>, nets: &[(String, &NetCfg)]) -> El {
    let served: Vec<&str> = nets
        .iter()
        .filter(|(_, n)| n.dhcp4.as_ref().is_some_and(|d| d.enabled))
        .map(|(k, _)| k.as_str())
        .collect();
    let mut subnets = El::new("subnets");
    let mut reservations = El::new("reservations");
    for (key, n) in nets {
        let (Some(d), Some(v4)) = (n.dhcp4.as_ref().filter(|d| d.enabled), n.v4) else {
            continue;
        };
        let sid = stable_uuid("kea-subnet4", key);
        let dns: Vec<String> = n
            .dns_servers
            .iter()
            .filter(|a| a.is_ipv4())
            .map(IpAddr::to_string)
            .collect();
        subnets = subnets.child(
            El::new("subnet4")
                .attr("uuid", sid.clone())
                .text("subnet", v4.trunc().to_string())
                .text(
                    "option_data_autocollect",
                    if dns.is_empty() { "1" } else { "0" },
                )
                .text("pools", format!("{}-{}", d.pool_start, d.pool_end))
                .child(
                    El::new("option_data")
                        .text("domain_name_servers", dns.join(","))
                        .opt("routers", n.gw4.map(|g| g.to_string()))
                        .text("domain_name", domain_of(ctx, n)),
                )
                .text("description", format!("vop:{}", n.name)),
        );
        for (i, r) in n.reservations.iter().enumerate() {
            reservations = reservations.child(
                El::new("reservation")
                    .attr("uuid", stable_uuid("kea-res", &format!("{key}:{}", r.mac)))
                    .text("subnet", sid.clone())
                    .text("ip_address", r.ip.to_string())
                    .text("hw_address", r.mac.to_string())
                    .opt("hostname", r.hostname.clone())
                    .text("description", format!("vop:{}:res{}", n.name, i + 1)),
            );
        }
    }
    let lease = nets
        .iter()
        .find_map(|(_, n)| n.dhcp4.as_ref().map(|d| d.lease_secs))
        .unwrap_or(86_400);
    El::new("Kea").child(
        El::new("dhcp4")
            .attr("version", "1.0.4")
            .child(
                El::new("general")
                    .text("enabled", if served.is_empty() { "0" } else { "1" })
                    .text("interfaces", served.join(","))
                    .text("valid_lifetime", lease.to_string())
                    .text("fwrules", "1"),
            )
            .child(subnets)
            .child(reservations),
    )
}

#[cfg(test)]
mod tests {
    use super::super::testutil::*;
    use super::super::xml::parse;
    use super::*;

    fn rendered(f: &Fixture, b: DhcpBackend) -> Vec<(String, El)> {
        render(&RenderContext { dhcp: b, ..f.ctx() }).expect("render")
    }

    fn joined(v: &[(String, El)]) -> String {
        v.iter().map(|(_, e)| e.render()).collect()
    }

    #[test]
    fn golden_dnsmasq() {
        let f = Fixture::new();
        let v = rendered(&f, DhcpBackend::Dnsmasq);
        golden("dhcp_dnsmasq.xml", &joined(&v));
        let d = parse(&v[0].1.render(), false).expect("parse");
        assert_eq!(d.text_at("port"), Some("53053"));
        assert_eq!(d.text_at("no_hosts"), Some("1"));
        assert_eq!(d.text_at("dhcp/enable_ra"), Some("1"));
        // Stateful DHCPv6 (Guest): a managed range with explicit bounds and
        // dnsmasq's managed RA default.
        let guest6 = d
            .all("dhcp_ranges")
            .find(|r| r.text_at("description") == Some("vop:Guest v6"))
            .expect("guest6");
        assert_eq!(
            (
                guest6.text_at("start_addr"),
                guest6.text_at("end_addr"),
                guest6.text_at("ra_mode")
            ),
            (Some("2001:db8:30::100"), Some("2001:db8:30::1ff"), Some(""))
        );
        assert_eq!(d.text_at("interface"), Some("lan,opt2,opt3"));
        let modes: Vec<_> = d
            .all("dhcp_ranges")
            .filter_map(|r| r.text_at("ra_mode").map(str::to_owned))
            .collect();
        assert_eq!(modes, vec!["ra-stateless", "slaac", ""]);
        let iot6 = d
            .all("dhcp_ranges")
            .find(|r| r.text_at("description") == Some("vop:IoT v6"))
            .expect("iot6");
        assert_eq!(
            (iot6.text_at("start_addr"), iot6.text_at("constructor")),
            (Some("::1000"), Some("opt2"))
        );
        assert_eq!(d.all("hosts").count(), 1);
        assert!(
            d.all("dhcp_options")
                .any(|o| o.text_at("value") == Some("192.168.20.1"))
        );
    }

    #[test]
    fn dnsmasq_reserves_current_lease_inside_pool() {
        let mut f = Fixture::new();
        let lan = f.cfg.lan.untagged.as_mut().expect("lan");
        let ip = lan.dhcp4.as_ref().expect("pool").pool_start;
        let host = &mut lan.reservations[0];
        host.ip = ip;
        host.hostname = None;
        let mac = host.mac.to_string();
        let ip = ip.to_string();
        let v = rendered(&f, DhcpBackend::Dnsmasq);
        let d = parse(&v[0].1.render(), false).expect("parse");
        assert!(
            d.all("dhcp_ranges")
                .any(|r| r.text_at("start_addr") == Some(ip.as_str()))
        );
        assert!(
            d.all("hosts")
                .any(|h| h.text_at("hwaddr") == Some(mac.as_str())
                    && h.text_at("ip") == Some(ip.as_str())
                    && h.text_at("host").is_none())
        );
        for dhcp in [DhcpBackend::Isc, DhcpBackend::Kea] {
            assert!(render(&RenderContext { dhcp, ..f.ctx() }).is_err());
        }
    }

    #[test]
    fn golden_isc_and_kea() {
        let mut f = Fixture::new();
        let lan = f.cfg.lan.untagged.as_mut().expect("lan");
        lan.reservations[0].ipv6 = Some("2001:db8:1::10".parse().expect("a"));
        lan.dns_servers = vec![
            "2620:fe::fe".parse().expect("a"),
            "192.168.1.1".parse().expect("a"),
        ];
        let isc = rendered(&f, DhcpBackend::Isc);
        golden("dhcp_isc.xml", &joined(&isc));
        let d6 = parse(&isc[1].1.render(), false).expect("v6");
        assert_eq!(d6.text_at("lan/ramode"), Some("unmanaged"));
        assert_eq!(d6.text_at("opt2/ramode"), Some("assist"));
        assert_eq!(d6.text_at("opt3/range/from"), Some("2001:db8:30::100"));
        assert_eq!(d6.text_at("lan/staticmap/ipaddrv6"), Some("2001:db8:1::10"));
        let d4 = parse(&isc[0].1.render(), false).expect("v4");
        assert_eq!(d4.text_at("lan/staticmap/hostname"), Some("nas"));
        let kea_v = rendered(&f, DhcpBackend::Kea);
        golden("dhcp_kea.xml", &joined(&kea_v));
        assert_eq!(kea_v[0].0, "OPNsense/Kea");
        let k = parse(&kea_v[0].1.render(), false).expect("kea");
        assert_eq!(k.text_at("dhcp4/general/interfaces"), Some("lan,opt2,opt3"));
        assert_eq!(
            k.path("dhcp4/subnets").map(|s| s.all("subnet4").count()),
            Some(3)
        );
        let dn = rendered(&f, DhcpBackend::Dnsmasq);
        let d = parse(&dn[0].1.render(), false).expect("dnsmasq");
        assert_eq!(d.all("hosts").count(), 2);
        assert!(
            d.all("dhcp_options")
                .any(|o| o.text_at("option6") == Some("23"))
        );
    }

    fn dnsmasq_xml(f: &Fixture) -> El {
        let v = render(&f.ctx()).expect("render");
        parse(&v[0].1.render(), false).expect("xml")
    }

    /// Unbound forwards the local zones to dnsmasq, so dnsmasq runs with
    /// DHCP off everywhere, without offering anything.
    #[test]
    fn dnsmasq_serves_local_dns_without_dhcp() {
        let mut f = Fixture::new();
        let off = |n: &mut NetCfg| {
            n.v6 = None;
            n.dhcp4 = None;
            n.dns_servers.clear();
        };
        off(f.cfg.lan.untagged.as_mut().expect("lan"));
        f.cfg.vlans.iter_mut().for_each(|v| off(&mut v.net));
        let d = dnsmasq_xml(&f);
        assert_eq!(d.text_at("enable"), Some("1"));
        assert_eq!(d.text_at("interface"), Some("lan,opt2,opt3"));
        assert_eq!(d.text_at("dhcp/default_fw_rules"), Some("0"));
        assert_eq!(d.all("dhcp_ranges").count(), 0);
        assert_eq!(d.all("dhcp_options").count(), 0);
        assert!(d.path("dhcp/enable_ra").is_none());

        // Mixed: a network without DHCP and IPv6 is not listed and has no
        // range; a DHCPv4-only network sends no RA range.
        let mut f = Fixture::new();
        off(&mut f.cfg.vlans[0].net);
        f.cfg.vlans[1].net.v6 = None;
        let d = dnsmasq_xml(&f);
        assert_eq!(d.text_at("interface"), Some("lan,opt3"));
        let ranges: Vec<_> = d
            .all("dhcp_ranges")
            .filter_map(|r| r.text_at("description").map(str::to_owned))
            .collect();
        assert!(!ranges.iter().any(|r| r.contains("IoT")), "{ranges:?}");
        assert!(ranges.contains(&"vop:Guest v4".to_owned()));
        assert!(!ranges.contains(&"vop:Guest v6".to_owned()));
        // DHCPv4 switched off but configured, IPv6 on: no v4 range.
        let mut f = Fixture::new();
        f.cfg.vlans[1].net.dhcp4.as_mut().expect("d").enabled = false;
        let d = dnsmasq_xml(&f);
        assert!(
            !d.all("dhcp_ranges")
                .any(|r| r.text_at("description") == Some("vop:Guest v4"))
        );
    }

    #[test]
    fn static_prefix_without_a_range_is_advertised() {
        for (ra, mode) in [(RaMode::Slaac, "ra-stateless"), (RaMode::Assisted, "slaac")] {
            let mut f = Fixture::new();
            let v6 = f.cfg.vlans[1].net.v6.as_mut().expect("v6");
            v6.ra = ra;
            v6.dhcp6_range = None;
            let d = dnsmasq_xml(&f);
            let r = d
                .all("dhcp_ranges")
                .find(|r| r.text_at("description") == Some("vop:Guest v6"))
                .expect("range");
            assert_eq!(r.text_at("start_addr"), Some("2001:db8:30::"));
            assert!(r.path("end_addr").is_none() && r.path("constructor").is_none());
            assert_eq!(r.text_at("ra_mode"), Some(mode));
        }
    }

    #[test]
    fn networks_without_dns_servers_get_their_gateway() {
        let option = |d: &El, iface: &str, kind: &str| {
            d.all("dhcp_options")
                .find(|o| o.text_at("interface") == Some(iface) && o.path(kind).is_some())
                .map(|o| {
                    (
                        o.text_at(kind).unwrap_or_default().to_owned(),
                        o.text_at("value").unwrap_or_default().to_owned(),
                    )
                })
        };
        let mut f = Fixture::new();
        let d = dnsmasq_xml(&f);
        let pair = |a: &str, b: &str| Some((a.to_owned(), b.to_owned()));
        assert_eq!(option(&d, "opt3", "option"), pair("6", "192.168.30.1"));
        assert_eq!(
            option(&d, "opt3", "option6"),
            pair("23", "[2001:db8:30::1]")
        );
        assert_eq!(option(&d, "lan", "option"), pair("6", "192.168.1.1"));
        // A delegated prefix has no address yet.
        assert_eq!(option(&d, "lan", "option6"), None);
        // Configured servers are used alone.
        f.cfg.vlans[1].net.dns_servers = vec!["9.9.9.9".parse().expect("a")];
        let d = dnsmasq_xml(&f);
        assert_eq!(option(&d, "opt3", "option"), pair("6", "9.9.9.9"));
        assert_eq!(option(&d, "opt3", "option6"), None);
        // Nothing for a network without DHCPv4.
        f.cfg.vlans[1].net.dns_servers.clear();
        f.cfg.vlans[1].net.dhcp4.as_mut().expect("d").enabled = false;
        assert_eq!(option(&dnsmasq_xml(&f), "opt3", "option"), None);
    }

    #[test]
    fn ra_modes() {
        assert_eq!(dnsmasq_ra_mode(RaMode::Slaac, true), "ra-stateless");
        assert_eq!(dnsmasq_ra_mode(RaMode::Assisted, true), "slaac");
        assert_eq!(dnsmasq_ra_mode(RaMode::Assisted, false), "slaac");
        assert_eq!(dnsmasq_ra_mode(RaMode::Stateful, true), "");
        assert_eq!(dnsmasq_ra_mode(RaMode::Stateful, false), "slaac");
    }

    #[test]
    fn validation() {
        let check = |edit: &dyn Fn(&mut Fixture)| {
            let mut f = Fixture::new();
            edit(&mut f);
            render(&f.ctx())
        };
        assert!(
            check(
                &|f| f.cfg.vlans[0].net.dhcp4.as_mut().expect("d").pool_end =
                    "192.168.21.5".parse().expect("a")
            )
            .is_err()
        );
        assert!(check(&|f| f.cfg.vlans[0].net.dhcp4.as_mut().expect("d").lease_secs = 1).is_err());
        assert!(
            check(&|f| f.cfg.vlans[0].net.dhcp4.as_mut().expect("d").domain =
                Some("bad domain".into()))
            .is_err()
        );
        assert!(check(&|f| f.cfg.vlans[0].net.v4 = None).is_err());
        assert!(
            check(
                &|f| f.cfg.lan.untagged.as_mut().expect("l").reservations[0].ip =
                    "10.0.0.1".parse().expect("a")
            )
            .is_err()
        );
        assert!(
            check(
                &|f| f.cfg.lan.untagged.as_mut().expect("l").reservations[0].hostname =
                    Some("a b".into())
            )
            .is_err()
        );
        assert!(
            check(
                &|f| f.cfg.lan.untagged.as_mut().expect("l").reservations[0].duid =
                    Some("zz".into())
            )
            .is_err()
        );
        assert!(
            check(&|f| f.cfg.vlans[1].net.v6.as_mut().expect("v6").dhcp6_range = None).is_err()
        );
        // Assisted without a range falls back to SLAAC+DHCPv6 info.
        let mut f = Fixture::new();
        f.cfg.vlans[0].net.v6.as_mut().expect("v6").dhcp6_range = None;
        let v = render(&f.ctx()).expect("ok");
        assert!(v[0].1.render().contains("<ra_mode>slaac</ra_mode>"));
        // A network without interface assignment is an error.
        let mut f = Fixture::new();
        f.cfg.vlans[0].net.name = "Renamed".into();
        assert!(render(&f.ctx()).is_err());
        // No IPv6 anywhere: no router advertisements.
        let mut f = Fixture::new();
        f.cfg.lan.untagged.as_mut().expect("l").v6 = None;
        for v in &mut f.cfg.vlans {
            v.net.v6 = None;
        }
        let v = render(&f.ctx()).expect("ok");
        assert!(!v[0].1.render().contains("enable_ra"));
        // Nothing served: disabled.
        let mut f = Fixture::new();
        f.cfg.lan.untagged = None;
        f.cfg.vlans.clear();
        f.map = super::super::InterfaceMap::assign(&f.cfg, None).expect("map");
        let v = render(&f.ctx()).expect("ok");
        assert!(v[0].1.render().contains("<enable>0</enable>"));
        let k = render(&RenderContext {
            dhcp: DhcpBackend::Kea,
            ..f.ctx()
        })
        .expect("ok");
        assert!(k[0].1.render().contains("<enabled>0</enabled>"));
    }
}
