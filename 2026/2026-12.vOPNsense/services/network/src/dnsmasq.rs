//! Requirements: NET-004, NET-005, NET-006, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4223ff4f-15d4-42d4-a9ac-9cfb89d0047d
//!
//! dnsmasq configuration for the fail-open fallback (design 13.3): DHCPv4
//! pools and reservations per protected network, DHCPv6 and router
//! advertisements per network RA mode, DNS forwarding to the configured
//! upstreams (or the resolvers learned on WAN), local names from
//! reservations, listening only on protected interfaces; plus the lease
//! file seeded from the guest lease snapshot so clients keep their
//! addresses. The lease and PID file locations are not in the
//! configuration: the privileged helper passes them on the command line
//! (its option allowlist rejects them in the file).
//!
//! Every value taken from the guest snapshot (host names, client IDs,
//! DUIDs) is validated; invalid values are replaced by `*` or the entry is
//! dropped, so a guest cannot inject dnsmasq directives.

use crate::error::{NetworkError, Result};
use crate::files::{GENERATED_HEADER, RenderedFile};
use crate::helper_profile::{DNSMASQ_CONF_FILE, DNSMASQ_LEASES_FILE};
use crate::model::{
    DNSMASQ_CONF_PATH, DNSMASQ_LEASEFILE, PPP_RESOLV_PATH, ProtectedNet, RESOLVED_UPSTREAM_PATH,
    protected_nets,
};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;
use vop_contracts::guest::Leases;
use vop_domain::UtcTimestamp;
use vop_domain::config::{
    DesiredConfig, DnsMode, RaMode, Reservation, V6Addressing, Wan6, WanMode,
};
use vop_domain::network::MacAddr;
use vop_domain::validation::is_valid_hostname;

/// Default IPv6 lease time when the network has no DHCPv4 lease time.
const DEFAULT_V6_LEASE_SECS: u32 = 86_400;

/// Rendered dnsmasq files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsmasqFiles {
    /// `dnsmasq.conf`.
    pub conf: RenderedFile,
    /// Seeded lease file.
    pub leases: RenderedFile,
    /// Disclosed limitations of the fallback DHCP/DNS service.
    pub limitations: Vec<String>,
}

/// Normalizes a hexadecimal identifier (`0001ab` or `00:01:ab`) to
/// lowercase colon-separated octets; `None` if it is not whole octets of
/// hex or is outside 1–130 octets.
pub fn normalize_hex_id(s: &str) -> Option<String> {
    let digits: String = s.chars().filter(|c| *c != ':' && *c != '-').collect();
    if digits.is_empty()
        || !digits.len().is_multiple_of(2)
        || digits.len() > 260
        || !digits.chars().all(|c| c.is_ascii_hexdigit())
    {
        return None;
    }
    let lower = digits.to_ascii_lowercase();
    let octets: Vec<&str> = (0..lower.len())
        .step_by(2)
        .filter_map(|i| lower.get(i..i + 2))
        .collect();
    Some(octets.join(":"))
}

fn tag(name: &str) -> String {
    format!("vop_{name}")
}

/// Interface-identifier part of an IPv6 address (for tracked prefixes).
fn iid(a: Ipv6Addr) -> Ipv6Addr {
    Ipv6Addr::from(u128::from(a) & u128::from(u64::MAX))
}

fn netmask(prefix: u8) -> Ipv4Addr {
    let bits = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(prefix.min(32)))
    };
    Ipv4Addr::from(bits)
}

/// A host entry: configured reservation or guest static map.
struct HostEntry<'a> {
    net: &'a str,
    r: &'a Reservation,
}

fn host_entries<'a>(cfg: &'a DesiredConfig, leases: &'a Leases) -> Vec<HostEntry<'a>> {
    let mut seen: BTreeSet<MacAddr> = BTreeSet::new();
    let mut out = Vec::new();
    for n in protected_nets(cfg) {
        for r in &n.net.reservations {
            if seen.insert(r.mac) {
                out.push(HostEntry { net: n.name, r });
            }
        }
    }
    for sm in &leases.static_maps {
        let Some(n) = protected_nets(cfg)
            .into_iter()
            .find(|n| n.name == sm.network)
        else {
            continue;
        };
        if n.contains(IpAddr::V4(sm.reservation.ip))
            && sm.reservation.mac.is_valid_unicast()
            && seen.insert(sm.reservation.mac)
        {
            out.push(HostEntry {
                net: n.name,
                r: &sm.reservation,
            });
        }
    }
    out
}

fn upstream_lines(cfg: &DesiredConfig, out: &mut String, notes: &mut Vec<String>) {
    out.push_str("\n# Upstream resolvers (NET-006)\n");
    match cfg.dns.mode {
        DnsMode::Forward if !cfg.dns.upstreams.is_empty() => {
            out.push_str("no-resolv\n");
            for u in &cfg.dns.upstreams {
                let _ = writeln!(out, "server={u}");
            }
            if cfg.dns.dot {
                notes.push(
                    "DNS over TLS is not available in the fallback; upstream queries use plain DNS while failed open".into(),
                );
            }
        }
        _ => {
            let file = if matches!(cfg.wan.mode4, WanMode::Pppoe { .. }) {
                PPP_RESOLV_PATH
            } else {
                RESOLVED_UPSTREAM_PATH
            };
            let _ = writeln!(out, "resolv-file={file}");
            if matches!(cfg.wan.mode4, WanMode::Static4 { .. })
                && !matches!(cfg.wan.v6, Wan6::Dhcp6Pd { .. })
            {
                notes.push(
                    "the static WAN learns no ISP resolver; fallback DNS uses the host's own upstream resolvers".into(),
                );
            }
            notes.push(
                "the fallback forwards DNS to upstream resolvers instead of resolving recursively"
                    .into(),
            );
        }
    }
}

fn v6_range_line(n: &ProtectedNet<'_>, lease: u32) -> Option<String> {
    let v6 = n.net.v6.as_ref()?;
    let t = format!("{}6", tag(n.name));
    let (prefix_part, plen) = match &v6.addressing {
        V6Addressing::Track { .. } => (format!("constructor:{}", n.host_if), 64),
        V6Addressing::Static { prefix, .. } => (String::new(), prefix.prefix_len()),
    };
    let fmt_addr = |a: Ipv6Addr| match &v6.addressing {
        V6Addressing::Track { .. } => iid(a).to_string(),
        V6Addressing::Static { .. } => a.to_string(),
    };
    let base = match &v6.addressing {
        V6Addressing::Track { .. } => "::".to_owned(),
        V6Addressing::Static { prefix, .. } => prefix.trunc().network().to_string(),
    };
    let join = |parts: Vec<String>| {
        parts
            .into_iter()
            .filter(|p| !p.is_empty())
            .collect::<Vec<_>>()
            .join(",")
    };
    let line = match (v6.ra, &v6.dhcp6_range) {
        (RaMode::Stateful, Some(r)) => join(vec![
            fmt_addr(r.start),
            fmt_addr(r.end),
            prefix_part,
            plen.to_string(),
        ]),
        (RaMode::Assisted, Some(r)) => join(vec![
            fmt_addr(r.start),
            fmt_addr(r.end),
            prefix_part,
            "slaac".into(),
            plen.to_string(),
        ]),
        _ => join(vec![
            base,
            prefix_part,
            "ra-stateless".into(),
            plen.to_string(),
        ]),
    };
    Some(format!("dhcp-range=set:{t},{line},{lease}s"))
}

/// Renders `dnsmasq.conf`.
pub fn render_conf(cfg: &DesiredConfig, leases: &Leases) -> Result<(String, Vec<String>)> {
    let nets = protected_nets(cfg);
    if nets.is_empty() {
        return Err(NetworkError::Unsupported(
            "no protected network for the fallback DHCP/DNS service".into(),
        ));
    }
    let domain = cfg.dns.local_domain.trim_end_matches('.');
    if !is_valid_hostname(domain) {
        return Err(NetworkError::invalid("dns.local_domain", "invalid domain"));
    }
    let mut notes = Vec::new();
    let mut o = String::new();
    o.push_str(GENERATED_HEADER);
    o.push_str(
        "\n# Fail-open DHCP, DNS and RA on the protected networks only (design 13.3, FAIL-004).\n",
    );
    o.push_str("port=53\nbind-dynamic\nexcept-interface=lo\n");
    for n in &nets {
        let _ = writeln!(o, "interface={}", n.host_if);
    }
    o.push_str("no-hosts\ndomain-needed\nbogus-priv\ncache-size=1000\ndhcp-authoritative\n");
    let _ = writeln!(o, "domain={domain}");
    let _ = writeln!(o, "local=/{domain}/");
    upstream_lines(cfg, &mut o, &mut notes);

    let hosts = host_entries(cfg, leases);
    if nets.iter().any(|n| n.net.v6.is_some()) {
        o.push_str("\n# IPv6 router advertisements (NET-005)\nenable-ra\n");
    }
    for n in &nets {
        let t = tag(n.name);
        let _ = writeln!(o, "\n# Network {} on {}", n.name, n.host_if);
        let lease = n
            .net
            .dhcp4
            .as_ref()
            .map_or(DEFAULT_V6_LEASE_SECS, |d| d.lease_secs);
        if let (Some(d), Some(v4), Some(gw)) = (&n.net.dhcp4, n.net.v4, n.net.gw4)
            && d.enabled
        {
            let _ = writeln!(
                o,
                "dhcp-range=set:{t},{},{},{},{}s",
                d.pool_start,
                d.pool_end,
                netmask(v4.prefix_len()),
                d.lease_secs
            );
            let _ = writeln!(o, "dhcp-option=tag:{t},option:router,{gw}");
            let dns4: Vec<String> = n
                .net
                .dns_servers
                .iter()
                .filter(|a| a.is_ipv4())
                .map(ToString::to_string)
                .collect();
            let dns4 = if dns4.is_empty() {
                gw.to_string()
            } else {
                dns4.join(",")
            };
            let _ = writeln!(o, "dhcp-option=tag:{t},option:dns-server,{dns4}");
            let dom = d
                .domain
                .as_deref()
                .filter(|x| is_valid_hostname(x))
                .unwrap_or(domain);
            let _ = writeln!(o, "dhcp-option=tag:{t},option:domain-name,{dom}");
        }
        if let Some(line) = v6_range_line(n, lease) {
            let _ = writeln!(o, "{line}");
            let dns6: Vec<String> = n
                .net
                .dns_servers
                .iter()
                .filter(|a| a.is_ipv6())
                .map(|a| format!("[{a}]"))
                .collect();
            let dns6 = if dns6.is_empty() {
                "[::]".to_owned()
            } else {
                dns6.join(",")
            };
            let _ = writeln!(o, "dhcp-option=tag:{t}6,option6:dns-server,{dns6}");
        }
        for h in hosts.iter().filter(|h| h.net == n.name) {
            let name = h.r.hostname.as_deref().filter(|x| is_valid_hostname(x));
            match name {
                Some(hn) => {
                    let _ = writeln!(o, "dhcp-host={},{},{hn}", h.r.mac, h.r.ip);
                }
                None => {
                    let _ = writeln!(o, "dhcp-host={},{}", h.r.mac, h.r.ip);
                }
            }
            let v6 = match (
                h.r.ipv6,
                h.r.duid.as_deref().and_then(normalize_hex_id),
                n.net.v6.as_ref(),
            ) {
                (Some(a), Some(duid), Some(v6)) => {
                    let addr = match &v6.addressing {
                        V6Addressing::Track { .. } => iid(a),
                        V6Addressing::Static { .. } => a,
                    };
                    let host = name.map(|x| format!(",{x}")).unwrap_or_default();
                    let _ = writeln!(o, "dhcp-host=id:{duid},[{addr}]{host}");
                    matches!(v6.addressing, V6Addressing::Static { .. }).then_some(a)
                }
                (Some(_), None, _) => {
                    notes.push(format!(
                        "reservation {} has an invalid DUID; its IPv6 mapping is not served",
                        h.r.mac
                    ));
                    None
                }
                _ => None,
            };
            if let Some(hn) = name {
                let v6s = v6.map(|a| format!(",{a}")).unwrap_or_default();
                let _ = writeln!(o, "host-record={hn}.{domain},{hn},{}{v6s}", h.r.ip);
            }
        }
    }
    if leases
        .dhcp6
        .iter()
        .any(|l| l.expires_at > leases.collected_at)
    {
        notes.push(
            "DHCPv6 leases are not imported; stateful DHCPv6 clients re-request their addresses"
                .into(),
        );
    }
    Ok((o, notes))
}

/// Renders the dnsmasq lease file from the guest snapshot: active leases
/// (expiry after `now`) on known protected networks with DHCPv4 enabled
/// whose address lies in the network, one per address (latest expiry),
/// sorted by address.
pub fn render_leasefile(cfg: &DesiredConfig, leases: &Leases, now: UtcTimestamp) -> String {
    let nets = protected_nets(cfg);
    let mut by_ip: BTreeMap<Ipv4Addr, String> = BTreeMap::new();
    let mut expiry: BTreeMap<Ipv4Addr, i64> = BTreeMap::new();
    for l in leases.active4(now) {
        let Some(n) = nets.iter().find(|n| n.name == l.network) else {
            continue;
        };
        if !n.net.dhcp4.as_ref().is_some_and(|d| d.enabled)
            || !n.contains(IpAddr::V4(l.ip))
            || !l.mac.is_valid_unicast()
        {
            continue;
        }
        let secs = l.expires_at.as_millis().div_euclid(1000);
        if expiry.get(&l.ip).is_some_and(|e| *e >= secs) {
            continue;
        }
        let host = l
            .hostname
            .as_deref()
            .filter(|h| is_valid_hostname(h) && !h.contains('.'))
            .unwrap_or("*");
        let cid = l
            .client_id
            .as_deref()
            .and_then(normalize_hex_id)
            .unwrap_or_else(|| "*".into());
        expiry.insert(l.ip, secs);
        by_ip.insert(l.ip, format!("{secs} {} {} {host} {cid}", l.mac, l.ip));
    }
    let mut out = String::new();
    for line in by_ip.values() {
        out.push_str(line);
        out.push('\n');
    }
    out
}

/// Renders both dnsmasq files.
pub fn render_dnsmasq(
    cfg: &DesiredConfig,
    leases: &Leases,
    now: UtcTimestamp,
) -> Result<DnsmasqFiles> {
    let (conf, limitations) = render_conf(cfg, leases)?;
    Ok(DnsmasqFiles {
        conf: RenderedFile::new(
            DNSMASQ_CONF_FILE,
            Some(PathBuf::from(DNSMASQ_CONF_PATH)),
            0o600,
            conf,
        ),
        leases: RenderedFile::new(
            DNSMASQ_LEASES_FILE,
            Some(PathBuf::from(DNSMASQ_LEASEFILE)),
            0o600,
            render_leasefile(cfg, leases, now),
        ),
        limitations,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{NOW, dual_stack, leases, pppoe, static_wan};

    /// `key=value` directives (comments dropped).
    fn directives(text: &str) -> Vec<(String, String)> {
        text.lines()
            .filter(|l| !l.starts_with('#') && !l.trim().is_empty())
            .map(|l| match l.split_once('=') {
                Some((k, v)) => (k.to_owned(), v.to_owned()),
                None => (l.to_owned(), String::new()),
            })
            .collect()
    }

    fn values<'a>(d: &'a [(String, String)], k: &str) -> Vec<&'a str> {
        d.iter()
            .filter(|(x, _)| x == k)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    #[test]
    fn hex_ids() {
        assert_eq!(normalize_hex_id("0001AB").as_deref(), Some("00:01:ab"));
        assert_eq!(normalize_hex_id("00:01:ab").as_deref(), Some("00:01:ab"));
        assert_eq!(normalize_hex_id("abc"), None);
        assert_eq!(normalize_hex_id("0-1").as_deref(), Some("01"));
        assert_eq!(normalize_hex_id("zz"), None);
        assert_eq!(normalize_hex_id(""), None);
        assert_eq!(normalize_hex_id(&"a".repeat(262)), None);
        assert_eq!(netmask(24), Ipv4Addr::new(255, 255, 255, 0));
        assert_eq!(netmask(0), Ipv4Addr::UNSPECIFIED);
    }

    #[test]
    fn dnsmasq_reserves_current_lease_inside_pool() {
        let mut c = dual_stack();
        let lan = c.lan.untagged.as_mut().expect("LAN");
        lan.reservations.push(Reservation {
            mac: "02:00:00:00:00:21".parse().expect("MAC"),
            ip: "192.168.1.121".parse().expect("lease address"),
            hostname: None,
            duid: None,
            ipv6: None,
        });
        let f = render_dnsmasq(&c, &leases(), NOW).expect("render");
        let d = directives(&f.conf.content);
        assert!(values(&d, "dhcp-host").contains(&"02:00:00:00:00:21,192.168.1.121"));
        assert!(
            values(&d, "dhcp-range")
                .contains(&"set:vop_LAN,192.168.1.100,192.168.1.199,255.255.255.0,86400s")
        );
        assert!(
            f.leases
                .content
                .contains("02:00:00:00:00:21 192.168.1.121 laptop")
        );
    }

    #[test]
    fn semantic_dual_stack() {
        let f = render_dnsmasq(&dual_stack(), &leases(), NOW).expect("render");
        let d = directives(&f.conf.content);
        assert_eq!(
            values(&d, "interface"),
            vec!["br-lan", "br-lan.20", "br-lan.30"]
        );
        assert_eq!(values(&d, "except-interface"), vec!["lo"]);
        assert!(values(&d, "listen-address").is_empty());
        assert_eq!(values(&d, "resolv-file"), vec![RESOLVED_UPSTREAM_PATH]);
        assert_eq!(values(&d, "enable-ra").len(), 1);
        let ranges = values(&d, "dhcp-range");
        assert!(ranges.contains(&"set:vop_LAN,192.168.1.100,192.168.1.199,255.255.255.0,86400s"));
        assert!(ranges.contains(&"set:vop_LAN6,::,constructor:br-lan,ra-stateless,64,86400s"));
        assert!(ranges.contains(&"set:vop_IoT6,::1000,::1fff,constructor:br-lan.20,64,3600s"));
        assert!(
            ranges.contains(&"set:vop_Guest6,::100,::1ff,constructor:br-lan.30,slaac,64,1800s")
        );
        let opts = values(&d, "dhcp-option");
        assert!(opts.contains(&"tag:vop_Guest,option:dns-server,9.9.9.9"));
        assert!(opts.contains(&"tag:vop_Guest6,option6:dns-server,[2620:fe::fe]"));
        assert!(opts.contains(&"tag:vop_Guest,option:domain-name,guest.home.arpa"));
        let hosts = values(&d, "dhcp-host");
        assert!(hosts.contains(&"02:00:00:00:10:10,192.168.1.10,nas"));
        assert!(hosts.contains(&"id:00:01:00:01:2c:3d:4e:5f:02:00:00:00:10:10,[::10],nas"));
        assert!(hosts.contains(&"02:00:00:00:00:51,192.168.20.10,hub"));
        assert!(
            !hosts.iter().any(|h| h.contains("192.168.1.99")),
            "config reservation wins"
        );
        assert!(values(&d, "host-record").contains(&"nas.home.arpa,nas,192.168.1.10"));
        assert!(f.limitations.iter().any(|l| l.contains("DHCPv6 leases")));
        // Lease file.
        let lines: Vec<&str> = f.leases.content.lines().collect();
        assert_eq!(lines.len(), 4, "{lines:?}");
        assert!(lines[0].ends_with("02:00:00:00:00:20 192.168.1.120 * *"));
        assert!(lines[1].ends_with("02:00:00:00:00:21 192.168.1.121 laptop 01:02:00:00:00:00:21"));
        assert!(lines[2].ends_with("192.168.20.150 bulb *"));
        assert!(lines[3].ends_with("192.168.30.60 * *"));
        let exp: i64 = lines[1]
            .split(' ')
            .next()
            .and_then(|s| s.parse().ok())
            .expect("expiry");
        assert_eq!(exp, NOW.as_millis() / 1000 + 3600);
    }

    #[test]
    fn variants() {
        let p = render_dnsmasq(&pppoe(), &leases(), NOW).expect("pppoe");
        assert!(p.conf.content.contains("resolv-file=/etc/ppp/resolv.conf"));
        let mut s = static_wan();
        s.dns.dot = true;
        s.dns.dot_server_name = Some("one.one.one.one".into());
        let f = render_dnsmasq(&s, &Leases::default(), NOW).expect("static");
        let d = directives(&f.conf.content);
        assert_eq!(values(&d, "no-resolv").len(), 1);
        assert_eq!(
            values(&d, "server"),
            vec!["1.1.1.1", "2606:4700:4700::1111"]
        );
        assert!(f.limitations.iter().any(|l| l.contains("DNS over TLS")));
        let ranges = values(&d, "dhcp-range");
        assert!(
            ranges.contains(&"set:vop_Lab6,2001:db8:100:10::,ra-stateless,64,86400s"),
            "{ranges:?}"
        );
        assert!(
            !ranges.iter().any(|r| r.starts_with("set:vop_Lab,")),
            "no DHCPv4 on Lab"
        );
        assert!(f.leases.content.is_empty());
        let mut r = static_wan();
        r.dns.mode = DnsMode::Recursive;
        r.wan.v6 = Wan6::None;
        let f = render_dnsmasq(&r, &Leases::default(), NOW).expect("recursive static");
        assert!(f.limitations.iter().any(|l| l.contains("static WAN")));
        // Static IPv6 reservations and invalid DUIDs.
        let mut s = static_wan();
        if let Some(lab) = s.vlans.get_mut(0) {
            lab.net.v6 = Some(vop_domain::config::V6NetCfg {
                addressing: V6Addressing::Static {
                    prefix: "2001:db8:100:10::/64".parse().expect("n"),
                    gateway: "2001:db8:100:10::1".parse().expect("a"),
                },
                ra: RaMode::Stateful,
                dhcp6_range: Some(vop_domain::config::Dhcp6Range {
                    start: "2001:db8:100:10::100".parse().expect("a"),
                    end: "2001:db8:100:10::1ff".parse().expect("a"),
                }),
            });
            lab.net.reservations.push(Reservation {
                mac: "02:00:00:00:aa:01".parse().expect("m"),
                ip: "198.51.100.5".parse().expect("a"),
                hostname: Some("srv".into()),
                duid: Some("00:03:00:01:02:00:00:00:aa:01".into()),
                ipv6: Some("2001:db8:100:10::5".parse().expect("a")),
            });
            lab.net.reservations.push(Reservation {
                mac: "02:00:00:00:aa:02".parse().expect("m"),
                ip: "198.51.100.6".parse().expect("a"),
                hostname: None,
                duid: Some("nothex".into()),
                ipv6: Some("2001:db8:100:10::6".parse().expect("a")),
            });
        }
        let f = render_dnsmasq(&s, &Leases::default(), NOW).expect("static v6 hosts");
        let d = directives(&f.conf.content);
        assert!(
            values(&d, "dhcp-range")
                .contains(&"set:vop_Lab6,2001:db8:100:10::100,2001:db8:100:10::1ff,64,86400s")
        );
        assert!(
            values(&d, "dhcp-host")
                .contains(&"id:00:03:00:01:02:00:00:00:aa:01,[2001:db8:100:10::5],srv")
        );
        assert!(values(&d, "dhcp-host").contains(&"02:00:00:00:aa:02,198.51.100.6"));
        assert!(
            values(&d, "host-record")
                .contains(&"srv.home.arpa,srv,198.51.100.5,2001:db8:100:10::5")
        );
        assert!(f.limitations.iter().any(|l| l.contains("invalid DUID")));
    }

    #[test]
    fn errors() {
        let mut c = dual_stack();
        c.lan.untagged = None;
        c.vlans.clear();
        assert!(render_dnsmasq(&c, &Leases::default(), NOW).is_err());
        let mut c = dual_stack();
        c.dns.local_domain = "bad domain".into();
        assert!(render_dnsmasq(&c, &Leases::default(), NOW).is_err());
    }
}
