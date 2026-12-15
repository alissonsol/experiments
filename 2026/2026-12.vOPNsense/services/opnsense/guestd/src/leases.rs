//! Requirements: NET-005, FAIL-004, FAIL-005, PRX-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427d7fe6-b826-4655-a972-b6ec253b5eaa
//!
//! DHCP lease snapshots for `GET /v1/leases` (fallback profile and client
//! binding, design 13.3 and 15.3) and lease import for the fallback exit
//! (`POST /v1/leases/import`).
//!
//! Parsers (pure): dnsmasq lease file, ISC dhcpd v4/v6 lease databases,
//! Kea memfile CSVs, static mappings from `config.xml` (ISC `staticmap`,
//! dnsmasq `hosts`, Kea `reservation`), the WAN DHCPv4 client identifier
//! from the dhclient lease file and the WAN DHCPv6 DUID from `dhcp6c_duid`.
//! [`LeaseWatcher`] logs lease changes as NDJSON for the stream.

use crate::config::{DhcpBackend, GuestdConfig};
use crate::configctl::Configctl;
use crate::error::GuestdError;
use crate::stream::NdjsonLog;
use crate::sys::Clock;
use crate::xml_dom::{self, Element};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use time::{Date, Month, PrimitiveDateTime, Time};
use vop_contracts::guest::{ConfigctlAction, Lease4, Lease6, Leases, StaticMap};
use vop_domain::config::Reservation;
use vop_domain::network::MacAddr;
use vop_domain::units::UtcTimestamp;

/// Expiry used for infinite leases (9999-12-31T23:59:59Z): the contract's
/// [`vop_contracts::guest::LEASE_NEVER_EXPIRES`], shared with the
/// privileged helper's fallback lease export.
pub const NEVER: UtcTimestamp = vop_contracts::guest::LEASE_NEVER_EXPIRES;

/// Maps an address to a network name.
pub type NetworkOf<'a> = &'a dyn Fn(IpAddr) -> String;

fn ts_from_secs(s: i64) -> UtcTimestamp {
    if s <= 0 {
        NEVER
    } else {
        UtcTimestamp::from_secs(s)
    }
}

/// Parses dnsmasq's lease file (v4 lines, then v6 lines after `duid`).
pub fn parse_dnsmasq(text: &str, net: NetworkOf<'_>) -> (Vec<Lease4>, Vec<Lease6>) {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    let mut in_v6 = false;
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.first() == Some(&"duid") {
            in_v6 = true;
            continue;
        }
        if f.len() < 4 {
            continue;
        }
        let Ok(exp) = f[0].parse::<i64>() else {
            continue;
        };
        let opt = |s: &str| (s != "*").then(|| s.to_owned());
        if in_v6 {
            let (Ok(iaid), Ok(ip)) = (f[1].parse::<u32>(), f[2].parse::<Ipv6Addr>()) else {
                continue;
            };
            let duid = f
                .get(4)
                .and_then(|d| opt(d))
                .unwrap_or_default()
                .replace(':', "")
                .to_ascii_lowercase();
            v6.push(Lease6 {
                network: net(IpAddr::V6(ip)),
                duid,
                iaid,
                ip,
                expires_at: ts_from_secs(exp),
            });
        } else {
            let (Ok(mac), Ok(ip)) = (f[1].parse::<MacAddr>(), f[2].parse::<Ipv4Addr>()) else {
                continue;
            };
            v4.push(Lease4 {
                network: net(IpAddr::V4(ip)),
                mac,
                ip,
                hostname: opt(f[3]),
                client_id: f
                    .get(4)
                    .and_then(|c| opt(c))
                    .map(|c| c.replace(':', "").to_ascii_lowercase()),
                expires_at: ts_from_secs(exp),
            });
        }
    }
    (v4, v6)
}

/// Parses an ISC date `W YYYY/MM/DD HH:MM:SS` (UTC), `epoch N` or `never`.
pub fn parse_isc_date(s: &str) -> Option<UtcTimestamp> {
    let s = s.split(';').next().unwrap_or("").trim();
    if s == "never" {
        return Some(NEVER);
    }
    if let Some(e) = s.strip_prefix("epoch ") {
        return e
            .split_whitespace()
            .next()?
            .parse::<i64>()
            .ok()
            .map(UtcTimestamp::from_secs);
    }
    let mut f = s.split_whitespace();
    let _weekday = f.next()?;
    let date = f.next()?;
    let time = f.next()?;
    let d: Vec<&str> = date.split('/').collect();
    let t: Vec<&str> = time.split(':').collect();
    if d.len() != 3 || t.len() != 3 {
        return None;
    }
    let month = Month::try_from(d[1].parse::<u8>().ok()?).ok()?;
    let date = Date::from_calendar_date(d[0].parse().ok()?, month, d[2].parse().ok()?).ok()?;
    let time = Time::from_hms(t[0].parse().ok()?, t[1].parse().ok()?, t[2].parse().ok()?).ok()?;
    Some(UtcTimestamp::from_datetime(
        PrimitiveDateTime::new(date, time).assume_utc(),
    ))
}

/// Formats an ISC date.
pub fn format_isc_date(ts: UtcTimestamp) -> String {
    match ts.to_datetime() {
        Ok(dt) if ts < NEVER => format!(
            "{} {:04}/{:02}/{:02} {:02}:{:02}:{:02}",
            dt.weekday().number_days_from_sunday(),
            dt.year(),
            u8::from(dt.month()),
            dt.day(),
            dt.hour(),
            dt.minute(),
            dt.second()
        ),
        _ => "never".to_owned(),
    }
}

/// Decodes an ISC quoted string with octal escapes into bytes.
pub fn decode_isc_string(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\' && i + 1 < b.len() {
            let oct: &[u8] = b.get(i + 1..i + 4).unwrap_or(&[]);
            if oct.len() == 3 && oct.iter().all(|c| (b'0'..=b'7').contains(c)) {
                out.push(oct.iter().fold(0u32, |a, c| a * 8 + u32::from(c - b'0')) as u8);
                i += 4;
            } else {
                out.push(b[i + 1]);
                i += 2;
            }
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    out
}

fn quoted(s: &str) -> Option<&str> {
    let start = s.find('"')?;
    let end = s.rfind('"')?;
    (end > start).then(|| &s[start + 1..end])
}

/// Lease block being parsed: address, MAC, client id, hostname, end, active.
type IscBlock4 = (
    Ipv4Addr,
    Option<MacAddr>,
    Option<String>,
    Option<String>,
    Option<UtcTimestamp>,
    bool,
);

/// Parses ISC dhcpd v4 leases: last block per address, active only.
pub fn parse_isc4(text: &str, net: NetworkOf<'_>) -> Vec<Lease4> {
    let mut by_ip: BTreeMap<Ipv4Addr, Option<Lease4>> = BTreeMap::new();
    let mut cur: Option<IscBlock4> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line
            .strip_prefix("lease ")
            .and_then(|r| r.strip_suffix('{'))
        {
            cur = rest
                .trim()
                .parse()
                .ok()
                .map(|ip| (ip, None, None, None, None, false));
            continue;
        }
        let Some(c) = cur.as_mut() else { continue };
        if line == "}" {
            if let Some((ip, mac, host, cid, ends, active)) = cur.take() {
                let lease = match (mac, active) {
                    (Some(mac), true) => Some(Lease4 {
                        network: net(IpAddr::V4(ip)),
                        mac,
                        ip,
                        hostname: host,
                        client_id: cid,
                        expires_at: ends.unwrap_or(NEVER),
                    }),
                    _ => None,
                };
                by_ip.insert(ip, lease);
            }
            continue;
        }
        if let Some(v) = line.strip_prefix("hardware ethernet ") {
            c.1 = v.trim_end_matches(';').parse().ok();
        } else if let Some(v) = line.strip_prefix("client-hostname ") {
            c.2 = quoted(v).map(str::to_owned);
        } else if let Some(v) = line.strip_prefix("uid ") {
            c.3 = quoted(v).map(|q| hex::encode(decode_isc_string(q)));
        } else if let Some(v) = line.strip_prefix("ends ") {
            c.4 = parse_isc_date(v);
        } else if let Some(v) = line.strip_prefix("binding state ") {
            c.5 = v.trim_end_matches(';').trim() == "active";
        }
    }
    by_ip.into_values().flatten().collect()
}

/// Parses ISC dhcpd v6 leases (`ia-na` blocks with `iaaddr`).
pub fn parse_isc6(text: &str, net: NetworkOf<'_>) -> Vec<Lease6> {
    let mut out: BTreeMap<Ipv6Addr, Option<Lease6>> = BTreeMap::new();
    let mut ia: Option<(u32, String)> = None;
    let mut addr: Option<(Ipv6Addr, bool, Option<UtcTimestamp>)> = None;
    for raw in text.lines() {
        let line = raw.trim();
        if let Some(rest) = line.strip_prefix("ia-na ") {
            ia = quoted(rest).and_then(|q| {
                let bytes = decode_isc_string(q);
                (bytes.len() > 4).then(|| {
                    (
                        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
                        hex::encode(&bytes[4..]),
                    )
                })
            });
            continue;
        }
        if let Some(rest) = line
            .strip_prefix("iaaddr ")
            .and_then(|r| r.strip_suffix('{'))
        {
            addr = rest.trim().parse().ok().map(|ip| (ip, false, None));
            continue;
        }
        if line == "}" {
            if let Some((ip, active, ends)) = addr.take() {
                let lease = match (&ia, active) {
                    (Some((iaid, duid)), true) => Some(Lease6 {
                        network: net(IpAddr::V6(ip)),
                        duid: duid.clone(),
                        iaid: *iaid,
                        ip,
                        expires_at: ends.unwrap_or(NEVER),
                    }),
                    _ => None,
                };
                out.insert(ip, lease);
            } else {
                ia = None;
            }
            continue;
        }
        if let Some(a) = addr.as_mut() {
            if let Some(v) = line.strip_prefix("binding state ") {
                a.1 = v.trim_end_matches(';').trim() == "active";
            } else if let Some(v) = line.strip_prefix("ends ") {
                a.2 = parse_isc_date(v);
            }
        }
    }
    out.into_values().flatten().collect()
}

fn csv_rows(text: &str) -> Vec<BTreeMap<String, String>> {
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    let Some(header) = lines.next() else {
        return Vec::new();
    };
    let cols: Vec<&str> = header.split(',').map(str::trim).collect();
    lines
        .map(|l| {
            cols.iter()
                .zip(l.split(','))
                .map(|(c, v)| ((*c).to_owned(), v.trim().to_owned()))
                .collect()
        })
        .collect()
}

/// Parses a Kea DHCPv4 memfile (last row per address wins; state 0 only).
pub fn parse_kea4(text: &str, net: NetworkOf<'_>) -> Vec<Lease4> {
    let mut by_ip: BTreeMap<Ipv4Addr, Option<Lease4>> = BTreeMap::new();
    for r in csv_rows(text) {
        let Some(ip) = r.get("address").and_then(|a| a.parse::<Ipv4Addr>().ok()) else {
            continue;
        };
        let active = r.get("state").is_none_or(|s| s == "0");
        let valid = r
            .get("valid_lifetime")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(1);
        let lease = r
            .get("hwaddr")
            .and_then(|m| m.parse::<MacAddr>().ok())
            .filter(|_| active && valid > 0)
            .map(|mac| Lease4 {
                network: net(IpAddr::V4(ip)),
                mac,
                ip,
                hostname: r.get("hostname").filter(|h| !h.is_empty()).cloned(),
                client_id: r
                    .get("client_id")
                    .filter(|c| !c.is_empty())
                    .map(|c| c.replace(':', "").to_ascii_lowercase()),
                expires_at: ts_from_secs(r.get("expire").and_then(|e| e.parse().ok()).unwrap_or(0)),
            });
        by_ip.insert(ip, lease);
    }
    by_ip.into_values().flatten().collect()
}

/// Parses a Kea DHCPv6 memfile (IA_NA rows only).
pub fn parse_kea6(text: &str, net: NetworkOf<'_>) -> Vec<Lease6> {
    let mut by_ip: BTreeMap<Ipv6Addr, Option<Lease6>> = BTreeMap::new();
    for r in csv_rows(text) {
        let Some(ip) = r.get("address").and_then(|a| a.parse::<Ipv6Addr>().ok()) else {
            continue;
        };
        let active =
            r.get("state").is_none_or(|s| s == "0") && r.get("lease_type").is_none_or(|t| t == "0");
        let valid = r
            .get("valid_lifetime")
            .and_then(|v| v.parse::<i64>().ok())
            .unwrap_or(1);
        let lease = (active && valid > 0).then(|| Lease6 {
            network: net(IpAddr::V6(ip)),
            duid: r
                .get("duid")
                .cloned()
                .unwrap_or_default()
                .replace(':', "")
                .to_ascii_lowercase(),
            iaid: r.get("iaid").and_then(|i| i.parse().ok()).unwrap_or(0),
            ip,
            expires_at: ts_from_secs(r.get("expire").and_then(|e| e.parse().ok()).unwrap_or(0)),
        });
        by_ip.insert(ip, lease);
    }
    by_ip.into_values().flatten().collect()
}

fn reservation(
    mac: Option<String>,
    ip: Option<String>,
    host: Option<String>,
) -> Option<Reservation> {
    Some(Reservation {
        mac: mac?.parse().ok()?,
        ip: ip?.parse().ok()?,
        hostname: host.filter(|h| !h.is_empty()),
        duid: None,
        ipv6: None,
    })
}

/// Static mappings from `config.xml` (ISC, dnsmasq and Kea forms).
pub fn parse_static_maps(
    config_xml: &str,
    cfg: &GuestdConfig,
) -> Result<Vec<StaticMap>, GuestdError> {
    let root = xml_dom::parse_document(config_xml)?;
    let mut out = Vec::new();
    if let Some(dhcpd) = root.child("dhcpd") {
        for iface in &dhcpd.children {
            let v6 = root.find_path(&["dhcpdv6", iface.name.as_str()]);
            for sm in iface.children_named("staticmap") {
                if let Some(mut r) = reservation(
                    sm.child_text("mac"),
                    sm.child_text("ipaddr"),
                    sm.child_text("hostname"),
                ) {
                    if let Some(m6) = v6.and_then(|v| {
                        v.children_named("staticmap").find(|m| {
                            m.child_text("hostname").is_some()
                                && m.child_text("hostname") == r.hostname
                        })
                    }) {
                        r.duid = m6
                            .child_text("duid")
                            .map(|d| d.replace(':', "").to_ascii_lowercase());
                        r.ipv6 = m6.child_text("ipaddrv6").and_then(|a| a.parse().ok());
                    }
                    out.push(StaticMap {
                        network: cfg.network_of_interface(&iface.name),
                        reservation: r,
                    });
                }
            }
        }
    }
    let dnsmasq = root
        .child("dnsmasq")
        .or_else(|| root.find_path(&["OPNsense", "dnsmasq"]));
    if let Some(d) = dnsmasq {
        for h in d.children_named("hosts") {
            if let Some(r) = reservation(
                h.child_text("hwaddr"),
                h.child_text("ip"),
                h.child_text("host"),
            ) {
                out.push(StaticMap {
                    network: cfg.network_of(IpAddr::V4(r.ip)),
                    reservation: r,
                });
            }
        }
    }
    let kea: Option<&Element> = root.find_path(&["OPNsense", "Kea", "dhcp4", "reservations"]);
    if let Some(k) = kea {
        for res in k.children_named("reservation") {
            if let Some(r) = reservation(
                res.child_text("hw_address"),
                res.child_text("ip_address"),
                res.child_text("hostname"),
            ) {
                out.push(StaticMap {
                    network: cfg.network_of(IpAddr::V4(r.ip)),
                    reservation: r,
                });
            }
        }
    }
    Ok(out)
}

/// WAN DHCPv4 client identifier from a dhclient lease file (last value).
pub fn parse_dhclient_client_id(text: &str) -> Option<String> {
    text.lines()
        .filter_map(|l| l.trim().strip_prefix("option dhcp-client-identifier "))
        .next_back()
        .map(|v| {
            v.trim_end_matches(';')
                .split(':')
                .map(|p| format!("{:0>2}", p.to_ascii_lowercase()))
                .collect::<String>()
        })
}

/// WAN DHCPv6 DUID from `dhcp6c_duid` (16-bit little-endian length +
/// DUID bytes).
pub fn parse_dhcp6c_duid(bytes: &[u8]) -> Option<String> {
    let len = usize::from(u16::from_le_bytes([*bytes.first()?, *bytes.get(1)?]));
    let duid = bytes.get(2..2 + len)?;
    (!duid.is_empty()).then(|| hex::encode(duid))
}

fn read_opt(p: &Path) -> Result<Option<String>, GuestdError> {
    match std::fs::read_to_string(p) {
        Ok(s) => Ok(Some(s)),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(GuestdError::io(p, e)),
    }
}

/// The protected networks of `config.xml` (fallback while guestd.toml
/// carries no `[[network]]` entries; deviation from design 15.3, where the
/// controller provides them): every enabled (`<enable>1</enable>`)
/// interface other than `wan` with a `descr` and at least one static
/// IPv4/IPv6 subnet, with its `descr` as the network name (the controller
/// renders a protected network's interface with `descr` = its network
/// name, the name the controller binds clients to). The management
/// interface, recognised by its subnet containing `mgmt` (guestd's own
/// listen address, never by its description), the untagged trunk parent
/// (not enabled, no address) and interfaces without a `descr` are skipped.
pub fn networks_from_config_xml(
    config_xml: &str,
    mgmt: IpAddr,
) -> Result<Vec<crate::config::NetworkDef>, GuestdError> {
    Ok(protected_interfaces(config_xml, mgmt)?
        .into_iter()
        .map(|p| p.network)
        .collect())
}

/// A protected interface of `config.xml` (see [`networks_from_config_xml`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedInterface {
    /// The network (name, interface key, static subnets).
    pub network: crate::config::NetworkDef,
    /// The interface's own static addresses: the gateway addresses of the
    /// network (the enrollment probe host resolves to them).
    pub addrs: Vec<IpAddr>,
}

/// The protected interfaces of `config.xml` with their static addresses,
/// selected as described for [`networks_from_config_xml`].
pub fn protected_interfaces(
    config_xml: &str,
    mgmt: IpAddr,
) -> Result<Vec<ProtectedInterface>, GuestdError> {
    let root = xml_dom::parse_document(config_xml)?;
    let Some(ifs) = root.child("interfaces") else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for iface in &ifs.children {
        if iface.name == "wan" {
            continue;
        }
        if iface.child_text("enable").as_deref().map(str::trim) != Some("1") {
            continue;
        }
        let Some(name) = iface.child_text("descr").filter(|d| !d.is_empty()) else {
            continue;
        };
        let mut subnets = Vec::new();
        let mut addrs = Vec::new();
        for (addr, len) in [("ipaddr", "subnet"), ("ipaddrv6", "subnetv6")] {
            let a = iface
                .child_text(addr)
                .and_then(|a| a.parse::<IpAddr>().ok())
                .filter(|a| !a.is_unspecified() && !a.is_multicast());
            let l = iface.child_text(len).and_then(|l| l.parse::<u8>().ok());
            if let (Some(a), Some(l)) = (a, l)
                && let Ok(n) = ipnet::IpNet::new(a, l)
            {
                subnets.push(n.trunc());
                addrs.push(a);
            }
        }
        if subnets.is_empty() || subnets.iter().any(|n| n.contains(&mgmt)) {
            continue;
        }
        out.push(ProtectedInterface {
            network: crate::config::NetworkDef {
                name,
                interface: iface.name.clone(),
                subnets,
            },
            addrs,
        });
    }
    Ok(out)
}

/// `cfg` with its protected networks: the `[[network]]` entries of
/// guestd.toml when it has any, else those of `config.xml`
/// ([`networks_from_config_xml`]). Nothing writes `[[network]]` on a
/// provisioned guest, so without this every lease was attributed to the
/// network `"unknown"` and no enrolled client ever entered the
/// interception tables (live OPNsense 26.7 run).
pub fn with_networks<'a>(
    cfg: &'a GuestdConfig,
    config_xml: Option<&str>,
) -> std::borrow::Cow<'a, GuestdConfig> {
    if !cfg.networks.is_empty() {
        return std::borrow::Cow::Borrowed(cfg);
    }
    match config_xml.map(|x| networks_from_config_xml(x, cfg.server.listen.ip())) {
        Some(Ok(nets)) if !nets.is_empty() => {
            let mut c = cfg.clone();
            c.networks = nets;
            std::borrow::Cow::Owned(c)
        }
        _ => std::borrow::Cow::Borrowed(cfg),
    }
}

/// Reads every lease source of the configured backend.
pub fn read_leases(cfg: &GuestdConfig, now: UtcTimestamp) -> Result<Leases, GuestdError> {
    let config_xml = read_opt(&cfg.paths.config_xml)?;
    let cfg = &*with_networks(cfg, config_xml.as_deref());
    let net = |ip: IpAddr| cfg.network_of(ip);
    let d = &cfg.dhcp;
    let (dhcp4, dhcp6) = match d.backend {
        DhcpBackend::Dnsmasq => read_opt(&d.dnsmasq_leases)?
            .map(|t| parse_dnsmasq(&t, &net))
            .unwrap_or_default(),
        DhcpBackend::Isc => (
            read_opt(&d.isc_leases)?
                .map(|t| parse_isc4(&t, &net))
                .unwrap_or_default(),
            read_opt(&d.isc_leases6)?
                .map(|t| parse_isc6(&t, &net))
                .unwrap_or_default(),
        ),
        DhcpBackend::Kea => (
            read_opt(&d.kea_leases4)?
                .map(|t| parse_kea4(&t, &net))
                .unwrap_or_default(),
            read_opt(&d.kea_leases6)?
                .map(|t| parse_kea6(&t, &net))
                .unwrap_or_default(),
        ),
    };
    let static_maps = match config_xml.as_deref() {
        Some(x) => parse_static_maps(x, cfg)?,
        None => Vec::new(),
    };
    let dhclient = d
        .dhclient_dir
        .join(format!("dhclient.leases.{}", d.wan_interface));
    let wan_client_id = read_opt(&dhclient)?.and_then(|t| parse_dhclient_client_id(&t));
    let wan_duid = match std::fs::read(&d.dhcp6c_duid) {
        Ok(b) => parse_dhcp6c_duid(&b),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(GuestdError::io(&d.dhcp6c_duid, e)),
    };
    Ok(Leases {
        collected_at: now,
        dhcp4,
        dhcp6,
        static_maps,
        wan_client_id,
        wan_duid,
        wan_iaid_na: 0,
        wan_iaid_pd: 0,
    })
}

/// Lease change record for the stream.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LeaseChange {
    /// Observation time.
    pub ts: UtcTimestamp,
    /// `add`, `remove`, `change` or `renew`.
    pub op: String,
    /// IPv4 lease (old one for `remove`).
    pub lease4: Option<Lease4>,
    /// IPv6 lease (old one for `remove`).
    pub lease6: Option<Lease6>,
}

/// Differences between lease snapshots.
pub fn diff_leases(prev: &Leases, next: &Leases, ts: UtcTimestamp) -> Vec<LeaseChange> {
    let mut out = Vec::new();
    let p4: BTreeMap<Ipv4Addr, &Lease4> = prev.dhcp4.iter().map(|l| (l.ip, l)).collect();
    let n4: BTreeMap<Ipv4Addr, &Lease4> = next.dhcp4.iter().map(|l| (l.ip, l)).collect();
    for (ip, l) in &n4 {
        let op = match p4.get(ip) {
            None => "add",
            Some(o) if o.mac != l.mac || o.hostname != l.hostname || o.client_id != l.client_id => {
                "change"
            }
            Some(o) if o.expires_at != l.expires_at => "renew",
            Some(_) => continue,
        };
        out.push(LeaseChange {
            ts,
            op: op.into(),
            lease4: Some((*l).clone()),
            lease6: None,
        });
    }
    for (ip, l) in &p4 {
        if !n4.contains_key(ip) {
            out.push(LeaseChange {
                ts,
                op: "remove".into(),
                lease4: Some((*l).clone()),
                lease6: None,
            });
        }
    }
    let p6: BTreeMap<Ipv6Addr, &Lease6> = prev.dhcp6.iter().map(|l| (l.ip, l)).collect();
    let n6: BTreeMap<Ipv6Addr, &Lease6> = next.dhcp6.iter().map(|l| (l.ip, l)).collect();
    for (ip, l) in &n6 {
        let op = match p6.get(ip) {
            None => "add",
            Some(o) if o.duid != l.duid || o.iaid != l.iaid => "change",
            Some(o) if o.expires_at != l.expires_at => "renew",
            Some(_) => continue,
        };
        out.push(LeaseChange {
            ts,
            op: op.into(),
            lease4: None,
            lease6: Some((*l).clone()),
        });
    }
    for (ip, l) in &p6 {
        if !n6.contains_key(ip) {
            out.push(LeaseChange {
                ts,
                op: "remove".into(),
                lease4: None,
                lease6: Some((*l).clone()),
            });
        }
    }
    out
}

/// Periodic lease observer.
pub struct LeaseWatcher {
    cfg: Arc<GuestdConfig>,
    clock: Arc<dyn Clock>,
    log: NdjsonLog,
    prev: Option<Leases>,
}

impl std::fmt::Debug for LeaseWatcher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LeaseWatcher").finish_non_exhaustive()
    }
}

impl LeaseWatcher {
    /// Creates the watcher.
    pub fn new(cfg: Arc<GuestdConfig>, clock: Arc<dyn Clock>, log: NdjsonLog) -> LeaseWatcher {
        LeaseWatcher {
            cfg,
            clock,
            log,
            prev: None,
        }
    }

    /// Reads leases and logs changes; returns their count.
    pub fn tick(&mut self) -> Result<usize, GuestdError> {
        let now = self.clock.now();
        let next = read_leases(&self.cfg, now)?;
        let prev = self.prev.take().unwrap_or_default();
        let changes = diff_leases(&prev, &next, now);
        for c in &changes {
            self.log
                .append(c)
                .map_err(|e| GuestdError::io(self.log.path(), e))?;
        }
        self.prev = Some(next);
        Ok(changes.len())
    }
}

/// Result of `POST /v1/leases/import`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImportResult {
    /// Backend written.
    pub backend: String,
    /// Leases added.
    pub imported: usize,
    /// Leases skipped (already present, expired or unsupported).
    pub skipped: usize,
}

/// Host name restricted to `[A-Za-z0-9._-]` for lease file formats.
pub fn safe_hostname(h: &str) -> String {
    h.chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_'))
        .collect()
}

/// dnsmasq lease line for a v4 lease.
pub fn dnsmasq_line4(l: &Lease4) -> String {
    format!(
        "{} {} {} {} {}",
        l.expires_at.as_millis() / 1000,
        l.mac,
        l.ip,
        l.hostname
            .as_deref()
            .map(safe_hostname)
            .filter(|h| !h.is_empty())
            .unwrap_or_else(|| "*".into()),
        l.client_id
            .as_deref()
            .map(|c| c
                .as_bytes()
                .chunks(2)
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect::<Vec<_>>()
                .join(":"))
            .unwrap_or_else(|| "*".into())
    )
}

/// dnsmasq lease line for a v6 lease.
pub fn dnsmasq_line6(l: &Lease6) -> String {
    let duid = l
        .duid
        .as_bytes()
        .chunks(2)
        .map(|p| String::from_utf8_lossy(p).into_owned())
        .collect::<Vec<_>>()
        .join(":");
    format!(
        "{} {} {} * {}",
        l.expires_at.as_millis() / 1000,
        l.iaid,
        l.ip,
        if duid.is_empty() { "*".into() } else { duid }
    )
}

/// ISC lease block for a v4 lease.
pub fn isc_block4(l: &Lease4, now: UtcTimestamp) -> String {
    let mut s = format!(
        "lease {} {{\n  starts {};\n  ends {};\n  binding state active;\n  next binding state free;\n  hardware ethernet {};\n",
        l.ip,
        format_isc_date(now),
        format_isc_date(l.expires_at),
        l.mac
    );
    if let Some(h) = &l.hostname {
        s.push_str(&format!("  client-hostname \"{}\";\n", safe_hostname(h)));
    }
    s.push_str("}\n");
    s
}

/// Kea v4 memfile row (`subnet_id` must be known).
pub fn kea_row4(l: &Lease4, subnet_id: u32, now: UtcTimestamp) -> String {
    let expire = l.expires_at.as_millis() / 1000;
    let valid = (expire - now.as_millis() / 1000).max(1);
    let cid = l
        .client_id
        .as_deref()
        .map(|c| {
            c.as_bytes()
                .chunks(2)
                .map(|p| String::from_utf8_lossy(p).into_owned())
                .collect::<Vec<_>>()
                .join(":")
        })
        .unwrap_or_default();
    let host = l.hostname.as_deref().map(safe_hostname).unwrap_or_default();
    format!(
        "{},{},{},{},{},{},0,0,{},0,,0",
        l.ip, l.mac, cid, valid, expire, subnet_id, host
    )
}

/// Merges imported leases into the backend's file content. Returns the new
/// content (or `None` when nothing changed) and the counts.
///
/// `history` is extra lease-file content the backend also loads at start
/// but which is not rewritten (Kea's LFC companions `kea-leases4.csv.2`,
/// `.1` and `.completed`); its addresses count as existing leases and its
/// rows supply subnet ids. Empty for the other backends.
pub fn merge_import(
    backend: DhcpBackend,
    existing: &str,
    history: &str,
    import: &Leases,
    cfg: &GuestdConfig,
    now: UtcTimestamp,
) -> (Option<String>, usize, usize) {
    let net = |ip: IpAddr| cfg.network_of(ip);
    let mut imported = 0;
    let mut skipped = 0;
    let mut content = existing.to_owned();
    if !content.is_empty() && !content.ends_with('\n') {
        content.push('\n');
    }
    match backend {
        DhcpBackend::Dnsmasq => {
            let (e4, e6) = parse_dnsmasq(existing, &net);
            let mut v4_lines: Vec<String> = Vec::new();
            let mut v6_lines: Vec<String> = Vec::new();
            for l in import.dhcp4.iter() {
                if l.expires_at <= now || e4.iter().any(|x| x.ip == l.ip) {
                    skipped += 1;
                } else {
                    v4_lines.push(dnsmasq_line4(l));
                }
            }
            for l in import.dhcp6.iter() {
                if l.expires_at <= now || e6.iter().any(|x| x.ip == l.ip) {
                    skipped += 1;
                } else {
                    v6_lines.push(dnsmasq_line6(l));
                }
            }
            imported = v4_lines.len() + v6_lines.len();
            // v4 lines go before the `duid` line, v6 lines after it.
            let mut out = String::new();
            let mut inserted4 = false;
            for line in existing.lines() {
                if line.starts_with("duid ") && !inserted4 {
                    v4_lines
                        .iter()
                        .for_each(|l| out.push_str(&format!("{l}\n")));
                    inserted4 = true;
                }
                out.push_str(line);
                out.push('\n');
            }
            if !inserted4 {
                v4_lines
                    .iter()
                    .for_each(|l| out.push_str(&format!("{l}\n")));
                if !v6_lines.is_empty() {
                    // Without a server DUID line dnsmasq cannot read v6 leases.
                    skipped += v6_lines.len();
                    imported -= v6_lines.len();
                    v6_lines.clear();
                }
            }
            v6_lines
                .iter()
                .for_each(|l| out.push_str(&format!("{l}\n")));
            content = out;
        }
        DhcpBackend::Isc => {
            let e4 = parse_isc4(existing, &net);
            for l in &import.dhcp4 {
                if l.expires_at <= now || e4.iter().any(|x| x.ip == l.ip) {
                    skipped += 1;
                } else {
                    content.push_str(&isc_block4(l, now));
                    imported += 1;
                }
            }
            skipped += import.dhcp6.len();
        }
        DhcpBackend::Kea => {
            let mut rows = csv_rows(history);
            rows.extend(csv_rows(existing));
            let mut e4 = parse_kea4(history, &net);
            e4.extend(parse_kea4(existing, &net));
            if content.is_empty() {
                content.push_str("address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n");
            }
            for l in &import.dhcp4 {
                let subnet = rows.iter().find_map(|r| {
                    let ip: IpAddr = r.get("address")?.parse().ok()?;
                    (net(ip) == l.network)
                        .then(|| r.get("subnet_id")?.parse::<u32>().ok())
                        .flatten()
                });
                match subnet {
                    Some(id) if l.expires_at > now && !e4.iter().any(|x| x.ip == l.ip) => {
                        content.push_str(&kea_row4(l, id, now));
                        content.push('\n');
                        imported += 1;
                    }
                    _ => skipped += 1,
                }
            }
            skipped += import.dhcp6.len();
        }
    }
    ((imported > 0).then_some(content), imported, skipped)
}

/// Kea memfile companions written by the lease file cleanup (LFC) and
/// loaded by Kea at start before the main file.
pub fn kea_companions(main: &Path) -> Vec<PathBuf> {
    [".2", ".1", ".completed"]
        .iter()
        .map(|sfx| {
            let mut s = main.as_os_str().to_owned();
            s.push(sfx);
            PathBuf::from(s)
        })
        .collect()
}

/// Imports leases into the configured backend: stop the service, then
/// read, merge and write the lease file atomically, then start the
/// service. Reading only after the stop guarantees that no lease granted
/// meanwhile is lost and that Kea's LFC is not rewriting the files. The
/// service is started again even when the merge or the write fails.
pub async fn import_leases(
    cfg: &GuestdConfig,
    configctl: &Configctl,
    import: &Leases,
    now: UtcTimestamp,
) -> Result<ImportResult, GuestdError> {
    let backend = cfg.dhcp.backend;
    let svc = backend.configctl_service();
    let stop = ConfigctlAction::new(svc, "stop", &[]);
    let start = ConfigctlAction::new(svc, "start", &[]);
    configctl.check(&stop)?;
    configctl.check(&start)?;
    let path: PathBuf = match backend {
        DhcpBackend::Dnsmasq => cfg.dhcp.dnsmasq_leases.clone(),
        DhcpBackend::Isc => cfg.dhcp.isc_leases.clone(),
        DhcpBackend::Kea => cfg.dhcp.kea_leases4.clone(),
    };
    let candidates = import.dhcp4.iter().filter(|l| l.expires_at > now).count()
        + import.dhcp6.iter().filter(|l| l.expires_at > now).count();
    if candidates == 0 {
        return Ok(ImportResult {
            backend: svc.to_owned(),
            imported: 0,
            skipped: import.dhcp4.len() + import.dhcp6.len(),
        });
    }
    configctl.run(&stop).await?;
    let merged = (|| -> Result<(usize, usize), GuestdError> {
        let existing = read_opt(&path)?.unwrap_or_default();
        let mut history = String::new();
        if backend == DhcpBackend::Kea {
            for p in kea_companions(&path) {
                if let Some(t) = read_opt(&p)? {
                    history.push_str(&t);
                    if !history.ends_with('\n') {
                        history.push('\n');
                    }
                }
            }
        }
        let (content, imported, skipped) =
            merge_import(backend, &existing, &history, import, cfg, now);
        if let Some(c) = content {
            crate::apply::atomic_write(&path, c.as_bytes(), 0o644)?;
        }
        Ok((imported, skipped))
    })();
    let started = configctl.run(&start).await;
    let (imported, skipped) = merged?;
    started?;
    Ok(ImportResult {
        backend: svc.to_owned(),
        imported,
        skipped,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configctl::Allowlist;
    use crate::sys::CmdOutput;
    use crate::sys::fake::{FakeClock, FakeRunner};

    fn cfg() -> GuestdConfig {
        GuestdConfig::from_toml(
            "[[network]]\nname = \"LAN\"\ninterface = \"lan\"\nsubnets = [\"192.168.1.0/24\", \"fd00:1::/64\"]\n",
        )
        .expect("cfg")
    }

    const DNSMASQ: &str = "1765612800 02:00:00:00:00:01 192.168.1.100 pc 01:02:00:00:00:00:01\n\
0 02:00:00:00:00:02 192.168.1.101 * *\n\
bogus line\n\
duid 00:01:00:01:2c:00:00:00:02:00:00:00:00:fe\n\
1765612800 12345 fd00:1::100 * 00:04:aa:bb\n";

    #[test]
    fn dnsmasq_and_dates() {
        let c = cfg();
        let net = |ip: IpAddr| c.network_of(ip);
        let (v4, v6) = parse_dnsmasq(DNSMASQ, &net);
        assert_eq!(v4.len(), 2);
        assert_eq!(v4[0].client_id.as_deref(), Some("01020000000001"));
        assert_eq!(v4[0].network, "LAN");
        assert_eq!(v4[1].expires_at, NEVER);
        assert_eq!(v4[1].hostname, None);
        assert_eq!(v6[0].iaid, 12345);
        assert_eq!(v6[0].duid, "0004aabb");
        let t = parse_isc_date("4 2026/12/17 12:00:00;").expect("date");
        assert_eq!(t, UtcTimestamp::from_secs(1_797_508_800));
        assert_eq!(format_isc_date(t), "4 2026/12/17 12:00:00");
        assert_eq!(parse_isc_date("never;"), Some(NEVER));
        assert_eq!(
            parse_isc_date("epoch 1765612800; # x"),
            Some(UtcTimestamp::from_secs(1_765_612_800))
        );
        assert_eq!(format_isc_date(NEVER), "never");
        assert_eq!(
            NEVER.as_millis(),
            253_402_300_799_000,
            "9999-12-31T23:59:59Z"
        );
        for bad in [
            "4 2026/13/01 00:00:00",
            "4 2026/12/01",
            "x",
            "4 2026/12/01 1:2",
        ] {
            assert!(parse_isc_date(bad).is_none(), "{bad}");
        }
        assert_eq!(
            decode_isc_string(r#"\001\002ab\"\\"#),
            vec![1, 2, b'a', b'b', b'"', b'\\']
        );
    }

    const ISC4: &str = r#"# The format of this file is documented in the dhcpd.leases(5) manual page.
lease 192.168.1.100 {
  starts 4 2026/12/17 10:00:00;
  ends 4 2026/12/17 12:00:00;
  binding state active;
  next binding state free;
  hardware ethernet 02:00:00:00:00:01;
  uid "\001\002\000\000\000\000\001";
  client-hostname "pc";
}
lease 192.168.1.101 {
  ends 4 2026/12/17 12:00:00;
  binding state free;
  hardware ethernet 02:00:00:00:00:02;
}
lease 192.168.1.100 {
  ends 4 2026/12/17 13:00:00;
  binding state active;
  hardware ethernet 02:00:00:00:00:01;
}
lease bad {
}
"#;

    const ISC6: &str = r#"ia-na "\000\000\0009\000\001\000\001,\000\000\000\002\000\000\000\000\376" {
  cltt 4 2026/12/17 10:00:00;
  iaaddr fd00:1::100 {
    binding state active;
    preferred-life 375;
    max-life 600;
    ends 4 2026/12/17 12:00:00;
  }
}
ia-na "\000\000\000\001\000\004\252\273" {
  iaaddr fd00:1::200 {
    binding state expired;
    ends 4 2026/12/17 12:00:00;
  }
}
"#;

    #[test]
    fn isc_parsers() {
        let c = cfg();
        let net = |ip: IpAddr| c.network_of(ip);
        let v4 = parse_isc4(ISC4, &net);
        assert_eq!(v4.len(), 1);
        assert_eq!(
            v4[0].expires_at,
            parse_isc_date("4 2026/12/17 13:00:00").expect("d")
        );
        assert_eq!(v4[0].hostname, None, "the last block wins");
        let v4_first = parse_isc4(&ISC4[..ISC4.find("lease 192.168.1.101").expect("x")], &net);
        assert_eq!(v4_first[0].client_id.as_deref(), Some("01020000000001"));
        assert_eq!(v4_first[0].hostname.as_deref(), Some("pc"));
        let v6 = parse_isc6(ISC6, &net);
        assert_eq!(v6.len(), 1);
        assert_eq!(v6[0].iaid, 57);
        assert_eq!(v6[0].duid, "000100012c00000002000000".to_owned() + "00fe");
        assert_eq!(v6[0].network, "LAN");
    }

    const KEA4: &str = "address,hwaddr,client_id,valid_lifetime,expire,subnet_id,fqdn_fwd,fqdn_rev,hostname,state,user_context,pool_id\n\
192.168.1.100,02:00:00:00:00:01,01:02:00:00:00:00:01,3600,1765612800,1,0,0,pc,0,,0\n\
192.168.1.101,02:00:00:00:00:02,,3600,1765612800,1,0,0,,0,,0\n\
192.168.1.101,02:00:00:00:00:02,,0,1765612800,1,0,0,,0,,0\n\
192.168.1.102,02:00:00:00:00:03,,3600,1765612800,1,0,0,,1,,0\n";
    const KEA6: &str = "address,duid,valid_lifetime,expire,subnet_id,pref_lifetime,lease_type,iaid,prefix_len,fqdn_fwd,fqdn_rev,hostname,hwaddr,state,user_context,hwtype,hwaddr_source,pool_id\n\
fd00:1::100,00:01:00:01:aa,3600,1765612800,1,1800,0,7,128,0,0,,,0,,1,0,0\n\
fd00:1:0:1::,00:01:00:01:aa,3600,1765612800,1,1800,2,8,56,0,0,,,0,,1,0,0\n";

    #[test]
    fn kea_parsers() {
        let c = cfg();
        let net = |ip: IpAddr| c.network_of(ip);
        let v4 = parse_kea4(KEA4, &net);
        assert_eq!(v4.len(), 1);
        assert_eq!(v4[0].hostname.as_deref(), Some("pc"));
        assert_eq!(v4[0].client_id.as_deref(), Some("01020000000001"));
        let v6 = parse_kea6(KEA6, &net);
        assert_eq!(v6.len(), 1);
        assert_eq!(v6[0].iaid, 7);
        assert!(parse_kea4("", &net).is_empty());
    }

    #[test]
    fn static_maps_wan_ids() {
        let c = cfg();
        let xml = r#"<opnsense>
  <dhcpd><lan>
    <staticmap><mac>02:00:00:00:00:10</mac><ipaddr>192.168.1.10</ipaddr><hostname>laptop</hostname></staticmap>
    <staticmap><mac>bad</mac><ipaddr>192.168.1.11</ipaddr></staticmap>
  </lan></dhcpd>
  <dhcpdv6><lan><staticmap><duid>00:01:aa</duid><ipaddrv6>fd00:1::10</ipaddrv6><hostname>laptop</hostname></staticmap></lan></dhcpdv6>
  <dnsmasq><hosts uuid="1"><host>tv</host><ip>192.168.1.20</ip><hwaddr>02:00:00:00:00:20</hwaddr></hosts></dnsmasq>
  <OPNsense><Kea><dhcp4><reservations><reservation uuid="2"><hw_address>02:00:00:00:00:30</hw_address><ip_address>192.168.1.30</ip_address><hostname>nas</hostname></reservation></reservations></dhcp4></Kea></OPNsense>
</opnsense>"#;
        let maps = parse_static_maps(xml, &c).expect("maps");
        assert_eq!(maps.len(), 3);
        assert_eq!(maps[0].network, "LAN");
        assert_eq!(maps[0].reservation.duid.as_deref(), Some("0001aa"));
        assert_eq!(
            maps[0].reservation.ipv6,
            Some("fd00:1::10".parse().expect("ip"))
        );
        assert_eq!(maps[1].reservation.hostname.as_deref(), Some("tv"));
        assert_eq!(
            maps[2].reservation.ip,
            "192.168.1.30".parse::<Ipv4Addr>().expect("ip")
        );
        assert!(parse_static_maps("<x", &c).is_err());
        assert_eq!(
            parse_dhclient_client_id("lease {\n  option dhcp-client-identifier 1:2:0:0:0:0:1;\n}\nlease {\n  option dhcp-client-identifier 1:aa:bb:cc:dd:ee:ff;\n}\n").as_deref(),
            Some("01aabbccddeeff")
        );
        assert_eq!(parse_dhclient_client_id("nothing"), None);
        assert_eq!(
            parse_dhcp6c_duid(&[4, 0, 0, 1, 0xaa, 0xbb, 9]).as_deref(),
            Some("0001aabb")
        );
        assert_eq!(parse_dhcp6c_duid(&[9, 0, 1]), None);
        assert_eq!(parse_dhcp6c_duid(&[0, 0]), None);
        assert_eq!(parse_dhcp6c_duid(&[]), None);
    }

    /// The controller-rendered interfaces name the protected networks
    /// (live OPNsense 26.7: guestd.toml has no `[[network]]`, so every
    /// lease was on network "unknown" and no client could be enrolled).
    #[test]
    fn leases_take_their_network_from_config_xml_without_network_entries() {
        const XML: &str = "<opnsense><interfaces>\
<wan><if>vtnet0</if><descr>WAN</descr><ipaddr>198.51.100.10</ipaddr><subnet>24</subnet></wan>\
<lan><enable>1</enable><if>vtnet1</if><descr>LAN</descr><ipaddr>192.168.1.1</ipaddr><subnet>24</subnet>\
<ipaddrv6>fd00:1::1</ipaddrv6><subnetv6>64</subnetv6></lan>\
<opt1><enable>1</enable><if>vtnet2</if><descr>MGMT</descr><ipaddr>10.255.253.2</ipaddr><subnet>30</subnet></opt1>\
<opt2><enable>1</enable><if>vlan0.20</if><descr>IoT</descr><ipaddr>10.20.0.1</ipaddr><subnet>24</subnet><ipaddrv6>track6</ipaddrv6></opt2>\
<opt3><if>vtnet3</if><descr>LAN trunk</descr></opt3>\
<opt4><if>vtnet4</if><descr>Off</descr><ipaddr>10.40.0.1</ipaddr><subnet>24</subnet></opt4>\
<opt5><enable>1</enable><if>vtnet5</if><descr>Dynamic</descr><ipaddr>dhcp</ipaddr></opt5>\
<opt6><enable>1</enable><if>vtnet6</if><descr>MGMT</descr><ipaddr>10.60.0.1</ipaddr><subnet>24</subnet></opt6>\
</interfaces></opnsense>";
        let mgmt: IpAddr = "10.255.253.2".parse().expect("ip");
        let nets = networks_from_config_xml(XML, mgmt).expect("nets");
        let names: Vec<(&str, &str)> = nets
            .iter()
            .map(|n| (n.name.as_str(), n.interface.as_str()))
            .collect();
        // The management interface is recognised by guestd's own address,
        // not by its description: a user network called "MGMT" stays.
        assert_eq!(
            names,
            [("LAN", "lan"), ("IoT", "opt2"), ("MGMT", "opt6")],
            "management, trunk, disabled and address-less interfaces are skipped"
        );
        assert_eq!(
            nets[0].subnets,
            [
                "192.168.1.0/24".parse::<ipnet::IpNet>().expect("n"),
                "fd00:1::/64".parse().expect("n")
            ]
        );
        assert_eq!(nets[1].subnets.len(), 1, "track6 has no static prefix");
        let ifs = protected_interfaces(XML, mgmt).expect("ifs");
        assert_eq!(
            ifs[0].addrs,
            [
                "192.168.1.1".parse::<IpAddr>().expect("a"),
                "fd00:1::1".parse().expect("a")
            ]
        );
        assert_eq!(ifs[1].addrs, ["10.20.0.1".parse::<IpAddr>().expect("a")]);
        assert!(
            networks_from_config_xml("<opnsense/>", mgmt)
                .expect("none")
                .is_empty()
        );
        assert!(networks_from_config_xml("<opnsense", mgmt).is_err());

        let dir = tempfile::tempdir().expect("tmp");
        let mut c = GuestdConfig::default();
        assert!(c.networks.is_empty());
        c.dhcp.backend = DhcpBackend::Dnsmasq;
        c.dhcp.dnsmasq_leases = dir.path().join("dnsmasq.leases");
        c.dhcp.dhclient_dir = dir.path().to_path_buf();
        c.dhcp.dhcp6c_duid = dir.path().join("duid");
        c.paths.config_xml = dir.path().join("config.xml");
        std::fs::write(&c.dhcp.dnsmasq_leases, DNSMASQ).expect("w");
        let l = read_leases(&c, UtcTimestamp(1)).expect("leases");
        assert!(
            l.dhcp4.iter().all(|l| l.network == "unknown"),
            "no source: {l:?}"
        );
        std::fs::write(&c.paths.config_xml, XML).expect("w");
        let l = read_leases(&c, UtcTimestamp(1)).expect("leases");
        assert!(
            !l.dhcp4.is_empty() && l.dhcp4.iter().all(|l| l.network == "LAN"),
            "{l:?}"
        );
        // Configured [[network]] entries take precedence.
        let mut named = cfg();
        named.networks[0].name = "Office".into();
        assert_eq!(with_networks(&named, Some(XML)).networks[0].name, "Office");
        assert_eq!(with_networks(&c, Some("<opnsense")).networks.len(), 0);
    }

    #[test]
    fn read_and_watch_leases() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut c = cfg();
        c.dhcp.dnsmasq_leases = dir.path().join("dnsmasq.leases");
        c.dhcp.dhclient_dir = dir.path().to_path_buf();
        c.dhcp.dhcp6c_duid = dir.path().join("duid");
        c.paths.config_xml = dir.path().join("config.xml");
        let l = read_leases(&c, UtcTimestamp(1)).expect("empty");
        assert!(l.dhcp4.is_empty() && l.static_maps.is_empty() && l.wan_duid.is_none());
        std::fs::write(&c.dhcp.dnsmasq_leases, DNSMASQ).expect("w");
        std::fs::write(
            dir.path().join("dhclient.leases.vtnet0"),
            "option dhcp-client-identifier 1:2:3:4:5:6:7;\n",
        )
        .expect("w");
        std::fs::write(&c.dhcp.dhcp6c_duid, [2u8, 0, 0xab, 0xcd]).expect("w");
        std::fs::write(&c.paths.config_xml, "<opnsense/>").expect("w");
        let l = read_leases(&c, UtcTimestamp(1)).expect("leases");
        assert_eq!(l.dhcp4.len(), 2);
        assert_eq!(l.wan_client_id.as_deref(), Some("01020304050607"));
        assert_eq!(l.wan_duid.as_deref(), Some("abcd"));
        for (backend, p4, p6, t4, t6) in [
            (DhcpBackend::Isc, "isc4", "isc6", ISC4, ISC6),
            (DhcpBackend::Kea, "kea4", "kea6", KEA4, KEA6),
        ] {
            let mut c2 = c.clone();
            c2.dhcp.backend = backend;
            c2.dhcp.isc_leases = dir.path().join(p4);
            c2.dhcp.isc_leases6 = dir.path().join(p6);
            c2.dhcp.kea_leases4 = dir.path().join(p4);
            c2.dhcp.kea_leases6 = dir.path().join(p6);
            std::fs::write(dir.path().join(p4), t4).expect("w");
            std::fs::write(dir.path().join(p6), t6).expect("w");
            let l = read_leases(&c2, UtcTimestamp(1)).expect("leases");
            assert_eq!((l.dhcp4.len(), l.dhcp6.len()), (1, 1), "{backend:?}");
        }

        let clock = Arc::new(FakeClock::at(5));
        let log = NdjsonLog::new(&dir.path().join("lease.ndjson"));
        let mut w = LeaseWatcher::new(Arc::new(c.clone()), clock, log);
        assert_eq!(w.tick().expect("tick"), 3);
        assert_eq!(w.tick().expect("tick"), 0);
        std::fs::write(
            &c.dhcp.dnsmasq_leases,
            "1765612900 02:00:00:00:00:01 192.168.1.100 pc2 *\n",
        )
        .expect("w");
        assert_eq!(w.tick().expect("tick"), 3, "change + 2 removes");
        assert!(format!("{w:?}").contains("LeaseWatcher"));
    }

    #[test]
    fn diff_ops() {
        let c = cfg();
        let net = |ip: IpAddr| c.network_of(ip);
        let (v4, v6) = parse_dnsmasq(DNSMASQ, &net);
        let a = Leases {
            dhcp4: v4.clone(),
            dhcp6: v6.clone(),
            ..Leases::default()
        };
        let mut b = a.clone();
        b.dhcp4[0].expires_at = UtcTimestamp(9);
        b.dhcp6[0].expires_at = UtcTimestamp(9);
        let ops: Vec<String> = diff_leases(&a, &b, UtcTimestamp(1))
            .into_iter()
            .map(|c| c.op)
            .collect();
        assert_eq!(ops, vec!["renew", "renew"]);
        b.dhcp6[0].iaid = 1;
        assert_eq!(diff_leases(&a, &b, UtcTimestamp(1))[1].op, "change");
        let ops: Vec<String> = diff_leases(&b, &Leases::default(), UtcTimestamp(1))
            .into_iter()
            .map(|c| c.op)
            .collect();
        assert_eq!(ops, vec!["remove", "remove", "remove"]);
    }

    fn import_set() -> Leases {
        Leases {
            dhcp4: vec![
                Lease4 {
                    network: "LAN".into(),
                    mac: "02:00:00:00:00:09".parse().expect("m"),
                    ip: "192.168.1.150".parse().expect("ip"),
                    hostname: Some("new,host".into()),
                    client_id: Some("01aa".into()),
                    expires_at: UtcTimestamp::from_secs(2_000_000_000),
                },
                Lease4 {
                    network: "LAN".into(),
                    mac: "02:00:00:00:00:01".parse().expect("m"),
                    ip: "192.168.1.100".parse().expect("ip"),
                    hostname: None,
                    client_id: None,
                    expires_at: UtcTimestamp::from_secs(2_000_000_000),
                },
                Lease4 {
                    network: "LAN".into(),
                    mac: "02:00:00:00:00:08".parse().expect("m"),
                    ip: "192.168.1.151".parse().expect("ip"),
                    hostname: None,
                    client_id: None,
                    expires_at: UtcTimestamp(1),
                },
            ],
            dhcp6: vec![Lease6 {
                network: "LAN".into(),
                duid: "0001aa".into(),
                iaid: 3,
                ip: "fd00:1::150".parse().expect("ip"),
                expires_at: UtcTimestamp::from_secs(2_000_000_000),
            }],
            ..Leases::default()
        }
    }

    #[test]
    fn import_rendering_per_backend() {
        let c = cfg();
        let now = UtcTimestamp::from_secs(1_765_600_000);
        let (out, imp, skip) =
            merge_import(DhcpBackend::Dnsmasq, DNSMASQ, "", &import_set(), &c, now);
        let out = out.expect("changed");
        assert_eq!((imp, skip), (2, 2));
        let duid_pos = out.find("duid ").expect("duid");
        assert!(out.find("192.168.1.150").expect("v4") < duid_pos);
        assert!(out.find("fd00:1::150").expect("v6") > duid_pos);
        assert!(out.contains("2000000000 02:00:00:00:00:09 192.168.1.150 newhost 01:aa"));
        assert!(out.contains("2000000000 3 fd00:1::150 * 00:01:aa"));
        // No server DUID line: v6 skipped.
        let (out, imp, skip) = merge_import(DhcpBackend::Dnsmasq, "", "", &import_set(), &c, now);
        assert!(out.expect("v4").contains("192.168.1.100"));
        assert_eq!((imp, skip), (2, 2));
        let (out, imp, skip) = merge_import(DhcpBackend::Isc, ISC4, "", &import_set(), &c, now);
        let out = out.expect("isc");
        assert_eq!((imp, skip), (1, 3));
        assert!(out.contains("lease 192.168.1.150 {\n  starts "));
        assert!(out.contains("client-hostname \"newhost\";"));
        assert_eq!(parse_isc4(&out, &|ip| c.network_of(ip)).len(), 2);
        let (out, imp, skip) = merge_import(DhcpBackend::Kea, KEA4, "", &import_set(), &c, now);
        let out = out.expect("kea");
        assert_eq!((imp, skip), (1, 3));
        assert!(out.contains("192.168.1.150,02:00:00:00:00:09,01:aa,"));
        assert!(out.contains(",newhost,0,,0"));
        assert_eq!(parse_kea4(&out, &|ip| c.network_of(ip)).len(), 2);
        let (out, imp, _) = merge_import(DhcpBackend::Kea, "", "", &import_set(), &c, now);
        assert!(out.is_none() && imp == 0, "no subnet id known");
        let (out, _, _) = merge_import(DhcpBackend::Isc, "", "", &Leases::default(), &c, now);
        assert!(out.is_none());
    }

    /// Runner that grants a lease (appends to the lease file) while the
    /// `stop` action runs, as a daemon would just before stopping.
    struct GrantOnStop {
        inner: FakeRunner,
        file: PathBuf,
        line: String,
    }

    #[async_trait::async_trait]
    impl crate::sys::CommandRunner for GrantOnStop {
        async fn run(&self, cmd: &crate::sys::Cmd) -> Result<CmdOutput, crate::sys::SysError> {
            if cmd.args.last().map(String::as_str) == Some("stop") {
                let mut t = std::fs::read_to_string(&self.file).unwrap_or_default();
                t.push_str(&self.line);
                std::fs::write(&self.file, t).expect("grant");
            }
            self.inner.run(cmd).await
        }
    }

    #[tokio::test]
    async fn import_reads_after_stop_and_honours_kea_companions() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut c = cfg();
        c.dhcp.backend = DhcpBackend::Kea;
        c.dhcp.kea_leases4 = dir.path().join("kea-leases4.csv");
        // The main file is fresh after an LFC run: header only. The
        // subnet id and an existing lease for .100 are in `.2`.
        let header = KEA4.lines().next().expect("header");
        std::fs::write(&c.dhcp.kea_leases4, format!("{header}\n")).expect("w");
        std::fs::write(kea_companions(&c.dhcp.kea_leases4)[0].clone(), KEA4).expect("w2");
        let granted = "192.168.1.120,02:00:00:00:00:20,,3600,2000000000,1,0,0,,0,,0\n".to_owned();
        let inner = FakeRunner::new();
        inner.on(&["/usr/local/sbin/configctl"], CmdOutput::ok("OK"));
        let runner = Arc::new(GrantOnStop {
            inner,
            file: c.dhcp.kea_leases4.clone(),
            line: granted.clone(),
        });
        let mut al = Allowlist::default();
        al.parse_file("kea", "[stop]\n[start]\n");
        let cc = Configctl::new(runner.clone(), "/usr/local/sbin/configctl", dir.path(), al);
        let r = import_leases(
            &c,
            &cc,
            &import_set(),
            UtcTimestamp::from_secs(1_765_600_000),
        )
        .await
        .expect("import");
        // .150 imported (subnet id from .2); .100 exists in .2; .151 expired; v6 not supported.
        assert_eq!((r.imported, r.skipped), (1, 3));
        let out = std::fs::read_to_string(&c.dhcp.kea_leases4).expect("r");
        assert!(
            out.contains(granted.trim_end()),
            "lease granted before the stop is kept: {out}"
        );
        assert!(out.contains("192.168.1.150,02:00:00:00:00:09"));
        assert!(
            !out.contains("192.168.1.100"),
            "not duplicated from the companion"
        );
        assert_eq!(
            runner.inner.call_lines(),
            vec![
                "/usr/local/sbin/configctl kea stop",
                "/usr/local/sbin/configctl kea start"
            ]
        );
        let names: Vec<String> = kea_companions(Path::new("/var/db/kea/kea-leases4.csv"))
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        assert_eq!(
            names,
            vec![
                "/var/db/kea/kea-leases4.csv.2",
                "/var/db/kea/kea-leases4.csv.1",
                "/var/db/kea/kea-leases4.csv.completed"
            ]
        );
        // A failing write still restarts the service.
        std::fs::remove_file(&c.dhcp.kea_leases4).expect("rm");
        c.dhcp.kea_leases4 = dir.path().join("missing-dir/kea-leases4.csv");
        std::fs::create_dir(dir.path().join("missing-dir")).expect("mkdir");
        std::fs::write(&c.dhcp.kea_leases4, KEA4).expect("w");
        let ro = dir.path().join("missing-dir");
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o500)).expect("chmod");
        runner.inner.clear_calls();
        let res = import_leases(
            &c,
            &cc,
            &import_set(),
            UtcTimestamp::from_secs(1_765_600_000),
        )
        .await;
        std::fs::set_permissions(&ro, std::fs::Permissions::from_mode(0o700)).expect("chmod");
        if res.is_err() {
            // Not running as root: the write failed; start still ran.
            assert_eq!(
                runner.inner.call_lines().last().map(String::as_str),
                Some("/usr/local/sbin/configctl kea start")
            );
        }
    }

    #[tokio::test]
    async fn import_runs_stop_write_start() {
        let dir = tempfile::tempdir().expect("tmp");
        let mut c = cfg();
        c.dhcp.dnsmasq_leases = dir.path().join("dnsmasq.leases");
        std::fs::write(&c.dhcp.dnsmasq_leases, DNSMASQ).expect("w");
        let runner = Arc::new(FakeRunner::new());
        runner.on(&["/usr/local/sbin/configctl"], CmdOutput::ok("OK"));
        let mut al = Allowlist::default();
        al.parse_file("dnsmasq", "[stop]\n[start]\n");
        let cc = Configctl::new(runner.clone(), "/usr/local/sbin/configctl", dir.path(), al);
        let r = import_leases(
            &c,
            &cc,
            &import_set(),
            UtcTimestamp::from_secs(1_765_600_000),
        )
        .await
        .expect("import");
        assert_eq!(r.imported, 2);
        assert_eq!(r.backend, "dnsmasq");
        assert_eq!(
            runner.call_lines(),
            vec![
                "/usr/local/sbin/configctl dnsmasq stop",
                "/usr/local/sbin/configctl dnsmasq start"
            ]
        );
        assert!(
            std::fs::read_to_string(&c.dhcp.dnsmasq_leases)
                .expect("r")
                .contains("192.168.1.150")
        );
        // Nothing importable: the service is not touched.
        runner.clear_calls();
        let r = import_leases(&c, &cc, &Leases::default(), UtcTimestamp(0))
            .await
            .expect("empty");
        assert_eq!((r.imported, r.skipped), (0, 0));
        assert!(runner.calls().is_empty());
        // Without the service actions the import is refused.
        let cc2 = Configctl::new(
            runner,
            "/usr/local/sbin/configctl",
            dir.path(),
            Allowlist::default(),
        );
        assert!(matches!(
            import_leases(&c, &cc2, &import_set(), UtcTimestamp(0)).await,
            Err(GuestdError::ActionRefused(_))
        ));
    }
}
