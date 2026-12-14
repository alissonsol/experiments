//! Requirements: NET-003, NET-005, FAIL-004
//!
//! Fallback WAN rendering (design 13.3): `br-wan` takes the guest's WAN
//! MAC and the WAN addressing of the configured mode:
//!
//! * DHCPv4 with the guest's client identifier (recorded from the guest
//!   lease snapshot) so the ISP sees the same client;
//! * static IPv4/IPv6;
//! * PPPoE through `pppd` (`ppp/vopnsense.peer`); the password is never in
//!   the peer file: the peer file references a root-only option file on
//!   tmpfs that the privileged helper writes at activation
//!   ([`render_pppoe_secret_options`]) and removes at deactivation;
//! * DHCPv6 prefix delegation with the guest's DUID
//!   (`DUIDType=`/`DUIDRawData=`) and IAID ([`GUEST_DHCP6_IAID`]), so the
//!   ISP sees the same (DUID, IAID) binding and keeps the prefix.
//!
//! A WAN VLAN puts the addressing on `br-wan.<vid>`.

use crate::dnsmasq::normalize_hex_id;
use crate::error::{NetworkError, Result};
use crate::files::{GENERATED_HEADER, RenderedFile};
use crate::host_topology::networkd_file;
use crate::model::{BR_WAN, PPP_IFNAME, PPP_PEER_PATH, PPP_SECRET_OPTS_PATH, WanIfaces, wan_ifaces};
use crate::networkd::UnitFile;
use crate::vlan::vlan_netdev;
use std::path::PathBuf;
use vop_contracts::guest::Leases;
use vop_domain::Secret;
use vop_domain::config::{DesiredConfig, Wan6, WanMode};
use vop_domain::network::MacAddr;

/// IAID of the guest's IA_PD / IA_NA. OPNsense's `dhcp6c` configuration
/// (generated from the `config.xml` that `vop-opnsense` renders) uses
/// `id-assoc pd 0` / `id-assoc na 0`; the ISP binds the delegated prefix
/// to (DUID, IAID), so the fallback must send the same IAID, not
/// systemd-networkd's default (a hash of the interface name).
pub const GUEST_DHCP6_IAID: u32 = 0;

/// Default PPPoE MTU/MRU.
pub const PPPOE_MTU: u16 = 1492;

/// A DHCP unique identifier split into type and raw data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Duid {
    /// DUID type (first two octets).
    pub kind: u16,
    /// Remaining octets, colon-separated lowercase hex.
    pub raw: String,
}

impl Duid {
    /// Parses a hexadecimal DUID (3–130 octets).
    pub fn parse(hex: &str) -> Option<Duid> {
        let norm = normalize_hex_id(hex)?;
        let octets: Vec<&str> = norm.split(':').collect();
        if octets.len() < 3 {
            return None;
        }
        let kind = u16::from_str_radix(&format!("{}{}", octets[0], octets[1]), 16).ok()?;
        Some(Duid {
            kind,
            raw: octets[2..].join(":"),
        })
    }
}

/// How the fallback DHCPv4 client identifies itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClientIdentity {
    /// Client identifier `01:<MAC>` (FreeBSD `dhclient` default) — with
    /// the guest MAC on `br-wan` it is identical to the guest's.
    Mac,
    /// RFC 4361 identifier (`ff` + IAID + DUID).
    Duid {
        /// IAID.
        iaid: u32,
        /// DUID.
        duid: Duid,
    },
}

/// The WAN identity reused by the fallback.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanIdentity {
    /// DHCPv4 client identity.
    pub client: ClientIdentity,
    /// DHCPv6 DUID (from the guest snapshot).
    pub duid: Option<Duid>,
    /// Identity aspects that cannot be reproduced (disclosed).
    pub limitations: Vec<String>,
}

/// Derives the WAN identity from the guest lease snapshot and the
/// configuration.
pub fn wan_identity(cfg: &DesiredConfig, leases: &Leases, wan_mac: MacAddr) -> WanIdentity {
    let mut limitations = Vec::new();
    let mac_id = format!("01:{wan_mac}");
    let client = match (&cfg.wan.mode4, leases.wan_client_id.as_deref().and_then(normalize_hex_id)) {
        (WanMode::Dhcp4 { .. }, Some(id)) if id == mac_id => ClientIdentity::Mac,
        (WanMode::Dhcp4 { .. }, Some(id)) if id.starts_with("ff:") => {
            let parts: Vec<&str> = id.split(':').collect();
            let parsed = if parts.len() >= 8 {
                let iaid = u32::from_str_radix(&parts[1..5].concat(), 16).ok();
                iaid.zip(Duid::parse(&parts[5..].join(":")))
            } else {
                None
            };
            match parsed {
                Some((iaid, duid)) => ClientIdentity::Duid { iaid, duid },
                None => {
                    limitations.push("the guest's DHCPv4 client identifier could not be parsed; the fallback uses 01:<MAC>".into());
                    ClientIdentity::Mac
                }
            }
        }
        (WanMode::Dhcp4 { client_id }, other) => {
            if other.is_some() || client_id.is_some() {
                limitations.push(
                    "the configured DHCPv4 client identifier is not reproducible by systemd-networkd; the fallback sends 01:<MAC>"
                        .into(),
                );
            }
            ClientIdentity::Mac
        }
        _ => ClientIdentity::Mac,
    };
    let duid = match (&cfg.wan.v6, leases.wan_duid.as_deref()) {
        (Wan6::Dhcp6Pd { .. }, Some(d)) => {
            let parsed = Duid::parse(d);
            if parsed.is_none() {
                limitations.push("the guest's DHCPv6 DUID is invalid; the delegated prefix may change in fail-open".into());
            }
            parsed
        }
        (Wan6::Dhcp6Pd { .. }, None) => {
            limitations.push("no guest DHCPv6 DUID recorded yet; the delegated prefix may change in fail-open".into());
            None
        }
        _ => None,
    };
    WanIdentity { client, duid, limitations }
}

fn add_dhcp6(u: &mut UnitFile, cfg: &DesiredConfig, id: &WanIdentity) {
    if let Wan6::Dhcp6Pd { prefix_len, request_na } = cfg.wan.v6 {
        u.section("IPv6AcceptRA").set("UseDNS", "yes").set("DHCPv6Client", "always");
        let s = u.section("DHCPv6");
        s.set("PrefixDelegationHint", format!("::/{prefix_len}"))
            .set("UseDelegatedPrefix", "yes")
            .set("UseAddress", if request_na { "yes" } else { "no" })
            .set("UseDNS", "yes")
            .set("WithoutRA", "solicit")
            .set("IAID", GUEST_DHCP6_IAID.to_string());
        if let Some(d) = &id.duid {
            s.set("DUIDType", d.kind.to_string()).set("DUIDRawData", d.raw.clone());
        }
    }
}

fn dhcp_mode(v4: bool, v6: bool) -> &'static str {
    match (v4, v6) {
        (true, true) => "yes",
        (true, false) => "ipv4",
        (false, true) => "ipv6",
        (false, false) => "no",
    }
}

/// `.network` for the layer-3 WAN interface (`br-wan`, `br-wan.<vid>` or
/// the PPPoE link), with addressing per mode.
fn wan_l3_network(cfg: &DesiredConfig, w: &WanIfaces, id: &WanIdentity, limitations: &mut Vec<String>) -> Result<UnitFile> {
    let mut u = UnitFile::new(format!("Fail-open WAN addressing on {} (design 13.3).", w.l3));
    u.section("Match").set("Name", w.l3.clone());
    u.section("Link").set("RequiredForOnline", "no");
    let v4_dhcp = matches!(cfg.wan.mode4, WanMode::Dhcp4 { .. });
    let v6_dhcp = matches!(cfg.wan.v6, Wan6::Dhcp6Pd { .. });
    let has_v6 = !matches!(cfg.wan.v6, Wan6::None);
    let s = u.section("Network");
    s.set("DHCP", dhcp_mode(v4_dhcp, v6_dhcp))
        .set("LinkLocalAddressing", if has_v6 { "ipv6" } else { "no" })
        .set("IPv6AcceptRA", if v6_dhcp { "yes" } else { "no" })
        .set("IPv6SendRA", "no")
        .set("LLDP", "no")
        .set("EmitLLDP", "no")
        .set("ConfigureWithoutCarrier", "yes");
    if w.pppoe {
        // pppd owns the IPv4 address and default route of the link.
        s.set("KeepConfiguration", "yes");
    }
    if let WanMode::Static4 { addr, gw } = &cfg.wan.mode4 {
        u.section("Address").set("Address", addr.to_string());
        u.section("Route").set("Gateway", gw.to_string());
    }
    if let Wan6::Static6 { addr, gw, .. } = &cfg.wan.v6 {
        u.section("Address").set("Address", addr.to_string());
        u.section("Route").set("Gateway", gw.to_string());
    }
    if v4_dhcp {
        let s = u.section("DHCPv4");
        s.set("UseDNS", "yes").set("UseRoutes", "yes").set("SendHostname", "no");
        match &id.client {
            ClientIdentity::Mac => {
                s.set("ClientIdentifier", "mac");
            }
            ClientIdentity::Duid { iaid, duid } => {
                s.set("ClientIdentifier", "duid")
                    .set("IAID", format!("0x{iaid:08x}"))
                    .set("DUIDType", duid.kind.to_string())
                    .set("DUIDRawData", duid.raw.clone());
            }
        }
        for o in &cfg.wan.custom_dhcp_options {
            let printable = !o.value.is_empty() && o.value.chars().all(|c| c.is_ascii_graphic());
            match (o.code, printable) {
                (60, true) => {
                    s.set("VendorClassIdentifier", o.value.clone());
                }
                (77, true) => {
                    s.set("UserClass", o.value.clone());
                }
                (code, true) if !matches!(code, 0 | 1 | 3 | 6 | 12 | 50 | 51 | 53 | 54 | 55 | 61 | 255) => {
                    s.set("SendOption", format!("{code}:string:{}", o.value));
                }
                (code, _) => limitations.push(format!(
                    "custom DHCPv4 option {code} is not reproduced by the fallback DHCP client"
                )),
            }
        }
    }
    add_dhcp6(&mut u, cfg, id);
    Ok(u)
}

/// systemd-networkd files of the fallback WAN.
pub fn render_wan_networkd(
    cfg: &DesiredConfig,
    id: &WanIdentity,
    wan_mac: MacAddr,
    limitations: &mut Vec<String>,
) -> Result<Vec<RenderedFile>> {
    if !wan_mac.is_valid_unicast() {
        return Err(NetworkError::invalid("wan_mac", "must be a unicast MAC"));
    }
    let w = wan_ifaces(cfg);
    let mut files = Vec::new();
    // br-wan replacement: guest WAN MAC (gateway/ISP identity).
    let separate_l3 = w.l3 != BR_WAN;
    if separate_l3 {
        let mut u = UnitFile::new("Fail-open br-wan: guest WAN MAC; carries the WAN VLAN or PPPoE session (design 13.3).");
        u.section("Match").set("Name", BR_WAN);
        u.section("Link").set("MACAddress", wan_mac.to_string()).set("RequiredForOnline", "no");
        let s = u.section("Network");
        if let Some(vid) = cfg.wan.vlan {
            s.set("VLAN", format!("{BR_WAN}.{vid}"));
        }
        s.set("DHCP", "no")
            .set("LinkLocalAddressing", "no")
            .set("IPv6AcceptRA", "no")
            .set("IPv6SendRA", "no")
            .set("ConfigureWithoutCarrier", "yes");
        files.push(networkd_file("br-wan.network", &u)?);
        if let Some(vid) = cfg.wan.vlan {
            let n = vlan_netdev(&w.link, vid, wan_mac, "Fail-open WAN VLAN device (NET-003).")?;
            files.push(networkd_file(&format!("{}.netdev", w.link), &n)?);
            if w.pppoe {
                let mut u = UnitFile::new("Fail-open WAN VLAN link carrying the PPPoE session.");
                u.section("Match").set("Name", w.link.clone());
                u.section("Link").set("RequiredForOnline", "no");
                u.section("Network")
                    .set("DHCP", "no")
                    .set("LinkLocalAddressing", "no")
                    .set("IPv6AcceptRA", "no")
                    .set("ConfigureWithoutCarrier", "yes");
                files.push(networkd_file(&format!("{}.network", w.link), &u)?);
            }
        }
    }
    let mut l3 = wan_l3_network(cfg, &w, id, limitations)?;
    if !separate_l3 {
        // The addressing lives on br-wan itself: add the MAC there.
        if let Some(link) = l3.sections.iter_mut().find(|s| s.name == "Link") {
            link.entries.insert(0, ("MACAddress".into(), wan_mac.to_string()));
        }
        files.push(networkd_file("br-wan.network", &l3)?);
    } else {
        files.push(networkd_file(&format!("{}.network", w.l3), &l3)?);
    }
    Ok(files)
}

fn quote_ppp(field: &str, s: &str) -> Result<String> {
    if s.is_empty() || s.len() > 255 || s.chars().any(char::is_control) {
        return Err(NetworkError::invalid(field, "must be 1-255 characters without control characters"));
    }
    Ok(format!("\"{}\"", s.replace('\\', "\\\\").replace('"', "\\\"")))
}

/// The pppd peer file (`/etc/ppp/peers/vopnsense`). The password is not
/// in it: `file` points at [`PPP_SECRET_OPTS_PATH`].
pub fn render_ppp_peer(cfg: &DesiredConfig) -> Result<Option<RenderedFile>> {
    let WanMode::Pppoe { user, service, .. } = &cfg.wan.mode4 else {
        return Ok(None);
    };
    let w = wan_ifaces(cfg);
    let mtu = cfg.wan.mtu.unwrap_or(PPPOE_MTU).min(PPPOE_MTU);
    let mut o = String::new();
    o.push_str(GENERATED_HEADER);
    o.push_str("\n# Fail-open PPPoE session (design 13.3). The password is read from a root-only tmpfs file.\n");
    o.push_str("plugin pppoe.so\n");
    o.push_str(&format!("nic-{}\n", w.link));
    if let Some(svc) = service {
        o.push_str(&format!("rp_pppoe_service {}\n", quote_ppp("wan.mode4.service", svc)?));
    }
    o.push_str(&format!("ifname {PPP_IFNAME}\n"));
    o.push_str(&format!("user {}\n", quote_ppp("wan.mode4.user", user)?));
    o.push_str(&format!("file {PPP_SECRET_OPTS_PATH}\n"));
    // `replacedefaultroute`: the WAN default route must win even when the
    // host already has one (e.g. a separate admin NIC); pppd restores the
    // previous route when the link goes down.
    o.push_str("noauth\nhide-password\nnoipdefault\ndefaultroute\nreplacedefaultroute\nusepeerdns\n");
    if !matches!(cfg.wan.v6, Wan6::None) {
        o.push_str("+ipv6\n");
    }
    o.push_str("persist\nmaxfail 0\nholdoff 5\nlcp-echo-interval 10\nlcp-echo-failure 3\n");
    o.push_str(&format!("mtu {mtu}\nmru {mtu}\n"));
    Ok(Some(RenderedFile::new("ppp/vopnsense.peer", Some(PathBuf::from(PPP_PEER_PATH)), 0o644, o)))
}

/// The root-only option file holding the PPPoE password, written by the
/// privileged helper at activation to [`PPP_SECRET_OPTS_PATH`] (mode
/// 0600) and removed at deactivation. The result stays wrapped in
/// [`Secret`] so it is never logged.
pub fn render_pppoe_secret_options(password: &Secret<String>) -> Result<Secret<String>> {
    let quoted = quote_ppp("pppoe password", password.expose())
        .map_err(|_| NetworkError::invalid("pppoe password", "must be 1-255 characters without control characters"))?;
    Ok(Secret::new(format!("password {quoted}\n")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{dual_stack, guest_wan_mac, leases, pppoe, static_wan};
    use vop_domain::config::DhcpOption;

    #[test]
    fn duid_parse() {
        let d = Duid::parse("00:01:00:01:2c:3d").expect("duid");
        assert_eq!(d, Duid { kind: 1, raw: "00:01:2c:3d".into() });
        assert_eq!(Duid::parse("0001"), None);
        assert_eq!(Duid::parse("xx"), None);
    }

    #[test]
    fn identity_variants() {
        let cfg = dual_stack();
        let id = wan_identity(&cfg, &leases(), guest_wan_mac());
        assert_eq!(id.client, ClientIdentity::Mac);
        assert_eq!(id.duid.as_ref().map(|d| d.kind), Some(1));
        assert!(id.limitations.is_empty());
        let mut l = leases();
        l.wan_client_id = Some("ff:00:00:00:01:00:02:00:00:ab:11:22".into());
        let id = wan_identity(&cfg, &l, guest_wan_mac());
        assert_eq!(id.client, ClientIdentity::Duid { iaid: 1, duid: Duid { kind: 2, raw: "00:00:ab:11:22".into() } });
        l.wan_client_id = Some("ff:00:00:00:01:00:02".into());
        let id = wan_identity(&cfg, &l, guest_wan_mac());
        assert_eq!(id.client, ClientIdentity::Mac);
        assert_eq!(id.limitations.len(), 1);
        l.wan_client_id = Some("00:61:62".into());
        l.wan_duid = Some("bogus".into());
        let id = wan_identity(&cfg, &l, guest_wan_mac());
        assert_eq!(id.client, ClientIdentity::Mac);
        assert_eq!(id.duid, None);
        assert_eq!(id.limitations.len(), 2);
        l.wan_duid = None;
        l.wan_client_id = None;
        let id = wan_identity(&cfg, &l, guest_wan_mac());
        assert!(id.limitations.iter().any(|x| x.contains("no guest DHCPv6 DUID")));
        let id = wan_identity(&pppoe(), &leases(), guest_wan_mac());
        assert_eq!(id.client, ClientIdentity::Mac);
        let id = wan_identity(&static_wan(), &leases(), guest_wan_mac());
        assert_eq!(id.duid, None);
    }

    #[test]
    fn dhcp_files_and_options() {
        let mut cfg = dual_stack();
        cfg.wan.custom_dhcp_options = vec![
            DhcpOption { code: 60, value: "vendor-x".into() },
            DhcpOption { code: 77, value: "uc".into() },
            DhcpOption { code: 125, value: "abc".into() },
            DhcpOption { code: 61, value: "nope".into() },
            DhcpOption { code: 90, value: "has space".into() },
        ];
        let id = wan_identity(&cfg, &leases(), guest_wan_mac());
        let mut lim = Vec::new();
        let files = render_wan_networkd(&cfg, &id, guest_wan_mac(), &mut lim).expect("render");
        assert_eq!(files.len(), 1);
        let u = UnitFile::parse(&files[0].content).expect("parse");
        assert_eq!(u.get("Match", "Name"), Some("br-wan"));
        assert_eq!(u.get("Link", "MACAddress"), Some("52:54:00:aa:00:01"));
        assert_eq!(u.get("Network", "DHCP"), Some("yes"));
        assert_eq!(u.get("DHCPv4", "ClientIdentifier"), Some("mac"));
        assert_eq!(u.get("DHCPv4", "VendorClassIdentifier"), Some("vendor-x"));
        assert_eq!(u.get("DHCPv4", "UserClass"), Some("uc"));
        assert_eq!(u.get("DHCPv4", "SendOption"), Some("125:string:abc"));
        assert_eq!(lim.len(), 2);
        assert_eq!(u.get("DHCPv6", "PrefixDelegationHint"), Some("::/56"));
        assert_eq!(u.get("DHCPv6", "DUIDType"), Some("1"));
        assert_eq!(u.get("DHCPv6", "DUIDRawData"), Some("00:01:2c:3d:4e:5f:52:54:00:aa:00:01"));
        assert_eq!(u.get("DHCPv6", "IAID"), Some("0"), "guest dhcp6c IA_PD 0");
        let mut l = leases();
        l.wan_client_id = Some("ff:00:00:00:01:00:02:00:00:ab:11:22".into());
        let id = wan_identity(&cfg, &l, guest_wan_mac());
        let files = render_wan_networkd(&cfg, &id, guest_wan_mac(), &mut lim).expect("render");
        let u = UnitFile::parse(&files[0].content).expect("parse");
        assert_eq!(u.get("DHCPv4", "ClientIdentifier"), Some("duid"));
        assert_eq!(u.get("DHCPv4", "IAID"), Some("0x00000001"));
        assert!(render_wan_networkd(&cfg, &id, MacAddr::default(), &mut lim).is_err());
        // v4-only and v6-only DHCP modes.
        assert_eq!(dhcp_mode(false, false), "no");
        assert_eq!(dhcp_mode(false, true), "ipv6");
        assert_eq!(dhcp_mode(true, false), "ipv4");
    }

    #[test]
    fn pppoe_files() {
        let cfg = pppoe();
        let id = wan_identity(&cfg, &leases(), guest_wan_mac());
        let mut lim = Vec::new();
        let files = render_wan_networkd(&cfg, &id, guest_wan_mac(), &mut lim).expect("render");
        let names: Vec<&str> = files.iter().map(RenderedFile::file_name).collect();
        assert_eq!(
            names,
            vec![
                "90-vopnsense-br-wan.network",
                "90-vopnsense-br-wan.7.netdev",
                "90-vopnsense-br-wan.7.network",
                "90-vopnsense-vop-ppp0.network"
            ]
        );
        let ppp = UnitFile::parse(&files[3].content).expect("parse");
        assert_eq!(ppp.get("Network", "DHCP"), Some("ipv6"));
        assert_eq!(ppp.get("Network", "KeepConfiguration"), Some("yes"));
        assert_eq!(ppp.get("DHCPv6", "UseAddress"), Some("no"));
        let peer = render_ppp_peer(&cfg).expect("peer").expect("some");
        assert!(peer.content.contains("nic-br-wan.7\n"));
        assert!(peer.content.contains("user \"user@isp.example\"\n"));
        assert!(peer.content.contains(&format!("file {PPP_SECRET_OPTS_PATH}\n")));
        assert!(!peer.content.lines().any(|l| l.starts_with("password")));
        let lines: Vec<&str> = peer.content.lines().collect();
        assert!(lines.contains(&"defaultroute") && lines.contains(&"replacedefaultroute"));
        assert!(render_ppp_peer(&dual_stack()).expect("none").is_none());
        let mut bad = pppoe();
        if let WanMode::Pppoe { user, .. } = &mut bad.wan.mode4 {
            *user = "a\nplugin evil.so".into();
        }
        assert!(render_ppp_peer(&bad).is_err());
        let s = render_pppoe_secret_options(&Secret::new("p\"w\\d".into())).expect("secret");
        assert_eq!(s.expose(), "password \"p\\\"w\\\\d\"\n");
        assert_eq!(format!("{s:?}"), "***");
        assert!(render_pppoe_secret_options(&Secret::new("a\nb".into())).is_err());
        assert!(render_pppoe_secret_options(&Secret::new(String::new())).is_err());
        // PPPoE without a WAN VLAN and without IPv6.
        let mut c = pppoe();
        c.wan.vlan = None;
        c.wan.v6 = Wan6::None;
        let files = render_wan_networkd(&c, &wan_identity(&c, &leases(), guest_wan_mac()), guest_wan_mac(), &mut lim)
            .expect("render");
        assert_eq!(files.len(), 2);
        let peer = render_ppp_peer(&c).expect("peer").expect("some");
        assert!(peer.content.contains("nic-br-wan\n"));
        assert!(!peer.content.contains("+ipv6"));
    }

    #[test]
    fn static_files() {
        let cfg = static_wan();
        let id = wan_identity(&cfg, &leases(), guest_wan_mac());
        let mut lim = Vec::new();
        let files = render_wan_networkd(&cfg, &id, "02:aa:bb:cc:dd:01".parse().expect("m"), &mut lim).expect("render");
        let u = UnitFile::parse(&files[0].content).expect("parse");
        assert_eq!(u.get("Network", "DHCP"), Some("no"));
        assert_eq!(u.get_all("Address", "Address"), vec!["203.0.113.10/29", "2001:db8:ffff::2/64"]);
        assert_eq!(u.get_all("Route", "Gateway"), vec!["203.0.113.9", "2001:db8:ffff::1"]);
        assert!(u.sections_named("DHCPv4").is_empty());
    }
}
