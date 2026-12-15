//! Requirements: NET-004, NET-005, NET-008, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42814808-38aa-49c9-a717-7d7063a05126
//!
//! Fallback LAN/VLAN gateway addressing (design 13.3, "gateway
//! identity"): `br-lan` takes the guest's vtnet1 MAC; the untagged LAN's
//! gateway addresses go on `br-lan`, each VLAN's on a `br-lan.<vid>` VLAN
//! device with the same MAC. Addresses are added without duplicate address
//! detection so they are usable immediately, and IPv6 link-local
//! addresses are EUI-64 from the guest MAC, i.e. identical to the guest
//! router's, so client ARP/ND caches and IPv6 default routes stay valid.
//!
//! IPv6 per network: a static prefix gets its configured gateway address;
//! a prefix tracked from DHCPv6-PD is assigned by systemd-networkd from the
//! WAN delegation (`DHCPPrefixDelegation=`, same subnet ID); a prefix
//! tracked from a static routed WAN prefix is computed here.

use crate::error::{NetworkError, Result};
use crate::files::RenderedFile;
use crate::host_topology::networkd_file;
use crate::model::{BR_LAN, ProtectedNet, protected_nets, wan_ifaces};
use crate::networkd::UnitFile;
use crate::vlan::{add_bridge_vlans, vlan_ids, vlan_netdev};
use ipnet::{IpNet, Ipv6Net};
use std::net::Ipv6Addr;
use vop_domain::config::{DesiredConfig, V6Addressing, Wan6};
use vop_domain::network::MacAddr;

/// Interface ID of the gateway address in a tracked prefix.
pub const TRACK_GATEWAY_IID: u128 = 1;

/// The /64 for `subnet_id` inside a static routed prefix (`None` if the
/// prefix is longer than /64 or the ID does not fit).
pub fn tracked_static_prefix(routed: Ipv6Net, subnet_id: u16) -> Option<Ipv6Net> {
    let plen = routed.prefix_len();
    if plen > 64 {
        return None;
    }
    let bits = 64 - u32::from(plen);
    if bits < 16 && u32::from(subnet_id) >= (1u32 << bits) {
        return None;
    }
    let base = u128::from(routed.trunc().network()) | (u128::from(subnet_id) << 64);
    Ipv6Net::new(Ipv6Addr::from(base), 64).ok()
}

/// Gateway addresses of a protected network known at render time: the
/// IPv4 gateway, a static IPv6 gateway, or `::1` in the /64 tracked from a
/// static routed WAN prefix. Delegated (DHCPv6-PD) prefixes are only known
/// once assigned and are not included.
pub fn gateway_cidrs(cfg: &DesiredConfig, n: &ProtectedNet<'_>) -> Vec<IpNet> {
    let mut out: Vec<IpNet> = n.gw4_cidr().map(IpNet::V4).into_iter().collect();
    match (n.net.v6.as_ref().map(|x| &x.addressing), &cfg.wan.v6) {
        (Some(V6Addressing::Static { prefix, gateway }), _) => {
            out.extend(
                Ipv6Net::new(*gateway, prefix.prefix_len())
                    .ok()
                    .map(IpNet::V6),
            );
        }
        (
            Some(V6Addressing::Track { pd_subnet_id }),
            Wan6::Static6 {
                prefix: Some(routed),
                ..
            },
        ) => {
            if let Some(p) = tracked_static_prefix(*routed, *pd_subnet_id) {
                let gw = Ipv6Addr::from(u128::from(p.network()) | TRACK_GATEWAY_IID);
                out.extend(Ipv6Net::new(gw, 64).ok().map(IpNet::V6));
            }
        }
        _ => {}
    }
    out
}

fn add_address(u: &mut UnitFile, addr: String) {
    u.section("Address")
        .set("Address", addr)
        .set("DuplicateAddressDetection", "none");
}

/// Adds `[Network]` and addressing for one protected network.
fn add_addressing(
    u: &mut UnitFile,
    cfg: &DesiredConfig,
    n: &ProtectedNet<'_>,
    extra_network: &[(&str, String)],
    limitations: &mut Vec<String>,
) -> Result<()> {
    let wan = wan_ifaces(cfg);
    let v6 = n.net.v6.as_ref();
    let pd = matches!(
        (v6.map(|x| &x.addressing), &cfg.wan.v6),
        (Some(V6Addressing::Track { .. }), Wan6::Dhcp6Pd { .. })
    );
    let s = u.section("Network");
    for (k, v) in extra_network {
        s.set(k, v.clone());
    }
    s.set("DHCP", "no")
        .set(
            "LinkLocalAddressing",
            if v6.is_some() { "ipv6" } else { "no" },
        )
        .set("IPv6LinkLocalAddressGenerationMode", "eui64")
        .set("IPv6AcceptRA", "no")
        .set("IPv6SendRA", "no")
        .set("ConfigureWithoutCarrier", "yes");
    if pd {
        s.set("DHCPPrefixDelegation", "yes");
    }
    if let Some(gw) = n.gw4_cidr() {
        add_address(u, gw.to_string());
    }
    match (v6.map(|x| &x.addressing), &cfg.wan.v6) {
        (Some(V6Addressing::Static { prefix, gateway }), _) => {
            add_address(u, format!("{gateway}/{}", prefix.prefix_len()));
        }
        (Some(V6Addressing::Track { pd_subnet_id }), Wan6::Dhcp6Pd { .. }) => {
            u.section("DHCPPrefixDelegation")
                .set("UplinkInterface", wan.l3.clone())
                .set("SubnetId", format!("0x{pd_subnet_id:x}"))
                .set("Announce", "no")
                .set("Assign", "yes")
                .set("Token", format!("::{TRACK_GATEWAY_IID:x}"));
        }
        (
            Some(V6Addressing::Track { pd_subnet_id }),
            Wan6::Static6 {
                prefix: Some(routed),
                ..
            },
        ) => {
            let p = tracked_static_prefix(*routed, *pd_subnet_id).ok_or_else(|| {
                NetworkError::Unsupported(format!(
                    "subnet ID {pd_subnet_id} does not fit the routed prefix {routed}"
                ))
            })?;
            let gw = Ipv6Addr::from(u128::from(p.network()) | TRACK_GATEWAY_IID);
            add_address(u, format!("{gw}/64"));
        }
        (Some(V6Addressing::Track { .. }), _) => {
            limitations.push(format!(
                "network {}: no IPv6 prefix to track on this WAN; IPv6 is not served in fail-open",
                n.name
            ));
        }
        (None, _) => {}
    }
    for r in &n.net.static_routes {
        u.section("Route")
            .set("Destination", r.dest.to_string())
            .set("Gateway", r.via.to_string());
    }
    Ok(())
}

/// systemd-networkd files of the fallback LAN side: the `br-lan`
/// replacement and one `.netdev` + `.network` per VLAN.
pub fn render_lan_networkd(
    cfg: &DesiredConfig,
    lan_mac: MacAddr,
    limitations: &mut Vec<String>,
) -> Result<Vec<RenderedFile>> {
    if !lan_mac.is_valid_unicast() {
        return Err(NetworkError::invalid("lan_mac", "must be a unicast MAC"));
    }
    let nets = protected_nets(cfg);
    let mut files = Vec::new();
    let mut u = UnitFile::new(
        "Fail-open br-lan: guest LAN MAC, untagged LAN gateway, VLAN devices (design 13.3).",
    );
    u.section("Match").set("Name", BR_LAN);
    u.section("Link")
        .set("MACAddress", lan_mac.to_string())
        .set("RequiredForOnline", "no");
    let vlans: Vec<(&str, String)> = nets
        .iter()
        .filter(|n| n.vlan.is_some())
        .map(|n| ("VLAN", n.host_if.clone()))
        .collect();
    match nets.iter().find(|n| n.vlan.is_none()) {
        Some(untagged) => add_addressing(&mut u, cfg, untagged, &vlans, limitations)?,
        None => {
            let s = u.section("Network");
            for (k, v) in &vlans {
                s.set(k, v.clone());
            }
            s.set("DHCP", "no")
                .set("LinkLocalAddressing", "no")
                .set("IPv6AcceptRA", "no")
                .set("IPv6SendRA", "no")
                .set("ConfigureWithoutCarrier", "yes");
        }
    }
    // The bridge itself joins every VLAN (and PVID 1 when untagged) so the
    // host can terminate them.
    add_bridge_vlans(&mut u, &vlan_ids(cfg), cfg.lan.untagged.is_some())?;
    files.push(networkd_file("br-lan.network", &u)?);
    for n in nets.iter().filter(|n| n.vlan.is_some()) {
        let vid = n.vlan.unwrap_or_default();
        let nd = vlan_netdev(
            &n.host_if,
            vid,
            lan_mac,
            &format!("Fail-open VLAN {vid} ({}) gateway device.", n.name),
        )?;
        files.push(networkd_file(&format!("{}.netdev", n.host_if), &nd)?);
        let mut u = UnitFile::new(format!(
            "Fail-open gateway addresses of {} (VLAN {vid}).",
            n.name
        ));
        u.section("Match").set("Name", n.host_if.clone());
        u.section("Link").set("RequiredForOnline", "no");
        add_addressing(&mut u, cfg, n, &[], limitations)?;
        files.push(networkd_file(&format!("{}.network", n.host_if), &u)?);
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{dual_stack, guest_lan_mac, static_wan};

    fn parse(files: &[RenderedFile], name: &str) -> UnitFile {
        let f = files.iter().find(|f| f.file_name() == name).expect(name);
        UnitFile::parse(&f.content).expect("parse")
    }

    #[test]
    fn tracked_prefix_math() {
        let p: Ipv6Net = "2001:db8:100::/48".parse().expect("n");
        assert_eq!(
            tracked_static_prefix(p, 1).map(|x| x.to_string()),
            Some("2001:db8:100:1::/64".into())
        );
        assert_eq!(
            tracked_static_prefix("2001:db8::/60".parse().expect("n"), 16),
            None
        );
        assert_eq!(
            tracked_static_prefix("2001:db8::/60".parse().expect("n"), 15).map(|x| x.to_string()),
            Some("2001:db8:0:f::/64".into())
        );
        assert_eq!(
            tracked_static_prefix("2001:db8::/80".parse().expect("n"), 0),
            None
        );
    }

    #[test]
    fn dual_stack_semantics() {
        let mut lim = Vec::new();
        let files = render_lan_networkd(&dual_stack(), guest_lan_mac(), &mut lim).expect("render");
        assert_eq!(files.len(), 5);
        let br = parse(&files, "90-vopnsense-br-lan.network");
        assert_eq!(br.get("Link", "MACAddress"), Some("52:54:00:aa:00:02"));
        assert_eq!(
            br.get_all("Network", "VLAN"),
            vec!["br-lan.20", "br-lan.30"]
        );
        assert_eq!(br.get_all("Address", "Address"), vec!["192.168.1.1/24"]);
        assert!(
            br.sections_named("Address")
                .iter()
                .all(|s| s.get("DuplicateAddressDetection") == Some("none"))
        );
        assert_eq!(
            br.get("Network", "IPv6LinkLocalAddressGenerationMode"),
            Some("eui64")
        );
        assert_eq!(br.get("DHCPPrefixDelegation", "SubnetId"), Some("0x0"));
        assert_eq!(
            br.get("DHCPPrefixDelegation", "UplinkInterface"),
            Some("br-wan")
        );
        assert_eq!(br.get("Route", "Destination"), Some("10.20.0.0/16"));
        assert_eq!(br.get_all("BridgeVLAN", "VLAN"), vec!["20", "30", "1"]);
        let v20 = parse(&files, "90-vopnsense-br-lan.20.network");
        assert_eq!(v20.get("Address", "Address"), Some("192.168.20.1/24"));
        assert_eq!(v20.get("DHCPPrefixDelegation", "SubnetId"), Some("0x14"));
        let nd = parse(&files, "90-vopnsense-br-lan.30.netdev");
        assert_eq!(nd.get("NetDev", "MACAddress"), Some("52:54:00:aa:00:02"));
        assert!(lim.is_empty());
        assert!(render_lan_networkd(&dual_stack(), MacAddr::default(), &mut lim).is_err());
    }

    #[test]
    fn static_and_edge_cases() {
        let mut lim = Vec::new();
        let files = render_lan_networkd(&static_wan(), guest_lan_mac(), &mut lim).expect("render");
        let br = parse(&files, "90-vopnsense-br-lan.network");
        assert_eq!(
            br.get_all("Address", "Address"),
            vec!["192.168.1.1/24", "2001:db8:100:1::1/64"]
        );
        assert_eq!(br.get("Network", "DHCPPrefixDelegation"), None);
        let lab = parse(&files, "90-vopnsense-br-lan.10.network");
        assert_eq!(
            lab.get_all("Address", "Address"),
            vec!["198.51.100.1/28", "2001:db8:100:10::1/64"]
        );
        // No untagged LAN: br-lan carries only VLANs.
        let mut c = dual_stack();
        c.lan.untagged = None;
        let files = render_lan_networkd(&c, guest_lan_mac(), &mut lim).expect("render");
        let br = parse(&files, "90-vopnsense-br-lan.network");
        assert!(br.get("Address", "Address").is_none());
        assert_eq!(br.get("Network", "LinkLocalAddressing"), Some("no"));
        assert!(br.get("BridgeVLAN", "PVID").is_none());
        // Tracking without a WAN prefix and an oversize subnet ID.
        let mut c = dual_stack();
        c.wan.v6 = Wan6::None;
        render_lan_networkd(&c, guest_lan_mac(), &mut lim).expect("render");
        assert!(lim.iter().any(|l| l.contains("no IPv6 prefix")));
        let mut c = static_wan();
        if let Wan6::Static6 { prefix, .. } = &mut c.wan.v6 {
            *prefix = Some("2001:db8:100::/64".parse().expect("n"));
        }
        assert!(render_lan_networkd(&c, guest_lan_mac(), &mut lim).is_err());
        // A network without IPv6.
        let mut c = dual_stack();
        c.vlans[0].net.v6 = None;
        let files = render_lan_networkd(&c, guest_lan_mac(), &mut lim).expect("render");
        let v = parse(&files, "90-vopnsense-br-lan.20.network");
        assert_eq!(v.get("Network", "LinkLocalAddressing"), Some("no"));
    }
}
