//! Requirements: NET-008, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a1f5ab-49e8-4d0e-abca-a7f74051f9c8
//!
//! VLAN helpers: the sorted VLAN ID list carried on the `br-lan` trunk,
//! `[BridgeVLAN]` sections (every VLAN tagged, PVID 1 untagged only when
//! the untagged LAN is enabled) and VLAN `.netdev` files for the fallback
//! (`br-lan.<vid>`, `br-wan.<vid>`).

use crate::error::{NetworkError, Result};
use crate::networkd::UnitFile;
use vop_domain::config::DesiredConfig;
use vop_domain::network::MacAddr;

/// The untagged LAN's VLAN (PVID).
pub const UNTAGGED_PVID: u16 = 1;

/// Sorted, de-duplicated VLAN IDs of the protected VLANs.
pub fn vlan_ids(cfg: &DesiredConfig) -> Vec<u16> {
    let mut ids: Vec<u16> = cfg.vlans.iter().map(|v| v.id).collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Checks a VLAN ID (1–4094).
pub fn check_vid(vid: u16) -> Result<()> {
    if (1..=4094).contains(&vid) {
        Ok(())
    } else {
        Err(NetworkError::invalid(
            "vlan",
            format!("VLAN ID {vid} is outside 1–4094"),
        ))
    }
}

/// Appends one `[BridgeVLAN]` section per tagged VLAN, then the untagged
/// PVID section when `untagged` is set.
pub fn add_bridge_vlans(unit: &mut UnitFile, vids: &[u16], untagged: bool) -> Result<()> {
    for v in vids {
        check_vid(*v)?;
        if untagged && *v == UNTAGGED_PVID {
            return Err(NetworkError::invalid(
                "vlan",
                "VLAN 1 is the untagged LAN and cannot also be tagged",
            ));
        }
        unit.section("BridgeVLAN").set("VLAN", v.to_string());
    }
    if untagged {
        unit.section("BridgeVLAN")
            .set("VLAN", UNTAGGED_PVID.to_string())
            .set("PVID", UNTAGGED_PVID.to_string())
            .set("EgressUntagged", UNTAGGED_PVID.to_string());
    }
    Ok(())
}

/// A `Kind=vlan` netdev named `name` with ID `vid` and an explicit MAC.
pub fn vlan_netdev(name: &str, vid: u16, mac: MacAddr, comment: &str) -> Result<UnitFile> {
    check_vid(vid)?;
    let mut u = UnitFile::new(comment);
    u.section("NetDev")
        .set("Name", name)
        .set("Kind", "vlan")
        .set("MACAddress", mac.to_string());
    u.section("VLAN").set("Id", vid.to_string());
    Ok(u)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{dual_stack, guest_lan_mac};

    #[test]
    fn ids_and_sections() {
        let mut c = dual_stack();
        c.vlans.push(c.vlans[0].clone());
        assert_eq!(vlan_ids(&c), vec![20, 30]);
        let mut u = UnitFile::new("x");
        add_bridge_vlans(&mut u, &[20, 30], true).expect("ok");
        assert_eq!(u.get_all("BridgeVLAN", "VLAN"), vec!["20", "30", "1"]);
        assert_eq!(u.get_all("BridgeVLAN", "PVID"), vec!["1"]);
        let mut u = UnitFile::new("x");
        add_bridge_vlans(&mut u, &[20], false).expect("ok");
        assert!(u.get_all("BridgeVLAN", "PVID").is_empty());
        assert!(add_bridge_vlans(&mut UnitFile::new("x"), &[1], true).is_err());
        assert!(add_bridge_vlans(&mut UnitFile::new("x"), &[0], false).is_err());
        assert!(add_bridge_vlans(&mut UnitFile::new("x"), &[4095], false).is_err());
        let n = vlan_netdev("br-lan.20", 20, guest_lan_mac(), "c").expect("netdev");
        assert_eq!(n.get("VLAN", "Id"), Some("20"));
        assert_eq!(n.get("NetDev", "MACAddress"), Some("52:54:00:aa:00:02"));
        assert!(vlan_netdev("x", 0, guest_lan_mac(), "c").is_err());
    }
}
