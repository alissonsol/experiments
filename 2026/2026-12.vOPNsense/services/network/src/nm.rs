//! Requirements: NET-001, NET-002, NET-010
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4237d3cb-7805-4e87-a8aa-af13a1583df5
//!
//! NetworkManager drop-in (`/etc/NetworkManager/conf.d/90-vopnsense-unmanaged.conf`)
//! that makes NetworkManager leave the selected physical NICs, the
//! vOPNsense bridges, their fallback VLAN devices, the VM taps (WAN, LAN,
//! management), the management bridge and the fallback PPPoE link alone. The list is appended (`+=`) so other
//! unmanaged-device settings on the host are kept.

use crate::files::{GENERATED_HEADER, RenderedFile};
use crate::model::{
    BR_LAN, BR_WAN, HostNics, MGMT_BRIDGE, NM_CONF_PATH, PPP_IFNAME, TAP_LAN, TAP_MGMT, TAP_WAN,
};
use std::path::PathBuf;

/// Device specs marked unmanaged, in order.
pub fn unmanaged_devices(nics: &HostNics) -> Vec<String> {
    [
        nics.wan.as_str(),
        nics.lan.as_str(),
        BR_WAN,
        BR_LAN,
        "br-wan.*",
        "br-lan.*",
        TAP_WAN,
        TAP_LAN,
        TAP_MGMT,
        MGMT_BRIDGE,
        PPP_IFNAME,
    ]
    .iter()
    .map(|n| format!("interface-name:{n}"))
    .collect()
}

/// Renders the drop-in. The names come from a validated [`HostNics`]
/// (no separators or whitespace can occur).
pub fn render_nm_unmanaged(nics: &HostNics) -> RenderedFile {
    let specs = unmanaged_devices(nics);
    let content = format!(
        "{GENERATED_HEADER}\n# NetworkManager must not manage the vOPNsense NICs, bridges, VM taps or fallback links (NET-001).\n\n[keyfile]\nunmanaged-devices+={}\n",
        specs.join(";")
    );
    let name = NM_CONF_PATH.rsplit('/').next().unwrap_or(NM_CONF_PATH);
    RenderedFile::new(
        format!("nm/{name}"),
        Some(PathBuf::from(NM_CONF_PATH)),
        0o644,
        content,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unmanaged_list() {
        let nics = HostNics::new("enp1s0", "enp2s0").expect("nics");
        let f = render_nm_unmanaged(&nics);
        assert_eq!(f.install_path, Some(PathBuf::from(NM_CONF_PATH)));
        let line = f
            .content
            .lines()
            .find(|l| l.starts_with("unmanaged-devices+="))
            .expect("line");
        let specs: Vec<&str> = line
            .trim_start_matches("unmanaged-devices+=")
            .split(';')
            .collect();
        for n in [
            "enp1s0", "enp2s0", "br-wan", "br-lan", "vop-wan", "vop-lan", "vop-mgmt", "vopmgmt0",
            "vop-ppp0",
        ] {
            assert!(
                specs.contains(&format!("interface-name:{n}").as_str()),
                "{n}"
            );
        }
        assert!(f.content.contains("[keyfile]"));
    }
}
