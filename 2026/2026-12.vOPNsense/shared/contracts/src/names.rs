//! Requirements: PRX-002, PRX-003, PRX-005, FAIL-002, FAIL-003, NET-001, NET-009, LOG-003, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e01a2a-f469-43b5-ba7d-e86882c00dcb
//!
//! Shared names: pf table / alias names, host interface names and guest
//! file and socket paths that more than one crate must agree on (design
//! 11.4, 11.5, 12.1, 13.2, 14.3, 15.2, 15.5). Producers and consumers use
//! these constants instead of repeating literals, so a rename cannot leave
//! one side behind.

// ------------------------------------------------------------ pf tables

/// Fail-closed table of IPv4 sources whose inspection is down (design
/// 13.2): `block quick on N from <vop_inspect_down4>`.
pub const VOP_INSPECT_DOWN4: &str = "vop_inspect_down4";
/// Fail-closed table of IPv6 sources whose inspection is down.
pub const VOP_INSPECT_DOWN6: &str = "vop_inspect_down6";
/// Enrolled IPv4 clients (intercepted, design 15.2).
pub const VOP_ENROLLED4: &str = "vop_enrolled4";
/// Enrolled IPv6 clients.
pub const VOP_ENROLLED6: &str = "vop_enrolled6";
/// Clients whose TLS trust check failed (IPv4).
pub const VOP_TRUSTFAIL4: &str = "vop_trustfail4";
/// Clients whose TLS trust check failed (IPv6).
pub const VOP_TRUSTFAIL6: &str = "vop_trustfail6";
/// Sources passed uninspected under the fail-open inspection policy.
pub const VOP_FAILOPEN: &str = "vop_failopen";
/// Clients with an armed enrollment probe (design 15.5).
pub const VOP_PROBE_CLIENTS: &str = "vop_probe_clients";
/// Approved no-inspection destinations (IPv4, design 15.6).
pub const VOP_NOINSPECT_DST4: &str = "vop_noinspect_dst4";
/// Approved no-inspection destinations (IPv6).
pub const VOP_NOINSPECT_DST6: &str = "vop_noinspect_dst6";
/// Destinations exempt from the QUIC block.
pub const VOP_QUIC_EXCEPT: &str = "vop_quic_except";

/// Every table name above.
pub const PF_TABLES: [&str; 11] = [
    VOP_INSPECT_DOWN4,
    VOP_INSPECT_DOWN6,
    VOP_ENROLLED4,
    VOP_ENROLLED6,
    VOP_TRUSTFAIL4,
    VOP_TRUSTFAIL6,
    VOP_FAILOPEN,
    VOP_PROBE_CLIENTS,
    VOP_NOINSPECT_DST4,
    VOP_NOINSPECT_DST6,
    VOP_QUIC_EXCEPT,
];

// ------------------------------------------------------ host interfaces

/// WAN bridge on the host.
pub const BRIDGE_WAN: &str = "br-wan";
/// LAN bridge on the host (VLAN-aware; VLAN devices are `br-lan.<vid>`).
pub const BRIDGE_LAN: &str = "br-lan";
/// Management bridge (libvirt isolated network).
pub const BRIDGE_MGMT: &str = "vopmgmt0";
/// VM tap on `br-wan` (guest `vtnet0`).
pub const TAP_WAN: &str = "vop-wan";
/// VM tap on `br-lan` (guest `vtnet1`).
pub const TAP_LAN: &str = "vop-lan";
/// Ubuntu's optional runtime LAN client. Never a physical NIC.
pub const HOST_CLIENT: &str = "vop-host";
/// Isolated peer of the Ubuntu client on the untagged LAN bridge.
pub const HOST_CLIENT_PEER: &str = "vop-host-lan";
/// VM tap on the management bridge (guest `vtnet2`).
pub const TAP_MGMT: &str = "vop-mgmt";
/// PPPoE interface of the fail-open fallback.
pub const FALLBACK_PPP_IFACE: &str = "vop-ppp0";

/// Name of the host VLAN device for `vid` on `br-lan`, e.g. `br-lan.20`.
pub fn lan_vlan_device(vid: u16) -> String {
    format!("{BRIDGE_LAN}.{vid}")
}

// ----------------------------------------------------------- guest paths

/// `vop-icapd` event stream file (NDJSON of `probe::IcapdEvent`), tailed
/// by `vop-guestd` as stream source `icapd`. The value is the path both
/// sides already use (`vop-icapd` `PathsCfg::default().events_log`,
/// `vop-guestd` `DEFAULT_ICAPD_EVENTS`); producer and consumer must be
/// switched to this constant together.
pub const ICAPD_EVENTS_PATH: &str = "/var/log/vopnsense/icapd.events";
/// `vop-icapd` control socket (reload, verdict queries).
pub const ICAPD_CONTROL_SOCKET: &str = "/var/run/vopnsense/icapd-control.sock";
/// `vop-icapd` configuration file.
pub const ICAPD_CONFIG_PATH: &str = "/usr/local/vopnsense/etc/icapd.toml";
/// Payload Suricata eve `unix_stream` socket read by `vop-icapd`.
pub const PAYLOAD_EVE_SOCKET: &str = "/var/run/vopnsense/payload-eve.sock";
/// `vop-guestd` configuration file.
pub const GUESTD_CONFIG_PATH: &str = "/usr/local/vopnsense/etc/guestd.toml";
/// Probe arm state written by `vop-guestd` and read by `vop-icapd`
/// ([`crate::probe::ArmState`]).
pub const PROBE_ARM_STATE_PATH: &str = "/var/run/vopnsense/probe-arm.json";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_names_are_valid_aliases() {
        let mut seen = std::collections::BTreeSet::new();
        for t in PF_TABLES {
            crate::pfrules::validate_alias_name(t).expect(t);
            crate::guest::validate_alias_name(t).expect(t);
            assert!(seen.insert(t), "duplicate {t}");
        }
    }

    #[test]
    fn interface_names_pass_the_helper_rules() {
        for n in [BRIDGE_WAN, BRIDGE_LAN, TAP_WAN, TAP_LAN, TAP_MGMT] {
            crate::privileged::validate_bridge_port(n).expect(n);
        }
        for n in [BRIDGE_MGMT, FALLBACK_PPP_IFACE] {
            crate::privileged::validate_ifname(n).expect(n);
        }
        assert_eq!(lan_vlan_device(20), "br-lan.20");
        crate::privileged::validate_ifname(&lan_vlan_device(4094)).expect("vlan device");
    }

    #[test]
    fn icapd_events_path_matches_the_deployed_value() {
        // vop-icapd writes and vop-guestd tails this exact file; changing it
        // requires changing both crates' defaults in the same change.
        assert_eq!(ICAPD_EVENTS_PATH, "/var/log/vopnsense/icapd.events");
    }

    #[test]
    fn guest_paths_are_absolute() {
        for p in [
            ICAPD_EVENTS_PATH,
            ICAPD_CONTROL_SOCKET,
            ICAPD_CONFIG_PATH,
            PAYLOAD_EVE_SOCKET,
            GUESTD_CONFIG_PATH,
            PROBE_ARM_STATE_PATH,
        ] {
            assert!(p.starts_with('/') && !p.contains(".."), "{p}");
        }
    }
}
