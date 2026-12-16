//! Requirements: FAIL-004, FAIL-005, NET-003, NET-005, NET-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425a2e28-f86c-4ac5-8915-1bbe0492c07a
//!
//! The fail-open profile directory exactly as `vopnsense-privileged`
//! consumes it (`FallbackActivate{profile_id}`; the helper's
//! `fallback_profile` module and `services/privileged/README.md` are
//! authoritative). The controller stores it under
//! `<runtime-root>/fallback/<profile_id>/`:
//!
//! ```text
//! profile.json        HelperProfile (schema 1: taps, bridge MACs, gateway
//!                     addresses, announcements, WAN mode, sysctls,
//!                     network names per interface)
//! nftables.nft        table inet vopnsense_fallback
//! bridge.nft          table bridge vopnsense_bridge, fail-open variant
//! bridge-restore.nft  table bridge vopnsense_bridge, normal variant
//! failclosed.nft      table inet vopnsense_failclosed (the route guard),
//!                     loaded again at deactivation before the fallback
//!                     table is removed
//! dnsmasq.conf        allowlisted options only (no lease/pid file)
//! dnsmasq.leases      lease seed from the guest snapshot
//! networkd/90-vopnsense-br-{wan,lan}.network.d/50-vopnsense-fallback.conf
//!                     drop-ins for the topology bridge files (no [Match])
//! networkd/90-vopnsense-fallback-<dev>.{netdev,network}
//!                     VLAN devices br-<wan|lan>.<vid> only
//! pppoe.secret        PPPoE password, written by the controller from the
//!                     secret store (`ProfileStore::write_pppoe_secret`)
//! ```
//!
//! systemd-networkd applies only the first `.network` file that matches a
//! link, and the topology's `90-vopnsense-br-*.network` always sorts
//! before anything the fallback could add, so the bridge settings are
//! drop-ins (merged; later keys override `DHCP=no`) and separate fallback
//! `.network` files exist only for VLAN devices.

use crate::error::{NetworkError, Result};
use crate::files::RenderedFile;
use crate::lan::gateway_cidrs;
use crate::model::{BR_LAN, BR_WAN, NETWORKD_DIR, TAP_LAN, TAP_WAN, protected_nets, wan_ifaces};
use crate::networkd::UnitFile;
use crate::sysctl::SysctlSetting;
use crate::wan::PPPOE_MTU;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::path::PathBuf;
use vop_domain::config::{DesiredConfig, WanMode};
use vop_domain::network::MacAddr;
use vop_domain::secret::Secret;

/// Schema of `profile.json` understood by the helper.
pub const PROFILE_SCHEMA: u32 = 1;
/// `profile.json` (helper schema).
pub const PROFILE_JSON: &str = "profile.json";
/// `inet vopnsense_fallback` ruleset.
pub const NFT_FILE: &str = "nftables.nft";
/// Fail-open variant of `bridge vopnsense_bridge`.
pub const BRIDGE_NFT_FILE: &str = "bridge.nft";
/// Normal variant of `bridge vopnsense_bridge`, loaded at deactivation.
pub const BRIDGE_RESTORE_NFT_FILE: &str = "bridge-restore.nft";
/// The route guard `inet vopnsense_failclosed`, loaded at deactivation
/// before the fallback table is removed (activation deletes it once the
/// fallback table is loaded).
pub const ROUTE_GUARD_NFT_FILE: &str = "failclosed.nft";
/// dnsmasq configuration.
pub const DNSMASQ_CONF_FILE: &str = "dnsmasq.conf";
/// dnsmasq lease seed.
pub const DNSMASQ_LEASES_FILE: &str = "dnsmasq.leases";
/// Leases exported by the helper at deactivation (for
/// `guestd /v1/leases/import`).
pub const EXPORTED_LEASES_FILE: &str = "dnsmasq.leases.final";
/// PPPoE password (mode 0600, written by the controller).
pub const PPPOE_SECRET_FILE: &str = "pppoe.secret";
/// networkd subdirectory of the profile.
pub const NETWORKD_SUBDIR: &str = "networkd";
/// Name of the fail-open drop-in inside `90-vopnsense-br-*.network.d/`.
pub const FALLBACK_DROPIN_NAME: &str = "50-vopnsense-fallback.conf";
/// Prefix of the fallback VLAN device files.
pub const FALLBACK_FILE_PREFIX: &str = "90-vopnsense-fallback-";
/// The topology bridge files the drop-ins extend.
pub const BRIDGE_NETWORK_FILES: [&str; 2] =
    ["90-vopnsense-br-wan.network", "90-vopnsense-br-lan.network"];

/// Bridge MAC to set (gateway identity).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BridgeMac {
    /// `br-wan` or `br-lan`.
    pub iface: String,
    /// The guest's vtnet MAC.
    pub mac: MacAddr,
}

/// Gateway address added with `ip addr replace`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IfaceAddr {
    /// `br-lan`, `br-lan.<vid>` or `br-wan`.
    pub iface: String,
    /// Address with prefix length.
    pub cidr: IpNet,
}

/// Gratuitous ARP / unsolicited NA.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Announce {
    /// Interface.
    pub iface: String,
    /// Gateway address (one of [`HelperProfile::addresses`] on `iface`).
    pub ip: IpAddr,
    /// Gateway MAC.
    pub mac: MacAddr,
}

/// Protected network name of a fallback interface; the helper labels the
/// leases it returns from `FallbackDeactivate` with it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkIface {
    /// `br-lan` or `br-lan.<vid>`.
    pub iface: String,
    /// Network name (`LAN`, `IoT`, ...).
    pub name: String,
}

/// WAN bring-up mode.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum HelperWan {
    /// DHCP through the networkd drop-in.
    Dhcp,
    /// Static addressing through the networkd drop-in.
    Static,
    /// pppd on `nic`; the password is in [`PPPOE_SECRET_FILE`].
    Pppoe {
        /// User name (`^[A-Za-z0-9@._+-]{1,128}$`).
        user: String,
        /// MTU/MRU (576–1500).
        #[serde(default)]
        mtu: Option<u16>,
        /// Link carrying the session: `br-wan` or `br-wan.<vid>`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        nic: Option<String>,
        /// PPPoE service name (`^[A-Za-z0-9@._+-]{1,64}$`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        service: Option<String>,
    },
}

/// `profile.json` in the helper's schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HelperProfile {
    /// [`PROFILE_SCHEMA`].
    pub schema: u32,
    /// VM taps detached from the bridges.
    pub vm_taps: Vec<String>,
    /// Bridge MACs.
    pub bridge_macs: Vec<BridgeMac>,
    /// Gateway addresses.
    pub addresses: Vec<IfaceAddr>,
    /// Announcements.
    pub announce: Vec<Announce>,
    /// WAN mode.
    pub wan: HelperWan,
    /// Sysctls set at activation (recorded first, reverted at deactivation).
    pub sysctls: Vec<SysctlSetting>,
    /// Network name of every protected interface.
    pub networks: Vec<NetworkIface>,
}

fn valid_token(s: &str, max: usize) -> bool {
    !s.is_empty()
        && s.len() <= max
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"@._+-".contains(&b))
}

/// The helper's WAN mode for `cfg`.
pub fn helper_wan(cfg: &DesiredConfig) -> Result<HelperWan> {
    Ok(match &cfg.wan.mode4 {
        WanMode::Dhcp4 { .. } => HelperWan::Dhcp,
        WanMode::Static4 { .. } => HelperWan::Static,
        WanMode::Pppoe { user, service, .. } => {
            if !valid_token(user, 128) {
                return Err(NetworkError::invalid(
                    "wan.mode4.user",
                    "the fail-open PPPoE user may contain only letters, digits and @._+- (1-128 characters)",
                ));
            }
            if service.as_deref().is_some_and(|s| !valid_token(s, 64)) {
                return Err(NetworkError::invalid(
                    "wan.mode4.service",
                    "the fail-open PPPoE service may contain only letters, digits and @._+- (1-64 characters)",
                ));
            }
            let link = wan_ifaces(cfg).link;
            HelperWan::Pppoe {
                user: user.clone(),
                mtu: Some(cfg.wan.mtu.unwrap_or(PPPOE_MTU).clamp(576, PPPOE_MTU)),
                nic: (link != BR_WAN).then_some(link),
                service: service.clone(),
            }
        }
    })
}

/// Builds `profile.json`.
pub fn helper_profile(
    cfg: &DesiredConfig,
    wan_mac: MacAddr,
    lan_mac: MacAddr,
    sysctls: Vec<SysctlSetting>,
) -> Result<HelperProfile> {
    let nets = protected_nets(cfg);
    let networks = nets
        .iter()
        .map(|n| NetworkIface {
            iface: n.host_if.clone(),
            name: n.name.to_owned(),
        })
        .collect();
    let addresses: Vec<IfaceAddr> = nets
        .iter()
        .flat_map(|n| {
            gateway_cidrs(cfg, n).into_iter().map(|cidr| IfaceAddr {
                iface: n.host_if.clone(),
                cidr,
            })
        })
        .collect();
    let announce = addresses
        .iter()
        .map(|a| Announce {
            iface: a.iface.clone(),
            ip: a.cidr.addr(),
            mac: lan_mac,
        })
        .collect();
    Ok(HelperProfile {
        schema: PROFILE_SCHEMA,
        vm_taps: vec![TAP_WAN.to_owned(), TAP_LAN.to_owned()],
        bridge_macs: vec![
            BridgeMac {
                iface: BR_WAN.to_owned(),
                mac: wan_mac,
            },
            BridgeMac {
                iface: BR_LAN.to_owned(),
                mac: lan_mac,
            },
        ],
        addresses,
        announce,
        wan: helper_wan(cfg)?,
        sysctls,
        networks,
    })
}

/// Maps the fallback networkd files (`networkd/90-vopnsense-<x>`) onto the
/// helper layout: the two bridge files become drop-ins without `[Match]`;
/// every other file (VLAN devices `br-<wan|lan>.<vid>` and the PPPoE link
/// [`crate::model::PPP_IFNAME`]) is renamed `90-vopnsense-fallback-<x>`.
pub fn map_networkd(files: &[RenderedFile]) -> Result<Vec<RenderedFile>> {
    let mut out = Vec::new();
    for f in files {
        let name = f.file_name();
        if BRIDGE_NETWORK_FILES.contains(&name) {
            let mut u = UnitFile::parse(&f.content)?;
            u.sections.retain(|s| s.name != "Match");
            u.comments.push(format!(
                "Fail-open drop-in for the topology file {name} (design 13.3)."
            ));
            let rel = format!("{NETWORKD_SUBDIR}/{name}.d/{FALLBACK_DROPIN_NAME}");
            let install = PathBuf::from(format!("{NETWORKD_DIR}/{name}.d/{FALLBACK_DROPIN_NAME}"));
            out.push(RenderedFile::new(rel, Some(install), 0o644, u.render()?));
        } else if let Some(stem) = name.strip_prefix("90-vopnsense-") {
            let new = format!("{FALLBACK_FILE_PREFIX}{stem}");
            out.push(RenderedFile::new(
                format!("{NETWORKD_SUBDIR}/{new}"),
                Some(PathBuf::from(format!("{NETWORKD_DIR}/{new}"))),
                0o644,
                f.content.clone(),
            ));
        } else {
            return Err(NetworkError::invalid(
                "networkd",
                format!("unexpected fallback file {name}"),
            ));
        }
    }
    Ok(out)
}

/// Content of [`PPPOE_SECRET_FILE`]: the password and a newline. The
/// helper accepts 1–256 characters without control characters, `"` or
/// `\` (it writes the password into a quoted pppd option).
pub fn pppoe_secret_content(password: &Secret<String>) -> Result<Secret<String>> {
    let pw = password.expose();
    if pw.is_empty()
        || pw.chars().count() > 256
        || pw.chars().any(|c| c.is_control() || c == '"' || c == '\\')
    {
        return Err(NetworkError::invalid(
            "pppoe password",
            "must be 1-256 characters without control characters, quotes or backslashes",
        ));
    }
    Ok(Secret::new(format!("{pw}\n")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::{dual_stack, guest_lan_mac, guest_wan_mac, pppoe, static_wan};

    #[test]
    fn wan_modes() {
        assert_eq!(helper_wan(&dual_stack()).expect("dhcp"), HelperWan::Dhcp);
        assert_eq!(
            helper_wan(&static_wan()).expect("static"),
            HelperWan::Static
        );
        let HelperWan::Pppoe { user, mtu, nic, .. } = helper_wan(&pppoe()).expect("pppoe") else {
            panic!("pppoe")
        };
        assert!(!user.is_empty());
        assert_eq!(mtu, Some(1492));
        assert_eq!(nic.as_deref(), Some("br-wan.7"));
        let mut c = pppoe();
        if let WanMode::Pppoe { user, .. } = &mut c.wan.mode4 {
            *user = "a b".into();
        }
        assert!(helper_wan(&c).is_err());
        let mut c = pppoe();
        if let WanMode::Pppoe { service, .. } = &mut c.wan.mode4 {
            *service = Some("bad svc".into());
        }
        assert!(helper_wan(&c).is_err());
        let mut c = pppoe();
        c.wan.vlan = None;
        c.wan.mtu = Some(1400);
        if let WanMode::Pppoe { service, .. } = &mut c.wan.mode4 {
            *service = Some("isp-1".into());
        }
        let w = helper_wan(&c).expect("pppoe");
        assert_eq!(
            w,
            HelperWan::Pppoe {
                user: "user@isp.example".into(),
                mtu: Some(1400),
                nic: None,
                service: Some("isp-1".into())
            }
        );
        let json = serde_json::to_value(&w).expect("json");
        assert_eq!(json["mode"], "pppoe");
        assert!(json.get("nic").is_none());
    }

    #[test]
    fn profile_addresses() {
        let p = helper_profile(&static_wan(), guest_wan_mac(), guest_lan_mac(), Vec::new())
            .expect("profile");
        assert_eq!(p.schema, 1);
        assert_eq!(p.vm_taps, vec!["vop-wan", "vop-lan"]);
        assert!(
            p.addresses
                .iter()
                .any(|a| a.cidr.to_string() == "2001:db8:100:1::1/64")
        );
        assert_eq!(p.announce.len(), p.addresses.len());
        assert!(
            p.networks
                .iter()
                .any(|n| n.iface == "br-lan" && !n.name.is_empty())
        );
        assert!(
            p.addresses
                .iter()
                .all(|a| p.networks.iter().any(|n| n.iface == a.iface))
        );
        assert!(p.announce.iter().all(|a| {
            p.addresses
                .iter()
                .any(|x| x.iface == a.iface && x.cidr.addr() == a.ip)
        }));
    }

    #[test]
    fn networkd_mapping() {
        let br = RenderedFile::new(
            "networkd/90-vopnsense-br-wan.network",
            None,
            0o644,
            "[Match]\nName=br-wan\n\n[Network]\nDHCP=ipv4\n".into(),
        );
        let vlan = RenderedFile::new(
            "networkd/90-vopnsense-br-lan.20.netdev",
            None,
            0o644,
            "[NetDev]\nName=br-lan.20\n".into(),
        );
        let ppp = RenderedFile::new(
            "networkd/90-vopnsense-vop-ppp0.network",
            None,
            0o644,
            "[Match]\nName=vop-ppp0\n\n[DHCPv6]\nWithoutRA=solicit\n".into(),
        );
        let m = map_networkd(&[br, vlan, ppp]).expect("map");
        assert_eq!(m.len(), 3);
        assert_eq!(
            m[0].rel_path,
            "networkd/90-vopnsense-br-wan.network.d/50-vopnsense-fallback.conf"
        );
        assert!(!m[0].content.contains("[Match]"));
        assert!(m[0].content.contains("DHCP=ipv4"));
        assert_eq!(
            m[0].install_path.as_deref(),
            Some(std::path::Path::new(
                "/etc/systemd/network/90-vopnsense-br-wan.network.d/50-vopnsense-fallback.conf"
            ))
        );
        assert_eq!(
            m[1].rel_path,
            "networkd/90-vopnsense-fallback-br-lan.20.netdev"
        );
        assert_eq!(
            m[2].rel_path,
            "networkd/90-vopnsense-fallback-vop-ppp0.network"
        );
        let odd = RenderedFile::new("networkd/10-other.network", None, 0o644, String::new());
        assert!(map_networkd(&[odd]).is_err());
        let bad = RenderedFile::new(
            "networkd/90-vopnsense-br-lan.network",
            None,
            0o644,
            "garbage".into(),
        );
        assert!(map_networkd(&[bad]).is_err());
    }

    #[test]
    fn secret_content() {
        assert_eq!(
            pppoe_secret_content(&Secret::new("pw".into()))
                .expect("ok")
                .expose(),
            "pw\n"
        );
        for bad in ["", "a\"b", "a\\b", "a\nb"] {
            assert!(
                pppoe_secret_content(&Secret::new(bad.into())).is_err(),
                "{bad:?}"
            );
        }
        assert!(pppoe_secret_content(&Secret::new("x".repeat(257))).is_err());
    }
}
