//! Requirements: NET-001, NET-002, NET-003, NET-004, NET-008, NET-009, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429dbc2e-561b-4753-a4ca-74b2ff615848
//!
//! Host-side naming model shared by every renderer: fixed interface names
//! (`br-wan`, `br-lan`, VM taps, management bridge, PPPoE link), install
//! paths, the validated physical NIC names ([`HostNics`]) and the
//! resolved list of protected networks with their host-side interface
//! ([`ProtectedNet`]: `br-lan` for the untagged LAN, `br-lan.<vid>` for a
//! VLAN).

use crate::error::{NetworkError, Result};
use ipnet::{IpNet, Ipv4Net};
use std::net::{IpAddr, Ipv4Addr};
use vop_contracts::names;
use vop_contracts::privileged::validate_ifname;
use vop_domain::config::{DesiredConfig, NetCfg, Wan6, WanMode};

/// WAN bridge (`vop_contracts::names::BRIDGE_WAN`).
pub const BR_WAN: &str = names::BRIDGE_WAN;
/// LAN bridge (VLAN-aware trunk, `vop_contracts::names::BRIDGE_LAN`).
pub const BR_LAN: &str = names::BRIDGE_LAN;
/// VM taps (libvirt `<target dev=.../>`, guest `vtnet0`/`vtnet1`/`vtnet2`):
/// the single definitions in `vop_contracts::names`, shared with
/// `vop-virtualization`'s domain XML. libvirt ignores target names with
/// its reserved prefixes ([`LIBVIRT_RESERVED_TAP_PREFIXES`]).
pub use vop_contracts::names::{TAP_LAN, TAP_MGMT, TAP_WAN};
/// Every VM tap, in guest NIC order.
pub const VM_TAPS: [&str; 3] = [TAP_WAN, TAP_LAN, TAP_MGMT];
/// Prefixes libvirt reserves for generated device names; a
/// `<target dev=...>` starting with one of them is ignored and replaced by
/// a generated name, so no fixed tap name may use them.
pub const LIBVIRT_RESERVED_TAP_PREFIXES: [&str; 3] = ["vnet", "vif", "macvtap"];
/// Host side of the isolated management network (NET-009).
pub const MGMT_BRIDGE: &str = names::BRIDGE_MGMT;
/// PPPoE interface name used by the fallback `pppd` (`ifname`).
pub const PPP_IFNAME: &str = names::FALLBACK_PPP_IFACE;
/// Prefix of every file vOPNsense owns under `/etc/systemd/network` and
/// `/etc/NetworkManager/conf.d`.
pub const FILE_PREFIX: &str = "90-vopnsense-";
/// systemd-networkd configuration directory.
pub const NETWORKD_DIR: &str = "/etc/systemd/network";
/// NetworkManager drop-in that marks the vOPNsense devices unmanaged.
pub const NM_CONF_PATH: &str = "/etc/NetworkManager/conf.d/90-vopnsense-unmanaged.conf";
/// Helper-private runtime directory of the active fallback (root 0700,
/// tmpfs): `vopnsense-privileged` copies `dnsmasq.conf` and the lease seed
/// there and renders the pppd options file (with the PPPoE password) there.
/// Nothing in this crate writes it; it is documented here because the
/// transient units' argv in the step lists refers to it.
pub const HELPER_FALLBACK_RUN_DIR: &str = "/run/vopnsense-privileged/fallback";
/// dnsmasq configuration used by the running fallback.
pub const DNSMASQ_CONF_PATH: &str = "/run/vopnsense-privileged/fallback/dnsmasq.conf";
/// dnsmasq lease file used by the running fallback (seeded from the
/// profile's `dnsmasq.leases`).
pub const DNSMASQ_LEASEFILE: &str = "/run/vopnsense-privileged/fallback/dnsmasq.leases";
/// dnsmasq PID file.
pub const DNSMASQ_PIDFILE: &str = "/run/vopnsense-privileged/fallback/dnsmasq.pid";
/// Transient unit running dnsmasq during fail-open.
pub const DNSMASQ_UNIT: &str = "vopnsense-fallback-dnsmasq";
/// Root-only pppd options file rendered by the helper (contains the
/// password; removed at deactivation).
pub const PPP_OPTIONS_PATH: &str = "/run/vopnsense-privileged/fallback/pppoe.options";
/// Transient unit running pppd during fail-open.
pub const PPP_UNIT: &str = "vopnsense-fallback-pppd";
/// DNS servers file written by `pppd usepeerdns`.
pub const PPP_RESOLV_PATH: &str = "/etc/ppp/resolv.conf";
/// Upstream resolvers learned by systemd-resolved (from WAN DHCP/RA).
pub const RESOLVED_UPSTREAM_PATH: &str = "/run/systemd/resolve/resolv.conf";

/// Names that physical NICs may not have because vOPNsense uses them.
const RESERVED_PREFIXES: [&str; 7] = ["br-wan", "br-lan", "vnet", "vif", "macvtap", "vop", "lo"];

/// Validated kernel names of the physical WAN and LAN NICs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostNics {
    /// Physical WAN NIC.
    pub wan: String,
    /// Physical LAN NIC.
    pub lan: String,
}

impl HostNics {
    /// Validates the names: Linux interface syntax, distinct, and not one
    /// of the names vOPNsense creates.
    pub fn new(wan: impl Into<String>, lan: impl Into<String>) -> Result<Self> {
        let (wan, lan) = (wan.into(), lan.into());
        for n in [&wan, &lan] {
            validate_ifname(n).map_err(|_| NetworkError::InvalidInterface(n.clone()))?;
            if RESERVED_PREFIXES.iter().any(|p| n.starts_with(p)) {
                return Err(NetworkError::InvalidInterface(n.clone()));
            }
        }
        if wan == lan {
            return Err(NetworkError::InvalidInterface(lan));
        }
        Ok(HostNics { wan, lan })
    }

    /// Current names of the role NICs from the configuration (`name` of
    /// the persisted identity). Prefer
    /// [`crate::validate::resolve_roles`], which checks the identity
    /// against the discovered inventory first (NET-002).
    pub fn from_config(cfg: &DesiredConfig) -> Result<Self> {
        let wan = cfg
            .interfaces
            .wan
            .as_ref()
            .ok_or(NetworkError::MissingRole("wan"))?;
        let lan = cfg
            .interfaces
            .lan
            .as_ref()
            .ok_or(NetworkError::MissingRole("lan"))?;
        HostNics::new(wan.name.clone(), lan.name.clone())
    }
}

/// Host-side interface of a protected network: `br-lan` (untagged) or
/// `br-lan.<vid>`.
pub fn lan_ifname(vlan: Option<u16>) -> String {
    match vlan {
        None => BR_LAN.to_owned(),
        Some(v) => format!("{BR_LAN}.{v}"),
    }
}

/// One protected network with its host-side interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProtectedNet<'a> {
    /// Network name (`LAN`, `IoT`, ...).
    pub name: &'a str,
    /// VLAN ID (`None` = untagged LAN).
    pub vlan: Option<u16>,
    /// Host interface used by the fallback.
    pub host_if: String,
    /// Settings.
    pub net: &'a NetCfg,
}

impl ProtectedNet<'_> {
    /// Destinations of the network's static routes (NET-004): networks
    /// reached through a router inside this network, treated as part of it
    /// by the firewall and NAT.
    pub fn routed(&self) -> Vec<IpNet> {
        self.net
            .static_routes
            .iter()
            .map(|r| r.dest.trunc())
            .collect()
    }

    /// IPv4 gateway address with the subnet prefix (`192.168.1.1/24`).
    pub fn gw4_cidr(&self) -> Option<Ipv4Net> {
        match (self.net.gw4, self.net.v4) {
            (Some(gw), Some(net)) => Ipv4Net::new(gw, net.prefix_len()).ok(),
            _ => None,
        }
    }

    /// True if `addr` lies inside one of this network's configured subnets.
    pub fn contains(&self, addr: IpAddr) -> bool {
        match addr {
            IpAddr::V4(a) => self.net.v4.is_some_and(|n| n.trunc().contains(&a)),
            IpAddr::V6(a) => match self.net.v6.as_ref().map(|v| &v.addressing) {
                Some(vop_domain::config::V6Addressing::Static { prefix, .. }) => {
                    prefix.trunc().contains(&a)
                }
                _ => false,
            },
        }
    }
}

/// Protected networks in configuration order (untagged LAN first).
pub fn protected_nets(cfg: &DesiredConfig) -> Vec<ProtectedNet<'_>> {
    let mut out = Vec::new();
    if let Some(n) = &cfg.lan.untagged {
        out.push(ProtectedNet {
            name: &n.name,
            vlan: None,
            host_if: lan_ifname(None),
            net: n,
        });
    }
    for v in &cfg.vlans {
        out.push(ProtectedNet {
            name: &v.net.name,
            vlan: Some(v.id),
            host_if: lan_ifname(Some(v.id)),
            net: &v.net,
        });
    }
    out
}

/// The fallback WAN interfaces.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WanIfaces {
    /// Link carrying WAN frames: `br-wan` or `br-wan.<vid>` (WAN VLAN).
    pub link: String,
    /// Layer-3 WAN interface: `link`, or [`PPP_IFNAME`] for PPPoE.
    pub l3: String,
    /// PPPoE mode.
    pub pppoe: bool,
}

/// WAN interfaces for the configuration.
pub fn wan_ifaces(cfg: &DesiredConfig) -> WanIfaces {
    let link = match cfg.wan.vlan {
        Some(v) => format!("{BR_WAN}.{v}"),
        None => BR_WAN.to_owned(),
    };
    let pppoe = matches!(cfg.wan.mode4, WanMode::Pppoe { .. });
    WanIfaces {
        l3: if pppoe {
            PPP_IFNAME.to_owned()
        } else {
            link.clone()
        },
        link,
        pppoe,
    }
}

/// True if the WAN has IPv6 configured.
pub fn wan_has_v6(cfg: &DesiredConfig) -> bool {
    !matches!(cfg.wan.v6, Wan6::None)
}

/// RFC 1918 private IPv4 ranges (outbound NAT sources, NET-007).
pub fn rfc1918() -> [Ipv4Net; 3] {
    [
        Ipv4Net::new(Ipv4Addr::new(10, 0, 0, 0), 8).unwrap_or_default(),
        Ipv4Net::new(Ipv4Addr::new(172, 16, 0, 0), 12).unwrap_or_default(),
        Ipv4Net::new(Ipv4Addr::new(192, 168, 0, 0), 16).unwrap_or_default(),
    ]
}

/// Protected IPv4 subnets that need outbound NAT (inside RFC 1918), with
/// a label, in configuration order: each network's own subnet (label =
/// network name) followed by its RFC 1918 static-route destinations
/// (label `<network>-route-<dest>`, NET-004).
pub fn nat_sources(cfg: &DesiredConfig) -> Vec<(String, Ipv4Net)> {
    let mut out = Vec::new();
    for p in protected_nets(cfg) {
        out.extend(p.net.v4.map(|n| (p.name.to_owned(), n.trunc())));
        out.extend(p.routed().into_iter().filter_map(|d| match d {
            IpNet::V4(n) => Some((format!("{}-route-{n}", p.name), n)),
            IpNet::V6(_) => None,
        }));
    }
    out.retain(|(_, n)| rfc1918().iter().any(|r| r.contains(n)));
    out
}

/// Every configured protected IPv4 subnet as [`IpNet`].
pub fn protected_v4_nets(cfg: &DesiredConfig) -> Vec<IpNet> {
    protected_nets(cfg)
        .into_iter()
        .filter_map(|p| p.net.v4.map(|n| IpNet::V4(n.trunc())))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_fixtures::dual_stack;

    #[test]
    fn host_nics_validation() {
        assert!(HostNics::new("enp1s0", "enp2s0").is_ok());
        assert!(HostNics::new("enp1s0", "enp1s0").is_err());
        assert!(HostNics::new("br-wan", "enp2s0").is_err());
        assert!(HostNics::new("enp1s0", "vop-lan").is_err());
        assert!(HostNics::new("enp1s0", "vnet3").is_err());
        assert!(HostNics::new("enp1s0", "bad name").is_err());
        assert!(HostNics::new("lo", "enp2s0").is_err());
        let cfg = dual_stack();
        assert_eq!(
            HostNics::from_config(&cfg).expect("nics"),
            HostNics::new("enp1s0", "enp2s0").expect("n")
        );
        let mut c = cfg.clone();
        c.interfaces.wan = None;
        assert_eq!(
            HostNics::from_config(&c),
            Err(NetworkError::MissingRole("wan"))
        );
        let mut c = cfg;
        c.interfaces.lan = None;
        assert_eq!(
            HostNics::from_config(&c),
            Err(NetworkError::MissingRole("lan"))
        );
    }

    #[test]
    fn tap_names_usable_by_libvirt() {
        for tap in VM_TAPS {
            assert!(
                !LIBVIRT_RESERVED_TAP_PREFIXES
                    .iter()
                    .any(|p| tap.starts_with(p)),
                "{tap} uses a libvirt-reserved prefix"
            );
            validate_ifname(tap).expect("valid ifname");
        }
        assert_eq!(
            (TAP_WAN, TAP_LAN, TAP_MGMT),
            ("vop-wan", "vop-lan", "vop-mgmt")
        );
    }

    #[test]
    fn protected_and_wan() {
        let cfg = dual_stack();
        let nets = protected_nets(&cfg);
        let names: Vec<_> = nets.iter().map(|n| (n.name, n.host_if.as_str())).collect();
        assert_eq!(
            names,
            vec![
                ("LAN", "br-lan"),
                ("IoT", "br-lan.20"),
                ("Guest", "br-lan.30")
            ]
        );
        assert_eq!(
            nets[0].gw4_cidr().map(|n| n.to_string()),
            Some("192.168.1.1/24".into())
        );
        assert!(nets[0].contains("192.168.1.10".parse().expect("a")));
        assert!(!nets[0].contains("2001:db8::1".parse().expect("a")));
        let w = wan_ifaces(&cfg);
        assert_eq!(
            (w.link.as_str(), w.l3.as_str(), w.pppoe),
            ("br-wan", "br-wan", false)
        );
        assert!(wan_has_v6(&cfg));
        // Three subnets plus the LAN's static route 10.20.0.0/16 (NET-004).
        let nat = nat_sources(&cfg);
        assert_eq!(nat.len(), 4);
        assert_eq!(
            nat[1],
            (
                "LAN-route-10.20.0.0/16".to_owned(),
                "10.20.0.0/16".parse().expect("n")
            )
        );
        assert_eq!(
            nets[0].routed(),
            vec!["10.20.0.0/16".parse::<IpNet>().expect("n")]
        );
        assert_eq!(protected_v4_nets(&cfg).len(), 3);
        let p = crate::test_fixtures::pppoe();
        let w = wan_ifaces(&p);
        assert_eq!(
            (w.link.as_str(), w.l3.as_str(), w.pppoe),
            ("br-wan.7", "vop-ppp0", true)
        );
        let s = crate::test_fixtures::static_wan();
        assert!(s.network("Lab").is_some());
        let lab = protected_nets(&s)
            .into_iter()
            .find(|n| n.name == "Lab")
            .expect("lab");
        assert!(lab.contains("2001:db8:100:10::5".parse().expect("a")));
        // Public routed subnet is not NATed.
        assert!(nat_sources(&s).iter().all(|(n, _)| n != "Lab"));
        let none = NetCfg {
            gw4: None,
            ..NetCfg::default()
        };
        let pn = ProtectedNet {
            name: "x",
            vlan: None,
            host_if: "br-lan".into(),
            net: &none,
        };
        assert_eq!(pn.gw4_cidr(), None);
    }
}
