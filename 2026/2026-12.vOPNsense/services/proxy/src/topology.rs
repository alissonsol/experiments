//! Requirements: PRX-002, PRX-006, NET-007, NET-008, NET-009, CERT-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42682bc4-8007-4167-8814-501be08f2b21
//!
//! Firewall topology seen by the proxy rule producers: which OPNsense
//! interface keys are WAN, management and protected networks, and the
//! gateway addresses of each protected network. The mapping from network
//! name to OPNsense interface key (`lan`, `opt1`, ...) is decided by the
//! guest configuration renderer; the controller passes it in here.

use crate::error::ProxyError;
use ipnet::{Ipv4Net, Ipv6Net};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use vop_domain::config::{NetCfg, V6Addressing};

/// One protected network (untagged LAN or VLAN) as a guest interface.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProtectedInterface {
    /// Network name from the desired configuration (`LAN`, `IoT`, ...).
    pub network: String,
    /// OPNsense interface key (`lan`, `opt1`, ...).
    pub key: String,
    /// Guest device (`vtnet1`, `vtnet1_vlan20`, ...).
    pub device: String,
    /// IPv4 subnet.
    pub v4: Option<Ipv4Net>,
    /// Appliance IPv4 gateway address.
    pub gw4: Option<Ipv4Addr>,
    /// IPv6 prefix, when known (static, or the current delegated prefix).
    pub v6: Option<Ipv6Net>,
    /// Appliance IPv6 gateway address, when known.
    pub gw6: Option<Ipv6Addr>,
    /// Managed-network mode (design 15.3).
    pub managed_network: bool,
}

impl ProtectedInterface {
    /// Builds the interface description of a configured network.
    /// `runtime_v6` supplies the current delegated prefix and gateway for
    /// track-mode networks (`None` until the prefix is known).
    pub fn from_net(
        net: &NetCfg,
        key: &str,
        device: &str,
        runtime_v6: Option<(Ipv6Net, Ipv6Addr)>,
    ) -> ProtectedInterface {
        let (v6, gw6) = match net.v6.as_ref().map(|v| &v.addressing) {
            Some(V6Addressing::Static { prefix, gateway }) => (Some(*prefix), Some(*gateway)),
            Some(V6Addressing::Track { .. }) => match runtime_v6 {
                Some((p, g)) => (Some(p), Some(g)),
                None => (None, None),
            },
            None => (None, None),
        };
        ProtectedInterface {
            network: net.name.clone(),
            key: key.to_owned(),
            device: device.to_owned(),
            v4: net.v4,
            gw4: net.gw4,
            v6,
            gw6,
            managed_network: net.managed_network,
        }
    }
}

/// Interface keys and devices of the guest firewall.
///
/// The WAN and management *devices* are taken from the `vop-opnsense`
/// interface map by the caller; this crate never assumes guest NIC names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirewallTopology {
    /// WAN interface key (normally `wan`).
    pub wan: String,
    /// Management interface key.
    pub mgmt: String,
    /// Guest device of the WAN interface (from the `vop-opnsense` interface map).
    pub wan_device: String,
    /// Guest device of the management interface (from the `vop-opnsense` interface map).
    pub mgmt_device: String,
    /// Protected networks.
    pub protected: Vec<ProtectedInterface>,
}

/// True for a pf/OPNsense interface token.
pub(crate) fn iface_token_ok(s: &str) -> bool {
    !s.is_empty() && s.len() <= 16 && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

impl FirewallTopology {
    /// Validates keys: well-formed, unique, and no protected network uses
    /// the WAN or management key or the WAN/management devices.
    pub fn validate(&self) -> Result<(), ProxyError> {
        for k in [&self.wan, &self.mgmt] {
            if !iface_token_ok(k) {
                return Err(ProxyError::Topology(format!("invalid interface key {k:?}")));
            }
        }
        if self.wan == self.mgmt {
            return Err(ProxyError::Topology(
                "WAN and management share a key".into(),
            ));
        }
        for d in [&self.wan_device, &self.mgmt_device] {
            if !iface_token_ok(d) {
                return Err(ProxyError::Topology(format!("invalid device {d:?}")));
            }
        }
        if self.wan_device.eq_ignore_ascii_case(&self.mgmt_device) {
            return Err(ProxyError::Topology(
                "WAN and management share a device".into(),
            ));
        }
        let reserved = [
            self.wan_device.to_ascii_lowercase(),
            self.mgmt_device.to_ascii_lowercase(),
        ];
        let mut keys = BTreeSet::new();
        let mut names = BTreeSet::new();
        for p in &self.protected {
            if !iface_token_ok(&p.key) || !iface_token_ok(&p.device) {
                return Err(ProxyError::Topology(format!(
                    "invalid interface for {}",
                    p.network
                )));
            }
            if p.key == self.wan || p.key == self.mgmt {
                return Err(ProxyError::Topology(format!(
                    "protected network {} uses the WAN or management interface",
                    p.network
                )));
            }
            let dev = p.device.to_ascii_lowercase();
            // The device itself, or a VLAN/child device on it (`<dev>_...`).
            let on_reserved = reserved.iter().any(|r| {
                dev == *r
                    || dev
                        .strip_prefix(r.as_str())
                        .is_some_and(|t| t.starts_with('_'))
            });
            if on_reserved {
                return Err(ProxyError::Topology(format!(
                    "protected network {} uses the WAN or management device",
                    p.network
                )));
            }
            if !keys.insert(p.key.as_str()) || !names.insert(p.network.as_str()) {
                return Err(ProxyError::Topology(format!(
                    "duplicate network or key {}",
                    p.key
                )));
            }
        }
        Ok(())
    }

    /// Gateway addresses of every protected network (IPv4 then IPv6 per
    /// network, sorted and de-duplicated). These are the original
    /// destinations of probe connections (design 15.5) and the appliance's
    /// own addresses for the Squid recursion guard.
    pub fn gateway_addrs(&self) -> Vec<IpAddr> {
        let mut v: Vec<IpAddr> = self
            .protected
            .iter()
            .flat_map(|p| {
                p.gw4
                    .map(IpAddr::V4)
                    .into_iter()
                    .chain(p.gw6.map(IpAddr::V6))
            })
            .collect();
        v.sort();
        v.dedup();
        v
    }

    /// Looks up a protected network by name.
    pub fn network(&self, name: &str) -> Result<&ProtectedInterface, ProxyError> {
        self.protected
            .iter()
            .find(|p| p.network == name)
            .ok_or_else(|| ProxyError::UnknownNetwork(name.to_owned()))
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use vop_domain::config::{RaMode, V6NetCfg};

    /// A topology with LAN (`lan`) and IoT (`opt1`) used by unit tests.
    pub fn topo() -> FirewallTopology {
        let lan = NetCfg::default();
        let iot = NetCfg {
            name: "IoT".into(),
            v4: Some("192.168.20.0/24".parse().expect("n")),
            gw4: Some("192.168.20.1".parse().expect("a")),
            v6: Some(V6NetCfg {
                addressing: V6Addressing::Static {
                    prefix: "fd00:20::/64".parse().expect("p"),
                    gateway: "fd00:20::1".parse().expect("g"),
                },
                ra: RaMode::Slaac,
                dhcp6_range: None,
            }),
            ..NetCfg::default()
        };
        FirewallTopology {
            wan: "wan".into(),
            mgmt: "opt9".into(),
            wan_device: "vtnet0".into(),
            mgmt_device: "vtnet2".into(),
            protected: vec![
                ProtectedInterface::from_net(&lan, "lan", "vtnet1", None),
                ProtectedInterface::from_net(&iot, "opt1", "vtnet1_vlan20", None),
            ],
        }
    }

    #[test]
    fn from_net_v6_sources() {
        let t = topo();
        assert_eq!(t.protected[0].gw6, None);
        assert_eq!(t.protected[1].gw6, Some("fd00:20::1".parse().expect("a")));
        let lan = NetCfg::default();
        let p = ProtectedInterface::from_net(
            &lan,
            "lan",
            "vtnet1",
            Some((
                "2001:db8:1::/64".parse().expect("p"),
                "2001:db8:1::1".parse().expect("a"),
            )),
        );
        assert_eq!(p.gw6, Some("2001:db8:1::1".parse().expect("a")));
        let no6 = NetCfg {
            v6: None,
            ..NetCfg::default()
        };
        assert_eq!(
            ProtectedInterface::from_net(&no6, "lan", "vtnet1", None).v6,
            None
        );
        assert!(t.validate().is_ok());
        assert_eq!(
            t.gateway_addrs(),
            vec![
                "192.168.1.1".parse::<IpAddr>().expect("a"),
                "192.168.20.1".parse().expect("a"),
                "fd00:20::1".parse().expect("a"),
            ]
        );
        assert!(t.network("IoT").is_ok());
        assert_eq!(
            t.network("nope"),
            Err(ProxyError::UnknownNetwork("nope".into()))
        );
    }

    #[test]
    fn validation_rejects_wan_mgmt_and_duplicates() {
        let mut t = topo();
        t.protected[0].key = "wan".into();
        assert!(t.validate().is_err());
        let mut t = topo();
        t.protected[0].device = "vtnet0".into();
        assert!(t.validate().is_err());
        let mut t = topo();
        t.protected[0].device = "vtnet2".into();
        assert!(t.validate().is_err());
        let mut t = topo();
        t.protected[0].device = "vtnet0_vlan5".into();
        assert!(t.validate().is_err());
        // Device names come from the topology, not from literals.
        let mut t = topo();
        t.wan_device = "igc0".into();
        t.mgmt_device = "igc2".into();
        t.protected[0].device = "vtnet0".into();
        assert!(t.validate().is_ok());
        t.protected[1].device = "igc0_vlan20".into();
        assert!(t.validate().is_err());
        let mut t = topo();
        t.protected[0].device = "vtnet20".into();
        assert!(t.validate().is_ok());
        let mut t = topo();
        t.mgmt_device = "VTNET0".into();
        assert!(t.validate().is_err());
        let mut t = topo();
        t.wan_device = "a b".into();
        assert!(t.validate().is_err());
        let mut t = topo();
        t.protected[1].key = "lan".into();
        assert!(t.validate().is_err());
        let mut t = topo();
        t.mgmt = "wan".into();
        assert!(t.validate().is_err());
        let mut t = topo();
        t.wan = "w an".into();
        assert!(t.validate().is_err());
        let mut t = topo();
        t.protected[0].key = "l;an".into();
        assert!(t.validate().is_err());
    }
}
