//! Requirements: SEC-001, SEC-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422c3ffe-0337-49e3-b044-a193f1c3a462
//!
//! Minimal CIDR type used for `HOME_NET`, suppression targets and VLAN
//! interface names. The crate does not depend on `ipnet`; protected
//! networks from [`vop_domain::config::DesiredConfig`] are converted through
//! their textual form.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;
use vop_domain::config::{DesiredConfig, V6Addressing};

/// CIDR parse errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CidrError {
    /// The address part is not an IP address.
    #[error("invalid address in {0:?}")]
    Address(String),
    /// The prefix length is missing, not a number or too long.
    #[error("invalid prefix length in {0:?}")]
    Prefix(String),
}

/// An IP network in CIDR notation. The address is always truncated to the
/// network address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

fn max_prefix(addr: &IpAddr) -> u8 {
    match addr {
        IpAddr::V4(_) => 32,
        IpAddr::V6(_) => 128,
    }
}

fn mask_bits(addr: IpAddr, prefix: u8) -> IpAddr {
    match addr {
        IpAddr::V4(a) => {
            let bits = u32::from(a);
            let mask = if prefix == 0 {
                0
            } else {
                u32::MAX << (32 - u32::from(prefix))
            };
            IpAddr::V4((bits & mask).into())
        }
        IpAddr::V6(a) => {
            let bits = u128::from(a);
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - u32::from(prefix))
            };
            IpAddr::V6((bits & mask).into())
        }
    }
}

impl Cidr {
    /// Builds a network; the address is truncated to the prefix.
    pub fn new(addr: IpAddr, prefix: u8) -> Result<Cidr, CidrError> {
        if prefix > max_prefix(&addr) {
            return Err(CidrError::Prefix(format!("{addr}/{prefix}")));
        }
        Ok(Cidr {
            addr: mask_bits(addr, prefix),
            prefix,
        })
    }

    /// A single host (`/32` or `/128`).
    pub fn host(addr: IpAddr) -> Cidr {
        Cidr {
            addr,
            prefix: max_prefix(&addr),
        }
    }

    /// Network address.
    pub fn addr(&self) -> IpAddr {
        self.addr
    }

    /// Prefix length.
    pub fn prefix(&self) -> u8 {
        self.prefix
    }

    /// True for IPv4 networks.
    pub fn is_v4(&self) -> bool {
        self.addr.is_ipv4()
    }

    /// True if the network covers the whole address family (`/0`).
    pub fn is_everything(&self) -> bool {
        self.prefix == 0
    }

    /// True if `ip` lies inside the network.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                mask_bits(ip, self.prefix) == self.addr
            }
            _ => false,
        }
    }

    /// Derives the `/64` of a tracked LAN from a delegated IPv6 prefix
    /// (`subnet_id` is placed in the bits between the delegated length and
    /// 64). Returns `None` if `self` is not IPv6, longer than `/64`, or the
    /// subnet ID does not fit.
    pub fn track_subnet(&self, subnet_id: u16) -> Option<Cidr> {
        let IpAddr::V6(base) = self.addr else {
            return None;
        };
        if self.prefix > 64 {
            return None;
        }
        let free_bits = 64 - u32::from(self.prefix);
        if free_bits < 16 && u32::from(subnet_id) >= (1u32 << free_bits) {
            return None;
        }
        let net = u128::from(base) | (u128::from(subnet_id) << 64);
        Cidr::new(IpAddr::V6(Ipv6Addr::from(net)), 64).ok()
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

impl FromStr for Cidr {
    type Err = CidrError;

    /// Parses `addr/len`; a bare address becomes a host network.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = s.trim();
        match s.split_once('/') {
            Some((a, p)) => {
                let addr: IpAddr = a.parse().map_err(|_| CidrError::Address(s.to_owned()))?;
                let prefix: u8 = p.parse().map_err(|_| CidrError::Prefix(s.to_owned()))?;
                Cidr::new(addr, prefix)
            }
            None => s
                .parse::<IpAddr>()
                .map(Cidr::host)
                .map_err(|_| CidrError::Address(s.to_owned())),
        }
    }
}

impl TryFrom<String> for Cidr {
    type Error = CidrError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        s.parse()
    }
}

impl From<Cidr> for String {
    fn from(c: Cidr) -> String {
        c.to_string()
    }
}

/// Every protected network of the configuration as `HOME_NET` entries
/// (IPv4 subnets, static IPv6 prefixes and, when `delegated_v6` is known,
/// the tracked `/64`s). Duplicates are removed; order is stable (v4 first
/// as configured, then v6).
pub fn home_net_from_config(cfg: &DesiredConfig, delegated_v6: Option<Cidr>) -> Vec<Cidr> {
    let mut v4 = Vec::new();
    let mut v6 = Vec::new();
    for net in cfg.protected_networks() {
        if let Some(c) = net
            .v4
            .as_ref()
            .and_then(|n| n.to_string().parse::<Cidr>().ok())
        {
            v4.push(c);
        }
        if let Some(v6cfg) = &net.v6 {
            let c = match &v6cfg.addressing {
                V6Addressing::Static { prefix, .. } => prefix.to_string().parse::<Cidr>().ok(),
                V6Addressing::Track { pd_subnet_id } => {
                    delegated_v6.and_then(|d| d.track_subnet(*pd_subnet_id))
                }
            };
            v6.extend(c);
        }
    }
    let mut out: Vec<Cidr> = Vec::new();
    for c in v4.into_iter().chain(v6) {
        if !out.contains(&c) {
            out.push(c);
        }
    }
    out
}

/// Extracts the 802.1Q tag from a FreeBSD/OPNsense VLAN device name:
/// `vlan0.20`, `vtnet1.20`, `vtnet1_vlan20` and `vlan20` are recognised.
pub fn vlan_from_iface(iface: &str) -> Option<u16> {
    let digits = if let Some((_, tail)) = iface.rsplit_once("_vlan") {
        tail
    } else if let Some((_, tail)) = iface.rsplit_once('.') {
        tail
    } else {
        let tail = iface.strip_prefix("vlan")?;
        if tail.starts_with('0') && tail.len() > 1 {
            // `vlan01` style sequential device names carry no tag.
            return None;
        }
        tail
    };
    let id: u16 = digits.parse().ok()?;
    (1..=4094).contains(&id).then_some(id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_domain::config::{NetCfg, RaMode, V6NetCfg, VlanCfg};

    #[test]
    fn parse_and_contains() {
        let c: Cidr = "192.168.1.77/24".parse().expect("cidr");
        assert_eq!(c.to_string(), "192.168.1.0/24");
        assert!(c.contains("192.168.1.5".parse().expect("ip")));
        assert!(!c.contains("192.168.2.5".parse().expect("ip")));
        assert!(!c.contains("::1".parse().expect("ip")));
        assert!(c.is_v4());
        assert_eq!(c.prefix(), 24);
        let h: Cidr = "2001:db8::1".parse().expect("host");
        assert_eq!(h.to_string(), "2001:db8::1/128");
        assert!(!h.is_v4());
        let all: Cidr = "::/0".parse().expect("all");
        assert!(all.is_everything());
        assert!(all.contains("2001:db8::5".parse().expect("ip")));
        assert!(
            "0.0.0.0/0"
                .parse::<Cidr>()
                .expect("all")
                .contains("8.8.8.8".parse().expect("ip"))
        );
        assert!(matches!("x/24".parse::<Cidr>(), Err(CidrError::Address(_))));
        assert!(matches!(
            "1.2.3.4/33".parse::<Cidr>(),
            Err(CidrError::Prefix(_))
        ));
        assert!(matches!(
            "1.2.3.4/a".parse::<Cidr>(),
            Err(CidrError::Prefix(_))
        ));
        assert!(matches!("nope".parse::<Cidr>(), Err(CidrError::Address(_))));
        let json = serde_json::to_string(&c).expect("ser");
        assert_eq!(json, "\"192.168.1.0/24\"");
        let back: Cidr = serde_json::from_str(&json).expect("de");
        assert_eq!(back, c);
        assert_eq!(c.addr().to_string(), "192.168.1.0");
    }

    #[test]
    fn tracking() {
        let pd: Cidr = "2001:db8:1200::/56".parse().expect("pd");
        assert_eq!(
            pd.track_subnet(3).expect("t").to_string(),
            "2001:db8:1200:3::/64"
        );
        assert_eq!(pd.track_subnet(256), None);
        let pd48: Cidr = "2001:db8::/48".parse().expect("pd");
        assert_eq!(
            pd48.track_subnet(0xffff).expect("t").to_string(),
            "2001:db8:0:ffff::/64"
        );
        let long: Cidr = "2001:db8::/80".parse().expect("long");
        assert_eq!(long.track_subnet(0), None);
        let v4: Cidr = "10.0.0.0/8".parse().expect("v4");
        assert_eq!(v4.track_subnet(0), None);
    }

    #[test]
    fn home_net() {
        let mut cfg = DesiredConfig::default();
        cfg.lan.untagged = Some(NetCfg::default());
        cfg.vlans.push(VlanCfg {
            id: 20,
            net: NetCfg {
                name: "IoT".into(),
                v4: Some("192.168.20.0/24".parse().expect("net")),
                v6: Some(V6NetCfg {
                    addressing: V6Addressing::Static {
                        prefix: "2001:db8:20::/64".parse().expect("p"),
                        gateway: "2001:db8:20::1".parse().expect("gw"),
                    },
                    ra: RaMode::Slaac,
                    dhcp6_range: None,
                }),
                ..NetCfg::default()
            },
        });
        let without = home_net_from_config(&cfg, None);
        let txt: Vec<String> = without.iter().map(ToString::to_string).collect();
        assert_eq!(
            txt,
            vec!["192.168.1.0/24", "192.168.20.0/24", "2001:db8:20::/64"]
        );
        let with = home_net_from_config(&cfg, Some("2001:db8:ff00::/56".parse().expect("pd")));
        let txt: Vec<String> = with.iter().map(ToString::to_string).collect();
        assert_eq!(
            txt,
            vec![
                "192.168.1.0/24",
                "192.168.20.0/24",
                "2001:db8:ff00::/64",
                "2001:db8:20::/64"
            ]
        );
    }

    #[test]
    fn vlan_names() {
        assert_eq!(vlan_from_iface("vlan0.20"), Some(20));
        assert_eq!(vlan_from_iface("vtnet1.30"), Some(30));
        assert_eq!(vlan_from_iface("vtnet1_vlan40"), Some(40));
        assert_eq!(vlan_from_iface("vlan50"), Some(50));
        assert_eq!(vlan_from_iface("vlan01"), None);
        assert_eq!(vlan_from_iface("vtnet1"), None);
        assert_eq!(vlan_from_iface("vlan0.5000"), None);
        assert_eq!(vlan_from_iface("vlan0.x"), None);
    }
}
