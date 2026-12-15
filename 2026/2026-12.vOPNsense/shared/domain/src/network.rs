//! Requirements: NET-001, NET-002, NET-004, NET-007, NET-009
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bf045a-7245-4ecc-a661-4053171539f5
//!
//! Network primitives shared by configuration, validation and enrollment:
//! [`MacAddr`], stable NIC identity ([`NicIdentity`]: PCI path + permanent
//! MAC, NET-002), protocol and port types, and pure address helpers
//! (overlap, usable host checks, range containment).

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use ts_rs::TS;

/// Error returned when a MAC address cannot be parsed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid MAC address: {0:?}")]
pub struct MacParseError(pub String);

/// An IEEE 802 MAC-48 address, serialized as lowercase `aa:bb:cc:dd:ee:ff`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR, type = "string")]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// Creates an address from its octets.
    pub const fn new(octets: [u8; 6]) -> Self {
        MacAddr(octets)
    }

    /// The octets.
    pub const fn octets(&self) -> [u8; 6] {
        self.0
    }

    /// True for a locally administered address (bit 1 of the first octet).
    pub const fn is_locally_administered(&self) -> bool {
        self.0[0] & 0x02 != 0
    }

    /// True for a multicast/broadcast address (bit 0 of the first octet).
    pub const fn is_multicast(&self) -> bool {
        self.0[0] & 0x01 != 0
    }

    /// True for the all-zero address.
    pub fn is_zero(&self) -> bool {
        self.0 == [0; 6]
    }

    /// True if usable as a unicast interface address.
    pub fn is_valid_unicast(&self) -> bool {
        !self.is_zero() && !self.is_multicast()
    }

    /// Derives a stable locally administered unicast MAC from a seed (used
    /// for generated VM NIC addresses).
    pub fn local_from_seed(seed: &[u8]) -> Self {
        use sha2::{Digest, Sha256};
        let digest = Sha256::digest(seed);
        let mut o = [0u8; 6];
        o.copy_from_slice(&digest[..6]);
        o[0] = (o[0] | 0x02) & 0xfe;
        MacAddr(o)
    }
}

impl fmt::Display for MacAddr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let o = self.0;
        write!(
            f,
            "{:02x}:{:02x}:{:02x}:{:02x}:{:02x}:{:02x}",
            o[0], o[1], o[2], o[3], o[4], o[5]
        )
    }
}

impl FromStr for MacAddr {
    type Err = MacParseError;
    /// Accepts `:` or `-` separated hexadecimal octets, any case.
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || MacParseError(s.to_owned());
        let parts: Vec<&str> = s.split([':', '-']).collect();
        if parts.len() != 6 {
            return Err(err());
        }
        let mut o = [0u8; 6];
        for (i, p) in parts.iter().enumerate() {
            if p.len() != 2 {
                return Err(err());
            }
            o[i] = u8::from_str_radix(p, 16).map_err(|_| err())?;
        }
        Ok(MacAddr(o))
    }
}

impl Serialize for MacAddr {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MacAddr {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

/// Physical/link type of a host NIC as discovered (NET-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum NicKind {
    /// Wired Ethernet with a backing device.
    Ethernet,
    /// Wi-Fi (never usable for WAN/LAN roles, NET-001).
    Wireless,
    /// Virtual or software interface (bridge, veth, tap, ...).
    Virtual,
    /// Anything else.
    Other,
}

/// Stable identity of a physical NIC: PCI path plus permanent MAC
/// (NET-002). Kernel interface names may change; this identity does not.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct NicIdentity {
    /// PCI path `domain:bus:dev.fn`, e.g. `0000:03:00.0`.
    pub pci_path: String,
    /// Permanent (factory) MAC address.
    pub perm_mac: MacAddr,
    /// Interface name last seen for this NIC (informational).
    pub name: String,
    /// NIC type at selection time.
    pub kind: NicKind,
}

impl NicIdentity {
    /// The persisted stable identifier `pci:<path>+<permaddr>`.
    pub fn stable_id(&self) -> String {
        format!("pci:{}+{}", self.pci_path, self.perm_mac)
    }

    /// True when both identities refer to the same physical device (same
    /// PCI path or same permanent MAC).
    pub fn same_device(&self, other: &NicIdentity) -> bool {
        self.pci_path == other.pci_path || self.perm_mac == other.perm_mac
    }

    /// True when the PCI path has the `dddd:bb:dd.f` shape.
    pub fn pci_path_well_formed(&self) -> bool {
        let p = self.pci_path.as_bytes();
        if p.len() != 12 {
            return false;
        }
        p.iter().enumerate().all(|(i, c)| match i {
            4 | 7 => *c == b':',
            10 => *c == b'.',
            11 => (b'0'..=b'7').contains(c),
            _ => c.is_ascii_hexdigit(),
        })
    }
}

/// Transport protocol selector for rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub enum Proto {
    /// TCP only.
    Tcp,
    /// UDP only.
    Udp,
    /// TCP and UDP.
    TcpUdp,
    /// Any protocol (no port matching).
    Any,
}

impl Proto {
    /// True if the two selectors can match the same packet.
    pub fn overlaps(self, other: Proto) -> bool {
        use Proto::*;
        match (self, other) {
            (Any, _) | (_, Any) => true,
            (TcpUdp, _) | (_, TcpUdp) => true,
            (a, b) => a == b,
        }
    }
}

/// An inclusive port range (`start == end` for a single port).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct PortRange {
    /// First port.
    pub start: u16,
    /// Last port (inclusive).
    pub end: u16,
}

impl PortRange {
    /// A single port.
    pub const fn single(port: u16) -> Self {
        PortRange {
            start: port,
            end: port,
        }
    }

    /// True if `start ≥ 1` and `start ≤ end`.
    pub const fn is_valid(&self) -> bool {
        self.start >= 1 && self.start <= self.end
    }

    /// True if the ranges share a port.
    pub const fn overlaps(&self, other: &PortRange) -> bool {
        self.start <= other.end && other.start <= self.end
    }

    /// Number of ports in the range (0 if invalid).
    pub const fn len(&self) -> u32 {
        if self.start > self.end {
            0
        } else {
            (self.end - self.start) as u32 + 1
        }
    }

    /// True if the range contains no port.
    pub const fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl fmt::Display for PortRange {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.start == self.end {
            write!(f, "{}", self.start)
        } else {
            write!(f, "{}-{}", self.start, self.end)
        }
    }
}

/// True if the two networks share any address.
pub fn nets_overlap(a: &IpNet, b: &IpNet) -> bool {
    match (a, b) {
        (IpNet::V4(x), IpNet::V4(y)) => v4_overlap(x, y),
        (IpNet::V6(x), IpNet::V6(y)) => v6_overlap(x, y),
        _ => false,
    }
}

/// True if the two IPv4 networks share any address.
pub fn v4_overlap(a: &Ipv4Net, b: &Ipv4Net) -> bool {
    a.trunc().contains(&b.network()) || b.trunc().contains(&a.network())
}

/// True if the two IPv6 networks share any address.
pub fn v6_overlap(a: &Ipv6Net, b: &Ipv6Net) -> bool {
    a.trunc().contains(&b.network()) || b.trunc().contains(&a.network())
}

/// True if `addr` is inside `net` and is a usable host address: for
/// prefixes up to /30 it is neither the network nor the broadcast address;
/// /31 (RFC 3021) allows both addresses; /32 allows its single address.
pub fn v4_usable_host(net: &Ipv4Net, addr: Ipv4Addr) -> bool {
    let n = net.trunc();
    if !n.contains(&addr) {
        return false;
    }
    if n.prefix_len() >= 31 {
        return true;
    }
    addr != n.network() && addr != n.broadcast()
}

/// True if `addr` is inside `net` and is not the subnet-router anycast
/// address (all-zero interface identifier) unless the prefix is /127 or
/// longer.
pub fn v6_usable_host(net: &Ipv6Net, addr: Ipv6Addr) -> bool {
    let n = net.trunc();
    if !n.contains(&addr) {
        return false;
    }
    n.prefix_len() >= 127 || addr != n.network()
}

/// True if `addr` lies within the inclusive range `[start, end]`.
pub fn v4_in_range(addr: Ipv4Addr, start: Ipv4Addr, end: Ipv4Addr) -> bool {
    let a = u32::from(addr);
    u32::from(start) <= a && a <= u32::from(end)
}

/// True if `addr` lies within the inclusive range `[start, end]`.
pub fn v6_in_range(addr: Ipv6Addr, start: Ipv6Addr, end: Ipv6Addr) -> bool {
    let a = u128::from(addr);
    u128::from(start) <= a && a <= u128::from(end)
}

/// True if `addr` is inside `net` (after truncation of host bits).
pub fn ip_in_net(net: &IpNet, addr: IpAddr) -> bool {
    net.trunc().contains(&addr)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;
    use proptest::prelude::*;

    fn n4(s: &str) -> Ipv4Net {
        s.parse().expect("net")
    }

    #[test]
    fn mac_parse_format_and_flags() {
        let m: MacAddr = "AA-bb-CC-dd-EE-ff".parse().expect("mac");
        assert_eq!(m.to_string(), "aa:bb:cc:dd:ee:ff");
        assert_eq!(m.octets(), [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff]);
        assert!(m.is_locally_administered());
        assert!(!m.is_multicast());
        assert!(m.is_valid_unicast());
        assert!(!MacAddr::default().is_valid_unicast());
        assert!(MacAddr::new([1, 0, 0, 0, 0, 0]).is_multicast());
        for bad in [
            "",
            "aa:bb",
            "aa:bb:cc:dd:ee:fg",
            "aaa:bb:cc:dd:ee:f",
            "aa:bb:cc:dd:ee:ff:00",
        ] {
            assert!(bad.parse::<MacAddr>().is_err(), "{bad}");
        }
        json_round_trip(&m);
        assert!(serde_json::from_str::<MacAddr>("\"zz\"").is_err());
        let g = MacAddr::local_from_seed(b"vm-wan");
        assert!(g.is_locally_administered() && g.is_valid_unicast());
        assert_eq!(g, MacAddr::local_from_seed(b"vm-wan"));
    }

    #[test]
    fn nic_identity() {
        let a = NicIdentity {
            pci_path: "0000:03:00.0".into(),
            perm_mac: "00:11:22:33:44:55".parse().expect("mac"),
            name: "enp3s0".into(),
            kind: NicKind::Ethernet,
        };
        assert_eq!(a.stable_id(), "pci:0000:03:00.0+00:11:22:33:44:55");
        assert!(a.pci_path_well_formed());
        let mut b = a.clone();
        b.pci_path = "0000:04:00.0".into();
        assert!(a.same_device(&b));
        b.perm_mac = "00:11:22:33:44:56".parse().expect("mac");
        assert!(!a.same_device(&b));
        for bad in ["0000:03:00", "0000-03:00.0", "0000:03:00.8", "g000:03:00.0"] {
            let mut c = a.clone();
            c.pci_path = bad.into();
            assert!(!c.pci_path_well_formed(), "{bad}");
        }
        json_round_trip(&a);
    }

    #[test]
    fn proto_and_ports() {
        assert!(Proto::Tcp.overlaps(Proto::TcpUdp));
        assert!(Proto::Any.overlaps(Proto::Udp));
        assert!(Proto::Udp.overlaps(Proto::Any));
        assert!(!Proto::Tcp.overlaps(Proto::Udp));
        assert!(Proto::Udp.overlaps(Proto::Udp));
        let r = PortRange { start: 80, end: 90 };
        assert!(r.is_valid());
        assert!(!PortRange { start: 0, end: 1 }.is_valid());
        assert!(!PortRange { start: 5, end: 1 }.is_valid());
        assert!(r.overlaps(&PortRange::single(90)));
        assert!(!r.overlaps(&PortRange::single(91)));
        assert_eq!(r.len(), 11);
        assert!(PortRange { start: 5, end: 1 }.is_empty());
        assert_eq!(r.to_string(), "80-90");
        assert_eq!(PortRange::single(443).to_string(), "443");
        json_round_trip(&r);
        json_round_trip(&Proto::TcpUdp);
    }

    #[test]
    fn overlap_and_hosts() {
        assert!(v4_overlap(&n4("192.168.1.0/24"), &n4("192.168.0.0/16")));
        assert!(!v4_overlap(&n4("192.168.1.0/24"), &n4("192.168.2.0/24")));
        assert!(v4_overlap(&n4("10.0.0.5/8"), &n4("10.1.0.0/16")));
        let a: IpNet = "fd00::/64".parse().expect("n");
        let b: IpNet = "fd00::/48".parse().expect("n");
        let c: IpNet = "192.168.1.0/24".parse().expect("n");
        assert!(nets_overlap(&a, &b));
        assert!(!nets_overlap(&a, &c));
        assert!(nets_overlap(&c, &c));
        let net = n4("192.168.1.0/24");
        assert!(v4_usable_host(&net, "192.168.1.1".parse().expect("a")));
        assert!(!v4_usable_host(&net, "192.168.1.0".parse().expect("a")));
        assert!(!v4_usable_host(&net, "192.168.1.255".parse().expect("a")));
        assert!(!v4_usable_host(&net, "192.168.2.1".parse().expect("a")));
        assert!(v4_usable_host(
            &n4("10.0.0.0/31"),
            "10.0.0.0".parse().expect("a")
        ));
        let v6: Ipv6Net = "2001:db8::/64".parse().expect("n");
        assert!(v6_usable_host(&v6, "2001:db8::1".parse().expect("a")));
        assert!(!v6_usable_host(&v6, "2001:db8::".parse().expect("a")));
        assert!(!v6_usable_host(&v6, "2001:db9::1".parse().expect("a")));
        assert!(v6_usable_host(
            &"2001:db8::/127".parse().expect("n"),
            "2001:db8::".parse().expect("a")
        ));
        assert!(v4_in_range(
            "10.0.0.5".parse().expect("a"),
            "10.0.0.1".parse().expect("a"),
            "10.0.0.9".parse().expect("a")
        ));
        assert!(!v4_in_range(
            "10.0.0.10".parse().expect("a"),
            "10.0.0.1".parse().expect("a"),
            "10.0.0.9".parse().expect("a")
        ));
        assert!(v6_in_range(
            "::5".parse().expect("a"),
            "::1".parse().expect("a"),
            "::9".parse().expect("a")
        ));
        assert!(ip_in_net(&c, "192.168.1.77".parse().expect("a")));
    }

    proptest! {
        #[test]
        fn prop_mac_round_trip(o in any::<[u8; 6]>()) {
            let m = MacAddr(o);
            prop_assert_eq!(m.to_string().parse::<MacAddr>().expect("parse"), m);
        }

        #[test]
        fn prop_overlap_symmetric(a in any::<u32>(), pa in 0u8..=32, b in any::<u32>(), pb in 0u8..=32) {
            let x = Ipv4Net::new(Ipv4Addr::from(a), pa).expect("net");
            let y = Ipv4Net::new(Ipv4Addr::from(b), pb).expect("net");
            prop_assert_eq!(v4_overlap(&x, &y), v4_overlap(&y, &x));
            prop_assert!(v4_overlap(&x, &x));
        }
    }
}
