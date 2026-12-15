//! Requirements: FAIL-004, FAIL-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424ca6d0-c18a-4dc5-9182-31fcdc3f0f8c
//!
//! Gateway identity announcements for the fail-open fallback (design 13.3):
//! after the host takes over the guest's gateway addresses and MACs it sends
//! a gratuitous ARP (IPv4) and an unsolicited Neighbor Advertisement
//! (IPv6) so client caches stay valid.
//!
//! This module builds the Ethernet frames (pure, tested byte-for-byte) and
//! defines the [`NeighborAnnouncer`] trait. The raw `AF_PACKET` sender lives
//! in `sys::neighbor`; [`RecordingAnnouncer`] is the test double.

use async_trait::async_trait;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Mutex;
use vop_domain::network::MacAddr;

/// Sends gateway identity announcements on an interface.
#[async_trait]
pub trait NeighborAnnouncer: Send + Sync {
    /// Announces that `ip` is at `mac` on `iface` (gratuitous ARP for IPv4,
    /// unsolicited NA for IPv6).
    async fn announce(&self, iface: &str, ip: IpAddr, mac: MacAddr) -> Result<(), String>;
}

/// Test double that records every announcement.
#[derive(Debug, Default)]
pub struct RecordingAnnouncer {
    sent: Mutex<Vec<(String, IpAddr, MacAddr)>>,
    fail: bool,
}

impl RecordingAnnouncer {
    /// A recorder that succeeds.
    pub fn new() -> Self {
        RecordingAnnouncer::default()
    }

    /// A recorder that fails every announcement.
    pub fn failing() -> Self {
        RecordingAnnouncer {
            sent: Mutex::new(Vec::new()),
            fail: true,
        }
    }

    /// Recorded announcements.
    pub fn sent(&self) -> Vec<(String, IpAddr, MacAddr)> {
        self.sent.lock().map(|s| s.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl NeighborAnnouncer for RecordingAnnouncer {
    async fn announce(&self, iface: &str, ip: IpAddr, mac: MacAddr) -> Result<(), String> {
        if let Ok(mut s) = self.sent.lock() {
            s.push((iface.to_owned(), ip, mac));
        }
        if self.fail {
            Err("send failed".into())
        } else {
            Ok(())
        }
    }
}

/// Gratuitous ARP request (broadcast; sender and target IP both `ip`).
pub fn gratuitous_arp(mac: MacAddr, ip: Ipv4Addr) -> Vec<u8> {
    let mut f = Vec::with_capacity(42);
    f.extend_from_slice(&[0xff; 6]);
    f.extend_from_slice(&mac.0);
    f.extend_from_slice(&[0x08, 0x06]); // ARP
    f.extend_from_slice(&[0x00, 0x01, 0x08, 0x00, 6, 4, 0x00, 0x01]); // Ethernet/IPv4, request
    f.extend_from_slice(&mac.0);
    f.extend_from_slice(&ip.octets());
    f.extend_from_slice(&[0; 6]);
    f.extend_from_slice(&ip.octets());
    f
}

/// Adds `data` to a ones' complement sum (RFC 1071).
pub(crate) fn checksum_add(sum: &mut u32, data: &[u8]) {
    for chunk in data.chunks(2) {
        let word = if chunk.len() == 2 {
            u16::from_be_bytes([chunk[0], chunk[1]])
        } else {
            u16::from_be_bytes([chunk[0], 0])
        };
        *sum += u32::from(word);
    }
}

/// Folds and complements a ones' complement sum.
pub(crate) fn checksum_finish(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// ICMPv6 checksum over the IPv6 pseudo-header and `payload`.
pub fn icmpv6_checksum(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    checksum_add(&mut sum, &src.octets());
    checksum_add(&mut sum, &dst.octets());
    checksum_add(&mut sum, &(payload.len() as u32).to_be_bytes());
    checksum_add(&mut sum, &[0, 0, 0, 58]);
    checksum_add(&mut sum, payload);
    checksum_finish(sum)
}

/// Unsolicited Neighbor Advertisement to all-nodes (`ff02::1`) with the
/// Router and Override flags and a target link-layer address option.
pub fn unsolicited_na(mac: MacAddr, ip: Ipv6Addr) -> Vec<u8> {
    let dst = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
    let mut icmp = Vec::with_capacity(32);
    icmp.extend_from_slice(&[136, 0, 0, 0]); // type NA, code 0, checksum placeholder
    icmp.extend_from_slice(&[0xa0, 0, 0, 0]); // R=1, S=0, O=1
    icmp.extend_from_slice(&ip.octets());
    icmp.extend_from_slice(&[2, 1]); // target link-layer address, 8 bytes
    icmp.extend_from_slice(&mac.0);
    let ck = icmpv6_checksum(ip, dst, &icmp);
    icmp[2..4].copy_from_slice(&ck.to_be_bytes());
    let mut f = Vec::with_capacity(14 + 40 + icmp.len());
    f.extend_from_slice(&[0x33, 0x33, 0, 0, 0, 1]);
    f.extend_from_slice(&mac.0);
    f.extend_from_slice(&[0x86, 0xdd]);
    f.extend_from_slice(&[0x60, 0, 0, 0]);
    f.extend_from_slice(&(icmp.len() as u16).to_be_bytes());
    f.extend_from_slice(&[58, 255]);
    f.extend_from_slice(&ip.octets());
    f.extend_from_slice(&dst.octets());
    f.extend_from_slice(&icmp);
    f
}

/// The announcement frame for `ip` (ARP or NA).
pub fn announcement_frame(mac: MacAddr, ip: IpAddr) -> Vec<u8> {
    match ip {
        IpAddr::V4(v4) => gratuitous_arp(mac, v4),
        IpAddr::V6(v6) => unsolicited_na(mac, v6),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: MacAddr = MacAddr([0x02, 0, 0, 0, 0, 0x01]);

    #[test]
    fn arp_frame() {
        let f = gratuitous_arp(MAC, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(f.len(), 42);
        assert_eq!(&f[12..14], &[0x08, 0x06]);
        assert_eq!(&f[20..22], &[0, 1]);
        assert_eq!(&f[28..32], &[192, 168, 1, 1]);
        assert_eq!(&f[38..42], &[192, 168, 1, 1]);
        assert_eq!(
            announcement_frame(MAC, IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1))),
            f
        );
    }

    #[test]
    fn na_frame_checksum_verifies() {
        let ip: Ipv6Addr = "fd00::1".parse().expect("ip");
        let f = announcement_frame(MAC, IpAddr::V6(ip));
        assert_eq!(f.len(), 14 + 40 + 32);
        assert_eq!(&f[12..14], &[0x86, 0xdd]);
        assert_eq!(f[20], 58);
        assert_eq!(f[21], 255);
        let icmp = &f[54..];
        assert_eq!(icmp[0], 136);
        assert_eq!(icmp[4], 0xa0);
        // recomputing over the packet including its checksum yields 0
        let dst = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1);
        assert_eq!(icmpv6_checksum(ip, dst, icmp), 0);
        let mut odd = 0u32;
        checksum_add(&mut odd, &[1, 2, 3]);
        assert_eq!(odd, 0x0102 + 0x0300);
    }

    #[tokio::test]
    async fn recorder() {
        let r = RecordingAnnouncer::new();
        assert!(
            r.announce("br-lan", "10.0.0.1".parse().expect("ip"), MAC)
                .await
                .is_ok()
        );
        assert_eq!(r.sent().len(), 1);
        let f = RecordingAnnouncer::failing();
        assert!(
            f.announce("br-lan", "10.0.0.1".parse().expect("ip"), MAC)
                .await
                .is_err()
        );
    }
}
