//! Requirements: NET-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42eb6d94-3483-4a0e-9534-f7367dd8d93f
//!
//! Rogue DHCP probe of `PrivOp::DhcpProbe` (design 12.3): frame building
//! and parsing (pure, tested byte-for-byte) plus the [`DhcpProber`] trait.
//! The raw `AF_PACKET` socket loop lives in `sys::dhcp_probe`.
//!
//! One probe [`Session`] covers every requested segment of the LAN NIC at
//! once (untagged and 802.1Q-tagged): it sends one broadcast DHCPDISCOVER
//! (broadcast flag set, so servers answer by broadcast) and/or one DHCPv6
//! Solicit from the EUI-64 link-local address of the NIC's MAC per segment,
//! each with its own transaction ID, then classifies every received frame:
//!
//! * a DHCPv4 OFFER or DHCPv6 ADVERTISE/REPLY carrying one of the session's
//!   transaction IDs is an offer of that segment (the transaction ID, not
//!   the VLAN tag, identifies the segment: Linux strips received tags);
//! * a Neighbor Solicitation for the probe's link-local address is answered
//!   with a Neighbor Advertisement on every probed segment, because a
//!   DHCPv6 server resolves the client's link-local address before it sends
//!   the ADVERTISE, and the NIC may have no such address (a bridge port, or
//!   a stable-privacy link-local).
//!
//! Nothing is configured: the probe never sends a DHCPREQUEST, so no lease
//! is bound.

use async_trait::async_trait;
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::Duration;
use vop_contracts::privileged::{DhcpFamily, DhcpOffer, DhcpProbeOutcome, DhcpProbeSpec};
use vop_domain::network::MacAddr;

use crate::neighbor::{checksum_add, checksum_finish};

const ETH_IPV4: u16 = 0x0800;
const ETH_IPV6: u16 = 0x86dd;
const ETH_VLAN: u16 = 0x8100;
const ETH_QINQ: u16 = 0x88a8;
const IPPROTO_UDP: u8 = 17;
const IPPROTO_ICMPV6: u8 = 58;
const DHCP4_SERVER_PORT: u16 = 67;
const DHCP4_CLIENT_PORT: u16 = 68;
const DHCP6_CLIENT_PORT: u16 = 546;
const DHCP6_SERVER_PORT: u16 = 547;
const DHCP_MAGIC: [u8; 4] = [99, 130, 83, 99];
/// `ff02::1:2` (All_DHCP_Relay_Agents_and_Servers).
const ALL_DHCP6: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 2);

/// Runs a probe on a NIC.
#[async_trait]
pub trait DhcpProber: Send + Sync {
    /// Probes every segment of `specs` on `nic` for `listen` and returns one
    /// outcome per spec, in order. Failures are reported as incomplete
    /// outcomes (never as offers).
    async fn probe(
        &self,
        nic: &str,
        specs: &[DhcpProbeSpec],
        listen: Duration,
    ) -> Vec<DhcpProbeOutcome>;
}

/// Incomplete outcomes for `specs` with `error` (fail closed).
pub fn failed_outcomes(specs: &[DhcpProbeSpec], error: &str) -> Vec<DhcpProbeOutcome> {
    specs
        .iter()
        .map(|s| DhcpProbeOutcome {
            vlan: s.vlan,
            families: s.families.clone(),
            completed: false,
            offers: Vec::new(),
            error: Some(error.to_owned()),
        })
        .collect()
}

/// Prober used when no raw socket is available (tests, unwired helpers):
/// every probe is incomplete, so the controller keeps DHCP off.
#[derive(Debug, Clone, Copy, Default)]
pub struct UnavailableProber;

#[async_trait]
impl DhcpProber for UnavailableProber {
    async fn probe(
        &self,
        _nic: &str,
        specs: &[DhcpProbeSpec],
        _listen: Duration,
    ) -> Vec<DhcpProbeOutcome> {
        failed_outcomes(specs, "no DHCP prober is available in this helper")
    }
}

/// Test double returning fixed outcomes and recording the calls.
#[derive(Debug, Default)]
pub struct ScriptedProber {
    /// Offers per VLAN returned by every probe.
    pub offers: Vec<(Option<u16>, DhcpOffer)>,
    calls: std::sync::Mutex<Vec<(String, Vec<DhcpProbeSpec>, Duration)>>,
}

impl ScriptedProber {
    /// A prober that sees `offers` (by VLAN).
    pub fn new(offers: Vec<(Option<u16>, DhcpOffer)>) -> Self {
        ScriptedProber {
            offers,
            calls: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Recorded calls.
    pub fn calls(&self) -> Vec<(String, Vec<DhcpProbeSpec>, Duration)> {
        self.calls.lock().map(|c| c.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl DhcpProber for ScriptedProber {
    async fn probe(
        &self,
        nic: &str,
        specs: &[DhcpProbeSpec],
        listen: Duration,
    ) -> Vec<DhcpProbeOutcome> {
        if let Ok(mut c) = self.calls.lock() {
            c.push((nic.to_owned(), specs.to_vec(), listen));
        }
        specs
            .iter()
            .map(|s| DhcpProbeOutcome {
                vlan: s.vlan,
                families: s.families.clone(),
                completed: true,
                offers: self
                    .offers
                    .iter()
                    .filter(|(v, o)| *v == s.vlan && s.families.contains(&o.family))
                    .map(|(_, o)| o.clone())
                    .collect(),
                error: None,
            })
            .collect()
    }
}

/// EUI-64 link-local address of `mac` (`fe80::/64`, universal/local bit
/// flipped, `ff:fe` inserted).
pub fn link_local(mac: MacAddr) -> Ipv6Addr {
    let m = mac.0;
    Ipv6Addr::from([
        0xfe,
        0x80,
        0,
        0,
        0,
        0,
        0,
        0,
        m[0] ^ 0x02,
        m[1],
        m[2],
        0xff,
        0xfe,
        m[3],
        m[4],
        m[5],
    ])
}

/// Ethernet header with an optional 802.1Q tag.
fn ethernet(dst: [u8; 6], src: MacAddr, vlan: Option<u16>, ethertype: u16) -> Vec<u8> {
    let mut f = Vec::with_capacity(18);
    f.extend_from_slice(&dst);
    f.extend_from_slice(&src.0);
    if let Some(v) = vlan {
        f.extend_from_slice(&ETH_VLAN.to_be_bytes());
        f.extend_from_slice(&(v & 0x0fff).to_be_bytes());
    }
    f.extend_from_slice(&ethertype.to_be_bytes());
    f
}

fn ipv4_header_checksum(h: &[u8]) -> u16 {
    let mut sum = 0u32;
    checksum_add(&mut sum, h);
    checksum_finish(sum)
}

/// UDP/ICMPv6 checksum over the IPv6 pseudo-header.
fn ipv6_upper_checksum(src: Ipv6Addr, dst: Ipv6Addr, next: u8, payload: &[u8]) -> u16 {
    let mut sum = 0u32;
    checksum_add(&mut sum, &src.octets());
    checksum_add(&mut sum, &dst.octets());
    checksum_add(&mut sum, &(payload.len() as u32).to_be_bytes());
    checksum_add(&mut sum, &[0, 0, 0, next]);
    checksum_add(&mut sum, payload);
    match checksum_finish(sum) {
        // RFC 8200: a computed UDP checksum of zero is sent as 0xffff.
        0 if next == IPPROTO_UDP => 0xffff,
        c => c,
    }
}

fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next: u8, hop_limit: u8, payload: &[u8]) -> Vec<u8> {
    let mut p = Vec::with_capacity(40 + payload.len());
    p.extend_from_slice(&[0x60, 0, 0, 0]);
    p.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    p.extend_from_slice(&[next, hop_limit]);
    p.extend_from_slice(&src.octets());
    p.extend_from_slice(&dst.octets());
    p.extend_from_slice(payload);
    p
}

/// Broadcast DHCPDISCOVER from `0.0.0.0:68` with transaction `xid`.
pub fn discover_frame(mac: MacAddr, vlan: Option<u16>, xid: u32) -> Vec<u8> {
    let mut bootp = vec![0u8; 236];
    bootp[0] = 1; // BOOTREQUEST
    bootp[1] = 1; // Ethernet
    bootp[2] = 6;
    bootp[4..8].copy_from_slice(&xid.to_be_bytes());
    bootp[10] = 0x80; // broadcast flag: servers answer by broadcast
    bootp[28..34].copy_from_slice(&mac.0);
    bootp.extend_from_slice(&DHCP_MAGIC);
    bootp.extend_from_slice(&[53, 1, 1]); // DHCPDISCOVER
    bootp.extend_from_slice(&[61, 7, 1]); // client identifier: Ethernet + MAC
    bootp.extend_from_slice(&mac.0);
    bootp.extend_from_slice(&[55, 3, 1, 3, 6]); // subnet, router, DNS
    bootp.push(255);
    // BOOTP minimum message size (RFC 951/1542).
    bootp.resize(bootp.len().max(300), 0);
    let udp_len = 8 + bootp.len();
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&DHCP4_CLIENT_PORT.to_be_bytes());
    udp.extend_from_slice(&DHCP4_SERVER_PORT.to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]); // optional over IPv4
    udp.extend_from_slice(&bootp);
    let mut ip = vec![0x45, 0];
    ip.extend_from_slice(&((20 + udp_len) as u16).to_be_bytes());
    ip.extend_from_slice(&[0, 0, 0, 0, 64, IPPROTO_UDP, 0, 0]);
    ip.extend_from_slice(&Ipv4Addr::UNSPECIFIED.octets());
    ip.extend_from_slice(&Ipv4Addr::BROADCAST.octets());
    let ck = ipv4_header_checksum(&ip);
    ip[10..12].copy_from_slice(&ck.to_be_bytes());
    let mut f = ethernet([0xff; 6], mac, vlan, ETH_IPV4);
    f.extend_from_slice(&ip);
    f.extend_from_slice(&udp);
    f
}

/// DHCPv6 Solicit to `ff02::1:2` from the EUI-64 link-local of `mac` with
/// transaction `txid` (DUID-LL client identifier, one IA_NA, elapsed time
/// 0, DNS servers requested).
pub fn solicit_frame(mac: MacAddr, vlan: Option<u16>, txid: [u8; 3]) -> Vec<u8> {
    let src = link_local(mac);
    let mut msg = vec![1, txid[0], txid[1], txid[2]]; // SOLICIT
    msg.extend_from_slice(&[0, 1, 0, 10, 0, 3, 0, 1]); // client id: DUID-LL, Ethernet
    msg.extend_from_slice(&mac.0);
    msg.extend_from_slice(&[0, 8, 0, 2, 0, 0]); // elapsed time 0
    msg.extend_from_slice(&[0, 3, 0, 12]); // IA_NA
    msg.extend_from_slice(&[mac.0[2], mac.0[3], mac.0[4], mac.0[5]]); // IAID
    msg.extend_from_slice(&[0; 8]); // T1, T2
    msg.extend_from_slice(&[0, 6, 0, 2, 0, 23]); // ORO: DNS servers
    let udp_len = 8 + msg.len();
    let mut udp = Vec::with_capacity(udp_len);
    udp.extend_from_slice(&DHCP6_CLIENT_PORT.to_be_bytes());
    udp.extend_from_slice(&DHCP6_SERVER_PORT.to_be_bytes());
    udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
    udp.extend_from_slice(&[0, 0]);
    udp.extend_from_slice(&msg);
    let ck = ipv6_upper_checksum(src, ALL_DHCP6, IPPROTO_UDP, &udp);
    udp[6..8].copy_from_slice(&ck.to_be_bytes());
    let mut f = ethernet([0x33, 0x33, 0, 1, 0, 2], mac, vlan, ETH_IPV6);
    f.extend_from_slice(&ipv6_packet(src, ALL_DHCP6, IPPROTO_UDP, 1, &udp));
    f
}

/// Solicited Neighbor Advertisement for the probe's link-local address to
/// `dst` / `dst_mac` (Solicited and Override flags, target link-layer
/// address option).
pub fn neighbor_advert_frame(
    mac: MacAddr,
    vlan: Option<u16>,
    dst: Ipv6Addr,
    dst_mac: MacAddr,
) -> Vec<u8> {
    let src = link_local(mac);
    let mut icmp = vec![136, 0, 0, 0, 0x60, 0, 0, 0]; // NA, S=1, O=1
    icmp.extend_from_slice(&src.octets());
    icmp.extend_from_slice(&[2, 1]); // target link-layer address
    icmp.extend_from_slice(&mac.0);
    let ck = ipv6_upper_checksum(src, dst, IPPROTO_ICMPV6, &icmp);
    icmp[2..4].copy_from_slice(&ck.to_be_bytes());
    let mut f = ethernet(dst_mac.0, mac, vlan, ETH_IPV6);
    f.extend_from_slice(&ipv6_packet(src, dst, IPPROTO_ICMPV6, 255, &icmp));
    f
}

/// A parsed Ethernet frame: source MAC, ethertype and payload (any 802.1Q
/// or 802.1ad tags skipped).
fn parse_ethernet(frame: &[u8]) -> Option<(MacAddr, u16, &[u8])> {
    if frame.len() < 14 {
        return None;
    }
    let mut src = [0u8; 6];
    src.copy_from_slice(&frame[6..12]);
    let mut off = 12;
    let mut ethertype = u16::from_be_bytes([frame[off], frame[off + 1]]);
    while ethertype == ETH_VLAN || ethertype == ETH_QINQ {
        off += 4;
        if frame.len() < off + 2 {
            return None;
        }
        ethertype = u16::from_be_bytes([frame[off], frame[off + 1]]);
    }
    Some((MacAddr(src), ethertype, &frame[off + 2..]))
}

/// IPv4 packet: (source, protocol, payload).
fn parse_ipv4(p: &[u8]) -> Option<(Ipv4Addr, u8, &[u8])> {
    if p.len() < 20 || p[0] >> 4 != 4 {
        return None;
    }
    let ihl = usize::from(p[0] & 0x0f) * 4;
    let total = usize::from(u16::from_be_bytes([p[2], p[3]]));
    if ihl < 20 || total < ihl || p.len() < total {
        return None;
    }
    // Fragments never carry a whole DHCP message here.
    if u16::from_be_bytes([p[6], p[7]]) & 0x3fff != 0 {
        return None;
    }
    let src = Ipv4Addr::new(p[12], p[13], p[14], p[15]);
    Some((src, p[9], &p[ihl..total]))
}

/// IPv6 packet without extension headers: (source, destination, next
/// header, payload).
fn parse_ipv6(p: &[u8]) -> Option<(Ipv6Addr, Ipv6Addr, u8, &[u8])> {
    if p.len() < 40 || p[0] >> 4 != 6 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([p[4], p[5]]));
    if p.len() < 40 + len {
        return None;
    }
    let mut s = [0u8; 16];
    s.copy_from_slice(&p[8..24]);
    let mut d = [0u8; 16];
    d.copy_from_slice(&p[24..40]);
    Some((Ipv6Addr::from(s), Ipv6Addr::from(d), p[6], &p[40..40 + len]))
}

/// UDP datagram: (source port, destination port, payload).
fn parse_udp(p: &[u8]) -> Option<(u16, u16, &[u8])> {
    if p.len() < 8 {
        return None;
    }
    let len = usize::from(u16::from_be_bytes([p[4], p[5]]));
    if len < 8 || p.len() < len {
        return None;
    }
    Some((
        u16::from_be_bytes([p[0], p[1]]),
        u16::from_be_bytes([p[2], p[3]]),
        &p[8..len],
    ))
}

/// A DHCPv4 OFFER: (xid, server identifier option 54).
fn parse_offer4(b: &[u8]) -> Option<(u32, Option<Ipv4Addr>)> {
    if b.len() < 240 || b[0] != 2 || b[236..240] != DHCP_MAGIC {
        return None;
    }
    let xid = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
    let mut msg_type = None;
    let mut server = None;
    let mut i = 240;
    while i < b.len() {
        let code = b[i];
        if code == 0 {
            i += 1;
            continue;
        }
        if code == 255 || i + 1 >= b.len() {
            break;
        }
        let len = usize::from(b[i + 1]);
        let Some(val) = b.get(i + 2..i + 2 + len) else {
            break;
        };
        match (code, len) {
            (53, 1) => msg_type = Some(val[0]),
            (54, 4) => server = Some(Ipv4Addr::new(val[0], val[1], val[2], val[3])),
            _ => {}
        }
        i += 2 + len;
    }
    (msg_type == Some(2)).then_some((xid, server))
}

/// A DHCPv6 ADVERTISE or (rapid-commit) REPLY: its transaction ID.
fn parse_advertise6(m: &[u8]) -> Option<[u8; 3]> {
    if m.len() < 4 || !matches!(m[0], 2 | 7) {
        return None;
    }
    Some([m[1], m[2], m[3]])
}

/// One segment of a session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Segment {
    /// The requested spec.
    pub spec: DhcpProbeSpec,
    /// DHCPv4 transaction ID.
    pub xid4: u32,
    /// DHCPv6 transaction ID.
    pub xid6: [u8; 3],
}

/// What a received frame means to the session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Inbound {
    /// An offer to segment `index`.
    Offer {
        /// Index into the session's segments.
        index: usize,
        /// The offer.
        offer: DhcpOffer,
    },
    /// A Neighbor Solicitation for the probe address: send these frames.
    Reply(Vec<Vec<u8>>),
    /// Unrelated traffic.
    Ignore,
}

/// A probe of every requested segment of one NIC.
#[derive(Debug, Clone)]
pub struct Session {
    mac: MacAddr,
    segments: Vec<Segment>,
    offers: Vec<BTreeSet<DhcpOffer>>,
    errors: Vec<Option<String>>,
}

impl Session {
    /// A session for `specs` from `mac`, with transaction IDs derived from
    /// `seed` (distinct per segment).
    pub fn new(mac: MacAddr, specs: &[DhcpProbeSpec], seed: u32) -> Self {
        let segments: Vec<Segment> = specs
            .iter()
            .enumerate()
            .map(|(i, s)| {
                let n = seed.wrapping_add((i as u32).wrapping_mul(0x9e37_79b9));
                let b = n.to_be_bytes();
                Segment {
                    spec: s.clone(),
                    xid4: n,
                    // 24 bits; segment index in the top byte keeps them distinct.
                    xid6: [(i as u8) ^ b[1], b[2], b[3]],
                }
            })
            .collect();
        let n = segments.len();
        Session {
            mac,
            segments,
            offers: vec![BTreeSet::new(); n],
            errors: vec![None; n],
        }
    }

    /// The segments.
    pub fn segments(&self) -> &[Segment] {
        &self.segments
    }

    /// The probe frames per segment index.
    pub fn frames(&self) -> Vec<(usize, Vec<u8>)> {
        let mut out = Vec::new();
        for (i, s) in self.segments.iter().enumerate() {
            if s.spec.families.contains(&DhcpFamily::V4) {
                out.push((i, discover_frame(self.mac, s.spec.vlan, s.xid4)));
            }
            if s.spec.families.contains(&DhcpFamily::V6) {
                out.push((i, solicit_frame(self.mac, s.spec.vlan, s.xid6)));
            }
        }
        out
    }

    /// Records that sending to segment `index` failed.
    pub fn send_failed(&mut self, index: usize, error: String) {
        if let Some(e) = self.errors.get_mut(index) {
            e.get_or_insert(error);
        }
    }

    /// Records a failure of the whole session (socket error).
    pub fn fail_all(&mut self, error: &str) {
        for e in &mut self.errors {
            e.get_or_insert_with(|| error.to_owned());
        }
    }

    /// Classifies a received frame and records offers.
    pub fn receive(&mut self, frame: &[u8]) -> Inbound {
        let r = self.classify(frame);
        if let Inbound::Offer { index, offer } = &r
            && let Some(set) = self.offers.get_mut(*index)
        {
            set.insert(offer.clone());
        }
        r
    }

    fn classify(&self, frame: &[u8]) -> Inbound {
        let Some((src_mac, ethertype, payload)) = parse_ethernet(frame) else {
            return Inbound::Ignore;
        };
        if src_mac == self.mac {
            return Inbound::Ignore;
        }
        match ethertype {
            ETH_IPV4 => self.classify_v4(src_mac, payload),
            ETH_IPV6 => self.classify_v6(src_mac, payload),
            _ => Inbound::Ignore,
        }
    }

    fn classify_v4(&self, src_mac: MacAddr, payload: &[u8]) -> Inbound {
        let Some((src, IPPROTO_UDP, udp)) = parse_ipv4(payload) else {
            return Inbound::Ignore;
        };
        let Some((DHCP4_SERVER_PORT, DHCP4_CLIENT_PORT, bootp)) = parse_udp(udp) else {
            return Inbound::Ignore;
        };
        let Some((xid, server_id)) = parse_offer4(bootp) else {
            return Inbound::Ignore;
        };
        let Some(index) = self
            .segments
            .iter()
            .position(|s| s.xid4 == xid && s.spec.families.contains(&DhcpFamily::V4))
        else {
            return Inbound::Ignore;
        };
        Inbound::Offer {
            index,
            offer: DhcpOffer {
                family: DhcpFamily::V4,
                server: IpAddr::V4(server_id.unwrap_or(src)),
                server_mac: Some(src_mac),
            },
        }
    }

    fn classify_v6(&self, src_mac: MacAddr, payload: &[u8]) -> Inbound {
        let Some((src, _dst, next, body)) = parse_ipv6(payload) else {
            return Inbound::Ignore;
        };
        let ll = link_local(self.mac);
        match next {
            IPPROTO_UDP => {
                let Some((DHCP6_SERVER_PORT, DHCP6_CLIENT_PORT, msg)) = parse_udp(body) else {
                    return Inbound::Ignore;
                };
                let Some(txid) = parse_advertise6(msg) else {
                    return Inbound::Ignore;
                };
                let Some(index) = self
                    .segments
                    .iter()
                    .position(|s| s.xid6 == txid && s.spec.families.contains(&DhcpFamily::V6))
                else {
                    return Inbound::Ignore;
                };
                Inbound::Offer {
                    index,
                    offer: DhcpOffer {
                        family: DhcpFamily::V6,
                        server: IpAddr::V6(src),
                        server_mac: Some(src_mac),
                    },
                }
            }
            IPPROTO_ICMPV6 => {
                // Neighbor Solicitation (type 135) for the probe address.
                if body.len() < 24 || body[0] != 135 || body[1] != 0 || body[8..24] != ll.octets() {
                    return Inbound::Ignore;
                }
                if src.is_unspecified() || !self.wants_v6() {
                    // DAD from another node, or no Solicit was sent.
                    return Inbound::Ignore;
                }
                let replies = self
                    .segments
                    .iter()
                    .filter(|s| s.spec.families.contains(&DhcpFamily::V6))
                    .map(|s| neighbor_advert_frame(self.mac, s.spec.vlan, src, src_mac))
                    .collect();
                Inbound::Reply(replies)
            }
            _ => Inbound::Ignore,
        }
    }

    fn wants_v6(&self) -> bool {
        self.segments
            .iter()
            .any(|s| s.spec.families.contains(&DhcpFamily::V6))
    }

    /// The outcomes after the listen window (`completed` unless a send or
    /// the socket failed).
    pub fn outcomes(&self) -> Vec<DhcpProbeOutcome> {
        self.segments
            .iter()
            .zip(&self.offers)
            .zip(&self.errors)
            .map(|((s, offers), err)| DhcpProbeOutcome {
                vlan: s.spec.vlan,
                families: s.spec.families.clone(),
                completed: err.is_none(),
                offers: offers.iter().cloned().collect(),
                error: err.clone(),
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: MacAddr = MacAddr([0x52, 0x54, 0x00, 0x12, 0x34, 0x56]);
    const SERVER: MacAddr = MacAddr([0x00, 0x11, 0x22, 0x33, 0x44, 0x55]);

    fn spec(vlan: Option<u16>, fams: &[DhcpFamily]) -> DhcpProbeSpec {
        DhcpProbeSpec {
            vlan,
            families: fams.iter().copied().collect(),
        }
    }

    fn both() -> [DhcpFamily; 2] {
        [DhcpFamily::V4, DhcpFamily::V6]
    }

    /// A DHCPv4 OFFER (broadcast) from `server_ip` with option 54 if given.
    fn offer4(
        xid: u32,
        src_ip: Ipv4Addr,
        server_id: Option<Ipv4Addr>,
        vlan: Option<u16>,
    ) -> Vec<u8> {
        let mut b = vec![0u8; 236];
        b[0] = 2;
        b[1] = 1;
        b[2] = 6;
        b[4..8].copy_from_slice(&xid.to_be_bytes());
        b[16..20].copy_from_slice(&[192, 168, 1, 100]);
        b.extend_from_slice(&DHCP_MAGIC);
        b.extend_from_slice(&[0, 53, 1, 2]); // a pad, then OFFER
        if let Some(s) = server_id {
            b.extend_from_slice(&[54, 4]);
            b.extend_from_slice(&s.octets());
        }
        b.extend_from_slice(&[51, 4, 0, 0, 0x0e, 0x10, 255]);
        let udp_len = 8 + b.len();
        let mut udp = Vec::new();
        udp.extend_from_slice(&67u16.to_be_bytes());
        udp.extend_from_slice(&68u16.to_be_bytes());
        udp.extend_from_slice(&(udp_len as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(&b);
        let mut ip = vec![0x45, 0];
        ip.extend_from_slice(&((20 + udp_len) as u16).to_be_bytes());
        ip.extend_from_slice(&[0, 0, 0x40, 0, 64, 17, 0, 0]); // DF set
        ip.extend_from_slice(&src_ip.octets());
        ip.extend_from_slice(&[255, 255, 255, 255]);
        let mut f = ethernet([0xff; 6], SERVER, vlan, ETH_IPV4);
        f.extend_from_slice(&ip);
        f.extend_from_slice(&udp);
        f
    }

    fn v6_frame(src: Ipv6Addr, dst: Ipv6Addr, next: u8, body: &[u8]) -> Vec<u8> {
        let mut f = ethernet(MAC.0, SERVER, None, ETH_IPV6);
        f.extend_from_slice(&ipv6_packet(src, dst, next, 64, body));
        f
    }

    fn advertise6(msg_type: u8, txid: [u8; 3], src: Ipv6Addr) -> Vec<u8> {
        let msg = [msg_type, txid[0], txid[1], txid[2], 0, 2, 0, 0];
        let mut udp = Vec::new();
        udp.extend_from_slice(&547u16.to_be_bytes());
        udp.extend_from_slice(&546u16.to_be_bytes());
        udp.extend_from_slice(&((8 + msg.len()) as u16).to_be_bytes());
        udp.extend_from_slice(&[0, 0]);
        udp.extend_from_slice(&msg);
        v6_frame(src, link_local(MAC), IPPROTO_UDP, &udp)
    }

    fn ns(src: Ipv6Addr, target: Ipv6Addr) -> Vec<u8> {
        let mut icmp = vec![135, 0, 0, 0, 0, 0, 0, 0];
        icmp.extend_from_slice(&target.octets());
        v6_frame(
            src,
            "ff02::1:ff12:3456".parse().expect("ip"),
            IPPROTO_ICMPV6,
            &icmp,
        )
    }

    #[test]
    fn link_local_is_eui64() {
        assert_eq!(
            link_local(MAC),
            "fe80::5054:ff:fe12:3456".parse::<Ipv6Addr>().expect("ip")
        );
    }

    #[test]
    fn discover_frame_layout() {
        let f = discover_frame(MAC, Some(20), 0xdead_beef);
        assert_eq!(&f[..6], &[0xff; 6]);
        assert_eq!(&f[6..12], &MAC.0);
        assert_eq!(&f[12..16], &[0x81, 0x00, 0x00, 20]);
        assert_eq!(&f[16..18], &[0x08, 0x00]);
        let ip = &f[18..38];
        assert_eq!(ipv4_header_checksum(ip), 0, "header checksum verifies");
        assert_eq!(&ip[12..16], &[0, 0, 0, 0]);
        assert_eq!(&ip[16..20], &[255, 255, 255, 255]);
        let (src, proto, udp) = parse_ipv4(&f[18..]).expect("ipv4");
        assert_eq!((src, proto), (Ipv4Addr::UNSPECIFIED, IPPROTO_UDP));
        let (sp, dp, bootp) = parse_udp(udp).expect("udp");
        assert_eq!((sp, dp), (68, 67));
        assert!(bootp.len() >= 300);
        assert_eq!(bootp[0], 1);
        assert_eq!(&bootp[4..8], &0xdead_beef_u32.to_be_bytes());
        assert_eq!(bootp[10], 0x80);
        assert_eq!(&bootp[28..34], &MAC.0);
        assert_eq!(&bootp[236..240], &DHCP_MAGIC);
        assert_eq!(&bootp[240..243], &[53, 1, 1]);
        // untagged
        let f = discover_frame(MAC, None, 1);
        assert_eq!(&f[12..14], &[0x08, 0x00]);
    }

    #[test]
    fn solicit_frame_layout_and_checksum() {
        let f = solicit_frame(MAC, None, [1, 2, 3]);
        assert_eq!(&f[..6], &[0x33, 0x33, 0, 1, 0, 2]);
        let (src, dst, next, udp) = parse_ipv6(&f[14..]).expect("ipv6");
        assert_eq!(src, link_local(MAC));
        assert_eq!(dst, ALL_DHCP6);
        assert_eq!(next, IPPROTO_UDP);
        assert_eq!(f[14 + 7], 1, "hop limit 1");
        // recomputed over the datagram including its checksum: 0, sent as 0xffff
        assert_eq!(ipv6_upper_checksum(src, dst, IPPROTO_UDP, udp), 0xffff);
        let (sp, dp, msg) = parse_udp(udp).expect("udp");
        assert_eq!((sp, dp), (546, 547));
        assert_eq!(&msg[..4], &[1, 1, 2, 3]);
        assert_eq!(&msg[12..18], &MAC.0, "DUID-LL carries the MAC");
        let tagged = solicit_frame(MAC, Some(4094), [1, 2, 3]);
        assert_eq!(&tagged[12..16], &[0x81, 0x00, 0x0f, 0xfe]);
    }

    #[test]
    fn neighbor_advert_layout_and_checksum() {
        let peer: Ipv6Addr = "fe80::211:22ff:fe33:4455".parse().expect("ip");
        let f = neighbor_advert_frame(MAC, Some(7), peer, SERVER);
        assert_eq!(&f[..6], &SERVER.0);
        assert_eq!(&f[12..16], &[0x81, 0x00, 0x00, 7]);
        let (src, dst, next, icmp) = parse_ipv6(&f[18..]).expect("ipv6");
        assert_eq!((src, dst, next), (link_local(MAC), peer, IPPROTO_ICMPV6));
        assert_eq!(f[18 + 7], 255, "hop limit 255");
        assert_eq!(icmp[0], 136);
        assert_eq!(icmp[4], 0x60);
        assert_eq!(&icmp[8..24], &link_local(MAC).octets());
        assert_eq!(&icmp[26..32], &MAC.0);
        assert_eq!(ipv6_upper_checksum(src, dst, IPPROTO_ICMPV6, icmp), 0);
    }

    #[test]
    fn offers_are_matched_by_transaction_id() {
        let specs = [spec(None, &both()), spec(Some(20), &[DhcpFamily::V4])];
        let mut s = Session::new(MAC, &specs, 0x1234_5678);
        let segs = s.segments().to_vec();
        assert_ne!(segs[0].xid4, segs[1].xid4);
        assert_ne!(segs[0].xid6, segs[1].xid6);
        // frames: discover+solicit untagged, discover on VLAN 20
        let frames = s.frames();
        assert_eq!(
            frames.iter().map(|(i, _)| *i).collect::<Vec<_>>(),
            vec![0, 0, 1]
        );
        let router: Ipv4Addr = "192.168.1.254".parse().expect("ip");
        // offer on VLAN 20 (tag still present) with a server identifier
        let r = s.receive(&offer4(
            segs[1].xid4,
            Ipv4Addr::new(10, 0, 0, 9),
            Some(router),
            Some(20),
        ));
        assert_eq!(
            r,
            Inbound::Offer {
                index: 1,
                offer: DhcpOffer {
                    family: DhcpFamily::V4,
                    server: IpAddr::V4(router),
                    server_mac: Some(SERVER),
                },
            }
        );
        // untagged offer without option 54: the IPv4 source; duplicates collapse
        for _ in 0..2 {
            s.receive(&offer4(segs[0].xid4, router, None, None));
        }
        // foreign transaction, our own echo, and garbage are ignored
        assert_eq!(s.receive(&offer4(7, router, None, None)), Inbound::Ignore);
        assert_eq!(
            s.receive(&discover_frame(MAC, None, segs[0].xid4)),
            Inbound::Ignore
        );
        assert_eq!(s.receive(&[0u8; 10]), Inbound::Ignore);
        let mut other_mac_discover = discover_frame(SERVER, None, segs[0].xid4);
        assert_eq!(
            s.receive(&other_mac_discover),
            Inbound::Ignore,
            "a request, not an offer"
        );
        other_mac_discover.truncate(30);
        assert_eq!(s.receive(&other_mac_discover), Inbound::Ignore);
        // DHCPv6 ADVERTISE and rapid-commit REPLY
        let srv6: Ipv6Addr = "fe80::211:22ff:fe33:4455".parse().expect("ip");
        assert!(matches!(
            s.receive(&advertise6(2, segs[0].xid6, srv6)),
            Inbound::Offer { index: 0, .. }
        ));
        assert!(matches!(
            s.receive(&advertise6(7, segs[0].xid6, srv6)),
            Inbound::Offer { index: 0, .. }
        ));
        // a REQUEST-type message or a v6 answer for the v4-only segment
        assert_eq!(
            s.receive(&advertise6(3, segs[0].xid6, srv6)),
            Inbound::Ignore
        );
        assert_eq!(
            s.receive(&advertise6(2, segs[1].xid6, srv6)),
            Inbound::Ignore
        );
        s.send_failed(1, "sendto: network down".into());
        s.send_failed(1, "second error is not kept".into());
        let out = s.outcomes();
        assert_eq!(out.len(), 2);
        assert!(out[0].completed);
        assert_eq!(out[0].offers.len(), 2, "{:?}", out[0].offers);
        assert!(
            out[0]
                .offers
                .iter()
                .any(|o| o.family == DhcpFamily::V6 && o.server == IpAddr::V6(srv6))
        );
        assert!(!out[1].completed);
        assert_eq!(out[1].error.as_deref(), Some("sendto: network down"));
        assert_eq!(out[1].offers.len(), 1);
        s.fail_all("socket closed");
        assert!(s.outcomes().iter().all(|o| !o.completed));
    }

    #[test]
    fn neighbor_solicitations_for_the_probe_address_are_answered() {
        let specs = [
            spec(None, &both()),
            spec(Some(30), &[DhcpFamily::V6]),
            spec(Some(40), &[DhcpFamily::V4]),
        ];
        let mut s = Session::new(MAC, &specs, 1);
        let peer: Ipv6Addr = "fe80::1".parse().expect("ip");
        let Inbound::Reply(frames) = s.receive(&ns(peer, link_local(MAC))) else {
            panic!("no reply");
        };
        assert_eq!(frames.len(), 2, "one NA per IPv6 segment");
        assert_eq!(frames[0], neighbor_advert_frame(MAC, None, peer, SERVER));
        assert_eq!(
            frames[1],
            neighbor_advert_frame(MAC, Some(30), peer, SERVER)
        );
        // another target, DAD (unspecified source)
        assert_eq!(
            s.receive(&ns(peer, "fe80::99".parse().expect("ip"))),
            Inbound::Ignore
        );
        assert_eq!(
            s.receive(&ns(Ipv6Addr::UNSPECIFIED, link_local(MAC))),
            Inbound::Ignore
        );
        // a v4-only session never answers
        let mut v4 = Session::new(MAC, &[spec(None, &[DhcpFamily::V4])], 1);
        assert_eq!(v4.receive(&ns(peer, link_local(MAC))), Inbound::Ignore);
        // other ICMPv6 and other next headers
        let mut echo = vec![128, 0, 0, 0];
        echo.extend_from_slice(&[0; 20]);
        assert_eq!(
            s.receive(&v6_frame(peer, link_local(MAC), IPPROTO_ICMPV6, &echo)),
            Inbound::Ignore
        );
        assert_eq!(
            s.receive(&v6_frame(peer, link_local(MAC), 6, &[0; 20])),
            Inbound::Ignore
        );
    }

    #[test]
    fn malformed_packets_are_ignored() {
        assert!(parse_ethernet(&[0u8; 13]).is_none());
        let mut qinq = ethernet([0; 6], SERVER, Some(5), ETH_IPV4);
        qinq[12..14].copy_from_slice(&ETH_QINQ.to_be_bytes());
        assert_eq!(parse_ethernet(&qinq).map(|(_, t, _)| t), Some(ETH_IPV4));
        assert!(parse_ethernet(&qinq[..15]).is_none());
        assert!(parse_ipv4(&[0x45; 10]).is_none());
        let mut ip = vec![0x45, 0, 0, 28, 0, 0, 0x20, 0, 64, 17, 0, 0];
        ip.extend_from_slice(&[0; 16]);
        assert!(parse_ipv4(&ip).is_none(), "more fragments");
        ip[6] = 0;
        ip[3] = 200;
        assert!(parse_ipv4(&ip).is_none(), "truncated");
        assert!(parse_ipv6(&[0x60; 20]).is_none());
        let mut v6 = vec![0x60, 0, 0, 0, 0, 50, 17, 64];
        v6.extend_from_slice(&[0; 32]);
        assert!(parse_ipv6(&v6).is_none(), "payload shorter than its length");
        assert!(parse_udp(&[0; 4]).is_none());
        assert!(parse_udp(&[0, 67, 0, 68, 0, 4, 0, 0]).is_none());
        assert!(parse_offer4(&[2; 100]).is_none());
        // options running past the end stop the parse
        let mut b = vec![0u8; 236];
        b[0] = 2;
        b.extend_from_slice(&DHCP_MAGIC);
        b.extend_from_slice(&[53, 1, 2, 54, 9, 1]);
        assert_eq!(parse_offer4(&b), Some((0, None)));
        b.truncate(240);
        b.push(53);
        assert_eq!(parse_offer4(&b), None);
        assert!(parse_advertise6(&[2, 0]).is_none());
    }

    #[tokio::test]
    async fn probers() {
        let specs = [spec(None, &both()), spec(Some(20), &[DhcpFamily::V4])];
        let out = UnavailableProber
            .probe("enp2s0", &specs, Duration::from_secs(5))
            .await;
        assert!(out.iter().all(|o| !o.completed && o.error.is_some()));
        assert_eq!(out[1].vlan, Some(20));
        let offer = DhcpOffer {
            family: DhcpFamily::V6,
            server: "fe80::1".parse().expect("ip"),
            server_mac: None,
        };
        let p = ScriptedProber::new(vec![(None, offer.clone()), (Some(20), offer.clone())]);
        let out = p.probe("enp2s0", &specs, Duration::from_secs(5)).await;
        assert_eq!(out[0].offers, vec![offer]);
        assert!(out[1].offers.is_empty(), "v4-only segment");
        assert!(out.iter().all(|o| o.completed));
        assert_eq!(p.calls().len(), 1);
        assert_eq!(p.calls()[0].0, "enp2s0");
    }
}
