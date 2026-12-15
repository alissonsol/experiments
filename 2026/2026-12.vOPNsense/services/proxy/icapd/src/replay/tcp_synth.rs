//! Requirements: SEC-003, SEC-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427e5b02-bf64-4fec-ab1c-8b3f1fd02b83
//!
//! Synthetic TCP connection builder (design 14.3 step 2): Ethernet II with
//! fixed locally administered MACs, IPv4 or IPv6 with the real client and
//! origin addresses and ports, a three-way handshake with deterministic
//! initial sequence numbers derived from the transaction ID, data segmented
//! to 1460 (IPv4) / 1440 (IPv6) bytes with correct sequence and
//! acknowledgment numbers, an ACK for every segment, an orderly FIN
//! exchange, and checksums computed by `etherparse`.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use etherparse::{PacketBuilder, TcpHeader, TcpOptionElement};
use sha2::{Digest, Sha256};

use super::FlowKey;

/// TCP payload per segment over IPv4.
pub const MSS_V4: usize = 1460;
/// TCP payload per segment over IPv6.
pub const MSS_V6: usize = 1440;
/// Source MAC of synthetic client frames (locally administered).
pub const CLIENT_MAC: [u8; 6] = [0x02, 0x76, 0x6f, 0x70, 0x00, 0x01];
/// Source MAC of synthetic server frames (locally administered).
pub const SERVER_MAC: [u8; 6] = [0x02, 0x76, 0x6f, 0x70, 0x00, 0x02];
/// Advertised receive window.
pub const WINDOW: u16 = 65_535;
const TTL: u8 = 64;

/// Errors building frames.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SynthError {
    /// Client and server use different address families.
    #[error("client and server address families differ")]
    FamilyMismatch,
    /// Operation not valid in the current connection state.
    #[error("invalid synthetic connection state: {0}")]
    State(&'static str),
    /// `etherparse` refused to serialize a frame.
    #[error("frame serialization failed: {0}")]
    Build(String),
}

/// Deterministic initial sequence number for `role` (`b'c'`/`b's'`) of
/// transaction `txid`.
pub fn synthetic_isn(txid: &str, role: u8) -> u32 {
    let mut h = Sha256::new();
    h.update(b"vop-isn\0");
    h.update([role]);
    h.update(txid.as_bytes());
    let d = h.finalize();
    u32::from_be_bytes([d[0], d[1], d[2], d[3]])
}

/// Maps an address pair to one family: an IPv4 server of an IPv6 client
/// becomes IPv4-mapped IPv6; an IPv6 server of an IPv4 client becomes a
/// synthetic `198.18.0.0/15` address derived from the server address.
pub fn unify_family(client: IpAddr, server: IpAddr) -> (IpAddr, IpAddr) {
    match (client, server) {
        (IpAddr::V6(_), IpAddr::V4(s)) => (client, IpAddr::V6(s.to_ipv6_mapped())),
        (IpAddr::V4(_), IpAddr::V6(s)) => {
            let d = Sha256::digest(s.octets());
            (
                client,
                IpAddr::V4(Ipv4Addr::new(198, 18 | (d[0] & 1), d[1], d[2].max(1))),
            )
        }
        _ => (client, server),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    New,
    Established,
    Closed,
}

/// Counters of one synthetic connection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SynthStats {
    /// Frames produced.
    pub frames: u64,
    /// Payload bytes client → server.
    pub to_server: u64,
    /// Payload bytes server → client.
    pub to_client: u64,
    /// Frames client → server.
    pub pkts_to_server: u64,
    /// Frames server → client.
    pub pkts_to_client: u64,
}

/// One synthetic TCP connection.
#[derive(Debug, Clone)]
pub struct TcpSynth {
    key: FlowKey,
    client_isn: u32,
    server_isn: u32,
    client_next: u32,
    server_next: u32,
    mss: usize,
    state: State,
    stats: SynthStats,
}

#[derive(Clone, Copy, Default)]
struct Flags {
    syn: bool,
    fin: bool,
    psh: bool,
}

impl TcpSynth {
    /// New connection for `key`, with ISNs derived from `txid`.
    pub fn new(key: FlowKey, txid: &str) -> Result<Self, SynthError> {
        let mss = match (key.client.ip(), key.server.ip()) {
            (IpAddr::V4(_), IpAddr::V4(_)) => MSS_V4,
            (IpAddr::V6(_), IpAddr::V6(_)) => MSS_V6,
            _ => return Err(SynthError::FamilyMismatch),
        };
        let client_isn = synthetic_isn(txid, b'c');
        let server_isn = synthetic_isn(txid, b's');
        Ok(TcpSynth {
            key,
            client_isn,
            server_isn,
            client_next: client_isn,
            server_next: server_isn,
            mss,
            state: State::New,
            stats: SynthStats::default(),
        })
    }

    /// The flow 5-tuple.
    pub fn key(&self) -> FlowKey {
        self.key
    }

    /// Client initial sequence number (the per-transaction flow marker).
    pub fn client_isn(&self) -> u32 {
        self.client_isn
    }

    /// Segment payload size.
    pub fn mss(&self) -> usize {
        self.mss
    }

    /// Counters.
    pub fn stats(&self) -> SynthStats {
        self.stats
    }

    /// True after [`Self::handshake`] and before [`Self::close`].
    pub fn is_established(&self) -> bool {
        self.state == State::Established
    }

    /// True after [`Self::close`].
    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    fn frame(
        &mut self,
        from_client: bool,
        seq: u32,
        ack: Option<u32>,
        flags: Flags,
        payload: &[u8],
    ) -> Result<Vec<u8>, SynthError> {
        let (src, dst, smac, dmac) = if from_client {
            (self.key.client, self.key.server, CLIENT_MAC, SERVER_MAC)
        } else {
            (self.key.server, self.key.client, SERVER_MAC, CLIENT_MAC)
        };
        let mut tcp = TcpHeader::new(src.port(), dst.port(), seq, WINDOW);
        tcp.syn = flags.syn;
        tcp.fin = flags.fin;
        tcp.psh = flags.psh;
        if let Some(a) = ack {
            tcp.ack = true;
            tcp.acknowledgment_number = a;
        }
        if flags.syn {
            let mss = u16::try_from(self.mss).unwrap_or(u16::MAX);
            tcp.set_options(&[TcpOptionElement::MaximumSegmentSize(mss)])
                .map_err(|e| SynthError::Build(e.to_string()))?;
        }
        let builder = PacketBuilder::ethernet2(smac, dmac);
        let mut out = Vec::with_capacity(payload.len() + 80);
        let res = match (src.ip(), dst.ip()) {
            (IpAddr::V4(a), IpAddr::V4(b)) => builder
                .ipv4(a.octets(), b.octets(), TTL)
                .tcp_header(tcp)
                .write(&mut out, payload),
            (IpAddr::V6(a), IpAddr::V6(b)) => builder
                .ipv6(a.octets(), b.octets(), TTL)
                .tcp_header(tcp)
                .write(&mut out, payload),
            _ => return Err(SynthError::FamilyMismatch),
        };
        res.map_err(|e| SynthError::Build(e.to_string()))?;
        self.stats.frames += 1;
        if from_client {
            self.stats.pkts_to_server += 1;
        } else {
            self.stats.pkts_to_client += 1;
        }
        Ok(out)
    }

    /// SYN, SYN-ACK, ACK.
    pub fn handshake(&mut self) -> Result<Vec<Vec<u8>>, SynthError> {
        if self.state != State::New {
            return Err(SynthError::State("handshake twice"));
        }
        let syn = self.frame(
            true,
            self.client_isn,
            None,
            Flags {
                syn: true,
                ..Flags::default()
            },
            &[],
        )?;
        self.client_next = self.client_isn.wrapping_add(1);
        let synack = self.frame(
            false,
            self.server_isn,
            Some(self.client_next),
            Flags {
                syn: true,
                ..Flags::default()
            },
            &[],
        )?;
        self.server_next = self.server_isn.wrapping_add(1);
        let ack = self.frame(
            true,
            self.client_next,
            Some(self.server_next),
            Flags::default(),
            &[],
        )?;
        self.state = State::Established;
        Ok(vec![syn, synack, ack])
    }

    fn data(&mut self, from_client: bool, data: &[u8]) -> Result<Vec<Vec<u8>>, SynthError> {
        if self.state != State::Established {
            return Err(SynthError::State("data outside an established connection"));
        }
        let mut frames = Vec::with_capacity(2 * data.len().div_ceil(self.mss.max(1)));
        for seg in data.chunks(self.mss) {
            let n = seg.len() as u32;
            if from_client {
                let f = self.frame(
                    true,
                    self.client_next,
                    Some(self.server_next),
                    Flags {
                        psh: true,
                        ..Flags::default()
                    },
                    seg,
                )?;
                self.client_next = self.client_next.wrapping_add(n);
                let a = self.frame(
                    false,
                    self.server_next,
                    Some(self.client_next),
                    Flags::default(),
                    &[],
                )?;
                frames.push(f);
                frames.push(a);
                self.stats.to_server += u64::from(n);
            } else {
                let f = self.frame(
                    false,
                    self.server_next,
                    Some(self.client_next),
                    Flags {
                        psh: true,
                        ..Flags::default()
                    },
                    seg,
                )?;
                self.server_next = self.server_next.wrapping_add(n);
                let a = self.frame(
                    true,
                    self.client_next,
                    Some(self.server_next),
                    Flags::default(),
                    &[],
                )?;
                frames.push(f);
                frames.push(a);
                self.stats.to_client += u64::from(n);
            }
        }
        Ok(frames)
    }

    /// Client → server payload (request bytes).
    pub fn client_data(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, SynthError> {
        self.data(true, data)
    }

    /// Server → client payload (response bytes).
    pub fn server_data(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, SynthError> {
        self.data(false, data)
    }

    /// Orderly close: server FIN-ACK (origin EOF), client FIN-ACK, server ACK.
    pub fn close(&mut self) -> Result<Vec<Vec<u8>>, SynthError> {
        match self.state {
            State::Closed => return Ok(Vec::new()),
            State::New => {
                self.state = State::Closed;
                return Ok(Vec::new());
            }
            State::Established => {}
        }
        let sfin = self.frame(
            false,
            self.server_next,
            Some(self.client_next),
            Flags {
                fin: true,
                ..Flags::default()
            },
            &[],
        )?;
        self.server_next = self.server_next.wrapping_add(1);
        let cfin = self.frame(
            true,
            self.client_next,
            Some(self.server_next),
            Flags {
                fin: true,
                ..Flags::default()
            },
            &[],
        )?;
        self.client_next = self.client_next.wrapping_add(1);
        let last = self.frame(
            false,
            self.server_next,
            Some(self.client_next),
            Flags::default(),
            &[],
        )?;
        self.state = State::Closed;
        Ok(vec![sfin, cfin, last])
    }
}

/// A synthetic address used when the real one is unknown (`198.18.0.0/15`
/// benchmark range for IPv4, `2001:db8::/32` documentation prefix for IPv6).
pub fn placeholder_addr(v6: bool, seed: &str) -> IpAddr {
    let d = Sha256::digest(seed.as_bytes());
    if v6 {
        IpAddr::V6(Ipv6Addr::new(
            0x2001,
            0x0db8,
            0x7670,
            0,
            0,
            0,
            u16::from_be_bytes([d[0], d[1]]),
            u16::from_be_bytes([d[2], d[3]]).max(1),
        ))
    } else {
        IpAddr::V4(Ipv4Addr::new(198, 18 | (d[0] & 1), d[1], d[2].max(1)))
    }
}

/// Builds a [`FlowKey`] from addresses, unifying the family.
pub fn flow_key(client: SocketAddr, server: SocketAddr) -> FlowKey {
    let (c, s) = unify_family(client.ip(), server.ip());
    FlowKey {
        client: SocketAddr::new(c, client.port()),
        server: SocketAddr::new(s, server.port()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherparse::{NetSlice, SlicedPacket, TransportSlice};

    fn key4() -> FlowKey {
        flow_key(
            "192.168.1.10:50000".parse().unwrap(),
            "93.184.216.34:443".parse().unwrap(),
        )
    }

    #[test]
    fn isn_is_deterministic_per_txid_and_role() {
        assert_eq!(synthetic_isn("a", b'c'), synthetic_isn("a", b'c'));
        assert_ne!(synthetic_isn("a", b'c'), synthetic_isn("a", b's'));
        assert_ne!(synthetic_isn("a", b'c'), synthetic_isn("b", b'c'));
    }

    #[test]
    fn family_unification() {
        let v6c: IpAddr = "2001:db8::10".parse().unwrap();
        let v4s: IpAddr = "1.2.3.4".parse().unwrap();
        assert_eq!(
            unify_family(v6c, v4s),
            (v6c, "::ffff:1.2.3.4".parse().unwrap())
        );
        let (_, s) = unify_family(v4s, v6c);
        assert!(matches!(s, IpAddr::V4(a) if a.octets()[0] == 198));
        assert_eq!(unify_family(v4s, v4s), (v4s, v4s));
        assert!(placeholder_addr(true, "x").is_ipv6());
        assert!(placeholder_addr(false, "x").is_ipv4());
        let bad = FlowKey {
            client: "1.1.1.1:1".parse().unwrap(),
            server: "[::1]:2".parse().unwrap(),
        };
        assert_eq!(
            TcpSynth::new(bad, "t").unwrap_err(),
            SynthError::FamilyMismatch
        );
    }

    #[test]
    fn full_connection_v4_and_state_errors() {
        let mut s = TcpSynth::new(key4(), "tx1").unwrap();
        assert_eq!(s.mss(), MSS_V4);
        assert!(s.client_data(b"x").is_err());
        let hs = s.handshake().unwrap();
        assert_eq!(hs.len(), 3);
        assert!(s.handshake().is_err());
        assert!(s.is_established());
        let req = s.client_data(&vec![b'a'; 3000]).unwrap();
        assert_eq!(req.len(), 6);
        let resp = s.server_data(&vec![b'b'; 1460]).unwrap();
        assert_eq!(resp.len(), 2);
        let fin = s.close().unwrap();
        assert_eq!(fin.len(), 3);
        assert!(s.is_closed());
        assert!(s.close().unwrap().is_empty());
        let st = s.stats();
        assert_eq!((st.to_server, st.to_client, st.frames), (3000, 1460, 14));
        assert_eq!(st.pkts_to_server + st.pkts_to_client, 14);
        // SYN carries the MSS option and checksums verify.
        let p = SlicedPacket::from_ethernet(&hs[0]).unwrap();
        let (Some(NetSlice::Ipv4(ip)), Some(TransportSlice::Tcp(tcp))) = (p.net, p.transport)
        else {
            panic!("v4 tcp")
        };
        assert!(tcp.syn());
        assert_eq!(tcp.sequence_number(), s.client_isn());
        assert_eq!(
            tcp.calc_checksum_ipv4(ip.header().source(), ip.header().destination())
                .unwrap(),
            tcp.checksum()
        );
        assert!(!tcp.options().is_empty());
        let mut never = TcpSynth::new(key4(), "tx2").unwrap();
        assert!(never.close().unwrap().is_empty());
        assert_eq!(never.key(), key4());
    }

    #[test]
    fn v6_segments_at_1440() {
        let key = flow_key(
            "[2001:db8::10]:40000".parse().unwrap(),
            "[2001:db8::1]:80".parse().unwrap(),
        );
        let mut s = TcpSynth::new(key, "tx6").unwrap();
        assert_eq!(s.mss(), MSS_V6);
        s.handshake().unwrap();
        let frames = s.server_data(&vec![0u8; 1441]).unwrap();
        let p = SlicedPacket::from_ethernet(&frames[0]).unwrap();
        let (Some(NetSlice::Ipv6(ip)), Some(TransportSlice::Tcp(tcp))) = (p.net, p.transport)
        else {
            panic!("v6 tcp")
        };
        assert_eq!(tcp.payload().len(), 1440);
        assert_eq!(
            tcp.calc_checksum_ipv6(ip.header().source(), ip.header().destination())
                .unwrap(),
            tcp.checksum()
        );
        let p2 = SlicedPacket::from_ethernet(&frames[2]).unwrap();
        let Some(TransportSlice::Tcp(t2)) = p2.transport else {
            panic!("tcp")
        };
        assert_eq!(t2.payload().len(), 1);
        assert_eq!(
            t2.sequence_number(),
            tcp.sequence_number().wrapping_add(1440)
        );
    }
}
