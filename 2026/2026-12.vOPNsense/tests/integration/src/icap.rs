//! Requirements: QUAL-001, SEC-003, SEC-005, AV-003, AV-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c700d0-4b51-4890-8b9f-ed852f3bf677
//!
//! Support for the `vop-icapd` end-to-end tests: the whole service
//! started from its library entry point (`vop_icapd::app::start`) with
//! every path in a temporary directory, its production event log, a
//! **pcap sink** in place of `tap0` (teed to memory for the fake payload
//! Suricata), a scripted Squid-like ICAP client, and a fake payload
//! Suricata that reassembles the replayed TCP frames and answers on the
//! eve socket like `eve-log: filetype: unix_stream`. Frames are decoded
//! here (Ethernet, IPv4/IPv6, TCP) so the replay can be checked
//! independently of the service's own code.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpStream, UnixStream};
use vop_domain::config::IdsMode;
use vop_icapd::app::{Adapters, Running, start};
use vop_icapd::config::IcapdConfig;
use vop_icapd::engine::ManualClock;
use vop_icapd::eve::fixtures::{alert_line, flow_line, http_line};
use vop_icapd::replay::{FlowKey, FrameSink, MemorySink, PcapSink};
use vop_icapd::sys::UnixClamd;
use vop_icapd::verdicts::RecordingPurger;

/// Signature the fake payload Suricata matches (IPS drop set member).
pub const SIG_EVIL: &[u8] = b"VOP-ITEST-EVIL";
/// Its sid.
pub const SID_EVIL: u32 = 9_100_001;
/// Its rule source.
pub const SOURCE: &str = "vop-itest";

/// Well-known clamd sockets of Ubuntu/FreeBSD packages.
pub const CLAMD_SOCKETS: [&str; 3] = [
    "/run/clamav/clamd.ctl",
    "/var/run/clamav/clamd.ctl",
    "/var/run/clamav/clamd.sock",
];

/// The first clamd socket that exists on this machine, if any.
pub fn installed_clamd() -> Option<PathBuf> {
    CLAMD_SOCKETS.iter().map(PathBuf::from).find(|p| p.exists())
}

/// A decoded TCP segment of the replay.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpFrame {
    /// Source.
    pub src: SocketAddr,
    /// Destination.
    pub dst: SocketAddr,
    /// Sequence number.
    pub seq: u32,
    /// Acknowledgement number.
    pub ack: u32,
    /// SYN flag.
    pub syn: bool,
    /// FIN flag.
    pub fin: bool,
    /// ACK flag.
    pub has_ack: bool,
    /// Payload.
    pub payload: Vec<u8>,
    /// IPv4 header checksum valid (always true for IPv6).
    pub ip_checksum_ok: bool,
}

fn be16(b: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(at)?, *b.get(at + 1)?]))
}

fn be32(b: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_be_bytes([
        *b.get(at)?,
        *b.get(at + 1)?,
        *b.get(at + 2)?,
        *b.get(at + 3)?,
    ]))
}

fn ipv4_checksum_ok(h: &[u8]) -> bool {
    let mut sum: u32 = 0;
    for pair in h.chunks(2) {
        let w = u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)]);
        sum += u32::from(w);
    }
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum == 0xffff
}

/// Decodes an Ethernet frame carrying IPv4 or IPv6 TCP.
pub fn decode(frame: &[u8]) -> Option<TcpFrame> {
    let ethertype = be16(frame, 12)?;
    let ip = frame.get(14..)?;
    let (src, dst, tcp, ip_ok) = match ethertype {
        0x0800 => {
            let ihl = usize::from(ip.first()? & 0x0f) * 4;
            if *ip.get(9)? != 6 {
                return None;
            }
            let total = usize::from(be16(ip, 2)?);
            let s = IpAddr::V4(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]));
            let d = IpAddr::V4(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]));
            (s, d, ip.get(ihl..total)?, ipv4_checksum_ok(ip.get(..ihl)?))
        }
        0x86dd => {
            if *ip.get(6)? != 6 {
                return None;
            }
            let len = usize::from(be16(ip, 4)?);
            let s: [u8; 16] = ip.get(8..24)?.try_into().ok()?;
            let d: [u8; 16] = ip.get(24..40)?.try_into().ok()?;
            (
                IpAddr::V6(Ipv6Addr::from(s)),
                IpAddr::V6(Ipv6Addr::from(d)),
                ip.get(40..40 + len)?,
                true,
            )
        }
        _ => return None,
    };
    let doff = usize::from(tcp.get(12)? >> 4) * 4;
    let flags = *tcp.get(13)?;
    Some(TcpFrame {
        src: SocketAddr::new(src, be16(tcp, 0)?),
        dst: SocketAddr::new(dst, be16(tcp, 2)?),
        seq: be32(tcp, 4)?,
        ack: be32(tcp, 8)?,
        syn: flags & 0x02 != 0,
        fin: flags & 0x01 != 0,
        has_ack: flags & 0x10 != 0,
        payload: tcp.get(doff..)?.to_vec(),
        ip_checksum_ok: ip_ok,
    })
}

/// Checks that every direction of every flow in `frames` has continuous
/// sequence numbers; returns the number of distinct directions.
pub fn check_sequence_continuity(frames: &[TcpFrame]) -> Result<usize, String> {
    let mut next: HashMap<(SocketAddr, SocketAddr), u32> = HashMap::new();
    for f in frames {
        let key = (f.src, f.dst);
        if let Some(n) = next.get(&key)
            && *n != f.seq
        {
            return Err(format!("{key:?}: expected seq {n}, got {}", f.seq));
        }
        let adv = u32::try_from(f.payload.len()).unwrap_or(u32::MAX)
            + u32::from(f.syn)
            + u32::from(f.fin);
        next.insert(key, f.seq.wrapping_add(adv));
    }
    Ok(next.len())
}

/// Sink writing every frame to memory (for the fake Suricata) and to the
/// pcap file (the `tap0` replacement).
pub struct TeeSink {
    /// Memory copy.
    pub mem: Arc<MemorySink>,
    /// Pcap file.
    pub pcap: PcapSink,
}

impl FrameSink for TeeSink {
    fn send(&self, frame: &[u8]) -> io::Result<()> {
        self.mem.send(frame)?;
        self.pcap.send(frame)
    }
}

/// Fake payload Suricata: content match on the reassembled flow (alert
/// with `vop_source` metadata), an `http` record and a `flow` end record
/// when the server side closes.
pub async fn fake_suricata(mem: Arc<MemorySink>, eve: PathBuf) {
    let mut conn = loop {
        match UnixStream::connect(&eve).await {
            Ok(c) => break c,
            Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    };
    struct Flow {
        id: u64,
        data: Vec<u8>,
        alerted: bool,
        ended: bool,
    }
    let mut flows: HashMap<FlowKey, Flow> = HashMap::new();
    let mut seen = 0usize;
    let mut next_id = 5000u64;
    loop {
        tokio::time::sleep(Duration::from_millis(5)).await;
        let frames = mem.frames();
        let mut out = String::new();
        for f in frames.iter().skip(seen).filter_map(|f| decode(f)) {
            if f.syn && !f.has_ack {
                next_id += 1;
                flows.insert(
                    FlowKey {
                        client: f.src,
                        server: f.dst,
                    },
                    Flow {
                        id: next_id,
                        data: Vec::new(),
                        alerted: false,
                        ended: false,
                    },
                );
                continue;
            }
            let fwd = FlowKey {
                client: f.src,
                server: f.dst,
            };
            let (key, from_server) = if flows.contains_key(&fwd) {
                (fwd, false)
            } else {
                (
                    FlowKey {
                        client: f.dst,
                        server: f.src,
                    },
                    true,
                )
            };
            let Some(st) = flows.get_mut(&key) else {
                continue;
            };
            if st.ended {
                continue;
            }
            st.data.extend_from_slice(&f.payload);
            if !st.alerted && st.data.windows(SIG_EVIL.len()).any(|w| w == SIG_EVIL) {
                st.alerted = true;
                out.push_str(&alert_line(st.id, key, SID_EVIL, 1, Some(SOURCE)));
                out.push('\n');
            }
            if f.fin && from_server {
                st.ended = true;
                out.push_str(&http_line(st.id, key));
                out.push('\n');
                out.push_str(&flow_line(st.id, key));
                out.push('\n');
            }
        }
        seen = frames.len();
        if !out.is_empty() && conn.write_all(out.as_bytes()).await.is_err() {
            return;
        }
    }
}

/// A running icapd with its sinks.
pub struct IcapHarness {
    /// The service.
    pub running: Running,
    /// Temporary directory.
    pub dir: tempfile::TempDir,
    /// Replay pcap.
    pub pcap: PathBuf,
    /// Configuration.
    pub cfg: IcapdConfig,
    /// Squid PURGE recorder.
    pub purger: Arc<RecordingPurger>,
}

impl IcapHarness {
    /// Starts icapd in `mode` with the drop policy containing
    /// [`SID_EVIL`]; `clamd` is the scanner socket (`None`: a socket path
    /// that does not exist, so scans fail).
    pub async fn start(mode: IdsMode, clamd: Option<PathBuf>) -> io::Result<Self> {
        let dir = tempfile::tempdir()?;
        let p = dir.path().to_path_buf();
        let mut cfg = IcapdConfig {
            listen: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            mode,
            ..IcapdConfig::default()
        };
        cfg.hold.window = 4096;
        cfg.hold.flow_close_deadline_ms = 3000;
        cfg.hold.request_verdict_wait_ms = 300;
        cfg.limits.read_timeout_ms = 5000;
        cfg.limits.effective_av_limit = 1024 * 1024;
        cfg.paths.quarantine_dir = p.join("quarantine");
        cfg.paths.verdicts_db = p.join("db/verdicts.sqlite");
        cfg.paths.events_log = p.join("log/icapd.events");
        cfg.paths.eve_socket = p.join("run/payload-eve.sock");
        cfg.paths.control_socket = p.join("run/icapd.sock");
        cfg.paths.drop_policy = p.join("etc/drop.json");
        cfg.paths.versions = p.join("db/versions.json");
        cfg.paths.probe_arm = p.join("db/probe-arm.json");
        cfg.paths.probe_key = p.join("etc/probe.key");
        cfg.paths.ca_fingerprint = p.join("etc/ca.fp");
        cfg.paths.clamd_socket = clamd.unwrap_or_else(|| p.join("run/no-clamd.sock"));
        for d in ["etc", "db", "run", "log"] {
            std::fs::create_dir_all(p.join(d))?;
        }
        std::fs::write(
            &cfg.paths.drop_policy,
            format!(r#"{{"version":"p1","drop":[{{"source":"{SOURCE}","sid":{SID_EVIL}}}]}}"#),
        )?;
        std::fs::write(
            &cfg.paths.versions,
            r#"{"payload_rules_version":"r1","av_sig_version":"a1","policy_version":"p1"}"#,
        )?;
        std::fs::write(&cfg.paths.probe_key, "07".repeat(32))?;
        std::fs::write(&cfg.paths.ca_fingerprint, "ab".repeat(32))?;
        cfg.validate()
            .map_err(|e| io::Error::other(e.to_string()))?;
        let mem = Arc::new(MemorySink::new());
        let pcap = p.join("replay.pcap");
        let sink = Arc::new(TeeSink {
            mem: mem.clone(),
            pcap: PcapSink::create(&pcap, 1_000_000)?,
        });
        let purger = Arc::new(RecordingPurger::new());
        let running = start(
            cfg.clone(),
            Adapters {
                sink,
                purger: purger.clone(),
                scanner: Arc::new(UnixClamd::new(
                    cfg.paths.clamd_socket.clone(),
                    Duration::from_secs(30),
                )),
                clock: Arc::new(ManualClock::new(1_797_000_000_000)),
                events: None,
            },
        )
        .await
        .map_err(|e| io::Error::other(e.to_string()))?;
        tokio::spawn(fake_suricata(mem, cfg.paths.eve_socket.clone()));
        Ok(IcapHarness {
            running,
            dir,
            pcap,
            cfg,
            purger,
        })
    }

    /// A scripted ICAP client connected to the service.
    pub async fn client(&self) -> io::Result<IcapClient> {
        IcapClient::connect(self.running.icap_addr).await
    }

    /// The replay as decoded TCP frames (from the pcap file).
    pub fn replay(&self) -> io::Result<Vec<TcpFrame>> {
        let bytes = std::fs::read(&self.pcap)?;
        let frames =
            vop_icapd::replay::read_pcap(&bytes).map_err(|e| io::Error::other(e.to_string()))?;
        Ok(frames.iter().filter_map(|f| decode(f)).collect())
    }

    /// Event-log lines (`IcapdEvent` JSON, the file guestd streams).
    pub fn event_lines(&self) -> Vec<serde_json::Value> {
        std::fs::read_to_string(&self.cfg.paths.events_log)
            .unwrap_or_default()
            .lines()
            .filter_map(|l| serde_json::from_str(l).ok())
            .collect()
    }

    /// Waits up to `secs` for an event-log line satisfying `pred`.
    pub async fn wait_event(
        &self,
        secs: u64,
        pred: impl Fn(&serde_json::Value) -> bool,
    ) -> Option<serde_json::Value> {
        let deadline = std::time::Instant::now() + Duration::from_secs(secs);
        loop {
            if let Some(e) = self.event_lines().into_iter().find(|e| pred(e)) {
                return Some(e);
            }
            if std::time::Instant::now() >= deadline {
                return None;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// One request to the control socket (HTTP/1.1, connection close).
    pub async fn control(
        &self,
        method: &str,
        path: &str,
        body: &str,
    ) -> io::Result<(u16, serde_json::Value)> {
        control(&self.cfg.paths.control_socket, method, path, body).await
    }
}

/// One HTTP/1.1 request over a Unix socket with `Connection: close`.
pub async fn control(
    socket: &Path,
    method: &str,
    path: &str,
    body: &str,
) -> io::Result<(u16, serde_json::Value)> {
    let mut s = UnixStream::connect(socket).await?;
    let req = format!(
        "{method} {path} HTTP/1.1\r\nHost: icapd\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    s.write_all(req.as_bytes()).await?;
    let mut out = String::new();
    s.read_to_string(&mut out).await?;
    let (head, body) = out.split_once("\r\n\r\n").unwrap_or((out.as_str(), ""));
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    Ok((
        status,
        serde_json::from_str(body).unwrap_or(serde_json::Value::Null),
    ))
}

/// One HTTP exchange as Squid describes it to the ICAP service.
#[derive(Debug, Clone)]
pub struct Exchange {
    /// `%>a-%>p-%master_xaction`.
    pub txid: String,
    /// Client address.
    pub client: String,
    /// Client port.
    pub client_port: u16,
    /// Origin address.
    pub server: String,
    /// Raw HTTP request head.
    pub request: String,
}

impl Exchange {
    /// `GET url` from 192.168.1.30.
    pub fn get(n: u16, url: &str) -> Self {
        let host = url
            .split("://")
            .nth(1)
            .and_then(|r| r.split('/').next())
            .unwrap_or("example.test");
        let port = 41000 + n;
        Exchange {
            txid: format!("192.168.1.30-{port}-{n}"),
            client: "192.168.1.30".into(),
            client_port: port,
            server: "203.0.113.80".into(),
            request: format!("GET {url} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: itest\r\n\r\n"),
        }
    }

    /// The `adaptation_meta` headers Squid adds (include rendered by
    /// `vop-proxy`).
    fn meta(&self) -> String {
        format!(
            "X-Client-IP: {}\r\nX-Vop-Txid: {}\r\nX-Vop-Server-IP: {}\r\nX-Vop-Client-Port: {}\r\n",
            self.client, self.txid, self.server, self.client_port
        )
    }

    /// REQMOD without body.
    pub fn reqmod(&self) -> Vec<u8> {
        let mut m = format!(
            "REQMOD icap://127.0.0.1:1345/req ICAP/1.0\r\nHost: 127.0.0.1\r\nAllow: 204\r\n{}Encapsulated: req-hdr=0, null-body={}\r\n\r\n",
            self.meta(),
            self.request.len()
        )
        .into_bytes();
        m.extend_from_slice(self.request.as_bytes());
        m
    }

    /// RESPMOD head; the chunked body follows.
    pub fn respmod(&self, res_head: &str) -> Vec<u8> {
        let mut m = format!(
            "RESPMOD icap://127.0.0.1:1345/resp ICAP/1.0\r\nHost: 127.0.0.1\r\nAllow: 204\r\n{}Encapsulated: req-hdr=0, res-hdr={}, res-body={}\r\n\r\n",
            self.meta(),
            self.request.len(),
            self.request.len() + res_head.len()
        )
        .into_bytes();
        m.extend_from_slice(self.request.as_bytes());
        m.extend_from_slice(res_head.as_bytes());
        m
    }
}

/// `data` as ICAP chunks of `piece` bytes (without the final chunk).
pub fn chunks(data: &[u8], piece: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for c in data.chunks(piece.max(1)) {
        out.extend_from_slice(format!("{:x}\r\n", c.len()).as_bytes());
        out.extend_from_slice(c);
        out.extend_from_slice(b"\r\n");
    }
    out
}

/// An ICAP response as read by the client.
#[derive(Debug, Default, Clone)]
pub struct IcapResp {
    /// ICAP status.
    pub status: u16,
    /// ICAP head.
    pub head: String,
    /// Encapsulated HTTP head.
    pub http: String,
    /// Decoded body.
    pub body: Vec<u8>,
    /// The final chunk (or a null body) arrived.
    pub complete: bool,
}

/// A Squid-like ICAP client (one persistent connection).
pub struct IcapClient {
    r: BufReader<OwnedReadHalf>,
    w: OwnedWriteHalf,
}

impl IcapClient {
    /// Connects.
    pub async fn connect(addr: SocketAddr) -> io::Result<Self> {
        let (r, w) = TcpStream::connect(addr).await?.into_split();
        Ok(IcapClient {
            r: BufReader::new(r),
            w,
        })
    }

    /// Sends raw bytes.
    pub async fn send(&mut self, b: &[u8]) -> io::Result<()> {
        self.w.write_all(b).await
    }

    async fn line(&mut self) -> Option<String> {
        let mut l = String::new();
        match self.r.read_line(&mut l).await {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(l),
        }
    }

    /// Reads the ICAP head and the encapsulated HTTP head.
    pub async fn read_head(&mut self) -> io::Result<IcapResp> {
        let mut head = String::new();
        loop {
            let Some(l) = self.line().await else { break };
            if l == "\r\n" {
                break;
            }
            head.push_str(&l);
        }
        let status = head
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse().ok())
            .unwrap_or(0);
        let mut resp = IcapResp {
            status,
            head: head.clone(),
            ..IcapResp::default()
        };
        if status == 100 || status == 0 {
            return Ok(resp);
        }
        let enc = head
            .lines()
            .find_map(|l| l.strip_prefix("Encapsulated: "))
            .unwrap_or("null-body=0")
            .trim()
            .to_owned();
        let parts: Vec<(String, usize)> = enc
            .split(", ")
            .filter_map(|p| {
                let (a, b) = p.split_once('=')?;
                Some((a.to_owned(), b.trim().parse().ok()?))
            })
            .collect();
        let Some((last, hlen)) = parts.last().cloned() else {
            return Ok(resp);
        };
        let mut h = vec![0u8; hlen];
        self.r.read_exact(&mut h).await?;
        resp.http = String::from_utf8_lossy(&h).into_owned();
        resp.complete = last == "null-body";
        Ok(resp)
    }

    /// Reads chunks until the final chunk, EOF or `timeout` between
    /// chunks.
    pub async fn read_chunks(&mut self, resp: &mut IcapResp, timeout: Duration) {
        loop {
            let line = match tokio::time::timeout(timeout, self.line()).await {
                Ok(Some(l)) => l,
                _ => return,
            };
            let Ok(size) = usize::from_str_radix(line.trim().split(';').next().unwrap_or(""), 16)
            else {
                return;
            };
            if size == 0 {
                let _ = self.line().await;
                resp.complete = true;
                return;
            }
            let mut d = vec![0u8; size + 2];
            if self.r.read_exact(&mut d).await.is_err() {
                return;
            }
            resp.body.extend_from_slice(&d[..size]);
        }
    }

    /// Reads a full response (body chunks for 200 with a body).
    pub async fn read_resp(&mut self) -> io::Result<IcapResp> {
        let mut r = self.read_head().await?;
        if !r.complete && r.status == 200 {
            self.read_chunks(&mut r, Duration::from_secs(10)).await;
        }
        Ok(r)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ipv4_frame(syn: bool, fin: bool, seq: u32, payload: &[u8]) -> Vec<u8> {
        let mut f = vec![0u8; 14];
        f[12] = 0x08;
        let total = 20 + 20 + payload.len();
        let mut ip = vec![
            0x45,
            0,
            (total >> 8) as u8,
            total as u8,
            0,
            0,
            0,
            0,
            64,
            6,
            0,
            0,
            10,
            0,
            0,
            1,
            10,
            0,
            0,
            2,
        ];
        let mut sum: u32 = ip
            .chunks(2)
            .map(|c| u32::from(u16::from_be_bytes([c[0], c[1]])))
            .sum();
        while sum > 0xffff {
            sum = (sum & 0xffff) + (sum >> 16);
        }
        let ck = !(sum as u16);
        ip[10] = (ck >> 8) as u8;
        ip[11] = ck as u8;
        let mut tcp = vec![0u8; 20];
        tcp[0..2].copy_from_slice(&1234u16.to_be_bytes());
        tcp[2..4].copy_from_slice(&80u16.to_be_bytes());
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = (u8::from(syn) * 0x02) | u8::from(fin) | (0x10 * u8::from(!syn));
        f.extend(ip);
        f.extend(tcp);
        f.extend_from_slice(payload);
        f
    }

    #[test]
    fn decodes_and_checks_continuity() {
        let a = decode(&ipv4_frame(true, false, 100, b"")).expect("syn");
        assert!(a.syn && !a.has_ack && a.ip_checksum_ok);
        assert_eq!(a.src, "10.0.0.1:1234".parse().expect("a"));
        let b = decode(&ipv4_frame(false, false, 101, b"hello")).expect("data");
        assert_eq!(b.payload, b"hello");
        let c = decode(&ipv4_frame(false, true, 106, b"")).expect("fin");
        assert!(c.fin);
        assert_eq!(check_sequence_continuity(&[a.clone(), b.clone(), c]), Ok(1));
        let gap = decode(&ipv4_frame(false, false, 999, b"x")).expect("gap");
        assert!(check_sequence_continuity(&[a, b, gap]).is_err());
        assert!(decode(&[0u8; 10]).is_none());
        let mut arp = ipv4_frame(true, false, 1, b"");
        arp[12] = 0x08;
        arp[13] = 0x06;
        assert!(decode(&arp).is_none());
        let mut udp = ipv4_frame(true, false, 1, b"");
        udp[14 + 9] = 17;
        assert!(decode(&udp).is_none());
        // IPv6 TCP
        let mut v6 = vec![0u8; 14];
        v6[12] = 0x86;
        v6[13] = 0xdd;
        let mut ip = vec![0u8; 40];
        ip[0] = 0x60;
        ip[5] = 20;
        ip[6] = 6;
        ip[23] = 1;
        ip[39] = 2;
        v6.extend(ip);
        let mut tcp = vec![0u8; 20];
        tcp[12] = 5 << 4;
        tcp[13] = 0x02;
        v6.extend(tcp);
        let f = decode(&v6).expect("v6");
        assert_eq!(f.src.ip(), "::1".parse::<IpAddr>().expect("ip"));
        let mut v6udp = v6.clone();
        v6udp[14 + 6] = 17;
        assert!(decode(&v6udp).is_none());
    }

    #[test]
    fn chunk_encoding_and_exchange() {
        assert_eq!(
            chunks(b"abcde", 2),
            b"2\r\nab\r\n2\r\ncd\r\n1\r\ne\r\n".to_vec()
        );
        let x = Exchange::get(3, "http://h.example/a");
        let r = String::from_utf8(x.reqmod()).expect("utf8");
        assert!(
            r.contains("X-Vop-Client-Port: 41003") && r.contains("Host: h.example"),
            "{r}"
        );
        let s = String::from_utf8(x.respmod("HTTP/1.1 200 OK\r\n\r\n")).expect("utf8");
        assert!(s.contains("res-body="), "{s}");
        assert!(installed_clamd().is_none_or(|p| p.exists()));
    }
}
