//! Requirements: SEC-003, AV-003, AV-005, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4283a3ae-5bac-4a9a-8043-43c94b1379b9
//!
//! Test harness for the end-to-end ICAP sessions: starts the whole service
//! on 127.0.0.1 with tempdir paths and in-memory adapters, a scripted ICAP
//! client, a fake payload Suricata that parses the replayed frames and
//! writes eve lines to the eve socket, and a fake clamd.

#![allow(dead_code)]

use std::collections::HashMap;
use std::io;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use etherparse::{NetSlice, SlicedPacket, TransportSlice};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::tcp::{OwnedReadHalf, OwnedWriteHalf};
use tokio::net::{TcpStream, UnixListener, UnixStream};
use vop_contracts::probe::IcapdEvent;
use vop_domain::config::IdsMode;
use vop_icapd::app::{Adapters, Running, start};
use vop_icapd::config::IcapdConfig;
use vop_icapd::engine::ManualClock;
use vop_icapd::eve::fixtures::{alert_line, flow_line, http_line};
use vop_icapd::icap::chunked::encode_chunk;
use vop_icapd::replay::{FlowKey, FrameSink, MemorySink, PcapSink};
use vop_icapd::sys::UnixClamd;
use vop_icapd::telemetry::MemoryEvents;
use vop_icapd::verdicts::RecordingPurger;

/// Test signature: request/response payload pattern → (sid, source).
pub const SIG_BODY: &[u8] = b"VOP-EVIL-BODY";
pub const SID_BODY: u32 = 9_000_001;
pub const SIG_URL: &[u8] = b"VOP-EVIL-URL";
pub const SID_URL: u32 = 9_000_002;
pub const SIG_SOFT: &[u8] = b"VOP-SOFT-ALERT";
pub const SID_SOFT: u32 = 9_000_003;
pub const SOURCE: &str = "vop-test";

/// Sink writing to memory (fake Suricata input) and a pcap file.
pub struct TeeSink {
    pub mem: Arc<MemorySink>,
    pub pcap: PcapSink,
}

impl FrameSink for TeeSink {
    fn send(&self, frame: &[u8]) -> io::Result<()> {
        self.mem.send(frame)?;
        self.pcap.send(frame)
    }
}

#[derive(Default)]
struct FlowState {
    id: u64,
    c2s: Vec<u8>,
    s2c: Vec<u8>,
    alerted: Vec<u32>,
    ended: bool,
    http_logged: bool,
}

/// Fake payload Suricata: content matching over reassembled payload,
/// alerts and flow-end records on the eve socket.
pub struct FakeSuricata {
    pub mem: Arc<MemorySink>,
    pub flow_end: AtomicBool,
    pub flow_end_delay_ms: AtomicU64,
    pub stray_alerts: AtomicU64,
    /// Emit an eve `http` record when the server side closes.
    pub http_record: AtomicBool,
    /// Tag alerts with two `vop_source` values (untrusted metadata).
    pub ambiguous_metadata: AtomicBool,
}

impl FakeSuricata {
    pub fn new(mem: Arc<MemorySink>) -> Arc<Self> {
        Arc::new(FakeSuricata {
            mem,
            flow_end: AtomicBool::new(true),
            flow_end_delay_ms: AtomicU64::new(0),
            stray_alerts: AtomicU64::new(0),
            http_record: AtomicBool::new(false),
            ambiguous_metadata: AtomicBool::new(false),
        })
    }

    pub async fn run(self: Arc<Self>, eve: PathBuf) {
        let mut conn = loop {
            match UnixStream::connect(&eve).await {
                Ok(c) => break c,
                Err(_) => tokio::time::sleep(Duration::from_millis(10)).await,
            }
        };
        let mut idx = 0usize;
        let mut flows: HashMap<FlowKey, FlowState> = HashMap::new();
        let mut next_id = 1000u64;
        let rules: [(&[u8], u32); 3] = [
            (SIG_BODY, SID_BODY),
            (SIG_URL, SID_URL),
            (SIG_SOFT, SID_SOFT),
        ];
        loop {
            tokio::time::sleep(Duration::from_millis(5)).await;
            if self.stray_alerts.swap(0, Ordering::SeqCst) > 0 {
                let k = FlowKey {
                    client: "10.66.0.1:1".parse().unwrap(),
                    server: "10.66.0.2:2".parse().unwrap(),
                };
                let source = if self.ambiguous_metadata.load(Ordering::SeqCst) {
                    format!("{SOURCE}\",\"x")
                } else {
                    SOURCE.to_owned()
                };
                let _ = conn
                    .write_all(
                        format!("{}\n", alert_line(1, k, SID_SOFT, 1, Some(&source))).as_bytes(),
                    )
                    .await;
            }
            let frames = self.mem.frames();
            let mut out = String::new();
            let mut ends = Vec::new();
            for f in &frames[idx.min(frames.len())..] {
                let Ok(p) = SlicedPacket::from_ethernet(f) else {
                    continue;
                };
                let (src, dst) = match &p.net {
                    Some(NetSlice::Ipv4(ip)) => (
                        ip.header().source_addr().into(),
                        ip.header().destination_addr().into(),
                    ),
                    Some(NetSlice::Ipv6(ip)) => (
                        ip.header().source_addr().into(),
                        ip.header().destination_addr().into(),
                    ),
                    _ => continue,
                };
                let Some(TransportSlice::Tcp(tcp)) = &p.transport else {
                    continue;
                };
                let s = SocketAddr::new(src, tcp.source_port());
                let d = SocketAddr::new(dst, tcp.destination_port());
                if tcp.syn() && !tcp.ack() {
                    next_id += 1;
                    flows.insert(
                        FlowKey {
                            client: s,
                            server: d,
                        },
                        FlowState {
                            id: next_id,
                            ..FlowState::default()
                        },
                    );
                    continue;
                }
                let (key, to_server) = if flows.contains_key(&FlowKey {
                    client: s,
                    server: d,
                }) {
                    (
                        FlowKey {
                            client: s,
                            server: d,
                        },
                        true,
                    )
                } else {
                    (
                        FlowKey {
                            client: d,
                            server: s,
                        },
                        false,
                    )
                };
                let Some(st) = flows.get_mut(&key) else {
                    continue;
                };
                if st.ended {
                    continue;
                }
                if to_server {
                    st.c2s.extend_from_slice(tcp.payload());
                } else {
                    st.s2c.extend_from_slice(tcp.payload());
                }
                for (pat, sid) in rules {
                    let hit = st.c2s.windows(pat.len()).any(|w| w == pat)
                        || st.s2c.windows(pat.len()).any(|w| w == pat);
                    if hit && !st.alerted.contains(&sid) {
                        st.alerted.push(sid);
                        let k = if to_server { key } else { key.reversed() };
                        let source = if self.ambiguous_metadata.load(Ordering::SeqCst) {
                            format!("{SOURCE}\",\"other-source")
                        } else {
                            SOURCE.to_owned()
                        };
                        out.push_str(&alert_line(st.id, k, sid, 1, Some(&source)));
                        out.push('\n');
                    }
                }
                if tcp.fin()
                    && !to_server
                    && !st.http_logged
                    && self.http_record.load(Ordering::SeqCst)
                {
                    st.http_logged = true;
                    out.push_str(&http_line(st.id, key));
                    out.push('\n');
                }
                if tcp.fin() && !to_server && self.flow_end.load(Ordering::SeqCst) {
                    st.ended = true;
                    ends.push(flow_line(st.id, key));
                }
            }
            idx = frames.len();
            if !out.is_empty() {
                let _ = conn.write_all(out.as_bytes()).await;
            }
            if !ends.is_empty() {
                let delay = self.flow_end_delay_ms.load(Ordering::SeqCst);
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                for l in ends {
                    let _ = conn.write_all(format!("{l}\n").as_bytes()).await;
                }
            }
        }
    }
}

/// Fake clamd: `VERSION`; `INSTREAM` answers Found when the data contains
/// `EICAR-TEST`, a size-limit error above `max` bytes, a recursion
/// heuristic for 15 or more gzip layers (clamd `MaxRecursion 16`: the
/// scanned object is level 1 and a member at level 16 exceeds, so 14 layers
/// are the deepest allowed; live ClamAV 1.5.5), else OK.
pub async fn fake_clamd(path: PathBuf, max: u64) {
    let l = UnixListener::bind(&path).unwrap();
    loop {
        let Ok((mut s, _)) = l.accept().await else {
            return;
        };
        tokio::spawn(async move {
            let mut cmd = Vec::new();
            loop {
                let mut b = [0u8; 1];
                if s.read_exact(&mut b).await.is_err() {
                    return;
                }
                if b[0] == 0 {
                    break;
                }
                cmd.push(b[0]);
            }
            if cmd == b"zVERSION" {
                let _ = s
                    .write_all(b"ClamAV 1.4.1/27500/Mon Dec  1 09:00:00 2026\0")
                    .await;
                return;
            }
            let mut data = Vec::new();
            loop {
                let mut len = [0u8; 4];
                if s.read_exact(&mut len).await.is_err() {
                    return;
                }
                let n = u32::from_be_bytes(len) as usize;
                if n == 0 {
                    break;
                }
                let mut chunk = vec![0u8; n];
                if s.read_exact(&mut chunk).await.is_err() {
                    return;
                }
                data.extend_from_slice(&chunk);
            }
            let reply: &[u8] = if data.windows(10).any(|w| w == b"EICAR-TEST") {
                b"stream: Eicar-Test-Signature FOUND\0"
            } else if data.len() as u64 > max {
                b"INSTREAM size limit exceeded. ERROR\0"
            } else if gzip_layers(data) + 1 >= 16 {
                b"stream: Heuristics.Limits.Exceeded.MaxRecursion FOUND\0"
            } else {
                b"stream: OK\0"
            };
            let _ = s.write_all(reply).await;
        });
    }
}

fn gzip_layers(mut d: Vec<u8>) -> u32 {
    use std::io::Read;
    let mut n = 0;
    while d.starts_with(&[0x1f, 0x8b]) {
        let mut out = Vec::new();
        if flate2::read::GzDecoder::new(d.as_slice())
            .read_to_end(&mut out)
            .is_err()
        {
            break;
        }
        d = out;
        n += 1;
    }
    n
}

/// clamd size limit of the fake (and of the harness `[clamav]` section).
pub const CLAMD_MAX: u64 = 256 * 1024;

pub struct Harness {
    pub running: Running,
    pub dir: tempfile::TempDir,
    pub mem: Arc<MemorySink>,
    pub pcap: PathBuf,
    pub events: Arc<MemoryEvents>,
    pub purger: Arc<RecordingPurger>,
    pub clock: Arc<ManualClock>,
    pub suricata: Arc<FakeSuricata>,
    pub cfg: IcapdConfig,
}

pub const KEY_HEX: &str = "0707070707070707070707070707070707070707070707070707070707070707";

pub async fn harness(mode: IdsMode, tweak: impl FnOnce(&mut IcapdConfig)) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let mut cfg = IcapdConfig {
        listen: "127.0.0.1:0".parse().unwrap(),
        mode,
        ..IcapdConfig::default()
    };
    cfg.hold.window = 4096;
    cfg.hold.flow_close_deadline_ms = 1500;
    cfg.hold.request_verdict_wait_ms = 300;
    cfg.limits.read_timeout_ms = 5000;
    cfg.limits.effective_av_limit = 64 * 1024;
    cfg.limits.quarantine_quota = 1024 * 1024;
    cfg.limits.flow_acquire_timeout_ms = 3000;
    cfg.clamav.stream_max_length = vop_domain::units::Bytes(CLAMD_MAX);
    cfg.clamav.max_scan_size = vop_domain::units::Bytes(CLAMD_MAX);
    cfg.clamav.max_file_size = vop_domain::units::Bytes(CLAMD_MAX);
    cfg.clamav.max_recursion = 16;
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
    cfg.paths.clamd_socket = p.join("run/clamd.sock");
    tweak(&mut cfg);
    std::fs::create_dir_all(p.join("etc")).unwrap();
    std::fs::create_dir_all(p.join("db")).unwrap();
    std::fs::create_dir_all(p.join("run")).unwrap();
    std::fs::write(
        &cfg.paths.drop_policy,
        format!(r#"{{"version":"p1","drop":[{{"source":"{SOURCE}","sid":{SID_BODY}}},{{"source":"{SOURCE}","sid":{SID_URL}}}]}}"#),
    )
    .unwrap();
    write_versions(&cfg.paths.versions, "r1");
    std::fs::write(&cfg.paths.probe_key, KEY_HEX).unwrap();
    std::fs::write(&cfg.paths.ca_fingerprint, "ab".repeat(32)).unwrap();
    cfg.validate().unwrap();
    tokio::spawn(fake_clamd(cfg.paths.clamd_socket.clone(), CLAMD_MAX));

    let mem = Arc::new(MemorySink::new());
    let pcap = p.join("replay.pcap");
    let sink = Arc::new(TeeSink {
        mem: mem.clone(),
        pcap: PcapSink::create(&pcap, 1_000_000).unwrap(),
    });
    let events = Arc::new(MemoryEvents::new());
    let purger = Arc::new(RecordingPurger::new());
    let clock = Arc::new(ManualClock::new(1_765_600_000_000));
    let running = start(
        cfg.clone(),
        Adapters {
            sink,
            purger: purger.clone(),
            scanner: Arc::new(UnixClamd::new(
                cfg.paths.clamd_socket.clone(),
                Duration::from_secs(5),
            )),
            clock: clock.clone(),
            events: Some(events.clone()),
        },
    )
    .await
    .unwrap();
    let suricata = FakeSuricata::new(mem.clone());
    tokio::spawn(suricata.clone().run(cfg.paths.eve_socket.clone()));
    Harness {
        running,
        dir,
        mem,
        pcap,
        events,
        purger,
        clock,
        suricata,
        cfg,
    }
}

pub fn write_versions(path: &Path, rules: &str) {
    std::fs::write(
        path,
        format!(
            r#"{{"payload_rules_version":"{rules}","av_sig_version":"a1","policy_version":"p1"}}"#
        ),
    )
    .unwrap();
}

impl Harness {
    pub async fn client(&self) -> IcapClient {
        IcapClient::connect(self.running.icap_addr).await
    }

    pub fn events(&self) -> Vec<IcapdEvent> {
        self.events.events()
    }

    pub fn security(&self) -> Vec<vop_domain::security::SecurityEvent> {
        self.events()
            .into_iter()
            .filter_map(|e| {
                if let IcapdEvent::Security(s) = e {
                    Some(s)
                } else {
                    None
                }
            })
            .collect()
    }

    /// The client can receive the final chunk before the server publishes
    /// the transaction. Use only for the first exchange in a fresh harness.
    pub async fn first_transaction(&self) -> vop_domain::events::ProxyTransaction {
        let event = self
            .wait_event(|e| matches!(e, IcapdEvent::Transaction(_)))
            .await;
        let IcapdEvent::Transaction(t) = event else {
            unreachable!()
        };
        t
    }

    /// One request to the control socket (HTTP/1.1, connection close).
    pub async fn control(&self, method: &str, path: &str, body: &str) -> (u16, serde_json::Value) {
        let mut s = UnixStream::connect(&self.cfg.paths.control_socket)
            .await
            .unwrap();
        let req = format!(
            "{method} {path} HTTP/1.1\r\nHost: icapd\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        s.write_all(req.as_bytes()).await.unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).await.unwrap();
        let (head, body) = out.split_once("\r\n\r\n").unwrap();
        let status = head.split(' ').nth(1).unwrap().parse().unwrap();
        (
            status,
            if body.is_empty() {
                serde_json::Value::Null
            } else {
                serde_json::from_str(body).unwrap()
            },
        )
    }

    pub async fn wait_event(&self, pred: impl Fn(&IcapdEvent) -> bool) -> IcapdEvent {
        for _ in 0..400 {
            if let Some(e) = self.events().into_iter().find(|e| pred(e)) {
                return e;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("event not observed; have {:#?}", self.events());
    }
}

/// One HTTP exchange as Squid would describe it.
#[derive(Clone)]
pub struct Exchange {
    pub txid: String,
    pub client: String,
    pub server: String,
    pub request: String,
    /// Send exactly the header set the shipped proxy include renders today
    /// for the explicit port (`X-Squid-Txn`, `X-Vop-Txid`, `X-Vop-Server-IP`,
    /// `X-Client-IP`; no `X-Vop-Client-Port`/`X-Vop-Local-Port`).
    pub include_meta: bool,
}

impl Exchange {
    pub fn get(n: u32, url: &str) -> Self {
        let host = url.split("://").nth(1).unwrap().split('/').next().unwrap();
        Exchange {
            txid: format!("192.168.1.20-{}-{n}", 40000 + n),
            client: "192.168.1.20".into(),
            server: "93.184.216.34".into(),
            request: format!("GET {url} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: t\r\n\r\n"),
            include_meta: false,
        }
    }

    /// Same exchange from another client address (txid follows it).
    pub fn with_client(mut self, client: &str) -> Self {
        self.txid = self.txid.replacen(&self.client, client, 1);
        self.client = client.into();
        self
    }

    fn meta(&self) -> String {
        if self.include_meta {
            let xaction = self.txid.rsplit('-').next().unwrap_or("0");
            return format!(
                "X-Client-IP: {}\r\nX-Squid-Txn: {xaction}\r\nX-Vop-Txid: {}\r\nX-Vop-Server-IP: {}\r\n",
                self.client, self.txid, self.server
            );
        }
        // Squid's own %>p alongside a `%>a-%>p-%master_xaction` id, as the
        // proxy include renders it (`adaptation_meta X-Vop-Client-Port`).
        let port = self
            .txid
            .strip_prefix(&format!("{}-", self.client))
            .and_then(|rest| rest.split('-').next())
            .map(|p| format!("X-Vop-Client-Port: {p}\r\n"))
            .unwrap_or_default();
        format!(
            "X-Vop-Txid: {}\r\nX-Client-IP: {}\r\nX-Vop-Server-IP: {}\r\n{port}",
            self.txid, self.client, self.server
        )
    }

    /// REQMOD without body.
    pub fn reqmod(&self, extra: &str) -> Vec<u8> {
        let mut m = format!(
            "REQMOD icap://127.0.0.1:1345/req ICAP/1.0\r\nHost: 127.0.0.1\r\nAllow: 204\r\n{}{extra}Encapsulated: req-hdr=0, null-body={}\r\n\r\n",
            self.meta(),
            self.request.len()
        )
        .into_bytes();
        m.extend_from_slice(self.request.as_bytes());
        m
    }

    /// RESPMOD head (req-hdr, res-hdr, res-body follows unless `null`).
    pub fn respmod(&self, res_head: &str, extra: &str, null: bool) -> Vec<u8> {
        let body = if null { "null-body" } else { "res-body" };
        let mut m = format!(
            "RESPMOD icap://127.0.0.1:1345/resp ICAP/1.0\r\nHost: 127.0.0.1\r\nAllow: 204\r\n{}{extra}Encapsulated: req-hdr=0, res-hdr={}, {body}={}\r\n\r\n",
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

pub fn chunks(data: &[u8], piece: usize) -> Vec<u8> {
    let mut out = Vec::new();
    for c in data.chunks(piece) {
        encode_chunk(c, &mut out);
    }
    out
}

/// An ICAP response as read by the scripted client.
#[derive(Debug, Default)]
pub struct IcapResp {
    pub status: u16,
    pub head: String,
    pub http: String,
    pub body: Vec<u8>,
    pub complete: bool,
}

pub struct IcapClient {
    pub r: BufReader<OwnedReadHalf>,
    pub w: OwnedWriteHalf,
}

impl IcapClient {
    pub async fn connect(addr: SocketAddr) -> Self {
        let (r, w) = TcpStream::connect(addr).await.unwrap().into_split();
        IcapClient {
            r: BufReader::new(r),
            w,
        }
    }

    pub async fn send(&mut self, b: &[u8]) {
        self.w.write_all(b).await.unwrap();
    }

    async fn line(&mut self) -> Option<String> {
        let mut l = String::new();
        match self.r.read_line(&mut l).await {
            Ok(0) | Err(_) => None,
            Ok(_) => Some(l),
        }
    }

    /// Reads the ICAP head and encapsulated headers (not the body).
    pub async fn read_head(&mut self) -> IcapResp {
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
            return resp;
        }
        let enc = head
            .lines()
            .find_map(|l| l.strip_prefix("Encapsulated: "))
            .unwrap_or("null-body=0")
            .to_owned();
        let parts: Vec<(String, usize)> = enc
            .split(", ")
            .map(|p| {
                let (a, b) = p.split_once('=').unwrap();
                (a.to_owned(), b.trim().parse().unwrap())
            })
            .collect();
        let hlen = parts.last().unwrap().1;
        let mut h = vec![0u8; hlen];
        self.r.read_exact(&mut h).await.unwrap();
        resp.http = String::from_utf8_lossy(&h).into_owned();
        let last = &parts.last().unwrap().0;
        if last == "null-body" {
            resp.complete = true;
        }
        resp
    }

    /// Reads chunks until the final chunk (complete) or EOF / timeout.
    pub async fn read_chunks(&mut self, resp: &mut IcapResp, timeout: Duration) {
        loop {
            let line = match tokio::time::timeout(timeout, self.line()).await {
                Ok(Some(l)) => l,
                _ => return,
            };
            let size = usize::from_str_radix(line.trim().split(';').next().unwrap(), 16).unwrap();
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

    /// Full response.
    pub async fn read_resp(&mut self) -> IcapResp {
        let mut r = self.read_head().await;
        if !r.complete && r.status == 200 {
            self.read_chunks(&mut r, Duration::from_secs(10)).await;
        }
        r
    }

    /// True if the server closed the connection.
    pub async fn closed(&mut self) -> bool {
        let mut b = [0u8; 1];
        matches!(
            tokio::time::timeout(Duration::from_secs(5), self.r.read(&mut b)).await,
            Ok(Ok(0)) | Ok(Err(_))
        )
    }
}

/// Shared helper: write an arm state file.
pub fn write_arm(path: &Path, client: &str, nonce: &str, expires: i64) {
    // The format vop-guestd's ArmState serializes.
    std::fs::write(
        path,
        format!(
            r#"{{"version":1,"arms":[{{"nonce":"{nonce}","client_addrs":["{client}"],"armed_at":{},"expires_at":{expires},"ca_generation":null}}]}}"#,
            expires - 60_000
        ),
    )
    .unwrap();
}

pub fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap()
}
