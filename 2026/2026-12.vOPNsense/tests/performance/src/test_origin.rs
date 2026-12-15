//! Requirements: QUAL-003, TEST-P05
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ce12c1-aabb-457c-83c0-fd01a9d064b6
//!
//! Hermetic in-process origin for `vop-loadgen` tests. It serves the same
//! deterministic objects as `vop-origin` (the generator source is shared via
//! `#[path]`), the `/hash`, `/admin/log` and `/admin/stats` endpoints, and
//! answers absolute-form requests so it can also stand in for an explicit
//! proxy. Seeds containing fault markers trigger corrupt, truncated, short,
//! slow or failing responses.

use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::origin_log::OriginLogEntry;

#[allow(dead_code)]
#[path = "../../fixtures/http-origin/src/content.rs"]
mod fixture_content;

/// Fault markers embedded in seeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// One body byte flipped.
    Corrupt,
    /// Connection closed after half the body.
    Truncate,
    /// HTTP 500.
    Status500,
    /// Content-Length and body one byte short.
    Short,
    /// 50 ms pause between chunks.
    Slow,
    /// `/hash` returns a non-hex body.
    BadHash,
    /// `/hash` returns 404.
    HashMissing,
}

impl Fault {
    const ALL: [Fault; 7] = [
        Fault::Corrupt,
        Fault::Truncate,
        Fault::Status500,
        Fault::Short,
        Fault::Slow,
        Fault::BadHash,
        Fault::HashMissing,
    ];

    fn marker(self) -> &'static str {
        match self {
            Fault::Corrupt => "fault_corrupt",
            Fault::Truncate => "fault_truncate",
            Fault::Status500 => "fault_status500",
            Fault::Short => "fault_short",
            Fault::Slow => "fault_slow",
            Fault::BadHash => "fault_badhash",
            Fault::HashMissing => "fault_hashmissing",
        }
    }

    /// A seed carrying this fault.
    pub fn seed(self, base: &str) -> String {
        format!("{base}-{}", self.marker())
    }

    fn of(seed: &str) -> Option<Fault> {
        Self::ALL.into_iter().find(|f| seed.contains(f.marker()))
    }
}

/// Running test origin.
pub struct TestOrigin {
    addr: std::net::SocketAddr,
    log: Arc<Mutex<Vec<OriginLogEntry>>>,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for TestOrigin {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl TestOrigin {
    /// Starts on 127.0.0.1:0.
    pub async fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = listener.local_addr().expect("addr");
        let log = Arc::new(Mutex::new(Vec::new()));
        let l2 = Arc::clone(&log);
        let task = tokio::spawn(async move {
            while let Ok((stream, peer)) = listener.accept().await {
                let log = Arc::clone(&l2);
                tokio::spawn(async move {
                    let _ = serve(stream, peer, log).await;
                });
            }
        });
        Self { addr, log, task }
    }

    /// `http://127.0.0.1:<port>`.
    pub fn base_url(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Snapshot of the request log.
    pub fn log(&self) -> Vec<OriginLogEntry> {
        self.log.lock().expect("log").clone()
    }
}

/// Connection facts recorded with each request.
#[derive(Debug, Clone, Copy)]
struct Peer {
    addr: std::net::SocketAddr,
    /// The request arrived in absolute form (the test origin acted as the
    /// explicit proxy), so it is logged with a `Via` header.
    proxied: bool,
}

fn record(
    log: &Mutex<Vec<OriginLogEntry>>,
    peer: Peer,
    path: &str,
    status: u16,
    bytes: u64,
    completed: bool,
) {
    let mut l = log.lock().expect("log");
    let id = l.len() as u64 + 1;
    l.push(OriginLogEntry {
        id,
        method: "GET".into(),
        path: path.into(),
        status,
        bytes_sent: bytes,
        outcome: if completed { "completed" } else { "aborted" }.into(),
        range: None,
        remote: Some(peer.addr.to_string()),
        via: peer.proxied.then(|| "1.1 test-proxy".to_owned()),
        x_forwarded_for: None,
    });
}

async fn respond(
    stream: &mut TcpStream,
    status: &str,
    ctype: &str,
    body: &[u8],
) -> std::io::Result<()> {
    let head = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\n\r\n",
        body.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(body).await
}

async fn serve(
    stream: TcpStream,
    addr: std::net::SocketAddr,
    log: Arc<Mutex<Vec<OriginLogEntry>>>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).await? == 0 {
            return Ok(());
        }
        let target = line.split_whitespace().nth(1).unwrap_or("/").to_owned();
        loop {
            let mut h = String::new();
            if reader.read_line(&mut h).await? == 0 || h == "\r\n" || h == "\n" {
                break;
            }
        }
        // Absolute-form (proxy) requests: keep only the path.
        let peer = Peer {
            addr,
            proxied: target.contains("://"),
        };
        let path_q = match target.split_once("://") {
            Some((_, rest)) => rest.find('/').map_or("/", |i| &rest[i..]).to_owned(),
            None => target,
        };
        let (path, query) = path_q.split_once('?').unwrap_or((&path_q, ""));
        let parts: Vec<&str> = path.trim_start_matches('/').split('/').collect();
        let stream = reader.get_mut();
        match parts.as_slice() {
            ["obj", size, seed] => {
                let size: u64 = size.parse().unwrap_or(0);
                if !serve_object(stream, &log, peer, path, size, seed).await? {
                    return Ok(());
                }
            }
            ["hash", size, seed] => {
                let size: u64 = size.parse().unwrap_or(0);
                match Fault::of(seed) {
                    Some(Fault::BadHash) => respond(stream, "200 OK", "text/plain", b"zzz").await?,
                    Some(Fault::HashMissing) => {
                        respond(stream, "404 Not Found", "text/plain", b"no").await?
                    }
                    _ => {
                        let hex = fixture_content::object_sha256_hex(size, seed);
                        respond(stream, "200 OK", "text/plain", hex.as_bytes()).await?
                    }
                }
            }
            ["admin", "stats"] => {
                let last = log.lock().expect("log").len();
                let body = format!("{{\"last_id\":{last},\"entries\":{last}}}");
                respond(stream, "200 OK", "application/json", body.as_bytes()).await?
            }
            ["admin", "log"] => {
                let since: u64 = query
                    .split('&')
                    .find_map(|kv| kv.strip_prefix("since="))
                    .and_then(|v| v.parse().ok())
                    .unwrap_or(0);
                let entries: Vec<OriginLogEntry> = log
                    .lock()
                    .expect("log")
                    .iter()
                    .filter(|e| e.id > since)
                    .cloned()
                    .collect();
                let body = serde_json::to_vec(&entries).unwrap_or_default();
                respond(stream, "200 OK", "application/json", &body).await?
            }
            _ => respond(stream, "404 Not Found", "text/plain", b"not found").await?,
        }
    }
}

/// Serves one object; returns false when the connection must close.
async fn serve_object(
    stream: &mut TcpStream,
    log: &Mutex<Vec<OriginLogEntry>>,
    peer: Peer,
    path: &str,
    size: u64,
    seed: &str,
) -> std::io::Result<bool> {
    let fault = Fault::of(seed);
    if fault == Some(Fault::Status500) {
        record(log, peer, path, 500, 4, true);
        respond(stream, "500 Internal Server Error", "text/plain", b"boom").await?;
        return Ok(true);
    }
    let len = if fault == Some(Fault::Short) {
        size.saturating_sub(1)
    } else {
        size
    };
    let head = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\nX-Cache: MISS from test\r\n\r\n"
    );
    stream.write_all(head.as_bytes()).await?;
    let limit = if fault == Some(Fault::Truncate) {
        len / 2
    } else {
        len
    };
    let mut sent = 0u64;
    for mut chunk in fixture_content::object_chunks(seed, 0, limit, 16 * 1024) {
        if fault == Some(Fault::Corrupt) && sent == 0 {
            let mut v = chunk.to_vec();
            v[0] ^= 0xFF;
            chunk = v.into();
        }
        if fault == Some(Fault::Slow) {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        stream.write_all(&chunk).await?;
        sent += chunk.len() as u64;
    }
    let completed = sent == len;
    record(log, peer, path, 200, sent, completed);
    if !completed {
        stream.shutdown().await?;
    }
    Ok(completed)
}
