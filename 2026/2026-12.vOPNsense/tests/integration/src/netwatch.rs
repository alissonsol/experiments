//! Requirements: QUAL-001, REQ-006, LOG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e703b1-9a1f-4c68-9cb6-6e7653fee4ba
//!
//! Observes the sockets of the current process (Linux `/proc`): each file
//! descriptor that is a socket is matched by inode against
//! `/proc/self/net/{tcp,tcp6,udp,udp6}`, and every peer address is
//! classified. A [`Watcher`] samples continuously on its own thread while
//! a scenario runs, so even short-lived connections are seen. Nothing is
//! changed; no privileges are needed.

use std::collections::{BTreeSet, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// One observed internet socket.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SocketSeen {
    /// `tcp`, `tcp6`, `udp` or `udp6`.
    pub proto: &'static str,
    /// Local address.
    pub local: SocketAddr,
    /// Peer address (unspecified for listening/unconnected sockets).
    pub remote: SocketAddr,
}

impl SocketSeen {
    /// True when the socket has a peer that is not on this machine.
    pub fn is_outbound(&self) -> bool {
        let ip = self.remote.ip();
        !(ip.is_unspecified() || ip.is_loopback() || is_mapped_loopback(ip))
    }
}

fn is_mapped_loopback(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .is_some_and(|v4| v4.is_loopback() || v4.is_unspecified()),
        IpAddr::V4(_) => false,
    }
}

/// Parses `/proc/net/tcp`-style `ADDR:PORT` (hex, kernel byte order).
pub fn parse_addr(field: &str) -> Option<SocketAddr> {
    let (a, p) = field.split_once(':')?;
    let port = u16::from_str_radix(p, 16).ok()?;
    let ip = match a.len() {
        8 => IpAddr::V4(Ipv4Addr::from(
            u32::from_str_radix(a, 16).ok()?.to_le_bytes(),
        )),
        32 => {
            let mut bytes = [0u8; 16];
            for (i, chunk) in bytes.chunks_mut(4).enumerate() {
                let word = u32::from_str_radix(a.get(i * 8..i * 8 + 8)?, 16).ok()?;
                chunk.copy_from_slice(&word.to_le_bytes());
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// Parses one table (`/proc/self/net/tcp` content); returns
/// `(inode, local, remote)` per row.
pub fn parse_table(text: &str) -> Vec<(u64, SocketAddr, SocketAddr)> {
    text.lines()
        .skip(1)
        .filter_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let local = parse_addr(f.get(1)?)?;
            let remote = parse_addr(f.get(2)?)?;
            let inode = f.get(9)?.parse().ok()?;
            Some((inode, local, remote))
        })
        .collect()
}

fn own_socket_inodes() -> HashSet<u64> {
    let Ok(rd) = std::fs::read_dir("/proc/self/fd") else {
        return HashSet::new();
    };
    rd.filter_map(|e| {
        let target = std::fs::read_link(e.ok()?.path()).ok()?;
        let s = target.to_str()?;
        s.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
    })
    .collect()
}

/// The internet sockets currently owned by this process.
pub fn snapshot() -> Vec<SocketSeen> {
    let inodes = own_socket_inodes();
    let mut out = Vec::new();
    for proto in ["tcp", "tcp6", "udp", "udp6"] {
        let Ok(text) = std::fs::read_to_string(format!("/proc/self/net/{proto}")) else {
            continue;
        };
        for (inode, local, remote) in parse_table(&text) {
            if inodes.contains(&inode) {
                out.push(SocketSeen {
                    proto,
                    local,
                    remote,
                });
            }
        }
    }
    out
}

/// Samples [`snapshot`] on a thread until stopped.
#[derive(Debug)]
pub struct Watcher {
    seen: Arc<Mutex<BTreeSet<SocketSeen>>>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<u64>>,
}

impl Watcher {
    /// Starts sampling every `every`.
    pub fn start(every: Duration) -> Self {
        let seen = Arc::new(Mutex::new(BTreeSet::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (s, st) = (seen.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            let mut samples = 0u64;
            while !st.load(Ordering::SeqCst) {
                let snap = snapshot();
                s.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .extend(snap);
                samples += 1;
                std::thread::sleep(every);
            }
            samples
        });
        Watcher {
            seen,
            stop,
            thread: Some(thread),
        }
    }

    /// Stops sampling; returns `(samples taken, every socket seen)`.
    pub fn finish(mut self) -> (u64, Vec<SocketSeen>) {
        self.stop.store(true, Ordering::SeqCst);
        let samples = self.thread.take().and_then(|t| t.join().ok()).unwrap_or(0);
        let seen = self
            .seen
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect();
        (samples, seen)
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// A configured fake HTTP endpoint on 127.0.0.1 answering every request
/// with `204 No Content` (the allowed peer of the no-outbound check).
pub async fn loopback_endpoint() -> wiremock::MockServer {
    let server = wiremock::MockServer::start().await;
    wiremock::Mock::given(wiremock::matchers::any())
        .respond_with(wiremock::ResponseTemplate::new(204))
        .mount(&server)
        .await;
    server
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_kernel_tables() {
        assert_eq!(
            parse_addr("0100007F:1F90"),
            Some("127.0.0.1:8080".parse().expect("a"))
        );
        assert_eq!(
            parse_addr("00000000000000000000000001000000:0050"),
            Some("[::1]:80".parse().expect("a"))
        );
        assert_eq!(
            parse_addr("0000000000000000FFFF00000100007F:0050"),
            Some("[::ffff:127.0.0.1]:80".parse().expect("a"))
        );
        assert!(parse_addr("zz:1").is_none());
        assert!(parse_addr("0100:1").is_none());
        assert!(parse_addr("nocolon").is_none());
        let t = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 0100007F:1F90 08080808:0035 01 00000000:00000000 00:00000000 00000000  1000        0 4242 1\n   1: bad\n";
        let rows = parse_table(t);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].0, 4242);
        let s = SocketSeen {
            proto: "tcp",
            local: rows[0].1,
            remote: rows[0].2,
        };
        assert!(s.is_outbound(), "8.8.8.8 is outbound");
        let lo = SocketSeen {
            proto: "tcp",
            local: rows[0].1,
            remote: rows[0].1,
        };
        assert!(!lo.is_outbound());
        let mapped = SocketSeen {
            proto: "tcp6",
            local: rows[0].1,
            remote: "[::ffff:127.0.0.1]:1".parse().expect("a"),
        };
        assert!(!mapped.is_outbound());
        let any = SocketSeen {
            proto: "udp",
            local: rows[0].1,
            remote: "0.0.0.0:0".parse().expect("a"),
        };
        assert!(!any.is_outbound());
    }

    #[test]
    fn sees_own_loopback_connections() {
        let l = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
        let w = Watcher::start(Duration::from_millis(1));
        let c = std::net::TcpStream::connect(l.local_addr().expect("addr")).expect("connect");
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !snapshot()
            .iter()
            .any(|s| s.remote == l.local_addr().expect("addr"))
            && std::time::Instant::now() < deadline
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        std::thread::sleep(Duration::from_millis(20));
        drop(c);
        let (samples, seen) = w.finish();
        assert!(samples > 0);
        assert!(
            seen.iter()
                .any(|s| s.remote == l.local_addr().expect("addr")),
            "{seen:?}"
        );
        assert!(seen.iter().all(|s| !s.is_outbound()), "{seen:?}");
    }
}
