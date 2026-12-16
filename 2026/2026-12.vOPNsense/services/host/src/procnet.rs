//! Requirements: PRE-001, QUAL-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b2ef87-e248-45f9-ba7a-9c13c33a2332
//!
//! The kernel socket tables `/proc/net/{tcp,tcp6,udp,udp6}` (0444, readable
//! without privilege). One parser, [`parse_proc_net`], yields every socket
//! with its local and remote address, state and owner uid; callers filter:
//! established TCP sessions (the host administration path, HW-01; the
//! loopback token binding of the controller's `auth` module) and listeners
//! (desktop network services, HW-10). The owning process is not visible
//! here (mapping a socket inode to a pid needs root), so callers that
//! attribute a socket to a service do it by port and say so.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use serde::{Deserialize, Serialize};

use crate::source::FileSource;

/// Transport protocol of a socket table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Proto {
    /// `/proc/net/tcp`, `/proc/net/tcp6`.
    Tcp,
    /// `/proc/net/udp`, `/proc/net/udp6`.
    Udp,
}

/// TCP state `ESTABLISHED` in the `st` column.
pub const TCP_ESTABLISHED: u8 = 0x01;
/// TCP state `LISTEN`.
pub const TCP_LISTEN: u8 = 0x0A;
/// State of an unconnected UDP socket (`TCP_CLOSE` in the kernel's
/// numbering), i.e. a UDP socket bound to receive.
pub const UDP_UNCONNECTED: u8 = 0x07;

/// The socket tables and their protocol.
pub const TABLES: [(&str, Proto); 4] = [
    ("/proc/net/tcp", Proto::Tcp),
    ("/proc/net/tcp6", Proto::Tcp),
    ("/proc/net/udp", Proto::Udp),
    ("/proc/net/udp6", Proto::Udp),
];

/// One row of a socket table.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Socket {
    /// Protocol of the table the row came from.
    pub proto: Proto,
    /// Local address (IPv4-mapped IPv6 addresses are shown as IPv4).
    pub local: SocketAddr,
    /// Remote address (`0.0.0.0:0` / `[::]:0` when not connected).
    pub remote: SocketAddr,
    /// Kernel state (the `st` column).
    pub state: u8,
    /// Owner uid.
    pub uid: u32,
}

impl Socket {
    /// A TCP socket in `LISTEN`, or a UDP socket bound without a peer.
    pub fn listening(&self) -> bool {
        match self.proto {
            Proto::Tcp => self.state == TCP_LISTEN,
            Proto::Udp => self.state == UDP_UNCONNECTED && self.remote.port() == 0,
        }
    }

    /// An established TCP connection.
    pub fn established(&self) -> bool {
        self.proto == Proto::Tcp && self.state == TCP_ESTABLISHED
    }

    /// Bound to a loopback address only (`127.0.0.0/8`, `::1`).
    pub fn loopback(&self) -> bool {
        self.local.ip().is_loopback()
    }
}

/// Parses one address field (`0100007F:B953`): the address words are in
/// host byte order, the port is plain hex. IPv4-mapped IPv6 addresses are
/// returned as they are; [`parse_proc_net`] canonicalizes them.
pub fn parse_proc_addr(field: &str) -> Option<SocketAddr> {
    let (addr, port) = field.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |hex: &str| u32::from_str_radix(hex, 16).ok().map(u32::to_ne_bytes);
    let ip = match addr.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(addr)?)),
        32 => {
            let mut b = [0u8; 16];
            for (i, chunk) in b.as_chunks_mut::<4>().0.iter_mut().enumerate() {
                *chunk = word(addr.get(i * 8..i * 8 + 8)?)?;
            }
            IpAddr::V6(Ipv6Addr::from(b))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

fn canonical(a: SocketAddr) -> SocketAddr {
    SocketAddr::new(a.ip().to_canonical(), a.port())
}

/// Parses the text of one socket table. The header line and malformed
/// rows are skipped.
pub fn parse_proc_net(text: &str, proto: Proto) -> Vec<Socket> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (local, remote, state, uid) = (f.get(1)?, f.get(2)?, f.get(3)?, f.get(7)?);
            Some(Socket {
                proto,
                local: canonical(parse_proc_addr(local)?),
                remote: canonical(parse_proc_addr(remote)?),
                state: u8::from_str_radix(state, 16).ok()?,
                uid: uid.parse().ok()?,
            })
        })
        .collect()
}

/// Reads and parses all four tables. A missing table (IPv6 disabled) is
/// skipped; other read errors are returned as notes.
pub fn read_sockets(files: &dyn FileSource) -> (Vec<Socket>, Vec<String>) {
    let mut sockets = Vec::new();
    let mut notes = Vec::new();
    for (path, proto) in TABLES {
        match files.read_to_string(path) {
            Ok(t) => sockets.extend(parse_proc_net(&t, proto)),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => notes.push(format!("{path} could not be read: {e}")),
        }
    }
    (sockets, notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::FakeFiles;

    const TCP: &str = include_str!("../tests/fixtures/proc-net-tcp.ms-a2");
    const TCP6: &str = include_str!("../tests/fixtures/proc-net-tcp6.ms-a2");
    const UDP: &str = include_str!("../tests/fixtures/proc-net-udp.ms-a2");
    const UDP6: &str = include_str!("../tests/fixtures/proc-net-udp6.ms-a2");

    fn sa(s: &str) -> SocketAddr {
        s.parse().expect("socket address")
    }

    #[test]
    fn addresses() {
        assert_eq!(
            parse_proc_addr("0100007F:B953"),
            Some(sa("127.0.0.1:47443"))
        );
        assert_eq!(
            parse_proc_addr("00000000000000000000000001000000:0277"),
            Some(sa("[::1]:631"))
        );
        assert_eq!(
            parse_proc_addr("0000000000000000FFFF0000CC07A8C0:0016"),
            Some(sa("[::ffff:192.168.7.204]:22"))
        );
        for bad in [
            "",
            "0100007F",
            "0100007F:",
            "0100007F:XYZ",
            "01007F:0016",
            "zz00007F:0016",
        ] {
            assert_eq!(parse_proc_addr(bad), None, "{bad}");
        }
    }

    #[test]
    fn tcp_sessions_and_listeners() {
        let s = parse_proc_net(TCP, Proto::Tcp);
        assert_eq!(s.len(), 6, "header skipped");
        let listen: Vec<_> = s.iter().filter(|x| x.listening()).collect();
        assert_eq!(listen.len(), 3);
        assert_eq!(listen[0].local, sa("0.0.0.0:22"));
        assert!(!listen[0].loopback() && listen[1].loopback() && listen[2].loopback());
        let est: Vec<_> = s.iter().filter(|x| x.established()).collect();
        assert_eq!(est.len(), 3);
        assert_eq!(est[0].local, sa("192.168.7.204:22"));
        assert_eq!(est[0].remote, sa("192.168.7.10:51515"));
        assert_eq!(est[0].uid, 0);
        assert_eq!(est[1].remote, sa("203.0.113.34:443"));
        assert_eq!(est[1].uid, 1000);
        // v4-mapped IPv6 rows come out as IPv4.
        let s6 = parse_proc_net(TCP6, Proto::Tcp);
        assert_eq!(s6.len(), 3);
        assert_eq!(s6[0].local, sa("[::1]:631"));
        assert!(s6[0].loopback() && s6[0].listening());
        assert_eq!(s6[1].local, sa("[::]:22"));
        assert!(s6[2].established());
        assert_eq!(s6[2].local, sa("192.168.7.204:22"));
        assert_eq!(s6[2].remote, sa("192.168.7.10:51516"));
    }

    #[test]
    fn udp_listeners() {
        let u: Vec<_> = parse_proc_net(UDP, Proto::Udp)
            .into_iter()
            .chain(parse_proc_net(UDP6, Proto::Udp))
            .collect();
        assert_eq!(u.len(), 5);
        assert!(u.iter().all(Socket::listening));
        assert!(u.iter().all(|x| !x.established()));
        let mdns: Vec<_> = u.iter().filter(|x| x.local.port() == 5353).collect();
        assert_eq!(mdns.len(), 2);
        assert!(mdns.iter().all(|x| !x.loopback() && x.uid == 106));
        assert!(
            u.iter()
                .any(|x| x.local == sa("127.0.0.53:53") && x.loopback())
        );
        // A connected UDP socket (peer set) does not listen.
        let connected = parse_proc_net(
            "   1: 0100007F:0035 0100007F:D431 07 0:0 0:0 0 0 0 1 0\n",
            Proto::Udp,
        );
        assert_eq!(connected.len(), 1);
        assert!(!connected[0].listening());
    }

    #[test]
    fn malformed_rows_are_skipped() {
        let text = "  sl  local_address rem_address   st\n\
                    0: 0100007F:0016 00000000:0000 0A 0:0 0:0 0 notauid\n\
                    1: 0100007F:0016 00000000:0000 ZZ 0:0 0:0 0 0\n\
                    2: 0100007F:0016\n\
                    3: 0100007F:0016 00000000:0000 0A 0:0 0:0 0 7\n";
        let s = parse_proc_net(text, Proto::Tcp);
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].uid, 7);
        assert!(parse_proc_net("", Proto::Tcp).is_empty());
    }

    #[test]
    fn reads_all_tables() {
        let files = FakeFiles::new()
            .file("/proc/net/tcp", TCP)
            .file("/proc/net/udp", UDP)
            .error("/proc/net/udp6", std::io::ErrorKind::PermissionDenied);
        let (s, notes) = read_sockets(&files);
        assert_eq!(s.len(), 9, "tcp6 is missing (IPv6 disabled): skipped");
        assert_eq!(notes.len(), 1);
        assert!(notes[0].starts_with("/proc/net/udp6 could not be read"));
        let (none, notes) = read_sockets(&FakeFiles::new());
        assert!(none.is_empty() && notes.is_empty());
    }
}
