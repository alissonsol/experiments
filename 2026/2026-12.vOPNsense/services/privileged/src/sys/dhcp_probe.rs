//! Requirements: NET-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d0e664-a145-4e17-8d8c-fcd55da285d1
//!
//! Raw `AF_PACKET` rogue DHCP prober (needs `CAP_NET_RAW`): one packet
//! socket bound to the LAN NIC in promiscuous mode for the probe (so the
//! NIC's multicast and VLAN filters do not hide answers; the membership
//! ends with the socket), the probe frames of [`Session::frames`] sent
//! twice (at the start and half-way through the window), every received
//! frame classified by [`Session::receive`] until the window ends.

use crate::dhcp_probe::{DhcpProber, Inbound, Session, failed_outcomes};
use async_trait::async_trait;
use nix::sys::socket::{
    AddressFamily, SockFlag, SockProtocol, SockType, setsockopt, socket, sockopt,
};
use nix::sys::time::TimeVal;
use std::io::Read;
use std::os::fd::{AsRawFd, OwnedFd};
use std::time::{Duration, Instant};
use vop_contracts::privileged::{DhcpProbeOutcome, DhcpProbeSpec};
use vop_domain::network::MacAddr;

/// Probes through a raw packet socket.
#[derive(Debug, Clone, Copy, Default)]
pub struct RawDhcpProber;

#[async_trait]
impl DhcpProber for RawDhcpProber {
    async fn probe(
        &self,
        nic: &str,
        specs: &[DhcpProbeSpec],
        listen: Duration,
    ) -> Vec<DhcpProbeOutcome> {
        let (nic_owned, specs_owned) = (nic.to_owned(), specs.to_vec());
        match tokio::task::spawn_blocking(move || run(&nic_owned, &specs_owned, listen)).await {
            Ok(out) => out,
            Err(e) => failed_outcomes(specs, &format!("probe task failed: {e}")),
        }
    }
}

fn nic_mac(nic: &str) -> Result<MacAddr, String> {
    let path = format!("/sys/class/net/{nic}/address");
    let s = std::fs::read_to_string(&path).map_err(|e| format!("{path}: {e}"))?;
    s.trim()
        .parse()
        .map_err(|e| format!("{path}: not a MAC address: {e}"))
}

fn seed() -> u32 {
    let mut b = [0u8; 4];
    if std::fs::File::open("/dev/urandom")
        .and_then(|mut f| f.read_exact(&mut b))
        .is_ok()
    {
        return u32::from_ne_bytes(b);
    }
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.subsec_nanos() ^ d.as_secs() as u32)
        .unwrap_or(0x5eed_5eed)
}

struct PacketSocket {
    fd: OwnedFd,
    ifindex: i32,
}

fn sockaddr(ifindex: i32, protocol: u16) -> libc::sockaddr_ll {
    libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as u16,
        sll_protocol: protocol.to_be(),
        sll_ifindex: ifindex,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 0,
        sll_addr: [0; 8],
    }
}

impl PacketSocket {
    fn open(nic: &str) -> Result<Self, String> {
        let ifindex = nix::net::if_::if_nametoindex(nic).map_err(|e| format!("{nic}: {e}"))?;
        let ifindex =
            i32::try_from(ifindex).map_err(|_| "interface index out of range".to_owned())?;
        let fd = socket(
            AddressFamily::Packet,
            SockType::Raw,
            SockFlag::SOCK_CLOEXEC,
            SockProtocol::EthAll,
        )
        .map_err(|e| format!("packet socket: {e}"))?;
        let sll = sockaddr(ifindex, libc::ETH_P_ALL as u16);
        // SAFETY: `fd` is a valid open packet socket; `sll` is a fully
        // initialized sockaddr_ll and the passed length is its exact size.
        #[allow(unsafe_code)]
        let rc = unsafe {
            libc::bind(
                fd.as_raw_fd(),
                std::ptr::from_ref(&sll).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(format!(
                "bind to {nic}: {}",
                std::io::Error::last_os_error()
            ));
        }
        let mreq = libc::packet_mreq {
            mr_ifindex: ifindex,
            mr_type: libc::PACKET_MR_PROMISC as u16,
            mr_alen: 0,
            mr_address: [0; 8],
        };
        // SAFETY: `fd` is a valid open packet socket; `mreq` is a fully
        // initialized packet_mreq and the passed length is its exact size.
        #[allow(unsafe_code)]
        let rc = unsafe {
            libc::setsockopt(
                fd.as_raw_fd(),
                libc::SOL_PACKET,
                libc::PACKET_ADD_MEMBERSHIP,
                std::ptr::from_ref(&mreq).cast::<libc::c_void>(),
                std::mem::size_of::<libc::packet_mreq>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(format!(
                "promiscuous mode on {nic}: {}",
                std::io::Error::last_os_error()
            ));
        }
        Ok(PacketSocket { fd, ifindex })
    }

    fn send(&self, frame: &[u8]) -> Result<(), String> {
        if frame.len() < 14 {
            return Err("frame too short".into());
        }
        let mut sll = sockaddr(self.ifindex, u16::from_be_bytes([frame[12], frame[13]]));
        sll.sll_halen = 6;
        sll.sll_addr[..6].copy_from_slice(&frame[..6]);
        // SAFETY: `fd` is a valid open packet socket; `frame` points to
        // `frame.len()` initialized bytes; `sll` is a fully initialized
        // sockaddr_ll and the passed length is its exact size.
        #[allow(unsafe_code)]
        let rc = unsafe {
            libc::sendto(
                self.fd.as_raw_fd(),
                frame.as_ptr().cast(),
                frame.len(),
                0,
                std::ptr::from_ref(&sll).cast::<libc::sockaddr>(),
                std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
            )
        };
        if rc < 0 {
            return Err(format!("sendto: {}", std::io::Error::last_os_error()));
        }
        Ok(())
    }

    /// One received frame (`Ok(None)` on timeout or for the socket's own
    /// outgoing frames).
    fn recv(&self, buf: &mut [u8], timeout: Duration) -> Result<Option<usize>, String> {
        let tv = TimeVal::new(
            timeout.as_secs() as libc::time_t,
            timeout.subsec_micros().max(1) as libc::suseconds_t,
        );
        setsockopt(&self.fd, sockopt::ReceiveTimeout, &tv).map_err(|e| e.to_string())?;
        let mut from = sockaddr(0, 0);
        let mut len = std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t;
        // SAFETY: `fd` is a valid open packet socket; `buf` is writable for
        // `buf.len()` bytes; `from`/`len` describe a writable sockaddr_ll.
        #[allow(unsafe_code)]
        let n = unsafe {
            libc::recvfrom(
                self.fd.as_raw_fd(),
                buf.as_mut_ptr().cast(),
                buf.len(),
                0,
                std::ptr::from_mut(&mut from).cast::<libc::sockaddr>(),
                &mut len,
            )
        };
        if n < 0 {
            let e = std::io::Error::last_os_error();
            return match e.kind() {
                std::io::ErrorKind::WouldBlock
                | std::io::ErrorKind::TimedOut
                | std::io::ErrorKind::Interrupted => Ok(None),
                _ => Err(format!("recvfrom: {e}")),
            };
        }
        if from.sll_pkttype == libc::PACKET_OUTGOING {
            return Ok(None);
        }
        Ok(Some(n as usize))
    }
}

fn send_all(sock: &PacketSocket, session: &mut Session) {
    for (i, f) in session.frames() {
        if let Err(e) = sock.send(&f) {
            session.send_failed(i, e);
        }
    }
}

fn run(nic: &str, specs: &[DhcpProbeSpec], listen: Duration) -> Vec<DhcpProbeOutcome> {
    let mac = match nic_mac(nic) {
        Ok(m) => m,
        Err(e) => return failed_outcomes(specs, &e),
    };
    let sock = match PacketSocket::open(nic) {
        Ok(s) => s,
        Err(e) => return failed_outcomes(specs, &e),
    };
    let mut session = Session::new(mac, specs, seed());
    let start = Instant::now();
    let deadline = start + listen;
    let resend_at = start + listen / 2;
    let mut resent = false;
    send_all(&sock, &mut session);
    let mut buf = vec![0u8; 65_536];
    loop {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if !resent && now >= resend_at {
            resent = true;
            send_all(&sock, &mut session);
        }
        let wait = (deadline - now).min(Duration::from_millis(200));
        match sock.recv(&mut buf, wait) {
            Ok(Some(n)) => {
                if let Inbound::Reply(frames) = session.receive(&buf[..n]) {
                    for f in frames {
                        if let Err(e) = sock.send(&f) {
                            tracing::debug!(error = %e, "neighbor advertisement not sent");
                        }
                    }
                }
            }
            Ok(None) => {}
            Err(e) => {
                session.fail_all(&e);
                break;
            }
        }
    }
    session.outcomes()
}
