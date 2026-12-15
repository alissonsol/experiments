//! Requirements: FAIL-004, FAIL-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4222d6e2-4351-4b9f-9efb-5786e5612989
//!
//! Raw `AF_PACKET` sender for the gateway announcements built by
//! [`crate::neighbor`] (gratuitous ARP, unsolicited NA), sent three times
//! 200 ms apart.

use crate::neighbor::{NeighborAnnouncer, announcement_frame};
use async_trait::async_trait;
use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};
use std::net::IpAddr;
use std::os::fd::AsRawFd;
use std::time::Duration;
use vop_domain::network::MacAddr;

/// Sends announcements through a raw packet socket (needs `CAP_NET_RAW`).
#[derive(Debug, Clone, Copy, Default)]
pub struct RawPacketAnnouncer;

fn send_frame(iface: &str, frame: &[u8]) -> Result<(), String> {
    if frame.len() < 14 {
        return Err("frame too short".into());
    }
    let ifindex = nix::net::if_::if_nametoindex(iface).map_err(|e| format!("{iface}: {e}"))?;
    let fd = socket(
        AddressFamily::Packet,
        SockType::Raw,
        SockFlag::SOCK_CLOEXEC,
        None,
    )
    .map_err(|e| format!("packet socket: {e}"))?;
    let mut addr = [0u8; 8];
    addr[..6].copy_from_slice(&frame[..6]);
    let sll = libc::sockaddr_ll {
        sll_family: libc::AF_PACKET as u16,
        sll_protocol: u16::from_be_bytes([frame[12], frame[13]]).to_be(),
        sll_ifindex: i32::try_from(ifindex)
            .map_err(|_| "interface index out of range".to_owned())?,
        sll_hatype: 0,
        sll_pkttype: 0,
        sll_halen: 6,
        sll_addr: addr,
    };
    // SAFETY: `fd` is a valid open packet socket for the duration of the
    // call; `frame` points to `frame.len()` initialized bytes; `sll` is a
    // fully initialized sockaddr_ll and the passed length is its exact size.
    #[allow(unsafe_code)]
    let rc = unsafe {
        libc::sendto(
            fd.as_raw_fd(),
            frame.as_ptr().cast(),
            frame.len(),
            0,
            std::ptr::from_ref(&sll).cast::<libc::sockaddr>(),
            std::mem::size_of::<libc::sockaddr_ll>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(format!(
            "sendto on {iface}: {}",
            std::io::Error::last_os_error()
        ));
    }
    Ok(())
}

#[async_trait]
impl NeighborAnnouncer for RawPacketAnnouncer {
    async fn announce(&self, iface: &str, ip: IpAddr, mac: MacAddr) -> Result<(), String> {
        let frame = announcement_frame(mac, ip);
        for i in 0..3 {
            if i > 0 {
                tokio::time::sleep(Duration::from_millis(200)).await;
            }
            let (iface, frame) = (iface.to_owned(), frame.clone());
            tokio::task::spawn_blocking(move || send_frame(&iface, &frame))
                .await
                .map_err(|e| e.to_string())??;
        }
        Ok(())
    }
}
