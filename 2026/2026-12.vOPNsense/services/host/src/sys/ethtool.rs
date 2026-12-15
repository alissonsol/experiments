//! Requirements: NET-002, PRE-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cf60ff-375e-46f7-a14e-d9108c16a3e2
//!
//! [`NicProbe`] backed by the `SIOCETHTOOL` ioctl with `ETHTOOL_GPERMADDR`
//! (no privilege required). The interface name is validated before use.

use std::io;
use std::os::fd::AsRawFd;

use nix::sys::socket::{AddressFamily, SockFlag, SockType, socket};
use vop_contracts::privileged::validate_ifname;
use vop_domain::network::MacAddr;

use crate::nics::NicProbe;

/// `ETHTOOL_GPERMADDR` (linux/ethtool.h).
const ETHTOOL_GPERMADDR: u32 = 0x0000_0020;
/// `MAX_ADDR_LEN` (linux/netdevice.h).
const MAX_ADDR_LEN: usize = 32;

/// `struct ethtool_perm_addr` with its flexible array sized to
/// `MAX_ADDR_LEN`.
#[repr(C)]
struct EthtoolPermAddr {
    cmd: u32,
    size: u32,
    data: [u8; MAX_ADDR_LEN],
}

/// Real permanent-MAC reader.
#[derive(Debug, Default, Clone, Copy)]
pub struct EthtoolNicProbe;

impl NicProbe for EthtoolNicProbe {
    fn permanent_mac(&self, ifname: &str) -> io::Result<Option<MacAddr>> {
        validate_ifname(ifname)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidInput, e.to_string()))?;
        let sock = socket(
            AddressFamily::Inet,
            SockType::Datagram,
            SockFlag::SOCK_CLOEXEC,
            None,
        )
        .map_err(io::Error::from)?;
        let mut req = EthtoolPermAddr {
            cmd: ETHTOOL_GPERMADDR,
            size: MAX_ADDR_LEN as u32,
            data: [0; MAX_ADDR_LEN],
        };
        let mut name = [0 as libc::c_char; libc::IFNAMSIZ];
        for (dst, src) in name.iter_mut().zip(ifname.bytes()) {
            *dst = src as libc::c_char;
        }
        let mut ifr = libc::ifreq {
            ifr_name: name,
            ifr_ifru: libc::__c_anonymous_ifr_ifru {
                ifru_data: (&raw mut req).cast::<libc::c_char>(),
            },
        };
        // SAFETY: `ifr` is a fully initialized `struct ifreq` whose name is
        // NUL-terminated (validated length <= 15 < IFNAMSIZ) and whose
        // `ifru_data` points to `req`, a live `struct ethtool_perm_addr`
        // with `size` bytes of storage that outlives the call. The kernel
        // writes at most `size` bytes into `data`. The socket fd is valid
        // for the duration of the call.
        #[allow(unsafe_code)]
        let rc = unsafe { libc::ioctl(sock.as_raw_fd(), libc::SIOCETHTOOL, &raw mut ifr) };
        if rc < 0 {
            return Err(io::Error::last_os_error());
        }
        if req.size != 6 {
            return Ok(None);
        }
        let mut o = [0u8; 6];
        o.copy_from_slice(&req.data[..6]);
        let mac = MacAddr(o);
        Ok((!mac.is_zero()).then_some(mac))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_bad_names_and_handles_loopback() {
        assert_eq!(
            EthtoolNicProbe.permanent_mac("../x").unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        // loopback has no permanent address (or the ioctl is unsupported
        // in a restricted sandbox); either way no MAC is returned.
        assert!(
            EthtoolNicProbe
                .permanent_mac("lo")
                .map(|m| m.is_none())
                .unwrap_or(true)
        );
    }
}
