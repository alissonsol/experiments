//! Requirements: SEC-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4258a67c-fdc0-4543-beba-667deb868b6a
//!
//! FreeBSD `tap(4)` frame writer (design 14.3 step 1): `tap0` has no
//! address, is up, attached to no bridge and skipped by pf; every
//! `write(2)` on `/dev/tap0` injects one Ethernet frame that the payload
//! Suricata captures. Other platforms report `Unsupported` (tests use the
//! portable sinks).

use std::io;
#[cfg(target_os = "freebsd")]
use std::io::Write;
use std::sync::Mutex;

use crate::replay::FrameSink;

/// Validates an interface name (`tap0` style).
pub fn valid_ifname(name: &str) -> bool {
    !name.is_empty() && name.len() <= 15 && name.bytes().all(|b| b.is_ascii_alphanumeric())
}

/// Writer for `/dev/<name>`.
pub struct TapSink {
    #[cfg_attr(not(target_os = "freebsd"), allow(dead_code))]
    file: Mutex<std::fs::File>,
}

impl TapSink {
    /// Opens `/dev/<name>` for writing and brings the interface up.
    #[cfg(target_os = "freebsd")]
    pub fn open(name: &str) -> io::Result<Self> {
        if !valid_ifname(name) || !name.starts_with("tap") {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid tap device name",
            ));
        }
        let file = std::fs::OpenOptions::new()
            .write(true)
            .open(format!("/dev/{name}"))?;
        // Fixed argv, validated name: `ifconfig tapN up`.
        let status = std::process::Command::new("/sbin/ifconfig")
            .arg(name)
            .arg("up")
            .status()?;
        if !status.success() {
            tracing::warn!(
                device = name,
                "ifconfig up failed; expecting rc.d to bring the tap up"
            );
        }
        Ok(TapSink {
            file: Mutex::new(file),
        })
    }

    /// Not available on this platform.
    #[cfg(not(target_os = "freebsd"))]
    pub fn open(name: &str) -> io::Result<Self> {
        let _ = valid_ifname(name);
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tap(4) replay is only available on FreeBSD",
        ))
    }
}

impl FrameSink for TapSink {
    #[cfg(target_os = "freebsd")]
    fn send(&self, frame: &[u8]) -> io::Result<()> {
        let mut f = self.file.lock().map_err(|_| io::Error::other("poisoned"))?;
        let n = f.write(frame)?;
        if n != frame.len() {
            return Err(io::Error::new(io::ErrorKind::WriteZero, "short tap write"));
        }
        Ok(())
    }

    #[cfg(not(target_os = "freebsd"))]
    fn send(&self, _frame: &[u8]) -> io::Result<()> {
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "tap(4) replay is only available on FreeBSD",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert!(valid_ifname("tap0"));
        assert!(!valid_ifname("tap0;x"));
        assert!(!valid_ifname(""));
        #[cfg(not(target_os = "freebsd"))]
        assert!(TapSink::open("tap0").is_err());
    }
}
