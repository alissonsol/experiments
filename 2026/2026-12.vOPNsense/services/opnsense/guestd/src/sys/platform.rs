//! Requirements: PRE-003, PRE-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427e23a9-bc88-4879-8f95-26e18e946755
//!
//! Platform adapters: absolute paths of the OPNsense 26.7 / FreeBSD 15
//! programs guestd executes, and the real [`HostOps`] (`statvfs`, `chown`).
//! The FreeBSD build is the production target; other Unix builds exist for
//! development and tests only and are flagged by [`IS_GUEST_PLATFORM`].

use super::{HostOps, SysError};
use std::path::Path;
use vop_contracts::guest::DiskUse;
use vop_domain::units::Bytes;

/// True when built for the OPNsense guest (FreeBSD).
#[cfg(target_os = "freebsd")]
pub const IS_GUEST_PLATFORM: bool = true;
/// True when built for the OPNsense guest (FreeBSD).
#[cfg(not(target_os = "freebsd"))]
pub const IS_GUEST_PLATFORM: bool = false;

/// Unprivileged account the confined enrollment page server runs as
/// (FreeBSD's `www`, uid 80; it only needs to read the world-readable
/// page directory).
pub const ENROLL_USER: &str = "www";

/// Absolute paths of external programs (fixed argv[0]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bins {
    /// `pfctl`.
    pub pfctl: String,
    /// OPNsense `configctl`.
    pub configctl: String,
    /// `curl` (Squid cache manager and `PURGE` requests; Squid 7 has no
    /// `squidclient`).
    pub curl: String,
    /// `squid`.
    pub squid: String,
    /// `service(8)`.
    pub service: String,
    /// `pgrep`.
    pub pgrep: String,
    /// `ifconfig`.
    pub ifconfig: String,
    /// `ndp`.
    pub ndp: String,
    /// `pkg`.
    pub pkg: String,
    /// `freebsd-version`.
    pub freebsd_version: String,
    /// `opnsense-version`.
    pub opnsense_version: String,
    /// `clamdscan` (asks clamd for its engine and signature version).
    pub clamdscan: String,
    /// `freshclam` (version from the local databases when clamd is down).
    pub freshclam: String,
    /// `php` (OPNsense's model defaults script after a section merge).
    pub php: String,
    /// `clamconf` (checks the composed clamd configuration).
    pub clamconf: String,
    /// `openssl` of the base system (probe-origin material).
    pub openssl: String,
}

impl Default for Bins {
    fn default() -> Self {
        Bins {
            pfctl: "/sbin/pfctl".into(),
            configctl: "/usr/local/sbin/configctl".into(),
            curl: "/usr/local/bin/curl".into(),
            squid: "/usr/local/sbin/squid".into(),
            service: "/usr/sbin/service".into(),
            pgrep: "/bin/pgrep".into(),
            ifconfig: "/sbin/ifconfig".into(),
            ndp: "/usr/sbin/ndp".into(),
            pkg: "/usr/sbin/pkg".into(),
            freebsd_version: "/bin/freebsd-version".into(),
            opnsense_version: "/usr/local/sbin/opnsense-version".into(),
            clamdscan: "/usr/local/bin/clamdscan".into(),
            freshclam: "/usr/local/bin/freshclam".into(),
            php: "/usr/local/bin/php".into(),
            clamconf: "/usr/local/bin/clamconf".into(),
            openssl: "/usr/bin/openssl".into(),
        }
    }
}

/// Real host operations through `nix`.
#[derive(Debug, Clone, Copy, Default)]
pub struct RealHost;

impl HostOps for RealHost {
    fn disk_use(&self, mount: &Path) -> Result<DiskUse, SysError> {
        let st = nix::sys::statvfs::statvfs(mount).map_err(|e| SysError::Io {
            path: mount.display().to_string(),
            source: std::io::Error::from(e),
        })?;
        let frsize = st.fragment_size() as u64;
        let total = (st.blocks() as u64).saturating_mul(frsize);
        let free = (st.blocks_free() as u64).saturating_mul(frsize);
        Ok(DiskUse {
            mount: mount.display().to_string(),
            total: Bytes(total),
            used: Bytes(total.saturating_sub(free)),
        })
    }

    fn chown(&self, path: &Path, user: Option<&str>, group: Option<&str>) -> Result<(), SysError> {
        let uid = match user {
            Some(u) => Some(
                nix::unistd::User::from_name(u)
                    .ok()
                    .flatten()
                    .ok_or_else(|| SysError::UnknownPrincipal(u.to_owned()))?
                    .uid,
            ),
            None => None,
        };
        let gid = match group {
            Some(g) => Some(
                nix::unistd::Group::from_name(g)
                    .ok()
                    .flatten()
                    .ok_or_else(|| SysError::UnknownPrincipal(g.to_owned()))?
                    .gid,
            ),
            None => None,
        };
        nix::unistd::chown(path, uid, gid).map_err(|e| SysError::Io {
            path: path.display().to_string(),
            source: std::io::Error::from(e),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn real_host_statvfs_and_unknown_principals() {
        let h = RealHost;
        let d = h.disk_use(Path::new("/")).expect("statvfs");
        assert!(d.total.get() >= d.used.get());
        assert!(h.disk_use(Path::new("/nonexistent/xyz")).is_err());
        let dir = tempfile::tempdir().expect("tmp");
        assert!(matches!(
            h.chown(dir.path(), Some("no-such-user-vop"), None),
            Err(SysError::UnknownPrincipal(_))
        ));
        assert!(matches!(
            h.chown(dir.path(), None, Some("no-such-group-vop")),
            Err(SysError::UnknownPrincipal(_))
        ));
        h.chown(dir.path(), None, None).expect("no-op chown");
        assert!(Bins::default().pfctl.starts_with('/'));
        assert_eq!(IS_GUEST_PLATFORM, cfg!(target_os = "freebsd"));
    }
}
