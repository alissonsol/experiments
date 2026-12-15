//! Requirements: GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42153a24-a5d7-4f0a-85b0-4d182fcf3249
//!
//! Live account database lookups for the peer-credential check (design
//! 7.1): user names and supplementary groups via `getpwuid_r` /
//! `getgrouplist`, so group membership changes take effect without a
//! controller restart; loopback TCP peers are identified through
//! `/proc/net/tcp{,6}` (design 20.1: browser login bound to the uid).

use crate::auth::Accounts;
use nix::unistd::{Gid, Group, Uid, User, getgrouplist};
use std::ffi::CString;
use std::net::SocketAddr;

/// The host account database.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemAccounts;

/// Kernel socket tables of the controller's network namespace.
const PROC_NET_TCP: [&str; 2] = ["/proc/net/tcp", "/proc/net/tcp6"];

/// uid owning the loopback TCP client socket `peer` -> `local`, from the
/// kernel socket tables (world-readable; no privilege needed).
pub fn proc_tcp_peer_uid(local: SocketAddr, peer: SocketAddr) -> Option<u32> {
    let tables: Vec<String> = PROC_NET_TCP
        .iter()
        .filter_map(|p| std::fs::read_to_string(p).ok())
        .collect();
    let refs: Vec<&str> = tables.iter().map(String::as_str).collect();
    crate::auth::tcp_owner_uid(&refs, local, peer)
}

impl Accounts for SystemAccounts {
    fn tcp_peer_uid(&self, local: SocketAddr, peer: SocketAddr) -> Option<u32> {
        proc_tcp_peer_uid(local, peer)
    }

    fn user_name(&self, uid: u32) -> Option<String> {
        User::from_uid(Uid::from_raw(uid))
            .ok()
            .flatten()
            .map(|u| u.name)
    }

    fn in_group(&self, uid: u32, group: &str) -> bool {
        let Ok(Some(target)) = Group::from_name(group) else {
            return false;
        };
        let Ok(Some(user)) = User::from_uid(Uid::from_raw(uid)) else {
            return false;
        };
        if user.gid == target.gid {
            return true;
        }
        let Ok(name) = CString::new(user.name) else {
            return false;
        };
        getgrouplist(&name, user.gid)
            .map(|gs| gs.contains(&target.gid))
            .unwrap_or(false)
    }

    fn group_gid(&self, group: &str) -> Option<u32> {
        Group::from_name(group)
            .ok()
            .flatten()
            .map(|g| Gid::as_raw(g.gid))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn current_user_lookup() {
        let uid = nix::unistd::getuid().as_raw();
        let a = SystemAccounts;
        assert!(a.user_name(uid).is_some());
        assert!(!a.in_group(uid, "vopnsense-group-that-does-not-exist"));
        assert!(a.group_gid("vopnsense-group-that-does-not-exist").is_none());
        let primary = nix::unistd::getgid();
        if let Ok(Some(g)) = Group::from_gid(primary) {
            assert!(a.in_group(uid, &g.name));
            assert_eq!(a.group_gid(&g.name), Some(primary.as_raw()));
        }
    }
}
