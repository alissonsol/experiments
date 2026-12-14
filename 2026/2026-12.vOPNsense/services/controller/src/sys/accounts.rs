//! Requirements: GUI-002
//!
//! Live account database lookups for the peer-credential check (design
//! 7.1): user names and supplementary groups via `getpwuid_r` /
//! `getgrouplist`, so group membership changes take effect without a
//! controller restart.

use crate::auth::Accounts;
use nix::unistd::{Gid, Group, Uid, User, getgrouplist};
use std::ffi::CString;

/// The host account database.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemAccounts;

impl Accounts for SystemAccounts {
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
