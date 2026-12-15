//! Requirements: VM-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4256f75e-6433-4c7b-ae0c-db5af10b26da
//!
//! Account lookup through the system user database (NSS).

use crate::ops::Accounts;

/// Looks users up with `getpwnam`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemAccounts;

impl Accounts for SystemAccounts {
    fn uid_of(&self, user: &str) -> Option<u32> {
        nix::unistd::User::from_name(user)
            .ok()
            .flatten()
            .map(|u| u.uid.as_raw())
    }
}

/// UID of `user`, if it exists.
pub fn lookup_uid(user: &str) -> Option<u32> {
    SystemAccounts.uid_of(user)
}

/// Primary GID of `user`, if it exists.
pub fn lookup_gid(user: &str) -> Option<u32> {
    nix::unistd::User::from_name(user)
        .ok()
        .flatten()
        .map(|u| u.gid.as_raw())
}

/// GID of the group `group`, if it exists.
pub fn lookup_group_gid(group: &str) -> Option<u32> {
    nix::unistd::Group::from_name(group)
        .ok()
        .flatten()
        .map(|g| g.gid.as_raw())
}
