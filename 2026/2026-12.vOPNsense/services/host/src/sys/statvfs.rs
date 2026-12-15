//! Requirements: PRE-001, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422c9050-f465-4967-9f85-cea66817db7b
//!
//! [`FsStats`] backed by `statvfs(3)`.

use std::io;

use nix::sys::statvfs::statvfs;
use vop_domain::Bytes;

use crate::storage::{FsCapacity, FsStats};

/// Real filesystem capacity query.
#[derive(Debug, Default, Clone, Copy)]
pub struct StatvfsStats;

impl FsStats for StatvfsStats {
    fn stat(&self, path: &str) -> io::Result<FsCapacity> {
        let v = statvfs(path).map_err(io::Error::from)?;
        let frsize = v.fragment_size();
        Ok(FsCapacity {
            total: Bytes(v.blocks().saturating_mul(frsize)),
            free: Bytes(v.blocks_free().saturating_mul(frsize)),
            available: Bytes(v.blocks_available().saturating_mul(frsize)),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stats_tempdir() {
        let dir = tempfile::tempdir().unwrap();
        let c = StatvfsStats.stat(&dir.path().to_string_lossy()).unwrap();
        assert!(c.total.0 > 0 && c.available.0 <= c.total.0);
        assert!(StatvfsStats.stat("/definitely/not/here").is_err());
    }
}
