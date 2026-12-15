//! Requirements: DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bf4eba-6e31-44ea-95f5-bd34882cfa48
//! Linux [`FsProbe`](crate::fsprobe::FsProbe) backed by `statfs(2)` and
//! `statvfs(3)`.

use std::io;
use std::path::Path;

use nix::sys::statfs::statfs;
use nix::sys::statvfs::{FsFlags, statvfs};

use crate::fsprobe::{FsInfo, FsProbe};

/// Real filesystem probe for Linux hosts.
#[derive(Debug, Default, Clone, Copy)]
pub struct LinuxFsProbe;

impl FsProbe for LinuxFsProbe {
    fn probe(&self, path: &Path) -> io::Result<FsInfo> {
        let fs = statfs(path).map_err(io::Error::from)?;
        let vfs = statvfs(path).map_err(io::Error::from)?;
        let frsize = vfs.fragment_size();
        // f_type is a signed word on Linux; the magic numbers are 32-bit values.
        let magic = u64::from(fs.filesystem_type().0 as u32);
        Ok(FsInfo {
            magic,
            read_only: vfs.flags().contains(FsFlags::ST_RDONLY),
            available_bytes: vfs.blocks_available().saturating_mul(frsize),
            total_bytes: vfs.blocks().saturating_mul(frsize),
        })
    }
}
