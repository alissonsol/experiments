//! Requirements: DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4201bb41-4495-43ac-8257-399378b01f88
//! Filesystem probing abstraction: filesystem type (statfs magic), read-only
//! flag and capacity (statvfs). The real Linux adapter lives in
//! [`crate::sys::statfs`]; [`FakeFsProbe`] is an in-memory double for tests.

use std::collections::BTreeMap;
use std::io;
use std::path::{Path, PathBuf};

use parking_lot::Mutex;

/// statfs magic numbers (see `statfs(2)`).
pub mod magic {
    /// ext2/ext3/ext4.
    pub const EXT4: u64 = 0xEF53;
    /// XFS.
    pub const XFS: u64 = 0x5846_5342;
    /// Btrfs.
    pub const BTRFS: u64 = 0x9123_683E;
    /// tmpfs.
    pub const TMPFS: u64 = 0x0102_1994;
    /// ramfs.
    pub const RAMFS: u64 = 0x8584_58F6;
    /// NFS.
    pub const NFS: u64 = 0x6969;
    /// CIFS.
    pub const CIFS: u64 = 0xFF53_4D42;
    /// SMB2/3.
    pub const SMB2: u64 = 0xFE53_4D42;
    /// Legacy SMB.
    pub const SMB: u64 = 0x517B;
    /// FUSE (sshfs, etc.).
    pub const FUSE: u64 = 0x6573_5546;
    /// Ceph.
    pub const CEPH: u64 = 0x00C3_6400;
    /// overlayfs.
    pub const OVERLAY: u64 = 0x794C_7630;
    /// 9p.
    pub const V9FS: u64 = 0x0102_1997;
}

/// Classification of a filesystem for runtime-root eligibility.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FsKind {
    /// ext4 (also reports ext2/ext3 magic).
    Ext4,
    /// XFS.
    Xfs,
    /// Btrfs.
    Btrfs,
    /// Memory-backed (tmpfs, ramfs): not persistent.
    Volatile(&'static str),
    /// Network or user-space filesystem: not local.
    Network(&'static str),
    /// Anything else.
    Other(u64),
}

impl FsKind {
    /// Classifies a statfs magic number.
    pub fn from_magic(value: u64) -> Self {
        match value {
            magic::EXT4 => Self::Ext4,
            magic::XFS => Self::Xfs,
            magic::BTRFS => Self::Btrfs,
            magic::TMPFS => Self::Volatile("tmpfs"),
            magic::RAMFS => Self::Volatile("ramfs"),
            magic::NFS => Self::Network("nfs"),
            magic::CIFS => Self::Network("cifs"),
            magic::SMB2 => Self::Network("smb2"),
            magic::SMB => Self::Network("smb"),
            magic::FUSE => Self::Network("fuse"),
            magic::CEPH => Self::Network("ceph"),
            magic::V9FS => Self::Network("9p"),
            other => Self::Other(other),
        }
    }

    /// True when the filesystem is an accepted local persistent filesystem.
    pub fn is_supported(self) -> bool {
        matches!(self, Self::Ext4 | Self::Xfs | Self::Btrfs)
    }

    /// Short description used in messages.
    pub fn describe(self) -> String {
        match self {
            Self::Ext4 => "ext4".to_owned(),
            Self::Xfs => "xfs".to_owned(),
            Self::Btrfs => "btrfs".to_owned(),
            Self::Volatile(name) => format!("{name} (volatile)"),
            Self::Network(name) => format!("{name} (network or user-space)"),
            Self::Other(m) => format!("unknown (magic 0x{m:x})"),
        }
    }
}

/// Facts about the filesystem holding a path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FsInfo {
    /// statfs `f_type`.
    pub magic: u64,
    /// Mounted read-only (`ST_RDONLY`).
    pub read_only: bool,
    /// Bytes available to unprivileged users.
    pub available_bytes: u64,
    /// Total size in bytes.
    pub total_bytes: u64,
}

impl FsInfo {
    /// Classified filesystem kind.
    pub fn kind(&self) -> FsKind {
        FsKind::from_magic(self.magic)
    }
}

/// Source of filesystem facts. Implementations must be thread-safe.
pub trait FsProbe: Send + Sync + std::fmt::Debug {
    /// Returns the facts for the filesystem holding `path`.
    fn probe(&self, path: &Path) -> io::Result<FsInfo>;
}

/// In-memory [`FsProbe`]: answers by longest matching path prefix.
#[derive(Debug, Default)]
pub struct FakeFsProbe {
    entries: Mutex<BTreeMap<PathBuf, FsInfo>>,
}

impl FakeFsProbe {
    /// An empty fake; unknown paths yield `NotFound`.
    pub fn new() -> Self {
        Self::default()
    }

    /// A fake that reports an ext4 filesystem with `available` free bytes for
    /// every path under `prefix`.
    pub fn ext4(prefix: impl Into<PathBuf>, available: u64) -> Self {
        let fake = Self::new();
        fake.set(
            prefix,
            FsInfo {
                magic: magic::EXT4,
                read_only: false,
                available_bytes: available,
                total_bytes: available.saturating_mul(2),
            },
        );
        fake
    }

    /// Sets the answer for every path under `prefix`.
    pub fn set(&self, prefix: impl Into<PathBuf>, info: FsInfo) {
        self.entries.lock().insert(prefix.into(), info);
    }

    /// Modifies the answer previously set for `prefix`.
    pub fn update(&self, prefix: &Path, f: impl FnOnce(&mut FsInfo)) {
        if let Some(info) = self.entries.lock().get_mut(prefix) {
            f(info);
        }
    }
}

impl FsProbe for FakeFsProbe {
    fn probe(&self, path: &Path) -> io::Result<FsInfo> {
        let entries = self.entries.lock();
        entries
            .iter()
            .filter(|(prefix, _)| path.starts_with(prefix))
            .max_by_key(|(prefix, _)| prefix.components().count())
            .map(|(_, info)| *info)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no fake filesystem"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_magic_numbers() {
        assert_eq!(FsKind::from_magic(magic::EXT4), FsKind::Ext4);
        assert_eq!(FsKind::from_magic(magic::XFS), FsKind::Xfs);
        assert_eq!(FsKind::from_magic(magic::BTRFS), FsKind::Btrfs);
        for m in [magic::EXT4, magic::XFS, magic::BTRFS] {
            assert!(FsKind::from_magic(m).is_supported());
        }
        for m in [
            magic::TMPFS,
            magic::RAMFS,
            magic::NFS,
            magic::CIFS,
            magic::SMB2,
            magic::SMB,
            magic::FUSE,
            magic::CEPH,
            magic::V9FS,
            magic::OVERLAY,
        ] {
            let kind = FsKind::from_magic(m);
            assert!(!kind.is_supported(), "{kind:?}");
            assert!(!kind.describe().is_empty());
        }
        assert!(FsKind::Volatile("tmpfs").describe().contains("volatile"));
        assert!(FsKind::Network("nfs").describe().contains("network"));
        assert!(FsKind::Other(0x1234).describe().contains("0x1234"));
        assert_eq!(FsKind::Ext4.describe(), "ext4");
        assert_eq!(FsKind::Xfs.describe(), "xfs");
        assert_eq!(FsKind::Btrfs.describe(), "btrfs");
    }

    #[test]
    fn fake_uses_longest_prefix() {
        let fake = FakeFsProbe::ext4("/srv", 100);
        fake.set(
            "/srv/nfs",
            FsInfo {
                magic: magic::NFS,
                read_only: false,
                available_bytes: 1,
                total_bytes: 2,
            },
        );
        assert_eq!(
            fake.probe(Path::new("/srv/a")).map(|i| i.kind()).ok(),
            Some(FsKind::Ext4)
        );
        assert_eq!(
            fake.probe(Path::new("/srv/nfs/x")).map(|i| i.kind()).ok(),
            Some(FsKind::Network("nfs"))
        );
        assert!(fake.probe(Path::new("/other")).is_err());
        fake.update(Path::new("/srv"), |i| i.read_only = true);
        assert!(
            fake.probe(Path::new("/srv/a"))
                .map(|i| i.read_only)
                .unwrap_or(false)
        );
    }
}
