//! Requirements: PRE-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42020bc9-0137-4296-8afd-38a1d2479638
//!
//! [`FileSource`] over the real filesystem, rooted at a directory.

use std::io;
use std::path::{Component, Path, PathBuf};

use crate::source::FileSource;

/// Maximum size of a file read through [`RootFileSource`] (16 MiB).
const MAX_READ: u64 = 16 * 1024 * 1024;

/// Reads absolute paths under `root` (`/` in production, a temporary
/// directory in smoke tests). Paths with `..` components are rejected.
#[derive(Debug, Clone)]
pub struct RootFileSource {
    root: PathBuf,
}

impl RootFileSource {
    /// Creates a source rooted at `root`.
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn resolve(&self, path: &str) -> io::Result<PathBuf> {
        let p = Path::new(path);
        if !p.is_absolute() || p.components().any(|c| matches!(c, Component::ParentDir)) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("path rejected: {path:?}"),
            ));
        }
        Ok(self.root.join(p.strip_prefix("/").unwrap_or(p)))
    }
}

impl FileSource for RootFileSource {
    fn read_bytes(&self, path: &str) -> io::Result<Vec<u8>> {
        use std::io::Read;
        let mut f = std::fs::File::open(self.resolve(path)?)?;
        let mut buf = Vec::new();
        f.by_ref().take(MAX_READ).read_to_end(&mut buf)?;
        Ok(buf)
    }

    fn exists(&self, path: &str) -> bool {
        self.resolve(path)
            .is_ok_and(|p| std::fs::symlink_metadata(p).is_ok())
    }

    fn read_dir(&self, path: &str) -> io::Result<Vec<String>> {
        let mut names: Vec<String> = std::fs::read_dir(self.resolve(path)?)?
            .filter_map(Result::ok)
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        Ok(names)
    }

    fn read_link(&self, path: &str) -> io::Result<String> {
        std::fs::read_link(self.resolve(path)?).map(|t| t.to_string_lossy().into_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_under_root() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(dir.path().join("proc/sys/kernel")).unwrap();
        std::fs::write(dir.path().join("proc/sys/kernel/arch"), "x86_64\n").unwrap();
        std::os::unix::fs::symlink("../../devices/virtual/net/lo", dir.path().join("proc/lnk"))
            .unwrap();
        let f = RootFileSource::new(dir.path());
        assert_eq!(
            f.read_to_string("/proc/sys/kernel/arch").unwrap(),
            "x86_64\n"
        );
        assert!(f.exists("/proc/lnk") && !f.exists("/nope"));
        assert_eq!(f.read_dir("/proc").unwrap(), vec!["lnk", "sys"]);
        assert_eq!(
            f.read_link("/proc/lnk").unwrap(),
            "../../devices/virtual/net/lo"
        );
        assert!(f.read_bytes("/proc/../etc/shadow").is_err());
        assert!(f.read_bytes("relative").is_err());
        assert!(!f.exists("/proc/../x"));
    }
}
