//! Requirements: MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c08ca5-f635-4821-acfe-190e208849b1
//!
//! Linux [`HostSource`]: reads `/proc/stat`, `/proc/meminfo`,
//! `/proc/uptime`, `/sys/class/net/<iface>/...` and filesystem capacity
//! (`statvfs` through `vop-storage`). Read-only; no commands are executed.

use std::io;
use std::path::{Path, PathBuf};
use vop_storage::fsprobe::FsProbe;
use vop_storage::sys::LinuxFsProbe;

use crate::metrics::HostSource;

/// Host data from the running Linux kernel.
#[derive(Debug, Clone)]
pub struct LinuxHostSource {
    proc_root: PathBuf,
    net_root: PathBuf,
}

impl Default for LinuxHostSource {
    fn default() -> Self {
        LinuxHostSource {
            proc_root: PathBuf::from("/proc"),
            net_root: PathBuf::from("/sys/class/net"),
        }
    }
}

impl LinuxHostSource {
    /// Reads from the standard `/proc` and `/sys/class/net`.
    pub fn new() -> Self {
        Self::default()
    }
}

/// Interface names and attribute paths are validated so a crafted name
/// cannot escape `/sys/class/net`.
fn valid_component(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains('/') && !s.contains('\0')
}

fn valid_attr(attr: &str) -> bool {
    attr.split('/').all(valid_component) && attr.split('/').count() <= 2
}

impl HostSource for LinuxHostSource {
    fn proc_stat(&self) -> io::Result<String> {
        std::fs::read_to_string(self.proc_root.join("stat"))
    }

    fn meminfo(&self) -> io::Result<String> {
        std::fs::read_to_string(self.proc_root.join("meminfo"))
    }

    fn uptime(&self) -> io::Result<String> {
        std::fs::read_to_string(self.proc_root.join("uptime"))
    }

    fn net_ifaces(&self) -> io::Result<Vec<String>> {
        let mut v: Vec<String> = std::fs::read_dir(&self.net_root)?
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .filter(|n| valid_component(n) && n != "lo")
            .collect();
        v.sort();
        Ok(v)
    }

    fn net_attr(&self, iface: &str, attr: &str) -> io::Result<String> {
        if !valid_component(iface) || !valid_attr(attr) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid interface or attribute",
            ));
        }
        std::fs::read_to_string(self.net_root.join(iface).join(attr))
    }

    fn fs_usage(&self, path: &Path) -> io::Result<(u64, u64)> {
        let info = LinuxFsProbe.probe(path)?;
        Ok((info.total_bytes, info.available_bytes))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_escapes() {
        assert!(valid_component("eth0"));
        assert!(!valid_component(".."));
        assert!(!valid_component("a/b"));
        assert!(valid_attr("statistics/rx_bytes"));
        assert!(!valid_attr("../x"));
        assert!(!valid_attr("a/b/c"));
        let h = LinuxHostSource::new();
        assert_eq!(
            h.net_attr("..", "speed").map_err(|e| e.kind()),
            Err(io::ErrorKind::InvalidInput)
        );
    }
}
