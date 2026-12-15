//! Requirements: PXY-001, CACHE-007
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 427aab57-b2ba-419c-bc99-724327373595
//!
//! Side-effecting adapters (run inside the OPNsense guest by `vop-guestd`):
//!
//! * [`FsSwapFiles`] — reads swap file heads under the `aufs` `cache_dir`;
//! * [`CurlManager`] — fetches `mgr:objects` with `curl` (fixed argv,
//!   [`crate::admin::manager_argv`]; Squid 7 ships no `squidclient`) and
//!   streams its stdout; a non-zero exit status surfaces as a read error
//!   at the end of the stream, so a failed dump never drops inventory
//!   entries. curl exits 0 on HTTP error replies; the parser
//!   ([`crate::mgr_objects::parse_stream`]) rejects any dump whose status
//!   line is not `200`.

use crate::error::CacheError;
use crate::squid_cache_conf::{AUFS_L1, AUFS_L2};
use crate::swap_meta::swap_file_relpath;
use crate::verify::{CacheManager, SwapFiles};
use std::io::{BufRead, BufReader, Read};
use std::path::PathBuf;
use std::process::{Child, ChildStdout, Command, Stdio};

/// Swap files of the configured cache directories (index = dir number).
#[derive(Debug, Clone)]
pub struct FsSwapFiles {
    /// `cache_dir` roots in configuration order.
    pub roots: Vec<PathBuf>,
}

impl SwapFiles for FsSwapFiles {
    fn read_head(
        &self,
        dir: i32,
        file: u32,
        max: usize,
    ) -> std::io::Result<Option<(Vec<u8>, u64)>> {
        let Some(root) = usize::try_from(dir).ok().and_then(|d| self.roots.get(d)) else {
            return Ok(None);
        };
        let path = root.join(swap_file_relpath(file, AUFS_L1, AUFS_L2));
        let f = match std::fs::File::open(&path) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let size = f.metadata()?.len();
        let mut head = Vec::with_capacity(max.min(64 * 1024));
        f.take(max as u64).read_to_end(&mut head)?;
        Ok(Some((head, size)))
    }
}

/// `curl` cache manager client.
#[derive(Debug, Clone)]
pub struct CurlManager {
    /// Program path (`curl`).
    pub program: PathBuf,
    /// Manager port on 127.0.0.1.
    pub port: u16,
}

impl Default for CurlManager {
    fn default() -> Self {
        CurlManager {
            program: PathBuf::from(crate::admin::CURL),
            port: crate::admin::DEFAULT_MANAGER_PORT,
        }
    }
}

struct ChildReader {
    child: Child,
    stdout: ChildStdout,
    finished: bool,
}

impl Read for ChildReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.finished {
            return Ok(0);
        }
        let n = self.stdout.read(buf)?;
        if n == 0 {
            self.finished = true;
            let status = self.child.wait()?;
            if !status.success() {
                return Err(std::io::Error::other(format!(
                    "cache manager client exited with {status}"
                )));
            }
        }
        Ok(n)
    }
}

impl Drop for ChildReader {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

impl CacheManager for CurlManager {
    fn objects(&self) -> Result<Box<dyn BufRead + Send>, CacheError> {
        let argv =
            crate::admin::manager_argv(self.port, "objects", crate::admin::MANAGER_TIMEOUT_SECS)?;
        let mut child = Command::new(&self.program)
            .args(&argv[1..])
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|e| {
                CacheError::Command(format!("cannot run the cache manager client: {e}"))
            })?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| CacheError::Command("cache manager client stdout unavailable".into()))?;
        Ok(Box::new(BufReader::new(ChildReader {
            child,
            stdout,
            finished: false,
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fs_swap_files_reads_head_and_size() {
        let dir = tempfile::tempdir().expect("tempdir");
        let rel = swap_file_relpath(0x12345, AUFS_L1, AUFS_L2);
        let path = dir.path().join(&rel);
        std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
        std::fs::write(&path, vec![7u8; 100]).expect("write");
        let fs = FsSwapFiles {
            roots: vec![dir.path().to_path_buf()],
        };
        let (head, size) = fs.read_head(0, 0x12345, 10).expect("read").expect("exists");
        assert_eq!((head.len(), size), (10, 100));
        assert!(fs.read_head(0, 0x1, 10).expect("read").is_none());
        assert!(fs.read_head(1, 0x12345, 10).expect("read").is_none());
        assert!(fs.read_head(-1, 0x12345, 10).expect("read").is_none());
    }

    #[test]
    fn manager_exit_status_surfaces_as_read_error() {
        let ok = CurlManager {
            program: PathBuf::from("/bin/echo"),
            port: 3127,
        };
        let mut out = String::new();
        ok.objects()
            .expect("spawn")
            .read_to_string(&mut out)
            .expect("read");
        assert_eq!(
            out.trim(),
            "-sS -i --noproxy * --max-time 30 http://127.0.0.1:3127/squid-internal-mgr/objects"
        );
        let bad = CurlManager {
            program: PathBuf::from("/bin/false"),
            port: 3127,
        };
        let mut out = String::new();
        assert!(
            bad.objects()
                .expect("spawn")
                .read_to_string(&mut out)
                .is_err()
        );
        let missing = CurlManager {
            program: PathBuf::from("/nonexistent/curl"),
            port: 1,
        };
        assert!(missing.objects().is_err());
        assert!(
            CurlManager {
                program: PathBuf::from("/bin/echo"),
                port: 0,
            }
            .objects()
            .is_err()
        );
        assert_eq!(CurlManager::default().port, 3127);
    }
}
