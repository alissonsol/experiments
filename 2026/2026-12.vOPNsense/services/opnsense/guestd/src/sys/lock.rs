//! Requirements: PRE-003, UPD-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c94960-5462-4af7-9d26-cf73b0e53421
//!
//! Exclusive `flock(2)` on `/conf/config.xml`, the lock OPNsense's PHP
//! `Config` class honours, acquired with a bounded wait.
//!
//! OPNsense saves `config.xml` *in place* on its locked handle (truncate
//! and write), never by rename, so every writer that waits on the lock
//! keeps operating on the same inode. [`FileLock`] therefore exposes
//! [`FileLock::read_all`] and [`FileLock::rewrite`] that work through the
//! locked descriptor: replacing the file by rename while holding the lock
//! would hand the lock of a waiting PHP writer to an orphaned inode.

use super::SysError;
use nix::fcntl::{Flock, FlockArg};
use std::fs::{File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Held lock on an open read/write descriptor; released on drop.
#[derive(Debug)]
pub struct FileLock {
    lock: Flock<File>,
    path: PathBuf,
}

impl FileLock {
    fn io(&self, source: std::io::Error) -> SysError {
        SysError::Io {
            path: self.path.display().to_string(),
            source,
        }
    }

    /// Reads the whole file through the locked descriptor.
    pub fn read_all(&mut self) -> Result<Vec<u8>, SysError> {
        let mut buf = Vec::new();
        let f: &mut File = &mut self.lock;
        let r = f
            .seek(SeekFrom::Start(0))
            .and_then(|_| f.read_to_end(&mut buf));
        r.map_err(|e| self.io(e))?;
        Ok(buf)
    }

    /// Replaces the content in place through the locked descriptor
    /// (seek to 0, write, truncate to the new length, fsync), like
    /// OPNsense's own `Config::save`. Inode, owner and mode are kept.
    pub fn rewrite(&mut self, data: &[u8]) -> Result<(), SysError> {
        let f: &mut File = &mut self.lock;
        let r = (|| -> std::io::Result<()> {
            f.seek(SeekFrom::Start(0))?;
            f.write_all(data)?;
            f.set_len(data.len() as u64)?;
            f.sync_all()
        })();
        r.map_err(|e| self.io(e))
    }
}

/// Acquires an exclusive `flock` on `path` (opened read/write; the file
/// must exist), polling every 50 ms until `timeout`.
pub fn lock_exclusive(path: &Path, timeout: Duration) -> Result<FileLock, SysError> {
    let start = Instant::now();
    let mut file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .map_err(|source| SysError::Io {
            path: path.display().to_string(),
            source,
        })?;
    loop {
        match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(lock) => {
                return Ok(FileLock {
                    lock,
                    path: path.to_path_buf(),
                });
            }
            Err((f, errno)) => {
                if errno != nix::errno::Errno::EWOULDBLOCK && errno != nix::errno::Errno::EINTR {
                    return Err(SysError::Io {
                        path: path.display().to_string(),
                        source: std::io::Error::from(errno),
                    });
                }
                if start.elapsed() >= timeout {
                    return Err(SysError::LockTimeout(path.display().to_string()));
                }
                file = f;
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
}

/// Async wrapper running [`lock_exclusive`] on the blocking pool.
pub async fn lock_exclusive_async(path: &Path, timeout: Duration) -> Result<FileLock, SysError> {
    let p = path.to_path_buf();
    tokio::task::spawn_blocking(move || lock_exclusive(&p, timeout))
        .await
        .map_err(|e| SysError::Peer(format!("lock task failed: {e}")))?
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn second_lock_times_out_until_released() {
        let dir = tempfile::tempdir().expect("tmp");
        let p = dir.path().join("config.xml");
        std::fs::write(&p, "<opnsense/>").expect("w");
        let l = lock_exclusive(&p, Duration::from_millis(10)).expect("lock");
        assert!(matches!(
            lock_exclusive(&p, Duration::from_millis(120)),
            Err(SysError::LockTimeout(_))
        ));
        drop(l);
        let mut l = lock_exclusive(&p, Duration::from_millis(10)).expect("relock");
        let ino = std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&p).expect("m"));
        assert_eq!(l.read_all().expect("read"), b"<opnsense/>");
        l.rewrite(b"<opnsense><a/></opnsense>").expect("grow");
        l.rewrite(b"<x/>").expect("shrink");
        assert_eq!(l.read_all().expect("read"), b"<x/>");
        assert_eq!(std::fs::read(&p).expect("r"), b"<x/>");
        assert_eq!(
            std::os::unix::fs::MetadataExt::ino(&std::fs::metadata(&p).expect("m")),
            ino,
            "same inode"
        );
        assert!(lock_exclusive(&dir.path().join("missing"), Duration::from_millis(10)).is_err());
    }
}
