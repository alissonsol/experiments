//! Requirements: APP-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4201808d-a1cf-4f32-8b2e-633eb03836eb
//!
//! Single controller instance (design 4.1, APP-004). Every controller,
//! setup mode included, first binds the abstract socket
//! `@vopnsense-controller` ([`InstanceGuard`]); abstract names are global
//! in the network namespace, so a second controller is refused regardless
//! of user, project path or state directory (`EADDRINUSE` →
//! [`InstanceError::AlreadyRunning`], exit 75). In addition an exclusive,
//! non-blocking `flock` on `controller.lock` (holding the owner's pid) is
//! held for as long as the process runs: `/run/vopnsense/controller.lock`
//! and the runtime root's `state/controller.lock` in normal mode, the
//! private state directory's lock in setup mode.

use nix::fcntl::{Flock, FlockArg};
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Lock file name.
pub const LOCK_FILE: &str = "controller.lock";
/// Directory of the system-wide lock (systemd `RuntimeDirectory=vopnsense`).
pub const RUN_DIR: &str = "/run/vopnsense";

/// Lock acquisition failure.
#[derive(Debug, thiserror::Error)]
pub enum InstanceError {
    /// Another controller holds the lock.
    #[error("another vopnsensed instance is running (pid {pid:?}, lock {path})")]
    AlreadyRunning {
        /// Owner pid, if readable.
        pid: Option<u32>,
        /// Lock path.
        path: PathBuf,
    },
    /// I/O failure.
    #[error("instance lock {path}: {source}")]
    Io {
        /// Lock path.
        path: PathBuf,
        /// Cause.
        source: io::Error,
    },
}

/// Held instance lock (released on drop).
#[derive(Debug)]
pub struct InstanceLock {
    _lock: Flock<File>,
    path: PathBuf,
}

impl InstanceLock {
    /// Acquires `dir/controller.lock`.
    pub fn acquire(dir: &Path) -> Result<Self, InstanceError> {
        let path = dir.join(LOCK_FILE);
        let io_err = |source| InstanceError::Io {
            path: path.clone(),
            source,
        };
        std::fs::create_dir_all(dir).map_err(io_err)?;
        let file = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o640)
            .open(&path)
            .map_err(io_err)?;
        let mut lock = match Flock::lock(file, FlockArg::LockExclusiveNonblock) {
            Ok(l) => l,
            Err((mut file, errno)) if errno == nix::errno::Errno::EWOULDBLOCK => {
                let mut text = String::new();
                let pid = file
                    .read_to_string(&mut text)
                    .ok()
                    .and_then(|_| text.trim().parse().ok());
                return Err(InstanceError::AlreadyRunning { pid, path });
            }
            Err((_, errno)) => return Err(io_err(io::Error::from(errno))),
        };
        lock.set_len(0).map_err(io_err)?;
        lock.seek(SeekFrom::Start(0)).map_err(io_err)?;
        writeln!(lock, "{}", std::process::id()).map_err(io_err)?;
        lock.sync_all().map_err(io_err)?;
        Ok(InstanceLock { _lock: lock, path })
    }

    /// The lock file.
    pub fn path(&self) -> &Path {
        &self.path
    }
}

/// The bound abstract instance socket (released when dropped).
#[derive(Debug)]
pub struct InstanceGuard {
    listener: std::os::unix::net::UnixListener,
    name: String,
}

impl InstanceGuard {
    /// Binds the abstract socket `name` (without the leading `@`).
    pub fn acquire(name: &str) -> Result<Self, InstanceError> {
        use std::os::linux::net::SocketAddrExt;
        let path = PathBuf::from(format!("@{name}"));
        let bind = || -> io::Result<std::os::unix::net::UnixListener> {
            let addr = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes())?;
            let l = std::os::unix::net::UnixListener::bind_addr(&addr)?;
            l.set_nonblocking(true)?;
            Ok(l)
        };
        match bind() {
            Ok(listener) => Ok(InstanceGuard {
                listener,
                name: name.to_owned(),
            }),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {
                Err(InstanceError::AlreadyRunning { pid: None, path })
            }
            Err(source) => Err(InstanceError::Io { path, source }),
        }
    }

    /// The abstract name (without `@`).
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The listening socket (the controller also serves its API on it).
    pub fn into_listener(self) -> std::os::unix::net::UnixListener {
        self.listener
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_abstract_guard_is_exclusive() {
        let name = format!("vop-test-guard-{}", uuid::Uuid::new_v4().simple());
        let first = InstanceGuard::acquire(&name).expect("first");
        assert_eq!(first.name(), name);
        match InstanceGuard::acquire(&name) {
            Err(InstanceError::AlreadyRunning { pid: None, path }) => {
                assert_eq!(path, PathBuf::from(format!("@{name}")));
            }
            other => panic!("expected AlreadyRunning, got {other:?}"),
        }
        drop(first.into_listener());
        let again = InstanceGuard::acquire(&name).expect("after release");
        drop(again);
        // Names longer than the socket address are an I/O error, not 75.
        let long = "x".repeat(200);
        assert!(matches!(
            InstanceGuard::acquire(&long),
            Err(InstanceError::Io { .. })
        ));
    }

    #[test]
    fn second_instance_is_refused_until_release() {
        let dir = tempfile::tempdir().expect("tmp");
        let first = InstanceLock::acquire(dir.path()).expect("first");
        assert!(first.path().ends_with(LOCK_FILE));
        match InstanceLock::acquire(dir.path()) {
            Err(InstanceError::AlreadyRunning { pid, .. }) => {
                assert_eq!(pid, Some(std::process::id()))
            }
            other => panic!("expected AlreadyRunning, got {other:?}"),
        }
        drop(first);
        let again = InstanceLock::acquire(dir.path()).expect("after release");
        drop(again);
        let file = dir.path().join("file");
        std::fs::write(&file, b"x").expect("write");
        let e = InstanceLock::acquire(&file).expect_err("not a dir");
        assert!(e.to_string().contains("instance lock"));
    }
}
