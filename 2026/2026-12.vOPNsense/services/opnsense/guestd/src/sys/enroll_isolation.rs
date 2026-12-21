//! Requirements: CERT-002, APP-003, REQ-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422bd721-d746-4c3f-9689-53982dcbe055
//!
//! Privilege-separated enrollment page server (design 16.2.1).
//!
//! guestd (root) starts `vop-guestd enroll-serve --www <dir> --user <name>`
//! with an empty environment and writes the [`ChildSpec`] as one JSON line
//! to its stdin, which it then keeps open. The child ([`child_main`])
//! binds the listeners while it still may (ports below 1024), `chroot`s
//! into the page directory, drops to the unprivileged user (supplementary
//! groups, gid, uid; it refuses uid 0 and verifies that the drop cannot be
//! undone) and only then reports a [`ChildReady`] line on stdout, starts
//! its runtime and accepts connections. Every later stdout line is a
//! download event, which guestd re-validates. The child exits when its
//! stdin reaches EOF (guestd stopped it or exited) and is killed on stop.

use crate::enroll_page::{
    ChildReady, ChildSpec, IsolatedChild, LineSink, MAX_EVENT_LINE, PageIsolation, bind_all,
    serve_confined,
};
use crate::sys::SystemClock;
use crate::sys::process::CHILD_PATH;
use async_trait::async_trait;
use std::io::{BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::sync::watch;

/// Largest spec line accepted by the child.
pub const MAX_SPEC: usize = 1 << 20;
/// How long guestd waits for the child's ready line.
pub const READY_TIMEOUT: Duration = Duration::from_secs(10);

/// Reads the one-line spec (bounded).
pub fn read_spec<R: BufRead>(r: R) -> Result<ChildSpec, String> {
    let mut line = Vec::new();
    r.take(MAX_SPEC as u64 + 1)
        .read_until(b'\n', &mut line)
        .map_err(|e| format!("reading spec: {e}"))?;
    if line.len() > MAX_SPEC {
        return Err("spec too large".into());
    }
    if line.last() != Some(&b'\n') {
        return Err("spec truncated".into());
    }
    serde_json::from_slice(&line).map_err(|e| format!("spec: {e}"))
}

/// Parses the child's ready line.
pub fn parse_ready(line: &[u8]) -> Result<ChildReady, String> {
    if line.is_empty() {
        return Err("server exited before it was ready".into());
    }
    serde_json::from_slice(line).map_err(|e| format!("ready line: {e}"))
}

fn json_line<T: serde::Serialize>(v: &T) -> Result<Vec<u8>, String> {
    let mut b = serde_json::to_vec(v).map_err(|e| e.to_string())?;
    b.push(b'\n');
    Ok(b)
}

/// Real [`PageIsolation`]: re-executes this binary as `enroll-serve`.
#[derive(Debug, Clone)]
pub struct ProcessIsolation {
    exe: PathBuf,
    www: PathBuf,
    user: String,
}

impl ProcessIsolation {
    /// `exe` is the guestd binary, `www` the page directory (the child's
    /// chroot), `user` the unprivileged account it runs as.
    pub fn new(exe: &Path, www: &Path, user: &str) -> ProcessIsolation {
        ProcessIsolation {
            exe: exe.to_path_buf(),
            www: www.to_path_buf(),
            user: user.to_owned(),
        }
    }
}

#[async_trait]
impl PageIsolation for ProcessIsolation {
    async fn spawn(&self, spec: &ChildSpec) -> Result<IsolatedChild, String> {
        let mut child = tokio::process::Command::new(&self.exe)
            .arg("enroll-serve")
            .arg("--www")
            .arg(&self.www)
            .arg("--user")
            .arg(&self.user)
            .env_clear()
            .env("PATH", CHILD_PATH)
            .env("LANG", "C")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true)
            .spawn()
            .map_err(|e| format!("cannot start {}: {e}", self.exe.display()))?;
        let (Some(mut stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.start_kill();
            return Err("child pipes missing".into());
        };
        let mut reader = BufReader::new(stdout);
        let handshake = async {
            stdin
                .write_all(&json_line(spec)?)
                .await
                .map_err(|e| format!("sending spec: {e}"))?;
            stdin.flush().await.map_err(|e| e.to_string())?;
            let mut line = Vec::new();
            (&mut reader)
                .take(MAX_SPEC as u64)
                .read_until(b'\n', &mut line)
                .await
                .map_err(|e| format!("reading ready line: {e}"))?;
            parse_ready(&line)
        };
        let ready = match tokio::time::timeout(READY_TIMEOUT, handshake).await {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                let _ = child.start_kill();
                let _ = child.wait().await;
                return Err(e);
            }
            Err(_) => {
                let _ = child.start_kill();
                let _ = child.wait().await;
                return Err("server not ready in time".into());
            }
        };
        let (tx, rx) = tokio::sync::mpsc::channel(256);
        let (stop, mut stop_rx) = watch::channel(false);
        let task = tokio::spawn(async move {
            let mut line = Vec::new();
            loop {
                line.clear();
                let read = {
                    let mut limited = (&mut reader).take(MAX_EVENT_LINE as u64 + 1);
                    tokio::select! {
                        r = limited.read_until(b'\n', &mut line) => r,
                        _ = stop_rx.wait_for(|s| *s) => break,
                    }
                };
                match read {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {
                        // An over-long line is split; the remainder fails
                        // validation on the guestd side.
                        let text = String::from_utf8_lossy(&line).into_owned();
                        if tx.send(text).await.is_err() {
                            break;
                        }
                    }
                }
            }
            // EOF on its stdin ends the child; kill it in case it hangs.
            drop(stdin);
            let _ = child.start_kill();
            match child.wait().await {
                Ok(s) => tracing::info!(status = %s, "enrollment page server exited"),
                Err(e) => tracing::warn!(error = %e, "enrollment page server wait failed"),
            }
        });
        Ok(IsolatedChild {
            ready,
            events: rx,
            stop,
            task,
        })
    }
}

/// Errors of the child's confinement.
#[derive(Debug, thiserror::Error)]
pub enum ConfineError {
    /// Unknown or privileged account.
    #[error("user {0:?}: {1}")]
    User(String, String),
    /// A confinement step failed.
    #[error("{0}: {1}")]
    Step(&'static str, nix::Error),
    /// Privileges could be regained.
    #[error("privilege drop is reversible")]
    Reversible,
}

/// Resolves `user` to a non-root account.
pub(super) fn unprivileged_user(user: &str) -> Result<nix::unistd::User, ConfineError> {
    let u = nix::unistd::User::from_name(user)
        .map_err(|e| ConfineError::User(user.into(), e.to_string()))?
        .ok_or_else(|| ConfineError::User(user.into(), "no such user".into()))?;
    if u.uid.is_root() {
        return Err(ConfineError::User(user.into(), "is root".into()));
    }
    Ok(u)
}

/// `chroot(www)`, then drops to `user` for good.
fn confine(www: &Path, user: &str) -> Result<(), ConfineError> {
    use nix::unistd::{chdir, chroot};
    let u = unprivileged_user(user)?;
    chroot(www).map_err(|e| ConfineError::Step("chroot", e))?;
    chdir("/").map_err(|e| ConfineError::Step("chdir", e))?;
    drop_identity(u)
}

/// Drop privileges in a single-threaded child before accessing guest data.
pub(super) fn drop_identity(u: nix::unistd::User) -> Result<(), ConfineError> {
    use nix::unistd::{Uid, geteuid, setgid, setgroups, setuid};
    setgroups(&[u.gid]).map_err(|e| ConfineError::Step("setgroups", e))?;
    setgid(u.gid).map_err(|e| ConfineError::Step("setgid", e))?;
    setuid(u.uid).map_err(|e| ConfineError::Step("setuid", e))?;
    if geteuid().is_root() || setuid(Uid::from_raw(0)).is_ok() {
        return Err(ConfineError::Reversible);
    }
    Ok(())
}

fn report_ready(ready: &ChildReady) -> bool {
    let Ok(line) = json_line(ready) else {
        return false;
    };
    let mut out = std::io::stdout().lock();
    out.write_all(&line).and_then(|()| out.flush()).is_ok()
}

/// Body of `vop-guestd enroll-serve`.
pub fn child_main(www: &Path, user: &str) -> std::process::ExitCode {
    let spec = match read_spec(std::io::stdin().lock()) {
        Ok(s) => s,
        Err(e) => {
            tracing::error!(error = %e, "enrollment page server: bad spec");
            return std::process::ExitCode::from(2);
        }
    };
    let (listeners, errors) = bind_all(&spec.listeners);
    if let Err(e) = confine(www, user) {
        // Nothing is served: the sockets close with this process.
        tracing::error!(error = %e, "enrollment page confinement failed; not serving");
        report_ready(&ChildReady {
            bound: Vec::new(),
            errors: vec![format!("confinement failed: {e}")],
        });
        return std::process::ExitCode::from(3);
    }
    let ready = ChildReady {
        bound: listeners.iter().map(|(_, l)| l.clone()).collect(),
        errors,
    };
    if !report_ready(&ready) {
        return std::process::ExitCode::FAILURE;
    }
    // guestd closing our stdin ends the server.
    std::thread::spawn(|| {
        let mut b = [0u8; 64];
        let mut stdin = std::io::stdin();
        loop {
            match stdin.read(&mut b) {
                Ok(0) | Err(_) => std::process::exit(0),
                Ok(_) => {}
            }
        }
    });
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "cannot start runtime");
            return std::process::ExitCode::FAILURE;
        }
    };
    let (_keep, rx) = watch::channel(false);
    let sink = Arc::new(LineSink(Mutex::new(std::io::stdout())));
    match rt.block_on(serve_confined(
        listeners,
        spec,
        Path::new("/"),
        sink,
        Arc::new(SystemClock),
        rx,
    )) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "enrollment page server failed");
            std::process::ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enroll_page::{FileMeta, ListenSpec};

    fn spec() -> ChildSpec {
        ChildSpec {
            setup: None,
            disable_at: None,
            listeners: vec![ListenSpec {
                addr: "127.0.0.1:0".parse().expect("a"),
                network: "LAN".into(),
            }],
            files: vec![FileMeta {
                name: "a.crt".into(),
                size: 3,
                sha256: "0".repeat(64),
            }],
        }
    }

    #[test]
    fn spec_and_ready_lines() {
        let line = json_line(&spec()).expect("line");
        assert_eq!(read_spec(&line[..]).expect("spec"), spec());
        assert!(read_spec(&line[..line.len() - 1]).is_err(), "no newline");
        assert!(read_spec(&b"{\n"[..]).is_err());
        let huge = vec![b' '; MAX_SPEC + 2];
        assert_eq!(read_spec(&huge[..]).expect_err("big"), "spec too large");
        let r = ChildReady {
            bound: spec().listeners,
            errors: vec!["x".into()],
        };
        assert_eq!(parse_ready(&json_line(&r).expect("l")).expect("ready"), r);
        assert!(parse_ready(b"").expect_err("eof").contains("exited"));
        assert!(parse_ready(b"nope\n").is_err());
    }

    #[test]
    fn confinement_refuses_root_and_unknown_users() {
        let dir = tempfile::tempdir().expect("tmp");
        assert!(matches!(
            confine(dir.path(), "root"),
            Err(ConfineError::User(_, m)) if m == "is root"
        ));
        assert!(matches!(
            confine(dir.path(), "no-such-user-vop"),
            Err(ConfineError::User(..))
        ));
        if !nix::unistd::geteuid().is_root() && unprivileged_user("nobody").is_ok() {
            // Unprivileged: chroot itself fails, nothing is served.
            assert!(matches!(
                confine(dir.path(), "nobody"),
                Err(ConfineError::Step("chroot", _))
            ));
        }
    }
}
