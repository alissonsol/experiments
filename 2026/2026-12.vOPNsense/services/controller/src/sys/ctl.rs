//! Requirements: GUI-002, APP-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fe9115-78a0-4328-98cd-b79419c3c5fa
//!
//! Real side effects of `vopnsensectl`: detached process start (setup
//! controller, native GUI) in a new session with null stdio, fixed-argv
//! commands (`certutil`, `xdg-open`), terminal prompts (secrets without
//! echo) and the local
//! read-only host check.

use crate::ctl::CtlSys;
use serde_json::Value;
use std::io::{BufRead, Write};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};

/// `PATH` for helper commands.
pub const SAFE_PATH: &str = "/usr/local/bin:/usr/bin:/bin";

/// The real system.
#[derive(Debug, Clone, Copy, Default)]
pub struct RealCtlSys;

impl CtlSys for RealCtlSys {
    fn spawn_detached(&self, program: &Path, args: &[String]) -> std::io::Result<()> {
        let mut cmd = Command::new(program);
        cmd.args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0);
        cmd.spawn().map(|_| ())
    }

    fn run(&self, program: &str, args: &[String]) -> std::io::Result<(i32, String)> {
        let out = Command::new(program)
            .args(args)
            .env("PATH", SAFE_PATH)
            .stdin(Stdio::null())
            .output()?;
        let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
        text.push_str(&String::from_utf8_lossy(&out.stderr));
        Ok((out.status.code().unwrap_or(-1), text))
    }

    fn read_line(&self, prompt: &str) -> std::io::Result<String> {
        let mut err = std::io::stderr();
        err.write_all(prompt.as_bytes())?;
        err.flush()?;
        let mut line = String::new();
        if std::io::stdin().lock().read_line(&mut line)? == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "end of input",
            ));
        }
        Ok(line)
    }

    fn read_secret(&self, prompt: &str) -> std::io::Result<String> {
        use nix::sys::termios::{LocalFlags, SetArg, tcgetattr, tcsetattr};
        let stdin = std::io::stdin();
        // Not a terminal (piped input): read the line as is.
        let Ok(saved) = tcgetattr(&stdin) else {
            return self.read_line(prompt);
        };
        let mut quiet = saved.clone();
        quiet.local_flags.remove(LocalFlags::ECHO);
        quiet.local_flags.insert(LocalFlags::ECHONL);
        tcsetattr(&stdin, SetArg::TCSAFLUSH, &quiet).map_err(std::io::Error::from)?;
        let line = self.read_line(prompt);
        let restored = tcsetattr(&stdin, SetArg::TCSAFLUSH, &saved).map_err(std::io::Error::from);
        let line = line?;
        restored?;
        Ok(line)
    }

    fn local_host_check(&self) -> Result<Value, String> {
        // The OS gate (fields at the top level, as before) plus the host
        // advisories and notes.
        let check = run_on_own_runtime(|| async {
            vop_host::HostDiscovery::new(vop_host::sys::real_deps())
                .local_check()
                .await
        })?;
        serde_json::to_value(check).map_err(|e| e.to_string())
    }
}

/// Runs the future made by `make` to completion on a fresh current-thread
/// runtime owned by a dedicated thread. `vopnsensectl` calls the host check
/// from inside its own runtime; a runtime may neither block nor be dropped
/// there, so the runtime is built, driven and dropped on the worker thread.
fn run_on_own_runtime<F, Fut, T>(make: F) -> Result<T, String>
where
    F: FnOnce() -> Fut + Send,
    Fut: std::future::Future<Output = T>,
    T: Send,
{
    std::thread::scope(|s| {
        s.spawn(|| {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|e| e.to_string())?;
            Ok(rt.block_on(make()))
        })
        .join()
    })
    .map_err(|_| "host check panicked".to_owned())?
}

#[cfg(test)]
mod tests {
    use super::run_on_own_runtime;

    // Regression: the host check built its runtime on the caller's thread and
    // dropped it there, inside vopnsensectl's runtime, which panics
    // ("Cannot drop a runtime in a context where blocking is not allowed").
    #[tokio::test]
    async fn own_runtime_runs_and_drops_inside_an_async_context() {
        let v = run_on_own_runtime(|| async {
            tokio::task::yield_now().await;
            42
        });
        assert_eq!(v, Ok(42));
    }

    #[test]
    fn own_runtime_runs_outside_an_async_context() {
        assert_eq!(run_on_own_runtime(|| async { "ok" }), Ok("ok"));
    }
}
