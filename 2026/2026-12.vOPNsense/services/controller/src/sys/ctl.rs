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
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let discovery = vop_host::HostDiscovery::new(vop_host::sys::real_deps());
        let gate = std::thread::scope(|s| s.spawn(|| rt.block_on(discovery.gate())).join())
            .map_err(|_| "host check panicked".to_owned())?;
        serde_json::to_value(gate).map_err(|e| e.to_string())
    }
}
