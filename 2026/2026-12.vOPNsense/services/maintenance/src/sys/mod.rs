//! Requirements: UPD-001, UPD-004, CFG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4243615e-3f3c-41d9-8981-7b0f19e37930
//! Side-effecting adapters behind traits: external command execution with a
//! fixed argv (never a shell string). [`TokioCommandRunner`] is the real
//! implementation; [`FakeCommandRunner`] is an in-memory fake used by tests
//! and by integrators' own tests.

use std::collections::{BTreeMap, VecDeque};
use std::sync::Mutex;
use std::time::Duration;

use async_trait::async_trait;

use crate::error::{MaintenanceError, MaintenanceResult};

/// A fully specified external command.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct CommandSpec {
    /// Absolute program path or a program resolved on the fixed `PATH`.
    pub program: String,
    /// Arguments (each one a separate argv element).
    pub args: Vec<String>,
    /// Timeout.
    pub timeout: Duration,
}

impl CommandSpec {
    /// Builds a spec with a timeout.
    pub fn new(program: &str, args: &[&str], timeout: Duration) -> Self {
        Self {
            program: program.to_owned(),
            args: args.iter().map(|s| (*s).to_owned()).collect(),
            timeout,
        }
    }

    /// The argv as one vector (program first).
    pub fn argv(&self) -> Vec<String> {
        let mut v = vec![self.program.clone()];
        v.extend(self.args.iter().cloned());
        v
    }
}

/// Captured result of a command.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommandOutput {
    /// Exit code (`None` if killed by a signal).
    pub status: Option<i32>,
    /// Standard output.
    pub stdout: String,
    /// Standard error.
    pub stderr: String,
}

impl CommandOutput {
    /// True for exit code 0.
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }
}

/// Executes external commands.
#[async_trait]
pub trait CommandRunner: Send + Sync {
    /// Runs `spec` and captures its output. A non-zero exit is returned
    /// as an output, not an error; spawn failures and timeouts are errors.
    async fn run(&self, spec: &CommandSpec) -> MaintenanceResult<CommandOutput>;
}

/// Real runner: `tokio::process` with a cleared environment
/// (`PATH=/usr/sbin:/usr/bin:/sbin:/bin`, `LC_ALL=C`), killed on timeout.
#[derive(Debug, Default, Clone, Copy)]
pub struct TokioCommandRunner;

#[async_trait]
impl CommandRunner for TokioCommandRunner {
    async fn run(&self, spec: &CommandSpec) -> MaintenanceResult<CommandOutput> {
        let mut cmd = tokio::process::Command::new(&spec.program);
        cmd.args(&spec.args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .env("LC_ALL", "C")
            .stdin(std::process::Stdio::null())
            .kill_on_drop(true);
        let fut = cmd.output();
        let out = tokio::time::timeout(spec.timeout, fut)
            .await
            .map_err(|_| MaintenanceError::Command {
                program: spec.program.clone(),
                detail: format!("timed out after {} s", spec.timeout.as_secs()),
            })?
            .map_err(|e| MaintenanceError::Command {
                program: spec.program.clone(),
                detail: e.to_string(),
            })?;
        Ok(CommandOutput {
            status: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}

/// Standard locations of `os-release`, in lookup order.
pub const OS_RELEASE_PATHS: [&str; 2] = ["/etc/os-release", "/usr/lib/os-release"];

/// Reads the host's `os-release` (first of [`OS_RELEASE_PATHS`] that
/// exists) and builds the pinned [`crate::updates::apt::UbuntuRelease`]
/// from it. Use this instead of `UbuntuRelease::default()` in production.
pub fn host_ubuntu_release() -> MaintenanceResult<crate::updates::apt::UbuntuRelease> {
    let mut last = None;
    for p in OS_RELEASE_PATHS {
        match std::fs::read_to_string(p) {
            Ok(text) => return crate::updates::apt::UbuntuRelease::from_os_release(&text),
            Err(e) => last = Some((p, e)),
        }
    }
    let (p, e) = last.unwrap_or_else(|| {
        (
            OS_RELEASE_PATHS[0],
            std::io::Error::from(std::io::ErrorKind::NotFound),
        )
    });
    Err(MaintenanceError::Io {
        path: p.into(),
        source: e,
    })
}

/// In-memory fake: answers by argv; records every call.
#[derive(Debug, Default)]
pub struct FakeCommandRunner {
    answers: Mutex<BTreeMap<Vec<String>, VecDeque<MaintenanceResult<CommandOutput>>>>,
    calls: Mutex<Vec<Vec<String>>>,
}

impl FakeCommandRunner {
    /// Creates an empty fake.
    pub fn new() -> Self {
        Self::default()
    }

    /// Queues a successful output for `argv`.
    pub fn answer(&self, argv: &[&str], stdout: &str) {
        self.push(
            argv,
            Ok(CommandOutput {
                status: Some(0),
                stdout: stdout.to_owned(),
                stderr: String::new(),
            }),
        );
    }

    /// Queues an arbitrary result for `argv`.
    pub fn push(&self, argv: &[&str], result: MaintenanceResult<CommandOutput>) {
        let key: Vec<String> = argv.iter().map(|s| (*s).to_owned()).collect();
        if let Ok(mut m) = self.answers.lock() {
            m.entry(key).or_default().push_back(result);
        }
    }

    /// Recorded calls (argv).
    pub fn calls(&self) -> Vec<Vec<String>> {
        self.calls.lock().map(|c| c.clone()).unwrap_or_default()
    }
}

#[async_trait]
impl CommandRunner for FakeCommandRunner {
    async fn run(&self, spec: &CommandSpec) -> MaintenanceResult<CommandOutput> {
        let argv = spec.argv();
        if let Ok(mut c) = self.calls.lock() {
            c.push(argv.clone());
        }
        let next = self
            .answers
            .lock()
            .ok()
            .and_then(|mut m| m.get_mut(&argv).and_then(VecDeque::pop_front));
        next.unwrap_or_else(|| {
            Err(MaintenanceError::Command {
                program: spec.program.clone(),
                detail: format!("no fake answer for {argv:?}"),
            })
        })
    }
}
