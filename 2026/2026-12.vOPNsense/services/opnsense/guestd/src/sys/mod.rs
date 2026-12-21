//! Requirements: PRE-003, REQ-005, APP-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a3c8a6-aed4-45ae-b71a-2838e65a495b
//!
//! Side-effect boundary of `vop-guestd`. Everything that touches the real
//! guest (process execution, file locks on `/conf/config.xml`, ownership
//! changes, filesystem statistics, the `vop-icapd` control socket, the
//! clock) sits behind the traits of this module. Pure logic elsewhere in the
//! crate only sees these traits, so unit tests run hermetically with the
//! in-memory fakes of [`fake`].
//!
//! * [`CommandRunner`] executes a fixed argv ([`Cmd`]) — never a shell
//!   string — with optional stdin and a timeout;
//! * [`Clock`] gives the current UTC time;
//! * [`HostOps`] covers `statvfs` and `chown`;
//! * [`lock`] holds the `flock` used for `config.xml`;
//! * [`icapd_uds`] is the HTTP-over-Unix-socket client of `vop-icapd`;
//! * [`icap_client`] is the loopback ICAP exchange of the c-icap self-check;
//! * [`platform`] holds the FreeBSD/OPNsense binary paths;
//! * [`enroll_isolation`] runs the enrollment page in a confined,
//!   unprivileged child process.

pub mod cache_store;
pub mod enroll_isolation;
pub mod fake;
pub mod icap_client;
pub mod icapd_uds;
pub mod lock;
pub mod platform;
pub mod process;

use async_trait::async_trait;
use std::path::Path;
use std::time::Duration;
use vop_contracts::guest::DiskUse;
use vop_domain::units::UtcTimestamp;

/// Errors of side-effecting adapters.
#[derive(Debug, thiserror::Error)]
pub enum SysError {
    /// The argv was rejected before execution.
    #[error("invalid command argument {0:?}")]
    InvalidArgument(String),
    /// The program could not be started.
    #[error("cannot start {program}: {source}")]
    Spawn {
        /// Program path.
        program: String,
        /// Cause.
        source: std::io::Error,
    },
    /// The program did not finish in time (it was killed).
    #[error("{program} timed out after {secs} s")]
    Timeout {
        /// Program path.
        program: String,
        /// Timeout in seconds.
        secs: u64,
    },
    /// I/O failure.
    #[error("I/O error on {path}: {source}")]
    Io {
        /// Path or object.
        path: String,
        /// Cause.
        source: std::io::Error,
    },
    /// Lock not acquired in time.
    #[error("lock on {0} not acquired in time")]
    LockTimeout(String),
    /// Unknown user or group.
    #[error("unknown user or group {0:?}")]
    UnknownPrincipal(String),
    /// Socket peer failure after the connection was established
    /// (handshake, reset, malformed or oversized answer).
    #[error("{0}")]
    Peer(String),
    /// The peer is not running: connecting to its socket failed with
    /// `ENOENT` or `ECONNREFUSED`, so nothing reached it.
    #[error("{0}")]
    NotRunning(String),
}

/// A command with a fixed argv. Arguments are passed to `execve` as-is
/// (no shell); [`Cmd::new`] rejects NUL bytes and relative program paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cmd {
    /// Absolute program path.
    pub program: String,
    /// Arguments (without argv\[0\]).
    pub args: Vec<String>,
    /// Bytes written to stdin, then stdin is closed.
    pub stdin: Option<Vec<u8>>,
    /// Kill the program after this long.
    pub timeout: Duration,
}

/// Default command timeout.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

impl Cmd {
    /// Builds a command after validating every element of the argv.
    pub fn new<S: AsRef<str>>(program: &str, args: &[S]) -> Result<Cmd, SysError> {
        if !program.starts_with('/') || program.contains('\0') {
            return Err(SysError::InvalidArgument(program.to_owned()));
        }
        let mut v = Vec::with_capacity(args.len());
        for a in args {
            let a = a.as_ref();
            if a.contains('\0') {
                return Err(SysError::InvalidArgument(a.replace('\0', "\\0")));
            }
            v.push(a.to_owned());
        }
        Ok(Cmd {
            program: program.to_owned(),
            args: v,
            stdin: None,
            timeout: DEFAULT_TIMEOUT,
        })
    }

    /// Sets stdin content.
    pub fn with_stdin(mut self, stdin: Vec<u8>) -> Cmd {
        self.stdin = Some(stdin);
        self
    }

    /// Sets the timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Cmd {
        self.timeout = timeout;
        self
    }

    /// `program arg1 arg2 ...` for logs (arguments are never secrets in
    /// this crate).
    pub fn display(&self) -> String {
        let mut s = self.program.clone();
        for a in &self.args {
            s.push(' ');
            s.push_str(a);
        }
        s
    }
}

/// Result of a finished command.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CmdOutput {
    /// Exit code (`None` if killed by a signal).
    pub status: Option<i32>,
    /// Standard output (lossy UTF-8).
    pub stdout: String,
    /// Standard error (lossy UTF-8).
    pub stderr: String,
}

impl CmdOutput {
    /// Exit status 0.
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }

    /// A successful output with the given stdout.
    pub fn ok(stdout: &str) -> CmdOutput {
        CmdOutput {
            status: Some(0),
            stdout: stdout.to_owned(),
            stderr: String::new(),
        }
    }

    /// A failed output with the given exit code and stderr.
    pub fn failed(code: i32, stderr: &str) -> CmdOutput {
        CmdOutput {
            status: Some(code),
            stdout: String::new(),
            stderr: stderr.to_owned(),
        }
    }

    /// First line of stderr, else of stdout, for error details.
    pub fn detail(&self) -> String {
        let pick = if self.stderr.trim().is_empty() {
            &self.stdout
        } else {
            &self.stderr
        };
        pick.lines()
            .find(|l| !l.trim().is_empty())
            .unwrap_or("")
            .trim()
            .to_owned()
    }
}

/// Executes fixed-argv commands.
#[async_trait]
pub trait CommandRunner: Send + Sync {
    /// Runs the command to completion (or timeout).
    async fn run(&self, cmd: &Cmd) -> Result<CmdOutput, SysError>;
}

/// Wall clock.
pub trait Clock: Send + Sync {
    /// Current UTC time.
    fn now(&self) -> UtcTimestamp;
}

/// The system clock.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> UtcTimestamp {
        UtcTimestamp::now()
    }
}

/// Host filesystem operations that need privileges or OS calls.
pub trait HostOps: Send + Sync {
    /// Total and used bytes of the filesystem holding `mount`.
    fn disk_use(&self, mount: &Path) -> Result<DiskUse, SysError>;
    /// Changes the owner and/or group of `path` by name.
    fn chown(&self, path: &Path, user: Option<&str>, group: Option<&str>) -> Result<(), SysError>;
}

/// Request to the `vop-icapd` control socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlRequest {
    /// HTTP method.
    pub method: String,
    /// Path, e.g. `/v1/limits/probe`.
    pub path: String,
    /// JSON body.
    pub body: Option<Vec<u8>>,
    /// Whole-call timeout overriding the client default (the limits probe
    /// scans fixtures up to 4 GiB through clamd and takes minutes).
    pub timeout: Option<std::time::Duration>,
}

/// Response from the `vop-icapd` control socket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ControlResponse {
    /// HTTP status.
    pub status: u16,
    /// Body.
    pub body: Vec<u8>,
}

/// Client of the `vop-icapd` local control socket.
#[async_trait]
pub trait IcapdControl: Send + Sync {
    /// Sends one request and returns the response.
    async fn call(&self, req: ControlRequest) -> Result<ControlResponse, SysError>;
}
