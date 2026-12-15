//! Requirements: VM-001, VM-005, APP-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422227b1-6621-4291-ae02-af510451f5ef
//! Fixed-argv external command abstraction.
//!
//! Every external program (`virsh`, `qemu-img`, `fallocate`) is described by
//! a [`CommandSpec`]: an absolute program path plus a vector of arguments that
//! is passed to `execve` as is. There is never a shell. The side-effecting
//! implementation lives in [`crate::sys::process`]; tests use
//! [`crate::fake::ScriptedRunner`].

use crate::error::{VirtError, VirtResult};
use async_trait::async_trait;
use std::time::Duration;
use tokio::sync::mpsc;

/// Default timeout of one command.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

/// A fully specified command: program path, argv (without `argv[0]`), optional
/// standard input and a timeout.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    /// Absolute program path.
    pub program: String,
    /// Arguments, each one passed as a single argv element.
    pub args: Vec<String>,
    /// Bytes written to standard input (then closed). `None` = `/dev/null`.
    pub stdin: Option<Vec<u8>>,
    /// Kill the command after this long.
    pub timeout: Duration,
}

impl CommandSpec {
    /// Creates a spec with the default timeout and no stdin.
    pub fn new<I, S>(program: &str, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        CommandSpec {
            program: program.to_owned(),
            args: args.into_iter().map(Into::into).collect(),
            stdin: None,
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Sets standard input.
    #[must_use]
    pub fn with_stdin(mut self, input: impl Into<Vec<u8>>) -> Self {
        self.stdin = Some(input.into());
        self
    }

    /// Sets the timeout.
    #[must_use]
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Program followed by its arguments (for logging and test matching).
    pub fn argv(&self) -> Vec<&str> {
        std::iter::once(self.program.as_str())
            .chain(self.args.iter().map(String::as_str))
            .collect()
    }

    /// Single-line rendering for logs. Arguments are quoted with `{:?}`; no
    /// secret ever appears in a virtualization command line.
    pub fn display(&self) -> String {
        self.argv()
            .iter()
            .map(|a| {
                if a.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_./:=@+,".contains(c))
                {
                    (*a).to_owned()
                } else {
                    format!("{a:?}")
                }
            })
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// Captured result of a finished command.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CommandOutput {
    /// Exit code (`None` if terminated by a signal).
    pub status: Option<i32>,
    /// Standard output (lossy UTF-8).
    pub stdout: String,
    /// Standard error (lossy UTF-8).
    pub stderr: String,
}

impl CommandOutput {
    /// Successful output with `stdout`.
    pub fn ok(stdout: impl Into<String>) -> Self {
        CommandOutput {
            status: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    /// Failed output (exit 1) with `stderr`.
    pub fn failed(stderr: impl Into<String>) -> Self {
        CommandOutput {
            status: Some(1),
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    /// True on exit status 0.
    pub fn success(&self) -> bool {
        self.status == Some(0)
    }

    /// Converts a non-zero exit into [`VirtError::CommandFailed`].
    pub fn into_result(self, program: &str) -> VirtResult<CommandOutput> {
        if self.success() {
            Ok(self)
        } else {
            Err(VirtError::CommandFailed {
                program: program.to_owned(),
                status: self.status,
                stderr: self.stderr.trim().to_owned(),
            })
        }
    }
}

/// Lines produced by a long-running command (e.g. `virsh event --loop`).
/// The stream ends when the command exits; dropping it terminates the
/// command.
#[derive(Debug)]
pub struct LineStream {
    rx: mpsc::Receiver<String>,
}

impl LineStream {
    /// Wraps a receiver.
    pub fn new(rx: mpsc::Receiver<String>) -> Self {
        LineStream { rx }
    }

    /// Next line, `None` at end of stream.
    pub async fn next_line(&mut self) -> Option<String> {
        self.rx.recv().await
    }
}

/// Executes [`CommandSpec`]s. Implementations must not use a shell.
#[async_trait]
pub trait CommandRunner: Send + Sync {
    /// Runs the command to completion and captures its output.
    async fn run(&self, spec: &CommandSpec) -> VirtResult<CommandOutput>;

    /// Starts a long-running command and streams its stdout line by line.
    async fn stream_lines(&self, spec: &CommandSpec) -> VirtResult<LineStream>;
}

/// Validates one argument that is passed in a fixed argv position: non-empty,
/// at most 4096 bytes, no control characters and no leading `-` (so it can
/// never be taken for an option).
pub fn validate_arg(field: &'static str, value: &str) -> VirtResult<()> {
    if value.is_empty() {
        return Err(VirtError::invalid(field, "empty"));
    }
    if value.len() > 4096 {
        return Err(VirtError::invalid(field, "too long"));
    }
    if value.starts_with('-') {
        return Err(VirtError::invalid(field, "must not start with '-'"));
    }
    if value.chars().any(char::is_control) {
        return Err(VirtError::invalid(field, "contains control characters"));
    }
    Ok(())
}

/// Validates an absolute, normalized filesystem path argument.
pub fn validate_abs_path(field: &'static str, value: &str) -> VirtResult<()> {
    validate_arg(field, value)?;
    if !value.starts_with('/') {
        return Err(VirtError::invalid(field, "must be an absolute path"));
    }
    if value.contains("//") || value.split('/').any(|s| s == "." || s == "..") {
        return Err(VirtError::invalid(field, "must be a normalized path"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spec_building_and_display() {
        let s = CommandSpec::new("/usr/bin/virsh", ["-c", "qemu:///system", "list"])
            .with_stdin("x")
            .with_timeout(Duration::from_secs(5));
        assert_eq!(
            s.argv(),
            vec!["/usr/bin/virsh", "-c", "qemu:///system", "list"]
        );
        assert_eq!(s.display(), "/usr/bin/virsh -c qemu:///system list");
        assert_eq!(s.stdin.as_deref(), Some(&b"x"[..]));
        assert_eq!(s.timeout, Duration::from_secs(5));
        let q = CommandSpec::new("/bin/x", ["a b"]);
        assert_eq!(q.display(), "/bin/x \"a b\"");
    }

    #[test]
    fn output_result() {
        assert!(CommandOutput::ok("x").into_result("p").is_ok());
        let e = CommandOutput::failed(" bad \n").into_result("p");
        match e {
            Err(VirtError::CommandFailed { stderr, status, .. }) => {
                assert_eq!(stderr, "bad");
                assert_eq!(status, Some(1));
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn arg_validation() {
        assert!(validate_arg("a", "ok").is_ok());
        assert!(validate_arg("a", "").is_err());
        assert!(validate_arg("a", "-rf").is_err());
        assert!(validate_arg("a", "a\nb").is_err());
        assert!(validate_arg("a", &"x".repeat(5000)).is_err());
        assert!(validate_abs_path("p", "/var/lib/x.qcow2").is_ok());
        assert!(validate_abs_path("p", "rel/x").is_err());
        assert!(validate_abs_path("p", "/a/../b").is_err());
        assert!(validate_abs_path("p", "/a//b").is_err());
        assert!(validate_abs_path("p", "/a/./b").is_err());
    }

    #[tokio::test]
    async fn line_stream_ends() {
        let (tx, rx) = mpsc::channel(2);
        let mut s = LineStream::new(rx);
        tx.send("a".into()).await.ok();
        drop(tx);
        assert_eq!(s.next_line().await.as_deref(), Some("a"));
        assert_eq!(s.next_line().await, None);
    }
}
