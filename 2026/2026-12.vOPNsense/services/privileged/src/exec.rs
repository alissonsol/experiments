//! Requirements: APP-002, PRE-002, UPD-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42da4027-1d8a-498c-a2bd-42a2dc6a4e5d
//!
//! Command execution boundary. Every external program the helper runs goes
//! through the [`Executor`] trait as a [`CommandSpec`]: an absolute program
//! path plus a fixed argv (never a shell string). The production
//! implementation lives in `sys::process`; [`FakeExecutor`] records every
//! argv and replays scripted outputs for tests.

use async_trait::async_trait;
use std::sync::Mutex;
use std::time::Duration;

/// Default timeout of a command.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(120);
/// Timeout of apt operations (downloads can be slow).
pub const APT_TIMEOUT: Duration = Duration::from_secs(3 * 60 * 60);

/// One command: absolute program path and argument vector.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandSpec {
    /// Absolute path of the program (fixed, from [`crate::commands`]).
    pub program: &'static str,
    /// Arguments (each one argv element; no shell interpretation).
    pub args: Vec<String>,
    /// Extra environment variables (the environment is otherwise cleared
    /// except `PATH=/usr/sbin:/usr/bin:/sbin:/bin`).
    pub env: Vec<(String, String)>,
    /// Timeout after which the child is killed.
    pub timeout: Duration,
}

impl CommandSpec {
    /// A command with the default timeout and no extra environment.
    pub fn new<I, S>(program: &'static str, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        CommandSpec {
            program,
            args: args.into_iter().map(Into::into).collect(),
            env: Vec::new(),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// Sets the timeout.
    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    /// Adds an environment variable.
    pub fn with_env(mut self, key: &str, value: &str) -> Self {
        self.env.push((key.to_owned(), value.to_owned()));
        self
    }

    /// The full argv (program first).
    pub fn argv(&self) -> Vec<String> {
        let mut v = Vec::with_capacity(self.args.len() + 1);
        v.push(self.program.to_owned());
        v.extend(self.args.iter().cloned());
        v
    }

    /// Human-readable rendering for messages (arguments separated by
    /// spaces; never passed to a shell).
    pub fn display(&self) -> String {
        self.argv().join(" ")
    }
}

/// Captured result of a finished command.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CommandOutput {
    /// Exit status (`-1` when killed by a signal).
    pub status: i32,
    /// Standard output.
    pub stdout: Vec<u8>,
    /// Standard error.
    pub stderr: Vec<u8>,
}

impl CommandOutput {
    /// A successful output with the given stdout.
    pub fn ok(stdout: impl Into<Vec<u8>>) -> Self {
        CommandOutput {
            status: 0,
            stdout: stdout.into(),
            stderr: Vec::new(),
        }
    }

    /// A failed output with the given status and stderr.
    pub fn fail(status: i32, stderr: impl Into<Vec<u8>>) -> Self {
        CommandOutput {
            status,
            stdout: Vec::new(),
            stderr: stderr.into(),
        }
    }

    /// True when the exit status is zero.
    pub fn success(&self) -> bool {
        self.status == 0
    }

    /// Standard output as (lossy) UTF-8.
    pub fn stdout_text(&self) -> String {
        String::from_utf8_lossy(&self.stdout).into_owned()
    }

    /// Standard error as (lossy) UTF-8, trimmed and truncated to 2 KiB.
    pub fn stderr_text(&self) -> String {
        let s = String::from_utf8_lossy(&self.stderr);
        let s = s.trim();
        if s.len() > 2048 {
            let mut end = 2048;
            while !s.is_char_boundary(end) {
                end -= 1;
            }
            format!("{}…", &s[..end])
        } else {
            s.to_owned()
        }
    }
}

/// The command could not be run at all.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExecError {
    /// The program does not exist.
    #[error("program {0} not found")]
    NotFound(String),
    /// The program could not be started.
    #[error("cannot start {program}: {reason}")]
    Spawn {
        /// Program.
        program: String,
        /// Reason.
        reason: String,
    },
    /// The program exceeded its timeout and was killed.
    #[error("{0} timed out")]
    Timeout(String),
}

/// Runs commands. Implementations must never interpret arguments through a
/// shell.
#[async_trait]
pub trait Executor: Send + Sync {
    /// Runs `cmd` to completion and captures its output.
    async fn run(&self, cmd: &CommandSpec) -> Result<CommandOutput, ExecError>;
}

/// A scripted reply of the [`FakeExecutor`].
#[derive(Debug, Clone)]
pub enum FakeReply {
    /// Return this output.
    Output(CommandOutput),
    /// Fail with this executor error.
    Error(ExecError),
    /// Block until the gate is opened, then return this output.
    Gate(std::sync::Arc<tokio::sync::Notify>, CommandOutput),
}

#[derive(Debug, Clone)]
struct FakeRule {
    prefix: Vec<String>,
    reply: FakeReply,
    remaining: Option<usize>,
}

/// Record/replay executor for tests: records each argv and answers from
/// scripted rules (first rule whose argv prefix matches; default: success
/// with empty output).
#[derive(Debug, Default)]
pub struct FakeExecutor {
    calls: Mutex<Vec<CommandSpec>>,
    rules: Mutex<Vec<FakeRule>>,
}

impl FakeExecutor {
    /// A new fake that succeeds for every command.
    pub fn new() -> Self {
        FakeExecutor::default()
    }

    fn add(&self, prefix: &[&str], reply: FakeReply, remaining: Option<usize>) {
        if let Ok(mut rules) = self.rules.lock() {
            rules.push(FakeRule {
                prefix: prefix.iter().map(|s| (*s).to_owned()).collect(),
                reply,
                remaining,
            });
        }
    }

    /// Answers every command whose argv starts with `prefix` with `output`.
    pub fn on(&self, prefix: &[&str], output: CommandOutput) {
        self.add(prefix, FakeReply::Output(output), None);
    }

    /// Answers the next matching command once with `output`.
    pub fn once(&self, prefix: &[&str], output: CommandOutput) {
        self.add(prefix, FakeReply::Output(output), Some(1));
    }

    /// Answers every matching command with an executor error.
    pub fn on_error(&self, prefix: &[&str], err: ExecError) {
        self.add(prefix, FakeReply::Error(err), None);
    }

    /// Blocks every matching command until `gate` is notified (one
    /// `notify_one` releases one command), then answers with `output`.
    pub fn on_gated(
        &self,
        prefix: &[&str],
        gate: std::sync::Arc<tokio::sync::Notify>,
        output: CommandOutput,
    ) {
        self.add(prefix, FakeReply::Gate(gate, output), None);
    }

    /// All recorded commands.
    pub fn calls(&self) -> Vec<CommandSpec> {
        self.calls.lock().map(|c| c.clone()).unwrap_or_default()
    }

    /// All recorded argvs.
    pub fn argvs(&self) -> Vec<Vec<String>> {
        self.calls().iter().map(CommandSpec::argv).collect()
    }

    /// Forgets the recorded calls (rules are kept).
    pub fn clear_calls(&self) {
        if let Ok(mut c) = self.calls.lock() {
            c.clear();
        }
    }
}

#[async_trait]
impl Executor for FakeExecutor {
    async fn run(&self, cmd: &CommandSpec) -> Result<CommandOutput, ExecError> {
        if let Ok(mut calls) = self.calls.lock() {
            calls.push(cmd.clone());
        }
        let argv = cmd.argv();
        let mut reply = None;
        if let Ok(mut rules) = self.rules.lock() {
            let idx = rules.iter().position(|r| {
                r.remaining != Some(0)
                    && argv.len() >= r.prefix.len()
                    && argv[..r.prefix.len()] == r.prefix[..]
            });
            if let Some(i) = idx {
                if let Some(n) = rules[i].remaining.as_mut() {
                    *n -= 1;
                }
                reply = Some(rules[i].reply.clone());
            }
        }
        match reply {
            Some(FakeReply::Output(o)) => Ok(o),
            Some(FakeReply::Error(e)) => Err(e),
            Some(FakeReply::Gate(gate, o)) => {
                gate.notified().await;
                Ok(o)
            }
            None => Ok(CommandOutput::default()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fake_records_and_replays() {
        let f = FakeExecutor::new();
        f.once(&["/usr/bin/x", "a"], CommandOutput::fail(3, "boom"));
        f.on(&["/usr/bin/x"], CommandOutput::ok("hi"));
        f.on_error(&["/usr/bin/y"], ExecError::NotFound("/usr/bin/y".into()));
        let a = CommandSpec::new("/usr/bin/x", ["a"]);
        assert_eq!(f.run(&a).await.map(|o| o.status), Ok(3));
        assert_eq!(
            f.run(&a).await.map(|o| o.stdout_text()),
            Ok("hi".to_owned())
        );
        assert!(
            f.run(&CommandSpec::new("/usr/bin/y", Vec::<String>::new()))
                .await
                .is_err()
        );
        assert!(
            f.run(&CommandSpec::new("/usr/bin/z", ["q"]))
                .await
                .is_ok_and(|o| o.success())
        );
        assert_eq!(f.argvs().len(), 4);
        assert_eq!(f.argvs()[0], vec!["/usr/bin/x", "a"]);
        f.clear_calls();
        assert!(f.calls().is_empty());
        let gate = std::sync::Arc::new(tokio::sync::Notify::new());
        f.on_gated(&["/usr/bin/g"], gate.clone(), CommandOutput::ok("late"));
        gate.notify_one();
        let out = f
            .run(&CommandSpec::new("/usr/bin/g", Vec::<String>::new()))
            .await;
        assert_eq!(out.map(|o| o.stdout_text()), Ok("late".to_owned()));
    }

    #[test]
    fn spec_helpers() {
        let s = CommandSpec::new("/usr/bin/x", ["a", "b"])
            .with_env("LANG", "C")
            .with_timeout(Duration::from_secs(1));
        assert_eq!(s.display(), "/usr/bin/x a b");
        assert_eq!(s.env, vec![("LANG".to_owned(), "C".to_owned())]);
        assert_eq!(s.timeout, Duration::from_secs(1));
        let long = CommandOutput::fail(1, vec![b'e'; 5000]);
        assert!(long.stderr_text().len() < 2100);
        assert!(!long.success());
        assert_eq!(CommandOutput::fail(1, " x \n").stderr_text(), "x");
    }
}
