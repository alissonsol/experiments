//! Requirements: APP-002, VM-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426ae88f-c66a-4e74-a9ef-0f46cf5c4278
//! [`CommandRunner`] backed by `tokio::process`: fixed argv, cleared
//! environment (only `PATH`, `LC_ALL=C` and `HOME`), no shell, a timeout and
//! kill-on-drop.

use crate::command::{CommandOutput, CommandRunner, CommandSpec, LineStream};
use crate::error::{VirtError, VirtResult};
use async_trait::async_trait;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::Command;
use tokio::sync::mpsc;

/// `PATH` given to child processes.
pub const SAFE_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

/// Real command runner.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioCommandRunner;

impl TokioCommandRunner {
    fn command(spec: &CommandSpec) -> Command {
        let mut cmd = Command::new(&spec.program);
        cmd.args(&spec.args)
            .env_clear()
            .env("PATH", SAFE_PATH)
            .env("LC_ALL", "C")
            .kill_on_drop(true);
        if let Some(home) = std::env::var_os("HOME") {
            cmd.env("HOME", home);
        }
        cmd
    }

    fn spawn_err(spec: &CommandSpec, e: impl std::fmt::Display) -> VirtError {
        VirtError::CommandSpawn {
            program: spec.program.clone(),
            reason: e.to_string(),
        }
    }
}

#[async_trait]
impl CommandRunner for TokioCommandRunner {
    async fn run(&self, spec: &CommandSpec) -> VirtResult<CommandOutput> {
        let mut cmd = Self::command(spec);
        cmd.stdin(if spec.stdin.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
        tracing::debug!(command = %spec.display(), "running command");
        let mut child = cmd.spawn().map_err(|e| Self::spawn_err(spec, e))?;
        if let (Some(input), Some(mut stdin)) = (spec.stdin.clone(), child.stdin.take()) {
            tokio::spawn(async move {
                // A child that exits early closes the pipe; its exit status
                // reports the failure.
                let _ = stdin.write_all(&input).await;
                let _ = stdin.shutdown().await;
            });
        }
        let wait = child.wait_with_output();
        let out = if spec.timeout >= Duration::from_secs(365 * 24 * 3600) {
            wait.await
        } else {
            tokio::time::timeout(spec.timeout, wait)
                .await
                .map_err(|_| Self::spawn_err(spec, format!("timed out after {:?}", spec.timeout)))?
        }
        .map_err(|e| Self::spawn_err(spec, e))?;
        Ok(CommandOutput {
            status: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }

    async fn stream_lines(&self, spec: &CommandSpec) -> VirtResult<LineStream> {
        let mut cmd = Self::command(spec);
        cmd.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null());
        tracing::debug!(command = %spec.display(), "starting streaming command");
        let mut child = cmd.spawn().map_err(|e| Self::spawn_err(spec, e))?;
        let stdout = child
            .stdout
            .take()
            .ok_or_else(|| Self::spawn_err(spec, "no stdout pipe"))?;
        let (tx, rx) = mpsc::channel(256);
        tokio::spawn(async move {
            let mut lines = BufReader::new(stdout).lines();
            loop {
                tokio::select! {
                    line = lines.next_line() => match line {
                        Ok(Some(l)) => {
                            if tx.send(l).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    },
                    () = tx.closed() => break,
                }
            }
            let _ = child.kill().await;
        });
        Ok(LineStream::new(rx))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn runs_and_captures() {
        let r = TokioCommandRunner;
        let out = r
            .run(&CommandSpec::new("/bin/echo", ["hi"]))
            .await
            .expect("echo");
        assert!(out.success());
        assert_eq!(out.stdout, "hi\n");
        let out = r
            .run(&CommandSpec::new("/bin/cat", Vec::<String>::new()).with_stdin("payload"))
            .await
            .expect("cat");
        assert_eq!(out.stdout, "payload");
        assert!(
            r.run(&CommandSpec::new("/nonexistent/x", Vec::<String>::new()))
                .await
                .is_err()
        );
        let slow = CommandSpec::new("/bin/sleep", ["5"]).with_timeout(Duration::from_millis(100));
        assert!(matches!(
            r.run(&slow).await,
            Err(VirtError::CommandSpawn { .. })
        ));
        let f = r
            .run(&CommandSpec::new("/bin/false", Vec::<String>::new()))
            .await
            .expect("false");
        assert_eq!(f.status, Some(1));
    }

    #[tokio::test]
    async fn streams_lines() {
        let r = TokioCommandRunner;
        let mut s = r
            .stream_lines(&CommandSpec::new("/usr/bin/printf", ["a\\nb\\n"]))
            .await
            .expect("printf");
        assert_eq!(s.next_line().await.as_deref(), Some("a"));
        assert_eq!(s.next_line().await.as_deref(), Some("b"));
        assert_eq!(s.next_line().await, None);
        assert!(
            r.stream_lines(&CommandSpec::new("/nonexistent/x", Vec::<String>::new()))
                .await
                .is_err()
        );
        let s = r
            .stream_lines(&CommandSpec::new("/bin/sleep", ["30"]))
            .await
            .expect("sleep");
        drop(s);
    }
}
