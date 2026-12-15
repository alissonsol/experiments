//! Requirements: QUAL-002, QUAL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ce7dd8-200a-43df-92b1-a3986931fbea
//!
//! Real [`CommandRunner`]: spawns a fixed argv (never through a shell),
//! captures stdout/stderr and kills the child when the timeout expires.

use crate::remote::{CommandOutput, CommandRunner};
use async_trait::async_trait;
use std::process::Stdio;
use std::time::Duration;
use tokio::process::Command;

/// Runs commands with `tokio::process`.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessRunner;

#[async_trait]
impl CommandRunner for ProcessRunner {
    async fn run(&self, argv: &[String], timeout: Duration) -> std::io::Result<CommandOutput> {
        let (program, args) = argv
            .split_first()
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "empty argv"))?;
        let child = Command::new(program)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()?;
        match tokio::time::timeout(timeout, child.wait_with_output()).await {
            Ok(out) => {
                let out = out?;
                Ok(CommandOutput {
                    status: out.status.code(),
                    stdout: out.stdout,
                    stderr: out.stderr,
                    timed_out: false,
                })
            }
            // Dropping the future drops the child, which kills it.
            Err(_) => Ok(CommandOutput {
                status: None,
                stdout: Vec::new(),
                stderr: Vec::new(),
                timed_out: true,
            }),
        }
    }
}
