//! Requirements: APP-002, PRE-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42625999-4161-420b-be30-d0487c0e6971
//!
//! Production [`Executor`]: `tokio::process` with a fixed argv, a cleared
//! environment (`PATH` plus the command's explicit variables), stdin from
//! `/dev/null`, captured output and a kill-on-timeout.

use crate::exec::{CommandOutput, CommandSpec, ExecError, Executor};
use async_trait::async_trait;
use std::process::Stdio;

/// Runs commands with `tokio::process` (never through a shell).
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioExecutor;

#[async_trait]
impl Executor for TokioExecutor {
    async fn run(&self, cmd: &CommandSpec) -> Result<CommandOutput, ExecError> {
        let mut c = tokio::process::Command::new(cmd.program);
        c.args(&cmd.args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .envs(cmd.env.iter().map(|(k, v)| (k.as_str(), v.as_str())))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let child = c.spawn().map_err(|e| {
            if e.kind() == std::io::ErrorKind::NotFound {
                ExecError::NotFound(cmd.program.to_owned())
            } else {
                ExecError::Spawn {
                    program: cmd.program.to_owned(),
                    reason: e.to_string(),
                }
            }
        })?;
        match tokio::time::timeout(cmd.timeout, child.wait_with_output()).await {
            Err(_) => Err(ExecError::Timeout(cmd.program.to_owned())),
            Ok(Err(e)) => Err(ExecError::Spawn {
                program: cmd.program.to_owned(),
                reason: e.to_string(),
            }),
            Ok(Ok(out)) => Ok(CommandOutput {
                status: out.status.code().unwrap_or(-1),
                stdout: out.stdout,
                stderr: out.stderr,
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn runs_fixed_argv() {
        let e = TokioExecutor;
        let out = e
            .run(&CommandSpec::new(
                "/usr/bin/printf",
                ["%s|", "a b", "$HOME"],
            ))
            .await
            .expect("printf");
        assert_eq!(out.stdout_text(), "a b|$HOME|");
        let out = e
            .run(&CommandSpec::new("/usr/bin/env", Vec::<String>::new()).with_env("X_VOP", "1"))
            .await
            .expect("env");
        let text = out.stdout_text();
        assert!(text.contains("X_VOP=1") && !text.contains("HOME="));
        assert!(matches!(
            e.run(&CommandSpec::new("/nonexistent/prog", Vec::<String>::new()))
                .await,
            Err(ExecError::NotFound(_))
        ));
        let slow =
            CommandSpec::new("/usr/bin/sleep", ["5"]).with_timeout(Duration::from_millis(100));
        assert!(matches!(e.run(&slow).await, Err(ExecError::Timeout(_))));
        let f = e
            .run(&CommandSpec::new("/usr/bin/false", Vec::<String>::new()))
            .await
            .expect("false");
        assert_eq!(f.status, 1);
    }
}
