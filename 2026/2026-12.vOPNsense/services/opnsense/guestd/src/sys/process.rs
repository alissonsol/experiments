//! Requirements: APP-002, PRE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42688f48-c32a-4a14-b437-20943218b254
//!
//! Real [`CommandRunner`]: `tokio::process` with a fixed argv, an empty
//! environment except `PATH`, stdin fed from memory, and a hard timeout
//! after which the child is killed.

use super::{Cmd, CmdOutput, CommandRunner, SysError};
use async_trait::async_trait;
use std::process::Stdio;
use tokio::io::AsyncWriteExt;

/// Executes commands with `tokio::process`.
#[derive(Debug, Clone, Copy, Default)]
pub struct TokioRunner;

/// Minimal `PATH` given to children (OPNsense locations).
pub const CHILD_PATH: &str = "/sbin:/bin:/usr/sbin:/usr/bin:/usr/local/sbin:/usr/local/bin";

#[async_trait]
impl CommandRunner for TokioRunner {
    async fn run(&self, cmd: &Cmd) -> Result<CmdOutput, SysError> {
        let mut c = tokio::process::Command::new(&cmd.program);
        c.args(&cmd.args)
            .env_clear()
            .env("PATH", CHILD_PATH)
            .env("LANG", "C")
            .stdin(if cmd.stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        let mut child = c.spawn().map_err(|source| SysError::Spawn {
            program: cmd.program.clone(),
            source,
        })?;
        if let (Some(data), Some(mut stdin)) = (cmd.stdin.clone(), child.stdin.take()) {
            // Feed stdin concurrently so a child filling its stdout pipe
            // cannot deadlock us.
            tokio::spawn(async move {
                let _ = stdin.write_all(&data).await;
                let _ = stdin.shutdown().await;
            });
        }
        let out = tokio::time::timeout(cmd.timeout, child.wait_with_output()).await;
        match out {
            Err(_) => Err(SysError::Timeout {
                program: cmd.program.clone(),
                secs: cmd.timeout.as_secs(),
            }),
            Ok(Err(source)) => Err(SysError::Io {
                path: cmd.program.clone(),
                source,
            }),
            Ok(Ok(o)) => Ok(CmdOutput {
                status: o.status.code(),
                stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn runs_fixed_argv_with_stdin_and_timeout() {
        let r = TokioRunner;
        let out = r
            .run(
                &Cmd::new("/bin/cat", &[] as &[&str])
                    .expect("cmd")
                    .with_stdin(b"a b\n".to_vec()),
            )
            .await
            .expect("run");
        assert!(out.success());
        assert_eq!(out.stdout, "a b\n");
        // The argument is not interpreted by a shell.
        let out = r
            .run(&Cmd::new("/bin/echo", &["$(id)", ";", "x"]).expect("cmd"))
            .await
            .expect("run");
        assert_eq!(out.stdout.trim(), "$(id) ; x");
        let e = r
            .run(
                &Cmd::new("/bin/sleep", &["5"])
                    .expect("cmd")
                    .with_timeout(Duration::from_millis(100)),
            )
            .await;
        assert!(matches!(e, Err(SysError::Timeout { .. })));
        assert!(matches!(
            r.run(&Cmd::new("/nonexistent/x", &[] as &[&str]).expect("cmd"))
                .await,
            Err(SysError::Spawn { .. })
        ));
    }
}
