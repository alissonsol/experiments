//! Requirements: PRE-001, VM-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42290fe4-8c67-4d6c-9369-ec546176d1b1
//!
//! [`CommandRunner`] backed by `tokio::process`: fixed argv (no shell),
//! validated program and arguments, cleared environment (only `PATH`,
//! `LC_ALL=C` and the user context variables the per-user hypervisor CLIs
//! need), no stdin, killed on timeout.

use std::process::Stdio;

use async_trait::async_trait;

use crate::source::{CommandError, CommandOutput, CommandRunner, CommandSpec};

/// Environment variables passed through to the child.
const PASSTHROUGH_ENV: [&str; 4] = ["HOME", "USER", "LOGNAME", "XDG_RUNTIME_DIR"];

/// Real command runner.
#[derive(Debug, Default, Clone, Copy)]
pub struct TokioCommandRunner;

impl TokioCommandRunner {
    /// Creates the runner.
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl CommandRunner for TokioCommandRunner {
    async fn run(&self, spec: &CommandSpec) -> Result<CommandOutput, CommandError> {
        spec.validate()?;
        let mut cmd = tokio::process::Command::new(&spec.program);
        cmd.args(&spec.args)
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin")
            .env("LC_ALL", "C")
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true);
        for key in PASSTHROUGH_ENV {
            if let Some(v) = std::env::var_os(key) {
                cmd.env(key, v);
            }
        }
        let child = cmd.spawn().map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound => CommandError::NotFound(spec.program.clone()),
            _ => CommandError::Io {
                program: spec.program.clone(),
                message: e.to_string(),
            },
        })?;
        tracing::debug!(command = %spec.display(), "running discovery command");
        match tokio::time::timeout(spec.timeout, child.wait_with_output()).await {
            Err(_) => Err(CommandError::Timeout {
                program: spec.program.clone(),
                secs: spec.timeout.as_secs(),
            }),
            Ok(Err(e)) => Err(CommandError::Io {
                program: spec.program.clone(),
                message: e.to_string(),
            }),
            Ok(Ok(out)) => Ok(CommandOutput {
                status: out.status.code(),
                stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
                stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::tools;

    #[tokio::test]
    async fn runs_fixed_argv() {
        let r = TokioCommandRunner::new();
        if std::path::Path::new(tools::UNAME).exists() {
            let out = r
                .run(&CommandSpec::new(tools::UNAME, &["-m"]))
                .await
                .unwrap();
            assert!(out.success());
            assert!(!out.stdout.trim().is_empty());
        }
        assert!(matches!(
            r.run(&CommandSpec::new("/bin/sh", &["-c", "true"])).await,
            Err(CommandError::InvalidCommand(_))
        ));
        if !std::path::Path::new(tools::VMRUN).exists() {
            assert!(matches!(
                r.run(&CommandSpec::new(tools::VMRUN, &["list"])).await,
                Err(CommandError::NotFound(_))
            ));
        }
    }
}
