//! Requirements: TEST-P01
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fc4dbc-1f8f-44fb-8c21-db935495484c
//!
//! Real [`CommandRunner`]: runs a program with `std::process::Command` and
//! captures its output.

use crate::iperf::{CommandOutput, CommandRunner};

/// Runs commands on the local system.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemRunner;

impl CommandRunner for SystemRunner {
    fn run(&self, argv: &[String]) -> std::io::Result<CommandOutput> {
        let (program, args) = argv.split_first().ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidInput, "empty command")
        })?;
        let out = std::process::Command::new(program).args(args).output()?;
        Ok(CommandOutput {
            status: out.status.code(),
            stdout: String::from_utf8_lossy(&out.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&out.stderr).into_owned(),
        })
    }
}
