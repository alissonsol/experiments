//! Requirements: APP-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429fd6e6-01c7-4e8b-b7ee-bfb269d646b4
//!
//! Error type of privileged operations and its mapping to the contract's
//! [`PrivErrorCode`].

use crate::exec::{CommandOutput, CommandSpec, ExecError};
use std::path::{Path, PathBuf};
use vop_contracts::privileged::PrivErrorCode;

/// Failure of one privileged operation.
#[derive(Debug, thiserror::Error)]
pub enum OpError {
    /// Arguments or on-disk inputs rejected before any change.
    #[error("invalid argument: {0}")]
    Invalid(String),
    /// Refused by policy (allowlist, ownership, state).
    #[error("refused: {0}")]
    Refused(String),
    /// A command exited with a non-zero status.
    #[error("{command} failed with status {status}: {stderr}")]
    CommandFailed {
        /// Rendered argv.
        command: String,
        /// Exit status.
        status: i32,
        /// Trimmed stderr.
        stderr: String,
    },
    /// A command could not be run.
    #[error("{0}")]
    Exec(#[from] ExecError),
    /// Filesystem error.
    #[error("{path}: {source}")]
    Io {
        /// Path involved.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// Other failure after execution started.
    #[error("{0}")]
    Failed(String),
}

impl OpError {
    /// Contract error code.
    pub fn code(&self) -> PrivErrorCode {
        match self {
            OpError::Invalid(_) => PrivErrorCode::InvalidArgument,
            OpError::Refused(_) => PrivErrorCode::AuthorizationDenied,
            _ => PrivErrorCode::ExecutionFailed,
        }
    }

    /// Builds an [`OpError::Io`] for `path`.
    pub fn io(path: &Path, source: std::io::Error) -> Self {
        OpError::Io {
            path: path.to_path_buf(),
            source,
        }
    }

    /// Builds an [`OpError::CommandFailed`] from a failed output.
    pub fn command(spec: &CommandSpec, out: &CommandOutput) -> Self {
        OpError::CommandFailed {
            command: spec.display(),
            status: out.status,
            stderr: out.stderr_text(),
        }
    }
}

/// Adapter: `map_err(io_at(path))`.
pub fn io_at(path: &Path) -> impl FnOnce(std::io::Error) -> OpError + '_ {
    move |e| OpError::io(path, e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        assert_eq!(
            OpError::Invalid("x".into()).code(),
            PrivErrorCode::InvalidArgument
        );
        assert_eq!(
            OpError::Refused("x".into()).code(),
            PrivErrorCode::AuthorizationDenied
        );
        assert_eq!(
            OpError::Failed("x".into()).code(),
            PrivErrorCode::ExecutionFailed
        );
        let e = io_at(Path::new("/x"))(std::io::Error::other("bad"));
        assert_eq!(e.to_string(), "/x: bad");
        let spec = CommandSpec::new("/usr/bin/false", ["a"]);
        let e = OpError::command(&spec, &CommandOutput::fail(2, "nope"));
        assert_eq!(e.to_string(), "/usr/bin/false a failed with status 2: nope");
        assert_eq!(e.code(), PrivErrorCode::ExecutionFailed);
        let e: OpError = ExecError::Timeout("t".into()).into();
        assert_eq!(e.to_string(), "t timed out");
    }
}
