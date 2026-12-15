//! Requirements: PRE-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42400265-7847-47c2-b6b4-c693884db51d
//!
//! Error type of the host discovery crate.

use crate::source::CommandError;

/// Host discovery error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostError {
    /// A file could not be read.
    #[error("cannot read {path}: {message}")]
    Io {
        /// Path.
        path: String,
        /// OS error text.
        message: String,
    },
    /// A command could not run.
    #[error(transparent)]
    Command(#[from] CommandError),
    /// A command ran and failed.
    #[error("{command} failed: {message}")]
    CommandFailed {
        /// Command line (display only).
        command: String,
        /// First error line.
        message: String,
    },
    /// Output could not be parsed.
    #[error("cannot parse {what}: {message}")]
    Parse {
        /// What.
        what: String,
        /// Detail.
        message: String,
    },
    /// An argument was rejected before running a command.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
}

impl HostError {
    /// Builds an [`HostError::Io`].
    pub fn io(path: &str, e: &std::io::Error) -> Self {
        Self::Io {
            path: path.to_owned(),
            message: e.to_string(),
        }
    }

    /// Builds an [`HostError::Parse`].
    pub fn parse(what: &str, e: impl std::fmt::Display) -> Self {
        Self::Parse {
            what: what.to_owned(),
            message: e.to_string(),
        }
    }
}
