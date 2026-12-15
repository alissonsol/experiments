//! Requirements: CACHE-002, CACHE-005, CACHE-008, PXY-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b2851e-09a1-445d-9176-d7d656a303fd
//!
//! Error types of `vop-cache`. Parsers return [`ParseError`] (one bad line
//! never aborts a stream: callers skip and count it); everything else
//! returns [`CacheError`].

use thiserror::Error;

/// A single record could not be parsed.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{source_kind}: {reason}")]
pub struct ParseError {
    /// Which input format (`store.log`, `access.log`, `mgr:objects`, ...).
    pub source_kind: &'static str,
    /// What was wrong.
    pub reason: String,
    /// The input stream itself failed (read error, truncation): results
    /// derived from it are incomplete and must not be trusted as a whole.
    pub fatal: bool,
}

impl ParseError {
    /// Creates a parse error.
    pub fn new(source_kind: &'static str, reason: impl Into<String>) -> Self {
        ParseError {
            source_kind,
            reason: reason.into(),
            fatal: false,
        }
    }

    /// Creates a fatal (stream-level) error.
    pub fn fatal(source_kind: &'static str, reason: impl Into<String>) -> Self {
        ParseError {
            source_kind,
            reason: reason.into(),
            fatal: true,
        }
    }
}

/// Errors of the cache module.
#[derive(Debug, Error)]
pub enum CacheError {
    /// The cache configuration cannot be rendered as requested.
    #[error("invalid cache configuration: {0}")]
    InvalidConfig(String),
    /// Template engine failure.
    #[error("template rendering failed: {0}")]
    Template(String),
    /// A record could not be parsed.
    #[error(transparent)]
    Parse(#[from] ParseError),
    /// The typed purge confirmation does not match.
    #[error("typed confirmation does not match the required phrase")]
    ConfirmationMismatch,
    /// An administrative request referenced invalid arguments.
    #[error("invalid argument: {0}")]
    InvalidArgument(String),
    /// I/O failure in a side-effecting adapter.
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
    /// An external command failed.
    #[error("command failed: {0}")]
    Command(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_forms() {
        let p = ParseError::new("store.log", "too few fields");
        assert_eq!(p.to_string(), "store.log: too few fields");
        assert!(!p.fatal);
        assert!(ParseError::fatal("x", "y").fatal);
        let e: CacheError = p.into();
        assert_eq!(e.to_string(), "store.log: too few fields");
        assert!(
            CacheError::ConfirmationMismatch
                .to_string()
                .contains("confirmation")
        );
        let io: CacheError = std::io::Error::other("x").into();
        assert!(io.to_string().contains("i/o"));
    }
}
