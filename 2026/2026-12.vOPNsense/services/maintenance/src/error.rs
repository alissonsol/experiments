//! Requirements: UPD-001, UPD-003, DAT-004, CFG-002, PRE-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c83643-9de5-45cc-b9d9-a34b8e8b1ee2
//! Error type shared by every maintenance module. Messages never contain
//! secret values (passphrases, keys, secret store contents).

use std::path::PathBuf;

/// Result alias for this crate.
pub type MaintenanceResult<T> = Result<T, MaintenanceError>;

/// Errors raised by the maintenance layer.
#[derive(Debug, thiserror::Error)]
pub enum MaintenanceError {
    /// A tool output or feed could not be parsed.
    #[error("cannot parse {what}: {detail}")]
    Parse {
        /// What was being parsed (e.g. `apt list --upgradable`).
        what: &'static str,
        /// Description of the problem.
        detail: String,
    },
    /// A plan would upgrade to another Ubuntu release (PRE-002, UPD-002).
    #[error("release upgrade rejected: {0}")]
    ReleaseUpgrade(String),
    /// An argument failed validation before being used in a command.
    #[error("invalid argument {name}: {reason}")]
    InvalidArgument {
        /// Argument name.
        name: &'static str,
        /// Reason.
        reason: String,
    },
    /// An HTTP request to an advisory source failed.
    #[error("advisory source {source_name} unavailable: {detail}")]
    Http {
        /// Source name.
        source_name: &'static str,
        /// Description (no request bodies).
        detail: String,
    },
    /// An external command failed.
    #[error("command {program} failed: {detail}")]
    Command {
        /// Program name.
        program: String,
        /// Description (stderr excerpt, already redacted by the caller).
        detail: String,
    },
    /// I/O error.
    #[error("I/O error on {path}: {source}")]
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
    /// Zip container error.
    #[error("archive error: {0}")]
    Zip(String),
    /// SQLite error during the online backup.
    #[error("database backup failed: {0}")]
    Db(#[from] rusqlite::Error),
    /// Storage layer error (secret store, passphrase protection).
    #[error("storage error: {0}")]
    Storage(vop_storage::StorageError),
    /// The passphrase is wrong or the protected data was tampered with.
    #[error("wrong passphrase or tampered encrypted content")]
    WrongPassphrase,
    /// A passphrase is required but was not supplied.
    #[error("a passphrase is required for {0}")]
    PassphraseRequired(&'static str),
    /// The backup container is invalid (missing manifest, unknown format).
    #[error("invalid backup: {0}")]
    InvalidBackup(String),
    /// A backup member does not match the manifest hash (tampering).
    #[error("backup member {path} does not match its manifest hash")]
    HashMismatch {
        /// Member path inside the archive.
        path: String,
    },
    /// The backup is not compatible with this installation.
    #[error("backup incompatible: {0}")]
    Incompatible(String),
    /// The diagnostics bundle was blocked by the secret scanner (CFG-002).
    #[error("diagnostics bundle blocked: {count} potential secret(s) found")]
    DiagnosticsBlocked {
        /// Number of findings.
        count: usize,
        /// Findings (location and kind only, never the matched text).
        findings: Vec<crate::diagnostics::SecretFinding>,
    },
}

impl MaintenanceError {
    /// Builds a [`MaintenanceError::Parse`].
    pub fn parse(what: &'static str, detail: impl std::fmt::Display) -> Self {
        Self::Parse {
            what,
            detail: detail.to_string(),
        }
    }

    /// Builds a [`MaintenanceError::Io`].
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// Builds a [`MaintenanceError::InvalidArgument`].
    pub fn invalid(name: &'static str, reason: impl std::fmt::Display) -> Self {
        Self::InvalidArgument {
            name,
            reason: reason.to_string(),
        }
    }
}

impl From<zip::result::ZipError> for MaintenanceError {
    fn from(e: zip::result::ZipError) -> Self {
        Self::Zip(e.to_string())
    }
}

impl From<vop_storage::StorageError> for MaintenanceError {
    fn from(e: vop_storage::StorageError) -> Self {
        match e {
            vop_storage::StorageError::Decrypt => Self::WrongPassphrase,
            other => Self::Storage(other),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn conversions_and_messages() {
        let e: MaintenanceError = vop_storage::StorageError::Decrypt.into();
        assert!(matches!(e, MaintenanceError::WrongPassphrase));
        let e: MaintenanceError = vop_storage::StorageError::Encrypt.into();
        assert!(matches!(e, MaintenanceError::Storage(_)));
        let e: MaintenanceError = zip::result::ZipError::FileNotFound.into();
        assert!(e.to_string().starts_with("archive error"));
        let e = MaintenanceError::invalid("domain", "bad");
        assert_eq!(e.to_string(), "invalid argument domain: bad");
        let e = MaintenanceError::io("/x", std::io::Error::other("boom"));
        assert!(e.to_string().contains("/x"));
        let e = MaintenanceError::parse("apt", "line 3");
        assert_eq!(e.to_string(), "cannot parse apt: line 3");
    }
}
