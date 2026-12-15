//! Requirements: DAT-001, DAT-003, DAT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4291859f-c405-4c11-8025-95ef3215123c
//! Error type shared by every storage module.

use std::path::PathBuf;

use crate::runtime_root::HealthStatus;

/// Result alias for this crate.
pub type StorageResult<T> = Result<T, StorageError>;

/// Errors raised by the storage layer. Messages never contain secret values.
#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    /// An I/O operation on `path` failed.
    #[error("I/O error on {path}: {source}")]
    Io {
        /// Path involved in the failed operation.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
    /// The runtime root path does not satisfy the location rules (DAT-001).
    #[error("invalid runtime root path {path}: {reason}")]
    InvalidRootPath {
        /// Offending path.
        path: PathBuf,
        /// Human-readable reason.
        reason: String,
    },
    /// The runtime root is on a filesystem that is not local and persistent.
    #[error("runtime root {path} is on unsupported filesystem {fs}")]
    UnsupportedFilesystem {
        /// Root path.
        path: PathBuf,
        /// Filesystem description.
        fs: String,
    },
    /// The runtime root is not healthy (missing, foreign, unwritable or full).
    #[error("runtime root {path} is not usable: {status}")]
    RootUnhealthy {
        /// Root path.
        path: PathBuf,
        /// Classified health.
        status: HealthStatus,
    },
    /// `initialize_new` was asked to use a directory that is not empty.
    #[error("refusing to initialize {path}: directory is not empty")]
    NotEmpty {
        /// Offending path.
        path: PathBuf,
    },
    /// A relative path inside the runtime root escapes the root.
    #[error("path {0} is not a plain relative path inside the runtime root")]
    PathEscape(PathBuf),
    /// Serialization or parsing of a structured file failed.
    #[error("format error in {path}: {message}")]
    Format {
        /// File involved.
        path: PathBuf,
        /// Description.
        message: String,
    },
    /// SQLite error.
    #[error("database error: {0}")]
    Db(#[from] rusqlite::Error),
    /// The database schema is newer than this build understands.
    #[error("database schema version {found} is newer than supported version {supported}")]
    SchemaTooNew {
        /// Version found in the database.
        found: i64,
        /// Highest version known to this build.
        supported: i64,
    },
    /// A migration file set is malformed.
    #[error("invalid migration set: {0}")]
    InvalidMigrations(String),
    /// Optimistic concurrency check failed.
    #[error("conflict: {0}")]
    Conflict(String),
    /// A requested record does not exist.
    #[error("not found: {0}")]
    NotFound(String),
    /// A state transition is not allowed.
    #[error("invalid transition: {0}")]
    InvalidTransition(String),
    /// An input value failed validation.
    #[error("invalid input: {0}")]
    InvalidInput(String),
    /// Key material is missing or malformed.
    #[error("key error: {0}")]
    Key(String),
    /// Authenticated decryption failed (wrong key, wrong passphrase or tampering).
    #[error("decryption failed: wrong key or tampered data")]
    Decrypt,
    /// Encryption failed.
    #[error("encryption failed")]
    Encrypt,
    /// An encrypted container has an unknown or malformed header.
    #[error("malformed encrypted container: {0}")]
    Container(String),
}

impl StorageError {
    /// Builds an [`StorageError::Io`] for `path`.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }

    /// Builds a [`StorageError::Format`] for `path`.
    pub fn format(path: impl Into<PathBuf>, message: impl std::fmt::Display) -> Self {
        Self::Format {
            path: path.into(),
            message: message.to_string(),
        }
    }
}
