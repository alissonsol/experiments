//! Requirements: LOG-001, LOG-002, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42689137-bb8f-4969-a1c6-4675c3401a8b
//!
//! Error type of the telemetry crate. Every fallible public function returns
//! [`TelemetryResult`]; messages never contain record contents (which could
//! carry client data), only paths, partition names and SQLite diagnostics.

use std::path::PathBuf;

/// Result alias used throughout the crate.
pub type TelemetryResult<T> = Result<T, TelemetryError>;

/// Errors raised by the telemetry store, ingest, query, export and retention.
#[derive(Debug, thiserror::Error)]
pub enum TelemetryError {
    /// SQLite failure on a partition or catalog file.
    #[error("telemetry database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    /// Filesystem failure.
    #[error("telemetry I/O error on {path}: {source}")]
    Io {
        /// Path involved.
        path: PathBuf,
        /// Underlying error.
        #[source]
        source: std::io::Error,
    },
    /// JSON encoding or decoding failure of a stored record.
    #[error("telemetry record encoding error: {0}")]
    Json(#[from] serde_json::Error),
    /// Persisting the stream checkpoint failed.
    #[error("checkpoint persistence failed: {0}")]
    Checkpoint(#[from] vop_storage::StorageError),
    /// The pagination cursor is malformed or belongs to another sort order.
    #[error("invalid pagination cursor")]
    InvalidCursor,
    /// The query is not valid for the requested dataset.
    #[error("invalid telemetry query: {0}")]
    InvalidQuery(String),
    /// The export dataset is not held by the telemetry store.
    #[error("dataset {0} is not exported by the telemetry store")]
    UnsupportedDataset(String),
    /// A timestamp is outside the representable calendar range.
    #[error("timestamp {0} ms is outside the supported range")]
    TimestampOutOfRange(i64),
    /// The ingest task has stopped.
    #[error("telemetry ingest task is not running")]
    IngestClosed,
    /// A blocking task panicked or was cancelled.
    #[error("telemetry background task failed: {0}")]
    Task(String),
}

impl TelemetryError {
    /// Builds an [`TelemetryError::Io`] for `path`.
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        TelemetryError::Io {
            path: path.into(),
            source,
        }
    }
}

impl From<tokio::task::JoinError> for TelemetryError {
    fn from(e: tokio::task::JoinError) -> Self {
        TelemetryError::Task(e.to_string())
    }
}
