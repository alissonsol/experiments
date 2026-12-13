//! Requirements: QUAL-003, TEST-P02, TEST-P03, TEST-P04, CACHE-001, CACHE-002
//!
//! Origin request log. Every non-administrative request is recorded with its
//! method, path, range, status and the body bytes actually handed to the
//! connection, so qualification can prove cache misses (origin served the
//! body) and cache hits (origin served no body).

use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Instant;

use serde::{Deserialize, Serialize};

/// Default number of entries retained before the oldest are discarded.
pub const DEFAULT_CAPACITY: usize = 1_000_000;

/// Final state of a logged response body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// The body is still being sent.
    InProgress,
    /// The whole body was handed to the connection.
    Completed,
    /// The body was dropped before completion (client gone or error).
    Aborted,
}

impl Outcome {
    fn from_u8(v: u8) -> Self {
        match v {
            1 => Self::Completed,
            2 => Self::Aborted,
            _ => Self::InProgress,
        }
    }
}

/// Request facts known when the response head is produced.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestHead {
    /// Peer address.
    pub remote: Option<String>,
    /// `http` or `https`.
    pub scheme: String,
    /// HTTP version, e.g. `HTTP/1.1`.
    pub http_version: String,
    /// Request method.
    pub method: String,
    /// Request path.
    pub path: String,
    /// Raw query string.
    pub query: Option<String>,
    /// `Range` request header.
    pub range: Option<String>,
    /// `If-Range` request header.
    pub if_range: Option<String>,
    /// `If-None-Match` request header.
    pub if_none_match: Option<String>,
    /// `If-Modified-Since` request header.
    pub if_modified_since: Option<String>,
    /// Whether the request carried a `Cookie` header.
    pub has_cookie: bool,
    /// `User-Agent` request header.
    pub user_agent: Option<String>,
    /// `Via` request header (set by proxies).
    pub via: Option<String>,
    /// `X-Forwarded-For` request header.
    pub x_forwarded_for: Option<String>,
}

/// Serialized log record.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LogEntry {
    /// Monotonic entry id (starts at 1, never reused until reset).
    pub id: u64,
    /// RFC 3339 UTC timestamp of the response head.
    pub timestamp: String,
    /// Request facts.
    #[serde(flatten)]
    pub request: RequestHead,
    /// Response status code.
    pub status: u16,
    /// Declared `Content-Length`, if any.
    pub content_length: Option<u64>,
    /// Body bytes handed to the connection.
    pub bytes_sent: u64,
    /// Body state.
    pub outcome: Outcome,
    /// Milliseconds from response head to body end, once finished.
    pub duration_ms: Option<f64>,
}

/// Live handle for one log entry, updated while the body streams.
#[derive(Debug)]
pub struct EntryHandle {
    id: u64,
    timestamp: String,
    request: RequestHead,
    status: u16,
    content_length: Option<u64>,
    started: Instant,
    bytes_sent: AtomicU64,
    outcome: AtomicU8,
    duration_ns: AtomicU64,
}

impl EntryHandle {
    /// Entry id.
    pub fn id(&self) -> u64 {
        self.id
    }

    /// Adds body bytes handed to the connection.
    pub fn add_bytes(&self, n: u64) {
        self.bytes_sent.fetch_add(n, Ordering::Relaxed);
    }

    /// Marks the body completed (first finish wins).
    pub fn complete(&self) {
        self.finish(Outcome::Completed);
    }

    /// Marks the body aborted unless it already finished.
    pub fn abort(&self) {
        self.finish(Outcome::Aborted);
    }

    fn finish(&self, outcome: Outcome) {
        let code = match outcome {
            Outcome::Completed => 1,
            Outcome::Aborted => 2,
            Outcome::InProgress => return,
        };
        if self
            .outcome
            .compare_exchange(0, code, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            let ns = u64::try_from(self.started.elapsed().as_nanos()).unwrap_or(u64::MAX);
            self.duration_ns.store(ns.max(1), Ordering::Release);
        }
    }

    /// Current state.
    pub fn outcome(&self) -> Outcome {
        Outcome::from_u8(self.outcome.load(Ordering::Acquire))
    }

    /// Serializable snapshot.
    pub fn snapshot(&self) -> LogEntry {
        let ns = self.duration_ns.load(Ordering::Acquire);
        LogEntry {
            id: self.id,
            timestamp: self.timestamp.clone(),
            request: self.request.clone(),
            status: self.status,
            content_length: self.content_length,
            bytes_sent: self.bytes_sent.load(Ordering::Relaxed),
            outcome: self.outcome(),
            duration_ms: (ns != 0).then(|| ns as f64 / 1e6),
        }
    }
}

/// Filters for [`RequestLog::query`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
pub struct LogQuery {
    /// Only entries with `id > since`.
    pub since: Option<u64>,
    /// Only entries whose path starts with this prefix.
    pub path_prefix: Option<String>,
    /// At most this many entries (oldest first).
    pub limit: Option<usize>,
}

#[derive(Debug)]
struct Inner {
    next_id: u64,
    entries: VecDeque<Arc<EntryHandle>>,
}

/// Errors exporting the log.
#[derive(Debug, thiserror::Error)]
pub enum LogError {
    /// Filesystem failure.
    #[error("log export I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// Serialization failure.
    #[error("log export serialization error: {0}")]
    Json(#[from] serde_json::Error),
}

/// Bounded, thread-safe request log.
#[derive(Debug)]
pub struct RequestLog {
    capacity: usize,
    inner: Mutex<Inner>,
}

impl Default for RequestLog {
    fn default() -> Self {
        Self::new(DEFAULT_CAPACITY)
    }
}

fn now_rfc3339() -> String {
    time::OffsetDateTime::now_utc()
        .format(&time::format_description::well_known::Rfc3339)
        .unwrap_or_default()
}

impl RequestLog {
    /// Creates a log retaining at most `capacity` entries (minimum 1).
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(1),
            inner: Mutex::new(Inner {
                next_id: 1,
                entries: VecDeque::new(),
            }),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Records a response head and returns the live entry.
    pub fn record(
        &self,
        request: RequestHead,
        status: u16,
        content_length: Option<u64>,
    ) -> Arc<EntryHandle> {
        let mut inner = self.lock();
        let entry = Arc::new(EntryHandle {
            id: inner.next_id,
            timestamp: now_rfc3339(),
            request,
            status,
            content_length,
            started: Instant::now(),
            bytes_sent: AtomicU64::new(0),
            outcome: AtomicU8::new(0),
            duration_ns: AtomicU64::new(0),
        });
        inner.next_id += 1;
        if inner.entries.len() >= self.capacity {
            inner.entries.pop_front();
        }
        inner.entries.push_back(Arc::clone(&entry));
        entry
    }

    /// Returns matching snapshots, oldest first.
    pub fn query(&self, query: &LogQuery) -> Vec<LogEntry> {
        let inner = self.lock();
        let since = query.since.unwrap_or(0);
        let limit = query.limit.unwrap_or(usize::MAX);
        inner
            .entries
            .iter()
            .filter(|e| e.id > since)
            .filter(|e| {
                query
                    .path_prefix
                    .as_deref()
                    .is_none_or(|p| e.request.path.starts_with(p))
            })
            .take(limit)
            .map(|e| e.snapshot())
            .collect()
    }

    /// All retained snapshots.
    pub fn entries(&self) -> Vec<LogEntry> {
        self.query(&LogQuery::default())
    }

    /// Id of the newest entry (0 if none were ever recorded since reset).
    pub fn last_id(&self) -> u64 {
        self.lock().next_id - 1
    }

    /// Number of retained entries.
    pub fn len(&self) -> usize {
        self.lock().entries.len()
    }

    /// Whether no entries are retained.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes all entries and restarts ids at 1.
    pub fn reset(&self) {
        let mut inner = self.lock();
        inner.entries.clear();
        inner.next_id = 1;
    }

    /// Serializes all entries as a JSON array.
    pub fn to_json(&self) -> Result<String, LogError> {
        Ok(serde_json::to_string_pretty(&self.entries())?)
    }

    /// Writes all entries as a JSON array to `path` (via a temporary file and
    /// rename, so readers never see a partial export).
    pub fn export_json(&self, path: &Path) -> Result<(), LogError> {
        let json = self.to_json()?;
        let tmp = path.with_extension("json.tmp");
        std::fs::write(&tmp, json)?;
        std::fs::rename(&tmp, path)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(path: &str) -> RequestHead {
        RequestHead {
            method: "GET".into(),
            path: path.into(),
            scheme: "http".into(),
            ..RequestHead::default()
        }
    }

    #[test]
    fn records_and_finishes_entries() {
        let log = RequestLog::default();
        let e = log.record(head("/obj/1/a"), 200, Some(1));
        assert_eq!(e.id(), 1);
        assert_eq!(e.outcome(), Outcome::InProgress);
        assert_eq!(e.snapshot().duration_ms, None);
        e.add_bytes(1);
        e.complete();
        e.abort(); // first finish wins
        let snap = e.snapshot();
        assert_eq!(snap.outcome, Outcome::Completed);
        assert_eq!(snap.bytes_sent, 1);
        assert!(snap.duration_ms.is_some());
        e.finish(Outcome::InProgress);
        assert_eq!(e.outcome(), Outcome::Completed);
        let a = log.record(head("/x"), 500, None);
        a.abort();
        assert_eq!(a.outcome(), Outcome::Aborted);
        assert_eq!(log.last_id(), 2);
    }

    #[test]
    fn query_filters_and_capacity() {
        let log = RequestLog::new(3);
        for p in ["/a/1", "/b/1", "/a/2", "/a/3"] {
            log.record(head(p), 200, None);
        }
        assert_eq!(log.len(), 3);
        assert!(!log.is_empty());
        let all = log.entries();
        assert_eq!(all.iter().map(|e| e.id).collect::<Vec<_>>(), vec![2, 3, 4]);
        let q = LogQuery {
            since: Some(2),
            path_prefix: Some("/a/".into()),
            limit: Some(1),
        };
        let got = log.query(&q);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].request.path, "/a/2");
        log.reset();
        assert!(log.entries().is_empty());
        assert_eq!(log.last_id(), 0);
        assert_eq!(log.record(head("/z"), 200, None).id(), 1);
        assert_eq!(RequestLog::new(0).capacity, 1);
    }

    #[test]
    fn exports_json_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let log = RequestLog::default();
        let e = log.record(head("/obj/2/b"), 206, Some(2));
        e.add_bytes(2);
        e.complete();
        let path = dir.path().join("log.json");
        log.export_json(&path).unwrap();
        let back: Vec<LogEntry> =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(back.len(), 1);
        assert_eq!(back[0].status, 206);
        assert_eq!(back[0].request.path, "/obj/2/b");
        assert_eq!(back[0].outcome, Outcome::Completed);
        let bad = dir.path().join("missing").join("log.json");
        let err = log.export_json(&bad).unwrap_err();
        assert!(err.to_string().contains("I/O"));
        assert_eq!(Outcome::from_u8(9), Outcome::InProgress);
    }
}
