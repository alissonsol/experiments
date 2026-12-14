//! Requirements: LOG-001, LOG-003, MON-001, FLT-001
//!
//! `GET /v1/stream` (design 11.5, 19): one long-lived NDJSON response with
//! the records of every source, resumable from a
//! [`Checkpoint`](vop_contracts::guest::Checkpoint).
//!
//! * [`StreamSession`] owns one [`FileTailer`] per source, positioned from
//!   the checkpoint, and polls them in turn with a per-source byte budget so
//!   a busy eve.json cannot starve the others.
//! * [`ndjson_body`] runs a session on the blocking pool and yields NDJSON
//!   lines, with a `Heartbeat` record after each idle interval; a slow
//!   client applies back-pressure (bounded channel) instead of growing
//!   memory, and a disconnect stops the session.
//! * Sources without a log file of their own (NDP deltas, DHCP lease
//!   changes, enrollment downloads) are written by guestd as NDJSON files
//!   through [`NdjsonLog`] (size-rotated) and tailed like the others, so
//!   every source has the same resume semantics.

use crate::config::GuestdConfig;
use crate::tailer::FileTailer;
use bytes::Bytes;
use serde::Serialize;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use vop_contracts::guest::{Checkpoint, StreamKind, StreamRecord, StreamSource};

/// Per-source read budget per poll round.
pub const SOURCE_BUDGET: usize = 512 * 1024;
/// Rotation size of guestd-written NDJSON logs.
pub const NDJSON_ROTATE_BYTES: u64 = 16 * 1024 * 1024;

/// The (source, path) list from the configuration.
pub fn sources(cfg: &GuestdConfig) -> Vec<(StreamSource, PathBuf)> {
    vec![
        (StreamSource::EveNetwork, cfg.logs.eve_network.clone()),
        (StreamSource::EvePayload, cfg.logs.eve_payload.clone()),
        (StreamSource::Filterlog, cfg.logs.filterlog.clone()),
        (StreamSource::SquidAccess, cfg.logs.squid_access.clone()),
        (StreamSource::SquidStore, cfg.logs.squid_store.clone()),
        (StreamSource::SquidCache, cfg.logs.squid_cache.clone()),
        (StreamSource::Icapd, cfg.logs.icapd_events.clone()),
        (StreamSource::Clamd, cfg.logs.clamd.clone()),
        (StreamSource::DhcpLeases, cfg.paths.lease_log()),
        (StreamSource::Ndp, cfg.paths.ndp_log()),
        (StreamSource::EnrollPage, cfg.paths.enroll_log()),
    ]
}

/// A set of tailers positioned from a checkpoint.
#[derive(Debug)]
pub struct StreamSession {
    tailers: Vec<FileTailer>,
}

impl StreamSession {
    /// Creates tailers for `sources`, resuming each from `checkpoint`.
    pub fn new(sources: &[(StreamSource, PathBuf)], checkpoint: &Checkpoint) -> StreamSession {
        StreamSession {
            tailers: sources
                .iter()
                .map(|(s, p)| FileTailer::new(*s, p, checkpoint.positions.get(s).copied()))
                .collect(),
        }
    }

    /// One poll round over every source. I/O errors of one source are
    /// logged and do not stop the others.
    pub fn poll(&mut self) -> Vec<StreamRecord> {
        let mut out = Vec::new();
        for t in &mut self.tailers {
            match t.poll(SOURCE_BUDGET) {
                Ok(mut r) => out.append(&mut r),
                Err(e) => {
                    tracing::warn!(source = ?t.source(), error = %e, "stream source read failed")
                }
            }
        }
        out
    }
}

/// Heartbeat record (ignored by checkpoints).
pub fn heartbeat() -> StreamRecord {
    StreamRecord {
        source: StreamSource::EveNetwork,
        inode: 0,
        offset: 0,
        kind: StreamKind::Heartbeat,
        payload: String::new(),
    }
}

/// One NDJSON line (with newline).
pub fn ndjson_line(r: &StreamRecord) -> Bytes {
    let mut v = serde_json::to_vec(r).unwrap_or_default();
    v.push(b'\n');
    Bytes::from(v)
}

/// Starts a session and returns a channel of NDJSON lines.
pub fn ndjson_body(
    sources: Vec<(StreamSource, PathBuf)>,
    checkpoint: Checkpoint,
    poll: Duration,
    heartbeat_every: Duration,
) -> mpsc::Receiver<Bytes> {
    let (tx, rx) = mpsc::channel::<Bytes>(256);
    tokio::spawn(async move {
        let mut session = Some(StreamSession::new(&sources, &checkpoint));
        let mut last_emit = Instant::now();
        loop {
            let Some(mut s) = session.take() else { break };
            let joined = tokio::task::spawn_blocking(move || {
                let r = s.poll();
                (s, r)
            })
            .await;
            let Ok((s, records)) = joined else { break };
            session = Some(s);
            let idle = records.is_empty();
            for r in &records {
                if tx.send(ndjson_line(r)).await.is_err() {
                    return;
                }
            }
            if !idle {
                last_emit = Instant::now();
                continue;
            }
            if last_emit.elapsed() >= heartbeat_every {
                if tx.send(ndjson_line(&heartbeat())).await.is_err() {
                    return;
                }
                last_emit = Instant::now();
            }
            tokio::select! {
                _ = tokio::time::sleep(poll) => {}
                _ = tx.closed() => return,
            }
        }
    });
    rx
}

/// Append-only NDJSON log written by guestd, rotated by size (`<file>.0`).
#[derive(Debug, Clone)]
pub struct NdjsonLog {
    path: PathBuf,
    rotate_bytes: u64,
}

impl NdjsonLog {
    /// Log at `path` rotating at [`NDJSON_ROTATE_BYTES`].
    pub fn new(path: &Path) -> NdjsonLog {
        NdjsonLog {
            path: path.to_path_buf(),
            rotate_bytes: NDJSON_ROTATE_BYTES,
        }
    }

    /// Overrides the rotation size.
    pub fn with_rotate_bytes(mut self, n: u64) -> NdjsonLog {
        self.rotate_bytes = n;
        self
    }

    /// Path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Appends one JSON value as a line (atomic per line: single write).
    pub fn append<T: Serialize>(&self, value: &T) -> std::io::Result<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir)?;
        }
        if std::fs::metadata(&self.path).is_ok_and(|m| m.len() >= self.rotate_bytes) {
            let mut rotated = self.path.clone().into_os_string();
            rotated.push(".0");
            std::fs::rename(&self.path, PathBuf::from(rotated))?;
        }
        let mut line = serde_json::to_vec(value).map_err(std::io::Error::other)?;
        line.push(b'\n');
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        f.write_all(&line)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_contracts::guest::StreamPosition;

    #[test]
    fn session_polls_all_sources_and_resumes() {
        let dir = tempfile::tempdir().expect("tmp");
        let a = dir.path().join("a.log");
        let b = dir.path().join("b.log");
        std::fs::write(&a, "a1\na2\n").expect("w");
        std::fs::write(&b, "b1\n").expect("w");
        let srcs = vec![
            (StreamSource::Filterlog, a.clone()),
            (StreamSource::Clamd, b.clone()),
            (StreamSource::Ndp, dir.path().join("none")),
        ];
        let mut s = StreamSession::new(&srcs, &Checkpoint::default());
        let r = s.poll();
        assert_eq!(r.len(), 3);
        let mut cp = Checkpoint::default();
        for x in &r {
            cp.advance(x);
        }
        std::fs::write(&a, "a1\na2\na3\n").expect("w");
        let mut s2 = StreamSession::new(&srcs, &cp);
        let r2 = s2.poll();
        assert_eq!(
            r2.iter().map(|r| r.payload.as_str()).collect::<Vec<_>>(),
            vec!["a3"]
        );
        let ino = cp.positions[&StreamSource::Filterlog].inode;
        assert_eq!(
            cp.positions[&StreamSource::Filterlog],
            StreamPosition {
                inode: ino,
                offset: 6
            }
        );
        let cfg = GuestdConfig::default();
        assert_eq!(sources(&cfg).len(), 11);
        assert!(ndjson_line(&heartbeat()).ends_with(b"\n"));
    }

    #[tokio::test]
    async fn ndjson_body_streams_and_heartbeats() {
        let dir = tempfile::tempdir().expect("tmp");
        let a = dir.path().join("a.log");
        std::fs::write(&a, "x\n").expect("w");
        let mut rx = ndjson_body(
            vec![(StreamSource::Icapd, a.clone())],
            Checkpoint::default(),
            Duration::from_millis(10),
            Duration::from_millis(30),
        );
        let first: StreamRecord =
            serde_json::from_slice(&rx.recv().await.expect("line")).expect("json");
        assert_eq!(first.payload, "x");
        let hb: StreamRecord = serde_json::from_slice(&rx.recv().await.expect("hb")).expect("json");
        assert_eq!(hb.kind, StreamKind::Heartbeat);
        std::fs::OpenOptions::new()
            .append(true)
            .open(&a)
            .and_then(|mut f| f.write_all(b"y\n"))
            .expect("append");
        loop {
            let r: StreamRecord =
                serde_json::from_slice(&rx.recv().await.expect("line")).expect("json");
            if r.kind == StreamKind::Data {
                assert_eq!(r.payload, "y");
                break;
            }
        }
        drop(rx);
    }

    #[test]
    fn ndjson_log_appends_and_rotates() {
        let dir = tempfile::tempdir().expect("tmp");
        let log = NdjsonLog::new(&dir.path().join("sub/ev.ndjson")).with_rotate_bytes(20);
        log.append(&serde_json::json!({"a": 1})).expect("a");
        log.append(&serde_json::json!({"b": 2222222222u64}))
            .expect("b");
        log.append(&serde_json::json!({"c": 3})).expect("c");
        assert!(dir.path().join("sub/ev.ndjson.0").exists());
        assert_eq!(
            std::fs::read_to_string(log.path()).expect("r"),
            "{\"c\":3}\n"
        );
    }
}
