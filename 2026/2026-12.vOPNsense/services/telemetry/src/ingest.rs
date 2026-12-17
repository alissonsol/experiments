//! Requirements: LOG-001, LOG-002, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4268bbe2-7ac2-47b6-b97d-bdbb52be0740
//!
//! The telemetry writer task (design 19 "Ingest").
//!
//! Producers (the controller bus consumer, the guest stream reader, host
//! samplers) submit already-normalized [`TelemetryRecord`]s through an
//! [`IngestHandle`]. The single writer task stamps each record with the
//! ingest time, applies LOG-002 redaction, and writes batches every
//! [`IngestConfig::flush_interval`] (250 ms) or as soon as
//! [`IngestConfig::max_batch`] (1000) rows are pending. Duplicates are
//! rejected by the store's unique index (LOG-003). For every newly stored
//! record the source → ingest delay feeds the freshness histogram.
//!
//! Guest stream positions submitted with records are committed to the
//! [`CheckpointStore`] only after the batch containing those records is
//! durable. Records with an invalid timestamp are rejected one by one
//! ([`IngestStats::rejected`]) and never block the rest of a batch.
//!
//! Failed writes are retried on the next tick, bounded by
//! [`IngestConfig::max_pending`]. On overflow the oldest rows are dropped
//! ([`IngestStats::dropped`]). If any dropped row came from the guest
//! stream, every queued stream position is discarded and
//! [`IngestStats::stream_gap`] is set: from then on the checkpoint is not
//! advanced, so it stays before the lost rows. The controller then
//! reconnects the guest stream from [`IngestHandle::checkpoint`] and calls
//! [`IngestHandle::stream_resynced`], which clears the gap (the replayed
//! rows that were already stored are absorbed by the dedupe index). Lost
//! bus rows are reported by [`IngestStats::dropped_since`], the oldest
//! source time lost, for `GET /events?since=` reconciliation.

use parking_lot::Mutex;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{broadcast, mpsc, oneshot};
use tokio::task::JoinHandle;
use vop_contracts::guest::Checkpoint;
use vop_domain::UtcTimestamp;
use vop_domain::events::DomainEvent;

use crate::checkpoint::{CheckpointStore, StreamCursor, advance};
use crate::clock::Clock;
use crate::error::{TelemetryError, TelemetryResult};
use crate::latency::{FreshnessReport, FreshnessTracker};
use crate::model::{IngestRecord, TelemetryRecord};
use crate::redact::redact_record;
use crate::store::{Store, WriteOutcome};

/// Ingest tuning.
#[derive(Debug, Clone)]
pub struct IngestConfig {
    /// Maximum time a record waits before being written (250 ms).
    pub flush_interval: Duration,
    /// Rows that trigger an immediate write (1000).
    pub max_batch: usize,
    /// Submission channel capacity (messages).
    pub channel_capacity: usize,
    /// Maximum rows kept for retry after write failures.
    pub max_pending: usize,
}

impl Default for IngestConfig {
    fn default() -> Self {
        IngestConfig {
            flush_interval: Duration::from_millis(250),
            max_batch: 1000,
            channel_capacity: 16_384,
            max_pending: 100_000,
        }
    }
}

/// Counters of the writer task.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct IngestStats {
    /// Records received.
    pub received: u64,
    /// Records stored.
    pub inserted: u64,
    /// Duplicates rejected (LOG-003).
    pub duplicates: u64,
    /// Records older than the retention floor.
    pub expired: u64,
    /// Rows dropped after repeated write failures.
    pub dropped: u64,
    /// Records rejected for an invalid source timestamp (out of range or
    /// too far in the future).
    pub rejected: u64,
    /// Guest stream rows were dropped: the checkpoint is frozen until the
    /// stream is re-read from it ([`IngestHandle::stream_resynced`]).
    pub stream_gap: bool,
    /// Oldest source time of a dropped row since the last
    /// [`IngestHandle::stream_resynced`] (reconciliation start point).
    pub dropped_since: Option<UtcTimestamp>,
    /// Failed batch writes.
    pub write_errors: u64,
    /// Successful batch writes.
    pub batches: u64,
    /// Bus events missed because the bus consumer lagged.
    pub bus_lagged: u64,
    /// Time of the last successful write.
    pub last_flush_at: Option<UtcTimestamp>,
    /// Committed guest stream checkpoint.
    pub checkpoint: Checkpoint,
    /// Source → ingest delay of stored records.
    pub freshness: Option<FreshnessReport>,
}

#[derive(Debug, Default)]
struct Shared {
    stats: IngestStats,
    freshness: FreshnessTracker,
}

/// Result of an explicit flush.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FlushAck {
    /// Rows written by this flush.
    pub written: usize,
    /// Of which stored.
    pub inserted: usize,
    /// Of which duplicates.
    pub duplicates: usize,
}

enum Msg {
    Records {
        records: Vec<TelemetryRecord>,
        cursor: Option<StreamCursor>,
    },
    Flush(oneshot::Sender<TelemetryResult<FlushAck>>),
    StreamResynced(oneshot::Sender<()>),
    Shutdown(oneshot::Sender<TelemetryResult<FlushAck>>),
}

/// Cloneable submission handle of the writer task.
#[derive(Clone)]
pub struct IngestHandle {
    tx: mpsc::Sender<Msg>,
    shared: Arc<Mutex<Shared>>,
}

impl std::fmt::Debug for IngestHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IngestHandle").finish_non_exhaustive()
    }
}

impl IngestHandle {
    async fn send(&self, m: Msg) -> TelemetryResult<()> {
        self.tx
            .send(m)
            .await
            .map_err(|_| TelemetryError::IngestClosed)
    }

    /// Submits one record.
    pub async fn submit(&self, record: TelemetryRecord) -> TelemetryResult<()> {
        self.send(Msg::Records {
            records: vec![record],
            cursor: None,
        })
        .await
    }

    /// Submits several records.
    pub async fn submit_many(&self, records: Vec<TelemetryRecord>) -> TelemetryResult<()> {
        self.send(Msg::Records {
            records,
            cursor: None,
        })
        .await
    }

    /// Submits records normalized from guest stream lines up to `cursor`;
    /// the checkpoint advances to `cursor` once they are stored. `records`
    /// may be empty (heartbeats, lines without telemetry).
    pub async fn submit_stream(
        &self,
        records: Vec<TelemetryRecord>,
        cursor: StreamCursor,
    ) -> TelemetryResult<()> {
        self.send(Msg::Records {
            records,
            cursor: Some(cursor),
        })
        .await
    }

    /// Submits a bus event if it is a telemetry record; returns whether it
    /// was.
    pub async fn submit_event(&self, e: &DomainEvent) -> TelemetryResult<bool> {
        match TelemetryRecord::from_domain_event(e) {
            Some(r) => self.submit(r).await.map(|()| true),
            None => Ok(false),
        }
    }

    /// Signals that the guest stream reader reconnected from
    /// [`IngestHandle::checkpoint`] after a [`IngestStats::stream_gap`].
    /// Positions submitted after this call advance the checkpoint again.
    /// Waits for the writer to clear the previous gap before the reader
    /// checks the first replayed record. Otherwise a ready connection can
    /// observe the old gap and repeatedly reopen at the same checkpoint.
    pub async fn stream_resynced(&self) -> TelemetryResult<()> {
        let (tx, rx) = oneshot::channel();
        self.send(Msg::StreamResynced(tx)).await?;
        rx.await.map_err(|_| TelemetryError::IngestClosed)
    }

    /// Writes everything pending now and waits for the result.
    pub async fn flush(&self) -> TelemetryResult<FlushAck> {
        let (tx, rx) = oneshot::channel();
        self.send(Msg::Flush(tx)).await?;
        rx.await.map_err(|_| TelemetryError::IngestClosed)?
    }

    /// Flushes and stops the writer task.
    pub async fn shutdown(&self) -> TelemetryResult<FlushAck> {
        let (tx, rx) = oneshot::channel();
        self.send(Msg::Shutdown(tx)).await?;
        rx.await.map_err(|_| TelemetryError::IngestClosed)?
    }

    /// Current counters, checkpoint and freshness report.
    pub fn stats(&self) -> IngestStats {
        let g = self.shared.lock();
        let mut s = g.stats.clone();
        s.freshness = Some(g.freshness.report());
        s
    }

    /// The committed checkpoint (resume position for `GET /v1/stream`).
    pub fn checkpoint(&self) -> Checkpoint {
        self.shared.lock().stats.checkpoint.clone()
    }

    /// Spawns a task forwarding telemetry events from the controller bus.
    /// It ends when the bus closes or the writer stops. Lag is counted in
    /// [`IngestStats::bus_lagged`].
    pub fn spawn_bus_consumer(&self, mut rx: broadcast::Receiver<DomainEvent>) -> JoinHandle<()> {
        let h = self.clone();
        tokio::spawn(async move {
            loop {
                match rx.recv().await {
                    Ok(e) => {
                        if h.submit_event(&e).await.is_err() {
                            break;
                        }
                    }
                    Err(broadcast::error::RecvError::Lagged(n)) => {
                        tracing::warn!(skipped = n, "telemetry bus consumer lagged");
                        h.shared.lock().stats.bus_lagged += n;
                    }
                    Err(broadcast::error::RecvError::Closed) => break,
                }
            }
        })
    }
}

struct Writer {
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    checkpoints: Option<CheckpointStore>,
    cfg: IngestConfig,
    shared: Arc<Mutex<Shared>>,
    pending: Vec<IngestRecord>,
    /// Parallel to `pending`: the row came from the guest stream.
    pending_stream: Vec<bool>,
    cursors: Vec<StreamCursor>,
    /// Stream rows were lost; cursors are discarded until a resync.
    gap: bool,
}

/// Starts the writer task. The committed checkpoint is loaded from
/// `checkpoints` (if given) first. Must be called inside a tokio runtime.
pub fn spawn(
    store: Arc<Store>,
    clock: Arc<dyn Clock>,
    checkpoints: Option<CheckpointStore>,
    cfg: IngestConfig,
) -> TelemetryResult<(IngestHandle, JoinHandle<()>)> {
    let initial = match &checkpoints {
        Some(c) => c.load()?,
        None => Checkpoint::default(),
    };
    let shared = Arc::new(Mutex::new(Shared::default()));
    shared.lock().stats.checkpoint = initial;
    let (tx, rx) = mpsc::channel(cfg.channel_capacity.max(1));
    let writer = Writer {
        store,
        clock,
        checkpoints,
        cfg,
        shared: shared.clone(),
        pending: Vec::new(),
        pending_stream: Vec::new(),
        cursors: Vec::new(),
        gap: false,
    };
    let join = tokio::spawn(writer.run(rx));
    Ok((IngestHandle { tx, shared }, join))
}

impl Writer {
    async fn run(mut self, mut rx: mpsc::Receiver<Msg>) {
        let mut ticker = tokio::time::interval(self.cfg.flush_interval);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        // The first tick completes immediately; consume it so the first
        // timed flush happens one interval after start.
        ticker.tick().await;
        loop {
            tokio::select! {
                msg = rx.recv() => match msg {
                    None => {
                        let _ = self.flush().await;
                        break;
                    }
                    Some(Msg::Records { records, cursor }) => {
                        self.accept(records, cursor);
                        if self.pending.len() >= self.cfg.max_batch {
                            let _ = self.flush().await;
                        }
                    }
                    Some(Msg::Flush(tx)) => {
                        let _ = tx.send(self.flush().await);
                    }
                    Some(Msg::StreamResynced(ack)) => {
                        self.gap = false;
                        {
                            let mut g = self.shared.lock();
                            g.stats.stream_gap = false;
                            g.stats.dropped_since = None;
                        }
                        let _ = ack.send(());
                    }
                    Some(Msg::Shutdown(tx)) => {
                        let _ = tx.send(self.flush().await);
                        break;
                    }
                },
                _ = ticker.tick() => {
                    if !self.pending.is_empty() || !self.cursors.is_empty() {
                        let _ = self.flush().await;
                    }
                }
            }
        }
    }

    fn accept(&mut self, records: Vec<TelemetryRecord>, cursor: Option<StreamCursor>) {
        let now = self.clock.now();
        let n = records.len() as u64;
        let from_stream = cursor.is_some();
        for mut record in records {
            if let TelemetryRecord::Security(e) = &mut record
                && e.ingest_ts == UtcTimestamp::EPOCH
            {
                e.ingest_ts = now;
            }
            redact_record(&mut record);
            self.pending.push(IngestRecord {
                record,
                ingest_ts: now,
            });
            self.pending_stream.push(from_stream);
        }
        if let Some(c) = cursor
            && !self.gap
        {
            self.cursors.push(c);
        }
        self.shared.lock().stats.received += n;
    }

    async fn flush(&mut self) -> TelemetryResult<FlushAck> {
        if self.pending.is_empty() && self.cursors.is_empty() {
            return Ok(FlushAck::default());
        }
        let batch = std::mem::take(&mut self.pending);
        let stream_flags = std::mem::take(&mut self.pending_stream);
        let cursors = std::mem::take(&mut self.cursors);
        let store = self.store.clone();
        let cps = self.checkpoints.clone();
        let cp = self.shared.lock().stats.checkpoint.clone();
        let lost_stream = stream_flags.iter().any(|f| *f);
        let lost_oldest = batch.iter().map(|r| r.record.source_ts()).min();
        let lost_rows = batch.len();
        let joined = tokio::task::spawn_blocking(move || {
            let outcome = commit(&store, cps.as_ref(), &batch, &cursors, cp);
            (batch, cursors, outcome)
        })
        .await;
        let (batch, cursors, outcome) = match joined {
            Ok(v) => v,
            Err(join) => {
                // The rows moved into the failed task are lost and were not
                // committed; the checkpoint must not move past them.
                let e = TelemetryError::from(join);
                self.note_lost(lost_rows, lost_stream, lost_oldest);
                self.record_failure(&e);
                return Err(e);
            }
        };
        match outcome {
            Ok((report, cp)) => {
                let now = self.clock.now();
                let mut g = self.shared.lock();
                let Shared { stats, freshness } = &mut *g;
                let mut first_rejected = None;
                for (item, o) in batch.iter().zip(&report.outcomes) {
                    match o {
                        WriteOutcome::Inserted => freshness.record(
                            item.record.kind(),
                            item.ingest_ts.millis_since(item.record.source_ts()),
                        ),
                        WriteOutcome::Rejected if first_rejected.is_none() => {
                            first_rejected = Some(item);
                        }
                        _ => {}
                    }
                }
                if let Some(item) = first_rejected {
                    // Only the source name and timestamp: no record content.
                    tracing::warn!(
                        source = %item.record.dedupe_key().0,
                        source_ts_ms = item.record.source_ts().as_millis(),
                        rejected = report.rejected(),
                        "telemetry records with invalid timestamps rejected"
                    );
                }
                stats.inserted += report.inserted() as u64;
                stats.duplicates += report.duplicates() as u64;
                stats.expired += report.expired() as u64;
                stats.rejected += report.rejected() as u64;
                stats.batches += 1;
                stats.last_flush_at = Some(now);
                stats.checkpoint = cp;
                Ok(FlushAck {
                    written: batch.len(),
                    inserted: report.inserted(),
                    duplicates: report.duplicates(),
                })
            }
            Err(e) => {
                // Not committed: put the rows and positions back in front
                // of anything received meanwhile and retry on the next tick.
                let mut rows = batch;
                rows.append(&mut self.pending);
                self.pending = rows;
                let mut flags = stream_flags;
                flags.append(&mut self.pending_stream);
                self.pending_stream = flags;
                if !self.gap {
                    let mut cs = cursors;
                    cs.append(&mut self.cursors);
                    self.cursors = cs;
                }
                self.record_failure(&e);
                self.enforce_max_pending();
                Err(e)
            }
        }
    }

    fn record_failure(&self, e: &TelemetryError) {
        tracing::warn!(error = %e, "telemetry batch write failed; will retry");
        self.shared.lock().stats.write_errors += 1;
    }

    /// Drops the oldest rows beyond [`IngestConfig::max_pending`].
    fn enforce_max_pending(&mut self) {
        if self.pending.len() <= self.cfg.max_pending {
            return;
        }
        let excess = self.pending.len() - self.cfg.max_pending;
        let oldest = self
            .pending
            .drain(..excess)
            .map(|r| r.record.source_ts())
            .min();
        let stream = self.pending_stream.drain(..excess).any(|f| f);
        tracing::warn!(
            dropped = excess,
            "telemetry ingest backlog full; oldest rows dropped"
        );
        self.note_lost(excess, stream, oldest);
    }

    /// Accounts lost rows. Losing guest stream rows freezes the checkpoint
    /// (queued positions are discarded) until the stream is re-read.
    fn note_lost(&mut self, rows: usize, stream: bool, oldest: Option<UtcTimestamp>) {
        if stream {
            self.gap = true;
            self.cursors.clear();
        }
        let mut g = self.shared.lock();
        g.stats.dropped += rows as u64;
        g.stats.stream_gap |= stream;
        if let Some(ts) = oldest {
            g.stats.dropped_since = Some(g.stats.dropped_since.map_or(ts, |d| d.min(ts)));
        }
    }
}

/// Writes a batch, then advances and persists the checkpoint.
fn commit(
    store: &Store,
    cps: Option<&CheckpointStore>,
    batch: &[IngestRecord],
    cursors: &[StreamCursor],
    mut cp: Checkpoint,
) -> TelemetryResult<(crate::store::WriteReport, Checkpoint)> {
    let report = store.write_batch(batch)?;
    let mut changed = false;
    for c in cursors {
        changed |= advance(&mut cp, *c);
    }
    if changed && let Some(s) = cps {
        s.save(&cp)?;
    }
    Ok((report, cp))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::checkpoint::CHECKPOINT_FILE;
    use crate::clock::ManualClock;
    use crate::model::tests::{metric, proxy, security};
    use crate::query::{EventFilter, PageRequest, security_events};
    use crate::store::tests::DAY1;
    use vop_contracts::guest::{StreamPosition, StreamSource};

    fn setup(
        cfg: IngestConfig,
    ) -> (
        tempfile::TempDir,
        Arc<Store>,
        Arc<ManualClock>,
        IngestHandle,
        JoinHandle<()>,
    ) {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Arc::new(Store::open(tmp.path().join("telemetry")).expect("open"));
        let clock = Arc::new(ManualClock::new(UtcTimestamp(DAY1 + 10_000)));
        let cps = CheckpointStore::in_root(store.root());
        let (h, j) = spawn(store.clone(), clock.clone(), Some(cps), cfg).expect("spawn");
        (tmp, store, clock, h, j)
    }

    async fn wait_for(h: &IngestHandle, pred: impl Fn(&IngestStats) -> bool) -> IngestStats {
        for _ in 0..300 {
            let s = h.stats();
            if pred(&s) {
                return s;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        h.stats()
    }

    #[tokio::test]
    async fn flushes_on_interval() {
        let (_t, _s, _c, h, j) = setup(IngestConfig::default());
        for i in 0..5 {
            h.submit(TelemetryRecord::Proxy(proxy(&format!("t{i}"), DAY1 + i)))
                .await
                .expect("submit");
        }
        let s = wait_for(&h, |s| s.inserted == 5).await;
        assert_eq!(s.inserted, 5, "written within the 250 ms batch window");
        assert!(s.last_flush_at.is_some());
        assert_eq!(s.received, 5);
        h.shutdown().await.expect("shutdown");
        j.await.expect("join");
        assert!(matches!(
            h.submit(TelemetryRecord::Proxy(proxy("x", 1))).await,
            Err(TelemetryError::IngestClosed)
        ));
        assert!(h.flush().await.is_err());
        assert!(h.shutdown().await.is_err());
    }

    #[tokio::test]
    async fn flushes_on_batch_size_and_dedupes() {
        let cfg = IngestConfig {
            flush_interval: Duration::from_secs(3600),
            max_batch: 10,
            ..Default::default()
        };
        let (_t, _s, _c, h, _j) = setup(cfg);
        for i in 0..25 {
            h.submit(TelemetryRecord::Proxy(proxy(&format!("t{i}"), DAY1 + i)))
                .await
                .expect("submit");
        }
        let s = wait_for(&h, |s| s.inserted >= 20).await;
        assert_eq!(
            (s.inserted, s.batches),
            (20, 2),
            "two full batches, 5 still pending"
        );
        let ack = h.flush().await.expect("flush");
        assert_eq!(
            ack,
            FlushAck {
                written: 5,
                inserted: 5,
                duplicates: 0
            }
        );
        h.submit_many(vec![
            TelemetryRecord::Proxy(proxy("t1", DAY1 + 1)),
            TelemetryRecord::Proxy(proxy("t1", DAY1 + 1)),
        ])
        .await
        .expect("submit");
        let ack = h.flush().await.expect("flush");
        assert_eq!(
            ack.duplicates, 2,
            "collector duplicates are not new events (LOG-003)"
        );
        assert_eq!(h.stats().duplicates, 2);
        assert_eq!(h.flush().await.expect("empty"), FlushAck::default());
    }

    #[tokio::test]
    async fn freshness_and_ingest_stamping_and_redaction() {
        let (_t, store, clock, h, _j) = setup(IngestConfig::default());
        let now = clock.now().as_millis();
        let mut fast = security("eve:fast", now - 100);
        fast.ingest_ts = UtcTimestamp::EPOCH;
        fast.description = "GET https://e.com/x?token=abc".into();
        h.submit(TelemetryRecord::Security(fast)).await.expect("s");
        h.submit(TelemetryRecord::Security(security(
            "eve:slow",
            now - 20_000,
        )))
        .await
        .expect("s");
        h.submit(TelemetryRecord::Metric(metric("m", now - 1_000, Some(1.0))))
            .await
            .expect("s");
        h.flush().await.expect("flush");
        let f = h.stats().freshness.expect("freshness");
        assert_eq!(f.all.count, 3);
        assert_eq!(
            f.by_kind[&crate::model::RecordKind::Security].within_10s,
            Some(0.5)
        );
        assert_eq!(f.all.max_ms, Some(20_000));
        let page = security_events(
            &store,
            &EventFilter {
                text: Some("e.com".into()),
                ..Default::default()
            },
            &PageRequest::default(),
        )
        .expect("q");
        assert_eq!(page.events.len(), 1);
        assert_eq!(page.events[0].description, "GET https://e.com/x");
        assert_eq!(
            page.events[0].ingest_ts,
            UtcTimestamp(now),
            "unset ingest time is stamped"
        );
    }

    #[tokio::test]
    async fn checkpoint_commits_after_write_and_survives_restart() {
        let (tmp, store, clock, h, j) = setup(IngestConfig::default());
        let c1 = StreamCursor {
            source: StreamSource::EveNetwork,
            inode: 9,
            offset: 1234,
        };
        h.submit_stream(vec![TelemetryRecord::Security(security("eve:1", DAY1))], c1)
            .await
            .expect("s");
        h.submit_stream(
            vec![],
            StreamCursor {
                source: StreamSource::SquidAccess,
                inode: 2,
                offset: 50,
            },
        )
        .await
        .expect("s");
        h.flush().await.expect("flush");
        let cp = h.checkpoint();
        assert_eq!(
            cp.positions[&StreamSource::EveNetwork],
            StreamPosition {
                inode: 9,
                offset: 1234
            }
        );
        assert_eq!(cp.positions.len(), 2);
        h.shutdown().await.expect("stop");
        j.await.expect("join");
        assert!(tmp.path().join("telemetry").join(CHECKPOINT_FILE).exists());
        let (h2, _j2) = spawn(
            store.clone(),
            clock,
            Some(CheckpointStore::in_root(store.root())),
            IngestConfig::default(),
        )
        .expect("spawn");
        assert_eq!(h2.checkpoint(), cp, "resume position restored");
        assert!(format!("{h2:?}").contains("IngestHandle"));
    }

    #[tokio::test]
    async fn dropped_stream_rows_freeze_the_checkpoint_until_resync() {
        let (tmp, _store, _c, h, _j) = setup(IngestConfig {
            max_pending: 1,
            ..Default::default()
        });
        // A file where the year directory must go makes partition creation fail.
        let blocker = tmp.path().join("telemetry/2025");
        std::fs::write(&blocker, b"x").expect("block");
        let cur = StreamCursor {
            source: StreamSource::Filterlog,
            inode: 1,
            offset: 10,
        };
        let rows = || {
            vec![
                TelemetryRecord::Proxy(proxy("a", DAY1)),
                TelemetryRecord::Proxy(proxy("b", DAY1 + 1)),
            ]
        };
        h.submit_stream(rows(), cur).await.expect("s");
        assert!(h.flush().await.is_err());
        let s = h.stats();
        assert!(s.write_errors >= 1);
        assert_eq!(s.dropped, 1, "pending bounded by max_pending");
        assert!(s.stream_gap, "lost stream rows are reported");
        assert_eq!(s.dropped_since, Some(UtcTimestamp(DAY1)));
        // Positions received during the gap are not committed either.
        h.submit_stream(vec![], StreamCursor { offset: 20, ..cur })
            .await
            .expect("s");
        std::fs::remove_file(&blocker).expect("unblock");
        h.flush().await.expect("retry");
        assert_eq!(
            h.stats().inserted,
            1,
            "the retained row is written on retry"
        );
        assert!(
            h.checkpoint().positions.is_empty(),
            "the checkpoint never moves past the dropped row"
        );

        // The reader reconnects from the committed checkpoint and replays.
        h.stream_resynced().await.expect("resync");
        assert!(!h.stats().stream_gap, "the writer has acknowledged resync");
        assert_eq!(h.stats().dropped_since, None);
        h.submit_stream(rows(), cur).await.expect("s");
        let ack = h.flush().await.expect("flush");
        assert_eq!(
            (ack.inserted, ack.duplicates),
            (1, 1),
            "replay recovers the lost row"
        );
        let s = h.stats();
        assert!(!s.stream_gap);
        assert_eq!(s.dropped_since, None);
        assert_eq!(
            h.checkpoint().positions[&StreamSource::Filterlog],
            StreamPosition {
                inode: 1,
                offset: 10
            }
        );
    }

    #[tokio::test]
    async fn resync_reports_a_writer_lost_before_or_after_submission() {
        let (tx, mut rx) = mpsc::channel(1);
        let h = IngestHandle {
            tx,
            shared: Arc::new(Mutex::new(Shared::default())),
        };
        let (result, ()) = tokio::join!(h.stream_resynced(), async {
            let Some(Msg::StreamResynced(ack)) = rx.recv().await else {
                panic!("expected resync")
            };
            drop(ack);
        });
        assert!(matches!(result, Err(TelemetryError::IngestClosed)));
        drop(rx);
        assert!(matches!(
            h.stream_resynced().await,
            Err(TelemetryError::IngestClosed)
        ));
    }

    #[tokio::test]
    async fn dropped_bus_rows_keep_stream_positions() {
        let (tmp, _store, _c, h, _j) = setup(IngestConfig {
            max_pending: 1,
            ..Default::default()
        });
        let blocker = tmp.path().join("telemetry/2025");
        std::fs::write(&blocker, b"x").expect("block");
        h.submit_many(vec![
            TelemetryRecord::Proxy(proxy("bus1", DAY1)),
            TelemetryRecord::Proxy(proxy("bus2", DAY1 + 5)),
        ])
        .await
        .expect("s");
        let cur = StreamCursor {
            source: StreamSource::EveNetwork,
            inode: 4,
            offset: 99,
        };
        h.submit_stream(vec![], cur).await.expect("s");
        assert!(h.flush().await.is_err());
        let s = h.stats();
        assert_eq!(s.dropped, 1);
        assert!(!s.stream_gap);
        assert_eq!(
            s.dropped_since,
            Some(UtcTimestamp(DAY1)),
            "bus reconciliation start"
        );
        std::fs::remove_file(&blocker).expect("unblock");
        h.flush().await.expect("retry");
        assert_eq!(
            h.checkpoint().positions[&StreamSource::EveNetwork].offset,
            99
        );
    }

    #[tokio::test]
    async fn invalid_record_does_not_block_ingest() {
        let (_t, _store, clock, h, _j) = setup(IngestConfig::default());
        let now = clock.now().as_millis();
        let mut bad = security("eve:hostile", now);
        bad.source_ts = UtcTimestamp(i64::MAX);
        let mut future = security("eve:future", now);
        future.source_ts = UtcTimestamp(now + 30 * 86_400_000);
        h.submit_many(vec![
            TelemetryRecord::Proxy(proxy("ok1", now - 10)),
            TelemetryRecord::Security(bad),
            TelemetryRecord::Security(future),
            TelemetryRecord::Proxy(proxy("ok2", now - 5)),
        ])
        .await
        .expect("s");
        let ack = h.flush().await.expect("the batch is written");
        assert_eq!(ack.inserted, 2);
        let s = h.stats();
        assert_eq!((s.rejected, s.write_errors, s.dropped), (2, 0, 0));
        h.submit(TelemetryRecord::Proxy(proxy("ok3", now)))
            .await
            .expect("s");
        assert_eq!(h.flush().await.expect("next flush").inserted, 1);
    }

    #[tokio::test]
    async fn bus_consumer_forwards_and_counts_lag() {
        let (_t, _s, _c, h, _j) = setup(IngestConfig::default());
        let (tx, rx) = broadcast::channel(2);
        for i in 0..5 {
            tx.send(DomainEvent::ProxyTx(proxy(&format!("b{i}"), DAY1 + i)))
                .expect("send");
        }
        tx.send(DomainEvent::Resync(vop_domain::events::ResyncNotice {
            reason: "x".into(),
            skipped: None,
        }))
        .expect("send");
        let consumer = h.spawn_bus_consumer(rx);
        let s = wait_for(&h, |s| s.bus_lagged > 0 && s.received >= 1).await;
        assert!(s.bus_lagged >= 3);
        drop(tx);
        consumer.await.expect("consumer ends with the bus");
        let ack = h.flush().await.expect("flush");
        assert!(ack.written <= 2);
        assert!(
            !h.submit_event(&DomainEvent::Resync(vop_domain::events::ResyncNotice {
                reason: "y".into(),
                skipped: None
            }))
            .await
            .expect("e")
        );
    }

    #[tokio::test]
    async fn host_sampler_task_feeds_ingest() {
        let (_t, store, clock, h, _j) = setup(IngestConfig::default());
        let host = crate::metrics::tests::FakeHost::default();
        host.set("uptime", "10.0 1.0");
        let sampler =
            crate::metrics::HostSampler::new(host, "h", vec![], Duration::from_millis(10));
        let task = crate::metrics::spawn_host_sampler(
            sampler,
            h.clone(),
            clock.clone(),
            Duration::from_millis(10),
        );
        let s = wait_for(&h, |s| s.inserted >= 5).await;
        assert!(s.inserted >= 5);
        task.abort();
        let l = crate::metrics::latest(&store, "host.uptime", clock.now(), Duration::from_secs(5))
            .expect("latest");
        assert_eq!(l[0].value, Some(10.0));
    }
}
