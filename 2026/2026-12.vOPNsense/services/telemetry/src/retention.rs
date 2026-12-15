//! Requirements: LOG-001, AT-24
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42632d5f-df92-4652-8eed-086f39d0a7b5
//!
//! Retention (design 19): run hourly,
//!
//! 1. delete whole partitions older than the retention window (default
//!    30 days) and trim rows older than the window from the boundary day;
//! 2. then, while the telemetry storage (databases **including** WAL and
//!    shared-memory files, plus any other retained file; exports excluded)
//!    exceeds the ceiling (default 20 GiB), delete the oldest partition, or,
//!    when the oldest single day exceeds the ceiling by itself (or is the
//!    only day left), split it by deleting its oldest rows.
//!
//! A split frees pages with `PRAGMA incremental_vacuum` (partitions use
//! `auto_vacuum=INCREMENTAL`; no full VACUUM, so no doubled disk use) and
//! then truncates the WAL with a bounded retry while readers hold it. The
//! split day is measured by its **logical** size (pages in use); if an
//! active reader keeps the WAL from shrinking, the run stops instead of
//! deleting more rows and reports [`RetentionReport::reclaim_pending`]; the
//! next run reclaims the space. Only the split day's writer is locked;
//! ingest into other partitions continues.
//!
//! Time and size limits are enforced independently and jointly; the
//! [`RetentionReport`] states what was removed and the bytes reclaimed.
//! [`spawn_maintenance`] runs retention hourly and metric rollup more often.

use parking_lot::{Mutex, RwLock};
use serde::Serialize;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use vop_domain::config::TelemetryCfg;
use vop_domain::{Bytes, UtcTimestamp};

use crate::clock::Clock;
use crate::error::TelemetryResult;
use crate::metrics::{RollupReport, rollup};
use crate::partition::{DAY_MS, PartitionDay};
use crate::store::{PartitionUsage, Store};

/// Tables holding timestamped rows.
const TABLES: [&str; 5] = [
    "security_event",
    "proxy_tx",
    "op_event",
    "metric_1s",
    "metric_1m",
];

/// Upper bound on size-enforcement passes in one run.
const MAX_PASSES: usize = 10_000;

/// Configured limits (LOG-001).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct RetentionPolicy {
    /// Retention window in days.
    pub retention_days: u32,
    /// Storage ceiling.
    pub ceiling: Bytes,
}

impl From<&TelemetryCfg> for RetentionPolicy {
    fn from(c: &TelemetryCfg) -> Self {
        RetentionPolicy {
            retention_days: c.retention_days,
            ceiling: c.ceiling,
        }
    }
}

impl Default for RetentionPolicy {
    fn default() -> Self {
        RetentionPolicy::from(&TelemetryCfg::default())
    }
}

/// What a retention run did.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct RetentionReport {
    /// Run time.
    pub now: UtcTimestamp,
    /// Oldest retained timestamp.
    pub cutoff: UtcTimestamp,
    /// Partitions removed because they were older than the window.
    pub expired_partitions: Vec<String>,
    /// Rows removed from the boundary day by the window.
    pub rows_trimmed_by_time: u64,
    /// Partitions removed to satisfy the ceiling.
    pub size_partitions: Vec<String>,
    /// Rows removed by splitting a day to satisfy the ceiling.
    pub rows_trimmed_by_size: u64,
    /// Counted storage before the run.
    pub bytes_before: u64,
    /// Counted storage after the run.
    pub bytes_after: u64,
    /// Bytes reclaimed (`before - after`).
    pub deleted_bytes: u64,
    /// Ceiling applied.
    pub ceiling: u64,
    /// True if storage is still above the ceiling (only non-partition
    /// files remain, or space is pending reclaim).
    pub over_ceiling: bool,
    /// Rows were deleted to meet the ceiling but the files have not shrunk
    /// yet (a reader held the WAL); the next run reclaims the space.
    pub reclaim_pending: bool,
}

/// WAL checkpoint attempts after a split.
const CHECKPOINT_ATTEMPTS: u32 = 4;
/// First back-off between checkpoint attempts (doubles each time).
const CHECKPOINT_BACKOFF: Duration = Duration::from_millis(25);

/// `PRAGMA wal_checkpoint(TRUNCATE)` with bounded retries while readers
/// keep it busy. Returns whether it completed.
fn checkpoint_truncate(conn: &rusqlite::Connection) -> TelemetryResult<bool> {
    let mut wait = CHECKPOINT_BACKOFF;
    for attempt in 0..CHECKPOINT_ATTEMPTS {
        let busy: i64 = conn.query_row("PRAGMA wal_checkpoint(TRUNCATE)", [], |r| r.get(0))?;
        if busy == 0 {
            return Ok(true);
        }
        if attempt + 1 < CHECKPOINT_ATTEMPTS {
            std::thread::sleep(wait);
            wait *= 2;
        }
    }
    Ok(false)
}

/// Returns freed pages to the file system and truncates the WAL.
fn reclaim(conn: &rusqlite::Connection) -> TelemetryResult<bool> {
    let mode: i64 = conn.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?;
    if mode == 2 {
        // Frees one page per step: run it to completion.
        let mut stmt = conn.prepare("PRAGMA incremental_vacuum")?;
        let mut rows = stmt.query([])?;
        while rows.next()?.is_some() {}
    } else {
        // Partition from before auto_vacuum was enabled: convert once.
        conn.execute_batch("PRAGMA auto_vacuum=INCREMENTAL; VACUUM;")?;
    }
    checkpoint_truncate(conn)
}

/// Bytes of the pages in use by `day` (`(page_count - freelist_count) *
/// page_size`), independent of WAL or free pages not yet returned.
fn logical_bytes(store: &Store, day: PartitionDay) -> TelemetryResult<u64> {
    let v = store.with_writer(day, false, |conn| {
        let pages: i64 = conn.query_row("PRAGMA page_count", [], |r| r.get(0))?;
        let free: i64 = conn.query_row("PRAGMA freelist_count", [], |r| r.get(0))?;
        let size: i64 = conn.query_row("PRAGMA page_size", [], |r| r.get(0))?;
        Ok(u64::try_from((pages - free).max(0) * size).unwrap_or(0))
    })?;
    Ok(v.unwrap_or(0))
}

fn delete_fts_for(
    tx: &rusqlite::Transaction<'_>,
    table: &str,
    cond: &str,
    arg: i64,
) -> TelemetryResult<()> {
    let fts = format!("{table}_fts");
    let exists: i64 = tx.query_row(
        "SELECT count(*) FROM sqlite_master WHERE name = ?1",
        [&fts],
        |r| r.get(0),
    )?;
    if exists > 0 {
        tx.execute(
            &format!("DELETE FROM {fts} WHERE rowid IN (SELECT id FROM {table} WHERE {cond})"),
            [arg],
        )?;
    }
    Ok(())
}

/// Deletes rows with `ts {op} arg` from every table of `day`. With
/// `compact`, freed space is reclaimed afterwards. Returns the rows removed
/// and whether the WAL checkpoint completed.
fn delete_rows(
    store: &Store,
    day: PartitionDay,
    op: &str,
    arg: i64,
    compact: bool,
) -> TelemetryResult<(u64, bool)> {
    let removed = store.with_writer(day, false, |conn| {
        let tx = conn.transaction()?;
        let cond = format!("ts {op} ?1");
        let mut n = 0u64;
        for t in TABLES {
            if t == "security_event" || t == "op_event" {
                delete_fts_for(&tx, t, &cond, arg)?;
            }
            n += tx.execute(&format!("DELETE FROM {t} WHERE {cond}"), [arg])? as u64;
        }
        tx.commit()?;
        let done = if compact { reclaim(conn)? } else { true };
        Ok((n, done))
    })?;
    Ok(removed.unwrap_or((0, true)))
}

fn row_count(store: &Store, day: PartitionDay) -> TelemetryResult<u64> {
    let n = store.with_writer(day, false, |conn| {
        let mut n = 0i64;
        for t in TABLES {
            n += conn.query_row(&format!("SELECT count(*) FROM {t}"), [], |r| {
                r.get::<_, i64>(0)
            })?;
        }
        Ok(u64::try_from(n).unwrap_or(0))
    })?;
    Ok(n.unwrap_or(0))
}

/// Timestamp of the `n`-th oldest row (1-based) of `day`.
fn nth_oldest_ts(store: &Store, day: PartitionDay, n: u64) -> TelemetryResult<Option<i64>> {
    let union = TABLES
        .iter()
        .map(|t| format!("SELECT ts FROM {t}"))
        .collect::<Vec<_>>()
        .join(" UNION ALL ");
    let sql = format!("SELECT ts FROM ({union}) ORDER BY ts LIMIT 1 OFFSET ?1");
    let off = i64::try_from(n.saturating_sub(1)).unwrap_or(i64::MAX);
    let v = store.with_writer(day, false, |conn| {
        let mut stmt = conn.prepare(&sql)?;
        let mut rows = stmt.query([off])?;
        Ok(match rows.next()? {
            Some(r) => Some(r.get::<_, i64>(0)?),
            None => None,
        })
    })?;
    Ok(v.flatten())
}

/// Runs retention once.
pub fn run_retention(
    store: &Store,
    policy: &RetentionPolicy,
    now: UtcTimestamp,
) -> TelemetryResult<RetentionReport> {
    store.release_readers();
    let cutoff = UtcTimestamp(
        now.as_millis()
            .saturating_sub(i64::from(policy.retention_days) * DAY_MS),
    );
    store.set_floor(Some(cutoff));
    let ceiling = policy.ceiling.get();
    let bytes_before = store.usage()?.total();
    let mut report = RetentionReport {
        now,
        cutoff,
        expired_partitions: Vec::new(),
        rows_trimmed_by_time: 0,
        size_partitions: Vec::new(),
        rows_trimmed_by_size: 0,
        bytes_before,
        bytes_after: bytes_before,
        deleted_bytes: 0,
        ceiling,
        over_ceiling: false,
        reclaim_pending: false,
    };

    // 1. Time window.
    for day in store.partitions() {
        if day.end() <= cutoff {
            store.drop_partition(day)?;
            report.expired_partitions.push(day.to_string());
        } else if day.start() < cutoff {
            report.rows_trimmed_by_time +=
                delete_rows(store, day, "<", cutoff.as_millis(), false)?.0;
        }
    }

    // 2. Size ceiling. A day split in this run whose WAL could not be
    // truncated (an active reader) counts with its logical size, so the
    // loop does not delete more rows than needed.
    let mut split: HashMap<PartitionDay, u64> = HashMap::new();
    for _ in 0..MAX_PASSES {
        let usage = store.usage()?;
        let effective = |p: &PartitionUsage| split.get(&p.day).copied().unwrap_or(p.bytes);
        let total = usage.other_bytes + usage.partitions.iter().map(effective).sum::<u64>();
        if total <= ceiling {
            break;
        }
        let Some(oldest) = usage.partitions.first().copied() else {
            break;
        };
        let oldest_bytes = effective(&oldest);
        if usage.partitions.len() > 1 && oldest_bytes <= ceiling {
            store.drop_partition(oldest.day)?;
            split.remove(&oldest.day);
            report.size_partitions.push(oldest.day.to_string());
            continue;
        }
        // Split the oldest day by rows, sized on its logical bytes.
        let rows = row_count(store, oldest.day)?;
        if rows == 0 {
            store.drop_partition(oldest.day)?;
            split.remove(&oldest.day);
            report.size_partitions.push(oldest.day.to_string());
            continue;
        }
        let logical = logical_bytes(store, oldest.day)?.max(1);
        let others = total - oldest_bytes;
        let excess = (others + logical).saturating_sub(ceiling) as f64;
        let frac = (excess / logical as f64 + 0.05).min(1.0);
        let n = ((rows as f64) * frac).ceil().max(1.0) as u64;
        match nth_oldest_ts(store, oldest.day, n.min(rows))? {
            Some(ts) => {
                let (removed, reclaimed) = delete_rows(store, oldest.day, "<=", ts, true)?;
                report.rows_trimmed_by_size += removed;
                if reclaimed {
                    split.remove(&oldest.day);
                } else {
                    // The WAL is held by a reader: count what is in use.
                    split.insert(oldest.day, logical_bytes(store, oldest.day)?);
                }
            }
            None => {
                store.drop_partition(oldest.day)?;
                split.remove(&oldest.day);
                report.size_partitions.push(oldest.day.to_string());
            }
        }
    }
    report.bytes_after = store.usage()?.total();
    report.over_ceiling = report.bytes_after > ceiling;
    report.reclaim_pending = report.over_ceiling && !split.is_empty();
    report.deleted_bytes = report.bytes_before.saturating_sub(report.bytes_after);
    tracing::info!(
        expired = report.expired_partitions.len(),
        size_dropped = report.size_partitions.len(),
        rows_by_size = report.rows_trimmed_by_size,
        deleted_bytes = report.deleted_bytes,
        "telemetry retention run"
    );
    Ok(report)
}

/// Last results of the maintenance task.
#[derive(Debug, Clone, Default)]
pub struct MaintenanceStatus {
    /// Last retention report.
    pub retention: Option<RetentionReport>,
    /// Last rollup.
    pub rollup: Option<RollupReport>,
    /// Last error text.
    pub last_error: Option<String>,
}

/// Maintenance cadence.
#[derive(Debug, Clone, Copy)]
pub struct MaintenanceSchedule {
    /// Metric rollup interval.
    pub rollup_every: Duration,
    /// Retention interval (hourly).
    pub retention_every: Duration,
}

impl Default for MaintenanceSchedule {
    fn default() -> Self {
        MaintenanceSchedule {
            rollup_every: Duration::from_secs(300),
            retention_every: Duration::from_secs(3600),
        }
    }
}

/// Spawns the maintenance task: rollup every `rollup_every`, retention
/// every `retention_every` (the first tick runs both immediately). The
/// policy is re-read on every run, so configuration changes apply without a
/// restart.
pub fn spawn_maintenance(
    store: Arc<Store>,
    policy: Arc<RwLock<RetentionPolicy>>,
    clock: Arc<dyn Clock>,
    schedule: MaintenanceSchedule,
) -> (JoinHandle<()>, Arc<Mutex<MaintenanceStatus>>) {
    let status = Arc::new(Mutex::new(MaintenanceStatus::default()));
    let st = status.clone();
    let join = tokio::spawn(async move {
        let mut tick = tokio::time::interval(schedule.rollup_every);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut last_retention: Option<tokio::time::Instant> = None;
        loop {
            tick.tick().await;
            let due = last_retention.is_none_or(|t| t.elapsed() >= schedule.retention_every);
            if due {
                last_retention = Some(tokio::time::Instant::now());
            }
            let (s, p, c) = (store.clone(), *policy.read(), clock.clone());
            let res = tokio::task::spawn_blocking(move || {
                let now = c.now();
                let r = rollup(&s, now)?;
                let ret = if due {
                    Some(run_retention(&s, &p, now)?)
                } else {
                    None
                };
                Ok::<_, crate::error::TelemetryError>((r, ret))
            })
            .await;
            let mut g = st.lock();
            match res {
                Ok(Ok((r, ret))) => {
                    g.rollup = Some(r);
                    if ret.is_some() {
                        g.retention = ret;
                    }
                    g.last_error = None;
                }
                Ok(Err(e)) => {
                    tracing::warn!(error = %e, "telemetry maintenance failed");
                    g.last_error = Some(e.to_string());
                }
                Err(e) => g.last_error = Some(e.to_string()),
            }
        }
    });
    (join, status)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::ManualClock;
    use crate::model::TelemetryRecord;
    use crate::model::tests::{metric, proxy, security};
    use crate::store::tests::{DAY1, rec};

    /// Writes `per_day` proxy rows (with padded URLs) and one security
    /// event per day for `days` days starting at DAY1.
    fn fill(store: &Store, days: i64, per_day: i64, pad: usize) {
        for d in 0..days {
            let mut b = Vec::new();
            for i in 0..per_day {
                let ts = DAY1 + d * DAY_MS + i * (DAY_MS / per_day.max(1));
                let mut p = proxy(&format!("d{d}-{i}"), ts);
                p.sanitized_url = format!("https://example.com/{}", "x".repeat(pad));
                b.push(rec(TelemetryRecord::Proxy(p)));
            }
            b.push(rec(TelemetryRecord::Security(security(
                &format!("eve:{d}"),
                DAY1 + d * DAY_MS + 1,
            ))));
            b.push(rec(TelemetryRecord::Metric(metric(
                "m",
                DAY1 + d * DAY_MS + 2,
                Some(1.0),
            ))));
            store.write_batch(&b).expect("w");
        }
    }

    fn huge() -> Bytes {
        Bytes(u64::MAX / 2)
    }

    #[test]
    fn time_window_only() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path()).expect("open");
        fill(&store, 40, 2, 10);
        assert_eq!(store.partitions().len(), 40);
        // now = day 40, 12:00 → cutoff = day 10, 12:00.
        let now = UtcTimestamp(DAY1 + 40 * DAY_MS + DAY_MS / 2);
        let r = run_retention(
            &store,
            &RetentionPolicy {
                retention_days: 30,
                ceiling: huge(),
            },
            now,
        )
        .expect("ret");
        assert_eq!(r.expired_partitions.len(), 10);
        assert_eq!(store.partitions().len(), 30);
        // Day 10 keeps only rows at/after 12:00: the 12:00 proxy row.
        assert_eq!(r.rows_trimmed_by_time, 3);
        assert!(r.size_partitions.is_empty());
        assert!(r.deleted_bytes > 0);
        assert!(!r.over_ceiling);
        // Old records can no longer be stored.
        let w = store
            .write_batch(&[rec(TelemetryRecord::Proxy(proxy("late", DAY1)))])
            .expect("w");
        assert_eq!(w.expired(), 1);
        // Configured override: 7 days.
        let r = run_retention(
            &store,
            &RetentionPolicy {
                retention_days: 7,
                ceiling: huge(),
            },
            now,
        )
        .expect("ret");
        assert_eq!(r.expired_partitions.len(), 23);
        assert_eq!(store.partitions().len(), 7);
        assert_eq!(RetentionPolicy::default().retention_days, 30);
        assert_eq!(RetentionPolicy::default().ceiling, Bytes(21_474_836_480));
    }

    #[test]
    fn size_ceiling_only_and_jointly() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path()).expect("open");
        fill(&store, 6, 300, 400);
        let usage = store.usage().expect("u");
        let per_day = usage.partitions[0].bytes;
        assert!(
            per_day > 100_000,
            "fixture generates real data ({per_day} bytes)"
        );
        let total = usage.total();
        // Ceiling allows a bit more than 3.5 days: the oldest days go.
        let ceiling = per_day * 7 / 2;
        let now = UtcTimestamp(DAY1 + 6 * DAY_MS);
        let r = run_retention(
            &store,
            &RetentionPolicy {
                retention_days: 3650,
                ceiling: Bytes(ceiling),
            },
            now,
        )
        .expect("ret");
        assert!(r.expired_partitions.is_empty(), "time limit not reached");
        assert!(r.bytes_after <= ceiling, "{} > {ceiling}", r.bytes_after);
        assert_eq!(r.bytes_before, total);
        assert_eq!(r.deleted_bytes, total - r.bytes_after);
        assert!(r.size_partitions.len() >= 2);
        let remaining = store.partitions();
        assert_eq!(
            remaining.last().map(|d| d.start().as_millis()),
            Some(DAY1 + 5 * DAY_MS),
            "newest day kept"
        );
        assert_eq!(r.size_partitions[0], "2025-12-13");

        // Jointly: 3-day window plus a ceiling that forces a further drop.
        let ceiling2 = store
            .partitions()
            .iter()
            .map(|d| store.partition_bytes(*d))
            .max()
            .unwrap_or(0)
            * 3
            / 2;
        let now = UtcTimestamp(DAY1 + 7 * DAY_MS);
        let r = run_retention(
            &store,
            &RetentionPolicy {
                retention_days: 3,
                ceiling: Bytes(ceiling2),
            },
            now,
        )
        .expect("ret");
        assert!(!r.expired_partitions.is_empty());
        assert!(r.bytes_after <= ceiling2);
        assert!(
            store
                .partitions()
                .iter()
                .all(|d| d.end() > UtcTimestamp(DAY1 + 4 * DAY_MS))
        );
    }

    #[test]
    fn single_day_over_ceiling_is_split_by_rows() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path()).expect("open");
        fill(&store, 1, 2000, 400);
        let before = store.usage().expect("u").total();
        let ceiling = before / 3;
        let now = UtcTimestamp(DAY1 + DAY_MS);
        let r = run_retention(
            &store,
            &RetentionPolicy {
                retention_days: 30,
                ceiling: Bytes(ceiling),
            },
            now,
        )
        .expect("ret");
        assert!(r.rows_trimmed_by_size > 0);
        assert!(r.bytes_after <= ceiling, "{} > {ceiling}", r.bytes_after);
        assert_eq!(store.partitions().len(), 1, "the day is split, not dropped");
        // The newest rows survive.
        let day = store.partitions()[0];
        let newest: i64 = store
            .with_reader(day, |c| {
                Ok(c.query_row("SELECT max(ts) FROM proxy_tx", [], |r| r.get(0))?)
            })
            .expect("r")
            .expect("e");
        assert_eq!(newest, DAY1 + 1999 * (DAY_MS / 2000));
        let oldest: i64 = store
            .with_reader(day, |c| {
                Ok(c.query_row("SELECT min(ts) FROM proxy_tx", [], |r| r.get(0))?)
            })
            .expect("r")
            .expect("e");
        assert!(oldest > DAY1);
        // Ceiling below an empty database: everything goes.
        let r = run_retention(
            &store,
            &RetentionPolicy {
                retention_days: 30,
                ceiling: Bytes(10),
            },
            now,
        )
        .expect("ret");
        assert!(store.partitions().is_empty());
        assert!(!r.over_ceiling);
        // Only non-partition files left above the ceiling.
        std::fs::write(tmp.path().join("stray.bin"), vec![0u8; 100]).expect("w");
        let r = run_retention(
            &store,
            &RetentionPolicy {
                retention_days: 30,
                ceiling: Bytes(10),
            },
            now,
        )
        .expect("ret");
        assert!(r.over_ceiling);
    }

    fn proxy_rows(store: &Store, day: PartitionDay) -> i64 {
        store
            .with_reader(day, |c| {
                Ok(c.query_row("SELECT count(*) FROM proxy_tx", [], |r| r.get(0))?)
            })
            .expect("r")
            .expect("e")
    }

    #[test]
    fn split_with_active_reader_does_not_over_delete() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open_with(
            tmp.path(),
            crate::store::StoreConfig {
                busy_timeout: Duration::from_millis(20),
                ..Default::default()
            },
        )
        .expect("open");
        fill(&store, 1, 2000, 400);
        let day = store.partitions()[0];
        // Checkpoint so the WAL is empty and the db file holds the data.
        store
            .with_writer(day, false, |c| checkpoint_truncate(c))
            .expect("w");
        let before = store.usage().expect("u").total();
        let ceiling = before * 2 / 3;
        let policy = RetentionPolicy {
            retention_days: 30,
            ceiling: Bytes(ceiling),
        };
        let now = UtcTimestamp(DAY1 + DAY_MS);

        // A GUI/SSE reader holds a snapshot during the split.
        let reader = rusqlite::Connection::open(day.db_path(tmp.path())).expect("reader");
        reader.execute_batch("BEGIN").expect("begin");
        let n: i64 = reader
            .query_row("SELECT count(*) FROM proxy_tx", [], |r| r.get(0))
            .expect("snapshot");
        assert_eq!(n, 2000);
        let r = run_retention(&store, &policy, now).expect("ret");
        let kept = proxy_rows(&store, day);
        assert!(
            kept >= 1000,
            "about a third is enough to meet the ceiling, kept {kept}"
        );
        assert_eq!(store.partitions().len(), 1);
        assert!(r.reclaim_pending, "{r:?}");
        assert!(r.over_ceiling);

        // Reader gone: the next run reclaims without trimming much more.
        reader.execute_batch("COMMIT").expect("commit");
        drop(reader);
        let r2 = run_retention(&store, &policy, now).expect("ret");
        assert!(r2.bytes_after <= ceiling, "{r2:?}");
        assert!(!r2.reclaim_pending);
        assert!(proxy_rows(&store, day) >= kept - 200, "{r2:?}");
    }

    #[test]
    fn legacy_partition_without_auto_vacuum_is_compacted() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path()).expect("open");
        fill(&store, 1, 1000, 400);
        let day = store.partitions()[0];
        store
            .with_writer(day, false, |c| {
                c.execute_batch("PRAGMA auto_vacuum=NONE; VACUUM;")?;
                checkpoint_truncate(c)
            })
            .expect("w");
        let mode = |s: &Store| -> i64 {
            s.with_writer(day, false, |c| {
                Ok(c.query_row("PRAGMA auto_vacuum", [], |r| r.get(0))?)
            })
            .expect("w")
            .expect("e")
        };
        assert_eq!(mode(&store), 0);
        let before = store.usage().expect("u").total();
        let ceiling = before / 2;
        let r = run_retention(
            &store,
            &RetentionPolicy {
                retention_days: 30,
                ceiling: Bytes(ceiling),
            },
            UtcTimestamp(DAY1 + DAY_MS),
        )
        .expect("ret");
        assert!(r.bytes_after <= ceiling, "{r:?}");
        assert!(proxy_rows(&store, day) > 0);
        assert_eq!(mode(&store), 2, "converted to incremental auto-vacuum");
    }

    #[tokio::test]
    async fn maintenance_task_runs() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Arc::new(Store::open(tmp.path()).expect("open"));
        fill(&store, 3, 1, 1);
        let clock = Arc::new(ManualClock::new(UtcTimestamp(DAY1 + 3 * DAY_MS)));
        let policy = Arc::new(RwLock::new(RetentionPolicy {
            retention_days: 1,
            ceiling: huge(),
        }));
        let (join, status) = spawn_maintenance(
            store.clone(),
            policy,
            clock,
            MaintenanceSchedule {
                rollup_every: Duration::from_millis(20),
                retention_every: Duration::from_secs(3600),
            },
        );
        for _ in 0..200 {
            if status.lock().retention.is_some() && status.lock().rollup.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        join.abort();
        let s = status.lock().clone();
        assert!(s.last_error.is_none());
        assert_eq!(s.retention.map(|r| r.expired_partitions.len()), Some(2));
        assert_eq!(store.partitions().len(), 1);
    }
}
