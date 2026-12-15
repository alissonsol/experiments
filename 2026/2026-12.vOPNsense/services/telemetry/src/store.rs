//! Requirements: LOG-001, LOG-003, FLT-001, PXY-003, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42eda3a2-5f33-4e2f-9e6b-87b651b5d811
//!
//! Daily-partitioned SQLite telemetry store (design 19).
//!
//! * One WAL-mode database per UTC day: `telemetry/YYYY/MM/DD.db`, holding
//!   `security_event`, `proxy_tx`, `op_event`, `metric_1s` and `metric_1m`
//!   ([`SCHEMA`]), plus FTS5 tables for descriptions when the linked SQLite
//!   has FTS5 ([`Store::fts_enabled`]; otherwise searches use `LIKE`).
//! * A unique index on `(source, source_event_id)` rejects duplicates
//!   (LOG-003); writes use `INSERT OR IGNORE` and report each row's fate.
//! * Partitions are opened lazily. Each partition has its own writer
//!   connection behind its own lock (used by the ingest writer task, rollup
//!   and retention), so maintenance of an old day never blocks writes to
//!   today's partition. Queries check out connections from a per-partition
//!   read pool, so readers never wait for the writer (WAL).
//! * Every record is validated on its own: a record whose source timestamp
//!   cannot be represented, or lies more than
//!   [`StoreConfig::max_future_skew`] after its ingest time, is
//!   [`WriteOutcome::Rejected`] without affecting the rest of the batch.
//! * Metric samples stay deduplicated after rollup: each `metric_1m` row
//!   keeps a per-second `seen_mask`, and a sample whose second is already
//!   in a rolled minute is a [`WriteOutcome::Duplicate`].

use parking_lot::{Mutex, RwLock};
use rusqlite::{Connection, OpenFlags, OptionalExtension, params};
use std::collections::{BTreeSet, HashMap};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use vop_domain::UtcTimestamp;

use crate::error::{TelemetryError, TelemetryResult};
use crate::model::{IngestRecord, TelemetryRecord, enum_name, labels_json, severity_rank};
use crate::partition::PartitionDay;

/// Partition schema (tables and indexes, without FTS).
pub const SCHEMA: &str = include_str!("schema.sql");

/// FTS5 tables created when available.
pub const FTS_SCHEMA: &str = "CREATE VIRTUAL TABLE IF NOT EXISTS security_event_fts USING fts5(description, rule);\n\
     CREATE VIRTUAL TABLE IF NOT EXISTS op_event_fts USING fts5(description);";

/// Name of the export directory below the telemetry root; exported copies
/// are accounted separately (LOG-001) and never counted or deleted by
/// retention.
pub const EXPORTS_DIR: &str = "exports";

/// Store tuning.
#[derive(Debug, Clone)]
pub struct StoreConfig {
    /// Idle read connections kept per partition.
    pub readers_per_partition: usize,
    /// SQLite busy timeout.
    pub busy_timeout: Duration,
    /// Force the `LIKE` fallback even if FTS5 is available (tests).
    pub disable_fts: bool,
    /// Maximum amount a record's source timestamp may lie after its ingest
    /// time; later records are rejected (a guest clock running ahead or a
    /// forged timestamp would otherwise create partitions that retention
    /// removes last).
    pub max_future_skew: Duration,
}

impl Default for StoreConfig {
    fn default() -> Self {
        StoreConfig {
            readers_per_partition: 4,
            busy_timeout: Duration::from_secs(5),
            disable_fts: false,
            max_future_skew: Duration::from_secs(24 * 3600),
        }
    }
}

/// What happened to one record of a batch.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteOutcome {
    /// Stored.
    Inserted,
    /// Rejected by the dedupe index.
    Duplicate,
    /// Older than the retention floor; not stored.
    Expired,
    /// Invalid source timestamp (outside the calendar range, or more than
    /// [`StoreConfig::max_future_skew`] after the ingest time); not stored.
    Rejected,
}

/// Result of [`Store::write_batch`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteReport {
    /// Per input record, in order.
    pub outcomes: Vec<WriteOutcome>,
}

impl WriteReport {
    fn count(&self, o: WriteOutcome) -> usize {
        self.outcomes.iter().filter(|x| **x == o).count()
    }
    /// Stored records.
    pub fn inserted(&self) -> usize {
        self.count(WriteOutcome::Inserted)
    }
    /// Duplicates.
    pub fn duplicates(&self) -> usize {
        self.count(WriteOutcome::Duplicate)
    }
    /// Records older than the retention floor.
    pub fn expired(&self) -> usize {
        self.count(WriteOutcome::Expired)
    }
    /// Records rejected for an invalid timestamp.
    pub fn rejected(&self) -> usize {
        self.count(WriteOutcome::Rejected)
    }
}

/// Writer state of one partition. `retired` is set when the partition is
/// dropped; a caller that obtained the slot before must look it up again.
#[derive(Debug, Default)]
struct WriterSlot {
    conn: Option<Connection>,
    retired: bool,
}

type SlotRef = Arc<Mutex<WriterSlot>>;

/// Size of one partition on disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PartitionUsage {
    /// Day.
    pub day: PartitionDay,
    /// Bytes of `DD.db` + `-wal` + `-shm`.
    pub bytes: u64,
}

/// Telemetry storage use (LOG-001: retained telemetry including its
/// persistent overhead; exports excluded).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct StorageUsage {
    /// Partitions, oldest first.
    pub partitions: Vec<PartitionUsage>,
    /// Other retained files (checkpoint, stray files), excluding exports.
    pub other_bytes: u64,
}

impl StorageUsage {
    /// Total counted bytes.
    pub fn total(&self) -> u64 {
        self.partitions.iter().map(|p| p.bytes).sum::<u64>() + self.other_bytes
    }
}

/// The partitioned store. All methods take `&self`; share it in an `Arc`.
#[derive(Debug)]
pub struct Store {
    root: PathBuf,
    cfg: StoreConfig,
    fts: bool,
    known: RwLock<BTreeSet<PartitionDay>>,
    writers: Mutex<HashMap<PartitionDay, SlotRef>>,
    readers: Mutex<HashMap<PartitionDay, Vec<Connection>>>,
    floor: RwLock<Option<UtcTimestamp>>,
}

/// True if the linked SQLite supports FTS5.
pub fn fts5_available() -> bool {
    Connection::open_in_memory()
        .and_then(|c| c.execute_batch("CREATE VIRTUAL TABLE t USING fts5(x);"))
        .is_ok()
}

impl Store {
    /// Opens (creating if needed) the telemetry root and scans existing
    /// partitions. No partition database is opened yet.
    pub fn open(root: impl Into<PathBuf>) -> TelemetryResult<Self> {
        Self::open_with(root, StoreConfig::default())
    }

    /// [`Store::open`] with explicit tuning.
    pub fn open_with(root: impl Into<PathBuf>, cfg: StoreConfig) -> TelemetryResult<Self> {
        let root = root.into();
        std::fs::create_dir_all(&root).map_err(|e| TelemetryError::io(&root, e))?;
        let fts = !cfg.disable_fts && fts5_available();
        if !fts {
            tracing::warn!(
                "SQLite FTS5 unavailable or disabled; telemetry text search falls back to LIKE"
            );
        }
        let known = PartitionDay::scan(&root)?.into_iter().collect();
        Ok(Store {
            root,
            cfg,
            fts,
            known: RwLock::new(known),
            writers: Mutex::new(HashMap::new()),
            readers: Mutex::new(HashMap::new()),
            floor: RwLock::new(None),
        })
    }

    /// Telemetry root directory.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Whether FTS5 full-text search is used.
    pub fn fts_enabled(&self) -> bool {
        self.fts
    }

    /// Existing partitions, oldest first.
    pub fn partitions(&self) -> Vec<PartitionDay> {
        self.known.read().iter().copied().collect()
    }

    /// Existing partitions overlapping `[from, to)` (open bounds allowed).
    pub fn partitions_between(
        &self,
        from: Option<UtcTimestamp>,
        to: Option<UtcTimestamp>,
    ) -> Vec<PartitionDay> {
        self.known
            .read()
            .iter()
            .copied()
            .filter(|d| from.is_none_or(|f| d.end() > f) && to.is_none_or(|t| d.start() < t))
            .collect()
    }

    /// Sets the retention floor: records whose source timestamp is older
    /// are not stored (they would be deleted at the next retention run).
    pub fn set_floor(&self, floor: Option<UtcTimestamp>) {
        *self.floor.write() = floor;
    }

    /// Current retention floor.
    pub fn floor(&self) -> Option<UtcTimestamp> {
        *self.floor.read()
    }

    fn open_conn(&self, path: &Path, create: bool) -> TelemetryResult<Connection> {
        let mut flags = OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX;
        if create {
            flags |= OpenFlags::SQLITE_OPEN_CREATE;
        }
        let conn = Connection::open_with_flags(path, flags)?;
        conn.busy_timeout(self.cfg.busy_timeout)?;
        Ok(conn)
    }

    fn open_writer(&self, day: PartitionDay) -> TelemetryResult<Connection> {
        let path = day.db_path(&self.root);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(|e| TelemetryError::io(parent, e))?;
        }
        let conn = self.open_conn(&path, true)?;
        // Must precede the first table: lets retention return freed pages
        // to the file system without a full VACUUM.
        conn.execute_batch("PRAGMA auto_vacuum=INCREMENTAL;")?;
        let mode: String = conn.query_row("PRAGMA journal_mode=WAL", [], |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            tracing::warn!(partition = %day, mode, "telemetry partition not in WAL mode");
        }
        conn.execute_batch("PRAGMA synchronous=NORMAL; PRAGMA journal_size_limit=67108864;")?;
        conn.execute_batch(SCHEMA)?;
        migrate(&conn)?;
        if self.fts {
            conn.execute_batch(FTS_SCHEMA)?;
        }
        self.known.write().insert(day);
        Ok(conn)
    }

    /// Runs `f` with the writer connection of `day`. With `create = false`
    /// a missing partition gives `Ok(None)`. Only `day` is locked while `f`
    /// runs; other partitions stay writable.
    pub fn with_writer<T>(
        &self,
        day: PartitionDay,
        create: bool,
        f: impl FnOnce(&mut Connection) -> TelemetryResult<T>,
    ) -> TelemetryResult<Option<T>> {
        loop {
            let slot = self.writers.lock().entry(day).or_default().clone();
            let mut g = slot.lock();
            if g.retired {
                // Dropped meanwhile; the map no longer holds this slot.
                continue;
            }
            if g.conn.is_none() {
                if !create && !day.db_path(&self.root).exists() {
                    // Do not keep an empty slot for a missing day. Anyone
                    // waiting on it retries and finds the map entry gone.
                    g.retired = true;
                    let mut writers = self.writers.lock();
                    if writers.get(&day).is_some_and(|cur| Arc::ptr_eq(cur, &slot)) {
                        writers.remove(&day);
                    }
                    return Ok(None);
                }
                g.conn = Some(self.open_writer(day)?);
            }
            return match g.conn.as_mut() {
                Some(conn) => f(conn).map(Some),
                None => Ok(None),
            };
        }
    }

    /// Runs `f` with a pooled read connection of `day`; `Ok(None)` if the
    /// partition does not exist. Readers never create a database file.
    pub fn with_reader<T>(
        &self,
        day: PartitionDay,
        f: impl FnOnce(&Connection) -> TelemetryResult<T>,
    ) -> TelemetryResult<Option<T>> {
        let pooled = self.readers.lock().get_mut(&day).and_then(Vec::pop);
        let conn = match pooled {
            Some(c) => c,
            None => match self.open_conn(&day.db_path(&self.root), false) {
                Ok(c) => {
                    c.execute_batch("PRAGMA query_only=ON;")?;
                    c
                }
                Err(TelemetryError::Sqlite(e))
                    if e.sqlite_error_code() == Some(rusqlite::ErrorCode::CannotOpen) =>
                {
                    return Ok(None);
                }
                Err(e) => return Err(e),
            },
        };
        let out = f(&conn);
        if self.known.read().contains(&day) {
            let mut readers = self.readers.lock();
            let pool = readers.entry(day).or_default();
            if pool.len() < self.cfg.readers_per_partition {
                pool.push(conn);
            }
        }
        out.map(Some)
    }

    /// Validates one record's timestamp; `None` if it must be rejected.
    fn partition_for(&self, item: &IngestRecord) -> Option<PartitionDay> {
        let ts = item.record.source_ts();
        let skew = i64::try_from(self.cfg.max_future_skew.as_millis()).unwrap_or(i64::MAX);
        if ts.as_millis() > item.ingest_ts.as_millis().saturating_add(skew) {
            return None;
        }
        PartitionDay::of(ts).ok()
    }

    /// Writes a batch in one transaction per partition. Duplicates (same
    /// dedupe key) are ignored, also within the batch. Records with an
    /// invalid timestamp are [`WriteOutcome::Rejected`] individually; an
    /// error is returned only for storage failures.
    pub fn write_batch(&self, items: &[IngestRecord]) -> TelemetryResult<WriteReport> {
        let floor = self.floor();
        let mut outcomes = vec![WriteOutcome::Expired; items.len()];
        let mut by_day: std::collections::BTreeMap<PartitionDay, Vec<usize>> = Default::default();
        for (i, item) in items.iter().enumerate() {
            let ts = item.record.source_ts();
            if floor.is_some_and(|f| ts < f) {
                continue;
            }
            match self.partition_for(item) {
                Some(day) => by_day.entry(day).or_default().push(i),
                None => outcomes[i] = WriteOutcome::Rejected,
            }
        }
        let fts = self.fts;
        for (day, idxs) in by_day {
            self.with_writer(day, true, |conn| {
                let tx = conn.transaction()?;
                for &i in &idxs {
                    let inserted = insert_record(&tx, &items[i], fts)?;
                    outcomes[i] = if inserted {
                        WriteOutcome::Inserted
                    } else {
                        WriteOutcome::Duplicate
                    };
                }
                tx.commit()?;
                Ok(())
            })?;
        }
        Ok(WriteReport { outcomes })
    }

    /// Bytes used by one partition (db + wal + shm; missing files count 0).
    pub fn partition_bytes(&self, day: PartitionDay) -> u64 {
        day.files(&self.root)
            .iter()
            .map(|p| std::fs::metadata(p).map(|m| m.len()).unwrap_or(0))
            .sum()
    }

    /// Storage use of the telemetry root, excluding [`EXPORTS_DIR`].
    pub fn usage(&self) -> TelemetryResult<StorageUsage> {
        let partitions: Vec<PartitionUsage> = self
            .partitions()
            .into_iter()
            .map(|day| PartitionUsage {
                day,
                bytes: self.partition_bytes(day),
            })
            .collect();
        let total_all = dir_size(&self.root, Some(&self.root.join(EXPORTS_DIR)))?;
        let part_sum: u64 = partitions.iter().map(|p| p.bytes).sum();
        Ok(StorageUsage {
            partitions,
            other_bytes: total_all.saturating_sub(part_sum),
        })
    }

    /// Closes every connection of `day` and deletes its files. Returns the
    /// bytes freed. Waits for a running operation on `day`'s writer; other
    /// partitions are not blocked except during the final file removal.
    pub fn drop_partition(&self, day: PartitionDay) -> TelemetryResult<u64> {
        let slot = self.writers.lock().get(&day).cloned();
        let mut guard = slot.as_ref().map(|s| s.lock());
        let bytes = self.partition_bytes(day);
        if let Some(g) = guard.as_mut() {
            g.retired = true;
            g.conn = None;
        }
        // Under the map lock no new slot for `day` can be created while the
        // files go away.
        let mut writers = self.writers.lock();
        if let Some(s) = &slot
            && writers.get(&day).is_some_and(|cur| Arc::ptr_eq(cur, s))
        {
            writers.remove(&day);
        }
        self.readers.lock().remove(&day);
        self.known.write().remove(&day);
        for f in day.files(&self.root) {
            match std::fs::remove_file(&f) {
                Ok(()) => {}
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(TelemetryError::io(&f, e)),
            }
        }
        // Remove now-empty month and year directories (best effort).
        if let Some(month) = day.db_path(&self.root).parent() {
            let _ = std::fs::remove_dir(month);
            if let Some(year) = month.parent() {
                let _ = std::fs::remove_dir(year);
            }
        }
        drop(writers);
        drop(guard);
        Ok(bytes)
    }

    /// Releases idle read connections (e.g. before measuring sizes).
    pub fn release_readers(&self) {
        self.readers.lock().clear();
    }
}

fn dir_size(dir: &Path, exclude: Option<&Path>) -> TelemetryResult<u64> {
    let mut total = 0;
    let rd = match std::fs::read_dir(dir) {
        Ok(r) => r,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(TelemetryError::io(dir, e)),
    };
    for entry in rd {
        let entry = entry.map_err(|e| TelemetryError::io(dir, e))?;
        let path = entry.path();
        if exclude.is_some_and(|x| x == path) {
            continue;
        }
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(_) => continue,
        };
        if meta.is_dir() {
            total += dir_size(&path, None)?;
        } else {
            total += meta.len();
        }
    }
    Ok(total)
}

/// Brings a partition created by an earlier schema up to date.
fn migrate(conn: &Connection) -> TelemetryResult<()> {
    let mut stmt = conn.prepare("SELECT name FROM pragma_table_info('metric_1m')")?;
    let cols = stmt
        .query_map([], |r| r.get::<_, String>(0))?
        .collect::<Result<Vec<_>, _>>()?;
    if !cols.iter().any(|c| c == "seen_mask") {
        conn.execute_batch(
            "ALTER TABLE metric_1m ADD COLUMN seen_mask INTEGER NOT NULL DEFAULT 0;",
        )?;
    }
    Ok(())
}

/// Minute start and bit of a 1 s metric sample in `metric_1m.seen_mask`.
pub(crate) fn minute_bit(ts: i64) -> (i64, i64) {
    let minute = ts.div_euclid(60_000) * 60_000;
    let second = (ts - minute) / 1000;
    (minute, 1i64 << second)
}

fn opt_i64(v: Option<u64>) -> Option<i64> {
    v.map(|x| i64::try_from(x).unwrap_or(i64::MAX))
}

fn to_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

/// Inserts one record; returns `false` for a duplicate.
fn insert_record(conn: &Connection, item: &IngestRecord, fts: bool) -> TelemetryResult<bool> {
    let (source, sid) = item.record.dedupe_key();
    let ingest = item.ingest_ts.as_millis();
    let n = match &item.record {
        TelemetryRecord::Security(e) => {
            let body = serde_json::to_string(e)?;
            let rule_key = e.rule.as_ref().map(|r| r.to_string());
            let rule_msg = e.rule.as_ref().and_then(|r| r.msg.clone());
            let n = conn.prepare_cached(
                "INSERT OR IGNORE INTO security_event (source, source_event_id, ts, ingest_ts, component, category, \
                 severity, action, outcome, treatment, src_ip, src_port, dst_ip, dst_port, proto, iface, vlan, client_id, \
                 rule_key, rule_msg, request_id, bytes_before_action, description, body) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24)",
            )?
            .execute(params![
                source,
                sid,
                e.source_ts.as_millis(),
                ingest,
                enum_name(&e.component),
                enum_name(&e.category),
                severity_rank(e.severity),
                enum_name(&e.action),
                e.outcome.kind_name(),
                e.treatment.as_ref().map(enum_name),
                e.src.map(|a| a.ip().to_string()),
                e.src.map(|a| a.port()),
                e.dst.map(|a| a.ip().to_string()),
                e.dst.map(|a| a.port()),
                e.proto,
                e.iface,
                e.vlan,
                e.client_id.map(|c| c.to_string()),
                rule_key,
                rule_msg,
                e.request_id,
                opt_i64(e.bytes_before_action.map(|b| b.get())),
                e.description,
                body
            ])?;
            if n == 1 && fts {
                let rule_text = format!(
                    "{} {}",
                    rule_key.unwrap_or_default(),
                    rule_msg.unwrap_or_default()
                );
                conn.prepare_cached(
                    "INSERT INTO security_event_fts (rowid, description, rule) VALUES (?1, ?2, ?3)",
                )?
                .execute(params![
                    conn.last_insert_rowid(),
                    e.description,
                    rule_text.trim()
                ])?;
            }
            n
        }
        TelemetryRecord::Proxy(p) => {
            let body = serde_json::to_string(p)?;
            conn.prepare_cached(
                "INSERT OR IGNORE INTO proxy_tx (source, source_event_id, ts, ingest_ts, client_ip, client_id, method, url, \
                 host, status, result, bytes_to_client, bytes_from_origin, treatment, outcome, reason, body) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17)",
            )?
            .execute(params![
                source,
                sid,
                p.ts.as_millis(),
                ingest,
                p.client_addr.map(|a| a.to_string()),
                p.client_id.map(|c| c.to_string()),
                p.method,
                p.sanitized_url,
                p.origin_host,
                p.status,
                enum_name(&p.result),
                to_i64(p.bytes_to_client.get()),
                to_i64(p.bytes_from_origin.get()),
                enum_name(&p.treatment),
                p.outcome.kind_name(),
                p.reason,
                body
            ])?
        }
        TelemetryRecord::Operational(o) => {
            let body = serde_json::to_string(o)?;
            let n = conn
                .prepare_cached(
                    "INSERT OR IGNORE INTO op_event (source, source_event_id, ts, ingest_ts, component, severity, outcome, \
                     operation_id, description, body) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10)",
                )?
                .execute(params![
                    source,
                    sid,
                    o.ts.as_millis(),
                    ingest,
                    enum_name(&o.component),
                    severity_rank(o.severity),
                    o.outcome,
                    o.operation_id.map(|x| x.to_string()),
                    o.description,
                    body
                ])?;
            if n == 1 && fts {
                conn.prepare_cached(
                    "INSERT INTO op_event_fts (rowid, description) VALUES (?1, ?2)",
                )?
                .execute(params![conn.last_insert_rowid(), o.description])?;
            }
            n
        }
        TelemetryRecord::Metric(m) => {
            let labels = labels_json(&m.labels);
            let (minute, bit) = minute_bit(m.ts.as_millis());
            let rolled: Option<i64> = conn
                .prepare_cached(
                    "SELECT seen_mask FROM metric_1m WHERE name = ?1 AND labels = ?2 AND ts = ?3",
                )?
                .query_row(params![m.name, labels, minute], |r| r.get(0))
                .optional()?;
            if rolled.is_some_and(|mask| mask & bit != 0) {
                // Already counted in a rolled-up minute (LOG-003).
                return Ok(false);
            }
            conn.prepare_cached(
                "INSERT OR IGNORE INTO metric_1s (name, labels, ts, value, unit, interval_ms, ingest_ts) \
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            )?
            .execute(params![
                m.name,
                labels,
                m.ts.as_millis(),
                m.value.filter(|v| v.is_finite()),
                enum_name(&m.unit),
                m.interval_ms,
                ingest
            ])?
        }
    };
    Ok(n == 1)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::tests::{metric, op, proxy, security};

    pub const DAY1: i64 = 1_765_584_000_000; // 2025-12-13T00:00:00Z

    pub fn rec(r: TelemetryRecord) -> IngestRecord {
        let ts = r.source_ts();
        IngestRecord {
            record: r,
            ingest_ts: UtcTimestamp(ts.as_millis() + 50),
        }
    }

    #[test]
    fn writes_partition_per_day_and_dedupes() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path().join("telemetry")).expect("open");
        assert!(store.fts_enabled());
        let batch = vec![
            rec(TelemetryRecord::Security(security("eve:1", DAY1 + 10))),
            rec(TelemetryRecord::Security(security("eve:1", DAY1 + 10))),
            rec(TelemetryRecord::Proxy(proxy("tx1", DAY1 + 86_399_999))),
            rec(TelemetryRecord::Proxy(proxy("tx2", DAY1 + 86_400_000))),
            rec(TelemetryRecord::Operational(op("o1", DAY1 + 5))),
            rec(TelemetryRecord::Metric(metric("m", DAY1 + 1000, Some(1.0)))),
            rec(TelemetryRecord::Metric(metric("m", DAY1 + 1000, Some(2.0)))),
            rec(TelemetryRecord::Metric(metric(
                "m",
                DAY1 + 2000,
                Some(f64::NAN),
            ))),
        ];
        let r = store.write_batch(&batch).expect("write");
        assert_eq!((r.inserted(), r.duplicates(), r.expired()), (6, 2, 0));
        assert_eq!(r.outcomes[1], WriteOutcome::Duplicate);
        let days = store.partitions();
        assert_eq!(
            days.len(),
            2,
            "rollover across days creates a second partition"
        );
        assert_eq!(days[0].to_string(), "2025-12-13");
        assert!(tmp.path().join("telemetry/2025/12/14.db").exists());
        let again = store.write_batch(&batch[..1]).expect("write");
        assert_eq!(again.duplicates(), 1);
        let n: i64 = store
            .with_reader(days[0], |c| {
                Ok(c.query_row("SELECT count(*) FROM security_event_fts", [], |r| r.get(0))?)
            })
            .expect("read")
            .expect("exists");
        assert_eq!(n, 1);
        let mode: String = store
            .with_reader(days[0], |c| {
                Ok(c.query_row("PRAGMA journal_mode", [], |r| r.get(0))?)
            })
            .expect("r")
            .expect("e");
        assert_eq!(mode, "wal");
        let nan: Option<f64> = store
            .with_reader(days[0], |c| {
                Ok(c.query_row(
                    "SELECT value FROM metric_1s WHERE ts = ?1",
                    [DAY1 + 2000],
                    |r| r.get(0),
                )?)
            })
            .expect("r")
            .expect("e");
        assert_eq!(nan, None, "non-finite values are stored as unavailable");

        // Re-open: partitions are discovered from disk.
        drop(store);
        let store = Store::open_with(
            tmp.path().join("telemetry"),
            StoreConfig {
                disable_fts: true,
                ..Default::default()
            },
        )
        .expect("reopen");
        assert!(!store.fts_enabled());
        assert_eq!(store.partitions().len(), 2);
        let none = PartitionDay::of(UtcTimestamp(0)).expect("d");
        assert!(store.with_reader(none, |_| Ok(())).expect("r").is_none());
        assert!(
            store
                .with_writer(none, false, |_| Ok(()))
                .expect("w")
                .is_none()
        );
        assert!(
            store
                .with_writer(days[0], false, |_| Ok(()))
                .expect("w")
                .is_some()
        );
    }

    #[test]
    fn floor_usage_and_drop() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path()).expect("open");
        store.set_floor(Some(UtcTimestamp(DAY1)));
        assert_eq!(store.floor(), Some(UtcTimestamp(DAY1)));
        let r = store
            .write_batch(&[
                rec(TelemetryRecord::Operational(op("old", DAY1 - 1))),
                rec(TelemetryRecord::Operational(op("new", DAY1 + 1))),
            ])
            .expect("w");
        assert_eq!(
            r.outcomes,
            vec![WriteOutcome::Expired, WriteOutcome::Inserted]
        );
        std::fs::create_dir_all(tmp.path().join(EXPORTS_DIR)).expect("mkdir");
        std::fs::write(
            tmp.path().join(EXPORTS_DIR).join("x.csv"),
            vec![0u8; 10_000],
        )
        .expect("w");
        std::fs::write(tmp.path().join("checkpoint.json"), b"{}").expect("w");
        let u = store.usage().expect("usage");
        assert_eq!(u.partitions.len(), 1);
        assert_eq!(u.other_bytes, 2);
        assert!(u.total() > 4096);
        let day = u.partitions[0].day;
        assert_eq!(store.partitions_between(Some(day.end()), None), vec![]);
        assert_eq!(store.partitions_between(None, Some(day.start())), vec![]);
        assert_eq!(
            store.partitions_between(Some(day.start()), Some(day.end())),
            vec![day]
        );
        let freed = store.drop_partition(day).expect("drop");
        assert_eq!(freed, u.partitions[0].bytes);
        assert!(store.partitions().is_empty());
        assert!(!tmp.path().join("2025").exists());
        assert!(store.with_reader(day, |_| Ok(())).expect("r").is_none());
        store.release_readers();
        assert!(fts5_available());
    }

    #[test]
    fn invalid_timestamps_are_rejected_per_record() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path()).expect("open");
        let mut hostile = rec(TelemetryRecord::Security(security("eve:bad", DAY1)));
        if let TelemetryRecord::Security(e) = &mut hostile.record {
            e.source_ts = UtcTimestamp(i64::MAX);
        }
        hostile.ingest_ts = UtcTimestamp(i64::MAX);
        let future = IngestRecord {
            record: TelemetryRecord::Operational(op("future", DAY1 + 80 * 365 * 86_400_000)),
            ingest_ts: UtcTimestamp(DAY1),
        };
        let slightly_ahead = IngestRecord {
            record: TelemetryRecord::Operational(op("skew", DAY1 + 3_600_000)),
            ingest_ts: UtcTimestamp(DAY1),
        };
        let batch = vec![
            rec(TelemetryRecord::Proxy(proxy("ok1", DAY1))),
            hostile,
            future,
            slightly_ahead,
            rec(TelemetryRecord::Proxy(proxy("ok2", DAY1 + 1))),
        ];
        let r = store
            .write_batch(&batch)
            .expect("one bad record does not fail the batch");
        assert_eq!(
            r.outcomes,
            vec![
                WriteOutcome::Inserted,
                WriteOutcome::Rejected,
                WriteOutcome::Rejected,
                WriteOutcome::Inserted,
                WriteOutcome::Inserted
            ]
        );
        assert_eq!(r.rejected(), 2);
        assert_eq!(
            store.partitions().len(),
            1,
            "no partition for the far-future record"
        );
        let next = store
            .write_batch(&[rec(TelemetryRecord::Proxy(proxy("ok3", DAY1 + 2)))])
            .expect("next write");
        assert_eq!(next.inserted(), 1);
    }

    #[test]
    fn readers_never_create_files_and_drop_recreates() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path()).expect("open");
        let day = PartitionDay::of(UtcTimestamp(DAY1)).expect("d");
        assert!(store.with_reader(day, |_| Ok(())).expect("r").is_none());
        assert!(!day.db_path(tmp.path()).exists());
        std::fs::create_dir_all(day.db_path(tmp.path()).parent().expect("p")).expect("mkdir");
        assert!(store.with_reader(day, |_| Ok(())).expect("r").is_none());
        assert!(!day.db_path(tmp.path()).exists(), "no stray empty database");
        // A missing partition leaves no writer slot behind.
        assert!(
            store
                .with_writer(day, false, |_| Ok(()))
                .expect("w")
                .is_none()
        );
        assert!(store.writers.lock().is_empty());
        store
            .write_batch(&[rec(TelemetryRecord::Proxy(proxy("a", DAY1)))])
            .expect("w");
        store.drop_partition(day).expect("drop");
        // Dropping an unknown partition is a no-op.
        assert_eq!(store.drop_partition(day).expect("drop again"), 0);
        let r = store
            .write_batch(&[rec(TelemetryRecord::Proxy(proxy("a", DAY1)))])
            .expect("w");
        assert_eq!(r.inserted(), 1, "the dropped day is recreated");
    }

    #[test]
    fn writer_locks_are_per_partition() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Arc::new(Store::open(tmp.path()).expect("open"));
        store
            .write_batch(&[rec(TelemetryRecord::Proxy(proxy("old", DAY1)))])
            .expect("w");
        let old = PartitionDay::of(UtcTimestamp(DAY1)).expect("d");
        let (held_tx, held_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel::<()>();
        let s2 = store.clone();
        let maint = std::thread::spawn(move || {
            s2.with_writer(old, false, |_| {
                held_tx
                    .send(())
                    .map_err(|_| TelemetryError::Task("send".into()))?;
                release_rx
                    .recv()
                    .map_err(|_| TelemetryError::Task("recv".into()))?;
                Ok(())
            })
        });
        held_rx.recv().expect("held");
        // While the old day's writer is busy, today's partition is writable.
        let r = store
            .write_batch(&[rec(TelemetryRecord::Proxy(proxy("new", DAY1 + 86_400_000)))])
            .expect("w");
        assert_eq!(r.inserted(), 1);
        release_tx.send(()).expect("release");
        assert!(maint.join().expect("join").expect("ok").is_some());
    }

    #[test]
    fn legacy_partition_is_migrated() {
        let tmp = tempfile::tempdir().expect("tmp");
        let day = PartitionDay::of(UtcTimestamp(DAY1)).expect("d");
        let path = day.db_path(tmp.path());
        std::fs::create_dir_all(path.parent().expect("p")).expect("mkdir");
        {
            let c = Connection::open(&path).expect("open");
            let legacy = SCHEMA.replace(
                "last_ts INTEGER NOT NULL,\n    -- Bit n set: the sample of second n of this minute was rolled up\n    -- (keeps 1 s dedupe after the metric_1s rows are deleted).\n    seen_mask INTEGER NOT NULL DEFAULT 0",
                "last_ts INTEGER NOT NULL",
            );
            assert!(!legacy.contains("seen_mask"));
            c.execute_batch(&legacy).expect("schema");
        }
        let store = Store::open(tmp.path()).expect("open");
        let r = store
            .write_batch(&[rec(TelemetryRecord::Metric(metric("m", DAY1, Some(1.0))))])
            .expect("w");
        assert_eq!(r.inserted(), 1);
        let has: i64 = store
            .with_reader(day, |c| {
                Ok(c.query_row(
                    "SELECT count(*) FROM pragma_table_info('metric_1m') WHERE name = 'seen_mask'",
                    [],
                    |r| r.get(0),
                )?)
            })
            .expect("r")
            .expect("e");
        assert_eq!(has, 1);
    }
}
