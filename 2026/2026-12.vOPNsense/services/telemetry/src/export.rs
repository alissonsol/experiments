//! Requirements: LOG-002, FLT-001, PXY-003, MON-001, AT-24
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4224efc8-1dfd-42d1-a251-2b61f3de16ec
//!
//! Authorized CSV, JSON and JSON-lines exports (design 19 "Export").
//!
//! Exports stream rows page by page from the store into
//! `<dest>.partial`, then fsync and rename to `dest`, so a reader never
//! sees a half-written file. Every row is redacted again on the way out
//! (LOG-002), each dataset has a fixed column set ([`columns`]), CSV
//! cells that a spreadsheet could interpret as a formula are prefixed with
//! `'`, and the summary carries the SHA-256 of the file. Exports are local
//! files only; nothing is transmitted.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{BufWriter, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use vop_contracts::api::{ExportDataset, SortDir, TelemetryExportRequest};
use vop_domain::events::ProxyTransaction;
use vop_domain::security::SecurityEvent;
use vop_domain::{Bytes, UtcTimestamp};

use crate::error::{TelemetryError, TelemetryResult};
use crate::model::{OperationalEvent, enum_name};
use crate::query::{
    EventFilter, OPERATIONAL, OpEventFilter, PROXY, PageRequest, ProxyFilter, SECURITY, TimeRange,
    Where, each_partition, event_where, op_where, page_rows, proxy_where,
};
use crate::redact::{redact_operational, redact_proxy_transaction, redact_security_event};
use crate::store::Store;

/// Rows fetched per page while exporting.
pub const EXPORT_PAGE: u32 = 1000;

/// Output format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    /// RFC 4180 CSV with a header row.
    Csv,
    /// One JSON array of objects.
    Json,
    /// One JSON object per line.
    Jsonl,
}

impl ExportFormat {
    /// File extension.
    pub fn extension(self) -> &'static str {
        match self {
            ExportFormat::Csv => "csv",
            ExportFormat::Json => "json",
            ExportFormat::Jsonl => "jsonl",
        }
    }
}

impl From<vop_contracts::api::ExportFormat> for ExportFormat {
    fn from(f: vop_contracts::api::ExportFormat) -> Self {
        match f {
            vop_contracts::api::ExportFormat::Csv => ExportFormat::Csv,
            vop_contracts::api::ExportFormat::Jsonl => ExportFormat::Jsonl,
        }
    }
}

/// What to export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportQuery {
    /// Security events.
    Security(EventFilter),
    /// Proxy transactions.
    Proxy(ProxyFilter),
    /// Operational events.
    Operational(OpEventFilter),
    /// Metrics (both resolutions), optionally restricted to some names.
    Metrics {
        /// Time range.
        range: TimeRange,
        /// Metric names to export (empty: every metric).
        names: Vec<String>,
    },
}

impl ExportQuery {
    /// From the API request; cache inventory and audit exports are not
    /// held by the telemetry store.
    pub fn from_api(req: &TelemetryExportRequest) -> TelemetryResult<Self> {
        let range = TimeRange {
            from: req.from,
            to: req.to,
        };
        match req.dataset {
            ExportDataset::SecurityEvents => Ok(ExportQuery::Security(EventFilter {
                range,
                ..Default::default()
            })),
            ExportDataset::ProxyTransactions => Ok(ExportQuery::Proxy(ProxyFilter {
                range,
                ..Default::default()
            })),
            ExportDataset::Metrics => {
                let names = req.metrics.clone().unwrap_or_default();
                check_metric_names(&names)?;
                Ok(ExportQuery::Metrics { range, names })
            }
            other => Err(TelemetryError::UnsupportedDataset(enum_name(&other))),
        }
    }

    /// Dataset name used in file names.
    pub fn dataset_name(&self) -> &'static str {
        match self {
            ExportQuery::Security(_) => "security_events",
            ExportQuery::Proxy(_) => "proxy_transactions",
            ExportQuery::Operational(_) => "operational_events",
            ExportQuery::Metrics { .. } => "metrics",
        }
    }
}

/// Result of an export.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExportSummary {
    /// Final file.
    pub path: PathBuf,
    /// Data rows written.
    pub rows: u64,
    /// File size.
    pub bytes: Bytes,
    /// SHA-256 of the file (hex).
    pub sha256: String,
}

/// A typed cell.
#[derive(Debug, Clone, PartialEq)]
pub enum Cell {
    /// Missing value.
    Null,
    /// Integer.
    Int(i64),
    /// Float.
    Float(f64),
    /// Text.
    Text(String),
}

impl Cell {
    fn text(s: impl Into<String>) -> Cell {
        Cell::Text(s.into())
    }
    fn opt_text(s: Option<impl Into<String>>) -> Cell {
        s.map_or(Cell::Null, |v| Cell::Text(v.into()))
    }
    fn opt_int(v: Option<i64>) -> Cell {
        v.map_or(Cell::Null, Cell::Int)
    }
    fn uint(v: u64) -> Cell {
        Cell::Int(i64::try_from(v).unwrap_or(i64::MAX))
    }
    fn ts(t: UtcTimestamp) -> Cell {
        Cell::Text(t.to_rfc3339())
    }

    fn to_json(&self) -> serde_json::Value {
        match self {
            Cell::Null => serde_json::Value::Null,
            Cell::Int(i) => serde_json::Value::from(*i),
            Cell::Float(f) => serde_json::Number::from_f64(*f)
                .map_or(serde_json::Value::Null, serde_json::Value::Number),
            Cell::Text(s) => serde_json::Value::String(s.clone()),
        }
    }

    fn to_csv(&self) -> String {
        match self {
            Cell::Null => String::new(),
            Cell::Int(i) => i.to_string(),
            Cell::Float(f) if f.is_finite() => f.to_string(),
            Cell::Float(_) => String::new(),
            Cell::Text(s) => csv_escape(s),
        }
    }
}

/// Escapes a CSV text cell (RFC 4180) and neutralizes spreadsheet
/// formulas (`=`, `+`, `-`, `@`, tab, CR at the start).
pub fn csv_escape(s: &str) -> String {
    let guarded = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_owned()
    };
    if guarded.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", guarded.replace('"', "\"\""))
    } else {
        guarded
    }
}

/// Column names per dataset.
pub fn columns(q: &ExportQuery) -> &'static [&'static str] {
    match q {
        ExportQuery::Security(_) => &[
            "ts",
            "ingest_ts",
            "id",
            "component",
            "category",
            "severity",
            "action",
            "action_label",
            "outcome",
            "src_addr",
            "src_port",
            "dst_addr",
            "dst_port",
            "proto",
            "iface",
            "vlan",
            "rule",
            "rule_msg",
            "client_id",
            "request_id",
            "bytes_before_action",
            "treatment",
            "description",
        ],
        ExportQuery::Proxy(_) => &[
            "ts",
            "txid",
            "client_addr",
            "client_id",
            "method",
            "url",
            "host",
            "status",
            "result",
            "bytes_to_client",
            "bytes_from_origin",
            "treatment",
            "outcome",
            "reason",
        ],
        ExportQuery::Operational(_) => &[
            "ts",
            "source",
            "id",
            "component",
            "severity",
            "outcome",
            "operation_id",
            "description",
        ],
        ExportQuery::Metrics { .. } => &[
            "ts",
            "resolution_ms",
            "name",
            "labels",
            "unit",
            "value",
            "min",
            "max",
            "samples",
        ],
    }
}

fn security_row(mut e: SecurityEvent) -> Vec<Cell> {
    redact_security_event(&mut e);
    vec![
        Cell::ts(e.source_ts),
        Cell::ts(e.ingest_ts),
        Cell::text(e.id.0.clone()),
        Cell::text(enum_name(&e.component)),
        Cell::text(enum_name(&e.category)),
        Cell::text(enum_name(&e.severity)),
        Cell::text(enum_name(&e.action)),
        Cell::text(e.action_label()),
        Cell::text(e.outcome.kind_name()),
        Cell::opt_text(e.src.map(|a| a.ip().to_string())),
        Cell::opt_int(e.src.map(|a| i64::from(a.port()))),
        Cell::opt_text(e.dst.map(|a| a.ip().to_string())),
        Cell::opt_int(e.dst.map(|a| i64::from(a.port()))),
        Cell::opt_text(e.proto),
        Cell::opt_text(e.iface),
        Cell::opt_int(e.vlan.map(i64::from)),
        Cell::opt_text(e.rule.as_ref().map(|r| r.to_string())),
        Cell::opt_text(e.rule.and_then(|r| r.msg)),
        Cell::opt_text(e.client_id.map(|c| c.to_string())),
        Cell::opt_text(e.request_id),
        e.bytes_before_action
            .map_or(Cell::Null, |b| Cell::uint(b.get())),
        Cell::opt_text(e.treatment.map(|t| enum_name(&t))),
        Cell::text(e.description),
    ]
}

fn proxy_row(mut p: ProxyTransaction) -> Vec<Cell> {
    redact_proxy_transaction(&mut p);
    vec![
        Cell::ts(p.ts),
        Cell::text(p.txid),
        Cell::opt_text(p.client_addr.map(|a| a.to_string())),
        Cell::opt_text(p.client_id.map(|c| c.to_string())),
        Cell::text(p.method),
        Cell::text(p.sanitized_url),
        Cell::text(p.origin_host),
        Cell::Int(i64::from(p.status)),
        Cell::text(enum_name(&p.result)),
        Cell::uint(p.bytes_to_client.get()),
        Cell::uint(p.bytes_from_origin.get()),
        Cell::text(enum_name(&p.treatment)),
        Cell::text(p.outcome.kind_name()),
        Cell::opt_text(p.reason),
    ]
}

fn op_row(mut o: OperationalEvent) -> Vec<Cell> {
    redact_operational(&mut o);
    vec![
        Cell::ts(o.ts),
        Cell::text(o.source),
        Cell::text(o.id),
        Cell::text(enum_name(&o.component)),
        Cell::text(enum_name(&o.severity)),
        Cell::opt_text(o.outcome),
        Cell::opt_text(o.operation_id.map(|x| x.to_string())),
        Cell::text(o.description),
    ]
}

/// Writes rows in one format and hashes the output.
struct RowWriter<W: Write> {
    out: W,
    hasher: Sha256,
    format: ExportFormat,
    columns: &'static [&'static str],
    rows: u64,
    bytes: u64,
}

impl<W: Write> RowWriter<W> {
    fn new(out: W, format: ExportFormat, columns: &'static [&'static str]) -> Self {
        RowWriter {
            out,
            hasher: Sha256::new(),
            format,
            columns,
            rows: 0,
            bytes: 0,
        }
    }

    fn emit(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.out.write_all(data)?;
        self.hasher.update(data);
        self.bytes += data.len() as u64;
        Ok(())
    }

    fn begin(&mut self) -> std::io::Result<()> {
        match self.format {
            ExportFormat::Csv => {
                let header = format!("{}\r\n", self.columns.join(","));
                self.emit(header.as_bytes())
            }
            ExportFormat::Json => self.emit(b"["),
            ExportFormat::Jsonl => Ok(()),
        }
    }

    fn row(&mut self, cells: &[Cell]) -> TelemetryResult<()> {
        let line = match self.format {
            ExportFormat::Csv => {
                let mut s = cells.iter().map(Cell::to_csv).collect::<Vec<_>>().join(",");
                s.push_str("\r\n");
                s
            }
            ExportFormat::Json | ExportFormat::Jsonl => {
                let obj: serde_json::Map<String, serde_json::Value> = self
                    .columns
                    .iter()
                    .zip(cells)
                    .map(|(k, v)| ((*k).to_owned(), v.to_json()))
                    .collect();
                let json = serde_json::to_string(&obj)?;
                match self.format {
                    ExportFormat::Json if self.rows == 0 => format!("\n{json}"),
                    ExportFormat::Json => format!(",\n{json}"),
                    _ => format!("{json}\n"),
                }
            }
        };
        self.emit(line.as_bytes())
            .map_err(|e| TelemetryError::io("export", e))?;
        self.rows += 1;
        Ok(())
    }

    fn finish(mut self) -> std::io::Result<(W, u64, u64, String)> {
        if self.format == ExportFormat::Json {
            let end: &[u8] = if self.rows == 0 { b"]\n" } else { b"\n]\n" };
            self.emit(end)?;
        }
        let digest = hex::encode(self.hasher.finalize());
        Ok((self.out, self.rows, self.bytes, digest))
    }
}

fn stream_pages<T: serde::de::DeserializeOwned, W: Write>(
    store: &Store,
    ds: crate::query::Dataset,
    range: &TimeRange,
    w: &Where,
    rw: &mut RowWriter<W>,
    to_row: impl Fn(T) -> Vec<Cell>,
) -> TelemetryResult<()> {
    let mut page = PageRequest {
        dir: SortDir::Asc,
        limit: EXPORT_PAGE,
        ..Default::default()
    };
    loop {
        let raw = page_rows(store, ds, range, w, &page)?;
        for r in raw.rows {
            let item: T = serde_json::from_str(&r.body)?;
            rw.row(&to_row(item))?;
        }
        match raw.next_cursor {
            Some(c) => page.cursor = Some(c),
            None => return Ok(()),
        }
    }
}

/// Most metric names one export may select (each is a bound parameter).
pub const MAX_EXPORT_NAMES: usize = 64;

/// The metric-name selection of a metrics export is bounded
/// ([`MAX_EXPORT_NAMES`]). [`ExportQuery::from_api`] applies it, so the
/// controller rejects such a request before it starts an export operation.
fn check_metric_names(names: &[String]) -> TelemetryResult<()> {
    if names.len() > MAX_EXPORT_NAMES {
        return Err(TelemetryError::InvalidQuery(format!(
            "at most {MAX_EXPORT_NAMES} metric names per export, {} given",
            names.len()
        )));
    }
    Ok(())
}

fn stream_metrics<W: Write>(
    store: &Store,
    range: &TimeRange,
    names: &[String],
    rw: &mut RowWriter<W>,
) -> TelemetryResult<()> {
    check_metric_names(names)?;
    let mut w = Where::default();
    w.range(range);
    let mut params = w.params.clone();
    let mut cond = w.sql();
    if !names.is_empty() {
        let mut slots = Vec::with_capacity(names.len());
        for n in names {
            params.push(rusqlite::types::Value::Text(n.clone()));
            slots.push(format!("?{}", params.len()));
        }
        cond.push_str(&format!(" AND name IN ({})", slots.join(", ")));
    }
    let sql = format!(
        "SELECT ts, interval_ms, name, labels, unit, value, value, value, CASE WHEN value IS NULL THEN 0 ELSE 1 END \
         FROM metric_1s WHERE {cond} \
         UNION ALL SELECT ts, 60000, name, labels, unit, \
           CASE WHEN samples > unavailable THEN sum / (samples - unavailable) END, min, max, samples - unavailable \
         FROM metric_1m WHERE {cond} ORDER BY 1, 3, 4"
    );
    each_partition(store, range, |_, c| {
        let mut stmt = c.prepare(&sql)?;
        let mut rows = stmt.query(rusqlite::params_from_iter(params.iter()))?;
        while let Some(r) = rows.next()? {
            let labels: String = r.get(3)?;
            let cells = vec![
                Cell::ts(UtcTimestamp(r.get(0)?)),
                Cell::Int(r.get(1)?),
                Cell::text(r.get::<_, String>(2)?),
                Cell::text(crate::redact::redact_text(&labels)),
                Cell::text(r.get::<_, String>(4)?),
                r.get::<_, Option<f64>>(5)?.map_or(Cell::Null, Cell::Float),
                r.get::<_, Option<f64>>(6)?.map_or(Cell::Null, Cell::Float),
                r.get::<_, Option<f64>>(7)?.map_or(Cell::Null, Cell::Float),
                Cell::Int(r.get(8)?),
            ];
            rw.row(&cells)?;
        }
        Ok(())
    })
}

/// Permission bits of export files (not world-readable).
pub const EXPORT_FILE_MODE: u32 = 0o640;

fn partial_path(dest: &Path) -> PathBuf {
    let mut p = dest.as_os_str().to_owned();
    p.push(".partial");
    PathBuf::from(p)
}

/// Exports `q` in `format` to `dest` (atomically). Rows are in ascending
/// time order.
pub fn export_to_file(
    store: &Store,
    q: &ExportQuery,
    format: ExportFormat,
    dest: &Path,
) -> TelemetryResult<ExportSummary> {
    if let Some(dir) = dest.parent() {
        std::fs::create_dir_all(dir).map_err(|e| TelemetryError::io(dir, e))?;
    }
    let tmp = partial_path(dest);
    let result = (|| {
        // A stale partial file from an interrupted export is replaced; the
        // new file is created 0640 (exports hold client addresses and ids).
        match std::fs::remove_file(&tmp) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(TelemetryError::io(&tmp, e)),
        }
        let file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(EXPORT_FILE_MODE)
            .open(&tmp)
            .map_err(|e| TelemetryError::io(&tmp, e))?;
        let mut rw = RowWriter::new(BufWriter::new(file), format, columns(q));
        rw.begin().map_err(|e| TelemetryError::io(&tmp, e))?;
        match q {
            ExportQuery::Security(f) => {
                let w = event_where(f, store.fts_enabled());
                stream_pages(store, SECURITY, &f.range, &w, &mut rw, security_row)?;
            }
            ExportQuery::Proxy(f) => {
                stream_pages(store, PROXY, &f.range, &proxy_where(f), &mut rw, proxy_row)?
            }
            ExportQuery::Operational(f) => {
                let w = op_where(f, store.fts_enabled());
                stream_pages(store, OPERATIONAL, &f.range, &w, &mut rw, op_row)?;
            }
            ExportQuery::Metrics { range, names } => stream_metrics(store, range, names, &mut rw)?,
        }
        let (out, rows, bytes, sha256) = rw.finish().map_err(|e| TelemetryError::io(&tmp, e))?;
        let file = out
            .into_inner()
            .map_err(|e| TelemetryError::io(&tmp, e.into_error()))?;
        file.sync_all().map_err(|e| TelemetryError::io(&tmp, e))?;
        std::fs::rename(&tmp, dest).map_err(|e| TelemetryError::io(dest, e))?;
        if let Some(dir) = dest.parent()
            && let Ok(d) = File::open(dir)
        {
            let _ = d.sync_all();
        }
        Ok(ExportSummary {
            path: dest.to_path_buf(),
            rows,
            bytes: Bytes(bytes),
            sha256,
        })
    })();
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

/// Handles `POST /telemetry/export`: writes
/// `<exports_dir>/<file_stem>-<dataset>.<ext>`. `file_stem` must be a
/// plain name (e.g. the operation id).
pub fn export_from_api(
    store: &Store,
    req: &TelemetryExportRequest,
    exports_dir: &Path,
    file_stem: &str,
) -> TelemetryResult<ExportSummary> {
    if file_stem.is_empty()
        || !file_stem
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
    {
        return Err(TelemetryError::InvalidQuery(
            "export file name must be alphanumeric".into(),
        ));
    }
    let q = ExportQuery::from_api(req)?;
    let format = ExportFormat::from(req.format);
    let dest = exports_dir.join(format!(
        "{file_stem}-{}.{}",
        q.dataset_name(),
        format.extension()
    ));
    export_to_file(store, &q, format, &dest)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TelemetryRecord;
    use crate::model::tests::{metric, op, proxy, security};
    use crate::store::tests::{DAY1, rec};
    use vop_contracts::api::ExportFormat as ApiFormat;
    use vop_domain::ids::{ClientId, EventId};
    use vop_domain::security::{Action, Severity};

    const TOKEN: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz012345";

    fn fixed_client() -> ClientId {
        ClientId::from_uuid(uuid::Uuid::from_u128(
            0x1234_5678_9abc_def0_1234_5678_9abc_def0,
        ))
    }

    /// Deterministic dataset. The store is fed raw (unredacted) records to
    /// prove that export redaction does not depend on ingest redaction.
    fn dataset() -> (tempfile::TempDir, Store) {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path().join("telemetry")).expect("open");
        let mut e1 = security("eve-network:1:alert:1:2000001", DAY1 + 1_000);
        e1.description =
            format!("ET TEST \"quoted\", see https://u:p@evil.example/{TOKEN}?session=abc");
        let mut e2 = security("eve-payload:2:alert:2:3", DAY1 + 2_000);
        e2.action = Action::Terminated;
        e2.bytes_before_action = Some(Bytes(1024));
        e2.severity = Severity::High;
        e2.client_id = Some(fixed_client());
        e2.description = "=cmd|' /C calc'!A0".into();
        e2.request_id = Some("tx-9".into());
        let mut p1 = proxy("tx-9", DAY1 + 3_000);
        p1.sanitized_url = format!("https://cdn.example.com/dl/{TOKEN}/setup.exe?sig=secret#x");
        p1.reason = Some("line1\nline2".into());
        let mut o1 = op("o-1", DAY1 + 4_000);
        o1.description = "apply ok, password=hunter2".into();
        let mut m1 = metric("host.cpu.util", DAY1 + 5_000, Some(12.5));
        m1.labels.insert("host".into(), "ubuntu".into());
        let m2 = metric("host.cpu.util", DAY1 + 6_000, None);
        store
            .write_batch(&[
                rec(TelemetryRecord::Security(e1)),
                rec(TelemetryRecord::Security(e2)),
                rec(TelemetryRecord::Proxy(p1)),
                rec(TelemetryRecord::Operational(o1)),
                rec(TelemetryRecord::Metric(m1)),
                rec(TelemetryRecord::Metric(m2)),
            ])
            .expect("w");
        (tmp, store)
    }

    fn golden(name: &str, actual: &str) {
        let path = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/testdata/export")
            .join(name);
        if std::env::var_os("UPDATE_GOLDEN").is_some() {
            std::fs::write(&path, actual).expect("update golden");
        }
        let expected = match name {
            "security_events.csv" => include_str!("testdata/export/security_events.csv"),
            "proxy_transactions.jsonl" => include_str!("testdata/export/proxy_transactions.jsonl"),
            "operational_events.json" => include_str!("testdata/export/operational_events.json"),
            "metrics.csv" => include_str!("testdata/export/metrics.csv"),
            other => panic!("unknown golden {other}"),
        };
        assert_eq!(
            actual, expected,
            "golden {name} differs (UPDATE_GOLDEN=1 to regenerate)"
        );
    }

    /// Minimal RFC 4180 parser for round-trip checks.
    fn parse_csv(text: &str) -> Vec<Vec<String>> {
        let mut rows = Vec::new();
        let mut row = Vec::new();
        let mut field = String::new();
        let mut quoted = false;
        let mut chars = text.chars().peekable();
        while let Some(c) = chars.next() {
            match (quoted, c) {
                (true, '"') if chars.peek() == Some(&'"') => {
                    field.push('"');
                    chars.next();
                }
                (true, '"') => quoted = false,
                (true, c) => field.push(c),
                (false, '"') => quoted = true,
                (false, ',') => row.push(std::mem::take(&mut field)),
                (false, '\r') => {}
                (false, '\n') => {
                    row.push(std::mem::take(&mut field));
                    rows.push(std::mem::take(&mut row));
                }
                (false, c) => field.push(c),
            }
        }
        rows
    }

    fn assert_clean(text: &str) {
        assert!(!text.contains(TOKEN), "token leaked: {text}");
        assert!(
            !text.contains("session=abc") && !text.contains("sig=secret"),
            "query leaked: {text}"
        );
        assert!(!text.contains("hunter2"), "credential leaked: {text}");
        assert!(!text.contains("u:p@"), "userinfo leaked: {text}");
    }

    #[test]
    fn csv_round_trip_with_redaction_and_golden() {
        let (tmp, store) = dataset();
        let dest = tmp.path().join("exports/sec.csv");
        let s = export_to_file(
            &store,
            &ExportQuery::Security(EventFilter::default()),
            ExportFormat::Csv,
            &dest,
        )
        .expect("export");
        assert_eq!(s.rows, 2);
        let text = std::fs::read_to_string(&dest).expect("read");
        assert_eq!(s.bytes, Bytes(text.len() as u64));
        assert_eq!(s.sha256, hex::encode(Sha256::digest(text.as_bytes())));
        assert!(!partial_path(&dest).exists());
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(&dest).expect("meta").permissions(),
        );
        assert_eq!(
            mode & 0o007,
            0,
            "exports are not world-accessible: {mode:o}"
        );
        assert_clean(&text);
        golden("security_events.csv", &text);
        // A stale partial file from an interrupted export is replaced.
        std::fs::write(partial_path(&dest), b"stale").expect("stale");
        export_to_file(
            &store,
            &ExportQuery::Security(EventFilter::default()),
            ExportFormat::Csv,
            &dest,
        )
        .expect("re-export");
        assert_eq!(std::fs::read_to_string(&dest).expect("read"), text);
        let rows = parse_csv(&text);
        assert_eq!(rows.len(), 3);
        let cols = columns(&ExportQuery::Security(EventFilter::default()));
        assert_eq!(
            rows[0],
            cols.iter().map(|c| c.to_string()).collect::<Vec<_>>()
        );
        let col = |name: &str| cols.iter().position(|c| *c == name).expect("col");
        assert_eq!(rows[1][col("ts")], "2025-12-13T00:00:01.000Z");
        assert_eq!(
            rows[1][col("description")],
            "ET TEST \"quoted\", see https://evil.example/{redacted}"
        );
        assert_eq!(
            rows[2][col("action_label")],
            "terminated (1024 bytes delivered)"
        );
        assert_eq!(
            rows[2][col("description")],
            "'=cmd|' /C calc'!A0",
            "formula neutralized"
        );
        assert_eq!(rows[2][col("client_id")], fixed_client().to_string());
        assert_eq!(rows[1][col("vlan")], "");
    }

    #[test]
    fn json_formats_round_trip() {
        let (tmp, store) = dataset();
        let dest = tmp.path().join("exports/p.jsonl");
        let s = export_to_file(
            &store,
            &ExportQuery::Proxy(ProxyFilter::default()),
            ExportFormat::Jsonl,
            &dest,
        )
        .expect("export");
        let text = std::fs::read_to_string(&dest).expect("read");
        assert_clean(&text);
        golden("proxy_transactions.jsonl", &text);
        let rows: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("json"))
            .collect();
        assert_eq!(rows.len() as u64, s.rows);
        assert_eq!(
            rows[0]["url"],
            "https://cdn.example.com/dl/{redacted}/setup.exe"
        );
        assert_eq!(rows[0]["reason"], "line1\nline2");
        assert_eq!(rows[0]["status"], 200);

        let dest = tmp.path().join("exports/o.json");
        export_to_file(
            &store,
            &ExportQuery::Operational(OpEventFilter::default()),
            ExportFormat::Json,
            &dest,
        )
        .expect("export");
        let text = std::fs::read_to_string(&dest).expect("read");
        assert_clean(&text);
        golden("operational_events.json", &text);
        let arr: Vec<serde_json::Value> = serde_json::from_str(&text).expect("array");
        assert_eq!(arr.len(), 1);
        assert_eq!(arr[0]["description"], "apply ok, password={redacted}");

        // Empty result: valid empty array / header-only CSV.
        let empty = ExportQuery::Security(EventFilter {
            text: Some("nomatch".into()),
            ..Default::default()
        });
        let dest = tmp.path().join("exports/e.json");
        let s = export_to_file(&store, &empty, ExportFormat::Json, &dest).expect("export");
        assert_eq!(s.rows, 0);
        let v: Vec<serde_json::Value> =
            serde_json::from_str(&std::fs::read_to_string(&dest).expect("r")).expect("json");
        assert!(v.is_empty());
    }

    #[test]
    fn metrics_export_and_api_entry() {
        let (tmp, store) = dataset();
        let dir = tmp.path().join("exports");
        let req = TelemetryExportRequest {
            dataset: ExportDataset::Metrics,
            format: ApiFormat::Csv,
            from: None,
            to: None,
            metrics: None,
        };
        let s = export_from_api(&store, &req, &dir, "op-1").expect("export");
        assert_eq!(s.path, dir.join("op-1-metrics.csv"));
        assert_eq!(s.rows, 2);
        let text = std::fs::read_to_string(&s.path).expect("r");
        golden("metrics.csv", &text);
        crate::metrics::rollup(&store, UtcTimestamp(DAY1 + 3 * 3_600_000)).expect("rollup");
        let s = export_to_file(
            &store,
            &ExportQuery::Metrics {
                range: TimeRange::default(),
                names: vec!["host.cpu.util".into()],
            },
            ExportFormat::Jsonl,
            &dir.join("m.jsonl"),
        )
        .expect("export");
        let text = std::fs::read_to_string(&s.path).expect("r");
        let rows: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).expect("json"))
            .collect();
        assert_eq!(rows.len(), 2);
        assert!(rows.iter().all(|r| r["resolution_ms"] == 60_000));
        // The API's metric-name filter (vop-qual's host resource series):
        // only the named metrics, none for an unknown name, and a bounded
        // number of names.
        let named = |metrics: Vec<&str>| TelemetryExportRequest {
            dataset: ExportDataset::Metrics,
            format: ApiFormat::Jsonl,
            from: None,
            to: None,
            metrics: Some(metrics.into_iter().map(str::to_owned).collect()),
        };
        let s = export_from_api(&store, &named(vec!["host.cpu.util", "nope"]), &dir, "n1")
            .expect("export");
        assert_eq!(s.rows, 2);
        assert!(
            std::fs::read_to_string(&s.path)
                .expect("r")
                .lines()
                .all(|l| l.contains("\"host.cpu.util\""))
        );
        let s = export_from_api(&store, &named(vec!["nope"]), &dir, "n2").expect("export");
        assert_eq!(s.rows, 0);
        let s = export_from_api(&store, &named(vec![]), &dir, "n3").expect("export");
        assert_eq!(s.rows, 2, "an empty list exports every metric");
        let many: Vec<String> = (0..=MAX_EXPORT_NAMES).map(|i| format!("m.{i}")).collect();
        let too_many = named(many.iter().map(String::as_str).collect());
        assert!(matches!(
            export_from_api(&store, &too_many, &dir, "n4"),
            Err(TelemetryError::InvalidQuery(_))
        ));
        // The bound is part of request validation (the controller checks
        // the request with `from_api` before it starts an export), not
        // only of the export run.
        assert!(matches!(
            ExportQuery::from_api(&too_many),
            Err(TelemetryError::InvalidQuery(m)) if m.contains("at most 64 metric names")
        ));
        let limit = named(
            many[..MAX_EXPORT_NAMES]
                .iter()
                .map(String::as_str)
                .collect(),
        );
        assert!(ExportQuery::from_api(&limit).is_ok());
        assert!(!dir.join("n4-metrics.jsonl").exists());
        // Direct queries keep the bound as well.
        assert!(matches!(
            export_to_file(
                &store,
                &ExportQuery::Metrics {
                    range: TimeRange::default(),
                    names: many.clone(),
                },
                ExportFormat::Jsonl,
                &dir.join("n5.jsonl"),
            ),
            Err(TelemetryError::InvalidQuery(_))
        ));

        let req = TelemetryExportRequest {
            dataset: ExportDataset::SecurityEvents,
            format: ApiFormat::Jsonl,
            from: Some(UtcTimestamp(DAY1 + 1_500)),
            to: None,
            metrics: None,
        };
        let s = export_from_api(&store, &req, &dir, "op_2").expect("export");
        assert_eq!(s.rows, 1);
        assert!(s.path.ends_with("op_2-security_events.jsonl"));
        let req = TelemetryExportRequest {
            dataset: ExportDataset::ProxyTransactions,
            format: ApiFormat::Csv,
            from: None,
            to: None,
            metrics: None,
        };
        assert_eq!(export_from_api(&store, &req, &dir, "p").expect("e").rows, 1);
        let bad = TelemetryExportRequest {
            dataset: ExportDataset::Audit,
            format: ApiFormat::Csv,
            from: None,
            to: None,
            metrics: None,
        };
        assert!(matches!(
            export_from_api(&store, &bad, &dir, "x"),
            Err(TelemetryError::UnsupportedDataset(_))
        ));
        let bad = TelemetryExportRequest {
            dataset: ExportDataset::CacheInventory,
            format: ApiFormat::Csv,
            from: None,
            to: None,
            metrics: None,
        };
        assert!(ExportQuery::from_api(&bad).is_err());
        assert!(matches!(
            export_from_api(&store, &req, &dir, "../x"),
            Err(TelemetryError::InvalidQuery(_))
        ));
        assert!(export_from_api(&store, &req, &dir, "").is_err());
        // Failure leaves no partial file behind.
        std::fs::create_dir_all(dir.join("taken.csv")).expect("mkdir");
        let q = ExportQuery::Proxy(ProxyFilter::default());
        assert!(export_to_file(&store, &q, ExportFormat::Csv, &dir.join("taken.csv")).is_err());
        assert!(!partial_path(&dir.join("taken.csv")).exists());
        let _ = EventId::derive("x", &[]);
    }

    #[test]
    fn cells_and_escaping() {
        assert_eq!(csv_escape("plain"), "plain");
        assert_eq!(csv_escape("a,b"), "\"a,b\"");
        assert_eq!(csv_escape("-1+1"), "'-1+1");
        assert_eq!(csv_escape("@x\"y"), "\"'@x\"\"y\"");
        assert_eq!(Cell::Float(f64::NAN).to_csv(), "");
        assert_eq!(Cell::Float(1.5).to_csv(), "1.5");
        assert_eq!(
            Cell::Float(f64::INFINITY).to_json(),
            serde_json::Value::Null
        );
        assert_eq!(Cell::uint(u64::MAX), Cell::Int(i64::MAX));
        assert_eq!(ExportFormat::from(ApiFormat::Jsonl).extension(), "jsonl");
        assert_eq!(ExportFormat::Json.extension(), "json");
        assert_eq!(
            ExportQuery::Operational(OpEventFilter::default()).dataset_name(),
            "operational_events"
        );
    }
}
