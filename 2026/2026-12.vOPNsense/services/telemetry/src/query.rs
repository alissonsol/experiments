//! Requirements: FLT-001, FLT-002, PXY-003, MON-001, LOG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426adffc-ee77-4b9c-bf31-d7b71c279b08
//!
//! Read side of the telemetry store: filtered, sorted, cursor-paginated
//! queries over the daily partitions.
//!
//! * Security events (FLT-001): time range, minimum severity, client
//!   (address or attributed client), destination, either address,
//!   component, action, category, treatment and free text (FTS5 over the
//!   description and rule, `LIKE` fallback).
//! * Proxy transactions (PXY-003): time range, client, host substring,
//!   result, treatment and URL text.
//! * Operational events (MON-001 timeline).
//!
//! Sorting is by time, severity or bytes (where the dataset has them), in
//! either direction, with ties broken by time, partition and row id so
//! pagination is stable. Cursors are opaque strings encoding the last row's
//! sort tuple; they are only valid for the same sort order.

use rusqlite::Connection;
use rusqlite::types::Value;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use vop_contracts::api::{
    ProxyTransactionPage, ProxyTransactionQuery, SecurityEventPage, SecurityEventQuery, SortDir,
};
use vop_domain::UtcTimestamp;
use vop_domain::enrollment::FlowTreatment;
use vop_domain::events::ProxyResult;
use vop_domain::ids::ClientId;
use vop_domain::security::{Action, Component, EventCategory, Severity};

use crate::error::{TelemetryError, TelemetryResult};
use crate::model::{OperationalEvent, enum_name, severity_rank};
use crate::partition::PartitionDay;
use crate::store::Store;

/// Default page size.
pub const DEFAULT_LIMIT: u32 = 100;
/// Maximum page size.
pub const MAX_LIMIT: u32 = 1000;

/// Half-open time range `[from, to)`; `None` bounds are open.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimeRange {
    /// Inclusive start.
    pub from: Option<UtcTimestamp>,
    /// Exclusive end.
    pub to: Option<UtcTimestamp>,
}

impl TimeRange {
    /// `[from, to)`.
    pub fn new(from: UtcTimestamp, to: UtcTimestamp) -> Self {
        TimeRange {
            from: Some(from),
            to: Some(to),
        }
    }
}

/// Client selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientFilter {
    /// Client (source) address.
    Addr(IpAddr),
    /// Attributed client.
    Id(ClientId),
}

/// Security event filter (FLT-001 / FLT-002).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventFilter {
    /// Time range (source timestamps).
    pub range: TimeRange,
    /// Minimum severity.
    pub min_severity: Option<Severity>,
    /// Client.
    pub client: Option<ClientFilter>,
    /// Destination address.
    pub destination: Option<IpAddr>,
    /// Source or destination address.
    pub addr: Option<IpAddr>,
    /// Component.
    pub component: Option<Component>,
    /// Action.
    pub action: Option<Action>,
    /// Category.
    pub category: Option<EventCategory>,
    /// Flow treatment.
    pub treatment: Option<FlowTreatment>,
    /// Free text.
    pub text: Option<String>,
}

/// Proxy transaction filter (PXY-003).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyFilter {
    /// Time range.
    pub range: TimeRange,
    /// Client.
    pub client: Option<ClientFilter>,
    /// Origin host substring (case-insensitive).
    pub host: Option<String>,
    /// Result.
    pub result: Option<ProxyResult>,
    /// Treatment.
    pub treatment: Option<FlowTreatment>,
    /// Sanitized URL substring.
    pub text: Option<String>,
}

/// Operational event filter (MON-001).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct OpEventFilter {
    /// Time range.
    pub range: TimeRange,
    /// Component.
    pub component: Option<Component>,
    /// Minimum severity.
    pub min_severity: Option<Severity>,
    /// Free text.
    pub text: Option<String>,
}

/// Sort key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SortKey {
    /// Source timestamp.
    #[default]
    Time,
    /// Severity (security and operational events).
    Severity,
    /// Bytes delivered to the client (proxy transactions).
    Bytes,
}

impl SortKey {
    fn code(self) -> char {
        match self {
            SortKey::Time => 't',
            SortKey::Severity => 's',
            SortKey::Bytes => 'b',
        }
    }
}

/// Paging request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PageRequest {
    /// Sort key.
    pub sort: SortKey,
    /// Direction.
    pub dir: SortDir,
    /// Cursor from the previous page.
    pub cursor: Option<String>,
    /// Page size (clamped to `1..=MAX_LIMIT`).
    pub limit: u32,
    /// Also count all matching rows.
    pub count_total: bool,
}

impl Default for PageRequest {
    fn default() -> Self {
        PageRequest {
            sort: SortKey::Time,
            dir: SortDir::Desc,
            cursor: None,
            limit: DEFAULT_LIMIT,
            count_total: false,
        }
    }
}

/// A page of operational events.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperationalEventPage {
    /// Events.
    pub events: Vec<OperationalEvent>,
    /// Next cursor.
    pub next_cursor: Option<String>,
    /// Total matching (if counted).
    pub total: Option<u64>,
}

impl EventFilter {
    /// Filter and paging from the API query (`GET /filtering/events`).
    pub fn from_api(q: &SecurityEventQuery) -> (EventFilter, PageRequest) {
        let f = EventFilter {
            range: TimeRange {
                from: q.from,
                to: q.to,
            },
            min_severity: q.severity,
            component: q.component,
            action: q.action,
            addr: q.addr,
            text: q.q.clone(),
            ..Default::default()
        };
        let p = PageRequest {
            dir: q.sort,
            cursor: q.cursor.clone(),
            limit: q.limit.unwrap_or(DEFAULT_LIMIT),
            ..Default::default()
        };
        (f, p)
    }
}

impl ProxyFilter {
    /// Filter and paging from the API query (`GET /proxy/transactions`).
    pub fn from_api(q: &ProxyTransactionQuery) -> (ProxyFilter, PageRequest) {
        let f = ProxyFilter {
            range: TimeRange {
                from: q.from,
                to: q.to,
            },
            client: q.client.map(ClientFilter::Addr),
            host: q.host.clone(),
            result: q.result,
            ..Default::default()
        };
        let p = PageRequest {
            cursor: q.cursor.clone(),
            limit: q.limit.unwrap_or(DEFAULT_LIMIT),
            ..Default::default()
        };
        (f, p)
    }
}

/// SQL `WHERE` fragments with positional parameters.
#[derive(Debug, Clone, Default)]
pub(crate) struct Where {
    clauses: Vec<String>,
    pub(crate) params: Vec<Value>,
}

impl Where {
    fn push(&mut self, clause: &str, vals: impl IntoIterator<Item = Value>) {
        // Each `?` in `clause` becomes the next numbered parameter.
        let mut out = String::with_capacity(clause.len() + 8);
        let mut vals = vals.into_iter();
        for ch in clause.chars() {
            if ch == '?' {
                if let Some(v) = vals.next() {
                    self.params.push(v);
                }
                out.push_str(&format!("?{}", self.params.len()));
            } else {
                out.push(ch);
            }
        }
        self.clauses.push(out);
    }

    pub(crate) fn range(&mut self, r: &TimeRange) {
        if let Some(f) = r.from {
            self.push("ts >= ?", [Value::Integer(f.as_millis())]);
        }
        if let Some(t) = r.to {
            self.push("ts < ?", [Value::Integer(t.as_millis())]);
        }
    }

    fn eq_text(&mut self, col: &str, v: String) {
        self.push(&format!("{col} = ?"), [Value::Text(v)]);
    }

    /// The `WHERE` body (`1` when empty).
    pub(crate) fn sql(&self) -> String {
        if self.clauses.is_empty() {
            "1".to_owned()
        } else {
            self.clauses.join(" AND ")
        }
    }
}

/// Escapes `%`, `_` and `\` for `LIKE ... ESCAPE '\'`.
pub(crate) fn like_pattern(text: &str) -> String {
    let mut s = String::from("%");
    for c in text.chars() {
        if matches!(c, '%' | '_' | '\\') {
            s.push('\\');
        }
        s.push(c);
    }
    s.push('%');
    s
}

/// Builds a safe FTS5 query: every alphanumeric token becomes a quoted
/// prefix term, terms are AND-ed. `None` if the text has no token.
pub(crate) fn fts_query(text: &str) -> Option<String> {
    let terms: Vec<String> = text
        .split(|c: char| !c.is_alphanumeric())
        .filter(|t| !t.is_empty())
        .map(|t| format!("\"{t}\"*"))
        .collect();
    (!terms.is_empty()).then(|| terms.join(" "))
}

fn text_clause(w: &mut Where, text: &str, fts: bool, fts_table: &str, like_cols: &[&str]) {
    let text = text.trim();
    if text.is_empty() {
        return;
    }
    if fts && let Some(q) = fts_query(text) {
        w.push(
            &format!("id IN (SELECT rowid FROM {fts_table} WHERE {fts_table} MATCH ?)"),
            [Value::Text(q)],
        );
        return;
    }
    let pat = like_pattern(text);
    let ors: Vec<String> = like_cols
        .iter()
        .map(|c| format!("{c} LIKE ? ESCAPE '\\'"))
        .collect();
    w.push(
        &format!("({})", ors.join(" OR ")),
        like_cols.iter().map(|_| Value::Text(pat.clone())),
    );
}

/// `WHERE` for security events.
pub(crate) fn event_where(f: &EventFilter, fts: bool) -> Where {
    let mut w = Where::default();
    w.range(&f.range);
    if let Some(s) = f.min_severity {
        w.push("severity >= ?", [Value::Integer(severity_rank(s))]);
    }
    match f.client {
        Some(ClientFilter::Addr(a)) => w.eq_text("src_ip", a.to_string()),
        Some(ClientFilter::Id(id)) => w.eq_text("client_id", id.to_string()),
        None => {}
    }
    if let Some(d) = f.destination {
        w.eq_text("dst_ip", d.to_string());
    }
    if let Some(a) = f.addr {
        w.push(
            "(src_ip = ? OR dst_ip = ?)",
            [Value::Text(a.to_string()), Value::Text(a.to_string())],
        );
    }
    if let Some(c) = f.component {
        w.eq_text("component", enum_name(&c));
    }
    if let Some(a) = f.action {
        w.eq_text("action", enum_name(&a));
    }
    if let Some(c) = f.category {
        w.eq_text("category", enum_name(&c));
    }
    if let Some(t) = f.treatment {
        w.eq_text("treatment", enum_name(&t));
    }
    if let Some(t) = &f.text {
        text_clause(
            &mut w,
            t,
            fts,
            "security_event_fts",
            &["description", "rule_key", "rule_msg"],
        );
    }
    w
}

/// `WHERE` for proxy transactions.
pub(crate) fn proxy_where(f: &ProxyFilter) -> Where {
    let mut w = Where::default();
    w.range(&f.range);
    match f.client {
        Some(ClientFilter::Addr(a)) => w.eq_text("client_ip", a.to_string()),
        Some(ClientFilter::Id(id)) => w.eq_text("client_id", id.to_string()),
        None => {}
    }
    if let Some(h) = f.host.as_deref().map(str::trim).filter(|h| !h.is_empty()) {
        w.push("host LIKE ? ESCAPE '\\'", [Value::Text(like_pattern(h))]);
    }
    if let Some(r) = f.result {
        w.eq_text("result", enum_name(&r));
    }
    if let Some(t) = f.treatment {
        w.eq_text("treatment", enum_name(&t));
    }
    if let Some(t) = f.text.as_deref().map(str::trim).filter(|t| !t.is_empty()) {
        w.push("url LIKE ? ESCAPE '\\'", [Value::Text(like_pattern(t))]);
    }
    w
}

/// `WHERE` for operational events.
pub(crate) fn op_where(f: &OpEventFilter, fts: bool) -> Where {
    let mut w = Where::default();
    w.range(&f.range);
    if let Some(c) = f.component {
        w.eq_text("component", enum_name(&c));
    }
    if let Some(s) = f.min_severity {
        w.push("severity >= ?", [Value::Integer(severity_rank(s))]);
    }
    if let Some(t) = &f.text {
        text_clause(&mut w, t, fts, "op_event_fts", &["description"]);
    }
    w
}

/// Pagination cursor: the sort tuple of the last returned row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cursor {
    sort: char,
    key: i64,
    ts: i64,
    day: i32,
    id: i64,
}

impl Cursor {
    fn encode(&self) -> String {
        format!(
            "v1.{}.{}.{}.{}.{}",
            self.sort, self.key, self.ts, self.day, self.id
        )
    }

    fn decode(s: &str, sort: SortKey) -> TelemetryResult<Cursor> {
        let parts: Vec<&str> = s.split('.').collect();
        let [v, code, key, ts, day, id] = parts.as_slice() else {
            return Err(TelemetryError::InvalidCursor);
        };
        let code = code.chars().next().ok_or(TelemetryError::InvalidCursor)?;
        if *v != "v1" || code != sort.code() {
            return Err(TelemetryError::InvalidCursor);
        }
        let p = |x: &str| x.parse::<i64>().map_err(|_| TelemetryError::InvalidCursor);
        Ok(Cursor {
            sort: code,
            key: p(key)?,
            ts: p(ts)?,
            day: day.parse().map_err(|_| TelemetryError::InvalidCursor)?,
            id: p(id)?,
        })
    }
}

/// A row located by its sort tuple.
#[derive(Debug, Clone)]
pub(crate) struct Located {
    key: i64,
    ts: i64,
    day: i32,
    id: i64,
    pub(crate) body: String,
}

impl Located {
    fn tuple(&self) -> (i64, i64, i32, i64) {
        (self.key, self.ts, self.day, self.id)
    }
}

/// Dataset description for the paging engine.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Dataset {
    pub(crate) table: &'static str,
    severity: bool,
    bytes: bool,
}

pub(crate) const SECURITY: Dataset = Dataset {
    table: "security_event",
    severity: true,
    bytes: false,
};
pub(crate) const PROXY: Dataset = Dataset {
    table: "proxy_tx",
    severity: false,
    bytes: true,
};
pub(crate) const OPERATIONAL: Dataset = Dataset {
    table: "op_event",
    severity: true,
    bytes: false,
};

impl Dataset {
    fn key_col(&self, s: SortKey) -> TelemetryResult<&'static str> {
        match s {
            SortKey::Time => Ok("ts"),
            SortKey::Severity if self.severity => Ok("severity"),
            SortKey::Bytes if self.bytes => Ok("bytes_to_client"),
            other => Err(TelemetryError::InvalidQuery(format!(
                "{} cannot be sorted by {other:?}",
                self.table
            ))),
        }
    }
}

/// One page of located rows plus the next cursor and optional total.
pub(crate) struct RawPage {
    pub(crate) rows: Vec<Located>,
    pub(crate) next_cursor: Option<String>,
    pub(crate) total: Option<u64>,
}

/// Generic paging over partitions.
pub(crate) fn page_rows(
    store: &Store,
    ds: Dataset,
    range: &TimeRange,
    w: &Where,
    p: &PageRequest,
) -> TelemetryResult<RawPage> {
    let key_col = ds.key_col(p.sort)?;
    let limit = p.limit.clamp(1, MAX_LIMIT) as usize;
    let cursor = p
        .cursor
        .as_deref()
        .map(|c| Cursor::decode(c, p.sort))
        .transpose()?;
    let asc = p.dir == SortDir::Asc;
    let mut days = store.partitions_between(range.from, range.to);
    if !asc {
        days.reverse();
    }
    let dir = if asc { "ASC" } else { "DESC" };
    let (gt, ge) = if asc { (">", ">=") } else { ("<", "<=") };
    let mut rows: Vec<Located> = Vec::new();
    for day in days {
        let ord = day.ordinal();
        let mut params = w.params.clone();
        let mut cond = String::new();
        if let Some(c) = cursor {
            let n = params.len();
            params.push(Value::Integer(c.key));
            params.push(Value::Integer(c.ts));
            let (k, t) = (n + 1, n + 2);
            let after_day = if asc { ord > c.day } else { ord < c.day };
            cond = if ord == c.day {
                params.push(Value::Integer(c.id));
                let i = n + 3;
                format!(
                    " AND ({key_col} {gt} ?{k} OR ({key_col} = ?{k} AND (ts {gt} ?{t} OR (ts = ?{t} AND id {gt} ?{i}))))"
                )
            } else if after_day {
                format!(" AND ({key_col} {gt} ?{k} OR ({key_col} = ?{k} AND ts {ge} ?{t}))")
            } else {
                format!(" AND ({key_col} {gt} ?{k} OR ({key_col} = ?{k} AND ts {gt} ?{t}))")
            };
        }
        let sql = format!(
            "SELECT id, {key_col}, ts, body FROM {} WHERE {}{cond} ORDER BY {key_col} {dir}, ts {dir}, id {dir} LIMIT {}",
            ds.table,
            w.sql(),
            limit + 1
        );
        let got = store.with_reader(day, |conn| {
            let mut stmt = conn.prepare(&sql)?;
            let it = stmt.query_map(rusqlite::params_from_iter(params.iter()), |r| {
                Ok(Located {
                    id: r.get(0)?,
                    key: r.get(1)?,
                    ts: r.get(2)?,
                    day: ord,
                    body: r.get(3)?,
                })
            })?;
            Ok(it.collect::<Result<Vec<_>, _>>()?)
        })?;
        rows.extend(got.unwrap_or_default());
        if p.sort == SortKey::Time && rows.len() > limit {
            break;
        }
    }
    rows.sort_by_key(Located::tuple);
    if !asc {
        rows.reverse();
    }
    let next_cursor = if rows.len() > limit {
        rows.truncate(limit);
        rows.last().map(|r| {
            Cursor {
                sort: p.sort.code(),
                key: r.key,
                ts: r.ts,
                day: r.day,
                id: r.id,
            }
            .encode()
        })
    } else {
        None
    };
    let total = if p.count_total {
        Some(count(store, ds.table, range, w)?)
    } else {
        None
    };
    Ok(RawPage {
        rows,
        next_cursor,
        total,
    })
}

/// Counts rows matching `w` over the partitions of `range`.
pub(crate) fn count(
    store: &Store,
    table: &str,
    range: &TimeRange,
    w: &Where,
) -> TelemetryResult<u64> {
    let sql = format!("SELECT count(*) FROM {table} WHERE {}", w.sql());
    let mut total = 0u64;
    for day in store.partitions_between(range.from, range.to) {
        let n = store.with_reader(day, |c| {
            Ok(
                c.query_row(&sql, rusqlite::params_from_iter(w.params.iter()), |r| {
                    r.get::<_, i64>(0)
                })?,
            )
        })?;
        total += u64::try_from(n.unwrap_or(0)).unwrap_or(0);
    }
    Ok(total)
}

/// Runs `f` on a reader of every partition overlapping `range`, oldest
/// first.
pub(crate) fn each_partition(
    store: &Store,
    range: &TimeRange,
    mut f: impl FnMut(PartitionDay, &Connection) -> TelemetryResult<()>,
) -> TelemetryResult<()> {
    for day in store.partitions_between(range.from, range.to) {
        store.with_reader(day, |c| f(day, c))?;
    }
    Ok(())
}

fn decode<T: serde::de::DeserializeOwned>(rows: Vec<Located>) -> TelemetryResult<Vec<T>> {
    rows.into_iter()
        .map(|r| serde_json::from_str(&r.body).map_err(TelemetryError::from))
        .collect()
}

/// Security events page (FLT-001).
pub fn security_events(
    store: &Store,
    f: &EventFilter,
    p: &PageRequest,
) -> TelemetryResult<SecurityEventPage> {
    let w = event_where(f, store.fts_enabled());
    let page = page_rows(store, SECURITY, &f.range, &w, p)?;
    Ok(SecurityEventPage {
        events: decode(page.rows)?,
        next_cursor: page.next_cursor,
        total: page.total,
    })
}

/// Proxy transactions page (PXY-003). `count_total` is ignored because the
/// API page has no total.
pub fn proxy_transactions(
    store: &Store,
    f: &ProxyFilter,
    p: &PageRequest,
) -> TelemetryResult<ProxyTransactionPage> {
    let w = proxy_where(f);
    let p = PageRequest {
        count_total: false,
        ..p.clone()
    };
    let page = page_rows(store, PROXY, &f.range, &w, &p)?;
    Ok(ProxyTransactionPage {
        transactions: decode(page.rows)?,
        next_cursor: page.next_cursor,
    })
}

/// Operational events page (MON-001 timeline).
pub fn operational_events(
    store: &Store,
    f: &OpEventFilter,
    p: &PageRequest,
) -> TelemetryResult<OperationalEventPage> {
    let w = op_where(f, store.fts_enabled());
    let page = page_rows(store, OPERATIONAL, &f.range, &w, p)?;
    Ok(OperationalEventPage {
        events: decode(page.rows)?,
        next_cursor: page.next_cursor,
        total: page.total,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::TelemetryRecord;
    use crate::model::tests::{op, proxy, security};
    use crate::store::StoreConfig;
    use crate::store::tests::{DAY1, rec};
    use vop_domain::Bytes;
    use vop_domain::security::RuleRef;

    const H: i64 = 3_600_000;

    /// 30 security events over 3 days (10 per day), varied fields.
    fn seeded(fts: bool) -> (tempfile::TempDir, Store) {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open_with(
            tmp.path(),
            StoreConfig {
                disable_fts: !fts,
                ..Default::default()
            },
        )
        .expect("open");
        let mut batch = Vec::new();
        for i in 0..30i64 {
            let ts = DAY1 + (i / 10) * 24 * H + (i % 10) * H;
            let mut e = security(&format!("eve:{i}"), ts);
            e.severity = [
                Severity::Info,
                Severity::Low,
                Severity::Medium,
                Severity::High,
                Severity::Critical,
            ][(i % 5) as usize];
            e.action = if i % 3 == 0 {
                Action::Blocked
            } else {
                Action::Alerted
            };
            e.category = if i % 2 == 0 {
                EventCategory::RoutedIds
            } else {
                EventCategory::PayloadIds
            };
            e.component = if i % 2 == 0 {
                Component::NetworkSuricata
            } else {
                Component::PayloadSuricata
            };
            e.treatment = Some(if i % 2 == 0 {
                FlowTreatment::DirectRoute
            } else {
                FlowTreatment::TransparentInterception
            });
            e.src = Some(format!("192.168.1.{}:5000", i % 4).parse().expect("sa"));
            e.description = if i == 7 {
                "Trojan beacon to evil_host".into()
            } else {
                format!("event number {i}")
            };
            e.rule = Some(RuleRef {
                source: "et-open".into(),
                sid: 100 + (i % 3) as u32,
                rev: 1,
                msg: None,
                classtype: None,
            });
            batch.push(rec(TelemetryRecord::Security(e)));
        }
        store.write_batch(&batch).expect("write");
        (tmp, store)
    }

    fn all_pages(store: &Store, f: &EventFilter, mut p: PageRequest) -> Vec<String> {
        let mut ids = Vec::new();
        loop {
            let page = security_events(store, f, &p).expect("page");
            ids.extend(page.events.iter().map(|e| e.id.0.clone()));
            match page.next_cursor {
                Some(c) => p.cursor = Some(c),
                None => break,
            }
        }
        ids
    }

    #[test]
    fn pagination_is_complete_and_ordered_across_partitions() {
        let (_t, store) = seeded(true);
        assert_eq!(store.partitions().len(), 3);
        let f = EventFilter::default();
        let desc = all_pages(
            &store,
            &f,
            PageRequest {
                limit: 7,
                ..Default::default()
            },
        );
        assert_eq!(desc.len(), 30);
        assert_eq!(desc.first().map(String::as_str), Some("eve:29"));
        let asc = all_pages(
            &store,
            &f,
            PageRequest {
                limit: 4,
                dir: SortDir::Asc,
                ..Default::default()
            },
        );
        let mut rev = desc.clone();
        rev.reverse();
        assert_eq!(asc, rev);
        // Severity sort: all rows, non-increasing severity.
        let p = PageRequest {
            sort: SortKey::Severity,
            limit: 6,
            ..Default::default()
        };
        let sev = all_pages(&store, &f, p.clone());
        assert_eq!(sev.len(), 30);
        let mut uniq = sev.clone();
        uniq.sort();
        uniq.dedup();
        assert_eq!(uniq.len(), 30, "no duplicates across pages");
        let first = security_events(&store, &f, &p).expect("p");
        assert!(
            first
                .events
                .iter()
                .all(|e| e.severity == Severity::Critical)
        );
        let asc_sev = all_pages(
            &store,
            &f,
            PageRequest {
                dir: SortDir::Asc,
                ..p
            },
        );
        assert_eq!(asc_sev.len(), 30);
        assert_eq!(asc_sev[0], "eve:0");
    }

    #[test]
    fn filters() {
        for fts in [true, false] {
            let (_t, store) = seeded(fts);
            let count = |f: EventFilter| {
                security_events(
                    &store,
                    &f,
                    &PageRequest {
                        count_total: true,
                        limit: 1000,
                        ..Default::default()
                    },
                )
                .expect("q")
                .total
                .expect("total")
            };
            let t0 = UtcTimestamp(DAY1);
            assert_eq!(
                count(EventFilter {
                    range: TimeRange::new(t0, UtcTimestamp(DAY1 + 24 * H)),
                    ..Default::default()
                }),
                10
            );
            assert_eq!(
                count(EventFilter {
                    range: TimeRange {
                        from: Some(UtcTimestamp(DAY1 + 48 * H)),
                        to: None
                    },
                    ..Default::default()
                }),
                10
            );
            assert_eq!(
                count(EventFilter {
                    min_severity: Some(Severity::High),
                    ..Default::default()
                }),
                12
            );
            assert_eq!(
                count(EventFilter {
                    action: Some(Action::Blocked),
                    ..Default::default()
                }),
                10
            );
            assert_eq!(
                count(EventFilter {
                    category: Some(EventCategory::PayloadIds),
                    ..Default::default()
                }),
                15
            );
            assert_eq!(
                count(EventFilter {
                    component: Some(Component::NetworkSuricata),
                    ..Default::default()
                }),
                15
            );
            assert_eq!(
                count(EventFilter {
                    treatment: Some(FlowTreatment::DirectRoute),
                    ..Default::default()
                }),
                15
            );
            let a: IpAddr = "192.168.1.1".parse().expect("ip");
            assert_eq!(
                count(EventFilter {
                    client: Some(ClientFilter::Addr(a)),
                    ..Default::default()
                }),
                8
            );
            assert_eq!(
                count(EventFilter {
                    addr: Some(a),
                    ..Default::default()
                }),
                8
            );
            let dst: IpAddr = "203.0.113.5".parse().expect("ip");
            assert_eq!(
                count(EventFilter {
                    destination: Some(dst),
                    ..Default::default()
                }),
                30
            );
            assert_eq!(
                count(EventFilter {
                    client: Some(ClientFilter::Id(ClientId::new())),
                    ..Default::default()
                }),
                0
            );
            assert_eq!(
                count(EventFilter {
                    text: Some("trojan BEACON".into()),
                    ..Default::default()
                }),
                1,
                "case-insensitive"
            );
            assert_eq!(
                count(EventFilter {
                    text: Some("Trojan beacon".into()),
                    ..Default::default()
                }),
                1
            );
            assert_eq!(
                count(EventFilter {
                    text: Some("evil_host".into()),
                    ..Default::default()
                }),
                1
            );
            assert_eq!(
                count(EventFilter {
                    text: Some("et-open:101".into()),
                    ..Default::default()
                }),
                10
            );
            assert_eq!(
                count(EventFilter {
                    text: Some("   ".into()),
                    ..Default::default()
                }),
                30
            );
            assert_eq!(
                count(EventFilter {
                    text: Some("%".into()),
                    ..Default::default()
                }),
                0
            );
            let combined = EventFilter {
                action: Some(Action::Blocked),
                category: Some(EventCategory::RoutedIds),
                min_severity: Some(Severity::Medium),
                ..Default::default()
            };
            // i in {0,6,12,18,24}: severities Info, Low, Medium, High, Critical → 3.
            assert_eq!(count(combined), 3);
        }
    }

    #[test]
    fn invalid_cursor_and_sort() {
        let (_t, store) = seeded(true);
        let f = EventFilter::default();
        for bad in [
            "",
            "v1.t.1.2.3",
            "v2.t.1.2.3.4",
            "v1.s.1.2.3.4",
            "v1.t.x.2.3.4",
            "v1.t.1.2.y.4",
            "v1..1.2.3.4",
        ] {
            let p = PageRequest {
                cursor: Some(bad.into()),
                ..Default::default()
            };
            assert!(
                matches!(
                    security_events(&store, &f, &p),
                    Err(TelemetryError::InvalidCursor)
                ),
                "{bad}"
            );
        }
        let p = PageRequest {
            sort: SortKey::Bytes,
            ..Default::default()
        };
        assert!(matches!(
            security_events(&store, &f, &p),
            Err(TelemetryError::InvalidQuery(_))
        ));
        let p = PageRequest {
            sort: SortKey::Severity,
            ..Default::default()
        };
        assert!(proxy_transactions(&store, &ProxyFilter::default(), &p).is_err());
    }

    #[test]
    fn api_conversions() {
        let q = SecurityEventQuery {
            from: Some(UtcTimestamp(1)),
            severity: Some(Severity::High),
            q: Some("x".into()),
            limit: Some(5),
            sort: SortDir::Asc,
            ..Default::default()
        };
        let (f, p) = EventFilter::from_api(&q);
        assert_eq!(f.range.from, Some(UtcTimestamp(1)));
        assert_eq!(f.min_severity, Some(Severity::High));
        assert_eq!((p.limit, p.dir), (5, SortDir::Asc));
        let pq = ProxyTransactionQuery {
            client: Some("10.0.0.1".parse().expect("ip")),
            host: Some("h".into()),
            ..Default::default()
        };
        let (pf, pp) = ProxyFilter::from_api(&pq);
        assert!(matches!(pf.client, Some(ClientFilter::Addr(_))));
        assert_eq!(pp.limit, DEFAULT_LIMIT);
    }

    #[test]
    fn proxy_and_operational_queries() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path()).expect("open");
        let mut batch = Vec::new();
        for i in 0..12i64 {
            let mut p = proxy(&format!("tx{i}"), DAY1 + i * H * 5);
            p.bytes_to_client = Bytes(1000 * (i as u64 % 4));
            p.origin_host = if i % 2 == 0 {
                "Downloads.example.com".into()
            } else {
                "cdn.other.net".into()
            };
            p.sanitized_url = format!("https://{}/file{i}.bin", p.origin_host);
            p.result = if i % 3 == 0 {
                ProxyResult::Hit
            } else {
                ProxyResult::Miss
            };
            p.client_id = (i == 5).then(ClientId::new);
            batch.push(rec(TelemetryRecord::Proxy(p)));
            let mut o = op(&format!("o{i}"), DAY1 + i * H);
            o.severity = if i == 3 {
                Severity::High
            } else {
                Severity::Info
            };
            o.description = if i == 3 {
                "VM restart limit reached".into()
            } else {
                "heartbeat ok".into()
            };
            batch.push(rec(TelemetryRecord::Operational(o)));
        }
        store.write_batch(&batch).expect("w");
        let all = PageRequest {
            limit: 100,
            ..Default::default()
        };
        let p = proxy_transactions(
            &store,
            &ProxyFilter {
                host: Some("example.COM".into()),
                ..Default::default()
            },
            &all,
        )
        .expect("q");
        assert_eq!(p.transactions.len(), 6);
        let p = proxy_transactions(
            &store,
            &ProxyFilter {
                result: Some(ProxyResult::Hit),
                ..Default::default()
            },
            &all,
        )
        .expect("q");
        assert_eq!(p.transactions.len(), 4);
        let p = proxy_transactions(
            &store,
            &ProxyFilter {
                text: Some("file1".into()),
                ..Default::default()
            },
            &all,
        )
        .expect("q");
        assert_eq!(p.transactions.len(), 3, "file1, file10, file11");
        let ip: IpAddr = "192.168.1.20".parse().expect("ip");
        let p = proxy_transactions(
            &store,
            &ProxyFilter {
                client: Some(ClientFilter::Addr(ip)),
                treatment: Some(FlowTreatment::TransparentInterception),
                ..Default::default()
            },
            &all,
        )
        .expect("q");
        assert_eq!(p.transactions.len(), 12);
        let p = proxy_transactions(
            &store,
            &ProxyFilter {
                client: Some(ClientFilter::Id(ClientId::new())),
                ..Default::default()
            },
            &all,
        )
        .expect("q");
        assert!(p.transactions.is_empty());
        let by_bytes = PageRequest {
            sort: SortKey::Bytes,
            limit: 5,
            ..Default::default()
        };
        let p1 = proxy_transactions(&store, &ProxyFilter::default(), &by_bytes).expect("q");
        assert!(
            p1.transactions
                .iter()
                .all(|t| t.bytes_to_client == Bytes(3000) || t.bytes_to_client == Bytes(2000))
        );
        assert!(p1.next_cursor.is_some());

        let f = OpEventFilter {
            min_severity: Some(Severity::High),
            ..Default::default()
        };
        let o = operational_events(
            &store,
            &f,
            &PageRequest {
                count_total: true,
                ..Default::default()
            },
        )
        .expect("q");
        assert_eq!(o.total, Some(1));
        assert_eq!(o.events[0].description, "VM restart limit reached");
        let f = OpEventFilter {
            text: Some("restart".into()),
            component: Some(Component::Controller),
            ..Default::default()
        };
        assert_eq!(
            operational_events(&store, &f, &PageRequest::default())
                .expect("q")
                .events
                .len(),
            1
        );
        let p = PageRequest {
            sort: SortKey::Severity,
            ..Default::default()
        };
        let o = operational_events(&store, &OpEventFilter::default(), &p).expect("q");
        assert_eq!(o.events[0].severity, Severity::High);
    }

    #[test]
    fn helpers() {
        assert_eq!(like_pattern("a%b_c\\"), "%a\\%b\\_c\\\\%");
        assert_eq!(
            fts_query("foo-bar \"x\""),
            Some("\"foo\"* \"bar\"* \"x\"*".into())
        );
        assert_eq!(fts_query("--"), None);
        assert_eq!(Where::default().sql(), "1");
    }
}
