//! Requirements: PERF-003, REL-001, QUAL-003, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b30d3c-3c69-4244-b223-6b46ab468387
//!
//! Host resource series in the evidence of the performance trials
//! (FG-07 and AT-32; PERF-003: "CPU/RAM/storage/network utilization, and
//! any thermal or resource bottlenecks") and of the soak (AT-33; REL-001:
//! "resource consumption"). These are the HW-06 (memory) and HW-09
//! (thermal) figures of the target appliance host.
//!
//! The controller samples the host every 2 s (vop-telemetry) and keeps the
//! series: 1 s rows for an hour, then per-minute mean, minimum and maximum
//! for the retention window (30 days by default). After the trials or the
//! soak, the harness exports [`HOST_RESOURCE_METRICS`] through the API:
//! `POST /telemetry/export` with the metrics dataset, JSON lines, a window
//! widened by a minute on each side (minute rows start before the window)
//! and the metric names. The soak is one export. The trials are grouped
//! ([`Window::groups`]): trials less than [`GROUP_GAP_MS`] apart share an
//! export, and trials further apart get their own. The exported time, and
//! so the file size, grows with the time the trials ran, not with the days
//! between the first and the last trial of a matrix (the controller's
//! download and vop-qual's response limit hold a whole file in memory).
//! For each export the harness waits for the operation, downloads the
//! file, keeps the rows that start inside the requested window (so no row
//! is counted twice) and finally keeps:
//!
//! * the rows, as `logs/host-resources.jsonl` of the test;
//! * per series (name and labels), the unit, minimum, maximum (and when it
//!   occurred) and sample-weighted mean, for the whole window and for each
//!   part (one per performance trial), in the step's raw evidence
//!   (`host_resources`);
//! * a one-line summary of the peaks in the step's observed text.
//!
//! Recording never changes the step's verdict. When an export fails, the
//! observed text and the raw evidence say why (and which trials it
//! covered), so a missing series is visible rather than silently absent.

use crate::uds::ApiTransport;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;
use tokio::time::Instant;
use vop_contracts::api::{
    API_PREFIX, ExportDataset, ExportFormat, OperationAccepted, TelemetryExportRequest,
    TelemetryExportStatus, paths,
};
use vop_contracts::metrics as m;
use vop_domain::UtcTimestamp;

/// The host metrics recorded (vop-telemetry names).
pub const HOST_RESOURCE_METRICS: [&str; 14] = [
    m::HOST_CPU_UTIL,
    m::HOST_MEM_USED,
    m::HOST_MEM_UTIL,
    m::HOST_SWAP_TOTAL,
    m::HOST_SWAP_USED,
    m::HOST_MEM_PRESSURE_SOME_AVG10,
    m::HOST_MEM_PRESSURE_SOME_AVG60,
    m::HOST_MEM_PRESSURE_FULL_AVG10,
    m::HOST_MEM_PRESSURE_FULL_AVG60,
    m::HOST_CPU_TEMP,
    m::HOST_CPU_FREQ_MIN,
    m::HOST_CPU_FREQ_AVG,
    m::HOST_CPU_FREQ_MAX,
    m::HOST_DISK_UTIL,
];

/// Name of the rows file under the test's `logs/`.
pub const LOG_NAME: &str = "host-resources.jsonl";

/// Longest wait for the export operation.
pub const EXPORT_TIMEOUT: Duration = Duration::from_secs(300);

/// Width of a minute row (ms); the export window is widened by it.
const MINUTE_MS: i64 = 60_000;

/// Trials that start at most this long (ms) after the end of the previous
/// ones are exported together (15 minutes: back-to-back trials of one
/// session share an export; a later session gets its own).
pub const GROUP_GAP_MS: i64 = 15 * MINUTE_MS;

// Groups are more than two widening margins apart, so their export
// windows never overlap.
const _: () = assert!(GROUP_GAP_MS > 2 * MINUTE_MS);

/// A time window of the evidence (a performance trial, or the soak).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Window {
    /// What the window is (the trial's evidence path, or `soak`).
    pub label: String,
    /// Start.
    pub from: UtcTimestamp,
    /// End.
    pub to: UtcTimestamp,
}

impl Window {
    /// The smallest window covering `parts`.
    pub fn span(label: &str, parts: &[Window]) -> Option<Window> {
        Some(Window {
            label: label.to_owned(),
            from: parts.iter().map(|w| w.from).min()?,
            to: parts.iter().map(|w| w.to).max()?,
        })
    }

    /// `parts` grouped into the windows that are exported: in start order,
    /// a part joins the current group when it starts at most `max_gap_ms`
    /// after the group's end, otherwise it opens a new group. Groups are
    /// labelled `<label> <n>` (from 1) and are more than `max_gap_ms`
    /// apart.
    pub fn groups(label: &str, parts: &[Window], max_gap_ms: i64) -> Vec<Window> {
        let mut sorted: Vec<&Window> = parts.iter().collect();
        sorted.sort_by_key(|w| (w.from, w.to));
        let mut out: Vec<Window> = Vec::new();
        for w in sorted {
            match out.last_mut() {
                Some(g) if w.from.as_millis() <= g.to.as_millis().saturating_add(max_gap_ms) => {
                    g.to = g.to.max(w.to);
                }
                _ => out.push(Window {
                    label: format!("{label} {}", out.len() + 1),
                    from: w.from,
                    to: w.to,
                }),
            }
        }
        out
    }

    /// `self` widened by `ms` on each side.
    fn widened(&self, ms: i64) -> Window {
        Window {
            label: self.label.clone(),
            from: UtcTimestamp(self.from.as_millis().saturating_sub(ms)),
            to: UtcTimestamp(self.to.as_millis().saturating_add(ms)),
        }
    }

    /// `other` lies inside `self`.
    fn contains(&self, other: &Window) -> bool {
        self.from <= other.from && other.to <= self.to
    }

    fn to_json(&self) -> Value {
        json!({ "label": self.label, "from": self.from.to_rfc3339(), "to": self.to.to_rfc3339() })
    }
}

/// One exported metric row (the metrics columns of vop-telemetry's export).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Row {
    /// Sample time (1 s rows) or minute start (RFC 3339).
    pub ts: String,
    /// Sampling interval, or 60 000 for minute rows.
    pub resolution_ms: i64,
    /// Metric name.
    pub name: String,
    /// Labels as JSON text.
    pub labels: String,
    /// Unit.
    #[serde(default)]
    pub unit: Option<String>,
    /// Value (minute rows: mean of the available samples).
    #[serde(default)]
    pub value: Option<f64>,
    /// Minimum.
    #[serde(default)]
    pub min: Option<f64>,
    /// Maximum.
    #[serde(default)]
    pub max: Option<f64>,
    /// Available samples.
    #[serde(default)]
    pub samples: u64,
}

impl Row {
    fn start(&self) -> Option<i64> {
        UtcTimestamp::parse_rfc3339(&self.ts)
            .ok()
            .map(UtcTimestamp::as_millis)
    }

    /// The row starts inside `[w.from, w.to)` (the export's own range).
    fn starts_in(&self, w: &Window) -> bool {
        self.start()
            .is_some_and(|s| w.from.as_millis() <= s && s < w.to.as_millis())
    }

    /// The row covers `[ts, ts + resolution)` and that overlaps `w`.
    fn overlaps(&self, w: &Window) -> bool {
        self.start().is_some_and(|s| {
            s < w.to.as_millis() && s + self.resolution_ms.max(1) > w.from.as_millis()
        })
    }

    /// Labels without `host` (the same on every row).
    fn series_labels(&self) -> BTreeMap<String, String> {
        let mut l: BTreeMap<String, String> =
            serde_json::from_str(&self.labels).unwrap_or_default();
        l.remove(m::LABEL_HOST);
        l
    }
}

/// Summary of one series over a window.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct SeriesSummary {
    /// Metric name.
    pub name: String,
    /// Labels (without `host`), e.g. `sensor` or `path`.
    pub labels: BTreeMap<String, String>,
    /// Unit.
    pub unit: Option<String>,
    /// Rows in the window.
    pub rows: u64,
    /// Available samples in the window.
    pub samples: u64,
    /// Minimum.
    pub min: Option<f64>,
    /// Maximum.
    pub max: Option<f64>,
    /// Time of the row holding the maximum.
    pub max_at: Option<String>,
    /// Sample-weighted mean.
    pub mean: Option<f64>,
}

fn order(name: &str) -> usize {
    HOST_RESOURCE_METRICS
        .iter()
        .position(|n| *n == name)
        .unwrap_or(HOST_RESOURCE_METRICS.len())
}

/// Per-series summaries of the rows overlapping `window` (all rows when
/// `None`), in [`HOST_RESOURCE_METRICS`] order.
pub fn summarize(rows: &[Row], window: Option<&Window>) -> Vec<SeriesSummary> {
    let mut by: BTreeMap<(usize, String, String), (SeriesSummary, f64)> = BTreeMap::new();
    for r in rows.iter().filter(|r| window.is_none_or(|w| r.overlaps(w))) {
        let labels = r.series_labels();
        let key = (
            order(&r.name),
            r.name.clone(),
            serde_json::to_string(&labels).unwrap_or_default(),
        );
        let (s, weighted) = by.entry(key).or_insert_with(|| {
            (
                SeriesSummary {
                    name: r.name.clone(),
                    labels,
                    unit: r.unit.clone(),
                    rows: 0,
                    samples: 0,
                    min: None,
                    max: None,
                    max_at: None,
                    mean: None,
                },
                0.0,
            )
        });
        s.rows += 1;
        let Some(v) = r.value.filter(|v| v.is_finite()) else {
            continue;
        };
        let n = r.samples.max(1);
        s.samples += n;
        *weighted += v * n as f64;
        let lo = r.min.filter(|x| x.is_finite()).unwrap_or(v);
        let hi = r.max.filter(|x| x.is_finite()).unwrap_or(v);
        if s.min.is_none_or(|m| lo < m) {
            s.min = Some(lo);
        }
        if s.max.is_none_or(|m| hi > m) {
            s.max = Some(hi);
            s.max_at = Some(r.ts.clone());
        }
    }
    by.into_values()
        .map(|(mut s, weighted)| {
            if s.samples > 0 {
                s.mean = Some(weighted / s.samples as f64);
            }
            s
        })
        .collect()
}

fn fmt_value(v: f64, unit: Option<&str>) -> String {
    match unit {
        Some("percent") => format!("{v:.1} %"),
        Some("bytes") => format!("{:.2} GiB", v / f64::from(1u32 << 30)),
        Some("celsius") => format!("{v:.1} °C"),
        Some("hertz") => format!("{:.2} GHz", v / 1e9),
        _ => format!("{v}"),
    }
}

fn named<'a>(
    series: &'a [SeriesSummary],
    name: &'a str,
) -> impl Iterator<Item = &'a SeriesSummary> + 'a {
    series.iter().filter(move |s| s.name == name)
}

/// `<label> max <value>[ (<label value>)]` over every series of `name`.
fn max_of(series: &[SeriesSummary], label: &str, name: &str) -> String {
    let best = named(series, name)
        .filter_map(|s| s.max.map(|v| (v, s)))
        .max_by(|a, b| a.0.total_cmp(&b.0));
    match best {
        Some((v, s)) => {
            let which = s
                .labels
                .values()
                .next()
                .map(|l| format!(" ({l})"))
                .unwrap_or_default();
            format!("{label} max {}{which}", fmt_value(v, s.unit.as_deref()))
        }
        None => format!("{label} not recorded"),
    }
}

/// One-line summary of the peaks that matter for HW-06/HW-09: CPU and
/// memory use, swap, memory pressure, the hottest CPU sensor and the range
/// of the highest CPU clock (a drop under load is throttling).
pub fn peaks(series: &[SeriesSummary]) -> String {
    let clock = match named(series, m::HOST_CPU_FREQ_MAX).find_map(|s| Some((s.min?, s.max?, s))) {
        Some((lo, hi, s)) => format!(
            "highest CPU clock {}..{}",
            fmt_value(lo, s.unit.as_deref()),
            fmt_value(hi, s.unit.as_deref())
        ),
        None => "highest CPU clock not recorded".to_owned(),
    };
    [
        max_of(series, "CPU", m::HOST_CPU_UTIL),
        max_of(series, "memory", m::HOST_MEM_UTIL),
        max_of(series, "swap used", m::HOST_SWAP_USED),
        max_of(
            series,
            "memory pressure some/10 s",
            m::HOST_MEM_PRESSURE_SOME_AVG10,
        ),
        max_of(series, "full/10 s", m::HOST_MEM_PRESSURE_FULL_AVG10),
        max_of(series, "CPU temperature", m::HOST_CPU_TEMP),
        clock,
    ]
    .join(", ")
}

/// The rows as JSON lines (the `logs/` file).
pub fn rows_jsonl(rows: &[Row]) -> Vec<u8> {
    let mut out = Vec::new();
    for r in rows {
        if let Ok(mut line) = serde_json::to_vec(r) {
            line.push(b'\n');
            out.extend_from_slice(&line);
        }
    }
    out
}

/// Parses an export file; keeps the rows of [`HOST_RESOURCE_METRICS`] and
/// counts the lines that are not such rows.
pub fn parse_rows(body: &[u8]) -> (Vec<Row>, u64) {
    let mut rows = Vec::new();
    let mut ignored = 0;
    for line in String::from_utf8_lossy(body).lines() {
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Row>(line) {
            Ok(r) if HOST_RESOURCE_METRICS.contains(&r.name.as_str()) => rows.push(r),
            _ => ignored += 1,
        }
    }
    (rows, ignored)
}

async fn request(
    api: &dyn ApiTransport,
    method: &str,
    target: &str,
    body: Option<&[u8]>,
) -> Result<Vec<u8>, String> {
    let r = api
        .request(method, &format!("{API_PREFIX}{target}"), body)
        .await
        .map_err(|e| format!("{method} {target}: {e}"))?;
    if r.is_success() {
        Ok(r.body)
    } else {
        Err(format!(
            "{method} {target} returned HTTP {}: {}",
            r.status,
            String::from_utf8_lossy(&r.body)
                .chars()
                .take(300)
                .collect::<String>()
        ))
    }
}

/// Exports the host resource metrics of `[from, to)` and returns the rows
/// and the raw export evidence (operation id, status, ignored lines).
pub async fn export(
    api: &dyn ApiTransport,
    from: UtcTimestamp,
    to: UtcTimestamp,
    poll: Duration,
    timeout: Duration,
) -> Result<(Vec<Row>, Value), String> {
    let req = TelemetryExportRequest {
        dataset: ExportDataset::Metrics,
        format: ExportFormat::Jsonl,
        from: Some(from),
        to: Some(to),
        metrics: Some(
            HOST_RESOURCE_METRICS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        ),
    };
    let body = serde_json::to_vec(&req).map_err(|e| e.to_string())?;
    let accepted = request(api, "POST", paths::TELEMETRY_EXPORT, Some(&body)).await?;
    let accepted: OperationAccepted = serde_json::from_slice(&accepted).map_err(|e| {
        format!(
            "POST {}: response does not match the contract: {e}",
            paths::TELEMETRY_EXPORT
        )
    })?;
    let id = accepted.operation_id.to_string();
    let item = paths::TELEMETRY_EXPORT_ITEM.replace("{id}", &id);
    let deadline = Instant::now() + timeout;
    let status = loop {
        let raw = request(api, "GET", &item, None).await?;
        let status: TelemetryExportStatus = serde_json::from_slice(&raw)
            .map_err(|e| format!("GET {item}: response does not match the contract: {e}"))?;
        if status.ready {
            break status;
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "export {id} was not ready within {} s",
                timeout.as_secs()
            ));
        }
        tokio::time::sleep(poll).await;
    };
    let file = request(api, "GET", &format!("{item}?download=true"), None).await?;
    let (rows, ignored) = parse_rows(&file);
    let raw = json!({
        "operation_id": id,
        "status": serde_json::to_value(&status).unwrap_or(Value::Null),
        "bytes": file.len(),
        "ignored_lines": ignored,
    });
    Ok((rows, raw))
}

/// What a recording adds to a step.
#[derive(Debug, Clone, PartialEq)]
pub struct Recording {
    /// `host_resources` of the step's raw evidence.
    pub raw: Value,
    /// Text appended to the step's observed result.
    pub observed: String,
    /// Contents of `logs/host-resources.jsonl` (absent without rows).
    pub log: Option<Vec<u8>>,
}

/// Records the host resources of `span` (and of each of `parts`). Without
/// parts `span` is one export; otherwise each group of nearby parts
/// ([`Window::groups`], [`GROUP_GAP_MS`]) is.
pub async fn record(
    api: &dyn ApiTransport,
    span: &Window,
    parts: &[Window],
    poll: Duration,
    timeout: Duration,
) -> Recording {
    let groups = if parts.is_empty() {
        vec![span.clone()]
    } else {
        Window::groups("export", parts, GROUP_GAP_MS)
    };
    let mut rows: Vec<Row> = Vec::new();
    let mut exports: Vec<Value> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    for g in &groups {
        let w = g.widened(MINUTE_MS);
        let mut entry = json!({ "window": w.to_json() });
        if !parts.is_empty() {
            entry["parts"] = json!(
                parts
                    .iter()
                    .filter(|p| g.contains(p))
                    .map(|p| p.label.as_str())
                    .collect::<Vec<_>>()
            );
        }
        match export(api, w.from, w.to, poll, timeout).await {
            Ok((got, export_raw)) => {
                // Only the rows of the requested range: a row is kept by
                // exactly one export, as the export windows are disjoint.
                let (inside, outside): (Vec<Row>, Vec<Row>) =
                    got.into_iter().partition(|r| r.starts_in(&w));
                entry["export"] = export_raw;
                entry["rows"] = json!(inside.len());
                entry["outside_window"] = json!(outside.len());
                rows.extend(inside);
            }
            Err(e) => {
                entry["error"] = json!(e);
                errors.push(if groups.len() > 1 {
                    format!("{}..{}: {e}", w.from.to_rfc3339(), w.to.to_rfc3339())
                } else {
                    e
                });
            }
        }
        exports.push(entry);
    }
    let mut raw = json!({
        "window": span.to_json(),
        "metrics": HOST_RESOURCE_METRICS,
        "exports": exports,
    });
    if errors.len() == groups.len() {
        raw["error"] = json!(errors.join("; "));
        return Recording {
            raw,
            observed: format!("host resources not recorded: {}", errors.join("; ")),
            log: None,
        };
    }
    let overall = summarize(&rows, Some(span));
    let per_part: Vec<Value> = parts
        .iter()
        .map(|p| {
            let s = summarize(&rows, Some(p));
            let mut v = p.to_json();
            v["peaks"] = json!(peaks(&s));
            v["series"] = json!(s);
            v
        })
        .collect();
    let mut observed = if rows.is_empty() {
        format!(
            "host resources: the controller holds no host samples for {}..{}",
            span.from.to_rfc3339(),
            span.to.to_rfc3339()
        )
    } else {
        format!("host resources ({LOG_NAME}): {}", peaks(&overall))
    };
    if !errors.is_empty() {
        observed.push_str(&format!(
            "; {} of {} host resource exports failed: {}",
            errors.len(),
            groups.len(),
            errors.join("; ")
        ));
        raw["errors"] = json!(errors);
    }
    raw["rows"] = json!(rows.len());
    raw["series"] = json!(overall);
    raw["parts"] = json!(per_part);
    Recording {
        raw,
        observed,
        log: (!rows.is_empty()).then(|| rows_jsonl(&rows)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ts(s: &str) -> UtcTimestamp {
        UtcTimestamp::parse_rfc3339(s).expect("ts")
    }

    fn row(t: &str, res: i64, name: &str, labels: &str, unit: &str, v: [f64; 3], n: u64) -> Row {
        Row {
            ts: t.into(),
            resolution_ms: res,
            name: name.into(),
            labels: labels.into(),
            unit: Some(unit.into()),
            value: Some(v[0]),
            min: Some(v[1]),
            max: Some(v[2]),
            samples: n,
        }
    }

    const TCTL: &str = r#"{"host":"host","sensor":"k10temp/Tctl"}"#;
    const TCCD1: &str = r#"{"host":"host","sensor":"k10temp/Tccd1"}"#;

    #[test]
    fn summaries_weight_samples_and_respect_windows() {
        let rows = vec![
            row(
                "2026-12-16T10:00:00.000Z",
                60_000,
                m::HOST_CPU_TEMP,
                TCTL,
                "celsius",
                [50.0, 41.6, 61.0],
                30,
            ),
            row(
                "2026-12-16T10:01:00.000Z",
                60_000,
                m::HOST_CPU_TEMP,
                TCTL,
                "celsius",
                [80.0, 70.0, 91.5],
                10,
            ),
            row(
                "2026-12-16T10:01:00.000Z",
                60_000,
                m::HOST_CPU_TEMP,
                TCCD1,
                "celsius",
                [70.0, 60.0, 85.0],
                30,
            ),
            row(
                "2026-12-16T10:05:00.000Z",
                60_000,
                m::HOST_CPU_TEMP,
                TCTL,
                "celsius",
                [40.0, 39.0, 42.0],
                30,
            ),
            // An unavailable minute counts as a row, never as a 0.
            Row {
                value: None,
                min: None,
                max: None,
                samples: 0,
                ..row(
                    "2026-12-16T10:02:00.000Z",
                    60_000,
                    m::HOST_SWAP_USED,
                    "{}",
                    "bytes",
                    [0.0; 3],
                    0,
                )
            },
            row(
                "2026-12-16T10:00:30.000Z",
                2_000,
                m::HOST_CPU_UTIL,
                "{}",
                "percent",
                [12.5, 12.5, 12.5],
                1,
            ),
        ];
        let all = summarize(&rows, None);
        assert_eq!(
            all.iter()
                .map(|s| (s.name.as_str(), s.labels.get("sensor").map(String::as_str)))
                .collect::<Vec<_>>(),
            vec![
                (m::HOST_CPU_UTIL, None),
                (m::HOST_SWAP_USED, None),
                (m::HOST_CPU_TEMP, Some("k10temp/Tccd1")),
                (m::HOST_CPU_TEMP, Some("k10temp/Tctl")),
            ],
            "metric order, then labels; host label dropped"
        );
        let tctl = &all[3];
        assert_eq!((tctl.rows, tctl.samples), (3, 70));
        assert_eq!((tctl.min, tctl.max), (Some(39.0), Some(91.5)));
        assert_eq!(tctl.max_at.as_deref(), Some("2026-12-16T10:01:00.000Z"));
        let mean = (50.0 * 30.0 + 80.0 * 10.0 + 40.0 * 30.0) / 70.0;
        assert!((tctl.mean.expect("mean") - mean).abs() < 1e-9);
        assert_eq!(all[1].rows, 1);
        assert_eq!((all[1].samples, all[1].max, all[1].mean), (0, None, None));

        // A trial from 10:00:40 to 10:01:30 overlaps the 10:00 and 10:01
        // minute rows, not the 10:05 one.
        let trial = Window {
            label: "t".into(),
            from: ts("2026-12-16T10:00:40Z"),
            to: ts("2026-12-16T10:01:30Z"),
        };
        let s = summarize(&rows, Some(&trial));
        let tctl = s
            .iter()
            .find(|s| s.labels.get("sensor").is_some_and(|x| x == "k10temp/Tctl"))
            .expect("tctl");
        assert_eq!((tctl.rows, tctl.min), (2, Some(41.6)));
        assert!(
            s.iter().all(|x| x.name != m::HOST_CPU_UTIL),
            "the 10:00:30 sample is before the trial"
        );
        let span = Window::span(
            "all",
            &[
                trial.clone(),
                Window {
                    from: ts("2026-12-16T09:00:00Z"),
                    ..trial.clone()
                },
            ],
        )
        .expect("span");
        assert_eq!((span.from, span.to), (ts("2026-12-16T09:00:00Z"), trial.to));
        assert_eq!(Window::span("none", &[]), None);
    }

    #[test]
    fn trials_are_grouped_by_session_for_export() {
        let w = |label: &str, from: &str, to: &str| Window {
            label: label.into(),
            from: ts(from),
            to: ts(to),
        };
        // Out of order; two back-to-back trials, one overlapping them,
        // one exactly GROUP_GAP_MS after them, and one 15 days later.
        let parts = [
            w("late", "2026-12-16T00:00:00Z", "2026-12-16T00:06:00Z"),
            w("t2", "2026-12-01T00:06:30Z", "2026-12-01T00:12:30Z"),
            w("t1", "2026-12-01T00:00:00Z", "2026-12-01T00:06:00Z"),
            w("inner", "2026-12-01T00:01:00Z", "2026-12-01T00:02:00Z"),
            w("t3", "2026-12-01T00:27:30Z", "2026-12-01T00:33:30Z"),
        ];
        let g = Window::groups("export", &parts, GROUP_GAP_MS);
        assert_eq!(
            g,
            vec![
                w("export 1", "2026-12-01T00:00:00Z", "2026-12-01T00:33:30Z"),
                w("export 2", "2026-12-16T00:00:00Z", "2026-12-16T00:06:00Z"),
            ]
        );
        assert!(
            parts
                .iter()
                .all(|p| g.iter().filter(|x| x.contains(p)).count() == 1)
        );
        // One millisecond more and t3 opens a group of its own.
        let g = Window::groups("export", &parts, GROUP_GAP_MS - 1);
        assert_eq!(g.len(), 3);
        assert_eq!(g[1].from, ts("2026-12-01T00:27:30Z"));
        assert_eq!(Window::groups("export", &[], GROUP_GAP_MS), vec![]);
        // Widened export windows of distinct groups never overlap, and a
        // row starting on the boundary belongs to the later window only.
        let a = g[0].widened(MINUTE_MS);
        let b = g[1].widened(MINUTE_MS);
        assert!(a.to < b.from);
        let at = |t: &str| row(t, 60_000, m::HOST_CPU_UTIL, "{}", "percent", [1.0; 3], 1);
        assert!(at("2026-11-30T23:59:00.000Z").starts_in(&a));
        assert!(!at("2026-12-01T00:13:30.000Z").starts_in(&a));
        assert!(!at("not a time").starts_in(&a));
    }

    #[test]
    fn peaks_name_the_hw06_hw09_figures() {
        let rows = vec![
            row(
                "2026-12-16T10:00:00.000Z",
                60_000,
                m::HOST_CPU_UTIL,
                "{}",
                "percent",
                [60.0, 20.0, 97.3],
                30,
            ),
            row(
                "2026-12-16T10:00:00.000Z",
                60_000,
                m::HOST_SWAP_USED,
                "{}",
                "bytes",
                [1.5e9, 1.4e9, 1_560_342_528.0],
                30,
            ),
            row(
                "2026-12-16T10:00:00.000Z",
                60_000,
                m::HOST_MEM_PRESSURE_SOME_AVG10,
                "{}",
                "percent",
                [0.0, 0.0, 0.0],
                30,
            ),
            row(
                "2026-12-16T10:00:00.000Z",
                60_000,
                m::HOST_CPU_TEMP,
                TCTL,
                "celsius",
                [80.0, 41.6, 95.375],
                30,
            ),
            row(
                "2026-12-16T10:00:00.000Z",
                60_000,
                m::HOST_CPU_TEMP,
                TCCD1,
                "celsius",
                [70.0, 37.0, 88.0],
                30,
            ),
            row(
                "2026-12-16T10:00:00.000Z",
                60_000,
                m::HOST_CPU_FREQ_MAX,
                "{}",
                "hertz",
                [4.0e9, 2.4e9, 5.06e9],
                30,
            ),
        ];
        let p = peaks(&summarize(&rows, None));
        assert_eq!(
            p,
            "CPU max 97.3 %, memory not recorded, swap used max 1.45 GiB, memory pressure some/10 s max 0.0 %, \
             full/10 s not recorded, CPU temperature max 95.4 °C (k10temp/Tctl), highest CPU clock 2.40 GHz..5.06 GHz"
        );
        assert_eq!(fmt_value(3.0, None), "3");
    }

    #[test]
    fn rows_round_trip_and_foreign_lines_are_ignored() {
        let body = br#"{"ts":"2026-12-16T10:00:00.000Z","resolution_ms":60000,"name":"host.cpu.temp","labels":"{\"host\":\"host\",\"sensor\":\"k10temp/Tctl\"}","unit":"celsius","value":41.6,"min":41.0,"max":42.0,"samples":30}
{"ts":"2026-12-16T10:00:00.000Z","resolution_ms":60000,"name":"nic.rx.rate","labels":"{}","unit":"bits_per_second","value":1,"min":1,"max":1,"samples":1}
not json

{"ts":"2026-12-16T10:00:02.000Z","resolution_ms":2000,"name":"host.swap.used","labels":"{}","unit":"bytes","value":null,"min":null,"max":null,"samples":0}
"#;
        let (rows, ignored) = parse_rows(body);
        assert_eq!(rows.len(), 2);
        assert_eq!(ignored, 2, "another metric and a broken line");
        assert_eq!(rows[1].value, None);
        let again = parse_rows(&rows_jsonl(&rows));
        assert_eq!(again, (rows, 0));
        assert_eq!(HOST_RESOURCE_METRICS.len(), 14);
    }
}
