//! Requirements: MON-001, LOG-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423f272c-7f49-4833-8b83-f11341a5e914
//!
//! Metric storage and host sampling (design 19 "Monitoring metrics").
//!
//! * [`rollup`]: 1 s samples older than one hour are aggregated into
//!   per-minute rows (`metric_1m`: samples, unavailable count, sum, min,
//!   max, last, and a `seen_mask` of the seconds rolled) and removed from
//!   `metric_1s`. A replayed sample whose second is already in the mask is
//!   a duplicate; a genuinely late sample for another second still merges.
//! * [`series`] / [`latest`]: reads combining both resolutions; stale or
//!   missing values are reported as `None` (MON-001: unavailable values are
//!   identified, never shown as 0).
//! * [`HostSampler`]: CPU, memory, disk, uptime and NIC counters/rates,
//!   errors, link state and speed, from a [`HostSource`] (the Linux adapter
//!   is [`crate::sys::LinuxHostSource`]). `sysinfo` is not a dependency of
//!   this crate, so `/proc` and `/sys/class/net` are parsed directly.

use rusqlite::params;
use rusqlite::types::Value;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use vop_domain::UtcTimestamp;
use vop_domain::events::{MetricSample, MetricUnit};

use crate::clock::Clock;
use crate::error::TelemetryResult;
use crate::ingest::IngestHandle;
use crate::model::{TelemetryRecord, labels_json};
use crate::query::{TimeRange, Where, each_partition};
use crate::store::{Store, minute_bit};

/// Age after which 1 s samples are rolled into minutes.
pub const ROLLUP_AFTER_MS: i64 = 3_600_000;
/// Minute in ms.
pub const MINUTE_MS: i64 = 60_000;
/// Default host sampling interval (design 19: every 2 s).
pub const HOST_SAMPLE_INTERVAL: Duration = Duration::from_secs(2);

/// Result of a rollup pass.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct RollupReport {
    /// 1 s rows aggregated and removed.
    pub rolled_rows: u64,
    /// Minute rows created or updated.
    pub minutes: u64,
}

type Group = (
    String,
    String,
    i64,
    String,
    i64,
    i64,
    f64,
    Option<f64>,
    Option<f64>,
    i64,
);

/// Rolls 1 s samples older than `now - 1 h` (minute-aligned) into minutes.
pub fn rollup(store: &Store, now: UtcTimestamp) -> TelemetryResult<RollupReport> {
    let cutoff = (now.as_millis() - ROLLUP_AFTER_MS).div_euclid(MINUTE_MS) * MINUTE_MS;
    let mut report = RollupReport::default();
    for day in store.partitions_between(None, Some(UtcTimestamp(cutoff))) {
        store.with_writer(day, false, |conn| {
            let tx = conn.transaction()?;
            let groups: Vec<Group> = {
                let mut stmt = tx.prepare(
                    "SELECT name, labels, (ts / 60000) * 60000 AS m, unit, count(*), sum(value IS NULL), total(value), \
                     min(value), max(value), max(ts) FROM metric_1s WHERE ts < ?1 GROUP BY name, labels, m, unit",
                )?;
                let rows = stmt.query_map([cutoff], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?, r.get(4)?, r.get(5)?, r.get(6)?, r.get(7)?, r.get(8)?, r.get(9)?))
                })?;
                rows.collect::<Result<_, _>>()?
            };
            // Seconds present per (name, labels, minute): kept in the minute
            // row so replays of rolled samples stay duplicates (LOG-003).
            let mut masks: HashMap<(String, String, i64), i64> = HashMap::new();
            {
                let mut stmt = tx.prepare("SELECT name, labels, ts FROM metric_1s WHERE ts < ?1")?;
                let rows = stmt.query_map([cutoff], |r| {
                    Ok((r.get::<_, String>(0)?, r.get::<_, String>(1)?, r.get::<_, i64>(2)?))
                })?;
                for row in rows {
                    let (name, labels, ts) = row?;
                    let (minute, bit) = minute_bit(ts);
                    *masks.entry((name, labels, minute)).or_default() |= bit;
                }
            }
            for (name, labels, minute, unit, samples, unavailable, sum, min, max, last_ts) in groups {
                let mask = masks
                    .get(&(name.clone(), labels.clone(), minute))
                    .copied()
                    .unwrap_or(0);
                let last: Option<f64> = tx.query_row(
                    "SELECT value FROM metric_1s WHERE name = ?1 AND labels = ?2 AND ts = ?3",
                    params![name, labels, last_ts],
                    |r| r.get(0),
                )?;
                tx.execute(
                    "INSERT INTO metric_1m (name, labels, ts, unit, samples, unavailable, sum, min, max, last, last_ts, seen_mask) \
                     VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12) \
                     ON CONFLICT(name, labels, ts) DO UPDATE SET \
                       seen_mask = seen_mask | excluded.seen_mask, \
                       samples = samples + excluded.samples, \
                       unavailable = unavailable + excluded.unavailable, \
                       sum = sum + excluded.sum, \
                       min = CASE WHEN min IS NULL THEN excluded.min WHEN excluded.min IS NULL THEN min \
                                  WHEN excluded.min < min THEN excluded.min ELSE min END, \
                       max = CASE WHEN max IS NULL THEN excluded.max WHEN excluded.max IS NULL THEN max \
                                  WHEN excluded.max > max THEN excluded.max ELSE max END, \
                       last = CASE WHEN excluded.last_ts >= last_ts THEN excluded.last ELSE last END, \
                       last_ts = CASE WHEN excluded.last_ts >= last_ts THEN excluded.last_ts ELSE last_ts END",
                    params![name, labels, minute, unit, samples, unavailable, sum, min, max, last, last_ts, mask],
                )?;
                report.minutes += 1;
                report.rolled_rows += u64::try_from(samples).unwrap_or(0);
            }
            tx.execute("DELETE FROM metric_1s WHERE ts < ?1", [cutoff])?;
            tx.commit()?;
            Ok(())
        })?;
    }
    Ok(report)
}

/// One point of a series.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricPoint {
    /// Sample time (1 s) or minute start (1 min).
    pub ts: UtcTimestamp,
    /// Value (1 s) or mean of available samples (1 min); `None` = unavailable.
    pub value: Option<f64>,
    /// Minimum (1 min; equals `value` for 1 s).
    pub min: Option<f64>,
    /// Maximum.
    pub max: Option<f64>,
    /// Available samples aggregated.
    pub samples: u64,
    /// Resolution in ms (sampling interval for raw points, 60 000 for minutes).
    pub resolution_ms: i64,
}

/// A series for one label set.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MetricSeries {
    /// Metric name.
    pub name: String,
    /// Labels.
    pub labels: BTreeMap<String, String>,
    /// Unit.
    pub unit: Option<MetricUnit>,
    /// Points in time order.
    pub points: Vec<MetricPoint>,
}

fn parse_unit(s: &str) -> Option<MetricUnit> {
    serde_json::from_value(serde_json::Value::String(s.to_owned())).ok()
}

/// Series of `name` in `range`, optionally restricted to an exact label
/// set, merging minute and second resolution.
pub fn series(
    store: &Store,
    name: &str,
    labels: Option<&BTreeMap<String, String>>,
    range: &TimeRange,
) -> TelemetryResult<Vec<MetricSeries>> {
    let mut w = Where::default();
    w.range(range);
    let mut params = w.params.clone();
    params.push(Value::Text(name.to_owned()));
    let mut cond = format!("{} AND name = ?{}", w.sql(), params.len());
    if let Some(l) = labels {
        params.push(Value::Text(labels_json(l)));
        cond.push_str(&format!(" AND labels = ?{}", params.len()));
    }
    let q1 = format!("SELECT labels, unit, ts, value, interval_ms FROM metric_1s WHERE {cond}");
    let q2 = format!(
        "SELECT labels, unit, ts, CASE WHEN samples > unavailable THEN sum / (samples - unavailable) END, min, max, samples - unavailable \
         FROM metric_1m WHERE {cond}"
    );
    let mut by_labels: BTreeMap<String, (Option<MetricUnit>, Vec<MetricPoint>)> = BTreeMap::new();
    each_partition(store, range, |_, c| {
        let mut stmt = c.prepare(&q1)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(params.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<f64>>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        for row in rows {
            let (l, unit, ts, v, interval) = row?;
            let e = by_labels
                .entry(l)
                .or_insert((parse_unit(&unit), Vec::new()));
            e.1.push(MetricPoint {
                ts: UtcTimestamp(ts),
                value: v,
                min: v,
                max: v,
                samples: u64::from(v.is_some()),
                resolution_ms: interval,
            });
        }
        let mut stmt = c.prepare(&q2)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(params.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<f64>>(3)?,
                r.get::<_, Option<f64>>(4)?,
                r.get::<_, Option<f64>>(5)?,
                r.get::<_, i64>(6)?,
            ))
        })?;
        for row in rows {
            let (l, unit, ts, avg, min, max, n) = row?;
            let e = by_labels
                .entry(l)
                .or_insert((parse_unit(&unit), Vec::new()));
            e.1.push(MetricPoint {
                ts: UtcTimestamp(ts),
                value: avg,
                min,
                max,
                samples: u64::try_from(n).unwrap_or(0),
                resolution_ms: MINUTE_MS,
            });
        }
        Ok(())
    })?;
    Ok(by_labels
        .into_iter()
        .map(|(l, (unit, mut points))| {
            points.sort_by_key(|p| p.ts);
            MetricSeries {
                name: name.to_owned(),
                labels: serde_json::from_str(&l).unwrap_or_default(),
                unit,
                points,
            }
        })
        .collect())
}

/// Latest 1 s sample of `name` per label set. Samples older than
/// `max_age` are returned with `value: None` (stale = unavailable).
pub fn latest(
    store: &Store,
    name: &str,
    now: UtcTimestamp,
    max_age: Duration,
) -> TelemetryResult<Vec<MetricSample>> {
    let age = i64::try_from(max_age.as_millis()).unwrap_or(i64::MAX);
    let lookback = TimeRange {
        from: Some(UtcTimestamp(
            now.as_millis().saturating_sub(ROLLUP_AFTER_MS.max(age)),
        )),
        to: Some(UtcTimestamp(now.as_millis() + 1)),
    };
    let mut best: BTreeMap<String, MetricSample> = BTreeMap::new();
    let mut w = Where::default();
    w.range(&lookback);
    let mut params = w.params.clone();
    params.push(Value::Text(name.to_owned()));
    let q = format!(
        "SELECT labels, unit, max(ts), value, interval_ms FROM metric_1s WHERE {} AND name = ?{} GROUP BY labels",
        w.sql(),
        params.len()
    );
    each_partition(store, &lookback, |_, c| {
        let mut stmt = c.prepare(&q)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(params.iter()), |r| {
            Ok((
                r.get::<_, String>(0)?,
                r.get::<_, String>(1)?,
                r.get::<_, i64>(2)?,
                r.get::<_, Option<f64>>(3)?,
                r.get::<_, i64>(4)?,
            ))
        })?;
        for row in rows {
            let (l, unit, ts, v, interval) = row?;
            if best.get(&l).is_some_and(|s| s.ts.as_millis() >= ts) {
                continue;
            }
            let sample = MetricSample {
                name: name.to_owned(),
                ts: UtcTimestamp(ts),
                value: v,
                unit: parse_unit(&unit).unwrap_or(MetricUnit::Count),
                interval_ms: u32::try_from(interval).unwrap_or(0),
                labels: serde_json::from_str(&l).unwrap_or_default(),
            };
            best.insert(l, sample);
        }
        Ok(())
    })?;
    Ok(best
        .into_values()
        .map(|mut s| {
            if now.millis_since(s.ts) > age {
                s.value = None;
            }
            s
        })
        .collect())
}

// ------------------------------------------------------------ host sampling

/// Raw host data access (implemented over `/proc` and `/sys` in
/// [`crate::sys::LinuxHostSource`]).
pub trait HostSource: Send + Sync {
    /// Contents of `/proc/stat`.
    fn proc_stat(&self) -> io::Result<String>;
    /// Contents of `/proc/meminfo`.
    fn meminfo(&self) -> io::Result<String>;
    /// Contents of `/proc/uptime`.
    fn uptime(&self) -> io::Result<String>;
    /// Network interface names.
    fn net_ifaces(&self) -> io::Result<Vec<String>>;
    /// `/sys/class/net/<iface>/<attr>` (e.g. `statistics/rx_bytes`,
    /// `operstate`, `speed`).
    fn net_attr(&self, iface: &str, attr: &str) -> io::Result<String>;
    /// `(total, available)` bytes of the filesystem holding `path`.
    fn fs_usage(&self, path: &Path) -> io::Result<(u64, u64)>;
}

/// Aggregate CPU jiffies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CpuTimes {
    /// All time.
    pub total: u64,
    /// Idle + iowait.
    pub idle: u64,
}

/// Parses the aggregate `cpu` line of `/proc/stat`.
pub fn parse_cpu_times(stat: &str) -> Option<CpuTimes> {
    let line = stat.lines().find(|l| l.starts_with("cpu "))?;
    let v: Vec<u64> = line
        .split_whitespace()
        .skip(1)
        .map(str::parse)
        .collect::<Result<_, _>>()
        .ok()?;
    if v.len() < 4 {
        return None;
    }
    // user nice system idle iowait irq softirq steal (guest time is
    // already included in user/nice).
    let total = v.iter().take(8).sum();
    let idle = v[3] + v.get(4).copied().unwrap_or(0);
    Some(CpuTimes { total, idle })
}

/// CPU utilisation percent between two readings.
pub fn cpu_util(prev: CpuTimes, cur: CpuTimes) -> Option<f64> {
    let dt = cur.total.checked_sub(prev.total)?;
    let di = cur.idle.checked_sub(prev.idle)?;
    if dt == 0 || di > dt {
        return None;
    }
    Some(100.0 * (dt - di) as f64 / dt as f64)
}

/// Memory totals from `/proc/meminfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MemInfo {
    /// `MemTotal` bytes.
    pub total: u64,
    /// `MemAvailable` bytes.
    pub available: u64,
}

/// Parses `/proc/meminfo` (values in kB).
pub fn parse_meminfo(text: &str) -> Option<MemInfo> {
    let get = |key: &str| {
        text.lines().find_map(|l| {
            let rest = l.strip_prefix(key)?.strip_prefix(':')?;
            rest.split_whitespace()
                .next()?
                .parse::<u64>()
                .ok()
                .map(|kb| kb * 1024)
        })
    };
    Some(MemInfo {
        total: get("MemTotal")?,
        available: get("MemAvailable")?,
    })
}

/// Parses `/proc/uptime` into seconds.
pub fn parse_uptime(text: &str) -> Option<f64> {
    text.split_whitespace().next()?.parse().ok()
}

/// NIC counters (`/sys/class/net/<iface>/statistics`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NicCounters {
    /// Received bytes.
    pub rx_bytes: u64,
    /// Transmitted bytes.
    pub tx_bytes: u64,
    /// Received packets.
    pub rx_packets: u64,
    /// Transmitted packets.
    pub tx_packets: u64,
    /// Receive errors.
    pub rx_errors: u64,
    /// Transmit errors.
    pub tx_errors: u64,
    /// Receive drops.
    pub rx_dropped: u64,
    /// Transmit drops.
    pub tx_dropped: u64,
}

/// Counter names read per NIC.
pub const NIC_COUNTERS: [&str; 8] = [
    "rx_bytes",
    "tx_bytes",
    "rx_packets",
    "tx_packets",
    "rx_errors",
    "tx_errors",
    "rx_dropped",
    "tx_dropped",
];

/// Rate per second between two counter readings; `None` on reset/wrap or
/// a non-positive interval.
pub fn counter_rate(prev: u64, cur: u64, dt_ms: i64) -> Option<f64> {
    if dt_ms <= 0 {
        return None;
    }
    let d = cur.checked_sub(prev)?;
    Some(d as f64 * 1000.0 / dt_ms as f64)
}

/// Periodic host sampler (state: previous readings for rates).
pub struct HostSampler<S: HostSource> {
    source: S,
    host: String,
    disk_paths: Vec<PathBuf>,
    interval_ms: u32,
    prev_cpu: Option<CpuTimes>,
    prev_nic: HashMap<String, (UtcTimestamp, NicCounters)>,
}

impl<S: HostSource> HostSampler<S> {
    /// New sampler labelling samples with `host` and reporting disk usage
    /// for `disk_paths` (e.g. `/` and the runtime root).
    pub fn new(
        source: S,
        host: impl Into<String>,
        disk_paths: Vec<PathBuf>,
        interval: Duration,
    ) -> Self {
        HostSampler {
            source,
            host: host.into(),
            disk_paths,
            interval_ms: u32::try_from(interval.as_millis()).unwrap_or(u32::MAX),
            prev_cpu: None,
            prev_nic: HashMap::new(),
        }
    }

    fn sample_of(
        &self,
        name: &str,
        ts: UtcTimestamp,
        value: Option<f64>,
        unit: MetricUnit,
        extra: &[(&str, &str)],
    ) -> MetricSample {
        let mut labels = BTreeMap::from([("host".to_owned(), self.host.clone())]);
        for (k, v) in extra {
            labels.insert((*k).to_owned(), (*v).to_owned());
        }
        MetricSample {
            name: name.to_owned(),
            ts,
            value,
            unit,
            interval_ms: self.interval_ms,
            labels,
        }
    }

    /// Takes one set of samples. Read failures give `None` values
    /// (unavailable), never errors; rates need two readings.
    pub fn sample(&mut self, now: UtcTimestamp) -> Vec<MetricSample> {
        let mut out = Vec::new();
        let cpu = self
            .source
            .proc_stat()
            .ok()
            .as_deref()
            .and_then(parse_cpu_times);
        let util = match (self.prev_cpu, cpu) {
            (Some(p), Some(c)) => cpu_util(p, c),
            _ => None,
        };
        self.prev_cpu = cpu;
        out.push(self.sample_of("host.cpu.util", now, util, MetricUnit::Percent, &[]));

        let mem = self
            .source
            .meminfo()
            .ok()
            .as_deref()
            .and_then(parse_meminfo);
        out.push(self.sample_of(
            "host.mem.total",
            now,
            mem.map(|m| m.total as f64),
            MetricUnit::Bytes,
            &[],
        ));
        out.push(self.sample_of(
            "host.mem.used",
            now,
            mem.map(|m| m.total.saturating_sub(m.available) as f64),
            MetricUnit::Bytes,
            &[],
        ));
        let mem_util = mem
            .filter(|m| m.total > 0)
            .map(|m| 100.0 * m.total.saturating_sub(m.available) as f64 / m.total as f64);
        out.push(self.sample_of("host.mem.util", now, mem_util, MetricUnit::Percent, &[]));

        let up = self.source.uptime().ok().as_deref().and_then(parse_uptime);
        out.push(self.sample_of("host.uptime", now, up, MetricUnit::Seconds, &[]));

        for p in self.disk_paths.clone() {
            let path = p.to_string_lossy().into_owned();
            let fs = self.source.fs_usage(&p).ok();
            let used = fs.map(|(t, a)| t.saturating_sub(a));
            out.push(self.sample_of(
                "host.disk.total",
                now,
                fs.map(|(t, _)| t as f64),
                MetricUnit::Bytes,
                &[("path", &path)],
            ));
            out.push(self.sample_of(
                "host.disk.used",
                now,
                used.map(|u| u as f64),
                MetricUnit::Bytes,
                &[("path", &path)],
            ));
            let util = fs
                .filter(|(t, _)| *t > 0)
                .map(|(t, a)| 100.0 * t.saturating_sub(a) as f64 / t as f64);
            out.push(self.sample_of(
                "host.disk.util",
                now,
                util,
                MetricUnit::Percent,
                &[("path", &path)],
            ));
        }

        let ifaces = self.source.net_ifaces().unwrap_or_default();
        let mut seen = HashMap::new();
        for iface in ifaces {
            let read = |c: &str| {
                self.source
                    .net_attr(&iface, &format!("statistics/{c}"))
                    .ok()
                    .and_then(|s| s.trim().parse::<u64>().ok())
            };
            let vals: Vec<Option<u64>> = NIC_COUNTERS.iter().map(|c| read(c)).collect();
            let cur = if vals.iter().all(Option::is_some) {
                let v: Vec<u64> = vals.iter().map(|x| x.unwrap_or(0)).collect();
                Some(NicCounters {
                    rx_bytes: v[0],
                    tx_bytes: v[1],
                    rx_packets: v[2],
                    tx_packets: v[3],
                    rx_errors: v[4],
                    tx_errors: v[5],
                    rx_dropped: v[6],
                    tx_dropped: v[7],
                })
            } else {
                None
            };
            let l: &[(&str, &str)] = &[("iface", iface.as_str())];
            let prev = self.prev_nic.get(&iface).copied();
            let rate = |f: fn(&NicCounters) -> u64| match (prev, cur) {
                (Some((pt, p)), Some(c)) => counter_rate(f(&p), f(&c), now.millis_since(pt)),
                _ => None,
            };
            out.push(self.sample_of(
                "nic.rx.bytes",
                now,
                cur.map(|c| c.rx_bytes as f64),
                MetricUnit::Bytes,
                l,
            ));
            out.push(self.sample_of(
                "nic.tx.bytes",
                now,
                cur.map(|c| c.tx_bytes as f64),
                MetricUnit::Bytes,
                l,
            ));
            out.push(self.sample_of(
                "nic.rx.packets",
                now,
                cur.map(|c| c.rx_packets as f64),
                MetricUnit::Count,
                l,
            ));
            out.push(self.sample_of(
                "nic.tx.packets",
                now,
                cur.map(|c| c.tx_packets as f64),
                MetricUnit::Count,
                l,
            ));
            out.push(self.sample_of(
                "nic.errors",
                now,
                cur.map(|c| (c.rx_errors + c.tx_errors) as f64),
                MetricUnit::Count,
                l,
            ));
            out.push(self.sample_of(
                "nic.dropped",
                now,
                cur.map(|c| (c.rx_dropped + c.tx_dropped) as f64),
                MetricUnit::Count,
                l,
            ));
            out.push(self.sample_of(
                "nic.rx.rate",
                now,
                rate(|c| c.rx_bytes).map(|r| r * 8.0),
                MetricUnit::BitsPerSecond,
                l,
            ));
            out.push(self.sample_of(
                "nic.tx.rate",
                now,
                rate(|c| c.tx_bytes).map(|r| r * 8.0),
                MetricUnit::BitsPerSecond,
                l,
            ));
            out.push(self.sample_of(
                "nic.rx.pps",
                now,
                rate(|c| c.rx_packets),
                MetricUnit::PerSecond,
                l,
            ));
            out.push(self.sample_of(
                "nic.tx.pps",
                now,
                rate(|c| c.tx_packets),
                MetricUnit::PerSecond,
                l,
            ));
            let up = self
                .source
                .net_attr(&iface, "operstate")
                .ok()
                .map(|s| if s.trim() == "up" { 1.0 } else { 0.0 });
            out.push(self.sample_of("nic.link.up", now, up, MetricUnit::Count, l));
            // speed is in Mb/s; -1 or unreadable (virtual/down links) = unavailable.
            let speed = self
                .source
                .net_attr(&iface, "speed")
                .ok()
                .and_then(|s| s.trim().parse::<i64>().ok())
                .filter(|s| *s > 0)
                .map(|s| s as f64 * 1_000_000.0);
            out.push(self.sample_of("nic.link.speed", now, speed, MetricUnit::BitsPerSecond, l));
            if let Some(c) = cur {
                seen.insert(iface.clone(), (now, c));
            }
        }
        self.prev_nic = seen;
        out
    }
}

/// Spawns a task sampling the host every `interval` and submitting the
/// samples to the ingest writer. Ends when the writer stops.
pub fn spawn_host_sampler<S: HostSource + 'static>(
    mut sampler: HostSampler<S>,
    ingest: IngestHandle,
    clock: Arc<dyn Clock>,
    interval: Duration,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(interval);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        loop {
            tick.tick().await;
            let samples = sampler.sample(clock.now());
            let records = samples.into_iter().map(TelemetryRecord::Metric).collect();
            if ingest.submit_many(records).await.is_err() {
                break;
            }
        }
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::model::tests::metric;
    use crate::store::tests::{DAY1, rec};
    use parking_lot::Mutex;

    #[test]
    fn rollup_moves_old_seconds_into_minutes() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path()).expect("open");
        let mut b = Vec::new();
        // Two minutes of samples (one per 10 s), one unavailable.
        for i in 0..12i64 {
            let v = if i == 3 { None } else { Some(i as f64) };
            b.push(rec(TelemetryRecord::Metric(metric(
                "host.cpu.util",
                DAY1 + i * 10_000,
                v,
            ))));
        }
        // A recent sample that must stay at 1 s resolution.
        b.push(rec(TelemetryRecord::Metric(metric(
            "host.cpu.util",
            DAY1 + 2 * ROLLUP_AFTER_MS,
            Some(50.0),
        ))));
        store.write_batch(&b).expect("w");
        let now = UtcTimestamp(DAY1 + 2 * ROLLUP_AFTER_MS + 1000);
        let r = rollup(&store, now).expect("rollup");
        assert_eq!(
            r,
            RollupReport {
                rolled_rows: 12,
                minutes: 2
            }
        );
        assert_eq!(rollup(&store, now).expect("again"), RollupReport::default());
        let s = series(&store, "host.cpu.util", None, &TimeRange::default()).expect("series");
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].unit, Some(MetricUnit::Percent));
        let p = &s[0].points;
        assert_eq!(p.len(), 3);
        assert_eq!(p[0].resolution_ms, MINUTE_MS);
        assert_eq!(p[0].samples, 5, "0..5 without the unavailable one");
        assert_eq!(p[0].value, Some((0.0 + 1.0 + 2.0 + 4.0 + 5.0) / 5.0));
        assert_eq!((p[0].min, p[0].max), (Some(0.0), Some(5.0)));
        assert_eq!(
            p[1].value,
            Some((6.0 + 7.0 + 8.0 + 9.0 + 10.0 + 11.0) / 6.0)
        );
        assert_eq!(p[2].resolution_ms, 1000);
        assert_eq!(p[2].value, Some(50.0));

        // Late samples for an already rolled minute merge into it.
        store
            .write_batch(&[rec(TelemetryRecord::Metric(metric(
                "host.cpu.util",
                DAY1 + 55_000,
                Some(100.0),
            )))])
            .expect("w");
        rollup(&store, now).expect("rollup");
        let s = series(
            &store,
            "host.cpu.util",
            Some(&BTreeMap::new()),
            &TimeRange::new(UtcTimestamp(DAY1), UtcTimestamp(DAY1 + MINUTE_MS)),
        )
        .expect("s");
        let p = &s[0].points[0];
        assert_eq!(p.samples, 6);
        assert_eq!(p.max, Some(100.0));

        // Replays of rolled samples (e.g. a guest stream resumed from an
        // older checkpoint) are duplicates and do not inflate the minute.
        let replay = store
            .write_batch(&[
                rec(TelemetryRecord::Metric(metric(
                    "host.cpu.util",
                    DAY1,
                    Some(0.0),
                ))),
                rec(TelemetryRecord::Metric(metric(
                    "host.cpu.util",
                    DAY1 + 55_000,
                    Some(100.0),
                ))),
            ])
            .expect("w");
        assert_eq!(replay.duplicates(), 2);
        assert_eq!(
            rollup(&store, now).expect("rollup"),
            RollupReport::default()
        );
        let s = series(
            &store,
            "host.cpu.util",
            None,
            &TimeRange::new(UtcTimestamp(DAY1), UtcTimestamp(DAY1 + MINUTE_MS)),
        )
        .expect("s");
        assert_eq!(s[0].points[0].samples, 6);
        let none = series(
            &store,
            "host.cpu.util",
            Some(&BTreeMap::from([("x".into(), "y".into())])),
            &TimeRange::default(),
        )
        .expect("s");
        assert!(none.is_empty());
    }

    #[test]
    fn latest_marks_stale_values_unavailable() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = Store::open(tmp.path()).expect("open");
        let mut a = metric("nic.rx.rate", DAY1 + 1000, Some(1.0));
        a.labels.insert("iface".into(), "eth0".into());
        let mut a2 = a.clone();
        a2.ts = UtcTimestamp(DAY1 + 3000);
        a2.value = Some(3.0);
        let mut b = metric("nic.rx.rate", DAY1 - 1000, Some(9.0));
        b.labels.insert("iface".into(), "eth1".into());
        store
            .write_batch(&[
                rec(TelemetryRecord::Metric(a)),
                rec(TelemetryRecord::Metric(a2)),
                rec(TelemetryRecord::Metric(b)),
            ])
            .expect("w");
        let l = latest(
            &store,
            "nic.rx.rate",
            UtcTimestamp(DAY1 + 4000),
            Duration::from_secs(5),
        )
        .expect("l");
        assert_eq!(l.len(), 2);
        let eth0 = l
            .iter()
            .find(|s| s.labels["iface"] == "eth0")
            .expect("eth0");
        assert_eq!(
            (eth0.value, eth0.ts),
            (Some(3.0), UtcTimestamp(DAY1 + 3000))
        );
        let eth1 = l
            .iter()
            .find(|s| s.labels["iface"] == "eth1")
            .expect("eth1");
        assert_eq!(eth1.value, Some(9.0));
        let l = latest(
            &store,
            "nic.rx.rate",
            UtcTimestamp(DAY1 + 5500),
            Duration::from_secs(5),
        )
        .expect("l");
        let eth1 = l
            .iter()
            .find(|s| s.labels["iface"] == "eth1")
            .expect("eth1");
        assert_eq!(eth1.value, None, "stale sample is unavailable");
    }

    #[test]
    fn parsers() {
        let stat = "cpu  100 0 50 800 50 0 0 0 0 0\ncpu0 1 2 3 4\n";
        assert_eq!(
            parse_cpu_times(stat),
            Some(CpuTimes {
                total: 1000,
                idle: 850
            })
        );
        assert_eq!(parse_cpu_times("cpu0 1 2 3 4"), None);
        assert_eq!(parse_cpu_times("cpu  1 2"), None);
        assert_eq!(parse_cpu_times("cpu  a b c d"), None);
        assert_eq!(
            cpu_util(
                CpuTimes {
                    total: 1000,
                    idle: 850
                },
                CpuTimes {
                    total: 1100,
                    idle: 900
                }
            ),
            Some(50.0)
        );
        assert_eq!(
            cpu_util(
                CpuTimes {
                    total: 1000,
                    idle: 850
                },
                CpuTimes {
                    total: 1000,
                    idle: 850
                }
            ),
            None
        );
        assert_eq!(
            cpu_util(
                CpuTimes {
                    total: 1000,
                    idle: 850
                },
                CpuTimes {
                    total: 900,
                    idle: 850
                }
            ),
            None
        );
        let mem = "MemTotal:       16000 kB\nMemFree: 1 kB\nMemAvailable:    4000 kB\n";
        assert_eq!(
            parse_meminfo(mem),
            Some(MemInfo {
                total: 16_384_000,
                available: 4_096_000
            })
        );
        assert_eq!(parse_meminfo("MemTotal: 1 kB"), None);
        assert_eq!(parse_uptime("123.45 678.9\n"), Some(123.45));
        assert_eq!(parse_uptime(""), None);
        assert_eq!(counter_rate(100, 300, 2000), Some(100.0));
        assert_eq!(counter_rate(300, 100, 2000), None);
        assert_eq!(counter_rate(1, 2, 0), None);
    }

    /// In-memory host source.
    #[derive(Default)]
    pub struct FakeHost {
        pub files: Mutex<HashMap<String, String>>,
        pub fail_fs: bool,
    }

    impl FakeHost {
        pub fn set(&self, k: &str, v: &str) {
            self.files.lock().insert(k.to_owned(), v.to_owned());
        }
        fn get(&self, k: &str) -> io::Result<String> {
            self.files
                .lock()
                .get(k)
                .cloned()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }
    }

    impl HostSource for FakeHost {
        fn proc_stat(&self) -> io::Result<String> {
            self.get("stat")
        }
        fn meminfo(&self) -> io::Result<String> {
            self.get("meminfo")
        }
        fn uptime(&self) -> io::Result<String> {
            self.get("uptime")
        }
        fn net_ifaces(&self) -> io::Result<Vec<String>> {
            Ok(self.get("ifaces")?.split(',').map(str::to_owned).collect())
        }
        fn net_attr(&self, iface: &str, attr: &str) -> io::Result<String> {
            self.get(&format!("{iface}/{attr}"))
        }
        fn fs_usage(&self, _path: &Path) -> io::Result<(u64, u64)> {
            if self.fail_fs {
                Err(io::Error::from(io::ErrorKind::PermissionDenied))
            } else {
                Ok((1000, 250))
            }
        }
    }

    fn set_nic(h: &FakeHost, iface: &str, rx: u64, tx: u64) {
        for (c, v) in NIC_COUNTERS
            .iter()
            .zip([rx, tx, rx / 100, tx / 100, 1, 2, 3, 4])
        {
            h.set(&format!("{iface}/statistics/{c}"), &format!("{v}\n"));
        }
    }

    fn val(s: &[MetricSample], name: &str, label: Option<(&str, &str)>) -> Option<f64> {
        s.iter()
            .find(|m| {
                m.name == name
                    && label.is_none_or(|(k, v)| m.labels.get(k).map(String::as_str) == Some(v))
            })
            .and_then(|m| m.value)
    }

    #[test]
    fn host_sampler_rates_and_unavailable() {
        let h = FakeHost::default();
        h.set("stat", "cpu  100 0 50 800 50 0 0 0\n");
        h.set("meminfo", "MemTotal: 1000 kB\nMemAvailable: 250 kB\n");
        h.set("uptime", "42.5 1.0");
        h.set("ifaces", "eth0,veth1");
        set_nic(&h, "eth0", 1_000, 2_000);
        h.set("eth0/operstate", "up\n");
        h.set("eth0/speed", "1000\n");
        h.set("veth1/operstate", "down");
        h.set("veth1/speed", "-1");
        let mut s = HostSampler::new(h, "ubuntu", vec![PathBuf::from("/")], HOST_SAMPLE_INTERVAL);
        let first = s.sample(UtcTimestamp(0));
        assert_eq!(
            val(&first, "host.cpu.util", None),
            None,
            "needs two readings"
        );
        assert_eq!(val(&first, "host.mem.util", None), Some(75.0));
        assert_eq!(val(&first, "host.mem.used", None), Some(768_000.0));
        assert_eq!(val(&first, "host.uptime", None), Some(42.5));
        assert_eq!(val(&first, "host.disk.util", None), Some(75.0));
        assert_eq!(val(&first, "nic.rx.rate", Some(("iface", "eth0"))), None);
        assert_eq!(
            val(&first, "nic.link.speed", Some(("iface", "eth0"))),
            Some(1e9)
        );
        assert_eq!(
            val(&first, "nic.link.speed", Some(("iface", "veth1"))),
            None
        );
        assert_eq!(
            val(&first, "nic.link.up", Some(("iface", "veth1"))),
            Some(0.0)
        );
        assert_eq!(
            val(&first, "nic.rx.bytes", Some(("iface", "veth1"))),
            None,
            "missing counters are unavailable"
        );
        assert_eq!(
            val(&first, "nic.errors", Some(("iface", "eth0"))),
            Some(3.0)
        );
        assert!(
            first
                .iter()
                .all(|m| m.labels["host"] == "ubuntu" && m.interval_ms == 2000)
        );

        s.source.set("stat", "cpu  150 0 100 850 50 0 0 0\n");
        set_nic(&s.source, "eth0", 3_000, 2_000);
        let second = s.sample(UtcTimestamp(2_000));
        assert_eq!(
            val(&second, "host.cpu.util", None),
            Some(100.0 * 100.0 / 150.0)
        );
        assert_eq!(
            val(&second, "nic.rx.rate", Some(("iface", "eth0"))),
            Some(8_000.0)
        );
        assert_eq!(
            val(&second, "nic.tx.rate", Some(("iface", "eth0"))),
            Some(0.0)
        );
        assert_eq!(
            val(&second, "nic.rx.pps", Some(("iface", "eth0"))),
            Some(10.0)
        );

        // Counter reset → rate unavailable; read failures → unavailable.
        set_nic(&s.source, "eth0", 10, 10);
        s.source.files.lock().remove("meminfo");
        let third = s.sample(UtcTimestamp(4_000));
        assert_eq!(val(&third, "nic.rx.rate", Some(("iface", "eth0"))), None);
        assert_eq!(val(&third, "host.mem.util", None), None);

        let failing = FakeHost {
            fail_fs: true,
            ..Default::default()
        };
        let mut s = HostSampler::new(
            failing,
            "h",
            vec![PathBuf::from("/x")],
            Duration::from_secs(1),
        );
        let out = s.sample(UtcTimestamp(0));
        assert_eq!(val(&out, "host.disk.total", None), None);
        assert_eq!(val(&out, "host.cpu.util", None), None);
    }
}
