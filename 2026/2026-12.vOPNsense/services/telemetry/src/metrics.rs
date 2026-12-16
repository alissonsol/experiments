//! Requirements: MON-001, LOG-001, GUI-002, PERF-003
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
//! * [`HostSampler`]: CPU, memory, swap, memory pressure (PSI), CPU
//!   temperature and clock, disk, uptime and NIC counters/rates, errors,
//!   link state and speed, from a [`HostSource`] (the Linux adapter is
//!   [`crate::sys::LinuxHostSource`]). `sysinfo` is not a dependency of
//!   this crate, so `/proc`, `/sys/class/net`, `/sys/class/hwmon` and the
//!   cpufreq policies are parsed directly (no `lm-sensors`).

use rusqlite::params;
use rusqlite::types::Value;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::task::JoinHandle;
use vop_contracts::metrics::{LABEL_HOST, LABEL_IFACE, LABEL_PATH, LABEL_SENSOR};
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
    /// Contents of `/proc/pressure/memory` (PSI; absent when the kernel
    /// runs without PSI).
    fn memory_pressure(&self) -> io::Result<String>;
    /// hwmon devices (`/sys/class/hwmon/<dev>`, e.g. `hwmon2`).
    fn hwmon_devices(&self) -> io::Result<Vec<String>>;
    /// File names in `/sys/class/hwmon/<dev>`.
    fn hwmon_files(&self, dev: &str) -> io::Result<Vec<String>>;
    /// `/sys/class/hwmon/<dev>/<file>` (`name`, `temp1_input`, ...).
    fn hwmon_attr(&self, dev: &str, file: &str) -> io::Result<String>;
    /// cpufreq policies (`/sys/devices/system/cpu/cpufreq/policy<N>`).
    fn cpufreq_policies(&self) -> io::Result<Vec<String>>;
    /// `/sys/devices/system/cpu/cpufreq/<policy>/<attr>`
    /// (`scaling_cur_freq`, in kHz).
    fn cpufreq_attr(&self, policy: &str, attr: &str) -> io::Result<String>;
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
    Some(MemInfo {
        total: meminfo_bytes(text, "MemTotal")?,
        available: meminfo_bytes(text, "MemAvailable")?,
    })
}

/// Swap totals from `/proc/meminfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SwapInfo {
    /// `SwapTotal` bytes.
    pub total: u64,
    /// `SwapFree` bytes.
    pub free: u64,
}

impl SwapInfo {
    /// Swap in use (bytes).
    pub fn used(self) -> u64 {
        self.total.saturating_sub(self.free)
    }
}

fn meminfo_bytes(text: &str, key: &str) -> Option<u64> {
    text.lines().find_map(|l| {
        let rest = l.strip_prefix(key)?.strip_prefix(':')?;
        rest.split_whitespace()
            .next()?
            .parse::<u64>()
            .ok()
            .map(|kb| kb * 1024)
    })
}

/// Parses `SwapTotal`/`SwapFree` of `/proc/meminfo` (values in kB).
pub fn parse_swap(text: &str) -> Option<SwapInfo> {
    Some(SwapInfo {
        total: meminfo_bytes(text, "SwapTotal")?,
        free: meminfo_bytes(text, "SwapFree")?,
    })
}

/// PSI averages of one line (percent of wall time).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct PsiAverages {
    /// 10 s average.
    pub avg10: f64,
    /// 60 s average.
    pub avg60: f64,
}

/// Memory pressure stall information (`/proc/pressure/memory`).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MemoryPressure {
    /// Some tasks stalled on memory.
    pub some: PsiAverages,
    /// All non-idle tasks stalled (absent on kernels that do not report it).
    pub full: Option<PsiAverages>,
}

/// Parses `/proc/pressure/memory`:
/// `some avg10=0.00 avg60=0.00 avg300=0.00 total=66695270` and a `full`
/// line of the same shape.
pub fn parse_memory_pressure(text: &str) -> Option<MemoryPressure> {
    let line = |kind: &str| -> Option<PsiAverages> {
        let l = text
            .lines()
            .find(|l| l.split_whitespace().next() == Some(kind))?;
        let field = |k: &str| -> Option<f64> {
            l.split_whitespace()
                .skip(1)
                .filter_map(|x| x.split_once('='))
                .find(|(key, _)| *key == k)
                .and_then(|(_, v)| v.parse::<f64>().ok())
                .filter(|v| v.is_finite() && *v >= 0.0)
        };
        Some(PsiAverages {
            avg10: field("avg10")?,
            avg60: field("avg60")?,
        })
    };
    Some(MemoryPressure {
        some: line("some")?,
        full: line("full"),
    })
}

/// hwmon drivers whose temperatures are CPU temperatures: AMD `k10temp`
/// (`Tctl`, `Tccd<n>`), the out-of-tree `zenpower`, and Intel `coretemp`
/// (`Package id <n>`, `Core <n>`). Other chips (NVMe, NIC, GPU, DIMM, Wi-Fi)
/// are not sampled.
pub const CPU_HWMON_DRIVERS: [&str; 3] = ["k10temp", "zenpower", "coretemp"];

/// One CPU temperature sensor.
#[derive(Debug, Clone, PartialEq)]
pub struct CpuTemp {
    /// `<driver>/<label>`, e.g. `k10temp/Tctl` (`temp<N>` without a label).
    pub sensor: String,
    /// Degrees Celsius; `None` when the input cannot be read.
    pub celsius: Option<f64>,
}

/// Parses a hwmon `temp<N>_input` (millidegrees Celsius).
pub fn parse_millidegrees(text: &str) -> Option<f64> {
    text.trim().parse::<i64>().ok().map(|m| m as f64 / 1000.0)
}

/// `N` of a `temp<N>_input` file name.
fn temp_input_index(file: &str) -> Option<u32> {
    file.strip_prefix("temp")?
        .strip_suffix("_input")?
        .parse()
        .ok()
}

/// CPU temperature sensors of `source`, in hwmon device then sensor
/// order. Sensors of a second chip with the same driver and label (a
/// second socket) get `@<dev>` appended so their series stay apart.
pub fn cpu_temperatures<S: HostSource + ?Sized>(source: &S) -> Vec<CpuTemp> {
    let mut devs = source.hwmon_devices().unwrap_or_default();
    devs.sort_by_key(|d| (d.trim_start_matches("hwmon").parse::<u32>().ok(), d.clone()));
    let mut out: Vec<CpuTemp> = Vec::new();
    for dev in devs {
        let Ok(name) = source.hwmon_attr(&dev, "name") else {
            continue;
        };
        let name = name.trim();
        if !CPU_HWMON_DRIVERS.contains(&name) {
            continue;
        }
        let mut inputs: Vec<u32> = source
            .hwmon_files(&dev)
            .unwrap_or_default()
            .iter()
            .filter_map(|f| temp_input_index(f))
            .collect();
        inputs.sort_unstable();
        for n in inputs {
            let label = source
                .hwmon_attr(&dev, &format!("temp{n}_label"))
                .ok()
                .map(|l| l.trim().to_owned())
                .filter(|l| !l.is_empty())
                .unwrap_or_else(|| format!("temp{n}"));
            let mut sensor = format!("{name}/{label}");
            if out.iter().any(|t| t.sensor == sensor) {
                sensor = format!("{sensor}@{dev}");
            }
            let celsius = source
                .hwmon_attr(&dev, &format!("temp{n}_input"))
                .ok()
                .as_deref()
                .and_then(parse_millidegrees);
            out.push(CpuTemp { sensor, celsius });
        }
    }
    out
}

/// Lowest, mean and highest current clock over the cpufreq policies (Hz).
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct FreqStats {
    /// Lowest.
    pub min: f64,
    /// Mean.
    pub avg: f64,
    /// Highest.
    pub max: f64,
}

/// Statistics of `scaling_cur_freq` readings in kHz; `None` without any.
pub fn freq_stats(khz: &[u64]) -> Option<FreqStats> {
    let min = *khz.iter().min()?;
    let max = *khz.iter().max()?;
    let sum: u128 = khz.iter().map(|k| u128::from(*k)).sum();
    Some(FreqStats {
        min: min as f64 * 1000.0,
        avg: sum as f64 / khz.len() as f64 * 1000.0,
        max: max as f64 * 1000.0,
    })
}

/// `scaling_cur_freq` (kHz) of every policy that reports a number
/// (offline CPUs and drivers without the attribute are skipped).
pub fn current_freqs_khz<S: HostSource + ?Sized>(source: &S) -> Vec<u64> {
    source
        .cpufreq_policies()
        .unwrap_or_default()
        .iter()
        .filter_map(|p| source.cpufreq_attr(p, "scaling_cur_freq").ok())
        .filter_map(|v| v.trim().parse::<u64>().ok())
        .filter(|k| *k > 0)
        .collect()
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
        let mut labels = BTreeMap::from([(LABEL_HOST.to_owned(), self.host.clone())]);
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

    /// Swap and memory pressure (HW-06: FG-07 and the soak record them).
    fn sample_memory_extras(
        &self,
        now: UtcTimestamp,
        meminfo: Option<&str>,
        out: &mut Vec<MetricSample>,
    ) {
        let swap = meminfo.and_then(parse_swap);
        out.push(self.sample_of(
            "host.swap.total",
            now,
            swap.map(|s| s.total as f64),
            MetricUnit::Bytes,
            &[],
        ));
        out.push(self.sample_of(
            "host.swap.used",
            now,
            swap.map(|s| s.used() as f64),
            MetricUnit::Bytes,
            &[],
        ));
        let psi = self
            .source
            .memory_pressure()
            .ok()
            .as_deref()
            .and_then(parse_memory_pressure);
        let some = psi.map(|p| p.some);
        let full = psi.and_then(|p| p.full);
        for (name, v) in [
            ("host.mem.pressure.some.avg10", some.map(|a| a.avg10)),
            ("host.mem.pressure.some.avg60", some.map(|a| a.avg60)),
            ("host.mem.pressure.full.avg10", full.map(|a| a.avg10)),
            ("host.mem.pressure.full.avg60", full.map(|a| a.avg60)),
        ] {
            out.push(self.sample_of(name, now, v, MetricUnit::Percent, &[]));
        }
    }

    /// CPU temperature per sensor and the current clock over the cpufreq
    /// policies (HW-09: thermal throttling under load).
    fn sample_cpu_extras(&self, now: UtcTimestamp, out: &mut Vec<MetricSample>) {
        let temps = cpu_temperatures(&self.source);
        if temps.is_empty() {
            // No CPU sensor driver: one unavailable value, never a 0.
            out.push(self.sample_of("host.cpu.temp", now, None, MetricUnit::Celsius, &[]));
        }
        for t in &temps {
            out.push(self.sample_of(
                "host.cpu.temp",
                now,
                t.celsius,
                MetricUnit::Celsius,
                &[(LABEL_SENSOR, t.sensor.as_str())],
            ));
        }
        let freq = freq_stats(&current_freqs_khz(&self.source));
        for (name, v) in [
            ("host.cpu.freq.min", freq.map(|f| f.min)),
            ("host.cpu.freq.avg", freq.map(|f| f.avg)),
            ("host.cpu.freq.max", freq.map(|f| f.max)),
        ] {
            out.push(self.sample_of(name, now, v, MetricUnit::Hertz, &[]));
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

        let meminfo = self.source.meminfo().ok();
        let mem = meminfo.as_deref().and_then(parse_meminfo);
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
        self.sample_memory_extras(now, meminfo.as_deref(), &mut out);
        self.sample_cpu_extras(now, &mut out);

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
                &[(LABEL_PATH, &path)],
            ));
            out.push(self.sample_of(
                "host.disk.used",
                now,
                used.map(|u| u as f64),
                MetricUnit::Bytes,
                &[(LABEL_PATH, &path)],
            ));
            let util = fs
                .filter(|(t, _)| *t > 0)
                .map(|(t, a)| 100.0 * t.saturating_sub(a) as f64 / t as f64);
            out.push(self.sample_of(
                "host.disk.util",
                now,
                util,
                MetricUnit::Percent,
                &[(LABEL_PATH, &path)],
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
            let l: &[(&str, &str)] = &[(LABEL_IFACE, iface.as_str())];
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
        fn memory_pressure(&self) -> io::Result<String> {
            self.get("pressure/memory")
        }
        fn hwmon_devices(&self) -> io::Result<Vec<String>> {
            Ok(self.children("hwmon/"))
        }
        fn hwmon_files(&self, dev: &str) -> io::Result<Vec<String>> {
            Ok(self.children(&format!("hwmon/{dev}/")))
        }
        fn hwmon_attr(&self, dev: &str, file: &str) -> io::Result<String> {
            self.get(&format!("hwmon/{dev}/{file}"))
        }
        fn cpufreq_policies(&self) -> io::Result<Vec<String>> {
            Ok(self.children("cpufreq/"))
        }
        fn cpufreq_attr(&self, policy: &str, attr: &str) -> io::Result<String> {
            self.get(&format!("cpufreq/{policy}/{attr}"))
        }
    }

    impl FakeHost {
        /// First path components below `prefix` (a directory listing).
        fn children(&self, prefix: &str) -> Vec<String> {
            let mut v: Vec<String> = self
                .files
                .lock()
                .keys()
                .filter_map(|k| k.strip_prefix(prefix))
                .map(|rest| rest.split('/').next().unwrap_or(rest).to_owned())
                .collect();
            v.sort();
            v.dedup();
            v
        }
    }

    /// Values read on the target appliance host (Minisforum MS-A2, AMD
    /// Ryzen 9 9955HX, Ubuntu 26.04, `amd-pstate-epp`) on 2026-12-16:
    /// `/proc/meminfo`, `/proc/pressure/memory`, the hwmon chips (k10temp
    /// plus NIC, NVMe, DIMM, Wi-Fi, iGPU and a mouse battery, which are not
    /// CPU sensors) and `scaling_cur_freq` of the 32 cpufreq policies.
    pub mod ms_a2 {
        use super::FakeHost;

        /// `/proc/meminfo` (excerpt).
        pub const MEMINFO: &str = "MemTotal:       29919776 kB\nMemFree:         2111460 kB\nMemAvailable:   25817952 kB\nSwapCached:       205936 kB\nSwapTotal:       8388604 kB\nSwapFree:        6864832 kB\n";
        /// `/proc/pressure/memory`.
        pub const PRESSURE: &str = "some avg10=0.00 avg60=0.00 avg300=0.00 total=66695270\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=63691034\n";
        /// `(temp index, label, millidegrees)` of one hwmon input.
        pub type TempInput = (u32, Option<&'static str>, &'static str);

        /// `(hwmon device, name, temperature inputs)`.
        pub const HWMON: &[(&str, &str, &[TempInput])] = &[
            ("hwmon0", "r8169_0_300:00", &[(1, None, "46500")]),
            (
                "hwmon1",
                "nvme",
                &[
                    (1, Some("Composite"), "39850"),
                    (2, Some("Sensor 1"), "39850"),
                    (3, Some("Sensor 2"), "42850"),
                    (4, Some("Sensor 3"), "39850"),
                ],
            ),
            (
                "hwmon2",
                "k10temp",
                &[
                    (1, Some("Tctl"), "41625"),
                    (3, Some("Tccd1"), "37250"),
                    (4, Some("Tccd2"), "32875"),
                ],
            ),
            ("hwmon3", "spd5118", &[(1, None, "36250")]),
            ("hwmon4", "mt7921_phy0", &[(1, None, "45000")]),
            ("hwmon5", "amdgpu", &[(1, Some("edge"), "38000")]),
            ("hwmon6", "hidpp_battery_6", &[]),
        ];
        /// `scaling_cur_freq` (kHz) of policy0..policy31.
        pub const CUR_FREQ_KHZ: [u64; 32] = [
            2656711, 1493903, 1493903, 4044996, 4046470, 4028843, 1493903, 1493903, 2225771,
            4047844, 4046000, 4038953, 4025481, 1493903, 1493903, 1493903, 4051626, 4051217,
            4040627, 4039253, 4051806, 4042105, 3984282, 4038483, 1493903, 1493903, 1493903,
            1493903, 1493903, 1493903, 1493903, 1493903,
        ];

        /// A fake host with these values.
        pub fn host() -> FakeHost {
            let h = FakeHost::default();
            h.set("meminfo", MEMINFO);
            h.set("pressure/memory", PRESSURE);
            for (dev, name, temps) in HWMON {
                h.set(&format!("hwmon/{dev}/name"), &format!("{name}\n"));
                h.set(&format!("hwmon/{dev}/uevent"), "");
                for (n, label, milli) in *temps {
                    h.set(&format!("hwmon/{dev}/temp{n}_input"), &format!("{milli}\n"));
                    if let Some(l) = label {
                        h.set(&format!("hwmon/{dev}/temp{n}_label"), &format!("{l}\n"));
                    }
                }
            }
            for (i, f) in CUR_FREQ_KHZ.iter().enumerate() {
                h.set(
                    &format!("cpufreq/policy{i}/scaling_cur_freq"),
                    &format!("{f}\n"),
                );
                h.set(
                    &format!("cpufreq/policy{i}/scaling_driver"),
                    "amd-pstate-epp\n",
                );
            }
            h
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

    fn unit_of(s: &[MetricSample], name: &str) -> Option<MetricUnit> {
        s.iter().find(|m| m.name == name).map(|m| m.unit)
    }

    #[test]
    fn swap_pressure_parsers() {
        let swap = parse_swap(ms_a2::MEMINFO).expect("swap");
        assert_eq!(swap.total, 8_388_604 * 1024);
        assert_eq!(swap.used(), (8_388_604 - 6_864_832) * 1024);
        assert_eq!(
            parse_swap("SwapTotal: 0 kB\nSwapFree: 0 kB\n").map(SwapInfo::used),
            Some(0)
        );
        assert_eq!(parse_swap("MemTotal: 1 kB\n"), None);
        // Inconsistent readings never underflow.
        assert_eq!(
            parse_swap("SwapTotal: 1 kB\nSwapFree: 2 kB\n").map(SwapInfo::used),
            Some(0)
        );

        let p = parse_memory_pressure(ms_a2::PRESSURE).expect("psi");
        assert_eq!(
            p.some,
            PsiAverages {
                avg10: 0.0,
                avg60: 0.0
            }
        );
        assert_eq!(
            p.full,
            Some(PsiAverages {
                avg10: 0.0,
                avg60: 0.0
            })
        );
        let loaded = "some avg10=12.34 avg60=3.10 avg300=0.80 total=99\nfull avg10=4.50 avg60=1.25 avg300=0.10 total=9\n";
        let p = parse_memory_pressure(loaded).expect("psi");
        assert_eq!(
            p.some,
            PsiAverages {
                avg10: 12.34,
                avg60: 3.1
            }
        );
        assert_eq!(
            p.full,
            Some(PsiAverages {
                avg10: 4.5,
                avg60: 1.25
            })
        );
        // Kernels without the full line; malformed or negative values.
        let p = parse_memory_pressure("some avg10=1.00 avg60=2.00 avg300=3.00 total=1\n")
            .expect("some only");
        assert_eq!(p.full, None);
        assert_eq!(parse_memory_pressure("full avg10=1.00 avg60=2.00\n"), None);
        assert_eq!(parse_memory_pressure("some avg10=x avg60=1.00\n"), None);
        assert_eq!(parse_memory_pressure("some avg10=-1 avg60=1.00\n"), None);
        assert_eq!(parse_memory_pressure(""), None);
    }

    #[test]
    fn temperature_and_clock_parsers() {
        assert_eq!(parse_millidegrees("41625\n"), Some(41.625));
        assert_eq!(parse_millidegrees("-5000"), Some(-5.0));
        assert_eq!(parse_millidegrees("n/a"), None);
        assert_eq!(temp_input_index("temp12_input"), Some(12));
        assert_eq!(temp_input_index("temp1_label"), None);
        assert_eq!(temp_input_index("tempx_input"), None);

        let temps = cpu_temperatures(&ms_a2::host());
        assert_eq!(
            temps,
            vec![
                CpuTemp {
                    sensor: "k10temp/Tctl".into(),
                    celsius: Some(41.625)
                },
                CpuTemp {
                    sensor: "k10temp/Tccd1".into(),
                    celsius: Some(37.25)
                },
                CpuTemp {
                    sensor: "k10temp/Tccd2".into(),
                    celsius: Some(32.875)
                },
            ],
            "only the CPU driver's sensors, in index order (no temp2 on k10temp)"
        );

        // Intel: coretemp; two sockets with the same labels stay apart; an
        // unreadable input is unavailable; a missing label names the input.
        let h = FakeHost::default();
        for dev in ["hwmon3", "hwmon10"] {
            h.set(&format!("hwmon/{dev}/name"), "coretemp\n");
            h.set(&format!("hwmon/{dev}/temp1_label"), "Package id 0\n");
            h.set(&format!("hwmon/{dev}/temp1_input"), "55000\n");
        }
        h.set("hwmon/hwmon10/temp2_input", "garbage");
        h.set("hwmon/hwmon3/temp7_input", "50000");
        let t = cpu_temperatures(&h);
        assert_eq!(
            t.iter()
                .map(|t| (t.sensor.as_str(), t.celsius))
                .collect::<Vec<_>>(),
            vec![
                ("coretemp/Package id 0", Some(55.0)),
                ("coretemp/temp7", Some(50.0)),
                ("coretemp/Package id 0@hwmon10", Some(55.0)),
                ("coretemp/temp2", None),
            ]
        );
        assert!(cpu_temperatures(&FakeHost::default()).is_empty());

        let khz = current_freqs_khz(&ms_a2::host());
        assert_eq!(khz.len(), 32);
        let f = freq_stats(&khz).expect("freq");
        assert_eq!(f.min, 1_493_903_000.0);
        assert_eq!(f.max, 4_051_806_000.0);
        let mean = ms_a2::CUR_FREQ_KHZ.iter().sum::<u64>() as f64 / 32.0 * 1000.0;
        assert!((f.avg - mean).abs() < 1e-3, "{} vs {mean}", f.avg);
        assert_eq!(freq_stats(&[]), None);
        // Offline CPUs or drivers without the attribute are skipped.
        let h = FakeHost::default();
        h.set("cpufreq/policy0/scaling_cur_freq", "<unknown>\n");
        h.set("cpufreq/policy1/scaling_cur_freq", "0\n");
        h.set("cpufreq/policy2/scaling_cur_freq", "3000000\n");
        h.set("cpufreq/policy3/scaling_driver", "acpi-cpufreq\n");
        assert_eq!(current_freqs_khz(&h), vec![3_000_000]);
    }

    #[test]
    fn host_sampler_reports_ms_a2_swap_pressure_temperature_and_clock() {
        let h = ms_a2::host();
        let mut s = HostSampler::new(h, "ubuntu", vec![], HOST_SAMPLE_INTERVAL);
        let out = s.sample(UtcTimestamp(0));
        assert_eq!(val(&out, "host.swap.total", None), Some(8_589_930_496.0));
        assert_eq!(val(&out, "host.swap.used", None), Some(1_560_342_528.0));
        assert_eq!(unit_of(&out, "host.swap.used"), Some(MetricUnit::Bytes));
        for n in [
            "host.mem.pressure.some.avg10",
            "host.mem.pressure.some.avg60",
            "host.mem.pressure.full.avg10",
            "host.mem.pressure.full.avg60",
        ] {
            assert_eq!(val(&out, n, None), Some(0.0), "{n}: idle host, measured 0");
            assert_eq!(unit_of(&out, n), Some(MetricUnit::Percent));
        }
        let temps: Vec<(&str, Option<f64>)> = out
            .iter()
            .filter(|m| m.name == "host.cpu.temp")
            .map(|m| (m.labels["sensor"].as_str(), m.value))
            .collect();
        assert_eq!(
            temps,
            vec![
                ("k10temp/Tctl", Some(41.625)),
                ("k10temp/Tccd1", Some(37.25)),
                ("k10temp/Tccd2", Some(32.875)),
            ]
        );
        assert_eq!(unit_of(&out, "host.cpu.temp"), Some(MetricUnit::Celsius));
        assert_eq!(val(&out, "host.cpu.freq.min", None), Some(1_493_903_000.0));
        assert_eq!(val(&out, "host.cpu.freq.max", None), Some(4_051_806_000.0));
        assert!(val(&out, "host.cpu.freq.avg", None).is_some_and(|f| f > 2.74e9 && f < 2.75e9));
        assert_eq!(unit_of(&out, "host.cpu.freq.avg"), Some(MetricUnit::Hertz));
        assert!(out.iter().all(|m| m.labels["host"] == "ubuntu"));

        // Under load: pressure rises and the cores are throttled.
        s.source.set(
            "pressure/memory",
            "some avg10=12.34 avg60=3.10 avg300=0.80 total=99\nfull avg10=4.50 avg60=1.25 avg300=0.10 total=9\n",
        );
        s.source.set("hwmon/hwmon2/temp1_input", "95125\n");
        for i in 0..32 {
            s.source
                .set(&format!("cpufreq/policy{i}/scaling_cur_freq"), "2400000\n");
        }
        let out = s.sample(UtcTimestamp(2_000));
        assert_eq!(val(&out, "host.mem.pressure.some.avg10", None), Some(12.34));
        assert_eq!(val(&out, "host.mem.pressure.full.avg60", None), Some(1.25));
        assert_eq!(
            val(&out, "host.cpu.temp", Some(("sensor", "k10temp/Tctl"))),
            Some(95.125)
        );
        assert_eq!(val(&out, "host.cpu.freq.max", None), Some(2.4e9));
        assert_eq!(val(&out, "host.cpu.freq.min", None), Some(2.4e9));
    }

    #[test]
    fn host_sampler_reports_missing_sources_as_unavailable() {
        // A VM or container: no swap line, no PSI, no CPU hwmon driver and
        // no cpufreq. Every value is unavailable, none is reported as 0.
        let h = FakeHost::default();
        h.set("meminfo", "MemTotal: 1000 kB\nMemAvailable: 250 kB\n");
        h.set("hwmon/hwmon0/name", "nvme\n");
        h.set("hwmon/hwmon0/temp1_input", "40000\n");
        let mut s = HostSampler::new(h, "vm", vec![], HOST_SAMPLE_INTERVAL);
        let out = s.sample(UtcTimestamp(0));
        for n in [
            "host.swap.total",
            "host.swap.used",
            "host.mem.pressure.some.avg10",
            "host.mem.pressure.full.avg60",
            "host.cpu.freq.min",
            "host.cpu.freq.avg",
            "host.cpu.freq.max",
        ] {
            assert!(out.iter().any(|m| m.name == n), "{n} is reported");
            assert_eq!(val(&out, n, None), None, "{n}");
        }
        let temps: Vec<&MetricSample> = out.iter().filter(|m| m.name == "host.cpu.temp").collect();
        assert_eq!(temps.len(), 1, "one unavailable value without a CPU sensor");
        assert_eq!(temps[0].value, None);
        assert!(!temps[0].labels.contains_key("sensor"));
        assert_eq!(val(&out, "host.mem.util", None), Some(75.0));

        // PSI without the full line (older kernels): some is still reported.
        s.source.set(
            "pressure/memory",
            "some avg10=1.50 avg60=0.75 avg300=0.10 total=5\n",
        );
        let out = s.sample(UtcTimestamp(2_000));
        assert_eq!(val(&out, "host.mem.pressure.some.avg10", None), Some(1.5));
        assert_eq!(val(&out, "host.mem.pressure.full.avg10", None), None);
    }
}
