<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42a29ff9-62c1-45aa-85a5-440653b66e01 -->
# services/telemetry (`vop-telemetry`)

Local telemetry persistence, query, statistics and export for the vOPNsense
controller (design section 19).

**Requirements:** LOG-001, LOG-002, LOG-003, MON-001, FLT-001, FLT-002 (query
side), PXY-003 (transactions and metrics), PERF-003 (host resource series);
acceptance AT-23 / AT-24.

Nothing in this crate transmits telemetry. It contains no network client code
(LOG-002).

## Storage layout

```text
<runtime-root>/telemetry/
├── YYYY/MM/DD.db (+ -wal, -shm)  one SQLite WAL database per UTC day
├── stream-checkpoint.json        guest stream resume position (source, inode, offset)
└── exports/                      export files (not counted or deleted by retention)
```

Each partition holds `security_event`, `proxy_tx`, `op_event`, `metric_1s` and
`metric_1m` (see `src/schema.sql`), plus the FTS5 tables `security_event_fts`
(description, rule) and `op_event_fts`. The bundled SQLite in `rusqlite`
enables FTS5. `Store::fts_enabled()` reports whether it is in use. Without it,
text search falls back to `LIKE`. Duplicates are rejected by the unique index
on `(source, source_event_id)`, or `(name, labels, ts)` for metrics (LOG-003).
Timestamps are UTC milliseconds. Records are partitioned by their **source**
timestamp. A record whose source timestamp cannot be represented, or lies
more than `StoreConfig::max_future_skew` (default 24 h) after its ingest
time, is rejected on its own (`WriteOutcome::Rejected`); the rest of the
batch is stored. Metric samples stay deduplicated after rollup: each
`metric_1m` row keeps a per-second `seen_mask`, so a replayed sample of a
rolled minute is a duplicate, while a late sample for another second still
merges.

Each partition has its own writer lock, so retention or rollup on an old
day never blocks ingest into today's partition. Readers never create files.

## Integration (controller)

Call these in order at startup:

1. **Open the store**:
   `let store = Arc::new(Store::open(root.dir(Subdir::Telemetry))?);`
   This creates the directory and scans the existing partitions. It opens no
   database yet; partitions open lazily.
2. **Start the writer task**:
   `let (ingest, join) = ingest::spawn(store.clone(), Arc::new(sys::SystemClock), Some(CheckpointStore::in_root(store.root())), IngestConfig::default())?;`
   - `ingest.spawn_bus_consumer(bus.subscribe())` forwards `DomainEvent`s.
     `SecurityEvent`, `ProxyTx` and `Metric` are stored as they are. Terminal
     `Operation` progress and `Alarm` transitions become `OperationalEvent`s
     on the MON-001 timeline. Other kinds are ignored.
   - Guest stream reader: resume with
     `GET /v1/stream?resume={ingest.checkpoint().to_query()}`. For each line,
     submit the normalized records with
     `ingest.submit_stream(records, StreamCursor::of(&stream_record))`. The
     checkpoint advances and is persisted only after those records are
     committed.
   - If writes keep failing, the backlog is bounded by
     `IngestConfig::max_pending` and the oldest rows are dropped. When
     `ingest.stats().stream_gap` is true, guest stream rows were lost and the
     checkpoint is frozen before them. Reconnect the stream from
     `ingest.checkpoint()`, call `ingest.stream_resynced().await` before
     submitting its first record, and the replay restores the lost rows
     (duplicates are absorbed). `stats().dropped_since` gives the oldest
     source time lost, as the `since` for bus reconciliation
     (`GET /events?since=`).
   - Any other producer: `submit`, `submit_many` or `submit_event`.
   - Batches are written every 250 ms or at 1000 rows. `flush()` forces a
     write. `shutdown()` flushes and stops the task.
   - `ingest.stats()` returns these counters: received, inserted, duplicates,
     expired, rejected, dropped, write_errors, batches and bus_lagged, plus
     `stream_gap` and `dropped_since`. It also returns
     the committed checkpoint and the `FreshnessReport`: the source → ingest
     latency histogram with p50/p99 and the fractions within 10 s and 60 s
     (LOG-003). Use these for the telemetry capability and for AT-23 evidence.
3. **Start maintenance**:
   `let (join, status) = retention::spawn_maintenance(store.clone(), Arc::new(RwLock::new(RetentionPolicy::from(&cfg.telemetry))), clock, MaintenanceSchedule::default());`
   - Metric rollup (1 s → 1 min after 1 h) runs every 5 minutes.
   - Retention runs every hour. Write a new `RetentionPolicy` into the
     `RwLock` when the configuration changes; the next run uses it.
   - `status.lock()` holds the last `RetentionReport`, the last
     `RollupReport` and the last error.
   - `retention::run_retention(&store, &policy, now)` runs retention once on
     demand.
4. **Start host sampling (MON-001)**:
   `metrics::spawn_host_sampler(HostSampler::new(sys::LinuxHostSource::new(), hostname, vec!["/".into(), runtime_root], metrics::HOST_SAMPLE_INTERVAL), ingest.clone(), clock, metrics::HOST_SAMPLE_INTERVAL)`
   - It samples every 2 s: CPU %, memory, disk per path, uptime, and per-NIC
     bytes, packets, errors, drops, rates (bit/s and packets/s), link up and
     link speed.
   - It also samples the memory and thermal figures of the qualification
     host items HW-06 and HW-09 (names in `vop_contracts::metrics`):

     | Metric | Unit | Source |
     |---|---|---|
     | `host.swap.total`, `host.swap.used` | bytes | `/proc/meminfo` `SwapTotal`, `SwapTotal − SwapFree` |
     | `host.mem.pressure.some.avg10`, `.some.avg60`, `.full.avg10`, `.full.avg60` | percent | `/proc/pressure/memory` (PSI) |
     | `host.cpu.temp` (label `sensor`, e.g. `k10temp/Tctl`) | celsius | `/sys/class/hwmon/<dev>/temp<N>_input` and `temp<N>_label` of the CPU drivers `k10temp`, `zenpower` and `coretemp` (files are 0444; no lm-sensors) |
     | `host.cpu.freq.min`, `.avg`, `.max` | hertz | lowest, mean and highest `scaling_cur_freq` (kHz) over `/sys/devices/system/cpu/cpufreq/policy<N>` |

     Other hwmon chips (NVMe, NIC, DIMM, Wi-Fi, GPU) are not sampled. A
     second chip with the same driver and label (a second socket) gets
     `@<hwmonN>` appended to its sensor name. Without a CPU sensor driver,
     one `host.cpu.temp` sample without a `sensor` label is unavailable.
     Policies that report no number (offline CPUs) are left out of the
     clock figures. The unit tests use values read on the MS-A2
     (`metrics::tests::ms_a2`: k10temp `Tctl` 41.625 °C, 32
     `amd-pstate-epp` policies between 1.49 and 4.05 GHz, 1.45 GiB of 8 GiB
     swap in use, PSI 0.00), also through `LinuxHostSource::under` on a
     copied `/proc` and `/sys` tree.
   - Values that cannot be read, and rates before the second reading, are
     `None` (unavailable).

## Queries (API handlers)

All query functions are synchronous and take `&Store`. Call them from
`tokio::task::spawn_blocking`. They use the read pool, so the writer never
blocks them.

| API | Call | Returns |
|---|---|---|
| `GET /filtering/events` | `let (f, p) = EventFilter::from_api(&q); query::security_events(&store, &f, &p)` | `SecurityEventPage` |
| `GET /proxy/transactions` | `let (f, p) = ProxyFilter::from_api(&q); query::proxy_transactions(&store, &f, &p)` | `ProxyTransactionPage` |
| Monitoring timeline | `query::operational_events(&store, &OpEventFilter{..}, &PageRequest{..})` | `OperationalEventPage` |
| `GET /filtering/stats` | `stats::filtering_stats(&store, &EventFilter{..}, top_n, now)` | `FilterStatistics` (`.stats` is the API `FilteringStats`) |
| `GET /proxy/metrics` | `stats::proxy_metrics(&store, TimeRange{..}, now)` or `stats::proxy_metrics_windows(&store, now, &[5 min, 1 h, 24 h])` | `ProxyWindowStats` (`.cache` is a `CacheMetricsReport`) |
| Metric charts | `metrics::series(&store, name, labels, &range)` / `metrics::latest(&store, name, now, max_age)` | `Vec<MetricSeries>` / `Vec<MetricSample>` |
| `POST /telemetry/export` | `export::export_from_api(&store, &req, &exports_dir, &operation_id.to_string())` | `ExportSummary {path, rows, bytes, sha256}` |

A metrics export takes the optional `metrics` list of the request
(`TelemetryExportRequest.metrics`, at most `export::MAX_EXPORT_NAMES` = 64
names; absent or empty exports every metric). `ExportQuery::from_api`
checks the limit, so the controller refuses a longer list with 400 before
it starts an export operation. vop-qual uses the list to export only the
host resource series of a trial or soak window.

Every host sampler sample carries the label `host`
(`vop_contracts::metrics::LABEL_HOST`). `host.disk.*` also carries
`path`, `nic.*` carries `iface` and `host.cpu.temp` carries `sensor`
(`LABEL_PATH`, `LABEL_IFACE`, `LABEL_SENSOR`). An appliance has one host,
so `host` has the same value on every sample. The GUI store and vop-qual's
host resource record ignore it when they tell series apart.

### Filtering and paging

- `EventFilter` supports:
  - time range (`[from, to)`);
  - minimum severity;
  - client, by address or by `ClientId`;
  - destination address;
  - either address;
  - component, action, category and treatment;
  - free text.
- `ProxyFilter` supports time range, client, host substring, result,
  treatment and URL text.

`PageRequest` sets:

- the sort key: `Time`, `Severity` (events) or `Bytes` (proxy);
- the direction;
- the cursor;
- the limit (1 to 1000, default 100);
- `count_total`.

The cursor is opaque. It is valid only for the same sort key, and an invalid
cursor gives `TelemetryError::InvalidCursor`. Pages are stable and complete
across partitions.

### FLT-002 counters

Counters are kept per flow treatment:

- `requests` come from proxy transactions.
- `bytes` are proxy body bytes for intercepting treatments and the routed
  `traffic.bytes` metric for the others.
- `packets` and `flows` come from the routed metrics `traffic.packets` and
  `traffic.flows`.

All routed metrics carry the label `treatment=<snake_case FlowTreatment>` and
hold per-interval deltas. A producer of routed counters (for example the
filtering module reading pf and Suricata stats) must emit these metrics.
Measurements with no source appear in `FilterStatistics::unavailable`.
Failure-fallback traffic is reported separately in `stats.failure_fallback`. `stats.failure_fallback_blocks`
counts the flows blocked *by* the failure policy, as the contract defines it: firewall block events whose
`rule_msg` is a fail-closed rule descr (`vop:` prefix, contains `inspect-down`, e.g.
`vop:prx:inspect-down:lan:inet`). The filterlog normaliser (vop-filtering, `EventContext::pf_rule_descr`)
must record the rule descr as `RuleRef::msg` for these to be counted; vop-filtering's
`CoverageCounters::fail_closed_blocks` uses the same rule.

### PXY-003 ratios

- **Request hit ratio** = completed cache-served responses ÷ completed eligible
  responses.
- **Byte hit ratio** uses response body bytes, with the same eligibility.

A response is eligible when it is a GET or HEAD from an intercepting
treatment, completed with a hit, miss or revalidation, with a cacheable
status.

- Tunnels and direct traffic are excluded from the denominators and reported
  separately.
- A zero denominator gives `None`.
- Evictions, reclaimed bytes and resident objects are not access-log
  measurements. They stay 0 here, and the cache module fills them from its
  verified inventory.

## Redaction (LOG-002)

Redaction is applied at ingest and again at export (`redact` module):

- **URLs** (`sanitize_url`): userinfo, query and fragment are removed. Matrix
  parameters are dropped. Path segments that look like tokens become
  `{redacted}`. A segment looks like a token if it is base64url with at least
  24 characters, has a JWT shape, or is hex with at least 32 characters.
- **Free text** (`redact_text`): embedded URLs and origin-form paths
  (`GET /a/b?x`) are sanitized like URLs. Any query after a path-like token
  is stripped, with or without `=`. `Cookie`, `Set-Cookie`, `Authorization`
  and `Proxy-Authorization` values are removed up to the end of the line.
  `Bearer …`, `password=…` and similar values are replaced, and long token
  runs are replaced.
- **Headers** (`filter_headers`): only Host, Content-Type, Content-Length and
  User-Agent are kept.
- **Bodies**: no type in this crate carries them.

## Exports

Exports can be CSV (RFC 4180, header row, spreadsheet-formula cells prefixed
with `'`), JSON (one array) or JSON lines. Each dataset has a fixed column set
(`export::columns`). Rows are in ascending time order and streamed page by
page into `<dest>.partial` (created with mode 0640, `EXPORT_FILE_MODE`;
a stale partial file is replaced), which is then fsynced and renamed. The API
datasets `CacheInventory` and `Audit` are not held here and return
`TelemetryError::UnsupportedDataset`.

## Retention (LOG-001, AT-24)

`run_retention` works in two steps:

1. **Time window.** It deletes whole partitions older than the window
   (default 30 days) and trims rows older than the window from the boundary
   day. It also sets a floor so late records older than the window are not
   stored again.
2. **Size ceiling** (default 20 GiB). It counts db + WAL + shm and every other
   file under the telemetry root, except `exports/`. While the total is above
   the ceiling, it deletes the oldest partition. If the oldest day alone is
   above the ceiling, or is the only day left, it splits that day instead: it
   deletes the day's oldest rows, frees the pages with
   `PRAGMA incremental_vacuum` (partitions use `auto_vacuum=INCREMENTAL`;
   older partitions are converted once) and truncates the WAL, retrying
   briefly while readers hold it. The number of rows to delete is based on
   the day's logical size (pages in use). If a reader keeps the WAL from
   shrinking, the run stops rather than deleting more rows and sets
   `reclaim_pending`; the next run reclaims the space.

`RetentionReport` lists the partitions removed, the rows trimmed, the bytes
before and after, `deleted_bytes`, `over_ceiling` and `reclaim_pending`.

## Tests

Run `cargo test -p vop-telemetry`. The tests are hermetic and use temporary
directories. They cover:

- partition rollover across days;
- dedupe;
- time, size and joint retention, plus single-day splits;
- filters and pagination with FTS and with the `LIKE` fallback;
- FLT-002 and PXY-003 aggregates;
- metric rollup;
- the host sampler, using a fake source;
- ingest batching, retry, checkpoint and freshness, per-record rejection of
  invalid timestamps, and the checkpoint freeze after dropped stream rows;
- retention splits while a reader holds the WAL, and per-partition writer
  locks;
- export round trips with golden files (`src/testdata/export/`, regenerate
  with `UPDATE_GOLDEN=1`);
- property tests that sanitized URLs never keep query strings, credentials or
  tokens.
