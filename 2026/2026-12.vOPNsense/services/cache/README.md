# services/cache (`vop-cache`)

Squid content cache of vOPNsense (design section 18): capacity planning, the
`vop_cache.conf` include, the cache-eligibility predicate, Squid log and cache
manager parsers, the verified cache inventory, cache metrics and
administrative plans.

**Requirements:** CACHE-001 to CACHE-008, PXY-001 to PXY-003, AV-005/AV-006 (interplay), FG-05.

**Status:** Implemented and unit-tested (pure logic plus thin adapters).
Nothing has been qualified on a real Squid. Each **[FG-05]** item in design 18
still has to be shown by AT-17 to AT-22.

## Module map

| Module | Purpose | Side effects |
|---|---|---|
| `capacity` | Host/guest sizing, binding-constraint explanation, admission hysteresis, reclamation watermarks, quarantine LRU reclaim | none |
| `squid_cache_conf` | Renders `/usr/local/etc/squid/vop_cache.conf` from `packaging/opnsense/templates/squid-cache/vop_cache.conf.tera` | none |
| `signed_url` | Signed-URL regex list (`vop_signed_url.txt`) and the matching predicate | none |
| `eligibility` | RFC 9111 / privacy predicate that mirrors the ACLs, with exclusion reasons | none |
| `store_log`, `access_log`, `mgr_objects`, `swap_meta` | Parsers for `store.log`, `logformat vop`, `squidclient mgr:objects`, and swap file headers | none |
| `inventory` | Verified-inventory reconciliation engine | none |
| `metrics` | Request and byte hit ratios, revalidations, tunnel bucket | none |
| `admin` | Plans for enable/disable, removal and purge, sent as guest steps | none |
| `store_key` | `key_hash` identity, sanitized display URL, origin host, filename | none |
| `verify` | Verification drivers built on the `SwapFiles` and `CacheManager` traits | through traits |
| `sys` | `FsSwapFiles` (reads swap files), `SquidclientManager` (fixed argv `squidclient -h 127.0.0.1 -p <port> -T 30 mgr:objects`, default port 3128) | yes (guest) |

## Integration guide (controller / guestd)

### 1. Capacity (every 60 s and on configuration change)

1. `capacity::plan(&cfg.cache, &cfg.telemetry, &HostStorageFacts{..}) -> CapacityReport`
   delegates to `vop_domain::cache::compute_capacity`. Each commitment is
   counted once, and the temporary budget is 2 GiB.
2. `capacity::guest_store_sizing(report.cache_disk, guest_fs_usable, cfg.cache.quarantine_quota_pct)`
   returns `cache_dir_mb` and the quarantine quota. Pass `None` until guestd
   reports the usable size of the UFS filesystem.
3. `capacity::explain(&report, cfg.cache.ceiling, &sizing)` returns the terms
   and the binding constraint for the GUI.
4. Keep one `capacity::AdmissionMonitor` and call `observe(host_fs_free, report.reserve)`
   on every check. On `Some(Stopped)`, raise the alarm and tell the guest
   aclhelper to answer `vop_admission` with "stop". On `Some(Resumed)`, tell it
   to answer "allow".
5. For a reclaim need, `capacity::reclaim_watermarks(cache_dir, used, reclaim)`
   returns `ReclaimWatermarks { watermarks, achievable, shortfall }`. Render
   `watermarks` with a scheduled reconfigure. If `shortfall` is non-zero
   (`clamped()`: the low watermark stops at 50 %, or the store holds too
   little), pass it to `capacity::plan_quarantine_reclaim(items, shortfall)`
   to pick quarantine items to delete, least recently used first. If that
   still does not cover it, keep the CACHE-005 condition raised.

### 2. Squid configuration

* `squid_cache_conf::render(&CacheConfInput) -> RenderedCacheConf { content, warnings }`.
  Start from `CacheConfInput::normal(cache_dir_mb)` and set `enabled`,
  `max_object` (rendered exactly in bytes), `watermarks`, `cache_dir_path` or
  `profile = SmallQuota` (AT-20, `cache_dir ... 256`). A maximum object size
  larger than the store comes back as `ConfWarning::MaxObjectExceedsStore`;
  the value is never truncated. A zero-size store is an error.
* `cache_dir` paths are generations *inside* the cache-disk mount
  `CACHE_MOUNT = /var/squid/cache` (vdb, UFS): the default is
  `/var/squid/cache/g0`, and purges create `/var/squid/cache/g<N>`.
  `validate_cache_dir_path` rejects anything else, including the mount point
  itself. The store therefore never lands on the guest system disk, and its
  path never equals the `/var/squid/cache` that OPNsense's own template uses
  for its local cache.
* The admission helper line is
  `external_acl_type vop_admission concurrency=50 ... %SRC /usr/local/vopnsense/bin/vop-guestd aclhelper vop_admission`
  (`ADMISSION_HELPER`, `HELPER_CONCURRENCY`, `GUESTD_PATH`). guestd's
  `helper_tables` accepts only `vop_enrolled` or a valid `vop_*` name.
* After `configctl proxy reconfigure`, guestd should run
  `squid_cache_conf::check_effective_config(effective, &input)`. `effective`
  is the `squid -k parse` output, or `squid.conf` with its includes expanded
  in order. The result is a list of `EffectiveConfIssue`s:
  `ForeignCacheDir` (for example OPNsense's local on-disk cache),
  `DuplicateCacheDirPath`, `CacheDirMissing`, and
  `MaximumObjectSizeOverridden` (a later `maximum_object_size` silently
  overriding the configured maximum, a CACHE-002 violation). Report any issue
  as a cache configuration fault.
* **Required proxy-model settings (vop-proxy / OPNsense):** the OPNsense
  local cache must be memory-only. OPNsense must emit no `cache_dir` of its
  own, and its `maximum_object_size` must come *before* the `vop_cache.conf`
  include. The proxy include must also contain, before
  `http_access deny !vop_enrolled` and `deny vop_loop`:
  `http_access allow localhost manager` and
  `http_access allow localhost vop_purge` (or an equivalent localhost
  exemption), plus a non-intercept `http_port 127.0.0.1:3128` (the manager
  port). Otherwise mgr:objects and PURGE receive `403`.
* `admin::plan_conf_update(&input) -> ConfUpdatePlan`. Its steps are: write
  `vop_signed_url.txt`, write `vop_cache.conf`, then
  `configctl proxy reconfigure`. Use it for enable/disable, maximum object
  size, store size and watermark changes. The proxy is never stopped.

### 3. Inventory (guestd tails the files; the controller or guestd runs the engine)

1. Create the engine with `inventory::Inventory::new(InventoryConfig::default(), now)`.
   After a restart, use `Inventory::import(cfg, persisted_state)` instead.
   Persist the engine with `export()`.
2. Feed every `store.log` line through `store_log::parse_line` and then
   `inv.apply_store(&entry, now)`. Feed every access-log line through
   `access_log::parse_line` and then `inv.apply_access(&rec)`. Feed icapd
   `IcapdEvent::Verdict` through `inv.apply_verdict(&v, now)` and
   `IcapdEvent::Quarantine` through `inv.apply_quarantine(item)`.
3. Every 15 s, run `verify::verify_pending(&mut inv, &files, now)` and then
   `verify::identify_unknown(...)`.
4. Run `verify::full_reconcile(&mut inv, &manager, now)` at guest start,
   after every controller reconnect, and whenever
   `inv.reconciliation_due(now)` is true. After a guest or Squid restart, call
   `inv.require_reverification(now)` first. A truncated or failed dump
   returns an error and drops nothing. The same applies to any squidclient
   reply whose status line is not `HTTP/1.x 200`, such as a `403` or `404`
   error page or output with no status line: squidclient exits 0 on those,
   so the parser rejects them.
   `ReconcileReport::invalidated_still_resident` lists the key hashes of
   objects invalidated by a malware verdict that Squid still holds. They
   stay `Invalidated`, keep their verdict and are never pruned from history
   while resident. Re-issue the PURGE for them with `admin::plan_remove`.
5. Every mutating call returns `InventoryChange`s. Publish
   `change.to_event()` (a `CacheObjectEvent`) on the bus. Pass the changes
   where `change.is_eviction()` is true to
   `MetricsAccumulator::observe_eviction(change.object.size)`.
6. `GET /cache/inventory` maps to `inv.query(&CacheInventoryQuery, now) -> CacheInventoryResponse`.
   Without a state filter, the response lists only verified residents.
   `uncertain` is true when the inventory has never been reconciled, when
   reconciliation is overdue (more than 30 min), or when entries are still
   pending. `GET /cache/quarantine` maps to `inv.quarantine_view(quota)`.
   `inv.stats(now)` gives the resident, pending, unidentified, history and
   unattributed counts.

An object is listed as resident only if its residency is verified, its URL
is known (identified) and its size is known. Unknown PXY-002 fields stay
unknown and are never invented.

### 4. Metrics

Create `metrics::MetricsAccumulator::new(window_start)`. For each access-log
record, call `observe_access(&rec, exclusion)`, where `exclusion` is the
privacy or policy reason from icapd or from `eligibility::evaluate`, if any.
Call `set_resident(stats.resident_objects, stats.resident_bytes)` to update
the resident totals. `view()` returns a `MetricsView` with the
`CacheMetricsReport` (ratios are `None` when the denominator is zero), a
`savings_label` that marks savings as an estimate, and a `TrafficSummary`
(tunnels, denials, errors, incomplete transfers, revalidations, exclusions by
reason). Records with no logged body byte count (`%>bs` = `-`) are counted in
the request ratio and in `bytes_unknown`. They are left out of both sides of
the byte ratio.

### 5. Administration

* `admin::plan_remove(&inv, &keys, port) -> RemovePlan`. The plan holds a
  `CacheRemove` body plus one
  `squidclient -h 127.0.0.1 -p <port> -T 30 -m PURGE <url>` argv per known
  key. Use the same port as `SquidclientManager`; the default is
  `DEFAULT_MANAGER_PORT`. Keys that are not in the inventory are listed in
  `unknown`. guestd must classify each run's output with
  `admin::purge_outcome(stdout)`: `Purged` (200), `AlreadyGone` (404), or
  `Failed` (anything else, e.g. 403). squidclient exits 0 on HTTP errors, so
  the exit code alone is not enough.
* `admin::plan_purge_all(confirmation, &current_input, generation) -> PurgeAllPlan`.
  `confirmation` must be exactly `"PURGE CACHE"`. The steps are: stop proxy,
  create `/var/squid/cache/g<N>` on the cache disk, write the conf,
  `squid -z`, start proxy, then delete the old generation directory in the
  background. The mount point is never deleted.
* Both plans carry `post: [RequireReverification, FullReconcile]`. Once the
  guest steps have succeeded, call `inv.require_reverification(now)`, then
  `verify::full_reconcile` once the proxy answers. Purged objects then stop
  being listed as reusable without waiting for `store.log` or the 15-minute
  reconciliation. The inventory marks an entry unavailable only on a
  `store.log` `RELEASE` or a re-verification, never on the PURGE exit code.

### Identity

`store_key::key_hash(method, url)` is lowercase hex SHA-256 of
`"<METHOD> <full URL>"`, with HEAD mapped to GET. icapd must compute
`ObjectVerdict::key_hash` with the same function. The sanitized URL (no
userinfo, query or fragment) is for display only.

## Files outside `src/`

* `packaging/opnsense/templates/squid-cache/vop_cache.conf.tera` (`include_str!`)
* `packaging/opnsense/templates/squid-cache/vop_signed_url.txt` (`include_str!`)
* `tests/golden/*.conf` (golden outputs), `tests/samples/access_vop.log` (`include_str!` in tests)

To regenerate the golden files, run `VOP_UPDATE_GOLDEN=1 cargo test -p vop-cache`.

## Signed-URL recognition policy (CACHE-003)

The following schemes are recognized:

* AWS SigV4 (`X-Amz-Signature`)
* Google Cloud Storage V4 (`X-Goog-Signature`)
* `Signature` together with `Expires`
* Azure SAS (`sig` together with `se`)
* any `token=` parameter
* CloudFront custom policy (`Policy` together with `Key-Pair-Id`)

Only query parameters are matched, and matching is case-insensitive. Other
proprietary signing schemes are not detected.
