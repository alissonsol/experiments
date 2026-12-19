<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42a77970-440e-4c4d-8db6-855e9dcb2438 -->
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
| `admin` | Plans for enable/disable (`POST /v1/files` body), removal and purge (contract purge bodies plus guest steps) | none |
| `store_key` | `cache_key_hash` identity (re-exported from `vop_contracts::guest`), sanitized display URL (user info, query and fragment removed; token-like path segments, e.g. signed-URL tokens, replaced by `{redacted}` with the design-19 rule of `vop_telemetry::redact`; guestd's inventory uses the same function), origin host, filename | none |
| `verify` | Verification drivers built on the `SwapFiles` and `CacheManager` traits | through traits |
| `sys` | `FsSwapFiles` (reads swap files), `CurlManager` (fixed argv `curl -sS -i --noproxy * --max-time 30 http://127.0.0.1:<port>/squid-internal-mgr/objects`, `admin::manager_argv`; default port 3127, `vop_domain::config::SQUID_MANAGER_PORT`). Squid 7 on OPNsense 26.7 ships no `squidclient`. | yes (guest) |

## Integration guide (controller / guestd)

### 1. Capacity (every 60 s and on configuration change)

1. `capacity::plan(&cfg.cache, &cfg.telemetry, &HostStorageFacts{..}) -> CapacityReport`
   delegates to `vop_domain::cache::compute_capacity`. Each commitment is
   counted once, and the temporary budget is 2 GiB.
2. `capacity::guest_store_sizing(report.cache_disk, guest_fs_usable, cfg.cache.quarantine_quota_pct)`
   returns `cache_dir_mb` and the quarantine quota. Pass `None` until guestd
   reports the usable size of the UFS filesystem. The controller applies it
   through `capacity::limit_to_guest_disk(report, &cfg.cache, cache_disk,
   system_disk)`: the store never exceeds the dedicated cache disk or,
   without one, 25 % of the system disk (`SYSTEM_DISK_STORE_PCT`), whatever
   the host has free. A full root filesystem would stop the firewall.
3. `capacity::explain(&report, cfg.cache.ceiling, &sizing)` returns the terms
   and the binding constraint for the GUI.
4. Keep one `capacity::AdmissionMonitor` and call `observe(host_fs_free, report.reserve)`
   on every check. On `Some(Stopped)`, raise the alarm. Push
   `decision.transition_push(now)` (a contract `CacheAdmission`, `Some` only
   on a transition) to `POST /v1/cache/admission`, and `push_body(now)` once
   on controller start; guestd's aclhelper then answers `vop_admission`
   with the new state.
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
  itself. `rc.d/vop_guestd` formats a blank cache disk and mounts it there
  before Squid starts; without a cache disk the directory is on the system
  disk. The path never equals the `/var/squid/cache` that OPNsense's own template uses
  for its local cache.
* The admission helper line is
  `external_acl_type vop_admission concurrency=50 ... %SRC /usr/local/vopnsense/bin/vop-guestd aclhelper vop_admission`
  (`ADMISSION_HELPER`, `HELPER_CONCURRENCY`, `GUESTD_PATH`). guestd's
  `helper_tables` accepts only `vop_enrolled` or a valid `vop_*` name.
* **Location and load order.** The file has one canonical location,
  `CONF_PATH = /usr/local/etc/squid/vop_cache.conf` (the contract path of
  `GuestFileTarget::SquidCacheInclude`). That path is outside
  the `pre-auth/` and `post-auth/` directories that os-squid includes by glob
  (`SQUID_GLOB_DIRS`). Its only loader is the last line of the proxy include
  `pre-auth/50-vopnsense.conf` (`vop_proxy::squid_conf::CACHE_INCLUDE_PATH`),
  so it is loaded once. It also comes after what it relies on from that
  include: the `vop_enrolled` external ACL type, `acl vop_purge method PURGE`
  (which enables PURGE) with the localhost-only `manager`/PURGE `http_access`
  rules, and the non-intercept `http_port 127.0.0.1:3127` (`DEFAULT_MANAGER_PORT`; os-squid 26.7 binds 127.0.0.1:3128 as its intercept listener).
  The test `proxy_include_provides_the_prerequisites` checks these against
  the proxy template.
* **Directives this file owns** (the OPNsense proxy model disables its own):
  the single `cache_dir`, because `general/cache/local/enabled = 0` makes
  os-squid render none; `cache_store_log stdio:/var/log/squid/store.log`
  (`STORE_LOG`; Squid's default is `none`, and guestd's inventory needs the
  SWAPOUT/RELEASE events), with `storeLog = 0` in the model;
  `maximum_object_size`, now rendered before the `cache_dir`; and the
  `cache`/`store_miss`/`send_hit` lists. In the enabled variant the `cache`
  list ends with `cache allow all`, so a `cache deny all` rendered later by
  another template never applies.
* **Range requests (CACHE-004).** The include renders `range_offset_limit 0`
  explicitly: never fetch beyond the requested range. Design 18.1's
  `range_offset_limit none !all` relied on a never-matching ACL so that the
  built-in default (0) applied; `none` itself means "always fetch the whole
  object", so dropping `!all` would have inverted the intent.
* After `configctl proxy reconfigure`, guestd should run
  `squid_cache_conf::check_effective_config(effective, &input)`. `effective`
  is the `squid -k parse` output, or `squid.conf` with its includes expanded
  in order. The result is a list of `EffectiveConfIssue`s:
  * `ForeignCacheDir`: for example OPNsense's local on-disk cache.
  * `DuplicateCacheDirPath`: among other causes, the include loaded twice.
  * `CacheDirMissing`.
  * `MaximumObjectSizeOverridden`: a later `maximum_object_size` silently
    overriding the configured maximum, a CACHE-002 violation.
  * `StoreLogOverridden`: a later `cache_store_log` that is not ours.
  * `ForeignRuleFirst`: a foreign `cache`/`store_miss`/`send_hit` rule that
    precedes ours and wins on first match.

  Report any issue as a cache configuration fault. Together with
  `vop_proxy::squid_conf::check_effective_config`, this check covers the
  residual FG-03 questions about what os-squid renders for the disabled
  model fields.
* Ready guest file writes (`vop_contracts::guest::GuestFileWrite`, validated):
  `squid_cache_conf::conf_file(&input)` returns `(GuestFileWrite, warnings)`
  for target `SquidCacheInclude` (`vop_cache.conf`), and
  `signed_url::signed_url_file()` returns the `GuestFileWrite` for target
  `SquidSignedUrlList` (`vop_signed_url.txt`). The local `guest_files`
  module was removed.
* `admin::plan_conf_update(&input) -> ConfUpdatePlan { request, warnings }`.
  `request` is the validated `GuestFileWriteRequest` for `POST /v1/files`:
  `vop_signed_url.txt` and `vop_cache.conf`, then the reload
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
   returns an error and drops nothing. The same applies to any cache manager client (curl)
   reply whose status line is not `HTTP/1.x 200`, such as a `403` or `404`
   error page or output with no status line: cache manager client (curl) exits 0 on those,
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
reason). The body bytes sent to the client are `%<st - %<sh`
(`AccessRecord::body_to_client`). Design 18.5's `%>bs` is not a Squid
logformat code: Squid has `%<bs` (body bytes from the next hop),
`%>st`/`%<st` and `%>sh`/`%<sh`, and it refuses unknown codes, so the proxy
include logs `%<sh` in that field. Records where `%<st` or `%<sh` is `-` have
no known body byte count. They are counted in the request ratio and in
`bytes_unknown`, and left out of both sides of the byte ratio.

The transaction-id field (12) depends on the proxy include's variant:
`access_log::logformat_vop(code)` builds the `logformat vop` line for
`TXID_CODE_MASTER_XACTION` (`%>a-%>p-%master_xaction`, the default, equal to
the ICAP `X-Vop-Txid`) or `TXID_CODE_REQUEST_HEADER` (`%{X-Vop-Txid}>h`). The
parser treats the field as one opaque token; a test checks both variants
against the proxy template and the 17-field layout (field 14 = `%<sh`).

### 5. Administration

* `admin::plan_remove(&inv, &keys, port) -> RemovePlan`. The plan holds a
  `CacheRemove` body (by key), the contract body
  `purge: Some(CachePurgeRequest::Targets { targets })` (method and URL per
  known key, `PurgeTarget::key_hash()` equal to the inventory key) and one
  `PurgeCommand` with the
  `curl -sS -i --noproxy * --max-time 30 -X PURGE --request-target <url> http://127.0.0.1:<port>/`
  argv per known key (`admin::purge_argv`). Use the same port as `CurlManager`; the default is
  `DEFAULT_MANAGER_PORT`. Keys that are not in the inventory are listed in
  `unknown`. guestd must classify each run's output with
  `admin::purge_outcome(stdout)`, which returns the contract `PurgeOutcome`:
  `Purged` (200), `NotFound` (404), or `Failed { detail }` (anything else,
  e.g. 403); `admin::purge_succeeded` is true for the first two. curl
  exits 0 on HTTP errors, so the exit code alone is not enough.
* `admin::plan_purge_all(confirmation, &current_input, generation) -> PurgeAllPlan`.
  `confirmation` must be exactly `"PURGE CACHE"`. `request` is the contract
  body `CachePurgeRequest::All { confirm: true }`. The steps are: stop proxy,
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

`vop_contracts::guest::cache_key_hash(method, url)` (re-exported as
`store_key::cache_key_hash`) is lowercase hex SHA-256 of
`"<METHOD> <full URL>"`, with HEAD mapped to GET. It is the single shared
definition: icapd and guestd compute `ObjectVerdict::key_hash` with it, so
verdict enrichment and the purge-on-stale-verdict join match. The local
`key_hash`/`is_key_hash` copies were removed. The sanitized URL (no
userinfo, query or fragment) is for display only.

## Files outside `src/`

* `packaging/opnsense/templates/squid-cache/vop_cache.conf.tera` (`include_str!`)
* `packaging/opnsense/templates/squid-cache/vop_signed_url.txt` (`include_str!`)
* `packaging/opnsense/templates/squid/50-vopnsense.conf.tera` (`include_str!` in a unit test that checks the proxy include against this file)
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
