# vop-guestd

The vOPNsense agent inside the OPNsense guest (FreeBSD). It runs as root
from `rc.d/vop_guestd`. Design sections: 11.4, 11.5, 13.2, 15.3–15.5, 16.2.1,
17.2, 18.1 and 18.4.

The controller talks to it only over the management link. The API is HTTPS
on `server.listen`, `10.255.255.2:8443` by default. A wildcard address is
refused. Every connection must present a client certificate that chains to
the management CA (`server.ca_file`). Connections without one, or with a
foreign one, fail during the TLS handshake. The wire protocol is
`vop_contracts::guest`. Errors use `vop_contracts::errors::ErrorBody` with
the HTTP status of the error code.

## Binary

```
vop-guestd [--config /usr/local/vopnsense/etc/guestd.toml] [serve]
vop-guestd [--config …] aclhelper <name> [--snapshot <path>]
```

* **`serve`** (the default):
  1. Loads the config and the TLS material.
  2. Binds the management address only.
  3. Runs startup:
     * restores persisted pf tables (`<state_dir>/tables/*.json`);
     * clears probe arms;
     * restores the enrollment page.
  4. Starts the background tasks:
     * probe expiry every 5 s;
     * enrollment page auto-off every 30 s;
     * configd allowlist reload every 300 s;
     * NDP and lease watchers every `stream.watch_secs`.
  5. Shuts down gracefully on SIGTERM or SIGINT.
* **`aclhelper <name>`** is the Squid external ACL helper. It is used as
  `external_acl_type vop_enrolled … %SRC /usr/local/vopnsense/bin/vop-guestd aclhelper enrolled`.
  It answers `OK` or `ERR` for each line, with an optional concurrency
  channel id. The answer is read from the ACL snapshot, so Squid never runs
  pfctl.
  * `enrolled` and `vop_enrolled` cover `vop_enrolled4` and `vop_enrolled6`.
  * Any other name `x` or `vop_x` maps to table `vop_x`.

## Endpoints (`vop_contracts::guest::paths`)

| Method + path | Body | Response | Notes |
|---|---|---|---|
| `GET /v1/health` | – | `GuestHealth` | 10 services, including `pf`. Also pf state count, interface carrier and speed, disk use, versions. Probes run concurrently with a 700 ms timeout each. |
| `POST /v1/config/apply` | `ConfigApply` | `ConfigApplyResult` | See "Config apply" below. |
| `PUT /v1/aliases/{name}` | `AliasUpdate` | `AliasApplied` (local) | `{name}` must equal `body.name`. See "pf tables" below. |
| `GET /v1/stream?resume=<Checkpoint::to_query()>` | – | `application/x-ndjson`, one `StreamRecord` per line | See "Stream" below. |
| `GET /v1/cache/inventory?cursor=` | – | `CacheInventoryPage` | See "Cache" below. |
| `POST /v1/cache/remove` | `CacheRemove` | `RemoveResult` (local) | See "Cache" below. |
| `POST /v1/cache/purge` | `CachePurgeAll{confirm:true}` | `PurgeResult` (local) | See "Cache" below. |
| `GET /v1/quarantine` | – | `QuarantineList` | Proxied to vop-icapd. |
| `POST /v1/quarantine/{id}/reinspect` | – | `QuarantineItem` | Proxied to vop-icapd. |
| `DELETE /v1/quarantine/{id}` | – | 204 | Proxied to vop-icapd. |
| `GET /v1/limits` | – | `EffectiveLimits` | Proxied to vop-icapd. 503 if icapd cannot be reached. |
| `POST /v1/pkg/audit` | – | `PkgAuditReport` | Runs `pkg audit -F --raw=json`. Exit codes 0 and 1 both count as success. |
| `GET /v1/leases` | – | `Leases` | See "Leases" below. |
| `POST /v1/leases/import` | `Leases` | `ImportResult` (local) | See "Leases" below. |
| `POST /v1/probe/arm` | `ProbeArm` | `ProbeArmed` (local) | See "Probe arming" below. |
| `PUT /v1/enroll-page` | `EnrollPageUpdate` | `EnrollPageStatus` (local) | See "Enrollment page" below. |

Endpoint details:

* **`PUT /v1/aliases/{name}`**: `persist` writes `<state_dir>/tables/<name>.json`
  and runs `configctl filter refresh_aliases` if that action exists.
* **`GET /v1/stream`**: a heartbeat record is sent every
  `stream.heartbeat_secs`. The stream never ends on its own.
* **Quarantine and limits**: these are proxied to vop-icapd. A 404 from
  icapd becomes 404 here; any other failure becomes 503.
* **`GET /v1/leases`**: the static maps come from `config.xml`. The WAN
  client id comes from the `dhclient` leases, and the DUID from
  `dhcp6c_duid`.

Local response types (the contract has none for these endpoints):

* `AliasApplied{name, entries, added, removed, killed_states, persisted}`
* `ProbeArmed{expires_at, table_entries}`
* `EnrollPageStatus{enabled, listening, files, disable_at, errors}`
* `RemoveResult{purged, not_found, failed}`
* `PurgeResult{stopped, initialized, started, old_dir}`
* `ImportResult{backend, imported, skipped}`

Error status mapping:

| Error | Status |
|---|---|
| malformed JSON | 400 `bad_request` |
| contract validation failure | 422 `validation_failed` |
| configd action not allowlisted | 501 `unsupported` |
| unknown id | 404 |
| stale cursor or concurrent purge | 409 |
| icapd unreachable | 503 |
| command failure | 500 |

### Config apply

The whole request is validated and every reload action is checked against
the configd allowlist (`actions_dir/actions_*.conf`) **before** anything
changes. Then:

1. Takes an exclusive flock on `config.xml` (opened read/write).
2. Creates a backup `backup_dir/config-<secs>.<frac>.xml` and keeps
   `backup_keep` backups.
3. Merges the sections byte-preservingly. Only the replaced spans change.
4. Writes the result **in place through the locked descriptor** (write,
   truncate, fsync), like OPNsense's own `Config::save`. The file is never
   replaced by rename, so a PHP or configd writer waiting on the lock
   keeps the live inode. The backup from step 2 is the crash-recovery
   copy.
5. Releases the lock and runs the reloads in order. Each reload is verified
   with `<service> status` when that action exists.

On any reload failure the backup is restored, the reloads run again, and
the result has `rolled_back: true`.

Shared lists are merged item by item:

* Firewall rules, NAT rules and outbound NAT are keyed by a `<descr>`
  starting with `vop:`. The `filter/rule` and `nat/rule` sections may be a
  `<filter>` / `<nat>` wrapper holding the complete ordered set of `vop:`
  rules (what `vop_opnsense::config_xml` renders, `uuid` attributes
  included) or a bare sequence of `<rule>`s. Only existing `vop:` rules
  are replaced; user rules keep their position.
* `OPNsense/Firewall/Alias` aliases are keyed by a `<name>` starting with
  `vop_`.

User items are never touched.

Interface tombstones: an `interfaces/optN` section whose body is exactly
the empty element `<optN/>` (`vop_opnsense::config_xml::tombstone`, a
removed VLAN child) deletes that interface element instead of replacing it
(`SectionAction::Deleted`, or `AlreadyAbsent` when it is gone already, so
re-applying is idempotent). `<optN></optN>` or a body with children is a
normal replacement. Tombstones for `wan`, `lan` and the management
interface `opt1` are refused.

### pf tables

`pfctl -t <name> -T replace -f -` reads the entries on stdin. pfctl has a
30 s timeout. A table holds at most 65 536 entries.

When `kill_removed_states` is set, removed entries lose their states with
`pfctl -k`. Entries added to `vop_inspect_down4` or `vop_inspect_down6` also
lose their states.

`vop_admission` exists only in the ACL snapshot. It has no pf table.

**Cache admission is off by default.** The `vop_admission` helper answers
`OK` only when `%SRC` lies inside an entry of the snapshot table, and the
cache include uses `store_miss deny !vop_admission`. To enable admission,
the controller sends

```
PUT /v1/aliases/vop_admission
{"name":"vop_admission","entries":["0.0.0.0/0","::/0"],"persist":true,"kill_removed_states":false}
```

`persist: true` makes it survive a guestd restart (the table is restored
from `<state_dir>/tables/` at startup). To stop admission, send empty
`entries`. A missing snapshot, or a snapshot without `vop_admission`, means
no admission (fail-safe).

### Stream

The stream combines 11 sources: Suricata eve (network and payload), the
filterlog, the Squid logs (access, store and cache), the icapd event log,
clamd, and three logs that guestd writes itself (see "File formats" below).

A record's offset is the byte after its newline. Resuming from a checkpoint
continues with the next line:

* If the inode changed, the stream sends `Rotated` and continues in the
  new file.
* If the file shrank, the stream sends `Truncated` and starts over.

### Cache

* **Inventory**: Squid `mgr:objects` is reconciled with the store, access
  and icapd logs. Disk-only objects (no method/URL line in `mgr:objects`)
  are joined to `store.log` on Squid's MD5 store key and are `Reusable`
  when their last action there is `SWAPOUT`. This requires
  `cache_store_log daemon:/var/log/squid/store.log` in the Squid
  configuration (Squid's default is `none`). Pages hold 500 objects. The cursor is `"<generation>.<offset>"`,
  and a cursor from an older generation returns 409. An object with no
  recorded verdict is reported as `Uninspectable`.
* **Remove**: each key is the hex SHA-256 of `"METHOD url"`, with HEAD
  counted as GET. Entries are purged through `squidclient -m PURGE`.
* **Purge**: the full sequence is:
  1. `configctl proxy stop`
  2. rename the cache directory to `.purge-<ms>`
  3. `squid -z -N`
  4. `configctl proxy start`
  5. delete the old directory in the background

### Leases

Reading and importing support the ISC, Kea and dnsmasq backends
(`dhcp.backend`). Import stops the DHCP service through configctl, **then**
reads the lease file (so no lease granted before the stop is lost), merges
the leases (only active ones, with sanitized hostnames, keeping existing
leases), writes it atomically and starts the service again (also when the
write fails). For Kea, the LFC companions `kea-leases4.csv.2`, `.1` and
`.completed` count as existing leases and supply subnet ids. An import with
no unexpired lease does not touch the service.

### Probe arming

Adds `client_addrs` to the transient pf table `vop_probe_clients`. It also
writes `/var/run/vopnsense/probe-arm.json` (see "File formats" below).
Arms expire after `ttl_secs` (900 s at most). If the file cannot be given
to group `vopicap` (the group is missing), the arm fails with 503 instead
of leaving a file icapd cannot read.

### Enrollment page

The page is served on `<gateway>:<port>` for each selected network, with
no TLS. guestd refuses (400 `bad_request`) a gateway that is
unspecified (`0.0.0.0`, `::`), loopback, multicast, broadcast or the
management listen address, and a port equal to the management API port.
Before binding, `ifconfig <interface>` must list the gateway; a network
whose gateway is not assigned to its interface is not served and is
reported in `errors`. The same checks apply to the state restored at
startup. The files are staged and then swapped in. A user-supplied
`index.html` and private keys are refused. Downloads are logged.
`disable_at` turns the page off automatically.

## Library API

`Guestd::new(cfg, Deps{runner, clock, host, icapd}) -> Arc<Guestd>` builds
every component. Then call:

1. `g.startup().await`
2. `g.spawn_background(shutdown_rx)`
3. `server::router(g)`, served with
   `server::serve_tls(listener, server::tls_config(ca, cert, key)?, router, shutdown_rx)`

The components can be used on their own. Each takes the `sys` traits.

| Module | Main items |
|---|---|
| `config` | `GuestdConfig::load/from_toml`, `DEFAULT_CONFIG_PATH`, `Paths::{acl_snapshot, probe_arm, tables_dir, enroll_state, ndp_log, lease_log, enroll_log}` |
| `config_merge` / `xml_dom` | `merge_sections(original, &[XmlSection]) -> MergeOutcome{xml, changes}`, `parse_document`, `apply_edits` |
| `configctl` | `Allowlist::{parse_file, load_dir, resolve}`, `Configctl::{check, run, run_and_verify}` |
| `apply` | `ConfigApplier::apply`, `atomic_write`, `backup_name`, `prune_backups` |
| `aliases` | `PfTables::{update, show, replace, kill_states, set_transient, restore_persisted}` |
| `aclhelper` | `AclSnapshot`, `AclHelper::{new, answer_line, run}`, `helper_tables`, `decide` |
| `probe_arm` | `ProbeArming::{arm, reset, expire_tick, state}`, `ArmState`, `PROBE_TABLE` |
| `tailer` / `stream` | `FileTailer::poll`, `StreamSession`, `ndjson_body`, `NdjsonLog` |
| `ndp` / `leases` | `NdpWatcher::tick` (entries keyed by address **and** interface), `read_leases`, `LeaseWatcher::tick`, `import_leases`, `kea_companions`, the parsers |
| `cache_inventory` | `CacheInventory::{reconcile_now, page, remove, purge_all}`, `store_key_hash` |
| `health` | `HealthCollector::collect`, `parse_ifconfig`, `parse_pf_info` |
| `limits` | `IcapdFacade::{new, with_limits_timeout, limits, quarantine, reinspect, delete}`, `DEFAULT_LIMITS_PROBE_TIMEOUT` |
| `pkg_audit` | `run_audit`, `parse_pkg_audit` |
| `payload_suricata` | `PayloadSuricata::{control, running, deploy}`, `validate_config` (library only; the contract has no endpoint) |
| `enroll_page` | `EnrollPage::{new(www, state, log, clock, mgmt_listen), with_iface_check, update, restore, tick, start_listeners}`, `check_network`, `IfaceCheck`, `parse_iface_addrs`, `render_index` |
| `sys` | `CommandRunner`, `Clock`, `HostOps`, `IcapdControl` and the real implementations: `TokioRunner`, `SystemClock`, `RealHost`, `UdsIcapdControl`. `sys::fake` has the fakes used in tests. |

External commands always run with a fixed absolute argv, a cleared
environment (`PATH`, `LANG=C`) and a timeout. They are never run through a
shell.

## File formats shared with other components

These must match what vop-icapd and Squid expect.

* **ACL snapshot**: `<run_dir>/acl-tables.json`, group `squid`, mode 0640:
  ```json
  {"version":1,"generated_at":<ms>,"tables":{"vop_enrolled4":["192.168.1.10/32"]}}
  ```
* **Probe arms**: `<run_dir>/probe-arm.json`, group `vopicap`, mode 0640.
  vop-icapd reads this file:
  ```json
  {"version":1,"arms":[{"nonce":"<32 hex>","client_addrs":["…"],"armed_at":<ms>,"expires_at":<ms>,"ca_generation":null}]}
  ```
* **icapd control**: HTTP/1.1 over the Unix socket `paths.icapd_control`
  (default `/var/run/vopnsense/icapd-control.sock`):
  * `POST /v1/limits/probe` returns `EffectiveLimits`
  * `GET /v1/quarantine`
  * `POST /v1/quarantine/{id}/reinspect`
  * `DELETE /v1/quarantine/{id}`
* **Synthetic logs** under `log_dir` (default `/var/log/vopnsense/guestd`),
  as NDJSON that rotates to `.0` at 16 MiB:
  * `ndp-events.ndjson` (`NdpDelta`)
  * `lease-events.ndjson` (`LeaseChange`)
  * `enroll-downloads.ndjson` (`DownloadEvent`)
* **Payload Suricata**: rc.d `vop_payload_suricata`. It writes its pid to
  `/var/run/vop_payload_suricata.pid` and sends eve output to
  `/var/run/vopnsense/payload-eve.sock` and
  `/var/log/vopnsense/payload-suricata/eve.json`.
* **Tailed logs** (`[logs]` defaults, equal to what the producers write;
  a unit test checks them against the producers' sources):
  `/var/log/squid/vop_access.log` (proxy `logformat vop`),
  `/var/log/vopnsense/icapd.events` (vop-icapd),
  `/var/log/vopnsense/payload-suricata/eve.json` (payload Suricata),
  `/var/log/suricata/eve.json`, `/var/log/filter/latest.log`,
  `/var/log/squid/store.log`, `/var/log/squid/cache.log`,
  `/var/log/clamav/clamd.log`.

## Configuration (`guestd.toml`)

Tables: `[server]`, `[paths]`, `[logs]`, `[squid]`, `[dhcp]`, `[health]`,
`[stream]`, `[icapd]` (`control_timeout_secs`, default 30;
`limits_probe_timeout_secs`, default 900, for `GET /v1/limits`) and
`[[network]]` (`name`, `interface`, `subnets`). Unknown keys
are rejected. The default for every key is the OPNsense 26.x path. See
`config.rs` for the full list.

## rc.d

`packaging/opnsense/rc.d/` contains `vop_guestd`, `vop_icapd` and
`vop_payload_suricata`. All three are rc.subr scripts supervised by
`daemon(8) -r -R 5`.

* Extra arguments go in `<name>_args`, not `_flags`. rc.subr would put
  `_flags` before the daemon(8) options.
* `vop_payload_suricata` creates the `tap0` interface and brings it up with
  no address before it starts Suricata in the foreground. It creates the
  config's `default-log-dir` (`vop_payload_suricata_logdir`, default
  `/var/log/vopnsense/payload-suricata`); Suricata refuses to start
  without it.

Directory layout (identical function in `vop_guestd` and `vop_icapd`):

| Path | Owner, mode | Why |
|---|---|---|
| `/var/db/vopnsense`, `/var/log/vopnsense`, `/var/run/vopnsense` | `root:vopicap 1775` | vop-icapd (user `vopicap`, primary group `vopicap`, supplementary groups `squid` and the clamd socket group `clamav`) creates its SQLite verdict DB + journal, verdict versions, event log + rotations and its Unix sockets here. Sticky: icapd cannot remove or rename root's files. Others can traverse (Squid's ACL helper reads `acl-tables.json`). |
| `/var/db/vopnsense/guestd`, `/var/log/vopnsense/guestd` | `root:wheel 0700` | guestd's own state (`tables/`, `enroll-page.json`) and synthetic logs, out of icapd's reach. |
| `/var/db/vopnsense/quarantine` | `vopicap:squid 0750` | icapd quarantine. |

Accounts are created centrally by `first-boot.sh` (step `accounts`):
group `vopicap`, and user `vopicap` (primary group `vopicap`,
`/nonexistent`, `nologin`). It also creates the directory layout above.
The plugin accounts do not exist yet at first boot. `os-squid`,
`os-clamav` and `os-c-icap` are installed afterwards (design 11.2 step 5),
which brings group `squid`, the clamd socket group `clamav` and user
`c_icap`. So the memberships `squid ∋ vopicap`, `clamav ∋ vopicap` and
`clamav ∋ c_icap` are added by first-boot only when those accounts already
exist. The `vop_icapd` precmd repeats every step idempotently on each
start:

* it creates the account if it is still missing;
* a missing `squid` group is fatal;
* a missing clamd group or `c_icap` user is a warning.

The group and user names are set by `vop_icapd_squid_group`,
`vop_icapd_clamd_group` and `vop_icapd_cicap_user`. c-icap must be
restarted to pick up a membership added after it started. `vop_guestd`
creates the
group. Files guestd publishes into `/var/run/vopnsense` are written with an
exclusive (`O_EXCL`) temporary file and a rename, so a file or symlink
planted there cannot redirect the write.
