<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42f49a44-1fd8-4c12-a622-1418d5dca08d -->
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
vop-guestd enroll-serve --www <dir> --user <name>   (started by guestd only)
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
     * NDP and lease watchers every `stream.watch_secs`;
     * network IDS rules ensured every 60 s and updated daily, with a
       retry delay after failures (with the ClamAV and bundle service reconcile; see
       "Network IDS rule set" below).
  5. Shuts down gracefully on SIGTERM or SIGINT.
* **`aclhelper <name>`** is the Squid external ACL helper. It is used as
  `external_acl_type vop_enrolled … %SRC /usr/local/vopnsense/bin/vop-guestd aclhelper enrolled`.
  It answers `OK` or `ERR` for each line, with an optional concurrency
  channel id. The answer is read from the ACL snapshot, so Squid never runs
  pfctl.
  * `enrolled` and `vop_enrolled` cover `vop_enrolled4` and `vop_enrolled6`.
  * Any other name `x` or `vop_x` maps to table `vop_x`.
  * Without `--snapshot` the path is `<run_dir>/acl-tables.json` from the
    config. Squid runs the helper as user `squid`, which cannot read the
    root-only `guestd.toml`: an unreadable or missing config falls back to
    the default `/var/run/vopnsense/acl-tables.json` and prints one line
    saying so to stderr (Squid's `cache.log`). A readable but invalid
    config exits with status 2. A changed `run_dir` therefore reaches the
    helper only through `--snapshot <path>` on its command line (rendered
    by vop-proxy / vop-cache); `vop-guestd serve` logs a warning at start
    when `run_dir` differs from the default in a production tree
    (`files_root = "/"`).
* **`enroll-serve`** (hidden) is the confined, unprivileged enrollment
  page server; see "Enrollment page" below.

## Endpoints (`vop_contracts::guest::paths`)

| Method + path | Body | Response | Notes |
|---|---|---|---|
| `GET /v1/health` | – | `GuestHealth` | 11 checks, including `pf` and `squid_cache`. Also pf state count, interface carrier and speed, disk use, versions. Heartbeat probes run concurrently with a 700 ms timeout each. See “Cache” below for the independent storage check. `opnsense_version` is the full core package version (`opnsense-version -v`, e.g. `26.7.11_1`; consumers derive the series with `vop_opnsense::compat::series` and match qualification records with `compat::opnsense_version_matches`), re-read when `/usr/local/opnsense/version/core` changes (in-place core update) or every 300 s without it. A running network Suricata with an empty or stub installed rule set is reported not running (see "Network IDS rule set"); otherwise its detail carries the rule count. |
| `POST /v1/config/apply` | `ConfigApply` | `ConfigApplyResult` | See "Config apply" below. |
| `PUT /v1/aliases/{name}` | `AliasUpdate` | `AliasApplied` (local) | `{name}` must equal `body.name`. See "pf tables" below. |
| `GET /v1/stream?resume=<Checkpoint::to_query()>` | – | `application/x-ndjson`, one `StreamRecord` per line | See "Stream" below. |
| `GET /v1/cache/inventory?cursor=` | – | `CacheInventoryPage` | See "Cache" below. |
| `POST /v1/cache/remove` | `CacheRemove` | `RemoveResult` (local) | See "Cache" below. |
| `POST /v1/cache/purge` | `CachePurgeRequest` | `CachePurgeResult` | See "Cache" below. |
| `POST /v1/cache/admission` | `CacheAdmission` | `CacheAdmissionStatus` | See "Cache admission" below. |
| `POST /v1/files` | `GuestFileRequest` | `GuestFileResult` | See "Guest files" below. |
| `POST /v1/pf/kill-states` | `PfKillStates` | `PfKillStatesResult` | `pfctl -k <entry>` for each entry (all are tried; any failure is a 500). |
| `GET`/`PUT /v1/pf/link-layer` | – / `LinkLayerPolicy` | `LinkLayerStatus` | Link-layer classification of enrolled clients (`vop_contracts::pfrules::ether`, design 15.3). See "Link-layer classification" below. `PUT` answers 400 for an invalid policy and 503 when the result is not effective; `GET` re-checks (and repairs) the loaded state. |
| `GET /v1/quarantine` | – | `QuarantineList` | Proxied to vop-icapd. |
| `POST /v1/quarantine/{id}/reinspect` | – | `QuarantineItem` | Proxied to vop-icapd. |
| `DELETE /v1/quarantine/{id}` | – | 204 | Proxied to vop-icapd. |
| `GET /v1/limits` | – | `EffectiveLimits` | Proxied to vop-icapd. 503 if icapd cannot be reached. |

Request bodies are limited by `[server] max_body_bytes`. The default,
`DEFAULT_MAX_BODY_BYTES` (65 MiB), is derived from the contract:
`GUEST_FILES_TOTAL_MAX_LEN` (48 MiB decoded) as base64 plus 1 MiB of JSON,
so a `POST /v1/files` within the contract never fails with 413 first.
| `POST /v1/pkg/audit` | – | `PkgAuditReport` | Runs `pkg audit -F --raw=json`. Exit codes 0 and 1 both count as success. |
| `GET /v1/leases` | – | `Leases` | See "Leases" below. |
| `POST /v1/leases/import` | `Leases` | `ImportResult` (local) | See "Leases" below. |
| `POST /v1/probe/arm` | `ProbeArm` | `ProbeArmed` (local) | See "Probe arming" below. |
| `PUT /v1/enroll-page` | `EnrollPageUpdate` | `EnrollPageStatus` (local) | See "Enrollment page" below. |
| `GET /v1/trust/inspection-ca` | – | `InspectionTrustStatus` | vOPNsense `<ca>` entries (`descr` `vop:inspection-ca:gen<n>`, refid `vopica<n>`) in `config.xml`. |
| `PUT /v1/trust/inspection-ca` | `InspectionTrustUpdate` | `InspectionTrustResult` | See "Inspection CA trust store" below. |
| `GET /v1/ids/rules` | – | `IdsRuleFiles` | `*.rules` regular files of `[ids] rules_dir` (contract-checked names, size limits checked before reading) with the ruleset version (`[ids] version_file` while it describes the installed set, else a content digest). |
| `GET /v1/versions` | – | `GuestContentVersions` | IDS ruleset version (files stream-hashed, same digest as `/v1/ids/rules`, transfer limits not applied); ClamAV engine/signature version from `clamdscan --version` (fallback `freshclam --version`), freshclam last update = newest `*.cvd/*.cld/*.cud` mtime in `[clamav] db_dir`. Missing parts are listed in `errors`, and so is an empty or stub installed rule set while the network IDS is in use. The offline `version.txt` is the version only while the installed set is the offline content. |
| `GET /v1/config/export?include_ca_keys=` | – | `ConfigExport` | `config.xml` read under the config lock; every `<ca><prv>` is removed unless `include_ca_keys=true`. `Cache-Control: no-store`. |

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
5. Releases the lock and, for the merged sections, runs the bundle script
   `libexec/vop-model-defaults.php` (fixed argv `php <script> <xpath>...`).
   It loads every OPNsense model mounted at or below a merged xpath and
   saves it through the MVC layer, which adds the containers and defaults
   configd's templates expect (live 26.7: `squid.conf` "has no attribute
   'acl'"). It fails closed (exit 3, nothing saved): the models are
   serialized with full validation, and every leaf of the merged sections
   must survive the re-serialization unchanged, so a field the model does
   not know (a wrong name for this release) or a value it rewrites aborts
   the apply with the paths on stderr.
6. Runs the reloads in order. Each reload is verified with `<service>
   status` when that action exists. After a successful `proxy
   start|restart|reload` guestd runs `squid -k parse -f
   /usr/local/etc/squid/squid.conf` and checks the effective configuration
   against the vOPNsense includes on disk (`squid_check`,
   `vop_proxy::squid_conf::check_effective_include` and
   `vop_cache::squid_cache_conf::check_effective_include`): any issue
   (e.g. the manager listener colliding with os-squid's intercept
   listener, a foreign ICAP service, a later `icap_enable off`, a foreign
   `cache_dir`, an IPv6 gateway HTTPS listener whose options differ from
   os-squid's sslbump listener) fails the action and is kept as a Squid configuration
   fault, which `/v1/health` reports as Squid not running. The check is
   skipped while the proxy include does not exist yet.
7. A `clamav start|restart` that fails only because no signature database
   exists yet is accepted when the evidence is specific: no
   `main.cvd`/`main.cld` in `/var/db/clamav` **and** `service clamav_clamd
   start` answering "You must run freshclam first" (configd's script
   actions return no output). Any other ClamAV failure fails the apply. A
   background task (every 60 s) then starts clamd with `configctl clamav
   start` once freshclam installed the database.
8. **Approved clamd limits on OPNsense 26.7** (`clamd_limits`, design 0.3
   "ClamAV limits on 26.7"). os-clamav 1.8.1 has no `StreamMaxLength`,
   `MaxEmbeddedPE`, `MaxScanTime` or `AlertExceedsMax`. Before every
   `clamav start|restart` guestd composes os-clamav's rendered
   `/usr/local/etc/clamd.conf` (its limit lines removed) with the approved
   limits from `icapd.toml` `[clamav]` plus `AlertExceedsMax yes`, checks the
   result with `clamconf -c /usr/local/vopnsense/etc/clamav.check` (it must
   parse and show every approved value), installs it as
   `/usr/local/vopnsense/etc/clamav/clamd.conf` and writes
   `/usr/local/etc/rc.conf.d/clamav_clamd` with
   `clamav_clamd_flags="-c /usr/local/vopnsense/etc/clamav/clamd.conf"`
   (rc.subr reads it after os-clamav's `/etc/rc.conf.d/clamav_clamd`). A
   failure fails the action, so guestd never starts clamd on its defaults.
   After the start, `pgrep -l -f -F /var/run/clamav/clamd.pid clamd` must
   show the composed file as the **last** `-c`/`--config-file` argument
   (clamd uses the last one); the line is recorded in the action result.
   A clamd process whose pid file is missing is observed again for up to
   10 s; if it stays unverifiable the action succeeds but clamd is
   reported down until the background task verifies it. A background task
   (every 60 s) recomposes after configd template reloads (GUI save,
   firmware or plugin update) and restarts a running clamd that does not
   use the current composition. `ensure` is serialized (one staging file).
   Faults have two sources, both reported by `/v1/health` as clamd not
   running (fail closed): the composition fault (foreign
   `/usr/local/etc/rc.conf.d/clamav_clamd`, unreadable limits, clamconf
   refusal), which a successful composition clears, and the runtime fault
   (a clamd without, or with an outdated, composed file; an unverifiable
   clamd), which only a clamd seen with the overlay, or no clamd at all,
   clears. A failed restart therefore keeps clamd reported down. Nothing
   is enforced before the controller delivered `icapd.toml` or while
   os-clamav is not installed.
   **clamd log.** os-clamav's template logs through syslog only
   (`LogSyslog yes`, OPNsense's `/var/log/clamav/clamav_<date>.log`), so
   the streamed `[logs] clamd` file (`StreamSource::Clamd`) never existed
   on 26.7 (live runs 9-11). The composed file also owns the file log: the
   base's `LogFile`, `LogTime`, `LogFileMaxSize` and `LogRotate` lines are
   dropped and `LogFile <[logs] clamd>`, `LogTime yes`, `LogFileMaxSize
   16777216` and `LogRotate yes` are appended (`LogSyslog` stays as
   rendered, so OPNsense's log view keeps working); clamconf must show
   `LogFile` with that path. clamd (`User clamav`) rotates the file to
   `<file>-<timestamp>` at 16 MiB; the tailer follows the new inode, and
   every `ensure` keeps only the newest 4 rotated files. clamd exits when
   it cannot open its `LogFile`, so before every composition guestd makes
   the log usable (`ClamdLimitOverlay::with_host`, `prepare_log`): a
   missing log directory is created (0755); a log directory owned by
   guestd's own user (root: created now, or root-owned) gets the log file
   (created 0640 when missing) and then itself chowned to `clamav:clamav`
   through `HostOps::chown`, so clamd can append and rotate. A directory
   owned by another user is left alone (expected: the FreeBSD
   `security/clamav` package creates `/var/log/clamav` owned by `clamav`;
   to be confirmed live, `clamd-log-file` shows `ls -ld`), because a
   chown inside a directory another user can write could follow a planted
   symlink. The log directives are then always composed; a log that
   cannot be prepared is a composition fault (the previous composed file
   stays). Without a host adapter the log lines are composed only while
   the directory exists (unit tests only: guestd builds the overlay with
   `OverlayPaths::for_config(&cfg)` and `.with_host(deps.host)`, so
   `LogFile` is the configured `[logs] clamd`, the file the stream tails,
   and its directory and file are prepared before every composition).
   **Stopped clamd.** A clamd that rc, the GUI or configd started and that
   exited (for example on an unopenable `LogFile`) is started again by the
   60 s task (`reconcile_clamd_limits`) through `configctl clamav start`
   and the verified start path (overlay composed first, the started clamd
   checked), only when the overlay is installed, configd defines `clamav
   start`, the operator keeps ClamAV enabled (`service clamav_clamd
   enabled` exits 0; without that probe, or when it cannot run, clamd
   counts as disabled), no start waits for the signature database (item
   7 owns that one) and no `clamav stop` was requested through guestd
   since the last requested `clamav start` or `restart` (kept in memory
   only, lost when guestd restarts). Every start
   guestd makes counts, also one that passed its check (a clamd that dies
   after it, e.g. OOM-killed once the database loaded, is not restarted
   every tick): the next start comes 2 min after the first, doubling up
   to 30 min; a deferred tick reports clamd down again without starting.
   The backoff resets once clamd is seen running with the overlay 10 min
   (`CLAMD_START_STABLE`) after guestd's last start, and while ClamAV is
   disabled. Every `clamav` action through `run_and_verify` (guest-files
   apply, controller requests, reconcile tasks) holds one lock; the start
   of a stopped clamd only tries it and skips the tick while another
   clamav action runs (an apply's `clamav restart` leaves no clamd for a
   moment), then repeats its checks and observes clamd once more before
   starting it. Meanwhile health reports clamd down (fail closed). Note: a
   clamd the operator stopped from the GUI while ClamAV stays enabled is
   started again within a minute; disabling ClamAV keeps it down. Not
   yet run live (covered by unit tests with fakes).
9. **vOPNsense c-icap configuration on OPNsense 26.7** (`cicap_overlay`,
   design 0.3 "c-icap configuration on 26.7"). os-c-icap 1.9 scans through
   clamd TCP and shows its stock block page. Before every `cicap
   start|restart` guestd writes, in `/usr/local/vopnsense/etc/c-icap/`:
   `virus_scan.conf` and `clamd_mod.conf` (from the shared templates in
   `packaging/opnsense/templates/c-icap/`; `clamd_mod` uses
   clamd's loopback TCP listener `127.0.0.1:3310`, not the Unix socket: on
   a Unix socket c-icap-modules 0.5.7's `clamd_mod` passes the spool
   file's descriptor (`zFILDES`), which clamd on FreeBSD 15 does not
   receive ("No file descriptor received", ICAP 500 for every scan, live
   26.7 stage 6), while over TCP it makes the file readable and sends its
   path (`zSCAN`); `MaxObjectSize` = `icapd.toml` `[limits]
   effective_av_limit` + 1 MiB), `templates/virus_scan/en/VIRUS_FOUND` (the
   vOPNsense block page with `%VVN` and `%{X-Vop-Txid}>ih`), and
   `c-icap.conf` = os-c-icap's rendered `/usr/local/etc/c-icap/c-icap.conf`
   without its `Include`, `TemplateDir`, `TemplateDefaultLanguage` and AV
   service/module lines, plus the overlay's `TemplateDir`,
   `TemplateDefaultLanguage en` and `Include`.
   `/usr/local/etc/rc.conf.d/c_icap` (refused if not written by guestd)
   sets `c_icap_conf` and `c_icap_flags="-f <composed file>"`. After the
   start, `pgrep -l -f -F /var/run/c-icap/c-icap.pid c-icap` must show the
   composed file as the **last** `-f`, and an EICAR RESPMOD self-check
   (`icap://127.0.0.1:1344/avscan`, `X-Vop-Txid: vop-guestd-selfcheck`)
   must get HTTP `403` with the `vop-block-page` marker. It runs once per
   c-icap pid. **Expected detection noise:** each self-check logs one
   EICAR detection (`Eicar-Test-Signature` / `Eicar-Signature`) in c-icap's
   log and clamd's log, for the URL `http://vop-selfcheck.invalid/eicar.com`
   and the transaction reference `vop-guestd-selfcheck`, i.e. one per
   c-icap pid (every c-icap start or restart, every guestd start, and each
   retry of a failing self-check). These are not client events; operators
   and log filters can ignore them. The self-check bypasses Squid and the
   controller does not turn clamd log lines into security events, so it
   creates no vOPNsense security event. The 60 s task recomposes after
   template reloads, restarts a c-icap that runs without (or with an
   outdated) composition, and repeats a failed self-check. A c-icap with
   the current composition that fails the self-check (typically ICAP 204:
   `clamd_mod` found no clamd at c-icap's start, e.g. clamd still loading
   signatures or started later after freshclam) is restarted once clamd
   runs and `clamd.sock` exists. Restarts that do not cure a fault back off
   (2 min doubling to 30 min; a new clamd pid allows the next one at once).
   The `configctl cicap start|restart` action itself treats a failed
   self-check (as opposed to a composition fault, which fails the action)
   the same way: it waits up to 180 s for clamd to run with its socket
   (`clamd_ready`, polled every 2 s), then restarts c-icap once and checks
   again; if clamd does not come up in that time the action succeeds with
   the note "c-icap AV self-check deferred" and c-icap stays reported down
   until the 60 s task's self-check passes. Live 26.7 (stage 6): during
   activation c-icap started while clamd was still loading the full
   signature databases, and the failed self-check rolled the whole apply
   back.
   Any fault reports c-icap as not running in `/v1/health`, and so does a
   running c-icap whose pid (from `/var/run/c-icap/c-icap.pid`, read on
   every health collection) has not passed the self-check, e.g. one
   restarted outside guestd. guestd never stops c-icap itself: the
   controller applies the selected failure policy (fail closed by default).
   On success the c-icap health detail carries the self-check result
   (signature, and whether the transaction reference was substituted).
   Nothing is composed while os-c-icap renders an empty (disabled)
   `c-icap.conf` or before `icapd.toml` names an effective AV limit.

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

### Link-layer classification

`link_layer::LinkLayer` (design 15.3; PRX-003, PRX-006, PRX-007). OPNsense
26.7's filter has no `ether` rules, so guestd holds the whole model in one
anchor, `vop_ether`:

* `PUT` validates the policy, writes `<state_dir>/pf/vop_ether.conf` (0600,
  directory 0700) and loads it with `pfctl -a vop_ether -f` (the anchor's
  `ether` and filter rules are replaced in one transaction), persists it as
  `<state_dir>/link-layer.json` (restored at start) and checks the result.
* The two hooks `ether anchor "vop_ether"` (before normalization) and
  `anchor "vop_ether"` (before the first filter rule) are not in OPNsense's
  generated ruleset. While the policy has `ether` rules, guestd takes the
  `flock` that OPNsense's `filter_configure_sync` holds on
  `/tmp/rules.debug` while it rewrites and loads it, inserts the two lines
  into that exact text (`insert_hooks`) and loads the result
  (`<state_dir>/pf/rules.merged`) with `pfctl -f`.
* Every `TICK` (1 s) guestd stats `/tmp/rules.debug`; after a change (an
  OPNsense filter reload drops both hooks, the anchor's rules stay) and at
  least every 30 s it reads `pfctl -s ether`, `pfctl -s rules` and the
  anchor's `-s ether`/`-s rules`, restores missing hooks and reloads an
  anchor that does not hold the applied rules. With `ether` rules every
  check holds OPNsense's `flock` on `/tmp/rules.debug`, so a check during
  a filter reload waits for its `pfctl -f` to commit instead of taking the
  previous ruleset's hooks for the new one; a check that could not take
  the lock in time is repeated on the next tick.
* `LinkLayerStatus.policy_sha256` is `LinkLayerPolicy::digest` of the
  applied policy; the controller compares it with its last push.
* A policy with rules that is not effective (anchor not loaded, hooks
  missing, pf state unreadable) is a fault: `PUT` fails with 503 and
  `/v1/health` appends `link-layer classification of enrolled clients not
  effective: <why>` to the `pf` entry's detail (pf stays reported running:
  the guest has not failed; the controller alarms on its own check).

Live-validated on OPNsense 26.7 (FreeBSD 15.1-RELEASE-p1; fixtures and
provenance in `src/testdata/link_layer/`): the merged ruleset loads and
keeps table contents, frames of an enrolled MAC are tagged, TCP to port
80/443 from an address outside `vop_enrolled4/6` is reset at once (IPv4
and IPv6), the same address in the table and an unenrolled MAC pass the
anchor untouched, and the hooks are back within a tick after
`configctl filter reload`.

### Cache admission

**Cache admission is off by default.** The `vop_admission` helper answers
`OK` only when `%SRC` lies inside an entry of the snapshot table, and the
cache include uses `store_miss deny !vop_admission`.
`POST /v1/cache/admission` with `{"state":"allow","since":<ms>}` sets the
table to `0.0.0.0/0` and `::/0`; `"state":"stop"` empties it. The table is
persisted (restored at startup) and re-applied on every call, so a repeated
call repairs a lost snapshot. The state is kept in
`<state_dir>/cache-admission.json` (mode 0600); `changed` is true when the
state differs from the previous one, and `since` is kept when it does not.
`PUT /v1/aliases/vop_admission` still works for the raw table. A missing
snapshot, or a snapshot without `vop_admission`, means no admission
(fail-safe).

### Guest files

`POST /v1/files` writes only the allowlisted `GuestFileTarget` paths (the
fixed path of each target, below `paths.files_root`, default `/`). The
whole request is validated, and every reload is resolved and checked
against the configd allowlist **before** anything is written. Each file is
written with an exclusive temporary file and a rename, gets the requested
mode, and is read back and compared with its `sha256`. A file whose content
and mode are already right is not rewritten and triggers no reload.
Symlinks and non-regular files at a target path are never read and are
replaced.

| Target | Group | Reload after a change |
|---|---|---|
| `squid_*` | – | `squid -k parse` (any `FATAL`/`ERROR:` line fails), then `squid -k reconfigure` (once per request; "No running copy" is fine). One exception: when the only errors say that os-squid's SSL-bump CA (a `[trust] squid_ca_files` path, `/var/squid/ssl/ca.pem`) does not exist yet, the files are kept and the reconfigure is skipped. os-squid generates that CA only at the proxy start, and the include's IPv6 gateway `https_port` listeners name it, so the first delivery precedes it (live 26.7, stage 6); the following `proxy start|restart` loads the files and runs the effective-configuration check |
| `suricata_threshold` | – | `configctl ids reload` if allowlisted, else `configctl ids restart` |
| `payload_suricata_*` | – | `service vop_payload_suricata restart` (configtest, restart, status). The YAML is validated first (422 if invalid). |
| `icapd_config` | – | `service vop_icapd restart` (same sequence) |
| `icapd_drop_policy`, `icapd_verdict_versions`, `icapd_ca_fingerprint` | – | `POST /v1/reload` on the icapd control socket. Only a refused connect (socket missing, `ENOENT`, or nobody listening, `ECONNREFUSED`) counts as "icapd not running, it reads the files at start". Any failure after the connect (handshake, reset, malformed or oversized answer, timeout) and a rejected file are failures that roll back. |
| `icapd_probe_key` | `vopicap` | same as above. The mode must include group read (`0640`, 422 otherwise) because icapd reads the key through group `vopicap`. The group is set on the `0600` temporary file before its mode and the rename (also when a rollback restores the previous key), so the key is never readable by the directory's inherited group. A missing `vopicap` group fails the write. |
| `unbound_overrides` | – | `configctl unbound restart` |

`vop_icapd` and `vop_payload_suricata` are bundle services owned by
guestd: when `service <name> enabled` fails, guestd writes
`/etc/rc.conf.d/<name>` (`<name>_enable="YES"`) and checks again before the
restart; an enable that does not take effect fails the write. First boot
enables both. A background task (every 60 s, first run at start-up,
`GuestFiles::reconcile_bundle_services`) enables and starts a bundle service
whose configuration file exists but which is not running. The task skips a
tick while a `/v1/files` apply holds the apply lock (it never waits for it)
and retries a failed enable or start with an exponential backoff (next tick,
then 2, 4, ... ticks up to 30 min); the backoff resets on success and when a
new configuration file for the service is delivered, and a deferred tick
returns the last failure. Live OPNsense
26.7 finding: the payload instance was never enabled, its restart was
skipped as "not enabled", and health showed `suricata_payload` "not running
(no pidfile)".

The request's own `reloads` (configd actions) run after the built-in
reloads. On the first failed reload, every changed file is restored (or
removed if it was new), the reloads run again, and the response has
`applied: false, rolled_back: true` with the errors. A failed write is
undone and returns an error.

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

Every 10 seconds, a background task compares the active Squid manager
`storedir` report against the path and capacity in `vop_cache.conf`.
It rejects a read-only store. A child running as `squid` checks the
admission ACL snapshot and the backing filesystem. It creates a private
file in the initialized store, unlinks it immediately, then writes, syncs
and reads back 16 random bytes through its open descriptor. The manager
query and child each have a three-second timeout.

Guest health reports `squid_cache` down if Squid is unavailable, a check
fails or the last result is more than 25 seconds old. A cache failure
leaves proxy and inspection health independent. This probe checks the
store without inserting synthetic client objects. A real HTTP hit still
requires an enrolled client and an eligible response.

* **Inventory**: Squid `mgr:objects` is reconciled with the store, access
  and icapd logs. Disk-only objects (no method/URL line in `mgr:objects`)
  are joined to `store.log` on Squid's MD5 store key and are `Reusable`
  when their last action there is `SWAPOUT`. This requires
  `cache_store_log stdio:/var/log/squid/store.log` in the Squid
  configuration (Squid's default is `none`). Pages hold 500 objects. The cursor is `"<generation>.<offset>"`,
  and a cursor from an older generation returns 409. An object with no
  recorded verdict is reported as `Uninspectable`.
* **Remove**: each key is `vop_contracts::cache_key_hash`, the hex SHA-256
  of `"METHOD url"` with HEAD counted as GET. Entries are purged through
  `curl -X PURGE --request-target <url> http://127.0.0.1:3127/` (Squid 7
  ships no `squidclient`; 3127 is the include's manager listener,
  `[squid] port`, because os-squid 26.7 binds 127.0.0.1:3128 as an
  intercept listener).
* **Purge targets** (`CachePurgeRequest::Targets`): one `curl -X PURGE`
  per URL, 30 s timeout. The first `HTTP/` status line decides the
  `PurgeOutcome`: 200 `purged`, 404 `not_found`, anything else (or no
  status line, or a failed curl) `failed` with the detail.
* **Purge all** (`CachePurgeRequest::All`): the full sequence is:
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

Privilege separation (design 16.2.1): the LAN-facing HTTP server never
runs as root. guestd starts `vop-guestd enroll-serve --www <enroll_www>
--user www` (`sys::enroll_isolation::ProcessIsolation`, empty
environment) and writes the `ChildSpec` (listeners and manifest) as one
JSON line to its stdin. The child binds the listeners, then `chroot`s into
the page directory and drops to `www` (supplementary groups, gid, uid; uid
0 is refused and the drop must be irreversible) before it writes its
`ChildReady` line and accepts a connection. If confinement fails it serves
nothing and the failure is listed in `errors`. Download events come back
as NDJSON lines on its stdout; guestd re-validates each one
(`accept_child_event`: known network and file, size within the file,
client is an IP address, guestd's own timestamp) before logging it. The
child exits when guestd closes its stdin and is killed when the page is
updated, disabled or guestd stops. `Deps::enroll_isolation = None` (tests,
development) runs the same handler in-process.

## Library API

`Guestd::new(cfg, Deps{runner, clock, host, icapd, enroll_isolation}) -> Arc<Guestd>` builds
every component. Then call:

1. `g.startup().await`
2. `g.spawn_background(shutdown_rx)`
3. `server::router(g)`, served with
   `server::serve_tls(listener, server::tls_config(ca, cert, key)?, router, shutdown_rx)`

The components can be used on their own. Each takes the `sys` traits.

| Module | Main items |
|---|---|
| `config` | `GuestdConfig::load/from_toml`, `DEFAULT_CONFIG_PATH`, `Paths::{acl_snapshot, probe_arm, tables_dir, enroll_state, admission_state, guest_file, ndp_log, lease_log, enroll_log}` |
| `config_merge` / `xml_dom` | `merge_sections(original, &[XmlSection]) -> MergeOutcome{xml, changes}`, `parse_document`, `apply_edits` |
| `configctl` | `Allowlist::{parse_file, load_dir, resolve}`, `Configctl::{check, run, run_and_verify, reconcile_clamav, reconcile_clamd_limits, reconcile_ids_rules, clamav_start_pending, with_squid_check, with_clamd_rc_probe, with_clamd_limits, with_ids_rules, with_cicap_overlay, reconcile_cicap_overlay, reconcile_clamd_limits_at}`, `clamd_start_backoff_delay`, `CLAMD_START_BACKOFF_BASE`, `CLAMD_START_BACKOFF_MAX`, `CLAMD_START_STABLE` |
| `clamd_limits` | `ClamdLimitOverlay::{ensure, running_clamd, running_clamd_settled, observe, fault, set_fault, set_runtime_fault, installed, with_settle_delay}`, `RunningClamd`, `OverlayPaths::{under, for_config, with_log_file, log_file_on_disk}`, `ClamdLog`, `ClamdLimitOverlay::{prune_rotated_logs, with_host}`, `prepare_log`, `limits_from_icapd_toml`, `compose`, `check_clamconf`, `rc_conf_text`, `config_file_arg`, `runs_with_overlay`, `is_rotated_log`, `rotated_logs_to_prune` |
| `probe_origin` | `ProbeOrigin::{new, tick, ensure_material, tls_config, gateways, problems, serving}`, `serve`, `peer_allowed`, `probe_host_from_icapd_toml`, `openssl_config` (design 15.5 [FG-04] fallback: TLS origin on every protected gateway, port 443, with a guest-generated probe-origin CA at `/usr/local/vopnsense/etc/probe-origin/ca.pem` that the proxy include trusts; only the guest itself is served) |
| `leases` | `protected_interfaces` (enabled, described, static-addressed interfaces of `config.xml`, management excluded by guestd's listen address), `networks_from_config_xml`, `with_networks` |
| `squid_check` | `SquidEffectiveCheck::{run, fault}`, `evaluate`, `applies_to` |
| `apply` | `ConfigApplier::apply`, `atomic_write`, `atomic_write_exact`, `backup_name`, `prune_backups` |
| `aliases` | `PfTables::{update, show, replace, kill_states, kill_states_checked, set_transient, restore_persisted}` |
| `aclhelper` | `AclSnapshot`, `AclHelper::{new, answer_line, run}`, `helper_tables`, `decide`, `snapshot_path`, `ADMISSION_TABLE` |
| `cache_admission` | `CacheAdmissionControl::{new, set, last}`, `admission_entries` |
| `guest_files` | `GuestFiles::{write, reconcile_bundle_services}`, `reload_for`, `ReloadStep`, `group_for`, `BUNDLE_SERVICES` |
| `probe_arm` | `ProbeArming::{arm, reset, expire_tick, state}`, `table_entries`, `PROBE_TABLE`; `ArmState`/`ArmEntry` are re-exported from `vop_contracts::probe` |
| `tailer` / `stream` | `FileTailer::poll`, `StreamSession`, `ndjson_body`, `NdjsonLog` |
| `ndp` / `leases` | `NdpWatcher::{new(cfg, runner, clock, log), with_refresh, tick}` (writes contract `NdpObservation`s: new or changed neighbors at once, present ones again every `NDP_REFRESH` = 300 s; entries keyed by address **and** interface; network = protected network of the interface device (`config.xml` `<if>`), else of the subnet; permanent, incomplete, link-local, multicast and unprotected entries skipped), `parse_ndp` (FreeBSD 15 netlink `ndp -an`), `interface_devices`, `device_networks`, `read_leases`, `LeaseWatcher::tick`, `import_leases`, `kea_companions`, the parsers |
| `ids_rules` | `IdsRules::{new, ensure, after_action, seed, missing_installed, state, fault, applies_to}`, `installed_fault`, `enabled_rule_files`, `count_active_rules`, `parse_load_log`, `RuleSetState`, `SeedReport` |
| `cache_inventory` | `CacheInventory::{reconcile_now, page, remove, purge, purge_target, purge_all}`, `purge_outcome`; `cache_key_hash` is re-exported from `vop_contracts` |
| `cicap_overlay` | `CicapOverlay::{ensure, running_cicap, observe, self_check, verify_started, reconcile_step, reconcile_step_at, unverified_now, verified_detail, fault, set_fault, set_runtime_fault, installed, paths, with_settle_delay}`, `RunningCicap`, `OverlayState`, `ReconcileStep`, `restart_backoff_delay`, `RESTART_BACKOFF_BASE`, `RESTART_BACKOFF_MAX`, `OverlayPaths::under`, `effective_limit_from_icapd_toml`, `render`, `render_virus_scan`, `render_clamd_mod`, `render_virus_found`, `compose`, `base_enabled`, `listener`, `rc_conf_text`, `config_file_arg`, `selfcheck_request`, `parse_answer`, `answer_complete`, `judge_selfcheck` |
| `health` | `HealthCollector::{collect, with_ids_rules, with_squid_check, with_clamd_limits, with_cicap_overlay, with_link_layer}`, `parse_ifconfig`, `parse_pf_info` |
| `link_layer` | `LinkLayer::{new, with_lock_timeout, apply, status, last, fault, restore, tick}`, `LinkLayerPaths::under`, `insert_hooks`, `ether_hook_loaded`, `filter_hook_loaded`, `anchor_mismatch`, `TICK`, `FULL_CHECK_TICKS`, `RULES_DEBUG` |
| `limits` | `IcapdFacade::{new, with_limits_timeout, limits, quarantine, reinspect, delete}`, `DEFAULT_LIMITS_PROBE_TIMEOUT` |
| `pkg_audit` | `run_audit`, `parse_pkg_audit` |
| `payload_suricata` | `PayloadSuricata::{control, running, deploy}`, `validate_config` (library only; the contract has no endpoint) |
| `enroll_page` | `EnrollPage::{new(www, state, log, clock, mgmt_listen), with_iface_check, with_isolation, update, restore, tick, start_listeners}`, `PageIsolation`, `serve_confined`, `bind_all`, `accept_child_event`, `check_network`, `IfaceCheck`, `parse_iface_addrs`, `render_index` |
| `sys` | `CommandRunner`, `Clock`, `HostOps`, `IcapdControl`, `IcapExchange` and the real implementations: `TokioRunner`, `SystemClock`, `RealHost`, `UdsIcapdControl`, `TcpIcapExchange` (loopback only). `sys::fake` has the fakes used in tests. |

External commands always run with a fixed absolute argv, a cleared
environment (`PATH`, `LANG=C`) and a timeout. They are never run through a
shell.

## Network IDS rule set (`ids_rules`)

OPNsense 26.7 downloads rule files into the *source* directory
(`/usr/local/etc/suricata/rules`, `configctl ids update` =
`rule-updater.py`, which deletes metadata-listed files that are not
enabled) and `installRules.py` (`configctl ids reload`, and the second half
of `ids update`) rewrites the *installed* directory `opnsense.rules` from
it, deleting every other `*.rules`/`*.txt` file there. Files copied
straight into `opnsense.rules` therefore vanish at the next reload (live
runs 8/9: only `OPNsense.rules` left, `ids_rules.files: 1`).

Offline content (a guest without Internet) goes into `[ids] offline_dir`
instead (`*.rules` plus an optional `version.txt`). All of the following
happens only while the IDS model is enabled
(`OPNsense/IDS/general/enabled` = 1). guestd copies every offline file
whose name is an **enabled** rule file of the IDS model
(`OPNsense/IDS/files/file` in `config.xml`) into the source directory
(atomic, mode 0644, the offline modification time). A source file that is
an online download is left alone: it carries OPNsense's
`#@opnsense_download_hash:` marker or is newer than the offline copy.
guestd runs `configctl ids reload` when a file was written or an enabled
offline file is missing from the installed set, and checks the installed
set again.

Nothing else downloads rules (the IDS model is rendered without an update
schedule and the controller applies it with `ids restart`), so guestd does:

- **Empty set.** When the model enables rule files and the installed set
  still has no active rule, guestd runs `configctl ids update` once.
  `rule-updater.py` downloads the enabled files and keeps an enabled file
  whose download fails, so offline content survives. A set that is still
  empty afterwards is an error.
- **Daily update.** The 60 s background task keeps a non-empty set current.
  It runs `configctl ids update` when the last update is 24 h old, when
  none is recorded, or when an enabled file is not installed and no update
  has tried to get it. `<state_dir>/ids-update.json` holds the time of the
  last update and the files it did not get, so a guestd restart does not
  repeat it. The updater reports success even when every download failed;
  an update therefore counts only when it wrote a rule file. A failed one
  is logged as a warning, the installed set stays in use, and the next
  attempt follows after 2 min, doubling up to 6 h. It never runs in the
  apply path.

Downloaded rules are not reviewed yet. The controller reads the new set
(hourly), queues new and changed rules for review and pushes the policy. In
inline mode (IPS) guestd rewrites the blocking action (`drop`, `reject*`) of
downloaded source rules that have no approved `drop` override in the IDS
model to `alert` and runs `configctl ids reload`, so a new rule that ships a
blocking action does not block before its review. The rule can block for the
few seconds between the two reloads.

The offline installation and the empty-set download run after every
successful `ids start|restart|reload|update` that guestd executes
(immediately; a failure fails that action) and from the 60 s background
task. After a failed background attempt the task waits 2 min, doubling up to
30 min, before the next one; a success resets the delay.

The installed set is checked on every health probe (cached until a file
changes): no active rule besides `OPNsense.rules`, or Suricata's last load
line in `load_log` saying no rule was loaded, makes `/v1/health` report the
running network Suricata as not running with the reason. `/v1/versions`
lists it in `errors` only while the network IDS is in use (IDS model
enabled or the network Suricata pid file live); a guest with the network
IDS off reports no fault (fail closed).

The offline `version.txt` is reported as the ruleset version only while the
installed set is exactly the offline content: every installed file besides
`OPNsense.rules` has an offline copy and its source file equals it (the
install stamp or the same bytes). Once online downloads replaced a file the
ruleset is identified by its digest. A `version_file` outside
`offline_dir` is always reported.

## File formats shared with other components

These must match what vop-icapd and Squid expect.

* **ACL snapshot**: `<run_dir>/acl-tables.json`, group `squid`, mode 0640:
  ```json
  {"version":1,"generated_at":<ms>,"tables":{"vop_enrolled4":["192.168.1.10/32"]}}
  ```
* **Probe arms**: `<run_dir>/probe-arm.json`, group `vopicap`, mode 0640.
  The format is `vop_contracts::probe::ArmState`, shared with vop-icapd,
  which reads this file:
  ```json
  {"version":1,"arms":[{"nonce":"<32 hex>","client_addrs":["…"],"armed_at":<ms>,"expires_at":<ms>,"ca_generation":null}]}
  ```
* **icapd control**: HTTP/1.1 over the Unix socket `paths.icapd_control`
  (default `/var/run/vopnsense/icapd-control.sock`):
  * `POST /v1/limits/probe` returns `EffectiveLimits`
  * `GET /v1/quarantine`
  * `POST /v1/quarantine/{id}/reinspect`
  * `DELETE /v1/quarantine/{id}`
  * `POST /v1/reload` re-reads the drop policy, verdict versions, probe
    arms, probe key and CA fingerprint and reports `{ok, errors, ...}`
* **Synthetic logs** under `log_dir` (default `/var/log/vopnsense/guestd`),
  as NDJSON that rotates to `.0` at 16 MiB:
  * `ndp-events.ndjson` (`vop_contracts::guest::NdpObservation`, the
    payload the controller parses for stream source `ndp`)
  * `lease-events.ndjson` (`LeaseChange`)
  * `enroll-downloads.ndjson` (`DownloadEvent`)
* **Payload Suricata**: rc.d `vop_payload_suricata`. It writes its pid to
  `/var/run/vop_payload_suricata.pid` and sends eve output to
  `/var/run/vopnsense/payload-eve.sock` and
  `/var/log/vopnsense/payload-suricata/eve.json`.
* **Tailed logs** (`[logs]` defaults, equal to what the producers write;
  the shared ones come from `vop_contracts::names`, e.g.
  `ICAPD_EVENTS_PATH`, and a unit test checks the rest against the
  producers' sources):
  `/var/log/squid/vop_access.log` (proxy `logformat vop`),
  `/var/log/vopnsense/icapd.events` (vop-icapd),
  `/var/log/vopnsense/payload-suricata/eve.json` (payload Suricata),
  `/var/log/suricata/eve.json`, `/var/log/filter/latest.log`,
  `/var/log/squid/store.log`, `/var/log/squid/cache.log`,
  `/var/log/clamav/clamd.log` (written by clamd through guestd's composed
  `LogFile`, item 8; absent until then, which the tailer tolerates).

## Configuration (`guestd.toml`)

Tables: `[server]`, `[paths]`, `[logs]`, `[squid]`, `[dhcp]`, `[health]`,
`[stream]`, `[icapd]` (`control_timeout_secs`, default 30;
`limits_probe_timeout_secs`, default 900, for `GET /v1/limits`), `[ids]`
(`rules_dir` = installed set `/usr/local/etc/suricata/opnsense.rules`,
`source_dir` = OPNsense rule source `/usr/local/etc/suricata/rules`,
`offline_dir` = `/var/db/vopnsense/ids-rules`, `version_file` =
`<offline_dir>/version.txt`, `load_log` = `/var/log/suricata/latest.log`;
OPNsense creates that link only at its first log rotation, so until then
guestd reads the newest `suricata_<YYYYMMDD>.log` beside it. The log is
read backwards by load: a completed live reload (`rule reload complete`)
is decided by its lines back to `rule reload starting` (the Warning
"N rule files specified, but no rules were loaded!" makes it 0, a fault;
an Info count line counts; otherwise the count is unknown, because
OPNsense's notice level logs no count for a successful reload), a
`rule reload failed` span keeps the previous outcome, and lines of
another Suricata process id than the newest syslog record's do not count.
After guestd itself runs `configctl ids reload|update`, a load line
written before that request does not count until the log shows the
reload's outcome or 180 s passed, because Suricata reloads
asynchronously; a request that `configctl` refuses or fails is forgotten
at once),
`[clamav]`, `[trust]` and
`[[network]]` (`name`, `interface`, `subnets`). `[paths] files_root`
(default `/`) prefixes every `POST /v1/files` target; tests point it at a
temporary directory. Unknown keys
are rejected. The default for every key is the OPNsense 26.x path. See
`config.rs` for the full list.

## rc.d

`vop_guestd` also owns the dedicated cache disk (`/dev/vtbd1`, attached when
`resources.cache_disk` is set). Before Squid starts it formats a disk
with no recognized filesystem and 16 MiB of readable zeroes at the start.
It checks and grows an existing UFS filesystem labeled `vopcache`, mounts
it on `/var/squid/cache` and initializes the configured Squid store there.
It leaves other filesystems and failed checks alone with a warning. When
the second disk is present, a cache directory on the parent filesystem
fails the storage probe. Guests without a second disk can use a smaller
store on the system disk. A full
purge moves the content of `/var/squid/cache` into `.purge-<ms>` inside it
(a mount point cannot be renamed) and deletes that in the background.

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
| `/usr/local/vopnsense/etc` | `root:wheel 0755` | icapd (user `vopicap`) reads `icapd.toml` and the group-readable `probe.key` here. |
| `/usr/local/vopnsense/etc/mtls` | `root:wheel 0700` | guestd's TLS material. |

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

## Inspection CA trust store

`PUT /v1/trust/inspection-ca` carries the complete desired set of
vOPNsense CA generations and at most one signing key. guestd replaces only
the `<ca>` entries whose `<descr>` starts with `vop:inspection-ca:`
(operator CAs are kept; a refid clash with an operator CA is a 409), via the
normal apply workflow (config lock, backup, configd reloads such as
`proxy reconfigure`). With `signing: null` the key is withdrawn
(compromise): a failed reload never rolls the key back in, the key is
scrubbed from every `/conf/backup/config-*.xml`, and the files listed in
`[trust] squid_ca_files` (default `/var/squid/ssl/ca.pem`, **[FG-04]**) are
deleted. The backups are scrubbed first and both steps always run; if
either fails the response is a 500 naming what was done and what failed
(the key is already out of `config.xml`), and the controller retries.
A signing key that does not belong to its generation's certificate
(SubjectPublicKeyInfo comparison) is refused with 422 before anything is
applied.

## Routing sections

`gateways/gateway_item`, `staticroutes/route` and `ppps/ppp` are merged at
item level keyed on a `<descr>` starting with `vop:`; operator gateways,
routes and PPP links are kept.
