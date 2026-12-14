# services/proxy/icapd (`vop-icapd`)

The ICAP service in the OPNsense guest (design 14.3, 15.5, 17.3, 17.4; D04, D12, D17). Squid calls it at `reqmod_precache` (`icap://127.0.0.1:1345/req`) and `respmod_precache` (`icap://127.0.0.1:1345/resp`, chained before c-icap `avscan`). It:

- replays every inspected HTTP exchange as a synthetic TCP connection into the payload Suricata through `tap0`, reads its eve socket and applies the payload IDS/IPS verdict (SEC-003);
- holds back the tail of each response until the flow verdict arrives, so a blocked object never reaches the client complete (AV-004, SEC-005);
- refuses oversized objects and quarantines them when they are cache-eligible (AV-005);
- reuses verdicts bound to object, signature, rule and policy versions, and purges stale cache entries (AV-006);
- answers the enrollment trust probe (CERT-004);
- serves guestd's limits-probe and quarantine API on a local socket (AV-002, AV-005).

**Requirements:** SEC-003, SEC-005, AV-003, AV-004, AV-005, AV-006, CERT-004.

**Status:** implemented and tested on Linux. The FreeBSD cross build compiles. Nothing has been run against a real Squid, Suricata, clamd or `tap(4)` yet. The **[FG-04]**/**[FG-05]** items below are still open.

## Binary

```
vop-icapd [--config /usr/local/vopnsense/etc/icapd.toml] [run|check-config]
```

- `run` (the default) starts the service and stops cleanly on SIGTERM or Ctrl-C.
- `check-config` validates the file and exits.
- A configuration error exits with 78 (`EX_CONFIG`).
- The replay output is the tap device `[replay] device` (`TapSink`, FreeBSD only). If `[replay] pcap` is set, it is a pcap file instead (diagnostics).

## Library entry points

| Item | Purpose |
|---|---|
| `config::IcapdConfig::{load, parse, validate, warnings, server_limits}` | TOML configuration (subset parser `tomlish`, unknown keys rejected). Every key is optional; see `src/testdata/icapd.example.toml`. `warnings()` lists risky but valid settings (logged at startup and by `check-config`) |
| `app::start(cfg, Adapters) -> Running` | Binds the ICAP listener, eve socket and control socket. Spawns the server, eve reader, control server and sweeper. `Running { icap_addr, engine, flows }`; `Running::shutdown()` |
| `app::Adapters { sink, purger, scanner, clock, events }` | Side effects: `FrameSink` (tap/pcap/memory), `CachePurger` (Squid PURGE), `AvScanner` (clamd), `Clock`, optional extra `EventSink` (tests) |
| `engine::Engine` | REQMOD/RESPMOD logic (`IcapHandler`), `ControlBackend`, `PayloadReplayer`; `pending()`, `policy()`, `ips_policy_missing()`, `current_versions()`, `effective_limit()`, `async sweep()`; `engine::istag_of` |
| `icap::{IcapServer, IcapHandler, Transaction, ServerLimits}` | RFC 3507 server: OPTIONS (Methods, Preview, Transfer-Preview, Allow 204, ISTag, Max-Connections, Options-TTL), Encapsulated parsing, preview with `ieof`, `100 Continue`, `204`, chunk extensions, streaming responses, abort without the final chunk, keep-alive, size and time limits, `503` on overload |
| `replay::{TcpSynth, FlowTable, FrameSink, PcapSink, MemorySink, read_pcap}` | TCP synthesis (IPv4/IPv6, handshake, MSS 1460/1440 segmentation, seq/ack, FIN, checksums, ISN derived from the txid), 5-tuple guard, pcap writer |
| `eve::{parse_eve_line, read_eve_stream, serve_eve}` | Suricata eve JSON (`alert`, `flow`, `http`), correlated by `flow_id` and then by 5-tuple |
| `verdict::{DropPolicy, DropPolicyFile, TailHold, FinalVerdict}` | IDS = alert only. IPS blocks only if `(source, sid)` is in the approved drop set. Tail hold |
| `oversize`, `quarantine::QuarantineStore`, `verdicts::VerdictStore` | Oversize decisions and block pages; quarantine files with `meta.json`, quota and LRU; SQLite verdict store and reuse decision |
| `probe::answer` | Probe responder (pure) |
| `control::{route, serve_control_conn, probe_limits, scan_fixture}` | guestd control API |
| `telemetry::{EventLog, EventSink, MemoryEvents}` | `IcapdEvent` JSON lines with size rotation |
| `txn::{TxnContext, parse_squid_txid, derive_txid}` | Transaction correlation |
| `sys::{TapSink, SquidPurger, UnixClamd, SystemClock}` | Real adapters (not covered by hermetic tests) |

## What the controller and guestd must provide

| File / socket (default) | Writer | Format |
|---|---|---|
| `/usr/local/vopnsense/etc/icapd.toml` | controller via guestd | `IcapdConfig` |
| `/usr/local/vopnsense/etc/payload-drop-policy.json` | controller | `verdict::DropPolicyFile` `{"version":"p7","drop":[{"source":"et-open","sid":2019401}],"sid_sources":{"2019401":"et-open"}}`. If the file is missing, the policy is empty (no IPS blocks, ISTag `vop-none`); in IPS mode this is logged at warn level, emitted once per transition as a `FailurePolicy` security event and shown as `ips_policy_missing` in `/v1/status`. If it is malformed, inspection fails closed |
| `/var/db/vopnsense/verdict-versions.json` | guestd (after freshclam / rule updates) | `vop_domain::security::VerdictVersions` `{"av_sig_version":..,"payload_rules_version":..,"policy_version":..}`. If it is missing, no verdict is reused or recorded (one `FailurePolicy` event per transition, `verdict_versions_missing` in `/v1/status`). Guestd must replace it by atomic rename; change detection also compares contents for recently modified files |
| `/var/run/vopnsense/probe-arm.json` | guestd `POST /v1/probe/arm` | `vop_guestd::probe_arm::ArmState` (mirrored as `probe::ArmStateFile`) |
| `/usr/local/vopnsense/etc/probe.key` | controller | probe MAC key: ≥ 64 hex characters or ≥ 32 raw bytes. Never logged |
| `/usr/local/vopnsense/etc/inspection-ca.sha256` | controller | active inspection CA SHA-256 fingerprint (hex, colons allowed) |
| `/var/run/vopnsense/payload-eve.sock` | icapd listens; the payload Suricata connects (`eve-log: filetype: unix_stream`) | eve JSON lines (`alert`, `flow`, `http`). Rules should carry `metadata: vop_source <source>`. An alert whose `vop_action` or `vop_source` metadata has more than one value is untrusted: it never drops (also in IPS mode), and an extra `PayloadIds` security event with outcome `ScanError` ("untrusted rule metadata") and action `Allowed` is recorded. Otherwise `sid_sources` in the drop policy maps sids to sources. See "Payload Suricata requirements" |
| `/var/run/clamav/clamd.sock` | clamd | `zINSTREAM`, `zVERSION` |

Squid (rendered by `vop-proxy`, `50-vopnsense.conf`) must send `X-Client-IP` (`icap_send_client_ip on`), `X-Vop-Txid` and `X-Vop-Server-IP` (`adaptation_meta ... "%<a"`), and accept `PURGE` from localhost on `[squid] purge_addr`. It should also send these Squid-generated values (not yet rendered by `vop-proxy`; open issue):

- `adaptation_meta X-Vop-Orig-Dst "%>la" <transparent-ports-acl>`, only on intercepting ports (on the explicit port `%>la` is Squid's own address). It supplies the REQMOD origin address and marks the flow as transparent.
- `adaptation_meta X-Vop-Local-Port "%lp"`. If it equals `[squid] explicit_port` (and no `X-Vop-Orig-Dst` is present), the flow treatment is explicit interception.
- `adaptation_meta X-Vop-Client-Port "%>p"`. This is the independent client port for the txid trust check and the replay.

See "Replay addresses".

### Payload Suricata requirements

The tail hold ends when inspection of the replayed flow is known to be complete. Without the settings below almost every mandatory-scope response ends in `ScanError` and is terminated. The payload `suricata.yaml` renderer and guestd's validator must enforce them (open issue, outside this crate):

- `outputs: - eve-log: filetype: unix_stream`, `filename: /var/run/vopnsense/payload-eve.sock`, with `types:` `alert` (with `metadata: yes`, needed for `vop_source`), `http` and `flow`.
- End of inspection is signalled in one of two ways:
  - the eve `http` record of the replayed transaction, followed by `[hold] http_end_grace_ms` (default 250 ms) for late stream alerts. This is the default and does not depend on flow timeouts. Set `http_end_grace_ms = 0` to disable it;
  - the eve `flow` record. Suricata writes it only when the flow manager times the flow out. The stock `flow-timeouts.tcp.closed: 60` and the incremental hash walk make it arrive far later than `[hold] flow_close_deadline_ms` (2000 ms). If only the `flow` record is used, set `flow-timeouts: tcp: closed: 0` and `emergency-closed: 0` and a short flow-manager interval. `IcapdConfig::warnings()` flags `http_end_grace_ms = 0` with a deadline below the stock closed timeout.
- `HOME_NET` must not contain the placeholder ranges `198.18.0.0/15` and `2001:db8:7670::/48`. Set `[replay] home_net` to the rendered `HOME_NET` to have this validated.

### Replay addresses

At `reqmod_precache` Squid has not connected upstream, so `%<a` is empty or `-`. The REQMOD replay therefore uses, in order: `X-Vop-Server-IP`, `X-Vop-Orig-Dst` (transparent interception), an IP-literal `Host`, or a placeholder from `198.18.0.0/15` / `2001:db8:7670::/48`. RESPMOD reuses the REQMOD flow, so for explicit-proxy requests to host names the replayed packets (and the payload Suricata's own records) carry the placeholder destination. This deviates from design 14.3 step 2 (dst = real origin IP); see FG-04. The security and transaction events of a RESPMOD are attributed with the RESPMOD context, so their `dst` is the real `%<a`. `$EXTERNAL_NET` rules keep matching while the placeholder ranges stay outside `HOME_NET`.

### Transaction id trust

The rules match `vop_proxy::squid_conf::Txid::is_trusted_for`:

- The default variant, `%>a-%>p-%master_xaction`, is used as the key only if `X-Client-IP` is present and equals its `%>a`, and, when Squid sends `X-Vop-Client-Port`, that port equals its `%>p`. Without `X-Client-IP` the id cannot be checked and is not trusted. An embedded address is never adopted as the client address.
- The `request_header_add` variant, `%ts.%tu-%lp-%>p`, may be client-supplied (FG-04), so it is never trusted. It is never used as the key, and its embedded ports are not used for the replay tuple or the treatment. The key is derived from the Squid-provided client address, the request line, `X-Squid-Txn` and the value.
- An `X-Vop-Txid` header inside the HTTP request is ignored.
- Untrusted ids still correlate REQMOD and RESPMOD through the derived key (`TxidSource::RequestHeader` / `Derived`).
- The replay client port is, in order: the trusted id's `%>p`, `X-Vop-Client-Port`, or a stable value derived from the txid.
- The treatment is taken only from `X-Vop-Local-Port` and `X-Vop-Orig-Dst` (see above). Without them it defaults to transparent.

## Control API (guestd → icapd)

HTTP/1.1 over `/var/run/vopnsense/icapd-control.sock` (mode 0660), JSON bodies. Errors are `{"error":".."}` with 400/404/405/409/413/503.

| Request | Response |
|---|---|
| `POST /v1/limits/probe` | `vop_contracts::guest::EffectiveLimits`. A verified result lowers the limit in force to `min(configured, observed)` for oversize decisions and reinspection. Fixtures: random-incompressible at `effective−1`, `effective` and `effective+1`, plus gzip nesting at `MaxRecursion` and `MaxRecursion+1`. `observed` holds the bounds learned; any deviation is listed in `mismatches`. `max_files`, `max_embedded_pe` and `max_scan_time_ms` are not probed and are copied from `[clamav]` |
| `GET /v1/quarantine` | `vop_contracts::guest::QuarantineList` |
| `POST /v1/quarantine/{id}/reinspect` | `vop_domain::cache::QuarantineItem` after INSTREAM with the running effective limit plus a payload replay. Clean ⇒ `clean_verified` (the next request is a normal miss). Malware ⇒ `malware_deleted` and PURGE. Still too large ⇒ stays `quarantined` |
| `DELETE /v1/quarantine/{id}` | `204`, or `404` |
| `GET /v1/status` | mode, `effective_av_limit` (in force) and `configured_av_limit`, `limits_verified`, policy and verdict versions, health flags (`ips_policy_missing`, `verdict_versions_missing`, `verdict_store_failing`), counters |
| `POST /v1/scan-fixture` `{"kind":"random","size":N}` / `{"kind":"nested_gzip","depth":D}` | `{"verdict":"clean|found|limit_exceeded|error","detail":..,"bytes":..}` |

## Event stream

`/var/log/vopnsense/icapd.events` (`[paths] events_log`) contains one `vop_contracts::probe::IcapdEvent` per line (`IcapdEvent::to_line`). The file rotates at `[telemetry] max_bytes` into `.1`…`.keep`. Records:

- `Transaction`: every exchange, with result and outcome. `Hit` with `CachedVerdict` when a current verdict covered a likely hit.
- `Security`: alert, IPS block or terminate, scan error and late-oversize terminate, with `bytes_before_action`. A scan error outside mandatory scope is `Allowed` with outcome `ScanError`. Every path that closes a synthetic flow (cache hit, abandoned REQMOD, preemption, uninspectable or oversize RESPMOD, late oversize, body failure) reports the alerts already attributed to it. Alerts that match no transaction carry no `request_id`. Health transitions use category `FailurePolicy` with no `request_id`.
- `Verdict`: an `ObjectVerdict` after a complete inspection (`Release`, outcome `Clean` or `Alerted`) of a cache-eligible object, or after a block. Never after a scan error.
- `Quarantine`: a `QuarantineItem` on store and reinspect.
- `ProbeCompleted`: one per answered probe.

## Behaviour summary

- **REQMOD:** the steps run in this order:
  1. The probe host is answered by icapd.
  2. A quarantined object (also for Range requests) gets `403` with a zero-length body (`X-Vop-Reason: quarantined`).
  3. For `GET`/`HEAD`: a stale or blocking verdict triggers a PURGE. Under `mandatory_scope` a key **without** a verdict is purged too, because a hit cannot be told from a miss at `reqmod_precache` (Squid answers 404 on a real miss, which counts as success). If the purge fails, the request gets `403 scan-error`. A current verdict lets a hit be reported as `CachedVerdict`.
  4. Uninspectable requests (CONNECT tunnels, Upgrade/WebSocket, gRPC) get `403`.
  5. The request is replayed. In IPS mode icapd waits up to `request_verdict_wait_ms` for a request-side drop (`403 ips-blocked`).
  6. Otherwise the answer is `204` (or the request is echoed back).
- **RESPMOD:** the cases are:
  - Uninspectable content (unknown `Content-Encoding`, 101) gets `403`.
  - A known oversize object gets `403 oversize-quarantine` with no body. The body is read into quarantine when the response is cache-eligible.
  - A range response whose `Content-Range` declares a complete length above the limit (`bytes a-b/N`, `bytes */N`) gets the same zero-body 403 and is never quarantined. `bytes a-b/*` (unknown total) streams under the normal limits.
  - Otherwise the body streams. The last `[hold] window` bytes are held. In IPS mode a drop terminates the response mid-stream (no final chunk; PURGE; a blocking verdict is stored).
  - Late oversize (unknown length) aborts the response and the body is quarantined.
  - At the end of the body, icapd sends FIN and waits for the end of inspection (eve `flow` record, or eve `http` record plus `http_end_grace_ms`), for at most `flow_close_deadline_ms`. Then it releases the held tail and the final chunk. If the deadline passes under `mandatory_scope`, it terminates the response as a scan error. Outside mandatory scope it delivers the tail but reports `ScanError` and records no verdict.
- **REQMOD-only transactions** (hits, abandoned requests) expire after `txn_idle_timeout_ms`. The sweeper sends the FIN, waits up to `flow_close_deadline_ms` for late alerts, then reports alerts and the transaction (`Hit`/`CachedVerdict`, or `Incomplete`).
- **Quarantine reinspection** runs at most once per item at a time (`409` otherwise). Items left `reinspecting` by a stopped process return to `quarantined` at startup.

## Tests

- Unit and property tests cover every module.
- `tests/e2e.rs` drives the whole service over 127.0.0.1 with a scripted ICAP client. It uses a fake payload Suricata, which reassembles the replayed frames and writes eve lines, and a fake clamd. The test cases are:
  - OPTIONS, REQMOD/RESPMOD, preview, `204` and streaming;
  - pcap re-parse with checksum and sequence continuity checks;
  - IDS alert and IPS terminate/block;
  - tail hold and the deadline;
  - known and late oversize, quarantine quota and LRU, reinspection;
  - the limits probe;
  - probe happy, unarmed, expired and wrong-host cases;
  - verdict reuse and purge (including keys without a verdict), uninspectable content, txid trust;
  - scan error outside mandatory scope (delivered, never clean, no verdict), the eve `http` end marker, request-side alerts without RESPMOD, 206 ranges of oversized objects, IPS policy and versions files missing.

## Open points

- **[FG-04] c-icap trickling.** c-icap trickling and the Squid `adaptation_meta` variant must be qualified.
- **[FG-05] REQMOD before hits.** The REQMOD-before-hit ordering that verdict reuse relies on needs verification.
- **Explicit vs transparent treatment.** It comes from the Squid-generated `X-Vop-Local-Port` / `X-Vop-Orig-Dst` headers. Until `vop-proxy` renders them, every flow is reported as transparent and the replay client port is derived unless the trusted txid carries it.
- **CA generation.** `ca_generation` of an arm is accepted, but the MAC always binds the active CA fingerprint file.
- **Payload Suricata settings.** The eve types, `metadata: yes` and flow timeouts listed above must be enforced by the payload `suricata.yaml` renderer and validator (not in this crate).
- **Replay destination.** The REQMOD replay uses a placeholder origin for explicit-proxy requests (see "Replay addresses"; FG-04).
- **Cache key hash.** `verdicts::cache_key_hash` (lowercase hex `sha256("<METHOD> <url>")`, method trimmed and uppercased, `HEAD` → `GET`, URL trimmed) is byte-identical to `vop_cache::store_key::key_hash` and guestd's `store_key_hash`. A shared known-answer vector is pinned in both crates' tests. It moves to `vop_contracts` together with `ArmState` and the shared path constants once those contract types exist. Until then `probe::ArmStateFile` stays a lenient mirror of guestd's `ArmState`.
