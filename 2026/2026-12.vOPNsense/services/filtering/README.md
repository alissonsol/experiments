<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 423ba1b3-8e13-4a38-b687-562197578ecf -->
# services/filtering (`vop-filtering`)

Suricata rule inventory and approval, the network IDS policy rendered into
the OPNsense IDS model, SEC-004 IDS exceptions, the payload Suricata
configuration, event normalisation and coverage reporting.

**Requirements:** SEC-001–SEC-005, FLT-001, FLT-002 (design 14.1–14.4).

**Status:** implemented and unit/golden tested. Nothing here shows that
plaintext inspection works: FG-04 and AT-11/AT-12 must still pass on the
qualification network. The payload Suricata *configuration* is rendered
here; the replay that feeds it lives in `vop-icapd`.

## Modules

| Module | Purpose |
|---|---|
| `rules` | Suricata rule parser (`parse_rules`, `parse_rule`): action, header, `msg`, `sid`, `gid`, `rev`, `classtype`, `priority`, `metadata`, `reference`. Handles escaped `;`/`"`, backslash continuation lines and commented-out (disabled) rules. Tags each rule with a `RuleOrigin` (`et_open`, `abuse_ch_sslbl`, `abuse_ch_urlhaus`, `abuse_ch_threatfox`, `vop_test`, `custom_<name>`) decided **by file name only** (`RuleOrigin::classify(file_name)`); an unknown file is `custom_<stem>` whatever its messages say. `ParsedRule::render_with` re-emits a rule with another action and extra metadata, stripping any `vop_*` metadata the rule carried. |
| `inventory` | `Inventory::build` / `from_rule_files` (versioned `ids-<ts>-<hash8>`, content hash, `ids_inventory_<ts>.json` file name), `diff` against the previous inventory plus `ids_rule_policy`, and `reconcile` into `PolicyUpdate { upserts, removed, review_queue }`. `Inventory::conflicts` lists keys delivered by more than one file (never drop; queued with `ReviewReason::SourceConflict`). `to_api` builds `GET /ids/inventory`. |
| `approvals` | `effective_action` / `decide_all` → `PolicyDecisions` (indexed by `RuleKey`: `get`/`action` are O(log n); `decisions()` lists them in inventory order); `apply_review` turns `IdsRuleReview` into `ids_rule_policy` rows. |
| `exceptions` | `compile` (SEC-004 exceptions → suppressions, thresholds, disabled rules, outcomes, rejections) and `render_threshold_config`. |
| `ids_policy` | `render_ids_section` → `XmlSection` for `OPNsense/IDS`. |
| `payload_suricata` | `render_payload_yaml` (from `packaging/opnsense/templates/suricata/suricata-payload.yaml.tera`), `render_payload_rules` (`vop-payload.rules`) and `payload_supports` (can the HTTP/1.1 replay match this rule). |
| `guest_files` | `ids_guest_files(&paths, &threshold, &yaml, &rules)` → `Vec<vop_contracts::guest::GuestFileWrite>` (targets `SuricataThreshold`, `PayloadSuricataThreshold`, `PayloadSuricataRules`, `PayloadSuricataYaml`, in that order, each validated against the contract) for guestd's `POST /v1/files`; `check_payload_paths` (the payload YAML must reference the contract's threshold and rule paths); `check_payload_rule_metadata` (no malformed active line, exactly one `vop_source` and one `vop_action` per active rule, keys compared case-insensitively). |
| `events` | `eve::normalize_eve_line`, `filterlog::normalize_filterlog_line`, `normalize_stream_record` → `Normalized::{Security, Observation, DropDetail, Flow, Ignored}`; `EventContext` hook for attribution; `StreamPosition` dedupe key for lines without a timestamp. |
| `coverage` | `build_statement` (scope statement, `to_report` → `CoverageReport`) and `CoverageCounters` (per-treatment counters: `record(&Normalized)`, `to_filtering_stats` → `FilteringStats` including `failure_fallback` (routed counters) and `failure_fallback_blocks`, `failure_fallback()`). |
| `net` | `Cidr`, `home_net_from_config`, `vlan_from_iface`. |
| `sys` | `InventoryStore` trait with `FsInventoryStore` (atomic write) and `MemoryInventoryStore` (fake). |

## Controller integration: order of calls

### After each rule update (design 14.2)

1. Parse every rule file guestd reports:
   `let files: Vec<RuleFile> = ... parse_rules(text, file_name)`.
   `RuleFile::errors` lists malformed active rules. Report them; they do not stop the parse.
2. `let inv = Inventory::from_rule_files(&files, now);`
   (or `Inventory::build(metadata_rows, now)` when guestd sends only metadata).
3. `let prev = store.load_latest()?;` then `store.save(&inv)?` (`sys::FsInventoryStore::new(state_dir)`).
4. `let d = inventory::diff(prev.as_ref(), &inv, &policy_rows);`
   `let up = inventory::reconcile(&policy_rows, &d, &inv);`
   Write `up.upserts` to `ids_rule_policy`, optionally delete `up.removed`, and show `up.review_queue` as the
   review queue. Entries with `reverted_drop = true` raise an approval-required attention item.
   - New rule → unreviewed `alert`.
   - Content-only change (same `msg` and `classtype`) → the approved action is kept with the new `rev`.
   - `msg`/`classtype` changed, or no previous inventory to verify against → unreviewed `alert`, queued.
   - The same `(source, sid)` delivered by two files (`inv.conflicts`) → queued as `SourceConflict`; the key
     never drops until the conflict is resolved (`DecisionReason::SourceConflict`).
5. The initial activation review shows `inv.counts_by_source()`, `inv.counts_by_classtype()`, the proposed
   drop set (empty by default) and the exceptions.

### Operator review (`POST /ids/rules/review`)

`approvals::apply_review(&review, &inv, approver, now, &[PolicyScope::Network, PolicyScope::Payload])`
→ `ReviewOutcome { records, disable_requests }`. Upsert `records`. Each `disable_requests` entry must become an
IDS-rule exception (value `disable:<source>:sid:<sid>`, scope `0.0.0.0/0` or `::/0`) with author, time and
reason. A stale `version` is rejected.

### Rendering (every config apply)

```text
let excs = exceptions::compile(&exceptions, now, &inv, &|client| bound_addresses(client));
let net  = approvals::decide_all(&inv, &policy_rows, PolicyContext { mode, scope: PolicyScope::Network }, &excs.disabled);
let pay  = approvals::decide_all(&inv, &policy_rows, PolicyContext { mode, scope: PolicyScope::Payload }, &excs.disabled);

let home = net::home_net_from_config(&cfg, delegated_v6_prefix);
let section = ids_policy::render_ids_section(&IdsPolicyInputs { mode, interfaces: vec!["wan".into(), "lan".into()],
               home_net: home.clone(), hyperscan, sources: cfg.ids.sources.clone(), inventory: &inv,
               decisions: &net, model_version: OPNSENSE_IDS_MODEL_VERSION.into() })?;   // → ConfigApply.sections
let threshold = exceptions::render_threshold_config(&excs);                            // network + payload threshold.config
let yaml  = payload_suricata::render_payload_yaml(&PayloadSuricataInputs::new(home, cfg.av.approved_limits.as_ref(), &inv.version))?;
let rules = payload_suricata::render_payload_rules(&inv, &pay, &parsed_rules);         // vop-payload.rules
let files = guest_files::ids_guest_files(&PayloadPaths::default(), &threshold, &yaml, &rules)?; // → guest file writes
```

`files` holds contract `GuestFileWrite`s, in order: `SuricataThreshold`
(`/usr/local/etc/suricata/threshold.config`, network instance), `PayloadSuricataThreshold`,
`PayloadSuricataRules` (`vop-payload.rules`) and `PayloadSuricataYaml` (`suricata-payload.yaml`, guestd's
`paths.payload_suricata_conf`). The guest paths are fixed by the contract, so `PayloadPaths` must keep the
default threshold file and rule directory (`GuestFileError::PathMismatch` otherwise). It also fails if an
active payload rule line is malformed or does not carry exactly one `vop_source` and one `vop_action`, or a
file violates the contract (size, NUL, key material). Send them as `GuestFileWriteRequest { files, reloads }`
to guestd's `POST /v1/files` before `POST /v1/config/apply` of the IDS section, then restart the payload
instance (guestd payload deploy).

- Store each `excs.applied[i].outcome` in `exception.outcome`, and show `excs.rejected` to the operator.
  `excs.other_controls` lists non-IDS exceptions, which this crate leaves untouched.
- `render_ids_section` refuses a `drop` decision in IDS mode. In IPS mode it emits only the approved drop
  set, forces `alert` on unapproved rules whose source ships `drop`, and writes `enabled=0` for disabled
  rules. A rule the source ships commented out is enabled only when an operator review selected it
  (`Decision::operator_selected`: reviewed alert or approved drop). There is never an "all drop" policy.
- `render_payload_yaml` needs approved AV limits (`PayloadConfigError::LimitsNotApproved` otherwise). The
  libhtp `compression-bomb-limit` is the AV effective limit, `decompression-time-limit` is `MaxScanTime`, and
  the layer limit is `MaxRecursion` clamped to 1..=16.
- The payload YAML sets `flow-timeouts` (`closed: 0`, short `new`/`established`/emergency values) and a small
  flow hash so a closed replay flow is logged at once: icapd waits at most 2 s for that `flow` record
  (design 14.3 step 4). **FG-04 measurement item:** measure closed-flow eve latency on the qualified Suricata.
- `render_payload_rules` writes only rules whose `(source, sid, rev)` match the inventory, that are not disabled
  by an exception, that are enabled in the source **or** selected by an operator review (the same rule as the
  network overrides), and that the HTTP/1.1 replay can match (`payload_supports`: header protocol `http`,
  `http1`, `tcp`, `ip`, `file`; no TLS/DNS/SMB/HTTP2/... keywords). `PayloadRules` reports `included`,
  `drop_rules`, `disabled`, `unsupported_protocol`, `not_in_inventory`, `revision_mismatch` and
  `reserved_metadata_stripped`. Every rule becomes `alert`; any `vop_*` metadata the rule file carried is
  removed and the rule carries exactly one `vop_action <alert|drop>` and one `vop_source <key>`.
  icapd enforces `vop_action drop` in IPS mode only, and must reject a record in which `vop_action` appears
  more than once.

### Telemetry ingest

For each guestd `StreamRecord` of source `eve_network`, `eve_payload` or `filterlog`:
`events::normalize_stream_record(&rec, now, &ctx)` → `Vec<Normalized>`.

- `Security(event)`: alerts, non-signature drops (stream/decode/memcap/exception policy), anomalies and firewall
  entries. `Observation(event)`: http, tls and fileinfo. `DropDetail(event)`: an eve `drop` record of a signature
  block already reported by its `blocked` alert (it carries the alert, or reason `rules`/`flow drop`); store it
  as evidence but do not count it again. `Flow(record)`: counters. `Ignored`: other types.
- Store every `n.event()` keyed by `event.id`, the dedupe key (LOG-003). A filterlog line without a syslog
  timestamp is keyed by its stream position (`StreamPosition { inode, offset }`, filled in by
  `normalize_stream_record`); `normalize_filterlog_line(line, None, ..)` on such a line returns
  `NormalizeError::NoDedupeKey`.
- The action is `Alerted` unless the source reported a block: eve `alert.action == "blocked"`, a `drop`
  event, or pf `block`. Payload alerts are always `Alerted`. icapd reports enforcement separately.
- Implement `EventContext` for attribution (`attribute(addr, vlan, ts)` → client, treatment, VLAN, interface),
  `rule_source(gid, sid)`, and `request_for_flow` (icapd flow → transaction). `StaticContext::from_inventory`
  is a ready-made table implementation. The client side is tried first: eve `flow.src_ip` when present, the
  destination for `direction: to_client` records, otherwise the source; filterlog `in` → source first,
  `out` → destination first.
- The rule source of an eve alert comes from `vop_source` metadata only when it appears exactly once, then
  from `EventContext::rule_source`, then (label only) from the message prefix.
- Feed every `Normalized` to `CoverageCounters::record` (it counts `Security` and `Flow`, never `DropDetail`
  or `Observation`), and proxy requests to `record_requests`.

### Coverage tab

`coverage::build_statement(&CoverageInputs { .. }).to_report(now)` → `GET /filtering/coverage`.
`counters.to_filtering_stats(from, to, top_n)` → `GET /filtering/stats`. `enrolled` is the content inspected for
transparent and explicit interception (payload replays and proxy requests); routed counters of enrolled clients
are not added. `direct` and `excluded` are routed counters. `failure_fallback` (routed traffic under an active
failure fallback, FLT-002) is reported separately; `counters.failure_fallback()` returns the full
`TreatmentCounters`. `failure_fallback_blocks` is `counters.fail_closed_blocks`: pf blocks by the fail-closed
failure-policy rules (`events::is_fail_closed_block`: a firewall block whose `RuleRef::msg` is a `vop:` descr
containing `inspect-down`), matching the contract ("flows blocked by the failure policy"). For the filterlog
tracker (pf rule label) to resolve to that descr, the controller's `EventContext` implements `pf_rule_descr`
(`StaticContext::with_pf_rule` for a table); vop-telemetry counts the same events in SQL.
The mandatory-scope sentence lists only the layers in force; when payload IDS or antivirus is unavailable or
not configured it says so and states the consequence (blocked, or forwarded without them under an active
fail-open fallback). The statement always says that a no-alert status does not establish the absence of threats.

## Exception value grammar (SEC-004)

```text
[disable:][<source>:]sid:<sid>[@by_src|@by_dst|@by_either][;limit=<count>/<seconds>]
```

The scope must be IP, network or client. Domain scopes are rejected for IDS exceptions. A suppression defaults
to `track by_either` (so response-direction alerts, where the client is the destination, are suppressed too);
`@by_src`/`@by_dst` restrict it. A disable requires the scope `0.0.0.0/0` or `::/0`. A suppression for `/0` is
rejected (use `disable:`). `limit=` emits a Suricata `threshold ... type limit`, which applies to every host, so
it is accepted only as an explicitly global noise-control exception with scope `0.0.0.0/0` or `::/0`
(`ExceptionEffect::RateLimited`, outcome text says "for every host"); a scoped limit is rejected with
`ExceptionError::LimitNotGlobal`. SIDs must exist in the inventory.

## Files outside `src/`

- `include_str!("../../../packaging/opnsense/templates/suricata/suricata-payload.yaml.tera")`
- Tests read `tests/fixtures/**`, `tests/golden/**` and `../../tests/fixtures/suricata/vop-test.rules`.
  Regenerate goldens with `UPDATE_GOLDEN=1 cargo test -p vop-filtering` after reviewing the diff.

## Open issues

- **FG-08:** whether OPNsense regenerates `/usr/local/etc/suricata/threshold.config` from its own template on an
  IDS reload (which would overwrite the delivered file) must be checked on 26.7.
- `Cargo.toml` lists `async-trait` and `tokio`, which the crate does not use. Removing them changes `Cargo.lock`
  and is left to the central dependency cleanup.
