<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42962966-34b6-4536-89e0-f1d78705d763 -->
# services/recovery (`vop-recovery`)

Failure detection, FAIL-002 classification and the operator-selected failure
policy: fail-closed enforcement, the authorized essential routed fail-open
fallback, VM restart through the VM-005 limiter, restoration and timing
instrumentation. A security denial is never a failure: per-object denials,
scan failures, malware blocks and IPS drops never enter a failure class.
Explicit-proxy continuity is not required during fail-open (Q89-A).

**Requirements:** FAIL-001–006, VM-005 (interplay), APP-006 (inputs), FAIL-005
timing for AT-25–AT-28. Design sections 13.1–13.4 and 4.4.

**Status:** implemented and unit/scenario/property tested against in-memory
ports. Not qualified: AT-25–AT-28 and FG-06 need the hardware harness.

## Architecture

```text
probe results ─┐                         ┌──► PrivilegedPort (FallbackActivate/Deactivate, NftApply, forwarding state)
controller ────┼─► Event ─► RecoveryEngine ─► Action ─► runtime ─┼──► GuestPort (aliases, state kill, leases, cache admission)
notifications ─┘      ▲   (pure, no I/O)                         ├──► VmPort (restart links-down, links, routing probe)
                      └──────── ActionResult ◄────────────────────┼──► RestartLimiter (vop-virtualization, VM-005)
                                                                  └──► EventSink (bus, alarms, failure_event, config block)
```

* `health` – trackers: libvirt lifecycle, guestd heartbeat (1 s, 3 misses ⇒
  suspect), ARP/ND probe (3 misses + VM not running ⇒ VM failure; 5 misses +
  VM running ⇒ routing fault), per-service health with freshness (6 s) and
  down confirmation (2 reports). `HealthMonitor::assess(now)` returns a
  `HealthAssessment`.
* `classify` – FAIL-002 on top of `vop_domain::policy::classify`;
  `classify_signal`/`classify_outcome`/`classify_security_event` always return
  `None`.
* `policy` – `RecoveryEngine` (Boot / Normal / InspectionOutage /
  EnforcementLoss), `RecoveryConfig`, `RecoveryStatus`.
* `failclosed`, `failopen`, `tables` – pure step sequences and pf table
  states (`vop_inspect_down4/6`, `vop_enrolled4/6`, `vop_failopen`), and
  `ProtectedNetworks` (prefixes blocked during a fail-closed IPS outage).
  The table names are pinned to `vop_proxy::interception::INSPECT_DOWN4/6`,
  `ENROLLED4/6` and guestd's `KILL_ON_ADD` by a cross-check test.
* `timing` – `FailureEventRecord` (monotonic + UTC for detection, activation
  start/end, verification, exit start/end), `FailureEventRow` (the
  `failure_event` table), `evaluate()` for the 60 s / 120 s objectives,
  `BootTiming::evaluate()` for 180 s.
* `ports` – the traits the controller implements.
* `runtime` – tokio driver; `sys::TokioClock`; `sys::fake::FakePorts`. The
  engine loop never awaits a port: inputs are stamped on receipt and actions
  run on four ordered lanes (host, guest, cache, sink) whose results come
  back as `Event::Result`, so a slow sink or guestd reconfigure can never
  look like missed probes.

## Integration (controller)

1. Build the configuration:
   ```rust
   let cfg = RecoveryConfig::from_desired(&desired, boot_guard_table, bridge_normal_table, route_guard_table);
   cfg.validate()?;            // table names vopnsense_*, non-empty rulesets, timings > 0
   ```
   `boot_guard_table` / `bridge_normal_table` / `route_guard_table` are the
   `NftTable`s rendered by `vop-network`. The boot guard drops bridge
   forwarding to and from the physical NICs. `bridge_normal` is what the
   engine applies to release the boot guard; the controller passes the boot
   guard removal (`nft::boot_guard_off`), not a confinement table. The route
   guard `inet vopnsense_failclosed` (`nft::route_guard`) drops host routing
   on the vOPNsense interfaces whatever the forwarding sysctls say (HW-04).
   It defaults to an empty ruleset (fails `validate`) when a stored
   configuration lacks it. Set `start_in_boot = false` when the
   controller attaches to an already running, verified appliance.
   `from_desired` also fills `cfg.protected` (`ProtectedNetworks`: LAN/VLAN
   IPv4 subnets, static IPv6 prefixes, static routes). Delegated (tracked)
   IPv6 prefixes are only known at run time: send
   `Event::ProtectedNetworksChanged` when they are; until then a family with
   no known prefix is blocked as a whole (`0.0.0.0/0` / `::/0`) during a
   fail-closed IPS outage.
2. Create the engine and runtime:
   ```rust
   let clock = Arc::new(vop_recovery::sys::TokioClock::new());
   let engine = RecoveryEngine::new(cfg, clock.now());
   let ports = Ports { privileged, guest, vm, limiter, sink };   // Arc<dyn …>
   let (handle, join) = RecoveryRuntime::new(engine, ports, clock, RuntimeOptions::default()).spawn();
   ```
3. Feed inputs on `handle.events` (`mpsc::Sender<Event>`):
   * immediately: the current libvirt state (`Event::Libvirt`), the enrolled set
     (`EnrolledChanged`, again on every change), the current fallback profile
     (`FallbackProfileReady`, again after every re-render), protected
     prefixes (`ProtectedNetworksChanged`) when they change;
   * every 1 s: `Heartbeat { ok }` (guestd `GET /v1/health`, 1 s timeout) and
     `ArpProbe { ok }` (probe netns);
   * every 2 s: `GuestHealth(Box<GuestHealth>)`;
   * on events: `Libvirt(LibvirtEvent { state, expected, .. })` – set
     `expected = true` for transitions initiated by an operation (operator
     stop, recovery restart) – and `Condition { failure, active }` for GUI /
     controller / telemetry faults, `cache_dir` errors, carrier loss and the
     runtime-storage health tick (design 5.1);
   * `PolicyChanged`, `IdsModeChanged`, `Readiness(UbuntuReady | WanReady)`,
     `OperatorRestart` (operator intervention after the restart limit), and
     optionally `Signal` for per-object signals (always ignored, reported as
     `NotAFailure`).
   The runtime ticks itself every second.
4. Read `handle.status` (`watch::Receiver<RecoveryStatus>`) and call
   `status.apply_to(&mut state_inputs)` before `vop_domain::state::derive_state`
   (sets `unrecoverable`, `failure`, `recovering`). The status also carries the
   selected policy, class, absent protections, detection/entry timestamps,
   report-only classes, `config_changes_blocked`, `cache_admission_disabled`,
   `fallback_active` and `suspended_outage` for both GUIs (FAIL-001).
   **Table ownership:** while `status.owns_enrolled_tables` is true (an
   inspection outage is active, or suspended by an enforcement-loss episode)
   recovery is the only writer of `vop_enrolled4/6`; the integrator must hold
   back `vop-proxy`'s own enrolled-table pushes and only forward the new
   enrolled set as `Event::EnrolledChanged` (recovery writes the outage view
   and restores the full set at exit). Both writers use the same update
   semantics (`persist: true`, `kill_removed_states: true`). When it turns
   false, the proxy resumes and should push its current tables once. The
   runtime publishes each status *before* it dispatches the actions of the
   same input, so an integrator whose guest port marks the tables owned
   when recovery writes one (closing the window until its status watcher
   runs) never sees an older status that does not own them afterwards.
5. Drop every `Sender` to stop; `join` yields a `RuntimeSummary`.

Without the runtime (tests, replay) call `RecoveryEngine::handle(event, stamp)`
directly and execute the returned `Action`s yourself, feeding each
`ActionResult` back as `Event::Result`. `RecoveryRuntime::process(event)` does
that inline (deterministic tests); production uses `spawn`/`run`.

Every alias update recovery sends is persisted (`persist: true`) so that a
filter reload, a guestd restart or a guest reboot during an episode keeps the
policy (and the restore) in effect. Once an update is in place, recovery
sends `KillStates` for the entries added to `vop_inspect_down4/6` (newly
blocked sources lose their established flows) and to `vop_enrolled4/6`
(existing direct flows must re-establish through the proxy). The runtime turns
it into guestd `POST /v1/pf/kill-states` requests (`PfKillStates`, at most
`KILL_STATES_MAX` entries each); entries the contract refuses (`/0`,
too-short prefixes, e.g. `::/0` while tracked IPv6 prefixes are unknown) are
logged and not sent (`tables::kill_requests`). The table names are the
`vop_contracts::names` constants.

### Port contracts

| Port | Method | Expected behavior |
|---|---|---|
| `PrivilegedPort` | `fallback_activate(profile)` | privileged `FallbackActivate` (pre-approved by the fail-open selection); must remove VM taps and replace the bridge confinement as needed |
| | `fallback_verify()` | privileged `FallbackVerify` → contract `FallbackVerifyReport` (WAN address, upstream gateway, LAN addresses, dnsmasq; fallback table and forwarding when run); `passed()` requires every required check |
| | `fallback_deactivate()` | `FallbackDeactivate`; returns the dnsmasq leases (`PrivOutput::FallbackDeactivated { leases }`) |
| | `nft_apply(table, ruleset)` | `NftApply` (atomic) |
| | `host_forwarding_status()` | privileged `HostForwardingStatus` → contract `HostForwardingStatus` (tables loaded, forwarding sysctls). `forwarding_disabled()` requires the boot guard loaded and the fallback table not loaded, and then either `route_guard_loaded` or every relevant reading known and 0 (an unknown reading counts only without the route guard) |
| `GuestPort` | `update_alias` / `kill_states(&PfKillStates) -> killed` / `import_leases` / `set_cache_admission` | guestd `/v1/aliases/{name}`, `POST /v1/pf/kill-states`, `/v1/leases/import`, Squid `cache deny all` reconfigure |
| `VmPort` | `restart_links_down` / `set_links` / `verify_routing` | libvirt restart with links DOWN, `domif-setlink`, probe netns routing check |
| `RestartLimiter` | `try_begin` / `record_outcome` | VM-005 sliding window (3 per 10 min, `restart_attempt` table); never reimplemented here |
| `EventSink` | `emit` / `record_failure_event` / `set_config_changes_blocked` | event bus + alarms (`RecoveryEvent::Alarm(AlarmRequest)` → `AlarmRequest::into_alarm`), `failure_event` upsert (`FailureEventRecord::to_row`) |

## Behavior summary

| Situation | Fail-closed | Fail-open |
|---|---|---|
| Squid / icapd / c-icap / clamd / payload Suricata down (confirmed) | enrolled IPv4 → `vop_inspect_down4`, IPv6 → `vop_inspect_down6` (their states are killed) | `vop_enrolled4/6` emptied, `vop_failopen` filled; absent `[TlsInspection, IdsPayload, Antivirus, Cache]` |
| Network Suricata down, IPS mode | protected prefixes (+ enrolled) → `vop_inspect_down4/6`; a family without known prefixes: `0.0.0.0/0` / `::/0` | reported, absent `[IdsNetwork]` |
| Inspection recovered | tables restored after 10 s of continuous verification | same, plus state kill for re-enrolled sources |
| VM failure | links cut (best effort when the domain is not running) + boot guard + route guard + verified no host forwarding; restart (links down) via limiter | links cut (best effort) + `FallbackActivate` + verify (absent: 6 protections); restart via limiter |
| Boot: guest live (running, heartbeat, pf) but an inspection service not up after `inspection_grace_ms` (60 s) | outage tables applied first, then links up + guard released; `Operational` when inspection verifies | same with fail-open tables |
| Boot: guest not live after `boot_health_timeout_ms` (300 s) | VM failure | VM failure |
| Episode held, guest live but inspection incomplete for `inspection_grace_ms` | episode ends (restart counted as success), continues as an inspection outage: tables first, then links up | same; the bring-up first runs `FallbackDeactivate` and the lease copy |
| Enforcement loss during an inspection outage | outage suspended in the episode (tables stay, persisted); resumed at episode exit and restored only after 10 s of verified inspection | same |
| pf disabled / routing fault (5 ARP misses) | links cut + boot guard + route guard; no restart | links cut + fallback |
| Exit (guest health verified independently) | links up → boot guard released → routing verified (the route guard stays) | `FallbackDeactivate` (the helper loads the route guard again) → leases → links up → routing verified |
| Restart limit reached | `Error`, policy kept | `Error`, fallback kept |
| GUI / controller / telemetry / guestd only | report only | report only |
| Cache store failure | cache admission off | cache admission off |
| Carrier loss | report, never a fallback | report, never a fallback |
| Runtime storage failure | config changes blocked; VM presumed failed if heartbeat stops (restart deferred until storage returns) | same |

Fail-closed steps: `CutLinks` → `Guard` (`NftPurpose::BootGuard`) →
`RouteGuard` (`NftPurpose::RouteGuard`) → `VerifyClosed`, in the entry
sequence (`failclosed::entry_steps`), after a fallback activation that
failed `fallback_max_attempts` times, and in a fail-closed relapse. A
`VerifyClosed` failure raises `host-forwarding-not-disabled` and rewinds to
`Guard`, so both guards are applied again. The record's `activation_end` is
stamped when the route guard is loaded; the automatic VM restart waits for
it (or 30 s). The route guard is never released by the engine; fail-open
removes and restores it inside the helper's `FallbackActivate` /
`FallbackDeactivate`. A `FallbackDeactivate` that cannot load it again
fails with the fallback kept, and the `Deactivate` step is retried with
the usual backoff; a `FallbackActivate` whose guard removal fails is
undone by the helper and counts as a failed activation.

Hysteresis: service outages need 2 consecutive down reports; inspection exit
needs 10 s of continuous verification; a failed restoration (relapse) or a
recurring firewall/routing failure doubles the exit wait (10 s … 300 s).
Bring-up actions (links up, boot-guard release) are only issued while guest
health is verified at that instant; the property tests check that fail-closed
never activates the fallback or relaxes a block without verified enforcement.

Network Suricata only gates guest health in IPS mode; in IDS mode its outage
is a degraded alert and never delays boot or an episode exit.

## Timing (AT-25..AT-28)

`RecoveryEngine::deadline_report(id, injected_utc)` evaluates a record:
`FailOpenActivation` (verified ≤ 60 s from the injection, or from detection
when no injection time is given — a lower bound; a *selected* fail-open whose
fallback was unavailable is reported as `met: Some(false)` with a `detail`),
`Restore` (exit end ≤ 120 s from `health_verified`, the first instant guest
health was independently verified before the exit hysteresis; `ExitStart`
reference only if no such instant exists), one extra result per re-entry
after a relapse (`Reference::Relapse`, `FailureEventRecord::reentries`) and
`FailClosedEnforcement` (reported, no numeric objective).
`RecoveryEngine::boot_timing().evaluate()` measures operational ≤ 180 s from
the later of `UbuntuReady` and `WanReady`.

## Tests

`cargo test -p vop-recovery`: unit tests per module, `tests/scenarios.rs`
(every class, both policies, flapping, relapse during fallback, deadlines,
link loss, runtime storage, guest-agent-only, boot with incomplete
inspection, outage suspended by an episode, best-effort link cut, libvirt
flipped bridge forwarding with the route guard loaded, route guard
failures retried),
`tests/runtime.rs` (port ordering, timeouts, limiter failure, unpersisted
records, spawned loop with lanes, slow sink never delays probes) and
`tests/property.rs` (fail-closed safety, determinism).
