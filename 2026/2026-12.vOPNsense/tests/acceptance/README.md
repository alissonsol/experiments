<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42c6a72b-641c-4b69-8a91-55da3f4fa611 -->
# vop-qual — qualification harness

Requirements: QUAL-001–QUAL-004, REL-001–REL-003 (spec sections 17–21; design 24.2 and 25).

`vop-qual` holds the registry of every acceptance test (AT-01–AT-39, spec section 19) and every
technical feasibility gate (FG-01–FG-08, spec section 21). For each one it stores the id, title,
requirement ids, the expected result copied verbatim from the specification, and an executable
procedure. It runs the procedures against an explicitly authorized, controlled environment and
writes write-once evidence.

**Nothing has been qualified.** The harness reports `Blocked` for every test unless all of the
following hold:

- the `--authorized-test-environment` option is given;
- the environment file declares `authorized_test_environment = true` together with `approved_by` and `statement`;
- the file also declares every endpoint and lab action the procedure needs.

`Blocked` and `Skipped` never count as `Pass` (QUAL-003).

## Usage

```text
vop-qual <acceptance|feasibility|performance|soak|list>
         [--test AT-xx[,..]] [--skip ID[,..]] --env qual-env.toml
         [--authorized-test-environment] [--evidence-dir DIR] [--run-id ID] [--json]
```

- `list` prints the registry. With `--json` it also prints the procedure and the lab-action ids for each test.
- `--test` (alias `--only`) limits the run to tests of the chosen suite. `--skip` records the named tests as `Skipped`.
- Exit codes:
  - 0: every selected test passed;
  - 3: at least one test failed;
  - 4: some tests were blocked or skipped, and none failed;
  - 64: usage error;
  - 70: the evidence could not be written;
  - 78: the environment file is invalid or missing, or there is no evidence location.

The wrappers in `scripts/qualification/*.sh` call this binary.

## Suites

| Suite | Tests |
|---|---|
| `acceptance` | AT-01–AT-39 |
| `feasibility` | FG-01–FG-08 |
| `performance` | AT-32, FG-07: the TEST-P05 verdict comes from `vop-loadgen matrix`, which the harness runs as a binary |
| `soak` | AT-33: the 24 h mix in `tests/soak/mix.toml` |

## Environment file

`qual-env.example.toml` documents the schema `vop-qual/env/v1`:

- the appliance and its controller API socket;
- the `vop-origin` servers;
- the WAN-side DHCP/DHCPv6-PD/PPPoE/static server;
- LAN clients, with SSH or WinRM descriptors and recorded versions;
- the switch VLAN layout;
- tool locations;
- the lab actions.

Parsing is strict, and the harness reports all validation problems together.

## Procedure steps

- **Controller API**: HTTP/1.1 over the Unix socket, typed with the `vop-contracts` API structs.
  The checks cover state, capabilities, alarms, prerequisites, host inventory, versions,
  advisories, updates, failure policy, CA identity, scanner limits, operations, attention, and a
  configuration draft that must be rejected. The host inventory check (`HostInventoryRecorded`)
  puts the qualification fingerprint and the number of profile items in its observed text, or says
  "no qualification fingerprint" when the controller sends none (QUAL-001). Error mapping:
  - unreachable socket: `Blocked` (nothing was observed);
  - HTTP 401/403: `Blocked` (the harness user lacks access to the socket; it must be in
    `vopnsense-admin`);
  - HTTP 409/423/429: `Blocked` (a concurrent operation holds the resource);
  - any other non-2xx status, including 5xx, or a body that does not match the contract: `Fail`,
    with the raw body kept as evidence.
- **Origin**: `/healthz`, plus object integrity, which compares the SHA-256 of `/obj/{size}/{seed}`
  with `/hash`. The origin request log (`/admin/stats` and `/admin/log`) supplies the hit and miss
  counts.
- **Lab action**: a fixed argv declared in the environment file. It runs over `ssh -o BatchMode=yes
  -o StrictHostKeyChecking=yes`, or locally for the appliance when no SSH descriptor is given.
  Exit codes: 0 is pass, 4 is blocked, 255 from ssh is blocked, and any other code is a fail.
- **PackageInventory** (FG-03): the appliance lab action `fg03.package-inventory` prints one
  `<name> <version>` line per installed guest package, observed independently of the controller
  (for example `pkg query '%n %v' opnsense os-squid squid suricata clamav c-icap` in the guest
  over its console or SSH). The harness compares each line with `GET /versions` (names are
  compared case-insensitively, without a `guest:` prefix and with `_` as `-`). Any version
  mismatch fails the step. So does a required component (OPNsense, os-squid, Suricata, ClamAV,
  c-icap) that either side does not report. Unusable output is `Blocked`.
- **LoadgenMatrix**: `vop-loadgen matrix --evidence-root R --run-id I` (TEST-P05). A passing
  matrix then has to be bound to this run's appliance snapshot (`appliance/config.json` and
  `appliance/versions.json`, or a live read when no snapshot was taken). Every trial evidence
  file listed in `matrix.json` must record, in its `vop-loadgen --configuration` document
  (`configuration.declared_security_configuration`), the following:
  - `config_revision`: equal to the applied revision;
  - `versions`: every installed component reported by `GET /versions`, at the same version;
  - `ids_mode` (optional): equal to the cell's mode.

  It must also have started after the revision's `applied_at`. Otherwise the step is `Blocked`,
  and the reason names every mismatch (QUAL-001). A failing matrix stays `Fail`. Example
  configuration document:

  ```json
  { "config_revision": 12, "ids_mode": "ips",
    "versions": { "opnsense": "26.7", "os-squid": "1.1", "squid": "7.1", "suricata": "8.0.1",
                  "clamav": "1.4.3", "c-icap": "0.6.2" } }
  ```
- **Soak**: the scheduled loads and events, a resource sample every 10 s, and periodic
  GUI-equivalent API reads. Every sample also reads the history of the window:
  - `GET /events` after the start cursor (state, alarm and operation kinds);
  - `GET /alarms`, including cleared alarms;
  - `GET /failure/events`;
  - `GET /operations` at the end.

  A crash that recovered between two samples therefore fails the soak (REL-002). Event grace
  windows excuse only the states, alarm codes and failed-operation kinds that the event declares.
  A load that ends more than 60 s before the window end fails, because its traffic type was
  removed (REL-001). See `tests/soak/README.md`.

- **Host resources** (PERF-003, REL-001; qualification items HW-06 and HW-09): after the
  LoadgenMatrix step (AT-32, FG-07) and after the soak (AT-33), whatever their outcome, the harness
  exports the controller's host series for the window through `POST /telemetry/export`
  (metrics dataset, JSON lines, the `metrics` filter): CPU, memory, swap, memory pressure (PSI),
  CPU temperature per sensor, CPU clock (lowest, mean, highest) and disk utilization
  (`resources::HOST_RESOURCE_METRICS`). The windows come from the `started_at` and `finished_at`
  of the trial evidence files the matrix lists, or from the soak. Each export window is widened by
  a minute on each side, because minute rows start before the window. The soak is one export. The
  trials are grouped: trials less than 15 minutes apart (`resources::GROUP_GAP_MS`) share an
  export, and trials further apart get their own. The exported time therefore grows with the time
  the trials ran, not with the days between the first and the last trial of a matrix. A single
  export over a matrix recorded over weeks could pass vop-qual's 64 MiB response limit and lose
  the record of every trial. Of each export it keeps only the rows that start inside the requested
  window, so no row is counted twice. It waits up to 300 s for each export operation and keeps:
  - the rows as `logs/host-resources.jsonl`;
  - in the step's raw evidence, `host_resources`: per series (name and labels) the unit,
    minimum, maximum with its time and sample-weighted mean, over the window and for each trial;
  - in the observed text, the peaks: CPU and memory, swap used, PSI `some`/`full` 10 s, the
    hottest CPU sensor and the range of the highest CPU clock (a drop under load is throttling).

  `host_resources.exports` lists each export with its window, the trials it covers, its operation
  and its row count. This record never changes the step's outcome. If every export fails, or no
  trial has start and end times, the observed text says `host resources not recorded: ...`. If some
  exports fail, the figures of the others are kept and the observed text adds
  `N of M host resource exports failed: <window>: <error>`. The harness does
  not read the journal: systemd-oomd's kills are in a diagnostics bundle (`host-journal.txt`),
  for example one taken by the soak's evidence checkpoint.

Steps run in order. The first step that does not pass ends the procedure; later steps are
recorded as not executed.

## Evidence

```text
<evidence-dir>/<run-id>/
  run.json  environment.json  appliance/*.json         configuration snapshot (authorized runs)
  <test-id>/result.json  procedure.md  logs/*  hashes.sha256
                                     (logs/host-resources.jsonl for AT-32, AT-33, FG-07)
  summary.json  summary.md  hashes.sha256              explicit Pass/Fail/Blocked/Skipped counts
```

## Tests and gates

```sh
cargo test -p vop-qual --locked
cargo llvm-cov -p vop-qual --locked --summary-only --disable-default-ignore-filename-regex \
  --ignore-filename-regex '(/sys/|/main\.rs$|shared/|services/|/\.cargo/|/rustc/|tests/(fixtures|performance|integration)/|/(harness_tests|testkit)\.rs$)'
```

The coverage command needs `--disable-default-ignore-filename-regex`, because by default
cargo-llvm-cov ignores everything under a workspace `tests/` directory.

The tests are hermetic:

- a fake controller serves the API contracts over a Unix socket in a tempdir;
- `wiremock` provides the origin on 127.0.0.1;
- a scripted command runner stands in for lab actions.

Some tests read `docs/vOPNsense.spec.md` (registry consistency), `tests/soak/mix.toml` and
`qual-env.example.toml`.
