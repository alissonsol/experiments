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
  configuration draft that must be rejected.
- **Origin**: `/healthz`, plus object integrity, which compares the SHA-256 of `/obj/{size}/{seed}`
  with `/hash`. The origin request log (`/admin/stats` and `/admin/log`) supplies the hit and miss
  counts.
- **Lab action**: a fixed argv declared in the environment file. It runs over `ssh -o BatchMode=yes
  -o StrictHostKeyChecking=yes`, or locally for the appliance when no SSH descriptor is given.
  Exit codes: 0 is pass, 4 is blocked, 255 from ssh is blocked, and any other code is a fail.
- **LoadgenMatrix**: `vop-loadgen matrix --evidence-root R --run-id I` (TEST-P05).
- **Soak**: the scheduled loads and events, a resource sample every 10 s, and periodic GUI-equivalent API reads.

Steps run in order. The first step that does not pass ends the procedure; later steps are
recorded as not executed.

## Evidence

```text
<evidence-dir>/<run-id>/
  run.json  environment.json  appliance/*.json         configuration snapshot (authorized runs)
  <test-id>/result.json  procedure.md  logs/*  hashes.sha256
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
