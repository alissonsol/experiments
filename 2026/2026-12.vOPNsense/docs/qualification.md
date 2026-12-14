# Qualification index

The normative test definitions are in sections 17–21 of the specification (`vOPNsense.spec.md`). This index does not replace them.

**Status: nothing is qualified.** No technical feasibility gate (FG-01–FG-08) has been run. No acceptance test (AT-01–AT-39), section 18 performance profile or REL-001–003 soak has been run. This document claims no partial qualification. "The implementation is complete", "feasibility is demonstrated" and "the appliance is qualified" are three separate statements. Only `vop-qual` evidence from an authorized controlled environment can support the second or the third. The structural repository check (`scripts/dev/check-tree.sh`) and the automated `build.sh` tests are not feasibility gates or appliance tests.

## Harness

The harness is `vop-qual` (crate `tests/acceptance`, design 24.2). It holds every AT and FG as data: the requirement ids, the expected result copied verbatim from the specification, and an executable procedure. `vop-qual list` prints the registry, and `vop-qual list --json` adds each test's procedure and the lab-action ids it needs. Usage, the environment-file schema and the evidence layout are in [`tests/acceptance/README.md`](../tests/acceptance/README.md). An example environment is in [`tests/acceptance/qual-env.example.toml`](../tests/acceptance/qual-env.example.toml).

| Suite | Command (wrapper) | Contents |
|---|---|---|
| Acceptance | `scripts/qualification/run-acceptance.sh --authorized-test-environment --env FILE [--only AT-xx,..]` | AT-01–AT-39 |
| Feasibility | `scripts/qualification/check-feasibility.sh --authorized-test-environment --env FILE [--only FG-xx,..]` | FG-01–FG-08 |
| Performance | `scripts/qualification/run-performance.sh --authorized-test-environment --env FILE` | AT-32 and FG-07; the TEST-P05 verdict comes from `vop-loadgen matrix` over the recorded TEST-P01–P04 trials (`tests/performance`) |
| Soak | `scripts/qualification/run-soak.sh --authorized-test-environment --env FILE` | AT-33; the 24 h schedule is in [`tests/soak/mix.toml`](../tests/soak/mix.toml) |

Rules enforced by the harness (QUAL-003):

- Every test is reported `Blocked` unless both of these hold:
  - the command line has `--authorized-test-environment`;
  - the environment file declares `authorized_test_environment = true` with `approved_by` and `statement`.
- A procedure that needs an endpoint or lab action the file does not declare is reported `Blocked` before any step runs.
- A test passes only if every step ran and passed. `Blocked` and `Skipped` are never counted as `Pass`. The run summary gives explicit Pass/Fail/Blocked/Skipped counts.
- Evidence is written once and never overwritten. Every directory ends with a SHA-256 manifest. The evidence covers:
  - the environment file digest and a snapshot of the appliance configuration, versions and capabilities;
  - for each test: inputs, procedure, raw measurements, logs and timestamps.

Procedures that need only the controller API run automatically. If the socket cannot be reached, or the harness user is denied (HTTP 401/403), the step is `Blocked`. A 5xx response or a body that violates the `vop-contracts` schema is an observed defect, and the step is `Fail`. The `vop-origin` fixture server provides the origin-side hit and miss counts. Steps that need hardware, clients, switches, reboots or physical actions are lab actions: fixed argv that the environment file declares for a specific endpoint, run over SSH with strict host-key checking. Without them, the test is `Blocked`.

## Independent observations and binding (QUAL-001, QUAL-003)

- **FG-03** does not pass on the controller's report about itself. The appliance lab action `fg03.package-inventory` lists the guest's installed OPNsense, os-squid, Suricata, ClamAV and c-icap versions independently, for example with `pkg query` in the guest over its console or SSH. The harness compares them with `GET /versions` and fails on any mismatch.
- **AT-32 and FG-07** accept a passing `vop-loadgen matrix` only if every trial's recorded configuration (`vop-loadgen --configuration`) names the configuration revision and the component versions captured in this run's `appliance/` snapshot. Each trial must also have started after that revision was applied. Trials recorded under another revision or other versions are `Blocked`, and must be repeated (QUAL-001). The document format is in [`tests/acceptance/README.md`](../tests/acceptance/README.md).
- **AT-33 (soak)** judges the whole window, not only the samples. The harness reads the event history from a cursor taken at the start, alarms including cleared ones, failure-policy events and failed operations. Any termination or restart fails the soak, even if recovery succeeded (REL-002). An event's grace window excuses only the states, alarm codes and failed-operation kinds the event declares in [`tests/soak/mix.toml`](../tests/soak/mix.toml). A load that ends early fails the soak (REL-001).

## Readiness signals (FAIL-005, AT-28)

- **Ubuntu ready**: `vopnsensed` reports `READY=1` (sd_notify).
- **Controlled WAN ready**: carrier is up on the WAN NIC and the upstream gateway is reachable. The `at28.wait-ready` lab action on the WAN-side server observes this and records both timestamps.

The 180-second objective is measured from the later of the two signals until `GET /api/v1/state` reports `operational`. The `WaitForState` step polls for that state and records every sample.

## Gate and test status

| Gate | Primary source ownership | Harness | Status |
|---|---|---|---|
| FG-01 | host, virtualization, opnsense | `vop-qual feasibility --test FG-01` | Not tested |
| FG-02 | network, opnsense | `vop-qual feasibility --test FG-02` | Not tested |
| FG-03 | opnsense, filtering, proxy, malware, maintenance | `vop-qual feasibility --test FG-03` (controller API plus the independent `fg03.package-inventory` lab action) | Not tested |
| FG-04 | proxy, certificates, filtering, malware | `vop-qual feasibility --test FG-04` | Not tested |
| FG-05 | cache, malware, telemetry | `vop-qual feasibility --test FG-05` | Not tested |
| FG-06 | recovery, network, virtualization | `vop-qual feasibility --test FG-06` | Not tested |
| FG-07 | all traffic-path components | `vop-qual performance` | Not tested |
| FG-08 | controller, privileged, host, opnsense, maintenance, both UIs, telemetry | `vop-qual feasibility --test FG-08` | Not tested |

The status of AT-01–AT-39 and REL-001–003 is not tested. The latest run is none, so no evidence is linked. After an authorized run, link `<evidence-dir>/<run-id>/summary.md` here. Change a status only when a sealed evidence directory supports the change.

Preserve the evidence QUAL-003 requires:

- the actual hardware inventory;
- the exact deployed versions;
- the rule sets and configuration;
- the test conditions;
- the raw measurements;
- independent observations.

## Critical risks

These risks remain:

- whether an official, security-acceptable Squid and plugin combination exists;
- actual inspection of decrypted traffic by Suricata;
- a dual-stack transparent proxy;
- streamed malware limits and quarantine;
- verified cache residency and the 32 GiB ceiling;
- routed fail-open within its deadlines;
- secure CA enrollment;
- 1 Gbps payload throughput in the specified profiles.

A failed gate needs evidence and, where necessary, a requirements amendment approved by the operator. It does not justify quietly reducing scope.
