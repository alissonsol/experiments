# Qualification index

The normative test definitions are in specification sections 17–21. Do not substitute this index for them. All technical feasibility gates and acceptance tests are unexecuted; no partial qualification is asserted.

| Gate | Primary source ownership | Test location | Status |
|---|---|---|---|
| FG-01 | host, virtualization, opnsense | `tests/feasibility/` | Not tested |
| FG-02 | network, opnsense | `tests/feasibility/`, `tests/acceptance/` | Not tested |
| FG-03 | opnsense, filtering, proxy, malware, maintenance | `tests/feasibility/` | Not tested |
| FG-04 | proxy, certificates, filtering, malware | `tests/feasibility/`, `tests/acceptance/` | Not tested |
| FG-05 | cache, malware, telemetry | `tests/feasibility/`, `tests/acceptance/` | Not tested |
| FG-06 | recovery, network, virtualization | `tests/feasibility/`, `tests/acceptance/` | Not tested |
| FG-07 | all traffic-path components | `tests/performance/` | Not tested |
| FG-08 | controller, privileged, host, opnsense, maintenance, both UIs, telemetry | `tests/feasibility/`, `tests/acceptance/` | Not tested |

All AT-01–39: not tested. All section 18 performance profiles: not tested. REL-001–003: not tested. Preserve the actual hardware inventory, exact deployed versions, rule sets, configuration, test conditions, raw measurements, and independent observations required by QUAL-003. The structural repository check is not a feasibility gate or an appliance test.

Critical risks remain: official security-acceptable Squid/plugin combination, actual decrypted Suricata inspection, dual-stack transparent proxy, streamed malware limits and quarantine, verified cache residency and 32 GiB ceiling, routed fail-open within deadlines, secure CA enrollment, and 1 Gbps payload in the specified profiles. A failed gate requires evidence and any necessary operator-approved requirements amendment, not silent scope reduction.
