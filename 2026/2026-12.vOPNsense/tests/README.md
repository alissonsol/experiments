<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42a44c8a-2ff3-46d9-906e-0c494b02e0db -->
# tests

Cross-component tests and the qualification tooling. Unit tests live in each
crate (`src/**` and the crate's `tests/`). The UI tests live in `ui/*/test/`,
the Pester tests in `scripts/client/tests/`, and the shell tests in
`scripts/tests/`.

| Folder | Crate | Contents |
|---|---|---|
| [`integration/`](integration/README.md) | `vop-itest` | Hermetic cross-component scenarios (design 24.1). The controller runs on its real transports against a fake libvirt, a fake or real guest agent and the real privileged helper in a temporary root. Covers activation rollback, config conflicts, the VM crash limit, fail-open sequencing, runtime-root removal, SSE fan-out, auth, the instance lock, no outbound telemetry, attention, OpenAPI drift, the guest contract and icapd end to end. Run by `build.sh`. |
| [`acceptance/`](acceptance/README.md) | `vop-qual` | Qualification harness: AT-01–39 and FG-01–08 as data plus procedures, and write-once evidence. It refuses to run without `--authorized-test-environment` and an environment file. |
| [`feasibility/`](feasibility/README.md) | — | FG-01–08 scope notes. The procedures are in `vop-qual`. |
| [`performance/`](performance/README.md) | `vop-loadgen` | TEST-P01–P05 driver and the exact TEST-P05 goodput evaluation |
| [`soak/`](soak/README.md) | — | `mix.toml`: the 24 h REL-001–003 schedule consumed by `vop-qual soak` |
| [`fixtures/`](fixtures/README.md) | `vop-origin` | Controlled HTTP/HTTPS origin (`http-origin/`) and harmless Suricata test rules |
| [`unit/`](unit/README.md) | — | Placeholder; unit tests live in the crates |

**No test of the actual appliance has been executed.** The automated tests
are hermetic: no root, no network except 127.0.0.1 servers they start, and
temporary directories only. They are not feasibility gates or acceptance
tests. Qualification evidence belongs under the runtime root
(`<runtime-root>/evidence/`) or another ignored directory, never in Git. See
[`docs/qualification.md`](../docs/qualification.md).
