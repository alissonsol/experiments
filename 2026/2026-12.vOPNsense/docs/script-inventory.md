# Script inventory

All shell scripts are executable. Except for the structural checks, these are reserved entry points, not working administrative utilities. A stub exits 78 rather than claim success. No script elevates privileges, installs prerequisites, starts a VM, changes network settings or alters certificate trust. The final implementation must honor the specification's approval, idempotency, rollback and authentication requirements.

| Script | Responsibility | Specification | Current status |
|---|---|---|---|
| `build.sh` | Authoritative Bazel build, prerequisites, version resolution/locking, tests and artifact promotion. | DEV-005 | `--skeleton` only; normal build blocked |
| `run.sh` | Launch last successful application build; no implicit rebuild. | DEV-006 | Stub |
| `scripts/dev/check-tree.sh` | Verify normative spec checksum, shell syntax and required scaffold files. | Repository-only check | Implemented |
| `scripts/bootstrap/install-build-prerequisites.sh` | Install/update authorized Bazel/Rust/build tool prerequisites only; never activate network protection. | DEV-005 | Stub |
| `scripts/host/check-prerequisites.sh` | Read-only host, virtualization and package compatibility inventory. | PRE-001–002 | Stub |
| `scripts/host/install-prerequisites.sh` | Authorized host package and KVM installation/update. | PRE-002 | Stub |
| `scripts/host/install-service.sh` | Authorized boot-service and least-privilege integration setup after configuration. | APP-002, APP-005 | Stub |
| `scripts/host/uninstall-service.sh` | Authorized removal of application-owned startup integration; preserve runtime data and honor deactivation policy. | APP-005, DAT-004, NET-010 | Stub |
| `scripts/ops/status.sh` | Query authenticated controller state and capability health. | APP-006, MON-001 | Stub |
| `scripts/ops/backup.sh` | Create protected configuration and CA backup via authorized controller. | DAT-003–004, CERT-005, UPD-004 | Stub |
| `scripts/ops/restore.sh` | Validate and restore approved backup without silently replacing CA identity. | DAT-004, CERT-005, UPD-004 | Stub |
| `scripts/ops/deactivate.sh` | Explicitly deactivate protection and restore captured Ubuntu network configuration. | NET-010, FAIL-006 | Stub |
| `scripts/ops/check-updates.sh` | Query candidate versions, compatibility and security advisory status. | UPD-001–003, PRE-004 | Stub |
| `scripts/ops/collect-diagnostics.sh` | Export authorized redacted diagnostics locally, without secrets or upload. | DAT-003, LOG-002, CFG-002 | Stub |
| `scripts/qualification/check-feasibility.sh` | Run selected FG-01–08 controlled qualification checks; record blocked/not-run honestly. | QUAL, FG-01–08 | Stub |
| `scripts/qualification/run-acceptance.sh` | Run selected AT-01–39 against an explicitly authorized controlled test environment. | QUAL, AT-01–39 | Stub |
| `scripts/qualification/run-performance.sh` | Execute section 18 trial matrix on controlled physical WAN/LAN endpoints, with no Internet-speed substitution. | PERF, QUAL, Section 18 | Stub |
| `scripts/qualification/run-soak.sh` | Execute approved 24-hour controlled mixed-traffic soak and record evidence. | REL-001–003 | Stub |
| `scripts/client/Install-vOPNsenseCA.ps1` | Install, verify/status and remove the selected appliance CA, after independently verified trust and consent. | CERT-003–005 | Stub |

All qualification runners must eventually require an explicitly authorized controlled test environment and produce honest pass/fail/blocked evidence. Never interpret scaffold validation as AT-01 or production qualification.
