<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42a23f24-98d2-43ca-9980-62b84a0d8e43 -->
# docs

| Document | Kind | Contents |
|---|---|---|
| [`vOPNsense.spec.md`](vOPNsense.spec.md) | normative | Software requirements specification, Draft 5. It is never modified; its SHA-256 is in `vOPNsense.spec.sha256` and is checked by `scripts/dev/check-tree.sh`. |
| [`vOPNsense.design.md`](vOPNsense.design.md) | design | Detailed design. Section 0.3 records the implementation deviations. If the design conflicts with the specification, the specification prevails. |
| [`operations.md`](operations.md) | operator guide | Build, setup and activation, GUI tour, attention sounds, approvals, updates, backups, diagnostics, uninstall, `vopnsensectl` reference, known open items |
| [`recovery.md`](recovery.md) | operator guide | Failure classes, fail-closed/fail-open, the host fallback, deactivate and restore, restoring backups, CA expiry/rotation/compromise |
| [`client-enrollment.md`](client-enrollment.md) | operator and client guide | Enrollment states and workflow, trust probe and verification code, PowerShell utility, LAN download page, removal, manual steps for other platforms |
| [`api/`](api/README.md) | reference | OpenAPI document of the administrative API (identical to the contracts' copy) |
| [`source-tree.md`](source-tree.md) | reference | Products, actual source tree and dependency rules |
| [`script-inventory.md`](script-inventory.md) | reference | Every script, what it delegates to, and its exit codes |
| [`qualification.md`](qualification.md) | status | Qualification index and status of FG-01–08 and AT-01–39 |

**Status:** implementation complete, with the functional gaps listed in
[`operations.md`](operations.md) "Known open items" and design 0.3;
feasibility not demonstrated; not qualified. These are three separate
statements, and only the first one holds.
No FG or AT has been run. See [`qualification.md`](qualification.md).
