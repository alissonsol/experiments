# scripts

Entry point helpers, lifecycle wrappers and qualification launchers. The only active script is `dev/check-tree.sh`, a non-invasive structural check. All other helper scripts and the client PowerShell utility are explicit non-operational stubs that return failure. Keep substantive orchestration in Rust; scripts must call reviewed interfaces, not form parallel control planes.

**Status:** Reserved source boundary; no operational implementation or qualification. See [`vOPNsense.spec.md`](../docs/vOPNsense.spec.md) and `docs/source-tree.md` for the normative requirements and design boundaries.
