<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 424aa276-86f2-4074-9515-76b1bac223c6 -->
# shared/domain

Canonical Rust domain types: desired/applied configuration, capability health, policy and client enrollment state, errors and identifiers. No I/O or host privileges.

**Requirements:** REQ, DAT, APP, NET, FAIL, SEC, PRX, CACHE.

**Status:** Implemented (crate `vop-domain`): units and identifiers, redacting `Secret<T>` and write-only `SecretInput<T>`, `DesiredConfig` with spec defaults and `validate()`, capability/state derivation (`derive_state`), failure classification (`policy::classify`), enrollment table membership, cache metrics and capacity math, operations, approvals, attention items and per-user attention preferences, alarms, versions/advisories and SSE `DomainEvent`s. Types derive `ts_rs::TS`; bindings are generated into `ui/shared/src/generated/`. Not yet qualified on a target host. See [`vOPNsense.spec.md`](../../docs/vOPNsense.spec.md) and [`vOPNsense.design.md`](../../docs/vOPNsense.design.md).

**Stage-3 changes:** `versions::Advisory::blocks_qualification` now also blocks unresolved `Applicable` findings of unknown severity (no vendor severity, no CVSS) and treats a missing assessment time as `Unassessed`; `blocks_qualification_at` / `effective_qualification_at` additionally treat assessments older than the evidence window (`DEFAULT_MAX_EVIDENCE_AGE_MS`, 7 days) as missing. The rule contains the previous one and `vop-maintenance`'s per-advisory rule. `CapabilityId::Lan` (LAN link and gateway addressing; a forwarding capability). `security::InspectionOutcome::no_recorded_verdict` / `is_no_recorded_verdict` standardise "no recorded verdict" as `Uninspectable { reason: "no recorded verdict[ (detail)]" }` instead of a new variant (it must behave exactly like an uninspectable object, and the outcome set is shared by events, transactions and both GUIs).
