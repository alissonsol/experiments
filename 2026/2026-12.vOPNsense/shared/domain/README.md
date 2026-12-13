# shared/domain

Canonical Rust domain types: desired/applied configuration, capability health, policy and client enrollment state, errors and identifiers. No I/O or host privileges.

**Requirements:** REQ, DAT, APP, NET, FAIL, SEC, PRX, CACHE.

**Status:** Implemented (crate `vop-domain`): units and identifiers, redacting `Secret<T>` and write-only `SecretInput<T>`, `DesiredConfig` with spec defaults and `validate()`, capability/state derivation (`derive_state`), failure classification (`policy::classify`), enrollment table membership, cache metrics and capacity math, operations, approvals, attention items and per-user attention preferences, alarms, versions/advisories and SSE `DomainEvent`s. Types derive `ts_rs::TS`; bindings are generated into `ui/shared/src/generated/`. Not yet qualified on a target host. See [`vOPNsense.spec.md`](../../docs/vOPNsense.spec.md) and [`vOPNsense.design.md`](../../docs/vOPNsense.design.md).
