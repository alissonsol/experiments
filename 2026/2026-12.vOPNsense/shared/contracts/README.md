# shared/contracts

Versioned local administration contracts: authenticated operations, state snapshots/events, validation and authorization outcomes, cancellation and concurrency. Transport and serialization remain design choices.

**Requirements:** APP-002–006, GUI, LOG.

**Status:** Implemented (crate `vop-contracts`): `api` (paths and `ENDPOINTS` for `/api/v1`, DTOs), `errors` (`ApiErrorCode`, `ErrorBody`), `privileged` (closed `PrivOp` set, argument validation including an allowlist grammar for nftables rulesets, the package allowlist in `PrivRequest::authorize`, purpose-tagged single-use HMAC approval tokens, fail-open `PolicyGrant`s, length-prefixed framing), `guest` (`vop-guestd` protocol, stream checkpoints, enrollment-page validation), `openapi` (utoipa OpenAPI 3.1 document built from `ENDPOINTS`; committed as [`src/openapi.json`](src/openapi.json), drift-tested; regenerate with `VOP_UPDATE_OPENAPI=1 cargo test -p vop-contracts openapi`) and `ts_export` (writes every binding plus `index.ts` into `ui/shared/src/generated/`; run `cargo test -p vop-contracts export_typescript_bindings`). Request bodies carry secrets as write-only `SecretInput` values. See [`vOPNsense.design.md`](../../docs/vOPNsense.design.md) sections 8, 11.5, 20.
