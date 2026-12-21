<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42626cf8-b6cf-466b-a90e-7d4dbe883e7e -->
# Administrative API

`openapi.json` is the OpenAPI 3 description of the `vopnsensed`
administrative API (design 20). It is generated from the Rust contracts with
`utoipa` and is byte-for-byte identical to
`shared/contracts/src/openapi.json`. Two drift tests fail when the copies
diverge:

- `vop-contracts` `openapi::tests::committed_openapi_document_matches`
  compares both files with the generated document;
- `vop-itest` `openapi_drift` compares them with what the running controller
  serves at `/api/v1/openapi.json` (authenticated).

Do not edit `openapi.json` by hand. After a contract change, regenerate it
and copy it here:

```sh
VOP_UPDATE_OPENAPI=1 cargo test -p vop-contracts --locked openapi
cp shared/contracts/src/openapi.json docs/api/openapi.json
```

The TypeScript types of the GUIs come from the same contracts (`ts-rs`,
`ui/shared/src/generated/`).

## Transport and authentication

The API is local-only (D01). There is no LAN or WAN listener.

| Transport | Who uses it | Authentication |
|---|---|---|
| Unix socket `/run/vopnsense/api.sock` (setup mode: abstract `@vopnsense-controller`), HTTP/1.1 | `vopnsensectl`, the native GUI | peer credentials (`SO_PEERCRED`); the user must be in `vopnsense-admin`, checked live |
| `https://127.0.0.1:47443`, `https://[::1]:47443` (local admin CA) | browser GUI | one-time login token (`vopnsensectl login-url`, 60 s) exchanged for the `vop_session` cookie (HttpOnly, Secure, SameSite=Strict; 12 h idle / 7 d absolute; membership re-checked every 60 s) |

Every mutation over HTTPS needs the `X-Vop-CSRF` header (double submit).
The `Host` header must be the loopback address and port, and `Origin` must
match. Responses carry the CSP `default-src 'self'`, and there is no CORS.
Unauthenticated requests get `401` with no state in the body. Each request
is attributed to the operator's uid in the audit log.

## Conventions

- All endpoints are under `/api/v1` and use JSON.
- Long-running requests answer `202` with `{operation_id}`. Follow them with
  `GET /operations/{id}` or the SSE stream.
- A running operation and its progress events can carry
  `pending_approval_id`. Match this ID to `GET /approvals` for the decision,
  impact and expiry. Dismissing an attention item leaves the decision open.
- `POST /config/drafts/{id}/plan` returns `host_access` for that revision's
  WAN and LAN roles. An empty array means the check returned no access
  warnings. Older controllers omit this field. These live warnings remain
  outside the stored plan and its hash. Activation checks the host again.
- After a failed activation, `GET /setup/status` can return both the
  replacement `draft` and the failed `activation` ID. Fetch the operation for
  step details and obtain a fresh approval before retrying.
- `GET /av/limits` reports current antivirus settings and verification.
  For a read-only recommendation, use `?draft=<revision>` for an exact
  draft or `?setup=true` for the values in `GET /config` before editing.
  A preview returns the proposed limits in `configured`, the VM memory in
  bytes in `proposal_memory`, and no verification. Check that the memory
  matches the draft before offering approval. A controller that ignores
  the query omits `proposal_memory`.
- Errors use the contract error body: a code, a message and validation
  `issues` with field paths. Common statuses: `409` (conflict, with a
  three-way diff for stale drafts), `422` (validation), `428` (a separate
  approval is pending), `503` (unavailable; in setup mode, every non-setup
  endpoint).
- Disruptive requests carry a `confirmation` field with a fixed phrase:
  `APPLY`, `APPROVE`, `ACTIVATE`, `FAIL OPEN`, `FORCE STOP`, `PURGE`,
  `RESTORE`, `DEACTIVATE`, `COMPROMISED` or `UPDATE` (see
  `ui/shared/src/confirmations.ts`), and `RESTORE AND CHANGE CA IDENTITY`
  for a restore of a backup that holds a different inspection CA (defined
  by vop-maintenance, `vop_maintenance::restore::RESTORE_CA_CHANGE_CONFIRMATION`).
- Server-sent events: `GET /events/stream`. Event kinds are `state`,
  `capability`, `alarm`, `operation`, `attention`, `security_event`,
  `proxy_tx`, `metric`, `cache_object`, `client`, `config` and `resync`.
  Missed events can be replayed with `GET /events?since=`.

The endpoint areas are those of design 20.2: session, state, events,
operations, attention, approvals, host discovery, configuration, setup, VM,
network, failure policy, filtering/IDS/exceptions, clients/proxy, CA, cache,
AV limits, maintenance (updates, versions, advisories, backups,
diagnostics), telemetry export and startup.

## Endpoints outside the contract

The controller serves four routes that are not in `openapi.json`:

| Route | Purpose |
|---|---|
| `POST /api/v1/session/login-token` | Unix socket only. Mints the one-time browser login URL (`vopnsensectl login-url`). |
| `GET /api/v1/session/admin-ca` | The local admin CA certificate (`vopnsensectl trust-admin-cert`). |
| `GET /api/v1/config/drafts/{id}` | Reads one configuration draft. |
| `GET /api/v1/config/exports/{id}` | One-time download of a protected configuration export. This one is an **open item**: it needs to be added to the contract so that the GUIs can use it. |
