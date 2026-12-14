# ui/shared — shared TypeScript GUI core

**Requirements:** GUI-001, GUI-002, APP-006, MON-001, CFG-001, CFG-002, FLT-001, FLT-002, PXY-001–003, PRX-008 (design sections 20–21, D02, D03, D11).

Both GUIs use this package: the browser entry (`ui/web`) and the native
Tauri shell's frontend (`ui/native/src-ui`). An entry provides only a
`Transport` and an audio engine. The tabs, components, store and route
table are the same modules in both GUIs, so tab parity comes from the
structure (GUI-001). It uses no UI framework: plain TypeScript with a small
signals store and DOM helpers (`dom.ts`, which never uses `innerHTML`).

API payload types come only from `src/generated/`, which `vop-contracts`
(ts-rs) writes. Do not edit those files and do not redefine their types.

## Layout

| Path | Contents |
|---|---|
| `src/transport/Transport.ts` | `Transport` interface: `request<T>(method, path, body?)`, `subscribe(onEvent, onStatus?)`, `download(path)`; `ApiError`, `API_PREFIX`, `CSRF_HEADER` (`X-Vop-CSRF`), SSE event parsing, the synthetic `resync` event |
| `src/api/client.ts` | `ApiClient`: one typed method per endpoint of design 20.2 |
| `src/store/` | `signal.ts` (signals, effects, batch), `scope.ts` (lifetime of a view), `freshness.ts` (`Tracked<T>` = `{value, collectedAt, status: fresh/stale/unavailable}`, where stale means older than 2× the refresh interval), `resource.ts` (per-view queries that never block navigation; `data` changes only when a reload returns different data, `status` only on a fresh/stale/unavailable transition, so neither follows the one-second clock), `store.ts` (`AppStore`: snapshot, operations, attention, metrics, live events, invalidation topics, `resync`) |
| `src/components/` | `statusBar` (state, failure-policy badge: red for fail-closed, amber for fail-open, marked ACTIVE while in force), `table` (virtualised, sortable, filterable, CSV/JSON export through `POST /telemetry/export`), `form` (fields, merge patches, `ValidationIssue.path` → field mapping), `dialog` (typed confirmation), `diff` (current vs proposed, plan diff, 409 three-way diff), `sparkline` (inline SVG), `attention` (D11 banner and sound), `action` (pending state set before any await), `approvals`, `notify`, `exporter`, `timeFilter` (From/To window used by both the query and the export), `value` (unknown values show "—" with the tooltip "unavailable", never 0; `agoText` is a live "… ago" text node, the only thing that follows the clock) |
| `src/audio/` | `tones.ts`: procedural tone definitions and a WAV encoder (no recorded audio); `engine.ts`: Web Audio playback, autoplay unlock |
| `src/routes.ts` | `TAB_ORDER`, `ROUTES` (the frozen route table of design 21.2), hash routing helpers |
| `src/tabs/{monitoring,configuration,filtering,proxy}/index.ts` | Tab modules, in this fixed order in `src/tabs/index.ts` (`TABS`) |
| `src/app.ts` | `mountApp({root, transport, audio, channel?})`: header, attention banner, tabs, subscription with resync, one-second freshness clock |
| `src/view.ts` | View contract (`ViewContext`, `TabModule`) and layout helpers: `reactive`, `loaded` (content keyed on `res.data`, freshness line on `res.status`), `keyedList` (items kept in place by key) |
| `src/confirmations.ts` | `CONFIRM` (every typed-confirmation phrase sent as `confirmation`) and `MIN_PASSPHRASE_LEN` (mirrors vop-contracts, checked by `test/contract_drift.test.ts`) |
| `src/tabs/monitoring/metrics.ts` | `METRIC` names; `PRODUCED_METRICS` are those vop-telemetry emits today (checked against `services/telemetry/src/metrics.rs`); `host.disk.*` rows are shown per `path` label |
| `src/i18n/en.ts` | Labels that keep apart what the spec requires to be distinct (alert vs blocked vs terminated, treatments, direct reasons) |
| `src/styles/app.css` | Styles (bundled into `app.css` by the entries) |

## Behaviour notes

- **Configuration pages.** Each page shows current vs proposed values, has Validate, Plan (impact), Apply and Discard, and lists the revision history. A disruptive plan needs the typed phrase `APPLY`. A `409` shows the three-way diff and is never resolved silently: the operator either rebases their own changed paths onto the current revision or discards the draft. While the state is `configuration_required`, the Configuration tab opens the setup wizard.
- **Attention (D11).** While any item is unacknowledged, the sound repeats every 10 s (5–60 s from preferences) and a persistent banner shows the item with an Acknowledge button (`role="alert"`; Enter works on the focused button). Acknowledging removes the item at once, posts `POST /attention/{id}/ack`, and broadcasts over `BroadcastChannel('vop-attention')` to other tabs of the same browser. Other sessions stop when the SSE `attention` event arrives. Muting stops repetition for 1 h. It never hides the banner and never silences critical items. If the browser blocks audio, the banner shows "Sound blocked by browser — click to enable".
- **Responsiveness (GUI-002).** Views return their DOM synchronously and load in the background. Action buttons set `aria-busy` and the pending state before awaiting. Live metrics arrive through SSE `metric` events.
- **DOM stability.** Clock ticks, periodic reloads that return identical data, and SSE invalidations never rebuild interactive content. The attention banner and the approvals list are keyed by id; `loaded` content re-renders only on new data. Focus, keyboard Enter on Acknowledge and the pending state of in-flight actions therefore survive (`test/stability.test.ts`).
- **Exports.** Event and transaction exports send the view's From/To window in `POST /telemetry/export`. The cache inventory has no time filter, so its export covers the whole inventory.
- **Passphrases.** Protected-export and backup passphrase fields refuse values shorter than `MIN_PASSPHRASE_LEN` (12) before submitting.

## Entries and parity

An entry module exports `ENTRY = { name, routes: ROUTES, tabs: TABS }` and
calls `mountApp`. `test/parity.test.ts` checks the route table and tab
order against design 21.2. It also checks that `ui/web/src/entry.ts` and
`ui/native/src-ui/entry.ts` register the identical table. The native check
is reported as skipped while `ui/native/src-ui` does not exist, and fails
if that directory exists without `entry.ts`.

## Tests

From the repository root: `pnpm test` runs vitest with happy-dom, and
`pnpm coverage` adds v8 coverage with a 90 % lines gate over
`ui/shared/src` and `ui/web/src`. Generated types and `ui/web/src/main.ts`
are excluded. The fixtures (`test/fixtures.ts`) provide contract-typed
responses, a `FakeTransport` and a fake `AudioContext`. `test/harness.ts`
mounts views and drives buttons and dialogs.
