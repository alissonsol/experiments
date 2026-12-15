<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42b26579-2c2a-45ac-baac-a36de75508ef -->
# ui/native — `vopnsense-native` (Tauri 2)

Native Ubuntu desktop GUI of vOPNsense (design 21.1, 21.4; decision D02). The
window runs **the same TypeScript frontend as the browser GUI**: the entry
`src-ui/entry.ts` registers the identical route table and tab modules from
`ui/shared`, so the four tabs (Monitoring, Configuration, Filtering, Proxy) and
every administrative action match the browser GUI by construction (GUI-001).
Closing the window hides it to the tray; quitting the GUI never stops or
changes the appliance (APP-005).

**Requirements:** GUI-001, GUI-002, APP-003, APP-005, MON-001 (tray state,
notifications), DEV-005/DEV-006 (build).

## Layout

| Path | Purpose |
|---|---|
| `tauri.conf.json` | identifier `org.vopnsense.native`; `frontendDist` = `src-ui/dist`; no `devUrl`, no remote URL; CSP `default-src 'self'` (plus `connect-src ipc: http://ipc.localhost`, Tauri's internal IPC protocol, not a network address) |
| `capabilities/default.json` | the only permissions: `core:event:default`, `core:window:default`, `notification:default`, `allow-api` (the custom command) |
| `build.rs` | `tauri_build` with an app manifest that declares the single command `api` |
| `icons/` | application icons, generated procedurally by `scripts/gen-icons.mjs` (committed) |
| `src/main.rs` | thin entry: `vopnsense_native::run()` |
| `src/request.rs` | validation of webview requests: methods `GET POST PUT PATCH DELETE`, paths under `/api/v1/` only, no dot segments, no encoded `/ \ .`, no control characters or fragments, the event stream is not requestable; bounded body |
| `src/uds_bridge.rs` | hyper 1 HTTP/1.1 client over a tokio `UnixStream`; endpoints `/run/vopnsense/api.sock` then the setup-mode abstract socket `@vopnsense-controller`, or `VOPNSENSE_API_SOCK` (a path, or `@name`); timeouts and size limits; returns `{status, body}` (JSON) or raw bytes (downloads). Verifies the listener by `SO_PEERCRED`: root or the `vopnsense` user (from `/etc/passwd`), plus the GUI's own uid only for the abstract socket and explicit overrides, otherwise "untrusted peer". When `/etc/vopnsense/install.toml` exists or the service socket exists but refuses, it reports "controller unresponsive" and never falls back to the setup-mode socket (design 3.4) |
| `src/sse.rs` | incremental WHATWG event-stream parser (CR/LF/CRLF across chunks, comments, `id`, `retry`, BOM, bounded lines) |
| `src/relay.rs` | keeps `GET /api/v1/events/stream` open; emits Tauri event `vop-event` (`{type:"message", event, data, id}` or `{type:"status", status}`); reconnects with exponential backoff (0.5 s → 30 s, honours `retry:` with a 250 ms floor), sends `Last-Event-ID`, injects a synthetic `resync` after a reconnect, treats a stream silent for 60 s as broken |
| `src/shell.rs`, `src/tray.rs`, `src/notify.rs` | tray colour/tooltip from the `AppState` (green operational; amber degraded/fail-open/recovering/maintenance; red fail-closed/error; blue setup/updating; grey stopped/unknown/disconnected), flashing while any attention item is unacknowledged (design 21.3), desktop notifications for unacknowledged attention items and active critical alarms (each once); rebuilt from `GET /state` and `GET /attention` on every (re)connect or `resync` |
| `src/instance.rs` | single-instance guard: the first GUI of a user binds the abstract socket `@vopnsense-native-<uid>`; a relaunch (desktop entry, `vopnsensectl open-gui --native`) sends `show` and exits, so there is one tray icon, relay and notifier. Both ends check `SO_PEERCRED` (same uid only). Local IPC, not a network listener |
| `src/app.rs` | Tauri runtime glue only (command registration, tray menu "Open vOPNsense" / "Quit GUI", close-to-tray, relay task, flash timer). Excluded from unit coverage because it needs a display |
| `src-ui/` | pnpm package `@vopnsense/native-ui`: `entry.ts` (shared app + session check + not-authorized/unreachable pages), `transport_tauri.ts` (`invoke('api')`, `listen('vop-event')`), `main.ts` (bootstrap), `scripts/build.mjs` (esbuild bundle into `src-ui/dist`) |

There is **no network listener and no network client** in this process: the
controller is reached only through its Unix socket, where it authenticates the
desktop user by `SO_PEERCRED` and membership in `vopnsense-admin` (D08). There
is therefore no login page, cookie or CSRF token in the native GUI; a user who
is not a member sees a "not authorized" page.

## Build

`build.sh` (Cargo/pnpm pipeline) does, in order:

1. `pnpm install --frozen-lockfile` and `pnpm -r run build`, which runs
   `node scripts/build.mjs` in `ui/native/src-ui` and writes
   `ui/native/src-ui/dist/` (`index.html`, `assets/app.js`, `assets/app.css`,
   `assets/sounds/*.wav`);
2. `cargo build --locked --release -p vopnsense-native --features tauri/custom-protocol`,
   which embeds `src-ui/dist` into the binary (the `custom-protocol` feature is
   what `tauri build` enables; without it Tauri's dev mode is used);
3. stages `bin/vopnsense-native` in the release.

The frontend must be built before the Rust crate (Tauri's `generate_context!`
reads `frontendDist` at compile time). By hand, from the repository root:

```sh
pnpm install --frozen-lockfile
pnpm -C ui/native/src-ui build
cargo build --locked -p vopnsense-native            # debug
cargo test  --locked -p vopnsense-native            # unit tests (no display needed)
pnpm -C ui/native/src-ui test                       # TS tests (+ the shared parity test)
pnpm -C ui/native/src-ui coverage                   # TS coverage gate (>= 90 % lines)
# The root `pnpm coverage` (ui/web/vitest.config.ts) also runs these tests
# and measures ui/native/src-ui/*.ts (main.ts and vitest.config.ts excluded).
```

Build prerequisites: WebKitGTK 4.1, libayatana-appindicator3 and librsvg2
development packages (installed by `scripts/bootstrap/install-build-prerequisites.sh`).

## Run

Normally `./run.sh` (→ `vopnsensectl open-gui`) launches `vopnsense-native` in a
graphical session, and the installed `.desktop` entry does the same for members
of `vopnsense-admin`. Directly:

```sh
dist/current/bin/vopnsense-native
VOPNSENSE_API_SOCK=@vopnsense-controller dist/current/bin/vopnsense-native   # setup-mode controller
VOPNSENSE_API_SOCK=/path/to/test.sock    target/debug/vopnsense-native         # development
```

## Tests

- Rust (`cargo test -p vopnsense-native`): request validation, SSE parsing,
  tray/notification decisions, and a real hyper HTTP server on a Unix socket in
  a temporary directory (and on a process-unique abstract socket) that checks
  forwarding, downloads, error mapping, timeouts, size limits, endpoint
  fallback, `Last-Event-ID`, reconnect/backoff, idle detection and resync.
- TypeScript (`src-ui/test/`): `transport_tauri` with mocked
  `@tauri-apps/api` `invoke`/`listen`/`emit`, and the native entry (mounts the
  four tabs, 401/403 and unreachable pages). `ui/shared/test/parity.test.ts`
  asserts that this entry registers exactly the browser entry's route table.
