<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 4210b683-0df7-49e7-b3e7-efd3bd1d96c6 -->
# ui/web — browser GUI entry

**Requirements:** GUI-001, GUI-002, APP-003 (design 20.1, 21.1, D01, D03, D08, D18).

The browser GUI is served by `vopnsensed` on loopback HTTPS only
(`127.0.0.1:47443` / `[::1]:47443`). It is a thin entry around the shared
core in [`ui/shared`](../shared/README.md): it registers the shared route
table and tab modules (`src/entry.ts`, `ENTRY`), signs in, and mounts the
shared application with the HTTP transport and Web Audio. The native GUI
mounts the same modules, so both GUIs have the same tabs.

## Files

| Path | Contents |
|---|---|
| `src/transport_http.ts` | `HttpTransport`: `fetch` with `credentials: 'same-origin'` (the HttpOnly `vop_session` cookie) and `cache: 'no-store'`. Every mutation carries the double-submit header `X-Vop-CSRF`, taken from the session token, else the `<meta name="vop-csrf">` tag, else the `vop_csrf` cookie. Errors become `ApiError` (ErrorBody, or `service_unavailable` when unreachable); a 401 shows the signed-out page. The live stream uses `EventSource('/api/v1/events/stream')` and handles every event kind. After a dropped connection reopens, either by the browser's retry or by re-creating a closed source after 3 s, it delivers a synthetic `resync` event, and the app then reloads its snapshot. |
| `src/login.ts` | Sign-in: `vopnsensectl login-url` gives `https://127.0.0.1:47443/login#ott=<token>`. The token is read from the fragment, removed from the address bar with `history.replaceState` at once, and posted to `POST /session/login` when the operator clicks Sign in. The token never appears in a URL that is sent to the server. The click also unlocks audio for attention alerts. The page shows the expected admin certificate fingerprint when the controller provides `<meta name="vop-admin-fp">`. Without a token, an existing session is reused through `GET /session`. |
| `src/entry.ts` | `startWeb(window)`: sign-in, `BroadcastChannel('vop-attention')` for acknowledging across tabs, `mountApp` |
| `src/main.ts` | DOM bootstrap only (excluded from coverage) |
| `index.html` | Page shell with CSP `default-src 'self'`. There are no inline scripts or styles. |
| `scripts/build.mjs` | Builds `dist/` with esbuild |
| `src/tabs/*/README.md` | Pointers to the shared tab modules |

## Build output

`pnpm build` (repository root), or `pnpm --filter @vopnsense/web build`,
writes:

```text
ui/web/dist/index.html
ui/web/dist/assets/app.js         esbuild bundle (ESM, minified) of the entry and ui/shared
ui/web/dist/assets/app.css        bundled ui/shared/src/styles/app.css
ui/web/dist/assets/sounds/*.wav   attention tones (chime/bell/beep × success/alert), synthesised at build
                                  time from ui/shared/src/audio/tones.ts; no recorded or third-party audio
```

The controller serves `dist/` as static assets. At run time the same tone
definitions are synthesised with Web Audio, so the WAV files are only a
fallback asset and a reference.

## Tests

`test/transport_http.test.ts` covers the transport against a mock `fetch`
and a fake `EventSource`: CSRF, errors, downloads, reconnect and resync.
`test/entry.test.ts` covers sign-in and the entry. Run them from the
repository root with `pnpm test` / `pnpm coverage`. The shared
`ui/shared/test/parity.test.ts` checks that this entry registers the shared
route table.
