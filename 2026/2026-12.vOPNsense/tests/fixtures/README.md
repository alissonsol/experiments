# Fixtures

Only synthetic, benign, non-secret fixtures and fixture definitions: no production traffic, real CA keys, credentials or deployable guest images.

| Path | What it is |
|---|---|
| `http-origin/` | `vop-origin`, the controlled HTTP/HTTPS origin (Rust crate, library and binary) |
| `suricata/vop-test.rules` | Harmless Suricata test signatures (SID 9900001-9900099) |

## `vop-origin`

Used in-process by the integration tests and as the WAN-side origin during qualification (design section 24.2; spec Section 18, QUAL-002/003).

```bash
# HTTP on 8080 and HTTPS on 8443; /admin/* only on a separate WAN-side listener.
# TLS material is generated in ./origin-tls if absent or if it does not cover the SANs.
vop-origin serve --http 0.0.0.0:8080 --https 0.0.0.0:8443 --admin-listen 198.51.100.10:9090 \
  --cert-dir ./origin-tls --san origin.test --san 198.51.100.10 \
  --admin-token "$TOKEN" --log-export ./origin-log.json
vop-origin gen-cert --cert-dir ./origin-tls --san origin.test   # regenerate the CA and certificate
vop-origin hash 32MiB some-seed                                  # expected SHA-256 of an object
```

On startup `serve` prints one JSON line with the bound addresses (`http`, `https`, `admin`) and the CA path.

### TLS material

Clients trust only `ca.pem` from the certificate directory. During qualification this CA goes into the appliance's upstream (Squid) trust store, so it is kept as harmless as possible:

- it is name-constrained to exactly the configured `--san` values (DNS names and their subdomains, single IP addresses);
- the CA and the server certificate are valid for 30 days;
- the CA private key is never written to disk. It is discarded once the server certificate is issued, so nobody can mint further certificates. A `ca.key` left by an older version is deleted.

The directory holds `ca.pem`, `server.pem` and `server.key`. Each file is written to a fresh temporary file and renamed into place, so `server.key` always ends up mode 0600, even when it replaces a looser file. `serve` reuses existing material only if it is currently valid and its certificate, verified against `ca.pem` including the name constraints, covers every requested `--san`. Otherwise it generates new material and logs a warning; the new CA must then be trusted again. The material is throwaway test data, generated on the test machine and never committed.

### Endpoints

| Endpoint | Behavior |
|---|---|
| `GET /obj/<size>/<seed>` | Deterministic, incompressible bytes. Strong `ETag` = `"<sha256>"`, `Content-Length`, fixed `Last-Modified`, `Cache-Control: public, max-age=86400` (changed with `--object-cache-control`). Supports `If-None-Match`/`If-Modified-Since` (304), `Range` (single range: 206; several ranges: `multipart/byteranges`; out of range: 416; invalid syntax: ignored) and `If-Range`. `size` is a byte count or has a `K`/`M`/`G` (binary) or `kB`/`MB`/`GB` suffix, up to 64 GiB. `seed` uses `[A-Za-z0-9._-]{1,128}`. |
| `GET /hash/<size>/<seed>` | SHA-256 hex of that object, or JSON with `?format=json`. `no-store`. |
| `GET /chunked/<size>/<seed>` | Same bytes, chunked transfer encoding, no `Content-Length`. |
| `GET /drip/<size>/<seed>?rate=<bytes/s>` | Slow streaming (default 1024 B/s), `no-store`. |
| `GET /cc/<directive>/<size>[?seed=]` | Object with `Cache-Control: <directive>`, e.g. `no-store`, `no-cache`, `private`, `max-age=60`, `s-maxage=30`, `public,%20max-age=5`. |
| `GET /cookie[?size=]` | Cacheable object with a `Set-Cookie` header. Requests that carry `Cookie` are flagged in the log (D16). |
| `GET /signed?X-Amz-Signature=…[&size=]` | Signed-URL pattern. Without a signature: 403. |
| `GET /vary/<header>` | Body echoes the request header. Sends `Vary: <header>`. |
| `GET /validators[/<name>]` | `ETag "<name>-v<n>"` and `Last-Modified` with 304 handling. `POST /admin/bump[/<name>]` changes them. |
| `GET /marker/<n>[?size=]` | Body starts with `VOPNSENSE-TEST-RESP-<n>` (n = 1-9). Cacheable. Matched by `vop-test.rules`. |
| `POST /upload` | Consumes the request body (≤ 1 GiB) and returns its length and SHA-256. Send `VOPNSENSE-TEST-REQ-<n>` here. |
| `GET /eicar` | The EICAR antivirus test string, assembled at runtime from masked pieces. It is never stored literally in the repository. `no-store`. |
| `GET /healthz` | `ok` |
| `GET /admin/log?since=&path_prefix=&limit=` | Request log as JSON. Each entry has the peer address (`remote`), method, path, query, `Range`, conditional headers, cookie flag, `Via`/`X-Forwarded-For`, status, declared length, body bytes sent, outcome (`completed`/`aborted`/`in_progress`) and duration. Admin requests are not logged. `vop-loadgen` uses `Via` and `remote` to accept only deliveries made to the appliance. |
| `GET /admin/stats` | `{"last_id", "entries"}`. Pass `last_id` as `since` to see only later requests. |
| `POST /admin/reset` | Clears the log and validator state. |

### Administrative access

LAN clients reach the fixture listeners through the appliance, so they must not be able to reset or read the evidence log in the middle of a trial:

- `--admin-listen <addr>` serves `/admin/*` (and `/healthz`) on a separate plain-HTTP listener, and removes those routes from the fixture listeners (404 there). Requests on the admin listener are never logged.
- `--admin-token` (or `VOP_ORIGIN_ADMIN_TOKEN`) requires the header `x-vop-admin-token` on `/admin/*`. The comparison takes constant time.
- `serve` refuses to start if `/admin/*` would be reachable without a token on a non-loopback address. Fix that with a token or a loopback `--admin-listen`, or override it with `--insecure-open-admin`.

### First-byte delay of large objects

The strong `ETag` of `/obj` is the object's SHA-256, so the first request for an object waits for one pass over its bytes before the first byte is sent (roughly 1 s per GiB; 32 MiB objects are unaffected in practice). Digests are cached, and concurrent requests for the same object share one computation. `vop-loadgen`'s parallel `/hash` lookup therefore does not double the cost. A `GET /hash/<size>/<seed>` ahead of time precomputes very large objects.

"Bytes sent" counts body bytes handed to the connection. A response counts as `completed` once its whole body (or declared length) has been handed over. It counts as `aborted` if the client went away first.

### Content definition

The byte at offset `p` of object `(size, seed)` is byte `p mod 8` (little endian) of SplitMix64 word `p div 8`. The generator is keyed by the first 8 bytes of `SHA-256("vop-origin/v1/" || seed)`. The generator is counter based, so range requests are served without generating the preceding bytes. `vop-loadgen`'s hermetic test origin compiles the same source file (`http-origin/src/content.rs`).

## `suricata/vop-test.rules`

The rules alert on these benign marker strings:

- `VOPNSENSE-TEST-REQ-<n>` in `http.request_body` (SIDs 9900001-9900009)
- `VOPNSENSE-TEST-RESP-<n>` in `http.response_body` (SIDs 9900011-9900019)
- `VOPNSENSE-TEST-URI-<n>` in `http.uri` (SIDs 9900021-9900029)

The markers are single digits, so no marker is a prefix of another. In IPS mode the approved policy turns these alerts into drops, so the same file serves both modes.

The integration suite loads the rules into Suricata when it is installed. If Suricata is missing, the suite reports the tests as skipped.

A unit test in `http-origin/tests/origin.rs` checks:

- the syntax shape of every rule;
- that each SID is unique and inside the reserved range;
- that every marker `vop-origin` can emit has a rule.
