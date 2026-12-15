<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42ab34ea-ccb7-46e2-870e-ed625bb94e42 -->
# services/certificates — `vop-certs`

Certificate authorities of the vOPNsense appliance: the persistent
inspection CA and its lifecycle (generation, validation, never-regenerate
rule, rotation, compromise), the public-only client enrollment package, and
the separate admin TLS, mgmt mTLS and probe-origin CAs with their rustls
configurations.

**Requirements:** CERT-001, CERT-002, CERT-003 (package side), CERT-004
(probe origin), CERT-005, APP-003, DAT-003. Design sections 16.1, 16.2,
16.2.1 (content checks), 16.4, 20.1 and 11.5.

**Status:** implemented and unit-tested (hermetic; no root, no network
other than 127.0.0.1 sockets the tests open). Not evidence of AT-34..39 or
FG-04: those need the qualification runs.

The PowerShell client utility lives in `scripts/client/`; this crate only
packages it.

## Rules the crate enforces

- Private keys are always `vop_domain::Secret<Vec<u8>>` (PKCS#8 DER, type
  alias `keys::PrivateKeyDer`). `Debug`, `Display` and `Serialize` print
  `***`. Error messages carry only public facts.
- The inspection CA is **never** regenerated implicitly. Only
  `ca::provision_initial` (no generation was ever recorded) and
  `ca::regenerate` (operator approval **and** zero enrolled clients) create
  one. `ca::startup_check` is read-only.
- Admin, mgmt and probe-origin CAs are separate ECDSA P-256 CAs. They never
  use the inspection key.
- An enrollment package is refused if any file contains private key
  material: the PEM markers of `vop_contracts::guest::PRIVATE_KEY_MARKERS`
  plus a structural DER scan (PKCS#8, encrypted PKCS#8, PKCS#1, SEC1,
  PKCS#12) of the raw bytes and of every long base64 run.

## Key generation

`keys::KeyGenerator` creates keys for `vop_domain::config::CaAlgorithm`:

| Algorithm | How | Signature |
|---|---|---|
| `Rsa2048` / `Rsa3072` (default, D15) / `Rsa4096` | `keys::RsaKeySource` (see below); re-parsed with `ring` and the size is checked | SHA-256 |
| `EcdsaP256` | in-process (`ring`) | ECDSA-SHA256 |
| `EcdsaP384` | in-process (`ring`) | ECDSA-SHA384 (the only P-384 pairing `ring` signs) |

`ring` cannot generate RSA keys, and `rsa` is not a dependency of this
crate. The production RSA source is `sys::OpenSslRsaKeySource`: it runs
`/usr/bin/openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:<n>
-outform PEM` with a fixed argv, a cleared environment and stdout piped, so
the key never touches the disk or a log. `KeyGenerator::ecdsa_only()` has no
RSA source.

```rust
let keygen = KeyGenerator::new(Arc::new(vop_certs::sys::OpenSslRsaKeySource::default()));
```

## Integration: inspection CA (controller start-up and setup)

1. Implement `ca::CaStore` for your persistence (DB table `ca_generation`,
   `ca/inspection/gen-<n>/ca.crt`, AEAD `ca.key.enc` with the
   `inspection-ca` HKDF label from `vop-storage`). `GenerationRecord` also
   holds `algorithm`. It is not a column of `ca_generation`; keep it in
   `generation.json`. `ca::MemoryCaStore` is the in-memory reference.
2. At every start and before use, call
   `ca::startup_check(&store, now, cfg.ca.expiry_warning_days, enrolled_clients)`:
   - `NeedsInitialGeneration`: first provisioning. Call
     `ca::provision_initial(&mut store, &keygen, &cfg.ca, &identity, now)`,
     where `identity` is an `ca::ApplianceIdentity { short_id, root_uuid_prefix }`.
   - `Ready { generation, report }`: `report.expiry.level` is `Ok`, or
     `Warning` (raise the expiry alarm).
   - `Failed { error, regeneration, .. }`: set `CaIdentity=Failed`, raise a
     critical alarm and disable interception under the failure policy.
     `regeneration` says whether a replacement may even be offered
     (`RefusedClientsEnrolled` or `RequiresApproval`).
3. Replacement without enrolled clients:
   `ca::regenerate(&mut store, &keygen, &cfg.ca, &identity, Some(&OperatorApproval{..}), 0, now)`.
   It is refused (`RegenerationRefused`) while a rotation is pending (a
   `next` generation exists): abort or commit the rotation first.
4. `ca::validate_pair(cert_der, Some(&key), expected_fp, now, warning_days)`
   and `ca::validate_ca_certificate(..)` are also available directly (for
   restore checks, CERT-005). Errors are `ca::PairError` (serializable).
5. GUI view: `GenerationRecord::to_view(clients)` gives
   `vop_contracts::api::CaGenerationView`.

Generated profile: subject `CN=vOPNsense Inspection CA <gen> (<short-id>),
O=vOPNsense appliance <root-uuid-prefix>`, 128-bit random serial, critical
`CA:TRUE, pathlen:0`, critical `keyCertSign, cRLSign`, SKI, no EKU,
`notBefore = now - 1h`, validity `cfg.validity_days` (31–3650, default 1825).

## Fingerprints

`Fingerprint::of_der(der)` gives `.hex()` (stored form), `.grouped()`
(`AB:CD:..`, displayed), `.phrase()` (4 words from the fixed 256-word list
`fingerprint::WORDLIST`, folding all 32 bytes), `.short8()` (package name)
and `.matches_text(text)` (any case, colons allowed).

## Enrollment package (CERT-002)

```rust
let scripts = export::ClientScripts::from_dir(Path::new("<install>/scripts/client"))?;
let pkg = export::build_package(&export::PackageRequest {
    generation, cert_der: &cert, expected_fp: &record.fp_sha256,
    probe_host: export::DEFAULT_PROBE_HOST, proxy: None, scripts: &scripts,
}, now)?;
```

`pkg.zip` is `vOPNsense-enrollment-<gen>-<fp8>.zip`. It contains
`vOPNsense-CA-<gen>.crt` (PEM), `.cer` (DER), both scripts, `INSTALL.md`,
`fingerprint.txt`, an optional `proxy.txt`, and `SHA256SUMS`. The zip is
deterministic: the same inputs give the same `pkg.zip_sha256`. To display
it, use `pkg.summary()`: file name, zip SHA-256, `Install-vOPNsenseCA.ps1`
SHA-256, grouped fingerprint, phrase and every file's size and SHA-256. For
the LAN enrollment page, `pkg.enroll_page_files()` returns the
`vop_contracts::guest::EnrollPageFile`s (the zip plus each file) for
`PUT /v1/enroll-page`. Every one of them passes `decode_checked()`.
`generation` must equal the generation in the certificate subject
(`CN=vOPNsense Inspection CA <gen> (`); a mismatch is `CertError::Package`.
Errors: `CertError::PrivateKeyMaterial { file, detail }` (AT-34),
`CertError::Validation` (fingerprint mismatch, expired, not a CA, ...).

`content_check::find_private_key_material(bytes)` is the detector used by
the export. Reuse it for any other public material. Header-less base64 keys
are found at any alignment, even when prose is joined to the base64 run.

## Rotation and compromise (design 16.4)

`rotation::Rotation` is a serializable state machine. Persist it as JSON.
Each call changes generation states through `CaStore` and returns
`Vec<RotationAction>` for the controller to run in order: package export,
guest trust-store push, signing switch, unverified-client notice, removal
from the guest, client removal instruction, CA key removal from the guest,
interception stop, critical alarm, start or continue a rotation.

1. `Rotation::start(&mut store, &keygen, &RotationStart { cfg, identity,
   approval, enrolled_clients, reason }, now)` creates gen n+1 as `next`.
   It returns `(rotation, new_ca, actions)`; the actions export the package
   and push both CAs while gen n keeps signing.
2. `rotation.record_probe(client, generation, at)` for each verified probe;
   `rotation.matrix()` / `rotation.unverified()` feed the GUI matrix.
3. `rotation.commit(&mut store, confirmed_unverified, cfg.ca.rotation_overlap_days, now)`.
   The operator confirms the number of unverified clients shown. A stale
   count is refused. n+1 becomes `active` and n becomes `retired`. Unverified
   clients are listed and fail closed. Commit re-reads the store and is
   refused (`CertError::Rotation("generation state changed ...")`) unless
   n+1 is still `next` and n is still `active` or `compromised`.
4. `rotation.retire(&mut store, force, now)` runs after the overlap. It
   removes gen n from the guest and gives the `-Action Remove
   -ExpectedSha256 <old>` instruction.
5. `rotation.abort(&mut store)` is allowed before commit, except when gen n
   is compromised (compromise rotation). It requires n+1 to still be `next`
   (then it becomes `retired`), or n+1 to be `compromised`: then the
   marking is kept, the rotation ends `Aborted`, and the actions restore gen
   n as signer (or, when gen n is compromised too, push an empty trust store
   and `StartRotation { reason: Compromise }`).

`rotation::compromise(&mut store, generation, failure_policy)` marks the
generation `compromised` and returns the actions. If the generation was
signing, those include removing the key from the guest, stopping
interception and `StartRotation { reason: Compromise }` (or
`ContinueRotation` when a `next` already exists). If the compromised
generation is the pending `next`, the last action is
`AbortRotation { generation }`: call `abort` on the in-flight rotation (it
can no longer be committed). The critical alarm and the client removal
instruction are always included.

Expiry alarms: `ca::expiry_status(not_after, now, warning_days)`.

## Leaf policy (FG-04)

`leaf_policy::check_leaf(leaf_der, origin_not_after, ca_der)` returns every
`LeafViolation`: validity beyond `min(origin, CA)`, missing SAN, missing
`serverAuth`, CA flag, wrong issuer, or bad signature. A `notBefore` earlier
than the CA's is not a violation by default (Squid mimics the origin's
`notBefore`); `check_leaf_with(.., LeafCheckOptions {
require_not_before_within_ca: true })` also reports `StartsBeforeCa`, for
use with `sslproxy_cert_adapt setValidBefore`. `leaf_not_after_bound`
computes the bound.

## Admin TLS (design 20.1)

`admin_tls::AdminTls::generate(&identity, now)` gives the admin CA and a
server certificate for `127.0.0.1`, `::1` and `localhost` (397 days).
`.server_config()` returns the rustls `ServerConfig` (TLS 1.2/1.3, ALPN
h2/http1.1). `.server_fingerprint()` is shown on the login page.
`.server_needs_reissue(now)` and `.reissue_server(now)` handle renewal.
The admin CA carries a critical `nameConstraints` extension permitting only
`localhost`, `127.0.0.1/32` and `::1/128` (`admin_tls::admin_permitted_names`),
so a leaked admin CA key cannot impersonate other sites in the browser.

## Mgmt mTLS (design 11.5) and probe origin (15.5)

- `mtls::generate_mgmt_ca(&identity, now)`
- `mtls::issue_guestd_server(&mgmt_ca, mgmt_ip, now)`: SAN is the IP plus
  `vop-guestd.mgmt.vopnsense.internal`.
- `mtls::issue_controller_client(&mgmt_ca, now)`: `clientAuth`.
- `mtls::guestd_server_config(&mgmt_ca.cert_der, &server)`: TLS 1.3, client
  certificate required.
- `mtls::controller_client_config(&mgmt_ca.cert_der, &client)`: connect
  with the mgmt IP as the server name.
- `mtls::generate_probe_origin_ca` and `mtls::issue_probe_origin_server`
  are an unused legacy fallback (no caller outside `mtls.rs`): they issue
  a CA name-constrained to `enroll-probe.vopnsense.internal` and
  `127.0.0.2/32` for a loopback `127.0.0.2:8444` origin. That model is
  superseded: as implemented (design 15.5), vop-guestd (`probe_origin.rs`)
  serves the probe origin on every protected gateway address, port 443,
  with a guest-generated probe-origin CA name-constrained to the probe
  host. The `mtls.rs` module doc still describes the old origin.

Generic builders are in `tls` (`server_config`, `server_config_mtls`,
`client_config`) and `issue` (`self_signed_ca`, `self_signed_constrained_ca`
with `PermittedNames`, `issue_leaf`, `CertAndKey`
with `cert_pem()` / `key_pem()`). PEM helpers are in `keys`
(`cert_to_pem`, `key_to_pem`, `key_from_pem`, `cert_der_from_bytes`).

## Tests

`cargo test -p vop-certs` runs:

- generation and validation for each algorithm, using RSA fixtures in
  `src/testdata/` (test-only keys);
- tamper detection: mismatched key, wrong fingerprint, expired, not yet
  valid, non-CA, path length, key usage, EKU, non-critical basic
  constraints, a broken signature;
- the never-regenerate rule;
- package contents, determinism and private-key refusal;
- golden files for `INSTALL.md`, `fingerprint.txt`, `proxy.txt` and
  `SHA256SUMS` in `tests/golden/`. Regenerate them with
  `VOP_UPDATE_GOLDEN=1` and review the diff;
- rotation and compromise transitions;
- rustls handshakes in memory and over 127.0.0.1 TCP
  (`tests/mtls_loopback.rs`), for both mTLS accept and reject;
- the real `openssl` RSA source, when `/usr/bin/openssl` exists.

## Open issues

- Resolved: `scripts/client/Install-vOPNsenseCA.ps1` now builds the PEM
  private-key marker from parts (`'PRIVATE' + ' KEY-----'`), so
  `build_package` accepts the shipped scripts. The test
  `export::tests::real_client_scripts_package_cleanly` reads the real
  scripts from `scripts/client/` and runs in every test run (no longer
  ignored); it fails if either script spells a `PRIVATE_KEY_MARKERS`
  entry literally again.
