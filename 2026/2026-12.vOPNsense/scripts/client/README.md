<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42212797-ae38-445b-8394-5863683bc06b -->
# Client trust enrollment utility

`Install-vOPNsenseCA.ps1` installs, checks, reports and removes the vOPNsense
inspection CA in a client device's **system** trust store (spec CERT-003 to
CERT-005, design section 16.3). `Remove-vOPNsenseCA.ps1` is a companion that
runs the `Remove` action.

Only devices that the operator enrolls for HTTPS inspection need this utility.
**Direct-routed clients need no script, no certificate and no PowerShell.**

Installing the trust anchor is not the same as being enrolled. The operator
authorizes the device on the appliance. The trust probe at the end of
`Install` or `Verify` then proves that inspection works, and its verification
code is typed into the vOPNsense GUI to complete enrollment.

## Supported systems

| OS | PowerShell | Store | Authorization |
|---|---|---|---|
| Windows 10/11, Windows Server 2019+ | PowerShell 7.2 or later (Windows PowerShell 5.1 is not supported) | `Cert:\LocalMachine\Root` (Trusted Root Certification Authorities) | Run from an elevated PowerShell 7 ("Run as administrator") |
| Ubuntu 22.04+ and Debian family | PowerShell 7.2 or later | `/usr/local/share/ca-certificates/vopnsense-<fp16>.crt` + `update-ca-certificates` | `sudo` (prompted when needed) |
| macOS 13+ | PowerShell 7.2 or later | `/Library/Keychains/System.keychain` with an admin `trustRoot` setting | `sudo` (prompted when needed) |

Prerequisites: PowerShell 7 and, on Ubuntu/Debian, the `ca-certificates`
package (installed by default). The utility needs no network access except the
trust probe, and it never downloads packages or certificates.

## Before you start

1. Get the enrollment package (`vOPNsense-enrollment-<gen>-<fp8>.zip`) by USB
   or another trusted channel, or from the LAN enrollment page.
2. Compare its SHA-256 with the value on the vOPNsense administrator's screen:
   `Get-FileHash -Algorithm SHA256 vOPNsense-enrollment-*.zip`.
3. Extract it and read the CA fingerprint **from the administrator's screen**
   (not from the package or the download page). You pass it as
   `-ExpectedSha256`. The script refuses `Install`, `Verify` and `Remove` without
   it. Colons, spaces and letter case are ignored.

## Usage

```powershell
# Install (asks you to type YES, then for administrator rights), verify, probe
./Install-vOPNsenseCA.ps1 -Action Install -CertificatePath ./vOPNsense-CA-1.crt -ExpectedSha256 'AB:CD:...'

# Scripted install by a client administrator (no prompts; every sudo call uses -n on Linux/macOS)
./Install-vOPNsenseCA.ps1 -Action Install -CertificatePath ./vOPNsense-CA-1.cer -ExpectedSha256 ABCD... -NonInteractive -Consent

# Re-check trust and run the probe after the operator presses "Start verification"
./Install-vOPNsenseCA.ps1 -Action Verify -ExpectedSha256 ABCD...

# Read-only report of installed vOPNsense entries and probe reachability
./Install-vOPNsenseCA.ps1 -Action Status [-ExpectedSha256 ABCD...] [-SkipProbe]

# Remove exactly this fingerprint (other roots are never touched)
./Install-vOPNsenseCA.ps1 -Action Remove -ExpectedSha256 ABCD...
./Remove-vOPNsenseCA.ps1 -ExpectedSha256 ABCD...
```

Other parameters: `-ProbeHost <host[:port]>` (default
`enroll-probe.vopnsense.internal`) and `-SkipProbe`. With `-SkipProbe`, the trust
store is verified but enrollment is reported as **not confirmed**.

On Windows, `.ps1` files may be blocked by the execution policy. The script
never changes it. If needed, run
`pwsh -ExecutionPolicy Bypass -File .\Install-vOPNsenseCA.ps1 ...` for this one
invocation, after you have checked the script's SHA-256 against `SHA256SUMS`
and the GUI.

## What Install does

1. Reads the certificate (PEM `.crt` or DER `.cer`). It refuses PKCS#12/PFX
   files, any file with a `PRIVATE KEY`, files with several certificates, and
   malformed data.
2. Checks that the SHA-256 over the DER bytes equals `-ExpectedSha256`, that it
   is a CA (critical BasicConstraints `CA=TRUE`, KeyUsage `keyCertSign`), that
   it is self-signed (subject = issuer, an `X509Chain` with `CustomRootTrust`,
   and an explicit self-signature check), and that it is currently valid.
3. If the exact fingerprint is already trusted, it reports "already installed",
   changes nothing and goes on to the probe (idempotent).
4. Otherwise it shows the appliance identity, serial, validity, fingerprint,
   scope (system-wide trusted root) and the consequence ("This appliance will
   be able to decrypt HTTPS traffic from this device once the device is
   enrolled by the operator"), and requires `YES`.
5. It requests elevation, installs the certificate, and verifies the exact
   fingerprint in the store (on Ubuntu, both the file and the generated
   bundle; on macOS, the keychain entry and an admin `trustRoot` setting keyed
   by this certificate's SHA-1, read with `security trust-settings-export -d`.
   A trust setting on another certificate with the same name does not count).
6. If any step after a change fails, it removes **only what this run added**
   and reports it. Entries that existed before the run are never rolled back:
   an existing `vopnsense-<fp16>.crt` is kept (only the bundle is regenerated;
   a same-named file with other content is never overwritten), and a
   certificate that was already in the macOS keychain loses only the trust
   setting this run added (`security remove-trusted-cert -d`). If the rollback
   also fails, it prints a `PARTIAL CHANGE` line with the removal command.
7. The probe fetches `https://<ProbeHost>/probe?nonce=<random>` with normal
   certificate validation (never disabled), directly and not through a proxy.
   It requires the validated chain to end at the expected CA, HTTP 200, JSON
   `vop_probe=1` echoing the nonce, `inspected: true`, a `ca_fp` equal to the
   expected fingerprint, and an `X-Vop-Probe` header. It then prints
   `Verification code: XXXX-XXXX` for the operator. A direct connection to an
   origin server can't pass: the chain would end at a different root.

## Exit codes

| Code | Meaning |
|---|---|
| 0 | Success. For Install/Verify: trust verified and the probe passed (or `-SkipProbe`). |
| 1 | Unexpected failure, unsupported OS, or a store change that failed. Partial changes are rolled back and reported. Also returned by `Remove` when the fingerprint is only inside a multi-certificate file it must not delete. |
| 2 | Invalid input: missing or malformed `-ExpectedSha256`, fingerprint mismatch, tampered, malformed, expired, non-CA or private-key material. Nothing changed. |
| 3 | The store is OK but the probe failed: not enrolled yet, verification not started, or not routed through the appliance. |
| 4 | TLS validation of the probe failed (the system doesn't trust the presented chain). |
| 5 | Consent or elevation was refused. Nothing changed. |
| 6 | Fingerprint not found (`Remove`, `Verify`, or `Status` with `-ExpectedSha256`). |

A local log of install/verify/remove results (JSON lines, no secrets) is kept at
`%LOCALAPPDATA%\vOPNsense\enrollment.log` on Windows and
`$XDG_STATE_HOME/vopnsense/enrollment.log` (default
`~/.local/state/vopnsense/enrollment.log`) on Linux and macOS. `Status` writes
nothing.

## Application-specific trust stores

The script changes only the system trust store. It never changes browser
policies, proxy settings, TLS settings or execution policy.

- **Firefox on Windows and macOS**: set `security.enterprise_roots.enabled` to
  `true` (in `about:config` or by enterprise policy) to use the system roots.
- **Firefox and other NSS applications on Linux**: import the `.crt` in the
  application (Firefox: Settings > Privacy & Security > Certificates > View
  Certificates > Authorities > Import), or use `certutil` on the NSS database.
- Java, Node.js, Python `certifi` and some apps that pin certificates keep their
  own trust lists. Configure them separately or exclude them on the appliance;
  never turn off their validation.

Restart running browsers and applications after `Install` or `Remove` so they
reload the trust store. No reboot is needed.

## Removal and rotation

- `-Action Remove -ExpectedSha256 <fp>` removes only the entries with that
  SHA-256. On Windows it removes `Cert:\LocalMachine\Root\<thumbprint>`. On
  Ubuntu it deletes the matching file under `/usr/local/share/ca-certificates`
  and runs `update-ca-certificates --fresh`. A file is deleted only when every
  certificate in it has that SHA-256. A multi-certificate file that also holds
  other roots (for example a local corporate bundle) is never changed: the
  script reports "contained in multi-certificate file <path>; edit it
  manually" and exits 1. On macOS it first removes the admin trust setting
  (`security remove-trusted-cert -d`), then runs
  `security delete-certificate -Z <sha1> -t`. It then checks that the entries
  (and, on macOS, the trust setting) are gone.
- Removing the trust anchor here does **not** de-enroll the device on the
  appliance. De-enrolling or disabling the device on the appliance does
  **not** remove the trust anchor from the device. Do both when a device leaves.
- During a CA rotation, install and verify the new generation first. After the
  operator retires the old generation, remove the old one with its own
  fingerprint.
- If the operator reports the CA as compromised, remove it from every device at
  once.

## Tests

Pester 5+ tests live in `tests/`. They mock every store, elevation and
external-command operation and generate all certificates in memory at test
time. They never touch the real trust store. The real HTTPS probe is exercised
against a local TLS responder on 127.0.0.1. The trusted case runs in a child
`pwsh` process with `SSL_CERT_FILE` pointing to a temporary test CA (Linux).

```powershell
$c = New-PesterConfiguration
$c.Run.Path = 'scripts/client/tests'
$c.CodeCoverage.Enabled = $true
$c.CodeCoverage.Path = 'scripts/client/Install-vOPNsenseCA.ps1', 'scripts/client/Remove-vOPNsenseCA.ps1'
Invoke-Pester -Configuration $c
```
