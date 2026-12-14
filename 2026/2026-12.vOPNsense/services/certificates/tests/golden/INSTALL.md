# vOPNsense inspection CA — client enrollment (generation 2)

This package contains only **public** certificate material and the client
utility. It never contains a private key.

## 1. Verify before you trust

Compare these values with the **vOPNsense administrator's screen** (both
GUIs show them under Configuration ▸ Certificates). Do not rely on this file
alone: a fingerprint supplied by the same channel as the certificate is not
proof of authenticity.

| Field | Value |
|---|---|
| Subject | CN=vOPNsense Inspection CA 2 (a1b2c3), O=vOPNsense appliance 0f3c9a2e |
| Serial number | 5d2c7a0e9b41f3c8a6d1e0b2c4f6a8e0 |
| Valid from (UTC) | 2026-12-13T09:00:00Z |
| Valid until (UTC) | 2031-12-12T10:00:00Z |
| SHA-256 fingerprint | `DD:56:DE:41:37:95:1D:9C:92:68:1B:03:41:6E:C1:5F:88:6B:44:82:A2:7E:3A:51:7D:32:F0:85:24:4C:BE:5D` |
| Checksum phrase | crystal orchid broom kiwi |
| Trust probe host | enroll-probe.vopnsense.internal |

If you downloaded this package, first check the SHA-256 of the whole zip
against the value on the administrator's screen:

```powershell
Get-FileHash -Algorithm SHA256 vOPNsense-enrollment-2-dd56de41.zip
```

`SHA256SUMS` lists the SHA-256 of every file in the package, including
`Install-vOPNsenseCA.ps1`; the administrator's screen shows the same values.

## 2. Install (PowerShell 7.2 or later)

The utility validates the certificate, shows the appliance identity and the
consequence of trusting it, asks for consent, installs it in the system
trust store, verifies the exact fingerprint in the store and runs the
controlled trust probe. `-ExpectedSha256` is mandatory; type it from the
administrator's screen.

### Windows

Run from an **elevated** PowerShell 7 session:

```powershell
pwsh -File .\Install-vOPNsenseCA.ps1 -Action Install -CertificatePath .\vOPNsense-CA-2.crt -ExpectedSha256 dd56de4137951d9c92681b03416ec15f886b4482a27e3a517d32f085244cbe5d
```

The certificate is imported into `Cert:\LocalMachine\Root`.

### Ubuntu / Debian

```bash
pwsh -File ./Install-vOPNsenseCA.ps1 -Action Install -CertificatePath ./vOPNsense-CA-2.crt -ExpectedSha256 dd56de4137951d9c92681b03416ec15f886b4482a27e3a517d32f085244cbe5d
```

The utility uses `sudo install` into `/usr/local/share/ca-certificates/` and
`sudo update-ca-certificates`; `sudo` asks for your password if needed.

### macOS

```bash
pwsh -File ./Install-vOPNsenseCA.ps1 -Action Install -CertificatePath ./vOPNsense-CA-2.crt -ExpectedSha256 dd56de4137951d9c92681b03416ec15f886b4482a27e3a517d32f085244cbe5d
```

The utility uses `sudo security add-trusted-cert` on the System keychain.

### Result

On success the utility prints `Verification code: XXXX-XXXX`. Give this code
to the vOPNsense operator, who types it into the GUI to complete the
enrollment. A trust-store import alone is **not** a complete enrollment.

Firefox uses its own trust store: enable `security.enterprise_roots.enabled`
(Windows, macOS) or import the certificate into the NSS database (Linux).
The utility reports this but does not change browser settings.

## 3. Verify, status and removal

```powershell
pwsh -File ./Install-vOPNsenseCA.ps1 -Action Verify -ExpectedSha256 dd56de4137951d9c92681b03416ec15f886b4482a27e3a517d32f085244cbe5d
pwsh -File ./Install-vOPNsenseCA.ps1 -Action Status -ExpectedSha256 dd56de4137951d9c92681b03416ec15f886b4482a27e3a517d32f085244cbe5d
pwsh -File ./Remove-vOPNsenseCA.ps1 -ExpectedSha256 dd56de4137951d9c92681b03416ec15f886b4482a27e3a517d32f085244cbe5d
```

Removal deletes only trust entries whose SHA-256 equals the given value;
other trusted roots are never touched. Disabling the device on the appliance
does **not** remove this certificate from the device: run the removal above.

## 4. Explicit proxy (optional)

After enrollment, applications that support an explicit proxy may use
`192.168.1.1:3128` (see `proxy.txt`). Transparent interception needs no client setting.

## Files

- `vOPNsense-CA-2.crt` — CA certificate (PEM)
- `vOPNsense-CA-2.cer` — CA certificate (DER)
- `Install-vOPNsenseCA.ps1`, `Remove-vOPNsenseCA.ps1` — client utility
- `fingerprint.txt` — the values of section 1
- `SHA256SUMS` — SHA-256 of every file
