<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 4249e11b-3b3b-4be5-90c4-9d74a0256b0e -->
# vOPNsense — client enrollment

Enrollment puts a client device under HTTPS inspection (TLS decryption,
payload IDS, antivirus, cache). Normative sources: spec PRX-003, PRX-006,
PRX-007, CERT-002–CERT-006; design sections 15.3–15.7 and 16.2–16.4,
operator decisions D13, D14 and D19.

> **Scope.** The client qualification matrix AT-34–AT-39 covers Windows,
> Ubuntu and macOS. Automated browser checks do not substitute for tests
> on each physical client and in each application.

## 1. Direct routing is the default

A device that is not enrolled is **direct-routed**. It needs no script, no
certificate, no proxy setting and no agent. Its traffic is routed and
firewalled, and covered by network IDS/IPS. It is never intercepted, cached or
QUIC-blocked, and never treated as degraded (PRX-006). Use direct routing for
devices that cannot or should not trust the inspection CA: TVs, consoles,
phones with pinned apps, guests.

A direct-routed device that tries the explicit proxy port gets `403`. The
attempt is logged as a `DirectRouting` event. Its routed traffic is
unaffected.

## 2. Enrollment states

```text
pending ──(operator authorizes device/binding)──► authorized_unverified
authorized_unverified ──(probe armed; client installs CA, runs probe; operator types code)──► active
active ──(3 TLS trust failures in 5 min)──► active + trust_failed   (still intercepted: connections fail, alarm)
active ──(operator de-enrolls)──► direct   (reason recorded; its intercepted sessions are killed)
any ──(operator disables)──► disabled      (direct-routed, explicit proxy denied)
```

Two facts are independent of each other:

- **Installing the CA is not enrollment.** Only the operator's authorization
  plus a verified probe makes a device `active`.
- **De-enrolling does not remove the CA from the device.** Run the removal on
  the client (Section 6).

**Identity binding (D13).** The binding is a reserved IPv4 address, the MAC,
the DHCPv6 DUID and the SLAAC addresses learned by NDP on the bound VLAN.
Address conflicts are detected and raise an alarm. A MAC/IP binding can be
spoofed by a device on the same segment. The GUI states the binding strength.
For stronger separation, put enrolled devices on a managed network
(Configuration ▸ Clients & Enrollment, "Managed networks").

## 3. Operator workflow

1. **Approve the exclusion policy first** (Configuration ▸ Inspection &
   Exclusions). No interception happens before it is approved (PRX-005).
2. **Export the enrollment package** (Configuration ▸ CA ▸ "Export
   enrollment package"), or enable the LAN download page (Section 5).
   The package `vOPNsense-enrollment-<gen>-<fp8>.zip` contains:
   - `vOPNsense-CA-<gen>.crt` (PEM) and `.cer` (DER);
   - `Install-vOPNsenseCA.ps1` and `Remove-vOPNsenseCA.ps1`;
   - `INSTALL.md` and `fingerprint.txt`;
   - an optional `proxy.txt` (explicit proxy host and port, default 3128);
   - `SHA256SUMS`.

   It never contains a private key: every file is checked, and the package is
   refused if any key material is found. The GUI shows:
   - the CA fingerprint, in grouped hex and as a 4-word checksum phrase for
     reading aloud;
   - the SHA-256 of the zip;
   - the SHA-256 of `Install-vOPNsenseCA.ps1`.

   These values on **your screen** are the trust anchor. Pass them to the
   client administrator over a channel you trust, such as reading them
   aloud, never inside the package.
3. **Authorize the device** in **Proxy ▸ Clients ▸ LAN DHCP clients**. Match
   the network, MAC and IPv4 address to each device you intend to enroll.
   Device names are self-reported. Check the boxes and choose **Authorize
   selected**. The table refreshes every 30 seconds and lists active DHCPv4
   leases on the LAN and its VLANs. Discovery alone grants no permissions.

   - For **Reservation needed**, finish any pending configuration edits
     first. Review and apply the proposed reservations together. On the
     default Dnsmasq network the devices keep their current addresses.
     Managed networks and existing matching reservations skip this step.
   - If a lease has moved or expired, refresh and select again. A conflict
     prevents authorization of the whole selection. Reservations already
     applied remain in the network configuration.
   - For a device outside this list, use **Authorize client** to enter
     the identity, reservation or managed network, and optional DUID manually.

   Each authorized device appears under **Configured clients** as
   `authorized_unverified`. Traffic stays direct until the device passes
   the trust check. Repeat the following steps for each device.
4. **Install the public CA with the device owner's consent.** In **Proxy ▸
   Clients ▸ Set up a device**, share the setup URL with the device. Compare
   the certificate's SHA-256 fingerprint against the administrator's screen
   over a separate trusted channel. Select the operating system on the LAN
   page. Ubuntu users can follow the native steps without PowerShell.
   For the desktop utility, verify the ZIP digest now and run the installer
   after arming the probe instead (Section 4).
5. **Arm the probe** (Proxy ▸ Clients ▸ "Arm probe"). The controller
   generates a 128-bit nonce. The guest then redirects **only** this client's
   connections to `enroll-probe.vopnsense.internal:443` through Squid, for
   at most 15 minutes. Its other traffic stays direct.
6. On that device, choose **Open browser check** and **Check this browser**.
   Use the LAN DNS service and allow JavaScript for the HTTPS check.
   **Stop on any certificate warning.** Never bypass it. If the browser
   does not use the system trust store, check that browser's CA settings.
   Reopen the browser after installing the CA if needed. The browser or
   the desktop utility displays a code in the form `XXXX-XXXX`.
7. **Type the code** (Proxy ▸ Clients ▸ "Verify code"). The controller
   recomputes the HMAC from its own nonce, the client's nonce, the client
   address and the active CA fingerprint, and compares in constant time. It
   also checks that the address belongs to this client. On success the client
   becomes `active`, and its addresses enter `vop_enrolled4/6`. A direct
   connection to some origin cannot produce a valid code: the probe host
   exists only in appliance DNS, and the HMAC key is known only to the
   controller and `vop-icapd`.

The browser check demonstrates that this browser reached the inspection
service over HTTPS. It cannot detect a warning bypass or attest to other
applications' trust stores. Verification applies interception to **the
device**, so check its essential apps before relying on this setup.
A pinned application can still reject the proxy.

**Trust failures.** After 3 TLS handshake failures from an enrolled client
within 5 minutes, the client is marked `trust_failed` and an alarm is raised
with the corrective step: re-run `-Action Verify`, or de-enroll. The client
stays intercepted, so its connections fail rather than bypass inspection. It
is never downgraded silently.

**De-enroll or disable** (Proxy ▸ Clients). Either action takes effect on new
connections at once. Existing intercepted sessions are killed
(`squidclient mgr:active_requests`, then `pfctl -k`). The GUI reminds you
that the device's trust anchor must be removed on the device.

## 4. Windows, Ubuntu and macOS: the PowerShell utility

The utility is `Install-vOPNsenseCA.ps1`, with the companion
`Remove-vOPNsenseCA.ps1`. Full reference: [`scripts/client/README.md`](../scripts/client/README.md).

| OS | Runtime | Store | Authorization |
|---|---|---|---|
| Windows 10/11, Server 2019+ | PowerShell 7.2+ (5.1 not supported) | `Cert:\LocalMachine\Root` | elevated PowerShell 7 |
| Ubuntu 22.04+ / Debian family | PowerShell 7.2+ | `/usr/local/share/ca-certificates/vopnsense-<fp16>.crt` + `update-ca-certificates` | `sudo` |
| macOS 13+ | PowerShell 7.2+ | System keychain, admin `trustRoot` | `sudo` |

Before running it:

1. Check the zip against the administrator's screen:
   `Get-FileHash -Algorithm SHA256 vOPNsense-enrollment-*.zip`.
2. Extract the zip.
3. Take the fingerprint for `-ExpectedSha256` from the administrator's
   screen, never from the package. The script refuses to run without it.
   Colons, spaces and case are ignored.

```powershell
# Install: validates, shows identity and consequence, asks for YES, installs, verifies the store, runs the probe
./Install-vOPNsenseCA.ps1 -Action Install -CertificatePath ./vOPNsense-CA-1.crt -ExpectedSha256 'AB:CD:...'

# Scripted install by a client administrator (no prompts)
./Install-vOPNsenseCA.ps1 -Action Install -CertificatePath ./vOPNsense-CA-1.cer -ExpectedSha256 ABCD... -NonInteractive -Consent

# Re-verify and run the probe (after the operator armed it)
./Install-vOPNsenseCA.ps1 -Action Verify -ExpectedSha256 ABCD...

# Read-only report
./Install-vOPNsenseCA.ps1 -Action Status [-ExpectedSha256 ABCD...] [-SkipProbe]
```

Other options are `-ProbeHost <host[:port]>` and `-SkipProbe`. With
`-SkipProbe`, enrollment is reported as **not confirmed**. On Windows, if the
execution policy blocks the script, first verify its SHA-256 against
`SHA256SUMS` and the GUI, then run it for this one invocation with
`pwsh -ExecutionPolicy Bypass -File .\Install-vOPNsenseCA.ps1 ...`. The script
never changes the execution policy.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | success |
| 1 | unexpected failure, or a store change failed (partial changes are rolled back and reported) |
| 2 | invalid input, fingerprint mismatch, or a tampered, expired, non-CA or private-key file (nothing changed) |
| 3 | the store is OK but the probe failed: not armed, not enrolled yet, or not routed through the appliance |
| 4 | TLS validation of the probe failed |
| 5 | consent or elevation refused (nothing changed) |
| 6 | fingerprint not found |

**Application trust stores.** The utility changes only the system trust
store. For other trust stores:

- Firefox: enable `security.enterprise_roots.enabled` (Windows, macOS), or
  import the certificate into the NSS database (Linux).
- Java, Node.js, Python `certifi` and pinned apps keep their own trust lists.
  Configure them, or exclude their destinations on the appliance. Never
  turn off their validation.

Restart browsers after Install or Remove. No reboot is needed.

## 5. LAN device setup and optional PAC

Choose **Configuration ▸ Clients & Enrollment ▸ Enable download page**,
select the protected networks and apply the plan. The page is off by default.
The default time limit is 24 hours. Clear **Disable download page after (h)**
to keep the page available until explicitly disabled. To turn it off, use
**Disable download page** and apply the change.

When the VM confirms its listeners, **Proxy ▸ Clients ▸ Set up a device**
shows the addresses and independent SHA-256 values. Use the gateway address
for the device's LAN, for example `http://10.10.10.1:8089/enroll/`.
The name `enroll.vopnsense.internal` requires appliance DNS. For an existing
VM without guided setup, use **Update guest tools and restart** during a
maintenance window.

The page serves public certificates, desktop packages and instructions for
Linux, Windows, macOS, iOS, Android and other systems. Opening it or fetching
a file never authorizes a client. There are no administrative actions.
The listener binds only to selected protected gateway addresses. Use an
independent trusted channel to confirm the certificate, download checksums
and any privileged commands. The initial page uses plain HTTP and anyone
able to modify LAN traffic could replace its instructions or downloads.

**Proxy and cache.** Verified clients automatically use transparent
inspection and caching for eligible requests. A cache hit depends on the
object and HTTP caching rules. If an application requires an explicit proxy
and the administrator has enabled one, enter the **PAC URL** in its automatic
proxy configuration setting **after verification**. An example is
`http://10.10.10.1:8089/enroll/proxy.pac`. The file sends ordinary web
requests to this gateway's configured proxy and leaves local destinations
and the trust probe direct. It grants no permission to use the proxy.
Use this HTTP file only on a trusted LAN. Remove the setting before leaving
that network or disabling the page. No automatic proxy discovery is required.

## 6. Removal

```powershell
./Install-vOPNsenseCA.ps1 -Action Remove -ExpectedSha256 ABCD...
./Remove-vOPNsenseCA.ps1 -ExpectedSha256 ABCD...
```

The removal deletes only the entries with exactly that SHA-256 and then
verifies that they are gone. Other roots are never touched.

- **Windows:** removes `Cert:\LocalMachine\Root\<thumbprint>`.
- **Ubuntu:** deletes the matching file and runs
  `update-ca-certificates --fresh`. A file that also holds other certificates
  is never modified; the script reports it and exits 1.
- **macOS:** removes the trust setting, then the keychain entry.

Remove the CA whenever any of the following happens:

- the device leaves inspection, together with de-enrolling it on the
  appliance;
- a retired generation after a rotation (use the old fingerprint);
- **at once on every device** when the CA is marked compromised
  ([recovery.md](recovery.md#6-ca-expiry-rotation-and-compromise)).

## 7. Manual steps for other platforms

The utility supports Windows, Ubuntu/Debian and macOS. On other platforms,
and where PowerShell is unavailable, the steps below are possible. They are
**not covered by the utility or by qualification** (the spec's client matrix
is Windows, Ubuntu and macOS). Always compare the SHA-256 fingerprint of the
certificate with the administrator's screen before trusting it.

**macOS without PowerShell.** Open the `.cer` in Keychain Access, add it to
the **System** keychain, open the certificate, set "When using this
certificate" to **Always Trust**, and authenticate. Or run:

```bash
shasum -a 256 vOPNsense-CA-1.cer     # compare with the administrator's screen
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain vOPNsense-CA-1.crt
```

**Linux distributions outside the Debian family.** Use the distribution's
system trust mechanism. On Fedora/RHEL, for example:

```bash
sudo cp vOPNsense-CA-1.crt /etc/pki/ca-trust/source/anchors/ && sudo update-ca-trust
```

On Arch, use `sudo trust anchor vOPNsense-CA-1.crt`.

**The trust probe without PowerShell** (Linux/macOS with `curl` and
`openssl`). The verification code is the first 8 hex characters of the
`X-Vop-Probe` response header, in upper case and formatted `XXXX-XXXX`.
Certificate validation must stay on, so never use `-k`:

```bash
nonce=$(openssl rand -hex 16)
curl -sS --noproxy '*' -D - -o /dev/null "https://enroll-probe.vopnsense.internal/probe?nonce=${nonce}" | grep -i '^x-vop-probe:'
```

This checks less than the utility does. The utility also checks that the
validated chain ends at the expected CA, and that the JSON body echoes the
nonce with `inspected: true` and the expected `ca_fp`.

**iOS / iPadOS.** Transfer the `.cer` (AirDrop, Mail, MDM), install the
profile in Settings ▸ General ▸ VPN & Device Management, then enable full
trust in Settings ▸ General ▸ About ▸ Certificate Trust Settings.

**Android.** Settings ▸ Security ▸ Encryption & credentials ▸ Install a
certificate ▸ CA certificate. Apps targeting Android 7 or later may ignore
user-installed CAs unless they opt in. Test each essential application.

Use the browser check in Section 3 on phones and tablets. Leave the device
direct-routed if it cannot complete the check safely or essential applications
cannot work with inspection. See [Apple's certificate trust instructions](https://support.apple.com/en-us/102390)
and [Android's application trust changes](https://developer.android.com/about/versions/nougat/android-7.0).
