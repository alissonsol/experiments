<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42fcfe5a-3ad3-4185-b3fd-bc619f6de6f8 -->
# vOPNsense — failure behavior and recovery

This page describes how the appliance behaves when something fails, and how
you get back to a known state. Normative sources: spec FAIL-001–006,
NET-010, DAT-004, CERT-005; design sections 5.1, 5.4, 13 and 16.4. The
implementation is `services/recovery` (`vop-recovery`), the controller's
lifecycle area, `services/network` (fallback rendering, capture and restore)
and `services/privileged` (fallback execution).

> **Status.** The policies below are implemented and tested against fakes and
> the real privileged helper in hermetic scenarios. They have **not** been
> measured on hardware. The 60 s fail-open and 120 s restore objectives
> (AT-25–AT-28, FG-06) are unverified.

## 1. Failure classes

A security denial is **never** a failure. A blocked object, a failed
single-object scan, a malware block or an IPS drop never changes the
appliance state or triggers a failure policy (FAIL-002, SEC-005).

| Failure | Class | What happens |
|---|---|---|
| GUI, controller, telemetry or guest agent only | GuiControlTelemetry | Reported only; forwarding continues. |
| Squid `cache_dir` error | Cache | Cache admission off; proxied traffic continues with all inspection on. |
| Squid, `vop-icapd`, c-icap, clamd or payload Suricata down (confirmed by 2 consecutive reports) | ProxyInspection | Failure policy for in-guest inspection outages (Section 2). |
| Network Suricata down in **IPS** mode | IdsIps | Failure policy. In IDS mode it is only a degraded alert. |
| pf disabled or routing fault in the guest (5 missed ARP/ND probes while the VM runs) | FirewallRouting | Failure policy (no restart). |
| VM failure (libvirt event, or 3 missed 1 s heartbeats with the VM not running) | Vm | Failure policy, plus restart through the limiter. |
| Physical carrier loss | LinkLoss | Reported; never a fallback. |
| Runtime root missing, unwritable or full | RuntimeStorage | Critical alarm; configuration changes blocked; never re-created automatically (design 5.1). |

The VM is restarted with its links **down**, at most 3 times in 10 minutes
(VM-005). After that the state is `Error`. The selected policy stays in
force until an operator intervenes (Configuration ▸ VM & Resources).

## 2. Failure policy: fail-closed vs fail-open

Select the policy in Configuration ▸ Failure behavior or in the setup
wizard. **Fail-closed is the default.** Selecting fail-open requires
acknowledging two disclosures and typing `FAIL OPEN`:

- the absent protections;
- the explicit proxy is unavailable during fail-open (Q89-A).

The header badge is red for fail-closed and amber for fail-open, and is
marked ACTIVE while the policy is in force. Entry and exit events record the
exact protections that were absent.

Direct-routed (non-enrolled) clients are never affected by an *inspection*
outage. They are outside the mandatory inspection scope.

| Situation | Fail-closed | Fail-open |
|---|---|---|
| Inspection service outage (VM alive) | Enrolled clients' addresses go into `vop_inspect_down4/6`; a pre-installed block rule takes effect at once and their pf states are killed. Enrolled clients cannot forward at all. | `vop_enrolled4/6` are emptied, so enrolled clients route directly, and they are listed in `vop_failopen`. Absent: TLS inspection, payload IDS, antivirus, cache. |
| Network Suricata down in IPS mode | Protected prefixes (and enrolled clients) go into `vop_inspect_down4/6`. If no IPv6 prefix is known yet, all IPv6 is blocked (`::/0`). | Reported; absent: network IDS. |
| VM failure | Links cut, boot guard and route guard on, and the helper verifies that the host does not forward. **Nothing forwards.** | Host fail-open fallback (Section 3). Absent: network IDS, payload IDS, TLS inspection, antivirus, proxy, cache. |
| pf disabled / routing fault | Links cut, boot guard and route guard on | Links cut, then the fallback |
| Restart limit reached | `Error`, fail-closed kept | `Error`, fallback kept |

**Recovery from an inspection outage.** The tables are restored once all
inspection capabilities have verified for 10 s in a row. A relapse, or a
recurring firewall or routing failure, doubles the wait (10 s up to 300 s).
Every alias change is persisted, so a filter reload or a guest reboot during
an episode keeps the policy in effect.

**Controller restart during an outage.** The controller also persists the
set of enrolled clients that recovery acts on, and hands it to recovery
before its first health check. A controller that starts while an inspection
outage is already under way therefore blocks (fail closed) or routes (fail
open) the right clients at once, and never empties the guest's enrolled
tables. On the first start after an upgrade there is no saved set yet;
recovery then reads the guest's leases once, and if the guest cannot be
reached it starts without a set (a warning is logged) until the first
classification. See the operations guide, "Known open items".

**The route guard.** Activation also loads the nftables table `inet
vopnsense_failclosed`, which drops every packet the host would route to or
from `br-wan`, `br-lan`, their VLAN devices, `vop-ppp0` or `vopmgmt0`. It
stays loaded in normal operation and is persisted in
`/etc/nftables.d/vopnsense_failclosed.nft`. With it, the host does not route
even when IPv4 forwarding is on. libvirt's `default` NAT network turns
forwarding on for every interface, the bridges included, when it starts.
Fail-closed is verified with the route guard loaded, whatever the forwarding
sysctls read. Only the fail-open fallback removes it while it routes, and
puts it back before it stops routing; if it cannot put it back, the
fallback stays up and the deactivation is retried. While the fallback
routes, its verification fails if the route guard is loaded again. The
route guard needs bridge netfilter off; the privileged helper turns it off
again when it starts after a reboot.

**At boot**, before the guest is verified, the boot guard
(`vopnsense-boot-guard.service`, a fail-closed nftables bridge table loaded
before `network-pre.target`) blocks bridged forwarding through the physical
NICs, and the same unit loads the route guard. Nothing forwards before enforcement exists (FAIL-003). If the guest is
alive but an inspection service has not come up within 60 s, the outage
tables are applied first, and only then are the links brought up.

## 3. Fail-open fallback (host takeover)

The fallback is used only when **fail-open** is selected and the VM has
failed. The Ubuntu host then provides essential routed service:

- WAN (DHCPv4 with the guest's client-id, static, PPPoE through `pppd`, or
  DHCPv6-PD with the guest's DUID);
- the same LAN/VLAN gateway addresses and gateway MAC as the guest, so client
  ARP/ND caches stay valid;
- DHCP, DNS and RA through `dnsmasq`, seeded with the guest's current leases;
- an nftables table `inet vopnsense_fallback`: protected networks to WAN,
  established/related, no inter-VLAN traffic except approved exceptions, no
  unsolicited inbound traffic except configured port forwards, and NAT/MSS
  clamping.

The profile is pre-rendered on every configuration apply and every 60 s from
the guest's lease snapshot, so it is ready before it is needed.

**Activation sequence:**

1. Detection, within about 3 s: a libvirt event, or 3 missed 1 s
   heartbeats.
2. VM taps removed from the bridges.
3. nft table loaded atomically, bridge MACs set, addresses added.
4. Gratuitous ARP and unsolicited NA sent.
5. dnsmasq started; WAN brought up.
6. Verification: WAN address, upstream gateway, LAN addresses, dnsmasq.
7. Event `FailOpen entered`, listing the absent protections.

The objective is ≤ 60 s from failure injection. PPPoE and DHCP servers
outside the appliance may take longer; this is a disclosed WAN-mode
limitation.

**Exit:**

1. The VM restarts with its links down.
2. Guest health is verified independently: the guest agent is healthy, pf is
   enabled, and every mandatory capability verifies.
3. The fallback is deactivated. The dnsmasq leases are copied into the
   guest, host addresses are removed, MACs restored, and the nft table and
   sysctls reverted.
4. The links come up.
5. Routing is verified.

The objective is ≤ 120 s from the health verification.

Every episode writes a `failure_event` row: entry and exit times, policy,
class and absent protections. `GET /api/v1/failure/events` serves these
rows. **Open:** the finer timestamps of design 13.4 are not persisted and not
exposed through the API. They are activation start and end, verification,
exit start, and the monotonic values. The recovery engine computes them in
memory (`FailureEventRecord`), and keeping them needs a schema extension.

**Open:** IPv6 routing in the fallback depends on the helper's
`force_forwarding` / `all.forwarding` sysctls. These are implemented but
untested on a real kernel.

## 4. Deactivate and restore

### Offline recovery from setup

If you ran `./setup.sh`, you can return to the Ubuntu network settings saved
**before prerequisite installation**, even if the build or installed
controller is broken. At the local console, run `./net_reset.sh`, authenticate
with sudo, check the backup date and type `DEACTIVATE`. **This can disconnect
SSH, stops appliance routing and protection, and disables appliance autostart.**
Reconnect the original router and cables. Check `ip -brief address`, `ip route`
and DNS. DHCP leases and temporary addresses or routes may change.

The script restores Netplan, NetworkManager profiles and settings,
systemd-networkd, DNS, network service states, forwarding and bridge
netfilter settings. Files added later in the saved configuration directories
are removed. Recovery shuts down the identified appliance VM, removes
appliance bridges and firewall rules, and keeps installed packages, VM disks
and application data. The helper waits up to two minutes for graceful guest
shutdown. If shutdown or network restoration fails, correct the
reported problem and retry. Other services such as libvirt can change
forwarding again when they start.

Recovery stops and disables the controller. A missing `/run/vopnsense/api.sock`
is expected at this point. To reopen the application, run `./run.sh` and
choose **Start controller** or, if you have a newer tested build, **Upgrade
and restart**. See [updating an installation](operations.md#23-update-an-existing-installation)
for terminal commands. These actions leave controller autostart off.

After a successful recovery the helper records the installation ID in
`/etc/vopnsense/network-restored`. On startup the controller checks that
the record is newer than the last saved lifecycle state, the VM is shut
off and the appliance links and network configuration are gone. For older
helpers without a record, it checks for newer changes to both the recovery
directory and `/etc/nftables.d`. When recovery is confirmed, the controller
keeps the saved configuration and asks for activation again. Review the
settings before activating, since activation takes over the network ports.

The Git-ignored launcher works independently of the checkout. The recovery
code and backup live in `/var/lib/vopnsense-net-reset/` (root only). The
backup can contain network credentials. Each checkout on this machine uses
the same backup. Rerunning `./setup.sh` updates the helper and launcher and
keeps that backup. To replace it, first deactivate the appliance and verify
connectivity, then run `./setup.sh --refresh-snapshot`.

### Restore from the installed controller

**If Ubuntu loses connectivity after activation or Apply**, use the local
console. No internet connection, working guest, saved draft or previously
applied revision is required. This also works after a first activation
fails and automatic rollback leaves the host disconnected. Both GUIs and
the CLI need the installed controller, privileged helper and original
runtime storage. [Update an older installation](operations.md#23-update-an-existing-installation)
while you still have connectivity.

1. Run `./run.sh` on the Ubuntu desktop, or `./run.sh --browser` for the
   loopback browser GUI. Select **Restore Ubuntu networking** in the header.
2. Check the date and ID of **Original backup**. Choose a different backup
   only if you know it has the settings you need. **Configuration ▸
   Deactivate & Restore** also lists each backup and why it was taken.
3. **This stops the VM and ends routing and protection through vOPNsense.**
   Later changes to saved Ubuntu network files may be lost. Type
   `DEACTIVATE` and select **Deactivate and restore**. Follow the progress
   and read the step messages, including any reconnection warnings.
4. Reconnect the original cables and router if you moved them. Verify the
   expected interface, address and default route with `ip -brief address`
   and `ip route`. Check DNS and upstream access. Restoring settings cannot
   guarantee a DHCP lease or a reachable router.

From a local terminal, `scripts/ops/deactivate.sh` runs
`vopnsensectl network deactivate-restore` through the same controller.
It uses the first retained backup and asks for `DEACTIVATE`.

### Which backup to use

The first backup stays at the top of the list alongside up to 49 newer
ones. Activation retries and later changes to the host bridges can create
backups that already include appliance settings. On upgrades, **Original
backup** means the oldest entry still listed. An older release may already
have dropped the first entry. Verify that the selected backup predates the
change you want to undo. An upgrade cannot recreate missing settings.

The helper stores these backups under `<runtime-root>/host-capture/<id>/`
with root-only access. They are separate from the appliance backups in
[section 5](#5-restoring-from-a-backup).

### What changes and what stays

The helper checks the selected backup before the VM stops, including file
checksums when present. The controller stops the VM, clears the fallback
if a policy was applied and removes the appliance firewall tables, keeping
the route guard until host network restoration succeeds.

The helper restores saved Netplan, NetworkManager and systemd-networkd
configuration, removes appliance overrides and bridges, regenerates Netplan
when installed, reloads the available network services and restores saved
forwarding and bridge netfilter settings. It tries to reconnect previously
active wired NetworkManager profiles on the released NICs when recorded.
If reconnection fails, reconnect the cables and retry the same backup.
The helper retries failed profiles on idle ports and checks for previously
recorded default routes for up to five seconds. A route warning can mean
that DHCP is still pending. Check the address and route again in Ubuntu.
Older backups lack checksums and active profile IDs. You may need to select
the original wired connection in Ubuntu. Unrelated new files are left in
place and reported.

Successful recovery removes both persisted guard files in
`/etc/nftables.d`. The controller records deactivation and disables
automatic startup. The VM disks, configuration history, cache, telemetry,
CA and backups are kept. Deactivate before [uninstalling](operations.md#5-uninstall).
After a reboot with automatic startup disabled, start the installed
controller with `sudo systemctl start vopnsensed.service` before reopening
`./run.sh`. The deactivated VM remains stopped.

### If recovery does not finish

- **Restore has not started.** A VM, network, configuration or update
  operation is still running. Check **Pending approvals**, wait for the
  operation to end, then request recovery again.
- **No backup or failed verification.** Check that the original runtime
  storage is mounted. Setup mode cannot access the installed backups.
  Use **Refresh backups** after correcting the problem. A failed initial
  check stops recovery before it shuts down the VM.
- **Status unavailable.** Check `systemctl status vopnsensed` and use
  **Check again**. Review **Operations & events** before resubmitting.
- **Restore incomplete.** Check the failed step and correct the reported
  problem before retrying. The backup remains available. If only disabling
  autostart failed, Ubuntu networking was already restored.

## 5. Restoring from a backup

```bash
scripts/ops/restore.sh /path/to/<id>.vopbak        # vopnsensectl backup restore <file>
vopnsensectl backup restore --keep-ca <file>       # keep the active inspection CA
```

You can also use Configuration ▸ Backups & Restore for the backups the
controller already lists.

- **Which backups.** The controller restores the backups in
  `<runtime-root>/backups/`, found by id (the file stem, for example
  `20261214T101500Z-manual`).
- **External backups.** A `.vopbak` kept off the host can be restored
  directly: `vopnsensectl backup restore <file>` (and `restore.sh`) derives
  the id from the file name and uploads every readable local file first
  (`PUT /backups/{id}`), whether or not the controller already lists that
  id, so the file you name is the one restored. You do not need to copy
  it into the runtime root, and the controller user does not need to be
  able to read it.
  - Keep the original file name: the id must be a backup file name
    (`<UTC time>-<kind>.vopbak`), otherwise the upload is refused.
  - The upload is at most 4 GiB, must be a vOPNsense backup (its
    manifest must parse) and never replaces anything: the same id with
    identical content is accepted again; a different file under an id
    the controller already holds is refused (409), `vopnsensectl` stops
    and nothing is restored. To restore the stored backup instead, give
    its id rather than the file.
  - If the file exists but you cannot read it, `vopnsensectl` restores
    the controller's stored copy only when the controller lists that id
    (and says so on stderr); otherwise it fails. An argument that is not
    a local file is taken as a backup id, which the controller must
    already list.
  - An imported backup is listed like any other and is subject to the
    normal backup retention. The GUI restores only listed backups; it has
    no upload.
- **Validation before any change.** Restore validates the backup first:
  - size limits and member hashes;
  - the passphrase-sealed manifest (a wrong passphrase is reported, and
    nothing changes; `vopnsensectl` asks for the passphrase of an
    encrypted backup);
  - versions and the database schema;
  - the CA fingerprint, which is recomputed from the certificate.
- **Approval.** You must type `RESTORE`. The restore is recorded as an
  approval and runs as an operation.
- **Different inspection CA.** If the backup holds a different inspection
  CA together with its key, restoring that CA is a CA identity change
  (CERT-005). It is never applied silently:
  - `--keep-ca` (the GUI's "Restore") restores everything else and keeps
    the active CA, confirmed with `RESTORE`;
  - without it (the GUI's "Restore with its CA"), the restore needs the
    phrase `RESTORE AND CHANGE CA IDENTITY` and then a separate approval
    of the CA change (`vopnsensectl approvals approve <id> --confirm
    APPROVE`; the CLI prints the approval id). After the restore every
    enrolled client must trust the restored CA again;
  - a CA that is marked compromised is never restored: only `--keep-ca`
    is accepted for such a backup.
- **Secrets.** Secrets stripped from a backup made without a passphrase
  (listed in the manifest) must be re-entered after the restore.
- **Lost runtime root (AT-30).** Restore the directory from your own
  storage backup, including its `.vopnsense-root` marker with the same
  UUID. The 10 s runtime-root health check detects the restored root and
  clears the failure. The controller never re-creates the root or its
  marker automatically. The design's "Retry after restore" and
  "Re-initialize" GUI buttons are not implemented.

## 6. CA expiry, rotation and compromise

- **Expiry.** A warning is raised 30 days before expiry (configurable), and
  a critical alarm once the CA has expired. With an expired CA, interception
  for enrolled clients fails (deny) under the failure policy until the CA is
  rotated.
- **Rotation** (Configuration ▸ CA, approval required):
  1. Generation n+1 is created as `next`, and its package is exported.
  2. Each client installs and verifies n+1. The per-client matrix shows
     "gen n trusted / gen n+1 verified".
  3. You confirm, and signing switches to n+1. Clients not yet verified then
     fail closed for mandatory traffic, and are listed with corrective steps.
  4. After the overlap period, retire gen n. Remove its trust anchor from
     every client with `-Action Remove -ExpectedSha256 <old fingerprint>`.

  A rotation can be aborted before the switch. While one is pending, the CA
  cannot be regenerated.
- **Compromise.** Mark the CA compromised in Configuration ▸ CA and type
  `COMPROMISED`. Do the same if the key file is detected as changed.
  - The CA key is removed from the guest at once, and interception stops.
    Under fail-closed, enrolled clients are blocked. Under fail-open, they
    are routed directly and reported.
  - The CA state becomes `compromised`, and a critical alarm tells you to
    remove the CA from every client.
  - The same operation starts a replacement rotation, or continues a
    pending one. Export the new package and re-enroll the clients
    ([client-enrollment.md](client-enrollment.md)).
  - Any backup that contains the compromised key must be treated as
    compromised too.
- **Missing or mismatched key** while clients are enrolled: `CaIdentity`
  fails, a critical alarm is raised and interception is disabled under the
  failure policy. The CA is **never** regenerated automatically. With no
  enrolled clients, regeneration is offered, and it still needs approval.
