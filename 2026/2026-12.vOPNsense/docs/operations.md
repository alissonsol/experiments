<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 424e19b8-5920-4881-a29e-ef2046bb33c7 -->
# vOPNsense — operations guide

This guide is for the operator of a vOPNsense appliance host. It describes
the implemented behavior; the specification (`vOPNsense.spec.md`) and the
design (`vOPNsense.design.md`) remain normative. Failure handling is in
[recovery.md](recovery.md) and client enrollment in
[client-enrollment.md](client-enrollment.md).

> **Status.** The implementation is complete and passes its hermetic tests,
> but it is **not qualified** and no feasibility gate has been run (see
> [qualification.md](qualification.md)). Developer live runs drove the
> controller, `vop-guestd` and `vop-icapd` against a real OPNsense 26.7 /
> FreeBSD 15.1 VM on isolated test networks (qualification.md "Live VM
> pre-validation" and "Live controller activation"); they are not
> qualification evidence. This guide has not been exercised end to end on a
> real appliance host with real NICs and LAN clients. Read
> [Known open items](#known-open-items) before you use vOPNsense on a
> network you depend on.

## 1. Concepts

| Item | Value |
|---|---|
| Controller | `vopnsensed`, system user `vopnsense`, unit `vopnsensed.service` |
| Privileged helper | `vopnsense-privileged` (root, socket-activated, closed operation list, approval tokens re-checked) |
| Operators | members of the Ubuntu group `vopnsense-admin`. The installer adds the installing user. Membership is checked live through peer credentials, and no password is ever asked for or stored. |
| API | `/run/vopnsense/api.sock` (native GUI, `vopnsensectl`), and `https://127.0.0.1:47443` / `https://[::1]:47443` (browser GUI). Never on any other address. |
| Runtime root | the absolute directory chosen during setup, outside the project tree (VM disks, cache disk, database, telemetry, CA, secrets, backups). `/etc/vopnsense/install.toml` points to it. When the privileged helper creates it (setup wizard), every existing parent directory must be owned by root and not writable by group or others (so not below a home directory), and no part of the path may be a symlink. |
| Releases | `build.sh` writes `dist/releases/<id>/`, and `dist/current` points to the last successful one. Installed copies live in `/opt/vopnsense/releases/<id>`, and `/opt/vopnsense/current` points to the active one. |

Configuration edits follow **draft → validate → plan → approve → apply**.
Disruptive actions require a typed confirmation phrase.

| Phrase | Used for |
|---|---|
| `APPLY` | a disruptive configuration plan |
| `APPROVE` | a disruptive approval request |
| `ACTIVATE` | activation from the setup wizard |
| `FAIL OPEN` | switching the failure policy to fail-open |
| `FORCE STOP` | a forced VM stop |
| `PURGE` | purging the whole cache |
| `RESTORE` | restoring a `.vopbak` appliance backup |
| `RESTORE AND CHANGE CA IDENTITY` | restoring a backup that holds a different inspection CA |
| `DEACTIVATE` | stopping the appliance and restoring Ubuntu networking |
| `COMPROMISED` | marking the inspection CA compromised |
| `UPDATE` | applying disruptive updates |

## 2. Build

### 2.1 Get the source

The project is delivered as a source tree. Place it at `~/git/vOPNsense`
(DEV-002), for example:

```bash
git clone <repository-url> ~/git/vOPNsense
cd ~/git/vOPNsense
./setup.sh            # on the appliance host, before the first build
./build.sh
```

`setup.sh`, `build.sh` and `run.sh` locate the project from their own path, so they work
from any working directory (for example `~/git/vOPNsense/run.sh`). Keep the
runtime root outside this tree (section 3.3).

Run `./setup.sh` as your regular user. It uses sudo to save a
[network recovery point](recovery.md#offline-recovery-from-setup) and
install missing Ubuntu packages. Package installation may start services
such as libvirt. The build toolchains and FreeBSD sysroot stay in your
account. Service installation, VM provisioning and network activation
remain in the wizard. For a separate build host, skip `./setup.sh`.

### 2.2 Build commands

```bash
./build.sh            # resolve mode: latest compatible stable dependencies, recorded in the lock files
./build.sh --locked   # reproducible: exactly the recorded versions (exit 75 if a lock would change)
```

If anything is missing, `build.sh` first runs
`scripts/bootstrap/install-build-prerequisites.sh --check` and then
`--install`. Only that step uses `sudo`, and only for `apt-get update` and
`apt-get install` of the missing packages. If apt fails, the step prints
the apt output and the exact command to run by hand. The
final table lists every step as PASS, FAIL or SKIPPED (reason). A release is
promoted to `dist/current` only when every step has passed. If you build with
`--skip-tests`, the release is marked untested, and the installer refuses it
unless you pass `--allow-untested`. Exit codes: 0, 64 usage, 69 missing
prerequisite, 70 build failure, 71 test failure, 75 lock mismatch.

### 2.3 Update an existing installation

Install the updated GUI, controller and privileged helper together **before
changing networking**. Building may need internet access. Wait for any
running operation to finish, then use **Quit GUI (the appliance keeps
running)** in the tray. Closing the window only hides it.

From the updated source tree, run each command after the previous one succeeds.

```bash
./build.sh --locked
scripts/host/install-service.sh --start
./run.sh
```

Authenticate to polkit when prompted. The installer reuses the existing
runtime root and restarts the service on the new release.

You can also run `./run.sh --upgrade-service` after building. On an ordinary
launch, `./run.sh` compares the installed release directory, build metadata
and checksum manifest with the local build. When they differ it warns you.
On desktops with Zenity, **Upgrade and restart** requests an authorized
installation and **Open existing service** keeps recovery available.
The upgrade requires a tested build. Pending operations, a failed unit or
an unverifiable controller state defer the upgrade. Avoid starting another
operation while the installer runs.

[Offline recovery](recovery.md#offline-recovery-from-setup) stops and disables
the controller, so its API socket disappears. If systemd confirms a clean
stop with autostart disabled, no process and no job queued, an explicit
upgrade can proceed. It starts the controller once and leaves autostart
disabled. For an already installed matching release, choose **Start
controller** in the desktop prompt or run `sudo systemctl start vopnsensed.service`
and retry `./run.sh`. Check the running state with `systemctl is-active vopnsensed`
and the boot setting with `systemctl is-enabled vopnsensed`.

Check that **Restore Ubuntu networking**
appears in the header. On older installations, [check the backup dates](recovery.md#4-deactivate-and-restore)
before relying on the default.

## 3. First run, installation and activation

### 3.1 Before you start

- Use a dedicated host. Activation takes over the two role NICs, creates the
  bridges `br-wan`/`br-lan` and stops forwarding on the host. Plan
  console or out-of-band access in case the host network changes under you.
- Check the host without changing anything:
  `scripts/host/check-prerequisites.sh` (wraps `vopnsensectl host check
  --json`; it works without a controller). The result lists blocking
  conditions and, separately, `advisories` (notes and warnings about the
  host that never block) and `notes` (facts that could not be read). In
  text mode (`vopnsensectl host check` without `--json`) each warning is
  also printed as a `warning:` line on stderr; the exit code does not
  change.
- Plan how you reach the host while activation runs. The WAN and LAN NICs
  move into `br-wan`/`br-lan` and lose their host addresses, so a session
  over either of them drops. When the controller finds an administration
  session over a NIC you assign a role (`access.role_nic_session`), or no
  wired NIC with carrier and a global address outside WAN and LAN
  (`access.no_admin_path`), the activation step "host administration
  path" stops before anything on the host changes and asks for an
  approval. **Waiting for approval** shows the impact and time left. Use
  the local console or another connection that stays up. Choose **Approve**
  and type `APPROVE`, or run `vopnsensectl approvals approve <id> --confirm
  APPROVE`. **Deny** and expiry both stop activation at this step before
  the host changes. The same approval is asked when an applied configuration moves
  the WAN or LAN role to another NIC (apply step `host-admin-path`). An
  activation asks once: its own configuration apply does not ask again for
  the roles the activation step checked, also on a re-activation after
  deactivate-and-restore, which keeps the previously applied revision.
  For an interface change outside Setup, review the **Apply** dialog
  and use **Pending approvals** to answer the request.
- If you want Wi-Fi for recovery, connect to an independent network in
  **Ubuntu Settings → Wi-Fi** before activation. Verify internet access,
  DNS and local administration over that connection. NetworkManager keeps
  the Wi-Fi profile and default route unchanged. Wi-Fi cannot serve as
  either Ethernet role, and the wired administration warning can still appear.
- Check that each role NIC has one network manager. When both
  NetworkManager and systemd-networkd configure a NIC
  (`network.dual_managed`), it gets two DHCP clients and, with a lease
  from each, two default routes; let one of them manage it. On hosts
  installed with a dracut initrd that carries the networkd catch-all
  (`network.initrd_networkd`), the initrd runs DHCP on every NIC, the role
  NICs included, for a few seconds at boot before the boot guard loads.
  If `/` is not on network storage, create
  `/etc/dracut.conf.d/90-no-network.conf` with
  `omit_dracutmodules+=" net-lib systemd-networkd "`, run `sudo dracut -f`
  and reboot. When the NIC facts are incomplete (for example `nmcli`
  fails while NetworkManager runs), draft validation says so with a
  warning on `interfaces` instead of showing no dual-management warning.
- Other hypervisors and VMs must not run at activation (VM-002). The wizard
  lists them and asks for approval to stop each one gracefully. Foreign VMs
  that the helper cannot address (for example, names with spaces, or LXD/Incus
  VMs found only by the process scan) must be stopped by hand.

### 3.2 Setup mode

```bash
./run.sh
```

If no controller answers and the service is not installed, `vopnsensectl
open-gui` starts `vopnsensed --setup-mode` in your session, without
elevation. Its state is ephemeral, in `$XDG_RUNTIME_DIR/vopnsense-setup`, and
it serves only the setup subset of the API (other endpoints answer 503). In a
graphical session `./run.sh` opens the native GUI. Use `./run.sh --browser`
for the loopback browser GUI. Without a graphical session, status and the URL
are printed.

Over SSH you can forward the loopback port as an operator practice (not a
product feature), then open the printed URL locally:

```bash
ssh -L 47443:127.0.0.1:47443 admin@appliance
```

The browser login token is never put on a command line: in a graphical
session `vopnsensectl` writes a private (0600) launch page to
`$XDG_RUNTIME_DIR/vopnsense-login.html` and opens that file. When the
default browser is a snap (stock Ubuntu Firefox or Chromium, which cannot
read `$XDG_RUNTIME_DIR`), the page goes to a private 0700 directory
`~/vOPNsense-login/` instead; `vopnsensectl` refuses that directory if it is
a link, is not yours, or is readable by others. The token is
single use, valid for 60 s, and only accepted from a connection of the user
it was issued to (the controller checks the owner of the loopback client
socket), so a token seen by another local user is useless.

The setup-mode controller runs without privileges and without the
privileged helper (which is installed with the service). It therefore
installs nothing itself; elevation happens once, at **Activate**, through
polkit (`pkexec`). That needs a polkit authentication agent: a graphical
session has one. Over SSH there is none (`pkexec` reports "No authentication
agent found", and the GUI says so). In that case run the installer in a
terminal on the host, where polkit asks for the password on the terminal:

```bash
scripts/host/install-service.sh --runtime-root /srv/vopnsense --start
```

The setup-mode controller notices the installation (the new
`/etc/vopnsense/install.toml`) and stops by itself, and the service takes
over. Then run `./run.sh` again.

### 3.3 The setup wizard (Configuration ▸ Setup wizard)

In **setup mode** (the controller started by `./run.sh` in your session
before the service exists) the wizard has only three steps: **Runtime
root**, **Operating-system check** (Ubuntu 26.04, x86_64; missing packages
are listed, not installed) and **Install the service & hand over**
(**Activate**, see below). It collects no configuration, because nothing
entered in setup mode is carried over. After the handover the installed
controller's wizard has the steps, in order:

1. **Runtime root.** It must be an absolute path outside the project tree
   and `$HOME/git`, on a local ext4/xfs/btrfs filesystem with enough space.
   In setup mode a directory you can create yourself is created at once; one
   that needs administrator rights (for example `/srv/vopnsense`) must be
   absent or empty and is created by the polkit installer at **Activate**.
   The installed controller keeps the root named in
   `/etc/vopnsense/install.toml`, which the installer created: a different
   path is refused, because the service's sandbox, the QEMU access ACL and
   the helper are set up for the installed root. To move it, run
   `scripts/host/install-service.sh --runtime-root <path>` again; the data
   is not moved. The controller opens that root when it starts, so a
   missing or replaced root (marker absent or with another UUID) stops the
   service at startup (exit code 69, "unavailable") and no wizard is
   served. Restore the directory with its `.vopnsense-root` marker from
   your own storage backup ([recovery.md](recovery.md), "Lost runtime
   root"), or run `scripts/host/install-service.sh --runtime-root <path>`
   again, which creates an empty root and records its new UUID in
   `install.toml`.
2. **Prerequisites.** The installed controller installs the missing
   packages after an approval, through the helper's `apt` operation. (In
   setup mode only the operating-system check runs; there the API answers a
   package installation request with an explanation and the `apt-get`
   command if you prefer to install them yourself.) Ubuntu release upgrades are never offered. The OPNsense VM
   boots with BIOS (SeaBIOS, part of `qemu-system-x86`), because the
   OPNsense nano image has no EFI system partition. The UEFI firmware
   package `ovmf` is therefore optional: it is offered but blocks activation
   only when UEFI boot is configured. Host advisories (notes and warnings)
   are listed below the prerequisites; they never block activation. The
   "check prerequisites" step of the activation records the warnings in
   its own step message (`steps[].message` of the operation, shown by
   `GET /operations/{id}` and `vopnsensectl operations list`), which later
   progress does not replace. Until vOPNsense is activated, the
   prerequisites are evaluated with the roles of the newest open draft (the
   one the wizard activates), so the administration path findings
   (`access.*`) appear once you have assigned the WAN and LAN NICs. This
   also holds after deactivate-and-restore, which keeps the previously
   applied revision; the "check prerequisites" step evaluates the roles of
   the draft being activated.
3. **Interfaces & roles, WAN, LAN/VLANs, Management, Resources, DNS,
   Firewall/port-forwards.** In Interfaces & roles, choose the WAN port and
   the LAN port from lists of the host's discovered NICs. Each entry shows
   the port's name, model, MAC, link state, addresses, and whether it
   carries the host's default route. Wi-Fi and virtual interfaces are
   listed but cannot be chosen (NET-002), and a port taken by one role is
   disabled for the other. The draft stores the NIC's stable identity
   (PCI path and permanent MAC). A configured NIC that discovery no longer
   finds stays selected and is marked "configured, but not found on this
   host"; it is never replaced by another NIC. Configuration › Network uses
   the same lists.

   WAN, LAN/VLANs and Management are forms; Configuration › Network uses the
   same forms.
   A fresh installation proposes DHCPv4 on WAN, IPv6 off, and an untagged
   LAN of `10.10.10.0/24`. Its gateway and DNS resolver are `10.10.10.1`.
   DHCP leases run from `10.10.10.100` to `10.10.10.199`. Check that the
   subnet is distinct from your upstream, management and VPN networks.
   On a private upstream such as `192.168.7.0/24`, the VM can receive a
   different lease from Ubuntu. To keep a specific address, arrange a
   reservation for the VM's WAN MAC at the upstream router.

   **Optional Ubuntu LAN client.** In **Interfaces & roles** or
   **Configuration › Network**, enable **Use Ubuntu as a LAN client**.
   Check that the proposed `lan.host_ipv4` (`10.10.10.2` on the default LAN)
   is unused and outside DHCP pools, reservations and port-forward targets.
   The client requires an untagged IPv4 LAN and Ubuntu's `systemd-resolved`.
   Clear the address to opt out. Both bridges stay addressless in normal
   operation.

   After DNS and internet checks through the VM succeed, Ubuntu prefers
   the IPv4 default route via `vop-host` (metric 50) over ordinary Wi-Fi
   (typically 600). Check `ip -4 route show default` and
   `resolvectl status vop-host`. Local Wi-Fi administration stays on Wi-Fi.
   **During outages, Ubuntu can use Wi-Fi outside VM inspection.** If you
   want IPv4-only internet access through the VM, disable the Wi-Fi IPv6
   default route in Ubuntu. The IPv4 preference does not affect IPv6.

   **Resources** uses physical cores minus two, with a range of 4 to 12
   vCPUs. It subtracts 6 GiB from host memory, limits the result to 8–32 GiB
   and rounds down to a half GiB. A 16-core machine with 28.5 GiB gets
   12 vCPUs and 22.5 GiB. Review available memory on a busy desktop.
   The system disk starts at 40 GiB. A separate cache disk is optional
   and reserves its full size on the host. See [disk sizing](#441-changing-vm-resources-and-the-management-network).
   Restoring Ubuntu networking preserves the applied revision. Setup
   resumes an open draft or starts from that revision. Changing the
   installation defaults leaves saved values intact.

   - **WAN:** choose the IPv4 connection (DHCP, static address or PPPoE) and
     IPv6 (none, DHCPv6 prefix delegation or static). The fields of the
     chosen mode appear; the PPPoE password is set with **Set PPPoE
     password** and never shown again. Choose "No IPv6" when the upstream
     delegates no prefix.
   - **LAN/VLANs:** the untagged network (on or off; off means the LAN port
     carries only VLANs) and **Add VLAN**. Each network has its IPv4 subnet
     and gateway, the DHCP server and pool, IPv6 (off, tracking the WAN's
     delegated prefix with a subnet ID, or a static prefix) with the
     router-advertisement mode, client DNS servers, reservations, static
     routes and managed-network mode. Without client DNS servers, DHCP
     clients use the network's gateway, which resolves local names too. A
     network that tracks a *static* WAN prefix gets the `/64` of its subnet
     ID with gateway `::1`. With DHCP off the guest offers no lease on that
     network.
   - **Management:** the private /30 between Ubuntu and the VM; **Use
     suggestion** takes the controller's conflict-free proposal.

   A static address, a static IPv6 prefix, a DHCPv6 range, a DHCP server
   without a default pool and a new table row are saved once their required
   fields are filled in. Until then the form shows "not saved yet" with an
   **Undo** button, keeps the values while you visit other steps, and
   refuses Validate, Plan and Activate.

   **Validate** shows each issue next to the field it concerns.
4. **Failure policy.** Fail-closed is the default. **Select fail-open** asks
   you to acknowledge the disclosures (absent protections; explicit proxy
   unavailable) and to type `FAIL OPEN`, and records the choice in the
   draft. See [recovery.md](recovery.md).
5. **IDS inventory approval, Exclusions approval.** On a new installation
   there is no rule inventory yet: the rules arrive during activation, and
   you review them afterwards in Filtering › Rules. HTTPS inspection is not
   enabled before an exclusion policy has been approved. The default
   catalogue contains *illustrative* banking, healthcare and government
   entries. Edit them before you approve. **Approve exclusions** saves the
   listed entries and the approval in the draft; they take effect with
   **Activate**.
6. **CA creation, Cache/AV, Telemetry, Startup.**
   In **Cache/AV**, review the per-scan budget and proposed values for
   the VM memory in this draft. Choose **Approve recommended limits** or
   supply custom limits. Revisit the recommendation if you change memory.
   Approval takes effect when you activate the draft.
   Squid configuration needs both an approved exclusions policy and the
   inspection CA in the guest. ClamAV and c-icap configuration needs
   approved antivirus limits. Setup warns about missing approvals before
   activation. Without these services, the fail-closed policy can block
   enrolled clients while other clients still reach the internet.

   **Prepare antivirus databases before the first activation.** ClamAV
   needs signatures to start. The guest's WAN link stays down until its
   services pass verification. With Ubuntu still online, run
   `scripts/host/prepare-antivirus.sh` as the operator. It uses FreshClam
   and sigtool (Ubuntu packages `clamav-freshclam` and `clamav`). Add
   `--pkexec` for desktop authentication. To use existing official
   `main.cvd`, `daily.cvd` and `bytecode.cvd` files, add `--from DIR`.
   Only the copy to `/var/lib/vopnsense/clamav-seed` requires an administrator.

   With antivirus limits approved, the controller stages these files before
   changing the network. The guest fetches missing databases over its
   private management link, checks the SHA-256 values sent over the serial
   console and verifies the vendor signatures before installation. Existing
   guest databases are preserved. FreshClam handles subsequent updates in
   the guest. If verification rolls back with `Clamd, CIcap` down, check the
   databases and the guest service logs before retrying the retained draft.
7. **Review plan & activate.** Validate, Plan, then **Activate** with
   `ACTIVATE`. **Validate** also lists host warnings for the draft's role
   NICs (severity `warning`; they never make a draft invalid): host
   addresses or the default route on a role NIC (NET-010), a
   systemd-networkd `.network` file that sorts before vOPNsense's
   `00-vopnsense-port-<nic>.network` and so would configure the NIC first
   (the apply would fail and restore the host network), a NIC that is a
   port of another bridge or bond, and an active NetworkManager connection
   on a role NIC (NET-001). They use the last collected host inventory, or
   a cheap NIC list when none was collected; validation never collects a
   full inventory. The review step and the **Activate** dialog show which
   NIC carries the host's default route, whether the host can lose its
   only uplink, which access warnings need separate approval, and the host
   firewall warnings for the management network (`firewall.ufw`,
   `firewall.firewalld`, `firewall.nftables`).

In the installed controller, typing `ACTIVATE` starts the operation.
Stay in **Setup**. Each pending approval appears there with a countdown
and **Approve** and **Deny** buttons. The controller checks the current
network again before it moves any NIC. If the host would lose its only
default route, arrange an independent uplink first if the host needs
internet access. A local console keeps administration available but
provides no route for updates or time synchronization.

Once Setup completes, check **Monitoring › Overview** for forwarding,
protection and the active policy. The **check recovery status** step in
**Monitoring › Operations & events** records the outcome at activation.
An applied configuration can enter an inspection outage. Check **Monitoring
› OPNsense** for service health, then use **Configuration › Antivirus
limits › Verify limits** to check the running scanner. After renumbering
the LAN, renew a test client's lease and check its address, default route
and DNS before testing internet access and inspection.

From setup mode, **Activate** only installs the system service through
polkit (administrator authentication) and hands over: the installer queues
the start of `vopnsensed.service` (`--handover`), the setup-mode controller
stops a few seconds later and releases its instance socket and the HTTPS
port, and the service, which waits up to 30 s for them, takes over. The
operation's final message says so. Then reopen the GUI (`./run.sh`): the
installed controller shows the wizard again, installs the missing
prerequisites (step 2) and runs the activation plan. The setup-mode state
(drafts, approvals) lives in `$XDG_RUNTIME_DIR/vopnsense-setup` and is **not
carried over**: enter the configuration again in the installed controller
before **Activate** there. The same installation can be done by hand:

```bash
scripts/host/install-service.sh --runtime-root /srv/vopnsense --start
```

The installer (`packaging/libexec/vopnsense-install`, run through `pkexec`)
does the following:

- verifies the release (`SHA256SUMS`, `BUILD_OK`);
- copies it to `/opt/vopnsense/releases/<id>` and verifies the copy;
- installs the units, sysusers, tmpfiles and polkit files and the desktop
  entry;
- creates `/etc/vopnsense/approval.key` and the encrypted credential
  `/etc/vopnsense/master.cred`;
- prepares the runtime root, creates missing `vm/`, `cache/` and `images/`
  directories and adds you to `vopnsense-admin`;
- enables `vopnsense-boot-guard.service`, `vopnsense-mgmt-guard.service`
  and `vopnsense-privileged.socket`. The first install also enables
  `vopnsensed.service`. Upgrades preserve disabled controller autostart.
- as its last step, switches `/opt/vopnsense/current` and writes
  `install.toml`.

It never changes host networking or starts the VM. The new membership in
`vopnsense-admin` applies from your next login. Until then `./run.sh` notices
that the group lists you but your session lacks it, says so, and runs itself
again through `sg vopnsense-admin` (no password for members), so you need
neither `newgrp` nor a new login to open the GUI. Other commands
(`vopnsensectl` used directly) need `newgrp vopnsense-admin` or a new login
until then; a refused socket names this cause.

### 3.4 What activation does

Activation runs as one operation with rollback. A step that fails undoes the
completed steps in reverse order:

| Step | Undo |
|---|---|
| prerequisites, host administration path (acknowledgement, see 3.1), hypervisor exclusivity | — |
| host network capture (kept for deactivate-and-restore) | — |
| OPNsense image download and verification (stable releases only, nano image, RSA signature with the pinned key for the release series) | — (verified image kept) |
| VM definition and disks | — |
| host bridge topology (enables and starts systemd-networkd when Ubuntu had it off, the default on Ubuntu Desktop) | restore the backup taken for this activation attempt (and the earlier systemd-networkd state) |
| boot guard (fail-closed nftables bridge table) and route guard (`inet vopnsense_failclosed`: the host does not route to or from the vOPNsense bridges, their VLAN devices, `vop-ppp0` and `vopmgmt0`; stays loaded after activation) | both removed |
| VM start with links down | VM stopped |
| unattended bootstrap over the serial console (config.xml, guest bundle, `vop-guestd`) | guest link dropped |
| configuration apply | — (revision stays applied) |
| synchronize IDS rules and wait for the guest to apply the policy | — (policy follows the applied revision) |
| links up once the guest is healthy | recovery stopped |

The first network IDS restart installs the rules that payload Suricata
needs. **Synchronize IDS rules** reads them from the guest and waits for
any resulting `ids.policy` operation before recovery checks the services.
New rules only raise alerts until reviewed. If this step reports a warning,
check the operation details and **Monitoring › Overview**. A completed
activation can still have forwarding blocked under the fail-closed policy.

Activation saves Ubuntu network settings before taking over the NICs.
A later **Apply** that changes the host bridge topology also takes a
backup before that step. Either operation stops before changing the
topology if the backup cannot be saved and recorded. Automatic activation
rollback uses that attempt’s backup. [Manual recovery](recovery.md#4-deactivate-and-restore)
defaults to the first backup, even after a failed activation or later retries.

If **define VM** fails with `No such file or directory` when creating
`vm/system.qcow2.partial`, check that the runtime volume is mounted.
Older installers could leave the VM disk directories missing. With the
volume mounted, [update the installation](#23-update-an-existing-installation)
to create the directories and apply QEMU access permissions. Review the
plan again from the local console before retrying activation. This failure
occurs before the host bridge changes.

During **unattended bootstrap**, a core update can temporarily take the
OPNsense web interface and `configctl` offline. The controller polls the
firmware API every five seconds. After 12 consecutive unavailable responses
it requests a web interface restart through the guest agent. If the agent
cannot find `configctl` at that point, the controller continues polling
the same update. The update has a 30-minute limit. Once it finishes, the
controller requires a successful restart and an API response before
installing plugins. It allows up to one minute for a missing `configctl`
to return. Check the failed step in **Operations & events** before
changing any Ubuntu network settings.

When **ET Open** is selected, the controller downloads its Suricata rules
and published checksum over HTTPS while Ubuntu still has its uplink.
An invalid download stops activation before the bridge changes. On both
first boot and retry, the guest fetches the selected files over the
management link and verifies their SHA-256 digest against the value sent
over the serial console. This lets the first IDS reload use real rules
while the guest WAN is down. Other rule sources retain their own update
and credential requirements.

If an older release rolled back with `network IDS rule set is still empty`,
update the installation and review the draft from the local console.
After a failed activation, Setup shows the failed step, reason and retry
instructions alongside the recovered draft. The controller preserves the
failed revision and prepares an editable replacement if the base is
unchanged and no newer proposal exists. The replacement retains a link to
the failure across controller restarts. Review the settings, re-enter
any new passwords, then select **Validate**, **Plan** and **Activate**.
Discarding the last recovery draft clears the old wizard run and leaves
the history available in **Operations & events**.

When the bootstrap fails, or `vop-guestd` does not answer after it, and
the last prerequisites check found a host firewall warning on the input
path (`firewall.ufw`, `firewall.firewalld`, `firewall.nftables`), the
operation's message adds that the host firewall may be dropping the
guest's connections to the controller on `vopmgmt0`, with the first such
warning and its remedy. It is a hint, not a diagnosis: the controller does
not read the live ruleset.

After a reboot, `vopnsensed` follows the startup sequence of design 4.4:

1. prerequisites;
2. interface identities;
3. boot guard (and the route guard; `vopnsense-boot-guard.service` loads both
   at sysinit, before libvirt starts its networks);
4. VM start with links down;
5. guest health and capability verification;
6. links up.

The state becomes `operational` once every enabled mandatory capability
verifies. At boot a stopped VM waits up to 30 s for the NICs and the host
bridges to appear before the alarms `nic-identity` or `host-bridges` are
raised. The objective is 180 s from the later of "Ubuntu ready" and
"controlled WAN ready" (FAIL-005; not yet measured).

## 4. Day-2 operations

### 4.1 Opening the GUIs

- `./run.sh` (in a graphical session: the native GUI only; without one, or
  when the build has no native GUI: the status and the browser login URL),
  `./run.sh --native`, `./run.sh --browser` (the browser GUI; it uses HTTPS
  with the local admin CA, which the browser does not trust until
  `vopnsensectl trust-admin-cert`, which needs `certutil` from
  `libnss3-tools`).
- The desktop entry "vOPNsense" (`vopnsensectl open-gui --native`).
- Browser login: `vopnsensectl login-url` prints
  `https://127.0.0.1:47443/login#ott=…`, valid once for 60 s. The session
  cookie is HttpOnly, Secure and SameSite=Strict. A session expires after
  12 h idle or 7 days, and group membership is re-checked every 60 s.
- The loopback certificate is issued by a separate local admin CA. To stop
  the browser warning, run `vopnsensectl trust-admin-cert` as yourself. It
  imports that CA into your own NSS databases (`~/.pki/nssdb` and Firefox
  profiles) with `certutil` (package `libnss3-tools`). It never changes the
  system trust store. `--dry-run` prints the commands. The login page shows
  the expected certificate fingerprint.

Closing a GUI never changes the appliance. The native window closes to the
tray. The tray icon is green when operational; amber when degraded,
fail-open, recovering or in maintenance; red when fail-closed or in error;
blue in setup or while updating; and grey when stopped or disconnected.

### 4.2 GUI tour

Both GUIs share one frontend, so they have the same four tabs in this order.
Values that are unknown show "—" (unavailable), never 0. Each view shows how
fresh its data is (fresh, stale or unavailable).

The **header** shows:

- the overall state with its reason;
- the failure-policy badge (red for fail-closed, amber for fail-open; marked
  ACTIVE while in force);
- forwarding and protection availability;
- the number of alarms and pending approvals;
- the progress of running operations.

**Restore Ubuntu networking** is available from every tab in both GUIs.
It works without a loaded draft or an applied revision. Use the
[local recovery procedure](recovery.md#4-deactivate-and-restore) if you
lose connectivity.

**Monitoring.**

| View | Content |
|---|---|
| Overview | state, uptime, version, capability grid with last-verified times, failure policy |
| Host | CPU, memory, swap, memory pressure (PSI `some` 10 s and 60 s, `full` 60 s), CPU temperature per sensor (hwmon `k10temp`, `zenpower` or `coretemp`), CPU clock (mean, lowest and highest over the cpufreq policies), disk |
| VM | status, allocated vs actual resources |
| OPNsense | installed, available and qualified versions; service health |
| Interfaces | link, speed, errors, counters and rates per NIC/VLAN |
| Security health | firewall, network IDS, payload IDS, AV (freshness, alert and block counts) |
| Proxy & cache health | proxy and cache checks, utilization, hit ratios, savings estimate |
| Operations & events | timeline of operations and events |

**Configuration.**

- **Setup wizard** (Section 3.3).
- **Network**, **Firewall & Segmentation**, **Inspection & Exclusions**,
  **Clients & Enrollment** (including the [LAN setup page and optional PAC](client-enrollment.md#5-lan-device-setup-and-optional-pac)). **Approve
  exclusions** and **Enable/Disable download page** change the draft; use
  **Plan** and **Apply** on the same page to make them effective. To serve
  a page again that was disabled automatically, disable it, apply, then
  enable it and apply.
- **CA**: identity, fingerprint, package export, rotation, compromise,
  removal instructions.
- **Proxy & Cache**. With **Explicit proxy** off, the firewall blocks the
  explicit port on every protected network; transparent interception of
  enrolled clients continues.
- **Antivirus limits** (including verification of the
  effective limits), **Storage & Retention**, **Updates & Advisories**,
  **Backups & Restore**, **VM & Resources**.
- **Startup**: autostart of `vopnsensed.service`.
- **Failure behavior**, **Diagnostics**, **Deactivate & Restore**,
  **Components & Compatibility**.

**Editing settings.** Change a value and leave the field. The GUI saves
edits in order to a draft shared across configuration pages in this window.
Wait for **Draft saved**. Compare current and proposed settings, **Validate**,
then **Plan** to review the impact. Each edit clears the previous plan.
Choose **Apply** and confirm, or **Discard** to drop the proposal. The setup
wizard ends with **Activate**. Saving a draft leaves the running settings
unchanged.

- If the controller does not accept a value, the edit is not in the draft
  and the page shows the reason. Other edits are kept. Correct the value
  and enter it again.
- If a save fails (no connection, or an error in the controller), the edit
  stays in this window. **Retry save** checks
  whether the controller already saved the edit before sending it again.
  Choose **Cancel unsaved edit** to return to the saved draft.
- If the controller disconnects during **Apply**, **Activate** or **Restore
  Ubuntu networking**, check **Operations & events** before trying again.
  A missing reply can mean the operation is already running. When an
  operation ID is available, the GUI continues checking its status.
  A warning identifies settings or history from the last successful read.
- If another window edits the same draft, the GUI follows the newer draft
  and retries a change to a different field. For overlapping edits or a
  password change, choose **Keep my edit** or **Use newer settings**.
  Resolve this before closing the window. The pending edit is held locally.
- If another change was applied, compare the original, proposed and current
  values. **Rebase my draft on the current revision** carries your edits
  onto the current settings. **Discard my draft** drops them.
- During Apply or Activate, editing pauses until the controller reports
  the result. If the operation fails before applying the proposal, review
  the values retained in this window, re-enter any new passwords and plan
  again. If activation stops before the configuration apply starts, the
  controller cancels the unused approval and saves a new editable draft
  for the next wizard session, provided the base is unchanged and nobody
  has started a newer draft. Approvals and submissions are never replayed
  automatically.

**Filtering.**

| View | Content |
|---|---|
| Events | searchable, sortable, exportable. Treatments are labelled distinctly: routed IDS, payload IDS, firewall, malware, TLS limitation, exception, failure policy, direct routing. The outcome is shown as alert vs blocked vs terminated (with the bytes delivered). |
| Statistics | by bytes, packets, flows, requests and events; separate counters per treatment |
| Coverage | the inspection scope statement and the known gaps |
| Rules | inventory, review queue, IDS/IPS mode |
| Exceptions | see Known open items: only IDS-rule exceptions are accepted today |

**Proxy.**

| View | Content |
|---|---|
| Clients | Share the setup URL and independent CA fingerprint from **Set up a device**. Select active LAN or VLAN DHCPv4 leases, review any new reservations and choose **Authorize selected**. Complete the [trust probe](client-enrollment.md#3-operator-workflow) for each device. Configured clients show routing, binding, CA generation and last probe. |
| Cache inventory | verified residents only, with verification time and an uncertainty banner |
| Quarantine | quarantined objects, reinspection |
| Transactions | hits, misses, exclusions, rejections, incomplete, quarantine, with reasons |
| Metrics | capacity, effective vs configured, binding constraint, ratios with denominators, savings, evictions |
| Direct/tunnel traffic | separately labelled summary |

Event and transaction exports use the view's From/To window
(`POST /telemetry/export`). Nothing is sent off the host: there is no
outbound telemetry.

### 4.3 Attention sounds

When an operator-started operation that took longer than 5 s ends, and for
every critical alarm and pending approval, the controller creates an
**attention item**. The item is persisted, so it survives GUI and controller
restarts.

- While any item is unacknowledged, every open GUI session plays a tone
  (one for success, another for failure or critical). It repeats every 10 s
  (configurable 5–60 s per user), and a banner with **Dismiss notification** stays
  visible. Enter works on the focused button.
- **Dismiss notification** and **Dismiss all notifications** silence the
  selected alerts across sessions. The controller records who dismissed
  them and when. The CLI equivalents are `vopnsensectl attention ack <id>`
  and `vopnsensectl attention ack-all`. The alarm or approval stays open.
- You can mute repetition for 1 h. A mute never hides the banner, and
  critical items always sound.
- Browsers block audio until you interact with the page. The login click
  unlocks it. If audio is still blocked, the banner says "Sound blocked by
  browser — click to enable".
- The native GUI also raises a desktop notification and flashes the tray icon
  until the item is acknowledged. The host speaker is never used.
- If no GUI is open, items wait. `vopnsensectl attention list` shows them.

### 4.4 Approvals

Each change on the approval list must be approved before it runs:

- disruptive configuration plans;
- updates;
- IDS rule reviews;
- foreign VM shutdowns;
- CA rotation and regeneration;
- restores;
- the host administration path, when activation or an apply that moves a
  role to another NIC would cut the host's administration access (3.1).

Approve in the GUI, or with
`vopnsensectl approvals approve <id> [--confirm APPROVE]`. An approval token
is bound to the exact operation, valid for 5 minutes and single-use. The
privileged helper checks it again. Approval requests left over from a
previous controller run are expired at start.

Activation consumes its configuration authorization when the operation
starts. Provisioning can then take longer than five minutes. The final
apply checks the operation, revision, plan hash and base again and uses
the authorization once. A queued activation still has to start within the
original deadline. Separate operator decisions, direct applies and
privileged helper requests keep their own expiry checks.

#### 4.4.1 Changing VM resources and the management network

- **Disks.** A changed system or cache disk size takes effect at the next
  VM restart from vOPNsense. Disks only grow: a smaller value is accepted
  but the disk keeps its size. If a disk cannot be created or grown, for
  example because the host filesystem is full, the VM still starts with its
  present disks and the alarm `vm-disks` names the reason.
- **Cache disk.** At zero, Squid can use up to 25 % of the system disk.
  A separate raw disk reserves its full size on Ubuntu. Before allocating
  it, choose **Use safe maximum** in **Proxy & Cache** to propose the
  largest whole GiB value. Review the draft before applying it.
  The grant accounts for available host space, outstanding
  storage commitments, the admission resume threshold and the configured
  ceiling. A disk already allocated counts toward the grant. The guest
  initializes a blank disk on startup. It preserves an unrecognized
  filesystem or one that fails its filesystem check. Squid can use up to
  80 % of the measured volume with the default reserves. To expand the
  store, apply the disk change, restart the VM, check that the new volume
  was detected, then apply a cache setting such as **Cache ceiling** set
  to the raw disk size. Check the verified store size after the reload.
- **Require caching.** With **Disk cache** enabled, this defaults to on
  for new and existing configurations. The guest checks the running Squid
  store and admission rules and writes, syncs and reads back a temporary
  file as Squid. If the checks fail or the required disk is missing,
  the appliance reports **Degraded**. Forwarding and inspection continue
  under the existing security policy. Only eligible responses from
  enrolled clients can be cached. A healthy cache can have zero hits.
- **Upgrading an existing VM.** Older guest agents cannot verify the
  store. With the upgraded controller and the VM running, choose
  **Update guest tools and restart** under **VM lifecycle** and type
  `UPDATE`. Schedule a LAN interruption. The controller checks the guest
  release and installed files, backs up the guest agent, its startup script
  and the ICAP service, then stages their replacements before stopping the VM. A failed staging
  check leaves the VM running. An ordinary restart skips installation.
  Check **Proxy & cache health** after startup.
- **WAN MAC address.** A change redefines the VM and takes effect at its
  next restart.
- **Management network.** It cannot change while vOPNsense is active,
  because the controller reaches the guest over it. Deactivate (restore the
  Ubuntu networking), then activate with the new addresses; activation
  replaces the old management network.

### 4.5 Status and operations

```bash
scripts/ops/status.sh [--json]          # vopnsensectl status
vopnsensectl operations list
vopnsensectl operations watch <id>      # exit 0 succeeded, 70 failed/cancelled/rolled back
```

If a status read fails temporarily, `operations watch` retries the read up
to twice. After a longer outage, list the operations and resume watching
the same ID. Watching an operation never submits it again.

### 4.6 Updates

The controller checks for updates at startup and about every 24 h, and on
demand. A check never installs anything:

```bash
scripts/ops/check-updates.sh            # vopnsensectl updates check --wait
```

The check covers:

- Ubuntu packages of the current release only;
- OPNsense firmware and plugins;
- IDS rules and ClamAV signatures;
- the guest bundle;
- the vOPNsense release.

It also assesses security advisories (OSV, Ubuntu security status, OPNsense
changelog, FreeBSD advisories, `pkg audit`). Failed sources are shown as
`check_failed` with the last successful check and never affect forwarding.
The qualification badge on Configuration ▸ Components & Compatibility is
capped at "functionally verified" while an applicable critical or
unassessed advisory, or missing or stale evidence, exists.

- **Automatic updates:** IDS rules and ClamAV signatures. The guest updates
  its IDS rules about once a day, and soon after a rule source is added. A
  failed update keeps the installed rules and is tried again later (after
  2 minutes at first, at most every 6 hours). New IDS rules start in alert
  mode, also in IPS mode. The controller picks up the new rules for review
  within the hour; until then a changed rule that you approved for blocking
  keeps blocking. ET Open cannot be switched off while the network IDS is
  in use (it always is): validation refuses a source list without it.
- **Updates that need approval** (Configuration ▸ Updates & Advisories):
  Ubuntu packages, OPNsense firmware and plugins, the guest bundle, and
  vOPNsense releases. Each item states whether it is disruptive and the
  expected interruption. Disruptive items need the phrase `UPDATE`.
  - An incompatible candidate is marked `incompatible` and is never
    substituted.
  - Before applying, an automatic backup is taken. For guest firmware, the
    guest `config.xml` is also backed up and a disk-only VM snapshot is
    taken; the snapshot is rolled back if the update fails, and merged into
    the VM disk (`blockcommit` on the running VM) if it succeeds. A VM that
    the update left shut off is started for the merge. If the merge fails
    after it started, nothing is rolled back and the critical alarm
    `vm-snapshot-intervention` names the manual steps.
  - Host package failures are reported per package, because apt cannot
    roll back in general.
- **New vOPNsense release:** build it with `./build.sh`, then install it with
  `scripts/host/install-service.sh`. The installed installer verifies the new
  release and hands off to the release's own installer. The VM keeps
  forwarding while the controller restarts. This always asks for
  administrator authentication (polkit): the privileged helper never
  installs a release the controller staged, because that code later runs as
  root. The helper's `InstallRelease` only re-activates a release that the
  installer already put in `/opt/vopnsense/releases/<id>` (for example to
  go back to the previous release); a release offered in
  Updates & Advisories that is not installed yet fails at that step with a
  pointer to `install-service.sh`.

### 4.7 Backups

For Ubuntu networking, use [Deactivate & Restore](recovery.md#4-deactivate-and-restore).
The appliance backups below have separate storage and retention.

Automatic appliance backups are taken before every disruptive change.
Retention keeps the newest 10, one per day for 7 days, and pinned backups.
To create one on demand, run

```bash
scripts/ops/backup.sh [--include-ca-key] [--output PATH]
```

- A backup is a `.vopbak` zip in `<runtime-root>/backups/`. It holds:
  - the manifest;
  - the configuration revision and the guest `config.xml`;
  - an online SQLite snapshot;
  - optionally, the encrypted secrets and CA key.
- Without a passphrase, a backup contains no secrets: secret XML elements are
  emptied, and the manifest lists what was stripped.
- `--include-ca-key` (or any secret content) requires a passphrase of at
  least 12 characters. That passphrase also seals the manifest.
- Store copies off the host. Protect any backup that contains the CA key like
  the key itself.

Restoring is described in [recovery.md](recovery.md#5-restoring-from-a-backup).

### 4.8 Diagnostics

```bash
scripts/ops/collect-diagnostics.sh [-o PATH]   # default ./vopnsense-diagnostics-<UTC>.zip
```

The bundle contains redacted logs, a state snapshot, versions, inventory,
guest health, the privileged journal tail and the console tail. The logs
include the journal of the vOPNsense units (`journal.txt`) and, with its
own budget of 1000 lines, the journal of `systemd-oomd.service`
(`host-journal.txt`), which names every cgroup oomd killed under memory
pressure or swap use. Every file
in the bundle is scanned for secrets (private keys, tokens, `password=`,
secret XML elements, known secret values). If the scan finds anything, no
bundle is produced and the findings are listed by file, line and kind.
Nothing is uploaded.

**Expected EICAR detections (c-icap self-check).** After every start of
c-icap on the guest, vop-guestd sends the harmless EICAR test string through
c-icap once (`icap://127.0.0.1:1344/avscan`) to prove that the antivirus
chain blocks with the vOPNsense block page. Each check therefore logs one
`Eicar-Test-Signature` detection in c-icap's log on the guest
(`/var/log/cicap/`) and one `FOUND` line in clamd's log, once per c-icap
process (after a boot, a proxy apply, an update or a c-icap restart). These
lines are expected and need no action. The controller records every
EICAR detection on a c-icap spool file, whenever it happens, as an `info`
antivirus event described as a possible self-check, because clamd's log
cannot tell the self-check from a client's EICAR test download through the
proxy. Such an event therefore also appears for a client's EICAR test.
Several per c-icap start, or one at other times, come from real traffic.
Any other signature is reported as a high-severity detection
(`Heuristics.Limits.Exceeded` limit hits as medium).

### 4.9 Startup and stopping

Configuration ▸ Startup controls whether `vopnsensed.service` starts at boot.
Stopping the controller (`systemctl stop vopnsensed`) does not stop the VM
or forwarding. If the controller does not answer within 5 s, `run.sh`
reports "controller unresponsive" and never starts a second controller.

## 5. Uninstall

1. Deactivate and restore the host network (see
   [recovery.md](recovery.md#4-deactivate-and-restore)), then remove the
   service:

   ```bash
   scripts/host/uninstall-service.sh --deactivate
   ```

2. Without `--deactivate`, removal is refused (exit 78) while the network is
   still activated.
   - The network counts as activated while
     `/etc/nftables.d/vopnsense_boot_guard.nft` or
     `/etc/nftables.d/vopnsense_failclosed.nft` exists.
   - `--keep-network-guard` removes everything but the fail-closed boot guard
     unit and both files. Bridged forwarding through the NICs and host
     routing on the vOPNsense bridges then stay blocked across reboots.
   - Lifting that guard later requires reinstalling and then running
     deactivate-and-restore.

Uninstalling removes the units, polkit files, desktop entry and release
copies, and renames `install.toml` to `install.toml.removed`. It keeps the
runtime root (VM, cache, telemetry, CA, backups), the accounts, the keys and
`/var/lib/vopnsense`. Delete those by hand only once you no longer need the
backups or the CA. If clients still trust the inspection CA, remove it from
them ([client-enrollment.md](client-enrollment.md#6-removal)).

## `vopnsensectl` reference

This section is generated from `vopnsensectl --help`. `vopnsensectl` talks
to the controller over `/run/vopnsense/api.sock`, or over the setup-mode
abstract socket `@vopnsense-controller`. `VOPNSENSE_API_SOCK` (a path or
`@name`) overrides the socket. `VOPNSENSE_RELEASE_DIR` names the release used
to start a setup-mode controller.

```text
Usage: vopnsensectl <COMMAND>

Commands:
  status            Controller state and capability health
  login-url         Prints a one-time browser login URL (valid 60 s)
  trust-admin-cert  Trusts the local admin CA in the user's NSS databases (browsers)
  attention         Attention items
  approvals         Approval requests
  operations        Operations
  host              Host checks and prerequisites
  backup            Backups
  updates           Updates
  diagnostics       Creates a diagnostics bundle
  network           Host network
  open-gui          Opens the GUIs (starting a setup-mode controller if none runs)
  help              Print this message or the help of the given subcommand(s)

Options:
  -h, --help     Print help
  -V, --version  Print version
```

| Command | Options and arguments | Description |
|---|---|---|
| `status` | `--json` | Controller state and capability health |
| `login-url` | — | One-time browser login URL (valid 60 s); Unix socket only |
| `trust-admin-cert` | `--dry-run` | Trusts the local admin CA in your NSS databases (`certutil`) |
| `attention list` | — | Unacknowledged attention items |
| `attention ack <ID>` | — | Acknowledges one item |
| `attention ack-all` | — | Acknowledges every item |
| `approvals list` | — | Pending approvals |
| `approvals approve <ID>` | `--confirm <CONFIRM>` (typed confirmation for disruptive approvals, `APPROVE`) | Approves a request |
| `approvals deny <ID>` | — | Denies a request |
| `operations list` | — | Recent operations |
| `operations watch <ID>` | — | Follows an operation until it ends |
| `host check` | `--json` | Host compatibility and prerequisites (works without a controller). Advisories never block; in text mode each warning is also printed as a `warning:` line on stderr. Through the controller, the advisories use the roles of the applied configuration while vOPNsense is activated (otherwise, also after deactivate-and-restore, of the newest open draft), so the administration path findings that activation asks to acknowledge (`ack_required`) appear; without a controller no roles are known and they do not. |
| `host install-prereqs` | — | Installs missing prerequisites (through the controller and polkit) |
| `backup create` | `--output <OUTPUT>`, `--include-ca-key` (asks for a passphrase) | Creates a backup |
| `backup restore <FILE>` | `--keep-ca` (keep the active inspection CA) | Restores a backup. The file's stem is the backup id. Asks for the passphrase of an encrypted backup, and for `RESTORE`, or `RESTORE AND CHANGE CA IDENTITY` when the backup holds another inspection CA. |
| `updates check` | `--wait` | Checks for updates (installs nothing) |
| `diagnostics` | `--output <OUTPUT>` | Creates a diagnostics bundle |
| `network deactivate-restore` | — | Stops vOPNsense and restores the first retained Ubuntu network backup (asks for `DEACTIVATE`) |
| `open-gui` | `--native` \| `--browser` | Opens the GUIs, starting a setup-mode controller if none runs |

Exit codes:

| Code | Meaning |
|---|---|
| 0 | success |
| 10 | the request waits for a separate approval (its id is printed) |
| 64 | usage, or a validation error (HTTP 400/422) |
| 69 | controller unreachable or feature unavailable |
| 70 | failure |
| 75 | busy or temporary (HTTP 409/503/504) |
| 77 | not authorized (HTTP 401/403) |
| 78 | configuration |

`vopnsensed --help` lists the daemon options:

- `--runtime-root-from`, `--setup-mode`, `--api-socket`;
- `--listen` (loopback only; non-loopback binds are refused), `--no-https`;
- `--ui-dir`, `--privileged-socket`, `--approval-key`, `--admin-group`,
  `--log-level`.

Its exit codes are 0 clean stop, 69 unavailable, 70 internal, 75 another
instance runs, and 78 configuration.

## Known open items

These items are open in the implemented code. No authorized FG or AT run
(`vop-qual`) has been made; the developer live runs on an isolated QA VM
and what they showed are recorded in `docs/qualification.md` (latest:
"Final live qualification (stage 6)"). Each crate README carries its own
complete list.

The stage 6 closeout changed code after that final live run (run 11): the
enrolled set handed to recovery across controller restarts, OPNsense
version matching (`26.7.11p1` = `26.7.11_1`, the most specific record
decides), guest snapshot commit and revert through the VM lifecycle, the
build summary's NET-004 skip count, the live-VM evidence checks and
clamd's file log (guestd's composed `clamd.conf` sets `LogFile`, which
os-clamav's syslog-only template never did, so the streamed clamd log was
empty on 26.7), guestd starting a stopped clamd again, and the
controller's antivirus events from clamd's log. These changes are covered by automated tests but have not
run on a live guest.

**Feasibility verification items (not yet run against real components):**

- **FG-01: DVD-only releases.** An OPNsense release that publishes only a
  DVD image cannot be provisioned. The scripted serial installer is not
  implemented, so such releases are flagged and refused. The console
  automaton's prompts and the `first-boot.sh` commands have been run only
  against OPNsense 26.7 nano images and a scripted fake console.
- **FG-02: remaining networking.** The live runs covered an untagged
  dual-stack LAN and WAN (static ULA prefixes, SLAAC/DHCPv6, RA, NDP
  learning). VLAN-tagged protected networks, PPPoE on the WAN and
  delegated (tracked) IPv6 prefixes were not exercised.
- **FG-03 / FG-08: OPNsense versions and privileges.** The developer live
  runs applied every rendered section to OPNsense 26.7 (26.7.11p1) with
  os-squid 1.5, os-c-icap 1.9, os-clamav 1.8.1 and Suricata 8; the models
  validated and the services ran. Still unconfirmed:
  - the OPNsense API privileges (currently `page-all`);
  - the compat entries for 26.1 and 24.7 (only 26.7 was checked);
  - the base/kernel set update after a core update.
- **FG-04: remaining measurements.** Transparent and explicit HTTP/HTTPS
  inspection over IPv4 and IPv6, enrollment, SNI exclusions, the
  transaction id and the recursion limit were shown live. Still to
  measure on the qualified build:
  - that c-icap streams while scanning and holds the tail
    (`SendPercentData`, AT-15: bytes released before a detection), and
    whether clamd's size limits are inclusive;
  - the Suricata flow-record latency;
  - IPS (drop) mode: the network IDS ran only in alert mode with the full
    ET set, and the payload IDS only alerted (AT-11 is partly validated);
    no drop verdict of either instance was observed live;
  - the include's IPv6 gateway listeners (`http_port`/`https_port
    [<IPv6 gateway>]`, design 15.1) after a guest reboot or an IPv6
    address change. Squid binds them when it starts, and FreeBSD refuses
    to bind an address that is absent or still tentative (duplicate
    address detection). The live runs started Squid only after the
    apply's interface reconfigure; whether Squid 7.7 then starts without
    the listener (IPv6 interception of that network times out) or does
    not start at all (an inspection outage, fail closed) is not verified.

  For explicit-proxy requests to host names, the payload-IDS replay uses a
  placeholder destination address (see design 0.3).
- **FG-05: cache residency and verdict reuse.** Verify the REQMOD-before-hit
  ordering that verdict reuse relies on. Measure the cost of the PURGE that
  is sent for every GET/HEAD without a current verdict.
- **FG-06: fail-open timing.** The 60 s and 120 s objectives, and WAN
  reacquisition over PPPoE/DHCP, are unmeasured.
- **FG-07: throughput.** 1 Gbps goodput, netmap IPS on virtio and
  single-worker Squid throughput are unmeasured.
- **Setup-mode handover.** The handover from the setup-mode controller to
  the installed service (installer adopting the runtime root created by the
  wizard, then `vopnsensed.service` starting on it) has been tested only with
  `vopnsense-install --dry-run`, not on a real host.

**Target hardware (Minisforum MS-A2).** The appliance host has been
inventoried, but nothing has been run on it as an appliance. Its own work
items, HW-01 to HW-12 in
[`qualification.md`](qualification.md#target-appliance-host-2026-12-15),
cover the choice of role NICs and the administration path, X710 hardware
VLAN filtering and NET-004, the host firewall (ufw is installed but
`ENABLED=no` on this host, so it filters nothing) and libvirt `default`
network, NetworkManager/netplan coexistence, memory and storage headroom
(since the 2026-12-16 reinstall `/srv` is a separate volume), unattended
restart, power and thermal recording, and the lab peers that
FG-02, FG-06 and FG-07 need. `vopnsensectl host check` and the
prerequisites view now report the host-side findings of these items as
advisories (host firewalls, libvirt NAT networks and IP forwarding, NICs
managed by both NetworkManager and systemd-networkd, the administration
path, power, memory, boot and desktop services). vop-host's inventory
also computes the matching QUAL-001 facts (platform identity, CPU power,
GRUB and EFI boot settings, NIC private flags and firmware) with the
qualification profile and the NIC and runtime-root advisories
(`nic.vlan_filter_fixed`, `nic.fw_lldp`, `storage.runtime_root_shared`).
`GET /host/inventory` carries the advisories, the qualification profile
and its fingerprint, and per NIC the master and the systemd-networkd and
NetworkManager facts; `vop-qual` records the fingerprint with
`HostInventoryRecorded` (QUAL-001). Activation and an apply that moves a
role to another NIC ask for an acknowledgement of the administration
path findings (3.1), draft validation warns about role NICs that another
network manager configures (3.3), and a failed bootstrap names the host
firewall (3.4). This is tested with fixtures captured on the MS-A2
(2026-12-16) and fake host ports; it has not run there as part of an
installed controller. With IPv4 forwarding on at activation (libvirt's NAT network turns it on),
the bridges inherit `forwarding=1` (`forwarding.ipv4_on`: a warning before
activation; a note once vOPNsense is activated, and while the fail-open
fallback, which needs forwarding, is active). Fail-closed
no longer depends on that: the route guard `inet vopnsense_failclosed`
drops the host's routing on the vOPNsense interfaces, and the fail-closed
check passes while it is loaded (see "libvirt NAT networks and host
forwarding" below). A stop or restart of an active or enabled
`nftables.service` still removes every nftables table, the boot guard, the
route guard and the management-link guard included, because the unit's
stock `ExecStop` is `nft flush ruleset` whatever `/etc/nftables.conf`
contains (`firewall.nftables_flush`). A reload (with `flush ruleset` in that
file, Ubuntu's stock one) is followed by a reload of
`vopnsense-boot-guard.service`, which loads the route guard again but not
the boot guard, and skips the route guard while the fail-open fallback
table `inet vopnsense_fallback` is loaded. systemd passes the reload on only
while that unit is active, and the unit becomes active only at the first
boot after activation (activation writes the guard files but does not
start it). Until that reboot, a reload with `flush ruleset` removes the
route guard as well. After a stop or restart, or such a reload, run
`sudo systemctl reload vopnsense-mgmt-guard.service` and then `sudo
systemctl restart vopnsensed.service`: the controller loads the route
guard again when it brings the VM up, if the helper reports it missing
and the fail-open fallback is not loaded. While vOPNsense is activated,
the prerequisites view warns when the route guard is missing
(`forwarding.route_guard`, from the helper's `HostForwardingStatus`).
The boot guard comes back with the next boot, an activation, a start of the
VM or a fail-closed recovery. A restart of `vopnsense-privileged.service`
(an upgrade, a crash) does not load it while the VM runs: once the
controller has released the guard, the helper keeps a marker in
`/run/vopnsense-privileged` until the next boot and loads only the route
guard. If the marker is missing or damaged, the helper loads the boot guard,
which drops all bridged LAN and WAN traffic; the controller then releases it
when it next starts (`sudo systemctl restart vopnsensed.service`) and has
verified the guest healthy, without restarting the VM.

Memory and thermal series (HW-06, HW-09): the controller samples swap
(`host.swap.total`, `host.swap.used`), memory pressure
(`host.mem.pressure.{some,full}.{avg10,avg60}`), the CPU temperature per
sensor (`host.cpu.temp`, label `sensor`, e.g. `k10temp/Tctl`) and the CPU
clock (`host.cpu.freq.{min,avg,max}` from `scaling_cur_freq`) every 2 s,
next to CPU, memory and disk. vop-qual exports these series through
`POST /telemetry/export` for the windows of the FG-07/AT-32 trials and of
the soak (one export per group of trials less than 15 minutes apart) and
keeps them as `logs/host-resources.jsonl`, with the peaks per trial in the
step's evidence. systemd-oomd's kills reach the evidence only
through a diagnostics bundle (`host-journal.txt`), for example from the
soak's evidence checkpoint; vop-qual does not read the journal itself, and
the privileged `ReadJournal` operation reads only the helper's own
operation journal. None of this has run on the MS-A2 under load.

**Functional gaps:**

- **libvirt NAT networks and host forwarding (HW-04).** libvirt's `default`
  network (NAT, `virbr0`) writes `net.ipv4.ip_forward=1` when it starts,
  and the kernel then sets `forwarding=1` on every interface, `br-wan` and
  `br-lan` included. vOPNsense does not turn it off. Its route guard, the
  nftables table `inet vopnsense_failclosed`, drops every packet the host
  would route to or from `br-wan`, `br-lan`, their VLAN devices, `vop-ppp0`
  and `vopmgmt0`. It is loaded at activation, at every boot by
  `vopnsense-boot-guard.service` (before libvirt), and by the privileged
  helper when it starts; the controller loads it when it brings the VM up
  and the helper reports it missing (not during fail-open). While
  vOPNsense is activated, the prerequisites view shows
  `route_guard_loaded` from the helper's `HostForwardingStatus` as the
  warning `forwarding.route_guard` when the guard is missing outside
  fail-open, and the libvirt network and forwarding findings as notes. It
  stays loaded in normal operation, so other VMs
  on `virbr0` keep their NAT while the host never routes the protected
  networks. The fail-open fallback removes it while it routes and loads it
  again before it stops. Limits:
  - the route guard relies on bridge netfilter being off. Activation turns
    `net.bridge.bridge-nf-call-*` off when `br_netfilter` is loaded, the
    privileged helper turns them off again when it starts while the
    topology is applied (a module loaded at boot comes back with the keys
    on), and deactivate-and-restore puts the captured values back. If
    something loads the module, or turns the keys on, after the helper
    started (Docker does), the route guard and the host firewall's FORWARD
    rules drop all bridged traffic (fail closed) until the helper's next
    start. The host check warns (`forwarding.br_netfilter`). A file in
    `/etc/sysctl.d` that sets the three keys to 0 covers a module loaded
    at boot (`/etc/modules-load.d`); a service that turns them on itself,
    as Docker does, should not run on the appliance;
  - an install activated before the route guard existed gets it the next
    time `vopnsensed` brings the VM up (controller start, VM start), when
    it is activated again, or with the first fail-closed episode. Each of
    these also writes its persisted file, which
    `vopnsense-boot-guard.service` loads at boot;
  - if no other VM uses the `default` network, disabling it before
    activation (`sudo virsh net-autostart --disable default; sudo virsh
    net-destroy default`, then `sudo sysctl -w net.ipv4.ip_forward=0`) is
    still the simpler host. Deactivate-and-restore puts back the
    `ip_forward` value captured at activation.

  Not run on the appliance host.
- **ufw's FORWARD policy and fail-open (HW-03).** With ufw enabled and its
  default forward policy `DROP` (`DEFAULT_FORWARD_POLICY="DROP"` in
  `/etc/default/ufw`), the host's `filter FORWARD` chain drops what the
  fail-open fallback routes between `br-lan` and the WAN. vOPNsense's
  fallback table accepts the traffic, but a drop in another table still
  drops it. Fail-open then does not route (the outcome is fail-closed).
  The host check warns (`firewall.ufw_forward`). The remedy is ufw route
  rules for the protected networks or `DEFAULT_FORWARD_POLICY="ACCEPT"`;
  that the remedy lets the fallback route is not verified (it needs the
  FG-06 fail-open run).
  Normal operation is not affected: bridged traffic does not pass the
  host's forward hooks while bridge netfilter is off.
- **General bridge confinement in normal operation (design 12.1).**
  The optional Ubuntu client has separate confinement rules for its
  virtual link to the VM. The following gap concerns the physical ports.
  Releasing the boot guard leaves the general `bridge vopnsense_bridge`
  table unloaded. The fail-open fallback loads its own variant while it
  routes, then installs the normal variant at deactivation. That variant
  stays loaded until the next boot or deactivate-and-restore. Loading it
  at startup still requires a live check that the routing probe's veth
  and the rogue DHCP probe work.
- **A fallback activation that fails after its tables are loaded.** A
  `FallbackActivate` that fails after it loaded `inet vopnsense_fallback`
  (for example when dnsmasq or the WAN does not start) keeps the table and
  its record, so the next attempt resumes. When recovery gives up on
  fail-open after `fallback_max_attempts` and switches to fail-closed, it
  loads both guards but does not deactivate the fallback first, so the
  fail-closed check (`fallback_loaded`) never passes and the
  `host-forwarding-not-disabled` alarm repeats. The host is closed (the
  route guard is loaded again). A failed route guard removal no longer
  ends here because that activation is undone. Deactivate-and-restore
  sends `FallbackDeactivate` when an applied revision exists and clears
  this state.
- **NetworkManager release check (HW-05).** After the topology is applied,
  a role NIC that NetworkManager still manages (`nmcli` state other than
  `10 (unmanaged)`) or that still carries a global address is reported as a
  warning in the operation's result, not as a failure: the activation's
  "apply host bridge topology" step and the configuration apply's
  `host-topology` step show the helper's message, with these warnings and
  the bridge netfilter keys it turned off. It becomes an error
  only after the HW-05 live check confirms that NetworkManager reports
  state 10 after `nmcli general reload conf`.

- **Host firewall on the management bridge.** The guest fetches its
  bundle, plugin packages and content from the controller over the
  management network (`vopnsense-mgmt`, bridge `vopmgmt0`). A host
  firewall that drops inbound connections by default (ufw's default input
  policy, firewalld zones) drops these connections too, and activation
  stalls while the guest waits for the controller. vOPNsense does not
  change the host's own firewall. On such hosts, allow inbound traffic on
  `vopmgmt0` from the guest's management address before activation (for
  ufw: `sudo ufw allow in on vopmgmt0`). Found on the developer QA host,
  whose live runs therefore run the controller inside the QA client VM.
  The host check now warns before activation (`firewall.ufw` when ufw is
  enabled with a deny input policy and no `vopmgmt0` rule,
  `firewall.firewalld`, `firewall.nftables` for an input `policy drop` in
  `/etc/nftables.conf`; `firewall.ufw_forward` when ufw's forward policy
  would drop the fail-open fallback's routing), the review step lists the
  input-path warnings next to Activate, and a bootstrap that fails or a
  `vop-guestd` that does not answer adds the first of them to the
  operation's message. It cannot see rules loaded
  by other tools (Docker, iptables-persistent, a hand-loaded ruleset),
  files included from `nftables.conf`, or whether ufw's root-only
  `user.rules` already allows `vopmgmt0`; it says so instead.
- **clamd command access on the guest.** clamd listens on loopback TCP
  `127.0.0.1:3310` for c-icap (design 17.1, the final transport) and on its
  Unix socket for vop-icapd and clamdscan, which os-clamav leaves
  world-writable (`srw-rw-rw-`). Every local process on
  the guest (Squid and its helpers, the web GUI, the enrollment page) can
  therefore send clamd commands, including `SHUTDOWN` (the antivirus chain
  goes down; the failure policy then applies, fail closed by default),
  `RELOAD` and `SCAN` of files the `clamav` user can read. pf cannot
  restrict loopback traffic on OPNsense (it skips `lo0`). Accepted risk
  until c-icap-modules or clamd fix descriptor passing over the Unix
  socket, which would allow a group-restricted socket instead (design
  0.3, "c-icap configuration on 26.7").
- **Stopped clamd is started again by guestd.** guestd starts a stopped
  clamd again within about 60 s while ClamAV is enabled (`service
  clamav_clamd enabled`), through `configctl clamav start` and the
  verified start path (for example after clamd exited because it could
  not open its `LogFile`). Every start guestd makes counts towards a
  backoff of 2 min doubling to 30 min, including starts that pass
  verification; the backoff resets once clamd has run with the overlay
  for 10 min after guestd's last start, or while ClamAV is disabled.
  Health reports clamd down (fail closed) meanwhile. A `clamav stop`
  through guestd keeps clamd down until the next start or restart
  requested through guestd; guestd keeps that in memory only, so it is
  lost when guestd restarts. Stopping clamd from the GUI while ClamAV
  stays enabled is undone within a minute: disable ClamAV to keep it
  down. guestd's start never overlaps another clamav action such as an
  apply's `clamav restart`. Not yet run live.
- **clamd detections from clamd's log.** The controller turns clamd's
  `FOUND` lines into antivirus security events: c-icap scans are
  `blocked`, on-demand scans `alerted`, vop-icapd's own scans are skipped
  (vop-icapd reports them itself). The events carry no client, URL or
  path, because clamd's log does not attribute c-icap scans. Not yet run
  live. A limit hit (`Heuristics.Limits.Exceeded`) from clamd's log raises
  the live metrics' AV detection count but is counted as an incomplete
  scan, not a detection, in the telemetry statistics (as for vop-icapd's
  own limit events).
- **Policy exceptions.** Only IDS-rule exceptions have a producer. Exceptions
  for the firewall, AV, HTTPS inspection and allow/block are refused with
  422. They are never stored and never silently ignored.
- **Block page or terminated download.** When inspection fails or blocks a
  response before any body byte was released, the client gets the `403`
  block page (objects up to the **Inspection hold window**,
  `proxy.hold_window`, 256 KiB by default). After bytes were
  released (larger downloads streamed while scanning, AV-003), the download
  is cut off instead (no final chunk). The browser then shows a network or
  incomplete-download error, not a block page. The Security view records
  both cases with the bytes released.
- **Restore with a CA change.** Restoring a backup whose inspection CA
  differs from the active one is refused on an installed appliance. Restore
  it with `--keep-ca`, or rotate the CA instead.
- **Guest firmware snapshots.** Snapshots run `virsh` as the controller user.
  The VM directory `<root>/vm` is owned by that user (`vopnsense:vopnsense`
  0750, never group-writable for QEMU), so it can write and remove the
  overlay and the saved domain XML; the installer restores that ownership
  and mode on every install and upgrade. If the directory is not writable,
  the snapshot fails before the domain is touched and names the remedy (run
  `scripts/host/install-service.sh` again). libvirt itself merges the
  overlay with `blockcommit` on the running domain; a VM shut off after the
  update is started through the lifecycle first. A live snapshot create,
  commit and revert on the appliance host has not been run yet. Further
  limits:
  - a commit that stops after `blockcommit` was issued is never reverted
    automatically: the operation fails with the manual steps, and the
    critical alarm `vm-snapshot-intervention` stays until you acknowledge
    it after finishing the commit by hand;
  - the revert waits up to 120 s for the guest to shut down, while the
    lifecycle expects a stop for 60 s. A slower shutdown is logged as an
    unexpected stop and marks the guest lost until the VM is started again
    (no failure event, no automatic restart: recovery is stopped during the
    revert).
- **Foreign VMs.** Foreign VMs that the helper cannot address must be shut
  down by hand: names that the helper's id pattern rejects, and LXD/Incus VMs
  seen only by the process scan. The modular libvirt socket `virtqemud.socket`
  gets remedy text only.
- **Delegated IPv6 prefixes.** Until the delegated (tracked) IPv6 prefixes
  are known, a fail-closed IPS outage blocks all IPv6 forwarding (`::/0`),
  and they are missing from Suricata's `HOME_NET`. Until a network's IPv6
  gateway address is known, enrolled clients' IPv6 web traffic on it is
  dropped rather than intercepted: the interception rule then targets
  `::1`, which FreeBSD discards, so connections time out without a reset
  (it is never routed directly). Not exercised live.
- **Kea backend.** With the Kea DHCP backend, local names are not registered
  in Unbound. NET-006 is met only with dnsmasq.
- **Rogue DHCP check (NET-004).** Before a network's DHCPv4 or DHCPv6
  server goes from off to on (at activation: every network with DHCP), the
  privileged helper sends one DHCPDISCOVER and/or DHCPv6 Solicit on that
  segment of the physical LAN NIC (untagged or 802.1Q-tagged) and listens
  5 s. A LAN NIC that is down (nothing on Ubuntu configures it before the
  first activation) is set up for the probe, waits up to 10 s for its link
  and is set down again. Any answer refuses the operation with the critical
  alarm `rogue-dhcp-server` (server address and MAC): disable or
  disconnect the other server (typically the old router's DHCP) and run
  the operation again. An incomplete probe refuses it as well; then check
  the LAN interface and its cable. A LAN port without a link counts as a
  network without another server (the helper logs it), so connect the LAN
  before activating. Not yet verified on hardware: a NIC that filters
  VLAN tags in hardware even in promiscuous mode could hide a foreign
  server on a VLAN. The host inventory flags such NICs
  (`nic.vlan_filter_fixed`, for example the MS-A2's X710 ports, HW-02). The prober itself is tested on real kernel interfaces
  in an unprivileged network namespace
  (`tests/integration/tests/rogue_dhcp_netns.rs`).
- **Enrolled clients on new addresses (PRX-003, PRX-007): residual
  limits.** A new address of an enrolled client (an IPv6 temporary or new
  SLAAC address, a manually set IPv4) is never routed directly: the guest's
  pf anchor `vop_ether` resets TCP 80/443 (and UDP 80/443 while QUIC is
  blocked) from an enrolled MAC whose address is not yet in the enrolled
  tables. Once the address is learned from the NDP/lease stream and the
  tables are pushed (the next controller tick), new connections are
  intercepted; dual-stack browsers fall back to the learned address
  meanwhile. Clients that are not enrolled are not affected. The final
  live run showed all of this with a QA client VM on the LAN over IPv4 and
  IPv6. Limits:
  - about one second after each OPNsense filter reload, until guestd has
    re-inserted the anchor hooks, new addresses are not reset (OPNsense
    26.7 has no `ether` rules of its own);
  - when the guest does not accept the withdrawal of a de-enrolled client,
    its addresses stay in the tables (it stays intercepted) for up to four
    controller ticks (about one minute) while the withdrawal is retried,
    and the warning says that its web traffic may be refused meanwhile;
  - a MAC is not strong identity (design 15.3): a device that changes its
    MAC (per-network private MAC) is treated as a new, unenrolled client
    (direct routing), and a device spoofing an enrolled MAC on the same
    segment has its unlearned addresses reset.

  guestd reports a classification that is not effective in `/v1/health`
  (pf detail); the controller raises the warning
  `link-layer-classification` and pushes again.
- **Enrolled set after a controller restart (FAIL-004, FAIL-005).** The
  controller persists the enrolled set and hands it to recovery before
  recovery's first health input, so an inspection outage that is already
  under way when the controller starts blocks (fail closed) or routes (fail
  open) the right clients at once. Limits:
  - on the first start after an upgrade there is no persisted set yet. If
    the guest is also unreachable then, recovery starts without a set (a
    warning is logged) until the first classification that rests on a lease
    read or NDP observation;
  - after a restart, IPv6 addresses known only from the NDP stream (SLAAC,
    temporary) are missing from the first classification, which reads only
    leases, until the NDP stream reports them again (at most 300 s).
    Meanwhile their web traffic is handled like that of a new, unlearned
    address (reset by the `vop_ether` rules), and a fail-closed outage in
    that window does not block those addresses.
- **URL redaction in icapd records.** `vop-icapd` strips user info, query
  and fragment only; token-like path segments are redacted when the
  controller stores the records (`vop_telemetry::redact`). The cache
  inventory (vop-cache, guestd) redacts them itself.
