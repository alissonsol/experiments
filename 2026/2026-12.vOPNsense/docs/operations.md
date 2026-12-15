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

Every change to the appliance follows **draft → validate → plan → approve →
apply**. Disruptive actions require a typed confirmation phrase:

| Phrase | Used for |
|---|---|
| `APPLY` | a disruptive configuration plan |
| `APPROVE` | a disruptive approval request |
| `ACTIVATE` | activation from the setup wizard |
| `FAIL OPEN` | switching the failure policy to fail-open |
| `FORCE STOP` | a forced VM stop |
| `PURGE` | purging the whole cache |
| `RESTORE` | restoring a backup |
| `RESTORE AND CHANGE CA IDENTITY` | restoring a backup that holds a different inspection CA |
| `DEACTIVATE` | deactivate-and-restore |
| `COMPROMISED` | marking the inspection CA compromised |
| `UPDATE` | applying disruptive updates |

## 2. Build

### 2.1 Get the source

The project is delivered as a source tree. Place it at `~/git/vOPNsense`
(DEV-002), for example:

```bash
git clone <repository-url> ~/git/vOPNsense
cd ~/git/vOPNsense
./build.sh
```

`build.sh` and `run.sh` locate the project from their own path, so they work
from any working directory (for example `~/git/vOPNsense/run.sh`). Keep the
runtime root outside this tree (section 3.3).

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

## 3. First run, installation and activation

### 3.1 Before you start

- Use a dedicated host. Activation takes over the two role NICs, creates the
  bridges `br-wan`/`br-lan` and stops forwarding on the host. Plan
  console or out-of-band access in case the host network changes under you.
- Check the host without changing anything:
  `scripts/host/check-prerequisites.sh` (wraps `vopnsensectl host check
  --json`; it works without a controller).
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
graphical session the native GUI opens, and the browser login URL is also
printed. Without a graphical session, status and the URL are printed.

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
   In the installed controller it is created through the privileged helper.
2. **Prerequisites.** The installed controller installs the missing
   packages after an approval, through the helper's `apt` operation. (In
   setup mode only the operating-system check runs; there the API answers a
   package installation request with an explanation and the `apt-get`
   command if you prefer to install them yourself.) Ubuntu release upgrades are never offered. The OPNsense VM
   boots with BIOS (SeaBIOS, part of `qemu-system-x86`), because the
   OPNsense nano image has no EFI system partition. The UEFI firmware
   package `ovmf` is therefore optional: it is offered but blocks activation
   only when UEFI boot is configured.
3. **Interfaces & roles, WAN, LAN/VLANs, Management, Resources, DNS,
   Firewall/port-forwards.**
4. **Failure policy.** Fail-closed is the default. Fail-open requires you to
   acknowledge the disclosures (absent protections; explicit proxy
   unavailable) and to type `FAIL OPEN`. See [recovery.md](recovery.md).
5. **IDS inventory approval, Exclusions approval.** HTTPS inspection is not
   enabled before an exclusion policy has been approved. The default
   catalogue contains *illustrative* banking, healthcare and government
   entries. Edit them before you approve.
6. **CA creation, Cache/AV, Telemetry, Startup.**
7. **Review plan & activate.** Validate, Plan, then **Activate** with
   `ACTIVATE`.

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
- prepares the runtime root and adds you to `vopnsense-admin`;
- enables `vopnsense-boot-guard.service`, `vopnsense-privileged.socket` and
  `vopnsensed.service`;
- as its last step, switches `/opt/vopnsense/current` and writes
  `install.toml`.

It never changes host networking or starts the VM. Log out and back in, or
use `newgrp vopnsense-admin`, so that the new group membership applies to
your session.

### 3.4 What activation does

Activation runs as one operation with rollback. A step that fails undoes the
completed steps in reverse order:

| Step | Undo |
|---|---|
| prerequisites, hypervisor exclusivity | — |
| host network capture (kept for deactivate-and-restore) | — |
| OPNsense image download and verification (stable releases only, nano image, RSA signature with the pinned key for the release series) | — (verified image kept) |
| VM definition and disks | — |
| host bridge topology | restore the pre-activation capture |
| boot guard (fail-closed nftables bridge table) | removed |
| VM start with links down | VM stopped |
| unattended bootstrap over the serial console (config.xml, guest bundle, `vop-guestd`) | guest link dropped |
| configuration apply | — (revision stays applied) |
| links up once the guest is healthy | recovery stopped |

After a reboot, `vopnsensed` follows the startup sequence of design 4.4:

1. prerequisites;
2. interface identities;
3. boot guard;
4. VM start with links down;
5. guest health and capability verification;
6. links up.

The state becomes `operational` once every enabled mandatory capability
verifies. The objective is 180 s from the later of "Ubuntu ready" and
"controlled WAN ready" (FAIL-005; not yet measured).

## 4. Day-2 operations

### 4.1 Opening the GUIs

- `./run.sh` (both GUIs), `./run.sh --native`, `./run.sh --browser`.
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

**Monitoring.**

| View | Content |
|---|---|
| Overview | state, uptime, version, capability grid with last-verified times, failure policy |
| Host | CPU, memory, disk |
| VM | status, allocated vs actual resources |
| OPNsense | installed, available and qualified versions; service health |
| Interfaces | link, speed, errors, counters and rates per NIC/VLAN |
| Security health | firewall, network IDS, payload IDS, AV (freshness, alert and block counts) |
| Proxy & cache health | utilization, hit ratios, savings estimate |
| Operations & events | timeline of operations and events |

**Configuration.**

- **Setup wizard** (Section 3.3).
- **Network**, **Firewall & Segmentation**, **Inspection & Exclusions**,
  **Clients & Enrollment**.
- **CA**: identity, fingerprint, package export, LAN download page, rotation,
  compromise, removal instructions.
- **Proxy & Cache**, **Antivirus limits** (including verification of the
  effective limits), **Storage & Retention**, **Updates & Advisories**,
  **Backups & Restore**, **VM & Resources**.
- **Startup**: autostart of `vopnsensed.service`.
- **Failure behavior**, **Diagnostics**, **Deactivate & Restore**,
  **Components & Compatibility**.

Every configuration page shows current vs proposed values and has Validate,
Plan (impact), Apply, Discard and the revision history. When two operators
edit concurrently, the later save gets a 409 with a three-way diff. It is
never merged silently.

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
| Clients | enrolled vs direct, status, reason, binding, CA generation, last probe, actions |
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
  (configurable 5–60 s per user), and a banner with **Acknowledge** stays
  visible. Enter works on the focused button.
- Acknowledging in any GUI, or with `vopnsensectl attention ack <id>` or
  `ack-all`, records who acknowledged and when, and stops the sound in every
  session at once. Acknowledging does not resolve the underlying alarm or
  approval.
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
- restores.

Approve in the GUI, or with
`vopnsensectl approvals approve <id> [--confirm APPROVE]`. An approval token
is bound to the exact operation, valid for 5 minutes and single-use. The
privileged helper checks it again. Approval requests left over from a
previous controller run are expired at start.

### 4.5 Status and operations

```bash
scripts/ops/status.sh [--json]          # vopnsensectl status
vopnsensectl operations list
vopnsensectl operations watch <id>      # exit 0 succeeded, 70 failed/cancelled/rolled back
```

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

- **Automatic updates:** IDS rules and ClamAV signatures. New IDS rules
  start in alert mode.
- **Updates that need approval** (Configuration ▸ Updates & Advisories):
  Ubuntu packages, OPNsense firmware and plugins, the guest bundle, and
  vOPNsense releases. Each item states whether it is disruptive and the
  expected interruption. Disruptive items need the phrase `UPDATE`.
  - An incompatible candidate is marked `incompatible` and is never
    substituted.
  - Before applying, an automatic backup is taken. For guest firmware, the
    guest `config.xml` is also backed up and a disk-only VM snapshot is
    taken; the snapshot is rolled back if the update fails.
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

Automatic backups are taken before every disruptive change. Retention keeps
the newest 10, one per day for 7 days, and pinned backups. On demand:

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
guest health, the privileged journal tail and the console tail. Every file
in the bundle is scanned for secrets (private keys, tokens, `password=`,
secret XML elements, known secret values). If the scan finds anything, no
bundle is produced and the findings are listed by file, line and kind.
Nothing is uploaded.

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
   - `--keep-network-guard` removes everything but the fail-closed boot guard.
     Bridged forwarding through the NICs then stays blocked across reboots.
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
| `host check` | `--json` | Host compatibility and prerequisites (works without a controller) |
| `host install-prereqs` | — | Installs missing prerequisites (through the controller and polkit) |
| `backup create` | `--output <OUTPUT>`, `--include-ca-key` (asks for a passphrase) | Creates a backup |
| `backup restore <FILE>` | `--keep-ca` (keep the active inspection CA) | Restores a backup. The file's stem is the backup id. Asks for the passphrase of an encrypted backup, and for `RESTORE`, or `RESTORE AND CHANGE CA IDENTITY` when the backup holds another inspection CA. |
| `updates check` | `--wait` | Checks for updates (installs nothing) |
| `diagnostics` | `--output <OUTPUT>` | Creates a diagnostics bundle |
| `network deactivate-restore` | — | Deactivates vOPNsense and restores the captured host network (asks for `DEACTIVATE`) |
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

These items are open in the implemented code. They are in addition to the
fact that no FG or AT has been run. Each crate README carries its own
complete list.

**Feasibility verification items (not yet run against real components):**

- **FG-01: DVD-only releases.** An OPNsense release that publishes only a
  DVD image cannot be provisioned. The scripted serial installer is not
  implemented, so such releases are flagged and refused. The console
  automaton's prompts and the `first-boot.sh` commands have been tested only
  against a scripted fake console.
- **FG-03 / FG-08: OPNsense field names.** The developer live runs
  (qualification.md "Live controller activation") applied the rendered
  sections to OPNsense 26.7 with os-squid 1.5, os-c-icap 1.9 and os-clamav
  1.8.1 installed; every merged model (CICAP, ClamAV, Firewall Alias, IDS,
  Proxy, Unbound) passed the model validation, `squid -k parse` was clean,
  and the IDS, c-icap and ClamAV field names were corrected against 26.7.
  Still unconfirmed:
  - the OPNsense API privileges (currently `page-all`);
  - the compat entries for 26.1 and 24.7 (only 26.7 was checked);
  - the base/kernel set update after a core update.
- **FG-04: Squid, decrypted inspection and AV limits.** To confirm on the
  qualified Squid and OPNsense 26.7:
  - which port Squid's `localport`/`localip` report for intercepted
    connections, and that the trust probe's fake CONNECT is allowed;
  - that the include is the single ICAP owner, that `logformat vop` parses,
    and which IPv6 interception form and transaction-id variant are used;
  - that Unbound accepts the per-network `view:` include.

  For explicit-proxy requests to host names, the payload-IDS replay uses a
  placeholder destination address (see design 0.3). The clamd/c-icap limits
  (inclusive or not, nested archives, `SendPercentData` holding the tail)
  and the Suricata flow-record latency also need measurement.
- **OPNsense 26.7 clamd limits (AV-002).** os-clamav 1.8.1 cannot set
  `StreamMaxLength`, `MaxEmbeddedPE`, `MaxScanTime` or `AlertExceedsMax`.
  vop-guestd therefore runs clamd with a composed configuration:
  `/usr/local/vopnsense/etc/clamav/clamd.conf`, selected by
  `/usr/local/etc/rc.conf.d/clamav_clamd`. Do not edit or remove these
  files on the guest; guestd rewrites them within 60 s. A problem with them,
  or a clamd that runs without them (also after a failed restart), shows
  clamd as not running in the Health view (fail closed) until guestd has
  seen clamd running with them. The
  `clamconf` check and the rc.conf.d mechanism still have to be confirmed on
  the live guest (design 0.3 "ClamAV limits on 26.7").
- **Block page or terminated download.** When inspection fails or blocks a
  response before any body byte was released, the client gets the `403`
  block page (objects up to the 256 KiB tail-hold window). After bytes were
  released (larger downloads streamed while scanning, AV-003), the download
  is cut off instead (no final chunk). The browser then shows a network or
  incomplete-download error, not a block page. The Security view records
  both cases with the bytes released.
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

**Functional gaps:**

- **IDS rule inventory sync.** The guest API has no endpoint that returns the
  Suricata rule files after `configctl ids update`. Until one is added, the
  controller cannot build the rule inventory from the guest. Network IDS then
  runs alert-only without rule overrides, and the coverage statement says so.
- **Policy exceptions.** Only IDS-rule exceptions have a producer. Exceptions
  for the firewall, AV, HTTPS inspection and allow/block are refused with
  422. They are never stored and never silently ignored.
- **Restore with a CA change.** Restoring a backup whose inspection CA
  differs from the active one is refused on an installed appliance. Restore
  it with `--keep-ca`, or rotate the CA instead.
- **Guest firmware snapshots.** Snapshots run `virsh` as the controller user.
  The VM directory must be writable by that user (group `libvirt-qemu`) for
  overlay removal and offline commit. Packaging does not set this up yet.
- **Foreign VMs.** Foreign VMs that the helper cannot address must be shut
  down by hand: names that the helper's id pattern rejects, and LXD/Incus VMs
  seen only by the process scan. The modular libvirt socket `virtqemud.socket`
  gets remedy text only.
- **Delegated IPv6 prefixes.** Until the delegated (tracked) IPv6 prefixes
  are known, a fail-closed IPS outage blocks all IPv6 forwarding (`::/0`),
  and they are missing from Suricata's `HOME_NET`.
- **Kea backend.** With the Kea DHCP backend, local names are not registered
  in Unbound. NET-006 is met only with dnsmasq.
- **Rogue DHCP check (NET-004).** Before a network's DHCPv4 or DHCPv6
  server goes from off to on (at activation: every network with DHCP), the
  privileged helper sends one DHCPDISCOVER and/or DHCPv6 Solicit on that
  segment of the physical LAN NIC (untagged or 802.1Q-tagged) and listens
  5 s. Activation probes before it changes the host network; a
  configuration apply probes before it writes anything. Any answer refuses
  the operation with the critical alarm `rogue-dhcp-server` (server address
  and MAC); an incomplete probe refuses it too. Disable or disconnect the
  other server (typically the old router's DHCP) and run the operation
  again: it probes again and clears the alarm. Not yet verified on
  hardware: a NIC that filters VLAN tags in hardware even in promiscuous
  mode could hide a foreign server on a VLAN (qualification item). The
  prober itself runs on real kernel interfaces in the integration tests
  (`tests/integration/tests/rogue_dhcp_netns.rs`: veth pair and 802.1Q
  sub-interface in an unprivileged network namespace, kernel DHCPv4 and
  DHCPv6 servers, the controller gate through the real helper).
- **Enrolled clients on new addresses (PRX-003, PRX-007).** Implemented;
  residual limits only. Interception matches enrolled clients by their
  learned addresses (`vop_enrolled4/6`). A new address of an enrolled
  client (an IPv6 temporary or new SLAAC address, a manually set IPv4) is
  not routed directly: the guest's pf anchor `vop_ether` tags the frames of
  every enrolled MAC on its bound network's interface, and TCP to ports 80
  and 443 (and UDP 80/443 while QUIC is blocked) from a tagged source whose
  address is not in the tables is reset at once. Approved no-interception
  destinations (and QUIC exceptions) stay reachable. Once the address is
  learned from the NDP/lease stream and the tables are pushed (the next
  controller tick), the client's new connections are intercepted; dual-stack
  browsers fall back to the learned address meanwhile. Clients that are not
  enrolled are not affected (their frames match no rule), and nothing is
  tagged while interception is stopped under fail-open, before the
  exclusion policy is approved, or while recovery handles a failure under
  the fail-open policy: the tags are withdrawn before recovery empties the
  enrolled tables, so enrolled clients are routed directly as the policy
  says, and they return after recovery has restored the tables. Under
  fail-closed recovery only withdrawals (de-enrolled clients) are applied
  until it ends. A de-enrolled client's tag is withdrawn before its
  addresses leave the tables; if the guest does not accept the withdrawal,
  its addresses stay in the tables (it stays intercepted) for up to four
  controller ticks (about one minute) while the withdrawal is retried, and
  the warning says that its web traffic may be refused until the guest
  applies it. OPNsense 26.7 has no `ether` rules of its own, so guestd
  inserts the two anchor hooks into OPNsense's ruleset under OPNsense's own
  lock and re-inserts them within about a second after every filter reload
  (its checks wait for a running reload to finish); until then new
  addresses behave as before this feature. guestd reports a classification
  that is not effective in `/v1/health` (pf detail) and the controller
  raises the warning `link-layer-classification` and pushes again; it also
  pushes again when the guest holds another policy than the last one pushed
  (for example after a guest snapshot was restored). Limits: a MAC is not strong
  identity (design 15.3): a device that changes its MAC (per-network
  private MAC) is treated as a new, unenrolled client (direct routing), and
  a device spoofing an enrolled MAC on the same segment has its unlearned
  addresses reset. Validated on a live OPNsense 26.7 guest with a test
  client in a vnet jail (design 0.3); the check with the QA client VM on
  the LAN is part of the final live qualification.
- **URL redaction in icapd records.** `vop-icapd` strips user info, query
  and fragment only; token-like path segments are redacted when the
  controller stores the records (`vop_telemetry::redact`). The cache
  inventory (vop-cache, guestd) redacts them itself.
- **Bazel pipeline.** The Bazel integration (`./build.sh --bazel`) is being
  finished centrally.
