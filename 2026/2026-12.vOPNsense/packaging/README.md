<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42ff3691-ec03-4494-a77f-707bab454c66 -->
# packaging

Host integration files of vOPNsense (design 4.1–4.3). `build.sh` copies them
into every release (`dist/releases/<id>/packaging/`, the installer into
`libexec/`), and `libexec/vopnsense-install` installs them through polkit.
Nothing here is active on a host until an administrator authorizes the
installation.

| Source | Installed as | Purpose |
|---|---|---|
| `systemd/vopnsensed.service` | `/etc/systemd/system/vopnsensed.service` | Controller, `User=vopnsense`, `Type=notify`, watchdog, `LoadCredentialEncrypted=vopnsense-master:/etc/vopnsense/master.cred` |
| `systemd/vopnsense-privileged.service` | `/etc/systemd/system/` | Privileged helper (root, sandboxed, closed operation list) |
| `systemd/vopnsense-privileged.socket` | `/etc/systemd/system/` | `ListenSequentialPacket=/run/vopnsense/privileged.sock`, root:vopnsense 0660 |
| `systemd/vopnsense-boot-guard.service` | `/etc/systemd/system/` | Loads the persisted fail-closed nftables table before `network-pre.target`, then the persisted route guard `inet vopnsense_failclosed` when it exists (tolerated if missing); a reload of `nftables.service` reloads the route guard only, and not while the fail-open table `inet vopnsense_fallback` is loaded; systemd passes the reload on only once the unit is active, that is from the first boot after activation (FAIL-003, HW-04) |
| `systemd/vopnsense-mgmt-guard.service` | `/etc/systemd/system/` | Loads `inet vopnsense_mgmt_guard` before `network-pre.target` (after `nftables.service`, re-loaded on its reloads; the ruleset file is asserted): the guest package repository port 47480 only on `vopmgmt0`; `vopnsensed.service` `BindsTo=` it |
| `systemd/vopnsense-mgmt-guard.nft` | `/etc/vopnsense/mgmt-guard.nft` (root:root 0644) | The guard ruleset (atomic table replacement, drop-only) |
| `systemd/vopnsense.sysusers` | `/etc/sysusers.d/vopnsense.conf` | User `vopnsense` (in `libvirt`, `kvm`), group `vopnsense-admin` |
| `systemd/vopnsense.tmpfiles` | `/etc/tmpfiles.d/vopnsense.conf` | `/etc/vopnsense`, `/var/lib/vopnsense{,/privileged,/staged-releases}`, `/run/vopnsense`, `/opt/vopnsense{,/releases}`, `/etc/nftables.d` |
| `authorization/com.vopnsense.install.policy` | `/usr/share/polkit-1/actions/` | polkit action `com.vopnsense.install`, `auth_admin` for any/inactive/active |
| `authorization/00-vopnsense.rules` | `/etc/polkit-1/rules.d/00-vopnsense.rules` | Forces `AUTH_ADMIN` for the action against rules that sort after it |
| `client/vopnsense.desktop` | `/usr/local/share/applications/vopnsense.desktop` | Launcher for `vopnsensectl open-gui --native` |
| `libexec/vopnsense-install` | `/opt/vopnsense/releases/<id>/libexec/` | The installer (below) |
| `opnsense/**` | guest bundle `share/guest/*.tar.zst` | Guest rc.d scripts and templates (see `opnsense/README.md`) |
| `host/README.md` | — | Host network files rendered at run time by `vop-network` |

The installer also writes, per host:

- `/opt/vopnsense/releases/<id>/` (verified copy, root-owned) and the
  `/opt/vopnsense/current` symlink;
- `/etc/vopnsense/install.toml` (root:vopnsense 0640: `schema`,
  `runtime_root`, `runtime_root_uuid`, `release_path`, `installed_at`);
- `/etc/vopnsense/approval.key` (root 0600, 64 random bytes as hex; HMAC key
  of approval tokens) and `/etc/vopnsense/master.cred` (0600,
  `systemd-creds encrypt --with-key=auto --name=vopnsense-master`). Both are
  created once and kept across reinstalls;
- `/etc/tmpfiles.d/vopnsense-runtime-root.conf`: search-only ACLs for the
  QEMU user on the runtime root (see "QEMU access" below), and the drop-ins
  `/etc/systemd/system/{libvirtd,virtqemud}.service.d/50-vopnsense-runtime-acl.conf`
  (`ExecStartPre=-/usr/bin/systemd-tmpfiles --create` of that file);
- `<runtime root>/.vopnsense-root` (marker with a UUID) and the drop-ins
  `/etc/systemd/system/{vopnsensed,vopnsense-privileged}.service.d/50-vopnsense-runtime-root.conf`
  (`ReadWritePaths=<runtime root>`).

## `libexec/vopnsense-install`

```text
pkexec vopnsense-install [--release DIR] [--runtime-root PATH] [--start] [--allow-untested]
pkexec vopnsense-install --uninstall [--keep-network-guard]
vopnsense-install --dry-run --root DIR [...]      # tests: unprivileged, below DIR
```

Install steps: verify the release (`SHA256SUMS` lists exactly the regular
files, every hash matches, no symlinks or special files, `BUILD_OK` present,
required files present), refuse an untested build (`BUILD_INFO`
`"tests":"skipped"`) unless `--allow-untested`, copy it to
`/opt/vopnsense/releases/<id>` and verify the copy again (an existing copy of
the same id that verifies against an identical manifest is kept, so a
reinstall never deletes the directory a running service executes from), then
(if the copy's installer differs from the running one) `exec` the copy's
installer. Then install the files above, run `systemd-sysusers` and
`systemd-tmpfiles --create`, create the keys, prepare the runtime root (an
empty root gets a new marker; a marked root is adopted, and when its marker
is not owned by `vopnsense` (a root that the setup wizard initialized as the
operator) the marker and the layout directories are handed over: each
top-level layout directory is first frozen `root:root 0700`, then
`chown -R -P --no-dereference` to `vopnsense:vopnsense` with `o-rwx`, and
`host-capture/` to `root:root 0700` for the helper; symlinks are never
followed and a symlinked layout entry is left untouched), add
the invoking operator (`PKEXEC_UID`) to `vopnsense-admin`, grant QEMU access
(below), and enable `vopnsense-boot-guard.service`,
`vopnsense-mgmt-guard.service`, `vopnsense-privileged.socket` and
`vopnsensed.service` on first install. An upgrade preserves disabled
controller autostart, including after offline network recovery. Only as
the last steps does it switch
`/opt/vopnsense/current` to the new release, write `install.toml`, restart
the helper socket, start the management-link guard (a no-op when it is
already active; it may be inactive on an upgrade from a release without it,
or when the controller already runs and `--start` is not given) and reload
it, so the new ruleset is loaded in place (never a restart, which would also
restart the controller). The controller then moves to the new release: `--start`
restarts it (or starts it when stopped); without `--start` a running controller
is restarted (`systemctl try-restart`) and a stopped one stays stopped, so a
controller never keeps running the previous release next to the new helper
(found on the target host, 2026-12-16). If any earlier step
fails, `current` and `install.toml` still name the previous release. It never
changes host networking, never starts the VM and never installs passwordless
elevation.

The runtime root is never inside the project tree of the build (derived from
the release path `<project>/dist/releases/<id>`, DAT-001), and it is prepared
without symlink races: the installer works with the directory as its current
directory (verified by device and inode), first takes it over as
`root:root 0700`, writes the marker with cwd-relative paths, and only at the
end hands it to `vopnsense:vopnsense 0750`. `chown` always uses `-h`.

`--uninstall` disables and removes the units (including the management-link
guard, whose `ExecStop` deletes its table), polkit files, desktop entry,
`/etc/vopnsense/mgmt-guard.nft`, the runtime-root ACL file and the release
copies and renames `install.toml` to `install.toml.removed`. It keeps
the runtime root, accounts, keys and `/var/lib/vopnsense`. While the network
is still activated (`/etc/nftables.d/vopnsense_boot_guard.nft` or the route
guard `/etc/nftables.d/vopnsense_failclosed.nft` exists) it
refuses (exit 78): run deactivate-and-restore first
(`scripts/host/uninstall-service.sh --deactivate`). With
`--keep-network-guard` it removes everything else but keeps
`vopnsense-boot-guard.service` and both nftables files, so bridged forwarding
through the physical NICs and host routing on the vOPNsense bridges stay
blocked (fail-closed) across reboots until
deactivate-and-restore runs. A successful deactivate-and-restore removes
both files (`RestoreHostNetwork` the boot guard file, the route guard
removal its own file), so an uninstall after it is not refused. The controller, the helper and the release
copies are removed too, so lifting the guard afterwards **requires
reinstalling** (`scripts/host/install-service.sh`; the installer reuses the
runtime root recorded in `install.toml.removed`) and then running
deactivate-and-restore. The boot guard unit has no `ExecStop`: stopping or
disabling it never lifts the guard.

Exit codes: 0 success, 64 usage, 69 missing tool, 70 verification or
installation failure, 77 not authorized (not root through pkexec), 78 not
configured (no runtime root on first install, no `BUILD_OK`, untested build,
uninstall while the network is activated).

## Runtime directories, journal, console socket and VM disks

- **`/run/vopnsense`** comes from `vopnsense.tmpfiles`
  (`vopnsense:vopnsense-admin 0750`), not from `RuntimeDirectory=` of
  `vopnsensed.service`. It holds `controller.lock`, `api.sock`,
  `privileged.sock` (created by PID 1 for `vopnsense-privileged.socket`) and
  `console.sock` (created by libvirt), so it must exist before any of these
  units starts and must survive controller restarts and stops; a
  `RuntimeDirectory=` would be deleted at every controller stop (and would
  take `privileged.sock` with it). `vopnsensed.service` lists it in
  `ReadWritePaths=`.
- **`/run/vopnsense-privileged`** is the helper's `RuntimeDirectory=` (root
  0700) with `RuntimeDirectoryPreserve=yes`: the fail-open `dnsmasq`/`pppd`
  transient units run from `fallback/` across helper restarts, and the
  leases are exported from there at deactivation. `/run` is a tmpfs, so it
  is gone after a reboot.
- **Journal** (diagnostics bundle, `journalctl -u vopnsensed -u
  vopnsense-privileged ...`, and `journalctl -u systemd-oomd.service` for
  the kills of systemd-oomd): `vopnsensed.service` has
  `SupplementaryGroups=systemd-journal`. It is the narrowest standard grant
  of journal read access (read only; no write or configuration), and it
  applies to the service's processes only, not to the `vopnsense` account.
- **API socket group**: `vopnsensed.service` also has
  `SupplementaryGroups=vopnsense-admin`. The controller hands
  `/run/vopnsense/api.sock` (0660) to the operators' group with `chown`, which
  the kernel allows the owner only for a group its process is a member of.
  Without it the chown fails with `EPERM` and no operator can connect; the
  controller then refuses to start ("API socket ...: cannot give ... to the
  operators' group") instead of serving a socket nobody can use. The
  `vopnsense` account does not become an operator: the API authorizes peers
  by the account database. Setup mode does not chown its socket (it runs as
  the operator, who is the only client).
  The helper's own operation journal stays root-only and is read through
  the privileged `ReadJournal` operation.
- **VM serial console** (`/run/vopnsense/console.sock`, `mode="bind"` in the
  domain XML rendered by `vop-virtualization`): libvirt (`virtqemud`, root)
  creates the listening socket itself and passes it to QEMU as a file
  descriptor, sets it to `0664`, and with `dynamic_ownership` (the default)
  chowns it to the QEMU user and group, on Ubuntu `libvirt-qemu:kvm`. The
  controller connects through its membership in `kvm`
  (`vopnsense.sysusers`). If `/etc/libvirt/qemu.conf` names another QEMU
  group, the installer adds `vopnsense` to it (`gpasswd -a`); it warns when
  `dynamic_ownership = 0`, and when a non-root QEMU user is given
  `group = "root"` (or `0`): the socket then belongs to the root group, which
  `vopnsense` never joins, so the controller cannot reach the console. No ACL
  or udev rule is involved.
- **VM disks below the runtime root.** The runtime root is
  `vopnsense:vopnsense 0750`, so QEMU (user `libvirt-qemu`) could not reach
  `vm/system.qcow2`, `vm/nvram.fd` or `cache/cache.raw`: libvirt changes the
  ownership of the image files only, not of their directories. On every
  install or upgrade the installer creates any missing `vm/`, `cache/` and
  `images/` directories and sets them to `vopnsense:vopnsense 0750`.
  It writes `/etc/tmpfiles.d/vopnsense-runtime-root.conf` with
  `a+ <root> - - - - u:libvirt-qemu:--x,d:u::rwx,d:g::r-x,d:o::---,d:u:libvirt-qemu:--x`
  (and the same for each of those three directories),
  applies it, and `systemd-tmpfiles-setup` re-applies it at every boot.
  libvirt is often installed after the service (the prerequisites operation
  in normal mode), and the QEMU user does not exist before that, so the ACL
  cannot be applied at install time. Drop-ins for `libvirtd.service` and
  `virtqemud.service` therefore run `systemd-tmpfiles --create` of the file
  before the daemon starts (and so before any VM starts); a failure there is
  ignored (`-`) so libvirt still starts. QEMU
  gets search permission only, on directories; on files the entry is masked
  by the group mode (`0640` → `r--`) and grants nothing. The default base
  entries equal the controller's `UMask=0027`, so file modes do not change.
  `systemd-tmpfiles` refuses unsafe symlink transitions, so an entry
  replaced by a link is not followed into root-owned directories. When QEMU
  runs as root no ACL file is written. The ACL covers only the runtime root
  and below: before changing any system integration file the installer
  checks every existing parent directory of the runtime root and refuses
  (exit 78, naming the directory) when the QEMU user cannot traverse it
  (no `x` for others, for its user or groups, or an effective named-user
  ACL entry), e.g. a runtime root below a `0750` home directory.
  `scripts/tests/install_test.sh` applies the generated file with
  `systemd-tmpfiles --create --root` on a temporary tree and checks the
  resulting modes and effective ACLs. Snapshot overlays that libvirt hands
  back to `root` after the VM stops are not covered (see
  `services/maintenance/README.md`).

## Management-link guard (package repository port 47480)

During provisioning the controller serves the guest's offline package
repository on the host management address (`10.255.253.1` by default) on the
fixed TCP port 47480 (`PKG_REPO_PORT`, design 11.2). Linux accepts packets
for a local address on any interface, so binding to the management address
alone does not keep the port off the WAN, the LAN or a host management NIC.
`vopnsense-mgmt-guard.service` loads `inet vopnsense_mgmt_guard`
(`/etc/vopnsense/mgmt-guard.nft`), whose input chain (priority
`filter - 10`, policy accept) drops TCP and UDP port 47480 on every input
interface except `vopmgmt0`, loopback included, for IPv4 and IPv6. The table
only drops, so it never admits traffic another table (ufw, an operator
ruleset, the vOPNsense bridge tables) drops, and it changes no forwarding.
The ruleset is an atomic replacement (declare, delete, define), so start and
reload are idempotent. `vopnsensed.service` has `BindsTo=` and `After=` on
the guard: the controller never runs without it, and stopping the guard (or
its failure) stops the controller first. The guard unit uses
`AssertPathExists=/etc/vopnsense/mgmt-guard.nft`, not a `Condition*=`: a
failed condition skips a unit without failing the start job of its
dependants, so a missing ruleset would let the controller start unguarded;
a failed assertion fails the guard and with it the controller's start.

Other nftables loaders: Ubuntu's `/etc/nftables.conf` begins with
`flush ruleset`. The guard is ordered after `nftables.service`
(`After=`) and `ReloadPropagatedFrom=nftables.service` loads it again after
every reload of that unit. A restart or stop of `nftables.service`, or a
`nft flush ruleset` by any other tool (ufw, firewalld, an operator script),
still deletes the table while the guard unit stays active: run
`systemctl reload vopnsense-mgmt-guard.service` afterwards. As a backstop,
`vopnsensed.service` runs `ExecStartPre=+/usr/sbin/nft list table inet
vopnsense_mgmt_guard` (fixed argv, read-only, privileged because listing
needs `CAP_NET_ADMIN`) and does not start when the table is missing; while
the controller runs, the repository server additionally accepts only the
guest address (`allowed_peer`). `vopnsense-boot-guard.service` is also
ordered after `nftables.service`; it deliberately does not follow
`nftables.service` reloads (re-loading the activation-time guard could
re-block taps the controller has released), and the privileged helper
re-applies it when it starts. The one-shot guest-bundle server uses an
ephemeral port and accepts only the guest address (`allowed_peer`); it is not
covered by this table.

## Authorization (APP-002)

polkit matches an action by the exact program path that pkexec runs.

- **First install.** Only the build's `dist/releases/<id>/libexec/vopnsense-install`
  exists, under the operator-writable project tree, and no installed action
  names that path. polkit therefore applies its generic
  `org.freedesktop.policykit.exec` action, which is `auth_admin` on Ubuntu.
  Administrator authentication is still required; `com.vopnsense.install`
  and `00-vopnsense.rules` are not consulted, because they are not installed
  yet.
- **Upgrades and removal.** `scripts/host/install-service.sh`,
  `uninstall-service.sh` and the controller run
  `/opt/vopnsense/current/libexec/vopnsense-install` (root-owned). That path
  is the action's `org.freedesktop.policykit.exec.path`, so
  `com.vopnsense.install` (`auth_admin`, never retained) and
  `00-vopnsense.rules` govern it. For an upgrade, the installed installer
  verifies and copies the new release and then hands off to the copy's own
  installer, so the new release's installation logic runs from a root-owned,
  verified location.

`00-vopnsense.rules` returns `AUTH_ADMIN` for the action. polkit evaluates
rules files in lexical order and the first result other than `NOT_HANDLED`
wins. The rule therefore overrides every rule in a file that sorts after it,
but not a local rule in a file that sorts before `00-vopnsense.rules`.
Membership in `vopnsense-admin` grants GUI access only (APP-003), never this
action.

## Deviations from design 4.2 / 4.3

| Design | Implementation | Reason |
|---|---|---|
| 4.3: the first install runs `pkexec <release>/libexec/vopnsense-install` under action `com.vopnsense.install` | The first install is authorized by polkit's generic `org.freedesktop.policykit.exec` action (`auth_admin` on Ubuntu); `com.vopnsense.install` governs every later run of `/opt/vopnsense/current/libexec/vopnsense-install` | No vOPNsense action is installed before the first install, and a polkit `org.freedesktop.policykit.exec.path` annotation must name one fixed path; it cannot name a per-build `dist/releases/<id>/` path in an operator-writable tree. Administrator authentication is required either way. |
| 4.2: `vopnsensed.service` "enabled by default after successful activation" | The installer enables `vopnsensed.service` at installation | Before network activation the controller only serves Initial Configuration and changes no networking. If it were enabled only after activation, a reboot between installation and activation would leave an installed service that does not run, and `run.sh` (which never starts a second controller next to an installed one, APP-004) would have nothing to connect to. The operator can still disable it in Configuration ▸ Startup. |
| — (4.2 lists no such unit) | `vopnsense-mgmt-guard.service` + `/etc/vopnsense/mgmt-guard.nft`; `vopnsensed.service` `BindsTo=` it | Design 11.2 binds the package repository "only to vopmgmt0"; binding to the address does not stop other interfaces from reaching it, so an nftables drop rule enforces it (see "Management-link guard"). |
| 4.2: `vopnsensed.service` sandbox | `SupplementaryGroups=systemd-journal vopnsense-admin` | The diagnostics bundle reads the journal of the vOPNsense units and of `systemd-oomd.service`. `vopnsense-admin` lets the controller hand `api.sock` to the operators' group (found at the first installed run on the target host, 2026-12-16: without it the socket stayed in group `vopnsense` and no operator could connect). |
| 4.1: runtime root `vopnsense:vopnsense 0750` | plus search-only POSIX ACLs for the QEMU user (`/etc/tmpfiles.d/vopnsense-runtime-root.conf`) | QEMU must reach the VM disks below the root. |
| — | `--uninstall --keep-network-guard` removes the controller and helper | Keeping a half-installed controller would leave stale units on the host; recovery is reinstall + deactivate-and-restore, stated in `--help` and above. |

## Sandbox choices (additions to design 4.2)

`vopnsensed.service`: `ProtectSystem=strict`, `ProtectHome=read-only`,
writable only `/run/vopnsense`, `/var/lib/vopnsense/staged-releases` and the
runtime root (drop-in), no capabilities, `NoNewPrivileges=yes`. The approval
key reaches it as the credential `vopnsense-approval` (`LoadCredential=`); the
file stays root-only.

`vopnsense-privileged.service` uses the design 4.2 `ReadWritePaths`
(`/etc/systemd/network /etc/NetworkManager/conf.d /etc/vopnsense
/run/vopnsense /var/lib/vopnsense /etc/nftables.d`) and capability list, with
these recorded additions:

| Addition | Reason |
|---|---|
| `/opt/vopnsense` | `InstallRelease` writes `releases/<id>` and the `current` symlink (design 8, 22). |
| `/etc/systemd/system` | The runtime-root sandbox drop-ins of both services. |
| `-/etc/NetworkManager/system-connections`, `-/etc/netplan` | `RestoreHostNetwork` writes the captured originals back (NET-010). Nothing else writes there. |
| `-/etc/ppp` | Fail-open PPPoE: `pppd usepeerdns` writes `/etc/ppp/resolv.conf` (the pppd options file lives in `/run/vopnsense-privileged/fallback/`; no peers file is written). `/etc/ppp/peers` is not captured, so deactivate-and-restore does not put it back (design 0.3, "Host network capture"). |
| `CAP_NET_RAW`, `AF_PACKET` | The fail-open path sends gratuitous ARP and unsolicited NA frames. |
| `RuntimeDirectory=vopnsense-privileged` (0700) | Private fallback `dnsmasq`/`pppd` files. |

`-` marks paths that may be absent on a host. The helper itself still
restricts every write to its own allow-listed roots (`services/privileged`).

Units are checked by `scripts/tests/packaging_test.sh`, including
`systemd-analyze verify` (only the not-yet-installed `/opt/vopnsense/current/bin/*`
binaries are reported on a build host).
