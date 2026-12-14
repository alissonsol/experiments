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
| `systemd/vopnsense-boot-guard.service` | `/etc/systemd/system/` | Loads the persisted fail-closed nftables table before `network-pre.target` (FAIL-003) |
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
`/opt/vopnsense/releases/<id>` and verify the copy again, switch `current`,
then (if the copy's installer differs from the running one) `exec` the copy's
installer. Then install the files above, run `systemd-sysusers` and
`systemd-tmpfiles --create`, create the keys, prepare the runtime root, write
`install.toml`, add the invoking operator (`PKEXEC_UID`) to
`vopnsense-admin`, and enable `vopnsense-boot-guard.service`,
`vopnsense-privileged.socket` and `vopnsensed.service` (`--start` also
starts the controller). It never changes host networking, never starts the VM
and never installs passwordless elevation.

`--uninstall` disables and removes the units, polkit files, desktop entry and
release copies and renames `install.toml` to `install.toml.removed`. It keeps
the runtime root, accounts, keys and `/var/lib/vopnsense`. While the network
is still activated (`/etc/nftables.d/vopnsense_boot_guard.nft` exists) it
refuses (exit 78): run deactivate-and-restore first
(`scripts/host/uninstall-service.sh --deactivate`). With
`--keep-network-guard` it removes everything else but keeps
`vopnsense-boot-guard.service` and the nftables file, so bridged forwarding
through the physical NICs stays blocked (fail-closed) across reboots until
deactivate-and-restore runs. The boot guard unit has no `ExecStop`: stopping
or disabling it never lifts the guard.

Exit codes: 0 success, 64 usage, 69 missing tool, 70 verification or
installation failure, 77 not authorized (not root through pkexec), 78 not
configured (no runtime root on first install, no `BUILD_OK`, untested build,
uninstall while the network is activated).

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

## Sandbox choices and deviations from design 4.2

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
| `-/etc/ppp` | `FallbackActivate` with PPPoE writes `/etc/ppp/peers/vopnsense`. |
| `CAP_NET_RAW`, `AF_PACKET` | The fail-open path sends gratuitous ARP and unsolicited NA frames. |
| `RuntimeDirectory=vopnsense-privileged` (0700) | Private fallback `dnsmasq`/`pppd` files. |

`-` marks paths that may be absent on a host. The helper itself still
restricts every write to its own allow-listed roots (`services/privileged`).

Units are checked by `scripts/tests/packaging_test.sh`, including
`systemd-analyze verify` (only the not-yet-installed `/opt/vopnsense/current/bin/*`
binaries are reported on a build host).
