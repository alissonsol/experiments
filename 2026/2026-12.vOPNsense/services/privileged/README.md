<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42769d66-56c7-4720-97c1-01a5139f50c1 -->
# services/privileged — `vopnsense-privileged`

Root helper that executes the closed set of typed privileged operations
(`vop_contracts::privileged::PrivOp`) for the controller. It is not a shell:
every external program runs with a fixed argv, every argument is validated,
and every write is confined to configured roots.

**Requirements:** APP-002, PRE-002, NET-010, FAIL-004, UPD-002, VM-002
(design sections 4.2, 4.3, 8, 12.1, 13.3, 22; decision D09).

**Status:** implemented and unit/integration tested with fake adapters. Not
qualified on hardware; the fallback timing objectives (FAIL-005, AT-26) and
real `apt`/`nft`/`networkd` behavior are only proven by `vop-qual`.

## Binary

```text
vopnsense-privileged [--socket /run/vopnsense/privileged.sock] [--controller-uid UID]
                     [--state-dir /var/lib/vopnsense] [--journal PATH]
                     [--approval-key /etc/vopnsense/approval.key] [--runtime-root PATH]
```

Startup: load the approval key (hex, ≥ 64 hex characters, file not
accessible by others); create/verify the private state directory
`<state-dir>/privileged` (must be a real directory owned by root, no
group/other write, and every ancestor root-owned and not group/other-writable
unless sticky; otherwise the helper refuses to start, because a user who can
rename it could reset the replay guard or forge the fallback record); load
`privileged-state.json` (a corrupt file stops the helper: it fails closed
rather than forgetting used tokens); re-apply the persisted boot guard
`/etc/nftables.d/vopnsense_boot_guard.nft` (not when the controller
released it since this boot: `/run/vopnsense-privileged/boot-guard-released`,
written after the release, removed before the guard is loaded again; a
marker that is missing, altered, a symlink or in an unsafe directory loads
the guard) and then the persisted route
guard `/etc/nftables.d/vopnsense_failclosed.nft` (skipped while the
fallback record exists: fail-open routes on the interfaces it closes; a
file that does not declare its table fails like a broken boot guard). While
a topology is applied (`privileged-topology.json` exists) it then turns
bridge netfilter off again, like `ApplyHostTopology` does: `sysctl -w`
does not survive a reboot, and `br_netfilter` loaded at boot comes back
with `bridge-nf-call-*=1`, which would make the route guard drop every
bridged LAN/WAN frame. A failed write there is logged, not an error (both
guards are loaded). The guard result is journaled as op `boot_guard`,
outcome `applied`/`failed`, and
available as `Helper::boot_guard_status()`; on `failed` the controller must
not start the guest. Then take the
socket from systemd (`LISTEN_FDS`, must be `SOCK_SEQPACKET`) or bind
`--socket` (mode 0660, group `vopnsense`), send `READY=1`, serve until
SIGTERM/SIGINT (idle connections close at once, requests in progress get 30 s),
send `STOPPING=1`. `--controller-uid` defaults to the UID of user `vopnsense`;
the runtime root defaults to `runtime_root` from `/etc/vopnsense/install.toml`.

## Protocol (controller side)

* Transport: `SOCK_SEQPACKET` Unix socket. The peer UID (`SO_PEERCRED`) is
  checked right after `accept`: any other peer gets one `AuthorizationDenied`
  response (request id empty, journaled as op `connect`) and the connection
  is closed before anything is read. At most `server::MAX_CONNECTIONS` (16)
  connections are served concurrently; further ones are closed at once.
* Framing: `vop_contracts::privileged::encode_frame` (u32 big-endian length +
  JSON). A frame may span several packets; send at most
  `server::PACKET_CHUNK` (32 KiB) per packet. `vopnsense_privileged::call(conn,
  &req)` and `sys::socket::SeqPacketConn::connect(path)` implement the client
  side and may be reused by the controller.
* Request: `PrivRequest { request_id, op, approval, policy_grant }`.
  `request_id` must be 1–128 printable ASCII characters without spaces.
  * `ApprovalRequirement::Required` ops need `approval =
    ApprovalToken::issue_op(&key, &op, now)` (single use, 5 min).
  * `FallbackActivate` / `FallbackDeactivate` need `policy_grant =
    PolicyGrant::issue(&key, revision, now)`; grants older than the newest
    accepted revision are rejected (`policy_floor`, persisted).
  * Other ops need nothing (a token, if given, must still be valid).
    `NftApply` needs no approval for the tables in
    `NFT_APPROVAL_EXEMPT_TABLES` (by name): `bridge vopnsense_boot_guard`
    and `inet vopnsense_failclosed` (the route guard).
* Response: `PrivResponse { request_id, outcome }` with
  `PrivOutcome::Ok { output }` or `PrivOutcome::Err { code, message }`
  (`AuthorizationDenied` for refusals by policy or peer, `ApprovalInvalid`,
  `InvalidArgument`, `ExecutionFailed`, `Protocol`, `Internal`). Messages are
  redacted.
* Several requests may be sent sequentially on one connection. Operations are
  serialized per `server::LockClass`: `Package` (`InstallPackages`,
  `AptUpgrade`), `Network` (capture/validation/topology/restore, `NftApply`, fallback
  including the `FallbackValidate` dry run,
  `SetLinkState`, `SetSysctl`), `System` (runtime root, releases,
  `ServiceControl`, `ShutdownForeignVm`); `ReadJournal`,
  `HostForwardingStatus` and `FallbackVerify` (read-only) are not
  serialized. A
  multi-hour `apt` run never delays `FallbackActivate` or a fail-closed
  `NftApply` (FAIL-005).

## Operations and their effects

| Op | Commands (fixed argv) / effect |
|---|---|
| `CreateRuntimeRoot{path}` | resolved one component at a time from `/` with `openat(O_DIRECTORY\|O_NOFOLLOW)` (no path-based `mkdir`/`chown`/`chmod`): a symlink anywhere in the path is refused; every existing ancestor must be owned by root and not group/other-writable unless sticky (so the controller cannot redirect it through its own runtime root or staging directory); missing ancestors are created root `0755` with `mkdirat`; the leaf is created with `mkdirat` or, when it exists, accepted only if empty or carrying `.vopnsense-root` (listed through the pinned descriptor); owner `vopnsense:vopnsense` and mode `0750` are set with `fchown`/`fchmod` on the descriptor. Refused while the `vopnsense` group cannot be resolved |
| `InstallPackages{names}` | names: prerequisites or `apt list --upgradable` (run by the helper); `systemd-run --unit=vopnsense-apt-<id>-update … apt-get -q update` (failure = warning) then `systemd-run --unit=vopnsense-apt-<id> --wait --pipe --collect --quiet --setenv=DEBIAN_FRONTEND=noninteractive -- apt-get -y -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold install --no-install-recommends <names>` |
| `AptUpgrade{mode,phased}` | update, then `apt-get -y -o APT::Get::Always-Include-Phased-Updates=<phased> … upgrade|dist-upgrade` in the same transient-unit form; `do-release-upgrade` is refused by the argv guard |
| `CaptureHostNetwork` | copies `/etc/netplan`, `/etc/NetworkManager/system-connections`, `/etc/NetworkManager/conf.d`, `/etc/systemd/network`; `ip -j addr/link/route` (v4 and v6, all tables), `nft list ruleset`, forwarding/bridge sysctls → `<root>/host-capture/<id>/` (root 0700, files 0600): `files/<n>/` per source, the outputs `ip-addr.json`, `ip-link.json`, `ip-route4.json`, `ip-route6.json`, `nft-ruleset.nft` (`vop_contracts::privileged::HOST_NETWORK_CAPTURE_OUTPUTS`, the names the controller's capture summary shows) and `manifest.json` (`HOST_NETWORK_CAPTURE_MANIFEST`). The schema 2 manifest records SHA-256 for each regular configuration file, sysctls and any active wired NetworkManager profiles by UUID and interface. The helper reads back and validates the backup before returning `PrivOutput::Captured{capture_id, path}`. The ID format is `YYYYMMDDThhmmssmmmZ[-n]`. |
| `ValidateHostCapture{capture_id}` | Read-only. Opens the helper-owned backup by descriptor, checks the complete source list, paths and sysctls, and reads each configuration file to verify its checksum. Older schema 1 backups can be read but have no checksums or active profile list. This check runs before the controller stops the VM and again before the helper restores any files. |
| `ApplyHostTopology{spec}` | when the spec carries `wan_identity`/`lan_identity`: `udevadm info --query=property /sys/class/net/<nic>` (`ID_PATH` must be `pci-<pci_path>`) and `ip -j link show dev <nic>` (`permaddr`, else `address`, must be the permanent MAC) for each NIC, refused (`AuthorizationDenied`) before anything is written when a NIC name now belongs to another device; the port files then match `Name=` **and** `Path=`/`PermanentMACAddress=`. Then writes `90-vopnsense-{br-wan,br-lan}.{netdev,network}`, `90-vopnsense-vm-{wan,lan}.network` (taps `vop-wan`/`vop-lan`, same VLANs as the port of their bridge), `00-vopnsense-port-<nic>.network` (sorts before netplan's `/run/systemd/network/10-netplan-*`, see Deviations), `NetworkManager/conf.d/90-vopnsense-unmanaged.conf`; removes stale `90-vopnsense-*`/`00-vopnsense-port-*` files (not `90-vopnsense-fallback-*`); `nmcli general reload conf` (skipped if absent) to release the selected ports before `networkctl reload` and `networkctl reconfigure <wan> <lan>` (and the existing taps, not during fail-open). A `systemd-networkd.service` that is disabled or stopped is first enabled and started (`systemd-networkd-wait-online.service` disabled again unless it was on), its earlier state recorded in the topology record; then `ip -j link show dev <nic>` until both NICs have their bridge as `master` (`link_verify_attempts` × `link_verify_interval`, default 20 × 250 ms), otherwise `ExecutionFailed` naming the NIC. Unchanged files with both NICs enslaved run only the `systemctl is-active`/`is-enabled` and the two `ip -j link show` checks. `spec.wan_mac` is for the VM NIC and is not used here. **Bridge netfilter** (design 12.1): after the identity check and before any file is written (also when nothing changed), when `/proc/sys/net/bridge` exists, `sysctl -w net/bridge/bridge-nf-call-{iptables,ip6tables,arptables}=0` for each key that does not read 0; the message ends with `; bridge netfilter turned off (<keys>)`; a failed write is `ExecutionFailed`; the helper's start repeats this while the topology is applied (see Startup). **NetworkManager release check** (HW-05): after the port check, `nmcli -g GENERAL.STATE device show <nic>` (polled like the port check) and `ip -j addr show dev <nic>` for both NICs; a state other than `10 (unmanaged)` or a non-link-local address left on a NIC is a warning in the message (`(warnings: …)`), not an error; nmcli failing (exit 8: NetworkManager not running) or missing skips it |
| `RestoreHostNetwork{capture_id}` | Restores captured files, modes and symlinks into the configured sources. Always removes vOPNsense bridge, port, fallback and NetworkManager overrides, including those present in a later backup. Leaves unrelated new files in place and reports them. Releases the bridges, puts a recorded systemd-networkd state back, reloads network services as described below, and restores the allowlisted forwarding and bridge-netfilter sysctls. Removes the topology record and the persisted boot guard `<nft_dir>/vopnsense_boot_guard.nft` after success. |
| `NftApply{table,ruleset}` | contract grammar check, scratch file 0600, `nft -c -f`, `nft -f`; persisted to `/etc/nftables.d/<table>.nft` only when the script leaves the table declared (`table … { … }` after any delete). A flush/delete-only script never replaces the persisted `vopnsense_boot_guard` definition (a guard exists at every boot; only a successful `RestoreHostNetwork` deletes that file); for other tables, the route guard `vopnsense_failclosed` included, it removes the persisted file |
| `FallbackActivate{profile_id}` | see below |
| `FallbackValidate{profile_id}` | read-only dry run, no approval (FAIL-001): `load_profile` (profile validation, ruleset grammar), `nft -c -f` of `nftables.nft`, of `bridge.nft`/`bridge-restore.nft` and of the route guard `failclosed.nft` when the profile has one (scratch `<table>.check.nft`), `dnsmasq --test --conf-file=<scratch copy>`, and `pppd --version` for a PPPoE WAN. `PrivOutput::Done` ("fallback profile <id> validated"); any failure is the error. Nothing is applied |
| `FallbackDeactivate` | returns `PrivOutput::FallbackDeactivated { message, leases }`: re-validates `privileged-fallback.json`; stop `vopnsense-fallback-dnsmasq.service` (and `-pppd`), parse the final dnsmasq leases into `guest::Leases` (network = the profile's `networks` name of the interface whose gateway address contains the lease, else the interface; unparsable lines are counted as a warning; expiry `0` = infinite) and export them to `<root>/fallback/<id>/dnsmasq.leases.final` (0640, owner controller; written through descriptors opened with `O_NOFOLLOW` from the runtime root, owner set with `fchown` before `renameat`, so a planted symlink is replaced, never followed), `ip addr del`, restore MACs, remove fallback networkd files/drop-ins + `networkctl reload`, `networkctl delete <vlan devices>`, `nft -f` of the recorded normal bridge table (when the profile had `bridge.nft`), `nft -c -f` + `nft -f` of the route guard (the recorded `failclosed.nft`, else the persisted `/etc/nftables.d/vopnsense_failclosed.nft`; when it cannot be loaded, or the persisted file is invalid, the operation fails here with `ExecutionFailed` and keeps the fallback table, the forwarding sysctls and the record, so the host never routes with neither table; a retry runs the whole undo again), `nft delete table inet vopnsense_fallback`, restore sysctls, then `ip link set dev <tap> master <bridge>` and `networkctl reconfigure` for the recorded taps that still exist (a failed attach fails the operation and keeps the record for a retry). No-op (`leases: None`) when inactive |
| `HostForwardingStatus` | read-only, no approval: `nft list table bridge vopnsense_boot_guard` / `bridge vopnsense_bridge` / `inet vopnsense_fallback` / `inet vopnsense_failclosed` (loaded = exit 0; the last is `route_guard_loaded`) and `sysctl -e -n` of `net.ipv4.ip_forward`, `net.ipv6.conf.all.forwarding` (reported without value when unreadable) plus `net.ipv4.conf.<if>.forwarding`, `net.ipv6.conf.<if>.forwarding` and `net.ipv6.conf.<if>.force_forwarding` for `br-wan`, `br-lan`, the active fallback's VLAN devices and `vop-ppp0` (left out when the key does not exist: a missing interface cannot forward). `PrivOutput::ForwardingStatus`. `forwarding_disabled()` holds when the boot guard is loaded, the fallback table is not, and either the route guard is loaded or every reading is known and 0 (with the route guard, per-bridge `forwarding=1` set by libvirt's `ip_forward` write is harmless) |
| `DhcpProbe{nic,probes,listen_ms}` | no approval, network lock (NET-004, design 12.3): a physical NIC that is administratively down is set up first (`ip link set dev <nic> up`, at most 10 s for its carrier) and always down again afterwards; otherwise read-only: one `AF_PACKET` socket bound to the LAN NIC with a promiscuous membership for the probe (ends with the socket); per segment (untagged or 802.1Q VLAN) one broadcast DHCPDISCOVER (broadcast flag, `0.0.0.0:68`, chaddr = the NIC MAC) and/or one DHCPv6 Solicit to `ff02::1:2` from the EUI-64 link-local of the NIC MAC, each with its own transaction ID, re-sent half-way; received DHCPv4 OFFERs and DHCPv6 ADVERTISE/REPLY messages are matched to segments by transaction ID (Linux strips received VLAN tags), Neighbor Solicitations for the probe address are answered on every IPv6 segment. Never sends a DHCPREQUEST. `PrivOutput::DhcpProbe { results }` (per segment: completed, offers with server address and MAC, error); a socket or send failure makes the segment incomplete, never an error. Frame code in `dhcp_probe` (tested byte-for-byte), socket loop in `sys::dhcp_probe` (`RawDhcpProber`, installed by `main.rs`; `Helper::new` defaults to `UnavailableProber`, which reports every probe incomplete). `RawDhcpProber` itself is exercised on real kernel interfaces without root by `tests/integration/tests/rogue_dhcp_netns.rs` (unprivileged user+network namespace, veth pair with an 802.1Q sub-interface, kernel DHCPv4/DHCPv6 responders) |
| `FallbackVerify` | read-only, no approval: `PrivOutput::FallbackChecks` with `wan_address` (`ip -j addr show dev <wan l3>` has a global address; l3 = `vop-ppp0`, the WAN VLAN device or `br-wan`), `upstream_gateway` (`ip -j -4/-6 route show default` on that device), `lan_addresses` (every recorded gateway address present), `dnsmasq_running` (`systemctl is-active -- vopnsense-fallback-dnsmasq.service`), `fallback_table` (`nft list table inet vopnsense_fallback` succeeds and `nft list table inet vopnsense_failclosed` does not: a route guard loaded again during fail-open, for example by a restart of `vopnsense-boot-guard.service`, drops what the fallback routes) and `forwarding` (every applied sysctl reads back its value). Without an active fallback every required check fails with "fallback is not active" |
| `SetLinkState{iface,up}` | `br-wan`, `br-lan`, `vopmgmtN`, or a port whose `ip -j link` master is one of them; `ip link set dev <iface> up|down` |
| `ServiceControl{unit,action}` | `systemctl --no-ask-password enable|disable|restart -- <unit>` (contract allowlist, including `virtqemud.{service,socket}` for modular libvirt) |
| `InstallRelease{release_id}` | activation only. The helper never installs code the controller wrote: the controller holds the approval key, so a token cannot prove an administrator approved a release, and the release's binaries and units later run as root. New releases are installed by `vopnsense-install` under fresh polkit administrator authentication (`scripts/host/install-service.sh` → `pkexec /opt/vopnsense/current/libexec/vopnsense-install`, design 0.3 "Release installation"). `InstallRelease` accepts only `/opt/vopnsense/releases/<id>` that already exists as a real directory owned by root, not group/other-writable, with root-owned ancestors; every file is re-hashed against its `SHA256SUMS` (unlisted files, symlinks and mismatches refused); then the `current` symlink is re-pointed atomically, `packaging/systemd/vopnsense*.{service,socket,timer}` → `/etc/systemd/system`, `systemctl daemon-reload`. A release that exists only in the controller's staging directory is refused (`authorization_denied`) |
| `UninstallService{keep_data:true}` | `systemctl disable --now vopnsensed.service`, `systemctl disable vopnsense-privileged.socket`, removes vOPNsense unit files and `current`, `daemon-reload`; releases, runtime root and state are kept |
| `SetSysctl{key,value}` | `sysctl -w <key in slash form>=value` (contract allowlist: `ip_forward`, `all.forwarding`, bridge-nf keys, IPv4/IPv6 `forwarding` and IPv6 `force_forwarding` of `br-wan`, `br-lan`, their VLAN devices and `vop-ppp0`). Keys are mapped with the contract's `sysctl_proc_path` and passed as `net/ipv6/conf/br-lan.20/forwarding`: procps swaps dots and slashes when the first separator is a dot, which would break VLAN device names |
| `ShutdownForeignVm{kind,id,uri,owner,project}` | `virsh -c <uri> shutdown --domain <id>`, `VBoxManage controlvm <id> acpipowerbutton`, `vmrun -T ws stop <vmx> soft`, `lxc stop [--project <p>] <id>`, `incus stop [--project <p>] <id>` (`/usr/bin/incus`), `multipass stop <id>` (`project` only for LXD/Incus, contract-validated); per-user tools via `runuser -u <owner> --` with `XDG_RUNTIME_DIR`; `qemu:///session` requires `owner` |
| `ReadJournal{since}` | `PrivOutput::Journal{entries}` (≤ 2000, oldest first) |

### Network command failures

The helper retries short, read-only queries for network state up to three
times when the command fails or the response is inconclusive. Each attempt
has a two-second limit. The pause between attempts is at most 250 ms.
Missing executables return immediately. Checks for forwarding and fallback
health each have a ten-second limit across all their queries.

The helper issues network changes once. The `networkctl` commands,
NetworkManager reloads and profile activation have a 15-second process
limit. A failed profile activation triggers a read of the active profiles
in case the connection completed as `nmcli` timed out. A failed read
leaves that connection pending for a later restore.

If the original forwarding sysctls or active NetworkManager profiles
cannot be read after retries, capture fails before a topology change.
A kernel key absent under `sysctl -e` and a missing or inactive
NetworkManager are supported. Diagnostic route and nftables dumps
remain optional.

Forwarding checks distinguish a missing nftables table from a failed
query. An unreadable per-interface forwarding key is reported as unknown.
Fallback checks require a completed activation, a usable default route
on the selected WAN and a confirmed absence of the route guard.

### Restoring Ubuntu network services

The helper checks whether `systemd-networkd.service` is inactive before
using `networkctl`. When networkd is running it asks it to delete
`br-wan` and `br-lan`. It uses `ip link delete` for either bridge that
remains, including when networkd is stopped. If the kernel still shows
the bridge after removal, recovery stops and keeps the topology record
and guard for another attempt.

The helper runs `netplan generate` in a transient system service with a
fixed command and a 60-second limit. The service can write Netplan's
generated files under `/run` while the helper keeps `ProtectSystem=strict`.
Generation errors stop recovery and keep the backup available for retry.

Networkd reloads and reconfigures released ports. For NetworkManager the
helper runs `nmcli connection reload` followed by `nmcli general reload`.
It asks NetworkManager to reconnect only previously active wired profiles
on released role NICs, using the saved UUID and interface. A disconnected
cable or failed reconnect produces a warning. Restoring the same backup
after reconnecting the cable retries the failed profiles on idle ports.
A different active connection takes precedence on retry. A new topology
or another successful restore clears the retry record. With neither
manager available, recovery reports a failure.

If the backup had a default route in the main routing table, the helper
checks for its return by address family for up to five seconds. It uses
only local `ip route` queries. A missing route produces a warning. Older
backups without routing diagnostics skip this check. A successful restore
covers saved settings only. It cannot guarantee an address from DHCP or
upstream access.

### Fail-open profile (`<runtime-root>/fallback/<profile_id>/`)

The controller renders (design 13.3) and the helper validates
(`fallback_profile::load_profile`; no symlinks, bounded sizes):

```text
profile.json      FallbackProfile { schema: 1, vm_taps, bridge_macs[{iface,mac}],
                  addresses[{iface,cidr}], announce[{iface,ip,mac}],
                  wan: {mode: dhcp|static|pppoe(user, mtu?, nic?, service?)},
                  sysctls[{key,value}], networks[{iface,name}] (optional) }
nftables.nft      only `table inet vopnsense_fallback`
bridge.nft        optional, with bridge-restore.nft: `table bridge vopnsense_bridge`
                  fail-open variant (loaded after nftables.nft)
bridge-restore.nft normal `vopnsense_bridge`, kept in the fallback record and
                  loaded at deactivation
failclosed.nft    optional: the route guard `table inet vopnsense_failclosed`
                  (must declare the table), kept in the fallback record and
                  loaded at deactivation before the fallback table is
                  deleted; without it the persisted
                  /etc/nftables.d/vopnsense_failclosed.nft is used
dnsmasq.conf      allowlisted options only (allowlist::DNSMASQ_ALLOWED_OPTIONS,
                  plus resolv-file= /run/systemd/resolve/resolv.conf or
                  /etc/ppp/resolv.conf); the helper sets dhcp-leasefile and
                  pid-file itself
dnsmasq.leases    optional lease seed
networkd/90-vopnsense-br-wan.network.d/50-vopnsense-fallback.conf
networkd/90-vopnsense-br-lan.network.d/50-vopnsense-fallback.conf
                  drop-ins for the topology bridge files: WAN addressing
                  (DHCP=, Address=, Gateway=), [DHCPv4]/[DHCPv6] client
                  identity and DUID, VLAN=br-lan.<vid>; sections Network,
                  Address, Route, DHCPv4, DHCPv6, IPv6AcceptRA,
                  DHCPPrefixDelegation, IPv6SendRA, Link, BridgeVLAN only
                  (no [Match])
networkd/90-vopnsense-fallback-*.netdev
                  [NetDev] Name=br-<wan|lan>.<vid>, Kind=vlan ([VLAN] Id=)
networkd/90-vopnsense-fallback-*.network
                  [Match] Name= VLAN devices br-<wan|lan>.<vid> or the
                  PPPoE link vop-ppp0 only
pppoe.secret      PPPoE password (PPPoE only; redacted from every message)
```

systemd-networkd applies only the first `.network` file (by file name,
across `/etc`, `/run`, `/lib`) whose `[Match]` fits a link. The topology's
`90-vopnsense-br-*.network` always sorts before `90-vopnsense-fallback-*`,
so fallback settings for the bridges **must** be drop-ins (merged, later
keys override `DHCP=no`). Before changing anything the helper also checks
that each fallback `.network` file would be the first match for its links
among the files in `/etc/systemd/network` (`render::shadowed`); otherwise
the activation is refused (`AuthorizationDenied`).

`vop-network` renders exactly this layout (`vop_network::helper_profile`,
`FsProfileStore`); `tests/network_profiles.rs` activates and deactivates
its dual-stack, PPPoE and static fixtures
(`src/testdata/network-profiles/`, regenerated by `vop-network`).

Activation order: record previous MACs/sysctls and the bridge of each tap in
`privileged-fallback.json`, detach `vm_taps`, `nft -c -f` + `nft -f`
(fallback table, then `bridge.nft`, then the route guard removal `table
inet vopnsense_failclosed {} delete table …`: the persisted file is kept so
a reboot during fail-open comes back closed; a failed removal stops the
activation and runs the deactivation's undo, which deletes the fallback
table and the record and loads the route guard again, then fails; if that
undo fails too, the record stays and the next attempt resumes), `ip link
set dev <br> address <mac>`, networkd drop-ins/VLAN files + `networkctl
reload`, `ip -j link show dev <vlan>` until each VLAN device exists,
`ip addr replace <cidr> dev <if> [nodad]`, gratuitous ARP /
unsolicited NA (`NeighborAnnouncer`), `systemctl stop` + `reset-failed` of
`vopnsense-fallback-dnsmasq`, `systemd-run --unit=vopnsense-fallback-dnsmasq …
dnsmasq --keep-in-foreground --conf-file=… --dhcp-leasefile=… --pid-file=…`
(files in the private `/run/vopnsense-privileged/fallback`, 0600; the
directory and its ancestors are verified like the state directory), WAN
(`networkctl reconfigure br-wan`, or stop/reset + `systemd-run
--unit=vopnsense-fallback-pppd … pppd file <options> nodetach`; the options
use `ifname vop-ppp0`, `nic-<br-wan|br-wan.vid>`, `usepeerdns`,
`replacedefaultroute`), `sysctl -w`.
An interrupted activation of the same profile is resumed with the originally
recorded state (units are stopped and reset before being started again,
leases already handed out are kept); an interrupted activation of another
profile is undone first and reported as a warning; a *complete* activation
of another profile is refused until `FallbackDeactivate`. Verification (WAN
address, gateway, dnsmasq) is the controller's job.

## Library API (for tests and integration)

```rust
let paths = HelperPaths::production(state_dir, journal, runtime_root); // or HelperPaths::under(tmp)
let cfg = HelperConfig::new(controller_uid, load_approval_key(&key_path)?, paths);
let helper = Arc::new(Helper::new(cfg, Arc::new(TokioExecutor), Arc::new(RawPacketAnnouncer),
                                  Arc::new(SystemAccounts), Arc::new(UtcTimestamp::now))?);
helper.apply_boot_guard().await?;                    // Ok(true) if the boot guard was loaded (then the route guard)
let resp: PrivResponse = helper.handle(peer_uid, request).await; // pure pipeline, no socket
serve(SeqPacketListener::bind(path, 0o660, gid)?, helper, shutdown_future).await?;
```

`Helper::new` fails with `HelperError::InsecureStateDir` when the private
state directory or the journal's directory is unsafe. `HelperConfig` also
carries `link_verify_attempts` / `link_verify_interval` (topology
verification).

Test doubles: `FakeExecutor` (records `CommandSpec`s, scripted replies by
argv prefix, `on_gated` to block a command until a `Notify` fires),
`neighbor::RecordingAnnouncer`, `ops::StaticAccounts`.

## Files

| Path | Owner/mode | Content |
|---|---|---|
| `<state-dir>/privileged/` | root 0700 | helper-private directory (verified at start) |
| `<state-dir>/privileged/privileged-state.json` | root 0600 | used nonces (until expiry), policy floor |
| `<state-dir>/privileged/privileged-journal.jsonl` (+ `.1`…`.4`) | root 0600 | `JournalEntry` per request (plus `boot_guard` and `connect` events), rotated at 8 MiB |
| `<state-dir>/privileged/privileged-topology.json` | root 0600 | NICs of the applied topology, earlier systemd-networkd state |
| `<state-dir>/privileged/privileged-reconnect.json` | root 0600 | backup ID and failed wired profile UUIDs by role NIC, retained for retry |
| `<state-dir>/privileged/privileged-fallback.json` | root 0600 | active fallback record (re-validated on every load) |
| `<state-dir>/privileged/privileged-scratch/` | root 0600 files | nft scripts during apply |
| `<state-dir>/staged-releases/` | controller | controller-side download area; never read by the helper (`InstallRelease` only activates root-installed releases) |
| `/run/vopnsense-privileged/boot-guard-released` | root 0600 | the boot guard was released since this boot |
| `/run/vopnsense-privileged/fallback/` | root 0700 | fallback dnsmasq/pppd runtime files |

### Packaging requirements

The helper refuses to run (or to activate the fallback) when these do not
hold, so `packaging/systemd` must provide them:

* `/var/lib/vopnsense` owned by root and not group/other-writable (for
  example tmpfiles `d /var/lib/vopnsense 0755 root vopnsense`), with
  `d /var/lib/vopnsense/privileged 0700 root root` (and the controller's
  `d /var/lib/vopnsense/staged-releases 0750 vopnsense vopnsense`). If the
  `vopnsense` home must stay user-owned, pass another root-only
  `--state-dir`.
* `vopnsense-privileged.service`: `RuntimeDirectory=vopnsense-privileged`,
  `RuntimeDirectoryMode=0700`, `RuntimeDirectoryPreserve=yes` (and the path
  in `ReadWritePaths` if needed). The directory must survive helper
  restarts: the transient fallback dnsmasq/pppd units keep running from it
  and the leases are exported from it at `FallbackDeactivate`
  (`tests/packaging_contract.rs` `runtime_directory_survives_helper_restarts`).
  `/run/vopnsense` stays the controller's socket directory.
* The full list (tmpfiles, `ReadWritePaths`, capabilities) is in
  `services/network/README.md` "Packaging contract";
  `tests/packaging_contract.rs` checks `packaging/systemd` against it.

## Deviations from the design

* Port files are named `00-vopnsense-port-<nic>.network` instead of
  `90-vopnsense-port-…` (design 12.1 says `90-vopnsense-*`): on netplan hosts
  `10-netplan-<nic>.network` would otherwise be the first match and keep the
  NIC out of its bridge. Bridges keep `90-vopnsense-`. Old `90-vopnsense-port-*`
  files are removed as stale.
* The journal default moved from `/var/lib/vopnsense/privileged-journal.jsonl`
  (design 8) into the private directory, because the base directory may be
  writable by the controller.
* The fallback runtime directory is `/run/vopnsense-privileged/fallback`, not
  `/run/vopnsense/fallback`: dnsmasq/pppd run as root and read their
  configuration from it, so it must not be in a controller-writable directory.
* Fallback networkd layout: bridge settings are drop-ins (see above); a
  profile with `90-vopnsense-fallback-*` files matching `br-wan`/`br-lan` is
  rejected.
* Route guard (design 0.3 "Route guard", HW-04): fail-closed rests on the
  approval-exempt table `inet vopnsense_failclosed`, not on the forwarding
  sysctls; the fallback removes it and puts it back (see above).
* Bridge netfilter is enforced by `ApplyHostTopology` (design 12.1 only
  assumed it off); a module loaded after activation is not corrected.
* The NetworkManager release check of `ApplyHostTopology` is a warning,
  not an error, until the HW-05 live check confirms nmcli's state report.

## Source layout

`src/server.rs` (pipeline, framing loop), `src/ops/*.rs` (one handler per
op), `src/commands.rs` (argv builders), `src/allowlist.rs`, `src/journal.rs`,
`src/state.rs`, `src/config.rs`, `src/safedir.rs` (descriptor-pinned I/O,
private-directory checks), `src/render.rs` (networkd/NM renderers, first-match model,
golden file `src/testdata/host_topology.golden`), `src/fallback_profile.rs`
(golden `src/testdata/pppoe.options.golden`), `src/neighbor.rs` (ARP/NA
frames), `src/sys/` (process, socket, raw packets, accounts), `src/main.rs`.
