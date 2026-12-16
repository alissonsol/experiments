<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42c1e64b-dc55-49ef-94bb-1dee6826a289 -->
# services/host (`vop-host`)

Host discovery and prerequisites for the Ubuntu 26.04 appliance (design section 9).

**Requirements:** DEV-001 (OS gate), PRE-001 (discovery), PRE-002 (prerequisites and install plan),
VM-002 (foreign hypervisor detection), QUAL-001 and MON-001 (inventory), NET-002 (stable NIC identity).

**Status:** implemented and unit-tested against fixture data. Feasibility and qualification are not
demonstrated here.

Discovery **only reads**. It never modifies the host. Every change it recommends comes back as a
typed `PrivOp` that the operator approves and `vopnsense-privileged` runs.

## Integration (controller)

```rust
use vop_host::{HostDiscovery, InventoryRequest, OwnVm};
use vop_host::packages::required_packages;
use vop_host::prereq::PlanOptions;

let host = HostDiscovery::new(vop_host::sys::real_deps());     // tests: HostDeps with fakes

// 1. Startup: the OS gate (DEV-001). If it fails, enter ConfigurationRequired, show
//    gate.reasons() (each one has a remedy) and change nothing.
let gate = host.gate().await;                                  // HostGate { passed, checks }

// 2. Prerequisites (PRE-002).
let pre = host.prerequisites(&required_packages()).await;      // PrerequisiteReport
pre.blocks_activation();                                       // a mandatory item is unmet
pre.blocking_reasons();                                        // operator-facing text
pre.install_plan(PlanOptions::default());                      // Option<PrivOp::InstallPackages> -> approval
                                                               // (includes unavailable packages: the helper
                                                               //  runs apt-get update first)
pre.service_plan();                                            // Vec<PrivOp::ServiceControl>     -> approval
pre.to_api();                                                  // GET /host/prerequisites

// 3. Inventory (PRE-001, MON-001, QUAL-001 evidence).
let inv = host.inventory(&InventoryRequest::full(now, Some(root), OwnVm::new(Some(uuid)))).await;
inv.to_api(&roles_by_stable_id);                               // GET /host/inventory (with the
                                                               //  advisories, profile, fingerprint)
inv.advisories(&roles_by_stable_id);                           // advisories that need ethtool or the
                                                               //  runtime root (nic.*, storage.*)
inv.qualification_profile().changes_since(&recorded);          // QUAL-001 change detection

// 4. Exclusivity at activation and a 30 s poll afterwards (VM-002/VM-003).
let ex = host.exclusivity(&OwnVm::new(Some(uuid))).await;      // ExclusivityReport
ex.verified;                                                   // false: conflicts or an inaccessible detector
ex.verified_by_scan_only;                                      // true: some environment rests on the /proc scan
                                                               //  alone -> disclose ex.limitations and require
                                                               //  operator acknowledgement before activating
ex.fully_verified();                                           // verified && !verified_by_scan_only
ex.shutdown_plan();                                            // one Option<PrivOp::ShutdownForeignVm> per VM;
                                                               //  None -> show vm.manual_shutdown_hint()
ex.to_api();                                                   // GET /vm/foreign

// 5. Host advisories (PRE-002): non-blocking notes and warnings, cheap facts only.
let checks = host.host_check(&roles).await;                    // HostChecks { advisories, notes }
checks.warnings();                                             // the warnings, for activation progress
let local = host.local_check().await;                          // LocalHostCheck: gate + advisories + notes
                                                               //  (`vopnsensectl host check` without a controller)
```

`inventory()` never fails. A component that cannot be collected is listed in
`HostInventory::errors` and shown as unavailable. The component ids are the
constants `inventory::COMPONENT_*`: `nics`, `services`, `network_management`
(NetworkManager and systemd-networkd facts, also in `managed_nics` errors)
and `platform`.

## Modules

| Module | Purpose |
|---|---|
| `os` | `parse_assignments` (shell-style `KEY=value` files: comments, `export`, quotes; the last assignment wins), `/etc/os-release` parser, `evaluate_gate(GateInputs) -> HostGate`. The gate checks Ubuntu, 26.04, x86_64, `vmx`/`svm`, `/dev/kvm`, and `kvm_intel`/`kvm_amd` matching the CPU vendor. |
| `cpu` | `/proc/cpuinfo`: vendor, model, sockets, cores (distinct physical/core id pairs), threads, flags, `VirtExtension`. |
| `memory` | `/proc/meminfo`: total, available, swap, huge pages. |
| `storage` | `mountinfo` parser (handles octal escapes), storage filesystem selection, `FsStats` (statvfs), `/sys/block` devices (with `wwid`/serial and `BlockDevice::stable_id()`) and partitions with their filesystem and GPT partition type from the udev record (`/run/udev/data/b<major:minor>`; `Partition::windows_evidence()` for NTFS and the Microsoft partition types), `mount_for_path`. |
| `nics` | `/sys/class/net` classification (see the rules below), PCI path, stable identity, PCI and subsystem IDs, udev hardware-database vendor/model names (`/run/udev/data/n<ifindex>`), sysfs link state and counters, bridge/bond `master` and stacked `lower` links. Also parses `ip -j addr`, `ip -j route`, `ethtool <if>` (link modes), `ethtool -k <if>` (offloads, `RELEVANT_OFFLOADS` including `rx-vlan-filter`, and which features are `[fixed]`), `ethtool --show-priv-flags <if>` (driver private flags) and `ethtool -i <if>` (firmware version). The `networkd_file`, `nm_state` and `nm_connection` fields are filled by `inventory()` and `managed_nics()`, not by `nics()`. |
| `packages` | `dpkg-query -W` and `apt-cache policy` parsers, Debian version ordering (dpkg `verrevcmp`), the required package list. |
| `services` | `systemctl show` parser (including socket units' `Listen=`), `QUERIED_UNITS` (the virtualization and network units, then the host firewalls, `systemd-oomd`, `power-profiles-daemon`, cups, avahi, bluetooth, ModemManager and `ssh.socket` for the advisories), `unit()` lookup and the libvirt/networkd readiness check. |
| `procnet` | `/proc/net/{tcp,tcp6,udp,udp6}` parser: local and remote address (v4-mapped IPv6 canonicalized), state, owner uid; `Socket::listening()`/`established()`/`loopback()`. The controller's loopback peer check (`auth.rs`) uses it. |
| `advisories` | The non-blocking advisory channel: `AdvisoryFacts` (NICs, units and one optional fact group per detector), `HostChecks`, `LocalHostCheck`, the `advisory` builder, `text()` and the ordering (warnings first). `evaluate` runs the detectors below and returns their notes. |
| `firewall` | Host firewalls (HW-03): ufw from `/etc/ufw/ufw.conf` `ENABLED=` (never from the unit state: `ufw.service` is "active (exited)" whether or not ufw filters), the policies in `/etc/default/ufw`, whether `/etc/ufw/user.rules` (root 0640) accepts all input on `vopmgmt0`; firewalld; `nftables.service` (its stock `ExecStop` is `nft flush ruleset`) with a `/etc/nftables.conf` scan (input `policy drop`, `include`, `flush ruleset`). |
| `forwarding` | IPv4/IPv6 forwarding sysctls, `bridge-nf-call-*` (br_netfilter), libvirt networks (HW-04): `virsh -r -c qemu:///system net-list --all` and `net-dumpxml` only while `libvirtd.service` runs, otherwise the autostart links and `/run/libvirt/network` state files. `fallback_interfaces` recognizes an active fail-open fallback from the NIC list (`vop-ppp0`, or a global address on `br-wan`, `br-lan` or their VLAN devices), because the helper's fallback record is root only. |
| `netmgmt` | Which service manages each link (HW-05): `networkctl list --json=short` only while systemd-networkd runs, `nmcli -g DEVICE,STATE,CONNECTION device status` only while NetworkManager runs, the dracut catch-all `/run/systemd/network/zzzz-dracut-default.network`, and `/etc/NetworkManager/conf.d` files that assign `unmanaged-devices=` after vOPNsense's drop-in. |
| `access` | The host administration path (HW-01): established sessions to the SSH, RDP and VNC ports (SSH ports from `ssh.socket` `Listen=` or `sshd_config`) attributed to physical NICs through bridges, VLANs and bonds (a tunnel without lower devices to the default-route NIC; a bridge whose ports are all virtual, such as `virbr0` with VM taps, to no NIC); wired NICs with carrier and a global address; BMC evidence (SMBIOS types 38 and 42, IPMI device nodes). |
| `platform` | QUAL-001 facts and the HW-02/06/08/09/10 advisories: DMI identity (0444 files only), CPU power (cpufreq per policy, `amd_pstate`/`intel_pstate` status, boost, ACPI platform profile, the power-profiles-daemon profile through `busctl --auto-start=no` only while the daemon runs), `/proc/pressure/memory`, GRUB defaults (`/etc/default/grub` then `grub.d/*.cfg`, last assignment wins, shell values not evaluated), EFI `BootOrder`/`Boot####`, other operating systems, non-loopback listeners. |
| `prereq` | Pure `evaluate(PrereqInputs) -> PrerequisiteReport`, the install plan and the service plan. `to_api` reports non-blocking conditions as `note` advisories (PRE-002) and passes the notes through; only blocking conditions stay in `conditions`. |
| `hypervisors` | Detectors, `/proc` process scan, CLI parsers, `ExclusivityReport`. |
| `inventory` | `HostInventory` (serde; `platform` and `RuntimeRootFs::shared_with` added), API conversion (`to_api` fills `advisories`, `qualification_profile` and `qualification_fingerprint`, and the per-NIC `master` and management fields), `HostInventory::advisories(roles)` (the advisories that need ethtool or the runtime root), `QualificationProfile` (fingerprint and diff). |
| `discovery` | `HostDiscovery`: wires the traits to the parsers. `host_check(roles)` uses cheap facts only: the NICs without ethtool, the unit states, file and `/proc` reads, and `virsh`, `networkctl`, `nmcli` and `busctl` only while the service they talk to runs; a fact it cannot read becomes a note. `local_check()` is the OS gate plus `host_check` with no roles. `managed_nics()` is `nics(false)` plus the per-NIC management fields (`networkctl`/`nmcli` only while their service runs), for draft validation without a full inventory. `inventory()` adds the platform facts, the per-NIC management fields and the runtime root's shared paths. |
| `source` | `FileSource`, `CommandRunner` and `CommandSpec` (absolute program from `source::tools`, fixed argv; `tools::ALL` lists all 16, including `networkctl`, `nmcli` and `busctl`), plus the fakes `FakeFiles` and `FakeCommands`. |
| `sys` | Real adapters: `RootFileSource`, `TokioCommandRunner` (cleared environment, no stdin, timeout, kill on drop), `StatvfsStats`, and `EthtoolNicProbe` (`SIOCETHTOOL`/`ETHTOOL_GPERMADDR` ioctl). |

## Host advisories

`host_check(roles)` (and so `GET /host/prerequisites`, the activation "check prerequisites" step and
`vopnsensectl host check`) reports these. None of them blocks activation; `ack_required` marks the
two that the controller asks to acknowledge (an approval typed `APPROVE`) at activation and when an
apply moves a role to another NIC. `firewall::GUEST_INPUT_IDS`/`drops_guest_connections` name the
warnings the controller adds to a failed bootstrap (the list is
`vop_contracts::api::GUEST_INPUT_FIREWALL_IDS`, which the UI also gets). Remedies are
operator text; discovery runs nothing that changes the host.

| ID | Level | When |
|---|---|---|
| `firewall.ufw` | note / warning | ufw installed. Note when `ENABLED=no` (it filters nothing), when the input policy is ACCEPT, or when `user.rules` accepts all input on `vopmgmt0`. Warning when ufw is enabled with a deny input policy and `user.rules` has no such rule or cannot be read (it is root 0640, so the message says the rule could not be checked): ufw drops the guest's TCP connections to the controller on `vopmgmt0` (bundle server and package repository; the management network has no DHCP and no DNS, the guest address is static) and activation stalls. Remedy `sudo ufw allow in on vopmgmt0`. |
| `firewall.ufw_forward` | warning | ufw enabled with `DEFAULT_FORWARD_POLICY` DROP or REJECT: the fail-open fallback's routing is dropped (FAIL-004, design 13.3). The remedy text still needs the FG-06 check. |
| `firewall.firewalld` | warning | `firewalld.service` active. |
| `firewall.nftables` | warning | `nftables.service` active or enabled and `/etc/nftables.conf` has an input `policy drop` or `reject` (included files are not inspected). The remedy reloads nftables only before activation; when the file has `flush ruleset` (or cannot be read) it adds that, once vOPNsense is active, the `vopmgmt0` accept rule is inserted into the loaded chain with `nft insert rule` instead of reloading. |
| `firewall.nftables_flush` | warning | `nftables.service` active or enabled, whatever `/etc/nftables.conf` contains: its stock `ExecStop` is `nft flush ruleset`, so a stop or restart removes every nftables table, vOPNsense's boot guard, route guard and management-link guard included (TCP 47480 is then no longer limited to `vopmgmt0`) (FAIL-003). When the conf has `flush ruleset` (Ubuntu's stock file), the message adds that a reload removes the boot guard too; when the conf cannot be read, it says that is unknown. Remedy: do not stop or restart `nftables.service` while vOPNsense is active; after a flush, reload `vopnsense-mgmt-guard.service`, then restart `vopnsensed.service` (it loads the route guard again); not the helper, whose start loads the boot guard and drops all bridged traffic of the running VM. |
| `forwarding.libvirt_network.<name>` | warning / note | A libvirt network other than `vopnsense-mgmt` with NAT, route or open forwarding is active or autostarts: libvirt turns `net.ipv4.ip_forward` on, and with it `forwarding` on every interface, br-wan and br-lan included. A note once vOPNsense is activated (`forwarding::topology_applied`: `br-wan` or `br-lan` exists): nothing to do while the route guard is loaded. |
| `forwarding.ipv4_on`, `forwarding.ipv6_on` | warning / note | `net.ipv4.ip_forward` or `net.ipv4.conf.default.forwarding` is 1 (or `net.ipv6.conf.all.forwarding`): the bridges activation creates inherit it; fail-closed then rests on the helper's route guard `inet vopnsense_failclosed` (loaded at activation, at boot, at helper start and by the controller when it brings the VM up; a stop or restart of an active `nftables.service` removes it), which discovery cannot see. Warnings with a remedy before activation; notes without a remedy once vOPNsense is activated, which point to `forwarding.route_guard`. A note without a remedy while the fail-open fallback is active (it turns forwarding on and restores the captured value when deactivated); the libvirt network remedy then says not to turn forwarding off. |
| `forwarding.route_guard` | warning | Added by the controller, not by discovery: `forwarding::route_guard_advisories` turns the helper's `HostForwardingStatus` into this warning when neither the route guard nor the fallback table is loaded. The controller asks only while vOPNsense is activated. Remedy: restart `vopnsensed.service`, not `vopnsense-privileged.service`. |
| `forwarding.br_netfilter` | warning / note | `/proc/sys/net/bridge` exists (br_netfilter loaded): warning when a `bridge-nf-call-*` key is 1, so host firewall rules apply to bridged traffic; note when all are 0. |
| `network.dual_managed` | warning | A physical NIC is configured by NetworkManager and by systemd-networkd at once; the dracut catch-all is named in it when it is the networkd file. |
| `network.initrd_networkd` | note | The dracut networkd catch-all is in place and no `dual_managed` warning already names it. |
| `network.nm_conf_override` | warning | An `/etc/NetworkManager/conf.d` file read after `90-vopnsense-unmanaged.conf` assigns `unmanaged-devices=` (not `+=`). |
| `access.role_nic_session` | warning, ack | An SSH/RDP/VNC session runs over a NIC that has the WAN or LAN role. |
| `access.no_admin_path` | warning, ack | With the roles assigned, no wired NIC outside them has carrier and a global address. |
| `access.role_nic_default_route` | warning | A role NIC carries the host's default route (the message says so when no other interface has one). |
| `access.session` | note | An SSH/RDP/VNC session that does not run over a role NIC. Without roles the message says not to choose its NIC as WAN or LAN; with roles it says the NIC is outside WAN and LAN. A session through a bridge with only virtual ports (a local VM or container) names the bridge. |
| `access.admin_interfaces` | note | Without roles only: the wired NICs with carrier and a global address that could stay outside WAN and LAN for administration. |
| `access.oob_console` | note | With or without roles: BMC present (IPMI, Redfish host interface) or not; not reported when the SMBIOS entries could not be listed and no IPMI device exists. |
| `power.profile` | note / warning | CPU power settings, recorded for FG-07 and the soak (HW-09). Warning for mixed per-CPU settings, the `power-saver` profile, or `powersave` without an EPP driver. |
| `memory.swap`, `memory.pressure` | note / warning | Swap in use (warning from 25 % of swap), PSI memory stalls (warning from some avg60 10 % or full avg60 5 %) (HW-06). |
| `memory.oomd` | note | `systemd-oomd` active. |
| `boot.grub_wait` | warning | `GRUB_TIMEOUT` or `GRUB_RECORDFAIL_TIMEOUT` is `-1`: the host does not come back unattended (FAIL-005, HW-08). |
| `boot.grub` | note | Otherwise, the effective GRUB defaults. |
| `boot.efi_order` | warning | The first EFI boot entry is Windows Boot Manager. |
| `boot.other_os` | note | On a non-removable disk: an NTFS partition, the Windows recovery or Microsoft reserved partition type, or the Microsoft basic data type with an unknown filesystem (with FAT, exFAT or ISO9660 it is a data or installer partition); or a Windows Boot Manager EFI entry. |
| `desktop.network_service` | warning / note | avahi, cups or cups-browsed active; warning when something listens on its port (UDP 5353, TCP 631, UDP 631) on a non-loopback address (attributed by port: the owning process needs root to see) (HW-10). |
| `desktop.service` | note | bluetooth or ModemManager active (HW-10). |
| `nic.wifi_up` | warning | A wireless NIC is associated (`operstate` up) or has a global address (HW-10). |

From `HostInventory::advisories(roles)` (needs the ethtool queries and the runtime root, so not in
`host_check`). `HostInventory::to_api` puts them in `advisories` of `GET /host/inventory`, which the
QUAL-001 check `HostInventoryRecorded` records; they are not part of `GET /host/prerequisites`. The
other way round, the `host_check` advisories above (`memory.*` included) are not in
`GET /host/inventory`:

| ID | Level | When |
|---|---|---|
| `nic.vlan_filter_fixed` | warning on the LAN NIC, else note | `rx-vlan-filter: on [fixed]` (X710/i40e): frames of VLANs that are not configured may not reach br-lan, so the NET-004 probe may miss a DHCP server there (HW-02). |
| `nic.fw_lldp` | note | i40e `disable-fw-lldp` off: the firmware LLDP agent consumes LLDP frames. |
| `storage.runtime_root_shared` | note | The runtime root is on the filesystem of `/home` or `/root`, where source trees and build caches grow (HW-07). |

Limits: the live nftables/iptables ruleset needs root and is not read (a note says so when a
firewall is enabled); included nftables files are not inspected; listeners and sessions are
attributed to services by port only.

## NIC rules

- `lo`/`type 772` → loopback.
- No `device/` link, or a path under `/devices/virtual/` → `Virtual`. It is then refined to bridge,
  bond, tun/tap, VLAN or other.
- `wireless/` or `phy80211` → `Wireless`. It is never eligible for the WAN/LAN roles.
- `type 1` with a device → `Ethernet`.
- The permanent MAC is read in this order: the `ETHTOOL_GPERMADDR` ioctl, then `permaddr` from
  `ip -j addr`, then the current MAC when `addr_assign_type` is 0.
- The identity is `pci:<dddd:bb:dd.f>+<permaddr>`. It exists only for PCI Ethernet and Wi-Fi NICs.
  USB adapters get no identity and are not eligible for a role.

## Required packages (design 9)

`qemu-system-x86 qemu-utils libvirt-daemon-system libvirt-clients ovmf nftables dnsmasq-base ppp
systemd iproute2 ethtool bridge-utils zstd ca-certificates libwebkit2gtk-4.1-0 polkitd pkexec`

The list is the same as `vop_contracts::privileged::PREREQUISITE_PACKAGES`. With the default BIOS
boot (`required_packages()` = `required_packages_for(GuestFirmware::Bios)`), three packages do not
block activation:

- `bridge-utils` is optional.
- `libwebkit2gtk-4.1-0` is only the native GUI runtime.
- `ovmf` is the UEFI firmware. It is needed only when UEFI is configured
  (`required_packages_for(GuestFirmware::Uefi)` makes it blocking). The OPNsense nano image is an
  MBR disk with a BSD label and no EFI system partition, so it boots with SeaBIOS from
  `qemu-system-x86`, and `vop_virt` defaults to `BootFirmware::Bios` (design 0.3, deviation from
  10.1).

Each package has one of these states:

| State | Meaning |
|---|---|
| `ok` | Installed and current. |
| `update_available` | A newer version exists. Does not block. |
| `missing` | Not installed. |
| `broken` | dpkg status half-installed (`H`), unpacked (`U`), half-configured (`F`), triggers awaited/pending (`W`/`t`), or flagged reinst-required (`R`, e.g. `iiR`). |
| `below_minimum` | Older than the required minimum version. |
| `unavailable` | No candidate in the local apt lists. Included in the install plan by default (`PlanOptions::include_unavailable`), because the privileged `InstallPackages` op refreshes the package lists before installing. |

Candidate versions come from the local apt lists, so an unreachable update server never fails the
check (PRE-002).

## Foreign VM detection (VM-002)

There are 8 detector kinds:

- libvirt `qemu:///system`
- libvirt `qemu:///session`, with one detector per logged-in user and per owner of a session VMM
  process
- VirtualBox
- VMware
- LXD (`/snap/bin/lxc`; the `/usr/sbin/lxc` installer stub is never run)
- Incus
- Multipass
- raw QEMU and other KVM VMMs, found by the process scan only

Each detector combines its CLI with a `/proc` process scan. Running and paused VMs both keep a VMM
process, so the scan sees them.

The scan is **conclusive** only when all of the following hold:

- `/proc` is mounted without `hidepid` and without `subset=pid`;
- the controller runs in the initial PID namespace (`NSpid` in `/proc/self/status` has one field)
  and PID 1 is visible, so a container or `PrivatePIDs=yes` makes it inconclusive;
- no `/proc/<pid>/status` or `cmdline` read failed for a reason other than the process having exited
  (`ENOENT`/`ESRCH`).

VMM processes are recognized by `argv[0]`, by the kernel `comm` name (which survives a rewritten
`argv[0]`), and, where the descriptor table is readable, by an `anon_inode:kvm-vm` descriptor (any
KVM VMM, whatever its name). Residual limitation: a renamed non-KVM VMM, or a renamed KVM VMM of
another user while the controller cannot read that user's descriptors, is not recognized.

The result is decided as follows (design 9):

- Any VM found → `Detected`.
- CLI listed nothing, or the CLI is not installed, or its daemon does not run → `NotPresent`.
- CLI installed but failed → `Inaccessible` (the CLI failure blocks the "verified" claim even with a
  clean scan).
- Environments the controller does not query (another user's `qemu:///session`; LXD/Incus whose
  socket the controller may not use) → `NotPresent` with `scan_only = true` when the scan is
  conclusive, otherwise `Inaccessible`. `ExclusivityReport::verified_by_scan_only` is set when
  exclusivity is verified but at least one detector is scan-only; the controller must disclose it and
  require operator acknowledgement.
- VirtualBox and VMware CLIs only cover the controller user; with an inconclusive scan they are
  `Inaccessible`.
- Raw VMM processes: `NotPresent` with a conclusive scan, otherwise `Inaccessible`.

Side effects are avoided:

- `lxc`/`incus list` run only when the daemon process already runs (socket activation would start it)
  and the controller may use the daemon socket directly (root, or member of `lxd`/`incus-admin`);
  the per-user socket would create a `user-<uid>` project and trust a client certificate.
- `VBoxManage` runs only when a `VBoxSVC` of the controller user already exists; otherwise it would
  start one and create `~/.config/VirtualBox`.

LXD and Incus VMs found by the CLI get a `ShutdownForeignVm` op with `kind` `Lxd`/`Incus` and their
`project` (`default` when the CLI reports none); the helper runs `lxc|incus stop --project <p> <name>`.
LXD/Incus VMs seen only by the scan, raw VMM processes and identifiers the helper rejects (for
example libvirt names with spaces) get no op; `manual_shutdown_hint()` gives the operator command.
LXD names the QEMU process of a project instance `<project>_<name>`; the scan entry is deduplicated
against the CLI entry.

An inactive libvirt gets `ServiceControl` Enable + Restart remedy ops for the detected unit
(`libvirtd.service`, or `virtqemud.socket` on modular hosts; both are on the helper allowlist).

Containers are excluded. `OwnVm` excludes the vOPNsense domain: by UUID when it is known, otherwise
by name.

## Tests

```sh
cargo test -p vop-host --locked                                   # hermetic, fixture based
UPDATE_GOLDEN=1 cargo test -p vop-host --locked full_inventory     # regenerate tests/golden/
cargo test -p vop-host --locked -- --ignored real_host_smoke       # read-only smoke test on this host
```

- Fixtures are in `tests/fixtures/`. They hold Ubuntu 26.04 os-release, cpuinfo (AMD SMT and Intel
  no-SMT), meminfo, mountinfo, `ip -j addr/route`, ethtool (settings, `-k` features,
  `--show-priv-flags` and `-i` of the MS-A2's X710, I226-V and RTL8125), a udev database record,
  dpkg-query (including `iH`, `iF`, `iiR` states), apt-cache policy, systemctl show, virsh, lxc and
  multipass output. The MS-A2 captures of 2026-12-16 (`*.ms-a2`) add ufw (`ENABLED=no`), the stock
  `nftables.conf`, `/proc/net/*`, `virsh -r net-list`/`net-dumpxml default`, `networkctl list`,
  `nmcli device status`, the dracut networkd catch-all, `/proc/pressure/memory` and the GRUB
  defaults. `ufw-user.rules.vopmgmt0` and `ufw-user.rules.port-only` are written in ufw's format, not
  captured; `nftables.conf.drop` is a hand-written variant.
- `/proc` command lines are built in `hypervisors/procscan.rs`.
- The golden inventory is `tests/golden/inventory.appliance.json`.
- Bazel: the test target needs `compile_data = glob(["tests/fixtures/**", "tests/golden/**"])`
  (the tests `include_str!` them).

## Qualification profile (QUAL-001)

`HostInventory::qualification_profile()` records OS, kernel, CPU, memory, KVM/IOMMU, per-NIC
(keyed by the stable NIC identity) driver, PCI and subsystem IDs, hardware-database model name, max
link speed, MTU and offload settings, per-disk (keyed by `BlockDevice::stable_id()`: `wwid:`, else
`serial:<model>/<serial>`, else `dm:<name>`, else the unstable kernel name) model, size and
rotational flag, the runtime root filesystem and installed package versions. It also records per-NIC
private flags and firmware version (`nic.<id>.private_flags`, `nic.<id>.firmware`), the system model
and firmware (`system.model`, `system.firmware`, HW-08), the CPU power settings (`power.*`, HW-09),
the effective GRUB defaults, the first EFI boot entry and other operating systems (`boot.grub`,
`boot.efi_first`, `boot.other_os`, HW-08), and the desktop services that answer on the network and
the Wi-Fi links that are up (`host.network_services`, `host.wifi_up`, HW-10). Adding these keys
changes the fingerprint of profiles recorded before.

`to_api` fills `qualification_profile` and `qualification_fingerprint` of `GET /host/inventory`,
so the QUAL-001 evidence of the acceptance check `HostInventoryRecorded` (the raw API view; its
observed text names the fingerprint and the number of profile items) carries every key above. The
`platform`, `private_flags`, `firmware_version`, `fixed_offloads`, `lower` and `shared_with` fields
are not separate API fields: the private flags, the firmware version and the platform facts listed
above reach the API only through the profile, the fixed offloads only through
`nic.vlan_filter_fixed`, `shared_with` only through `storage.runtime_root_shared`, and `lower` and
the PSI figures of `platform` not at all (the `memory.*` advisories of `GET /host/prerequisites`
report the pressure).
