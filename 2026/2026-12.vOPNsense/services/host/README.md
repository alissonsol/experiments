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
inv.to_api(&roles_by_stable_id);                               // GET /host/inventory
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
```

`inventory()` never fails. A component that cannot be collected is listed in
`HostInventory::errors` and shown as unavailable.

## Modules

| Module | Purpose |
|---|---|
| `os` | `/etc/os-release` parser, `evaluate_gate(GateInputs) -> HostGate`. The gate checks Ubuntu, 26.04, x86_64, `vmx`/`svm`, `/dev/kvm`, and `kvm_intel`/`kvm_amd` matching the CPU vendor. |
| `cpu` | `/proc/cpuinfo`: vendor, model, sockets, cores (distinct physical/core id pairs), threads, flags, `VirtExtension`. |
| `memory` | `/proc/meminfo`: total, available, swap, huge pages. |
| `storage` | `mountinfo` parser (handles octal escapes), storage filesystem selection, `FsStats` (statvfs), `/sys/block` devices (with `wwid`/serial and `BlockDevice::stable_id()`) and partitions, `mount_for_path`. |
| `nics` | `/sys/class/net` classification (see the rules below), PCI path, stable identity, PCI and subsystem IDs, udev hardware-database vendor/model names (`/run/udev/data/n<ifindex>`), sysfs link state and counters. Also parses `ip -j addr`, `ip -j route`, `ethtool <if>` (link modes) and `ethtool -k <if>` (offloads, `RELEVANT_OFFLOADS`) output. |
| `packages` | `dpkg-query -W` and `apt-cache policy` parsers, Debian version ordering (dpkg `verrevcmp`), the required package list. |
| `services` | `systemctl show` parser and the libvirt/networkd readiness check. |
| `prereq` | Pure `evaluate(PrereqInputs) -> PrerequisiteReport`, the install plan and the service plan. |
| `hypervisors` | Detectors, `/proc` process scan, CLI parsers, `ExclusivityReport`. |
| `inventory` | `HostInventory` (serde), API conversion, `QualificationProfile` (fingerprint and diff). |
| `discovery` | `HostDiscovery`: wires the traits to the parsers. |
| `source` | `FileSource`, `CommandRunner` and `CommandSpec` (absolute program from `source::tools`, fixed argv), plus the fakes `FakeFiles` and `FakeCommands`. |
| `sys` | Real adapters: `RootFileSource`, `TokioCommandRunner` (cleared environment, no stdin, timeout, kill on drop), `StatvfsStats`, and `EthtoolNicProbe` (`SIOCETHTOOL`/`ETHTOOL_GPERMADDR` ioctl). |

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
  no-SMT), meminfo, mountinfo, `ip -j addr/route`, ethtool (settings and `-k` features), a udev
  database record, dpkg-query (including `iH`, `iF`, `iiR` states), apt-cache policy, systemctl
  show, virsh, lxc and multipass output.
- `/proc` command lines are built in `hypervisors/procscan.rs`.
- The golden inventory is `tests/golden/inventory.appliance.json`.
- Bazel: the test target needs `compile_data = glob(["tests/fixtures/**", "tests/golden/**"])`
  (the tests `include_str!` them).

## Qualification profile (QUAL-001)

`HostInventory::qualification_profile()` records OS, kernel, CPU, memory, KVM/IOMMU, per-NIC
(keyed by the stable NIC identity) driver, PCI and subsystem IDs, hardware-database model name, max
link speed, MTU and offload settings, per-disk (keyed by `BlockDevice::stable_id()`: `wwid:`, else
`serial:<model>/<serial>`, else `dm:<name>`, else the unstable kernel name) model, size and
rotational flag, the runtime root filesystem and installed package versions.
