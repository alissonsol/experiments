<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 4293f721-72f3-4f54-91ff-ab09e8d22b6a -->
# Qualification index

The normative test definitions are in sections 17–21 of the specification (`vOPNsense.spec.md`). This index does not replace them.

**Status: nothing is qualified.** No technical feasibility gate (FG-01–FG-08) has been run. No acceptance test (AT-01–AT-39), section 18 performance profile or REL-001–003 soak has been run. This document claims no partial qualification. "The implementation is complete", "feasibility is demonstrated" and "the appliance is qualified" are three separate statements. Only `vop-qual` evidence from an authorized controlled environment can support the second or the third. The structural repository check (`scripts/dev/check-tree.sh`) and the automated `build.sh` tests are not feasibility gates or appliance tests.

## Harness

The harness is `vop-qual` (crate `tests/acceptance`, design 24.2). It holds every AT and FG as data: the requirement ids, the expected result copied verbatim from the specification, and an executable procedure. `vop-qual list` prints the registry, and `vop-qual list --json` adds each test's procedure and the lab-action ids it needs. Usage, the environment-file schema and the evidence layout are in [`tests/acceptance/README.md`](../tests/acceptance/README.md). An example environment is in [`tests/acceptance/qual-env.example.toml`](../tests/acceptance/qual-env.example.toml).

| Suite | Command (wrapper) | Contents |
|---|---|---|
| Acceptance | `scripts/qualification/run-acceptance.sh --authorized-test-environment --env FILE [--only AT-xx,..]` | AT-01–AT-39 |
| Feasibility | `scripts/qualification/check-feasibility.sh --authorized-test-environment --env FILE [--only FG-xx,..]` | FG-01–FG-08 |
| Performance | `scripts/qualification/run-performance.sh --authorized-test-environment --env FILE` | AT-32 and FG-07; the TEST-P05 verdict comes from `vop-loadgen matrix` over the recorded TEST-P01–P04 trials (`tests/performance`) |
| Soak | `scripts/qualification/run-soak.sh --authorized-test-environment --env FILE` | AT-33; the 24 h schedule is in [`tests/soak/mix.toml`](../tests/soak/mix.toml) |

Rules enforced by the harness (QUAL-003):

- Every test is reported `Blocked` unless both of these hold:
  - the command line has `--authorized-test-environment`;
  - the environment file declares `authorized_test_environment = true` with `approved_by` and `statement`.
- A procedure that needs an endpoint or lab action the file does not declare is reported `Blocked` before any step runs.
- A test passes only if every step ran and passed. `Blocked` and `Skipped` are never counted as `Pass`. The run summary gives explicit Pass/Fail/Blocked/Skipped counts.
- Evidence is written once and never overwritten. Every directory ends with a SHA-256 manifest. The evidence covers:
  - the environment file digest and a snapshot of the appliance configuration, versions and capabilities;
  - for each test: inputs, procedure, raw measurements, logs and timestamps.

Procedures that need only the controller API run automatically. If the socket cannot be reached, or the harness user is denied (HTTP 401/403), the step is `Blocked`. A 5xx response or a body that violates the `vop-contracts` schema is an observed defect, and the step is `Fail`. The `vop-origin` fixture server provides the origin-side hit and miss counts. Steps that need hardware, clients, switches, reboots or physical actions are lab actions: fixed argv that the environment file declares for a specific endpoint, run over SSH with strict host-key checking. Without them, the test is `Blocked`.

## Independent observations and binding (QUAL-001, QUAL-003)

- **FG-03** does not pass on the controller's report about itself. The appliance lab action `fg03.package-inventory` lists the guest's installed OPNsense, os-squid, Suricata, ClamAV and c-icap versions independently, for example with `pkg query` in the guest over its console or SSH. The harness compares them with `GET /versions` and fails on any mismatch.
- **AT-32 and FG-07** accept a passing `vop-loadgen matrix` only if every trial's recorded configuration (`vop-loadgen --configuration`) names the configuration revision and the component versions captured in this run's `appliance/` snapshot. Each trial must also have started after that revision was applied. Trials recorded under another revision or other versions are `Blocked`, and must be repeated (QUAL-001). The document format is in [`tests/acceptance/README.md`](../tests/acceptance/README.md).
- **AT-33 (soak)** judges the whole window, not only the samples. The harness reads the event history from a cursor taken at the start, alarms including cleared ones, failure-policy events and failed operations. Any termination or restart fails the soak, even if recovery succeeded (REL-002). An event's grace window excuses only the states, alarm codes and failed-operation kinds the event declares in [`tests/soak/mix.toml`](../tests/soak/mix.toml). A load that ends early fails the soak (REL-001).

## Readiness signals (FAIL-005, AT-28)

- **Ubuntu ready**: `vopnsensed` reports `READY=1` (sd_notify).
- **Controlled WAN ready**: carrier is up on the WAN NIC and the upstream gateway is reachable. The `at28.wait-ready` lab action on the WAN-side server observes this and records both timestamps.

The 180-second objective is measured from the later of the two signals until `GET /api/v1/state` reports `operational`. The `WaitForState` step polls for that state and records every sample.

## Gate and test status

| Gate | Primary source ownership | Harness | Status |
|---|---|---|---|
| FG-01 | host, virtualization, opnsense | `vop-qual feasibility --test FG-01` | Not tested |
| FG-02 | network, opnsense | `vop-qual feasibility --test FG-02` | Not tested |
| FG-03 | opnsense, filtering, proxy, malware, maintenance | `vop-qual feasibility --test FG-03` (controller API plus the independent `fg03.package-inventory` lab action) | Not tested |
| FG-04 | proxy, certificates, filtering, malware | `vop-qual feasibility --test FG-04` | Not tested |
| FG-05 | cache, malware, telemetry | `vop-qual feasibility --test FG-05` | Not tested |
| FG-06 | recovery, network, virtualization | `vop-qual feasibility --test FG-06` | Not tested |
| FG-07 | all traffic-path components | `vop-qual performance` | Not tested |
| FG-08 | controller, privileged, host, opnsense, maintenance, both UIs, telemetry | `vop-qual feasibility --test FG-08` | Not tested |

The status of AT-01–AT-39 and REL-001–003 is not tested. The latest run is none, so no evidence is linked. After an authorized run, link `<evidence-dir>/<run-id>/summary.md` here. Change a status only when a sealed evidence directory supports the change.

Preserve the evidence QUAL-003 requires:

- the actual hardware inventory;
- the exact deployed versions;
- the rule sets and configuration;
- the test conditions;
- the raw measurements;
- independent observations.

## Critical risks

These risks remain:

- whether an official, security-acceptable Squid and plugin combination exists;
- actual inspection of decrypted traffic by Suricata;
- a dual-stack transparent proxy;
- streamed malware limits and quarantine;
- verified cache residency and the 32 GiB ceiling;
- routed fail-open within its deadlines;
- secure CA enrollment;
- 1 Gbps payload throughput in the specified profiles.

A failed gate needs evidence and, where necessary, a requirements amendment approved by the operator. It does not justify quietly reducing scope.

## Target appliance host (2026-12-15)

The development host is the intended appliance (QUAL-001: qualify the actual hardware). It was inspected read-only on 2026-12-15 with `hostnamectl`, `lscpu`, `lspci`, `ethtool`, `lsblk`, `nmcli`, `virsh` and `systemctl`. Nothing was changed. This is a planning inventory, not QUAL-001 evidence: the authoritative inventory is the one a `vop-qual` run captures. Since 2026-12-16 a full `./build.sh --locked` has promoted `dist/current`, so `scripts/host/check-prerequisites.sh` can run here. `vopnsensectl host check`, which it wraps, panics in that build (the offline check dropped its own tokio runtime inside the runtime of `vopnsensectl`); this is fixed in the tree, with a regression test, but no run with a build that contains the fix is recorded here yet.

| Item | Observed |
|---|---|
| System | Minisforum MS-A2 (DMI vendor "Micro Computer (HK) Tech Limited"), firmware 1.02 (2025-06-16), Secure Boot disabled, no BMC |
| CPU | AMD Ryzen 9 9955HX, 16 cores / 32 threads, AMD-V, `/dev/kvm` present, AMD IOMMU active (27 groups); `amd-pstate-epp`, governor `powersave`, power profile `balanced` |
| RAM | 28.5 GiB visible to Ubuntu (`MemTotal` 29,919,780 kB); 8 GiB swap, 3.5 GiB in use during development |
| Storage | one 1 TB NVMe (Kingston OM8TAP41024K1). On 2026-12-15: dual boot, p4 ext4 `/` 615 GiB (207 GiB free, shared with the source tree and build caches), p3 NTFS 326.6 GiB (Windows), p5 NTFS 1.2 GiB (Windows recovery). Re-checked read-only on 2026-12-16 (`lsblk`, `findmnt`): the host was reinstalled without Windows: p1 vfat 1 GiB `/boot/efi`, p2 ext4 2 GiB `/boot`, p3 LVM with `ubuntu-vg/ubuntu-lv` ext4 500 GiB `/` (home directories, source tree and build caches) and `ubuntu-vg/vopnsense` ext4 400 GiB on `/srv`; about 50 GiB of `ubuntu-vg` unallocated; 8 GiB swap file `/swap.img`; no other operating system |
| OS | Ubuntu 26.04.1 LTS, kernel 7.0.0-48-generic, GNOME on Wayland (gdm), polkit agent present |
| `enp3s0` | Realtek RTL8125 2.5GbE (`r8169`, firmware rtl8125b-2), no carrier on 2026-12-15; carrier on 2026-12-16. Planned LAN NIC (HW-01) |
| `enp4s0` | Intel I226-V 2.5GbE (`igc`), link up at 2500 Mb/s; the host's only connected interface today (DHCP, SSH; 192.168.7.204/24 on 2026-12-16), managed by NetworkManager through netplan. Planned WAN NIC (HW-01) |
| `enp5s0f0np0`, `enp5s0f1np1` | Intel X710 10GbE SFP+ (`i40e`, firmware 9.20), no carrier; `rx-vlan-filter: on [fixed]`; private flags `vf-true-promisc-support`, `disable-source-pruning` and `disable-fw-lldp` off |
| `wlp6s0` | MediaTek MT7922 Wi-Fi (not eligible for a role, design 6), down |
| MTU | 1500 on every wired NIC |
| Host services | `ufw` installed, `ufw.service` active (exited), but `ENABLED=no` in `/etc/ufw/ufw.conf` (checked 2026-12-16: ufw filters nothing); `libvirtd` active with its `default` network (`virbr0`, NAT, autostart); NetworkManager and systemd-networkd both active; `net.ipv4.ip_forward=1`, IPv6 forwarding 0; desktop services (gdm, cups, avahi, bluetooth, ModemManager, wpa_supplicant) running; no foreign VM running; vOPNsense not installed |

For this host the VM-004 recommendation (design 10.2) is 12 vCPU (`max(4, min(16 − 2, 12))`) and 22.5 GiB RAM (`clamp(28.5 − 6, 8, 32)`).

### Hardware work items

These items come from the hardware itself. They are in addition to the open items in [`operations.md`](operations.md#known-open-items). Apart from the read-only checks of 2026-12-16 that the items record (storage layout, ufw, forwarding, NICs, GRUB), none of them has been checked on the host. Where software changes already address part of an item, the item says so and lists what still needs the live check.

- **HW-01: role NICs and host administration path.** Activation takes the WAN and LAN NICs into `br-wan`/`br-lan`. Today `enp4s0` is the host's only connected interface and carries its SSH and updates. Decide the roles before activation and keep one wired NIC outside both roles for host administration. A layout that fits the hardware: WAN on one 2.5GbE port, LAN on an X710 port (10 GbE headroom for FG-07 and the VLAN trunk), host administration on the other 2.5GbE port. The X710 ports need SFP+ optics or DAC cables and an SFP+ peer, none of which is connected. The MS-A2 has no BMC, so plan a local display and keyboard as the out-of-band console (operations guide 3.1) before the first activation. Done in software (tested with fixtures of this host, not run on it): the host check lists the SSH sessions and the NICs that carry them, the wired NICs with carrier and a global address, and whether a BMC is present (`access.*` notes before a configuration exists); with roles it warns when a session runs over a role NIC (`access.role_nic_session`), when a role NIC carries the default route, and when no wired NIC stays outside the roles (`access.no_admin_path`); the two marked `ack_required` need an acknowledgement: the activation step "host administration path" (and the apply step `host-admin-path` when an applied configuration moves a role to another NIC) asks for an approval with the typed `APPROVE` before the host changes, and a denial or expiry ends it with nothing changed. An activation asks once, also a re-activation after `DEACTIVATE` with other role NICs (the kept revision does not make its own configuration apply ask again), and its review step previews the warnings for the roles of the draft being activated (tested with fake host ports). Decision (2026-12-16): WAN `enp4s0` (the I226-V uplink, 192.168.7.204/24 today), LAN `enp3s0` (RTL8125, carrier); the X710 ports have no carrier and stay unused, Wi-Fi stays down. No wired NIC with carrier is left outside the roles, so the host is administered from the local console: with these roles the controller warns that `enp4s0` carries the default route (`access.role_nic_default_route`) and that no administration path remains (`access.no_admin_path`, acknowledgement asked), plus `access.role_nic_session` when activation is started from an SSH session over `enp4s0`. The operator activates, and approves the acknowledgement, from the local console. Still live: the activation on this host with these roles, and the acknowledgement from the local console.
- **HW-02: X710 VLAN filtering (NET-002, NET-004).** The X710 filters VLAN tags in hardware (`rx-vlan-filter` fixed on). This is the case the rogue DHCP open item names. On this NIC, verify that (a) frames of every configured VLAN reach `br-lan` and `vtnet1` with `vlan_filtering=1`; (b) the NET-004 probe sees a foreign DHCPv4 and DHCPv6 server on a tagged VLAN, including a VID that has not yet been configured; (c) tagged traffic still passes after a link flap and after a VLAN is added or removed. If (b) fails, record it and decide between the 2.5GbE NIC for the LAN, the i40e private flags, or a documented limit. The firmware LLDP agent (`disable-fw-lldp` off) consumes LLDP frames on these ports; record that in the QUAL-001 inventory. Done in software (fixtures of this host): the inventory records the fixed features of `ethtool -k`, the private flags and the NIC firmware version, the qualification profile has `nic.<id>.private_flags` and `nic.<id>.firmware`, and `HostInventory::advisories` gives `nic.vlan_filter_fixed` (a warning when the X710 is the LAN NIC) and `nic.fw_lldp`. `GET /host/inventory` now carries the qualification profile with these keys, its fingerprint and these advisories, and the QUAL-001 check `HostInventoryRecorded` records the fingerprint (tested with fixtures and the fake controller; not run on this host). With the 2026-12-16 roles (HW-01) the LAN is `enp3s0`, so (a) to (c) apply only if the LAN moves to an X710 port. Still live: (a) to (c) in that case.
- **HW-03: host firewall.** Corrected 2026-12-16: `ufw.service` shows active (exited), but `/etc/ufw/ufw.conf` has `ENABLED=no`, so ufw filters nothing and the "Host firewall on the management bridge" gap in the operations guide does not apply today. Its stored defaults are input and forward DROP: if ufw is enabled later, run `sudo ufw allow in on vopmgmt0` before activation and check that the fail-open fallback still routes (FG-06). Done in software (fixtures of this host): the host check reads whether ufw filters from `ENABLED=`, not from the unit (`firewall.ufw`, a note on this host); it warns when ufw is enabled with a deny input policy and no `vopmgmt0` rule (`user.rules` is root only, so it says when it cannot check), when ufw's forward policy drops (`firewall.ufw_forward`), for firewalld, for an input drop in `/etc/nftables.conf`, and whenever `nftables.service` is active or enabled (`firewall.nftables_flush`): its stock `ExecStop` is `nft flush ruleset`, so a stop or restart removes the boot guard, the route guard (`inet vopnsense_failclosed`) and the management-link guard whatever `/etc/nftables.conf` says, and with `flush ruleset` in that file a reload removes the boot guard too (the route guard and the management-link guard are loaded again by the propagated reload, the route guard only once `vopnsense-boot-guard.service` is active). After such a flush the remedy is `sudo systemctl reload vopnsense-mgmt-guard.service`, then `sudo systemctl restart vopnsensed.service`: the controller loads the route guard again when it starts (not during fail-open). It no longer says to restart `vopnsense-privileged.service`: the helper's start loads the boot guard as well, which would drop all bridged LAN/WAN traffic of a running VM until the VM is started again. The `firewall.nftables` remedy (an input drop) says to reload nftables only before activation, and to insert the rule into the loaded chain once vOPNsense is active and the file has `flush ruleset`, so the two remedies no longer contradict each other. The review step of the setup wizard lists the input-path warnings (`firewall.ufw`, `firewall.firewalld`, `firewall.nftables`) next to Activate, and when the bootstrap fails or `vop-guestd` does not answer, the activation's message adds the first of them as the likely cause (tested with fake host ports; with ufw disabled here none applies). Still live: nothing for the detection; enabling ufw here is an operator decision.
- **HW-04: libvirt `default` network and IPv4 forwarding.** libvirt's `default` network (`virbr0`, NAT, autostart) is active and IPv4 forwarding is on, probably set by libvirt. Verify that activation's forwarding stop, the fail-closed table of `vopnsense-boot-guard.service` and the fail-open profiles hold with `virbr0` present and after a reboot, when libvirt turns forwarding on again. Otherwise disable the network's autostart before activation. Done in software (fixtures of this host): the host check warns for the `default` network (`forwarding.libvirt_network.default`, with the `virsh net-autostart --disable`/`net-destroy` remedy), for IPv4 forwarding on (`forwarding.ipv4_on`; a note without a remedy while vOPNsense's fail-open fallback is active, which turns forwarding on itself, recognized by the host addresses it puts on `br-lan`/`br-wan`) and for br_netfilter with `bridge-nf-call-*=1`; `virsh -r` runs only while `libvirtd.service` runs. Once vOPNsense is activated (`br-wan` or `br-lan` exists), the libvirt network, `forwarding.ipv4_on` and `forwarding.ipv6_on` findings are notes without a "before activation" remedy, because the route guard below makes forwarding harmless; whether the guard is loaded only the privileged helper can see, so `GET /host/prerequisites` adds the warning `forwarding.route_guard` while vOPNsense is activated and the helper's `HostForwardingStatus` reports the guard missing outside fail-open. Done in software since then (automated tests only, no live run):
  - The fail-closed check never passed once libvirt had turned forwarding on. Fixed by the route guard `inet vopnsense_failclosed`. It is loaded at activation and persisted, loaded by `vopnsense-boot-guard.service` at boot (before libvirt) and on a reload of `nftables.service` (only once that unit is active, i.e. after the first reboot following activation, and not while the fail-open fallback table is loaded), re-applied at helper start, loaded by the controller when it brings the VM up (controller start, VM start) if the helper reports it missing and the fail-open fallback is not loaded (this also covers installations activated before the guard existed), applied by recovery after the boot guard in every fail-closed sequence, removed and restored by the fail-open fallback, and removed by deactivate-and-restore. `HostForwardingStatus.route_guard_loaded` makes `forwarding_disabled()` hold with per-bridge `forwarding=1` (recovery scenario "libvirt flipped bridge forwarding").
  - Bridge netfilter: `ApplyHostTopology` sets `bridge-nf-call-*=0` when the module is loaded, which the route guard needs, and the helper sets them again when it starts while the topology is applied (`sysctl -w` does not survive a reboot).
  - The fallback also writes `net.ipv4.conf.<if>.forwarding=1` per interface.
  - `vopnsense-install --uninstall` treats the route guard file like the boot guard file. Deactivate-and-restore now removes both files (the boot guard file at the end of a successful `RestoreHostNetwork`), so an uninstall after it is no longer refused.

  Still live: activation with `virbr0` active; a reboot (libvirt turns forwarding on after the guard is loaded; check `nft list table inet vopnsense_failclosed` and that `HostForwardingStatus` reports forwarding disabled); a fail-closed VM failure (the host must not route between `br-lan` and `br-wan` with `net.ipv4.conf.br-lan.forwarding=1`); a fail-open episode and its exit (the guard is removed while the fallback routes and is back before the fallback table goes; `FallbackVerify` fails if it returns during the episode); a `systemctl reload nftables` after a reboot (the route guard comes back; before the first reboot after activation `vopnsense-boot-guard.service` is inactive and the reload does not reach it); if `br_netfilter` is loaded at boot here, that the keys read 0 after a reboot; a `systemctl restart nftables` on the activated host followed by `systemctl restart vopnsensed.service` (the route guard is back, the boot guard is not loaded, LAN/WAN traffic keeps flowing); and deactivate-and-restore (both tables gone, `vopnsense_boot_guard.nft` and `vopnsense_failclosed.nft` removed). Open: no `vopnsense_bridge` confinement table is loaded in normal operation (operations guide, "Known open items"); loading it needs a live check of the routing probe veth and the rogue DHCP probe first.
- **HW-05: NetworkManager, netplan and networkd together.** This is the first host where `ApplyHostTopology` meets NetworkManager-managed netplan connections (`netplan-enp4s0`, `netplan-enp3s0`) alongside an active systemd-networkd. Verify that the role NICs leave NetworkManager (`90-vopnsense-unmanaged.conf`), that netplan's generated files do not take them back after `netplan apply` or a reboot, and that a NIC outside the roles keeps its address throughout (with the 2026-12-16 roles of HW-01 there is none: the host is administered from the local console). Run `CaptureHostNetwork` first, and test `DEACTIVATE` on this host. Done in software (tested with fixtures and goldens, not on this host): the helper's NetworkManager drop-in now uses `unmanaged-devices+=`, so it adds the role NICs and bridges to the host's own unmanaged list instead of replacing it; the capture copies exactly the four directories the restore puts back (`/etc/netplan`, `/etc/NetworkManager/system-connections`, `/etc/NetworkManager/conf.d`, `/etc/systemd/network`), and the controller's capture summary names the same directories and exactly the files the helper writes (`ip-addr.json`, `ip-link.json`, `ip-route4.json`, `ip-route6.json`, `nft-ruleset.nft` and `manifest.json`, which holds the captured forwarding and bridge-netfilter sysctls; earlier summaries also listed `sysctl.json`, `bridge-vlan.json` and `nft-ruleset.json`, which were never written); the host check warns for each NIC that NetworkManager and systemd-networkd both configure (`network.dual_managed`: on this host `enp3s0` and `enp4s0`, through netplan and the initrd's networkd catch-all `/run/systemd/network/zzzz-dracut-default.network`), notes the catch-all itself, and warns for an `/etc/NetworkManager/conf.d` file that would replace the unmanaged list; `networkctl` and `nmcli` are asked only while their service runs. `GET /host/inventory` and the network page's NIC grid (columns "Master" and "Managed by") show the bridge or bond a NIC belongs to, its systemd-networkd `.network` file and its NetworkManager state and connection. Validating a draft adds warnings (never errors) for a role NIC whose networkd `.network` file sorts before `00-vopnsense-port-<nic>.network` and would configure it first (netplan's `10-netplan-*` and the dracut catch-all sort after it and are not flagged), for a role NIC that is a port of another bridge or bond, and for an active NetworkManager connection on a role NIC (on this host two warnings: `netplan-enp4s0` on the planned WAN NIC and `netplan-enp3s0` on the planned LAN NIC, as the 2026-12-16 `nmcli` capture shows; activation makes both NICs unmanaged, which deactivates the connections, and `DEACTIVATE` restores them). Still live: `nmcli device status` shows the role NICs and bridges unmanaged after activation, after `netplan apply` and after a reboot; `DEACTIVATE` restores both `netplan-enp4s0` and `netplan-enp3s0` (and the uplink address on `enp4s0`). Also done in software since then (automated tests only): after the ports join their bridges, `ApplyHostTopology` reads `nmcli -g GENERAL.STATE device show` and `ip -j addr show` for both role NICs, and reports a NIC that NetworkManager still manages (state other than `10 (unmanaged)`) or that still carries a global address as a warning in its result, which the activation's topology step and the apply's `host-topology` step show as their step message (it becomes an error only after this live check confirms state 10 after `nmcli general reload conf`). `RestoreHostNetwork` runs `nmcli connection reload` before `nmcli general reload`, so the restored `netplan-*` profiles are read again (`nmcli general reload` alone re-reads only the configuration and DNS). Draft validation now says when the NIC facts it works from are incomplete (for example `nmcli` failing while NetworkManager runs): a warning on `interfaces` instead of silently showing no dual-management warning.
- **HW-06: memory.** The 22.5 GiB recommendation leaves 6 GiB for Ubuntu with a GNOME session, both GUIs, the controller and the fail-open fallback, on a host that already swaps during development and runs `systemd-oomd`. Choose the allocation (at least the 8 GiB floor) and, during FG-07 and the 24 h soak, record host swap and pressure-stall (PSI) figures and check that oomd kills nothing. Do not run builds (`build.sh`, Bazel, the agents' target directories) on the appliance during qualification. Done in software (fixtures of this host): the host check reports swap in use (`memory.swap`), PSI memory stalls (`memory.pressure`) and an active `systemd-oomd` (`memory.oomd`), and vop-host's inventory records `/proc/pressure/memory` (the `platform` field). These three are host-check advisories: `GET /host/prerequisites` (whose raw report vop-qual keeps with the `PrerequisitesSatisfied` check) and `vopnsensectl host check --json` show them. `GET /host/inventory`, and so the QUAL-001 check `HostInventoryRecorded`, carries neither them nor the PSI figures, which are not part of the qualification profile; record the prerequisites report next to the inventory. Time series (fixtures of this host): the controller now samples swap (`host.swap.total`, `host.swap.used` from `/proc/meminfo`) and PSI memory pressure (`host.mem.pressure.some.avg10`, `.some.avg60`, `.full.avg10`, `.full.avg60` from `/proc/pressure/memory`) every 2 s with the other host metrics; the Host view shows them (the GUI store ignores the `host` label that the sampler puts on every host series; before this fix the Host view's CPU, memory and NIC rows also showed "—" against the real controller). After the FG-07/AT-32 matrix step and after the soak, vop-qual exports these series (`POST /telemetry/export` with the new `metrics` filter, at most 64 names, checked when the request arrives) for the trial windows and the soak window, one export per group of trials less than 15 minutes apart, and keeps the rows as `logs/host-resources.jsonl`, the per-series minimum, maximum and mean (per trial too) in the step's `host_resources` evidence, and the peaks in its observed text; a failed export is stated there and does not change the verdict. oomd kills: `PrivOp::ReadJournal` reads only the privileged helper's own operation journal, not unit journals, so it cannot be used for this. The diagnostics bundle instead now carries `journalctl -u systemd-oomd.service` (last 1000 lines) as `host-journal.txt`, read by the controller with its `systemd-journal` group; take a bundle at the soak's evidence checkpoint (`vopnsensectl diagnostics`) to keep oomd's kills. vop-qual does not read the journal and does not fail the soak on an oomd kill. Still live: run FG-07 and the soak on this host and read the recorded series and the bundle's `host-journal.txt`.
- **HW-07: storage and the runtime root.** A runtime root such as `/srv/vopnsense` would sit on `/`, which the source tree and build caches share. CACHE-005 reserves max(20 GiB, 10 % of 615 GiB) ≈ 61.5 GiB. With 207 GiB free, minus 40 GiB for the system disk and 20 GiB for telemetry, about 85 GiB is left for the cache before any build grows. AT-17 needs a complete 32 GiB object plus quarantine headroom, and builds count as the "unrelated writers" that CACHE-005 and AT-20 describe. Decision (2026-12-15): the operator grows the ext4 `/` partition by hand, and the runtime root stays on `/`. After the resize, recompute the reserve (10 % of the new size) and the cache allocation from the wizard's figures, and keep builds off the appliance during qualification. Do it before activation: a resize after activation means stopping the VM, and moving the runtime root later means a backup and restore. Update (read-only check, 2026-12-16): after the reinstall `/srv` is its own 400 GiB ext4 volume (`ubuntu-vg/vopnsense`), separate from `/` and the home directories, so a runtime root under `/srv` no longer shares free space with builds; the figures above are from the old layout. Recompute the CACHE-005 reserve and the cache allocation for the volume the runtime root is created on, from the wizard's figures. Done in software (fixtures): vop-host's inventory records which of `/home` and `/root` share the runtime root's filesystem (none for a runtime root on the `/srv` volume), and `HostInventory::advisories` gives the note `storage.runtime_root_shared`. `GET /host/inventory` carries the note (not the `shared_with` list itself). About 50 GiB of `ubuntu-vg` is unallocated and could extend `/srv` later (`lvextend -r`, an operator action). Still live: the reserve and cache allocation on the chosen volume.
- **HW-08: dual boot, firmware and unattended restart.** Reboot, power-loss and soak tests (FAIL-005, REL) need the host to come back on its own. Check that GRUB defaults to Ubuntu without waiting at the menu, that firmware restores power after AC loss, and that Windows Fast Startup and hibernation are off (they can leave the NICs in a different state). Check for an MS-A2 firmware newer than 1.02 before qualification. The firmware version is part of the QUAL-001 inventory, so updating it afterwards means repeating the affected tests. Update (read-only check, 2026-12-16): Windows is gone (no NTFS or Microsoft partition, EFI `BootOrder` is Ubuntu then the built-in EFI shell), and `/etc/default/grub` has `GRUB_DEFAULT=0`, `GRUB_TIMEOUT=0`, `GRUB_TIMEOUT_STYLE=hidden` (`GRUB_RECORDFAIL_TIMEOUT` unset: after an unclean shutdown Ubuntu shows the menu for 30 s, then boots). Done in software (fixtures of this host): the host check warns when GRUB waits forever (`boot.grub_wait`) or Windows Boot Manager is first (`boot.efi_order`) and notes another operating system (`boot.other_os`; removable media and FAT, exFAT or ISO9660 data partitions do not count); vop-host's inventory and qualification profile record the DMI system and firmware identity, the GRUB defaults, the EFI boot order and other operating systems; `GET /host/inventory` carries the profile and its fingerprint, which the QUAL-001 check `HostInventoryRecorded` records, so a firmware update shows as a changed fingerprint. With Windows gone, Fast Startup and hibernation no longer apply. Still live: power restore after AC loss (a firmware setting the OS cannot read), and an unattended reboot and power cut.
- **HW-09: power and thermal (PERF-003).** The CPU runs `amd-pstate-epp` in the `powersave` governor with the `balanced` profile, in a small-form-factor case. Fix and record the power profile used for FG-07 and the soak, and record CPU temperatures and clock throttling under the eight-flow workload (`lm-sensors` is not set up). Done in software (fixtures of this host): the host check notes the cpufreq driver and status, governor, energy-performance preference, boost, ACPI platform profile (absent here) and the power-profiles-daemon profile (`power.profile`) and warns for mixed per-CPU settings or the `power-saver` profile; vop-host's inventory and qualification profile record them (`power.*`), and `GET /host/inventory` carries the profile and its fingerprint (recorded by the QUAL-001 check `HostInventoryRecorded`). Time series (fixtures of this host): the controller now samples the CPU temperature from hwmon every 2 s (`host.cpu.temp` with label `sensor`; on this host k10temp's `Tctl`, `Tccd1` and `Tccd2`, read from the 0444 `temp*_input` files without lm-sensors; NVMe, NIC, DIMM, Wi-Fi and iGPU sensors are not sampled) and the CPU clock as the lowest, mean and highest `scaling_cur_freq` over the 32 cpufreq policies (`host.cpu.freq.min`, `.avg`, `.max`). vop-qual records them with the HW-06 series for each FG-07/AT-32 trial window and the soak (`logs/host-resources.jsonl`; per trial the hottest sensor and the range of the highest clock, where a drop under load is throttling). Still live: the figures under the eight-flow workload on this host, and the fixed power profile they were taken with.
- **HW-10: a desktop host as appliance (PRE-001).** The host runs a full desktop. Decide which services stay (the native GUI needs the graphical session and the polkit agent, which also make the setup-mode handover possible here). Stop or disable services that answer on the network and play no appliance role (cups, avahi), and keep Wi-Fi down. Record the decision in the inventory. Done in software (fixtures of this host): the host check warns for avahi with a non-loopback listener on UDP 5353 (on this host), notes cups and cups-browsed (loopback only here), bluetooth and ModemManager, and warns for a Wi-Fi link that is up; vop-host's qualification profile records `host.network_services` and `host.wifi_up`, and `GET /host/inventory` carries the profile and its fingerprint (recorded by the QUAL-001 check `HostInventoryRecorded`), so a later change of these services shows as a changed fingerprint. Still live: the decision itself.
- **HW-11: lab peers.** The current upstream gives DHCPv4 and ULA router advertisements from several routers: no PPPoE, and no delegated prefix seen. FG-02's PPPoE and tracked IPv6 prefixes, FG-06's WAN reacquisition over PPPoE, and FG-07's 1 Gbps need lab equipment: a PPPoE server, a DHCPv6-PD upstream, a switch with VLANs, LAN clients for enrollment (Windows plus at least one of macOS/Linux/iOS/Android), and traffic endpoints on both sides with links of at least 2.5 GbE. The LAN segment must be isolated from the current network, or the NET-004 check finds its DHCP server and refuses activation (as designed).
- **HW-12: first real setup-mode handover.** This host has a graphical session with a polkit agent, so the open "Setup-mode handover" item can be run here for the first time: a full `./build.sh --locked` promoted `dist/current` on 2026-12-16 (rebuild first for the `vopnsensectl host check` fix, see above). The installer now sets the guest VM directory up itself: `<root>/vm` (and `cache`, `images`) is `vopnsense:vopnsense` 0750 with setgid cleared, on every install and upgrade; nothing has to be done by hand. Before activation, check all three directories with `sudo stat -c '%n %U:%G %a' <root>/{vm,cache,images}` (expected `vopnsense:vopnsense 750`). The installed controller keeps the runtime root of `install.toml`; choosing another root in its wizard is refused with the reinstall remedy. Still live: the handover itself, and a guest snapshot create, commit and revert on this host.

**HW-01 and HW-10 update (2026-12-21).** The operator approved an exception
to the original guidance to use the console and leave Wi-Fi off. Keep
`wlp6s0` under Ubuntu NetworkManager for independent local administration
and recovery. The optional Ubuntu LAN client uses `lan.host_ipv4 = "10.10.10.2"`
on the proposed `10.10.10.0/24` LAN. For the next run, record the changed
Wi-Fi inventory, verify the VM route appears only after DNS and internet
checks, and check that losing the VM restores Wi-Fi access outside
inspection. See the [operations guide](operations.md#31-before-you-start).

### Appliance host preparation (2026-12-16)

This records the state before the first install on the target host, so that testing can continue from here. Nothing in this subsection is QUAL-001 evidence.

**Build.** `./build.sh --locked --jobs 12` passed with the HW work item changes (release `20261216T061818Z`, `dist/current`):
- Rust line coverage 97.57 %, UI line coverage 100 %, 131 shell tests;
- Pester, shellcheck, the FreeBSD 15.1 guest build and the Tauri GUI all passed;
- the only skipped step is `resolve`, as always with `--locked`.

On this host (28.5 GiB RAM) a build with the default jobs (`nproc` = 32) made systemd-oomd kill the desktop session's editor during the coverage step. Build here with `--jobs 12` inside a memory-capped scope:

    systemd-run --user --scope -p MemoryHigh=20G -p MemoryMax=24G -- ./build.sh --locked --jobs 12

Builds stay off the appliance during qualification (HW-06).

**Defect found on real hardware.** `vopnsensectl host check` (and so `scripts/host/check-prerequisites.sh`) panicked on every real run: it dropped a tokio runtime inside the CLI's own runtime. The unit tests use a fake host, so they never reached that path. It is fixed: the runtime is built, driven and dropped on its own thread (`services/controller/src/sys/ctl.rs`, `run_on_own_runtime`), with regression tests.

**Host changes made on 2026-12-16 (by the operator, or with the operator's approval):**

| Change | Why |
|---|---|
| New LV `ubuntu-vg/vopnsense`, 400 GiB ext4 (label `vopnsense`), mounted at `/srv` (`/etc/fstab` by UUID, `nofail`; previous file kept as `/etc/fstab.pre-vopnsense`). About 50 GiB stay free in the VG. | HW-07: the runtime root `/srv/vopnsense` gets its own filesystem, apart from `/`, the source tree and the build caches. It is mounted at `/srv`, not at `/srv/vopnsense`, because `CreateRuntimeRoot` refuses an existing non-empty leaf without the `.vopnsense-root` marker, and a fresh ext4 has `lost+found`. |
| `/etc/dracut.conf.d/90-no-network.conf` (`omit_dracutmodules+=" net-lib systemd-networkd "`), `update-initramfs -u`, reboot. The previous initrd is kept as `/var/backups/initrd.img-7.0.0-48-generic.pre-vopnsense`. | HW-05, advisory `network.dual_managed`: the initrd left `/run/systemd/network/zzzz-dracut-default.network` (DHCP on every NIC), so systemd-networkd configured `enp3s0` and `enp4s0` next to NetworkManager (two DHCP default routes, metrics 100 and 1024), and the initrd ran DHCP on the role NICs before the boot guard loads. The new initrd lacks only the dracut modules `dyn-netconf`, `kernel-network-modules`, `net-lib` and `systemd-networkd`. After the reboot: one default route (NetworkManager), networkd manages no NIC. |
| Disabled and stopped `avahi-daemon` (service and socket), `cups` (service, socket, path), `cups-browsed`, `ModemManager` and `bluetooth`. | HW-10: they play no appliance role. avahi answered on UDP 5353 on the host's networks. |
| A temporary sudoers drop-in `/etc/sudoers.d/90-vopnsense-test` for the test session. | Test tooling only; **remove it when testing ends**. |

**Host check on the target host after the reboot** (`dist/current/bin/vopnsensectl host check --json`):
- all six gate checks pass, and `notes` is empty;
- warnings: `forwarding.ipv4_on` and `forwarding.libvirt_network.default`;
- notes: `access.admin_interfaces` (`enp4s0` is the only wired NIC with carrier and a global address), `access.oob_console` (no BMC), `boot.grub` (`GRUB_TIMEOUT=0`, hidden menu), `firewall.ufw` (installed, `ENABLED=no`), `memory.oomd`, `power.profile` (`amd-pstate-epp`, `powersave`, EPP `balance_performance`).

Each advisory was checked against the host by hand. Before the initrd change and the service changes, the same check also reported `network.dual_managed` for both NICs, `memory.swap` (2.3 GiB in use after the builds) and avahi; all were confirmed. The `access.role_nic_session` and `access.no_admin_path` advisories need the draft's roles, so only the installed controller reports them.

**Operator decisions for the activation test:**
- **Roles:** WAN `enp4s0` (the current uplink, DHCP from 192.168.7.1), LAN `enp3s0`. No NIC is left for host administration. Design 12.1 gives the host no address on `br-wan`/`br-lan`, so after activation the host has no network of its own. Activation, and anything after it that needs the network, is run from the **local console**. The "host administration path" step therefore asks for `APPROVE` (HW-01).
- **Provisioning without an uplink:** this does not depend on the host keeping one. Activation downloads the image and fills the plugin package cache (`preflight_packages`, `<root>/guest/pkgcache`) before "apply host bridge topology".
- **VM resources:** 12 vCPU, **22.5 GiB RAM** (the VM-004 default for this host). Close the editor and other heavy applications before activation; systemd-oomd is active (HW-06).
- **libvirt's `default` network stays active** during the test, with `net.ipv4.ip_forward=1`. Activation, a reboot and a fail-closed episode then run with per-bridge `forwarding=1`, which verifies the route guard (`inet vopnsense_failclosed`) live (HW-04).

**Setup-mode handover, first run (HW-12, 2026-12-16 11:43 UTC).** The operator ran it from the console: `./run.sh`; runtime root `/srv/vopnsense` with "Create runtime root" (setup mode records it, because creating it needs administrator rights); **Activate** with polkit authentication.

What worked:
- the installer wrote `/etc/vopnsense/install.toml` (runtime root, its UUID, the release path);
- it created `/srv/vopnsense` (`vopnsense:vopnsense` 0750, with the `.vopnsense-root` marker) and added the operator to `vopnsense-admin`;
- `vopnsensed.service` took over;
- `vopnsense-privileged.socket` and `vopnsense-mgmt-guard.service` (table `inet vopnsense_mgmt_guard`) are active;
- `vopnsense-boot-guard.service` is enabled. It runs at boot, and activation loads the guard.

On this first run the installer left `vm`, `cache` and `images` absent. A live attempt on 2026-12-17 subsequently rolled back at **define VM**. Image preparation created `images`, but `qemu-img` could not create `vm/system.qcow2.partial` because the parent directory was missing. The installer now creates all three directories before granting QEMU search access. The regression test `test_reinstall_repairs_missing_vm_directories` covers an upgrade with a verified image already present.

**Defect:** after `newgrp vopnsense-admin`, `./run.sh` failed with "controller unreachable at /run/vopnsense/api.sock: Permission denied".
- `api.sock` was `vopnsense:vopnsense` 0660, not `vopnsense:vopnsense-admin`. The controller logged `could not set the socket group error=EPERM` and kept running, so no operator could connect. The kernel lets an owner `chown` a file only to a group its process belongs to, and the unit granted only `systemd-journal`.
- Fixes:
  - `vopnsensed.service` has `SupplementaryGroups=systemd-journal vopnsense-admin`;
  - a failed chown now stops the controller at startup with that remedy (`server::bind_path`, test `a_socket_group_the_process_lacks_fails_the_bind`);
  - setup mode leaves its socket in the operator's group;
  - `vopnsensectl` names the two causes when the socket refuses permission.
- The earlier tests passed only because the fake account database returned a gid (4242) the test process lacked, and the failed chown was only a warning. The fake now returns the process's own gid.

**Upgrade to the fixed release (2026-12-16, 12:4x UTC).** The operator ran `scripts/host/install-service.sh --runtime-root /srv/vopnsense --start` (polkit).
- What worked: the installer verified and installed `20261216T115035Z`, switched `current` and `install.toml`, installed the new unit (with `SupplementaryGroups=systemd-journal vopnsense-admin`) and ran `daemon-reload`.

**Second defect:** the controller kept running the previous release.
- It was still active since 11:43:12, with its old groups (no `vopnsense-admin`) and the old `EPERM` warning, so `api.sock` stayed `vopnsense:vopnsense`.
- Cause: the installer's last step ran `systemctl start vopnsensed.service`, which does nothing for a running service. Every upgrade through `install-service.sh --start` left the controller on the previous release, next to a privileged helper already restarted on the new one. That contradicts the operations guide's "The VM keeps forwarding while the controller restarts".
- Fixed in `start_units`: `--start` runs `systemctl restart`, `--handover` keeps the queued start, and without either flag `systemctl try-restart` restarts only a running controller. Tests are in `install_test.sh`, and the help texts and packaging README are updated. The fix takes effect from the next release onward, because an upgrade runs the new release's installer.
- On this host, `sudo systemctl restart vopnsensed.service` (12:42:18 UTC) did what the upgrade should have done.

Checked afterwards:
- the controller's groups include `vopnsense-admin`;
- `api.sock` is `vopnsense:vopnsense-admin` 0660, with no warning;
- `vopnsensectl status` from a `vopnsense-admin` shell answers `state: configuration_required` (`runtime_storage` and `gui` verified).

**Next steps:**
1. `./run.sh`: the installed controller's wizard.

**Usability follow-ups from the first GUI start (2026-12-16).**
- `newgrp` was needed because group membership applies to new login sessions only. `run.sh` now runs itself through `sg vopnsense-admin` when the group lists the user and the process lacks the group. This was verified on this host.
- `run.sh` opened both GUIs. Firefox (a snap) then showed a certificate warning for `https://127.0.0.1:47443`: the local admin CA (design D18) is not trusted, `vopnsensectl trust-admin-cert` would import it, and `certutil` (`libnss3-tools`) is not installed. `run.sh` now opens only the native GUI by default in a graphical session; the browser GUI opens with `--browser`.

**Findings in the installed controller's wizard (2026-12-16).**

1. **Stale GUI window.** The native GUI showed "controller unreachable: @vopnsense-controller: untrusted peer (uid 971)".
   - Cause: the setup-mode GUI from 11:37 was still running, without `vopnsense-admin`. Closing its window only hides it in the tray (APP-005), and the single-instance guard showed that window again on every relaunch.
   - Without the group, the GUI cannot see `/run/vopnsense/api.sock` (`/run/vopnsense` is 0750 `vopnsense-admin`) or `/etc/vopnsense/install.toml` (`/etc/vopnsense` is 0750 `root:vopnsense`). It therefore fell back to the abstract socket, which the installed controller holds as its instance guard, and rejected that peer.
   - Workaround: quit from the tray, then run `./run.sh`.
   - Open: the message should name the missing group instead.
2. **Interfaces & roles was unusable.** The step showed two JSON text boxes for NIC identities, with Current and Proposed both `null`.
   - Fixed: the step now has a WAN list and a LAN list of the discovered NICs (`ui/shared/src/tabs/configuration/nic-roles.ts`), and Configuration › Network uses the same lists.
   - Each entry shows the name, model, MAC, link, addresses and default route.
   - Wi-Fi, virtual interfaces, and the port already used by the other role are listed but disabled (NET-002).
   - A configured NIC that discovery no longer finds stays selected, marked missing.
   - The draft stores the NIC's stable identity.
   - Fixed since: the WAN, LAN/VLANs and Management steps are forms too (`net-forms.ts`), also used on Configuration › Network. They have:
     - a mode list per section with the chosen mode's fields;
     - row tables for DHCP options, reservations and static routes;
     - **Add VLAN** and **Remove VLAN**;
     - the management suggestion;
     - validation issues next to their fields.

     Each change sends the merge patch from the section's current value to the new one, so a mode switch leaves no keys of the old mode.
   - Still JSON: port forwards, inter-VLAN exceptions, exclusions, AV limits and CPU pinning.
3. **Validate always failed** with "storage.runtime_root: a runtime storage root must be selected".
   - Cause: the runtime root is set up in setup mode and by the installer, and the wizard shows the field read-only. Yet no code put it into a draft, so a fresh installation's draft could never validate.
   - Why the tests missed it: they all start from `testkit::valid_config()`, which presets the field.
   - `ConfigTxn` fills a missing runtime root when it writes a draft and keeps an existing root from an import or restore. At the time of this run, the wizard sent an empty patch when resuming a draft. The current wizard reads the draft first and fills in the installed root only if the path is missing.
   - Tests: `config_txn::tests::drafts_without_a_runtime_root_get_the_controllers` and `runtime_root_and_setup_handover`.
   - On this host, until the next upgrade: draft 5 was patched through the API with `{"storage":{"runtime_root":"/srv/vopnsense"}}`, giving draft 6, which validates with warnings only.
4. **An optional network setting turned off came back on.** This was found while building the forms.
   - Affected fields: `lan.untagged`; `v4`, `gw4`, `dhcp4` and `v6` of a network; and `enroll_page.auto_disable_after_hours`.
   - The revision store is TOML, which has no null and omits `None`, and a merge patch removes a key set to null. On reading back, the container's `#[serde(default)]` then filled the key from `Default`, which is `Some` for these fields. An IPv4-only VLAN was therefore stored as tracking IPv6, and "no untagged LAN" or "never auto-disable" could not be saved.
   - Fixed: these fields have a field-level `#[serde(default)]`, so a missing key is `None`. A missing section is still the default. Test: `config::tests::optional_settings_turned_off_stay_off`.
   - The runbook's earlier advice to paste `"v6": null` into the LAN JSON did not work before this fix.

2. The installed controller's wizard (roles, networks, failure policy, IDS and exclusions approval, CA, cache, telemetry), then Validate, Plan and Activate with `ACTIVATE` and the `APPROVE` of the administration path, all from the console.
3. Evidence to record:
   - the activation operation's steps;
   - `nft list tables` (`bridge vopnsense_boot_guard`, `inet vopnsense_failclosed`);
   - `sysctl net.ipv4.conf.br-wan.forwarding net.ipv4.conf.br-lan.forwarding`;
   - guest health;
   - a reboot with the 180 s startup objective;
   - a fail-closed VM failure (episode verified closed with per-bridge `forwarding=1`);
   - `systemctl reload nftables`;
   - deactivate-and-restore (HW-04, HW-05). During the live check, include
     a failed first activation and a later host network change. Check
     **Restore Ubuntu networking** from the local console without internet
     access, verify the original backup remains selected, and record the
     restored profile, address, default route and DNS after reconnecting
     the original cables. Check that an unreadable backup stops recovery
     before the VM shuts down.

### Ubuntu connectivity and inspection after activation (2026-12-20)

These observations concern activation `42d51afb-c17d-46d7-8356-266f77f1f83d`
and revision 32 on the MS-A2. Times are UTC. The evidence comes from
the Ubuntu journal, controller operation history, saved revision and
filtering events.

| Time | Observation |
|---|---|
| 23:11:31 | The operator acknowledged the lack of an independent wired administration path. |
| 23:13:05 | NetworkManager marked LAN `enp3s0` and WAN `enp4s0` unmanaged. Networkd recorded the WAN lease loss. The two bridges had no host address and no independent uplink remained. |
| 23:13:47 | The configuration apply completed. Revision 32 lacked both approved exclusions and antivirus limits. The renderer omitted Squid, ClamAV and c-icap configuration, along with the required `icapd.toml`. Verification covered only the services included in the plan. |
| 23:14:49–52 | Recovery recorded Squid down and entered fail-closed for a service-wide inspection outage. The older activation step treated leaving the boot phase as success. Payload IDS, TLS inspection, antivirus and caching were unavailable. |
| 23:22:14 and 23:27:14 | A client at `10.10.1.183` reached the Ubuntu connectivity check and received HTTP 204. The matching upstream traffic used `192.168.7.107` on the VM WAN. Routing worked for this traffic during the outage. |
| 23:28:04–21 | Deactivate-and-restore stopped the VM. Ubuntu recovered `192.168.7.204/24` on `enp4s0` with gateway `192.168.7.1` and DNS. |

The host lost its route before recovery detected Squid down. The private
management link reaches only the VM. To retain Ubuntu internet access,
connect an independent host interface and verify a usable default route
and DNS through it before assigning both wired ports. The console alone
provides no internet access. The guest's own process logs were unavailable
after shutdown, so the controller evidence establishes the omitted
configuration and failed health check without establishing an exit code.

For the next test, keep WAN on DHCPv4, use `10.10.10.0/24` on LAN and
review the VM-004 proposal of 12 vCPUs and 22.5 GiB. Review exclusions
and antivirus limits before activating. Follow the [operations guide](operations.md)
to verify forwarding and inspection separately. The regression test
`reviewed_ipv4_setup_delivers_the_scanner_and_proxy_chain` checks the
rendered LAN, scanner budget and restart order using a simulated guest.

### Offline build and relaunch after network recovery (2026-12-21)

On the MS-A2 the 00:09 UTC build failed in both the workspace test and
coverage runs. The positive control in `no_outbound_telemetry.rs` tried to
connect a UDP socket to `192.0.2.1` before starting the controller. With
no route the kernel returned `ENETUNREACH`. The failure reproduced in a
loopback-only namespace. The replacement test passed there using a real
loopback socket and a copy of its sampled record with an external peer.

The Ubuntu journal shows a clean controller stop at 01:02:45 during
offline recovery. Guest shutdown took about 45 seconds, exceeding the old
30-second wait. After the second recovery invocation at 01:03:50,
`enp4s0` regained `192.168.7.204/24` via DHCP at 01:03:58. The 01:05 build
succeeded, but the installed controller remained disabled and stopped.
The launcher could not query pending operations through the absent API
socket. The [upgrade procedure](operations.md#23-update-an-existing-installation)
now covers this state and preserves disabled controller autostart.

## Live VM pre-validation (2026-12-14, stage 4 early)

This is not a qualification run. It is a developer pre-validation of the guest side on a real
OPNsense 26.7 VM. No acceptance test or feasibility gate changes status because of it.

**Setup.** `scripts/dev/live-vm/run.sh` is re-runnable, and `teardown.sh` runs on every exit and
verifies there are no leftovers. The environment was:

- libvirt `qemu:///system` as the unprivileged user (no sudo);
- only isolated `vop-qa-*` objects: networks without `<forward>` and without a host NIC, domain
  `vop-qa-opnsense`, pool `vop-qa-pool`;
- no Internet access for the guest;
- the verified `OPNsense-26.7-nano-amd64.img` (SHA-256 `c376b498…fcb98`), converted to qcow2.

The domain and the management network came from `vop_virt`. The VM used 2 vCPU, 4 GiB and no cache
disk. It was renamed, WAN/LAN used isolated networks, and the console was a raw TCP socket on
127.0.0.1. Credentials and mTLS came from `vopnsensed`'s `GuestMaterial` (`vop_certs`). The
bootstrap ran through the `vop_opnsense` console automaton, and the guest was called through
`GuestClient`. Evidence was written to `$XDG_CACHE_HOME/vopnsense-dev/vop-qa/evidence` (no
secrets).

**Validated on the live guest:**

- **Release and ABI.** `opnsense-version -v` = `26.7` and `uname -r` = `15.1-RELEASE-p1`
  (`kern.osreldate` 1501000).
  - `vop-guestd` and `vop-icapd` were cross-built against the then-pinned 15.2-RELEASE sysroot
    (superseded by the stage 4b re-pin to 15.1). They start and run on 15.1-p1, including
    `posix_spawn_file_actions_addchdir@FBSD_1.9`.
  - The bundle's `BUNDLE_INFO` recorded 15.2-RELEASE while the guest runs 15.1 (see deviations;
    superseded by the stage 4b re-pin).
- **Factory first boot.** The console shows "Default interfaces not found" and an interface
  assignment countdown. Left alone, it assigns WAN=`vtnet1` and LAN=`vtnet0` (192.168.1.1/24) and
  reaches `login:` on `ttyu0` at 115200 baud.
- **First boot over the console.** Login with `root`/`opnsense` → menu 8 → `/bin/sh` → probe →
  10 chunks, 0 retries → `first-boot.sh`.
  - All steps passed: `config`, `root-password`, `accounts`, `mgmt-link`, `bundle`, `mtls`,
    `enable`, `webgui`, `reboot`.
  - The one-shot pinned HTTPS bundle server was fetched once by 10.255.253.2.
  - The web GUI SHA-256 reported by the guest matched the pinned value.
- **After the reboot.**
  - The rendered `config.xml` produced `opt1`=`vtnet2` MGMT 10.255.253.2/30, WAN=`vtnet0` and
    LAN=`vtnet1`.
  - lighttpd listens on 10.255.253.2:443. Its certificate matches the pin.
  - The OPNsense API works with the `vopnsense` key (`/api/core/firmware/status`,
    `/api/diagnostics/interface/getInterfaceNames`).
  - `vop_guestd` is enabled through `/etc/rc.conf.d/vop_guestd`, runs under `daemon(8)` and
    listens on 10.255.253.2:8443 only.
  - The `vopicap` account and `/var/{db,log,run}/vopnsense` exist (1775 root:vopicap).
- **guestd over mTLS.** These calls returned 200:
  - `GET /v1/health`: services, pf, `vtnet0-2` carriers, disks, versions;
  - `GET /v1/leases`, `/v1/inspection-trust`, `/v1/content/versions` (with per-source errors),
    `/v1/config/export` (44 KB).
  - `POST /v1/config/apply` re-applied the identical owned sections (15 xpaths). guestd made a
    backup in `/conf/backup`, and all 8 reloads succeeded: `interface reconfigure
    wan/lan/opt1`, `interface routes configure`, `filter reload`, `dnsmasq restart` and
    `unbound restart` (verified), and `webgui restart`. Health stayed good afterwards.
- **pf.** Rendered with the base policy, the mgmt rules are:
  - `pass in quick on vtnet2 … from 10.255.253.1 to (self) port {443, 8443}`;
  - block anything not addressed to self on `vtnet2`;
  - LAN blocks for 443 and 8443.

  Tables present: `vop_probe_clients`, `sshlockout`, `virusprot`, `bogons`.
- **configd actions present.**
  - Present: `interface reconfigure`, `interface routes configure`, `filter reload`,
    `filter refresh_aliases`, `dnsmasq restart`, `unbound restart`, `ids restart`, `ids reload`,
    `kea restart`, `webgui restart`.
  - Absent without plugins: `proxy reconfigure`, `cicap restart`, `clamav restart`.
  - Absent in 26.7: `dhcpd restart` (ISC dhcpd is not in core; Dnsmasq and Kea are).
- **Packages and models.**
  - Core includes `suricata 8.0.6`, `kea 3.0.3`, `dnsmasq 2.93`, `pkg 2.3.1` and
    `openssl35 3.5.7`.
  - `squid`, `c-icap`, `clamav`, `os-squid`, `os-c-icap` and `os-clamav` are **not installed**.
  - The MVC models present are core only. There is no `Proxy`, `CICAP` or `ClamAV` model and no
    `/usr/local/etc/{squid,c-icap}`.
  - `pkg` repository: `https://pkg.opnsense.org/${ABI}/26.7/latest`, fingerprints signature type.
- **config.xml element names.** The factory top-level elements include `interfaces`, `filter`,
  `nat`, `staticroutes`, `vlans`, `dnsmasq`, `system`, `sysctl` and `OPNsense`. The factory
  document contains `OPNsense/Firewall/Alias/geoip`. Every element the renderer emits was
  accepted: OPNsense booted with it, and the configctl reloads above succeeded.

**Bugs found and fixed in this item (with tests):**

1. **vop-virt.** The nano image is MBR plus a BSD label (one `a5` slice from sector 0, no GPT, no
   ESP), and OVMF cannot boot it: the VM stopped in the firmware after 74 disk reads.
   `DomainSpec::standard` now selects `BootFirmware::Bios` (SeaBIOS). `BootFirmware::Uefi`
   remains for images that have an ESP. This deviates from design 10.1 ("UEFI OVMF").
2. **vop-opnsense `first-boot.sh`.** The factory configuration has no address on `vtnet2`, so the
   bundle download from the management link could not work. The new `mgmt-link` step adds the
   guestd listen IP (/30, or /64 for IPv6) on `config_xml::MGMT_DEV` before `curl`.
3. **vop-opnsense bootstrap automaton.**
   - (a) A key press during the interface-assignment countdown starts the interactive dialogue.
     Nudges are now sent only while the console is idle, and never after `prompts::ASSIGNMENT`.
   - (b) Root's interactive `sh` uses libedit, which echoes input despite `stty -echo` and
     discards type-ahead. The shell setup now runs `set +o emacs +o vi`.
   - (c) uart(4) has a 384-byte receive ring, so here-documents larger than about 380 bytes lost
     data and the upload hung. Here-document lines are now paced on a `PS2` marker.
   - (d) A provisioned guest shows the console menu without a login. The automaton now accepts
     the menu as a session.
   - New `Automaton::diagnose` runs read-only console checks.
4. **vop-opnsense `render_sections`.** The `OPNsense/Firewall/Alias` apply section carried
   `<geoip>`, which guestd's merge refuses ("unexpected <geoip>"), so every runtime config apply
   failed. The apply section now carries only `<aliases>`. The initial document keeps the GeoIP
   default.
5. **vop-guestd health.** A pidfile probe whose pidfile is missing (FreeBSD `pgrep -F` exits 3
   with "Cannot open pidfile") is now reported as "not running (no pidfile)" instead of "probe
   failed".

**Open items (outside this item's scope, or blocked):**

- **Controller: no mgmt pass rules on first boot.** `areas/lifecycle/provision.rs`
  `initial_document` renders the first `config.xml` with `RuleSet::default()`.
  - On the live guest (`--rules empty`) the management interface then had no pass rule. After
    the reboot, 443, 8443 and ICMP from the host were blocked, so the controller's
    `after_reboot` would time out ("no health answer").
  - It must use `vop_network::base_policy(cfg, &network_map(cfg, &map))`, as
    `config_security::render` does. The driver's default `--rules base` does exactly that.
- **Console menu has no password.** The rendered `config.xml` leaves the console menu
  unprotected (no `<disableconsolemenu>`), so the serial console gives a root menu without a
  login. The console socket is root-only on the host. Decide whether `system/disableconsolemenu`
  should be rendered (the automaton handles both cases).
- **FG-08 sysroot release.** At the time of this run the pinned sysroot was FreeBSD
  15.2-RELEASE, but OPNsense 26.7 runs 15.1-RELEASE-p1 (re-pinned to 15.1 in stage 4b, below).
  The binaries ran, and guestd checks only the major version.
  - Building against an older minor than the guest is the safe direction for FreeBSD ABI
    compatibility, so `FREEBSD_RELEASE` should follow the guest (15.1-RELEASE).
  - `bazel/dependencies/versions.bzl` is outside this item.
- **Plugins (FG-03/FG-04, design 11.2 step 5): blocked.** os-squid, os-c-icap and os-clamav are
  not in the nano image, and the guest has no Internet access. The offline package-cache flow
  (`preflight_packages` and `repo_server`, with packages downloaded from pkg.opnsense.org and
  verified) was not exercised in this item. Squid `logformat`/`-k parse`, c-icap, ClamAV, the
  proxy MVC field names and `proxy/cicap/clamav` configctl actions remain unverified.
- **Suricata pidfile path not verified.** With IDS disabled, `/var/run/suricata.pid` (the network
  instance) could not be confirmed.
- **guestd endpoints that depend on plugins.** `vop-icapd` is not enabled at first boot, so
  `/v1/limits` and `/v1/quarantine` return 503. `/v1/cache/inventory` returns **500**
  ("cannot start /usr/local/bin/squidclient") where 503 `service_unavailable` would be
  consistent with the other endpoints. `/v1/ids/rules` returns 503 until IDS rules exist.
- **guestd log location.** guestd logs through `daemon -S` (syslog). There is no file
  `/var/log/vopnsense/guestd/guestd.log`.

### Live VM pre-validation: review follow-up (2026-12-14)

Re-run of `scripts/dev/live-vm/run.sh` with `VOP_QA_RULES=base` (see the controller item
below): exit 0, every guestd check passed, 35 console FG commands ran, and the teardown left no
`vop-qa-*` domain, network or pool (`virsh list --all`, `net-list --all` and `pool-list --all`
were checked afterwards). The guest ran OPNsense 26.7 on FreeBSD 15.1-RELEASE-p1, with 10 upload
chunks, 0 retries, and the bundle served once.

**Fixed in this follow-up:**

1. **The harness fails on guestd failures.** `vop-live-vm check` now treats these as required:
   `GET /v1/health` (before and after the apply), `/v1/leases`, `/v1/inspection-trust`,
   `/v1/content/versions`, `/v1/config/export` and `POST /v1/config/apply`. The plugin-dependent
   endpoints (`/v1/limits`, `/v1/quarantine`, `/v1/cache/inventory`, `/v1/ids/rules`) must
   either succeed or answer 503. `check` writes `failures` into `guestd-checks.json` and exits
   non-zero when any check failed. In run.sh only the informational console FG checks keep
   `|| true`; the run fails after the console evidence has been collected.
2. **`/v1/cache/inventory` without Squid.** It now returns 503 `service_unavailable` ("squid is
   not installed (squidclient missing)") instead of 500, consistent with the other
   plugin-dependent endpoints. Confirmed live. `remove` and `purge` use the same path.
3. **The console menu is password-protected.** The initial document renders
   `system/disableconsolemenu = 1`. The bootstrap automaton no longer treats a bare menu as an
   authenticated session: a menu shown without a login is refused (`Probe "console login"`).
   Confirmed live: after provisioning, the console came up at `login:`, and the diagnose
   session logged in as root with the stored password.
4. **Render-to-merge contract test.** vop-opnsense writes the fixture's `ConfigApply` as the
   golden `services/opnsense/guestd/src/testdata/rendered_apply.json`, and the test fails when
   the render changes. vop-guestd's `config_merge::controller_rendered_apply_is_accepted` then
   validates that golden and merges every section into a real config.xml, idempotently. This
   covers the `<geoip>` class of mismatch. Regenerate the golden with `VOP_UPDATE_GOLDEN=1`.
5. **The driver validates the product path by default.** `--rules product` (run.sh
   `VOP_QA_RULES`, default `product`) uses the controller's `provision::initial_document`
   unchanged. Before the console bootstrap starts, the driver checks that the document has a
   filter rule for the guestd port, so the run fails fast. `base` and `empty` remain only as
   diagnostic overrides.

**Still open (outside this item's edit scope):**

- **Controller `initial_document` has no mgmt pass rules (major).** It is unchanged in the tree,
  so `run.sh` with the default `product` rules stops at the pre-check. The fix is
  `vop_network::base_policy(cfg, &network_map(cfg, &map))` plus a controller test. A ready patch
  was verified in a scratch copy of the tree: vopnsensed has 268 lib tests passing and clippy
  is clean.
- **Controller provisioning tests use the old console protocol.** The fake console in
  `services/controller/src/areas/lifecycle/provision/tests.rs` expects the old shell setup
  (`stty -echo` first) and no `PS2` marker. Because of the automaton changes from the live
  run, 6 tests fail (`cargo test -p vopnsensed --lib lifecycle`: 31 passed / 6 failed). The
  fix is to match `set +o emacs +o vi; stty -echo` and to print `__VOP_P2__ ` after the
  here-document lines; it was verified in the scratch copy.
- **Design 10.1 firmware amendment.** Done in stage 4b (below): recorded in design 0.3, and
  `ovmf` blocks activation only when UEFI is configured.
- **FG-08 sysroot.** Re-pinned to 15.1-RELEASE in stage 4b (below). The run.sh re-run on the
  live guest is still open.

### Stage 4b: FreeBSD 15.1 sysroot and BIOS boot firmware (2026-12-14)

- **Sysroot re-pinned (FG-08).** `FREEBSD_RELEASE` is now `15.1-RELEASE`. The amd64 `base.txz`
  SHA-256 is `3768988b151c20f965679062b065c63a977d6bbb9f47fd83695ec2c40790c18f`. It was taken
  from the release `MANIFEST` on download.freebsd.org, matched the `MANIFEST` on
  ftp.freebsd.org, and matched the downloaded archive. The pin is recorded in
  `bazel/dependencies/versions.bzl` and `toolchains.MODULE.bazel`, and a shell test checks that
  both agree. build.sh extracts it to
  `${XDG_CACHE_HOME:-~/.cache}/vopnsense/freebsd-15.1-RELEASE-amd64/sysroot`, and
  `scripts/dev/live-vm/run.sh` now defaults to that path.
- **Guest binaries rebuilt** against this sysroot (`cargo build --release --target
  x86_64-unknown-freebsd -p vop-guestd -p vop-icapd`, as build.sh's guest step, and Bazel
  `:<bin>_freebsd` plus `//:guest_bundle`, whose `BUNDLE_INFO` now records
  `FREEBSD_RELEASE=15.1-RELEASE`). In `readelf` output, both builds of both binaries have
  EI_OSABI FreeBSD, and the FreeBSD `NT_VERSION` ABI note is `0x16e748` = 1501000 (15.1; the
  live guest's `kern.osreldate` is 1501000). The newest symbol version they need is `FBSD_1.9`,
  which the 15.1 `libc.so.7` provides. `NEEDED` lists only libthr.so.3, libgcc_s.so.1,
  libc.so.7 and libm.so.5. `//bazel/toolchains/freebsd_smoke` tests pass.
- **Stale Cargo outputs.** Cargo does not track `VOP_FREEBSD_SYSROOT` (only the linker/CC
  wrapper reads it), so a Cargo target directory that existed before the re-pin would have kept
  its 15.2-linked guest binaries. build.sh's guest step and `scripts/dev/live-vm/run.sh` now
  share `bazel/toolchains/freebsd-guest-lib.sh`:
  - A stamp file `<target>/x86_64-unknown-freebsd/.vop-sysroot` records the sysroot identity:
    the pinned release and `base.txz` SHA-256, the sysroot path, the SHA-256 recorded at
    extraction, and `__FreeBSD_version`. When the stamp is missing or differs, the whole
    `x86_64-unknown-freebsd` output directory is removed before building. Host outputs are
    kept.
  - After the build, the `NT_VERSION` note of both binaries must equal the osreldate of
    `FREEBSD_RELEASE` (15.1 = 1501000). Otherwise the guest build fails and nothing is
    bundled.
  - Verified with the real step: a target directory built against the 15.2 sysroot failed the
    check (1502000). The next run with the 15.1 sysroot removed it, rebuilt, and passed
    (1501000). Shell tests cover the stale, unstamped, matching, foreign-note and missing-note
    cases.
  - Bazel is unaffected: its sysroot repository is keyed on the pinned SHA-256.
- **BIOS boot.** `ovmf` is optional by default (`vop_host::packages::required_packages()`).
  `required_packages_for(GuestFirmware::Uefi)` makes it blocking. Design 0.3 records the
  deviation from 10.1.
- Still open: a re-run of `scripts/dev/live-vm/run.sh` with the 15.1-built bundle.


## Live controller activation (2026-12-15, stage 4b)

This is a developer run, not a qualification run. No acceptance test or feasibility gate changes
status because of it.

**What ran.** `scripts/dev/live-vm/run.sh` drove the real `vopnsensed` library with its
production ports. The only QA substitutions were the `vop-qa-*` networks and the hooks listed
under deviations.

1. **Provisioning.** The controller provisioned the guest: verified 26.7 nano image, console
   first boot, bundle, mTLS, and an initial document with the base policy.
2. **Core and plugins.** It updated the core and installed os-squid, os-c-icap and os-clamav
   offline, from a package cache served by the controller's repository server. The cache was
   filled from `pkg.opnsense.org` (`FreeBSD:15:amd64/26.7/latest`), and its catalogue
   signature was verified on the host. The trusted fingerprint is
   `9f3b76ffef38fb6405595038b324b61043c9a2c375ae5c151d628508e9a845ce`.
3. **Full configuration.** It applied the full configuration through the `ApplyPipeline`.
4. **Checks.** It ran the activation checks (`scripts/dev/live-vm/activation-checks.txt`) and
   the console FG checks.

Resources: 2 vCPU, 4 GiB, BIOS. The system disk was resized to 40 GiB (see deviations), and there
was no cache disk. The guest had no Internet access. Teardown was verified after the last run:
`virsh list --all`, `net-list --all` and `pool-list --all` show no `vop-qa-*` object. Evidence
is in `$XDG_CACHE_HOME/vopnsense-dev/vop-qa/evidence` (no secrets).

**Validated on the live guest (run 16, the last run):**

- **FG-08 (provisioning and update):**
  - unattended first boot on OPNsense 26.7 / FreeBSD 15.1-RELEASE-p1;
  - firmware core update through the OPNsense API to **26.7.11p1**, from the offline
    repository;
  - plugin install from the offline repository: os-squid 1.5_1 (squid 7.7_1), os-c-icap 1.9
    (c-icap 0.6.6), os-clamav 1.8.1 (clamav 1.5.5), plus core suricata 8.0.8.
  - The guest's pkg configuration kept the official repository URL and fingerprints
    (`signature_type: fingerprints`; no mirror override in `config.xml`).
  - The configd allowlist then provided `proxy`, `cicap` and `clamav` actions.
- **ApplyPipeline.** The steps `check-base`, `host-topology`, `vm-definition`, `guest-config`,
  `guest-files`, `service-reloads` (16 configctl actions), `enrollment-aliases` and
  `fallback-profile` all completed. The pipeline then stopped at `verify` (see blocked items).
- **Squid (FG-03).** The rendered `squid.conf` with the vOPNsense pre-auth include and
  `vop_cache.conf` passes `squid -k parse`. The only warnings left come from OPNsense defaults:
  the Via warning and an empty `bump_nobumpsites` ACL. Squid 7.7 runs. It listens on
  127.0.0.1/::1:3128 (intercept), 127.0.0.1/::1:3130 (intercept, ssl-bump) and
  192.168.1.1:3128.
- **Other services and pf.**
  - c-icap runs (127.0.0.1:1344) with `virus_scan` and `clamd_mod`.
  - vop-icapd runs (127.0.0.1:1345) with the controller-rendered `icapd.toml` (mode, limits
    and the `[clamav]` limits).
  - The network Suricata runs.
  - The pf tables `vop_enrolled4/6`, `vop_probe_clients`, `vop_noinspect_dst4/6`,
    `vop_inspect_down4/6`, `vop_quic_except` and `vop_noinspect_fqdn` are present. The rdr
    rules for enrolled clients (80 → 3129, 443 → 3130) and the mgmt pass rules are loaded.
- **Enrolled-client ACL and fail-closed ICAP chain (FG-04, partial).** The Squid external ACL
  helper (`vop-guestd aclhelper`, run as `squid`) answers `OK` for the enrolled test client.
  Requests through the explicit proxy went through the vOPNsense ICAP chain, and vop-icapd
  answered `403 X-Vop-Reason: scan-error` because clamd was down. That is the fail-closed
  behaviour of AV-003: EICAR **was not delivered**, but the reason was the scan error, not a
  detection.
- **ClamAV engine.** `clamscan` with a QA-only hash database (`vop-qa-eicar.hdb`, the EICAR MD5)
  detects EICAR fetched from the host's QA origin.
- **guestd health.** guestd health reports all services green **except clamd** (not running)
  and `suricata_payload` ("not running (no pidfile)"; not investigated).

**Blocked (not validated):**

- **clamd / FG-03, FG-04 (AV), steady state.** The os-clamav rc script refuses to start clamd
  without `main.cvd`/`main.cld`. These come only from freshclam (`database.clamav.net`), which
  is neither reachable offline nor an OPNsense or FreeBSD mirror. A hand-made `main.cld` is
  rejected ("Malformed database"). A `.cud` built with `sigtool --unsigned` works for
  `clamscan` but does not satisfy the rc precheck.
  - The controller's `verify` step correctly requires Clamd when AV is enabled. The apply
    therefore ends `failed: guest services not running after the change: Clamd` and rolls back
    what it can.
  - The controller never reaches steady state in this offline setup.
  - With clamd down, "EICAR blocked by detection" and "clean file passes through the proxy"
    cannot be shown: the clean file is blocked with `scan-error`.
- **Suricata with the rendered rules.** Suricata runs, but no rule set can be downloaded
  offline. `opnsense.rules/` is absent: "1 rule files specified, but no rules were loaded",
  and `GET /v1/ids/rules` returns 503. The controller correctly renders IDS as alert-only
  ("no rule inventory has been received yet").
- **Transparent interception and cache manager on 26.7 (FG-04, CACHE-008): design finding,
  not fixed.**
  - os-squid 1.5 on 26.7 renders the transparent HTTP listener on the *explicit* port
    (`http_port 127.0.0.1:<forward.port> intercept`, template
    `OPNsense/Proxy/squid.conf` line 22), not on explicit + 1.
  - So nothing listens on 127.0.0.1:3129, the rdr target for port 80 of enrolled clients.
  - The include's cache-manager listener `http_port 127.0.0.1:3128` collides with that intercept
    listener. guestd's cache manager requests get "Empty reply" and Squid logs "NAT lookup
    failed". `GET /v1/cache/inventory` therefore returns 503.
  - vop-icapd's explicit/intercepted distinction by `X-Vop-Local-Port` also no longer holds,
    because both use 3128.
  - `vop_proxy::squid_conf::check_effective_config` would report this as
    `ManagerPortConflict`, but nothing calls it on the live guest yet.
  - Fixing it touches the domain port model (`transparent_http_port = explicit + 1`
    validation), interception rules, the manager port in vop-proxy/vop-cache/guestd and the icapd
    flow classification. It needs a design decision (for example a dedicated manager port and a
    named-port or `%>la` discriminator), so it is left open.
- **No LAN client VM.** Interception, TLS bump, PowerShell trust and the enrollment probe from a
  real client were not exercised. The proxy checks ran on the guest itself, against the
  explicit listener.

**Bugs found live and fixed in this item (each with a test):**

1. **vopnsensed provisioning.** The core-update poll treated HTTP 500 and 404 from
   `/api/core/firmware/upgradestatus` (during the pkg self-upgrade) as fatal. Transport errors,
   404 and 5xx now mean "unavailable, poll again" (`sys/provision.rs`, wiremock tests).
2. **vop-guestd configctl.**
   - (a) The allowlist is re-read once when an action is missing: actions added by a plugin
     install, such as `clamav restart`, were refused until the periodic re-read.
   - (b) A bare `ERR` line from configd (a template render failure) is now a failure.
   - (c) A down status is re-checked for up to 15 s (`STATUS_GRACE`).
   - (d) `restart` of a stopped service runs `start`. Squid 7's rc restart fails without a
     running Squid.
   - (e) A ClamAV start without a signature database does not fail the apply. The detail says
     why.
   - (f) **New:** after a `proxy start`, `cache_dir`s of the vOPNsense cache include that do not
     exist yet are created with `squid -z -N` (retried while the dying master holds the
     pidfile), and Squid is started once more. The os-squid setup runs `squid -z` *before* it
     generates `/var/squid/ssl/ca.pem`, so on the first start `-z` died ("No valid signing
     certificate"), and Squid then died on the missing `/var/squid/cache/g0`.
3. **vop-guestd apply: OPNsense model defaults.** Sections merged raw into `config.xml` lacked
   the containers that the plugin templates read ("has no attribute 'acl'"/"'acls'"). guestd now
   runs the bundle script `libexec/vop-model-defaults.php` after the merge and before the
   reloads. It calls MVC `serializeToConfig` for every model mounted at or below a merged xpath.
4. **vop-guestd cache inventory.** Squid 7 has no `squidclient`, so the cache manager and PURGE
   now go through `curl` with a fixed argv.
5. **Controller render.** `icapd.toml` was never rendered. It is now a guest file
   (`IcapdConfig`) with mode, limits and the `[clamav]` limits.
6. **Packaging.**
   - `vop_icapd` was never enabled; first boot now enables it.
   - The rc variable `vop_icapd_user` became rc.subr's `${name}_user` (daemon ran via `su`, and
     the pidfile was denied); it was renamed to `vop_icapd_account`, and a local `_user` that
     clobbered rc.subr was renamed.
   - The replay tap device is created and given to `vopicap` in the precmd ("replay sink:
     Permission denied").
   - All three rc scripts run `daemon -f`, so a service start no longer holds guestd's pipes.
     Before this, a `guest-files` call hung for 120 s.
7. Also fixed earlier in this item:
   - pkg cache roots and shared-library providers;
   - compat actions (`template reload`, no `proxy reconfigure` on 26.7);
   - `vopicap` IDs;
   - guestd treats `squid_not_running` as unavailable;
   - the `vop_proxycred` ACL in `vop_cache.conf` (Squid 7 refuses a second header name);
   - `configctl` arguments containing `/`;
   - AV/IDS template reloads in the controller render;
   - the driver's QA hooks.

**Deviations of this run from the product path:**

- The driver uses its own HTTP/2-capable client for the OPNsense API. The production `reqwest`
  is built without `http2`, which the guest's lighttpd needs. This is open: root `Cargo.toml`
  feature plus ALPN.
- The console is a TCP socket on 127.0.0.1.
- There is a QA-only ClamAV hash database for EICAR.
- The qcow2 system disk is resized to 40 GiB. The 3 GB nano image left about 300 MB free after
  the plugins; OPNsense grows the root filesystem at boot (37 GB seen).
- Squid's `cache_dir` was sized from the host filesystem (390518 MB on a 37 GB guest disk)
  because QA attaches no cache disk.
- No FreeBSD base/kernel sets offline: the 26.7.11p1 packages run on the 26.7 base and kernel.

**Open issues from this item:**

- The 26.7 port finding above (FG-04, CACHE-008).
- clamd is not (re)started after freshclam delivers the first database. A fresh online guest
  stays without clamd until the next apply.
- vop-cache `admin::purge_argv`/`SquidclientManager` and vop-proxy
  `enrollment::active_requests_command` still use `squidclient`, which is absent in Squid 7.
- Production `reqwest` HTTP/2.
- Base/kernel set update after a core update.
- The offline pkg cache is about 309 MB.
- The nano image's 3 GB disk needs growing at provisioning.

### Live controller activation: review follow-up (2026-12-15, stage 4b)

This is a developer run, not a qualification run. No acceptance test or feasibility gate changes
status because of it. It follows the independent review of the section above. Nine runs of
`scripts/dev/live-vm/run.sh` on isolated `vop-qa-*` networks (no Internet) were made; each
ended with the scripted teardown. After the last run, `virsh list --all`, `net-list --all` and
`pool-list --all` show no `vop-qa-*` object (verified by hand as well).

**Port model decision (FG-04, CACHE-008).** The 26.7 finding of the section above is resolved
without the explicit + 1 rule:

- os-squid keeps its listeners: explicit on the LAN address, its own intercept listener on
  127.0.0.1/::1:<explicit port>, and the SSL-bump intercept listener on 3130.
- The vOPNsense include owns `http_port 127.0.0.1:3129 intercept` and
  `http_port [::1]:3129 intercept`, the pf rdr target for port 80 of enrolled clients. vop-icapd
  tells explicit from intercepted requests by Squid's local port (`%lp`).
- The cache manager and PURGE use a dedicated loopback listener on 127.0.0.1:3127
  (`vop_domain::config::SQUID_MANAGER_PORT`). The domain validation refuses it as a proxy port.
- vop-cache, guestd and the proxy enrollment reach the manager through `curl` (Squid 7 has no
  `squidclient`).
- The os-squid listener fixture (`services/proxy/src/testdata/os-squid-26.7-listeners.conf`)
  now holds the listener lines copied verbatim from `squid -k parse` on the live guest.
- Design sections 15.1/15.2 (explicit + 1), 11.4 and 26 still describe the old model. They are
  outside this item's edit scope.

**Validated on the live guest (run 9, the last run):**

- **Provisioning (FG-08).** The same results as the section above: 26.7 first boot, core update
  to 26.7.11p1 and the plugins from the offline repository. The package catalogue signature was
  verified on the host (trusted fingerprint `9f3b76ff…45ce`).
- **ApplyPipeline.** `check-base`, `host-topology`, `vm-definition`, `guest-config` (including the
  fail-closed model-defaults step), `guest-files` and `service-reloads` (16 configctl actions)
  completed. The pipeline then stopped at `verify` (Clamd, see blocked items) and rolled back
  what it could.
- **Model defaults fail closed.** `libexec/vop-model-defaults.php` validated every merged model
  (CICAP, ClamAV, Firewall Alias, IDS, Proxy, Unbound, …) against OPNsense 26.7 with no
  message. No rendered leaf was dropped or changed. The earlier runs of this item found five
  real rendering bugs this way (listed below).
- **Squid effective-config check.** guestd ran `squid -k parse` after `proxy restart` and found
  no fault. In run 8 the same check had refused the restart, because os-squid's
  `cache_store_log none` overrode the include (fixed, see below).
- **Port model.** `sockstat` showed the listeners Squid 7.7 had bound:
  - 127.0.0.1/::1:3128 (os-squid intercept);
  - 127.0.0.1/::1:3130 (SSL bump);
  - 192.168.1.1:3128 (explicit);
  - 127.0.0.1:3127 (manager);
  - 127.0.0.1/::1:3129 (include intercept).

  The other results:
  - `curl http://127.0.0.1:3127/squid-internal-mgr/info` answered `HTTP/1.1 200 OK`.
  - `GET /v1/cache/inventory` answered (it returned 503 in the section above).
  - The pf rdr rules send ports 80 → 3129 and 443 → 3130 for `vop_enrolled4/6`.
  - All `vop_*` pf tables are present.
  - `squid -k parse` is clean, apart from the known OPNsense default warnings.
- **Services.** guestd health shows squid, c-icap, icapd, freshclam, the network Suricata,
  unbound, dhcp and pf running. Unbound listens on 127.0.0.1 and the LAN address without `lo0`
  in `active_interface`. Two services are down: `clamd` (blocked) and `suricata_payload` ("no
  pidfile", not investigated).
- **Production HTTP/2 client.** The driver now uses the production OPNsense API client
  (`reqwest` with `http2`, ALPN `h2, http/1.1`). The firmware update and plugin installs went
  through it against the guest's lighttpd. The driver's own HTTP/2 client was removed.
- **Console automaton.** Sessions now log out reliably (the 26.7 console menu sometimes ends
  by itself with `read: read error` before `0` is sent). Command lines longer than the guest
  uart's 384-byte receive ring are refused before sending. The activation checks were split
  accordingly; they share one shell.

**Blocked (not validated):**

- **clamd / AV end to end (FG-03, FG-04, AV-003 detection).** The situation is unchanged. The
  os-clamav rc script refuses to start without `main.cvd`/`main.cld`, and freshclam has no
  offline source.
  - guestd now tolerates only that rc refusal ("must run freshclam", confirmed by
    `service clamav_clamd start`). A 60-second reconcile task starts clamd once a database
    appears.
  - The controller's `verify` correctly fails the apply with `Clamd` not running.
  - **QA `main.cld` experiment: negative.** `sigtool --build --unsigned` builds a `main.cud`
    once the hash database is named `main.hdb`. Neither the plain-tar nor the gzip `.cld`
    variant loads with `clamscan -d` (`VOP_CLD=none`), so no QA `main.cld` was installed.
  - **EICAR through the explicit proxy:** **not delivered**. Squid sent `HTTP/1.1 200` headers.
    vop-icapd then terminated the body (`scan_error`: "payload inspection did not complete
    before the deadline", `bytes_to_client: 0`), and curl reported the 68-byte body missing.
    The check therefore reports `VOP_NO_DETECTION_EVIDENCE`. This is fail-closed by
    truncation, not a detection. A clean file is likewise truncated while clamd is down.
- **Suricata rule sets offline.** Unchanged: `/v1/ids/rules` returns 503 without a rule
  download.
- **No LAN client VM.** Unchanged.

**Bugs found live and fixed in this follow-up (each with a test):**

1. **Console logout** (`vop_opnsense::bootstrap`). `diagnose` sent `exit` and `0` back to back.
   The 26.7 menu dropped the `0`, so the next session found an unprotected menu and was refused.
   It now waits for the menu (or a `login:` that appears by itself) and then for `login:`.
2. **Console line length** (`bootstrap::MAX_DIAGNOSTIC_COMMAND`, driver `parse_checks`). A
   933-byte check line overran the uart receive ring, and the shell never ran it. Lines longer
   than 340 bytes are refused, and the long checks were split.
3. **Model-defaults detail** (guestd `apply`). The failure kept only the script's first line.
   It now carries the model's validation messages (bounded to 1024 bytes).
4. **Model-defaults validation** (`vop-model-defaults.php`). Full validation also checked the
   virtual nodes the Alias model adds at load time (`__wan_network`, …), so every apply failed.
   Messages about virtual nodes are now ignored; every other message still aborts the apply.
5. **c-icap model** (`vop-malware`). `scanfiletypes` used c-icap magic groups that the model
   refuses (`GRAPHICS`, `STREAM`, `DOCUMENT`), and `allow204responces` was misspelled. The
   section now uses the model's seven options and `allow204responses`. A contract test checks
   the leaves against the 26.7 models.
6. **ClamAV model** (`vop-malware`). `streammaxlength`, `maxembeddedpe`, `maxscantime` and
   `alertexceedsmax` are not fields of the os-clamav 1.8.1 model, and its `clamd.conf` template
   has no such directives. They were never applied; they are no longer rendered. See open
   issues.
7. **XML re-indent** (guestd `xml_dom::reindent`). Merging re-indented continuation lines inside
   text nodes, which turned alias contents into `"          80"`. The pf alias model refused
   them. Only line breaks between tags are re-indented now.
8. **Unbound** (`vop-opnsense` dns). `lo0` is not an `active_interface` option on 26.7. It was
   removed; OPNsense binds the loopback addresses itself (`sockstat` above).
9. **IDS model** (`vop-filtering`). 26.7 replaced `general/ips` with `general/mode` (`pcap` |
   `netmap` | `divert`) and has no `files/file/filter`. IPS now renders `netmap` (design: netmap
   inline) and IDS renders `pcap`. Before this, IPS mode was silently dropped.
10. **Store log** (`vop-cache`, `vop-proxy`). os-squid renders its `cache_store_log` after the
    includes, so with `storeLog = 0` it rendered `none`, which won. The proxy model now sets
    `storeLog = 1`, and the cache include renders the same
    `stdio:/var/log/squid/store.log`. guestd's check verifies the effective value.
11. **Review items.**
    - The port model above.
    - Model defaults fail closed.
    - The ClamAV refusal tolerance is narrowed, with a reconcile task.
    - Squid effective-config check after proxy reloads, reported in the apply result and
      `/v1/health`.
    - `curl` instead of `squidclient`.
    - Production `reqwest` HTTP/2 with ALPN `h2`.
    - EICAR detection needs positive evidence.
    - `icapd.toml` renders `[squid]` and `[replay] home_net`, with a cross-crate golden.
    - The driver's `reqwest` is pinned.
    - The fixtures use `compat::proxy_apply()`.

**Open issues from this follow-up:**

- **AV-002 limits partly unenforced on 26.7.** os-clamav exposes no `StreamMaxLength`,
  `MaxEmbeddedPE`, `MaxScanTime` or `AlertExceedsMax`, so clamd runs with its defaults for
  these. Enforcing them needs a design decision, for example a guest-owned `clamd.conf`
  fragment or a configd template override.
- **clamd offline** (blocked item above). There is still no way to qualify AV detection
  without a signature source.
- **Fail-closed answer form.** On a scan error during a streamed response, the client gets
  `200` headers and a truncated body instead of a 403 block page. No content is delivered,
  but the error is less clear to the user.
- `suricata_payload` not running ("no pidfile"); not investigated.
- The design document still describes the explicit + 1 port model.

### Live activation follow-ups: AV, ICAP and payload IDS (2026-12-15, stage 5)

This is a code change without a VM run. No acceptance test or feasibility gate changes status
because of it. Every item below still needs the next live run (`scripts/dev/live-vm/run.sh`)
for confirmation.

**AV-002 limits on 26.7 (open item "AV-002 limits partly unenforced").**

- The os-clamav 1.8.1 model and template have no `StreamMaxLength`, `MaxEmbeddedPE`,
  `MaxScanTime` or `AlertExceedsMax`. vop-guestd now enforces all eight approved clamd settings
  with a composed configuration (design 0.3 "ClamAV limits on 26.7", `clamd_limits.rs`).
- The composed file is os-clamav's rendered `clamd.conf` without its limit lines, plus the
  values of `icapd.toml` `[clamav]` and `AlertExceedsMax yes`.
- It is checked with `clamconf -c` before it is installed, and clamd is pointed at it through
  `/usr/local/etc/rc.conf.d/clamav_clamd`.
- The overlay is applied before every `configctl clamav start|restart` and re-applied every
  60 s after template reloads. After a start, the running clamd's arguments are checked.
- A fault reports clamd as down in guestd health (fail closed).
- To confirm live: the `clamconf` output format, that rc.subr reads
  `/usr/local/etc/rc.conf.d/clamav_clamd` for `clamav_clamd`, and that os-clamav's configd
  actions start clamd through its rc script. The new activation checks `clamd-limits-overlay`,
  `clamd-limits-clamconf` and `clamd-args` record this.

**Fail-closed answer form (open item "truncated 200 instead of a 403").**

- The spec allows both forms: AV-004 says "block or terminate delivery", and AV-003 requires
  delivery during scanning. A truncated `200` without the final chunk therefore met the spec,
  but it gave the user no reason.
- vop-icapd now defers the ICAP/HTTP response head until the first body byte leaves the tail
  hold. A scan error, IPS drop or late oversize before that gets the complete `403` block
  page (`scan-error`, `ips-blocked`, `oversize-quarantine`).
- An object no larger than the hold window (default 256 KiB) is held completely anyway, so it
  now always gets the block page. This covers the live EICAR case: 68 bytes, `bytes_to_client`
  0.
- Larger objects are still terminated after their released prefix. Holding them up to the AV
  limit would contradict AV-003.
- Tests: `icap::server` deferred-stream unit tests and the e2e tests
  `scan_error_before_any_release_answers_with_the_block_page`,
  `ips_block_before_any_release_answers_with_the_block_page` and
  `late_oversize_before_any_release_answers_with_the_oversize_page`.

**`suricata_payload` "not running (no pidfile)": root cause found and fixed.**

- Nothing ever enabled `vop_payload_suricata`. First boot enabled only `vop_guestd` and
  `vop_icapd`.
- guest-files skipped the restart of a disabled bundle service and still reported success ("not
  enabled; the files are read at its next start").
- So the instance never started, and no pidfile existed.
- As a consequence, the payload tail hold of every inspected response hit
  `flow_close_deadline_ms` ("payload inspection did not complete before the deadline"). That is
  the scan error of the EICAR fetch in the review follow-up above, not clamd.
- Fixes:
  - first boot enables it;
  - guestd enables a disabled bundle service before restarting it;
  - a 60 s guestd task (first run at start-up) enables and starts a bundle service whose
    configuration exists but which is stopped. This also covers guests provisioned before the
    fix.
- New activation checks: `payload-suricata-enabled`, `payload-suricata-running` (required) and
  `payload-suricata-log`.

**QA content (QA harness only).**

- `scripts/dev/live-vm/qa-content.sh fetch` downloads the ClamAV `main`/`daily`/`bytecode`
  `.cvd` once from `database.clamav.net` and ET Open for Suricata 8 from
  `rules.emergingthreats.net`.
  - The ClamAV request carries a freshclam-style User-Agent with a random per-cache UUID.
  - Each file is downloaded once: no retry, no loop, and HTTP 429 stops the script. `refresh`
    is limited to once per 24 h.
  - Every download attempt is time-stamped per kind (`.attempt-<kind>`). Within 24 h of an
    attempt that failed (429, network, verification) both `fetch` and `refresh` refuse to
    download again unless `VOP_QA_CONTENT_FORCE=1`.
  - `refresh` downloads into `<kind>.new` and swaps it in only after verification, so a failed
    refresh keeps the cached set.
- The content is cached in `~/.cache/vopnsense-dev/qa-content/` and verified on the host:
  - the CVD header and the MD5 of the signed archive (`sigtool --info` when installed);
  - the published ET MD5.
- With `VOP_QA_CONTENT=1`, `run.sh` only checks the cache offline. During activation,
  `vop-live-vm activate --qa-content` serves the files on the isolated management network.
- The guest then installs them in this order:
  - it fetches each file and checks its SHA-256;
  - it verifies every CVD signature with its own `sigtool --info` ("Verification OK");
  - only then it installs the CVDs into `/var/db/clamav` and the rule files into
    `/usr/local/etc/suricata/opnsense.rules`.
- With real signatures, clamd can start offline, so FG-03/FG-04 AV detection and
  `/v1/ids/rules` can be exercised on the next run. No content was downloaded in this item.

## Final live qualification (2026-12-15, stage 5)

This is a developer live run with `scripts/dev/live-vm`, not an authorized `vop-qual` run.
The formal gate table above does not change. In this section, "validated" means positive live
evidence on the isolated QA VM for the parts named. It does not mean that the gate or test
passed. Each item is marked as validated (partly), blocked, or not exercised.

**Setup.**

- Runs 1–8 of `VOP_QA_CONTENT=1 VOP_QA_CLIENT=1 scripts/dev/live-vm/run.sh --keep` used the
  complete current tree and the real `vopnsensed` library with production ports.
- OPNsense 26.7 nano was updated offline to 26.7.11p1 on FreeBSD 15.1-RELEASE-p1, with
  2 vCPU and 4 GiB.
- Content came from the verified host cache:
  - ClamAV CVDs main 63, daily 28212 and bytecode 339 (guest `sigtool`: "Verification OK" for
    each);
  - ET Open for Suricata 8.
- New LAN client: a second VM, `vop-qa-client`, from the official Ubuntu 26.04 minimal cloud
  image, verified on the host (`SHA256SUMS.gpg` checked with `gpgv` against the Ubuntu
  cloud-image keyring, then the SHA-256). It was downloaded once into
  `~/.cache/vopnsense-dev/qa-client/` (`scripts/dev/live-vm/client-image.sh`). It has three
  virtio NICs:
  - LAN `52:54:00:51:00:50` with DHCP reservation `192.168.1.50`;
  - the appliance WAN segment, inside a network namespace `origin` at `198.51.100.1/24`. A QA
    HTTP/HTTPS origin runs there (clean file, EICAR, a TLS leaf from a QA origin CA made on the
    host). The appliance WAN is static `198.51.100.10/24` with gateway `198.51.100.1`.
  - a control NIC on the new isolated network `vop-qa-ctl` (`10.255.250.0/24`, no
    `<forward>`), used for SSH from the host.
- No `vop-qa-*` network has a forward or bridge to a physical NIC, and the guests have no
  Internet access.
- After the last run, `teardown.sh` removed both domains, all four networks, the pool and its
  volumes. `virsh list --all`, `net-list --all`, `pool-list --all` and `vol-list default` show
  no `vop-qa-*` object.
- The driver now also starts the daemon's background work (IDS rule sync, stream ingestion,
  client classification) after the first apply (`driver/src/steady.rs`). It records
  `ids-policy-operation.json`, `guestd-health-steady.json`, `controller-state-steady.json` and,
  with a client, `client-checks.json`.

**Run 8 results.** All activation checks passed (`failures: []`):

- **ApplyPipeline.** Every step completed, including `verify` and `record`.
- **IDS policy.** The rule sync pushed the payload IDS policy as an `ids.policy` operation,
  which succeeded (guest-files and verify done).
- **clamd.** clamd runs with the real CVDs and the composed configuration
  (`clamd -c /usr/local/vopnsense/etc/clamav/clamd.conf`). `clamconf` shows the enforced AV-002
  limits: StreamMaxLength 67108864, MaxEmbeddedPE 41943040, MaxScanTime 120000,
  AlertExceedsMax yes. `clamdscan` reports `Eicar-Test-Signature FOUND`.
- **EICAR through the proxy.** Blocked with `403`; c-icap's virus page names the signature, and
  there is clamd and icapd evidence (`eicar-via-proxy-blocked: VOP_DETECTED`).
- **Clean file through the proxy.** Passes with `200` and the expected body
  (`clean-via-proxy-passes`).
- **Payload Suricata.** Runs on `tap0` with the real ET Open set: "28405 rules successfully
  loaded, 0 rules failed". The icapd replay reaches it: tap0 input packets counted, eve `http`
  records from `in_iface tap0`, and an ET alert (sid 2034567) is attributed to the transaction
  in `icapd.events`.
- **Network Suricata.** It runs, but see the open items about its rule directory.
- **guestd `/v1/health` at steady state.** Every service is running: squid, c_icap, clamd,
  freshclam, suricata_network, suricata_payload, icapd, unbound, dhcp and pf.
- **Controller state.** No alarms. The `ca_identity` capability is verified ("inspection CA
  generation 1 valid"), and the failure policy is `fail_closed`. The lifecycle-derived fields
  (`forwarding`, `protection`) stay `unknown` with reason "controller starting", because the
  QA driver does not run the lifecycle area (by design of the harness, not a product state).
- **LAN client.**
  - It got its reservation `192.168.1.50` from the appliance DHCP. guestd reports the lease on
    network `LAN`, equal to the reservation.
  - The controller authorized it (`AuthorizedUnverified`) and built the enrollment package,
    whose CA was copied to the client.
  - The probe was armed (`vop_probe_clients` = `192.168.1.50`).
  - Before enrollment the client's HTTP went direct (PRX-006, observed in run 3).
  - With the address added to `vop_enrolled4` by hand, the client's port 80 was intercepted
    transparently (pf rdr to Squid; `Via: 1.1 vopnsense.home.arpa (squid)`). The
    `vop_enrolled` identity helper then denied it (`TCP_DENIED/403`), because the client was
    never probe-verified. This is correct defence in depth: pf membership alone does not
    enroll.

**Bugs found live and fixed** (each fix has a test; crate gates are listed under the gates
below):

| Live symptom | Root cause | Fix | Test |
|---|---|---|---|
| Payload Suricata never configured (no `suricata-payload.yaml`); EICAR and the clean file both answered scan-error | The QA driver never started the daemon's rule sync | `driver/src/steady.rs` starts `config_security` / `proxy_ca_cache` background work and waits for `ids.policy` | driver unit tests |
| `inventory store I/O ... .ids_inventory_*.json.tmp: No such file or directory` | `FsInventoryStore::save` assumed the directory exists | creates it first (`services/filtering/src/sys/mod.rs`) | `the_first_save_creates_the_store_directory` |
| `guest file payload_suricata_rules rejected: contains private key material` | ET `emerging-exploit.rules` matches `content:"PuTTY-User-Key-File"` | new `ContentKind::SuricataRules`: key markers allowed only inside rule lines (`shared/contracts/src/guest.rs`) | 4 tests in `guest.rs` |
| A rejected IDS push was never retried while the inventory was unchanged; the log said only "1 validation issue(s)" | No pending-push state; issues were not logged | `policy_push_pending` retry; `sync_error_text` logs the issues | `an_unsubmitted_policy_push_is_retried_by_the_next_sync`, `a_failed_rule_sync_logs_its_validation_issues` |
| Suricata 8: `failed to parse 'decompression-time-limit' ... 120000000` | The AV scan time was copied unbounded | clamped to 1..=1 000 000 µs, bomb limit capped at u32 (`payload_suricata.rs`) | `the_rendered_yaml_stays_within_what_suricata_accepts` |
| Suricata 8: "only one 'anomaly' logger can be enabled"; "No output module named eve-log.fileinfo" | Payload yaml template | anomaly logger removed from the unix_stream eve; `fileinfo` renamed to `files` (template and golden); `suricata -T` passed on the guest | golden and render tests |
| Payload configtest: "The logging directory ... doesn't exist" | The logdir was created only in `precmd` | `vop_payload_suricata_dirs` is called by `configtest` too | `first_boot.rs` rc assertions |
| Client lease network `unknown`; classification impossible | Nothing writes guestd `[[network]]` entries | guestd derives networks from `config.xml` interface descriptions (`leases.rs`) | `leases_take_their_network_from_config_xml_without_network_entries` |
| "enrollment package: the client utility scripts are not installed" | The QA driver wiring lacked `ClientScripts` | driver sets them from `client/` | driver build |
| Every payload inspection: "did not complete before the deadline" (scan-error 403); tap0 Ipkts 0 although icapd had written 6366 bytes | tap(4) drops written unicast frames for a foreign destination MAC unless the interface is promiscuous; the replay uses synthetic MACs | both rc scripts bring the tap up with `-arp promisc up` | `first_boot.rs` asserts promisc and no plain `-arp up` |
| EICAR through the proxy delivered (`200`); `c-icap-client` got 204 for EICAR | The os-c-icap 26.7 template hard-codes `clamd_mod.ClamdHost 127.0.0.1:3310`; os-clamav opens TCP only with `enabletcp`, which vOPNsense set to 0 | the clamav model section sets `<enabletcp>1</enabletcp>` (loopback `TCPAddr 127.0.0.1` from the stock template) | `golden_clamav_section` asserts it |
| Every TLS connection through Squid (explicit CONNECT and the step-1 fake CONNECT of intercepted 443) answered by a plain-text `403 X-Vop-Reason: uninspectable`; the client saw "wrong version number" | `adaptation_access vop_req allow all` sent CONNECT to REQMOD, and vop-icapd refuses CONNECT as uninspectable | `adaptation_access vop_req deny vop_connect` before the catch-all (squid include template and goldens) | `check_squid_semantics` asserts the order |

The last three fixes were confirmed on the kept run-7/run-8 guests by changing only the item in
question:

- after `ifconfig tap0 promisc`, tap0 counted frames, eve.json filled and the clean file passed;
- after `enabletcp=1`, clamd listened on 127.0.0.1:3310 and, once c-icap restarted, EICAR got
  `403 MALWARE FOUND`;
- after the CONNECT exclusion, the client completed a TLS handshake with a leaf issued by
  "vOPNsense Inspection CA 1".

Run 8 included the tap and clamd fixes from the start; the CONNECT fix was applied by hand to
run 8.

**Still blocked (found live, not fixed in this item).**

- **ssl_bump rule order (FG-04, AT-13/14/36).** os-squid writes its own `ssl_bump` rules
  (`peek step1` / `peek+splice bump_nobumpsites` / `stare step2` / `bump step3`, squid.conf
  lines 30–34) before `include .../pre-auth/*.conf` (line 83). Squid uses the first matching
  rule, so the include's rules never apply: `peek step1`, `splice vop_noinspect_sni` and
  `bump all`.
  - Consequences: the inspection exclusions by SNI are not effective, and every bump is
    server-first (stare).
  - The enrollment probe therefore makes Squid connect upstream to `192.168.1.1:443`, where
    nothing listens: `ERR_CONNECT_FAIL 61`, `503`.
  - The design's fallback for exactly this case (guestd TLS origin on `127.0.0.2:8444` with
    the probe-origin CA, design 15.5 [FG-04]) exists only as certificate code
    (`certificates::mtls`); guestd does not serve it.
  - Fixing this needs a design decision: either vOPNsense owns the TLS listener and its
    `ssl_bump` rules with os-squid's SSL bump disabled, or exclusions go into os-squid's
    `nobumpsites` field and the probe origin is implemented.
  - Until then the probe cannot complete, so these remained untested: enrollment
    (`verify_code`), transparent HTTPS inspection and the EICAR-over-HTTPS check from the
    client.
- **HTTPS to the QA origin.** Squid's `tls_outgoing_options cafile` is the NSS bundle, so the
  QA origin CA is (correctly) untrusted. An HTTPS inspection test against the QA origin needs
  that CA in a QA-only Squid trust file.
- **Network Suricata rule directory.** In run 1, 54 ET rule files were installed in
  `/usr/local/etc/suricata/opnsense.rules`. In run 8 that directory held only `OPNsense.rules`
  at verification time, and `/v1/content/versions` reported `ids_rules.files: 1`. Something
  between the install and verification (presumably the OPNsense IDS rule update/install
  action) replaces the directory offline. The payload instance is unaffected (28405 rules).
- **`/v1/limits` max_recursion.** Configured 16, observed "limit exceeded at 16 nested
  archives" (observed 15), reported as a mismatch. The probe and clamd's MaxRecursion
  semantics differ by one; this needs a decision.
- **Version and observation gaps.** guestd health reports `opnsense_version` "26.7" while the
  core is 26.7.11p1. guestd produces no NDP observations (IPv6 classification untested).
- **AV-002 MaxObjectSize.** The c-icap `virus_scan.conf` in use is the os-c-icap rendering
  (`mode=simple`, `MaxObjectSize 65M`). It is not the vOPNsense `virus_scan.conf` renderer
  output, which is never delivered.

**FG/AT status from this run.**

| Item | Status | Evidence / reason |
|---|---|---|
| FG-01 | Not exercised | QA VM on libvirt, no target hardware or physical links |
| FG-02 | Validated (partly) | static WAN IPv4 to an isolated origin, LAN DHCPv4 reservation, Unbound overrides, pf tables; no dual stack, VLAN or PPPoE |
| FG-03 | Validated (partly) | 26.7.11p1 with os-squid 1.5_1 (squid 7.7_1), os-c-icap 1.9, os-clamav 1.8.1 (clamav 1.5.5), Suricata 8.0.8 run together with real content; vulnerability review not done |
| FG-04 | Blocked | ssl_bump rule order and missing probe origin (above); explicit and transparent HTTP inspection validated |
| FG-05 | Not exercised | no cache disk; cache residency not tested |
| FG-06 | Not exercised | no fail-open/closed injection |
| FG-07 | Not exercised | no hardware, no load |
| FG-08 | Validated (partly) | unattended provisioning, offline core and plugin update, full ApplyPipeline, guestd health, telemetry ingestion started; GUIs and recovery not exercised |
| AT-01–AT-05 | Not exercised | host build, GUIs and VM-conflict handling are outside the live-VM harness |
| AT-06 | Validated (partly) | verified image, unattended plugins and services |
| AT-07 | Validated (partly) | isolated management, interface assignment applied; rejection cases not run |
| AT-08 | Validated (partly) | static IPv4 WAN only |
| AT-09 | Validated (partly) | new LAN with DHCPv4 and a reservation honoured |
| AT-10 | Not exercised | no VLANs |
| AT-11 | Validated (partly) | network and payload IDS in alert mode; ET alert recorded without blocking; IPS drop not tested |
| AT-12 | Blocked | needs HTTPS decryption (FG-04 blocker) |
| AT-13 | Blocked | explicit HTTP and transparent IPv4 HTTP interception observed; HTTPS and IPv6 blocked |
| AT-14 | Blocked | depends on HTTPS bump |
| AT-15 | Validated (partly) | EICAR blocked and clean file delivered over HTTP; EICAR over intercepted HTTPS not exercised (FG-04 blocker) |
| AT-16 | Validated (partly) | effective limits recorded (`/v1/limits`, `clamconf`); one max_recursion mismatch |
| AT-17–AT-22 | Not exercised | cache tests need a cache disk and fixtures |
| AT-23 | Not exercised | event latency not measured (icapd and eve events were produced) |
| AT-24–AT-33 | Not exercised | retention, failure injection, reboot, update failure, storage, repeat runs, performance and soak are outside this run |
| AT-34 | Validated (partly) | inspection CA generation 1 provisioned and used to sign the bumped leaf |
| AT-35 | Not exercised | PowerShell utility not run (Linux client used curl and the shipped CA file) |
| AT-36 | Blocked | pre-enrollment direct HTTP observed; enrollment blocked by the probe (FG-04 blocker) |
| AT-37 | Validated (partly) | unenrolled client stays direct; a pf-only address is still denied by the identity helper |
| AT-38–AT-39 | Not exercised | |

**Gates for this item.** Crate-scoped `cargo test --locked`, `cargo clippy --all-targets -- -D
warnings` and `cargo fmt --check` ran for vop-contracts, vop-filtering, vopnsensed,
vop-opnsense, vop-guestd, vop-malware (1118 tests passed, 0 failed) and vop-proxy (70 passed).
The standalone driver crate `vop-live-vm` also passed (fmt, clippy, 10 tests and 1 ignored
offline probe). Line coverage of each crate's own sources (`cargo llvm-cov`):

| Crate | Line coverage |
|---|---|
| vop-contracts | 99.1 % |
| vop-filtering | 98.8 % |
| vopnsensed | 92.0 % |
| vop-opnsense | 97.7 % |
| vop-guestd | 96.7 % |
| vop-malware | 99.4 % |
| vop-proxy | 99.4 % |

`shellcheck` is clean for `scripts/dev/live-vm/*.sh` and the changed rc scripts (`-s sh`).

## Final live qualification: review follow-up (2026-12-15, stage 5, run 9)

This is a developer live run with `scripts/dev/live-vm`, not an authorized `vop-qual` run, and
the formal gate table does not change. Run 9 repeats the setup of runs 1–8:

- `VOP_QA_CONTENT=1 VOP_QA_CLIENT=1 scripts/dev/live-vm/run.sh --keep`;
- OPNsense 26.7.11p1 on FreeBSD 15.1-RELEASE-p1;
- the verified ClamAV CVDs and ET Open content;
- the Ubuntu LAN client with its isolated origin namespace.

It used the complete tree with the review fixes below. Afterwards `teardown.sh` removed both
domains, all networks, the pool and its volumes. `virsh list --all`, `net-list --all`,
`pool-list --all` and `vol-list default` show no `vop-qa-*` object.

**Design decision for the FG-04 blocker.** This run keeps os-squid's `ssl_bump` rules, which
peek at step 1, splice `bump_nobumpsites`, stare at step 2 and bump at step 3. vOPNsense does
not take over the TLS listener (option A). It adapts to the os-squid rules instead:

- **Exclusions.** Inspection exclusions by SNI are appended to os-squid's own
  `bump_nobumpsites` ACL. Redeclaring an ACL of the same type appends to it. The include
  declares `acl bump_nobumpsites ssl::server_name <vop_noinspect_sni.txt>`. The file now holds
  dstdomain-form entries (`.example.com`) instead of regexes. The include's own `ssl_bump` lines
  remain for hosts where os-squid renders none.
- **Probe origin.** os-squid stares, so Squid connects to the original destination before it
  bumps. guestd therefore serves the probe origin itself (`services/opnsense/guestd/src/probe_origin.rs`):
  - It listens on TLS on port 443 of each protected gateway address. It does not use
    `127.0.0.2:8444` with a `cache_peer`, as design 15.5 describes.
  - Its key material comes from a CA that base-system `openssl` generates on the guest. The CA
    is name-constrained to the probe host.
  - Squid trusts that CA through a second `tls_outgoing_options cafile=`.
  - It answers only peers that are the guest itself (loopback or a gateway address), with an
    empty 404.
- **CONNECT handling.** The earlier `adaptation_access vop_req deny vop_connect` exempted every
  CONNECT from REQMOD, including a CONNECT sent inside a bumped TLS connection. It is replaced
  by three `adaptation_meta` marks:
  - `X-Vop-Connect-Plain` marks a CONNECT on a plain proxy connection.
  - `X-Vop-Connect-Step1` marks the fake CONNECT for intercepted TLS at SslBump1.
  - `X-Vop-Connect-Splice` marks an excluded SNI after step 1.

  vop-icapd answers 204 only for a CONNECT that carries one of these marks. It still refuses any
  other CONNECT as `uninspectable`, which fails closed.

**Run 9 results.** All activation checks passed (`failures: []`), and every client check passed.

- **Enrollment.** The probe answered through Squid's bump to the guestd probe origin. The client
  read the verification code, and `verify_code` moved the client to `Active` with address
  `192.168.1.50`. The interception tables were pushed (1 IPv4), and the controller killed 23
  states for the newly enrolled address.
- **Transparent HTTP.** The clean file was delivered (`200`). EICAR was blocked with `403`, the
  c-icap "MALWARE FOUND" page, and the body was not delivered.
- **Transparent HTTPS (first time).**
  - `https-clean-inspected` passed: `200` with the expected body, behind a leaf for
    `origin.vop-qa.test` issued by "vOPNsense Inspection CA 1".
  - `https-issuer-is-inspection-ca` passed.
  - `https-eicar-inspected` passed: `403` "MALWARE FOUND", body not delivered.
  - The QA origin CA was trusted for these checks on the QA guest only (`qa-origin-trust-transcript.log`).
- **Explicit proxy.** `explicit-proxy-https-inspected` returned `200` through `192.168.1.1:3128`
  with the inspection CA. `explicit-proxy-from-client` passed.
- **CONNECT inside a bump.** `connect-inside-bump-refused` passed. A CONNECT sent through the
  bumped `198.51.100.1:443` tunnel got `403` with `X-Vop-Reason: uninspectable`.
- **Live include checks.** `squid-connect-marks` found the marks and the `bump_nobumpsites` line
  in the live include. `probe-origin-listener` found guestd listening on `192.168.1.1:443`.
  `probe-origin-ca` shows `CN=vOPNsense Probe Origin CA` with critical name constraints
  `DNS:enroll-probe.vopnsense.internal`.
- **clamd.** It runs with main 63, daily 28212 and bytecode 339 ("Verification OK").
  - `clamd-tcp-loopback` passed: the composed clamd.conf has `TCPSocket 3310` and
    `TCPAddr 127.0.0.1`, and sockstat shows only `127.0.0.1:3310`.
  - `clamconf` shows StreamMaxLength 67108864, MaxScanTime 120000, MaxEmbeddedPE 41943040 and
    AlertExceedsMax yes.
  - `clamdscan` reports `Eicar-Test-Signature FOUND`.
- **Suricata.** Both instances run. The payload instance loaded the ET Open set, the icapd replay
  reached it on `tap0`, and the ET alert sid 2034567 was attributed in `icapd.events`. The IDS
  policy push succeeded.
- **guestd `/v1/health`.** All services run at steady state: squid, c_icap, clamd, freshclam,
  suricata_network, suricata_payload, icapd, unbound, dhcp and pf.
- **Controller.** There are no alarms. `ca_identity` is verified (generation 1), and every
  operation succeeded.

**Review findings addressed** (each code change has a test):

| Finding | Fix | Test |
|---|---|---|
| CONNECT exemption also skipped a CONNECT inside bumped TLS | `adaptation_meta` marks (above), `txn::connect_setup`, REQMOD step 0 in `engine.rs` | `connect_setup_marks_follow_the_include`, e2e `connect_setup_passes_and_connect_inside_a_bump_is_refused`, golden `check_squid_semantics`, live `connect-inside-bump-refused` |
| ssl_bump order: SNI exclusions ineffective, no probe origin | `bump_nobumpsites` append; guestd probe origin; second Squid cafile | proxy golden and `squid_conf` tests, `probe_origin` unit tests, live enrollment |
| `policy_push_pending` lived only in memory and was cleared on submit | `PushMarker` persisted as `ids_policy_pushed`, marked only when the operation succeeded | `an_unsucceeded_policy_push_is_retried_by_the_next_sync` (real first-attempt failure through `fail_once`) |
| guestd lease fallback included MGMT and trunk | `leases::protected_interfaces`: enabled, described, static, not WAN, not the management subnet | `leases_take_their_network_from_config_xml_without_network_entries` (MGMT, trunk, disabled and DHCP interfaces) |
| clamav `enabletcp=1` | kept; the composed clamd.conf pins `TCPAddr 127.0.0.1` | `compose_pins_the_tcp_listener_to_loopback`, live `clamd-tcp-loopback` |
| SuricataRules key-marker exemption too broad | marker allowed only inside a quoted `content:`/`pcre:` value; base64 runs over 200 are rejected | 4 new `guest.rs` tests |
| Misplaced rustdoc in `config_security/sys/mod.rs` | moved | build |
| Stray `.profraw` files | deleted | none (`.gitignore` is outside this item's editable paths) |
| AT-15 wording | row reworded in the run-8 table | none |

**Deviations and remaining items.**

- **Probe origin location.** The probe origin listens on gateway port 443, not on
  `127.0.0.2:8444` with a `cache_peer` as design 15.5 describes. The design document needs an
  update.
- **c-icap configuration.** The vOPNsense c-icap configuration (`virus_scan.conf` renderer) is
  still not delivered.
  - The block answer is the os-c-icap "MALWARE FOUND" page, and the scanner is os-c-icap's
    `virus_scan` with `mode=simple` against clamd on `127.0.0.1:3310`.
  - Its `MaxObjectSize 65M` equals the designed value.
  - Delivering the vOPNsense configuration needs a c-icap overlay similar to the clamd one.
  - Keeping `enabletcp=1` is a deviation from design 17.1, which requires the Unix socket. The
    listener is loopback-only.
- **SNI exclusions.** They were rendered and loaded (`squid -k parse` clean). Splicing an
  excluded domain was not exercised from the client.
- **Not changed by this run.** The network Suricata rule directory (`ids_rules.files: 1`), the
  `max_recursion` off-by-one, the `opnsense_version` granularity and the lack of NDP
  observations remain as described in the run-8 section.

**FG/AT changes against the run-8 table.**

| Item | Status | Evidence / reason |
|---|---|---|
| FG-04 | Validated (partly) | transparent and explicit HTTPS inspection, enrollment and HTTPS AV blocking over IPv4; SNI exclusion splice and IPv6 not exercised |
| AT-12 | Not exercised | HTTPS decryption works now; the AT-12 scenario itself was not run |
| AT-13 | Validated (partly) | explicit HTTP/HTTPS and transparent IPv4 HTTP/HTTPS interception; IPv6 not exercised |
| AT-14 | Validated (partly) | bumped leaf issued by the inspection CA; exclusions not exercised from the client |
| AT-15 | Validated (partly) | EICAR blocked and clean file delivered over HTTP and over intercepted HTTPS (IPv4) |
| AT-36 | Validated (partly) | pre-enrollment direct, probe, `verify_code`, Active, tables pushed, then interception |
| AT-37 | Validated (partly) | as in run 8, plus a CONNECT inside a bump is refused |

All other FG/AT rows are unchanged from the run-8 table: FG-01–03, FG-05–08, AT-01–11, AT-16–35
and AT-38–39.

**Gates for this item.** Crate-scoped `cargo test --locked`, `cargo clippy --all-targets -- -D
warnings` and `cargo fmt --check` all pass:

| Crate | Tests | Line coverage of its own sources (`cargo llvm-cov`) |
|---|---|---|
| vop-contracts | 274 | 99.1 % |
| vop-proxy | 70 | 99.5 % |
| vop-icapd | 131 | 95.3 % |
| vop-guestd | 172 | 97.8 % |
| vopnsensed | 383 | 94.1 % |
| vop-live-vm (driver) | 11 (+1 ignored offline probe) | not measured (dev harness) |

`shellcheck -x scripts/dev/live-vm/*.sh` is clean.

## Final live qualification (stage 6)

This is a developer live run with `scripts/dev/live-vm`, not an authorized `vop-qual` run, and
the formal gate table does not change. "Validated" means positive live evidence on the isolated
QA VMs for the parts named. It does not mean that the gate or test passed.

**Setup.** The complete current tree ran as
`VOP_QA_CONTENT=1 VOP_QA_CLIENT=1 VOP_QA_CONTROLLER=vm scripts/dev/live-vm/run.sh --keep`. The
qualifying run is run 11 (2026-12-15); runs 5–10 found and verified the fixes below.

- **Guest.** OPNsense 26.7 nano, updated offline to 26.7.11p1 on FreeBSD 15.1-RELEASE-p1.
  - The plugins were os-squid 1.5_1 (squid 7.7_1), os-c-icap 1.9 (c-icap 0.6.6), os-clamav
    1.8.1 (clamav 1.5.5) and Suricata 8.0.8.
  - 2 vCPU and 8 GiB, the product minimum (`VM_MIN_MEMORY`). The QA runs used 4 GiB before, and
    the network Suricata was killed for lack of memory during its rule reload.
- **Content.** ClamAV main 63, daily 28212 and bytecode 339 ("Verification OK"), and ET Open
  for Suricata 8, all from the verified host cache.
- **LAN client.** The Ubuntu QA client VM, plus an unenrolled second client: a macvlan in a
  network namespace with MAC `52:54:00:51:00:99`, `192.168.1.60` and `fd51:c0de:1::60`.
- **Addressing.**
  - IPv6 ULA prefixes: LAN `fd51:c0de:1::/64` (gateway `::1`, SLAAC and DHCPv6 from dnsmasq);
    WAN `fd51:c0de:100::/64` (appliance `::10`).
  - The QA origin answers on `198.51.100.1` and `fd51:c0de:100::1`, inside the client's
    origin namespace, and reports the peer address it sees (`X-Vop-Origin-Peer`).
- **Controller-VM mode (harness).** On this host, ufw's default input policy drops every
  inbound connection on the management bridge, and the harness never changes the host
  firewall. The QA driver (the real `vopnsensed` library) therefore runs inside the QA client
  VM:
  - the client VM owns `10.255.253.1` on `vop-qa-mgmt`, a network without a host address;
  - the host fills the package cache first (`vop-live-vm preflight`) and stages the extracted
    package catalogue;
  - the console is reached through the host's SSH session, and the evidence is copied back.

  The ufw finding is a product open item (operations guide, "Known open items": host firewall
  on the management bridge).
- **Isolation.** Every `vop-qa-*` network is isolated (no `<forward>`, no bridge to a physical
  NIC), the guests have no Internet access, and only one QA VM set existed at a time.

**Evidence retained.** Run 11 was followed by `teardown.sh` without `--keep-state`, which
deleted `~/.cache/vopnsense-dev/vop-qa` including its `evidence/` directory. Run 11's
`activation-checks.json`, `client-checks.json` and health snapshots therefore no longer exist.
What remains, on the developer host only (not in the repository), in
`~/.cache/vopnsense-dev/qa-evidence/2026-12-15-stage6/`:

- `run11-console.log`: run 11's console output (driver, client and apply progress);
- `run9/` and `run10/`: the full evidence directories of this stage's runs 9 and 10 (the same
  code for every check cited below, except the fixes of runs 9 and 10 listed in the bug table).
  Run 10's apply failed at its verify step (bug table), so its payload-IDS and proxy checks
  failed as a consequence; only its observations that do not depend on the apply's success
  are cited.

Each result below names its source: **[R11 log]** is printed in run 11's console log,
**[R11 pass]** is an expect-check whose output was not retained but which run 11 passed (the
log ends with "all activation checks passed" and exit status 0; every expect-check must match
for that), and **[R9]**/**[R10]** is read from the kept evidence of that run.

**Run 11 results [R11 log].**

- every apply step of `config.apply` was `Done`, then `ids.policy`, `clients.authorize`,
  `clients.probe_arm` and the table push succeeded;
- "all activation checks passed" (the activation-check `failures` list is empty);
- the 24 client checks printed in the log passed, and the trust probe, the IPv6 client
  address and the NDP learning of `fd51:c0de:1::12b3` were reported as completed;
- the run ended with "steady state reached" and exit status 0. The controller's alarm list
  was not retained (`controller-state-steady.json`). Run 9's steady state had only the
  `cache-admission-stopped` warning that the harness fix of the bug table addresses [R9], and
  run 10's activation snapshot had no alarm [R10].

The details:

- **c-icap overlay.**
  - rc.d honours `c_icap_flags`: `cicap-overlay-args` [R11 pass] expects the composed
    `/usr/local/vopnsense/etc/c-icap/c-icap.conf` in c-icap's argument list; runs 9 and 10
    show `c-icap -f /usr/local/vopnsense/etc/c-icap/c-icap.conf` [R9, R10].
  - The composed `virus_scan.conf` holds `clamd_mod.ClamdHost 127.0.0.1` and `ClamdPort 3310`
    [R9, R10].
  - `cicap-user-clamd` (`PONG` for the `c_icap` user) and `cicap-scan-errors` (no
    `clamd_scan` errors) [R11 pass; R9, R10].
  - guestd health reports c_icap running: "c-icap blocked the EICAR test file with the
    vOPNsense block page (signature "Eicar-Test-Signature"; transaction reference shown)"
    [R9, R10].
  - EICAR got the vOPNsense block page with `X-Vop-Txid` filled, over every path [R11 log]:

    | Check | Path | Transaction reference |
    |---|---|---|
    | `block-page-http` | HTTP | `192.168.1.50-48698-77` |
    | `block-page-https` | intercepted HTTPS | `192.168.1.50-58654-103` |
    | `block-page-https6` | intercepted IPv6 HTTPS | `fd51:c0de:1::12b3-52220-165` |
- **clamd.**
  - `clamd-tcp-loopback` [R11 pass]: the only listener is `127.0.0.1:3310` [R9, R10]. The
    Unix socket is present too, mode `srw-rw-rw-` owner `clamav:clamav` [R9, R10].
  - `clamconf` shows the approved limits [R9, R10]. `clamdscan` reports
    `Eicar-Test-Signature FOUND` [R9, R10].
- **`/v1/limits`.** `mismatches: []`, with `max_recursion` 16 configured and observed [R9,
  R10]. The driver records `/v1/limits` without failing on a mismatch, so run 11 is not
  evidence for it.
- **Network Suricata.** It runs at 8 GiB with the ET set: 38 installed files (37 besides
  `OPNsense.rules`) and 44276 active rules. guestd health reports "44276 rules in 37 files",
  and `GET /v1/ids/rules` returns 38 [R9, R10].
  - Load log: OPNsense syslog format in `/var/log/suricata/suricata_<YYYYMMDD>.log`. Run 10
    [R10], one process (pid 74894): `<172>1 2026-12-15T19:12:16+00:00 vopnsense.home.arpa
    suricata 74894 - [meta sequenceId="3"] [100504] <Warning> -- 1 rule files specified, but
    no rules were loaded!`, then `<Notice> -- rule reload starting` (19:12:22) and `<Notice>
    -- rule reload complete` (19:12:33).
  - `latest.log` does not exist until OPNsense first rotates its logs [R9, R10]. guestd now
    falls back to the dated file (below).
- **Guest version.** guestd health reports `opnsense_version` `26.7.11p1` [R9, R10], the
  `opnsense-version -v` form, not the package's `26.7.11_1`; run 11's bootstrap updated the
  guest to `opnsense-26.7.11p1` [R11 log]. `compat::series` maps it to 26.7, and the `26.7`
  record covers it (`opnsense_version_matches`, unit-tested with the live string). No
  compatibility alarm was raised [R9, R10].
- **IPv6.**
  - The client got DHCPv6 `fd51:c0de:1::12b3/128` and SLAAC
    `fd51:c0de:1:0:5054:ff:fe51:50/64` [R11 log].
  - The controller learned `fd51:c0de:1::12b3` from guestd's NDP observations
    (`ndp-learned-enrolled6`) and later `fd51:c0de:1::77` [R11 log]. The guest's
    `ndp-events.ndjson` record format, `{"network":"LAN","address":...,"mac":
    "52:54:00:51:00:50","seen_at":...}`, is from run 10 [R10]; run 9 read the wrong path (bug
    table).
  - Interception, through rdr to the gateway `fd51:c0de:1::1` port 3129/3130, where Squid
    listens (include listeners `http_port [fd51:c0de:1::1]:3129 intercept` and `https_port
    [fd51:c0de:1::1]:3130 ...` in `squid -k parse` [R10]) [R11 log]:
    - `http6-clean-intercepted`: the origin saw peer `fd51:c0de:100::10`, the appliance;
    - `https6-clean-inspected`: the leaf was issued by "vOPNsense Inspection CA 1";
    - `https6-eicar-inspected`: `403`;
    - `block-page-https6`: passed.
  - The trust probe completed over IPv6 and the client became Active with both addresses
    `[192.168.1.50, fd51:c0de:1::12b3]` [R11 log]; the probe answer naming the IPv6 client
    (`"client":"fd51:c0de:1::1742"`, connected to `[fd51:c0de:1::1]:443`) is from run 9 [R9].
- **PRX-003/007** [R11 log].
  - A new IPv4 address of the enrolled client (`192.168.1.77`), over HTTP and HTTPS, and a new
    IPv6 address (`fd51:c0de:1::77`) were refused at once (`VOP_REFUSED`, TCP reset), never
    routed directly.
  - After NDP learning and the next table push, `fd51:c0de:1::77` was intercepted
    (`prx-new-ipv6-learned-intercepted`, peer `fd51:c0de:100::10`).
  - The unenrolled client went direct over IPv4 HTTP and HTTPS (origin CA leaf) and over IPv6
    HTTP (origin peer `fd51:c0de:1::60`).
- **SNI exclusion** [R11 log].
  - `sni-excluded-spliced`: `noinspect.vop-qa.test` presented the origin's own certificate
    ("vOPNsense QA origin CA"), and `sni-excluded-content` returned `200`.
  - `origin.vop-qa.test` on the same address was bumped (issuer "vOPNsense Inspection CA 1").
  - `connect-inside-bump-refused`: `403`, `X-Vop-Reason: uninspectable`.
- **Unchanged from the stage-5 run-9 section** ("Final live qualification: review follow-up
  (2026-12-15, stage 5, run 9)"). These passed again:
  - enrollment (`verify_code` → Active, tables pushed) [R11 log]; the kill of the client's
    states is not visible in the retained evidence of this stage;
  - transparent HTTP and HTTPS over IPv4 with clean and EICAR files [R11 log];
  - the explicit proxy [R11 log];
  - the probe origin and its CA (the trust probe completed through it) [R11 log];
  - the payload Suricata with the icapd replay (ET sid 2034567 attributed in the icapd
    events) [R9; the run-11 expect-checks on it passed, R11 pass];
  - every guestd health service running at steady state [R9; run 11's snapshot was not
    retained].
- **Unbound** [R9, checked by hand on the kept run-9 guest, not in run 11]. The per-network
  `view:` include is loaded on 26.7, and `enroll-probe.vopnsense.internal AAAA` resolves to
  `fd51:c0de:1::1` from the LAN.

**Bugs found live and fixed** (each with a test; crate gates below):

| Run | Live symptom | Root cause | Fix | Test |
|---|---|---|---|---|
| 5 | Apply rolled back. The c-icap self-check got ICAP 500 even after the clamd wait and restart. c-icap logged "No file descriptor received". | c-icap-modules 0.5.7 `clamd_mod` uses `zFILDES` (descriptor passing) on a Unix socket, and clamd 1.5.5 on FreeBSD 15 rejects it. Over TCP, `clamd_mod` sends the path. | `clamd_mod` on loopback TCP `127.0.0.1:3310`: `clamd_mod.conf.tera`; vop-malware `CicapSettings::clamd_host`/`clamd_port` and `ClamdSettings::tcp_*` (loopback only); `<enabletcp>1`; guestd's composed `clamd.conf` sets `TCPAddr 127.0.0.1` | cicap_conf/clamd_conf golden and validation tests, guestd `cicap_overlay` tests, live `clamd-tcp-loopback`, `cicap-user-clamd`, `cicap-scan-errors` |
| 5 | `/v1/limits` mismatch: "limit exceeded at 16 recursion levels (15 gzip layers)" | Measured with `clamdscan` and unique payloads: with MaxRecursion N, N − 2 gzip layers (N − 1 levels) scan clean and N − 1 layers exceed. Fixtures with identical inner layers hit clamd's scan cache. | `limits::recursion_allows` = levels < N; probe plan and icapd probe depths shifted by one; icapd probe payloads carry a nonce | `recursion_boundary_counts_the_scanned_object_as_level_one`, `recursion_boundary_is_n_minus_one_levels_allowed_n_exceeded`, nonce uniqueness, icapd e2e fixtures |
| 5 | Catalogue check: "packagesite.pkg could not be extracted" | The client VM has no zstd | `run.sh` stages the extracted catalogue from the host cache; `verify.rs` uses it | driver build, live `package catalogue signature` |
| 5 | `squid-parse-clean` failed | os-squid's `localnet` warning with a ULA LAN ("covered by fc00::/7") | the harness filter ignores that warning | live check |
| 6 | `clamd-unix-socket` false negative | sockstat truncates the socket path | the check greps the prefix | live check |
| 6 | Network Suricata killed during its rule reload | 4 GiB QA guest (OOM) | QA guest at `VM_MIN_MEMORY` (8 GiB) | live run |
| 6 | No IPv6 addresses on WAN or LAN, no RA or NDP learning | The 26.7 migration `SET1_0_0` sets `disableipv6` = 1 when `system/ipv6allow` is absent; the initial document lacked it | `config_xml::document` writes `ipv6allow` = 1 | `golden_full_document` asserts it |
| 6 | `connect-inside-bump-refused` timed out | `ssl::server_name` also matched the origin certificate's SAN (`noinspect.vop-qa.test`), so a CONNECT inside a bump got the splice mark and was tunnelled | `acl vop_noinspect_sni ssl::server_name --client-requested` | proxy golden test; live check passed (`403 uninspectable`) |
| 7 | IPv6 HTTP and HTTPS of the enrolled client timed out | FreeBSD drops packets that pf translated to `::1` when they arrived on vtnet1 ("39 packets that violated scope rules"); the rdr counted packets, but no state was created | `Ipv6InterceptForm::RdrGateway` (default): rdr and pass to the network's IPv6 gateway address; the include adds `http_port [gw6]:3129 intercept` and `https_port [gw6]:3130 intercept ssl-bump`; `check_invariants` binds each pass to an rdr target | `rdr_gateway_form_targets_each_networks_ipv6_gateway`, `ipv6_gateway_listeners_follow_the_ipv6_gateways_only`, golden `interception_rdr_gateway`, live IPv6 checks |
| 8 | Apply failed at guest-files: `squid -k parse`: "unable to load certificate file '/var/squid/ssl/ca.pem'" | os-squid generates its bump CA only at proxy start, after the first include delivery | guestd keeps the files and skips the reconfigure when the only parse errors are a missing `[trust] squid_ca_files` CA; the following proxy start loads them and runs the effective-config check | `a_missing_os_squid_bump_ca_defers_the_squid_reload_to_the_proxy_start`, `bump_ca_errors_still_fail_when_the_ca_exists_or_with_other_errors`, `only_bump_ca_missing_cases` |
| 9 | Network IDS load check inert | `[ids] load_log` `/var/log/suricata/latest.log` does not exist until OPNsense's first log rotation. Once it appeared, the first start's "no rules were loaded" would have counted, because a live reload logs only "rule reload complete". | `resolve_load_log` falls back to the newest `suricata_<date>.log`; `parse_load_log` decides a completed reload by its own span (review follow-up below) | `the_load_log_falls_back_to_the_dated_file_while_latest_log_is_missing`, extended `parse_load_log` cases with the live lines |
| 9 | Controller warning `cache-admission-stopped` | 16 GiB disk of the controller VM (harness) | client disk 32 GiB in controller-VM mode | run 11 reached steady state; its alarm list was not retained |
| 9 | `ndp-events` check read the wrong file | guestd logs to `/var/log/vopnsense/guestd/` | check path corrected | live check |
| 10 | Apply verify failed: "network Suricata loaded no rules" | The verification ran 1 s before Suricata logged "rule reload starting" for guestd's own `configctl ids reload` | after guestd requests a reload or update, the older load line does not count until the outcome is logged or 180 s pass (`RELOAD_GRACE`) | `a_requested_reload_hides_the_stale_load_line_until_its_outcome_is_logged`, `a_reload_outcome_in_a_rotated_log_ends_the_wait` |

Earlier fixes of this item, for runs 1–4 and the bring-up: the cache include is named only
when it is rendered; c-icap start waits up to 180 s for clamd and restarts once; the
controller-VM mode, preflight and IPv6 origin in the harness.

**FG/AT changes against the stage-5 run-9 table.**

| Item | Status | Evidence / reason |
|---|---|---|
| FG-02 | Validated (partly) | as before, plus dual-stack ULA LAN and WAN with SLAAC/DHCPv6, RA and NDP learning; no VLAN, PPPoE or delegated prefix |
| FG-04 | Validated (partly) | transparent and explicit HTTP/HTTPS inspection over IPv4 and IPv6, enrollment (also over IPv6), SNI exclusion splice, transaction id on c-icap block pages, recursion limit; c-icap tail holding, size-limit inclusiveness and Suricata latency not measured |
| AT-11 | Validated (partly) | network IDS with the full ET set (44276 rules) and payload IDS in alert mode; IPS drop not tested |
| AT-13 | Validated (partly) | explicit and transparent HTTP/HTTPS over IPv4 and IPv6 |
| AT-14 | Validated (partly) | bumped leaf from the inspection CA; an approved exclusion spliced with the origin certificate while other names on the same address were bumped |
| AT-15 | Validated (partly) | EICAR blocked with the vOPNsense block page over HTTP and intercepted HTTPS (IPv4 and IPv6); bytes released before a detection not measured |
| AT-16 | Validated (partly) | `/v1/limits` without mismatches, `clamconf` limits |
| AT-36 | Validated (partly) | as before, plus the probe over IPv6 and both addresses Active |
| AT-37 | Validated (partly) | unenrolled client direct over IPv4 and IPv6; new addresses of an enrolled client refused, then intercepted once learned |

All other FG/AT rows are unchanged from the stage-5 tables.

**Deviations recorded in design 0.3:**

- c-icap → clamd over loopback TCP instead of the Unix socket;
- the measured `MaxRecursion` boundary;
- `ipv6allow`;
- IPv6 rdr to the network gateway;
- `--client-requested` SNI exclusions;
- the Suricata load-log handling.

**Still open:**

- the host firewall on the management bridge (above);
- ~~a patch-level qualification record keyed `26.7.11_1` would not match the reported
  `26.7.11p1`~~ resolved after run 11 by the stage 6 closeout (both spellings match;
  design 0.3 "Guest OPNsense version"; tested, not yet run live);
- FG-02: VLAN, PPPoE and delegated-prefix networking were not exercised;
- IPS (drop) mode was not exercised (AT-11 alert mode only);
- the include's IPv6 gateway listeners after a guest reboot or an IPv6 address change were not
  exercised;
- clamd command access for every local guest process (accepted risk, design 0.3);
- the items in the operations guide, "Known open items".

**Teardown.** After the last run, `teardown.sh` removed both domains, all networks, the pool
and its volumes. `virsh list --all`, `net-list --all` and `pool-list --all` show no
`vop-qa-*` object.

**Gates for this item.** Crate-scoped `cargo test --locked`, `cargo clippy --all-targets -- -D
warnings` and `cargo fmt --check` pass:

| Crate | Tests | Line coverage of its own sources (`cargo llvm-cov`) |
|---|---|---|
| vop-guestd | 229 | 96.8 % |
| vop-proxy | 76 | 99.4 % |
| vop-icapd | 136 | 94.6 % |
| vop-malware | 71 | 99.4 % |
| vop-opnsense | 154 (+1 ignored) | 97.6 % |
| vopnsensed | 410 | 92.4 % |
| vop-live-vm (driver) | 13 (+1 ignored offline probe) | not measured (dev harness) |

`shellcheck -x scripts/dev/live-vm/*.sh` is clean.

### Review follow-up (stage 6 final live qualification)

An independent review of this section's code fixes and documentation found the issues below.
Each was checked against the code and the kept evidence; no VM was started.

| Finding | Verdict | Change |
|---|---|---|
| `parse_load_log` returned "unknown" for every completed reload, so a reload that loaded no rule (Warning "N rule files specified, but no rules were loaded!" inside the reload, as run 10 logged at the first start) was not a fault | confirmed | a completed reload is decided by its own span back to `rule reload starting`: the Warning there gives 0 (a fault), an Info count gives that count, neither gives unknown; a `rule reload failed` span is skipped (the previous rule set stays); lines of another Suricata process id than the newest RFC 5424 record's do not count, so a restart that logged no count is unknown rather than the old process's outcome. Tests: `parsers` (live syslog lines of a zero-rule reload give `Some(0)` and the fault; failed reload; restart; `syslog_pid`) |
| a reload request whose `configctl ids reload|update` failed still hid the last load line for `RELOAD_GRACE` (180 s) | confirmed | the pending reload is forgotten when `configctl` fails or answers not-ok (`reload_not_started`). Test: `a_requested_reload_hides_the_stale_load_line_until_its_outcome_is_logged` with a failing runner for both actions |
| the property tests did not cover the default `RdrGateway` form | confirmed | `non_enrolled_never_intercepted` draws all three forms and topologies where each network may have a static IPv6 gateway; it asserts `check_invariants`, that every IPv6 rdr and pass of a network targets that network's gateway (`::1` without one, or with the loopback forms) and that every pass names an rdr target of its own table |
| design 15.1, 15.2 and 15.5 still showed superseded rules; row 0.3 "Squid ports" called the rest an explicit + 1 sketch | confirmed | 15.1 is an excerpt of the implemented include; 15.2 shows the implemented rules and records FG-04 as resolved (`RdrGateway`); 15.5 describes the gateway:443 probe origin; the row and the 0.3 introduction were corrected |
| the c-icap row claimed the TCP listener was no wider than the Unix socket's mode, while `clamd.conf` keeps `LocalSocketMode 660` / `LocalSocketGroup clamav` | partly refuted | the 660/`clamav` lines are in vop-malware's own `clamd.conf` renderer; the 26.7 guest runs os-clamav's rendered file (composed by guestd), which sets neither, and the socket was `srw-rw-rw-` [R9, R10]. So TCP does not widen access on 26.7, but every local process can send clamd commands (`SHUTDOWN`, `RELOAD`, `SCAN`) either way: recorded as an accepted risk (design 0.3, operations guide) |
| "Known open items" lacked FG-02 networking, IPS drop mode and the patch-level record format; the delegated-prefix entry said "refused"; `compat.rs` named `26.7.11_1` as the reported form | confirmed | added; "dropped (connections time out)"; the `opnsense_version_matches` doc names `26.7.11p1` and the string comparison |
| run-11 evidence cited in this section no longer exists; bug table out of order; Unbound result from run 9 | confirmed | provenance per result above (run-11 console log, expect-checks run 11 passed, kept run-9/10 evidence, archived on the developer host); table sorted by run |
| the gateway listeners make Squid's start depend on a bindable IPv6 gateway address; their TLS options are only a partial copy of os-squid's listener | partly confirmed | TLS options: identical to os-squid's sslbump listener in runs 9 and 10 [R10]; guestd's effective-configuration check now compares the two option sets after every proxy start or reload and fails the action closed on a difference (`EffectiveSquidIssue::Ipv6TlsListenerMismatch`, test `ipv6_gateway_tls_listener_matches_os_squid_sslbump_listener`). Bind at start: FreeBSD refuses an absent or tentative address; a reboot or address change was **not exercised** and Squid 7.7's reaction is not verified; recorded as open (design 15.1, operations guide) with an informational live check `squid-ports-gw6` for the next run |


**Gates of the follow-up.** Crate-scoped `cargo test --locked`, `cargo clippy --all-targets -- -D
warnings` and `cargo fmt --check` pass for the changed crates:

| Crate | Tests | Line coverage of its own sources (`cargo llvm-cov`) |
|---|---|---|
| vop-guestd | 229 | 97.9 % |
| vop-proxy | 77 | 99.4 % |
| vop-opnsense (doc comment only) | 154 (+1 ignored) | not re-measured |

The vop-live-vm driver's `the_activation_checks_fit_the_console` test parses the extended
`activation-checks.txt`.
