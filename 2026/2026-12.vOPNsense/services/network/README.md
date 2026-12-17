<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 4257c8f3-9ade-48c5-a1de-8cfbdbcfd616 -->
# services/network — `vop-network`

Routed network services of the vOPNsense host (design 12.1–12.5, 13.3):
pure renderers and planners for the host topology, the nftables tables,
the base OPNsense firewall policy, the management proposal, capture and
restore, and the fail-open fallback profile.

**Requirements:** NET-001–NET-010, FAIL-003, FAIL-004 (FAIL-005 timing is
measured by `vop-recovery`/`vop-qual`).

Nothing in this crate changes the host. Renderers return
`RenderedFile { rel_path, install_path, mode, content }` values (with
`sha256()`), `NftTable { family, name, ruleset }` values that already pass
`vop_contracts::privileged::validate_ruleset`, and typed step lists. The
privileged helper (`vopnsense-privileged`) installs and executes them. The
only side effect, storing fallback profiles under the runtime root, is
behind `sys::ProfileStore` (`FsProfileStore`, `MemProfileStore` fake).

## Integration order (controller)

1. **Roles and validation** (NET-002, NET-009)
   - `validate::resolve_roles(&cfg, &inventory.nics) -> RoleResolution`:
     exact match on PCI path **and** permanent MAC. `RoleState::Missing`
     means no substitution: mark `failed_capabilities()` (`Wan`; a
     missing LAN fails `Routing4`/`Routing6`) as `Failed` and raise a
     critical alarm. `host_nics()` returns the current kernel names
     (`HostNics`) when both roles are present.
   - `validate::validate_network(&cfg, &inventory.nics) -> Vec<ValidationIssue>`:
     add to `cfg.validate()`. It covers Wi-Fi, reserved names, role
     conflicts, host connectivity that activation will remove (warning),
     management overlap with discovered addresses, IPv6 port forwards
     that would need NAT66, and fail-open DNS disclosures. For a present
     role NIC it also warns (HW-05) when a non-vOPNsense systemd-networkd
     `.network` file (`NicInfo::networkd_file`) sorts before
     `00-vopnsense-port-<nic>.network`
     (`vop_contracts::privileged::NETWORKD_PORT_PREFIX`, the helper's
     prefix) and so would configure the NIC first, when the NIC is a port
     of another bridge or bond (`master`), and when NetworkManager has an
     active connection on it that is not only observed (`nm_state` without
     `externally`). The controller shows the warnings on draft validation
     without changing validity.
2. **Management proposal** (NET-009):
   `mgmt::propose(&cfg, &MgmtDiscovery { routes, addresses }, machine_id)`
   returns the API type `MgmtProposal { proposal: Option<MgmtCfg>, rejected }`
   (first non-overlapping /30 of `MGMT_CANDIDATES` plus a ULA /64).
   `mgmt::check_current` re-checks an approved configuration.
3. **Capture before change** (NET-010):
   `capture::capture_plan(runtime_root, now, "pre-activation") -> CapturePlan`
   lists the directories, fixed-argv dumps and sysctls that
   `PrivOp::CaptureHostNetwork` copies. The directory list is
   `vop_contracts::privileged::HOST_NETWORK_CAPTURE_DIRS`, the same list
   the helper's capture sources are built from (`/etc/netplan`, the
   NetworkManager `system-connections` and `conf.d`, `/etc/systemd/network`;
   tests in both crates pin it). The command outputs are named by
   `HOST_NETWORK_CAPTURE_OUTPUTS` (`ip-addr.json`, `ip-link.json`,
   `ip-route4.json`, `ip-route6.json`, `nft-ruleset.nft`), paired with the
   fixed argv the helper runs, and the sysctls go into
   `HOST_NETWORK_CAPTURE_MANIFEST` (`manifest.json`). `CapturePlan::summary(now)`
   gives the `HostCapture` API record: the directories, the outputs and
   `manifest.json`, which is what the helper writes
   (`capture_summary_names_what_the_helper_writes`). The controller records
   the ID confirmed by the helper in `lifecycle.json` before activation
   changes the bridges or a later Apply changes host topology. The first
   retained entry stays the default for manual recovery. The root-only
   backups live under `<runtime-root>/host-capture/<id>/`.
4. **Host topology** (design 12.1):
   - `HostTopology::from_config(&cfg, &nics)?` then `.render()? -> TopologyFiles`
     (`90-vopnsense-*` networkd files plus the NetworkManager drop-in).
     `.to_spec(wan_mac)` gives the `HostTopologySpec` for
     `PrivOp::ApplyHostTopology`, **with** `wan_identity`/`lan_identity`
     (PCI path + permanent MAC). Physical ports are always matched by
     stable identity (`Path=pci-…` + `PermanentMACAddress=`); rendering a
     port without a known identity fails (NET-002: no name-only match, no
     substitution). `HostTopology::from_spec(&spec)?` rebuilds the topology
     from a spec and refuses one without identities. The helper verifies
     the identities against the live NICs (udev `ID_PATH`, `ip -j link`
     permanent MAC) before writing, and adds `Path=`/`PermanentMACAddress=`
     to its own port files' `[Match]` (next to `Name=`).
   - `sysctl::topology_sysctls()` (bridge netfilter off) lists the keys;
     the helper's `ApplyHostTopology` writes them itself when
     `br_netfilter` is loaded, so the controller does not send them.
   - nftables: `nft::boot_guard_on(&nics)` and `nft::route_guard()` before
     the VM starts, `nft::bridge_table(&nics, probe_port)`, and
     `nft::boot_guard_off()` once the VM links are up. Use
     `NftTable::priv_op()` for each. The route guard
     `inet vopnsense_failclosed` (forward hook, priority -200) drops
     every routed packet entering or leaving `br-wan`, `br-lan`,
     `br-wan.*`, `br-lan.*` (VLAN devices), `vop-ppp0` and `vopmgmt0`. It
     stays loaded in normal operation, so the host does not route even when
     `ip_forward` and the per-bridge `forwarding` read 1 (libvirt's NAT
     network sets them). It relies on bridge netfilter being off: with
     `bridge-nf-call-*=1` it would drop bridged traffic too.
     `nft::route_guard_off()` removes it.
5. **Guest firewall** (NET-007, design 12.4; static-route destinations
   of a network get their own default pass, are isolated from the other
   networks, are covered by exceptions and, inside RFC 1918, are NATed):
   `firewall::base_policy(&cfg, &InterfaceMap::standard(&cfg))? -> pfrules::RuleSet`.
   The result is validated against the contract. Merge it with the proxy and
   recovery rule sets (`RuleSet::merge`) and hand it to `vop-opnsense`.
   `InterfaceMap { wan, mgmt, networks }` maps network names to OPNsense
   keys. The standard map is `wan`; `lan` (untagged); `opt1` (management);
   `opt2..` (VLANs in order). Supply your own map if the guest assigns keys
   differently.
6. **Fail-open profile** (FAIL-004, design 13.3), on every apply and every 60 s:
   `render_fallback_profile(&cfg, &leases, &FallbackContext { nics, guest_wan_mac, guest_lan_mac, probe_port, now })? -> FallbackProfile`.
   Then call `FsProfileStore::new(root).save(&profile)`. This is idempotent;
   the profile is stored at `<root>/fallback/<profile_id>/` (directories
   0700, files with their `RenderedFile.mode`, the store's own
   `bundle.json`/`SHA256SUMS` 0600) and `current` is updated. Each save
   keeps only `current` plus the `KEEP_PREVIOUS` (2) most recent other
   profiles and removes `.tmp-*` crash leftovers.
   - **Layout = the helper's** (`helper_profile`; `vopnsense-privileged`'s
     `fallback_profile` module is authoritative): `profile.json`
     (`HelperProfile`, schema 1: `vm_taps` `vop-wan`/`vop-lan`,
     `bridge_macs`, gateway `addresses`, `announce`, `wan`
     `{mode: dhcp|static|pppoe(user, mtu, nic, service)}`, `sysctls`,
     `networks` `[{iface, name}]` — the helper labels the returned leases
     with these names), `nftables.nft` (`inet vopnsense_fallback`),
     `bridge.nft` / `bridge-restore.nft` (fail-open and normal
     `bridge vopnsense_bridge`), `dnsmasq.conf` (no lease/PID file;
     `resolv-file` only `/run/systemd/resolve/resolv.conf` or
     `/etc/ppp/resolv.conf`), `dnsmasq.leases`,
     `networkd/90-vopnsense-br-{wan,lan}.network.d/50-vopnsense-fallback.conf`
     (drop-ins without `[Match]`; no competing `90-vopnsense-br-*.network`
     files) and `networkd/90-vopnsense-fallback-<dev>.{netdev,network}`
     for `br-<wan|lan>.<vid>` and the PPPoE link `vop-ppp0`. Constants:
     table `vopnsense_fallback`, PPPoE link `vop-ppp0`
     (`vop_contracts::names::FALLBACK_PPP_IFACE`), secret file
     `pppoe.secret` in the profile directory, runtime files in
     `/run/vopnsense-privileged/fallback`. The helper exports the final
     leases to `dnsmasq.leases.final` in the same directory at
     deactivation (`helper_profile::EXPORTED_LEASES_FILE`) and also
     returns them parsed (`PrivOutput::FallbackDeactivated { leases }`).
     The test `helper_profile_directories_match_privileged_fixtures` pins
     these directories in `services/privileged/src/testdata/network-profiles/`,
     which the helper's `tests/network_profiles.rs` activates, verifies
     (`FallbackVerify`, `HostForwardingStatus`) and deactivates through its
     fake executor. (A direct dev-dependency of the helper on this crate
     would change `Cargo.lock`, so the cross test runs on these generated
     fixtures.)
   - `profile_id` = `r<revision>-<manifest hash>`. It changes only when the
     content changes, which `content_differs` also reports.
   - `activate_op()` gives `PrivOp::FallbackActivate { profile_id }`. The
     helper's order is fixed; `activation: Vec<ActivationStep>` describes
     it (capture sysctls, detach taps, load the fallback and bridge
     tables, then remove the route guard (`failclosed.nft` in the
     profile is the guard to load again at deactivation, before the
     fallback table is deleted), set MACs, install the networkd files, reload, announce
     gateways, dnsmasq, WAN (`networkctl reconfigure br-wan` or pppd),
     apply sysctls, verify ≤ 30 s, the verification being the
     controller's job), and `deactivation: Vec<DeactivationStep>`
     describes `FallbackDeactivate`. `RevertSysctls` restores the values
     recorded by `CaptureSysctls`; its `defaults` (0) are only a last
     resort when no value was recorded, so host forwarding that was on
     before stays on.
   - **IPv4 routing in fail-open**: `sysctl::fallback_activation` emits
     `net.ipv4.ip_forward=1` and then `net.ipv4.conf.<if>.forwarding=1`
     for `br-wan`, the WAN link when it differs (`br-wan.<vid>`) and every
     protected host interface (`br-lan`, its VLAN devices). Writing 1 to an
     `ip_forward` that already reads 1 does not reset per-interface values
     that were set to 0. They are captured and reverted like the other keys.
   - **IPv6 routing in fail-open**: the kernel forwards IPv6 received on
     an interface only with `net.ipv6.conf.all.forwarding=1` or the
     per-interface `force_forwarding=1` (kernel ≥ 6.17; Ubuntu 26.04 ships
     7.0). `sysctl::fallback_activation` emits, per IPv6 interface (WAN
     link, `br-wan` under a WAN VLAN, `br-lan`, each protected VLAN device
     with IPv6), `net.ipv6.conf.<if>.forwarding=1` and
     `net.ipv6.conf.<if>.force_forwarding=1`; a PPPoE WAN with IPv6 also
     sets `net.ipv6.conf.all.forwarding=1`, because `vop-ppp0` appears only
     after pppd has connected. Every key is in `CaptureSysctls` and is
     reverted by `RevertSysctls`; the helper maps the dotted VLAN spelling
     (`net.ipv6.conf.br-lan.20.force_forwarding`) to
     `/proc/sys/net/ipv6/conf/br-lan.20/force_forwarding` with
     `vop_contracts::privileged::sysctl_proc_path`.
   - `absent_protections` and `limitations` are the FAIL-004 disclosures
     for the entry event and the GUI.
   - PPPoE: the profile holds only the `SecretRef`. Before
     `FallbackActivate` the controller resolves it and calls
     `ProfileStore::write_pppoe_secret(profile_id, &password)`, which
     writes `pppoe.secret` (0600; 1–256 characters, no control characters,
     `"` or `\`). The helper renders its own root-only pppd options file
     (`ifname vop-ppp0`, `nic-<br-wan|br-wan.vid>`, `rp_pppoe_service`,
     `usepeerdns`, `replacedefaultroute`) in `/run/vopnsense-privileged/fallback`.
7. **Deactivate and restore** (NET-010):
   `capture::restore_plan(capture_id, &topology_files, &nics, disable_autostart)? -> RestorePlan`.
   `RestorePlan::priv_ops()` returns the privileged operations in order.
   The controller uses `capture::restore_ops(capture_id)` to get the host
   operations even if live NIC discovery fails. The helper reads its own
   topology record. The controller verifies the backup with
   `ValidateHostCapture` before stopping the VM and sends
   `FallbackDeactivate` only if a revision has been applied.
   After removing the fallback, bridge and boot guard tables,
   `RestoreHostNetwork` restores saved files, removes appliance overrides
   and bridges, reloads network services, restores sysctls from
   `manifest.json` and removes the persisted boot guard. Route guard
   removal follows successful host recovery. The controller records
   deactivation before issuing `capture::disable_autostart_op()`.
   See the [operator procedure](../../docs/recovery.md#4-deactivate-and-restore)
   for cabling, retained data and retries.

## Modules

| Module | Content |
|---|---|
| `model` | fixed names, all from `vop_contracts::names` (`br-wan`, `br-lan`, VM taps `vop-wan`/`vop-lan`/`vop-mgmt` — the same constants `vop-virtualization`'s `domain_xml` re-exports, never using libvirt's reserved `vnet`/`vif`/`macvtap` prefixes —, `vopmgmt0`, `vop-ppp0`), install paths, `HostNics`, `ProtectedNet` (incl. static-route destinations), `WanIfaces`, NAT sources |
| `networkd` | unit-file model, injection-safe renderer, parser for semantic checks |
| `host_topology`, `nm`, `vlan` | normal topology files |
| `nft` | `vopnsense_bridge`, `vopnsense_boot_guard`, `vopnsense_fallback`, route guard `inet vopnsense_failclosed` |
| `firewall` | base pf policy, `InterfaceMap` |
| `wan`, `lan`, `dnsmasq`, `sysctl` | fallback pieces (WAN identity reuse: client ID, DUID; gateway identity: guest MACs, EUI-64 link-local, same gateway addresses) |
| `fallback_render` | `FallbackProfile` bundle |
| `mgmt`, `validate`, `capture` | planners and checks |
| `rogue_dhcp` | rogue DHCP gate (NET-004, design 12.3): `probe_targets` (networks whose DHCPv4/v6 goes from off to on), `probe_specs` / `results_from` (to and from the privileged helper's `PrivOp::DhcpProbe`, matched by VLAN; the wire types `DhcpFamily`, `DhcpOffer`, `DhcpProbeSpec`, `DhcpProbeOutcome` are re-exported from `vop_contracts::privileged`), `evaluate` (a foreign offer blocks with the critical `rogue-dhcp-server` alarm, a missing or incomplete probe fails closed), `DhcpGateDecision::refusal` (operator message), `PROBE_LISTEN_MS` (5 s). Called by the controller (`areas::lifecycle::rogue_dhcp`) at activation and in every configuration apply that switches DHCP on |
| `sys` | `ProfileStore` adapter |

## Tests

`cargo test -p vop-network` runs the following:

- Unit and semantic tests: generated files are parsed back, and every
  ruleset and rule set is checked against the privileged and pfrules
  contracts.
- A proptest showing that the management proposal never overlaps a
  discovered or configured network.
- Golden tests against `src/testdata/golden/` for a dual-stack
  configuration (WAN DHCPv4 + DHCPv6-PD, untagged LAN, VLANs 20/30, port
  forwards, an inter-VLAN exception), a PPPoE variant (WAN VLAN 7) and a
  static variant. To regenerate the goldens, run with `VOP_UPDATE_GOLDEN=1`
  and review the diff.
- A check that loads every ruleset with the real `nft -c` inside
  `unshare -rn` (a private user and network namespace). It is skipped when
  that is unavailable.
- `dnsmasq --test` on every rendered fallback `dnsmasq.conf`, and a check
  that every `[Section] Key=` of every rendered networkd file is a
  directive known to the installed `systemd-networkd` (looked up in its
  compiled directive table). Both are skipped when the tool is absent.

All templates are inline. The crate includes no files outside `src/`.

## Packaging contract

The helper, not this crate, writes system paths. Its fragments
`packaging/host/vopnsense-privileged.tmpfiles` and
`packaging/host/vopnsense-privileged.sysusers` are the source of truth;
`packaging/systemd` (units, `vopnsense.tmpfiles`, `vopnsense.sysusers`,
written by the packaging owner) must carry them verbatim and reference
the directories from `vopnsense-privileged.service`.
`vopnsense-privileged`'s `packaging_contract_is_met` test checks the
fragments, the tmpfiles/sysusers lines and the unit lines. The exact list:

| Item | Where | Why |
|---|---|---|
| `d /var/lib/vopnsense 0755 root vopnsense -` | `vopnsense.tmpfiles` (fragment `packaging/host/vopnsense-privileged.tmpfiles`) | helper base directory: root-owned, not group/other-writable (helper refuses to start otherwise) |
| `d /var/lib/vopnsense/privileged 0700 root root -` | same | helper state, journal, fallback and topology records |
| `d /var/lib/vopnsense/staged-releases 0750 vopnsense vopnsense -` | same | controller download area (never read by the helper; `InstallRelease` only activates root-installed releases) |
| `d /etc/nftables.d 0755 root root -` | same | persisted boot guard and route guard |
| `u vopnsense - "vOPNsense controller" /var/lib/vopnsense /usr/sbin/nologin` | `vopnsense.sysusers` (fragment `packaging/host/vopnsense-privileged.sysusers`) | controller UID (peer check) and owner of the runtime root and the fallback profiles |
| `RuntimeDirectory=vopnsense-privileged`, `RuntimeDirectoryMode=0700`, `RuntimeDirectoryPreserve=yes` | `vopnsense-privileged.service` | `/run/vopnsense-privileged/fallback` (dnsmasq.conf, leases, pid, pppoe.options). `RuntimeDirectoryPreserve=yes` is required: without it systemd deletes the directory whenever the helper stops (`Restart=on-failure`, `InstallRelease` restarts) while the transient `vopnsense-fallback-dnsmasq` / `-pppd` units still run from it, and the fail-open leases could no longer be exported at `FallbackDeactivate` |
| `ReadWritePaths=/etc/systemd/network /var/lib/vopnsense /etc/nftables.d` | `vopnsense-privileged.service` | topology files, fallback drop-ins/VLAN files, state |
| `ReadWritePaths=-/etc/NetworkManager/conf.d -/etc/NetworkManager/system-connections -/etc/netplan -/etc/ppp` (or `-/etc/NetworkManager`) | `vopnsense-privileged.service` | NM drop-in, restore of netplan/NM files, `usepeerdns` (`/etc/ppp/resolv.conf`) |
| `CAP_NET_ADMIN CAP_NET_RAW` | `vopnsense-privileged.service` | links/addresses/nft/sysctls; gratuitous ARP / unsolicited NA |

No `/etc/ppp/peers/vopnsense` file exists any more: pppd runs with
`pppd file /run/vopnsense-privileged/fallback/pppoe.options nodetach` in
the transient unit `vopnsense-fallback-pppd`, so no tmpfiles line is
needed for `/etc/ppp`.
