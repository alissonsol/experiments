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
     that would need NAT66, and fail-open DNS disclosures.
2. **Management proposal** (NET-009):
   `mgmt::propose(&cfg, &MgmtDiscovery { routes, addresses }, machine_id)`
   returns the API type `MgmtProposal { proposal: Option<MgmtCfg>, rejected }`
   (first non-overlapping /30 of `MGMT_CANDIDATES` plus a ULA /64).
   `mgmt::check_current` re-checks an approved configuration.
3. **Capture before change** (NET-010):
   `capture::capture_plan(runtime_root, now, "pre-activation") -> CapturePlan`
   lists the directories, fixed-argv JSON dumps and sysctls that
   `PrivOp::CaptureHostNetwork` copies. `CapturePlan::summary(now)` gives the
   `HostCapture` API record. Store `capture_id` with the applied revision.
4. **Host topology** (design 12.1):
   - `HostTopology::from_config(&cfg, &nics)?` then `.render()? -> TopologyFiles`
     (`90-vopnsense-*` networkd files plus the NetworkManager drop-in).
     `.to_spec(wan_mac)` gives the `HostTopologySpec` for
     `PrivOp::ApplyHostTopology`. Physical ports are always matched by
     stable identity (`Path=pci-…` + `PermanentMACAddress=`); rendering a
     port without a known identity fails (NET-002: no name-only match, no
     substitution). `HostTopologySpec` has no identity field, so the helper
     must not render from the spec alone: either send it the files rendered
     here, or the persisted identities and call
     `HostTopology::from_spec(&spec, &wan_identity, &lan_identity)?.render()`.
   - `sysctl::topology_sysctls()` (bridge netfilter off) -> `SysctlSetting::priv_op()`.
   - nftables: `nft::boot_guard_on(&nics)` before the VM starts,
     `nft::bridge_table(&nics, probe_port)`, and `nft::boot_guard_off()` once
     the VM links are up. Use `NftTable::priv_op()` for each.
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
   0700, files with their `RenderedFile.mode`, metadata 0600) and `current`
   is updated. Each save keeps only `current` plus the `KEEP_PREVIOUS` (2)
   most recent other profiles and removes `.tmp-*` crash leftovers.
   - `profile_id` = `r<revision>-<manifest hash>`. It changes only when the
     content changes, which `content_differs` also reports.
   - `activate_op()` gives `PrivOp::FallbackActivate { profile_id }`. The
     helper runs `activation: Vec<ActivationStep>` in order (detach taps,
     load nft, **capture the current sysctl values** (`CaptureSysctls`),
     apply sysctls, install files, set MACs, networkd reload/reconfigure,
     announce gateways, start dnsmasq, PPPoE secret + pppd, verify ≤ 30 s)
     and `deactivation: Vec<DeactivationStep>` for `FallbackDeactivate`.
     `RevertSysctls` restores the values recorded by `CaptureSysctls`; its
     `defaults` (0) are only a last resort when no value was recorded, so
     host forwarding that was on before stays on.
   - **IPv6 is not routed in fail-open yet** (integrator blocker): the
     kernel forwards IPv6 only with `net.ipv6.conf.all.forwarding=1` or the
     per-interface `force_forwarding=1` (kernel ≥ 6.17), and neither is in
     the privileged sysctl allowlist. Every profile with IPv6 carries
     `sysctl::IPV6_FORWARDING_LIMITATION` in `limitations`.
   - `absent_protections` and `limitations` are the FAIL-004 disclosures
     for the entry event and the GUI.
   - PPPoE: the profile holds only the `SecretRef`. At activation the
     helper writes `wan::render_pppoe_secret_options(&Secret<String>)` to
     `model::PPP_SECRET_OPTS_PATH` (0600, tmpfs) and removes it at
     deactivation.
7. **Deactivate and restore** (NET-010):
   `capture::restore_plan(capture_id, &topology_files, &nics, &captured_sysctls, disable_autostart)? -> RestorePlan`.
   Step order: stop VM, deactivate fallback, remove the nft tables, remove
   the vOPNsense files, delete `br-wan`/`br-lan`, restore the capture,
   regenerate netplan (fixed argv `netplan generate`), restore sysctls,
   reload NetworkManager/networkd, `networkctl reconfigure <wan nic> <lan nic>`.
   `RestorePlan::priv_ops()` returns the privileged operations in order.
   `disclosures` tells the operator that cables must be moved back by hand;
   the VM, cache and telemetry are kept.

## Modules

| Module | Content |
|---|---|
| `model` | fixed names (`br-wan`, `br-lan`, VM taps `vop-wan`/`vop-lan`/`vop-mgmt` — identical to `vop-virtualization`'s `domain_xml` and never using libvirt's reserved `vnet`/`vif`/`macvtap` prefixes —, `vopmgmt0`, `vop-ppp0`), install paths, `HostNics`, `ProtectedNet` (incl. static-route destinations), `WanIfaces`, NAT sources |
| `networkd` | unit-file model, injection-safe renderer, parser for semantic checks |
| `host_topology`, `nm`, `vlan` | normal topology files |
| `nft` | `vopnsense_bridge`, `vopnsense_boot_guard`, `vopnsense_fallback` |
| `firewall` | base pf policy, `InterfaceMap` |
| `wan`, `lan`, `dnsmasq`, `sysctl` | fallback pieces (WAN identity reuse: client ID, DUID; gateway identity: guest MACs, EUI-64 link-local, same gateway addresses) |
| `fallback_render` | `FallbackProfile` bundle |
| `mgmt`, `validate`, `capture` | planners and checks |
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
