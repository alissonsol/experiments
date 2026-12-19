<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 4209dea4-fa27-4760-b2c6-9d3069793e1d -->
# services/virtualization (`vop-virt`)

Managed vOPNsense VM on Ubuntu KVM through libvirt, driven by the
`virsh -c qemu:///system` CLI (design D06, section 10). Identity and adoption,
domain/network XML, lifecycle state machine, restart limits, exclusivity,
resource recommendation and disk plans. It never deletes or modifies unrelated
VMs.

**Requirements:** VM-001–VM-005, FAIL-006, APP-004 (no duplicate VM
operations), MON-001 (domstats), NET-009 (isolated management network).

## Modules

| Module | Purpose |
|---|---|
| `domain_xml` | `render_domain_xml(&DomainSpec)`, `parse_domain_xml`, `render_mgmt_network_xml(&MgmtNetworkSpec)`, `parse_network_xml`; constants (`DOMAIN_NAME`, `MGMT_NETWORK_NAME`, `TAP_WAN/LAN/MGMT` and the bridge names re-exported from `vop_contracts::names` (shared with `vop-network`), `CONSOLE_SOCKET`, OVMF paths, `BootFirmware`) |
| `hypervisor` | `trait Hypervisor`, `DomainState`, `DomainSummary`, `ConfirmableAction`, `OperatorConfirmation`, `StopAuthorization`, `ShutdownOutcome`, `ensure_mgmt_network`, `update_mgmt_network` |
| `sys::VirshHypervisor` | production `Hypervisor` over a `CommandRunner` (`sys::TokioCommandRunner`) |
| `fake` | `FakeHypervisor` (in-memory libvirt) and `ScriptedRunner` (scripted argv/output); public for integration tests |
| `identity` | `assess_adoption`, `verify_definition`, `ensure_defined` (VM-001) |
| `lifecycle` | pure `Lifecycle` state machine: inputs → ordered `LifecycleAction`s |
| `restart_limiter` | `RestartLimiter<S: RestartStore>`; stores: `MemoryRestartStore`, `vop_storage::db::Database` |
| `exclusivity` | `ensure_exclusivity` (VM-002), `RuntimeExclusivityMonitor` (VM-003) |
| `resources` | `recommend`, `validate`, `approve` (VM-004) |
| `disks` | `plan_system_disk`, `plan_cache_disk_create`, `plan_cache_disk_growth`, `parse_image_info`, `execute_plan` |
| `events` / `stats` / `virsh_cli` / `console` | parsers (`virsh event`, `domstats --raw`, `list`, `domstate`, `dominfo`, `net-info`), console tail with redaction |

## Integration (controller)

### Construction

```rust
let runner: Arc<dyn CommandRunner> = Arc::new(vop_virt::sys::TokioCommandRunner);
let hv: Arc<dyn Hypervisor> = Arc::new(vop_virt::sys::VirshHypervisor::new(runner.clone()));
// tests: let hv = Arc::new(vop_virt::fake::FakeHypervisor::new());
```

Every command is `/usr/bin/virsh -c qemu:///system ...` with a fixed argv
(no shell, cleared environment). Domains are always addressed by UUID.

### Activation (in this order)

1. **Resources (VM-004)**: `resources::recommend(&host, cache_disk)` returns
   `VmResources`, one `FormulaExplanation` per field (show them) and the
   issues of the recommendation itself. After operator edits, call
   `resources::approve(&proposed, &host)`: `Ok(warnings)` or `Err(issues)`
   (any `IssueSeverity::Error` blocks approval).
2. **Exclusivity (VM-002)**: `exclusivity::ensure_exclusivity(&detector,
   &approver, &shutdown, own_uuid, &ExclusivityOptions)`. The controller
   implements `ForeignVmDetector` (over `vop-host`, libvirt detectors must
   report the domain **UUID** as `id`), `ShutdownApprover` (one approval per
   `ShutdownApprovalRequest`; its `op` is the `PrivOp::ShutdownForeignVm` to
   run) and `ForeignVmShutdown` (privileged client, with the approval token it
   kept for `request.key`). Continue only if `report.verified`; otherwise show
   `report.abort.message()`. `allow_acknowledgement` must be `false` in the
   qualification profile.
3. **Identity**: on first activation `DomainIdentity::generate(install_id)`
   and store `uuid` in the DB. Afterwards always reuse it.
4. **Disks**: `disks::plan_system_disk(image, ImageFormat::Raw,
   Some(info.virtual_size), &paths.system, paths.system.exists(),
   resources.system_disk)` and
   `disks::plan_cache_disk_create(&paths.cache, resources.cache_disk)`, then
   `disks::execute_plan(&*runner, &plan)`. Use
   `disks::image_info_command` + `parse_image_info` for the source size.
   The system disk is never overwritten: the plan fails when
   `target_exists` is true, converts into `<target>.partial` and publishes
   it with `ln -T` (which fails if the target appeared meanwhile), then
   removes the temporary name. Skip this step for an installed system. The
   cache disk is created the same way: `fallocate` leaves a short file when
   the filesystem is full, which must not be taken for the disk.
5. **Management network**: `hypervisor::ensure_mgmt_network(&*hv,
   &MgmtNetworkSpec::from_mgmt_cfg(&cfg.mgmt)?)`. The network has no
   `<forward>`, no `<dhcp>` and `<dns enable='no'/>` (no libvirt dnsmasq or
   router advertisements on the link). A same-named network that is not
   isolated or uses another bridge is reported (`VirtError::NotManaged`) and
   left untouched. Our network with other addresses (e.g. after a NET-009
   re-proposal), DHCP or DNS returns `VirtError::MgmtNetworkMismatch {
   differences }` and is left untouched; after showing the differences and
   obtaining `OperatorConfirmation::verify(actor,
   ConfirmableAction::UpdateMgmtNetwork, typed)`, call
   `hypervisor::update_mgmt_network(&*hv, &spec, &confirmation)` (net-destroy,
   net-undefine, net-define, net-start, autostart).
6. **Domain**: `let spec = DomainSpec::standard(identity, resources,
   runtime_root, cfg.wan_mac)`; `let xml = render_domain_xml(&spec)?`;
   `identity::ensure_defined(&*hv, &identity, &xml)`. It defines a new domain
   or updates the adopted one (UUID **and** `vop:identity` metadata must
   match) and forces libvirt autostart off. If the managed domain was renamed
   outside vOPNsense it is renamed back (`virsh domrename`) while shut off
   (`DefineOutcome::Updated { renamed_back: true, .. }`); while it is running
   nothing is changed and `DefineOutcome::RenamePending { current_name,
   state }` is returned: call `ensure_defined` again after the next stop. Any
   conflict (same name, foreign
   UUID; our UUID without metadata; our metadata on another UUID) returns
   `VirtError::NotManaged` and nothing is modified; `assess_adoption` gives
   the structured `ConflictReport`s for the GUI.

### Runtime

* At startup create the machine with **`Lifecycle::restore(phase, policy,
  failure_active)`** (not `new`): `phase` is `Lifecycle::initial_for(running,
  now)` from `hv.domain_state(uuid)`, or `Phase::InterventionRequired { since }`
  when the domain is not running and the restart limit was reached (open
  `restart-limit-reached` alarm or `limiter.requires_intervention()?`);
  `failure_active` is true when the failure policy is still applied (open
  `failure_event` row / active fail-open fallback). This guarantees
  `ReleaseFailurePolicy` before `SetForwardingLinks(Up)` after an interrupted
  controller. `Lifecycle::new(phase, policy)` is `restore(phase, policy,
  false)`.
* Subscribe `hv.events()`; for each `LifecycleEvent` whose `domain` equals the
  managed domain's current name (names are unique within `qemu:///system`;
  read it from `list_all_domains`/`domain_xml`), feed
  `LifecycleInput::Observed(ev.transition()?)`. Events of other domains are
  input for the VM-003 detector round. When the stream ends (libvirtd
  restart), re-subscribe and re-read `domain_state`. `Crashed Panicked`
  maps to no transition (the domain is still active); the following
  `Stopped Crashed` is the failure.
* Feed `GuestHealthy` when guestd health + pf + mandatory capabilities verify,
  `Tick` every second, `StartFailed` / `ShutdownTimedOut` from action results,
  and operator commands as `LifecycleInput::Operator { command,
  confirmation }`. Build confirmations with `OperatorConfirmation::verify(actor,
  command.action(), typed)`: the typed text is compared with the action's own
  `confirmation_phrase()`, and a confirmation authorizes only its
  `ConfirmableAction` (`destroy` needs `ForceStop`, `undefine_domain` needs
  `Undefine`, `update_mgmt_network` needs `UpdateMgmtNetwork`). Show
  `lifecycle.confirmation_requirement(command)` (`InterruptionNotice`) before
  asking. `LifecycleError::Busy` means another VM operation is running
  (APP-004).
* Execute the returned actions **in order**:
  `StartDomain` → `hv.start`; `ShutdownGraceful{timeout}` →
  `hv.shutdown_graceful` (on `TimedOut` feed `ShutdownTimedOut`);
  `Destroy{authorization}` → `hv.destroy`; `SetForwardingLinks(state)` →
  `hv.set_link_state(uuid, TAP_WAN/TAP_LAN, state)`; `EnterFailurePolicy` /
  `ReleaseFailurePolicy` → recovery crate (fail-closed / fail-open fallback;
  release happens **before** links go up); `EvaluateRestart{reason}` →
  `limiter.on_failure(now, &reason)` then feed `RestartDecided(decision)`;
  `RaiseAlarm(a)` → `a.to_alarm(now)`; `ClearAlarm(code)`;
  `SetAppStateError`; `VerifyRouting`; `OfferForceStop`;
  `RecordHealthy` → `limiter.on_healthy()`; `ResetRestartHistory` →
  `limiter.operator_reset()` (operator start after intervention).
* `RestartLimiter::new(db)` uses the `restart_attempt` table (`outcome`:
  `started`, `healthy`, `failed`, `recovered`). `on_failure` returns
  `Exhausted { attempts_in_window, unsuccessful }` after **3 consecutive
  unsuccessful attempts** (no verified-healthy point in between, however far
  apart) **or** 3 attempts in any closed 10-minute window; otherwise
  `Restart { attempt }` and records it. An attempt that is not healthy within
  300 s fails (the lifecycle force-stops it with
  `StopAuthorization::AutomaticRecovery`). `on_healthy` ends the streak;
  `operator_reset` only on an explicit operator action.
* VM-003: run the detectors every 30 s and on libvirt events;
  `RuntimeExclusivityMonitor::observe(&reports, uuid)` returns the critical
  alarm to raise (`raise`), `clear_alarm`, the inaccessible detectors, and
  `raise_inaccessible` / `clear_inaccessible` for the
  `foreign-vm-detector-inaccessible` alarm (critical when it hides a known
  conflict). Conflicts are cleared only when the detector that reported them
  verifies they are gone; an inaccessible or missing detector keeps them and
  the foreign-VM alarm. Never stop any VM because of it.
* Monitoring (MON-001): `hv.domstats(uuid)`; rates with
  `DomStats::cpu_percent_since` and `stats::net_rate_bps`.
* Diagnostics: `hv.dominfo(uuid)`, `sys::console::read_console(CONSOLE_SOCKET,
  tail, duration)` into a `console::ConsoleTail` (`snapshot()` → API
  `ConsoleTail`, ANSI stripped, credentials redacted).
* Disks of a stopped VM: before every start and on a redefinition the
  controller (`Provisioner::ensure_disks`) creates a missing cache disk and
  grows disks below their approved size (`plan_system_disk_growth`,
  `plan_cache_disk_growth`). Disks are never shrunk. The guest grows its
  filesystems when it boots (`rc.d/vop_guestd` for the cache disk).
* Cache growth (operator-approved): `disks::plan_cache_disk_growth(path,
  current, target, Some(uuid) if running)`, `execute_plan`, then run the
  returned `GuestGrowFs` step through guestd.

`undefine_domain` requires an `OperatorConfirmation` of
`ConfirmableAction::Undefine` and keeps NVRAM and disks; no automatic path
calls it. `rename_domain` works only on inactive domains.

## Domain definition (design 10.1)

`vOPNsense`, fixed UUID, `<vop:identity xmlns:vop="urn:vopnsense" id=… install=…/>`,
q35/KVM, `host-passthrough`, optional vCPU pinning and hugepages, boot
firmware `DomainSpec::firmware`: `BootFirmware::Bios` (SeaBIOS, no
`<loader>`/`<nvram>`) from `DomainSpec::standard`, because the OPNsense nano
image is an MBR/BSD-label disk without an EFI system partition and does not
boot under OVMF (live 26.7 VM, docs/qualification.md); `BootFirmware::Uefi`
renders OVMF `/usr/share/OVMF/OVMF_CODE_4M.fd` with persistent NVRAM
`vm/nvram.fd` (template `OVMF_VARS_4M.fd`) for an image with an ESP. `vda` qcow2 + `vdb` raw (virtio-blk,
`cache=none`, `io=native`, `discard=unmap`; `vdb` only when the cache size is
non-zero), NICs on `br-wan` / `br-lan` / network `vopnsense-mgmt` (virtio,
vhost, `queues=min(vcpus,8)`, host taps `vop-wan` / `vop-lan` / `vop-mgmt`,
WAN/LAN links down at start), serial + console on `/run/vopnsense/console.sock`,
`on_poweroff`/`on_crash=destroy`, `on_reboot=restart`, i6300esb watchdog
`action=none`, `memballoon none`, PM suspend disabled. Golden files:
`src/testdata/golden/` (regenerate with `VOP_UPDATE_GOLDEN=1 cargo test -p
vop-virt` and review the diff).

## Tests

`cargo test -p vop-virt` — hermetic; fixtures of real `virsh` output live in
`src/testdata/virsh/` (event loop, domstats, `list --all [--uuid]`, dumpxml,
dominfo, net-info) and `src/testdata/qemu_img_info.json`.
