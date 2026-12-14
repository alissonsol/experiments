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
  - `vop-guestd` and `vop-icapd` were cross-built against the pinned 15.2-RELEASE sysroot. They
    start and run on 15.1-p1, including `posix_spawn_file_actions_addchdir@FBSD_1.9`.
  - The bundle's `BUNDLE_INFO` records 15.2-RELEASE while the guest runs 15.1 (see deviations).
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
- **FG-08 sysroot release.** The pinned sysroot is FreeBSD 15.2-RELEASE, but OPNsense 26.7 runs
  15.1-RELEASE-p1. The binaries ran, and guestd checks only the major version.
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
- **Design 10.1 firmware amendment.** The live run uses BIOS (SeaBIOS) for the nano image, which
  has an MBR with a BSD label and no ESP. UEFI is used only for images that have an ESP. This
  needs approval and an entry in design section 26. Until then, `ovmf` stays a mandatory host
  package (`services/host/src/packages.rs`) although the nano path does not use it. Mark it as
  optional ("UEFI firmware, only for UEFI images") once the amendment is approved.
- **FG-08 sysroot.** `bazel/dependencies/versions.bzl` still pins `FREEBSD_RELEASE`
  15.2-RELEASE. The guest runs 15.1-RELEASE-p1. The pin should be 15.1-RELEASE, with the
  base.txz SHA-256 re-pinned from the signed checksum on the official mirror, followed by a
  rebuild of the sysroot and the bundle and a re-run of run.sh.
