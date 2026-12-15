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
