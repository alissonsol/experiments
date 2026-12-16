<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42681f16-7f0e-4850-9720-3b15f9bd1a9d -->
# services/maintenance (`vop-maintenance`)

Update discovery and approval planning, security advisory assessment and the
qualification gate, version inventory, `.vopbak` backup/restore with
retention, diagnostics bundles with a blocking secret scanner, and the
snapshot/rollback plan for guest firmware updates.

**Requirements:** UPD-001–004, PRE-002, PRE-004, DAT-004, CFG-002, CERT-005
(design sections 5.4, 11.3 and 22).

**Status:** implemented and unit-tested (hermetic: no root, no network except
127.0.0.1 mock servers). Not evidence of qualification; AT-29/AT-31/AT-34
still need `vop-qual` evidence.

All logic is pure except `sys::TokioCommandRunner` (process execution),
`advisories::osv::OsvClient` (HTTPS to OSV.dev) and the file writes in
`backup::write_backup`, `restore::stage_files` and `snapshot::execute`.
Every external command is a fixed argv built by this crate (never a shell
string); tests use `sys::FakeCommandRunner`.

## Integration guide for the controller

### 1. Update discovery (UPD-001)

1. Schedule: `updates::schedule::CheckSchedule::at_startup(now, last_success)`.
   Poll `is_due(now)` / `wait_ms(now)`. After a check call
   `record_success(now, &mut rng)` (next check in [23 h, 24 h], jitter from the
   injected RNG) or `record_failure(now, &mut rng)` (retry in ~1 h).
   `request_now(now)` for on-demand checks; `is_stale(now)` for the UI warning.
2. Ubuntu: run the privileged `AptUpdate` first, then
   `updates::discovery::discover_ubuntu(&runner, &release, include_phased, now)` with
   `release = sys::host_ubuntu_release()?` (reads `/etc/os-release`, falling back to `/usr/lib/os-release`, and
   parses it with `UbuntuRelease::from_os_release`: `ID=ubuntu`, `VERSION_CODENAME`/`UBUNTU_CODENAME`,
   `VERSION_ID`), or, when `vop-host` already discovered the host, `UbuntuRelease::from_fields(&os.id,
   os.codename.as_deref(), os.version_id.as_deref())` from its `OsRelease`. Discover it once at startup and
   keep it. `UbuntuRelease` has no `Default` outside tests: the release is never hard-coded.
   It runs `apt list --upgradable` and `apt-get -s upgrade`, rejects any
   candidate from another Ubuntu release (`MaintenanceError::ReleaseUpgrade`)
   and returns `UbuntuDiscovery` with the `UpdateItem`s (`ubuntu:<pkg>`).
   Keep `discovery.offer()` (an `UbuntuOffer`: phasing choice and kept-back
   packages) together with the offered items; it is needed to apply them.
3. OPNsense: fetch `/api/core/firmware/status` with the OPNsense API client
   and parse with `updates::opnsense::parse_firmware_status`; turn it into items
   with `updates::firmware_items(&status, &matrix, running_record, now)`
   (`opnsense:firmware`, `opnsense:major`). Poll a running update with
   `parse_upgrade_status` on `/api/core/firmware/upgradestatus`.
4. Rules, signatures, guest bundle, release: `updates::component_item(kind, installed, available, compatible, now)`.
5. Wrap each source result in `discovery::SourceOutcome::{Ok, Failed}` and call
   `discovery::assemble_report(&outcomes, &previous_inventory, now)`. It returns
   the `UpdatesReport` (for `GET /updates`) and the `version_inventory` rows to
   persist. Failed sources become `check_failed` with the last success time;
   they never stop operation.

### 2. Applying updates (UPD-002–004)

`updates::validate_apply(&ApplyUpdates, &offered_items, &ubuntu_offer)` returns an
`ApplyPlan` or an `ApplyError` (unknown item, automatic item, incompatible
candidate, or missing typed confirmation `DISRUPTIVE_CONFIRMATION` for
disruptive items). Execute the plan in this order:

1. if `plan.backup_first`: create a `PreUpdate` backup (section 4);
2. if `plan.guest_snapshot_first`: back up the guest `config.xml`, then build
   `snapshot::plan_firmware_snapshot(&target, now)` and run
   `snapshot::execute(&runner, &plan.create)`;
3. host part: `plan.host_ops()` gives the `PrivOp`s to submit after
   re-running the `apt-get -s upgrade` release check. It is `AptUpgrade`
   (with the offer's phasing choice, `plan.ubuntu_include_phased`) only when
   all offered packages are selected and none is kept back; otherwise
   `InstallPackages` with exactly the selected names (kept-back packages
   such as a new kernel meta package are listed in `plan.ubuntu_kept_back`).
   Afterwards run `apt list --upgradable` again and call
   `updates::verify_ubuntu_applied(&plan, &offered_items, &after)`; record the
   operation as successfully applied only if `check.complete()` (DAT-004),
   otherwise report `check.not_applied`;
4. guest part through the OPNsense API;
5. on success `execute(&runner, &plan.commit)`: `blockcommit --active
   --pivot` on the **running** domain. A domain that is not running is
   refused before anything changes (`snapshot::domain_is_active` tells the
   caller first): start it through the controller's lifecycle start path
   and retry; this crate never starts, pauses or destroys the domain during
   a commit, because recovery watches those libvirt events. A transitional
   domain state is an error (retry later). `ExecReport::commit`
   (`CommitState`) says how far the commit got: `NotStarted` (base image
   untouched, reverting is safe), `Attempted` (`blockcommit` issued without
   success: the base may be partly merged, never discard the overlay;
   operator intervention) or `Committed` (pivot done; only the cleanup of
   the overlay / saved XML failed). On failure before any commit
   `execute(&runner, &plan.rollback)` (announce the stop to the lifecycle
   first), then start the domain through the lifecycle for each
   `domain_starts` entry and perform the returned `guest_config_restores`.
   Report partial results from `ExecReport`.

Classification helpers: `classify_ubuntu_package`, `classify_firmware`,
`classify_kind` (disruptive flag, expected interruption, virtualization flag,
`ApprovalRequirement`).

### 3. Advisories and the qualification gate (PRE-004)

Collect findings (`advisories::Finding`, whose `.advisory` is the persisted
`vop_domain::versions::Advisory`):

* `advisories::osv::OsvClient::new(DEFAULT_BASE_URL)?.assess(&pkgs, now)` for
  crates.io/npm packages (sends only ecosystem, name, version);
* `advisories::ubuntu::parse_security_status` + `to_findings` for the output of
  `security_status_command()` (`pro security-status --format json`). These
  findings have no severity of their own: query OSV with
  `ubuntu::osv_queries(&status, &installed_versions)` (ecosystem
  `Ubuntu:26.04:LTS`, installed versions from `apt list --upgradable`) and
  call `ubuntu::link_osv_findings(&mut findings, &osv_findings)` to attach
  USN/CVE aliases and severity. Packages without OSV evidence stay
  Unassessed and block qualification until applied or assessed;
* `advisories::opnsense::parse_changelog` (returns `Err` when no release
  heading is found) + `to_findings(&entries, installed, now)`;
* `advisories::freebsd::parse_sa_list` (layout-independent; returns `Err`
  when no advisory ID can be extracted), `parse_sa_asc` +
  `to_finding(&sa, FreebsdRelease::parse(os_version)?, now)`.
  A parse error is a failed check: do not record fresh evidence for it;
* `updates::pkg_audit::parse_pkg_audit` (from `vop-guestd`) +
  `advisories::vuxml::to_findings(&pkgs, &available_versions, now)`.

Then `advisories::enrich(&mut findings, &severity_by_cve)` to add CVSS/vendor
severity by alias, and `advisories::qualification_gate(&components, &advisories, now, DEFAULT_MAX_EVIDENCE_AGE_MS)`.
`GateResult::passes()` is false for unresolved applicable critical findings,
unassessed findings and components without recent evidence. On a live
installation raise a critical alarm for each `advisories::live_alerts(&advisories)`
entry. The badge is `versions::running_qualification(running_record, &gate)`:
the matrix status, capped at `functionally_verified` whenever the gate does
not pass. It is a thin wrapper. There is no local advisory rule any more:
`advisories::blocking_reason(&a, now, max_age)` is exactly the shared domain
rule `Advisory::blocks_qualification_at` (stale assessment evidence counts as
missing) and only names the reason. With fresh component evidence the badge
therefore equals `vop_domain::versions::effective_qualification_at` for the
same advisories, and it is never above `effective_qualification`
(property-tested). The gate only adds the per-component source-check evidence
(missing or stale checks). Use this function so badge and gate never disagree.
`blocking_reason` now takes `now` and the evidence window;
`advisories::DEFAULT_MAX_EVIDENCE_AGE_MS` re-exports the domain constant.
Operator assessments are applied with `advisories::apply_assessment`.

### 4. Version inventory

`versions::inventory_entry(&Observation, &matrix, running_record, now)`,
`versions::record_check_failure(...)`, `versions::version_state(&entry)` for the
UI state (qualified / update compatible / incompatible / ...).
Comparison: `versions::compare(VersionScheme::{Pkg, Debian, Semver}, a, b)`
(`26.7_2 < 26.7.1 < 26.7.1_1`).
Matrix matching: `inventory_entry` and `matrix_compatible` compare a
record's version with the observed one through
`versions::matrix_version_matches(component, record, observed)` only. For
`opnsense` that is `versions::opnsense_version_matches` (the rule of
`vop_opnsense::compat::opnsense_version_matches`): a bare series record
(`26.7`) covers every release version of the series (never a pre-release
`26.7-rc1` or a development build `26.7.r1`, which need their own record),
any other record matches the same patch level in either spelling (core
package `26.7.11_1` or `opnsense-version -v` `26.7.11p1`). Other components
compare as strings. The most specific record wins
(`versions::most_specific_opnsense`): when a record keyed by the patch
level matches, series records do not decide, so with `[26.7 qualified,
26.7.12_1 incompatible]` `matrix_compatible` refuses `26.7.12_1`/`26.7.12p1`
and still admits `26.7.11_1`. Pick the running record passed to
`inventory_entry` with the same rule (the controller's
`sources::running_record`).
`versions::opnsense_package_version(v)` gives the package spelling
(`26.7.11p1` → `26.7.11_1`); use it before comparing an OPNsense core
version with `pkg`/VuXML ranges, which read `p1` as letters.

### 5. Backup, retention and restore (DAT-004, UPD-004, CERT-005)

* Create: fill `backup::BackupInput` (config files, `&rusqlite::Connection`
  for the online snapshot, CA certificate PEM, optionally CA key with
  `include_ca_key`, `&SecretStore`, passphrase, `KdfParams::default()`), then
  `backup::write_backup(&root.join("backups"), &input)` →
  `(path, Manifest)`. Secrets or the CA key without a passphrase are refused.
  The CA fingerprint is computed from the certificate (SHA-256 of the DER).
  `*.xml` config members (guest `config.xml`) never hold secrets in
  plaintext: without a passphrase all secret elements (`prv`, `password`,
  PSKs, WireGuard keys, RADIUS secrets, ...) are emptied; with a passphrase
  the XML is stored as `config/<path>.enc` (CA `<prv>` stripped unless
  `include_ca_key`). `manifest.stripped_secrets` lists what was removed;
  after restoring such a file the controller re-injects those secrets.
  XML that cannot be stripped reliably is refused (`InvalidArgument`).
  Any supplied passphrase seals the manifest (`manifest.encrypted`).
* Retention: `backup::select_retention(&refs, &pinned_ids, now)` keeps the
  newest 10, the newest per day for 7 days and pinned backups; delete
  `decision.delete`. File names: `backup_file_name` / `parse_backup_file_name`.
* Listing: `restore::read_manifest(&bytes)`.
* Restore: `restore::validate_restore(&bytes, passphrase, &RestoreContext)`
  verifies size limits (`MAX_MEMBER_SIZE`, `MAX_TOTAL_SIZE`, `MAX_MEMBERS`),
  hashes, the passphrase-sealed manifest digest, versions, recomputes the CA
  fingerprint from `ca/ca.crt` (mismatch with the manifest = `InvalidBackup`)
  and decrypts secrets, CA key and encrypted config XML. If
  `plan.authenticated` is false while the operator supplied a passphrase,
  show "backup not authenticated". If `plan.ca_change` is set, request a CA identity change
  approval; check the typed confirmation with `plan.check_confirmation(text)`
  (`RESTORE` or `RESTORE AND CHANGE CA IDENTITY`). Then
  `restore::stage_files(&plan, staging_dir)` and import `plan.secrets` with
  `SecretStore::import`. Errors: `WrongPassphrase`, `PassphraseRequired`,
  `HashMismatch`, `InvalidBackup`, `Incompatible`.

### 6. Diagnostics (CFG-002)

Gather `diagnostics::DiagnosticsSources` and call
`diagnostics::build_bundle(&DiagnosticsRequest, &sources, now, &known_secret_values)`.
All content is redacted, zipped and then every zipped file is scanned. Any
finding (PEM private key, token pattern, `password=` assignment, secret XML
element such as `<prv>`/`<password>`/`<psk>` with a value, known secret
value) returns `MaintenanceError::DiagnosticsBlocked { findings }` (file, line,
kind only) and no bundle is offered.

## Notes

* The check interval is jittered around 23 h 30 min (range 23–24 h) so that
  the spec's "at least every 24 hours" holds together with the design's
  ±30 min jitter.
* Test samples live in `src/testdata/`, golden files in `src/golden/`.
* Snapshot files (host review finding host-7): libvirt creates the overlay
  mode 0600; with the qemu driver's dynamic ownership it belongs to
  `libvirt-qemu` while the domain runs and to root once it stops. The
  controller user therefore never opens it: the commit always runs inside
  QEMU through `virsh blockcommit` on the running domain (a shut-off domain
  is started by the controller's lifecycle first, review finding
  snapshot-1). This keeps the design's "no snapshot `PrivOp`" decision
  (design 0.3). Removing the overlay and the saved XML only needs the VM
  directory to be writable by the controller user. The controller user owns
  `<root>/vm` (0750; vop-storage creates it and `vopnsense-install` restores
  owner and mode, without setgid, at every install and upgrade; QEMU gets
  search access through an ACL). It must never be group-writable for the
  QEMU user: a compromised QEMU could then swap the saved domain XML that
  the revert redefines. A failed removal is reported as a step error. The
  create list saves the domain XML into the VM directory first, so a VM
  directory the controller cannot write fails before any snapshot exists
  (test `unwritable_vm_dir_fails_before_the_snapshot`).
