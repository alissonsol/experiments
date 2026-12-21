<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 4283f88f-0aea-4e17-adfa-b5a15c4098bd -->
# vOPNsense — Detailed Design

**Version:** Design 1 (for specification Draft 5, Q01–Q89 and A01)
**Date:** December 13, 2026
**Normative input:** [vOPNsense.spec.md](vOPNsense.spec.md). If this design conflicts with the specification, the specification prevails and the conflict is a design defect.
**Audience:** the implementer (human or agent) who will generate the complete source tree in one pass from this document.
**Status:** Detailed design. It is not evidence of feasibility. Every item marked **[FG-nn]** depends on a feasibility gate (spec Section 21) and must be verified by the named test before any claim of conformance is made.

---

## 0. How to use this document

1. Read Sections 1–3 for the decisions, the architecture and the final source tree.
2. Implement in the order of Section 27. Each section names the files it creates, which match the existing scaffold folders.
3. Every Rust module carries a `//! Requirements: ...` header listing the spec IDs it implements (see the traceability matrix in Section 26). Tests carry the same IDs.
4. Do **not** pin guessed crate or package versions. Section 3 lists crates by name and the minimum major version the design assumes. `build.sh` resolves the latest compatible stable versions and records them (DEV-005).
5. Where this document says **MUST**, the implementation has no latitude. Where it says **default**, the value is an operator-adjustable configuration default.
6. Scaffold placeholders that print `NOT IMPLEMENTED` and exit 78 are replaced. The structural checker `scripts/dev/check-tree.sh` is updated with the new required files (Section 23.1). The spec file and its checksum are never modified.

### 0.1 Decisions recorded for this design

| ID | Decision | Source |
|---|---|---|
| D01 | Administration is **local-only**. The browser GUI listens only on loopback; the native GUI talks to the controller over a Unix socket. No LAN or WAN listener for administration. "Remote control" in this design means a GUI *process* separate from the controller on the same host. | Operator answer; APP-003, REQ-006 |
| D02 | Native GUI = **Tauri 2** shell embedding the same TypeScript frontend as the browser GUI. Parity follows from sharing one codebase. | Operator answer; GUI-001 |
| D03 | Browser frontend = **TypeScript + esbuild**, no framework (as in Ordem), with a small in-house component and store layer. | Operator answer; DEV-003 |
| D04 | Decrypted-payload IDS/IPS, policy enforcement, oversize handling and quarantine run in a **Rust ICAP service (`vop-icapd`) inside the OPNsense guest**, cross-compiled for FreeBSD and chained with the stock c-icap/ClamAV. | Operator answer; SEC-003, AV-003–005 |
| D05 | Controller HTTP stack: `tokio` + `axum` + `rustls`. Controller state: SQLite (`rusqlite`, bundled). | Design default (REQ-003 leaves this to design) |
| D06 | VM management through **libvirt**, driven by the `virsh -c qemu:///system` CLI (XML in/out, `virsh event --loop` for lifecycle events) behind the `Hypervisor` trait. The `virt` bindings crate was dropped during implementation because it pins an old `libc` that conflicts with the rest of the dependency set. Host networking through **Linux bridges**, configured by systemd-networkd files owned by vOPNsense, so the host can take over routing for fail-open. | Design; FAIL-004, NET-002 |
| D07 | OPNsense guest configuration: the controller renders the vOPNsense-owned sections of `config.xml`; the in-guest agent `vop-guestd` merges and applies them with `configctl`. The OPNsense REST API is used for status, firmware and service control. | Design; PRE-003 |
| D08 | GUI authentication uses **Unix-socket peer credentials** (`SO_PEERCRED`) and membership in the Ubuntu group `vopnsense-admin`. The browser gets a one-time login link. The Ubuntu password is never requested or stored. | Design; APP-003, DAT-003 |
| D09 | Fail-open fallback runs on the **Ubuntu host**: nftables, dnsmasq, systemd-networkd and pppd. Profiles are pre-rendered and kept current. | Design; FAIL-004/005 |
| D11 | **Audible attention alerts**: when a long-running operation finishes (success or failure), or when a critical alarm or a required approval appears, both GUIs play a sound and **repeat it until an authorized operator acknowledges it**. Acknowledgement is shared by all sessions and GUIs. | Operator request (December 13, 2026); a design addition within GUI-001/002 that changes no spec requirement |
| D10 | Squid cache store = **aufs with `cache_replacement_policy lru`, one Squid worker** (aufs is not SMP-shared). A multi-worker variant is a documented FG-07 fallback that needs operator approval. | Operator decision; CACHE-006 |

### 0.2 Operator decisions on design choices (December 13, 2026)

The operator reviewed the design choices below interactively. Each row records the option adopted and the alternatives that were offered. "Recommended" marks the option the design proposed.

| ID | Topic | Adopted | Alternatives offered | Sections |
|---|---|---|---|---|
| D06 | How the WAN/LAN NICs attach to the VM | Linux bridges + virtio/vhost, host fail-open takeover (recommended) | PCI passthrough (no host fail-open); macvtap | 10.1, 12.1, 13.3 |
| D07 | Guest configuration method | Vendor-owned `config.xml` sections merged by `vop-guestd` + `configctl` (recommended) | REST API only; hybrid API-first | 11.4 |
| D10 | Squid store | One worker, aufs, LRU (recommended) | Multi-worker aufs; multi-worker rock | 18.2–18.3 |
| D12 | Decrypted inspection of cache hits | Reuse the recorded verdict bound to the rule, signature and policy versions; purge and re-inspect when stale (recommended). **Approved as the operator's interpretation of SEC-003 for cached content.** | No HTTPS caching for enrolled clients; decide after FG-04 | 14.3 step 5, 17.4 |
| D13 | Enrolled-client identity binding | Reserved IPv4 + MAC + DUID + NDP-learned SLAAC on the bound VLAN, conflict detection, optional managed-VLAN mode, with the strength disclosed (recommended) | Managed VLAN only; 802.1X (amendment) | 15.3 |
| D14 | Final step to activate interception | The operator types the probe verification code into the GUI (recommended) | Automatic on probe success; probe + Approve button | 15.4–15.5 |
| D15 | Inspection CA key default | RSA 3072 / SHA-256 (recommended) | RSA 2048; ECDSA P-256 | 16.1 |
| D16 | Cookie cache exclusion | Exclude any request with `Cookie` and any response with `Set-Cookie` (recommended) | Session-like cookies only; operator-tunable list | 18.2 |
| D17 | Antivirus data path | Rust `vop-icapd` → stock c-icap → clamd chain (recommended); direct clamd stays only as the reinspection path | Direct clamd (PRE-005 amendment); dual with approval fallback | 17.1 |
| D18 | Loopback browser GUI transport | HTTPS with a separate local admin CA, trusted optionally in the operator's own browser profile only; one-time login link (recommended) | Plain HTTP on loopback; self-signed with a warning | 20.1 |
| D19 | Enrollment package distribution | **Exported file plus an optional LAN download page** on selected protected networks (operator choice; the design had recommended the export only) | Export file only | 16.2, 16.2.1 |
| D11 | Audible attention alerts | Long operations (> 5 s), critical alarms and pending approvals repeat every 10 s until acknowledged; 1 h mute except for critical alarms (recommended) | Critical alarms only; every operation and alarm | 21.3 |

### 0.3 Implementation notes

This subsection is appended after implementation. It records where the code
deviates from this design. The sections above are unchanged, except that
sections 11.4, 17.1 and 26 carry short "as implemented" notes for the port,
ssl_bump and clamd-transport models, sections 15.1, 15.2 and 15.5 were
rewritten to the implemented Squid include, pf interception rules and probe
origin (stage 6 review), and sections 3.3, 5.1, 11.1, 13.2, 15.3, 17.1,
20.2, 22 and 26 carry "as implemented" notes or row updates from the stage
6 closeout (link-layer classification, image store, enrolled set, clamd
transport, API routes, guest snapshot commit and revert, build summary,
traceability). The closeout changes (rows "Recovery enrolled set", "Guest
OPNsense version", "Updates (22)", "Live-VM evidence checks" and "Build
summary") are covered by automated tests but were made after the final
live run (run 11, `docs/qualification.md`) and have not run on a live
guest ("Build summary" is a build-only change and needs no live guest). Section 12.1 was corrected to the `unmanaged-devices+=` form the helper writes. Section 9 has an "as implemented" bullet for the host advisories. Sections 1.2, 4.2, 8, 12.1 and 13.3 carry "as implemented" notes for the route guard and bridge netfilter. The rows "Host advisories", "Host advisory detectors", "Host inventory additions", "Host administration path", "Draft validation host warnings", "Bootstrap firewall hint", "NetworkManager drop-in", "Host network capture", "Guest VM directory", "Runtime root of an installed controller", "Route guard", "Route guard interfaces", "Route guard and fail-open", "Route guard at boot", "Route guard in recovery", "Bridge netfilter", "Fallback IPv4 forwarding", "NetworkManager release check" and "NetworkManager restore" (appliance host work) are covered by automated tests and have not run on the appliance host. Each crate
README holds the details and that crate's own open points. The open
verification items are listed in `docs/operations.md` ("Known open items").
Implementation does not demonstrate feasibility, and nothing is qualified.

| Area (design §) | Deviation | Reason |
|---|---|---|
| Elevation (4.3) | polkit's generic `org.freedesktop.policykit.exec` action (`auth_admin`) authorizes the first install. `com.vopnsense.install` governs later runs of `/opt/vopnsense/current/libexec/vopnsense-install`. | A polkit `exec.path` must name one fixed path, not a per-build directory. |
| systemd (4.2) | `vopnsensed.service` is enabled at installation, not after activation. It runs with `SupplementaryGroups=systemd-journal vopnsense-admin`: the second group lets the controller `chown` `api.sock` to the operators' group (4.1: vopnsense:vopnsense-admin 0660); a failed chown stops the controller at startup instead of leaving a socket no operator can use, and setup mode leaves its socket in the operator's own group (found at the first installed run on the target host, 2026-12-16). Privileged helper (`vopnsense-privileged.service`) sandbox additions: `/opt/vopnsense`, `/etc/systemd/system`, `-/etc/netplan`, `-/etc/NetworkManager/system-connections`, `-/etc/ppp`, `CAP_NET_RAW`/`AF_PACKET`, `RuntimeDirectory=vopnsense-privileged`. A separate `vopnsense-boot-guard.service` loads the fail-closed table before `network-pre.target`. | Activation and reinstall must survive a reboot; restore, PPPoE and gratuitous ARP/NA need these paths and capabilities. |
| Secrets (5.3) | The approval HMAC key is `/etc/vopnsense/approval.key` (root 0600), delivered to the controller as the credential `vopnsense-approval`, not stored in `secrets.enc`. | The key is shared by the controller and the helper; it stays a root-only file and reaches the controller through `LoadCredential=`. |
| Privileged helper (8, 12.1, 13.3) | Port files are `00-vopnsense-port-<nic>.network`, so they sort before netplan's `10-netplan-*`. The journal is in a root-only directory. The fallback runtime directory is `/run/vopnsense-privileged/fallback`. Fallback bridge settings are networkd drop-ins. | First-match semantics of networkd; root-run dnsmasq/pppd must not read controller-writable files. |
| Controller (7.3) | For approval requests, the operator may type `APPROVE` instead of the impact summary. `vopnsensectl` adds exit 10 (waiting for an approval). The non-contract routes are `POST session/login-token`, `GET session/admin-ca`, `GET config/drafts/{id}` (the contract has its `PATCH`), `GET diagnostics/{id}`, `GET diagnostics/{id}/download` and `GET backups/{id}/download`. The one-time download of a protected export, `GET config/exports/{id}`, is in the contract (`shared/contracts` `CONFIG_EXPORT_ITEM`), as is the backup import `PUT backups/{id}`. | Usability: the GUI shows the impact text next to the input. The non-contract routes serve only vopnsensectl and the GUI (login URL, admin CA, draft read-back, file downloads). |
| Squid (15.1, 18.5) | `logformat vop` field 14 is `%<sh`, because Squid has no `%>bs`; client body bytes are derived as `%<st − %<sh`. In the os-squid model, ICAP, the local `cache_dir` and the store log are disabled; the vOPNsense includes own them. `localport` ACLs list both the original and the listening ports until FG-04. | Squid rejects unknown codes; avoids double adaptation and double configuration. |
| icapd (14.3 step 2) | For explicit-proxy requests to host names, REQMOD replay uses a placeholder destination (`198.18.0.0/15`, `2001:db8:7670::/48`), because Squid has not resolved the origin at `reqmod_precache`. | No origin address exists yet; to be settled by FG-04. |
| Probe (15.5, 16.3) | MAC = HMAC-SHA256 over the arm nonce, client IP, CA fingerprint and **client** nonce (`vop-contracts::probe`), as already noted in 15.5. | Reconciles the nonces of 15.5 and 16.3. |
| Malware (17.2) | The enforced clamd maxima are stricter than the domain's 4 GiB: StreamMaxLength 4 GiB − 1 MiB, MaxFileSize and MaxScanSize 2 GiB − 1 MiB. | The values clamd honours. |
| Updates (22) | Guest disk snapshots run `virsh` as the controller user; there is no privileged operation for them. The commit is always `virsh blockcommit --active --pivot` on the **running** domain (`vop_maintenance::snapshot`, `CommitState`); vop-maintenance never starts, pauses or destroys the domain during a commit (the revert's `StopDomain` forces it off with `virsh destroy` after the 120 s shutdown grace; starts are left to the controller's lifecycle). The controller (`maintenance::updates::guest_snapshot`) starts a domain that the update left shut off through the lifecycle start path (`vm::bring_up`: boot guard, links down, recovery in boot mode) before the commit. Once `blockcommit` was issued without success (`CommitState::Attempted`) the snapshot is never reverted: the overlay and saved XML are kept, the critical alarm `vm-snapshot-intervention` is raised and the operation fails with the manual steps; the operator acknowledges the alarm after the intervention (nothing clears it automatically). A cleanup failure after a successful pivot is a warning. The revert stops recovery and announces the stop (`expect_stop`) before `StopDomain`, and restarts the VM through the lifecycle (`Step::StartDomain`), so no VM failure is recorded. | No snapshot `PrivOp` in the contract. libvirt creates the overlay mode 0600, owned by `libvirt-qemu` while the domain runs and by root once it stops, so the controller user can never commit it offline (`qemu-img commit`); inside QEMU the commit needs no file access. A partly merged base image must never be booted without its overlay. The VM directory is owned by the controller user (`vopnsense:vopnsense` 0750, never group-writable for QEMU; QEMU gets only the search ACL on the runtime root), so the controller can create the overlay and the saved domain XML and remove them; `vopnsense-install` restores that ownership and mode on every install and upgrade (`normalize_vm_dirs`), and a snapshot that cannot write the directory fails before the domain is touched, with that remedy. A stop or start behind recovery's back would be recorded as a VM failure (review findings snapshot-1/2). |
| Image (11.1, FG-01) | Releases that publish only a DVD image are refused. The scripted serial installer is not implemented. | FG-01 fallback is not built. |
| OPNsense (11.2) | RSA PKCS#1 v1.5 signature verification is hand-implemented (`rsa_pkcs1.rs`). API privileges are `page-all` until FG-08 defines the minimal set. | The workspace `rsa` crate lacks the `pkcs1v15` feature. |
| Recovery (13.4) | `failure_event` stores only entry/exit, policy, class and absent protections. The finer timings are kept in memory only. | The schema extension is open. |
| Restore (5.4) | Restoring a backup that holds a different inspection CA is refused on an installed appliance; `--keep-ca` is offered. Restore reads backups only from `<root>/backups/`. | The CA-install port of the proxy/CA area is not implemented. |
| Filtering (14.2, SEC-004) | Exceptions are accepted only for IDS rules; other controls get 422. The controller builds the IDS rule inventory from the guest's installed rule files (`GET /v1/ids/rules`, validated names, sizes and digests; `config_security::ports::rule_files_of`). | No producer for the other exception kinds yet. Refusing is preferred over silently not enforcing. |
| GUI (5.1, 20.1) | "Trust local admin certificate" is `vopnsensectl trust-admin-cert` (CLI), not a GUI button. The runtime-storage "Retry after restore" and "Re-initialize" buttons are absent; the 10 s health tick clears a restored root. | — |
| Kea (12.3) | With the Kea backend, local names are not registered in Unbound (NET-006 is met with dnsmasq only). | Upstream model limitation. |
| VM firmware (9, 10.1) | The VM boots with BIOS (SeaBIOS, libvirt's q35 default; no `<loader>`/`<nvram>`): `vop_virt::DomainSpec::standard` selects `BootFirmware::Bios`. UEFI OVMF with NVRAM (`BootFirmware::Uefi`) stays available for images with an EFI system partition. `ovmf` blocks activation only when UEFI is configured (`vop_host::packages::required_packages_for`); otherwise it is an optional package. | The OPNsense 26.7 nano image is an MBR disk with a BSD label and no ESP; OVMF cannot boot it (live VM pre-validation, `docs/qualification.md`). |
| Guest sysroot (FG-08) | The FreeBSD sysroot is the 15.1-RELEASE amd64 `base.txz` (sha256 `3768988b…0790c18f`, `bazel/dependencies/versions.bzl`), the guest's own minor release. Cargo builds (build.sh, `scripts/dev/live-vm/run.sh`) stamp `<target>/x86_64-unknown-freebsd` with the sysroot identity, remove it when the identity changes, and fail unless the binaries' FreeBSD `NT_VERSION` note equals the release's osreldate (`bazel/toolchains/freebsd-guest-lib.sh`). | OPNsense 26.7 runs FreeBSD 15.1-RELEASE-p1; binaries built against a newer minor are not guaranteed to run on an older one. Cargo does not track `VOP_FREEBSD_SYSROOT`, so without the stamp an old target directory would keep binaries linked against the previous pin. |
| Squid ports on 26.7 (15.1, 15.2, 18.6) | os-squid 1.5 binds its own intercept listener on `127.0.0.1`/`::1`:<explicit port>, not on explicit + 1. The vOPNsense include owns `http_port 127.0.0.1:3129 intercept` and `http_port [::1]:3129 intercept` (the pf rdr target for port 80 of enrolled clients; 443 still goes to os-squid's SSL-bump listener 3130) and a loopback cache-manager/PURGE listener `127.0.0.1:3127` (`vop_domain::config::SQUID_MANAGER_PORT`, refused as a proxy port by the domain validation). For IPv6 the include also listens on each protected network's IPv6 gateway address (`http_port [gw6]:3129 intercept`, `https_port [gw6]:3130 intercept ssl-bump` with the options of os-squid's loopback sslbump listener, which guestd's effective-configuration check enforces), the IPv6 rdr target (row "IPv6 interception on FreeBSD"). vop-icapd tells explicit from intercepted requests by Squid's local port (`%lp`). guestd, vop-cache and the proxy enrollment reach the manager through `curl` (Squid 7 has no `squidclient`). After every proxy (re)start or reload guestd checks the effective configuration (`squid -k parse` against the includes) and fails the action closed on a conflict. | Live OPNsense 26.7 (`docs/qualification.md`, "Live controller activation" and its review follow-up). Sections 15.1 and 15.2 describe the implemented port model; 11.4 and 26 carry "as implemented" notes. |
| Model defaults (11.4) | After merging the vOPNsense sections into `config.xml`, and before any reload, guestd runs the bundle script `libexec/vop-model-defaults.php`. It loads every OPNsense MVC model mounted at or below a merged xpath, validates it and serializes it with the model defaults. Any validation message aborts the apply (fail closed), except messages about the virtual nodes the Alias model adds at load time (`__wan_network`, …). A rendered leaf that a model drops or rejects is therefore found at apply time instead of being silently lost. | Plugin templates read containers that raw sections lack ("has no attribute 'acl'"); the validation found five real rendering mismatches on 26.7 (c-icap, ClamAV, IDS, XML re-indent, Unbound). |
| ClamAV limits on 26.7 (17.1, 17.2) | The os-clamav 1.8.1 model and its `clamd.conf` template have no `StreamMaxLength`, `MaxEmbeddedPE`, `MaxScanTime` or `AlertExceedsMax`; the `OPNsense/clamav` section carries only the model's own fields. guestd (`clamd_limits.rs`) enforces every approved clamd limit with a **composed configuration**: os-clamav's rendered `/usr/local/etc/clamd.conf` without its limit lines, plus the approved values from the controller-rendered `icapd.toml` `[clamav]` and `AlertExceedsMax yes`. The result is checked with `clamconf -c <staging dir>` (it must parse and show every approved value) before it is installed as `/usr/local/vopnsense/etc/clamav/clamd.conf`; `/usr/local/etc/rc.conf.d/clamav_clamd` sets `clamav_clamd_flags="-c <that file>"`. It is applied before every `configctl clamav start`/`restart` (a failure fails the action) and re-applied by a 60 s guestd task after template reloads (GUI save, firmware or plugin update); after a start the running clamd's argument list must name it as the last `-c`/`--config-file` (clamd uses the last one). Composition is serialized. Two fault sources are kept: the composition fault (cleared by a successful composition) and the runtime fault (a clamd without or with an outdated composed file, or one whose pid file names no process), which only a clamd observed with the overlay, or no clamd, clears; so a failed restart keeps clamd reported down. Any fault reports clamd as not running in guestd health (fail closed). | Chosen over a configd template override, which a plugin or firmware update replaces and which cannot add lines to the one clamd.conf the stock template renders, and over editing `clamd.conf` in place, which every template reload undoes, so clamd would restart on its defaults (no `AlertExceedsMax`: a limit hit is a silent clean) until the next repair. clamd.conf has no include directive. rc.subr reads `/usr/local/etc/rc.conf.d/<name>` after `/etc/rc.conf.d/<name>` (where os-clamav writes its enable switch), and no package owns that file, so every rc start uses the composed file; a clamd started before guestd recomposed runs with the previous composed file, never with the defaults. To be confirmed on the live guest (`clamconf` output, `pgrep -l -f`). |
| clamd log on 26.7 (17.1, 19) | os-clamav's `clamd.conf` template logs through syslog only (`LogSyslog yes`; OPNsense writes `/var/log/clamav/clamav_<date>.log`), so the clamd log guestd streams (`[logs] clamd`, `StreamSource::Clamd`, the "clamd verdicts" of `/v1/stream`, 11.5) never existed (live runs 9-11). guestd's composed `clamd.conf` (`clamd_limits.rs`) also owns the file log: it drops the base's `LogFile`, `LogTime`, `LogFileMaxSize` and `LogRotate` lines and appends `LogFile <[logs] clamd>` (default `/var/log/clamav/clamd.log`), `LogTime yes`, `LogFileMaxSize 16777216` and `LogRotate yes`; `LogSyslog` stays as rendered. clamconf must show `LogFile` with that path before the file is installed. clamd (`User clamav`) renames the file to `<file>-<timestamp>` at 16 MiB; the stream's tailer follows the new inode, and guestd keeps the newest 4 rotated files. clamd exits when it cannot open its `LogFile`, so before every composition guestd prepares the log through `HostOps::chown`: it creates a missing log directory (0755), and a log directory owned by guestd's own user (root: created now, or left root-owned) gets the log file (created 0640 when missing) and is then chowned with it to `clamav:clamav`, so clamd can append and rotate; a directory owned by another user is left alone (expected: the FreeBSD `security/clamav` package creates `/var/log/clamav` owned by `clamav`; to be confirmed live, the `clamd-log-file` check shows `ls -ld`). The log directives are then always composed; a log that cannot be prepared is a composition fault (clamd reported down, the previous composed file stays). `app.rs` builds the overlay with `OverlayPaths::for_config(&cfg)` and `.with_host(deps.host)`, so the configured `[logs] clamd` (the streamed file) is clamd's `LogFile`, and its directory and file are prepared before every composition (the directory-exists rule applies only without a host adapter, in unit tests). A stopped clamd (started by rc, the GUI or configd and exited, e.g. on an unopenable `LogFile`) is started again by the 60 s reconcile (`Configctl::reconcile_clamd_limits`) through `configctl clamav start` and the verified start path, only when the overlay is installed, configd defines `clamav start`, ClamAV is enabled (`service clamav_clamd enabled` exits 0), no start waits for the signature database, and no `clamav stop` was requested through guestd since the last requested `clamav start` or `restart` (kept in memory only, lost when guestd restarts). Every start guestd makes counts towards a backoff, also one that passed its check (a clamd that dies after its start, e.g. OOM-killed, is not restarted every tick): 2 min (`CLAMD_START_BACKOFF_BASE`) doubling to 30 min (`CLAMD_START_BACKOFF_MAX`), reset once clamd is seen running with the overlay `CLAMD_START_STABLE` (10 min) after guestd's last start, or while ClamAV is disabled; a deferred tick reports clamd down again. Every `clamav` action through `run_and_verify` holds one lock (`clamav_action`); the start of a stopped clamd only tries it (skipping the tick while another clamav action, such as an apply's `clamav restart`, runs), then repeats its checks and observes clamd once more before starting it. Health reports clamd down meanwhile (fail closed). A clamd stopped from the GUI while ClamAV stays enabled is started again within a minute; disabling ClamAV keeps it down. The controller interprets the records (`services/controller/src/areas/config_security/ingest/clamd.rs`): only `<ctime> -> <target>: <signature>[(<hash>:<size>)] FOUND` lines are verdicts (ctime read as UTC; every other line, rotation notices and partial lines included, is ignored without an error); `Heuristics.Limits.Exceeded.*` maps to `limit_exceeded_known`, any other signature to `malware_detected`. The target decides the client: `instream(local)` is vop-icapd's own `INSTREAM` (already reported through `icapd.events`) and is skipped, as is a manual `clamdscan --stream` over the Unix socket; a `CI_TMP_*` spool file is a c-icap scan (action `blocked`); other paths, `fd[N]` and `instream(<ip>@<port>)` are on-demand scans (action `alerted`). An EICAR signature on a `CI_TMP_*` file cannot be told apart from guestd's c-icap self-check, so it becomes an `info` 'possible self-check' antivirus event. Like every verdict it is published on the bus and stored, so the live view, the live metrics and the FLT-002 statistics count the same records. Events carry no client, URL or path; their ID derives from the stream position (`clamd:<inode>:<offset>` and the outcome kind). | A log file outside the composed configuration would need an edit of `/usr/local/etc/clamd.conf`, which every template reload undoes; syslog lines are mixed with other daemons and dated files. clamd's own rotation needs no signal from newsyslog, but clamd never deletes the renamed files. Not yet run live (live-VM check `clamd-log-file`; neither the restart of a stopped clamd nor the controller's clamd events have run on a guest). |
| c-icap configuration on 26.7 (17.1) | os-c-icap 1.9 renders `virus_scan.conf` with `clamd_mod` on clamd TCP `127.0.0.1:3310` and its own file-type, preview and object-size settings, and has no block-page setting. guestd (`cicap_overlay.rs`) delivers the vOPNsense c-icap configuration as a **composed configuration** in `/usr/local/vopnsense/etc/c-icap/`: `virus_scan.conf` and `clamd_mod.conf` filled from the shared templates in `packaging/opnsense/templates/c-icap/` (the same text vop-malware's `cicap_conf` renders; `clamd_mod` uses clamd's loopback TCP listener `127.0.0.1:3310` (`ClamdHost`/`ClamdPort`), `MaxObjectSize` = the approved AV limit + 1 MiB from `icapd.toml` `[limits] effective_av_limit`), the block page as `templates/virus_scan/en/VIRUS_FOUND`, and `c-icap.conf` = os-c-icap's rendered `/usr/local/etc/c-icap/c-icap.conf` without its `Include`, `TemplateDir`, `TemplateDefaultLanguage` and AV service/module lines, plus `TemplateDir`/`TemplateDefaultLanguage en`/`Include` of the overlay. `/usr/local/etc/rc.conf.d/c_icap` sets `c_icap_conf` and `c_icap_flags="-f <composed file>"`. It is applied before every `configctl cicap start`/`restart` (a failure fails the action), re-applied by the 60 s guestd task, and verified: the running c-icap's argument list must name the composed file as the last `-f`, and an EICAR RESPMOD self-check to `icap://127.0.0.1:1344/avscan` (once per c-icap pid) must return HTTP `403` with the vOPNsense block page. Until both hold, or on any composition fault, guestd health reports c-icap as not running (fail closed); health also compares the pid in `/var/run/c-icap/c-icap.pid` with the verified pid on every collection, so a c-icap restarted outside guestd (GUI apply, syshook, crash) is down until its own self-check passed. A c-icap with the current composition that fails the self-check (typically ICAP 204: `clamd_mod` pings clamd only at c-icap's start and registers no engine when clamd is not reachable then, e.g. still loading signatures or started later after freshclam) is restarted by the 60 s task once clamd runs and `clamd.sock` exists (its presence tells clamd finished loading); a `configctl cicap start`/`restart` itself waits up to 180 s for clamd and restarts c-icap once when the first self-check fails; restarts that do not cure a fault, including a c-icap that keeps running without the composition, back off (2 min doubling to 30 min; a new clamd pid allows the next restart at once). guestd does not stop a faulty c-icap: the health fault makes the controller apply the selected failure policy (13.1 `ProxyInspection`, fail closed by default), which a stop would override for a fail-open policy. While os-c-icap renders an empty (disabled) configuration, or `icapd.toml` has no effective AV limit, nothing is composed and no fault is raised. The `OPNsense/clamav` section sets `enabletcp` = 1 and guestd's composed `clamd.conf` pins the TCP listener to loopback (`TCPAddr 127.0.0.1`, `TCPSocket 3310`). The Unix socket `/var/run/clamav/clamd.sock` stays for vop-icapd's `INSTREAM` scans, clamdscan and guestd's readiness check; c-icap's `clamd_mod` uses only the TCP listener. A c-icap running without the composition has no vOPNsense block page and no transaction id, which is why it is reported down and restarted. Streaming: `virus_scan.SendPercentData 95` with `StartSendPercentDataAfter 1M` (Q75 streaming with a held tail, AV-003) replaces 17.1's `SendPercentData 0`, which would hold every body until the verdict; AT-15 is its live confirmation. | Same reasons as the clamd overlay: a configd template override or an in-place edit is undone by plugin/firmware updates and template reloads. Loopback TCP instead of 17.1's Unix socket: c-icap-modules 0.5.7 `clamd_mod` passes the open file descriptor over a Unix socket (`zFILDES`), which clamd 1.5.5 on FreeBSD 15 answers with "No file descriptor received", so every scan was ICAP 500 and the apply rolled back (live stage 6); over TCP it sends the spool path (`zSCAN`), which works. The listener accepts loopback connections only, and every local process on the guest reaches it (Squid and its helpers, the web GUI user `www`, the enrollment page): any of them can send clamd commands such as `SHUTDOWN` (the AV chain goes down, a fail-closed outage), `RELOAD` or `SCAN <path>` on files the `clamav` user can read. This is not wider than before on 26.7: os-clamav's rendered `clamd.conf`, which guestd composes, sets no `LocalSocketMode`/`LocalSocketGroup`, and the Unix socket was `srw-rw-rw- clamav clamav` in live runs 9 and 10 (vop-malware's own `clamd.conf` renderer, with mode 660 and group `clamav`, is not what the 26.7 guest runs). **Accepted risk:** local clamd command access for every guest process; pf cannot restrict it (OPNsense skips `lo0`, so `user`-based rules do not apply there). Revisit when c-icap-modules or clamd fix the `zFILDES` handling (then a group-restricted Unix socket) or when clamd gains a command allowlist (operations guide, "Known open items"). Each self-check logs one EICAR detection in c-icap and clamd (once per c-icap pid; expected noise, operations guide 4.8), which the controller records as an `info` possible-self-check antivirus event (row "clamd log on 26.7"). Live stage 6 confirmed `c_icap_flags` (rc.d passes `-f <composed file>`), the substituted `%{X-Vop-Txid}>ih` (EICAR over HTTP and intercepted HTTPS got the vOPNsense block page with the transaction id) and the `c_icap` user's access to clamd; the live-VM checks `clamd-tcp-loopback` (the only clamd TCP listener is `127.0.0.1:3310`), `cicap-user-clamd` and `cicap-scan-errors` guard this final transport. |
| Block page (17.3; AV-004, IPS) | One HTML block page (`packaging/opnsense/templates/block-page/block-page.html`, marker `vop-block-page`) shows the reason, the signature name and the transaction reference (`X-Vop-Txid`), and never the URL, client or secrets. vop-icapd (`block_page.rs`) fills it for every body-carrying block (`403`, `Content-Type: text/html`): scan error, IPS drop (signature = `<rule> (<message>)`), oversize quarantine; the transaction reference is the request's `X-Vop-Txid` (plain token, at most 128 characters), values are HTML-escaped. c-icap `virus_scan` detections use the same page as its `VIRUS_FOUND` template, with the virus name (`%VVN`) and the `X-Vop-Txid` ICAP header that Squid sends as `adaptation_meta`. | The previous block page was a fixed plain-text body and c-icap used its stock English template. |
| AV recursion limit (17.2; AV-005) | `max_recursion` N has clamd's `MaxRecursion` semantics as measured on ClamAV 1.5.5: the scanned object is recursion level 1 and a member at level N already exceeds, so N - 1 levels (N - 2 nested container layers) are scanned and N levels exceed the limit (live 26.7, stage 6: `MaxRecursion 16` scanned a unique payload in 14 gzip or ustar layers and refused 15, over `INSTREAM` and file `SCAN`). vop-malware's probe plan (`limits::recursion_levels`/`recursion_allows`) has a `recursion-at` fixture (N - 1 levels, must scan clean) and `recursion-above` (N levels, must report the limit); vop-icapd's probe (`NestedGzip { depth }` = gzip layers) checks N - 2 layers clean and N - 1 layers exceeded, each with a unique payload. Probing needs N ≥ 2. | Stage 5 read "N levels allowed" from a refused 16-layer object without a 15-layer case; stage 6's `/v1/limits` reported a `max_recursion` mismatch at 15 layers, confirmed with `clamdscan` on the guest. The fixtures were also deterministic, and the deeper one wraps the shallower one's bytes, so clamd's scan cache could answer an inner layer already scanned clean (seen with `clamdscan`: repeated deterministic payloads scanned clean at 17 layers). |
| icapd answer form (14.3 step 4, 17.3, AV-003/AV-004) | vop-icapd defers the RESPMOD ICAP/HTTP head until the first body byte leaves the tail hold (or until the end of the body). A scan error under mandatory scope, an approved IPS drop or a late oversize discovered before that is answered with the complete `403` block page (`X-Vop-Reason: scan-error`, `ips-blocked`, `oversize-quarantine`; event action `Blocked`, `bytes_before_action` 0). After the first released byte the response is aborted without the final chunk (event action `Terminated`), as before. | AV-004 requires "block or terminate delivery" and AV-003 requires delivery during scanning, so a response is never held up to the AV limit. Objects up to the tail-hold window (`[hold] window`, default 256 KiB) are fully held anyway; they now get a block page instead of a truncated `200` (live 26.7: EICAR through the explicit proxy got `200` headers and a cut body). Larger objects stay terminate-only. |
| Payload Suricata (14.3) | First boot enables `vop_payload_suricata` (as `vop_icapd`). guestd enables a disabled bundle service (`vop_icapd`, `vop_payload_suricata`; `/etc/rc.conf.d/<name>`) before restarting it, and a 60 s task (first run at start-up) starts a bundle service whose configuration exists but which is stopped. That task skips a tick while a guest-files apply holds the lock and retries a failed enable or start with an exponential backoff (60 s doubling to 30 min, reset on success or a new delivery of its file). | Live 26.7: nothing enabled the payload instance, the guest-files reload skipped its restart as "not enabled", so it never ran ("no pidfile") and every inspected response ended as a scan error at the tail-hold deadline. |
| IDS model on 26.7 (14.1) | 26.7 replaced `general/ips` with `general/mode` (`pcap`, `netmap`, `divert`) and has no `files/file/filter`: IPS renders `netmap` (netmap inline), IDS renders `pcap`. | Live 26.7: the IPS mode was silently dropped before. |
| Unbound (12.3) | `lo0` is not rendered as an `active_interface`; OPNsense 26.7 binds the loopback addresses itself. | Not an option of the 26.7 model. |
| OPNsense API client (11.2) | The production client uses `reqwest` with `http2` (ALPN `h2`, `http/1.1`). | The guest's lighttpd needs HTTP/2 for the firmware and plugin calls (live 26.7). |
| Release installation (8, 22; UPD-002, APP-002) | `InstallRelease` no longer copies a controller-staged release. It only activates `/opt/vopnsense/releases/<id>` that `vopnsense-install` already installed (root-owned, not group/other-writable, every file re-hashed against its `SHA256SUMS`): `current` symlink, units, `daemon-reload`. New releases are installed only with `scripts/host/install-service.sh` → `pkexec vopnsense-install` (polkit `auth_admin`). | The controller holds the approval HMAC key, so an approval token cannot tell an operator's approval from a forged one; copying controller-written files (including `bin/vopnsense-privileged` and the unit files) into root-executed locations would give a compromised `vopnsense` user root in one request. The first install already requires fresh administrator authentication; upgrades now keep that boundary. |
| `CreateRuntimeRoot` (8) | Resolved component by component from `/` with `openat(O_DIRECTORY\|O_NOFOLLOW)`; every existing ancestor must be root-owned and not group/other-writable (unless sticky); the leaf is created with `mkdirat` and handed over with `fchown`/`fchmod` on the descriptor. No path-based `mkdir -p`/`chown`/`chmod` runs. | `mkdir -p` and `chmod` follow symlinks: the controller owns its runtime root and the staging directory and could plant a symlink to `/etc/systemd/system`, which the helper's sandbox makes writable. |
| Rogue DHCP check (12.3, NET-004) | The probe runs on the host, not in guestd: the privileged helper's read-only `DhcpProbe` sends DHCPDISCOVER/Solicit per segment on the physical LAN NIC with `AF_PACKET` (5 s listen). The controller runs the gate (`vop_network::rogue_dhcp`: networks whose DHCPv4/v6 goes from off to on; a foreign offer refuses with the critical `rogue-dhcp-server` alarm; an incomplete probe refuses) as an activation step before the host network changes and as the first step of every configuration apply that switches DHCP on. Re-running the operation is the confirmation that the server was removed. | During activation the guest's links are down and the boot guard drops bridge forwarding, so a guest probe would see nothing and pass; from the host NIC the probe reaches the wire in every phase and the guest never answers it. |
| Enrolled-client classification (15.3; PRX-003, PRX-007) | Two layers. L3: `vop_enrolled4/6` from leases and NDP; after each table push the controller kills the pf states of addresses that newly joined the tables (`vop_proxy::classification::newly_enrolled`). Link layer: a separate document, `vop_contracts::pfrules::ether::LinkLayerPolicy` (`vop_proxy::classification::ether::link_layer_policy`), pushed by the controller (`proxy_ca_cache::link_layer`, `PUT /v1/pf/link-layer`) with every table refresh and applied by guestd (`link_layer.rs`) into one pf anchor `vop_ether`: per protected device `ether pass in quick on <dev> from <MAC> tag vop_enrolled_mac` for each table-eligible client bound there, a catch-all `ether pass in quick on <dev> tag vop_l2_other` (a tag set on a VLAN parent never reaches the VLAN's rules), and `block return in quick on <dev> inet\|inet6 proto tcp from ! <vop_enrolled4\|6> to ! <vop_noinspect_dst4\|6> port 80\|443 tagged vop_enrolled_mac` (UDP 80/443 to `! <vop_quic_except>` while QUIC is blocked). An unlearned address of an enrolled MAC is reset, never routed directly; unknown, pending, direct and disabled clients match nothing (PRX-006); nothing is tagged while interception is inactive (exclusions not approved, CA fail-open stop) or while recovery owns `vop_enrolled4/6` under the fail-open policy (FAIL-004: the recovery guest port calls `link_layer::before_recovery_tables`, which pushes the empty policy before an inspection outage empties the tables; the full policy returns with the first refresh after recovery restores and releases them); under fail-closed recovery only withdrawals are pushed. MACs leaving the enrolled set are withdrawn before the tables change, additions follow them; a withdrawal that does not reach the guest (transport error, 500) is retried once and holds the table push back for at most 4 refreshes (`WITHDRAWAL_HOLD_LIMIT`). guestd inserts the hooks `ether anchor "vop_ether"` (before `scrub`) and `anchor "vop_ether"` (before the first filter rule) into OPNsense's `/tmp/rules.debug` text under the `flock` OPNsense's `filter_configure_sync` holds, loads it with `pfctl -f`, re-checks every 1 s (`stat`) and 30 s (pfctl), every check under that `flock` (a check during a reload waits for its commit; one that cannot take the lock is repeated on the next tick), reports faults on `/v1/health`'s pf entry and fails `PUT` with 503; the controller verifies with `GET` every 30 s (rule counts and `policy_sha256`, the digest of the policy the guest holds), re-pushes and alarms (`link-layer-classification`). | OPNsense 26.7's filter has no `ether` rules and plugin anchors render only `fw`, `nat`, `rdr` and `binat`, so the neutral rule model cannot carry them. Live-validated on OPNsense 26.7 / FreeBSD 15.1-RELEASE-p1 (2026-12-15, isolated VM, vnet-jail client on an `epair`): the Rust-rendered anchor and the merged product ruleset pass `pfctl -nf` and load; tables keep their contents; enrolled-MAC frames are tagged; TCP 80/443 from an unlearned IPv4/IPv6 address is reset at once, the same address once in `vop_enrolled4/6` and an unenrolled MAC pass the anchor; `configctl filter reload` waits for a held `flock` on `/tmp/rules.debug`, drops both hooks and keeps the anchor's rules, and guestd's `LinkLayer` (run on the guest) restored the hooks within a tick. Residual: about 1 s after each OPNsense filter reload without the hooks. Final live run (stage 6, QA client VM on the LAN): HTTP and HTTPS from a new, unlearned IPv4 and IPv6 address of the enrolled client were refused (reset), never routed directly; the learned IPv6 address was intercepted after the next table push; an unenrolled client on the same LAN went direct over IPv4 and IPv6. |
| Cache inventory URLs (17, 19; PXY-002, LOG-002) | `vop_cache::store_key::sanitize_url` (also used by guestd's inventory) redacts token-like path segments with the design-19 rule, in addition to removing user info, query and fragment. vop-icapd records are redacted by the controller's telemetry redaction when stored. | One shared sanitizer in `vop-domain` would need a new dependency there (`percent-encoding`, `url`); vop-cache mirrors the vop-telemetry rule instead. |
| Network IDS rules offline (14.1, 14.2; SEC-001, SEC-002, FAIL-001) | OPNsense 26.7 keeps the rule *source* in `/usr/local/etc/suricata/rules` (`rule-updater.py` = `configctl ids update`, which deletes metadata-listed files that are not enabled) and rewrites the *installed* set `opnsense.rules` from it with `installRules.py` (`configctl ids reload`), deleting every other `*.rules`/`*.txt` there. Offline rule content therefore goes into guestd's `[ids] offline_dir` (`/var/db/vopnsense/ids-rules`, with `version.txt`; `version_file` moved there). guestd (`ids_rules.rs`) acts only while the IDS model is enabled (`OPNsense/IDS/general/enabled` = 1). It copies each offline file that the model enables (`OPNsense/IDS/files/file`) into the source directory. A source file that is an online download is kept: it has OPNsense's `#@opnsense_download_hash:` marker or is newer than the offline copy. guestd then runs `configctl ids reload` when a file was written or is missing from the installed set, and re-checks the installed set. Nothing else in the product downloads rules (`UpdateCron` is rendered empty and the controller applies the model with `ids restart`). So when the model enables rule files and the installed set still has no active rule, guestd runs `configctl ids update` once (download, keeping enabled files whose download fails, then install). A set that is still empty afterwards is an error. This runs after every successful `ids start/restart/reload/update` (immediately; a failure fails the action) and from the 60 s background task, which backs off after failures (2 min, doubling to 30 min). A running network Suricata whose installed set has no active rule besides `OPNsense.rules`, or whose last load line in `/var/log/suricata/latest.log` says no rule was loaded, is reported not running by guestd health with the reason. As implemented (live stage 6): the log is OPNsense syslog format (`<pri>1 <time> <host> suricata <pid> - [meta ...] [tid] <Notice> -- <message>`); `latest.log` is a link OPNsense creates only at its first log rotation, so guestd reads the newest `suricata_<YYYYMMDD>.log` until it exists; the log is read backwards by load: a completed reload (`rule reload complete`, what `configctl ids reload` produces) is decided by the lines back to its `rule reload starting`, where the Warning "N rule files specified, but no rules were loaded!" (logged at OPNsense's notice level) makes it 0, a fault, an Info count line (not logged at notice level) counts, and neither leaves the count unknown with the installed-set check in force; a failed reload (`rule reload failed`) keeps the previous outcome; and lines of another Suricata process id than the newest record's do not count, so a restart that logged no count is unknown, not the old process's outcome; and after guestd's own `configctl ids reload\|update` a load line older than the request does not count until the reload's outcome is logged or 180 s passed (Suricata reloads asynchronously; the apply's verification ran one second before "rule reload starting"); a request that `configctl` refuses or fails is forgotten at once, because no reload follows. Without this the first start, which runs before the rules are installed and logs "no rules were loaded", would have marked the instance down for good once the link appeared. `/v1/versions` lists the fault in `errors` only while the network IDS is in use (model enabled or pid file live). It reports the offline `version.txt` only while every installed file's source copy equals its offline copy; otherwise the digest identifies the set (fail closed). | Live runs 8/9: rules copied straight into `opnsense.rules` were deleted by the threshold delivery's `ids reload`, leaving only `OPNsense.rules` (`ids_rules.files: 1`) while the instance ran without ET rules. The live-VM QA content step (`scripts/dev/live-vm/driver/src/qa_content.rs`) installs the QA ET rules and `version.txt` into `offline_dir`. |
| Guest OPNsense version (11.5, 22; UPD-001, UPD-003, REQ-005) | guestd health reports `opnsense_version` = `opnsense-version -v` (`product_version`, the full core version such as `26.7.11p1`; the firmware API and `pkg` print the core package spelling `26.7.11_1`); the series is its first two components (`vop_opnsense::compat::series`, used by `lookup`). Qualification records are matched with `compat::opnsense_version_matches`: both spellings of a patch level match each other (`26.7.11_1` = `26.7.11p1`, never `26.7.11` or `26.7.11_2`); a bare-series record (`26.7`) covers the series' release versions but never a pre-release or development build (`26.7-rc1`, `26.7.r1`), which need their own record. The most specific record decides: when records keyed by the patch level match, series records do not (`most_specific_opnsense`), so `[26.7 qualified, 26.7.12_1 incompatible]` refuses `26.7.12_1`/`26.7.12p1` and still admits `26.7.11_1`. vop-maintenance's `inventory_entry` and `matrix_compatible` compare through `versions::matrix_version_matches` (the same rule, `versions::opnsense_version_matches`; a controller test keeps the two crates in agreement). The controller's `sources::running_record` and `bundle_compatibility` apply it per guest bundle (a patch-level record for another bundle does not override; with the bundle unknown every bundle's records count, fail closed). `sources::resolve_for_firmware` is still called by the update check but no longer changes those answers: it drops a running record that the matrix refuses for the version the firmware now reports, and derives the running record from the firmware's installed version and the inventory's bundle when the backend has none (first check after a fresh install). The advisory evidence pairs name the installed patch level in package spelling and come from one function, `sources::running_evidence`, used both where evidence is recorded and where the gate reads it. The cached health value is re-read when `/usr/local/opnsense/version/core` changes, or after 300 s when that file cannot be read. | Live 26.7: health kept `26.7` after the in-place core update to 26.7.11p1 because guestd cached its first answer for its lifetime; a record keyed `26.7.11_1` never matched the reported `26.7.11p1`. Stage 6 closeout (review findings versions-1 to versions-4): a series record must not override a patch-level `incompatible` record (fail open), and the first check after an install showed the running combination unqualified. Tested (`the_most_specific_opnsense_record_decides`, `first_check_qualifies_the_firmware_version`, `a_refused_patch_level_is_never_qualified`, `recorded_evidence_matches_what_the_gate_reads`); not yet run live. |
| NDP observations (15.3; PRX-003, NET-005) | guestd's NDP log (`ndp-events.ndjson`, stream source `ndp`) carries contract `NdpObservation` records (`network`, `address`, `mac`, `seen_at`): new or changed neighbors at once and present ones again every 300 s (below the 10 min conflict and 15 min stale windows), none for removals. The network is the protected network of the entry's interface device (`config.xml` `<if>`, mapped through `[[network]]` or the `config.xml` fallback), else of the address's subnet; permanent, incomplete, link-local, multicast and unprotected (WAN, management) entries are not reported. The parser follows FreeBSD 15's netlink `ndp -an` format. | Live 26.7: guestd wrote its own `{ts, op, entry}` delta records, which the controller's `NdpObservation` parser rejected, so no enrolled IPv6 SLAAC/temporary address reached `vop_enrolled6`. |
| IPv6 enablement (11.4, 12; NET-005) | The controller's initial `config.xml` sets `system/ipv6allow` = 1. | OPNsense 26.7's interface-settings migration (`SET1_0_0`) sets `OPNsense/Interfaces/settings/disableipv6` = 1 when `ipv6allow` is absent, which left the protected networks and WAN without IPv6 addresses, RAs or NDP learning (live stage 6). |
| IPv6 interception on FreeBSD (15.2; PRX-001) | The default IPv6 form is `RdrGateway`: `rdr on N inet6 ... -> <IPv6 gateway address of N> port 3129/3130`, with the pass rules on that address and the include's listeners on it (15.1). A network whose IPv6 gateway is not known (a delegated prefix not yet learned) keeps the `::1` target, which fails closed. `RdrLoopback` (`-> ::1`) and `RouteToLoopback` stay selectable. | FreeBSD drops a packet that pf translated to `::1` when it arrived on a non-loopback interface (`in6_setscope`, "packets that violated scope rules"): with `-> ::1` the rdr rules counted packets but no state was created and IPv6 web traffic of enrolled clients timed out (live stage 6). |
| SNI exclusions (15.1; PRX-005) | `vop_noinspect_sni` is `ssl::server_name --client-requested`: only the name the client asked for (TLS SNI, else the CONNECT target) marks a connection as an approved exclusion. | Without the flag Squid also matched the server certificate's names, so a CONNECT sent inside a bumped connection to a server whose certificate names an excluded host was marked as an exclusion splice and tunnelled uninspected (live stage 6). os-squid's `bump_nobumpsites` keeps its own form; it decides only at step 3, after the client's SNI. |
| Recovery enrolled set (13.2, 15.3; FAIL-004, FAIL-005, PRX-003) | The proxy area forwards the enrolled set (`vop_recovery::EnrolledSet`, exactly the `vop_enrolled4/6` content) to recovery with `Lifecycle::enrolled_changed`, and pushes its own `vop_enrolled4/6`, only once the classification is *known*: it holds a lease read or NDP observations of this process (`EnrollState::grounded`), or no client is eligible. The lifecycle area keeps the set in `lifecycle.json` (`store::Persisted::enrolled`). Every new recovery runtime (`lifecycle::recovery::start`) gets the current set before its first health input: the one forwarded in this process, else the persisted one (what the guest's persisted tables hold), else a classification of the guest's leases read at once (`clients::enrolled_now`, 5 s limit); otherwise it starts without a set and logs a warning. The proxy area classifies once at its start, not after its first 15 s tick. A forward lock (`Lifecycle::forward_lock`) serializes `start` and `enrolled_changed`, and the proxy area holds `enrolled_tables_writer` for its whole refresh (link-layer withdrawal, ownership check, address push, link-layer policy). | Stage 6 closeout (review findings recovery-1 to recovery-3): a controller that started into an already-failed guest gave recovery no set, so an outage neither blocked nor routed the enrolled clients, and an ungrounded classification right after a restart pushed empty tables over the guest's persisted ones. Tested (`tests/lifecycle_failclosed.rs` restart cases, `a_set_forwarded_while_a_runtime_starts_reaches_it`); not yet run live. Open: see operations guide, "Known open items". |
| Image store (5.1, 11.1; IMG-002) | `<root>/images/` is flat: each verified image under its mirror name (`OPNsense-<ver>-nano-amd64.img`; a DVD image `OPNsense-<ver>-dvd-amd64.iso` is refused at provisioning, FG-01) with its manifest `<image>.json` (`vop_opnsense::images::StoredImage`, written by `download::acquire`), the download's `<image>.bz2.partial`/`<image>.partial` files until verification, and `retention.json`, the last retention plan (`image_store::apply`/`load_report`). `GET /images` (`ImageRetentionReport`, controller `maintenance::images`) shows each image's role (latest verified, previous known-good, in use, stored) and the run's limitations; reading never changes the store. | One manifest per image replaces the per-version directory of 5.1; the retention report lets the operator see why an image was kept or released (IMG-002). |
| Live-VM evidence checks (24; AV-001, AV-004) | `scripts/dev/live-vm/activation-checks.txt` counts an EICAR block as a detection only with evidence of the client's own transaction (block page naming the signature, a new clamd `INSTREAM` line, a new vop-icapd event in `icapd.events`, a c-icap detection line naming the client's URL, or c-icap lines beyond guestd's self-check with unchanged c-icap and guestd pids); clamd and c-icap logs are read from OPNsense's syslog targets. The c-icap overlay checks require the exact `c_icap_flags`, the running pid's argument list and the vOPNsense `VIRUS_FOUND` template. The driver records `block_page_self_check` only for guestd's success detail ("with the vOPNsense block page") of a running c-icap. | guestd's own self-check logs EICAR detections and could be counted as the client's; guestd's failure detail contains the same words as its success detail. Not yet run live. |
| Build summary (3.3; NET-004) | `build.sh`'s cargo test row reads `PASS (NET-004 netns tests skipped: N)` when the rogue-DHCP namespace tests (`tests/integration`, marker `SKIPPED (NET-004 namespace test)`) skipped because unprivileged user namespaces are unavailable. | A skipped hardware-free test must not read as passed (design 0 rule: skips are reported). |
| Host advisories (9; PRE-002) | Non-blocking host findings are a separate channel: `HostAdvisory` (`level` note or warning, `req`, `subject`, `message`, `remedy`, `ack_required`) in `PrerequisiteReport.advisories` and `HostInventory.advisories`, plus `PrerequisiteReport.notes` for facts that could not be read. Only `conditions` block activation. Non-blocking prerequisite conditions are reported as `note` advisories. The controller gets them from `HostPort::advisories` (`vop_host::discovery::HostDiscovery::host_check`, cheap facts only: NICs without the ethtool queries, the systemd unit states, file and `/proc` reads, and the read-only commands of the row "Host advisory detectors"); the "check prerequisites" activation step records the warnings in its own step message (`StepCx::note_step`; `steps[].message` of the operation), which later progress reports and the final message do not replace. `vopnsensectl host check` without a controller runs `local_check` (the OS gate plus advisories and notes) and, in text mode, prints each warning as a `warning:` line on stderr; the exit code is unchanged. The detectors are listed in the row "Host advisory detectors". The controller evaluates them with the roles of `support::host_check_config`: the applied configuration while vOPNsense is activated, otherwise (before the first activation, and after deactivate-and-restore, which keeps the applied revision) the newest open draft, the one the setup wizard activates; the activation's "check prerequisites" step uses the draft it activates (`host::evaluate_prerequisites_for`). `local_check` has no roles, so the role-dependent `access.*` warnings appear only through the controller. `HostInventory.advisories` of `GET /host/inventory` comes from `HostInventory::advisories` (the inventory-only `nic.*` and `storage.*` findings). The UI marks an `ack_required` advisory "(activation asks for an acknowledgement)"; the rows "Host administration path" and "Bootstrap firewall hint" describe what activation does with them. | Warnings that never block must not be mixed into the blocking conditions; facts the probe could not read are disclosed instead of guessed. |
| Host advisory detectors (9; PRE-001, NET-009, FAIL-003, QUAL-001) | `vop_host::advisories::evaluate` runs five detectors over cheap facts: `firewall` (ufw, firewalld, nftables), `forwarding` (libvirt networks, IP forwarding, br_netfilter), `netmgmt` (a NIC managed by NetworkManager and systemd-networkd at once, the dracut networkd catch-all, NetworkManager `conf.d` overrides), `access` (the host administration path; `ack_required` on `access.role_nic_session` and `access.no_admin_path`) and `platform` (CPU power, swap and PSI, oomd, GRUB and EFI boot order, other operating systems, desktop services, Wi-Fi). Whether ufw filters is read from `ENABLED=` in `/etc/ufw/ufw.conf`, never from `ufw.service` (always "active (exited)"); `/etc/ufw/user.rules` is root 0640, so a missing `vopmgmt0` rule is reported as "cannot be checked", and the live ruleset is not read (a note says so). `/etc/nftables.conf` is scanned for an input `policy drop`/`reject` and `flush ruleset`; included files are not inspected. `firewall.nftables_flush` is reported whenever `nftables.service` is active or enabled, because the stock unit's `ExecStop` is `nft flush ruleset` (a stop or restart removes the boot guard, the route guard and the management-link guard whatever the file says); `flush ruleset` in the file adds the reload case. While vOPNsense's fail-open fallback is active (recognized from `vop-ppp0` or a global address on `br-wan`/`br-lan` or their VLAN devices, because the helper's fallback record is root only) `forwarding.ipv4_on`/`ipv6_on` are notes that say not to turn forwarding off; once vOPNsense is activated they are notes as well (row "Forwarding advisories after activation"). Inventory errors carry the component ids `nics`, `services`, `network_management` and `platform` (`vop_host::inventory::COMPONENT_*`). A session through a bridge whose ports are all virtual (`virbr0` with VM taps) is attributed to no NIC; only a tunnel without lower devices is taken to run over the default-route NIC. Other-OS evidence ignores removable media and Microsoft basic data partitions with a known non-NTFS filesystem (FAT, exFAT, the installer's ISO9660). Read-only commands run only while the service they talk to runs, so none starts a service: `virsh -r net-list`/`net-dumpxml` while `libvirtd.service` is active (otherwise the autostart links and `/run/libvirt/network` state files; on a modular libvirt host the forward mode is then unknown when the network XML is root only), `networkctl list --json=short` while systemd-networkd is active, `nmcli` while NetworkManager is active, `busctl --auto-start=no` while power-profiles-daemon is active. Listeners and sessions are attributed to services by port (the owning process needs root). There is no `forwarding.vop_bridges_on` advisory. A NIC list that could not be read leaves the administration path unknown (no `access.*` advisory, a note). | Discovery stays unprivileged and must not start services by asking; unreadable facts are disclosed instead of guessed. Per-bridge forwarding is left to the helper, whose route guard makes it harmless (0.3 "Route guard"); from host discovery it would fire forever. |
| Host inventory additions (9; QUAL-001, HW-02, HW-07, HW-08) | `HostInventory` gains `platform` (DMI identity, CPU power, PSI, GRUB defaults, EFI boot order, other operating systems, non-loopback listeners) and `RuntimeRootFs::shared_with` (`/home`, `/root` on the same device). Per NIC: `fixed_offloads` (`[fixed]` features of `ethtool -k`, `rx-vlan-filter` now among the recorded offloads), `private_flags` (`ethtool --show-priv-flags`; EOPNOTSUPP is silent), `firmware_version` (`ethtool -i`), `master`/`lower` (sysfs), and `networkd_file`/`nm_state`/`nm_connection` (only in `inventory()`, not in `nics()`, which the management discovery also uses). Partitions carry the udev filesystem and GPT type. `HostInventory::advisories(roles)` adds `nic.vlan_filter_fixed` (warning on the LAN NIC), `nic.fw_lldp` and `storage.runtime_root_shared` (a note: a runtime root on the filesystem of the home directories is the normal single-filesystem layout, not a fault; on the MS-A2 the runtime root goes on the separate `/srv` volume created at the 2026-12-16 reinstall, where the note does not appear). The qualification profile gains `nic.<id>.private_flags`/`firmware`, `system.*`, `power.*`, `boot.*`, `host.network_services` and `host.wifi_up`, so profiles recorded before have a different fingerprint. The GRUB settings come from `/etc/default/grub` and `grub.d/*.cfg` (the last assignment wins); `/boot/grub/grub.cfg` is root only. `HostInventory::to_api` (`GET /host/inventory`, the QUAL-001 evidence of `HostInventoryRecorded`) carries `advisories`, `qualification_profile` and `qualification_fingerprint`, and per NIC `master`, `networkd_file`, `nm_state` and `nm_connection`. `platform`, `shared_with`, `lower`, `fixed_offloads`, `private_flags` and `firmware_version` are not separate API fields. The profile carries `private_flags`, `firmware_version` and part of `platform` (DMI system and firmware identity, CPU power, GRUB defaults, the first EFI boot entry, other operating systems, and the network services derived from the listeners); `fixed_offloads` reaches the API only through `nic.vlan_filter_fixed`, `shared_with` only through `storage.runtime_root_shared`, and `lower` and the PSI figures not at all. The memory findings (`memory.swap`, `memory.pressure`, `memory.oomd`) are host-check advisories of `GET /host/prerequisites`, not inventory advisories. `vop-qual` records the fingerprint and the number of profile items in the observed text of `HostInventoryRecorded` ("no qualification fingerprint" when the controller sends none). `HostDiscovery::managed_nics` is `nics()` without ethtool plus `networkctl`/`nmcli` (only while their service runs), for callers that need the network-manager fields without a full inventory (`HostPort::nics`). | These are the QUAL-001 facts HW-02, HW-06 to HW-10 ask to record; the ethtool and runtime-root findings need the full inventory and stay out of the cheap host check. |
| Host administration path (9, 12.1; NET-010, HW-01) | `areas::lifecycle::admin_path::ensure_admin_path` runs the host check with the roles of the configuration being applied and records its `access.*` warnings on the step. When one is `ack_required` (`access.role_nic_session`, `access.no_admin_path`) it requests one approval (`ApprovalSubject::Other`, disruptive, so typed `APPROVE`) and waits up to the approval wait: a denial, an expiry or no decision fails the operation; without an operator (a start not requested by one) it fails with the warnings in the message. Activation runs it as the read-only step "host administration path" after "check prerequisites" and before anything on the host changes (approval kind `activation`). A configuration apply runs it as the step `host-admin-path` (approval kind `config_apply`, through `ApplyPorts::acknowledge_host_access`) before the rogue DHCP gate when an applied configuration exists and the stable identity of the WAN or LAN NIC changes; renaming a NIC is no change. The activation step records the roles it checked (`admin_path::record_checked`), and the apply leaves the step out while that activation runs and applies the same roles (`admin_path::checked_by_running_activation`). Without that, a re-activation after deactivate-and-restore (which keeps the applied revision, so the activation's apply has a previous configuration) would ask a second time, after its topology step has already moved the NICs. The plan presents the access warnings before activation. A local console remains a valid administration path. | Design 12.1 says the role NICs lose their host addresses; a session over them drops. The spec has no acknowledgement for this; it is an approval rather than a refusal because a host administered only from its local console is a valid setup (the appliance host is one, HW-01). |
| Draft validation host warnings (6, 12.1; NET-001, NET-010, HW-05) | `POST /config/drafts/{id}/validate` adds the `warning` issues of `vop_network::validate::validate_network` for the draft's role NICs (`areas::lifecycle::host::draft_host_warnings`): host addresses or the default route on a role NIC, a non-vOPNsense systemd-networkd `.network` file whose name sorts before `00-vopnsense-port-<nic>.network` (`vop_contracts::privileged::NETWORKD_PORT_PREFIX`, shared with the helper's renderer; networkd applies the first matching file in lexical order), a role NIC enslaved to another bridge or bond (`master`), and an active NetworkManager connection on a role NIC (not one NetworkManager only reports as `externally` managed). The NICs come from the cached inventory, else from `HostPort::nics` (`HostDiscovery::managed_nics`, no ethtool); a validation never collects a full inventory. Error-severity issues from these host facts are left out, the warnings are not stored with the draft, and `valid` is unchanged. When `HostPort::nics` reports that some NIC facts could not be read (`NicList.errors`, for example `nmcli` failing while NetworkManager runs; component `nics` or `network_management`), one more warning on `interfaces` says that the warnings above may be missing. | Host facts are volatile; a draft must not turn invalid because a NIC lost its address. The role checks that block run again at activation and apply against a fresh inventory. |
| Bootstrap firewall hint (9; NET-009, HW-03) | When the unattended bootstrap fails, or `vop-guestd` does not answer after it, the activation's error adds "the host firewall may be dropping the guest's connections to the controller on vopmgmt0" with the first warning of the cached prerequisites report among `vop_host::firewall::GUEST_INPUT_IDS` (`firewall.ufw`, `firewall.firewalld`, `firewall.nftables`; not `firewall.ufw_forward` or `firewall.nftables_flush`, which concern forwarding and the boot guard). The setup wizard's review step and the Activate dialog list the same warnings with the `ack_required` ones. The id list is `vop_contracts::api::GUEST_INPUT_FIREWALL_IDS`; vop-host uses it and the UI gets it from the generated `constants.ts`. | A dropped input path on `vopmgmt0` shows only as a bootstrap timeout; the host check already knows the likely cause. The live ruleset is not read, so it stays a hint. |
| NetworkManager drop-in (12.1; NET-001) | The helper writes `unmanaged-devices+=` (append), not `unmanaged-devices=`. | A plain `=` in a later `conf.d` file replaces the host's own unmanaged list (for example devices another tool keeps away from NetworkManager). |
| Host network capture (12.1; NET-010) | `CaptureHostNetwork` copies four directories: `/etc/netplan`, `/etc/NetworkManager/system-connections`, `/etc/NetworkManager/conf.d` and `/etc/systemd/network` (`vop_contracts::privileged::HOST_NETWORK_CAPTURE_DIRS`, used by both the helper and `vop_network::capture::CAPTURE_DIRS`). `/etc/ppp/peers` is not captured or restored. The command outputs are `ip-addr.json`, `ip-link.json`, `ip-route4.json`, `ip-route6.json` and `nft-ruleset.nft` (`HOST_NETWORK_CAPTURE_OUTPUTS`), and `manifest.json` (`HOST_NETWORK_CAPTURE_MANIFEST`) lists the copied files and holds the captured forwarding and bridge-netfilter sysctls; the controller's capture summary is built from the same constants. `RestoreHostNetwork` writes those sysctls back itself, after the NetworkManager reload; the controller sends no separate `SetSysctl` for them (it used to read a `sysctl.json` that the helper never writes, so nothing was restored that way). | One list for what the helper copies and writes and what the controller describes; a test in each crate holds them equal. |
| Guest VM directory (5.1, 22) | `<root>/vm`, `<root>/cache` and `<root>/images` are `vopnsense:vopnsense` 0750 (setgid cleared); `vopnsense-install` re-asserts this on install and upgrade and leaves a symlink or non-directory in their place untouched with a warning. | A root created in setup mode or by hand could leave the VM directory unwritable for the controller (snapshot overlay and saved XML). |
| Runtime root of an installed controller (4.2, 5.1, 8) | In normal mode `POST /setup/runtime-root` accepts only the root named in `install.toml` (or the controller's current root without one); a different path is refused (`invalid_state`) with the remedy `scripts/host/install-service.sh --runtime-root <path>`; data is not moved. The installed root is opened at start (`RuntimeRoot::open` with the UUID in `install.toml`); a missing or replaced root stops the start with exit 69 (`DaemonError::Unavailable`), and the remedy is restoring the directory with its marker or the same reinstall, which creates an empty root and records its UUID. | The tmpfiles ACL conf, the `ReadWritePaths` drop-ins, the helper's `install.toml` and the next start all name the installed root; the controller cannot rewrite them (`ProtectSystem=strict`), so adopting another root would leave them pointing at the old one. |
| Route guard (8, 12.1, 13.3; FAIL-003, HW-04) | Fail-closed no longer depends on the forwarding sysctls. Activation's boot guard step also loads the nftables table `inet vopnsense_failclosed` (`vop_network::nft::route_guard`): a `forward` chain at priority -200 that drops every routed packet whose input or output interface is a vOPNsense interface. The table stays loaded in normal operation, the helper persists it to `/etc/nftables.d/vopnsense_failclosed.nft`, and it is approval-exempt like the boot guard. `HostForwardingStatus` reports `route_guard_loaded`; `forwarding_disabled()` is now: boot guard loaded, fallback table not loaded, and either the route guard loaded or every forwarding reading known and 0. An activation rollback removes the route guard (table and persisted file) in the topology step's undo, after `RestoreHostNetwork` succeeded; the boot guard step's undo removes only the boot guard. If loading the route guard fails, the step removes the boot guard it loaded. | libvirt's NAT network writes `net.ipv4.ip_forward` 0->1 when it starts, and the kernel then sets every interface's IPv4 `forwarding` (and `conf/default`) to 1, `br-wan` and `br-lan` included. The sysctl-based check could then never pass, and the host could route between the bridges. The same happens on any host where something turns `ip_forward` on. Bridged frames do not pass the `inet` forward hook while bridge netfilter is off, so the guard stops only host routing. Removing the guard only after the restore, as deactivate-and-restore does, keeps the host closed when the restore fails and the bridges stay. |
| Route guard interfaces (12.1, 13.3) | The guard names `br-wan`, `br-lan`, `br-wan.*`, `br-lan.*` (nft interface-name wildcards for the VLAN devices), `vop-ppp0` and `vopmgmt0`, in one set used for both `iifname` and `oifname`. | The fail-open profile routes on the VLAN devices and on `vop-ppp0`; the plan named only the bridges and `vopmgmt0`. `vopmgmt0` must never be routed (NET-009). |
| Route guard and fail-open (13.3; FAIL-004) | `FallbackActivate` removes the route guard (live table only) after the fallback table and the fail-open bridge table are loaded; a failed removal runs the deactivation's undo (fallback table and record removed, route guard loaded again) and fails the activation. `FallbackDeactivate` loads it again (the profile's `failclosed.nft`, else the persisted file) after the normal bridge table and before it deletes `inet vopnsense_fallback`, so there is no unguarded moment; when it cannot be loaded (an `nft` error, an invalid persisted file) the operation fails there and keeps the fallback table, the forwarding sysctls and the record, and recovery retries it (deactivate-and-restore, which sends `FallbackDeactivate` first while a fallback record exists, stops there too and can be run again). `FallbackVerify`'s `fallback_table` check fails while the route guard is loaded. The persisted file is kept during fail-open, so a reboot comes back closed. The helper start skips the route guard while its fallback record exists. The fallback profile gains `failclosed.nft`, validated to declare the table. The fallback also writes `net.ipv4.conf.<if>.forwarding=1` (see "Fallback IPv4 forwarding"). | The fallback routes on exactly the interfaces the guard closes. Loading the guard before the fallback table is removed keeps the host closed if deactivation stops halfway; going on without it would leave the host routing with neither table. A route guard loaded again behind the fallback (a restart of the boot-guard unit, or a manual `nft -f` of the persisted file) would drop everything the fallback routes while every other check passes. |
| Route guard at boot (4.2; FAIL-003) | `vopnsense-boot-guard.service` has a second `ExecStart=-/usr/sbin/nft -f /etc/nftables.d/vopnsense_failclosed.nft` (the `-` tolerates installs activated before the guard existed). It has `ReloadPropagatedFrom=nftables.service` and an `ExecReload=-` that reloads the route guard only, never the boot guard, and skips it while `inet vopnsense_fallback` is loaded (`/bin/sh -c 'nft list table inet vopnsense_fallback || nft -f …'`). systemd propagates a reload only to an active unit: the unit becomes active at the first boot with the boot guard file in place, and activation does not start it, so until that reboot a reload of `nftables.service` with `flush ruleset` removes the route guard until the helper's or the controller's next start. The helper re-applies the persisted route guard after the boot guard when it starts; the controller loads it when it brings the VM up (row "Route guard at controller start"). Deactivate-and-restore removes the route guard (table and persisted file) after `RestoreHostNetwork`, which removes the persisted boot guard file (row "Boot guard file at deactivate-and-restore"); `vopnsense-install --uninstall` treats `vopnsense_failclosed.nft` like `vopnsense_boot_guard.nft` (refused without `--keep-network-guard`, kept with the unit). | Both run at sysinit, before libvirt starts its networks. Reloading the boot guard could block VM taps the controller has already released. A reload of `nftables.service` with `flush ruleset` would otherwise remove the route guard until the next helper start. During fail-open the guard would drop what the fallback routes; a reload that flushed the fallback table loads it, so the host is closed rather than routing unfiltered. A restart or stop of `nftables.service` still removes it. Removing the guard only after the bridges are gone keeps the host closed if the restore fails. |
| Route guard in recovery (13.3; FAIL-003) | `RecoveryConfig.route_guard` and `Step::RouteGuard` (`NftPurpose::RouteGuard`, never classed as enabling forwarding) come after `Guard` in every fail-closed runner: entry, fallback-activation failure and relapse. A `VerifyClosed` failure rewinds to `Guard`, so both guards are applied again. Nothing releases the route guard on exit. The episode's `activation_end` is stamped when the route guard is loaded, so the automatic restart is still issued after the closed state is in place. `RecoveryConfig::bridge_normal` is the boot guard removal; its documentation now says so. | The closed state is boot guard plus route guard. |
| Route guard at controller start (13.3; FAIL-003, HW-04) | `areas::lifecycle::vm::bring_up` (controller start, VM start, the end of a guest snapshot operation) asks the helper for `HostForwardingStatus` after the boot guard step (which it skips when it adopts a running VM) and loads the route guard (`recovery::ensure_route_guard`, `NftApply` of `vop_network::nft::route_guard`, persisted like at activation) when neither `route_guard_loaded` nor `fallback_loaded` is set. A failure is logged and does not stop the bring-up; recovery's fail-closed path still loads both guards. The boot guard is never loaded this way for a running VM. | An installation activated before the route guard existed has no persisted guard file, and a stop or restart of `nftables.service` (`nft flush ruleset`) removes the live table. Restarting the controller is the remedy the host check gives after such a flush; restarting the helper would load the boot guard as well and drop all bridged traffic of the running VM. During fail-open the guard would drop what the fallback routes. |
| Forwarding advisories after activation (9; FAIL-003, HW-04) | Once vOPNsense is activated (`br-wan` or `br-lan` exists, `vop_host::forwarding::topology_applied`), `forwarding.libvirt_network.*`, `forwarding.ipv4_on` and `forwarding.ipv6_on` are notes; the libvirt note says nothing needs doing while the route guard is loaded, and the forwarding notes have no remedy. Before activation they stay warnings with their remedies. Whether the route guard is loaded is root-only, so the controller adds it: while activated, `GET /host/prerequisites` asks the helper for `HostForwardingStatus` and `vop_host::forwarding::route_guard_advisories` adds the warning `forwarding.route_guard` (subject `inet vopnsense_failclosed`, remedy: restart `vopnsensed.service`, not the helper) when neither the route guard nor the fallback table is loaded; when the helper cannot answer, a note says the state is unknown. `vopnsensectl host check` (offline) cannot ask the helper and has no such advisory. | Discovery stays unprivileged. A permanent warning after activation on every host where libvirt turned forwarding on (this host) would hide the warning that matters, a missing route guard. |
| Boot guard file at deactivate-and-restore (12.1, 13.3; NET-010, FAIL-003) | A successful `RestoreHostNetwork` removes `/etc/nftables.d/vopnsense_boot_guard.nft` as its last step, after the topology record; its message says so. `NftApply` still never deletes the persisted boot guard (a removal script keeps it). The guard table names are contract constants (`NFT_BOOT_GUARD_TABLE`, `NFT_ROUTE_GUARD_TABLE`) used by the network crate, the helper and recovery; a helper test checks that `vopnsense-boot-guard.service` and `vopnsense-install` name the same files. | With the bridges gone, the unit would load the file at every boot for nothing, and `vopnsense-install --uninstall` refuses while it exists; operators had to remove it by hand. Removing it only after a successful restore keeps FAIL-003's guard at every boot while vOPNsense is active, a failed restore included. |
| Bridge netfilter (12.1; NET-001) | `ApplyHostTopology` turns bridge netfilter off. When `/proc/sys/net/bridge` exists (`br_netfilter` loaded), it writes `net.bridge.bridge-nf-call-{iptables,ip6tables,arptables}=0` for each key not already 0. This happens before any file is written and also on the unchanged path, and the result message lists the keys. A failed write fails the operation. Deactivate-and-restore puts back the values the capture recorded. `sysctl -w` does not survive a reboot, so the helper's start writes the keys again while a topology is applied (after it re-applied the guards; a failure is logged). The module loaded after the helper started (for example by Docker) is not detected (see `docs/operations.md`, "Known open items"). | With bridge netfilter on, bridged frames pass the `inet` forward hook with the bridge as input and output interface, so the route guard (and a host firewall's FORWARD policy) would drop all bridged traffic. Design 12.1 assumed the module is not loaded, but nothing enforced it. |
| Fallback IPv4 forwarding (13.3) | The fallback profile's sysctls also set `net.ipv4.conf.<if>.forwarding=1` for `br-wan`, the WAN link when it is not `br-wan`, and every protected host interface (bridge and VLAN devices). These are captured and reverted like the other keys. | Writing 1 to an `ip_forward` that already reads 1 does not reset per-interface values. If they had been zeroed, fail-open would not route, and `FallbackVerify` reads back only `ip_forward`. |
| NetworkManager release check (12.1; NET-001, HW-05) | After the ports join their bridges, `ApplyHostTopology` polls `nmcli -g GENERAL.STATE device show <nic>` and `ip -j addr show dev <nic>` for both NICs. A state other than 10 (unmanaged), or a global address left on a NIC, is a warning in the operation's result, not a failure. nmcli exit 8 (NetworkManager not running), or nmcli missing, skips the check. The activation's "apply host bridge topology" step and the configuration apply's `host-topology` step keep the helper's result message (these warnings and the bridge netfilter keys turned off) as their step message (`steps[].message`). | The check becomes an error only after the live HW-05 check confirms that NetworkManager reports state 10 after `nmcli general reload conf`. |
| NetworkManager restore (12.1; NET-010, HW-05) | `RestoreHostNetwork` runs `nmcli connection reload` before `nmcli general reload`. | `nmcli general reload` (SIGHUP) re-reads `NetworkManager.conf` and DNS, not the restored connection profiles. |
| Host resource metrics (19; MON-001, PERF-003, HW-06, HW-09) | The host sampler reads `/proc` and `/sys` itself (no `sysinfo`). Besides CPU, RAM, disk, uptime and NICs it samples swap (`host.swap.total`, `host.swap.used`), PSI memory pressure (`host.mem.pressure.{some,full}.{avg10,avg60}`, percent), the CPU temperature per hwmon sensor of the `k10temp`, `zenpower` and `coretemp` drivers (`host.cpu.temp`, label `sensor`, e.g. `k10temp/Tctl`; one unavailable sample without such a driver) and the lowest, mean and highest `scaling_cur_freq` over the cpufreq policies (`host.cpu.freq.{min,avg,max}`). `MetricUnit` gains `celsius` and `hertz`; a metric name segment may contain digits after its first letter (`avg10`). `TelemetryExportRequest` gains an optional `metrics` list that restricts a metrics export to those names (at most 64, checked before the export operation starts: 400 otherwise; absent or empty: all). The label names are contract constants (`vop_contracts::metrics::LABELS`, generated as `METRIC_LABELS`); the GUI store keys series without the `host` label, which the host sampler puts on every host series with one value per appliance. | The list in 19 has no swap, pressure, temperature or clock figure. The qualification items HW-06 (memory headroom and systemd-oomd) and HW-09 (thermal throttling in a small case) need them as time series, and PERF-003 asks to record "thermal or resource bottlenecks". Tested with values read on the MS-A2; not yet run under load there. |
| Host resource record (24.2; PERF-003, REL-001, QUAL-003) | After the LoadgenMatrix step (AT-32, FG-07) and after the soak (AT-33), whatever their outcome, vop-qual exports the host resource series (CPU, memory, swap, PSI, CPU temperature and clock, disk) for the trial windows (`started_at` to `finished_at` of the trial evidence the matrix lists) or the soak window through `POST /telemetry/export`: one export for the soak, and one per group of trials less than 15 minutes apart, so an export covers trial time and not the days between trials. It waits up to 300 s for each operation, keeps only the rows inside each requested window, and keeps the rows as `logs/host-resources.jsonl`, per-series and per-trial minimum, maximum and mean in `raw.host_resources` and the peaks in the observed text. A failed export is stated there (with its window when there are several); the record never changes the verdict. | The controller already keeps the series for the retention window, so the harness reads them back after the trials (which vop-loadgen runs on the clients, before vop-qual) instead of sampling the host itself. |
| Diagnostics journal (22; CFG-002, HW-06) | The bundle's logs also hold `journalctl -u systemd-oomd.service -n 1000` as `host-journal.txt`, a separate command so the controller units' 5000 lines cannot push oomd's lines out. The controller reads it with its existing `systemd-journal` group. `PrivOp::ReadJournal` is not involved: it reads only the privileged helper's own operation journal and has no unit list. vop-qual does not read the journal. | Ubuntu runs systemd-oomd, which kills cgroups under memory pressure or heavy swap use; HW-06 asks to check that it kills nothing during FG-07 and the soak. A bundle taken at the soak's evidence checkpoint keeps its kills. |

---

## 1. Architecture overview

### 1.1 Processes

| Process | Runs on | Identity | Source | Purpose |
|---|---|---|---|---|
| `vopnsensed` | Ubuntu host | system user `vopnsense` (groups `libvirt`, `kvm`) under systemd | `services/controller` (links every `services/*` library) | Single controller: desired/applied state, orchestration, health, recovery, telemetry ingestion, API |
| `vopnsense-privileged` | Ubuntu host | root, systemd, `ProtectSystem=strict` sandbox | `services/privileged` | Executes a closed set of typed privileged operations for the controller. No shell. |
| `vopnsensectl` | Ubuntu host | invoking operator | `services/controller/src/bin/vopnsensectl.rs` | CLI used by `run.sh` and the `scripts/ops/*` wrappers |
| `vopnsense-native` | Ubuntu desktop session | operator | `ui/native` (Tauri 2) | Native GUI |
| Browser GUI | any local browser | operator | `ui/web` + `ui/shared` assets, served by `vopnsensed` | Browser GUI |
| `vop-guestd` | OPNsense guest (FreeBSD) | root (rc.d) | `services/opnsense/guestd` | Guest agent: applies config, collects telemetry, cache inventory, enrollment aliases, Squid ACL helper |
| `vop-icapd` | OPNsense guest | `squid` group, dedicated user `vopicap` | `services/proxy/icapd` | ICAP REQMOD/RESPMOD: payload Suricata replay, oversize/quarantine, policy verdicts, probe responder |
| `suricata` (network) | guest | OPNsense-managed | stock | Routed IDS/IPS on WAN/LAN/VLANs (netmap) |
| `suricata` (payload) | guest | started by `vop-guestd` | stock binary, vOPNsense config | Inspects synthetic plaintext flows that `vop-icapd` injects on `tap` |
| `squid`, `c-icap`, `clamd`, `freshclam` | guest | OPNsense plugins `os-squid`, `os-c-icap`, `os-clamav` | stock | Proxy, cache, antivirus |
| `Install-vOPNsenseCA.ps1` | client devices | client administrator | `scripts/client` | Client trust lifecycle |

### 1.2 Data and control paths

```text
                    Ubuntu host                                         OPNsense guest (KVM)
 ┌──────────────────────────────────────────────────┐       ┌─────────────────────────────────────────────┐
 │ vopnsense-native ─┐                               │       │                                             │
 │ browser (loopback)┼─HTTPS/UDS─► vopnsensed ───────┼─mTLS──┼─► vop-guestd ──► config.xml / configctl     │
 │ vopnsensectl ─────┘     │  ▲        │  (mgmt net)  │  :8443│       │  ▲ telemetry stream (eve, squid,   │
 │                         │  │        └─REST/HTTPS───┼───────┼─► OPNsense API   │   store.log, filterlog)  │
 │       vopnsense-privileged (UDS, typed ops)        │       │                                             │
 │            │ nft, networkd, dnsmasq, apt, libvirt  │       │  LAN/VLAN ─pf rdr(enrolled)─► squid ──ICAP──►│
 │  br-wan ◄──┴── phys WAN NIC                        │       │      vop-icapd ─tap─► suricata(payload)     │
 │  br-lan ◄───── phys LAN NIC (VLAN-aware)           │       │      └─chain─► c-icap ─► clamd              │
 │    │ │  vnet taps (virtio, vhost, multiqueue)      │       │  suricata(network, netmap) on vtnet0/1      │
 │    └─┴──────────────────────────────► vtnet0 (WAN), vtnet1 (LAN trunk), vtnet2 (mgmt)                  │
 └──────────────────────────────────────────────────┘       └─────────────────────────────────────────────┘
```

- In normal operation `br-wan` and `br-lan` carry **no host IP addresses**. Only the guest routes between them. The optional Ubuntu IPv4 client reaches the guest through a separate virtual interface (12.1).
  - *As implemented (0.3 "Route guard")*: the host's routing is closed by the nftables table `inet vopnsense_failclosed`, not by the sysctls. `ip_forward` and the per-bridge `forwarding` may read 1 (libvirt's NAT network turns them on).
- The management network `vopnsense-mgmt` is a libvirt **isolated** network (no forwarding, no NAT) between a host-only bridge `vopmgmt0` and guest `vtnet2`.
- Packets never pass through the controller. The controller only observes and administers (source-tree design rule).

### 1.3 Controller internal structure

```text
vopnsensed
 ├── api        (axum routers: /api/v1/*, SSE /api/v1/events, static UI assets)
 ├── auth       (UDS peercred, session store, one-time login tokens, CSRF)
 ├── state      (AppState machine, capability registry, alarms)
 ├── ops        (operation engine: long-running tasks with progress, cancellation, audit)
 ├── config     (desired config store, validation, plan/diff, transactions, revisions)
 ├── approvals  (pending approvals: config apply, updates, rules, VM shutdowns, rotation)
 ├── modules    (host, virt, opnsense, network, recovery, filtering, proxy, malware, cache, certs, telemetry, maintenance)
 ├── guest      (mTLS client to vop-guestd, OPNsense REST client)
 ├── privileged (typed client of vopnsense-privileged)
 └── bus        (tokio broadcast of DomainEvent → SSE, telemetry store, alarms)
```

---

## 2. Source tree (final)

The existing folders are kept. **New** marks files or folders this design adds; **replace** marks scaffold placeholders whose content is regenerated.

```text
2026/2026-12.vOPNsense/                    (installed copy: ~/git/vOPNsense, DEV-002)
├── MODULE.bazel                 replace: rules_rust, crate_universe, aspect_rules_js, aspect_rules_esbuild, toolchains_llvm, platforms
├── MODULE.bazel.lock            new (generated, committed)
├── .bazelversion                new (recorded by build.sh)
├── .bazelrc                     replace
├── BUILD.bazel                  replace: //:all_products, //:skeleton kept
├── Cargo.toml                   new: workspace (members below)
├── Cargo.lock                   new (generated, committed)
├── package.json, pnpm-lock.yaml, pnpm-workspace.yaml   new (ui/shared, ui/web, ui/native frontend)
├── tsconfig.base.json           new
├── build.sh, run.sh             replace
├── bazel/
│   ├── platforms/BUILD.bazel            new: linux_x86_64, freebsd_x86_64
│   ├── toolchains/BUILD.bazel           new: llvm toolchain + FreeBSD sysroot
│   ├── toolchains/freebsd_sysroot.bzl   new: repository rule (official base.txz, sha256 recorded)
│   ├── rules/vop_rust.bzl               new: vop_rust_library/binary/test macros (lints, req-header check)
│   ├── rules/guest_bundle.bzl           new: packages FreeBSD binaries + rc.d + configs into a tarball
│   └── dependencies/versions.bzl        new: generated version manifest (by build.sh)
├── shared/
│   ├── domain/    src/{lib.rs, config.rs, state.rs, capability.rs, network.rs, policy.rs, enrollment.rs,
│   │                   cache.rs, security.rs, events.rs, units.rs, ids.rs, validation.rs}
│   ├── contracts/ src/{lib.rs, api.rs, privileged.rs, guest.rs, errors.rs, ts_export.rs}
│   └── storage/   src/{lib.rs, runtime_root.rs, db.rs, migrations/*.sql, atomic.rs, secrets.rs, bootstrap.rs}
├── services/
│   ├── controller/ src/{main.rs, app.rs, api/*.rs, auth.rs, ops.rs, state.rs, approvals.rs, guest_client.rs,
│   │                    opn_api.rs, privileged_client.rs, bus.rs, single_instance.rs}
│   │               src/bin/vopnsensectl.rs                                              new
│   ├── privileged/ src/{main.rs, ops/*.rs, allowlist.rs, journal.rs}
│   ├── host/       src/{lib.rs, discovery.rs, cpu.rs, memory.rs, storage.rs, nics.rs, packages.rs, hypervisors.rs, prereq.rs}
│   ├── virtualization/ src/{lib.rs, domain_xml.rs, lifecycle.rs, restart_limiter.rs, exclusivity.rs, resources.rs, console.rs}
│   ├── opnsense/   src/{lib.rs, images.rs, verify.rs, bootstrap.rs, config_xml/*.rs, api.rs, firmware.rs, plugins.rs, compat.rs}
│   │   └── guestd/ new crate vop-guestd (FreeBSD): src/{main.rs, apply.rs, telemetry.rs, cache_inventory.rs,
│   │                    enrollment.rs, aclhelper.rs, health.rs, payload_suricata.rs, server.rs}
│   ├── network/    src/{lib.rs, capture.rs, host_topology.rs, networkd.rs, nm.rs, validate.rs, wan.rs, lan.rs, vlan.rs,
│   │                    mgmt.rs, fallback_render.rs, nft.rs, dnsmasq.rs}
│   ├── recovery/   src/{lib.rs, health.rs, classify.rs, policy.rs, failclosed.rs, failopen.rs, timing.rs}
│   ├── filtering/  src/{lib.rs, rules_inventory.rs, approvals.rs, exceptions.rs, ids_mode.rs, events.rs, coverage.rs}
│   ├── proxy/      src/{lib.rs, squid_conf.rs, enrollment.rs, classification.rs, exclusions.rs, probe.rs, quic.rs}
│   │   └── icapd/  new crate vop-icapd (FreeBSD): src/{main.rs, icap/{parser.rs, server.rs, chunked.rs},
│   │                    replay/{tap.rs, tcp_synth.rs}, verdict.rs, oversize.rs, quarantine.rs, probe.rs, telemetry.rs}
│   ├── malware/    src/{lib.rs, limits.rs, clamd_conf.rs, cicap_conf.rs, quarantine_policy.rs, reinspect.rs}
│   ├── cache/      src/{lib.rs, capacity.rs, eligibility.rs, squid_store.rs, inventory.rs, metrics.rs}
│   ├── certificates/ src/{lib.rs, ca.rs, leaf_policy.rs, fingerprint.rs, export.rs, rotation.rs, admin_tls.rs, mtls.rs}
│   ├── telemetry/  src/{lib.rs, ingest.rs, store.rs, retention.rs, query.rs, export.rs, redact.rs, metrics.rs}
│   └── maintenance/ src/{lib.rs, updates.rs, advisories.rs, backup.rs, restore.rs, diagnostics.rs, versions.rs}
├── ui/
│   ├── shared/   replace: TypeScript core (src/{api/, transport/, store/, components/, tabs/{monitoring,configuration,
│   │             filtering,proxy}/, generated/ (ts-rs output), i18n/en.ts, styles/}); src/lib.rs removed
│   ├── web/      src/{main.ts, transport_http.ts}, index.html, BUILD.bazel (esbuild bundle → //ui/web:dist)
│   └── native/   Tauri 2: Cargo crate (src/{main.rs, uds_bridge.rs, tray.rs, notify.rs}), tauri.conf.json,
│                 capabilities/default.json, frontend entry src-ui/main.ts (TauriTransport); src/tabs/*.rs removed
├── packaging/
│   ├── systemd/  vopnsensed.service, vopnsense-privileged.service, vopnsense-privileged.socket, vopnsense.sysusers, vopnsense.tmpfiles
│   ├── authorization/ com.vopnsense.install.policy (polkit), README.md
│   ├── opnsense/ rc.d/{vop_guestd, vop_icapd, vop_payload_suricata}, templates/{*.xml.tera, squid/*.conf.tera,
│   │             suricata-payload.yaml.tera, c-icap/*.tera, clamd.conf.tera}, bootstrap/first-boot.sh.tera
│   └── client/   enrollment-package manifest template, INSTALL.md template
├── scripts/  (existing files, implemented; see Section 23)
├── tests/
│   ├── unit/README.md (unit tests live in crates)
│   ├── integration/  Rust crate vop-itest: fake libvirt, fake guest, fake privileged, API contract tests
│   ├── acceptance/   Rust crate vop-qual: AT-01..AT-39 procedures, evidence writer
│   ├── feasibility/  FG-01..FG-08 procedures (in vop-qual)
│   ├── performance/  vop-loadgen (Rust): TEST-P01..P05 driver + iperf3 wrapper
│   ├── soak/         soak schedule definitions (TOML) consumed by vop-qual
│   └── fixtures/     certs/, suricata/vop-test.rules, av/ (EICAR generator, not stored raw), http-origin/ (vop-origin crate)
└── docs/  vOPNsense.spec.md (unchanged), vOPNsense.design.md (this), source-tree.md, script-inventory.md,
           qualification.md (updated), operations.md (new), recovery.md (new), client-enrollment.md (new)
```

Cargo workspace members: `shared/domain`, `shared/contracts`, `shared/storage`, `services/*` (13 libraries plus `controller` and `privileged` binaries), `services/opnsense/guestd`, `services/proxy/icapd`, `ui/native`, `tests/integration`, `tests/acceptance`, `tests/performance`, `tests/fixtures/http-origin`. Crate names use the `vop-` prefix (`vop-domain`, `vop-contracts`, ...), except the three product binaries, which keep their spec names.

---

## 3. Build system (DEV-001, DEV-005, DEV-006)

### 3.1 Toolchain and dependency policy

- **Bazel** (through Bazelisk) is authoritative. `MODULE.bazel` declares `rules_rust`, `platforms`, `toolchains_llvm`, `aspect_rules_js`, `aspect_rules_esbuild`, `aspect_rules_ts`, `rules_pkg`. Rust crates come from the Cargo workspace through `crate_universe` (`crate.from_cargo(manifests = [...], cargo_lockfile = "//:Cargo.lock")`), the same pattern Progresso uses.
- **Rust**: latest stable at build time, recorded in `rust-toolchain.toml` and in `rules_rust` `rust.toolchain(versions = [...])`. Edition 2024.
- **Targets**: `x86_64-unknown-linux-gnu` (host products) and `x86_64-unknown-freebsd` (guest products). FreeBSD cross-compilation uses `toolchains_llvm` with a sysroot extracted from the official FreeBSD `base.txz` matching the guest's FreeBSD major version. The URL and SHA-256 are resolved by `build.sh` and written to `bazel/dependencies/versions.bzl`. **[FG-08]** If the guest ABI does not match, the guest bundle fails to load and `AT-06` fails; the bundle records the FreeBSD version it was built for and `vop-guestd` refuses to start on a mismatch.
- **Frontend**: pnpm workspace (`ui/shared`, `ui/web`, `ui/native`), TypeScript strict, esbuild bundle. TypeScript API types are generated from Rust contracts with `ts-rs` (a `cargo test --features ts-export` step writes `ui/shared/src/generated/`). Bazel verifies that the committed generated files match (`//shared/contracts:ts_types_test`).
- **Crates** (minimum major version assumed; build.sh picks the latest compatible): `tokio 1`, `axum 0.8`, `tower-http 0.6`, `hyper 1`, `rustls 0.23`, `tokio-rustls 0.26`, `rustls-pemfile 2`, `reqwest 0.12 (rustls)`, `serde 1`, `serde_json 1`, `toml 0.8`, `quick-xml 0.38`, `tera 1`, `rusqlite 0.32 (bundled)`, `rcgen 0.13`, `x509-parser 0.16`, `sha2 0.10`, `sha1 0.10` (Windows/macOS thumbprint display only), `rsa 0.9`, `ring 0.17` or `aws-lc-rs 1`, `ipnet 2`, `nix 0.29`, `virt 0.4`, `sysinfo 0.37`, `uuid 1`, `time 0.3`, `tracing 0.1`, `tracing-subscriber 0.3`, `thiserror 2`, `anyhow 1`, `clap 4`, `ts-rs 10`, `zip 2`, `bzip2 0.4`, `flate2 1`, `tempfile 3`, `proptest 1`, `tauri 2`, `tauri-build 2`, `tauri-plugin-notification 2`, `etherparse 0.16` (icapd packet synthesis), `libc 0.2`.
- **System build prerequisites** (installed by `scripts/bootstrap/install-build-prerequisites.sh` after operator authorization): `build-essential`, `clang`, `lld`, `pkg-config`, `libvirt-dev`, `libwebkit2gtk-4.1-dev`, `libayatana-appindicator3-dev`, `librsvg2-dev`, `libssl-dev`, `nodejs`, `pnpm` (via corepack), `bazelisk`, `powershell` (for script tests only; optional), `shellcheck`.

### 3.2 Bazel targets

| Target | Output |
|---|---|
| `//services/controller:vopnsensed`, `:vopnsensectl` | host binaries |
| `//services/privileged:vopnsense-privileged` | host binary |
| `//ui/web:dist` | `index.html`, `bundle.js`, `bundle.css`, `assets/` |
| `//ui/native:vopnsense-native` | Tauri binary with `//ui/web:dist`-equivalent native entry embedded |
| `//packaging/opnsense:guest_bundle` | `vop-guest-<version>-freebsd<major>-amd64.tar.zst` (guestd, icapd, rc.d, templates, SHA-256 manifest) |
| `//packaging/client:package_template` | static parts of the client package |
| `//:release` | `pkg_tar` of everything above plus `scripts/`, `packaging/`, `docs/`, `versions.json` |
| `//:all_tests` | test_suite of every unit, integration and contract test; excludes the hardware-dependent `vop-qual` suites (tag `manual`) |
| `//:skeleton` | kept (structural) |

`vop_rust_*` macros apply `-D warnings`, `clippy::pedantic` (selected), `unsafe_code = "forbid"` except in `icapd/replay/tap.rs` and `privileged` netlink calls (explicit `#[allow]` with justification), and run `//bazel/rules:req_header_check`, which fails if a source file lacks `//! Requirements:`.

### 3.3 `build.sh` behavior

```text
build.sh [--locked] [--skip-prereq] [--offline] [--help] [--skeleton]
```

1. Resolve `ROOT` from `BASH_SOURCE` (works from any cwd). `--skeleton` keeps the existing behavior.
2. **Prerequisites**: run `scripts/bootstrap/install-build-prerequisites.sh --check`. If anything is missing and `--skip-prereq` is not set, run it with `--install`, which elevates with `sudo` only for `apt-get install` (APP-002) and stops if authorization is denied.
3. **Resolve** (default mode): `cargo update` (latest semver-compatible), `pnpm update --latest` restricted to the stable dist-tag, re-pin with `CARGO_BAZEL_REPIN=1 bazel mod tidy`, resolve the latest stable Rust, the Bazel LTS and the FreeBSD base.txz for the configured guest major, then write `bazel/dependencies/versions.bzl` and `dist/staging/versions.json`. **`--locked`**: skip resolution, pass `--lockfile_mode=error` and `CARGO_BAZEL_REPIN=0`, and fail if any lock would change.
4. **Build**: `bazel build //:release`.
5. **Test**: `bazel test //:all_tests` and `shellcheck scripts/**/*.sh build.sh run.sh`. PowerShell Pester tests run if `pwsh` is present; otherwise they are reported as **skipped**, not passed. As implemented, the cargo test summary row also counts the NET-004 network-namespace tests that skipped for lack of unprivileged user namespaces (`PASS (NET-004 netns tests skipped: N)`, design 0.3 "Build summary").
6. **Promote** atomically: extract `//:release` into `dist/releases/<UTC-timestamp>-<gitsha>/`, write `BUILD_OK`, then `ln -sfn` to `dist/current.tmp` and `mv -T` to `dist/current`. A failure at any earlier step leaves `dist/current` untouched (DEV-005).
7. Keep the last 3 releases. Never delete the one `dist/current` points to, or the one the installed service runs from (read from `/etc/vopnsense/install.toml`).
8. Exit 0 on success. Non-zero exit codes: 64 usage, 69 missing prerequisite, 70 build failure, 71 test failure, 75 lock mismatch in `--locked`.
9. Never starts a VM, never touches networking, never installs the service.

### 3.4 `run.sh` behavior (DEV-006, APP-004)

1. Resolve `ROOT`. If `dist/current/BUILD_OK` is missing, print `No successful build. Run ./build.sh` and exit 78. Never build.
2. For the default installed service, compare the canonical release names, `BUILD_INFO` and `SHA256SUMS` before opening the GUI. Warn on a mismatch. Offer an explicit polkit upgrade of a tested build through the desktop prompt or `--upgrade-service`. Check reported operations before restarting and recheck the installed release afterwards. Ordinary launch still allows access to the existing service for recovery.
3. Run `dist/current/bin/vopnsensectl open-gui`, which:
   - connects to the controller endpoint `/run/vopnsense/api.sock` (installed service) or the abstract socket `@vopnsense-controller` (setup mode);
   - if a controller answers: in a graphical session (`$WAYLAND_DISPLAY` or `$DISPLAY`) it launches `vopnsense-native` (unless `--browser`) and also prints the browser one-time login URL; without a graphical session it prints status and the URL, which works through an SSH port-forward (documented in operations.md as operator practice, not a product feature);
   - *as implemented:* `run.sh` without an option passes `--native` in a graphical session when the build has `vopnsense-native`, so only the native GUI opens; the browser GUI (and its certificate warning until `vopnsensectl trust-admin-cert`) opens with `--browser`. When `vopnsense-admin` lists the user but the process lacks the group (the installer added the user during the current login session), `run.sh` runs itself once more through `sg vopnsense-admin` (2026-12-16, target host);
   - if no controller answers and the service is not installed: it starts `vopnsensed --setup` in the operator's session (no elevation), then opens the GUI. Setup mode drives Initial Configuration and installs the system service through polkit (Section 4.3).
   - if the service is installed but does not answer within 5 s: it reports `controller unresponsive`, shows `systemctl status` output, and does **not** start a second controller or kill the first (APP-004).

---

## 4. Runtime identities, process lifecycle and single instance

### 4.1 Users, groups and files

| Item | Value |
|---|---|
| System user | `vopnsense` (sysusers.d), home `/var/lib/vopnsense` (empty; bootstrap only), groups `libvirt`, `kvm` |
| Operator group | `vopnsense-admin`. Initial setup adds the installing operator. Membership grants GUI access (APP-003). |
| Bootstrap pointer | `/etc/vopnsense/install.toml` (root:vopnsense 0640): runtime root path, installed release path, install time. Project `.data/bootstrap.toml` mirrors the runtime root for `run.sh` convenience only (DAT-001). |
| Sockets | `/run/vopnsense/api.sock` (vopnsense:vopnsense-admin 0660); `/run/vopnsense/privileged.sock` (root:vopnsense 0660) |
| Browser listener | `https://127.0.0.1:47443` and `https://[::1]:47443`; port configurable. Never on any other address. |
| Lock | `flock` on `/run/vopnsense/controller.lock`, plus the abstract socket `@vopnsense-controller` held by any controller including setup mode. Abstract sockets are host-global in the network namespace, so one instance exists regardless of user or project path (APP-004). |

### 4.2 systemd units (`packaging/systemd/`)

- `vopnsense-privileged.service`: `Type=notify`, root, `ProtectSystem=strict`, `ReadWritePaths=/etc/systemd/network /etc/NetworkManager/conf.d /etc/vopnsense /run/vopnsense /var/lib/vopnsense /etc/nftables.d`, `CapabilityBoundingSet=CAP_NET_ADMIN CAP_SYS_ADMIN CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_SETUID CAP_SETGID CAP_KILL`. Socket activation from `vopnsense-privileged.socket`. The `apt` operations run a transient `systemd-run --unit=vopnsense-apt-*` scope, because the sandbox makes `/usr` read-only.
- `vopnsensed.service`: `Type=notify`, `User=vopnsense`, `After=network-pre.target libvirtd.service vopnsense-privileged.socket`, `Wants=libvirtd.service`, `Restart=on-failure`, `RestartSec=2`, `WatchdogSec=30`, `LimitNOFILE=65536`, `LoadCredentialEncrypted=vopnsense-master:/etc/vopnsense/master.cred`, `ExecStart=<release>/bin/vopnsensed --runtime-root-from /etc/vopnsense/install.toml`. Enabled by default after successful activation. The operator can disable it through Configuration ▸ Startup (APP-005).
- Ordering for fail-closed at boot: before `vopnsensed` brings up the guest, `vopnsense-privileged` applies `vopnsense-boot-guard.nft`, which drops bridge forwarding to and from the physical NICs and keeps the NICs carrier-up but unbridged, so nothing forwards before enforcement exists (FAIL-003).
  - *As implemented (0.3 "Route guard at boot")*: `vopnsense-boot-guard.service` loads `/etc/nftables.d/vopnsense_boot_guard.nft` and then the route guard `/etc/nftables.d/vopnsense_failclosed.nft`, at sysinit and before libvirt. A reload of `nftables.service` reloads the route guard (only once the unit is active, that is after a boot with the guard file in place, and not while the fail-open fallback table is loaded). The helper re-applies both when it starts.

### 4.3 Elevation model (APP-002)

| Situation | Mechanism |
|---|---|
| Build prerequisites | `sudo apt-get ...` inside `install-build-prerequisites.sh`, interactive |
| First install (setup mode) | `pkexec <release>/libexec/vopnsense-install` under polkit action `com.vopnsense.install` (auth_admin). It installs units, sysusers, tmpfiles, the polkit rule, the release copy to `/opt/vopnsense/releases/<id>`, `/etc/vopnsense/install.toml`, and the encrypted credential created with `systemd-creds encrypt --with-key=auto`. |
| Steady state | The controller asks `vopnsense-privileged` over its socket. Each operation is in the closed list of Section 8 and its arguments are validated. Approval is enforced by the controller (an `ApprovalToken` from an authenticated operator action) and **re-checked** by the privileged helper: the token is an HMAC with a key only the helper and controller share, it is bound to the exact operation hash and expires after 5 minutes. |
| Denied | The operation fails with `AuthorizationDenied`, nothing is modified, the affected operation is reported (APP-002, AT-02) |

No passwordless sudo is ever installed. The privileged helper is not a general shell.

### 4.4 Controller startup sequence (APP-005, FAIL-005 180 s objective)

```text
T0  systemd starts vopnsense-privileged (socket) and vopnsensed
    vopnsensed: acquire single-instance lock → open runtime root (DAT-001; on failure → State::Error + selected policy)
    load config + secrets → start API (GUI reachable while booting) → State::Starting
T+1 PRE-001 discovery (cached facts, fast path ≤ 3 s) → State::CheckingPrerequisites
T+3 verify persisted interface identities → apply host bridge topology (idempotent) → boot-guard on
T+5 verify VM definition identity (UUID) → start VM (links to br-wan/br-lan administratively DOWN)
T+5..~60  guest boots; vop-guestd heartbeat over mgmt; OPNsense API health
    verify capabilities (routing, firewall, IDS, proxy, icapd, clamd, payload suricata, cache)
    links UP (domif-setlink) → boot-guard off for the VM taps → State::Operational once all enabled
    mandatory capabilities verify
```

The "Ubuntu ready" readiness signal is `vopnsensed` reaching `READY=1` (sd_notify). The "controlled WAN ready" signal is carrier up on the WAN NIC plus a reachable upstream gateway, observed by the qualification harness. Both are documented in `docs/qualification.md` (FAIL-005).

---

## 5. Persistent storage (DAT-001–004)

### 5.1 Runtime root

The operator chooses the root during Initial Configuration. Validation: absolute path, not under the project tree or `$HOME/git`, on a local persistent filesystem (`ext4`, `xfs` or `btrfs`; not `tmpfs` or a network filesystem), with free space ≥ the minimum computed in Section 18.1. If the root does not exist it is created by the privileged op `CreateRuntimeRoot` with owner `vopnsense:vopnsense` and mode `0750`.

```text
<runtime-root>/
├── .vopnsense-root            marker: {uuid, created, schema}; its absence ⇒ "missing", never auto-recreated
├── images/                    OPNsense images (IMG-002): OPNsense-<ver>-nano-amd64.img + <image>.json manifest, retention.json (0.3 "Image store")
├── vm/                        system.qcow2, nvram.fd, domain.xml (last applied), seed/
├── cache/                     cache.raw (guest cache + quarantine disk)
├── state/                     vopnsense.db (SQLite WAL), config/revisions/*.toml
├── telemetry/                 YYYY/MM/DD.db (daily SQLite partitions), exports/
├── ca/                        inspection/ (ca.crt, ca.key.enc, generation.json), admin/ (admin TLS CA), mtls/
├── secrets/                   secrets.enc (AEAD; key from the systemd credential)
├── backups/                   YYYYMMDDThhmmssZ-<kind>.vopbak
├── host-capture/              captured Ubuntu network configuration (NET-010)
├── fallback/                  rendered fail-open profile (Section 13.3)
├── guest/                     guest bundle cache, leases snapshot, last guest inventory
└── evidence/                  qualification evidence (QUAL-003); git-ignored by location
```

- **Missing or unwritable root** (AT-30): every write goes through `vop-storage::RuntimeRoot`. It checks the marker UUID against `/etc/vopnsense/install.toml` at open and on a 10 s health tick. On mismatch, absence or `EROFS`/`EACCES`/`ENOSPC`: raise capability `runtime-storage=failed`, emit a critical alarm, classify as `FailureClass::RuntimeStorage` and apply the selected policy. The VM disks are on that storage, so the VM is presumed failed unless libvirt reports it running and the guest heartbeat continues; in that case keep forwarding and block configuration changes. Never re-create the directory or the marker automatically. The GUI offers "Retry after restore" and the explicit, confirmed "Re-initialize (destroys nothing, requires empty directory)".
- **Atomic writes**: write a temp file in the same directory, `fsync`, `rename`, `fsync` the directory. All config and state files use this.

### 5.2 Database (`state/vopnsense.db`)

Migrations live in `shared/storage/src/migrations/NNNN_*.sql` and run in a transaction at startup, after a pre-migration backup copy. Tables:

| Table | Key columns |
|---|---|
| `config_revision` | id, parent_id, created_at, author_uid, author_name, status (`draft`/`approved`/`applied`/`failed`/`rolled_back`), toml (secret-free), secret_refs, plan_json |
| `applied_state` | component, revision_id, applied_at, outcome, detail |
| `approval` | id, kind, subject_hash, requested_at, requested_by, decided_at, decided_by, decision, expires_at |
| `operation` | id, kind, started_at, ended_at, state, progress_pct, message, result_json, requested_by |
| `audit` | id, ts_utc, uid, user, action, target, before_hash, after_hash, outcome |
| `client` | id, display_name, kind (`device`/`managed_network_member`), status (`pending`/`active`/`disabled`/`direct`), reason, policy_id, ca_generation, ca_fp_sha256, last_probe_at, last_probe_result, created_at, updated_at |
| `client_binding` | client_id, mac, dhcp4_reservation, duid, ipv6_static, vlan_id, network_id, verified_at, conflict |
| `client_address` | client_id, address, family, source (`dhcp4`/`dhcp6`/`ndp`/`static`), first_seen, last_seen |
| `exception` | id, scope (domain/ip/network/client), control (`fw`/`ids_rule`/`av`/`https_inspection`/`allow`/`block`), value, author, created_at, expires_at, reason, outcome |
| `ids_rule_policy` | source, sid, rev, reviewed (bool), action (`alert`/`drop`), approved_by, approved_at, scope |
| `ca_generation` | gen, subject, serial, not_before, not_after, fp_sha256, state (`active`/`next`/`retired`/`compromised`), created_at |
| `version_inventory` | component, installed, available, compatible, qualified, checked_at, source |
| `advisory` | id, source, component, severity, cvss, applicable, affected_versions, remediation, assessed_at |
| `restart_attempt` | ts_utc, reason, outcome |
| `failure_event` | id, entered_at, exited_at, policy, class, absent_protections_json |
| `image` | version, path, sha256, verified_at, provisioned_ok, retained_reason |
| `attention` | id, kind, ref_id, severity, created_at, acknowledged_by_uid, acknowledged_by, acknowledged_at |
| `qual_run` | id, test_id, started, ended, result, evidence_path |

### 5.3 Secrets (DAT-003)

- `secrets.enc` holds the OPNsense root password, API key/secret, PPPoE credentials, proxy-related secrets, the guestd mTLS client key, the session HMAC key and the approval HMAC key. Format: CBOR map, encrypted with ChaCha20-Poly1305. The 256-bit key is delivered through the systemd credential `vopnsense-master` (TPM2 sealed if available, otherwise host key), so it never appears in plain files.
- The inspection CA private key is stored separately in `ca/inspection/ca.key.enc` (same AEAD, distinct key derived with HKDF using label `inspection-ca`), so a backup can include or exclude it explicitly.
- `tracing` fields with secret types use the `Secret<T>` wrapper (Debug/Display print `***`). A unit test scans emitted log lines from all integration tests for known secret fixtures.
- Exports are secret-free by default. A "protected export" requires re-approval and a passphrase-derived key (Argon2id) chosen by the operator.

### 5.4 Backups (DAT-004, UPD-004, CERT-005)

A `.vopbak` is a zip containing `manifest.json` (kind, created, versions, hashes), `config/` (current revision TOML plus OPNsense `config.xml` export), `db.sqlite` (online backup API), optional `ca/` (encrypted key and certificate, only with `include_ca_key=true` and a passphrase) and `secrets.enc` re-encrypted under the passphrase. Automatic backups are taken before every disruptive change (UPD-004) and keep the last 10 plus one per day for 7 days. Restore validates the manifest, versions and CA fingerprint. If the restored CA fingerprint differs from the active one, it requires explicit approval and shows it as a CA identity change (CERT-005).

---

## 6. Domain model (`shared/domain`)

These are the key types. Generate them with `serde`, `ts-rs` and `Clone`/`PartialEq`. Units are explicit newtypes: `Bytes(u64)`, `BitsPerSecond(u64)`, `UtcTimestamp(i64 ms)`.

```rust
pub enum AppState { Starting, CheckingPrerequisites, AwaitingAuthorization, Installing, Updating,
  ConfigurationRequired, Provisioning, Operational, Degraded, FailOpen, FailClosed, Recovering,
  Maintenance, Stopped, Error }                                   // APP-006

pub struct StateSnapshot { state: AppState, reason: String, since: UtcTimestamp,
  activity: Option<ActivityIndicator>,           // recovery/maintenance overlay (APP-006)
  failure_policy: FailurePolicy, capabilities: Vec<Capability>, alarms: Vec<Alarm>,
  pending_approvals: u32, forwarding: Availability, protection: Availability }

pub enum CapabilityId { RuntimeStorage, Hypervisor, Vm, GuestAgent, Routing4, Routing6, Nat4, Dhcp4, Dhcp6Ra,
  Dns, Firewall, Vlan, Wan, Management, IdsNetwork, IdsPayload, Proxy, TlsInspection, Icap, Antivirus,
  Cache, Telemetry, Updates, CaIdentity, Fallback, Gui }
pub struct Capability { id: CapabilityId, enabled: bool, mandatory: bool, status: CapStatus /*Verified|Degraded|Failed|Unknown|Disabled*/,
  detail: String, last_verified: Option<UtcTimestamp> }

pub enum FailurePolicy { FailClosed /*default*/, FailOpen }
pub enum FailureClass { GuiControlTelemetry, Cache, ProxyInspection, IdsIps, FirewallRouting, Vm, LinkLoss, RuntimeStorage } // FAIL-002

pub struct DesiredConfig { revision: u64, storage: StorageCfg, startup: StartupCfg, resources: VmResources,
  interfaces: InterfaceRoles, wan: WanCfg, lan: LanCfg, vlans: Vec<VlanCfg>, mgmt: MgmtCfg, dns: DnsCfg,
  firewall: FirewallCfg, ids: IdsCfg, proxy: ProxyCfg, enrollment: EnrollmentCfg, exclusions: ExclusionPolicy,
  av: AvCfg, cache: CacheCfg, telemetry: TelemetryCfg, updates: UpdateCfg, failure: FailureCfg, ca: CaCfg }

pub enum WanMode { Dhcp4, Static4 { addr: Ipv4Net, gw: Ipv4Addr }, Pppoe { user: String, secret: SecretRef, service: Option<String> } }
pub struct WanCfg { mode4: WanMode, v6: Wan6 /*None|Dhcp6Pd{prefix_len,request_na}|Static6{addr,gw,prefix}*/,
  vlan: Option<u16>, mac: Option<MacAddr>, mtu: Option<u16> }
pub struct LanCfg { untagged: Option<NetCfg>, preserve_existing: bool }
pub struct NetCfg { name: String, v4: Option<Ipv4Net>, gw4: Option<Ipv4Addr>, dhcp4: Option<Dhcp4Cfg>,
  v6: Option<V6NetCfg /* Track(pd_subnet_id) | Static(Ipv6Net) ; ra: RaMode(Slaac|Stateful|Assisted) */>,
  dns_servers: Vec<IpAddr>, reservations: Vec<Reservation>, static_routes: Vec<StaticRoute>, managed_network: bool }
pub struct VlanCfg { id: u16 /*1..=4094*/, net: NetCfg }

pub enum ClientStatus { Pending, Active, Disabled, Direct }
pub enum DirectReason { Unknown, Pending, OptedOut, Incompatible, ApprovedFlowExclusion, Configured(String) } // PRX-008
pub enum FlowTreatment { TransparentInterception, ExplicitInterception, ApprovedTunnel, DirectRoute, FailureFallback } // PRX-008

pub enum InspectionOutcome { Clean, MalwareDetected{name}, IpsBlocked{sid,rev}, Alerted{sid,rev}, Uninspectable{reason},
  LimitExceededKnown, LimitExceededLate{released: Option<Bytes>}, Quarantined, ScanError{detail}, Excluded{exception_id}, NotApplicable }

pub enum CacheEntryState { Reusable, Quarantined, Invalidated, Unavailable }
pub struct CacheObject { key_hash: String, sanitized_url: String, origin_host: String, name: String, size: Bytes,
  first_retrieved: UtcTimestamp, last_request: Option<UtcTimestamp>, last_hit: Option<UtcTimestamp>,
  requests: u64, hits: u64, tracking_since: UtcTimestamp, freshness: Freshness, inspection: InspectionOutcome,
  state: CacheEntryState, residency_verified_at: Option<UtcTimestamp> }

pub struct SecurityEvent { id: EventId /*source-derived, dedupe key*/, source_ts: UtcTimestamp, ingest_ts: UtcTimestamp,
  component: Component, category: EventCategory /*RoutedIds|PayloadIds|Firewall|Malware|TlsLimitation|PolicyException|
  FailurePolicy|DirectRouting|Enrollment|Ca*/, severity: Severity, src: Option<SocketAddr>, dst: Option<SocketAddr>,
  proto: Option<String>, iface: Option<String>, vlan: Option<u16>, rule: Option<RuleRef>, description: String,
  action: Action /*Alerted|Blocked|Terminated|Allowed|Quarantined|Excepted*/, outcome: InspectionOutcome,
  client_id: Option<ClientId>, request_id: Option<String>, bytes_before_action: Option<Bytes>, treatment: Option<FlowTreatment> }
```

`validation.rs` implements `DesiredConfig::validate() -> Vec<ValidationIssue{path, severity, message, req}>`. It checks that interfaces are present, distinct and wired (NET-002, AT-07). LAN, VLAN, management and static WAN subnets must be disjoint (`ipnet` containment, AT-07). The gateway must be a usable address in its subnet. The DHCP pool must stay within the subnet and exclude the gateway and Ubuntu’s static LAN address. Reservations must be unique by MAC and IP and cannot use either of those addresses.

[Dnsmasq excludes reserved IPv4 addresses from dynamic allocation](https://docs.opnsense.org/manual/dnsmasq.html#dhcp-reservations), so a client can keep its current lease address inside the pool. This applies to both the OPNsense guest and the Ubuntu fallback. The ISC and Kea compatibility renderers still require reservations outside the pool.

Other checks cover unique VLAN IDs from 1 to 4094, at least one WAN route, PPPoE credentials, cache object limit ≥ 1 B, reserve ≥ the computed floor, retention ≥ 1 day, telemetry ceiling ≥ 1 GiB and CA validity > 30 days and ≤ 3650 days. The qualification profile alone requires at least two VLANs. Every check is a pure function with unit tests that carry the REQ IDs.

---

## 7. Controller (`services/controller`)

### 7.1 State machine (APP-006)

`state.rs` computes `AppState` from inputs. It is a pure function (`fn derive(inputs) -> (AppState, reason)`) with property tests. Precedence, top to bottom:

1. `Error`: unrecoverable (restart limit reached, runtime root missing in fail-closed, etc.)
2. `FailOpen` / `FailClosed`: a failure policy is active
3. `Installing`, `Updating`, `Provisioning`, `AwaitingAuthorization`, `ConfigurationRequired`, `CheckingPrerequisites`, `Starting`: a lifecycle phase
4. `Maintenance`: an operator-approved maintenance window is active
5. `Recovering`: a restart or fallback exit is in progress without a failure policy (e.g., a guest service restart)
6. `Operational`: **every** capability with `enabled && mandatory` is `Verified` and was verified within its freshness window (health tick plus 15 s)
7. `Degraded`: otherwise
8. `Stopped`: an explicit operator stop

`activity` carries recovery/maintenance overlays so that `FailOpen` + `Recovering` can both be displayed (APP-006).

### 7.2 Operation engine (`ops.rs`)

Every long or external action is an `Operation { id, kind, steps: Vec<Step>, progress, cancellable }` run on a tokio task. It returns its id immediately (GUI-002: acknowledgement within 1 s) and publishes `OperationProgress` events. Operations serialize per resource domain (`vm`, `network`, `guest-config`, `updates`, `ca`) through `tokio::sync::Mutex` per domain, so unrelated navigation and reads are never blocked. Each step implements `do`, `verify` and `undo` (where possible). A failed step triggers `undo` of the completed steps in reverse; the result is recorded as `failed` with `rollback: complete|partial{details}` (NET-010, UPD-004). Idempotency: each step computes the target state, compares it with the observed state and skips when they are equal (UPD-004, AT-31).

While a step waits for a decision, both the operation and its progress events carry `pending_approval_id`. Setup matches the ID against pending approvals, presents the impact and remaining time, and allows the operator to approve or deny that request. A step change or terminal outcome clears the ID. Dismissing a notification leaves the approval pending.

### 7.3 Configuration transactions (CFG-001, NET-010)

1. Edits produce a **draft revision** keyed by `base_revision`. Concurrent edit protection: applying requires `base_revision == current_applied_revision`. Otherwise `409 Conflict` with a three-way diff, so nothing is silently overwritten.
2. `POST /config/drafts/{id}/plan` → validation issues plus a `Plan { steps, impacts: Vec<Impact{kind: ForwardingInterruption|ProtectionReduction|ClientReconnect|None, est_seconds, description}> }` (CFG-001: show impact before apply).
3. `POST /config/drafts/{id}/approve` (authenticated operator; disruptive plans require typed confirmation of the impact summary) → `ApprovalToken`.
4. `POST /config/drafts/{id}/apply` → Operation. Steps run in dependency order: host topology → VM definition → guest config sections → guest service reloads → enrollment aliases → fallback profile re-render → verification. Success marks the revision `applied`; failure rolls back to the previous applied revision.
5. Import validates through the same path. Export strips `SecretRef` values and replaces them with placeholders.

Planning also samples `host_access` for the proposed WAN and LAN roles. The response includes default-route warnings even when they require no acknowledgement. The stored plan and its hash exclude volatile host facts. Activation checks the host again before making changes.

Activation privately consumes the plan token in the first step, within its five-minute lifetime. Provisioning passes a single-use authorization to the nested apply in memory. The controller checks the operation ID, revision, plan hash and current base before using it. Direct applies and separate approvals retain their own expiry checks. A failed activation links its editable replacement draft to the operation ID so Setup can recover the failure details across restarts.

### 7.4 Event bus

`tokio::sync::broadcast<DomainEvent>` (capacity 65,536) feeds the SSE fan-out, the telemetry writer and the alarm evaluator. A slow SSE client that lags is sent a `resync` event and reloads its snapshot. Freshness and dedupe are covered in Section 19.

---

## 8. Privileged helper (`services/privileged`)

Protocol: length-prefixed JSON over the `SEQPACKET` Unix socket. Each request is `{ op: PrivOp, approval: Option<ApprovalToken>, request_id }`. The helper checks the peer `uid == vopnsense` with `SO_PEERCRED`, validates the token HMAC and its binding to `sha256(canonical_json(op))` for ops marked *approval*, applies the op, and writes a journal entry (`/var/lib/vopnsense/privileged-journal.jsonl`, root 0600, shown in the GUI audit through a read op).

`PrivOp` (closed enum in `shared/contracts/src/privileged.rs`):

| Op | Approval | Effect / validation |
|---|---|---|
| `CreateRuntimeRoot{path}` | yes | mkdir, chown, chmod; refuses an existing non-empty directory without the marker |
| `InstallPackages{names}` / `AptUpgrade{mode: Safe|Full, phased: bool}` | yes | names must match `^[a-z0-9][a-z0-9+.-]+$` and be in the allowlist (prereqs) or come from `apt list --upgradable`. `APT::Get::Always-Include-Phased-Updates` follows `phased`. Never `do-release-upgrade` (PRE-002, UPD-002) |
| `CaptureHostNetwork` | no | copies `/etc/netplan`, `/etc/NetworkManager/system-connections`, `/etc/systemd/network`, `ip -j addr/route/link`, nft ruleset, sysctls into `<root>/host-capture/<ts>/` |
| `ApplyHostTopology{spec}` | yes | writes `/etc/systemd/network/90-vopnsense-*.{netdev,network}`, `/etc/NetworkManager/conf.d/90-vopnsense-unmanaged.conf` (the selected NICs only), `networkctl reload` + `reconfigure` |
| `RestoreHostNetwork{capture_id}` | yes | reverse of the above, restores the captured files, reloads NM and networkd (NET-010) |
| `NftApply{table, ruleset}` | yes (except `boot-guard`/`failclosed`) | only tables named `vopnsense_*`; validated with `nft -c` first; atomic `nft -f`. *As implemented*: the exempt tables are `bridge vopnsense_boot_guard` and `inet vopnsense_failclosed` (the route guard, 0.3 "Route guard"). The exemption is by name. |
| `FallbackActivate{profile_id}` / `FallbackDeactivate` | pre-approved by policy | Section 13.3 |
| `SetLinkState{iface, up}` | no | only vOPNsense bridge ports |
| `ServiceControl{unit, action}` | yes | units `vopnsensed`, `vopnsense-*`, `libvirtd`, `systemd-networkd`; actions enable, disable, restart |
| `InstallRelease{release_id}` / `UninstallService{keep_data: true}` | yes | copy the verified release (SHA-256 manifest) to `/opt/vopnsense/releases`, update symlinks and units |
| `SetSysctl{key, value}` | yes | allowlist: `net.ipv4.ip_forward`, `net.ipv6.conf.*.forwarding` (only for vOPNsense bridges), `net.bridge.bridge-nf-call-*` |
| `ShutdownForeignVm{kind, id}` | yes (per VM) | graceful only: `virsh shutdown`, `VBoxManage controlvm acpipowerbutton`, `vmrun stop soft`, `lxc stop` (no `--force`), `multipass stop`; never deletes (VM-002) |
| `ReadJournal{since}` | no | |
| `DhcpProbe{nic, probes, listen_ms}` | no (read-only) | rogue DHCP probe (NET-004, 12.3): per segment (untagged or VLAN, ≤ 64, unique) one DHCPDISCOVER and/or DHCPv6 Solicit on the physical LAN NIC through `AF_PACKET`, `listen_ms` 1000–10000; returns the offers per segment; never requests a lease |

---

## 9. Host discovery and prerequisites (`services/host`; PRE-001/002, DEV-001)

- **OS gate**: `/etc/os-release` must report `ID=ubuntu` and `VERSION_ID="26.04"`, with arch `x86_64`. CPU flags `vmx` or `svm` must be present, plus `/dev/kvm` and the `kvm_intel`/`kvm_amd` module (`/sys/module`). On failure: `ConfigurationRequired` with a non-actionable reason, and no modifications are made (DEV-001).
- **Inventory**: CPU model and core/thread counts (`/proc/cpuinfo`, `raw-cpuid`), memory (`/proc/meminfo`), block devices and filesystems (`/sys/block`, `statvfs`, `/proc/self/mountinfo`), NICs (`/sys/class/net/*`: type, `device/` presence meaning physical, `wireless/` or `phy80211` meaning Wi-Fi, permanent MAC through the `ethtool` ioctl `ETHTOOL_GPERMADDR`, PCI path `device` → stable identity `pci:<domain:bus:dev.fn>+permaddr`, speed, supported link modes through the ethtool netlink `LINKMODES_GET`, MTU, addresses through rtnetlink), packages (`dpkg-query -W`), services (systemd D-Bus through `zbus` or `systemctl show`), persisted config and guest versions.
- **Required packages**: `qemu-system-x86`, `qemu-utils`, `libvirt-daemon-system`, `libvirt-clients`, `ovmf`, `nftables`, `dnsmasq-base`, `ppp`, `systemd-networkd` (part of systemd), `iproute2`, `ethtool`, `bridge-utils` (optional), `zstd`, `ca-certificates`, `libwebkit2gtk-4.1-0` (native GUI runtime). The prerequisite workflow (PRE-002) shows the missing and outdated items. On approval, the privileged op installs them while progress and elapsed time stream to the GUI. A mandatory failure blocks activation. A failure to reach update servers is reported but does not disable an existing qualified installation.
- **Host advisories** (as implemented, see 0.3 rows "Host advisories", "Host advisory detectors" and "Host inventory additions"): non-blocking notes and warnings about the host (host firewalls, IP forwarding and libvirt NAT networks, NICs managed twice, the host administration path, CPU power, memory pressure, boot settings, desktop services, fixed VLAN filtering, a runtime root shared with home directories). They are shown with the prerequisites and by `vopnsensectl host check` and never block activation; the fixed VLAN filtering and shared runtime root findings come from the full inventory and are shown in `GET /host/inventory`. Findings marked `ack_required` (the administration path) make activation, and an apply that changes the role NICs, wait for an approval (0.3, "Host administration path"). vop-host's inventory computes the matching QUAL-001 facts; `GET /host/inventory` carries the qualification profile and its fingerprint.
- **Foreign hypervisor detection** (`hypervisors.rs`, VM-002): libvirt (all URIs: `qemu:///system`, `qemu:///session` of each logged-in user through `loginctl`; best-effort, otherwise disclosed), VirtualBox (`VBoxManage list runningvms` as each user, best-effort), VMware (`vmrun list`), LXD/Incus VMs (`lxc list type=virtual-machine status=running,frozen`), Multipass, GNOME Boxes (libvirt session), and raw `qemu-system-*` processes not owned by libvirt (scan `/proc/*/cmdline`). Containers are excluded. Each detector reports `Detected{list}`, `NotPresent` or `Inaccessible{reason}`. `Inaccessible` blocks the "exclusivity verified" claim and is shown as a limitation (VM-002).

---

## 10. Virtualization (`services/virtualization`; VM-001–005)

### 10.1 Domain definition

`domain_xml.rs` renders libvirt XML with:

- name `vOPNsense`, a fixed UUID generated once and stored in the DB, and `<metadata><vop:identity xmlns:vop="urn:vopnsense" id="<uuid>" install="<root-uuid>"/></metadata>`. Adoption requires the UUID **and** metadata to match. A same-named domain without them is reported as a conflict and never modified (VM-001).
- machine `q35`, `kvm` type, `host-passthrough` CPU, vCPU count and pinning from the approved resources, UEFI OVMF with persistent NVRAM in `vm/nvram.fd`.
- disks: `vda` = `vm/system.qcow2` (virtio-blk, `cache=none`, `io=native`, `discard=unmap`); `vdb` = `cache/cache.raw` (virtio-blk, raw, `cache=none`, `io=native`, preallocated with `fallocate`).
- NICs (virtio, `driver name='vhost' queues='<min(vcpus,8)>'`): `vtnet0` on `br-wan` with MAC = the configured WAN MAC or a generated locally-administered MAC; `vtnet1` on `br-lan` (trunk; VLAN filtering on the bridge passes all configured VLAN IDs plus untagged); `vtnet2` on network `vopnsense-mgmt`.
- serial console `<serial type='unix'><source mode='bind' path='/run/vopnsense/console.sock'/></serial>` and `<console>` (used by bootstrap and diagnostics).
- `on_crash=destroy`, `on_poweroff=destroy`, `on_reboot=restart`, autostart **off** (the controller owns restarts), plus a `<watchdog model='i6300esb' action='none'/>` whose expiry is reported as an event.
- `<memballoon model='none'/>` and optional hugepages if the host has them configured.

### 10.2 Resources (VM-004)

The recommendation is computed from inventory:

- vCPU = `max(4, min(cores-2, 12))`, keeping at least 2 host cores (fallback, GUI, telemetry).
- RAM = `clamp(total-6 GiB, 8 GiB, 32 GiB)`, keeping at least 4 GiB plus fallback and GUI headroom for the host.
- system disk = 40 GiB.
- cache disk = from Section 18.1.

The operator approves or edits the values; anything above what is available is rejected. The UI shows each formula. The design floor for proxy profiles is 4 vCPU / 8 GiB; whether that is enough is established only by FG-07.

### 10.3 Lifecycle and restart limits (VM-005, FAIL-006)

- Controls: start, graceful shutdown (ACPI, 120 s, then the operator may confirm a forced destroy), restart, health and diagnostics (console tail, guest service list, `virsh dominfo`). Any of them that interrupts forwarding shows the expected interruption and requires confirmation.
- Unexpected termination (libvirt lifecycle event `Stopped/Crashed/Failed` not initiated by an operation) → `restart_limiter.rs`: a sliding window of 10 minutes stored in the `restart_attempt` table, max 3 attempts. The 4th failure within the window sets `AppState::Error`, raises an alarm requesting operator intervention, and keeps the failure policy (fail-closed: nothing forwards; fail-open: the fallback stays). An attempt counts as successful only when the guest becomes healthy within 300 s.
- A foreign VM starting after activation (VM-003): detectors poll every 30 s and subscribe to libvirt events → critical alarm, with no action against the foreign VM or vOPNsense.

### 10.4 Exclusivity at activation (VM-002)

The activation plan includes the step `EnsureExclusivity`. It lists running or paused foreign VMs, asks for one approval per VM to shut it down gracefully, waits up to 180 s per VM and re-checks. It aborts activation if any VM remains, was denied, or a detector is `Inaccessible` (unless the operator acknowledges that specific limitation; the qualification profile never allows this acknowledgement).

---

## 11. OPNsense image, provisioning and guest agent (`services/opnsense`; IMG-001–003, PRE-003–005)

### 11.1 Image discovery and verification

- Source: the official OPNsense mirror list (configurable; default the primary `pkg.opnsense.org` mirror and its documented mirrors), directory `releases/<major>/`. Discovery parses the directory listing for `OPNsense-<ver>-nano-amd64.img.bz2` plus the matching `OPNsense-<ver>-checksums-amd64.sha256` and `.sig`. Versions with `-r`, `-b`, `devel` or `.rc` suffixes are rejected (IMG-001). The **nano** image is chosen because it is a preinstalled bootable disk image and allows unattended provisioning without the interactive installer. **[FG-01/FG-08]** Confirm that a nano image exists for the selected release; if not, use the `dvd` image plus the scripted installer over the serial console (`bootstrap.rs` supports both paths, selected by `ImageKind`).
- Verification (confirmed against the 26.7 mirror on December 13, 2026): (1) SHA-256 of the downloaded `.bz2` matches the `OPNsense-<ver>-checksums-amd64.sha256` line (BSD `SHA256 (file) = hex` format); (2) after decompression, the per-image signature `OPNsense-<ver>-nano-amd64.img.sig` (base64 of an RSA PKCS#1 v1.5 SHA-256 signature) verifies **over the decompressed `.img`** with the release public key `OPNsense-<ver>.pub` (4096-bit RSA). A new release key is accepted automatically only if `OPNsense-<ver>.pub.sig` verifies with an already pinned key; otherwise operator approval is required. OPNsense 26.7 is built on FreeBSD 15 (`pkg.opnsense.org/FreeBSD:15:amd64/26.7`). The key fingerprint is shipped in `packaging/opnsense/opnsense-release-keys.pem` and pinned per major version; a key rotation needs operator approval. A failure deletes the partial file (`.partial` suffix until verified), records the error and never exposes the file as an installable image (IMG-002, AT-06).
- Retention: keep `latest_verified` and `previous_known_good` (`provisioned_ok=true`). Never delete an image referenced by an active operation. Report it if storage safety prevents retention. As implemented: `vop_opnsense::image_store` applies the plan to the flat `<root>/images/` (one `<image>.json` manifest per image) and records it in `retention.json`; `GET /images` reports each image's role and the run's limitations (design 0.3 "Image store").
- Separate tracking (IMG-001): latest installer image, latest firmware (`/api/core/firmware/status` on the guest), latest **qualified** combination (from `version_inventory.qualified`).

### 11.2 Unattended provisioning (PRE-003)

```text
1. Decompress the verified image → convert to qcow2 → resize to the approved system disk size.
2. Create cache.raw (fallocate) and define the domain with the WAN/LAN links DOWN.
3. Boot. Attach to console.sock with the console automaton (bootstrap.rs):
   - wait for "login:", log in as root with the documented default password,
   - check the shell prompt marker, run `opnsense-version -v`, check the FreeBSD major against the guest bundle,
   - stream first-boot.sh rendered from packaging/opnsense/bootstrap/first-boot.sh.tera as base64 in 4 KiB
     chunks with a sha256 check, then run it. The script:
       a. writes /conf/config.xml rendered by the controller (interfaces vtnet0/1/2, VLANs, mgmt IP,
          web GUI bound to the mgmt interface only, ssh disabled, new root password hash, API key for the
          `vopnsense` user with a privileges list, and the tunables needed by netmap and Suricata),
       b. installs the guest bundle: the tarball is delivered over the mgmt network from a one-shot
          HTTPS server on the host bound only to vopmgmt0, with a cert pinned by SHA-256 in the script;
          files go to /usr/local/vopnsense/, rc.d files to /usr/local/etc/rc.d/,
       c. enables vop_guestd, installs the mgmt-only mTLS server certificate for guestd,
       d. reboots.
4. After reboot: guestd answers over mTLS on 10.x mgmt:8443. The controller calls the OPNsense API on mgmt:443
   (pinned web GUI cert, which the bootstrap generated and whose fingerprint was returned over the console).
5. Install plugins through the API: `os-squid`, `os-c-icap`, `os-clamav` (`/api/core/firmware/install/<pkg>`),
   poll until done. Suricata is in core. Install no other plugins.
6. guestd applies the full vOPNsense-owned configuration (11.4), starts services, then the controller verifies
   every capability and brings the WAN/LAN links UP.
```

- The default credentials are replaced at step 3a and never stored after use (APP-003). The console automaton times out at 600 s per stage and records the transcript with secrets redacted (`<redacted>` in place of the password and API secrets).
- **Before replacing the existing router** (PRE-003): Initial Configuration includes a `Preflight` step that downloads and verifies the image, guest plugins and signature sources through the host's **current** uplink (the existing router), then pre-fetches the plugin packages into a local package cache (`<root>/guest/pkgcache/`, served on mgmt to the guest's `pkg` with a mirror override during provisioning). Provisioning therefore does not depend on Internet access while the cables are moved.
- **Unchanged upstream code**: vOPNsense adds its own files under `/usr/local/vopnsense` plus rc.d scripts, and uses the documented `config.xml`, `configctl`, plugin and Squid custom include mechanisms (`/usr/local/etc/squid/pre-auth/*.conf`, `post-auth/*.conf`). It does not patch OPNsense or plugin files. This addition is listed for operator visibility on the Configuration ▸ Components page (REQ-005).

### 11.3 Component compatibility and security baseline (PRE-004/005, FG-03)

`compat.rs` keeps a **qualification matrix** record per candidate `{opnsense, freebsd, squid, suricata, clamav, c_icap, guest_bundle}`. Statuses: `candidate` → `functionally_verified` (FG-03 and the relevant ATs pass) → `security_assessed` → `qualified`.

`advisories.rs` (Section 22) assesses each component version against these sources:

- OPNsense security advisories (changelog and `security` feed),
- FreeBSD SAs (`https://www.freebsd.org/security/advisories/`),
- VuXML for packages (`pkg audit -F` run by guestd and returned as JSON),
- OSV.dev for Rust crates and npm packages (`osv.dev/v1/querybatch`, sending only package names and versions; no host-identifying data, consistent with the privacy rule),
- Ubuntu USN through `pro security-status --format json` or `ubuntu-security-status`.

Rules:
- Critical = vendor critical or applicable CVSS ≥ 9.0.
- Missing evidence ⇒ `unassessed` (shown as a warning; it blocks `qualified`).
- An unresolved critical issue on a live installation shows a critical alarm with remediation status and removes the `qualified` badge (PRE-004).

The OPNsense plugin catalog flags Squid as unmaintained; that is a standing visible risk on the Components page.

### 11.4 Guest configuration model (D07)

- `config_xml/` renders **only vOPNsense-owned paths**. Each one maps to a typed renderer with a unit-tested golden file:

| Path | Content |
|---|---|
| `interfaces/{wan,lan,opt*}` | WAN, LAN, VLANs |
| `vlans` | VLAN definitions |
| `dhcpd`/`dhcpdv6` **or** `dnsmasq`/`Kea` | whichever DHCP backend the qualified release uses, chosen by `compat.rs` from the release capability table |
| `unbound` | resolver |
| `filter/rule` | rules with `<descr>` prefixed `vop:` |
| `nat/outbound` | NAT (hybrid, with vop rules) |
| `nat/rule` | port forwards and transparent rdr |
| `OPNsense/Firewall/Alias` | the `vop_*` aliases |
| `OPNsense/IDS` | network Suricata |
| `OPNsense/proxy` | Squid general settings, through its MVC model (explicit port 3128, os-squid's SSL-bump intercept port 3130, ICAP and on-disk cache off; the vOPNsense listeners, ICAP chain and cache are in the guest-file includes, 15.1) |
| `OPNsense/cicap` | c-icap (the AV service settings come from guestd's composed configuration, 17.1) |
| `OPNsense/clamav` | ClamAV (`enabletcp` = 1; guestd's composed `clamd.conf` binds the TCP listener to `127.0.0.1:3310` for c-icap's `clamd_mod` and carries the limits, 17.1) |
| `system/webgui` | mgmt bind |
| `system/ssh` | disabled |

- `vop-guestd /v1/config/apply` receives `{sections: [{xpath, xml}], reloads: [ConfigctlAction]}`. It:
  1. takes `/conf/config.xml` under OPNsense's config lock (`flock` on `/conf/config.xml`, which the `Config` class honours),
  2. backs it up with OPNsense's own backup rotation (`/conf/backup/config-<ts>.xml`),
  3. replaces the matching subtrees, removes `vop:`-tagged items absent from the new set and **keeps everything else**,
  4. writes atomically,
  5. runs the listed reload actions (`configctl interface reconfigure <if>`, `configctl filter reload`, `configctl dhcpd restart` or the backend equivalent, `configctl unbound restart`, `configctl ids restart`, `configctl proxy reconfigure`, `configctl cicap restart`, `configctl clamav restart`),
  6. verifies each with a status command.
  On failure it restores the backup and re-runs the reloads (UPD-004). **[FG-08]** The exact `configctl` action names are read from `/usr/local/opnsense/service/conf/actions.d/` at runtime. guestd refuses an action absent from that list and reports a compatibility conflict (REQ-005).
- As implemented (26.7): what the plugin models cannot express is delivered as guest files outside `config.xml` (`/v1/guest-files`: the Squid includes, `icapd.toml`, the payload Suricata configuration, the IDS threshold file) and as guestd-composed configurations that the rc.d scripts select (`/usr/local/vopnsense/etc/clamav/clamd.conf`, `/usr/local/vopnsense/etc/c-icap/c-icap.conf`; design 0.3). After a proxy reload guestd runs `squid -k parse` against the includes; after a `cicap start|restart` it verifies the composed c-icap with an EICAR self-check (17.1).
- Aliases that change often (enrolled clients, no-inspect destinations) are **not** written through `config.xml`. guestd updates them live with `pfctl -t <table> -T replace -f -` and also persists them in the alias content through `configctl` so they survive a filter reload. The OPNsense alias type `external` (pf table managed by external process) is used for `vop_enrolled4/6` and `vop_trustfail4/6`.

### 11.5 `vop-guestd` API (mTLS, mgmt interface only)

The server certificate is issued by the vOPNsense mgmt CA (`ca/mtls/`). The client certificate is held only by the controller. `pf` permits port 8443 only on the mgmt interface.

| Endpoint | Purpose |
|---|---|
| `GET /v1/health` | services running (squid, c-icap, clamd, suricata×2, icapd, unbound, DHCP backend, pf), pf states count, interface carriers, disk use |
| `POST /v1/config/apply` | above |
| `PUT /v1/aliases/{name}` | live pf table replace |
| `GET /v1/stream` | long-lived NDJSON stream: eve events (both Suricata instances, distinguished by `vop_source`), filterlog, Squid access log (custom `logformat vop`), store.log, icapd events, clamd verdicts, DHCP lease changes, NDP table deltas; each record carries `(source, inode, offset)` for dedupe and resume |
| `GET /v1/cache/inventory?cursor=` | parsed `squidclient mgr:objects` enriched with icapd metadata (Section 18.4) |
| `POST /v1/cache/{purge,remove}` | `squidclient -m PURGE <url>` for selected objects (PURGE allowed only from localhost); full purge: stop squid → `squid -z` on a fresh `cache_dir` → start |
| `GET /v1/quarantine`, `POST /v1/quarantine/{id}/reinspect`, `DELETE /v1/quarantine/{id}` | |
| `GET /v1/limits` | effective AV limits probe (Section 17.2) |
| `POST /v1/pkg/audit` | `pkg audit -F --raw=json` |
| `GET /v1/leases` | DHCPv4/v6 leases and static maps (for the fallback profile and client binding) |
| `POST /v1/probe/arm` | arms one enrollment probe (Section 15.5) |
| `PUT /v1/enroll-page` | enables or disables the LAN enrollment download page and replaces its content (Section 16.2.1) |

---

## 12. Routed network services (`services/network`; NET-001–010)

### 12.1 Host topology (D06)

- `br-wan`: ports = physical WAN NIC and VM `vtnet0` tap. `br-lan`: ports = physical LAN NIC and VM `vtnet1` tap, `vlan_filtering=1`, every configured VLAN ID tagged on both ports, PVID 1 untagged only if the untagged LAN is enabled. `vopmgmt0`: libvirt isolated network.
- systemd-networkd files are prefixed `90-vopnsense-`. NetworkManager is told `unmanaged-devices+=interface-name:<wan>;interface-name:<lan>;interface-name:br-wan;interface-name:br-lan` (the `+=` form appends to the host's own unmanaged list from other `conf.d` files; a plain `=` would replace it). The bridges have `LinkLocalAddressing=no`, `IPv6AcceptRA=no`, no DHCP, `ConfigureWithoutCarrier=yes`. Hardware offloads stay at driver defaults; GRO/GSO/TSO settings are recorded in the qualification inventory (QUAL-001).
- The optional `lan.host_ipv4` assigns Ubuntu a static address on the untagged LAN through a runtime veth pair. `vop-host` holds the address. Its peer `vop-host-lan` joins `br-lan`. Separate `bridge` and `inet` tables named `vopnsense_host_client` allow the peer to exchange only IPv4 and ARP with the VM's LAN tap and block host forwarding through the client.
- After DNS and internet checks through the guest succeed, Ubuntu uses `systemd-resolved` for client DNS and an IPv4 default route with metric 50. Withdrawing this preference leaves NetworkManager's independent Wi-Fi route available outside VM inspection. Wi-Fi local administration and IPv6 routes are unchanged.
- The normal `bridge vopnsense_bridge` rules allow each physical NIC to exchange traffic with its VM tap and, when enabled, the Ubuntu client to reach the LAN tap as above. All other bridge forwarding is dropped. The host keeps `bridge-nf-call-*=0` so host `inet` rules do not affect bridged traffic.
  - *As implemented (0.3 "Bridge netfilter", "Route guard")*: `ApplyHostTopology` writes `bridge-nf-call-*=0` when the module is loaded, and deactivate-and-restore puts the captured values back. The route guard `inet vopnsense_failclosed` drops host routing to and from `br-wan`, `br-lan`, their VLAN devices, `vop-ppp0` and `vopmgmt0` outside fail-open. It relies on bridge netfilter being off. In normal operation no `vopnsense_bridge` table is loaded (releasing the boot guard only removes the boot guard). Only the fail-open fallback loads it: its fail-open variant while it routes, then the normal variant at its deactivation, which stays until the next boot or deactivate-and-restore. Loading it in normal operation is an open item (`docs/operations.md`, "Known open items"). The helper's start turns bridge netfilter off again while a topology is applied.
- Management (NET-009): proposal = the first /30 (IPv4) and /64 ULA (IPv6) from the candidate list `10.255.253.0/30, 172.31.253.0/30, 192.168.253.0/30` that does not overlap any discovered host route, address, LAN, VLAN or WAN subnet. The host is `.1` on `vopmgmt0`, the guest `.2` on `vtnet2`. Guest pf on vtnet2: allow 443 (web GUI/API) and 8443 (guestd) only from the host IP, block everything else, **no forwarding** to or from mgmt (pf rule `block quick on vtnet2 from any to !(self)`). The host does not route mgmt anywhere. Result: local diagnostics stay available while forwarding is down (NET-009).
- Capture before change (NET-010): `CaptureHostNetwork` always runs first, and its ID is stored with the applied revision. **Deactivate-and-restore**: stop the VM (confirmed), `FallbackDeactivate`, remove the vOPNsense nft tables, `RestoreHostNetwork`, disable `vopnsensed` autostart only if the operator chose to. VM, cache and telemetry are kept. The GUI states that the cables must be moved back to the old router by hand.

### 12.2 WAN (NET-003)

Rendered into guest `interfaces/wan`:
- IPv4 `dhcp`, `static`, or `pppoe` (with `ppp` section + credentials from secrets);
- IPv6 `dhcp6` with `dhcp6-ia-pd-len` and the option to request a non-temporary address, or `staticv6` with gateway;
- WAN VLAN: when set, `vtnet0_vlanN` becomes the WAN interface;
- WAN MAC: `spoofmac` in the guest **and** the same MAC on the libvirt NIC (so the fallback can reuse it).

The GUI collects only the fields relevant to each mode. ISP-specific options that the guest model does not support (e.g., DHCP option 60/77 needs) are captured as a `custom_dhcp_options` free field, validated against the OPNsense model. Anything unsupported is reported, not silently dropped.

### 12.3 LAN, VLANs, DHCP, DNS, RA (NET-004/005/006/008)

- **Preserve-existing mode**: the operator enters the existing subnet, gateway, pool and reservations (no automatic import, per REQ-006). The UI pre-fills from the host's current DHCP lease and route and lets the operator paste reservations (CSV `mac,ip,hostname`).
- **Rogue DHCP check** (NET-004): before enabling DHCP on any network, the controller asks the privileged helper (`DhcpProbe`, read-only) to send DHCPDISCOVER and/or a DHCPv6 Solicit on that segment of the physical LAN NIC (untagged or 802.1Q-tagged, raw `AF_PACKET`, so it works before the host topology exists and under the boot guard) and listens 5 s (see 0.3). Any offer blocks DHCP enablement (the operation is refused before any change) with the critical `rogue-dhcp-server` alarm, until the operator confirms the server has been removed by running the operation again, which probes again.
- DHCPv6 and RA per network: `RaMode::Slaac` (default) or `Stateful`/`Assisted`, delegated prefix subnets with `track6` and per-network subnet IDs. NAT66 is off (no `nat/npt` rules generated) (NET-005).
- DNS: Unbound resolver, listening on LAN/VLAN interfaces and localhost; upstream mode `recursive` (default) or `forward` to the configured servers (optionally DoT). Local hostnames come from DHCP registrations and static maps. WAN access is blocked by pf (`block in on wan proto {tcp,udp} to self port 53`). Clients may use any DNS (no forced redirect), per NET-006. The initial resolver config is part of the Initial Configuration approval.
- Every VLAN is an independent OPNsense interface with its own addressing, DHCP, DNS ACL, RA and rule set.

### 12.4 Firewall and NAT (NET-007)

Rules are generated per protected network N, in order:

1. `pass` DHCP/DNS/NTP/ICMPv6-ND/RA to `(self)` on N.
2. `block` N → `vop_admin_ports` on `(self)` (OPNsense GUI/API/guestd only on mgmt).
3. Transparent proxy `rdr` and QUIC block for enrolled clients (Section 15).
4. `block` N → other protected networks unless an `InterVlanException{src_net, dst_net, proto, ports}` exists (`pass` with `vop:exc:<id>` descr).
5. `pass` N → any (IPv4 and IPv6, stateful).

On WAN: default deny inbound (OPNsense default), allow ICMPv6 types required for PD and PMTU, allow `PortForward{proto, wan_port, dst, dst_port, src_restrict}` (each generates a `nat/rule` plus an associated filter rule). Outbound NAT is hybrid: automatic for RFC1918 LAN/VLAN subnets to the WAN address.

These are pf rules and are unaffected by the IDS mode (NET-007). Admin protection does not depend on Suricata.

### 12.5 Interface identity persistence (NET-002)

Roles are persisted by the stable identity (`pci path + permanent MAC`). At startup, if a configured identity is missing: capability `Wan`/`Lan` → `Failed`, a critical alarm, no substitution, and the selected failure policy (a link-loss class; it does not trigger fail-open fallback by itself, since fallback needs the link).

---

## 13. Failure behavior and recovery (`services/recovery`; FAIL-001–006)

### 13.1 Health model

| Probe | Interval | Failure detection |
|---|---|---|
| libvirt lifecycle events | event-driven | immediate VM failure |
| guestd heartbeat (`GET /v1/health`, 1 s timeout) | 1 s | 3 consecutive misses ⇒ suspect; with a libvirt state ≠ running ⇒ VM failure; with VM running ⇒ guest-agent fault (class GUI/control/telemetry; no forwarding action) |
| ARP/ND probe of the guest LAN gateway address from the host (`vopnsense-probe` netns attached to br-lan through a veth that is blocked from forwarding) | 1 s | 3 misses + VM not running ⇒ VM failure; 5 misses + VM running ⇒ routing fault |
| service health per capability (from guestd) | 2 s | class mapping table below |

Class mapping (FAIL-002):

| Failure | Class | Action |
|---|---|---|
| GUI, controller, telemetry, guestd only | GuiControlTelemetry | report only; forwarding continues |
| Squid cache_dir error | Cache | cache disabled for admission (`cache deny all` via reconfigure), proxied traffic continues with all inspection on |
| Squid down, icapd down, c-icap or clamd down, payload Suricata down | ProxyInspection | service-wide inspection outage ⇒ policy (13.2) |
| network Suricata down in IPS mode | IdsIps | policy (13.2). In IDS mode: degraded alert only, since detection-only does not gate forwarding (SEC-001) |
| pf or routing failure in the guest | FirewallRouting | policy |
| VM | Vm | policy + restart limiter |
| physical carrier loss | LinkLoss | report; no fallback |
| runtime storage | RuntimeStorage | Section 5.1 |

A single-object scan failure, a malware block or an IPS drop is **never** a failure class (FAIL-002, SEC-005).

### 13.2 Policy for in-guest inspection outages (VM alive)

- **Fail-closed**: guestd puts every enrolled client address into the pf table `vop_inspect_down`. A quick block rule for that table on all protected interfaces is pre-installed, so the table update takes effect at once and `pfctl -k` kills existing states from those sources. Non-enrolled (direct) clients keep working: they are independently protected and outside the mandatory inspection scope (FAIL-003). Result: enrolled clients cannot forward at all until inspection recovers.
- **Fail-open**: guestd empties `vop_enrolled4/6` (the transparent rdr stops matching, so enrolled clients route directly) and adds those clients to `vop_failopen` for reporting. QUIC block stays as configured. Explicit-proxy clients may lose access (Q89-A, disclosed). Entry and exit events record the exact absent protections (`[TlsInspection, IdsPayload, Antivirus, Cache]`).
- Recovery: when all inspection capabilities verify for 10 s in a row, restore the tables (reverse operation) and emit an exit event.
- *As implemented*: the "enrolled clients" are the set that the controller's classification forwards to the recovery runtime (15.3). The set is persisted across controller restarts and handed to every new runtime before its first health input, so a controller that starts into a guest whose inspection has already failed blocks or routes the right clients at once (design 0.3 "Recovery enrolled set").

### 13.3 Fail-open fallback for VM failure (FAIL-004/005, FG-06)

**Pre-rendered profile** (`fallback_render.rs`), regenerated on every config apply and every 60 s from guest lease snapshots. Stored in `<root>/fallback/<rev>/`:

- `networkd/`: br-wan gets the WAN MAC (identical to the guest's vtnet0 MAC) and WAN addressing per mode:
  - DHCPv4 with the same client-id as the guest's (recorded from guest lease),
  - static,
  - PPPoE through `pppd` with `ppp0`, credentials written at activation to a root-only tmpfs file and removed on deactivation,
  - DHCPv6-PD with the same DUID (the guest's DUID is copied to the host's `DUIDRawData` setting).

  br-lan per network (untagged and `br-lan.<vid>` VLAN devices) gets the **same gateway IPv4/IPv6 addresses** as the guest, and its MAC is set to the guest vtnet1 MAC, so client ARP/ND caches remain valid ("gateway identity").
- `dnsmasq.conf`: DHCPv4 pools and reservations per network, current leases imported (`dhcp-leasefile` seeded from the guest snapshot), DHCPv6 and RA (`enable-ra`, `dhcp-range=::,constructor:br-lan.<vid>,ra-stateless` or stateful per network), DNS forwarding to the configured upstream (or the ISP DNS learned on WAN), local names from reservations. Listens only on protected networks.
- `nft` table `inet vopnsense_fallback`: forward policy drop; allow established/related; allow protected network → WAN; deny inter-VLAN except approved exceptions; deny unsolicited WAN inbound except configured port forwards (DNAT); input allows DHCP, DNS, ICMP/ICMPv6-ND from protected networks only; IPv4 masquerade to WAN; MSS clamping for PPPoE. Admin ports are closed on all non-mgmt interfaces.
- `sysctl`: `ip_forward=1` and IPv6 forwarding on the vOPNsense bridges only (`net.ipv6.conf.<br>.forwarding`), applied at activation and reverted at deactivation.
  - *As implemented (0.3 "Fallback IPv4 forwarding", "Route guard and fail-open")*: also `net.ipv4.conf.<if>.forwarding=1` on `br-wan`, the WAN link and the protected interfaces. The profile carries `failclosed.nft` (the route guard): activation removes the guard after the fallback tables are loaded, and deactivation loads it again before the fallback table is deleted.

**Activation** (privileged `FallbackActivate`, pre-authorized by the operator's fail-open selection, which includes the disclosure of absent protections and the Q89-A explicit-proxy limitation):

```text
t0   VM failure detected (≤3 s after injection: libvirt event or 3×1 s misses)
t0+  remove VM taps from bridges if present; nft load (atomic); set bridge MACs; networkctl reload;
     add LAN/VLAN addresses (nodad); send gratuitous ARP + unsolicited NA (arping / ndisc6 equivalents in Rust raw socket)
     start dnsmasq (transient unit vopnsense-fallback-dnsmasq); bring up WAN (DHCP/PPPoE/static)
≤ t0+30 s  verification: WAN has an address, upstream gateway answers, LAN addresses present, dnsmasq running
emit FailOpen entered {absent: [IdsNetwork, IdsPayload, TlsInspection, Antivirus, Proxy, Cache]}
```

The objective is ≤ 60 s from injection (FAIL-005). PPPoE and DHCP servers outside our control may take longer, which is a disclosed WAN-mode limitation and must be measured in AT-26.

**Exit** (VM restarted by the restart limiter with its links **DOWN**):
1. Wait until guest health is verified *independently*: guestd health OK + pf enabled + all mandatory capabilities verified over mgmt.
2. `FallbackDeactivate`: stop dnsmasq and copy its leases to the guest (`guestd /v1/leases/import`), remove host addresses, restore bridge MACs, unload the nft fallback table, revert the sysctls.
3. Set the VM links UP. The guest sends gratuitous ARP/NA (guestd triggers `arping`/`ndp` updates).
4. Verify routing through the probe netns.

Target ≤ 120 s from the health verification timestamp (FAIL-005). Health is not defined by step 4.

**Fail-closed VM failure**: nothing on the host forwards (bridges without VM taps, nft bridge drop). The state shows `FailClosed` with reason and timestamps. FAIL-003 holds by construction, because the host has no route between the bridges and forwarding stays disabled on them.

*As implemented (0.3 "Route guard", "Route guard in recovery")*: FAIL-003 holds through the route guard `inet vopnsense_failclosed`, not through the forwarding sysctls. Recovery applies the boot guard and then the route guard, and verifies with `HostForwardingStatus`. The check passes with per-bridge `forwarding=1` (for example after libvirt's NAT network starts) as long as the route guard is loaded and the fallback table is not.

### 13.4 Timing instrumentation

Every transition writes `failure_event` rows with monotonic and UTC timestamps for: detection, activation start/end, verification, and exit start/end. `vop-qual` correlates them with externally injected events (AT-25/26/28).

---

## 14. Intrusion detection and prevention (`services/filtering`; SEC-001–005)

### 14.1 Network Suricata (routed traffic)

The OPNsense IDS model is set to:
- interfaces = WAN + LAN parent (`vtnet1`), so tagged VLAN traffic is seen; VLAN tracking is on so events carry the VLAN ID;
- `IPS mode` = on only when the operator selects IPS, with netmap inline on the same interfaces;
- pattern matcher Hyperscan when the CPU supports it; `home_net` = every protected subnet (v4 and v6);
- rule sets: ET Open and abuse.ch (SSL Blacklist, URLhaus, ThreatFox Suricata formats) through OPNsense's rule download list.

**[FG-07]** Netmap IPS on virtio interfaces costs performance; this is measured.

### 14.2 Rule inventory and approval (SEC-002, AT-11)

- After each rule update, guestd returns the rule metadata (`sid`, `rev`, `msg`, `classtype`, source, default action). The controller builds a **versioned inventory** (`ids_inventory_<ts>.json` in state) and diffs it against `ids_rule_policy`.
- Effective action per rule:
  - unreviewed ⇒ `alert`;
  - reviewed and approved `drop` ⇒ `drop` only when `(source, sid)` matches and `rev` differs by at most a content-only update and the policy scope still applies;
  - a reviewed rule whose `classtype` or `msg` changed with its `rev` reverts to `alert` and goes to the review queue.
- The OPNsense IDS policy is generated as an explicit list of `sid` → `drop` (user rule overrides), never "all drop". Switching to IPS applies only to the approved drop set (SEC-002).
- Exceptions (SEC-004): per-scope suppressions (`threshold.config` `suppress gen_id, sig_id, track by_src|by_dst, ip`) and rule disables, all with author, time and reason.
- Initial activation shows the inventory review (sources, counts by classtype, proposed drop set = empty by default) as a mandatory approval step.

### 14.3 Payload Suricata over decrypted content (SEC-003, D04) **[FG-04]**

**Design** (`services/proxy/icapd/replay`):

1. A second Suricata instance (`vop_payload_suricata` rc.d) runs in **IDS capture mode on `tap0`**, a dedicated FreeBSD `tap(4)` device with no IP address, `up`, not attached to any bridge, and not reachable by pf rules (`set skip on tap0`). Its config `suricata-payload.yaml` uses:
   - the same approved rule inventory (rendered by the controller with the same approval semantics),
   - `HOME_NET` = protected networks,
   - `app-layer.protocols.http.libhtp` with `request-body-limit`/`response-body-limit` = 0 (unlimited) and the decompression limits set from the AV effective limits,
   - `stream.reassembly.depth: 0` (unlimited),
   - `eve-log` to unix stream socket `/var/run/vopnsense/payload-eve.sock` (read by icapd) and a file (read by guestd for telemetry).
2. For every ICAP transaction (REQMOD and RESPMOD for the same HTTP exchange, correlated by Squid's `X-Client-IP`, `X-Vop-Txid` header added through `adaptation_meta`), icapd synthesizes **one TCP connection** on `tap0`:
   - L2: fixed locally-administered MACs; L3: src = **real client IP**, dst = **real origin IP** (from Squid `%<a`, passed through `adaptation_meta X-Vop-Server-IP`), ports = real client source port and real server port (443/80) so Suricata matching on `$HOME_NET`/`$EXTERNAL_NET`/port and attribution work; IPv4 or IPv6 according to the client;
   - a three-way handshake, then the **plaintext HTTP/1.1 request** (request line, headers and body as received by icapd), then the plaintext response (status line, headers, body chunks in the original Content-Encoding so libhtp decompresses gzip/deflate/br as it supports), ACKs, then FIN;
   - segments of ≤ 1460 bytes (IPv4) or 1440 bytes (IPv6), correct seq/ack, checksums computed (`etherparse`).
   HTTP/2 from clients: Squid speaks HTTP/1.1 to ICAP, so the replay is always HTTP/1.1. This is disclosed as "normalised representation".
3. **Verdicts**: icapd reads the payload eve socket. Alerts are correlated to the synthetic flow by the 5-tuple plus a per-transaction synthetic flow marker: the synthetic client ISN is derived from the txid, and eve reports `flow_id`, which icapd maps by recording the tuple → txid table, with a uniqueness guard (if the same 5-tuple is in use by a concurrent transaction, icapd waits for the earlier synthetic flow to close).
   - IDS mode: an alert ⇒ `SecurityEvent{category: PayloadIds, action: Alerted}`; delivery continues.
   - IPS mode: an alert whose `(source, sid)` is in the approved **drop** set ⇒ verdict `Block`: icapd aborts the ICAP response (closes the encapsulated body without the final chunk), Squid aborts the client connection (`icap_service ... bypass=off on-overload=block`), the event records `bytes_before_action` (AV-003 applies equally to IPS), and REQMOD blocks return a 403 block page before anything reaches the origin.
4. **Tail-hold for completion integrity**: icapd forwards body bytes to Squid as they are replayed, except the last `hold_window` bytes (default 256 KiB). On origin EOF it sends the FIN to Suricata, waits for the payload Suricata `flow` eve event (`state: closed`) for that flow, or a 2 s deadline, whichever comes first. With no block verdict it releases the tail and the ICAP final chunk. Hitting the deadline without the flow event counts as `ScanError` ⇒ terminate under mandatory scope (SEC-005). A client therefore never receives a complete body before the payload IPS verdict, and AV-003 "never report complete/clean merely because a prefix was delivered" holds.
5. **Cache hits** (SEC-003 "content returned from cache"): Squid RESPMOD vectoring point `respmod_precache` is used for misses. For hits, Squid `adaptation_access` on the `respmod_precache` point does not see cache hits, so a second service on the **`respmod_postcache`** vectoring point is required. **[FG-04/FG-05 risk]** Squid documents `respmod_postcache` as not implemented, so hits cannot be replayed live through ICAP. Forcing every hit to revalidate is not acceptable either: it would override origin freshness (CACHE-003). **Chosen design**: the payload Suricata verdict is bound to the object and the rule-inventory version (AV-006). On a cache hit, icapd (called at `reqmod_precache` with `X-Vop-Cache-Lookup`) checks the object's recorded verdict `(object_hash, payload_rules_version, av_sig_version)`. If the versions are current, the hit is served with the recorded verdict and the event shows `outcome: CachedVerdict{versions}`. If not, guestd forces revalidation by purging the entry (`PURGE`) and the request becomes a miss that is fully re-inspected. AT-12 tests "applicable cached response content": an IPS rule added *after* caching must fire on the next request, which the version check guarantees. This **interpretation of SEC-003 for cached content was approved by the operator (D12)**. AT-12 must still demonstrate it, and the evidence for each cache hit records which verdict versions were used. It remains Risk R-02 until FG-04/FG-05 pass.
6. Unsupported encodings and protocols (e.g., `Content-Encoding: zstd` if libhtp lacks it, WebSocket upgrades, `CONNECT` inside bumped HTTPS, gRPC streaming) ⇒ `Uninspectable{reason}` ⇒ block under mandatory scope (SEC-005), unless an approved exception exists.

### 14.4 Coverage reporting (SEC-005, FLT-002)

`coverage.rs` produces the per-scope statement shown on the Filtering tab:
- mandatory scope = enrolled clients' HTTP/HTTPS (excluding approved exclusions);
- network IDS scope = all routed interfaces, v4/v6, VLAN;
- direct-routed traffic = network IDS only;
- tunnels and exclusions = metadata only.

Counters are kept separately for each treatment (FLT-002).

---

## 15. Proxy, TLS inspection and client enrollment (`services/proxy`; PRX-001–008)

### 15.1 Squid configuration (`squid_conf.rs` → OPNsense proxy model + include files)

The OPNsense proxy MVC model sets: forward proxy enabled, interfaces = protected networks, explicit port 3128, transparent HTTPS (SSL-bump) port 3130, SSL inspection on with `sslcrtd` and the CA imported into OPNsense's trust store as `vOPNsense Inspection CA <gen>`, os-squid's own ICAP and on-disk cache **off** (the include owns them), memory cache 256 MB default, and access log in our format.

**Port model as implemented (live OPNsense 26.7, os-squid 1.5).** os-squid binds its own transparent HTTP listener on `127.0.0.1`/`::1`:<explicit port>, not on explicit + 1, so the vOPNsense include owns its listeners:

| Port | Owner | Use |
|---|---|---|
| 3128 | os-squid | explicit proxy (enrolled clients only) |
| 3129 | include: `http_port 127.0.0.1:3129 intercept`, `http_port [::1]:3129 intercept`, and `http_port [<IPv6 gateway>]:3129 intercept` per protected network | pf rdr target of enrolled clients' port 80 (IPv4: `127.0.0.1`; IPv6: the network's gateway address, 15.2) |
| 3130 | os-squid (`sslbumpport`, `127.0.0.1`/`::1`); include: `https_port [<IPv6 gateway>]:3130 intercept ssl-bump` per protected network | pf rdr target of enrolled clients' port 443 (SSL bump) |
| 3127 | include: `http_port 127.0.0.1:3127` | cache manager and PURGE, loopback only, never intercepted (`vop_domain::config::SQUID_MANAGER_PORT`, refused as a proxy port) |

vop-icapd tells explicit from intercepted requests by Squid's listening port (`%lp`, `X-Vop-Local-Port`). os-squid renders its own `ssl_bump` rules before the include (`peek step1`, `peek`+`splice bump_nobumpsites`, `stare step2`, `bump step3`) and Squid uses the first matching rule, so the include's own `ssl_bump` lines never decide on 26.7: the include **redeclares** os-squid's ACL `bump_nobumpsites` with the approved exclusion file, which appends the exclusions to os-squid's splice rule. The authoritative include text is `packaging/opnsense/templates/squid/50-vopnsense.conf.tera`; the excerpt below follows it (default ports and paths, comments shortened, `<...>` filled per configuration).

vOPNsense include files (`/usr/local/etc/squid/pre-auth/50-vopnsense.conf`, rendered from `packaging/opnsense/templates/squid/*.tera`):

```squid
# listeners (port model above)
http_port 127.0.0.1:3127                           # cache manager and PURGE, loopback only (CACHE-008)
http_port 127.0.0.1:3129 intercept                 # pf rdr target of enrolled clients' port 80 (IPv4)
http_port [::1]:3129 intercept
http_port [<gw6 of N>]:3129 intercept              # per protected network with an IPv6 gateway: the IPv6 rdr target (15.2)
https_port [<gw6 of N>]:3130 intercept ssl-bump cert=/var/squid/ssl/ca.pem dynamic_cert_mem_cache_size=10MB generate-host-certificates=on
# identity & scope
external_acl_type vop_enrolled concurrency=50 ttl=5 negative_ttl=5 children-max=16 %SRC /usr/local/vopnsense/bin/vop-guestd aclhelper vop_enrolled
acl vop_enrolled external vop_enrolled
acl vop_noinspect_sni ssl::server_name --client-requested "/usr/local/etc/squid/vop_noinspect_sni.txt"
acl bump_nobumpsites ssl::server_name "/usr/local/etc/squid/vop_noinspect_sni.txt"   # appends the exclusions to os-squid's splice rule
acl vop_probe dstdomain enroll-probe.vopnsense.internal
acl vop_probe_dst localip <gateway addresses of the protected networks>
acl vop_loop dst 127.0.0.0/8 ::1 <gateway addresses of the protected networks>
http_access allow localhost manager
http_access allow localhost vop_purge
http_access deny manager
http_access deny vop_purge
http_access allow vop_tls_intercept vop_probe_dst vop_connect   # trust probe (15.5)
http_access allow vop_tls_intercept vop_probe_dst vop_probe
http_access deny !vop_enrolled                     # explicit proxy: only enrolled clients (PRX-002, PRX-006)
http_access deny vop_loop
via on
# TLS: os-squid's own ssl_bump rules come first and decide on 26.7 (see above)
acl step1 at_step SslBump1
ssl_bump peek step1
ssl_bump splice vop_noinspect_sni
ssl_bump bump all
sslproxy_cert_error deny all                       # never mask origin errors (PRX-004)
tls_outgoing_options cafile=/usr/local/share/certs/ca-root-nss.crt cafile=/usr/local/vopnsense/etc/probe-origin/ca.pem min-version=1.2
# ICAP chain (D04)
icap_enable on
icap_preview_enable on
icap_send_client_ip on
icap_client_username_header X-Vop-User
adaptation_meta X-Squid-Txn "%master_xaction"
adaptation_meta X-Vop-Txid "%>a-%>p-%master_xaction"
adaptation_meta X-Vop-Server-IP "%<a"
adaptation_meta X-Vop-Client-Port "%>p"
adaptation_meta X-Vop-Local-Port "%lp"
adaptation_meta X-Vop-Orig-Dst "%>la" vop_transparent
icap_service vop_req  reqmod_precache  bypass=off on-overload=block icap://127.0.0.1:1345/req
icap_service vop_resp respmod_precache bypass=off on-overload=block icap://127.0.0.1:1345/resp
icap_service cicap_av respmod_precache bypass=off on-overload=block icap://127.0.0.1:1344/avscan
adaptation_service_chain vop_resp_chain vop_resp cicap_av
adaptation_meta X-Vop-Connect-Plain|-Step1|-Splice "1" <ACLs>   # CONNECT classification (14.3 item 6)
adaptation_access vop_req allow all
adaptation_access vop_resp_chain allow all
request_header_access X-Vop-Txid deny all
logformat vop <fields>
access_log stdio:/var/log/squid/vop_access.log vop
# caching (Section 18), only when vop-cache renders an on-disk cache
include /usr/local/etc/squid/vop_cache.conf
```

- The include also: lists the probe origin CA as a second `tls_outgoing_options cafile=` (15.5); allows the cache manager and PURGE from the guest only; refuses loops to `127.0.0.0/8`, `::1` and the gateway addresses; passes `X-Vop-Client-Port`, `X-Vop-Local-Port` and (intercepted only) `X-Vop-Orig-Dst` to ICAP; marks the setup-only CONNECTs (`X-Vop-Connect-Plain/-Step1/-Splice`) so vop-icapd refuses every other CONNECT; and names the cache include `vop_cache.conf` only when vop-cache renders one (an on-disk cache is configured), because `squid -k parse` fails on a missing include (live 26.7, stage 6).
- `sslcrtd_children` and `sslcrtd_program` belong to the OPNsense proxy model (single owner), not to the include. Squid's certgen generates the leaf from the inspection CA; its validity is bounded by the origin's (Squid mimics the origin `notAfter`).
- SNI exclusions: `vop_noinspect_sni` matches only the name the client requested (`--client-requested`: TLS SNI, else the CONNECT target), never the server certificate's names; otherwise a CONNECT inside a bumped connection to a server whose certificate lists an excluded name got the splice mark and was tunnelled uninspected (live 26.7, stage 6).
- Transaction id: `X-Vop-Txid` = client address, client port and Squid's `%master_xaction` (`TxidVariant::MasterXaction`, the default), generated by Squid, never by the client; the live runs used it (block pages show for example `192.168.1.50-48698-77`). The original sketch's `request_header_add X-Vop-Txid` variant (`TxidVariant::RequestHeader`) stays selectable but is unsafe unless `%{X-Vop-Txid}>h` sees the added header ([FG-04]); `request_header_access X-Vop-Txid deny all` removes any client-sent header before the origin.
- IPv6 gateway listeners: each `https_port [<gw6 of N>]` line carries the same options as os-squid's loopback sslbump listener (on 26.7 `https_port 127.0.0.1:3130 intercept ssl-bump cert=/var/squid/ssl/ca.pem dynamic_cert_mem_cache_size=10MB generate-host-certificates=on`; identical in the `squid -k parse` output of live runs 9 and 10). guestd's effective-configuration check (`check_effective_include`) compares the option sets after every proxy start or reload and fails the action closed on a difference (`EffectiveSquidIssue::Ipv6TlsListenerMismatch`), so IPv4 and IPv6 clients cannot get different client-side TLS settings (certificate, DH, TLS options) unnoticed. Squid binds these listeners when it starts, and FreeBSD refuses to bind an IPv6 address that is absent or still tentative (DAD). Live runs started Squid only after the apply's interface reconfigure; a guest reboot or an IPv6 address change with these listeners was **not exercised**, and whether Squid 7.7 then starts without the listener or not at all is not verified (operations guide, "Known open items").
- Recursion guard: pf rdr excludes traffic sourced from the guest itself, and Squid `via on` plus `acl vop_loop` rejects re-entry (PRX-002).

### 15.2 Transparent interception rules (pf) (PRX-002, PRX-005)

Per protected network N, generated in `nat/rule` and `filter/rule` (`vop_proxy::interception`):

```text
rdr on N inet  proto tcp from <vop_enrolled4> to !<vop_noinspect_dst4> port 80  -> 127.0.0.1 port 3129
rdr on N inet  proto tcp from <vop_enrolled4> to !<vop_noinspect_dst4> port 443 -> 127.0.0.1 port 3130
rdr on N inet6 proto tcp from <vop_enrolled6> to !<vop_noinspect_dst6> port 80  -> <gw6 of N> port 3129
rdr on N inet6 proto tcp from <vop_enrolled6> to !<vop_noinspect_dst6> port 443 -> <gw6 of N> port 3130
rdr on N inet/inet6 proto tcp from <vop_probe_clients> to (N) port 443 -> 127.0.0.1 / <gw6 of N> port 3130   # trust probe (15.5, CERT-004)
block quick on N proto udp from <vop_enrolled4|6> to !<vop_quic_except> port {443, 80}   # QUIC on mandatory scope
block quick on N from <vop_inspect_down4|6>                                              # fail-closed table (13.2)
pass in quick on N inet  proto tcp from <vop_enrolled4> to 127.0.0.1 port {3129, 3130}
pass in quick on N inet6 proto tcp from <vop_enrolled6> to <gw6 of N> port {3129, 3130}
pass in quick on N inet/inet6 proto tcp from <vop_probe_clients> to the rdr target port 3130
```

- Port 80 goes to the include's intercept listener 3129. Port 443 goes to os-squid's SSL-bump listener 3130 for IPv4 and to the include's gateway listener 3130 for IPv6 (15.1). IPv4 targets `127.0.0.1`.
- `<gw6 of N>` is the network's own IPv6 gateway address (`Ipv6InterceptForm::RdrGateway`, the default capability). A network whose IPv6 gateway is not known yet (a delegated prefix not learned) keeps the target `::1`, which FreeBSD drops: those enrolled clients' IPv6 web connections time out (fail closed, never routed directly).
- The rdr rules carry no associated pass (`rdr pass` would skip the fail-closed blocks). The explicit pass rules for the translated destination are in the `Infrastructure` group, after `FailurePolicy`, so restrictive interface rules or inter-VLAN isolation do not drop redirected traffic of enrolled clients. `check_invariants` refuses a rule set in which an rdr, route-to or pass rule is not sourced from a client table, a probe rule is wider than the gateway on 443, or a pass rule admits anything other than an rdr target (address and port) of the same table.
- The link-layer anchor `vop_ether` (15.3, design 0.3) adds: TCP 80/443 from a frame tagged as an enrolled MAC whose source address is not in `vop_enrolled4/6` is answered with a reset (`block return`), never routed directly.
- Live 26.7 (stage 6): IPv4 HTTP and HTTPS of the enrolled QA client were intercepted with these rules, and IPv6 with `RdrGateway` (`docs/qualification.md`, "Final live qualification (stage 6)").

**[FG-04] resolved (live 26.7, stage 6).** IPv6 transparent interception works with `RdrGateway`. The first form of this design, `rdr ... -> ::1`, does not work on FreeBSD: a packet that pf translated to `::1` after it arrived on a non-loopback interface is dropped by the IPv6 scope check (`in6_setscope`, "packets that violated scope rules"); the rdr rules counted packets, no state was created and the connections timed out. `RdrLoopback` (`-> ::1`) and `RouteToLoopback` (`route-to (lo0 ::1)` plus `rdr on lo0`) stay selectable through the `compat.rs` capability flag; neither is a working IPv6 path on 26.7 (`RouteToLoopback` was not run live).

- `vop_noinspect_dst4/6` = IP aliases from approved exclusions: CIDRs as given, FQDNs resolved by the OPNsense alias resolver (type `host`, refresh 300 s). Domain exclusions that share CDN IPs are disclosed as approximate. Squid SNI splice is defense in depth and is counted as `ApprovedTunnel` when hit.
- Non-enrolled clients never match the rdr; their traffic is plain routed traffic (PRX-006). Nothing in the pf rules restricts QUIC, size or content for them.

### 15.3 Client classification and identity binding (PRX-003, AT-38)

**Per-device enrollment binding** (default):
- the MAC (from the reservation the operator selects or from current leases);
- a DHCPv4 static mapping (reserved IPv4);
- a DHCPv6 static mapping by DUID if the client uses DHCPv6;
- SLAAC addresses learned from guest NDP entries whose link-layer address equals the bound MAC **and** which appear on the bound VLAN.

`vop_enrolled4/6` contains only the addresses currently held by active, bound, probe-verified clients. Rules (`classification.rs`, pure functions, property-tested):
- an address seen with two different MACs within 10 min ⇒ conflict ⇒ removed from the table, alarm;
- a MAC appearing on a different VLAN than bound ⇒ not enrolled there;
- stale address (no NDP/lease for 15 min) ⇒ removed;
- unknown ⇒ never in the table, so it is direct-routed.

**Link-layer classification (as implemented, PRX-003/PRX-007; design 0.3 "Enrolled-client classification").** The tables above only hold *learned* addresses. A new address of an enrolled client (an IPv6 temporary or new SLAAC address, a manually set IPv4) is not in them until the next lease/NDP observation and table push, and without a second layer it would be routed directly. A second layer closes that gap:
- **Model.** The controller renders a separate document, `vop_contracts::pfrules::ether::LinkLayerPolicy` (`vop_proxy::classification::ether::link_layer_policy`), and pushes it with every table refresh (`proxy_ca_cache::link_layer`, guestd `PUT /v1/pf/link-layer`). guestd (`link_layer.rs`) loads it into one pf anchor, `vop_ether`, with `pfctl -a vop_ether -f`. pf replaces the anchor's `ether` and filter rules in one transaction. The policy is persisted on the guest and restored when guestd starts.
- **Ether tagging.** For each protected device the anchor has `ether pass in quick on <dev> from <MAC> tag vop_enrolled_mac` for every table-eligible client bound there (active and probe-verified, `trust_failed` included). A catch-all `ether pass in quick on <dev> tag vop_l2_other` follows, because a tag set on a VLAN parent would otherwise survive decapsulation; this keeps a MAC enrolled on one network from counting as enrolled on another.
- **L3 rules on the tag.** `block return in quick on <dev> inet|inet6 proto tcp from ! <vop_enrolled4|6> to ! <vop_noinspect_dst4|6> port 80|443 tagged vop_enrolled_mac`. While QUIC is blocked there is also a UDP 80/443 rule to `! <vop_quic_except>`. So an unlearned address of an enrolled MAC is refused (reset), never routed directly (fail closed). Once the address is learned and pushed, it matches the 15.2 interception rules, which are unchanged. On a refresh, MACs that leave the enrolled set are withdrawn *before* the tables change, and additions follow the tables.
- **Hooks in OPNsense's ruleset.** OPNsense 26.7's filter has no `ether` rules, and plugin anchors render only `fw`/`nat`/`rdr`/`binat`. So guestd itself merges the hooks `ether anchor "vop_ether"` (before `scrub`) and `anchor "vop_ether"` (before the first filter rule) into OPNsense's `/tmp/rules.debug`. It does this under the `flock` that `filter_configure_sync` holds, and loads the result with `pfctl -f`. An OPNsense filter reload drops both hooks but keeps the anchor's rules. guestd re-checks every 1 s (`stat` of `/tmp/rules.debug`) and every 30 s (pfctl), each check under the same lock, and re-applies missing hooks. It reports a fault on `/v1/health`'s pf entry and fails `PUT` with 503. The controller verifies with `GET` every 30 s (rule counts, `policy_sha256`), pushes again and raises the warning `link-layer-classification`.
- **Residual window.** For about 1 s after each OPNsense filter reload, until guestd has restored the hooks, frames are not tagged. During that window a new address of an enrolled MAC is routed directly; learned addresses stay intercepted.
- **When nothing is tagged.** Interception inactive (exclusions not approved, CA fail-open stop), or recovery owning `vop_enrolled4/6` under the fail-open policy (FAIL-004: the empty policy is pushed before an outage empties the tables). Under fail-closed recovery, only withdrawals are pushed.
- **PRX-006 unchanged.** Unknown, pending, direct and disabled clients are never tagged and match no rule of the anchor; devices without an enrolled MAC get no rule at all. A MAC remains weak identity (see the disclosure below): a device that changes its MAC is treated as a new, unenrolled client.

The enrolled set that recovery blocks or routes during an inspection outage is the same classification (design 0.3 "Recovery enrolled set"). It is forwarded, and the tables are pushed, only once the classification rests on guest observations of the running controller, or when no client is eligible for the tables.

Strength disclosure: the GUI states "binding = reserved address + MAC on a specific VLAN; MAC can be spoofed on the same segment; use a managed network VLAN with switch-port admission for stronger control" (PRX-003: a claimed MAC alone is not strong identity).

**Managed-network mode**: the operator flags VLAN X as `managed_network` and attests that admission is controlled (switch port or VLAN assignment). Members still each need a probe-verified enrollment record before their addresses enter the table, but any device on X whose MAC is in the enrolled set is accepted without a per-device DHCP reservation. Non-enrolled devices on X stay direct-routed.

**Trust failure on enrolled clients** (PRX-007): icapd and guestd detect TLS handshake failures from enrolled clients (Squid `cache.log` lines `SSL_accept`/`unknown ca` or `%err_code=ERR_SECURE_ACCEPT_FAIL` in the access log). After 3 failures in 5 min from one client: status `trust_failed`, alarm with corrective steps ("re-run Install-vOPNsenseCA.ps1 -Action Verify", or de-enroll). The client stays in `vop_enrolled` (still intercepted, so its connections fail rather than bypass). It is never silently downgraded.

### 15.4 Enrollment workflow (PRX-007, CERT-004)

```text
pending  ──(operator: authorize device/binding)──► authorized_unverified
authorized_unverified ──(probe armed for this client only; client runs script Install → probe OK)──► active
active ──(trust failure)──► active+trust_failed (still intercepted, connections fail; alarm)
active ──(operator de-enroll)──► direct (reason OptedOut/Incompatible/Configured); states killed for its addresses
any ──(operator disable)──► disabled (direct-routed; explicit proxy denied)
```

De-enrollment and disable take effect on new connections at once and on existing intercepted connections by killing Squid sessions for those addresses: `squidclient mgr:active_requests` plus `pfctl -k` on the rdr states (PRX-007). The GUI shows the note "the client's local trust anchor is not removed by this; run the script with -Action Remove on the client".

### 15.5 Controlled trust probe (CERT-004)

- `enroll-probe.vopnsense.internal` is answered by Unbound as a local override with the guest's LAN/VLAN address for that network (A and AAAA).
- **Arming**: the operator presses "Start verification" for a client in `authorized_unverified`. The controller generates `nonce` (128-bit) and calls `guestd /v1/probe/arm {client_addrs, nonce, ttl: 15 min}`. guestd adds the client addresses to the pf table `vop_probe_clients` (narrow rdr: **only** dst = probe address, port 443 → Squid 3130). Unrelated traffic from the pending client stays direct (CERT-004: no unrelated decryption).
- Squid bumps the probe connection (leaf for `enroll-probe.vopnsense.internal` signed by the inspection CA). REQMOD to icapd for `vop_probe` → icapd answers the request **itself** (ICAP REQMOD can return an HTTP response) with JSON `{"vop_probe":1,"nonce":"<nonce>","ca_fp":"<sha256>","inspected":true,"client":"<ip>"}` and header `X-Vop-Probe: <HMAC(nonce‖client‖ca_fp)>`.
- **Probe origin ([FG-04], resolved live on 26.7):** os-squid's `stare`/`bump step3` rules make Squid connect to the original destination before it bumps the client, so a TLS origin must answer there. For an intercepted probe connection that destination is the network's gateway address, port 443, so vop-guestd (`probe_origin.rs`) serves a minimal TLS origin **on every protected gateway address, port 443** (no separate loopback origin and no `cache_peer`). It accepts only connections from the guest itself and answers any request with an empty `404`; vop-icapd still answers the probe at REQMOD. Its leaf is issued by a guest-generated probe-origin CA that is **name-constrained** to the probe host; the include lists that CA as a second `tls_outgoing_options cafile=` next to the public roots, so it cannot vouch for any other name.
- The client script fetches `https://enroll-probe.vopnsense.internal/probe?nonce=<n>` with normal validation, checks that the chain's root SHA-256 equals the expected fingerprint and the JSON nonce matches, and prints a one-line **verification code** (first 8 hex characters of the HMAC). The operator types that code into the GUI. The controller verifies the HMAC, then sets the client `active` and records `last_probe_at`, `ca_generation`, `ca_fp`.
- **Protocol as implemented** (`vop-contracts::probe`, reconciling the controller-side nonce of this section with the client-side nonce of 16.3): the controller generates the **arm nonce**; the client utility sends its own **client nonce** in `GET /probe?nonce=`. `vop-icapd` computes `MAC = HMAC-SHA256(probe key, "vopnsense-probe-v1" ‖ arm nonce ‖ client IP ‖ CA fingerprint ‖ client nonce)` with length-prefixed fields, returns it in `X-Vop-Probe`, and emits an `IcapdEvent::ProbeCompleted` stream record. The client shows the first 8 hex characters as `XXXX-XXXX`. The controller recomputes the MAC from its own arm nonce and the completed record, checks that the client IP belongs to the client being enrolled, and compares the operator-typed code in constant time.
- A direct origin connection cannot produce a valid result: the probe hostname exists only in appliance DNS, it is only reachable through Squid's bump, and the HMAC key is known only to the controller and icapd.

### 15.6 Exclusions and sensitive destinations (PRX-005)

Before broad interception is enabled, the Configuration ▸ Inspection page requires approval of an **exclusion policy**. The pre-filled proposal is a category list with editable entries: banking/finance, healthcare, government ID, password managers, OS update channels that pin certificates, known pinned/mTLS apps (Apple push and services, Microsoft Intune and Windows Update delivery, Google Play services, Dropbox, Signal, WhatsApp...). The list ships as `packaging/opnsense/templates/exclusions.default.toml` with a version, and the operator owns the final approved copy (SEC-004 exception records). Excluded flows are reported as `ApprovedTunnel` or `DirectRoute` with the reason "approved flow exclusion".

### 15.7 Non-proxied clients (PRX-006, A01)

There is no proxy, certificate or agent requirement, and no Squid involvement (they are not in any `vop_*` table). The QUIC, size and content-category restrictions above apply only to enrolled clients. Explicit-proxy attempts from them get `403` from Squid (`http_access deny !vop_enrolled`) and are logged as `DirectRouting` events with action `Blocked` (proxy request only). Their routed traffic is unaffected. Direct routing is never a degraded or fail-open state: the state machine ignores it.

---

## 16. Certificates (`services/certificates`; CERT-001–006) and the PowerShell utility

### 16.1 Inspection CA

- Generation (`ca.rs`, `rcgen`):
  - key: RSA 3072 (default, operator decision D15; configurable RSA 2048/3072/4096 or ECDSA P-256/P-384, with a client-compatibility note);
  - signature: SHA-256;
  - subject: `CN=vOPNsense Inspection CA <gen> (<appliance-short-id>), O=vOPNsense appliance <root-uuid-prefix>`;
  - serial: 128-bit random;
  - validity: 5 years by default (configurable 1–10), `notBefore = now - 1h`;
  - extensions: `basicConstraints critical CA:TRUE, pathlen:0`, `keyUsage critical keyCertSign, cRLSign`, SKI, and **no** EKU.
- Persistence: `ca/inspection/gen-<n>/ca.crt` and `ca.key.enc`, plus `generation.json` and a DB row. At every start and before use, `validate_pair()` checks the key matches the certificate (public key equality), validity (alarm at ≤ 30 days, critical once expired), constraints and fingerprint = DB fingerprint. A missing or mismatched key while clients are enrolled ⇒ `CaIdentity=Failed`, critical alarm, interception disabled under the failure policy, **no regeneration**. Regeneration with no enrolled clients still needs operator approval (CERT-001, AT-34).
- Guest provisioning: the CA certificate and key are pushed to OPNsense's trust store (`config.xml` `ca` entry with `prv`) over the mgmt mTLS channel, because os-squid reads them from there. The key lives in the guest `config.xml` (root-only); it is the least that Squid needs. Guest config backups exported by vOPNsense strip `ca/prv` unless the CA backup option is chosen. Reprovisioning re-pushes the **same** pair (CERT-001: no rotation).
- Leaves: Squid's certgen mimics origin attributes (SAN from the origin certificate, `serverAuth`), and the validity is bounded by the origin's (Squid default). **[FG-04]** Verify that `notAfter` ≤ min(origin notAfter, CA notAfter) and add `sslproxy_cert_adapt setValidAfter`/`setValidBefore` ACLs if needed.
- Separate keys: the admin TLS CA (`ca/admin`, used for the loopback GUI certificate), the mgmt mTLS CA (`ca/mtls`) and the probe-origin CA are distinct and never reuse the inspection key (CERT-001).

### 16.2 Client enrollment package (CERT-002)

`export.rs` builds `vOPNsense-enrollment-<gen>-<fp8>.zip` containing:
- `vOPNsense-CA-<gen>.crt` (PEM) and `.cer` (DER);
- `Install-vOPNsenseCA.ps1`, `Remove-vOPNsenseCA.ps1` (companion);
- `INSTALL.md` (rendered with the subject, serial, validity, SHA-256, probe hostname and per-OS instructions);
- `fingerprint.txt`;
- optional `proxy.txt` (explicit proxy host and port);
- `SHA256SUMS` over all files.

Every file is checked for a private-key PEM header and fails the build of the package if one is found (AT-34). Both GUIs display the fingerprint in grouped hex (`AB:CD:...`) and also as a 4-word checksum phrase for verbal confirmation. The GUI instructions say: "transfer this file by USB or another trusted channel, or download it from the LAN enrollment page; in both cases verify the fingerprint on the target against this screen". The GUI also shows the SHA-256 of the whole zip and of `Install-vOPNsenseCA.ps1`, so that a downloaded package can be authenticated before the script is run (CERT-002).

#### 16.2.1 LAN enrollment download page (D19; CERT-002 optional endpoint)

- **Server**: `vop-guestd` serves a static, read-only page and the current package files over plain HTTP on the gateway address of each **operator-selected** protected network, port `8089` (configurable), path `/enroll/`. Default state: off. The operator enables it per network, with an optional automatic switch-off (default 24 h). Enabling it is a configuration change with its own approval.
- **Exposure limits**:
  - pf passes TCP/8089 only on the selected LAN/VLAN interfaces, only to that network's gateway address;
  - it is explicitly blocked on WAN, on mgmt, and on networks that were not selected (rules `vop:enroll-page`);
  - it is never published through port forwards;
  - Unbound adds `enroll.vopnsense.internal` for the selected networks only.
  It is not an administrative interface: there are no forms, no state changes, no authentication and no privileged data (APP-003).
- **Content**: only the files of the active enrollment package (Section 16.2), plus the `next` generation's package during a rotation, regenerated when the CA changes. guestd receives them from the controller over mTLS, checks that every file is free of private-key material (same check as the export), and serves them from `/usr/local/vopnsense/www/enroll/` (read-only, owner root, served by a dedicated unprivileged listener thread with chroot-like path confinement, no directory listing outside that folder, `Content-Disposition: attachment` for `.ps1`, `.crt`, `.cer` and `.zip`).
- **No trust bootstrap from the page** (CERT-002): the page deliberately shows **no fingerprint and no hash as an authority**. Its text says: "These files are not trusted until you compare their SHA-256 with the value shown on the vOPNsense administrator's screen." The instructions on the page are:
  1. `Get-FileHash -Algorithm SHA256 vOPNsense-enrollment-*.zip` and compare it with the GUI;
  2. extract the zip;
  3. run `Install-vOPNsenseCA.ps1 -ExpectedSha256 <value read from the GUI>`.

  The script refuses to install without `-ExpectedSha256`, so a tampered page cannot supply its own fingerprint. Plain HTTP is used intentionally: TLS here would need a certificate the client doesn't yet trust, and authenticity comes from the out-of-band hash, not from the transport.
- **Telemetry**: every download is logged as an `Enrollment` event (client address, file, size) and shown on the Proxy ▸ Clients view. Downloading has no effect on enrollment state (trust installation and download are not device authorization, PRX-003).
- **API**: `GET/PUT /api/v1/ca/download-page {enabled_networks, port, auto_disable_after}`. guestd: `PUT /v1/enroll-page` (content + enablement).
- **Tests**: unit tests for the pf rule rendering (WAN and mgmt are never included); integration test checking that the served files equal the export byte for byte and contain no private key; AT-34 adds a check that the page is unreachable from the WAN side and from non-selected VLANs, and AT-35 adds a case where the package is tampered on the page and the script, given the GUI fingerprint, rejects it.

### 16.3 `Install-vOPNsenseCA.ps1` (CERT-003/004/005)

```text
Install-vOPNsenseCA.ps1 -Action Install  -CertificatePath <crt|cer> -ExpectedSha256 <hex> [-ProbeHost enroll-probe.vopnsense.internal] [-SkipProbe] [-NonInteractive -Consent]
Install-vOPNsenseCA.ps1 -Action Verify   -ExpectedSha256 <hex> [-ProbeHost ...]
Install-vOPNsenseCA.ps1 -Action Status   [-ExpectedSha256 <hex>]
Install-vOPNsenseCA.ps1 -Action Remove   -ExpectedSha256 <hex>
```

- `#Requires -Version 7.2`. OS detection: `$IsWindows`/`$IsLinux`/`$IsMacOS`; Linux supports Ubuntu and Debian family (`/usr/local/share/ca-certificates`); other distros fail with a clear "unsupported" message.
- **Validation** (`System.Security.Cryptography.X509Certificates.X509Certificate2`):
  - the file parses as a certificate (PEM or DER) and is not a PKCS#12 and has no private key (`HasPrivateKey -eq $false`);
  - SHA-256 over `RawData` equals the normalised `-ExpectedSha256` (case and colon insensitive);
  - BasicConstraints CA=true, critical; KeyUsage includes KeyCertSign;
  - self-signed: subject equals issuer, and the signature verifies against its own key through an `X509Chain` with `CustomTrustStore` = itself, `TrustMode=CustomRootTrust`, `RevocationMode=NoCheck`;
  - `NotBefore ≤ now < NotAfter`.
  Any failure: exit 2, no changes.
- **Consent**: shows subject, serial, validity, SHA-256, scope "system-wide trusted root", and the consequence text ("This appliance will be able to decrypt HTTPS traffic from this device once the device is enrolled by the operator"), then requires typing `YES` (or `-NonInteractive -Consent` for scripted use by a client administrator).
- **Install**:

  | OS | Method |
  |---|---|
  | Windows | must run elevated (`[Security.Principal.WindowsPrincipal]` check; otherwise exit 5 "Run from an elevated PowerShell 7"). `Import-Certificate -FilePath -CertStoreLocation Cert:\LocalMachine\Root`. |
  | Ubuntu | `sudo install -m 0644 <tmp.crt> /usr/local/share/ca-certificates/vopnsense-<fp16>.crt` then `sudo update-ca-certificates`. sudo prompts as needed; a refusal gives exit 5 with no changes. |
  | macOS | `sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain <file>` |

  Idempotent: if the exact fingerprint is already present in the target store, report "already installed" and continue to verification.
- **Verify store**:

  | OS | Check |
  |---|---|
  | Windows | `Get-ChildItem Cert:\LocalMachine\Root` has an entry with matching SHA-256 of `RawData` |
  | Ubuntu | the file exists and `/etc/ssl/certs/ca-certificates.crt` contains a cert with that SHA-256 (parse the bundle) |
  | macOS | `security find-certificate -a -Z -p /Library/Keychains/System.keychain` contains it, and `security verify-cert -c <file> -p ssl` / `security dump-trust-settings -d` shows trustRoot |

- **Probe**: `System.Net.Http.HttpClient` with a `SocketsHttpHandler` whose `SslOptions.RemoteCertificateValidationCallback` **returns `errors -eq None` only** (validation stays on), while capturing the chain. Pass requires the chain root SHA-256 to equal the expected value, HTTP 200, JSON `vop_probe=1`, a matching nonce (the script generates the nonce request: `GET /probe?nonce=<random>`; icapd echoes it with the HMAC), and the `X-Vop-Probe` header present. It prints `Verification code: XXXX-XXXX` for the operator and exits 0. Failures: exit 3 (store OK, probe failed: "not enrolled yet, or not routed through the appliance") or exit 4 (TLS validation failed).
- **Rollback**: if Install changed the store and the store verification then fails, the script removes only what it added (tracked in the session) and reports a partial-change result.
- **Remove**: removes only entries whose SHA-256 equals `-ExpectedSha256` (Windows `Remove-Item Cert:\LocalMachine\Root\<thumbprint>`; Ubuntu delete `vopnsense-<fp16>.crt` + `update-ca-certificates --fresh`; macOS `security delete-certificate -Z <sha1> -t /Library/Keychains/System.keychain`), then verifies absence. Other roots are never touched. Exit 0 on success, 6 if not found.
- **Status**: lists installed vOPNsense entries (subject prefix `vOPNsense Inspection CA` plus a fingerprint match if given), their expiry and store, and probe reachability (without enrolling).
- The script never changes execution policy, proxy settings, browser policies or TLS settings. It notes that Firefox needs `security.enterprise_roots.enabled` (Windows/macOS) or NSS import on Linux, and reports that as an optional step without performing it (CERT-004). It makes no network calls besides the probe.
- **Authenticity of the script** (CERT-002): its SHA-256 is in `SHA256SUMS`, which is displayed in the GUI along with the CA fingerprint. A signature with an operator-provided code-signing certificate is optional (`-SignWith` export option); vOPNsense never generates a code-signing key from the inspection CA.
- Tests: Pester tests in `scripts/client/tests/*.Tests.ps1` mock store operations. They run in `build.sh` when `pwsh` is present and in the AT-35 matrix on real Windows, Ubuntu and macOS.

### 16.4 Rotation, expiry, compromise (CERT-005, AT-39)

- **Rotation** (operator-approved operation):
  1. create gen n+1 with state `next`;
  2. export its package;
  3. push both CAs to the guest trust store (Squid keeps signing with gen n);
  4. each client installs n+1 and verifies with a probe against `next` (the probe responder can sign with `next` when the probe is armed with `gen=n+1`; the leaf for the probe host is minted by a separate Squid `https_port` for probe-next, or icapd's origin) — the per-client status matrix shows `gen n trusted / gen n+1 verified`;
  5. once the operator confirms (the GUI shows how many clients are not yet verified), switch signing to n+1. Clients not yet verified then fail closed for mandatory traffic (no silent downgrade) and are listed with corrective steps;
  6. retire gen n after a configurable overlap, and instruct removal of the old anchor through the script `-Action Remove -ExpectedSha256 <old>`.
- **Expiry**: warning at 30 days (configurable) and critical once expired; with an expired CA, interception for enrolled clients fails (deny) until rotation, following the failure policy for service-wide unavailability.
- **Compromise** (operator marks it, or the key file is detected changed): immediately remove the CA key from the guest, stop interception (fail-closed: enrolled clients blocked; fail-open: enrolled clients direct-routed, reported), set state `compromised`, show a critical alarm instructing removal from every client, and start a new rotation.

---

## 17. Malware inspection (`services/malware`; AV-001–006)

### 17.1 Pipeline

`RESPMOD` chain: `vop-icapd` (oversize, quarantine, payload IDS/IPS, policy) → `c-icap virus_scan` with `clamd_mod` → client. c-icap config: `virus_scan.ScanFileTypes` = all, `virus_scan.SendPercentData 0` with `StartSendPercentDataAfter` set, and `virus_scan.MaxObjectSize` = effective limit + 1 MiB.

**As implemented (OPNsense 26.7, design 0.3):**
- **Transport:** `clamd_mod` talks to clamd over **loopback TCP** `127.0.0.1:3310` (`clamd_mod.ClamdHost`/`ClamdPort`). The `OPNsense/clamav` section sets `enabletcp` = 1 and guestd's composed `clamd.conf` binds the listener to `127.0.0.1` only. Not the Unix socket: over it c-icap-modules 0.5.7 passes the file descriptor (`zFILDES`), which clamd 1.5.5 on FreeBSD 15 rejects ("No file descriptor received", ICAP 500 for every scan, live stage 6); over TCP it sends the path (`zSCAN`). The Unix socket `/var/run/clamav/clamd.sock` remains for vop-icapd's own `INSTREAM` scans and for clamdscan, and its presence tells guestd that clamd finished loading. This is the final transport: the live-VM check `clamd-tcp-loopback` requires `127.0.0.1:3310` as clamd's only TCP listener. Every local guest process can reach both endpoints (accepted risk, design 0.3 "c-icap configuration on 26.7").
- **c-icap overlay:** os-c-icap cannot express these settings or a block page, so guestd (`cicap_overlay.rs`) composes the c-icap configuration in `/usr/local/vopnsense/etc/c-icap/` (`virus_scan.conf`, `clamd_mod.conf`, the vOPNsense `VIRUS_FOUND` block page with `%{X-Vop-Txid}>ih`) and selects it through `/usr/local/etc/rc.conf.d/c_icap` (`c_icap_conf`, `c_icap_flags="-f <composed file>"`). After every start it checks the running argument list and an EICAR RESPMOD self-check (403 with the vOPNsense block page). When the self-check fails because c-icap started before clamd had its socket, the start action waits up to 180 s for clamd and restarts c-icap once; the 60 s task repeats this later. Each self-check logs one expected EICAR detection in c-icap and clamd, recorded by the controller as an `info` possible-self-check antivirus event (operations guide 4.8).
- **Streaming:** `virus_scan.SendPercentData 95` with `StartSendPercentDataAfter 1M` (stream while scanning, hold the tail; AV-003) replaces `SendPercentData 0`.
- **clamd limits:** os-clamav cannot set `StreamMaxLength`, `MaxEmbeddedPE`, `MaxScanTime` or `AlertExceedsMax`, so guestd (`clamd_limits.rs`) runs clamd with a composed `clamd.conf` checked by `clamconf`. `MaxRecursion` counts levels (the object itself is level 1; 17.2). **[FG-04]** c-icap's trickling options decide whether data streams while scanning. vOPNsense relies on c-icap holding the final part of the body until the clamd verdict, so the "complete" signal waits for the verdict; this must be demonstrated in AT-15 (bytes before detection recorded).

clamd settings: `StreamMaxLength`, `MaxScanSize`, `MaxFileSize`, `MaxRecursion`, `MaxFiles`, `MaxEmbeddedPE`, `MaxScanTime`, and `AlertExceedsMax yes` (so limit violations become a `Heuristics.Limits.Exceeded` detection instead of a silent clean).

### 17.2 Effective limits (AV-002, AT-16)

`limits.rs` computes `effective = min(component maxima, resource budget)`:
- `StreamMaxLength` ≤ 4 GiB (the clamd hard maximum);
- resource budget = `(guest RAM − reserved) / (expected concurrent scans × 2)`, with expected concurrency = max(8, ICAP children);
- default proposal = `max(64 MiB, budget)`, capped by the component maxima.

The value is shown with its derivation and the operator approves it during configuration. Then `guestd /v1/limits` **probes** the real behavior with generated fixtures (random-incompressible at `limit−1`, `limit`, `limit+1`, plus an archive nesting depth `MaxRecursion+1`) through icapd's internal clamd client, and records `verified_effective_limits{...}` with timestamp and versions. A mismatch between configured and observed limits is reported and blocks qualification. The 32 MiB performance fixture must be below the verified limit: if the effective limit is < 32 MiB the proxy profiles are blocked and the operator is told (AV-002).

### 17.3 Oversize handling (AV-005, Q88-A) in icapd

| Case | Behavior |
|---|---|
| `Content-Length` known and > effective limit | **Known oversized**: send the client a `403` block page (`X-Vop-Reason: oversize-quarantine`) and release no body bytes. If the response is cache-eligible (Section 18.2), continue reading the origin body into `quarantine/<id>.body` plus `meta.json` (headers, URL key, validators) up to the cache ceiling and the quarantine quota; otherwise drop the connection. |
| Length unknown (chunked) and streamed bytes exceed the limit | **Late discovery**: abort the ICAP response, so Squid aborts the client and does not store it (an aborted response is never a complete cache object); record `bytes_before_action`. If eligible, keep reading into quarantine. |
| Range request for a known quarantined object | icapd at `reqmod_precache` looks up the quarantine index by cache key and returns `403` with zero body (AV-005 "including range responses"). |
| Reinspection | `POST /v1/quarantine/{id}/reinspect` scans the stored file with clamd using the **current** limits (`clamdscan --stream` equivalent through `INSTREAM`; only valid if the size is now within `verified_effective_limits`), plus a payload Suricata replay. Clean ⇒ mark `clean_verified` with versions; the next client request is allowed through as a normal miss (re-download, streamed, scanned again) and becomes a normal cache entry. A quarantined file is never served directly. Malware ⇒ delete and log. Still impossible ⇒ stays quarantined until evicted. |

There is no automatic release by age or demand (AV-005).

### 17.4 Reuse (AV-006)

icapd stores `verdict(object_key, etag/last-modified, body_sha256, av_sig_version, payload_rules_version, policy_version)` in `/var/db/vopnsense/verdicts.sqlite` (rusqlite builds for FreeBSD). On `reqmod_precache` for enrolled clients, if Squid indicates a likely hit (unknown to icapd; icapd checks the verdict store by URL key), stale versions cause a `PURGE` of the entry (guestd local) before Squid serves it, which turns the request into a miss. Malware detections invalidate the matching cache entry (PURGE) and verdict at once (AV-003: never a malicious hit). Signature updates (freshclam, rules) bump versions, which **lazily** invalidates verdicts. The stats UI shows "cache hits served under verdict vX". Whether this lazy check happens before Squid serves a hit for every hit is an **[FG-05]** verification item (Squid calls REQMOD before cache lookup on `reqmod_precache`, which is the reason for choosing that vectoring point).

---

## 18. Cache (`services/cache`; CACHE-001–008, PXY-001–003)

### 18.1 Capacity (CACHE-005)

```text
host_fs_total, host_fs_free           (statvfs of runtime root filesystem)
reserve      = max(20 GiB, 10% × host_fs_total, operator_override)
committed    = vm/system.qcow2 virtual size + images + telemetry ceiling (20 GiB) + backups budget + temp (2 GiB)
               + fallback/evidence budget; each counted once (actual allocated where known)
resume       = reserve + 5% of reserve
unpaid       = committed − allocated blocks already covered by each budget (capped per item)
growth       = max(0, host_fs_free − resume − unpaid)
cache_disk   = min(operator_ceiling, host_fs_total − reserve − committed, allocated_cache_blocks + growth)
               (≥ 2 × max_object + quarantine quota, else warning)
guest_store  = min(approved_disk, measured_UFS_size) × 0.90 − quarantine_quota (default 10% of approved_disk)
               without a verified dedicated mount, cap the store at 25% of the system disk
binding constraint = whichever term is minimal; shown in GUI
```

Every 60 s the host checks `host_fs_free`. Below the reserve it raises an alarm and suspends new admissions through the external `vop_admission` ACL. Guestd updates the ACL without reloading Squid. The controller retries until the guest confirms the requested state. Admission resumes at the higher threshold above.

An approved new disk is preallocated before defining the VM. Growth of an existing disk waits for shutdown and a fresh free-space check. The guest checks the labeled UFS volume on `/dev/vtbd1`, grows it when necessary and mounts it at `/var/squid/cache`. The next guest configuration render uses the measured volume to size Squid.

With caching enabled, `cache.mandatory` defaults to true. The guest checks Squid's active store, admission and disk read/write every 10 s. An absent, failed or expired check prevents Operational status. Cache failure alone leaves forwarding and inspection running under their usual policies.

### 18.2 Eligibility and privacy (CACHE-001/002/003) — `vop_cache.conf`

```squid
cache_dir aufs /var/squid/cache <size_mb> 64 256
cache_replacement_policy lru
memory_replacement_policy lru
maximum_object_size 34359738368 bytes        # 32 GiB inclusive default; operator value rendered exactly in bytes
minimum_object_size 0 bytes
maximum_object_size_in_memory 1 MB
range_offset_limit none !all                 # i.e. 0: don't fetch whole object for ranges (CACHE-004)
quick_abort_min 0 KB
quick_abort_max 0 KB                         # never complete aborted downloads speculatively
acl vop_cred req_header Authorization .
acl vop_cred req_header Proxy-Authorization .
acl vop_cookie req_header Cookie .
acl vop_setcookie rep_header Set-Cookie .
acl vop_signed url_regex -i "/usr/local/etc/squid/vop_signed_url.txt"   # X-Amz-Signature=, X-Goog-Signature=, Signature=&Expires=, sig=&se=, token=, Policy=&Key-Pair-Id=
acl vop_enrolled_only external vop_enrolled
cache deny vop_cred
cache deny vop_cookie
cache deny vop_signed
store_miss deny vop_setcookie
store_miss deny vop_cred
store_miss deny vop_cookie
store_miss deny vop_signed
store_miss deny !vop_admission
send_hit deny !vop_enrolled_only            # only enrolled (proxied) clients get hits; defence in depth
refresh_all_ims off
reload_into_ims off
# no refresh_pattern overrides (no override-expire, ignore-no-store, etc.) — CACHE-003
```

- Cookie exclusion is broad by design: any request with a `Cookie` header is not cached (session-bound content). This is the documented recognition policy; a narrower policy is a possible future operator option.
- `no-cache` ⇒ revalidation and `no-store` ⇒ not stored: Squid's RFC 9111 behavior, checked by AT-18.
- Cache key = Squid's store key (method plus the full URL including the query). Sanitized URLs (query removed) are only for display (CACHE-003).
- **[FG-05]** 32 GiB objects in aufs: Squid supports 64-bit object sizes on aufs; verify with AT-17 on the real storage. The quarantine path covers objects that exceed scan limits.

### 18.3 Eviction (CACHE-006)

Squid aufs with `lru` evicts the least recently referenced first; expiration and invalidation are handled before replacement. Active transfers are protected: Squid does not evict locked (in-transit) entries. AT-20 verifies the order with a small `cache_dir` quota (test profile renders `cache_dir aufs ... 256`).

### 18.4 Verified inventory (PXY-001/002, AT-22)

`guestd cache_inventory.rs`:

1. **Event stream**: `store.log` (`SWAPOUT` = resident, `RELEASE` = gone, with file number, key and size) is tailed continuously, giving low-latency updates (< 5 s typical).
2. **Verification**: an object enters the controller inventory as `Reusable` only after guestd confirms residency through the Squid cache manager (`squidclient mgr:objects` filtered or, for single entries, `mgr:store_check`/`mgr:store_entry <key>` if available) **or** by checking that the swap file exists with the expected size and header key. The verification timestamp is set. Full reconciliation: at guest start, after any controller reconnect, and every 15 min; it dumps `mgr:objects` (paged by the guestd parser, streamed), compares with the inventory and drops entries not confirmed (they become `Unavailable` and are never listed as resident).
3. **Enrichment**: icapd logs per transaction `(key, url_sanitized, origin_host, filename (Content-Disposition or last path segment), size, verdict)`, and the access log gives hits, misses and last request. Per-object counters come from access-log aggregation since `tracking_since` (the time guestd started counting for that key).
4. Display latency: insert/evict events reach the controller in < 10 s; the 60 s requirement is covered by the 15 s verification batch (PXY-001).

Quarantine entries are listed separately with state `Quarantined` (AT-22).

### 18.5 Metrics (PXY-003)

From the access log with `logformat vop %ts.%03tu %>a %>p %<a %<p %Ss/%03>Hs %<st %>st %rm "%ru" %mt %{X-Vop-Txid}>h %<bs %>bs %err_code %ssl::bump_mode %Sh`:

- request hit ratio = `TCP_HIT/TCP_MEM_HIT/TCP_REFRESH_UNMODIFIED(served-from-cache) completed / completed eligible` (eligible = not denied by the privacy ACLs, method GET/HEAD, status cacheable);
- byte hit ratio = `body bytes served from cache / body bytes of completed eligible responses`;
- bandwidth saving estimate = hit body bytes (labelled "estimate");
- revalidation traffic counted separately (`TCP_REFRESH_*`).

Direct and tunneled traffic never appears in Squid logs except `CONNECT` splice records, which are counted only in the tunnel bucket. A zero denominator gives `null`, displayed as "unavailable".

### 18.6 Administration (CACHE-008)

Enable or disable caching (`cache deny all` + `store_miss deny all` without stopping the proxy); max object size; capacity and reserve; inventory search and sort; remove selected (PURGE); purge all (typed confirmation; guestd stops squid, swaps `cache_dir` to a new directory, runs `squid -z`, starts squid and deletes the old directory in the background). The proxy and inspection keep running whenever caching is disabled.

---

## 19. Telemetry (`services/telemetry`; LOG-001–003, MON-001, FLT-001/002)

- **Ingest**:
  - the guestd stream (NDJSON, resumable by `(source,inode,offset)` checkpoint stored in the controller);
  - host sources: libvirt events, privileged journal, host metrics through `sysinfo` and `/sys/class/net/*/statistics` every 2 s;
  - controller events.

  Normalisation turns each record into `SecurityEvent`, `ProxyTransaction`, `OperationalEvent` or `MetricSample`. Dedupe key: `(source, source_event_id)` where `source_event_id` = eve `flow_id+event_type+timestamp+sid`, the access-log txid, the filterlog rule+tracker+timestamp, or for clamd verdicts the stream position (`clamd:<inode>:<offset>` plus the outcome kind). A unique index rejects duplicates (LOG-003).
- **Store**: daily partition files `telemetry/YYYY/MM/DD.db` (SQLite WAL), with tables `security_event`, `proxy_tx`, `op_event`, `metric_1s` (rolled into `metric_1m` after 1 h), plus FTS5 for searchable descriptions. Timestamps are UTC milliseconds. Retention task (hourly): delete whole partitions older than the retention window (default 30 days), then, while total size > ceiling (default 20 GiB, counted as the sum of file sizes including WAL), delete the oldest partition, splitting the oldest day by rows if a single day exceeds the ceiling (LOG-001, AT-24).
- **Redaction** (`redact.rs`, LOG-002):
  - URLs: strip the query and fragment, and replace path segments matching token patterns (≥ 24 base64url characters, JWT shape, hex ≥ 32) with `{redacted}`;
  - headers: never stored except an allowlist (Host, Content-Type, Content-Length, User-Agent);
  - TLS plaintext bodies are never stored (Suricata payload logging off: `payload: no`, `http-body: no` in eve config for the payload instance);
  - credentials, tokens and auth headers are never stored.

  Property tests generate URLs with secrets and assert removal.
- **Freshness** (LOG-003): the pipeline target is ≤ 3 s at p99 from source timestamp to SSE delivery. The SSE `events` channel batches every 250 ms. A full reconciliation (`GET /api/v1/events?since=`) catches gaps.
- **Export** (LOG-002): CSV and JSON via `POST /api/v1/telemetry/export {filters, format}` → Operation → file in `telemetry/exports/` downloadable through the authenticated API. Exports apply the same redaction. Nothing is sent externally; there is no code path that uploads telemetry (enforced by the integration test `no_outbound_telemetry`, which runs the controller in a netns that allows only the mgmt and vendor endpoints).
- **Monitoring metrics** (MON-001): CPU, RAM and disk per host and guest; VM allocated vs actual (libvirt `domstats`); NIC counters and rates, errors, link speed; firewall states and blocks; IDS alert and block counts per mode; payload IDS coverage counters; AV scans, detections and incomplete scans; rule and signature freshness (age of last successful update); proxy, cache, hit ratios; savings estimate; uptime and version.

---

## 20. Administrative API (`shared/contracts/api.rs`; APP-003, GUI-001/002)

### 20.1 Transport and authentication (D01, D08)

- **Unix socket** `/run/vopnsense/api.sock` (setup mode: abstract `@vopnsense-controller`): HTTP/1.1. The peer UID comes from `SO_PEERCRED`; authorized if the user is a member of `vopnsense-admin` (checked live through `getgrouplist`). Used by `vopnsensectl` and the Tauri native shell.
- **Loopback HTTPS** `127.0.0.1:47443` / `[::1]:47443`. The certificate is issued by the admin TLS CA. That CA is installed **only for the operator's local browser** through an explicit GUI action ("Trust local admin certificate"), which runs `certutil` into the user's NSS DB and Chrome's NSS store via `vopnsensectl trust-admin-cert` as the user, with no system trust change. Without that trust the browser shows the standard warning; the login page shows the expected certificate fingerprint so the operator can verify it.
- **Login**: `vopnsensectl login-url` (over UDS, peer-authenticated) returns `https://127.0.0.1:47443/login#ott=<256-bit one-time token, 60 s TTL>`. The browser posts the token and receives cookie `vop_session` (HttpOnly, Secure, SameSite=Strict, 12 h idle / 7 d absolute, bound to the uid). Sessions re-check group membership every 60 s.
- **Request checks**: CSRF via a double-submit token header `X-Vop-CSRF` on mutations; `Host` header must be `127.0.0.1:<port>` or `[::1]:<port>` (DNS-rebinding defence); `Origin` must match; CSP `default-src 'self'`; no CORS.
- An unauthenticated request gets `401` with no state leak. Per-UID audit attribution goes into `audit`.

### 20.2 Endpoints (all under `/api/v1`, JSON; long-running → `202 {operation_id}`)

| Area | Endpoints |
|---|---|
| Session | `POST /session/login`, `POST /session/logout`, `GET /session` |
| State | `GET /state` (StateSnapshot), `GET /capabilities`, `GET /alarms`, `POST /alarms/{id}/ack` |
| Events | `GET /events/stream` (SSE: `state`, `capability`, `alarm`, `operation`, `security_event`, `proxy_tx`, `metric`, `cache_object`, `client`, `config`, `resync`), `GET /events?since=&kind=` |
| Operations | `GET /operations`, `GET /operations/{id}`, `POST /operations/{id}/cancel` |
| Attention (D11) | `GET /attention` (unacknowledged items), `POST /attention/{id}/ack`, `POST /attention/ack-all`, `GET/PUT /attention/preferences` (per-user: sound choice, volume, repeat interval) |
| Approvals | `GET /approvals`, `POST /approvals/{id}/{approve\|deny}` |
| Discovery | `GET /host/inventory`, `POST /host/rediscover`, `GET /host/prerequisites`, `POST /host/prerequisites/install` |
| Config | `GET /config` (applied), `GET /config/revisions`, `POST /config/drafts`, `PATCH /config/drafts/{id}`, `POST /config/drafts/{id}/{validate\|plan\|approve\|apply\|discard}`, `POST /config/import`, `GET /config/export?secrets=false`, `POST /config/export` (protected export with secrets, passphrase-encrypted, re-approval), `GET /config/exports/{id}` (one-time download of that export) |
| Setup | `GET /setup/status`, `POST /setup/runtime-root`, `POST /setup/activate` (runs the activation plan) |
| VM | `GET /vm`, `POST /vm/{start\|stop\|restart\|force-stop}`, `GET /vm/console-tail`, `GET /vm/foreign` |
| Network | `GET /network/interfaces`, `GET /network/mgmt-proposal`, `POST /network/deactivate-restore`, `GET /network/host-captures` |
| Failure | `GET /failure`, `PUT /failure/policy` (with disclosure acknowledgement), `GET /failure/events` |
| Filtering | `GET /filtering/events?filters`, `GET /filtering/stats`, `GET /filtering/coverage`, `GET /ids/inventory`, `POST /ids/rules/review`, `PUT /ids/mode`, `GET/POST /exceptions`, `DELETE /exceptions/{id}` |
| Proxy/clients | `GET /clients`, `POST /clients` (authorize binding), `POST /clients/{id}/{probe-arm\|verify-code\|de-enroll\|disable\|enable}`, `GET /proxy/transactions`, `GET /proxy/metrics`, `GET/PUT /proxy/exclusions` |
| CA | `GET /ca`, `GET /ca/package` (zip), `GET/PUT /ca/download-page`, `POST /ca/rotate`, `POST /ca/rotation/{commit\|abort}`, `POST /ca/compromised` |
| Cache | `GET /cache/inventory?q=&sort=&state=`, `DELETE /cache/objects/{key}`, `POST /cache/purge`, `GET /cache/capacity`, `GET /cache/quarantine`, `POST /cache/quarantine/{id}/reinspect` |
| AV | `GET /av/limits`, `POST /av/limits/verify` |
| Maintenance | `GET /updates`, `POST /updates/check`, `POST /updates/apply {items}`, `GET /versions`, `GET /images` (OPNsense image retention, 11.1), `GET /advisories`, `POST /backups`, `GET /backups`, `PUT /backups/{id}` (import a backup file into `<root>/backups/`), `POST /backups/{id}/restore`, `POST /diagnostics` |
| Telemetry | `POST /telemetry/export`, `GET /telemetry/exports/{id}` |
| Startup | `PUT /startup {autostart}` |

An OpenAPI document is generated with `utoipa` at `/api/v1/openapi.json` (authenticated) and committed as `docs/api/openapi.json`. A contract test fails on drift. As implemented, this table matches the contract's paths in `docs/api/openapi.json`; the controller's few routes outside the contract (login token, admin CA, draft read-back, diagnostic and backup downloads) are listed in design 0.3, row "Controller (7.3)".

---

## 21. GUI (`ui/shared`, `ui/web`, `ui/native`; GUI-001/002, MON/CFG/FLT/PXY)

### 21.1 Structure

- `ui/shared/src/transport/Transport.ts`: interface `{ request<T>(method, path, body?): Promise<T>; subscribe(onEvent): Unsubscribe; download(path): Promise<Blob> }`.
  - `ui/web/src/transport_http.ts`: `fetch` + `EventSource`.
  - `ui/native/src-ui/transport_tauri.ts`: Tauri `invoke('api', {...})` and `listen('vop-event')`. The Rust side (`uds_bridge.rs`) forwards requests to `/run/vopnsense/api.sock` over a `hyper` UDS client and relays the SSE stream. **No network listener is used by the native GUI.**
- `store/`: a minimal reactive store (signals) holding `StateSnapshot`, entity maps, and per-view queries with `lastUpdated`. Values carry `{value, collectedAt, status: fresh|stale|unavailable}`. Stale means older than 2× the refresh interval (GUI-002). Unknown values render as "—" with a tooltip "unavailable", never 0.
- `components/`: header status bar (overall state badge; failure-policy badge visually distinct (red for FailClosed, amber for FailOpen); forwarding and protection availability; alarms count; pending approvals; operation progress), table (virtualised, sortable, filterable, CSV/JSON export through the API), forms with validation messages mapped from `ValidationIssue.path`, confirm dialog with typed confirmation, diff viewer, charts (inline SVG sparklines, no chart library).
- `tabs/` in fixed order **Monitoring, Configuration, Filtering, Proxy**. The same modules are imported by both entries, so tab parity is structural (GUI-001). A parity test (`ui/shared/test/parity.test.ts`) asserts that both entry bundles register the identical route table.
- Responsiveness: every action button sets a pending state immediately and receives `202` within 1 s. Navigation never awaits operations (GUI-002). Live metrics come from SSE `metric` every 2 s, so updates arrive in well under 5 s.

### 21.2 Tab content

| Tab | Sub-views |
|---|---|
| **Monitoring** (MON-001) | Overview (state, reason, uptime, version, capability grid with last-verified timestamps, failure policy), Host (CPU/RAM/disk), VM (status, allocated vs actual), OPNsense (installed/available/qualified versions, service health), Interfaces (link, speed, errors, counters, rates per NIC/VLAN), Security health (firewall, network IDS, payload IDS, AV: freshness, alert/block counts), Proxy & cache health (utilization, hit ratios, savings estimate), Operations & events timeline (timestamp, component, severity, description, outcome) |
| **Configuration** (CFG-001/002) | Setup wizard (in setup mode, design 4.3: runtime root → operating-system check → install the service and hand over; in the installed controller while unconfigured: runtime root → prerequisites → interfaces & roles → WAN → LAN/VLANs → management → resources → DNS → firewall/port-forwards → failure policy (+disclosures) → IDS inventory approval → exclusions approval → CA creation → cache/AV → telemetry → startup → review plan → activate). Afterwards, sections: Network, Firewall & Segmentation, Inspection & Exclusions, Clients & Enrollment, CA (identity, fingerprint, package export, rotation, removal instructions), Proxy & Cache, Antivirus limits, Storage & Retention, Updates & Advisories, Backups & Restore, VM & Resources, Startup, Failure behavior, Diagnostics, Deactivate & Restore, Components & Compatibility. Every page: current vs proposed, Validate, Plan (impact), Apply, Discard, revision history |
| **Filtering** (FLT-001/002) | Events (searchable, sortable, exportable, with every field from FLT-001; distinct badges for RoutedIds, PayloadIds, Firewall, Malware, TLS limitation, Exception, Failure policy, Direct routing; "alert" vs "blocked" vs "terminated (N bytes delivered)"), Statistics (by bytes/packets/flows/requests/events, separate counters per treatment, top rules/categories/clients, filters), Coverage (the scope statement from 14.4, known gaps), Rules (inventory, review queue, mode switch), Exceptions |
| **Proxy** (PXY-001–003, PRX-008) | Clients (enrolled vs direct, status, reason, binding, CA generation, last probe, actions), Cache inventory (verified residents with all PXY-002 fields, verification time, uncertainty banner), Quarantine, Transactions (hits/misses/exclusions/rejections/incomplete/quarantine, with reasons), Metrics (capacity, effective vs configured, binding constraint, resident count, ratios with denominators, savings estimate, evictions, reclaimed bytes), Direct/tunnel traffic summary (separately labelled) |

### 21.3 Audible attention alerts (D11)

- **Model**: the controller creates an `AttentionItem { id, kind: OperationCompleted{operation_id, outcome} | CriticalAlarm{alarm_id} | ApprovalRequired{approval_id}, severity, created_at, acknowledged_by: Option<(uid, user)>, acknowledged_at }` and persists it in the `attention` table, so it survives GUI and controller restarts. It is created when any operation started from a GUI or `vopnsensectl` reaches a terminal state (`succeeded`, `failed`, `rolled_back`, `cancelled`), and for every critical alarm and pending approval. Short operations that finish within 5 s of their request are excluded, since the operator is still watching them. The SSE event is `attention`.
- **Sound**: `ui/shared/src/components/attention.ts` plays a bundled sound with the Web Audio API in both entries: one tone for success, another for failure or critical. While any unacknowledged item exists, it repeats every 10 s (configurable 5–60 s) in every open GUI session of a `vopnsense-admin` user, and a persistent banner shows the item with a **Dismiss notification** button (keyboard: `Enter` when focused). The native shell also raises a desktop notification and keeps the tray icon flashing until acknowledged.
- **Acknowledgement**: `POST /attention/{id}/ack` records the operator and time in `attention` and `audit`, and broadcasts it so every GUI stops at once (parity, GUI-001). Acknowledging an attention item does not resolve the underlying alarm or approval: those keep their own state and displays.
- **Browser autoplay**: browsers block audio until the user interacts with the page, so the login click unlocks the audio context. If audio is still blocked, the banner shows "Sound blocked by browser — click to enable" and the visual alert stays on.
- **Preferences**: per user, a sound choice and volume can be set. Repetition can be muted for 1 h, but a mute never hides the banner, and critical alarms always sound.
- **No GUI open**: the item stays pending and plays as soon as any GUI connects. `vopnsensectl status` lists pending attention items. No host speaker or other output is used.
- **Tests**: integration test (operation completes → item created → SSE → ack → broadcast); UI test with a fake `AudioContext` asserting repetition until ack, and that ack in one session stops the other.

### 21.4 Native shell (`ui/native`)

- Tauri 2 with `tauri.conf.json`: identifier `org.vopnsense.native`, CSP `default-src 'self'`, no remote URLs, capability file allowing only `core:event`, `core:window`, `notification`, and the custom `api` command.
- Tray icon with the state color; desktop notifications for critical alarms; the window closes to the tray. Closing does nothing to the controller (APP-005).
- `.desktop` file installed by the service installer for members of `vopnsense-admin`.

---

## 22. Updates and maintenance (`services/maintenance`; UPD-001–004, CFG-002)

- **Discovery** (UPD-001) at startup and every 24 h (jittered ±30 min), plus on demand:
  - Ubuntu: `apt-get update` (privileged) + `apt list --upgradable` (all packages offered; phased updates per configuration);
  - virtualization packages flagged;
  - OPNsense firmware and plugins via `/api/core/firmware/status` and `.../upgradestatus`;
  - IDS rules (`/api/ids/service/...` update check);
  - ClamAV freshclam status;
  - advisories (Section 11.3);
  - the guest bundle (from the current vOPNsense release).

  Results go into `version_inventory` with `checked_at`. Network failures are recorded as `check_failed` with the last success time, and do not affect operation.
- **Automatic** (UPD-002): IDS rule updates (daily, through the OPNsense schedule) and ClamAV signatures (freshclam). After each rule update the inventory diff (14.2) runs; new rules alert only.
- **Approval-required**: Ubuntu packages, OPNsense firmware and plugins, guest bundle, vOPNsense release. Each item shows whether it is disruptive and its expected interruption. Before applying: compatibility check against the qualification matrix (`compat.rs`); an incompatible candidate gets status `incompatible`, the current combination is kept and nothing is substituted (UPD-003); then an automatic backup and a guest `config.xml` backup and VM snapshot (`virsh snapshot-create-as --disk-only` external qcow2 overlay for system.qcow2 only; the cache disk is excluded).
- **Rollback**: on a failed guest firmware update, revert to the snapshot (`blockcommit`/overlay discard), restore config and report. On a failed host package update, report the failed packages (apt cannot roll back generally); the service keeps running if possible.
  - *As implemented (design 0.3 "Updates (22)")*: after a successful update the overlay is merged with `virsh blockcommit --active --pivot` on the **running** domain. A domain that the update left shut off is first started through the lifecycle start path (boot guard, links down, recovery in boot mode). The base image is therefore never committed offline. Once `blockcommit` has been issued without success, the snapshot is never reverted: a partly merged base must not boot without its overlay. The overlay and the saved domain XML are kept, the critical alarm `vm-snapshot-intervention` is raised, and the operation fails with the manual steps (finish the blockcommit, then remove the overlay and the saved XML). The revert stops recovery and announces the stop before it shuts the domain down and discards the overlay, then starts the VM through the lifecycle, so recovery records no VM failure.
- **No release upgrades**: the privileged helper rejects `do-release-upgrade` and the `dist-upgrade` path to another release (sources pinned to the 26.04 codename) (PRE-002).
- **Diagnostics** (CFG-002): a zip with redacted logs, state snapshot, versions, inventory, guest health, privileged journal tail and console tail (redacted). No secrets; a secret scanner runs over the zip before it is offered.
- **vOPNsense self-update**: `build.sh` produces a release; installing it is an approved operation (`InstallRelease`) followed by a controller restart. Forwarding is unaffected (the VM keeps running; the controller re-attaches).

---

## 23. Scripts (`scripts/`, root) — final behavior

All shell scripts: `set -euo pipefail`, resolve `ROOT` from `BASH_SOURCE`, delegate logic to `vopnsensectl` (no policy logic in shell), use exit codes 0/64/69/70/75/77 (permission)/78 (not configured).

| Script | Behavior |
|---|---|
| `build.sh`, `run.sh` | Section 3.3/3.4 |
| `scripts/bootstrap/install-build-prerequisites.sh [--check|--install]` | `--check` lists missing build tools; `--install` uses `sudo apt-get install` for the list in 3.1, installs Bazelisk from the GitHub release with SHA-256 verified against the published checksum, enables corepack pnpm, and installs rustup if absent (user scope). Never activates anything. |
| `scripts/host/check-prerequisites.sh` | `vopnsensectl host check --json` (read-only, works without a controller) |
| `scripts/host/install-prerequisites.sh` | `vopnsensectl host install-prereqs`: through the controller if it is running (approval in GUI), else `pkexec` |
| `scripts/host/install-service.sh` | `pkexec <dist>/libexec/vopnsense-install` (4.3) |
| `scripts/host/uninstall-service.sh [--deactivate]` | removes units, polkit rule and release copies through pkexec; preserves the runtime root and `/etc/vopnsense/install.toml` (renamed `.removed`); with `--deactivate`, runs deactivate-and-restore first |
| `scripts/ops/status.sh` | `vopnsensectl status [--json]` |
| `scripts/ops/backup.sh [--include-ca-key]` | `vopnsensectl backup create ...` (prompts for a passphrase if the key is included) |
| `scripts/ops/restore.sh <file>` | `vopnsensectl backup restore <file>` (approval prompt; shows a CA identity change) |
| `scripts/ops/deactivate.sh` | `vopnsensectl network deactivate-restore` (typed confirmation) |
| `scripts/ops/check-updates.sh` | `vopnsensectl updates check --wait` |
| `scripts/ops/collect-diagnostics.sh [-o path]` | `vopnsensectl diagnostics --output` |
| `scripts/qualification/*.sh` | `vop-qual <suite> --env <file.toml>`; refuse to run without `--authorized-test-environment` and an env file declaring the controlled endpoints (Section 24) |
| `scripts/client/Install-vOPNsenseCA.ps1` (+ `Remove-vOPNsenseCA.ps1`) | Section 16.3 |
| `scripts/dev/check-tree.sh` | updated `required` list (23.1) |

### 23.1 `check-tree.sh` updates

Remove from `required`: `ui/native/src/tabs/*.rs` and `ui/shared/src/lib.rs` (replaced by TypeScript). Add: `Cargo.toml`, `package.json`, `docs/vOPNsense.design.md`, `docs/operations.md`, `docs/recovery.md`, `docs/client-enrollment.md`, `services/opnsense/guestd/Cargo.toml`, `services/proxy/icapd/Cargo.toml`, `ui/native/tauri.conf.json`, `ui/shared/src/tabs/{monitoring,configuration,filtering,proxy}/index.ts`, `packaging/systemd/vopnsensed.service`, `packaging/systemd/vopnsense-privileged.service`, `scripts/client/Remove-vOPNsenseCA.ps1`. Keep the spec checksum verification unchanged.

---

## 24. Tests and qualification harness (QUAL-001–004, Sections 18–21 of the spec)

### 24.1 Automated tests run by `build.sh` (no hardware, no root)

- **Unit**: every pure function: validation, state derivation, restart limiter, capacity math, classification, redaction, config.xml renderers (golden files in `services/opnsense/src/config_xml/testdata/`), Squid include renderers (golden), nftables/dnsmasq/networkd renderers (golden + `nft -c` syntax check when available in a user netns, else skipped and reported), CA generation and validation (rcgen + x509-parser round-trip, tamper tests), package export (no private key), ICAP parser (RFC 3507 vectors, chunked, preview, `ieof`), TCP synthesizer (pcap output re-parsed by `etherparse` and checked for seq/ack continuity), dedupe, retention math, hit-ratio math with zero denominators.
- **Integration** (`tests/integration`, crate `vop-itest`):
  - the controller against a **fake libvirt** (trait `Hypervisor` with an in-memory implementation), a **fake guestd** (axum server emulating `/v1/*`, scripted failures), and a **fake privileged** helper (records ops);
  - scenarios: activation plan with rollback, concurrent config edit conflict, VM crash ×4 within 10 min ⇒ Error, fail-open entry and exit sequencing, runtime root removal, SSE fan-out and resync, auth (peercred allowed or denied, CSRF, Host header), single-instance lock contention, no-outbound-telemetry;
  - icapd tested end to end against a scripted Squid-like ICAP client, real `clamd` if installed (else skipped, reported), and a **pcap sink** in place of `tap0`. Suricata payload tests need FreeBSD or Linux Suricata; on Linux the replay layer writes to a Linux `tap` in a user+net namespace, and Suricata (if installed) runs against it with `tests/fixtures/suricata/vop-test.rules`. If Suricata is not installed the test reports `skipped`.
- **UI**: TypeScript type check, unit tests (vitest), and the parity test. Playwright smoke tests against the controller in fake mode, if browsers are available (else skipped and reported).
- **PowerShell**: Pester tests with mocked stores (if `pwsh` is present).

### 24.2 Qualification suites (`vop-qual`, hardware, explicitly authorized)

- The environment file `qual-env.toml` declares: appliance host, WAN-side origin server(s) (`vop-origin`: an HTTP/HTTPS origin that serves deterministic incompressible fixtures named by SHA-256, logs every request with body bytes sent, supports range requests, cookies, signed-URL patterns, Cache-Control variants, chunked or unknown lengths and slow drip), WAN-side DHCP/DHCPv6-PD/PPPoE/static server configuration (e.g., a Linux box running `kea`, `accel-ppp` and `radvd`), LAN clients (Ubuntu, Windows, macOS through SSH/WinRM; client versions recorded), switch VLAN layout, and the authorization flag.
- Each AT-xx and FG-xx is a module with `requirements: &[...]`, `procedure`, `expected`, `observe()` and `verdict() -> Pass|Fail|Blocked{reason}`. Evidence goes to `<runtime-root>/evidence/<run-id>/<test-id>/` (configuration snapshot, versions, raw measurements, hashes, logs, timestamps). `Blocked` and `Skipped` are never `Pass` (QUAL-003).
- **Performance** (`vop-loadgen`): TEST-P01 wraps `iperf3 -P 8 -t 330 --omit 30 -J` on both families and directions; TEST-P02–P04 use the Rust HTTP(S) client in 8 flows downloading unique (miss) or prepopulated (hit) 32 MiB objects. Every body is SHA-256 verified; only bytes of verified completed responses within the 300 s window count; origin logs confirm misses and hits. Results are computed exactly per TEST-P05, every trial is reported, and there is no averaging.
- **Soak**: `tests/soak/mix.toml` describes the 24 h schedule (per-service load rates, IDS→IPS mode change at hour 12, periodic GUI API activity), and the evidence collector records resources every 10 s.
- `docs/qualification.md` keeps the index and links to the evidence of the latest run.

---

## 25. Risks, feasibility gates and fallbacks

| ID | Risk | Gate | Design response | If the gate fails |
|---|---|---|---|---|
| R-01 | os-squid availability, maintenance, security status | FG-03 | `compat.rs` matrix; advisories; visible risk | Report the conflict; operator decides on an amendment (REQ-005) |
| R-02 | Payload Suricata on **cache hits** (Squid has no `respmod_postcache`) | FG-04/05 | Verdict versioning plus purge-on-stale (14.3 step 5), approved by the operator as D12 | If version-bound reuse can't be shown to be safe (e.g., Squid serves a hit before REQMOD can purge it), present the alternative from D12 (no HTTPS caching for enrolled clients) for operator decision |
| R-03 | ICAP replay throughput and latency at 1 Gbps | FG-07 | Zero-copy chunk forwarding, per-core icapd workers, Suricata `autofp` runmode on tap, hold window tuning | Report measured goodput; amendment |
| R-04 | IPv6 transparent interception with Squid on pf | FG-04 | Two rdr forms behind a capability flag | Report |
| R-05 | c-icap streaming semantics vs AV-003 | FG-04 | Configuration options, AT-15 measurement | icapd calls clamd directly (INSTREAM) as a second implementation already present for reinspection; switching needs approval because PRE-005 lists C-ICAP |
| R-06 | Single-worker Squid with aufs throughput | FG-07 | Tuning (`aufs` threads, `cache_mem`) | Multi-worker per-worker aufs (LRU per worker); needs approval because it changes the cache semantics evidence |
| R-07 | Fail-open WAN reacquisition (PPPoE/DHCP) within 60 s | FG-06 | Same MAC, DUID and client-id; pre-rendered profile | Measured per mode; report |
| R-08 | Netmap inline IPS on virtio | FG-07 | multiqueue, vhost | Consider PCI passthrough: **conflicts with host fallback** (FAIL-004); amendment needed |
| R-09 | FreeBSD cross-compile ABI | FG-08 | Sysroot pinned to guest major; startup check | Build guest binaries inside a FreeBSD build VM (documented alternative) |
| R-10 | Nano image availability for unattended install | FG-01/08 | DVD + console installer automaton | — |
| R-11 | Client binding strength (MAC/IP) | AT-38 | Disclosure; managed-network mode | — |

---

## 26. Requirements traceability (module ownership)

| Spec IDs | Primary implementation | Tests |
|---|---|---|
| REQ-001–006 | whole system; REQ-005 → `opnsense/compat.rs`, alarms | AT-06, AT-29 |
| DEV-001–006 | `build.sh` (summary reports NET-004 netns skips), `run.sh`, `bazel/`, `host/prereq.rs`, `controller/single_instance.rs` | AT-01, AT-03, AT-31 |
| DAT-001–004 | `shared/storage`, `maintenance/backup.rs` | AT-30, AT-31, AT-34 |
| APP-001–006 | `controller/{auth,state,single_instance}.rs`, `privileged`, `packaging/systemd` | AT-02, AT-03, AT-28 |
| PRE-001–005 | `host/*`, `opnsense/{compat,bootstrap,plugins}.rs`, `maintenance/advisories.rs` | AT-04, AT-06, AT-29 |
| VM-001–005 | `virtualization/*` | AT-05, AT-27 |
| IMG-001–003 | `opnsense/{images,image_store,download,verify,firmware}.rs`, controller `maintenance::images` (`GET /images`) | AT-06, AT-29 |
| NET-001–010 | `network/*`, `opnsense/config_xml/*` | AT-07–10, AT-31 |
| FAIL-001–006 | `recovery/*`, `network/fallback_render.rs`, privileged fallback ops; controller `lifecycle::recovery` (enrolled set persisted in `lifecycle.json` and handed to each runtime), `proxy_ca_cache::clients` (`enrolled_now`, grounded forwarding) | AT-25–28, AT-30 |
| SEC-001–005 | `filtering/*`, `icapd/{replay,verdict}`, guestd `payload_suricata.rs`, `ids_rules.rs` (offline network IDS rules) | AT-11, AT-12, AT-14 |
| PRX-001–008 | `proxy/*`, `icapd/probe.rs`, guestd `aclhelper.rs`, `probe_arm.rs`, `probe_origin.rs` (probe origin on gateway:443), `link_layer.rs` (`vop_ether` anchor, PRX-003/007), `ndp.rs`/`leases.rs` (address learning), `squid_check.rs`; controller `proxy_ca_cache::{clients,link_layer}` | AT-13, AT-14, AT-36–38 |
| CERT-001–006 | `certificates/*`, `scripts/client/*.ps1` | AT-34–39 |
| AV-001–006 | `malware/*`, `icapd/{oversize,quarantine,block_page}`, guestd `clamd_limits.rs`, `cicap_overlay.rs`, `limits.rs`; developer live-VM evidence checks `scripts/dev/live-vm/activation-checks.txt`, `driver/src/verify.rs` (not qualification) | AT-15, AT-16 |
| CACHE-001–008 | `cache/*`, guestd `cache_inventory.rs` | AT-17–22 |
| GUI-001–002, MON, CFG, FLT, PXY | `ui/*`, `controller/api/*` | AT-02, AT-22, AT-23 |
| LOG-001–003 | `telemetry/*` | AT-23, AT-24 |
| UPD-001–004 | `maintenance/{updates,versions,snapshot}.rs` (`matrix_version_matches`, `most_specific_opnsense`, online `blockcommit`, `CommitState`), `opnsense/firmware.rs`, `opnsense/compat.rs` (`opnsense_version_matches`), guestd health `opnsense_version`; controller `maintenance::{sources,versions}` (`running_record`, `resolve_for_firmware`, `running_evidence`), `maintenance::updates::guest_snapshot` (lifecycle-coordinated commit/revert, alarm `vm-snapshot-intervention`) | AT-29, AT-31 |
| PERF, TEST-P01–05 | `tests/performance` | AT-32 |
| QUAL, REL | `tests/acceptance`, `tests/soak` | AT-33 |

---

## 27. One-shot implementation order

Generate the files in this order. Each step must compile and pass its tests before the next one is considered done; when generating in one pass, keep this order so later modules depend only on earlier ones.

1. **Build skeleton**: `Cargo.toml` workspace, `MODULE.bazel`, `.bazelrc`, `bazel/{platforms,toolchains,rules}`, `package.json`/pnpm workspace, the `BUILD.bazel` per package, updated `check-tree.sh`.
2. **shared/domain, shared/contracts** (including `ts-rs` export and OpenAPI), **shared/storage** (runtime root, DB migrations, secrets, atomic I/O).
3. **services/certificates** (CA, admin TLS, mTLS, export package).
4. **services/host**, **services/virtualization** (with the `Hypervisor` trait plus the libvirt and fake implementations).
5. **services/network** (renderers and validation) and **services/privileged** (ops, journal, socket server).
6. **services/opnsense** (images, verify, config_xml renderers, API client, console automaton, compat) and **packaging/opnsense** templates.
7. **guestd** and **icapd** crates (FreeBSD targets; also built for Linux for tests behind `cfg(test)`-friendly abstractions: the tap device and pf calls sit behind traits).
8. **services/filtering, proxy, malware, cache** (policy, renderers, classification, limits, capacity, inventory).
9. **services/telemetry**, **services/recovery**, **services/maintenance**.
10. **services/controller** (state, ops engine, approvals, API, auth, setup mode, `vopnsensectl`).
11. **ui/shared**, **ui/web**, **ui/native** (Tauri).
12. **packaging/systemd, authorization, client**; `libexec/vopnsense-install`.
13. **scripts/** (all wrappers, PowerShell utility and Pester tests), `build.sh`, `run.sh`.
14. **tests/** (`vop-itest`, `vop-qual`, `vop-loadgen`, `vop-origin`, fixtures, soak mix).
15. **docs/**: update `README.md`, `source-tree.md`, `script-inventory.md`, `qualification.md`; add `operations.md`, `recovery.md`, `client-enrollment.md`. Keep the honest status statements: implementation complete ≠ feasibility demonstrated ≠ qualified.

**Done criteria for the one-shot**: `./build.sh` succeeds on Ubuntu 26.04 with all automated tests passing or explicitly reported as skipped with their reason; `./run.sh` starts setup mode and shows both GUIs with the four tabs; the qualification runners execute and report `Blocked` without an authorized environment. No document claims FG-01–08 or AT-01–39 pass until `vop-qual` evidence says so.
