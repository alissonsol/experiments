<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42b4fd33-6ba1-41a0-b772-520df1489cd9 -->
# vOPNsense — source tree

This page describes the tree as it is implemented. Design section 2 is the plan
it follows, and design section 0.3 records where the two differ. If anything
here conflicts with the specification (`vOPNsense.spec.md`), the specification
prevails.

**Status:** implemented, not qualified. See the status table in the
[root README](../README.md#status-read-this-first).

## Products

| Product | Crate / package | Source | Runs on | Purpose |
|---|---|---|---|---|
| `vopnsensed` | `vopnsensed` | `services/controller/src/main.rs` | Ubuntu host, user `vopnsense` (systemd) or the operator (setup mode) | The single controller: state, operations, approvals, API, the four functional areas |
| `vopnsensectl` | `vopnsensed` | `services/controller/src/bin/vopnsensectl.rs` | Ubuntu host, the operator | CLI used by `run.sh` and the `scripts/ops`/`scripts/host` wrappers |
| `vopnsense-privileged` | `vopnsense-privileged` | `services/privileged/` | Ubuntu host, root (socket-activated, sandboxed) | Closed list of typed privileged operations, re-checks approval tokens |
| `vopnsense-native` | `vopnsense-native` | `ui/native/` | operator's desktop session | Native GUI (Tauri 2) embedding the shared TypeScript frontend; Unix socket only |
| Browser GUI | `@vopnsense/web` | `ui/web/` + `ui/shared/` | any local browser | Served by `vopnsensed` on loopback HTTPS only |
| `vop-guestd` | `vop-guestd` | `services/opnsense/guestd/` | OPNsense guest (FreeBSD), root | Guest agent: config apply, telemetry stream, aliases, leases, cache inventory, probe arming, enrollment page, Squid ACL helper |
| `vop-icapd` | `vop-icapd` | `services/proxy/icapd/` | OPNsense guest, user `vopicap` | ICAP REQMOD/RESPMOD: payload Suricata replay, oversize/quarantine, verdicts, trust probe responder |
| `vop-qual` | `vop-qual` | `tests/acceptance/` | test controller host | Qualification harness: AT-01–39, FG-01–08, performance and soak |
| `vop-loadgen` | `vop-loadgen` | `tests/performance/` | LAN-side test peer | TEST-P01–P05 traffic driver and goodput evaluation |
| `vop-origin` | `vop-origin` | `tests/fixtures/http-origin/` | WAN-side test peer | Deterministic HTTP/HTTPS origin for cache, AV and performance tests |
| `Install-vOPNsenseCA.ps1`, `Remove-vOPNsenseCA.ps1` | — | `scripts/client/` | client devices (PowerShell 7.2+) | Client trust-anchor lifecycle and trust probe |
| `vopnsense-install` | — | `packaging/libexec/` | Ubuntu host, root through pkexec | Installer and uninstaller of the system service |

`build.sh` (Cargo pipeline) assembles these into
`dist/releases/<UTC>-<gitsha>/`. The release contains:

- `bin/` and `libexec/vopnsense-install`;
- `packaging/{systemd,authorization,client}/`;
- `share/ui/web/` (the browser GUI assets);
- `share/guest/vop-guest-<version>-freebsd<major>-amd64.tar.zst` (the guest
  bundle: `bin/`, `rc.d/`, `templates/`, `BUNDLE_INFO`, `SHA256SUMS`);
- `share/client/*.ps1` and `share/doc/` (the `docs/*.md` files);
- `versions.json`, `BUILD_INFO`, `SHA256SUMS` and `BUILD_OK`.

Promotion then switches the `dist/current` symlink to that release.

## Tree

Generated files (`target/`, `dist/`, `node_modules/`, `bazel-*`) are omitted.
Golden files, fixtures and test data are only summarized.

```text
2026-12.vOPNsense/
├── README.md, setup.sh, build.sh, run.sh
├── Cargo.toml, Cargo.lock, rust-toolchain.toml            Cargo workspace (edition 2024)
├── package.json, pnpm-workspace.yaml, pnpm-lock.yaml, tsconfig.base.json
├── MODULE.bazel, MODULE.bazel.lock, BUILD.bazel, .bazelrc, .bazelversion
├── bazel/
│   ├── config/            build settings (native_gui, web_ui, locked)
│   ├── dependencies/      versions.bzl, toolchains.MODULE.bazel (written by build.sh in resolve mode)
│   ├── platforms/         linux_x86_64, freebsd_x86_64
│   ├── rules/             vop_rust.bzl, guest_bundle.bzl, versions_json.bzl, file_modes.bzl, tar_tree.bzl,
│   │                      req_header_check.sh, build_web_ui.sh, workspace_info.bzl
│   ├── toolchains/        FreeBSD sysroot + cross C toolchain, host clang, freebsd_smoke/
│   └── tests/             sh_tests of the build tooling
├── shared/
│   ├── domain/            vop-domain: config (DesiredConfig + validate), state derivation, capabilities, alarms,
│   │                      approvals, attention, operations, policy/classification, enrollment, cache math,
│   │                      security events, versions/advisories, units, ids, Secret<T>
│   ├── contracts/         vop-contracts: api (endpoints + payloads), errors, guest (vop-guestd API), privileged
│   │                      (PrivOp), probe, pfrules, names, openapi (+ committed openapi.json), ts_export
│   └── storage/           vop-storage: runtime root + marker, SQLite db + migrations/, atomic writes,
│                          secrets (AEAD store), bootstrap pointer, fsprobe
├── services/
│   ├── controller/        vopnsensed + vopnsensectl
│   │   └── src/           app, api/, auth, server, events, state, ops, approvals, attention, config_txn/,
│   │                      confirm, admin_tls, privileged_client, guest, instance, ticks, daemon, ctl/, sys/,
│   │                      areas/{lifecycle, config_security, proxy_ca_cache, maintenance}/
│   ├── privileged/        vopnsense-privileged: server, ops/, allowlist, commands, journal, render,
│   │                      fallback_profile, neighbor (ARP/NA), safedir, sys/
│   ├── host/              vop-host: discovery (CPU, memory, storage, NICs, OS, packages, services),
│   │                      hypervisors/ (foreign VMs, VM-002), prereq
│   ├── virtualization/    vop-virt: Hypervisor trait, virsh CLI backend, fake, domain_xml, disks, identity,
│   │                      lifecycle, restart_limiter, exclusivity, resources, console, events, stats
│   ├── network/           vop-network: model, validate, wan/lan/vlan/mgmt, host_topology, networkd, nm, nft,
│   │                      dnsmasq, sysctl, capture (+ restore plan), fallback_render, helper_profile, firewall
│   ├── opnsense/          vop-opnsense: images, download, verify, pkgcache, bootstrap (console automaton),
│   │   │                  first_boot, config_xml/, api, firmware, plugins, compat, guest_client,
│   │   │                  bundle_server, repo_server
│   │   └── guestd/        vop-guestd (FreeBSD)
│   ├── recovery/          vop-recovery: health, classify, policy (RecoveryEngine), failclosed, failopen,
│   │                      tables, timing, ports, runtime
│   ├── filtering/         vop-filtering: rules, inventory, approvals, ids_policy, exceptions, payload_suricata,
│   │                      coverage, events/, guest_files
│   ├── proxy/             vop-proxy: squid_conf, interception, classification, enrollment, probe, exclusions,
│   │   │                  enroll_page, dns, scope, topology, pfpreview
│   │   └── icapd/         vop-icapd (FreeBSD): icap/, replay/, engine, verdict(s), oversize, quarantine, probe,
│   │                      clamd, eve, telemetry, control
│   ├── malware/           vop-malware: limits, clamd_conf, cicap_conf, clamd_proto, probe_plan, quarantine_policy,
│   │                      reinspect, reuse, formats
│   ├── cache/             vop-cache: capacity, eligibility, squid_cache_conf, store_key, store_log, swap_meta,
│   │                      mgr_objects, inventory/, verify, metrics, access_log, admin, signed_url
│   ├── certificates/      vop-certs: ca, keys, rotation, export (enrollment package), content_check,
│   │                      fingerprint, admin_tls, mtls, leaf_policy, issue, templates/INSTALL.md.tmpl
│   ├── telemetry/         vop-telemetry: ingest, store (daily partitions), query, stats, export, redact,
│   │                      retention, metrics, latency
│   └── maintenance/       vop-maintenance: updates/, advisories/, versions, backup, restore, snapshot,
│                          diagnostics, xml_secrets
├── ui/
│   ├── shared/            TypeScript core: transport/, api/client.ts, store/, components/, audio/, tabs/
│   │                      {monitoring, configuration, filtering, proxy}/, routes.ts, confirmations.ts,
│   │                      i18n/en.ts, styles/, generated/ (ts-rs output; do not edit); test/ (vitest)
│   ├── web/               browser entry: src/{entry.ts, main.ts, login.ts, transport_http.ts}, index.html,
│   │                      scripts/ (esbuild); test/
│   └── native/            Tauri 2: src/{uds_bridge, relay, sse, request, tray, notify, shell, instance, app}.rs,
│                          tauri.conf.json, capabilities/default.json, icons/, src-ui/ (TauriTransport entry)
├── packaging/
│   ├── systemd/           vopnsensed.service, vopnsense-privileged.{service,socket}, vopnsense-boot-guard.service,
│   │                      vopnsense.sysusers, vopnsense.tmpfiles
│   ├── authorization/     com.vopnsense.install.policy, 00-vopnsense.rules (polkit)
│   ├── libexec/           vopnsense-install
│   ├── client/            vopnsense.desktop
│   ├── host/              README only: host network files are rendered at run time
│   └── opnsense/          rc.d/{vop_guestd, vop_icapd, vop_payload_suricata}, bootstrap/first-boot.sh.tera,
│                          templates/{opnsense, squid, squid-cache, suricata, c-icap, clamav}/,
│                          exclusions.default.toml, opnsense-release-keys.pem
├── scripts/               bootstrap/, dev/, host/, ops/, qualification/, client/ (+ Pester tests), lib/common.sh,
│                          tests/ (bash test runner)
├── tests/
│   ├── integration/       vop-itest: controller against fake libvirt/guest/helper, real helper and guestd
│   ├── acceptance/        vop-qual: AT/FG catalog, runner, evidence, qual-env.example.toml
│   ├── feasibility/       README (FG procedures live in vop-qual)
│   ├── performance/       vop-loadgen
│   ├── soak/              mix.toml (24 h schedule)
│   ├── unit/              README (unit tests live in each crate)
│   └── fixtures/          http-origin/ (vop-origin), suricata/vop-test.rules
└── docs/                  vOPNsense.spec.md (+ .sha256), vOPNsense.design.md, operations.md, recovery.md,
                           client-enrollment.md, qualification.md, script-inventory.md, source-tree.md,
                           api/{openapi.json, README.md}
```

The Cargo workspace members are the three `shared/*` crates, every
`services/*` crate (including `opnsense/guestd` and `proxy/icapd`),
`ui/native`, `tests/integration`, `tests/acceptance`, `tests/performance`
and `tests/fixtures/http-origin`.

## Dependency rules

- `shared/domain` and `shared/storage` depend on no other workspace crate.
  `shared/contracts` depends only on `domain`.
- Every `services/*` library depends only on the shared crates, never on
  another service crate. The libraries meet through trait ports that the
  controller implements; for example, recovery's `RestartLimiter` port is
  backed by `vop-virt`'s limiter. `controller` is the only crate that links
  all of them. The guest crates (`guestd`, `icapd`) depend on `domain` and
  `contracts` only.
- Service libraries perform no hidden I/O. Side effects sit behind traits,
  with the production adapters in each crate's `src/sys/`. Fakes for tests
  live next to the traits.
- The controller is the only process that orchestrates. The privileged
  helper executes typed operations and never a shell. The GUIs and
  `vopnsensectl` are API clients only.
- `ui/shared/src/generated/` is written by `vop-contracts` (ts-rs). The UI
  never redefines contract types. `docs/api/openapi.json` is a copy of
  `shared/contracts/src/openapi.json`, and a drift test keeps them equal.

## Trust and runtime ownership

The source tree is not the runtime data root. The operator chooses an
absolute runtime root outside the project during setup (DAT-001). Its layout
is in design 5.1. `/etc/vopnsense/install.toml` points to it. Do not check in
runtime configuration, private keys, client traffic, guest images or evidence.
