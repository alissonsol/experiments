<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 425a43cf-dea8-48a1-b170-c476ee6f53db -->
# vOPNsense

vOPNsense turns a dedicated Ubuntu 26.04 x86_64 host into a network appliance.
An OPNsense 26.7 (FreeBSD 15) virtual machine routes WAN and LAN under KVM, and
the host runs a Rust controller that installs, configures, supervises and
recovers it. The normative requirements are in
[`docs/vOPNsense.spec.md`](docs/vOPNsense.spec.md) (Draft 5, Q01–Q89 and A01).
The detailed design is [`docs/vOPNsense.design.md`](docs/vOPNsense.design.md).

**Lost connectivity after activation or Apply?** At the Ubuntu console, run
`./run.sh` and select **Restore Ubuntu networking** in the header. Check the
backup date, type `DEACTIVATE` and choose **Deactivate and restore**. This
stops appliance routing and protection. Reconnect the original cables and
router if needed. [Recovery works without internet access](docs/recovery.md#4-deactivate-and-restore)
using the installed controller and local backups.

What the code covers:

- **Routing.** Routed WAN/LAN/VLAN service in the OPNsense guest, with firewall,
  NAT, DHCP, DNS and router advertisements.
- **Inspection.** Network IDS/IPS (Suricata). For enrolled clients only:
  transparent HTTPS inspection (Squid with an appliance CA), payload IDS on the
  decrypted content (`vop-icapd`), antivirus (c-icap + ClamAV) with
  quarantine, and a verified cache.
- **Direct routing.** Every other client is routed directly. Direct routing is
  a normal mode, not a degraded one.
- **Failure policy.** The operator selects fail-closed (default) or an
  authorized, disclosed fail-open fallback that the Ubuntu host takes over
  when the VM fails.
- **Administration.** Local-only: a native GUI (Tauri 2) and a loopback-only
  browser GUI, both with the tabs Monitoring, Configuration, Filtering and
  Proxy, plus the `vopnsensectl` CLI.

## Status: read this first

Three different statements apply, and only the first one is made here:

| Statement | Status |
|---|---|
| **The implementation is complete** (every design section has code, unit tests and integration tests against fakes) | Implemented, with the functional gaps listed in [`docs/operations.md`](docs/operations.md) "Known open items" and design 0.3. All crates, both GUIs, packaging, scripts and the qualification harness exist. Each component was gated by its own tests, clippy and a ≥ 90 % line-coverage gate. A full `./build.sh` run of the integrated tree, from prerequisites to promotion, has not yet completed on this tree; its final table is the authority. |
| **Feasibility is demonstrated** (FG-01–FG-08) | **Not demonstrated.** No feasibility gate has been run. Developer live runs (not qualification) drove the controller, `vop-guestd` and `vop-icapd` against a real OPNsense 26.7 / FreeBSD 15.1 VM on isolated networks: provisioning, core update, offline plugin install, Squid (`squid -k parse`), c-icap, the network Suricata and the full apply up to its verify step (see [`docs/qualification.md`](docs/qualification.md) "Live VM pre-validation" and "Live controller activation"). Still open: clamd offline (no AV detection shown end to end), the payload Suricata instance, the AV-002 limits on 26.7, the setup-mode handover on a real host, real NICs, LAN clients and a real `tap(4)` sink with traffic. |
| **The appliance is qualified** (AT-01–AT-39, performance, 24 h soak) | **Not qualified.** No acceptance, performance or soak test has been run. See [`docs/qualification.md`](docs/qualification.md). |

Do not treat a passing `./build.sh` or the hermetic tests as evidence for any
FG or AT. Only `vop-qual` evidence from an explicitly authorized, controlled
test environment can support the second and third statements. The open
verification items are listed in
[`docs/operations.md`](docs/operations.md#known-open-items) and in the
"Implementation notes" of the design (section 0.3).

## Requirements

**Appliance host** (spec PRE-001/002):

- a dedicated Ubuntu 26.04 LTS x86_64 host with hardware virtualization
  (VT-x/AMD-V) and KVM;
- two physical NICs (WAN and LAN; the LAN may carry 802.1Q VLANs);
- local persistent storage for the runtime root, outside the project tree
  (ext4, xfs or btrfs; not tmpfs or a network filesystem), sized for the VM,
  the cache and telemetry (the Configuration wizard computes the minimum);
- an administrator account that can authenticate to polkit, for installation
  and approved host changes. No passwordless sudo is ever installed.

The host packages the appliance needs (libvirt/QEMU, nftables, dnsmasq, ...)
are checked by `scripts/host/check-prerequisites.sh` and installed after
approval by `scripts/host/install-prerequisites.sh` or the setup wizard.

**Build host** (can be the appliance host): Ubuntu 26.04 x86_64, network access
in the default resolve mode, and the tools listed by
`scripts/bootstrap/install-build-prerequisites.sh --check`:

- Rust (rustup, the toolchain from `rust-toolchain.toml`) and `cargo-llvm-cov`;
- clang/lld and the FreeBSD 15 sysroot (fetched and SHA-256 verified) for the
  guest binaries;
- Node.js and pnpm;
- WebKitGTK 4.1, libayatana-appindicator3 and librsvg2 development packages
  (Tauri);
- shellcheck and Bazelisk (installed as `bazel` in `~/.local/bin`).

Optional: `pwsh` with Pester 5. Without it the client script tests are
reported as SKIPPED.

`--install` installs the user-scope tools (rustup, cargo-llvm-cov, Bazelisk,
Node.js, pnpm) without elevation, verifying their checksums. Only missing apt
packages are installed (`sudo apt-get update`, then `sudo apt-get install`),
and only after you authorize it. If apt fails, the script prints the exact
command to run by hand.

## Quick start

Place the source tree at `~/git/vOPNsense` (DEV-002); `build.sh` and
`run.sh` work from any working directory:

```bash
git clone <repository-url> ~/git/vOPNsense
cd ~/git/vOPNsense
./build.sh          # check/install build prerequisites, build, test, promote dist/current
./run.sh            # open the GUIs (starts a setup-mode controller if none runs)
```

- **`./build.sh`** resolves dependencies to the latest compatible stable
  versions and records them. `--locked` builds exactly the recorded versions.
  It then runs formatting, clippy, all tests with coverage gates, the UI build
  and tests, the release build for both platforms, the native GUI, Pester,
  shellcheck and the shell tests. Only after every step passes does it promote
  `dist/current`. Its final table reports every step as PASS, FAIL or SKIPPED
  (with the reason); SKIPPED is never PASS. It never starts a VM, never changes
  networking and never installs the service. See `./build.sh --help`.
- **`./run.sh`** launches the last successful build through
  `dist/current/bin/vopnsensectl open-gui`. It never builds. On a fresh host
  it starts the controller in **setup mode** in your session, with no
  elevation. Setup mode installs nothing by itself; the order is:
  1. in setup mode, the wizard chooses the runtime root and checks the host
     operating system;
  2. **Activate** installs the system service through polkit (the only
     elevation; it also creates a root-owned runtime root such as
     `/srv/vopnsense`), the setup-mode controller hands over and stops;
  3. run `./run.sh` again: the installed controller's wizard installs the
     missing prerequisites through the privileged helper, collects the
     network, failure-policy, IDS, exclusion, CA, cache/AV and telemetry
     settings (setup-mode entries are not carried over), and
  4. runs activation after you type `ACTIVATE`.

  Without a polkit agent (SSH login) run
  `scripts/host/install-service.sh --runtime-root <path> --start` in a
  terminal for step 2.

  If the service is already installed, `./run.sh` connects to it. It never
  starts a second controller (APP-004).

In a graphical session `./run.sh` opens the native GUI.
`./run.sh --browser` opens the loopback browser GUI with a one-time login URL
instead (it uses HTTPS with the local admin CA; `vopnsensectl
trust-admin-cert` makes the browser trust it). Both work from any directory.
After the installation adds you to `vopnsense-admin`, `./run.sh` works in the
same session: it runs itself through `sg vopnsense-admin` until your next
login.

On an existing installation, [update the installed release](docs/operations.md#23-update-an-existing-installation)
before making network changes. `./run.sh` alone does not update the GUI,
controller or privileged helper. Configuration edits save automatically to a
draft. Review the plan and confirm before applying changes.

The full procedure, including installation, activation, day-2 operations,
backups, updates and uninstallation, is in
[`docs/operations.md`](docs/operations.md).

## Documentation

| Document | Contents |
|---|---|
| [`docs/vOPNsense.spec.md`](docs/vOPNsense.spec.md) | Normative specification (byte-for-byte Draft 5; checksum in `docs/vOPNsense.spec.sha256`) |
| [`docs/vOPNsense.design.md`](docs/vOPNsense.design.md) | Detailed design; section 0.3 records the implementation deviations |
| [`docs/operations.md`](docs/operations.md) | Install, activation, day-2 operations, GUI tour, `vopnsensectl` reference, attention sounds, updates, backups, diagnostics, uninstall, known open items |
| [`docs/recovery.md`](docs/recovery.md) | Failure classes, fail-closed and fail-open behavior, fallback, deactivate and restore, restoring from backup, CA compromise |
| [`docs/client-enrollment.md`](docs/client-enrollment.md) | Client enrollment, probe verification code, PowerShell utility, manual steps for macOS/Linux/iOS/Android, LAN download page |
| [`docs/api/`](docs/api/README.md) | Administrative API (OpenAPI 3 document) |
| [`docs/source-tree.md`](docs/source-tree.md) | The actual source tree and product map |
| [`docs/script-inventory.md`](docs/script-inventory.md) | Every script, its delegate and exit codes |
| [`docs/qualification.md`](docs/qualification.md) | Qualification index (FG/AT status: nothing qualified) |

Each crate, UI package and packaging folder has its own `README.md` with its
public API, integration notes and open points.

## Repository rules

- Never modify `docs/vOPNsense.spec.md`; `scripts/dev/check-tree.sh` verifies
  its checksum.
- The runtime root must be outside the repository. Do not commit runtime
  images, CA private keys, telemetry, evidence, credentials or `dist/`.
- Every Rust source file starts with `//! Requirements: <spec IDs>`. Bazel's
  `req_header_test` enforces this.
- Source, build and documentation files carry
  `COPYRIGHT (c) 2026 by Alisson Sol et al.` and a unique `GUID 42…` in their
  comment syntax. The two lines go after the `Requirements:` line (or after the
  shebang), PowerShell scripts use a `<#PSScriptInfo#>` block, and Markdown uses
  a hidden HTML comment on the first line. Test fixtures, golden files,
  generated code, rendered templates, JSON, SQL migrations (checksummed) and
  lock files have no header. New files get a freshly generated GUID that
  starts with `42`.
- Cargo (`./build.sh`) is the default pipeline. Bazel (`./build.sh --bazel`)
  builds the same workspace through `crate_universe` (see
  [`bazel/README.md`](bazel/README.md)).
