<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42d8cd74-9456-43db-a388-bc5715bb42b8 -->
# Script inventory

The project entry points work from any directory. The operational
wrappers delegate to `vopnsensectl` (or `vop-qual`, `pkexec`) and
map its exit status onto the documented set (design 23):

| Code | Meaning |
|---|---|
| 0 | success |
| 64 | usage error |
| 69 | unavailable (missing tool or prerequisite, controller unreachable) |
| 70 | software failure (any undocumented status of the delegate) |
| 75 | temporary failure (`build.sh`: lock mismatch in `--locked`) |
| 77 | permission denied (authorization dismissed or denied, not authorized) |
| 78 | not configured (no successful build, nothing installed, refused configuration) |

`build.sh` adds 71 (test failure). The wrappers map a delegate's 126 to 77
and 127 to 69. The pkexec-based scripts map pkexec's 126 and 127
(authorization dismissed, denied or failed) to 77.

Any other status becomes 70. This affects three codes:

- `vopnsensectl` exit 10 ("waiting for a separate approval"; the approval id
  is printed, for example by a restore that needs a CA identity change
  approval);
- `vop-qual` exit 3 (a test failed);
- `vop-qual` exit 4 (tests were blocked or skipped).

For these, read the printed message or run the delegate directly. The
`vopnsensectl` commands and their own exit codes are documented in
[operations.md](operations.md#vopnsensectl-reference).

`vopnsensectl` is located in this order: `$VOPNSENSECTL`,
`dist/current/bin/vopnsensectl` (only with `dist/current/BUILD_OK`),
`/opt/vopnsense/current/bin/vopnsensectl`, `vopnsensectl` on `PATH`; none
found is exit 78. System package installation and the
[offline backup and recovery scripts](recovery.md#offline-recovery-from-setup)
use `sudo`.

| Script | Delegates to | Specification | Exit codes |
|---|---|---|---|
| `setup.sh [--refresh-snapshot]` | `scripts/bootstrap/network_snapshot.py`, the prerequisite installer with `--with-host`, and the build's verified sysroot step | DEV-005, PRE-002, APP-002, NET-010 | 0, 64, 69, 77, 78 or the failed command's status |
| `net_reset.sh` (generated locally) | Root-only copy of the recovery helper, after typed confirmation | NET-010, APP-002 | 0, 64 or the failed command's status |
| `build.sh [--locked] [--skip-prereq] [--offline] [--skip-tests] [--no-native] [--jobs N] [--bazel] [--skeleton]` | Cargo/pnpm pipeline (default) or Bazel (`--bazel`); see design 3.3 and `./build.sh --help` | DEV-001, DEV-005 | 0, 64, 69, 70, 71, 75 |
| `run.sh [--native \| --browser] [--skeleton] [-- ARGS]` | `dist/current/bin/vopnsensectl open-gui [--native\|--browser]` (design 3.4); warns for an untested build | DEV-006, APP-004 | 0, 64, 78; otherwise the `vopnsensectl` status |
| `scripts/dev/check-tree.sh` | none: required files (design 23.1), specification checksum, shell syntax, executable flags | DEV-002 | 0, 64, 69 (`sha256sum` missing), 70 (any structural problem; all are reported) |
| `scripts/bootstrap/install-build-prerequisites.sh (--check \| --install) [--with-host]` | `sudo apt-get install` for missing packages and user-scope rustup, cargo-llvm-cov, Bazelisk, Node.js and pnpm | DEV-005, PRE-002, APP-002 | 0, 64, 69 |
| `scripts/host/check-prerequisites.sh` | `vopnsensectl host check --json` (read-only) | PRE-001, PRE-002 | 0, 64, 69, 70, 78 |
| `scripts/host/install-prerequisites.sh` | `vopnsensectl host install-prereqs` (controller approval, else pkexec) | PRE-002 | 0, 64, 69, 70, 77, 78 |
| `scripts/host/install-service.sh [--runtime-root PATH] [--start] [--allow-untested]` | `pkexec <installer> --release <dist/current release> ...`; `<installer>` is `/opt/vopnsense/current/libexec/vopnsense-install` when installed, else the build's (first install) | APP-002, APP-005 | 0, 64, 69 (no pkexec), 70, 77, 78 (no build, untested build) |
| `scripts/host/uninstall-service.sh [--deactivate \| --keep-network-guard]` | optional `vopnsensectl network deactivate-restore`, then `pkexec vopnsense-install --uninstall [--keep-network-guard]`; keeps the runtime root and data | APP-005, DAT-004, NET-010 | 0, 64, 69, 70, 77, 78 (nothing installed, network still activated) |
| `scripts/ops/status.sh [--json]` | `vopnsensectl status [--json]` | APP-006, MON-001 | 0, 64, 69, 70, 77, 78 |
| `scripts/ops/backup.sh [--include-ca-key] [--output PATH]` | `vopnsensectl backup create ...` | DAT-003, DAT-004, CERT-005 | 0, 64, 69, 70, 77, 78 |
| `scripts/ops/restore.sh FILE` | `vopnsensectl backup restore <absolute FILE>` (no `--keep-ca`; run `vopnsensectl backup restore --keep-ca FILE` to keep the active CA) | DAT-004, CERT-005, UPD-004 | 0, 64, 69, 70, 75, 77, 78 |
| `scripts/ops/deactivate.sh` | `vopnsensectl network deactivate-restore` (typed confirmation) | NET-010, FAIL-006 | 0, 64, 69, 70, 77, 78 |
| `scripts/ops/check-updates.sh` | `vopnsensectl updates check --wait` | UPD-001–003, PRE-004 | 0, 64, 69, 70, 75, 77, 78 |
| `scripts/ops/collect-diagnostics.sh [-o PATH]` | `vopnsensectl diagnostics --output PATH` | DAT-003, LOG-002 | 0, 64, 69, 70, 77, 78 |
| `scripts/qualification/check-feasibility.sh` | `vop-qual feasibility --env FILE --authorized-test-environment [--only IDS]` | QUAL, FG-01–08 | 0, 64, 69, 70, 77, 78 |
| `scripts/qualification/run-acceptance.sh` | `vop-qual acceptance ...` | QUAL, AT-01–39 | 0, 64, 69, 70, 77, 78 |
| `scripts/qualification/run-performance.sh` | `vop-qual performance ...` | PERF, QUAL, spec section 18 | 0, 64, 69, 70, 77, 78 |
| `scripts/qualification/run-soak.sh` | `vop-qual soak ...` | REL-001–003 | 0, 64, 69, 70, 77, 78 |
| `scripts/client/Install-vOPNsenseCA.ps1`, `Remove-vOPNsenseCA.ps1` | Windows certificate store (design 16.3); Pester tests in `scripts/client/tests/` run by `build.sh` when `pwsh` and Pester 5 are present | CERT-003–005 | see `scripts/client/README.md` |
| `packaging/libexec/vopnsense-install` | the pkexec installer (design 4.3; the first install is authorized by polkit's generic `org.freedesktop.policykit.exec` action, see the deviations in `packaging/README.md`). Also installs the management-link guard (`vopnsense-mgmt-guard.service`, `/etc/vopnsense/mgmt-guard.nft`: port 47480 only on `vopmgmt0`) and the runtime-root ACLs for the QEMU user (`/etc/tmpfiles.d/vopnsense-runtime-root.conf`), and adds `vopnsense` to a non-default QEMU group from `/etc/libvirt/qemu.conf` (console socket; warns for `group = "root"` with a non-root QEMU user); starts the guard if inactive, then reloads it | APP-002, APP-005, DAT-001, DAT-003 | 0, 64, 69, 70, 77, 78 (also: unsupported user or group in `qemu.conf`, an existing parent of the runtime root the QEMU user cannot traverse) |

The qualification runners refuse to run (exit 77) without
`--authorized-test-environment`, and (exit 78) without `--env FILE`, when the
file is unreadable, or when it does not declare the top-level line
`authorized_test_environment = true`. `vop-qual` validates the rest of the
file. Results are Pass, Fail or Blocked with evidence; Blocked or Skipped is
never reported as Pass.

## Support files

| File | Purpose |
|---|---|
| `scripts/lib/common.sh` | Shared helpers sourced by the wrappers: `vop_find_ctl`, `vop_ctl`, `vop_map_status`, `vop_pkexec_status`, `vop_qual_run` |
| `scripts/tests/run-shell-tests.sh [REGEX]` | Plain bash (no bats) TAP runner for `scripts/tests/*_test.sh`; run by `build.sh` (step "shell tests"). Hermetic: no root, no network, temporary directories only |
| `scripts/tests/lib.sh` | Assertions and fixtures (`assert_rc`, `fake_cmd`, `make_release`, `fake_tree`) |
| `scripts/tests/setup*_test.sh`, `scripts/tests/network_snapshot_test.py` | Setup ordering, host packages, tool versions, recovery launcher, temporary network archives and simulated restoration |
| `scripts/tests/build_test.sh` | `build.sh` options and exit codes, step bookkeeping and summary, `final_status`, prerequisites and tree steps, lock-error detection, vitest gate (json-summary reporter requested, a missing or low summary fails; the native frontend `ui/native/src-ui` coverage is run and gated too), `docs/api/openapi.json` shipped as `share/doc/api/openapi.json` (missing is a release failure), native build with `tauri/custom-protocol`, FreeBSD sysroot sources (caller-provided, verified local `base.txz`, mismatch refused), manifest, release assembly verified by the installer, promotion and retention |
| `scripts/tests/run_test.sh` | `run.sh` options, exit 78, delegation, the native default in a graphical session, the `sg vopnsense-admin` re-run (and when it must not happen), untested warning, `--skeleton` |
| `scripts/tests/wrappers_test.sh` | argv forwarding and exit-code mapping of every `scripts/{ops,host,qualification}` wrapper, the `vopnsensectl` lookup order and the qualification refusals |
| `scripts/tests/install_test.sh` | `vopnsense-install` refusal without pkexec, manifest verification, `--dry-run --root` install, reinstall (same-id copy kept, reuse of `install.toml.removed`), upgrade handoff, untested builds, `current`/`install.toml` switched last, runtime root not in the project tree and taken over race-free (operator-owned root, symlink refused), uninstall with and without the network guard, management-link guard installed, started if inactive and reloaded in place (with and without `--start`), runtime-root ACL file for the QEMU user (`qemu.conf` user/group overrides, QEMU as root, root group warned, unsafe values refused, symlinked subdirectories skipped), refusal of a runtime root below a parent the QEMU user cannot traverse (mode, group, ACL entry, symlinked parent), the ACL file applied with `systemd-tmpfiles --create --root` (skipped without ACL support) and the resulting 0640/0750 modes and effective permissions |
| `scripts/tests/guest_rc_test.sh` | `packaging/opnsense/rc.d/vop_guestd` with stub FreeBSD tools: the dedicated cache disk is formatted only when blank, checked, grown and mounted on `/var/squid/cache`; foreign or unreadable disks are never touched |
| `scripts/tests/packaging_test.sh` | Unit, socket, sysusers, tmpfiles, polkit and desktop contents (controller: `SupplementaryGroups=systemd-journal vopnsense-admin`, no `RuntimeDirectory=`, `BindsTo=` the management-link guard and checks its table in `ExecStartPre=`; the guard asserts its ruleset (no `Condition*=`) and follows `nftables.service` reloads; helper: `RuntimeDirectoryPreserve=yes`); the management-link guard ruleset (`nft -c` and a double load in an unprivileged user+network namespace when available, else skipped); guest bundle layout against `first-boot.sh` (built with `bazel/rules/guest_bundle.sh`, needs `zstd`); `systemd-analyze verify`, `desktop-file-validate`, `xmllint` when installed |
| `scripts/tests/check_tree_test.sh` | `check-tree.sh` on a scratch tree: pass, missing file, changed specification, executable flags, syntax error, all problems reported (exit 70), usage; plus the real repository: no script check fails and every tracked script is (or is about to be committed as) 100755 |
| `bazel/tests/*_test.sh` | Bazel `sh_test`s of the build tooling (prerequisite checksum, file modes, tar layout) |

Never interpret the structural check or the automated tests as AT-01 or as
production qualification.
