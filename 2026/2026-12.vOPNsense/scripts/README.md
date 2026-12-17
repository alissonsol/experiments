<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 422eaf0c-b3f0-42cc-9696-15b3c2586887 -->
# scripts

Operational wrappers locate `vopnsensectl` (or `vop-qual`,
`pkexec`), forward their arguments and map the exit status onto
0/64/69/70/75/77/78 (design 23). Bootstrap and offline network recovery
work before the first build.

| Directory | Contents |
|---|---|
| `bootstrap/` | `install-build-prerequisites.sh` (build tools and optional host packages) and `network_snapshot.py` (Ubuntu network backup and recovery for `setup.sh`) |
| `dev/` | `check-tree.sh`, the structural repository check (design 23.1) |
| `host/` | host inventory, prerequisites, service install and removal (pkexec) |
| `ops/` | status, backup, restore, deactivate, update check, diagnostics |
| `qualification/` | `vop-qual` launchers; refuse to run without `--authorized-test-environment` and an environment file |
| `client/` | Windows CA install and removal (PowerShell, Pester tests) |
| `lib/common.sh` | shared helpers of the wrappers |
| `tests/` | `run-shell-tests.sh` exercises setup, recovery, build, launch, the wrappers, tree checks, packaging and the installer |

The full table of scripts, delegates and exit codes is
[`docs/script-inventory.md`](../docs/script-inventory.md).
