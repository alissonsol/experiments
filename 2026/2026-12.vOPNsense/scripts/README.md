<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 422eaf0c-b3f0-42cc-9696-15b3c2586887 -->
# scripts

Thin entry-point wrappers. They locate `vopnsensectl` (or `vop-qual`,
`pkexec`), forward their arguments and map the exit status onto
0/64/69/70/75/77/78 (design 23). Substantive logic lives in Rust; these
scripts never form a parallel control plane.

| Directory | Contents |
|---|---|
| `bootstrap/` | `install-build-prerequisites.sh` (build tools; the only script that uses `sudo`) |
| `dev/` | `check-tree.sh`, the structural repository check (design 23.1) |
| `host/` | host inventory, prerequisites, service install and removal (pkexec) |
| `ops/` | status, backup, restore, deactivate, update check, diagnostics |
| `qualification/` | `vop-qual` launchers; refuse to run without `--authorized-test-environment` and an environment file |
| `client/` | Windows CA install and removal (PowerShell, Pester tests) |
| `lib/common.sh` | shared helpers of the wrappers |
| `tests/` | plain bash tests (`run-shell-tests.sh`) of `build.sh`, `run.sh`, the wrappers, `check-tree.sh`, the packaging files and the installer |

The full table of scripts, delegates and exit codes is
[`docs/script-inventory.md`](../docs/script-inventory.md).
