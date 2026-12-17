#!/usr/bin/env bash
# Requirements: DEV-002, DEV-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 427288eb-19b2-4f19-8d3e-a62ee0e582fd
# Repository structure validation only (design 23.1). No package installation
# or network changes. Verifies the required files, the specification checksum
# (unchanged), shell syntax and executable flags. Every problem is reported
# before exiting.
#
# Exit codes (design 23): 0 structure valid, 64 usage, 69 sha256sum missing,
# 70 structural check failed.
set -euo pipefail
readonly EX_USAGE=64
readonly EX_UNAVAILABLE=69
readonly EX_FAILED=70
if [[ $# -gt 0 ]]; then
  case "$1" in
    -h|--help)
      printf '%s\n' 'Usage: scripts/dev/check-tree.sh' \
        'Structural check of the vOPNsense tree (design 23.1): required files, the' \
        'specification checksum, shell syntax and executable flags.' \
        'Exit codes: 0 valid, 64 usage, 69 sha256sum missing, 70 check failed.'
      exit 0 ;;
    *) printf 'Unknown argument: %s. Use --help.\n' "$1" >&2; exit "$EX_USAGE" ;;
  esac
fi
ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
cd -- "$ROOT"
required=(
  '.bazelrc'
  '.gitattributes'
  '.gitignore'
  'BUILD.bazel'
  'Cargo.toml'
  'MODULE.bazel'
  'README.md'
  'bazel/BUILD.bazel'
  'bazel/README.md'
  'bazel/dependencies/README.md'
  'bazel/rules/README.md'
  'bazel/toolchains/README.md'
  'build.sh'
  'docs/BUILD.bazel'
  'docs/README.md'
  'docs/client-enrollment.md'
  'docs/operations.md'
  'docs/qualification.md'
  'docs/recovery.md'
  'docs/script-inventory.md'
  'docs/source-tree.md'
  'docs/vOPNsense.design.md'
  'docs/vOPNsense.spec.md'
  'docs/vOPNsense.spec.sha256'
  'package.json'
  'packaging/BUILD.bazel'
  'packaging/README.md'
  'packaging/authorization/README.md'
  'packaging/authorization/com.vopnsense.install.policy'
  'packaging/client/README.md'
  'packaging/libexec/vopnsense-install'
  'packaging/opnsense/README.md'
  'packaging/systemd/README.md'
  'packaging/systemd/vopnsense-mgmt-guard.nft'
  'packaging/systemd/vopnsense-mgmt-guard.service'
  'packaging/systemd/vopnsense-privileged.service'
  'packaging/systemd/vopnsense-privileged.socket'
  'packaging/systemd/vopnsensed.service'
  'run.sh'
  'setup.sh'
  'scripts/BUILD.bazel'
  'scripts/README.md'
  'scripts/bootstrap/install-build-prerequisites.sh'
  'scripts/bootstrap/network_snapshot.py'
  'scripts/client/Install-vOPNsenseCA.ps1'
  'scripts/client/README.md'
  'scripts/client/Remove-vOPNsenseCA.ps1'
  'scripts/dev/check-tree.sh'
  'scripts/host/check-prerequisites.sh'
  'scripts/host/install-prerequisites.sh'
  'scripts/host/install-service.sh'
  'scripts/host/uninstall-service.sh'
  'scripts/ops/backup.sh'
  'scripts/ops/check-updates.sh'
  'scripts/ops/collect-diagnostics.sh'
  'scripts/ops/deactivate.sh'
  'scripts/ops/restore.sh'
  'scripts/ops/status.sh'
  'scripts/qualification/check-feasibility.sh'
  'scripts/qualification/run-acceptance.sh'
  'scripts/qualification/run-performance.sh'
  'scripts/qualification/run-soak.sh'
  'services/cache/BUILD.bazel'
  'services/cache/README.md'
  'services/cache/src/lib.rs'
  'services/certificates/BUILD.bazel'
  'services/certificates/README.md'
  'services/certificates/src/lib.rs'
  'services/controller/BUILD.bazel'
  'services/controller/README.md'
  'services/controller/src/bin/vopnsensectl.rs'
  'services/controller/src/main.rs'
  'services/filtering/BUILD.bazel'
  'services/filtering/README.md'
  'services/filtering/src/lib.rs'
  'services/host/BUILD.bazel'
  'services/host/README.md'
  'services/host/src/lib.rs'
  'services/maintenance/BUILD.bazel'
  'services/maintenance/README.md'
  'services/maintenance/src/lib.rs'
  'services/malware/BUILD.bazel'
  'services/malware/README.md'
  'services/malware/src/lib.rs'
  'services/network/BUILD.bazel'
  'services/network/README.md'
  'services/network/src/lib.rs'
  'services/opnsense/BUILD.bazel'
  'services/opnsense/README.md'
  'services/opnsense/guestd/Cargo.toml'
  'services/opnsense/src/lib.rs'
  'services/privileged/BUILD.bazel'
  'services/privileged/README.md'
  'services/privileged/src/main.rs'
  'services/proxy/BUILD.bazel'
  'services/proxy/README.md'
  'services/proxy/icapd/Cargo.toml'
  'services/proxy/src/lib.rs'
  'services/recovery/BUILD.bazel'
  'services/recovery/README.md'
  'services/recovery/src/lib.rs'
  'services/telemetry/BUILD.bazel'
  'services/telemetry/README.md'
  'services/telemetry/src/lib.rs'
  'services/virtualization/BUILD.bazel'
  'services/virtualization/README.md'
  'services/virtualization/src/lib.rs'
  'shared/contracts/BUILD.bazel'
  'shared/contracts/README.md'
  'shared/contracts/src/lib.rs'
  'shared/domain/BUILD.bazel'
  'shared/domain/README.md'
  'shared/domain/src/lib.rs'
  'shared/storage/BUILD.bazel'
  'shared/storage/README.md'
  'shared/storage/src/lib.rs'
  'tests/BUILD.bazel'
  'tests/README.md'
  'tests/acceptance/README.md'
  'tests/feasibility/README.md'
  'tests/fixtures/README.md'
  'tests/integration/README.md'
  'tests/performance/README.md'
  'tests/soak/README.md'
  'tests/unit/README.md'
  'ui/native/BUILD.bazel'
  'ui/native/README.md'
  'ui/native/src/main.rs'
  'ui/native/tauri.conf.json'
  'ui/shared/BUILD.bazel'
  'ui/shared/README.md'
  'ui/shared/src/tabs/configuration/index.ts'
  'ui/shared/src/tabs/filtering/index.ts'
  'ui/shared/src/tabs/monitoring/index.ts'
  'ui/shared/src/tabs/proxy/index.ts'
  'ui/web/BUILD.bazel'
  'ui/web/README.md'
  'ui/web/src/tabs/configuration/README.md'
  'ui/web/src/tabs/filtering/README.md'
  'ui/web/src/tabs/monitoring/README.md'
  'ui/web/src/tabs/proxy/README.md'
)

problems=0
problem() {
  printf '%s\n' "$*" >&2
  problems=$((problems + 1))
}

missing=0
for f in "${required[@]}"; do
  if [[ ! -f "$f" ]]; then
    problem "Missing required file: $f"
    missing=$((missing + 1))
  fi
done
[[ $missing -eq 0 ]] || printf '%s required file(s) missing.\n' "$missing" >&2

if ! command -v sha256sum >/dev/null 2>&1; then
  printf '%s\n' 'sha256sum is required for the structural check.' >&2
  exit "$EX_UNAVAILABLE"
fi
if [[ -f docs/vOPNsense.spec.md && -f docs/vOPNsense.spec.sha256 ]]; then
  sha256sum --check docs/vOPNsense.spec.sha256 || problem 'The specification does not match docs/vOPNsense.spec.sha256 (it must never be modified).'
fi

# check_script FILE: executable and syntactically valid bash.
check_script() {
  [[ -x "$1" ]] || problem "Script not executable: $1"
  bash -n "$1" || problem "Shell syntax error: $1"
}
while IFS= read -r -d '' f; do
  check_script "$f"
done < <(find scripts -type f -name '*.sh' -print0 | LC_ALL=C sort -z)
for f in setup.sh build.sh run.sh packaging/libexec/vopnsense-install; do
  [[ -f "$f" ]] && check_script "$f"
done
for f in scripts/client/Install-vOPNsenseCA.ps1 scripts/client/Remove-vOPNsenseCA.ps1; do
  [[ ! -f "$f" || -x "$f" ]] || problem "Executable flag missing: $f"
done

# Entry points of the binaries build.sh assembles must be tracked when this
# is a git checkout: an ignore rule (the parent repository ignores [Bb]in/)
# would otherwise drop them from every fresh clone.
binary_sources=(
  services/controller/src/main.rs
  services/controller/src/bin/vopnsensectl.rs
  services/privileged/src/main.rs
  ui/native/src/main.rs
)
if command -v git >/dev/null 2>&1 && git rev-parse --is-inside-work-tree >/dev/null 2>&1; then
  for f in "${binary_sources[@]}"; do
    [[ -f "$f" ]] || continue
    git ls-files --error-unmatch -- "$f" >/dev/null 2>&1 \
      || problem "Binary source not tracked by git (check .gitignore): $f"
  done
fi

if [[ $problems -gt 0 ]]; then
  printf 'Structural check FAILED (%d problem(s)).\n' "$problems" >&2
  exit "$EX_FAILED"
fi
printf '%s\n' 'Tree structure, specification checksum, shell syntax and executable flags verified. This is a structural check only: nothing was compiled, tested or qualified.'
