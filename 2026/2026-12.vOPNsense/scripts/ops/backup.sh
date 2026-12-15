#!/usr/bin/env bash
# Requirements: DAT-003, DAT-004, CERT-005, UPD-004
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42d1bed5-6eb2-4ca0-a810-751c22d28ec8
# Create a protected configuration backup through the controller (design 5.4, 23).
# Delegates to `vopnsensectl backup create`; with --include-ca-key the
# controller asks for a passphrase and an approval.
set -euo pipefail
VOP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VOP_SCRIPT_NAME="backup"
# shellcheck source=SCRIPTDIR/../lib/common.sh
. "$VOP_ROOT/scripts/lib/common.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/ops/backup.sh [--include-ca-key] [--output PATH] [--help]

Creates a backup (vopnsensectl backup create). Without --output the
controller stores it in <runtime-root>/backups/.

  --include-ca-key  Include the encrypted inspection CA key (passphrase prompt).
  --output PATH     Also write the backup to PATH (must not exist).

Exit codes: 0 ok, 64 usage, 69 controller unreachable, 70 failure,
75 busy, 77 not authorized, 78 not built/installed.
USAGE
}

args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --include-ca-key) args+=(--include-ca-key) ;;
    --output|-o)
      [[ $# -ge 2 && -n "$2" ]] || vop_die "$VOP_EX_USAGE" "$1 needs a path"
      [[ ! -e "$2" ]] || vop_die "$VOP_EX_USAGE" "$2 exists; refusing to overwrite"
      args+=(--output "$2"); shift ;;
    *) vop_die "$VOP_EX_USAGE" "unknown argument: $1 (see --help)" ;;
  esac
  shift
done
vop_ctl backup create "${args[@]}"
