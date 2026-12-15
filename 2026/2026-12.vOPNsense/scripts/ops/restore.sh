#!/usr/bin/env bash
# Requirements: DAT-004, CERT-005, UPD-004
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 420d4333-80d0-46d3-a188-7d517f7f7ef2
# Validate and restore a backup through the controller (design 5.4, 23).
# Delegates to `vopnsensectl backup restore <file>`, which validates the
# manifest, asks for approval and shows a CA identity change explicitly.
set -euo pipefail
VOP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VOP_SCRIPT_NAME="restore"
# shellcheck source=SCRIPTDIR/../lib/common.sh
. "$VOP_ROOT/scripts/lib/common.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/ops/restore.sh FILE.vopbak [--help]

Restores a backup (vopnsensectl backup restore FILE) after validation and
approval. A different inspection CA is shown as a CA identity change and is
never replaced silently.
Exit codes: 0 ok, 64 usage, 69 controller unreachable, 70 failure,
75 busy, 77 not authorized or approval denied, 78 not built/installed.
USAGE
}

file=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    -*) vop_die "$VOP_EX_USAGE" "unknown option: $1 (see --help)" ;;
    *)
      [[ -z "$file" ]] || vop_die "$VOP_EX_USAGE" "only one backup file may be given"
      file="$1" ;;
  esac
  shift
done
[[ -n "$file" ]] || vop_die "$VOP_EX_USAGE" "missing backup file (see --help)"
[[ -f "$file" && -r "$file" ]] || vop_die "$VOP_EX_USAGE" "$file is not a readable file"
file="$(cd -- "$(dirname -- "$file")" && pwd -P)/$(basename -- "$file")"
vop_ctl backup restore "$file"
