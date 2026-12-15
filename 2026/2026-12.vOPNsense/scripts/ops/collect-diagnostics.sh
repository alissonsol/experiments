#!/usr/bin/env bash
# Requirements: DAT-003, LOG-002, CFG-002
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42242fe6-bdd1-462d-a511-9f5e7e5d01fc
# Export redacted diagnostics locally, without secrets or upload (design 23).
# Delegates to `vopnsensectl diagnostics --output PATH`.
set -euo pipefail
VOP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VOP_SCRIPT_NAME="collect-diagnostics"
# shellcheck source=SCRIPTDIR/../lib/common.sh
. "$VOP_ROOT/scripts/lib/common.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/ops/collect-diagnostics.sh [-o PATH] [--help]

Writes a redacted diagnostics archive to PATH (default:
./vopnsense-diagnostics-<UTC>.zip). Nothing is uploaded.
Exit codes: 0 ok, 64 usage, 69 controller unreachable, 70 failure,
77 not authorized, 78 not built/installed.
USAGE
}

out=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    -o|--output)
      [[ $# -ge 2 && -n "$2" ]] || vop_die "$VOP_EX_USAGE" "$1 needs a path"
      out="$2"; shift ;;
    *) vop_die "$VOP_EX_USAGE" "unknown argument: $1 (see --help)" ;;
  esac
  shift
done
if [[ -z "$out" ]]; then
  out="$PWD/vopnsense-diagnostics-$(date -u +%Y%m%dT%H%M%SZ).zip"
fi
[[ ! -e "$out" ]] || vop_die "$VOP_EX_USAGE" "$out exists; refusing to overwrite"
[[ -d "$(dirname -- "$out")" ]] || vop_die "$VOP_EX_USAGE" "directory of $out does not exist"
vop_ctl diagnostics --output "$out"
