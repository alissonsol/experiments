#!/usr/bin/env bash
# Requirements: APP-006, MON-001
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 4281183f-efc6-4b2a-9aae-c8892a901ba1
# Query the controller state and capability health (design 23).
# Delegates to `vopnsensectl status [--json]`.
set -euo pipefail
VOP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VOP_SCRIPT_NAME="status"
# shellcheck source=SCRIPTDIR/../lib/common.sh
. "$VOP_ROOT/scripts/lib/common.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/ops/status.sh [--json] [--help]

Shows the controller state and capability health (vopnsensectl status).
Exit codes: 0 ok, 64 usage, 69 controller unreachable, 70 failure,
77 not authorized (not in vopnsense-admin), 78 not built/installed.
USAGE
}

args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --json) args+=(--json) ;;
    *) vop_die "$VOP_EX_USAGE" "unknown argument: $1 (see --help)" ;;
  esac
  shift
done
vop_ctl status "${args[@]}"
