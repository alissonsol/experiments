#!/usr/bin/env bash
# Requirements: NET-010, FAIL-006
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 421f2ed9-a2fa-4847-a720-a98e7112b546
# Explicitly deactivate protection and restore the captured Ubuntu network configuration (design 23).
# Delegates to `vopnsensectl network deactivate-restore`, which asks for a
# typed confirmation.
set -euo pipefail
VOP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VOP_SCRIPT_NAME="deactivate"
# shellcheck source=SCRIPTDIR/../lib/common.sh
. "$VOP_ROOT/scripts/lib/common.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/ops/deactivate.sh [--help]

Stops protection and restores the captured Ubuntu network configuration
(vopnsensectl network deactivate-restore; typed confirmation required).
Exit codes: 0 ok, 64 usage, 69 controller unreachable, 70 failure,
75 busy, 77 not authorized or not confirmed, 78 not built/installed.
USAGE
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  "") ;;
  *) vop_die "$VOP_EX_USAGE" "unknown argument: $1 (see --help)" ;;
esac
vop_ctl network deactivate-restore
