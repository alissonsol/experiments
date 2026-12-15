#!/usr/bin/env bash
# Requirements: UPD-001, UPD-002, UPD-003, PRE-004
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42b5bce0-eed8-4c3c-a687-70a3024cc7a4
# Check candidate versions, compatibility and advisories (design 22, 23).
# Delegates to `vopnsensectl updates check --wait`. Nothing is installed.
set -euo pipefail
VOP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VOP_SCRIPT_NAME="check-updates"
# shellcheck source=SCRIPTDIR/../lib/common.sh
. "$VOP_ROOT/scripts/lib/common.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/ops/check-updates.sh [--help]

Checks for candidate updates, compatibility and security advisories and
waits for the result (vopnsensectl updates check --wait). Installs nothing.
Exit codes: 0 ok, 64 usage, 69 controller or update source unreachable,
70 failure, 75 busy, 77 not authorized, 78 not built/installed.
USAGE
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  "") ;;
  *) vop_die "$VOP_EX_USAGE" "unknown argument: $1 (see --help)" ;;
esac
vop_ctl updates check --wait
