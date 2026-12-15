#!/usr/bin/env bash
# Requirements: PRE-001, PRE-002, DEV-001
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42ae9e86-95c7-4ebc-9049-da5c349e295f
# Read-only host, virtualization and package compatibility inventory (design 9, 23).
# Delegates to `vopnsensectl host check --json`, which works without a
# running controller and never changes the host.
set -euo pipefail
VOP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VOP_SCRIPT_NAME="check-prerequisites"
# shellcheck source=SCRIPTDIR/../lib/common.sh
. "$VOP_ROOT/scripts/lib/common.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/host/check-prerequisites.sh [--help]

Prints the read-only host inventory and prerequisite verdicts as JSON
(vopnsensectl host check --json). Changes nothing.
Exit codes: 0 all prerequisites met, 69 missing prerequisite, 64 usage,
70 failure, 78 not built.
USAGE
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  "") ;;
  *) vop_die "$VOP_EX_USAGE" "unknown argument: $1 (see --help)" ;;
esac
vop_ctl host check --json
