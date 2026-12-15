#!/usr/bin/env bash
# Requirements: PRE-002, APP-002
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 425a86d0-54a8-4524-945b-2e5baa9a5731
# Authorized host package and KVM installation/update (design 9, 23).
# Delegates to `vopnsensectl host install-prereqs`: through the running
# controller (approval in the GUI) or, without one, through pkexec. Denied
# authorization changes nothing and exits 77.
set -euo pipefail
VOP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VOP_SCRIPT_NAME="install-prerequisites"
# shellcheck source=SCRIPTDIR/../lib/common.sh
. "$VOP_ROOT/scripts/lib/common.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/host/install-prerequisites.sh [--help]

Installs missing host prerequisites (KVM/libvirt and packages) after
authorization (vopnsensectl host install-prereqs). Never activates protection
or changes network settings.
Exit codes: 0 ok, 64 usage, 69 unavailable, 70 failure, 77 authorization
denied, 78 not built.
USAGE
}

case "${1:-}" in
  -h|--help) usage; exit 0 ;;
  "") ;;
  *) vop_die "$VOP_EX_USAGE" "unknown argument: $1 (see --help)" ;;
esac
vop_ctl host install-prereqs
