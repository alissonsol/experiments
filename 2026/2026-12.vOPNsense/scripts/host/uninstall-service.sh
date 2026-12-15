#!/usr/bin/env bash
# Requirements: APP-005, DAT-004, NET-010
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 422f6c00-ad11-4549-9b8e-641a3d97bc52
# Remove the vOPNsense system service; keep the runtime root and data (design 23).
# With --deactivate, first runs deactivate-and-restore (vopnsensectl network
# deactivate-restore) so Ubuntu networking is restored before removal.
# Removal runs `pkexec vopnsense-install --uninstall`.
set -euo pipefail
VOP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VOP_SCRIPT_NAME="uninstall-service"
# shellcheck source=SCRIPTDIR/../lib/common.sh
. "$VOP_ROOT/scripts/lib/common.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/host/uninstall-service.sh [--deactivate | --keep-network-guard] [--help]

Removes the vOPNsense units, polkit files, desktop entry and release copies
through pkexec. The runtime root, accounts, credentials and
/var/lib/vopnsense are kept; /etc/vopnsense/install.toml is renamed to
install.toml.removed.

  --deactivate  First deactivate protection and restore the captured Ubuntu
                network configuration (typed confirmation, NET-010).
  --keep-network-guard
                Remove the service although the network is still activated,
                keeping the fail-closed boot guard: bridged forwarding through
                the physical NICs stays blocked until deactivate-and-restore.
                Without either option, removal is refused (exit 78) while the
                network is activated.

Exit codes: 0 ok, 64 usage, 69 pkexec missing, 70 failure, 77 authorization
denied, 78 nothing installed and no build.
USAGE
}

deactivate=0
keep_guard=0
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --deactivate) deactivate=1 ;;
    --keep-network-guard) keep_guard=1 ;;
    *) vop_die "$VOP_EX_USAGE" "unknown argument: $1 (see --help)" ;;
  esac
  shift
done
[[ $deactivate -eq 0 || $keep_guard -eq 0 ]] \
  || vop_die "$VOP_EX_USAGE" "--deactivate and --keep-network-guard are mutually exclusive"

if [[ -x "$VOP_INSTALLED_PREFIX/libexec/vopnsense-install" ]]; then
  installer="$VOP_INSTALLED_PREFIX/libexec/vopnsense-install"
elif rel="$(vop_release_dir)" && [[ -x "$rel/libexec/vopnsense-install" ]]; then
  installer="$(cd -- "$rel" && pwd -P)/libexec/vopnsense-install"
else
  vop_die "$VOP_EX_CONFIG" "no installed service and no build with libexec/vopnsense-install"
fi
command -v "${VOP_PKEXEC:-pkexec}" >/dev/null 2>&1 \
  || vop_die "$VOP_EX_UNAVAILABLE" "pkexec is not installed (sudo apt-get install pkexec); it is required for authorized removal"

if [[ $deactivate -eq 1 ]]; then
  ctl="$(vop_find_ctl)" || vop_die "$VOP_EX_CONFIG" "vopnsensectl not found; cannot deactivate"
  set +e
  "$ctl" network deactivate-restore
  rc=$?
  set -e
  if [[ $rc -ne 0 ]]; then
    rc="$(vop_map_status "$rc")"
    vop_die "$rc" "deactivate-and-restore did not complete (exit $rc); the service was not removed"
  fi
fi

uargs=(--uninstall)
[[ $keep_guard -eq 1 ]] && uargs+=(--keep-network-guard)
set +e
"${VOP_PKEXEC:-pkexec}" "$installer" "${uargs[@]}"
rc=$?
set -e
rc="$(vop_pkexec_status "$rc")"
[[ "$rc" -eq 0 ]] || vop_say "service removal did not complete (exit $rc)"
exit "$rc"
