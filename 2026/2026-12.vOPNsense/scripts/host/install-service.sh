#!/usr/bin/env bash
# Requirements: APP-002, APP-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42f7aaef-9540-49a7-8a10-30cf0e60d63b
# Install the vOPNsense system service from the current build (design 4.3, 23).
# Runs `pkexec <installer> --release <dist release>`. When a release is
# already installed, <installer> is /opt/vopnsense/current/libexec/
# vopnsense-install (root-owned; polkit action com.vopnsense.install,
# auth_admin), which verifies and copies the new release and then continues
# with the copy's own installer. On the very first install only the build's
# <dist>/libexec/vopnsense-install exists; polkit then applies its generic
# org.freedesktop.policykit.exec action (auth_admin on Ubuntu) because no
# installed action names that path yet. Denied authorization changes nothing.
set -euo pipefail
VOP_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
VOP_SCRIPT_NAME="install-service"
# shellcheck source=SCRIPTDIR/../lib/common.sh
. "$VOP_ROOT/scripts/lib/common.sh"

usage() {
  cat <<'USAGE'
Usage: scripts/host/install-service.sh [--runtime-root PATH] [--start] [--allow-untested] [--help]

Installs the most recent successful build (dist/current) as the system
service through pkexec (administrator authentication). Normally Initial
Configuration in the GUI does this; the script is the manual equivalent.

  --runtime-root PATH  Runtime root (required on the first install).
  --start              (Re)start vopnsensed.service right away (an upgrade
                       restarts a running controller on the new release).
  --allow-untested     Allow installing a build made with --skip-tests.

Exit codes: 0 ok, 64 usage, 69 pkexec missing, 70 failure, 77 authorization
denied, 78 not built.
USAGE
}

args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --runtime-root)
      [[ $# -ge 2 && -n "$2" ]] || vop_die "$VOP_EX_USAGE" "--runtime-root needs a value"
      args+=(--runtime-root "$2"); shift ;;
    --start) args+=(--start) ;;
    --allow-untested) args+=(--allow-untested) ;;
    *) vop_die "$VOP_EX_USAGE" "unknown argument: $1 (see --help)" ;;
  esac
  shift
done

rel="$(vop_release_dir)" || vop_die "$VOP_EX_CONFIG" "No successful build. Run ./build.sh"
# The physical release directory: its name is the release id.
rel="$(cd -- "$rel" && pwd -P)"
[[ -x "$rel/libexec/vopnsense-install" ]] || vop_die "$VOP_EX_CONFIG" "the current build has no libexec/vopnsense-install; run ./build.sh"
if [[ -n "${VOP_UPGRADE_FROM:-}" ]]; then
  # run.sh displayed both releases before the operator accepted the restart.
  # Reject a concurrent build/upgrade or removal rather than changing the
  # selected release or falling back to a first installation.
  [[ "$rel" == "${VOPNSENSE_RELEASE_DIR:-}" && "$VOP_UPGRADE_FROM" -ef "$VOP_INSTALLED_PREFIX" ]] ||
    vop_die "$VOP_EX_TEMPFAIL" "the selected releases changed; run ./run.sh again"
  installer="$VOP_INSTALLED_PREFIX/libexec/vopnsense-install"
  [[ -x "$installer" ]] || vop_die "$VOP_EX_CONFIG" "cannot run the installed installer"
elif [[ -x "$VOP_INSTALLED_PREFIX/libexec/vopnsense-install" ]]; then
  installer="$VOP_INSTALLED_PREFIX/libexec/vopnsense-install"
else
  installer="$rel/libexec/vopnsense-install"
  vop_say "first installation: running the installer of the build (polkit: administrator authentication)"
fi
command -v "${VOP_PKEXEC:-pkexec}" >/dev/null 2>&1 \
  || vop_die "$VOP_EX_UNAVAILABLE" "pkexec is not installed (sudo apt-get install pkexec); it is required for authorized installation"
set +e
"${VOP_PKEXEC:-pkexec}" "$installer" --release "$rel" "${args[@]}"
rc=$?
set -e
rc="$(vop_pkexec_status "$rc")"
[[ "$rc" -eq 0 ]] || vop_say "service installation did not complete (exit $rc); nothing beyond the reported steps was changed"
exit "$rc"
