#!/usr/bin/env bash
# Requirements: DEV-006, APP-004, APP-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42d63f56-d43a-4c02-a3d6-fe8c450d7bad
# Launch the most recent successful vOPNsense build (design 3.4).
#
# Never builds, never elevates, never changes network settings. Delegates to
# `dist/current/bin/vopnsensectl open-gui`, which
#   * connects to the controller (/run/vopnsense/api.sock when the service is
#     installed, else the abstract socket @vopnsense-controller of a
#     setup-mode controller) and opens the GUIs. run.sh's default in a
#     graphical session is the native GUI only (--native); --browser opens
#     the browser GUI with a one-time login URL instead. Without a graphical
#     session, or without the native GUI in the build, it prints the status
#     and the URL;
#   * when no controller answers and the service is not installed, starts
#     `vopnsensed --setup` from this release in the operator's session (no
#     elevation) and then opens the GUIs (Initial Configuration installs the
#     system service through polkit);
#   * when the installed service does not answer within 5 s, reports
#     "controller unresponsive" with `systemctl status` and never starts a
#     second controller or kills the first (APP-004).
# When the operators' group lists this user but this process does not have
# it yet (the installer added the user after this login session started),
# run.sh runs itself again once through sg(1), so no `newgrp` is needed.
# Works from any current directory.
set -euo pipefail

readonly EX_USAGE=64
readonly EX_CONFIG=78

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly ROOT
readonly CURRENT="$ROOT/dist/current"

usage() {
  cat <<'USAGE'
Usage: run.sh [--native | --browser] [--skeleton] [--help] [-- EXTRA-ARGS...]

Launches the most recent successful build (dist/current) through
`dist/current/bin/vopnsensectl open-gui`. It never rebuilds; run ./build.sh
first. If a controller is already running (installed service or setup mode),
its GUI is opened instead of starting a second controller. Without an
installed service, the controller starts in setup mode for the current user.

  --native     Open only the native GUI.
  --browser    Open only the browser GUI (prints the one-time login URL).
               Default: the native GUI only in a graphical session (when
               the build has it); status and URL otherwise.
  --skeleton   Structural check only (scripts/dev/check-tree.sh); launches
               nothing.
  -h, --help   Show this help.

Exit codes: 0 ok, 64 usage, 78 no successful build; otherwise the
vopnsensectl status (69 controller unreachable or unresponsive,
77 not authorized).
USAGE
}

orig_args=("$@")
mode=""
skeleton=0
extra=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --native|--browser)
      if [[ -n "$mode" && "$mode" != "$1" ]]; then
        printf '%s\n' '--native and --browser are mutually exclusive. Use run.sh --help.' >&2
        exit "$EX_USAGE"
      fi
      mode="$1" ;;
    --skeleton) skeleton=1 ;;
    --) shift; extra=("$@"); break ;;
    *) printf 'Unknown option: %s. Use run.sh --help.\n' "$1" >&2; exit "$EX_USAGE" ;;
  esac
  shift
done

if [[ $skeleton -eq 1 ]]; then
  if [[ -n "$mode" || ${#extra[@]} -gt 0 ]]; then
    printf '%s\n' 'Usage: run.sh --skeleton (no other options)' >&2
    exit "$EX_USAGE"
  fi
  "$ROOT/scripts/dev/check-tree.sh"
  printf '%s\n' 'Structural check only; nothing was launched.'
  exit 0
fi

if [[ ! -f "$CURRENT/BUILD_OK" ]]; then
  printf '%s\n' "No successful build. Run ./build.sh" >&2
  printf '%s\n' "(expected $CURRENT/BUILD_OK; run.sh never builds)" >&2
  exit "$EX_CONFIG"
fi

release="$(cd -- "$CURRENT" && pwd -P)"
ctl="$release/bin/vopnsensectl"
if [[ ! -x "$ctl" ]]; then
  printf '%s\n' "The current build ($release) has no bin/vopnsensectl." \
    "Run ./build.sh to produce a complete build." >&2
  exit "$EX_CONFIG"
fi

if [[ -f "$release/BUILD_INFO" ]] && grep -q '"tests":"skipped"' "$release/BUILD_INFO"; then
  printf '%s\n' "WARNING: the current build was made with --skip-tests and is UNTESTED." \
    "Installing it as the system service requires --allow-untested; rebuild with ./build.sh." >&2
fi

# The release vopnsensectl starts a setup-mode controller from (its own
# bin/vopnsensed) and the project directory for the bootstrap mirror
# (.data/bootstrap.toml, DAT-001).
# The operators' group (design 4.1, D08): the installed controller's socket
# accepts only its members. The installer adds the operator to it, but group
# membership applies to new login sessions only, so a desktop or terminal
# started before the installation lacks it. When the group database lists
# this user and this process lacks the group, run again through sg(1), which
# needs no password for members (once: VOPNSENSE_RUN_SG). Before the service
# is installed the group does not exist and nothing changes.
readonly ADMIN_GROUP="vopnsense-admin"
if [[ -z "${VOPNSENSE_RUN_SG:-}" ]] && command -v sg >/dev/null 2>&1; then
  me="$(id -un)"
  members="$(getent group "$ADMIN_GROUP" 2>/dev/null | cut -d: -f4)" || members=""
  mine=" $(id -Gn) "
  if [[ ",$members," == *",$me,"* && "$mine" != *" $ADMIN_GROUP "* ]]; then
    printf '%s\n' "run.sh: this session is not yet in $ADMIN_GROUP (added at installation; it applies from your next login); continuing through sg $ADMIN_GROUP" >&2
    export VOPNSENSE_RUN_SG=1
    cmd="$(printf '%q ' "$ROOT/run.sh" "${orig_args[@]}")"
    exec sg "$ADMIN_GROUP" -c "$cmd"
  fi
fi

export VOPNSENSE_RELEASE_DIR="$release"
export VOPNSENSE_PROJECT_DIR="$ROOT"
args=(open-gui)
if [[ -n "$mode" ]]; then
  args+=("$mode")
elif [[ -n "${WAYLAND_DISPLAY:-}${DISPLAY:-}" && -x "$release/bin/vopnsense-native" ]]; then
  # Default in a graphical session: the native GUI only. The browser GUI
  # (loopback HTTPS with the local admin CA, which browsers do not trust
  # until `vopnsensectl trust-admin-cert`) opens only with --browser.
  args+=(--native)
fi
exec "$ctl" "${args[@]}" "${extra[@]}"
