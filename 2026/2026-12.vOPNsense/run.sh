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
#     setup-mode controller) and opens the GUIs: in a graphical session the
#     native GUI (unless --browser) plus the browser one-time login URL;
#     without one it prints the status and the URL;
#   * when no controller answers and the service is not installed, starts
#     `vopnsensed --setup` from this release in the operator's session (no
#     elevation) and then opens the GUIs (Initial Configuration installs the
#     system service through polkit);
#   * when the installed service does not answer within 5 s, reports
#     "controller unresponsive" with `systemctl status` and never starts a
#     second controller or kills the first (APP-004).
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
               Default: both in a graphical session; status and URL otherwise.
  --skeleton   Structural check only (scripts/dev/check-tree.sh); launches
               nothing.
  -h, --help   Show this help.

Exit codes: 0 ok, 64 usage, 78 no successful build; otherwise the
vopnsensectl status (69 controller unreachable or unresponsive,
77 not authorized).
USAGE
}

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
export VOPNSENSE_RELEASE_DIR="$release"
export VOPNSENSE_PROJECT_DIR="$ROOT"
args=(open-gui)
[[ -n "$mode" ]] && args+=("$mode")
exec "$ctl" "${args[@]}" "${extra[@]}"
