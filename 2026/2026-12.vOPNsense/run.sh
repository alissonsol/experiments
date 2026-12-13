#!/usr/bin/env bash
# Requirements: DEV-006, APP-004
# Launch the most recent successful vOPNsense build (design section 3.4).
#
# Never builds, never elevates, never changes network settings. Delegates to
# `dist/current/bin/vopnsensectl open-gui`, which presents the GUI of the
# running controller (APP-004: no second controller is started) or starts the
# setup-mode controller in the operator's session when none is installed.
# Works from any current directory.
set -euo pipefail

readonly EX_USAGE=64
readonly EX_CONFIG=78

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly ROOT
readonly CURRENT="$ROOT/dist/current"

usage() {
  cat <<'USAGE'
Usage: run.sh [--browser] [--help] [-- extra vopnsensectl open-gui arguments]

Launches the most recent successful build (dist/current) by running
`dist/current/bin/vopnsensectl open-gui`. It never rebuilds; run ./build.sh first.

  --browser   Print/open the browser GUI login URL instead of the native GUI.
  -h, --help  Show this help.
USAGE
}

args=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    -h|--help) usage; exit 0 ;;
    --browser) args+=("--browser") ;;
    --) shift; args+=("$@"); break ;;
    *) printf 'Unknown option: %s. Use run.sh --help.\n' "$1" >&2; exit "$EX_USAGE" ;;
  esac
  shift
done

if [[ ! -f "$CURRENT/BUILD_OK" ]]; then
  printf '%s\n' "No successful build. Run ./build.sh" >&2
  printf '%s\n' "(expected $CURRENT/BUILD_OK; run.sh never builds)" >&2
  exit "$EX_CONFIG"
fi

ctl="$CURRENT/bin/vopnsensectl"
if [[ ! -x "$ctl" ]]; then
  printf '%s\n' "The current build ($(readlink -- "$CURRENT" 2>/dev/null || echo "$CURRENT")) has no bin/vopnsensectl." \
    "Run ./build.sh to produce a complete build." >&2
  exit "$EX_CONFIG"
fi

exec "$ctl" open-gui "${args[@]}"
