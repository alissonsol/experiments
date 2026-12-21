#!/usr/bin/env bash
# Requirements: DEV-006, APP-004, APP-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42d63f56-d43a-4c02-a3d6-fe8c450d7bad
# Launch the most recent successful vOPNsense build (design 3.4).
#
# Never builds or activates networking. An explicit service upgrade uses the
# existing polkit installer. Normal launch delegates to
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
readonly EX_UNAVAILABLE=69
readonly EX_TEMPFAIL=75
readonly EX_CONFIG=78

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly ROOT
readonly CURRENT="$ROOT/dist/current"

usage() {
  cat <<'USAGE'
Usage: run.sh [--native | --browser] [--upgrade-service] [-- EXTRA-ARGS...]
       run.sh --skeleton | --help

Launches the most recent successful build (dist/current) through
`dist/current/bin/vopnsensectl open-gui`. It never rebuilds; run ./build.sh
first. If a controller is already running (installed service or setup mode),
its GUI is opened instead of starting a second controller. Without an
installed service, the controller starts in setup mode for the current user.

  --native     Open only the native GUI.
  --browser    Open only the browser GUI (prints the one-time login URL).
               Default: the native GUI only in a graphical session (when
               the build has it); status and URL otherwise.
  --upgrade-service
               Install a differing tested build and restart the existing
               service through polkit before opening the GUI. First wait
               for operations to finish and quit the GUI from the tray.
               After offline recovery a cleanly stopped controller can be
               upgraded and started once with automatic startup still off.
               Without this flag, only an explicit choice in the graphical
               upgrade prompt can start installation.
  --skeleton   Structural check only (scripts/dev/check-tree.sh); launches
               nothing.
  -h, --help   Show this help.

Exit codes: 0 ok, 64 usage, 75 busy, 78 no successful build or upgrade
unavailable. Other failures return the install-service.sh or
vopnsensectl status (69 controller unreachable or unresponsive,
77 not authorized).
USAGE
}

orig_args=("$@")
mode=""
skeleton=0
upgrade=0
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
    --upgrade-service) upgrade=1 ;;
    --) shift; extra=("$@"); break ;;
    *) printf 'Unknown option: %s. Use run.sh --help.\n' "$1" >&2; exit "$EX_USAGE" ;;
  esac
  shift
done

if [[ $skeleton -eq 1 ]]; then
  if [[ -n "$mode" || ${#extra[@]} -gt 0 || $upgrade -eq 1 ]]; then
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

# The installed controller and helper do not change when dist/current moves.
# A version (or even a Git commit) can span many builds, including dirty ones.
prefix="${VOP_INSTALLED_PREFIX:-/opt/vopnsense/current}"
graphical="${WAYLAND_DISPLAY:-}${DISPLAY:-}"
same_release() {
  [[ "${1##*/}" == "${release##*/}" && -s "$release/SHA256SUMS" ]] &&
    cmp -s -- "$release/BUILD_INFO" "$1/BUILD_INFO" &&
    cmp -s -- "$release/SHA256SUMS" "$1/SHA256SUMS"
}

release_warning() {
  printf 'run.sh: WARNING: %s\n' "$1" >&2
  if [[ -n "$graphical" ]]; then
    if command -v zenity >/dev/null 2>&1; then
      zenity --warning --no-markup --title="vOPNsense service" --text="$1" || true
    elif command -v notify-send >/dev/null 2>&1; then
      notify-send "vOPNsense service" "$1" || true
    fi
  fi
}

# Offline recovery stops and disables the controller and removes its API
# socket. Absence of a reply alone cannot distinguish that from a busy or
# unhealthy controller. Require an idle, cleanly stopped systemd unit.
controller_stopped() {
  local state field
  state="$(systemctl show --all --property=LoadState,ActiveState,SubState,UnitFileState,MainPID,Job,Result vopnsensed.service 2>/dev/null)" || return 1
  for field in LoadState=loaded ActiveState=inactive SubState=dead UnitFileState=disabled MainPID=0 Job= Result=success; do
    grep -Fqx -- "$field" <<< "$state" || return 1
  done
}

# Check the installed controller, never a setup-mode fallback. Keep CLI
# failure distinct from a successful but malformed operations response.
check_operations() {
  local reply rc
  reply="$(VOPNSENSE_API_SOCK=/run/vopnsense/api.sock "$ctl" operations list 2>&1)" || {
    rc=$?
    if [[ $rc -eq $EX_UNAVAILABLE ]] && controller_stopped; then
      printf '%s\n' 'The controller is stopped and disabled. The upgrade will start it once and keep automatic startup off.' >&2
      return 0
    fi
    printf '%s\n' "$reply" >&2
    return 1
  }
  /usr/bin/python3 -I -c '
import json, sys
try:
    ops = json.load(sys.stdin)["operations"]
    terminal = {"succeeded", "failed", "rolled_back", "cancelled"}
    sys.exit(0 if isinstance(ops, list) and all(op["state"] in terminal for op in ops) else 1)
except (ValueError, KeyError, TypeError):
    sys.exit(1)' <<< "$reply"
}

# Avoid a setup-mode fallback after a reboot with automatic startup off.
# Starting an existing service can resume an activated appliance, so the
# desktop action requires its own explicit decision.
offer_controller_start() {
  controller_stopped || return 0
  local message="The installed controller is stopped and automatic startup is off.
Starting it once leaves automatic startup off. An activated appliance can resume its VM. After Ubuntu network recovery, review Setup before activating again."
  if [[ -n "$graphical" ]] && command -v zenity >/dev/null 2>&1; then
    if zenity --question --no-markup --default-cancel --title="vOPNsense service" \
        --ok-label="Start controller" --cancel-label="Cancel" --text="$message"; then
      systemctl start vopnsensed.service || {
        release_warning "Controller start failed. Check 'systemctl status vopnsensed.service'."
        exit "$EX_UNAVAILABLE"
      }
      return 0
    fi
  fi
  printf '%s\n' "$message" 'To start it, run sudo systemctl start vopnsensed.service and retry ./run.sh.' >&2
  exit "$EX_UNAVAILABLE"
}

check_installed_release() {
  local installed installed_id local_id="${release##*/}" message reason="" command_line rc
  # Development sockets and first-run setup have no installed upgrade target.
  if [[ "${VOPNSENSE_API_SOCK:-/run/vopnsense/api.sock}" != /run/vopnsense/api.sock ||
        ( ! -e "$prefix" && ! -L "$prefix" ) ]]; then
    if [[ $upgrade -eq 1 ]]; then
      printf '%s\n' 'An upgrade requires an existing installation and the default service socket.' >&2
      exit "$EX_CONFIG"
    fi
    return 0
  fi
  if ! installed="$(cd -- "$prefix" 2>/dev/null && pwd -P)"; then
    release_warning "Cannot read the installed release at $prefix. Check the installation before changing networking."
    if [[ $upgrade -eq 1 ]]; then exit "$EX_CONFIG"; fi
    return 0
  fi
  if same_release "$installed"; then
    if [[ $upgrade -eq 1 ]]; then printf 'Service release %s is already installed.\n' "$local_id" >&2; fi
    offer_controller_start
    return 0
  fi

  installed_id="${installed##*/}"
  message="Installed service release: $installed_id
Local build: $local_id
The releases differ or could not be verified. Update the service before making network changes."
  if [[ ! -x "$installed/libexec/vopnsense-install" ]]; then
    reason="The service installer is missing or inaccessible. Check the installation before upgrading."
  elif [[ ! -s "$release/SHA256SUMS" || ! -x "$release/libexec/vopnsense-install" ]] ||
      ! grep -q '"tests":"run"' "$release/BUILD_INFO" 2>/dev/null; then
    reason="A complete tested build is required. Run ./build.sh first."
  elif [[ "$installed_id" =~ ^[0-9]{8}T[0-9]{6}Z- && "${local_id:0:16}" < "${installed_id:0:16}" ]]; then
    reason="The installed build is newer. Rebuild from the current source before upgrading."
  fi
  if [[ -n "$reason" ]]; then
    release_warning "$message
$reason"
    if [[ $upgrade -eq 1 ]]; then exit "$EX_CONFIG"; fi
    return 0
  fi

  message="$message

Wait for operations to finish and choose Quit GUI in the tray. Upgrading requires administrator authentication and restarts the controller."
  printf -v command_line '%q --upgrade-service' "$ROOT/run.sh"
  if [[ $upgrade -eq 1 ]]; then
    printf '%s\n' "$message" >&2
  elif [[ -n "$graphical" ]] && command -v zenity >/dev/null 2>&1; then
    printf 'run.sh: WARNING: %s\nTo upgrade, run %s\n' "$message" "$command_line" >&2
    if zenity --question --no-markup --default-cancel --title="vOPNsense service" \
        --ok-label="Upgrade and restart" --cancel-label="Open existing service" --text="$message"; then
      upgrade=1
    fi
  else
    release_warning "$message
To upgrade, run $command_line"
  fi
  if [[ $upgrade -eq 0 ]]; then
    offer_controller_start
    return 0
  fi
  if ! check_operations; then
    release_warning "Upgrade deferred. An operation is pending or the controller could not be checked. Review 'vopnsensectl operations list' and 'systemctl status vopnsensed' before retrying."
    exit "$EX_TEMPFAIL"
  fi
  if VOP_UPGRADE_FROM="$installed" "$ROOT/scripts/host/install-service.sh" --start; then
    if ! same_release "$(cd -- "$prefix" && pwd -P)"; then
      release_warning "The installed release still differs after the upgrade. Check the installation before continuing."
      exit "$EX_CONFIG"
    fi
  else
    rc=$?
    release_warning "The service upgrade failed (exit $rc). Check the installer output. Run without --upgrade-service for recovery."
    exit "$rc"
  fi
}
check_installed_release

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
