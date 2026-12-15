#!/usr/bin/env bash
# Requirements: DEV-006, APP-002, APP-004
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42e911b7-ac75-451f-b34e-e17164d1f1d1
# Shared helpers of the scripts/ wrappers (design 23). Sourced, not executed.
#
# The wrappers contain no policy logic: they locate `vopnsensectl` and
# delegate to it, mapping its exit status onto the documented codes
#   0 ok, 64 usage, 69 unavailable, 70 software failure, 75 temporary
#   failure, 77 permission denied, 78 not configured.
#
# vopnsensectl is looked up in this order:
#   1. $VOPNSENSECTL (must be executable; used by tests and developers)
#   2. <project>/dist/current/bin/vopnsensectl (successful build, BUILD_OK)
#   3. /opt/vopnsense/current/bin/vopnsensectl (installed service)
#   4. vopnsensectl on PATH
# shellcheck shell=bash

# VOP_ROOT is the project root; callers set it from BASH_SOURCE before
# sourcing this file.
: "${VOP_ROOT:?VOP_ROOT must be set before sourcing scripts/lib/common.sh}"

# shellcheck disable=SC2034  # documented code set; not every wrapper uses each
readonly VOP_EX_OK=0
readonly VOP_EX_USAGE=64
readonly VOP_EX_UNAVAILABLE=69
readonly VOP_EX_SOFTWARE=70
# shellcheck disable=SC2034
readonly VOP_EX_TEMPFAIL=75
readonly VOP_EX_NOPERM=77
readonly VOP_EX_CONFIG=78
VOP_INSTALLED_PREFIX="${VOP_INSTALLED_PREFIX:-/opt/vopnsense/current}"

vop_say() { printf '[%s] %s\n' "${VOP_SCRIPT_NAME:-vopnsense}" "$*" >&2; }

vop_die() {
  local code="$1"
  shift
  vop_say "ERROR: $*"
  exit "$code"
}

# vop_release_dir: prints the directory of the most recent successful build
# (dist/current with BUILD_OK) or fails.
vop_release_dir() {
  local cur="$VOP_ROOT/dist/current"
  if [[ -f "$cur/BUILD_OK" ]]; then
    printf '%s\n' "$cur"
    return 0
  fi
  return 1
}

# vop_find_ctl: prints the vopnsensectl path to use, or fails.
vop_find_ctl() {
  local rel
  if [[ -n "${VOPNSENSECTL:-}" ]]; then
    [[ -x "$VOPNSENSECTL" ]] || return 1
    printf '%s\n' "$VOPNSENSECTL"
    return 0
  fi
  if rel="$(vop_release_dir)" && [[ -x "$rel/bin/vopnsensectl" ]]; then
    printf '%s\n' "$rel/bin/vopnsensectl"
    return 0
  fi
  if [[ -x "$VOP_INSTALLED_PREFIX/bin/vopnsensectl" ]]; then
    printf '%s\n' "$VOP_INSTALLED_PREFIX/bin/vopnsensectl"
    return 0
  fi
  command -v vopnsensectl 2>/dev/null
}

# vop_map_status CODE: maps an exit status onto the documented set.
vop_map_status() {
  case "$1" in
    0|64|69|70|75|77|78) printf '%s\n' "$1" ;;
    126) printf '%s\n' "$VOP_EX_NOPERM" ;;
    127) printf '%s\n' "$VOP_EX_UNAVAILABLE" ;;
    *) printf '%s\n' "$VOP_EX_SOFTWARE" ;;
  esac
}

# vop_ctl ARGS...: runs vopnsensectl and exits with the mapped status.
vop_ctl() {
  local ctl rc
  if ! ctl="$(vop_find_ctl)"; then
    vop_die "$VOP_EX_CONFIG" "vopnsensectl not found: no successful build in $VOP_ROOT/dist/current and no installed service. Run ./build.sh first."
  fi
  set +e
  "$ctl" "$@"
  rc=$?
  set -e
  rc="$(vop_map_status "$rc")"
  if [[ "$rc" -ne 0 ]]; then
    vop_say "vopnsensectl $1 failed (exit $rc)"
  fi
  exit "$rc"
}

# vop_pkexec_status CODE: pkexec reports a dismissed or denied authorization
# as 126 and an unauthorized/failed launch as 127.
vop_pkexec_status() {
  case "$1" in
    126|127) printf '%s\n' "$VOP_EX_NOPERM" ;;
    *) vop_map_status "$1" ;;
  esac
}

# ---------------------------------------------------------------------------
# Qualification runners (design 23, 24.2)
# ---------------------------------------------------------------------------
# The environment file must declare, as a top-level TOML key, that it
# describes an explicitly authorized controlled test environment:
#   authorized_test_environment = true
# vop-qual validates the rest of the file (endpoints, clients, VLANs).
readonly VOP_QUAL_AUTH_KEY='authorized_test_environment'

# vop_find_qual: prints the vop-qual path or fails.
vop_find_qual() {
  local rel
  if [[ -n "${VOP_QUAL:-}" ]]; then
    [[ -x "$VOP_QUAL" ]] || return 1
    printf '%s\n' "$VOP_QUAL"
    return 0
  fi
  if rel="$(vop_release_dir)" && [[ -x "$rel/bin/vop-qual" ]]; then
    printf '%s\n' "$rel/bin/vop-qual"
    return 0
  fi
  command -v vop-qual 2>/dev/null
}

vop_qual_usage() {
  cat <<USAGE
Usage: $1 --authorized-test-environment --env FILE.toml [--only ID[,ID...]] [-- VOP-QUAL-ARGS...]

$2

Refuses to run unless --authorized-test-environment is given AND the
environment file declares the controlled endpoints and the line
  ${VOP_QUAL_AUTH_KEY} = true
Results are Pass, Fail or Blocked with evidence; Blocked/Skipped are never Pass.

Exit codes: 0 suite passed, 64 usage, 69 vop-qual unavailable, 70 suite
failed or blocked, 77 not authorized, 78 no or invalid environment file.
USAGE
}

# vop_qual_run SUITE DESCRIPTION ARGS...: argument checks, then
# `vop-qual SUITE --env FILE --authorized-test-environment [...]`.
vop_qual_run() {
  local suite="$1" desc="$2" authorized=0 env="" only="" extra=() qual rc
  shift 2
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -h|--help) vop_qual_usage "${VOP_SCRIPT_NAME:-$suite}" "$desc"; exit 0 ;;
      --authorized-test-environment) authorized=1 ;;
      --env)
        [[ $# -ge 2 && -n "$2" ]] || vop_die "$VOP_EX_USAGE" "--env needs a file"
        env="$2"; shift ;;
      --only)
        [[ $# -ge 2 && "$2" =~ ^[A-Za-z0-9_-]+(,[A-Za-z0-9_-]+)*$ ]] \
          || vop_die "$VOP_EX_USAGE" "--only needs a comma-separated list of test ids"
        only="$2"; shift ;;
      --) shift; extra=("$@"); break ;;
      *) vop_die "$VOP_EX_USAGE" "unknown argument: $1 (see --help)" ;;
    esac
    shift
  done
  if [[ $authorized -ne 1 ]]; then
    vop_die "$VOP_EX_NOPERM" "refusing to run the $suite suite: --authorized-test-environment was not given. Qualification runs only against an explicitly authorized controlled test environment."
  fi
  [[ -n "$env" ]] || vop_die "$VOP_EX_CONFIG" "refusing to run: no --env FILE declaring the controlled test environment"
  [[ -f "$env" && -r "$env" ]] || vop_die "$VOP_EX_CONFIG" "refusing to run: environment file $env is not a readable file"
  if ! grep -Eq "^[[:space:]]*${VOP_QUAL_AUTH_KEY}[[:space:]]*=[[:space:]]*true[[:space:]]*(#.*)?$" "$env"; then
    vop_die "$VOP_EX_CONFIG" "refusing to run: $env does not declare '${VOP_QUAL_AUTH_KEY} = true'"
  fi
  env="$(cd -- "$(dirname -- "$env")" && pwd -P)/$(basename -- "$env")"
  qual="$(vop_find_qual)" || vop_die "$VOP_EX_UNAVAILABLE" "vop-qual not found (dist/current/bin/vop-qual); run ./build.sh"
  local args=("$suite" --env "$env" --authorized-test-environment)
  [[ -n "$only" ]] && args+=(--only "$only")
  set +e
  "$qual" "${args[@]}" "${extra[@]}"
  rc=$?
  set -e
  rc="$(vop_map_status "$rc")"
  [[ "$rc" -eq 0 ]] || vop_say "$suite suite did not pass (exit $rc); see the evidence directory reported above"
  exit "$rc"
}
