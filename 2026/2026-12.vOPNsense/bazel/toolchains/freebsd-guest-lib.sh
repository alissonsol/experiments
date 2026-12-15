# shellcheck shell=bash
# Requirements: DEV-005, FG-08
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42a42154-6e6f-4fbb-943c-986809bf644f
# Shell helpers for Cargo builds of the FreeBSD guest binaries (vop-guestd,
# vop-icapd), sourced by build.sh and scripts/dev/live-vm/run.sh.
#
# Cargo does not track VOP_FREEBSD_SYSROOT: it is read only by the linker/CC
# wrapper (x86_64-unknown-freebsd-cc.sh), so after a sysroot re-pin an existing
# target directory would keep binaries linked against the previous release.
# vop_fbsd_target_sync therefore keys the target triple's output directory on
# the sysroot identity (stamp file) and removes it when the identity changes;
# vop_fbsd_check_binaries verifies afterwards that every binary carries the
# FreeBSD NT_VERSION ABI note (osreldate) of the pinned release.
# Bazel needs neither: its sysroot repository is keyed on the pinned SHA-256.

VOP_FBSD_TRIPLE="x86_64-unknown-freebsd"
VOP_FBSD_STAMP=".vop-sysroot"

# vop_fbsd_expected_osreldate RELEASE: the __FreeBSD_version of a release
# name such as 15.1-RELEASE (major * 100000 + minor * 1000 = 1501000).
vop_fbsd_expected_osreldate() {
  local rel="$1"
  if [[ ! "$rel" =~ ^([0-9]+)\.([0-9]+)-RELEASE$ ]]; then
    printf 'unsupported FreeBSD release name: %s\n' "$rel" >&2
    return 1
  fi
  printf '%d\n' "$((10#${BASH_REMATCH[1]} * 100000 + 10#${BASH_REMATCH[2]} * 1000))"
}

# vop_fbsd_sysroot_identity RELEASE PINNED_SHA SYSROOT: one line naming the
# sysroot a FreeBSD build links against (pinned release and base.txz SHA-256,
# the sysroot path, the SHA-256 recorded at extraction and its
# __FreeBSD_version).
vop_fbsd_sysroot_identity() {
  local rel="$1" sha="$2" sysroot="$3" path extracted="-" version="-"
  path="$(cd -- "$sysroot" 2>/dev/null && pwd -P)" || path="$sysroot"
  [[ -f "$sysroot/.sha256" ]] && extracted="$(tr -d '[:space:]' < "$sysroot/.sha256")"
  if [[ -f "$sysroot/usr/include/sys/param.h" ]]; then
    version="$(awk '/^#define[[:space:]]+__FreeBSD_version/ { print $3; exit }' "$sysroot/usr/include/sys/param.h")"
    [[ -n "$version" ]] || version="-"
  fi
  printf 'release=%s pinned_sha256=%s sysroot=%s extracted_sha256=%s freebsd_version=%s\n' \
    "$rel" "$sha" "$path" "$extracted" "$version"
}

# vop_fbsd_target_sync TARGET_DIR IDENTITY: makes TARGET_DIR/<triple> belong
# to the sysroot IDENTITY. If the directory was built for another (or an
# unknown) sysroot, it is removed so that Cargo rebuilds every FreeBSD
# artifact; the stamp is then (re)written. Host artifacts are kept.
vop_fbsd_target_sync() {
  local dir="$1/$VOP_FBSD_TRIPLE" identity="$2"
  if [[ -d "$dir" ]] && [[ ! -f "$dir/$VOP_FBSD_STAMP" || "$(cat -- "$dir/$VOP_FBSD_STAMP")" != "$identity" ]]; then
    printf 'FreeBSD sysroot changed (or unknown) for %s; removing its outputs\n' "$dir" >&2
    rm -rf -- "$dir"
  fi
  mkdir -p -- "$dir"
  printf '%s\n' "$identity" > "$dir/$VOP_FBSD_STAMP"
}

# vop_fbsd_osreldate BIN: the osreldate in BIN's FreeBSD NT_VERSION note
# (decimal), from `readelf -n`. Fails if BIN has no such note.
vop_fbsd_osreldate() {
  local out bytes b0 b1 b2 b3 x
  out="$(LC_ALL=C readelf -n -- "$1" 2>/dev/null)" || return 1
  bytes="$(awk '
    /^[[:space:]]*FreeBSD[[:space:]]/ && /NT_VERSION/ { want = 1; next }
    want && /description data:/ {
      sub(/.*description data:[[:space:]]*/, "")
      print
      exit
    }
  ' <<< "$out")"
  read -r b0 b1 b2 b3 _ <<< "$bytes"
  for x in "$b0" "$b1" "$b2" "$b3"; do
    [[ "$x" =~ ^[0-9a-fA-F]{2}$ ]] || return 1
  done
  # Little-endian 32-bit value (x86_64).
  printf '%d\n' "$((16#$b3 << 24 | 16#$b2 << 16 | 16#$b1 << 8 | 16#$b0))"
}

# vop_fbsd_check_binaries EXPECTED BIN...: every BIN must carry the FreeBSD
# ABI note EXPECTED (the pinned release's osreldate). Prints one line per
# binary; returns 1 if any is missing, unreadable or built for another release.
vop_fbsd_check_binaries() {
  local expected="$1" bin got rc=0
  shift
  if ! command -v readelf >/dev/null; then
    printf 'readelf (binutils) is required to verify the FreeBSD ABI note\n' >&2
    return 1
  fi
  for bin in "$@"; do
    if ! got="$(vop_fbsd_osreldate "$bin")"; then
      printf '%s: no FreeBSD NT_VERSION note\n' "$bin" >&2
      rc=1
    elif [[ "$got" != "$expected" ]]; then
      printf '%s: FreeBSD ABI note %s, expected %s (linked against another sysroot)\n' "$bin" "$got" "$expected" >&2
      rc=1
    else
      printf '%s: FreeBSD ABI note %s\n' "$bin" "$got" >&2
    fi
  done
  return "$rc"
}
