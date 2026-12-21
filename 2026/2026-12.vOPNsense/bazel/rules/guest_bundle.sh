#!/usr/bin/env bash
# Requirements: DEV-005, IMG-003
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42bb5d5b-273d-43d3-bf4a-c7701467e153
# Action script for guest_bundle (bazel/rules/guest_bundle.bzl): assembles the
# OPNsense guest bundle (FreeBSD binaries, rc.d scripts, templates, FreeBSD ABI
# record and a SHA-256 manifest) into a deterministic .tar.zst.
#
# Usage: guest_bundle.sh OUT VERSION FREEBSD_RELEASE FREEBSD_MAJOR -- BIN... -- PACKAGING_FILE...
set -euo pipefail
# First boot extracts the archive as root. Keep the installed agent path
# and its integrity manifest independent of the build user's group mask.
umask 022

out="$1" version="$2" release="$3" major="$4"
shift 4
[[ "${1:-}" == "--" ]] || { echo "guest_bundle.sh: expected -- before binaries" >&2; exit 2; }
shift
bins=()
while [[ $# -gt 0 && "$1" != "--" ]]; do bins+=("$1"); shift; done
[[ "${1:-}" == "--" ]] && shift
pkg_files=("$@")

stage="$(mktemp -d)"
trap 'rm -rf -- "$stage"' EXIT
root="$stage/vop-guest-${version}"
mkdir -p "$root/bin" "$root/rc.d" "$root/templates"

for b in "${bins[@]}"; do
  name="$(basename -- "$b")"
  name="${name%_freebsd}"
  install -m 0755 "$b" "$root/bin/$name"
done

for f in "${pkg_files[@]}"; do
  case "$f" in
    */packaging/opnsense/rc.d/*|packaging/opnsense/rc.d/*)
      install -m 0755 "$f" "$root/rc.d/$(basename -- "$f")" ;;
    */packaging/opnsense/*|packaging/opnsense/*)
      rel="${f#*packaging/opnsense/}"
      [[ "$rel" == "README.md" ]] && continue
      mkdir -p "$root/templates/$(dirname -- "$rel")"
      install -m 0644 "$f" "$root/templates/$rel" ;;
    *) ;;
  esac
done

# FG-08: the bundle records the FreeBSD ABI it was built for; vop-guestd
# refuses to start on a mismatch.
printf 'FREEBSD_RELEASE=%s\nFREEBSD_MAJOR=%s\nARCH=amd64\nVOP_VERSION=%s\n' \
  "$release" "$major" "$version" > "$root/BUNDLE_INFO"

( cd "$root" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 sha256sum > "$stage/SHA256SUMS" )
mv -- "$stage/SHA256SUMS" "$root/SHA256SUMS"

tar --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner \
  -C "$stage" -cf - "vop-guest-${version}" | zstd -q -19 -T1 -o "$out" -f
