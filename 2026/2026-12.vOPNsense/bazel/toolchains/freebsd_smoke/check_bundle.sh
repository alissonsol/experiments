#!/usr/bin/env bash
# Requirements: DEV-005, IMG-003
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 4294f247-fe4d-4ee3-83f3-7322f4434134
# Test: a guest bundle unpacks, carries BUNDLE_INFO with the FreeBSD ABI, and
# its SHA256SUMS manifest verifies every file.
set -euo pipefail
bundle="$1"
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
zstd -dc < "$bundle" | tar -xf - -C "$work"
top="$(find "$work" -mindepth 1 -maxdepth 1 -type d -name 'vop-guest-*' | head -n1)"
[[ -n "$top" ]] || { echo "no vop-guest-* directory in $bundle" >&2; exit 1; }
grep -q '^FREEBSD_MAJOR=[0-9][0-9]*$' "$top/BUNDLE_INFO" || { echo "BUNDLE_INFO lacks FREEBSD_MAJOR" >&2; exit 1; }
[[ -n "$(find "$top/bin" -type f -perm -u+x)" ]] || { echo "no executable in bin/" >&2; exit 1; }
( cd "$top" && sha256sum --quiet -c SHA256SUMS )
echo "OK: $(basename -- "$bundle") verified"
