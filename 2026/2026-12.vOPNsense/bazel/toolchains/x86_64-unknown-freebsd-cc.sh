#!/usr/bin/env bash
# Requirements: DEV-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 425a533e-4961-436d-99bd-cdb36286cab0
# C compiler and linker driver for the FreeBSD guest target (vop-guestd, vop-icapd).
#
# Used by Cargo (.cargo/config.toml: linker and CC_x86_64_unknown_freebsd) so that
# `cargo build --target x86_64-unknown-freebsd` cross-compiles Rust *and* bundled C
# code (rusqlite/libsqlite3-sys, ring) against the official FreeBSD base.txz sysroot,
# linking with lld. The sysroot is the extracted base.txz (lib/, usr/include, usr/lib)
# whose path is given by VOP_FREEBSD_SYSROOT; build.sh fetches and verifies it.
set -euo pipefail

if [[ -z "${VOP_FREEBSD_SYSROOT:-}" ]]; then
  printf '%s\n' 'x86_64-unknown-freebsd-cc: VOP_FREEBSD_SYSROOT is not set.' \
    "Point it at an extracted FreeBSD base.txz (build.sh prepares one under ${XDG_CACHE_HOME:-$HOME/.cache}/vopnsense/)." >&2
  exit 69
fi
if [[ ! -f "$VOP_FREEBSD_SYSROOT/usr/lib/crt1.o" ]]; then
  printf 'x86_64-unknown-freebsd-cc: %s does not look like a FreeBSD sysroot (usr/lib/crt1.o missing).\n' \
    "$VOP_FREEBSD_SYSROOT" >&2
  exit 69
fi

# Guest major version: VOP_FREEBSD_MAJOR (exported by build.sh), else the
# pinned record bazel/dependencies/versions.bzl next to this script, so clang
# always targets the same FreeBSD major as the sysroot (FG-08).
major="${VOP_FREEBSD_MAJOR:-}"
if [[ -z "$major" ]]; then
  versions="$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/../dependencies/versions.bzl"
  major="$(sed -n 's/^FREEBSD_MAJOR = "\([0-9][0-9]*\)"$/\1/p' "$versions" 2>/dev/null | sed -n 1p)"
fi
if [[ ! "$major" =~ ^[0-9]+$ ]]; then
  printf '%s\n' 'x86_64-unknown-freebsd-cc: cannot determine the FreeBSD major version (set VOP_FREEBSD_MAJOR).' >&2
  exit 69
fi
clang_bin="${VOP_CLANG:-clang}"

exec "$clang_bin" \
  "--target=x86_64-unknown-freebsd${major}" \
  "--sysroot=${VOP_FREEBSD_SYSROOT}" \
  -fuse-ld=lld \
  "$@"
