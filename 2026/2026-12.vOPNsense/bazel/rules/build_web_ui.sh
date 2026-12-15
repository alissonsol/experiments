#!/usr/bin/env bash
# Requirements: DEV-005, DEV-006, GUI-001, GUI-002
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 420857f0-dfde-4dce-8790-b943a7e3cdee
# Genrule action for the GUI frontend bundles:
#   //ui/web:dist                (browser GUI, ui/web)
#   //ui/native:frontend_dist    (native shell entry, ui/native)
#
#   build_web_ui.sh OUT.tar PACKAGE_DIR [--frozen]
#
# Runs the pnpm workspace build of PACKAGE_DIR (TypeScript + esbuild, design
# D03) in the source tree and packs PACKAGE_DIR/dist into OUT.tar. Local
# (unsandboxed) by design: it needs the host Node/pnpm toolchain and the pnpm
# store. --frozen (build.sh --locked, via --config=locked) requires an existing
# pnpm-lock.yaml and never writes it.
set -euo pipefail

die() { local code="$1"; shift; printf '%s: %s\n' "${LABEL:-build_web_ui}" "$*" >&2; exit "$code"; }

[[ $# -ge 2 && $# -le 3 ]] || die 64 'usage: build_web_ui.sh OUT.tar PACKAGE_DIR [--frozen]'
out="$1"
pkg="$2"
frozen=0
if [[ $# -eq 3 ]]; then
  [[ "$3" == --frozen ]] || die 64 "unknown option $3"
  frozen=1
fi
LABEL="//${pkg}"
case "$out" in /*) ;; *) out="$PWD/$out" ;; esac

# The Bazel action environment is fixed (--incompatible_strict_action_env:
# PATH=/usr/local/bin:/usr/bin:/bin, HOME unset), while the prerequisite script
# installs Node.js and pnpm in user scope. Find them there.
home="${HOME:-}"
if [[ -z "$home" ]]; then
  home="$(getent passwd "$(id -u)" | cut -d: -f6)"
fi
[[ -n "$home" ]] || die 69 'cannot determine the home directory of the build user'
export HOME="$home"
export PATH="${home}/.local/bin:${home}/.local/node/bin:${PATH}"

# The script lives in <root>/bazel/rules/; the execroot symlinks to the source tree.
root="$(cd -- "$(dirname -- "$(readlink -f -- "${BASH_SOURCE[0]}")")/../.." && pwd -P)"

[[ -f "$root/$pkg/package.json" ]] \
  || die 1 "$root/$pkg/package.json not found; this frontend is not implemented yet."
command -v node >/dev/null 2>&1 \
  || die 69 'node not found (run scripts/bootstrap/install-build-prerequisites.sh --install).'
command -v pnpm >/dev/null 2>&1 \
  || die 69 'pnpm not found (run scripts/bootstrap/install-build-prerequisites.sh --install).'

cd -- "$root"
if [[ $frozen -eq 1 ]]; then
  [[ -f pnpm-lock.yaml ]] || die 75 'pnpm-lock.yaml is missing in --locked mode (run build.sh in resolve mode first).'
  pnpm install --frozen-lockfile >&2
elif [[ -f pnpm-lock.yaml ]]; then
  pnpm install --frozen-lockfile >&2
else
  pnpm install >&2
fi
pnpm -C "$pkg" run build >&2

[[ -f "$pkg/dist/index.html" ]] \
  || die 1 "$pkg/dist/index.html was not produced by \"pnpm -C $pkg run build\"."
tar --sort=name --mtime='@0' --owner=0 --group=0 --numeric-owner -C "$pkg/dist" -cf "$out" .
