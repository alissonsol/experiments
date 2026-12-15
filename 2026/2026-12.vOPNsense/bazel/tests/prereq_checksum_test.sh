#!/usr/bin/env bash
# Requirements: DEV-005, APP-002
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42694484-c10c-44ed-8911-8166552f1e87
# Proves that scripts/bootstrap/install-build-prerequisites.sh installs nothing
# when a download fails checksum verification, even when the installer runs in
# the `install_x || return 69` context main() uses (where bash disables
# errexit). Hermetic: HOME is a temporary directory, downloads are file://
# fixtures, PATH holds only system directories, nothing outside the temporary
# directory is touched.
#
#   prereq_checksum_test.sh [PATH/TO/install-build-prerequisites.sh]
set -euo pipefail

script="${1:-scripts/bootstrap/install-build-prerequisites.sh}"
[[ -f "$script" ]] || { printf 'prerequisite script not found: %s\n' "$script" >&2; exit 2; }
script="$(cd -- "$(dirname -- "$script")" && pwd -P)/$(basename -- "$script")"

work="$(mktemp -d "${TEST_TMPDIR:-${TMPDIR:-/tmp}}/prereq.XXXXXX")"
trap 'rm -rf -- "$work"' EXIT

failures=0
pass() { printf 'PASS  %s\n' "$*"; }
fail() { printf 'FAIL  %s\n' "$*" >&2; failures=$((failures + 1)); }

fixtures="$work/fixtures"
mkdir -p "$fixtures/rustup" "$fixtures/node/v99.0.0" "$fixtures/bazelisk"

# rustup-init that would leave a marker if it were ever executed.
cat > "$fixtures/rustup/rustup-init" <<'EOS'
#!/bin/sh
: > "$HOME/RUSTUP_INIT_RAN"
exit 0
EOS
printf '%s  rustup-init\n' "$(printf '0%.0s' {1..64})" > "$fixtures/rustup/rustup-init.sha256"
mkdir -p "$fixtures/rustup-good"
cp "$fixtures/rustup/rustup-init" "$fixtures/rustup-good/rustup-init"
(cd "$fixtures/rustup-good" && sha256sum rustup-init > rustup-init.sha256)

# Bazelisk binary whose content does not match the pinned checksum.
printf '#!/bin/sh\necho fake bazelisk\n' > "$fixtures/bazelisk/bazelisk-linux-amd64"

# Node.js LTS release with a tarball and a wrong SHASUMS256 entry.
printf '[{"version":"v99.0.0","date":"2026-01-01","lts":"Test"}]\n' > "$fixtures/node/index.json"
mkdir -p "$work/nodesrc/node-v99.0.0-linux-x64/bin"
printf '#!/bin/sh\necho v99.0.0\n' > "$work/nodesrc/node-v99.0.0-linux-x64/bin/node"
tar -cJf "$fixtures/node/v99.0.0/node-v99.0.0-linux-x64.tar.xz" -C "$work/nodesrc" node-v99.0.0-linux-x64
printf '%s  node-v99.0.0-linux-x64.tar.xz\n' "$(printf 'f%.0s' {1..64})" > "$fixtures/node/v99.0.0/SHASUMS256.txt"

# A PATH with every system tool except Node.js and its package managers, so the
# Node.js case downloads even on hosts that have a system node in /usr/bin.
sysbin="$work/sysbin"
mkdir -p "$sysbin"
for d in /usr/bin /bin; do
  for f in "$d"/*; do
    n="${f##*/}"
    case "$n" in node|nodejs|npm|npx|pnpm|corepack) continue ;; esac
    [[ -e "$sysbin/$n" ]] || ln -s "$f" "$sysbin/$n"
  done
done

# run_installer NAME HOME RUSTUP_DIR: source the script in a clean subshell and
# call the installer exactly as main() does (left side of `||`).
run_installer() {
  local fn="$1" home="$2" rustup_dir="$3"
  mkdir -p "$home"
  # shellcheck disable=SC2016  # expanded by the inner bash
  env -i HOME="$home" PATH="$sysbin" LC_ALL=C \
    VOP_PREREQ_BAZELISK_URL="file://$fixtures/bazelisk/bazelisk-linux-amd64" \
    VOP_PREREQ_RUSTUP_BASE_URL="file://$fixtures/$rustup_dir" \
    VOP_PREREQ_NODE_DIST_URL="file://$fixtures/node" \
    bash -c 'set -euo pipefail; source "$1"; rc=0; "$2" || rc=$?; exit "$rc"' _ "$script" "$fn"
}

# 1. Bazelisk with a wrong checksum: exit 69, nothing installed.
home="$work/home-bazelisk"
rc=0; run_installer install_bazelisk "$home" rustup >/dev/null 2>"$work/err" || rc=$?
if [[ $rc -eq 69 && ! -e "$home/.local/bin/bazelisk" && ! -e "$home/.local/bin/bazel" ]] \
    && grep -q 'checksum mismatch' "$work/err"; then
  pass 'bazelisk: checksum mismatch stops the install'
else
  fail "bazelisk: rc=$rc, installed=$(find "$home/.local/bin" -mindepth 1 -printf '%f ' 2>/dev/null)"
fi

# 2. rustup-init with a wrong checksum: exit 69, never executed.
home="$work/home-rust"
rc=0; run_installer install_rust "$home" rustup >/dev/null 2>"$work/err" || rc=$?
if [[ $rc -eq 69 && ! -e "$home/RUSTUP_INIT_RAN" ]] && grep -q 'checksum mismatch' "$work/err"; then
  pass 'rustup-init: checksum mismatch prevents execution'
else
  fail "rustup-init: rc=$rc, ran=$([[ -e "$home/RUSTUP_INIT_RAN" ]] && echo yes || echo no)"
fi

# 3. Positive control: with the correct checksum rustup-init does run (the
#    later toolchain step fails without a real rustup, hence rc 69).
home="$work/home-rust-good"
rc=0; run_installer install_rust "$home" rustup-good >/dev/null 2>&1 || rc=$?
if [[ -e "$home/RUSTUP_INIT_RAN" ]]; then
  pass 'rustup-init: a verified download is executed (control)'
else
  fail "rustup-init control: verified rustup-init did not run (rc=$rc)"
fi

# 4. Node.js tarball with a wrong checksum: exit 69, nothing unpacked or linked.
home="$work/home-node"
rc=0; run_installer install_node "$home" rustup >/dev/null 2>"$work/err" || rc=$?
if [[ $rc -eq 69 && ! -e "$home/.local/node" && ! -e "$home/.local/node.new" && ! -e "$home/.local/bin/node" ]] \
    && grep -q 'checksum mismatch' "$work/err"; then
  pass 'node: checksum mismatch stops the install'
else
  fail "node: rc=$rc, entries=$(find "$home/.local" -mindepth 1 -maxdepth 1 -printf '%f ' 2>/dev/null)"
fi

# 5. Non-https URLs are refused.
rc=0
# shellcheck disable=SC2016  # expanded by the inner bash
env -i HOME="$work/home-http" PATH=/usr/bin:/bin bash -c \
  'source "$1"; download "http://example.invalid/x" "$2/x"' _ "$script" "$work" 2>/dev/null || rc=$?
if [[ $rc -ne 0 && ! -e "$work/x" ]]; then
  pass 'download: plain http is refused'
else
  fail 'download: plain http was accepted'
fi

if [[ $failures -ne 0 ]]; then
  printf '%d check(s) failed\n' "$failures" >&2
  exit 1
fi
printf 'all prerequisite checksum checks passed\n'
