#!/usr/bin/env bash
# Requirements: QUAL-001, PRE-003, VM-001, NET-009, FG-01, FG-03, FG-04, FG-06, FG-08
# Live OPNsense VM pre-validation of the guest side (design 11.2 steps 1-4,
# docs/qualification.md "Live VM pre-validation"):
#   1. cross-builds vop-guestd and vop-icapd for x86_64-unknown-freebsd and
#      assembles the guest bundle with bazel/rules/guest_bundle.sh (as build.sh);
#   2. renders the domain and networks with vop_virt (vop-live-vm render),
#      adapted to isolated vop-qa-* networks, and boots a copy of the verified
#      OPNsense nano image;
#   3. drives the real serial console with the vop_opnsense bootstrap automaton
#      (first boot, management IP, bundle upload, guestd with vop_certs mTLS);
#   4. calls vop-guestd over mTLS (health, read-only endpoints, config export,
#      idempotent config apply) and runs the read-only FG checks
#      (fg-checks.txt) on the console;
#   5. tears everything down (also on failure) and verifies no vop-qa-*
#      domain, network or pool is left.
#
# Safety (operator rules): libvirt qemu:///system as the current user (group
# libvirt), never sudo; only isolated networks without <forward> and without a
# physical NIC; the 'default' network and all other libvirt objects are never
# touched; the guest has no Internet access. Evidence (no secrets) is kept in
# $VOP_QA_STATE_DIR/evidence; secrets are deleted by the teardown.
#
# Usage: run.sh [--keep]   --keep leaves the VM and networks in place, also on
#                          failure, for manual inspection (run teardown.sh afterwards).
# Environment: VOP_QA_IMAGE (default ~/.cache/vopnsense-dev/OPNsense-26.7-nano-amd64.img),
#              VOP_FREEBSD_SYSROOT (default ~/.cache/vopnsense-dev/freebsd15-sysroot),
#              VOP_QA_CONSOLE_PORT (default 47555), VOP_QA_TIMEOUT (seconds, default 900),
#              VOP_QA_RULES (initial firewall rules: product = the controller's
#              provision::initial_document, the default; base or empty are
#              diagnostic overrides only),
#              CARGO_TARGET_DIR (default ~/.cache/vopnsense-dev/targets/vmprep).
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd -- "$here/../../.." && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
. "$here/common.sh"

keep=0
[[ "${1:-}" == "--keep" ]] && keep=1

dev_cache="${XDG_CACHE_HOME:-$HOME/.cache}/vopnsense-dev"
image="${VOP_QA_IMAGE:-$dev_cache/OPNsense-26.7-nano-amd64.img}"
export VOP_FREEBSD_SYSROOT="${VOP_FREEBSD_SYSROOT:-$dev_cache/freebsd15-sysroot}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$dev_cache/targets/vmprep}"
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
console_port="${VOP_QA_CONSOLE_PORT:-47555}"
timeout_s="${VOP_QA_TIMEOUT:-900}"
rules="${VOP_QA_RULES:-product}"
work="$QA_STATE_DIR/work"
evidence="$QA_STATE_DIR/evidence"
freebsd_target="x86_64-unknown-freebsd"

cleanup() {
  local rc=$?
  if [[ $keep -eq 1 ]]; then
    qa_log "--keep: VM left as is (exit status $rc); console on 127.0.0.1:$console_port; run teardown.sh when done"
    return
  fi
  qa_log "tearing down (exit status $rc)"
  "$here/teardown.sh" --keep-state || rc=1
  exit "$rc"
}

bzl_value() { sed -n "s/^$1 = \"\(.*\)\"$/\1/p" "$root/bazel/dependencies/versions.bzl" | sed -n 1p; }

preflight() {
  if ! command -v virsh >/dev/null || ! command -v qemu-img >/dev/null; then qa_log "virsh and qemu-img are required"; exit 69; fi
  [[ -f "$image" ]] || { qa_log "verified nano image not found: $image"; exit 66; }
  [[ -f "$VOP_FREEBSD_SYSROOT/usr/lib/crt1.o" ]] || { qa_log "FreeBSD sysroot not found: $VOP_FREEBSD_SYSROOT"; exit 66; }
  "${VIRSH[@]}" uri >/dev/null || { qa_log "qemu:///system is not reachable as $(id -un)"; exit 69; }
  # A previous run that was killed hard (or --keep): clean it first.
  "$here/teardown.sh" --keep-state >/dev/null || { qa_log "leftovers of an earlier run could not be removed"; exit 1; }
  if ss -ltn "( sport = :$console_port )" | grep -q LISTEN; then
    qa_log "console port $console_port is in use"; exit 69
  fi
  install -d -m 0700 "$QA_STATE_DIR" "$work"
  install -d -m 0755 "$evidence"
}

build_guest() {
  local version major release bindir pkg=()
  qa_log "cross-building vop-guestd and vop-icapd for $freebsd_target"
  (cd "$root" && cargo build --locked --release --target "$freebsd_target" -p vop-guestd -p vop-icapd) >"$evidence/guest-build.log" 2>&1
  version="$(sed -n '/^\[workspace.package\]/,/^\[/{s/^version *= *"\(.*\)"/\1/p}' "$root/Cargo.toml" | sed -n 1p)"
  major="$(bzl_value FREEBSD_MAJOR)"
  release="$(bzl_value FREEBSD_RELEASE)"
  bindir="$CARGO_TARGET_DIR/$freebsd_target/release"
  bundle="$work/vop-guest-${version}-freebsd${major}-amd64.tar.zst"
  mapfile -d '' pkg < <(find "$root/packaging/opnsense" -type f ! -name README.md ! -name BUILD.bazel -print0 | LC_ALL=C sort -z)
  bash "$root/bazel/rules/guest_bundle.sh" "$bundle" "$version" "$release" "$major" -- \
    "$bindir/vop-guestd" "$bindir/vop-icapd" -- "${pkg[@]}"
  printf 'bundle %s sha256 %s (FreeBSD %s)\n' "$(basename -- "$bundle")" "$(sha256sum -- "$bundle" | cut -d' ' -f1)" "$release" | tee "$evidence/bundle.txt" >&2
}

build_driver() {
  local d="$here/driver"
  qa_log "building the vop-live-vm driver"
  # Standalone workspace: seed its lock file from the product lock so it
  # resolves exactly the locked versions, offline.
  [[ -f "$d/Cargo.lock" ]] || cp -- "$root/Cargo.lock" "$d/Cargo.lock"
  (cd "$d" && cargo build --offline --quiet) >"$evidence/driver-build.log" 2>&1
  driver="$CARGO_TARGET_DIR/debug/vop-live-vm"
}

create_pool_and_disk() {
  local qcow="$work/system.qcow2" size
  qa_log "creating pool $QA_POOL and volume $QA_VOLUME from $(basename -- "$image")"
  sha256sum -- "$image" | cut -d' ' -f1 > "$evidence/image.sha256"
  qemu-img convert -f raw -O qcow2 "$image" "$qcow"
  size="$(stat -c %s -- "$qcow")"
  "${VIRSH[@]}" pool-define-as "$QA_POOL" dir --target "$QA_POOL_DIR" >/dev/null
  "${VIRSH[@]}" pool-build "$QA_POOL" >/dev/null
  "${VIRSH[@]}" pool-start "$QA_POOL" >/dev/null
  "${VIRSH[@]}" vol-create-as "$QA_POOL" "$QA_VOLUME" "$size" --format qcow2 >/dev/null
  "${VIRSH[@]}" vol-upload "$QA_VOLUME" "$qcow" --pool "$QA_POOL"
  rm -f -- "$qcow"
}

define_networks_and_domain() {
  local net file xml
  "$driver" render --state "$QA_STATE_DIR" --console-port "$console_port" \
    --volume "$QA_POOL_DIR/$QA_VOLUME" --nvram "$QA_NVRAM"
  for net in mgmt wan lan; do
    file="$work/net-$net.xml"
    if grep -q '<forward' "$file"; then qa_log "refusing non-isolated network $file"; exit 1; fi
    "${VIRSH[@]}" net-define "$file" >/dev/null
    "${VIRSH[@]}" net-start "vop-qa-$net" >/dev/null
    xml="$("${VIRSH[@]}" net-dumpxml "vop-qa-$net")"
    if grep -q '<forward' <<<"$xml"; then qa_log "libvirt added a forward mode to vop-qa-$net"; exit 1; fi
  done
  cp -- "$work"/net-*.xml "$work/domain.xml" "$evidence/"
  qa_log "defining and starting $QA_DOMAIN"
  "${VIRSH[@]}" define "$work/domain.xml" >/dev/null
  "${VIRSH[@]}" start "$QA_DOMAIN" >/dev/null
  "${VIRSH[@]}" dominfo "$QA_DOMAIN" > "$evidence/dominfo.txt"
}

provision_and_check() {
  qa_log "provisioning over the serial console (this takes several minutes)"
  "$driver" provision --state "$QA_STATE_DIR" --console "127.0.0.1:$console_port" \
    --bundle "$bundle" --timeout "$timeout_s" --rules "$rules" 2>&1 | tee "$evidence/provision.log"
  # Required endpoints must succeed; plugin-dependent ones must succeed or
  # answer 503. A failure fails the run (after the FG console evidence).
  qa_log "guestd endpoint checks"
  local check_rc=0
  "$driver" check --state "$QA_STATE_DIR" 2>&1 | tee "$evidence/check.log" || check_rc=$?
  # Informational only: the FG console checks never fail the run.
  qa_log "console FG checks"
  "$driver" console --state "$QA_STATE_DIR" --console "127.0.0.1:$console_port" \
    --commands "$here/fg-checks.txt" 2>&1 | tee "$evidence/console.log" || true
  if [[ $check_rc -ne 0 ]]; then qa_log "guestd endpoint checks failed (see $evidence/check.log)"; exit "$check_rc"; fi
}

bundle=""
driver=""
preflight
trap cleanup EXIT
build_guest
build_driver
create_pool_and_disk
define_networks_and_domain
provision_and_check
qa_log "done; evidence in $evidence"
