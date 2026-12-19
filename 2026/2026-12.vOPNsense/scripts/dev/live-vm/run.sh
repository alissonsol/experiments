#!/usr/bin/env bash
# Requirements: QUAL-001, PRE-003, VM-001, NET-009, FG-01, FG-03, FG-04, FG-06, FG-08
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42c89dd9-cd68-4d4e-b529-365068a347e9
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
# With VOP_QA_MODE=activate (the default) steps 3-4 are the controller-driven
# activation instead (docs/qualification.md "Live controller activation"):
#   3a. vop-live-vm activate: the vopnsensed library provisions the guest
#       (offline plugin package cache from pkg.opnsense.org, served by the
#       controller's package repository server on vop-qa-mgmt; console
#       bootstrap; plugins; inspection CA) and applies the full desired
#       configuration through the controller's ApplyPipeline;
#   4a. vop-live-vm verify: squid -k parse, c-icap/clamd/vop-icapd/Suricata,
#       EICAR blocked and a clean file passed through the proxy, pf tables,
#       guestd health (activation-checks.txt), then the FG console checks.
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
#              VOP_FREEBSD_SYSROOT (default: build.sh's verified extraction of the pinned
#              release, ~/.cache/vopnsense/freebsd-<FREEBSD_RELEASE>-amd64/sysroot),
#              VOP_QA_VCPUS (QA guest vCPUs, 1-16, default 4),
#              VOP_QA_CACHE_DISK (GiB, 1-256: attach a dedicated cache disk, as
#              resources.cache_disk does; default none),
#              VOP_QA_CONSOLE_PORT (default 47555), VOP_QA_TIMEOUT (seconds, default 900),
#              VOP_QA_RULES (initial firewall rules: product = the controller's
#              provision::initial_document, the default; base or empty are
#              diagnostic overrides only),
#              VOP_QA_MODE (activate = controller-driven activation, the default;
#              guest = the guest-only pre-validation),
#              VOP_QA_CONTENT (1 = install the real ClamAV databases and ET Open
#              rules cached by qa-content.sh on the guest during activation; the
#              cache is only checked here, never downloaded: run
#              `qa-content.sh fetch` once beforehand),
#              VOP_QA_CLIENT (1 = also start the LAN-side QA client VM, client.sh,
#              from the cached verified Ubuntu cloud image (`client-image.sh fetch`
#              once beforehand); the activation then enrolls it through the
#              controller and runs the transparent HTTP/HTTPS checks on it),
#              VOP_QA_CONTROLLER (host = the QA driver, i.e. the vopnsensed
#              library, runs on this host, the default; vm = it runs inside the
#              QA client VM, which then owns the management address 10.255.253.1
#              on a vop-qa-mgmt network without a host address. Needs
#              VOP_QA_CLIENT=1. For hosts whose firewall drops inbound
#              connections on the management bridge (for example ufw with its
#              default input policy): the guest fetches its bundle, the plugin
#              packages and the QA content from the controller, and the QA
#              harness never changes the host firewall. The package cache is
#              filled on the host first (`vop-live-vm preflight`), the console
#              reaches the VM through the host-initiated SSH session, and the
#              evidence is copied back),
#              CARGO_TARGET_DIR (default ~/.cache/vopnsense-dev/targets/vmprep).
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
root="$(cd -- "$here/../../.." && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
. "$here/common.sh"
# shellcheck source=SCRIPTDIR/../../../bazel/toolchains/freebsd-guest-lib.sh
. "$root/bazel/toolchains/freebsd-guest-lib.sh"

keep=0
[[ "${1:-}" == "--keep" ]] && keep=1

dev_cache="${XDG_CACHE_HOME:-$HOME/.cache}/vopnsense-dev"
image="${VOP_QA_IMAGE:-$dev_cache/OPNsense-26.7-nano-amd64.img}"
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$dev_cache/targets/vmprep}"
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:$PATH"
console_port="${VOP_QA_CONSOLE_PORT:-47555}"
cache_disk="${VOP_QA_CACHE_DISK:-}"
[[ -z "$cache_disk" || "$cache_disk" =~ ^[1-9][0-9]{0,2}$ ]] || { echo "VOP_QA_CACHE_DISK: whole GiB" >&2; exit 64; }
timeout_s="${VOP_QA_TIMEOUT:-900}"
rules="${VOP_QA_RULES:-product}"
mode="${VOP_QA_MODE:-activate}"
controller="${VOP_QA_CONTROLLER:-host}"
# Paths inside the QA client VM in controller-VM mode.
readonly VM_HOME="/home/ubuntu"
readonly VM_STATE="$VM_HOME/vop-qa"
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
# The sysroot must be the pinned guest release (FG-08), as build.sh extracts it.
export VOP_FREEBSD_SYSROOT="${VOP_FREEBSD_SYSROOT:-${XDG_CACHE_HOME:-$HOME/.cache}/vopnsense/freebsd-$(bzl_value FREEBSD_RELEASE)-amd64/sysroot}"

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
  # Evidence of an earlier run must not be mistaken for this one.
  rm -rf -- "$evidence"
  install -d -m 0755 "$evidence"
}

build_guest() {
  local version major release expected bindir pkg=()
  major="$(bzl_value FREEBSD_MAJOR)"
  release="$(bzl_value FREEBSD_RELEASE)"
  expected="$(vop_fbsd_expected_osreldate "$release")"
  # Cargo does not track VOP_FREEBSD_SYSROOT: drop FreeBSD outputs that were
  # linked against another sysroot (e.g. before a re-pin), as build.sh does.
  vop_fbsd_target_sync "$CARGO_TARGET_DIR" \
    "$(vop_fbsd_sysroot_identity "$release" "$(bzl_value FREEBSD_BASE_TXZ_SHA256)" "$VOP_FREEBSD_SYSROOT")"
  qa_log "cross-building vop-guestd and vop-icapd for $freebsd_target"
  (cd "$root" && cargo build --locked --release --target "$freebsd_target" -p vop-guestd -p vop-icapd) >"$evidence/guest-build.log" 2>&1
  version="$(sed -n '/^\[workspace.package\]/,/^\[/{s/^version *= *"\(.*\)"/\1/p}' "$root/Cargo.toml" | sed -n 1p)"
  bindir="$CARGO_TARGET_DIR/$freebsd_target/release"
  if ! vop_fbsd_check_binaries "$expected" "$bindir/vop-guestd" "$bindir/vop-icapd" 2>>"$evidence/guest-build.log"; then
    qa_log "guest binaries are not linked against FreeBSD $release (ABI note != $expected); see $evidence/guest-build.log"
    exit 70
  fi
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
  # The nano image is a 3 GB disk; the plugins, the core update and the
  # Squid cache filled it on the live run (squid -z failed silently). Grow
  # the virtual size to the approved system disk (sparse qcow2).
  qemu-img resize -q "$qcow" "${VOP_QA_SYSTEM_DISK:-40G}"
  size="$(stat -c %s -- "$qcow")"
  "${VIRSH[@]}" pool-define-as "$QA_POOL" dir --target "$QA_POOL_DIR" >/dev/null
  "${VIRSH[@]}" pool-build "$QA_POOL" >/dev/null
  "${VIRSH[@]}" pool-start "$QA_POOL" >/dev/null
  "${VIRSH[@]}" vol-create-as "$QA_POOL" "$QA_VOLUME" "$size" --format qcow2 >/dev/null
  "${VIRSH[@]}" vol-upload "$QA_VOLUME" "$qcow" --pool "$QA_POOL"
  if [[ -n "$cache_disk" ]]; then
    "${VIRSH[@]}" vol-create-as "$QA_POOL" "$QA_CACHE_VOLUME" "${cache_disk}G" --format raw --allocation 0 >/dev/null
  fi
  rm -f -- "$qcow"
}

# The QA guest sends IPv6 router advertisements on LAN (ULA prefix); the
# host must never configure itself from them. libvirt sets accept_ra=0 and
# autoconf=0 on its bridges (and disable_ipv6=1 without an IPv6 <ip>):
# refuse to continue otherwise (no host change is made here).
host_ipv6_isolated() { # bridge network
  local d="/proc/sys/net/ipv6/conf/$1"
  [[ -n "$1" ]] || { qa_log "$2 has no bridge"; exit 1; }
  [[ -d "$d" ]] || return 0 # IPv6 disabled on the host
  if [[ "$(cat "$d/disable_ipv6")" != 1 && ( "$(cat "$d/accept_ra")" != 0 || "$(cat "$d/autoconf")" != 0 ) ]]; then
    qa_log "bridge $1 of $2 would accept router advertisements on the host; refusing"
    exit 1
  fi
  printf '%s %s disable_ipv6=%s accept_ra=%s autoconf=%s\n' "$2" "$1" "$(cat "$d/disable_ipv6")" \
    "$(cat "$d/accept_ra")" "$(cat "$d/autoconf")" >>"$evidence/host-bridge-ipv6.txt"
}

define_networks_and_domain() {
  local net file xml
  "$driver" render --state "$QA_STATE_DIR" --console-port "$console_port" \
    --volume "$QA_POOL_DIR/$QA_VOLUME" --nvram "$QA_NVRAM" \
    --cache-volume "$QA_POOL_DIR/$QA_CACHE_VOLUME"
  if [[ "$controller" == vm ]]; then
    # The QA client VM owns the controller's management address: no host
    # address (and so no host firewall) on the management bridge.
    sed -i '/<ip /d' "$work/net-mgmt.xml"
  fi
  for net in mgmt wan lan; do
    file="$work/net-$net.xml"
    if grep -q '<forward' "$file"; then qa_log "refusing non-isolated network $file"; exit 1; fi
    "${VIRSH[@]}" net-define "$file" >/dev/null
    "${VIRSH[@]}" net-start "vop-qa-$net" >/dev/null
    xml="$("${VIRSH[@]}" net-dumpxml "vop-qa-$net")"
    if grep -q '<forward' <<<"$xml"; then qa_log "libvirt added a forward mode to vop-qa-$net"; exit 1; fi
    host_ipv6_isolated "$(sed -n "s/.*<bridge name='\([^']*\)'.*/\1/p" <<<"$xml" | sed -n 1p)" "vop-qa-$net"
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

# Controller-VM mode: stages the driver and its inputs in the QA client VM
# (stripped binary, the rendered domain facts, the host-filled package
# cache, the bundle, the client scripts, the QA content and the check lists).
stage_controller_vm() {
  local stage="$work/vm-stage"
  rm -rf -- "$stage"
  install -d -m 0700 "$stage/bin" "$stage/vop-qa/work" "$stage/vop-qa/evidence" "$stage/checks"
  objcopy --strip-debug -- "$driver" "$stage/bin/vop-live-vm"
  cp -- "$work/domain.xml" "$work/domain.uuid" "$stage/vop-qa/work/"
  cp -- "$evidence/image.sha256" "$stage/vop-qa/evidence/"
  cp -- "$bundle" "$stage/vop-qa/work/"
  cp -- "$here/activation-checks.txt" "$here/fg-checks.txt" "$stage/checks/"
  cp -a -- "$root/scripts/client" "$stage/client-scripts"
  # the QA client VM has no zstd: extract the cached catalogue here for the driver's signature check
  local site
  site=$(find "$QA_STATE_DIR/pkgcache" -name packagesite.pkg -print -quit)
  if [[ -n "$site" ]]; then
    install -d -m 0700 "$stage/vop-qa/work/catalogue-extracted"
    tar -xf "$site" -C "$stage/vop-qa/work/catalogue-extracted" \
      packagesite.yaml packagesite.yaml.pub packagesite.yaml.sig
  fi
  qa_log "staging the controller in the QA client VM"
  local waited=0
  until "$here/client.sh" exec true 2>/dev/null; do
    (( waited += 10 ))
    if (( waited > 900 )); then qa_log "the QA client VM is not reachable over vop-qa-ctl"; exit 1; fi
    sleep 10
  done
  "$here/client.sh" exec "cloud-init status --wait >/dev/null 2>&1; rm -rf $VM_STATE $VM_HOME/bin $VM_HOME/checks $VM_HOME/client-scripts $VM_HOME/qa-content" >/dev/null
  "$here/client.sh" put-tree "$stage" "$VM_HOME"
  "$here/client.sh" put-tree "$QA_STATE_DIR/pkgcache" "$VM_STATE/pkgcache"
  if [[ "${VOP_QA_CONTENT:-0}" == 1 ]]; then
    "$here/client.sh" put-tree "$("$here/qa-content.sh" path)" "$VM_HOME/qa-content"
  fi
  rm -rf -- "$stage"
}

# Runs one driver subcommand in the QA client VM (console forwarded).
vm_driver() {
  "$here/client.sh" controller env "VOP_QA_CACHE_DISK=$cache_disk" "$VM_HOME/bin/vop-live-vm" "$@"
}

activate_and_verify_vm() {
  local act_rc=0 ver_rc=0 content=()
  qa_log "filling the offline package cache on the host (official mirror)"
  "$driver" preflight --state "$QA_STATE_DIR" 2>&1 | tee "$evidence/preflight.log"
  qa_log "starting the LAN-side QA client VM (also the controller's management host)"
  "$here/client.sh" up 2>&1 | tee "$evidence/client-up.log"
  if [[ "${VOP_QA_CONTENT:-0}" == 1 ]]; then
    "$here/qa-content.sh" check > "$evidence/qa-content-manifest.txt"
    content=(--qa-content "$VM_HOME/qa-content")
  fi
  stage_controller_vm
  qa_log "controller-driven activation inside the QA client VM (this takes a while)"
  vm_driver activate --state "$VM_STATE" --console "127.0.0.1:$console_port" \
    --bundle "$VM_STATE/work/$(basename -- "$bundle")" --image "$image" --timeout "$timeout_s" \
    --skip-preflight 1 --client-scripts "$VM_HOME/client-scripts" \
    --client /opt/vop/client-local.sh "${content[@]}" 2>&1 | tee "$evidence/activate.log" || act_rc=$?
  if "$here/client.sh" exec "test -f $VM_STATE/secrets/root-password"; then
    qa_log "activation checks (EICAR origin on the management address)"
    vm_driver verify --state "$VM_STATE" --console "127.0.0.1:$console_port" \
      --commands "$VM_HOME/checks/activation-checks.txt" 2>&1 | tee "$evidence/verify.log" || ver_rc=$?
    qa_log "console FG checks"
    vm_driver console --state "$VM_STATE" --console "127.0.0.1:$console_port" \
      --commands "$VM_HOME/checks/fg-checks.txt" 2>&1 | tee "$evidence/console.log" || true
  fi
  # Evidence only (no secrets): the VM's secrets die with it.
  "$here/client.sh" get-tree "$VM_STATE/evidence" "$evidence" || qa_log "copying the evidence back failed"
  if [[ $act_rc -ne 0 ]]; then qa_log "activation failed (see $evidence/activate.log)"; exit "$act_rc"; fi
  if [[ $ver_rc -ne 0 ]]; then qa_log "activation checks failed (see $evidence/activation-checks.txt)"; exit "$ver_rc"; fi
}

activate_and_verify() {
  local act_rc=0 ver_rc=0 content=() client=()
  if [[ "$controller" == vm ]]; then
    activate_and_verify_vm
    return
  fi
  if [[ "${VOP_QA_CLIENT:-0}" == 1 ]]; then
    qa_log "starting the LAN-side QA client VM"
    "$here/client.sh" up 2>&1 | tee "$evidence/client-up.log"
    client=(--client "$here/client.sh")
  fi
  if [[ "${VOP_QA_CONTENT:-0}" == 1 ]]; then
    # Offline check of the cached content (no download here).
    "$here/qa-content.sh" check > "$evidence/qa-content-manifest.txt"
    content=(--qa-content "$("$here/qa-content.sh" path)")
  fi
  qa_log "controller-driven activation: package cache, console bootstrap, plugins, apply pipeline (this takes a while)"
  "$driver" activate --state "$QA_STATE_DIR" --console "127.0.0.1:$console_port" \
    --bundle "$bundle" --image "$image" --timeout "$timeout_s" "${content[@]}" "${client[@]}" 2>&1 | tee "$evidence/activate.log" || act_rc=$?
  if [[ -f "$QA_STATE_DIR/secrets/root-password" ]]; then
    qa_log "activation checks (EICAR origin on the management address)"
    "$driver" verify --state "$QA_STATE_DIR" --console "127.0.0.1:$console_port" \
      --commands "$here/activation-checks.txt" 2>&1 | tee "$evidence/verify.log" || ver_rc=$?
    # Informational only: the FG console checks never fail the run.
    qa_log "console FG checks"
    "$driver" console --state "$QA_STATE_DIR" --console "127.0.0.1:$console_port" \
      --commands "$here/fg-checks.txt" 2>&1 | tee "$evidence/console.log" || true
  fi
  if [[ $act_rc -ne 0 ]]; then qa_log "activation failed (see $evidence/activate.log)"; exit "$act_rc"; fi
  if [[ $ver_rc -ne 0 ]]; then qa_log "activation checks failed (see $evidence/activation-checks.txt)"; exit "$ver_rc"; fi
}

case "${VOP_QA_CLIENT:-0}" in
  0) ;;
  1) [[ "$mode" == activate ]] || { qa_log "VOP_QA_CLIENT=1 needs VOP_QA_MODE=activate"; exit 64; }
     "$here/client-image.sh" check >/dev/null ;;
  *) qa_log "VOP_QA_CLIENT must be 0 or 1, got '${VOP_QA_CLIENT}'"; exit 64 ;;
esac
case "${VOP_QA_CONTENT:-0}" in
  0 | 1) ;;
  *) qa_log "VOP_QA_CONTENT must be 0 or 1, got '${VOP_QA_CONTENT}'"; exit 64 ;;
esac
case "$mode" in
  activate | guest) ;;
  *) qa_log "VOP_QA_MODE must be activate or guest, got '$mode'"; exit 64 ;;
esac
case "$controller" in
  host) ;;
  vm) [[ "${VOP_QA_CLIENT:-0}" == 1 ]] || { qa_log "VOP_QA_CONTROLLER=vm needs VOP_QA_CLIENT=1"; exit 64; }
      command -v objcopy >/dev/null || { qa_log "objcopy is required"; exit 69; } ;;
  *) qa_log "VOP_QA_CONTROLLER must be host or vm, got '$controller'"; exit 64 ;;
esac
export VOP_QA_CONTROLLER="$controller"
bundle=""
driver=""
preflight
trap cleanup EXIT
build_guest
build_driver
create_pool_and_disk
define_networks_and_domain
if [[ "$mode" == activate ]]; then
  activate_and_verify
else
  provision_and_check
fi
qa_log "done; evidence in $evidence"
