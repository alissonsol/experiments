# Requirements: QUAL-001, FG-03, FG-04, FG-06, FG-08
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42106cd9-bb28-4e89-b7f5-e64971b3fada
# Shared names and helpers for the live OPNsense VM pre-validation scripts
# (sourced by run.sh, client.sh and teardown.sh; not executable on its own).
#
# Safety rules (operator, mandatory): libvirt qemu:///system as the current
# user only (no sudo); only isolated networks (no <forward>, no physical
# bridge) named vop-qa-*; the 'default' network and every other domain, network
# and pool are never touched; everything created here is named vop-qa-* and is
# removed by teardown.sh.
# shellcheck shell=bash disable=SC2034 # consumed by run.sh and teardown.sh

readonly VIRSH=(virsh -c qemu:///system)
readonly QA_PREFIX="vop-qa-"
readonly QA_DOMAIN="vop-qa-opnsense"
readonly QA_CLIENT_DOMAIN="vop-qa-client"
readonly QA_DOMAINS=("$QA_DOMAIN" "$QA_CLIENT_DOMAIN")
readonly QA_NETWORKS=(vop-qa-mgmt vop-qa-wan vop-qa-lan vop-qa-ctl)
readonly QA_POOL="vop-qa-pool"
readonly QA_POOL_DIR="/var/lib/libvirt/images/vop-qa-pool"
readonly QA_VOLUME="vop-qa-system.qcow2"
readonly QA_CACHE_VOLUME="vop-qa-cache.raw"
readonly QA_CLIENT_VOLUME="vop-qa-client.qcow2"
readonly QA_CLIENT_SEED="vop-qa-client-seed.iso"
readonly QA_NVRAM="/var/lib/libvirt/qemu/nvram/vop-qa-opnsense_VARS.fd"
readonly QA_STATE_DIR="${VOP_QA_STATE_DIR:-${XDG_CACHE_HOME:-$HOME/.cache}/vopnsense-dev/vop-qa}"

qa_log() { printf '[live-vm] %s\n' "$*" >&2; }

# qa_name_ok NAME: refuses any name outside the vop-qa- namespace, so a bug in
# these scripts can never address a foreign libvirt object.
qa_name_ok() {
  case "$1" in
    "$QA_PREFIX"?*) return 0 ;;
    *) qa_log "refusing to touch libvirt object '$1' (not ${QA_PREFIX}*)"; return 1 ;;
  esac
}
