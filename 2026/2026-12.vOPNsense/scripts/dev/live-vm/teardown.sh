#!/usr/bin/env bash
# Requirements: QUAL-001
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 429488c3-3082-47f4-bb12-35dcc9a84693
# Removes every libvirt object of the live OPNsense VM pre-validation: the
# vop-qa-opnsense and vop-qa-client domains (with NVRAM), the vop-qa-* isolated networks and
# the vop-qa-pool storage pool with its volumes, then verifies that
# `virsh list --all`, `net-list --all` and `pool-list --all` show no vop-qa-*
# object. Idempotent; safe to run when nothing exists. Only names starting with
# vop-qa- are ever addressed. Exit 0 when clean, 1 when a leftover remains.
#
# Usage: teardown.sh [--keep-state]   (--keep-state keeps the local state dir
#        with transcripts and evidence; secrets in it are always deleted)
set -uo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
. "$here/common.sh"

keep_state=0
[[ "${1:-}" == "--keep-state" ]] && keep_state=1

exists() { "${VIRSH[@]}" "$@" >/dev/null 2>&1; }

teardown_domain() {
  local dom
  for dom in "${QA_DOMAINS[@]}"; do
    qa_name_ok "$dom" || continue
    exists dominfo "$dom" || continue
    if [[ "$("${VIRSH[@]}" domstate "$dom" 2>/dev/null)" != "shut off" ]]; then
      qa_log "destroying domain $dom"
      "${VIRSH[@]}" destroy "$dom" >/dev/null 2>&1 || true
    fi
    qa_log "undefining domain $dom"
    "${VIRSH[@]}" undefine "$dom" --nvram >/dev/null 2>&1 \
      || "${VIRSH[@]}" undefine "$dom" >/dev/null 2>&1 || true
  done
}

teardown_networks() {
  local net
  for net in "${QA_NETWORKS[@]}"; do
    qa_name_ok "$net" || continue
    if exists net-info "$net"; then
      qa_log "removing network $net"
      "${VIRSH[@]}" net-destroy "$net" >/dev/null 2>&1 || true
      "${VIRSH[@]}" net-undefine "$net" >/dev/null 2>&1 || true
    fi
  done
}

teardown_pool() {
  local vol
  qa_name_ok "$QA_POOL" || return 1
  exists pool-info "$QA_POOL" || return 0
  "${VIRSH[@]}" pool-start "$QA_POOL" >/dev/null 2>&1 || true
  "${VIRSH[@]}" pool-refresh "$QA_POOL" >/dev/null 2>&1 || true
  while read -r vol; do
    [[ -n "$vol" ]] || continue
    qa_name_ok "$vol" || continue
    qa_log "deleting volume $QA_POOL/$vol"
    "${VIRSH[@]}" vol-delete "$vol" --pool "$QA_POOL" >/dev/null 2>&1 || true
  done < <("${VIRSH[@]}" vol-list "$QA_POOL" 2>/dev/null | awk 'NR > 2 && NF { print $1 }')
  qa_log "removing pool $QA_POOL"
  "${VIRSH[@]}" pool-destroy "$QA_POOL" >/dev/null 2>&1 || true
  "${VIRSH[@]}" pool-delete "$QA_POOL" >/dev/null 2>&1 || true
  "${VIRSH[@]}" pool-undefine "$QA_POOL" >/dev/null 2>&1 || true
}

teardown_state() {
  [[ -d "$QA_STATE_DIR" ]] || return 0
  # Secrets (root password, mTLS keys, the master key and the runtime
  # root's secret store) never outlive the run. The verified package cache
  # (pkgcache/, public packages) is kept with --keep-state.
  rm -rf -- "$QA_STATE_DIR/secrets" "$QA_STATE_DIR/work" "$QA_STATE_DIR/runtime" "$QA_STATE_DIR/controller"
  if [[ $keep_state -eq 0 ]]; then
    rm -rf -- "$QA_STATE_DIR"
  fi
}

verify_clean() {
  local left=0 out
  for what in "list --all" "net-list --all" "pool-list --all"; do
    # shellcheck disable=SC2086 # fixed subcommand words
    out="$("${VIRSH[@]}" $what --name 2>/dev/null | grep -E "^${QA_PREFIX}" || true)"
    if [[ -n "$out" ]]; then
      qa_log "leftover after teardown ($what): $out"
      left=1
    fi
  done
  if [[ -e "$QA_POOL_DIR" ]]; then
    qa_log "leftover pool directory $QA_POOL_DIR"
    left=1
  fi
  return "$left"
}

teardown_domain
teardown_networks
teardown_pool
teardown_state
if verify_clean; then
  qa_log "teardown complete: no ${QA_PREFIX}* domain, network or pool left"
  exit 0
fi
exit 1
