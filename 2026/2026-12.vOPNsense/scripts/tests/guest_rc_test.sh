#!/usr/bin/env bash
# Requirements: PRE-003, APP-003, CACHE-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 422e5fe6-62b7-4315-8235-35270b015991
# packaging/opnsense/rc.d/vop_guestd: the dedicated cache disk is formatted
# only when blank, checked, grown and mounted on Squid's store directory.
# The FreeBSD tools are stubs; character devices of the host stand in for
# the disk (/dev/zero blank, /dev/urandom foreign data); nothing is written
# to them.
# shellcheck shell=bash

test_payload_stop_preserves_the_icapd_listener() {
  local rc="$PROJECT/packaging/opnsense/rc.d/vop_payload_suricata"
  mkdir -p "$TEST_TMP/vopnsense"
  touch "$TEST_TMP/vopnsense/payload-eve.sock" "$TEST_TMP/vop_payload_suricata.pid"
  {
    printf 'load_rc_config() { :; }\nrun_rc_command() { :; }\n'
    sed -e '/^\. \/etc\/rc.subr/d' -e "s#/var/run/#$TEST_TMP/#g" "$rc"
    printf 'vop_payload_suricata_postcmd\n'
  } > "$TEST_TMP/rc.sh"
  assert_rc 0 sh "$TEST_TMP/rc.sh"
  assert_no_path "$TEST_TMP/vop_payload_suricata.pid"
  assert_file "$TEST_TMP/vopnsense/payload-eve.sock"
}

# cache_disk DEVICE FSTYPE: runs vop_cache_disk of the rc script; the stubs
# log to $TEST_TMP/bin/<command>.log.
cache_disk() {
  local bin="$TEST_TMP/bin" c
  rm -rf -- "$bin"
  for c in newfs growfs; do fake_cmd "$bin/$c" 0; done
  fake_cmd "$bin/fsck_ffs" "${FSCK_RC:-0}"
  fake_cmd "$bin/mount" 0
  # shellcheck disable=SC2016  # expanded by the stub
  printf '[ "$1" != "-p" ] || cat "%s/mounts"\n' "$TEST_TMP" > "$bin/mounts.sh"
  sed -i "s#^exit 0#. $bin/mounts.sh; exit 0#" "$bin/mount"
  # shellcheck disable=SC2016  # expanded by the stub
  printf '#!/bin/sh\nif [ "$1" = "-l" ]; then echo "%s"; else echo "%s"; fi\n' \
    "${3-ufs vopcache}" "$2" > "$bin/fstyp"
  chmod 0755 "$bin/fstyp"
  touch "$TEST_TMP/mounts"
  {
    printf 'warn() { echo "warn: $*"; }\nerr() { echo "err: $*"; exit 1; }\n'
    printf 'load_rc_config() { :; }\nrun_rc_command() { :; }\n'
    printf 'vop_guestd_cache_disk=%s\nvop_guestd_cache_mount=%s\n' "$1" "$TEST_TMP/store"
    grep -v '^\. /etc/rc.subr' "$PROJECT/packaging/opnsense/rc.d/vop_guestd"
    printf 'vop_cache_disk\n'
  } > "$TEST_TMP/rc.sh"
  PATH="$bin:$PATH" sh "$TEST_TMP/rc.sh"
}

test_a_blank_cache_disk_is_formatted_and_mounted() {
  assert_rc 0 cache_disk /dev/zero ""
  assert_eq "$(cat "$TEST_TMP/bin/newfs.log")" "-U -L vopcache /dev/zero"
  assert_line "$TEST_TMP/bin/mount.log" "-t ufs -o noatime /dev/zero $TEST_TMP/store"
  [[ -d "$TEST_TMP/store" ]] || fail "no mount point"
}

test_an_existing_cache_filesystem_is_kept_and_grown() {
  assert_rc 0 cache_disk /dev/zero ufs
  assert_eq "$(cat "$TEST_TMP/bin/fsck_ffs.log")" "-p /dev/zero"
  assert_no_path "$TEST_TMP/bin/newfs.log"
  assert_eq "$(cat "$TEST_TMP/bin/growfs.log")" "-y /dev/zero"
  assert_line "$TEST_TMP/bin/mount.log" "-t ufs -o noatime /dev/zero $TEST_TMP/store"
}

test_a_damaged_cache_filesystem_is_preserved() {
  FSCK_RC=8 assert_rc 1 cache_disk /dev/zero ufs
  assert_contains "$OUT" "retaining it for recovery"
  assert_file "$TEST_TMP/bin/fsck_ffs.log"
  assert_no_path "$TEST_TMP/bin/newfs.log"
  assert_no_path "$TEST_TMP/bin/growfs.log"
  assert_eq "$(cat "$TEST_TMP/bin/mount.log")" "-p"
}

test_only_a_labeled_cache_filesystem_is_checked_and_grown() {
  local volume
  for volume in "ufs other" "ufs" ""; do
    assert_rc 1 cache_disk /dev/zero ufs "$volume"
    assert_contains "$OUT" "unrecognized UFS volume"
    assert_no_path "$TEST_TMP/bin/fsck_ffs.log"
    assert_no_path "$TEST_TMP/bin/newfs.log"
    assert_no_path "$TEST_TMP/bin/growfs.log"
    assert_eq "$(cat "$TEST_TMP/bin/mount.log")" "-p"
  done
}

test_foreign_data_on_the_cache_disk_is_never_touched() {
  local disk fs
  for disk in "/dev/urandom " "/dev/zero zfs"; do
    fs="${disk#* }"
    assert_rc 1 cache_disk "${disk%% *}" "$fs"
    assert_contains "$OUT" "holds unknown data"
    assert_no_path "$TEST_TMP/bin/newfs.log"
    if grep -q -- '-t ufs' "$TEST_TMP/bin/mount.log"; then fail "mounted foreign data"; fi
  done
}

test_an_unreadable_cache_disk_is_not_blank() {
  local bin="$TEST_TMP/dd"
  fake_cmd "$bin/dd" 1
  PATH="$bin:$PATH" assert_rc 1 cache_disk /dev/zero ""
  assert_contains "$OUT" "holds unknown data"
  assert_no_path "$TEST_TMP/bin/newfs.log"
}

test_no_cache_disk_or_already_mounted_changes_nothing() {
  assert_rc 0 cache_disk "$TEST_TMP/none" ""
  assert_no_path "$TEST_TMP/bin/mount.log"
  printf '/dev/zero %s ufs rw 0 0\n' "$TEST_TMP/store" > "$TEST_TMP/mounts"
  assert_rc 0 cache_disk /dev/zero ufs
  assert_eq "$(cat "$TEST_TMP/bin/mount.log")" "-p"
  assert_no_path "$TEST_TMP/bin/growfs.log"
}
