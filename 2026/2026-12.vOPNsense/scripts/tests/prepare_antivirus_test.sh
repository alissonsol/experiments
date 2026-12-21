#!/usr/bin/env bash
# Requirements: AV-001, PRE-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 4223831f-6d57-4d80-82d1-858938f80eab
# shellcheck shell=bash disable=SC2329

antivirus_fixture() {
  (( EUID != 0 )) || skip 'requires an unprivileged user'
  export PATH="$TEST_TMP/bin:/usr/bin:/bin" XDG_CACHE_HOME="$TEST_TMP/cache"
  mkdir bin 'local db'
  sed 's|^bin=/usr/bin$|bin=./bin|' "$PROJECT/scripts/host/prepare-antivirus.sh" > prepare
  grep -Fqx 'bin=./bin' prepare || fail 'tool stubs missing'
  cat > bin/freshclam <<'STUB'
#!/bin/bash
set -eu
dir=${2#--datadir=}
[[ $(stat -c %a "$dir") == 700 ]]
cp "${1#--config-file=}" config
echo freshclam >> calls
echo cooldown > "$dir/freshclam.dat"
if [[ -n ${LIMITED:-} ]]; then exit 17; fi
for name in main daily bytecode; do echo good > "$dir/$name.cvd"; done
STUB
  cat > bin/sigtool <<'STUB'
#!/bin/bash
[[ $1 == --info ]] || exit 2
echo "${2##*/}" >> calls
[[ $(cat "$2") == good ]] || { echo 'No Verification OK'; exit 0; }
echo 'Verification OK.'
exit "${SIG_STATUS:-0}"
STUB
  chmod +x prepare bin/{freshclam,sigtool}
  fake_cmd "$TEST_TMP/bin/sudo"
  fake_cmd "$TEST_TMP/bin/pkexec"
  for name in main daily bytecode; do echo good > "local db/$name.cvd"; done
}

test_antivirus_download_and_verify_all_before_install() {
  antivirus_fixture
  assert_rc 0 ./prepare
  assert_eq "$(cat calls)" $'freshclam\nmain.cvd\ndaily.cvd\nbytecode.cvd'
  assert_line config 'DatabaseMirror database.clamav.net'
  assert_line config 'MaxAttempts 1'
  assert_line config 'ScriptedUpdates no'
  assert_line config 'TestDatabases yes'
  assert_contains "$(cat bin/sudo.log)" '/usr/bin/install -D -m 0644 -t /var/lib/vopnsense/clamav-seed '
  assert_no_path bin/pkexec.log
}

test_antivirus_rate_limit_no_retry_or_install() {
  antivirus_fixture
  LIMITED=1 assert_rc 17 ./prepare
  assert_eq "$(cat calls)" freshclam
  assert_line "$XDG_CACHE_HOME/vopnsense/freshclam/freshclam.dat" cooldown
  assert_no_path bin/sudo.log
}

test_antivirus_offline_rejects_missing_or_invalid_before_privilege() {
  antivirus_fixture
  assert_rc 64 ./prepare --from
  SIG_STATUS=1 assert_rc 65 ./prepare --from 'local db'
  echo bad > 'local db/bytecode.cvd'
  assert_rc 65 ./prepare --from 'local db'
  rm 'local db/main.cvd'
  assert_rc 66 ./prepare --from 'local db'
  assert_no_path bin/sudo.log
  assert_no_path bin/pkexec.log
  assert_no_path config
}

test_antivirus_offline_desktop_prompt() {
  antivirus_fixture
  assert_rc 0 ./prepare --pkexec --from 'local db'
  assert_eq "$(cat calls)" $'main.cvd\ndaily.cvd\nbytecode.cvd'
  assert_no_path bin/sudo.log
  assert_contains "$(cat bin/pkexec.log)" '/usr/bin/install -D -m 0644 -t /var/lib/vopnsense/clamav-seed '
}
