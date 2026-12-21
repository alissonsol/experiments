#!/usr/bin/env bash
# Requirements: APP-002, APP-005, DAT-001, DAT-003
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42b681cc-3efc-46de-8bfe-7b5d0a541771
# packaging/libexec/vopnsense-install: argument handling, refusal without
# pkexec/root, manifest verification and a complete --dry-run --root install
# and uninstall into a temporary directory.
# shellcheck shell=bash disable=SC2329

INSTALLER="$PROJECT/packaging/libexec/vopnsense-install"

setup_release() {
  REL="$TEST_TMP/dist/releases/20261214T000000Z-abc123"
  make_release "$REL"
  DEST="$TEST_TMP/root"
  mkdir -p "$DEST"
  RR="/srv/vopnsense-rt"
}

dry_install() {
  "$INSTALLER" --dry-run --root "$DEST" --release "$REL" "$@"
}

test_help_and_usage_errors() {
  assert_rc 0 "$INSTALLER" --help
  assert_contains "$OUT" "--runtime-root"
  assert_rc 64 "$INSTALLER" --bogus
  assert_rc 64 "$INSTALLER" --root "$TEST_TMP"
  assert_rc 64 "$INSTALLER" --dry-run
  assert_rc 64 "$INSTALLER" --dry-run --root /
  assert_rc 64 "$INSTALLER" --dry-run --root "$TEST_TMP/missing"
  assert_rc 64 "$INSTALLER" --release
  assert_rc 64 "$INSTALLER" --dry-run --root "$TEST_TMP" --uninstall --start
}

test_refuses_without_root_and_pkexec() {
  [[ $(id -u) -ne 0 ]] || skip "running as root"
  setup_release
  assert_rc 77 "$INSTALLER" --release "$REL" --runtime-root "$RR"
  assert_contains "$OUT" "pkexec"
  assert_no_path "$DEST/opt"
}

test_dry_run_install_creates_everything() {
  setup_release
  PKEXEC_UID="$(id -u)" assert_rc 0 dry_install --runtime-root "$RR"
  local id me
  id="$(basename -- "$REL")"
  me="$(id -un)"
  # release copy, modes as InstallRelease sets them, current link
  assert_file "$DEST/opt/vopnsense/releases/$id/bin/vopnsensed"
  assert_mode "$DEST/opt/vopnsense/releases/$id/bin/vopnsensed" 755
  assert_mode "$DEST/opt/vopnsense/releases/$id/libexec/vopnsense-install" 755
  assert_mode "$DEST/opt/vopnsense/releases/$id/packaging/systemd/vopnsensed.service" 644
  assert_eq "$(readlink "$DEST/opt/vopnsense/current")" "releases/$id"
  (cd "$DEST/opt/vopnsense/releases/$id" && sha256sum --check --quiet SHA256SUMS) || fail "copied release does not verify"
  # integration files
  local u
  for u in vopnsensed.service vopnsense-privileged.service vopnsense-privileged.socket vopnsense-boot-guard.service; do
    assert_file "$DEST/etc/systemd/system/$u"
    assert_mode "$DEST/etc/systemd/system/$u" 644
  done
  assert_file "$DEST/etc/sysusers.d/vopnsense.conf"
  assert_file "$DEST/etc/tmpfiles.d/vopnsense.conf"
  assert_file "$DEST/usr/share/polkit-1/actions/com.vopnsense.install.policy"
  assert_file "$DEST/etc/polkit-1/rules.d/00-vopnsense.rules"
  assert_file "$DEST/usr/local/share/applications/vopnsense.desktop"
  # tmpfiles directories
  assert_mode "$DEST/var/lib/vopnsense/privileged" 700
  assert_mode "$DEST/var/lib/vopnsense/staged-releases" 750
  assert_mode "$DEST/etc/vopnsense" 750
  # keys
  assert_mode "$DEST/etc/vopnsense/approval.key" 600
  [[ "$(cat "$DEST/etc/vopnsense/approval.key")" =~ ^[0-9a-f]{128}$ ]] || fail "approval key is not 64 hex bytes"
  assert_mode "$DEST/etc/vopnsense/master.cred" 600
  # runtime root with marker; install.toml matches it
  assert_mode "$DEST$RR" 750
  assert_file "$DEST$RR/.vopnsense-root"
  local uuid
  uuid="$(sed -n 's/.*"uuid":"\([^"]*\)".*/\1/p' "$DEST$RR/.vopnsense-root")"
  [[ "$uuid" =~ ^[0-9a-f-]{36}$ ]] || fail "marker uuid: $uuid"
  assert_line "$DEST$RR/.vopnsense-root" "$(cat "$DEST$RR/.vopnsense-root")"
  assert_contains "$(cat "$DEST$RR/.vopnsense-root")" '"schema":1'
  local toml="$DEST/etc/vopnsense/install.toml"
  assert_mode "$toml" 640
  assert_line "$toml" "schema = 1"
  assert_line "$toml" "runtime_root = \"$RR\""
  assert_line "$toml" "runtime_root_uuid = \"$uuid\""
  assert_line "$toml" "release_path = \"/opt/vopnsense/releases/$id\""
  grep -qE '^installed_at = "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"$' "$toml" || fail "installed_at"
  [[ "$(wc -l < "$toml")" -eq 5 ]] || fail "install.toml must hold exactly the 5 InstallToml fields"
  # sandbox drop-ins
  assert_line "$DEST/etc/systemd/system/vopnsensed.service.d/50-vopnsense-runtime-root.conf" "ReadWritePaths=$RR"
  assert_line "$DEST/etc/systemd/system/vopnsense-privileged.service.d/50-vopnsense-runtime-root.conf" "ReadWritePaths=$RR"
  # privileged commands were recorded, not run
  local plan="$DEST/.vopnsense-install-plan"
  assert_line "$plan" "systemd-sysusers $DEST/etc/sysusers.d/vopnsense.conf"
  assert_line "$plan" "systemd-tmpfiles --create $DEST/etc/tmpfiles.d/vopnsense.conf"
  assert_line "$plan" "gpasswd -a $me vopnsense-admin"
  assert_line "$plan" "systemctl daemon-reload"
  assert_line "$plan" "systemctl enable vopnsense-boot-guard.service vopnsense-mgmt-guard.service vopnsense-privileged.socket vopnsensed.service"
  grep -q '^systemd-creds encrypt --with-key=auto --name=vopnsense-master - ' "$plan" || fail "no systemd-creds step"
  assert_not_contains "$(cat "$plan")" "systemctl start vopnsensed.service" "plan without --start"
  assert_line "$plan" "systemctl try-restart vopnsensed.service"
  # never touches host networking (design 4.3)
  if grep -E '^(ip|nft|networkctl|nmcli|netplan|sysctl|virsh|resolvectl) ' "$plan"; then
    fail "installer ran a networking or VM command"
  fi
  # never logs the key
  assert_not_contains "$OUT" "$(cat "$DEST/etc/vopnsense/approval.key")" "installer output"
}

test_dry_run_reinstall_keeps_keys_and_runtime_root() {
  setup_release
  assert_rc 0 dry_install --runtime-root "$RR"
  local key uuid
  key="$(cat "$DEST/etc/vopnsense/approval.key")"
  uuid="$(sed -n 's/^runtime_root_uuid = "\(.*\)"$/\1/p' "$DEST/etc/vopnsense/install.toml")"
  printf 'state\n' > "$DEST$RR/state.txt"
  assert_rc 0 dry_install --start
  assert_contains "$OUT" "reusing runtime root $RR"
  assert_eq "$(cat "$DEST/etc/vopnsense/approval.key")" "$key" "approval key"
  assert_line "$DEST/etc/vopnsense/install.toml" "runtime_root_uuid = \"$uuid\""
  assert_file "$DEST$RR/state.txt"
  assert_line "$DEST/.vopnsense-install-plan" "systemctl restart vopnsensed.service"
  assert_not_contains "$(cat "$DEST/.vopnsense-install-plan")" "systemctl start vopnsensed.service" "--start restarts"
}

test_upgrade_preserves_disabled_controller_autostart() {
  setup_release
  assert_rc 0 dry_install --runtime-root "$RR"
  local plan="$DEST/.vopnsense-install-plan"
  local enable="systemctl enable vopnsense-boot-guard.service vopnsense-mgmt-guard.service vopnsense-privileged.socket"
  assert_line "$plan" "$enable vopnsensed.service"
  # Offline restoration leaves the installed unit and removes its enablement link.
  REL="$TEST_TMP/dist/releases/20261215T000000Z-def456"
  make_release "$REL"
  assert_rc 0 dry_install --start
  assert_line "$plan" "$enable"
  assert_not_contains "$(cat "$plan")" "enable vopnsensed.service"
  assert_line "$plan" "systemctl restart vopnsense-privileged.socket"
  assert_line "$plan" "systemctl start vopnsense-mgmt-guard.service"
  assert_line "$plan" "systemctl reload vopnsense-mgmt-guard.service"
  assert_line "$plan" "systemctl restart vopnsensed.service"
  assert_rc 0 dry_install
  assert_line "$plan" "$enable"
  assert_line "$plan" "systemctl try-restart vopnsensed.service"
}

test_upgrade_enables_controller_when_previously_enabled_or_missing() {
  setup_release
  assert_rc 0 dry_install --runtime-root "$RR"
  local dir="$DEST/etc/systemd/system" plan="$DEST/.vopnsense-install-plan"
  local enable="systemctl enable vopnsense-boot-guard.service vopnsense-mgmt-guard.service vopnsense-privileged.socket vopnsensed.service"
  mkdir -p "$dir/multi-user.target.wants"
  ln -s ../vopnsensed.service "$dir/multi-user.target.wants/vopnsensed.service"
  assert_rc 0 dry_install
  assert_line "$plan" "$enable"
  rm "$dir/multi-user.target.wants/vopnsensed.service" "$dir/vopnsensed.service"
  assert_rc 0 dry_install
  assert_line "$plan" "$enable"
}

test_dry_run_handover_queues_the_start() {
  setup_release
  assert_rc 0 dry_install --runtime-root "$RR" --handover
  assert_line "$DEST/.vopnsense-install-plan" "systemctl start --no-block vopnsensed.service"
  assert_not_contains "$(cat "$DEST/.vopnsense-install-plan")" "systemctl start vopnsensed.service" "handover never waits"
  assert_not_contains "$(cat "$DEST/.vopnsense-install-plan")" "restart vopnsensed.service" "handover: the service is not running yet"
  assert_contains "$OUT" "start queued"
  assert_rc 64 "$INSTALLER" --dry-run --root "$TEST_TMP" --uninstall --handover
}

test_first_install_needs_runtime_root() {
  setup_release
  assert_rc 78 dry_install
  assert_contains "$OUT" "--runtime-root"
}

test_rejects_bad_runtime_roots() {
  setup_release
  local bad
  for bad in relative/path /etc/vopnsense-rt "/srv/with space" /srv/../etc /opt/vopnsense/rt /tmp/x /; do
    assert_rc 64 dry_install --runtime-root "$bad"
  done
  assert_no_path "$DEST/etc/vopnsense/install.toml"
}

# DAT-001: the project tree is derived from <project>/dist/releases/<id>,
# wherever the project is checked out (not a $HOME/git heuristic).
test_rejects_runtime_root_inside_the_project_tree() {
  setup_release
  local proj="$TEST_TMP"
  assert_rc 64 dry_install --runtime-root "$proj/.data"
  assert_contains "$OUT" "must not be inside the project tree ($proj)"
  assert_rc 64 dry_install --runtime-root "$proj"
  assert_contains "$OUT" "project tree"
  assert_no_path "$DEST/etc/vopnsense/install.toml"
  assert_no_path "$DEST/opt/vopnsense/current"
  # A release outside a dist/releases layout has no project tree to protect.
  local other="$TEST_TMP/elsewhere/20261214T000000Z-abc123"
  make_release "$other"
  assert_rc 0 "$INSTALLER" --dry-run --root "$DEST" --release "$other" --runtime-root "$RR"
}

# The handed-off installer (running from the installed copy) inherits the
# project tree of the build release.
test_handoff_keeps_project_tree_check() {
  setup_release
  printf '# newer installer revision\n' >> "$REL/libexec/vopnsense-install"
  rehash "$REL"
  assert_rc 64 dry_install --runtime-root "$TEST_TMP/.data"
  assert_contains "$OUT" "handing off"
  assert_contains "$OUT" "project tree"
}

# A pre-existing empty runtime root owned by the operator: taken over
# (root-owned 0700 while the marker is written, chown -h only, cwd-relative),
# then handed to vopnsense 0750. A symlink is refused.
test_user_owned_existing_root_is_taken_over_safely() {
  setup_release
  mkdir -p "$DEST$RR"
  chmod 0777 "$DEST$RR"
  assert_rc 0 dry_install --runtime-root "$RR"
  assert_mode "$DEST$RR" 750
  assert_mode "$DEST$RR/.vopnsense-root" 640
  local plan="$DEST/.vopnsense-install-plan" n_root n_marker n_dir
  assert_line "$plan" "[in $RR] chown -h -- root:root ."
  assert_line "$plan" "[in $RR] chown -h -- vopnsense:vopnsense ."
  grep -qE "^\[in $RR\] chown -h -- vopnsense:vopnsense \./\.vopnsense-root\.[A-Za-z0-9]{6}\$" "$plan" \
    || fail "marker not chowned cwd-relative"
  n_root="$(grep -n -F "[in $RR] chown -h -- root:root ." "$plan" | cut -d: -f1)"
  n_marker="$(grep -n -F "[in $RR] chown -h -- vopnsense:vopnsense ./.vopnsense-root." "$plan" | cut -d: -f1)"
  n_dir="$(grep -n -xF "[in $RR] chown -h -- vopnsense:vopnsense ." "$plan" | cut -d: -f1)"
  [[ $n_root -lt $n_marker && $n_marker -lt $n_dir ]] || fail "order: take over ($n_root), marker ($n_marker), hand over ($n_dir)"
  if grep -E '^chown ' "$plan" | grep -v -- ' -h ' | grep -v -- '--no-dereference'; then
    fail "a chown may follow symlinks"
  fi
  # A symlinked runtime root is refused before anything is changed in it.
  local rr2="/srv/vopnsense-link" target="$TEST_TMP/victim"
  mkdir -p "$target"
  chmod 0755 "$target"
  ln -s "$target" "$DEST$rr2"
  assert_rc 70 dry_install --runtime-root "$rr2"
  assert_contains "$OUT" "is a symlink"
  assert_mode "$target" 755
  assert_no_path "$target/.vopnsense-root"
}

# Nothing the running service depends on switches before the integration is
# in place: current/install.toml come last; a failure leaves them unchanged.
test_current_and_install_toml_switch_last() {
  setup_release
  assert_rc 0 dry_install --runtime-root "$RR"
  local id1 toml1 rel2="$TEST_TMP/dist/releases/20261215T000000Z-def456"
  id1="$(basename -- "$REL")"
  toml1="$(cat "$DEST/etc/vopnsense/install.toml")"
  make_release "$rel2"
  # Force a failure after the copy: the runtime root is now not a directory.
  rm -rf "${DEST:?}$RR"
  printf 'file\n' > "$DEST$RR"
  assert_rc 70 "$INSTALLER" --dry-run --root "$DEST" --release "$rel2"
  assert_eq "$(readlink "$DEST/opt/vopnsense/current")" "releases/$id1" "current unchanged"
  assert_eq "$(cat "$DEST/etc/vopnsense/install.toml")" "$toml1" "install.toml unchanged"
  assert_file "$DEST/opt/vopnsense/releases/$(basename -- "$rel2")/SHA256SUMS"
  # The plan orders enable < restart socket; current is switched in between.
  rm -f "$DEST$RR"
  assert_rc 0 "$INSTALLER" --dry-run --root "$DEST" --release "$rel2" --start
  local plan="$DEST/.vopnsense-install-plan" ne nr
  ne="$(grep -n '^systemctl enable ' "$plan" | cut -d: -f1)"
  nr="$(grep -n '^systemctl restart vopnsense-privileged.socket$' "$plan" | cut -d: -f1)"
  [[ $ne -lt $nr ]] || fail "enable must precede the restart"
  local log_current log_toml log_enable
  log_enable="$(printf '%s\n' "$OUT" | grep -n 'dry-run: systemctl enable' | cut -d: -f1)"
  log_current="$(printf '%s\n' "$OUT" | grep -n '/opt/vopnsense/current -> releases/' | cut -d: -f1)"
  log_toml="$(printf '%s\n' "$OUT" | grep -n 'wrote /etc/vopnsense/install.toml' | cut -d: -f1)"
  [[ $log_enable -lt $log_current && $log_current -lt $log_toml ]] \
    || fail "order: enable ($log_enable) < current ($log_current) < install.toml ($log_toml)"
}

# Reinstalling the same release id keeps the verified copy in place (never
# rm -rf of the directory a running service executes from).
test_reinstall_same_id_keeps_verified_copy() {
  setup_release
  assert_rc 0 dry_install --runtime-root "$RR"
  local copy ino
  copy="$DEST/opt/vopnsense/releases/$(basename -- "$REL")"
  ino="$(stat -c %i "$copy/bin/vopnsensed")"
  assert_rc 0 dry_install
  assert_contains "$OUT" "already installed and verifies; kept"
  assert_eq "$(stat -c %i "$copy/bin/vopnsensed")" "$ino" "copy untouched"
  # A tampered copy of the same id is replaced by a verified one.
  printf 'evil\n' >> "$copy/bin/vopnsensed"
  assert_rc 0 dry_install
  (cd "$copy" && sha256sum --check --quiet SHA256SUMS) || fail "replaced copy does not verify"
  [[ -z "$(find "$DEST/opt/vopnsense/releases" -maxdepth 1 -name '.*')" ]] || fail "leftover partial/old copies"
}

# After --uninstall --keep-network-guard, a reinstall reuses the runtime root
# recorded in install.toml.removed (the documented recovery path).
test_reinstall_after_uninstall_reuses_removed_toml() {
  setup_release
  assert_rc 0 dry_install --runtime-root "$RR"
  mkdir -p "$DEST/etc/nftables.d"
  printf 'table bridge vopnsense_boot_guard {}\n' > "$DEST/etc/nftables.d/vopnsense_boot_guard.nft"
  assert_rc 0 "$INSTALLER" --dry-run --root "$DEST" --uninstall --keep-network-guard
  assert_contains "$OUT" "reinstall"
  assert_rc 0 "$INSTALLER" --help
  assert_contains "$OUT" "REQUIRES REINSTALLING"
  assert_rc 0 dry_install
  assert_contains "$OUT" "reusing runtime root $RR"
  assert_file "$DEST/etc/vopnsense/install.toml"
  assert_no_path "$DEST/etc/vopnsense/install.toml.removed"
}

test_refuses_to_adopt_non_empty_root_without_marker() {
  setup_release
  mkdir -p "$DEST$RR"
  printf 'x\n' > "$DEST$RR/foreign"
  assert_rc 70 dry_install --runtime-root "$RR"
  assert_contains "$OUT" "refusing to adopt"
  assert_no_path "$DEST/etc/vopnsense/install.toml"
}

test_adopts_existing_marker() {
  setup_release
  mkdir -p "$DEST$RR"
  printf '{"uuid":"0b8f6a52-6a63-4c62-9a0e-2f8c43a3c1aa","created":"2026-12-01T00:00:00Z","schema":1}\n' > "$DEST$RR/.vopnsense-root"
  printf 'data\n' > "$DEST$RR/keep"
  assert_rc 0 dry_install --runtime-root "$RR"
  assert_line "$DEST/etc/vopnsense/install.toml" 'runtime_root_uuid = "0b8f6a52-6a63-4c62-9a0e-2f8c43a3c1aa"'
  assert_file "$DEST$RR/keep"
}

test_rejects_tampered_release() {
  setup_release
  printf 'evil\n' >> "$REL/bin/vopnsensed"
  assert_rc 70 dry_install --runtime-root "$RR"
  assert_contains "$OUT" "SHA-256 verification"
  assert_no_path "$DEST/opt"
  assert_no_path "$DEST/etc"
}

test_rejects_unlisted_file() {
  setup_release
  printf 'x\n' > "$REL/bin/extra"
  assert_rc 70 dry_install --runtime-root "$RR"
  assert_contains "$OUT" "bin/extra"
  assert_no_path "$DEST/opt"
}

test_rejects_symlink_and_missing_entries() {
  setup_release
  ln -s vopnsensed "$REL/bin/link"
  assert_rc 70 dry_install --runtime-root "$RR"
  assert_contains "$OUT" "symlink"
  rm "$REL/bin/link"
  rm "$REL/share/doc/README.md"
  assert_rc 70 dry_install --runtime-root "$RR"
  assert_no_path "$DEST/opt"
}

test_rejects_unsafe_manifest_and_incomplete_release() {
  setup_release
  cp "$REL/SHA256SUMS" "$TEST_TMP/sums"
  printf '%064d  ../outside\n' 0 >> "$REL/SHA256SUMS"
  assert_rc 70 dry_install --runtime-root "$RR"
  cp "$TEST_TMP/sums" "$REL/SHA256SUMS"
  printf 'garbage line\n' >> "$REL/SHA256SUMS"
  assert_rc 70 dry_install --runtime-root "$RR"
  assert_contains "$OUT" "malformed"
  # a verified but incomplete release
  rm "$REL/bin/vopnsensectl"
  (cd "$REL" && find . -type f ! -path ./SHA256SUMS | sed 's#^\./##' | LC_ALL=C sort | xargs sha256sum --) > "$REL/SHA256SUMS"
  assert_rc 70 dry_install --runtime-root "$RR"
  assert_contains "$OUT" "bin/vopnsensectl missing"
}

test_rejects_unsuccessful_build_and_bad_id() {
  setup_release
  rm "$REL/BUILD_OK"
  assert_rc 78 dry_install --runtime-root "$RR"
  local odd="$TEST_TMP/bad id"
  make_release "$odd"
  assert_rc 64 "$INSTALLER" --dry-run --root "$DEST" --release "$odd" --runtime-root "$RR"
  assert_rc 64 "$INSTALLER" --dry-run --root "$DEST" --release "$TEST_TMP/nope" --runtime-root "$RR"
}

test_default_release_is_the_enclosing_one() {
  setup_release
  assert_rc 0 "$REL/libexec/vopnsense-install" --dry-run --root "$DEST" --runtime-root "$RR"
  assert_eq "$(readlink "$DEST/opt/vopnsense/current")" "releases/$(basename -- "$REL")"
}

test_dry_run_uninstall_keeps_data() {
  setup_release
  assert_rc 0 dry_install --runtime-root "$RR"
  assert_rc 0 "$INSTALLER" --dry-run --root "$DEST" --uninstall
  assert_no_path "$DEST/etc/systemd/system/vopnsensed.service"
  assert_no_path "$DEST/etc/systemd/system/vopnsensed.service.d"
  assert_no_path "$DEST/etc/systemd/system/vopnsense-privileged.socket"
  assert_no_path "$DEST/usr/share/polkit-1/actions/com.vopnsense.install.policy"
  assert_no_path "$DEST/etc/polkit-1/rules.d/00-vopnsense.rules"
  assert_no_path "$DEST/usr/local/share/applications/vopnsense.desktop"
  assert_no_path "$DEST/opt/vopnsense/current"
  assert_no_path "$DEST/opt/vopnsense/releases"
  assert_no_path "$DEST/etc/vopnsense/install.toml"
  assert_file "$DEST/etc/vopnsense/install.toml.removed"
  assert_file "$DEST/etc/vopnsense/approval.key"
  assert_file "$DEST/etc/vopnsense/master.cred"
  assert_file "$DEST$RR/.vopnsense-root"
  assert_no_path "$DEST/etc/vopnsense/mgmt-guard.nft"
  assert_no_path "$DEST/etc/tmpfiles.d/vopnsense-runtime-root.conf"
  assert_no_path "$DEST/etc/systemd/system/vopnsense-mgmt-guard.service"
  assert_line "$DEST/.vopnsense-install-plan" \
    "systemctl disable --now vopnsensed.service vopnsense-mgmt-guard.service vopnsense-privileged.socket vopnsense-privileged.service vopnsense-boot-guard.service"
  assert_line "$DEST/.vopnsense-install-plan" "systemctl daemon-reload"
}

# rehash REL: rewrite SHA256SUMS after a deliberate change to the release.
rehash() {
  (cd "$1" && find . -type f ! -path ./SHA256SUMS | sed 's#^\./##' | LC_ALL=C sort | xargs sha256sum --) > "$1/SHA256SUMS"
}

test_untested_build_needs_allow_untested() {
  setup_release
  printf '{"release":"x","tests":"skipped"}\n' > "$REL/BUILD_INFO"
  rehash "$REL"
  assert_rc 78 dry_install --runtime-root "$RR"
  assert_contains "$OUT" "--skip-tests"
  assert_no_path "$DEST/opt"
  assert_rc 0 dry_install --runtime-root "$RR" --allow-untested
  assert_contains "$OUT" "WARNING"
  assert_rc 64 "$INSTALLER" --dry-run --root "$DEST" --uninstall --allow-untested
  assert_rc 64 "$INSTALLER" --dry-run --root "$DEST" --keep-network-guard
}

test_tested_build_info_is_accepted() {
  setup_release
  printf '{"release":"x","tests":"run"}\n' > "$REL/BUILD_INFO"
  rehash "$REL"
  assert_rc 0 dry_install --runtime-root "$RR"
}

test_upgrade_hands_off_to_the_release_installer() {
  setup_release
  # The release carries a newer installer than the one started.
  printf '# newer installer revision\n' >> "$REL/libexec/vopnsense-install"
  rehash "$REL"
  PKEXEC_UID="$(id -u)" assert_rc 0 dry_install --runtime-root "$RR" --start
  assert_contains "$OUT" "handing off to the installer of release"
  assert_contains "$OUT" "release already in place"
  assert_line "$DEST/.vopnsense-install-plan" "systemctl restart vopnsensed.service"
  assert_file "$DEST/etc/vopnsense/install.toml"
  # Same installer: no handoff.
  local rel2="$TEST_TMP/dist/releases/20261215T000000Z-def456"
  make_release "$rel2"
  assert_rc 0 "$INSTALLER" --dry-run --root "$DEST" --release "$rel2"
  assert_not_contains "$OUT" "handing off"
  assert_eq "$(readlink "$DEST/opt/vopnsense/current")" "releases/$(basename -- "$rel2")"
}

test_uninstall_refused_while_network_activated() {
  setup_release
  assert_rc 0 dry_install --runtime-root "$RR"
  mkdir -p "$DEST/etc/nftables.d"
  printf 'table bridge vopnsense_boot_guard {}\n' > "$DEST/etc/nftables.d/vopnsense_boot_guard.nft"
  assert_rc 78 "$INSTALLER" --dry-run --root "$DEST" --uninstall
  assert_contains "$OUT" "deactivate-and-restore"
  assert_file "$DEST/etc/systemd/system/vopnsensed.service"
  assert_file "$DEST/etc/vopnsense/install.toml"
  # Explicitly keeping the guard: everything else goes, the guard stays.
  assert_rc 0 "$INSTALLER" --dry-run --root "$DEST" --uninstall --keep-network-guard
  assert_no_path "$DEST/etc/systemd/system/vopnsensed.service"
  assert_file "$DEST/etc/systemd/system/vopnsense-boot-guard.service"
  assert_file "$DEST/etc/nftables.d/vopnsense_boot_guard.nft"
  local plan="$DEST/.vopnsense-install-plan"
  assert_line "$plan" "systemctl disable --now vopnsensed.service vopnsense-mgmt-guard.service vopnsense-privileged.socket vopnsense-privileged.service"
  if grep -E '^(nft|ip|networkctl|nmcli) ' "$plan"; then
    fail "uninstall changed networking"
  fi
}

# The persisted route guard (inet vopnsense_failclosed, HW-04) counts as an
# activated network like the boot guard, and is kept with the unit.
test_uninstall_refused_while_route_guard_persisted() {
  setup_release
  assert_rc 0 dry_install --runtime-root "$RR"
  mkdir -p "$DEST/etc/nftables.d"
  printf 'table inet vopnsense_failclosed {}\n' > "$DEST/etc/nftables.d/vopnsense_failclosed.nft"
  assert_rc 78 "$INSTALLER" --dry-run --root "$DEST" --uninstall
  assert_contains "$OUT" "vopnsense_failclosed.nft"
  assert_file "$DEST/etc/systemd/system/vopnsensed.service"
  printf 'table bridge vopnsense_boot_guard {}\n' > "$DEST/etc/nftables.d/vopnsense_boot_guard.nft"
  assert_rc 78 "$INSTALLER" --dry-run --root "$DEST" --uninstall
  assert_contains "$OUT" "vopnsense_boot_guard.nft, /etc/nftables.d/vopnsense_failclosed.nft"
  assert_rc 0 "$INSTALLER" --dry-run --root "$DEST" --uninstall --keep-network-guard
  assert_no_path "$DEST/etc/systemd/system/vopnsensed.service"
  assert_file "$DEST/etc/systemd/system/vopnsense-boot-guard.service"
  assert_file "$DEST/etc/nftables.d/vopnsense_boot_guard.nft"
  assert_file "$DEST/etc/nftables.d/vopnsense_failclosed.nft"
}

# The boot guard unit loads the route guard tolerantly at boot and again on
# a propagated reload of nftables.service (unless the fail-open fallback
# table is loaded), never the boot guard on reload.
test_boot_guard_unit_loads_the_route_guard() {
  local unit="$PROJECT/packaging/systemd/vopnsense-boot-guard.service"
  assert_line "$unit" "ExecStart=/usr/sbin/nft -f /etc/nftables.d/vopnsense_boot_guard.nft"
  assert_line "$unit" "ExecStart=-/usr/sbin/nft -f /etc/nftables.d/vopnsense_failclosed.nft"
  assert_line "$unit" "ExecReload=-/bin/sh -c '/usr/sbin/nft list table inet vopnsense_fallback >/dev/null 2>&1 || exec /usr/sbin/nft -f /etc/nftables.d/vopnsense_failclosed.nft'"
  assert_line "$unit" "ReloadPropagatedFrom=nftables.service"
  if grep -q '^ExecReload=.*vopnsense_boot_guard' "$unit"; then
    fail "the boot guard must not be reloaded"
  fi
  if grep -q '^ExecStop' "$unit"; then
    fail "the boot guard unit must not lift the guards"
  fi
}

# Management-link guard (port 47480 on vopmgmt0 only): unit installed and
# enabled, ruleset installed root-only-writable, started when inactive (an
# upgrade from a release without it, or no --start) and then reloaded in
# place, never restarted; the installer itself never runs nft.
test_mgmt_guard_installed_and_reloaded_in_place() {
  setup_release
  assert_rc 0 dry_install --runtime-root "$RR"
  assert_file "$DEST/etc/systemd/system/vopnsense-mgmt-guard.service"
  assert_mode "$DEST/etc/vopnsense/mgmt-guard.nft" 644
  cmp -s "$PROJECT/packaging/systemd/vopnsense-mgmt-guard.nft" "$DEST/etc/vopnsense/mgmt-guard.nft" \
    || fail "installed guard ruleset differs from the packaged one"
  local plan="$DEST/.vopnsense-install-plan"
  assert_line "$plan" "chown -h -- root:root $DEST/etc/vopnsense/mgmt-guard.nft"
  assert_line "$plan" "systemctl start vopnsense-mgmt-guard.service"
  assert_line "$plan" "systemctl reload vopnsense-mgmt-guard.service"
  local start reload enable
  enable="$(grep -n '^systemctl enable ' "$plan" | cut -d: -f1)"
  start="$(grep -n '^systemctl start vopnsense-mgmt-guard.service$' "$plan" | cut -d: -f1)"
  reload="$(grep -n '^systemctl reload vopnsense-mgmt-guard.service$' "$plan" | cut -d: -f1)"
  (( enable < start && start < reload )) || fail "guard: enable, then start, then reload"
  if grep -qE '^systemctl (restart|try-reload-or-restart|reload-or-restart) vopnsense-mgmt-guard' "$plan"; then
    fail "the guard must not be restarted (BindsTo= would restart the controller)"
  fi
  # also without --start (the controller may already be running)
  assert_rc 0 dry_install
  assert_line "$plan" "systemctl start vopnsense-mgmt-guard.service"
  assert_line "$plan" "systemctl reload vopnsense-mgmt-guard.service"
  if grep -q '^systemctl start vopnsensed' "$plan"; then fail "controller started without --start"; fi
  # but a controller that is already running is moved to the new release
  assert_line "$plan" "systemctl try-restart vopnsensed.service"
}

# VM disks below the runtime root: search-only ACL for the QEMU user on the
# root and (default ACL) on every directory created below it.
test_runtime_root_acl_for_default_qemu_user() {
  setup_release
  assert_rc 0 dry_install --runtime-root "$RR"
  local conf="$DEST/etc/tmpfiles.d/vopnsense-runtime-root.conf"
  assert_mode "$conf" 644
  local acl="u:libvirt-qemu:--x,d:u::rwx,d:g::r-x,d:o::---,d:u:libvirt-qemu:--x"
  assert_line "$conf" "a+ $RR - - - - $acl"
  local d
  for d in vm cache images; do
    assert_line "$conf" "a+ $RR/$d - - - - $acl"
  done
  assert_eq "$(grep -c '^a+ ' "$conf")" 4 "ACLs for the root and VM directories"
  assert_line "$DEST/.vopnsense-install-plan" "systemd-tmpfiles --create $conf"
  # kvm is granted by sysusers: no extra group membership
  if grep -q '^gpasswd -a vopnsense ' "$DEST/.vopnsense-install-plan"; then fail "unneeded group change"; fi
  # Reinstall with a symlink in place of a VM directory. It gets no ACL.
  rmdir "$DEST$RR/cache"
  ln -s /etc "$DEST$RR/cache"
  assert_rc 0 dry_install
  assert_line "$conf" "a+ $RR/vm - - - - $acl"
  assert_line "$conf" "a+ $RR/images - - - - $acl"
  if grep -q "$RR/cache" "$conf"; then fail "symlinked subdirectory must not get an ACL line"; fi
}

test_qemu_conf_overrides_user_and_group() {
  setup_release
  mkdir -p "$DEST/etc/libvirt"
  cat > "$DEST/etc/libvirt/qemu.conf" <<'CONF'
# user = "ignored"
user = "qemu-vm"   # comment
group = "qemuvm"
dynamic_ownership = 0
CONF
  assert_rc 0 dry_install --runtime-root "$RR"
  assert_contains "$OUT" "dynamic_ownership = 0"
  assert_line "$DEST/.vopnsense-install-plan" "gpasswd -a vopnsense qemuvm"
  grep -q '^a+ .* u:qemu-vm:--x,' "$DEST/etc/tmpfiles.d/vopnsense-runtime-root.conf" || fail "ACL for qemu-vm"
  # QEMU as root: no ACL file at all
  printf 'user = "root"\ngroup = "root"\n' > "$DEST/etc/libvirt/qemu.conf"
  assert_rc 0 dry_install
  assert_no_path "$DEST/etc/tmpfiles.d/vopnsense-runtime-root.conf"
  assert_contains "$OUT" "no ACL needed"
  # unsafe values are refused before anything changes for QEMU
  printf 'user = "a b;rm"\n' > "$DEST/etc/libvirt/qemu.conf"
  assert_rc 78 dry_install
  assert_contains "$OUT" "unsupported user or group"
  printf 'group = "+994"\n' > "$DEST/etc/libvirt/qemu.conf"
  assert_rc 0 dry_install
  assert_contains "$OUT" "QEMU group is numeric (994)"
}

# group = "root" with a non-root QEMU user: libvirt hands the console socket
# to the root group, which the controller cannot use; warned, not granted.
test_qemu_root_group_with_non_root_user_warns() {
  setup_release
  mkdir -p "$DEST/etc/libvirt"
  local g
  for g in root 0; do
    printf 'user = "libvirt-qemu"\ngroup = "%s"\n' "$g" > "$DEST/etc/libvirt/qemu.conf"
    assert_rc 0 dry_install --runtime-root "$RR"
    assert_contains "$OUT" "WARNING: /etc/libvirt/qemu.conf sets group = \"$g\""
    assert_contains "$OUT" "cannot reach the VM console"
    if grep -q '^gpasswd -a vopnsense ' "$DEST/.vopnsense-install-plan"; then fail "never joins the root group"; fi
    assert_file "$DEST/etc/tmpfiles.d/vopnsense-runtime-root.conf"
  done
}

# The ACL covers the runtime root and below; an existing parent the QEMU user
# cannot traverse (e.g. a 0750 home directory) is refused before any system
# integration file is installed. Search access through o+x, the QEMU group or
# a named-user ACL entry is accepted.
test_refuses_runtime_root_below_unsearchable_parent() {
  setup_release
  local home="$DEST/home/op"
  mkdir -p "$home"
  chmod 0750 "$home"
  assert_rc 78 dry_install --runtime-root /home/op/vopnsense-rt
  assert_contains "$OUT" "cannot traverse /home/op (a parent of the runtime root /home/op/vopnsense-rt)"
  assert_contains "$OUT" "chmod o+x /home/op"
  assert_no_path "$DEST/etc/systemd/system/vopnsensed.service"
  assert_no_path "$DEST/home/op/vopnsense-rt"
  assert_no_path "$DEST/opt/vopnsense/current"
  # o+x is enough (search only, no read)
  chmod 0751 "$home"
  assert_rc 0 dry_install --runtime-root /home/op/vopnsense-rt
  # a symlinked parent is judged by its target
  rm -rf "${DEST:?}/opt" "${DEST:?}/etc" "${DEST:?}/home/op/vopnsense-rt"
  mkdir -p "$DEST/data/op"
  chmod 0750 "$DEST/data/op"
  ln -s ../data/op "$DEST/home/link"
  assert_rc 78 dry_install --runtime-root /home/link/rt
  assert_contains "$OUT" "cannot traverse /home/link"
  # group search access for the QEMU group (qemu.conf group = the test
  # user's primary group) is accepted
  mkdir -p "$DEST/etc/libvirt"
  printf 'user = "vop-no-such-qemu"\ngroup = "%s"\n' "$(id -gn)" > "$DEST/etc/libvirt/qemu.conf"
  assert_rc 0 dry_install --runtime-root /home/link/rt
  # QEMU as root needs nothing
  rm -rf "$DEST/opt" "$DEST/etc/systemd" "$DEST/data/op/rt"
  printf 'user = "root"\n' > "$DEST/etc/libvirt/qemu.conf"
  chmod 0700 "$DEST/data/op"
  assert_rc 0 dry_install --runtime-root /home/link/rt
}

test_runtime_root_parent_acl_entry_is_accepted() {
  if ! command -v setfacl >/dev/null 2>&1 || ! command -v getfacl >/dev/null 2>&1; then
    skip "setfacl/getfacl not installed"
  fi
  setup_release
  local home="$DEST/home/op" who
  who="$(id -un nobody 2>/dev/null)" || skip "no user nobody"
  mkdir -p "$home"
  chmod 0750 "$home"
  setfacl -m "u:$who:--x" "$home" 2>/dev/null || skip "file system without POSIX ACLs"
  chmod 0750 "$home"   # recomputes the mask: the entry stays effective (r-x mask)
  mkdir -p "$DEST/etc/libvirt"
  printf 'user = "%s"\ngroup = "kvm"\n' "$who" > "$DEST/etc/libvirt/qemu.conf"
  assert_rc 0 dry_install --runtime-root /home/op/vopnsense-rt
  # a mask without x makes the entry ineffective
  rm -rf "$DEST/opt" "$DEST/etc/systemd" "$DEST/home/op/vopnsense-rt"
  chmod 0740 "$home"
  assert_rc 78 dry_install --runtime-root /home/op/vopnsense-rt
  assert_contains "$OUT" "cannot traverse /home/op"
}

# The generated tmpfiles.d ACL lines really apply (systemd-tmpfiles in --root
# mode, unprivileged on a temporary tree): the QEMU user may search the root
# and new directories below it, files and directories created later keep the
# controller's 0640/0750 base modes, and the user's entry is ineffective on
# files.
test_runtime_root_acl_applies_with_systemd_tmpfiles() {
  command -v systemd-tmpfiles >/dev/null 2>&1 || skip "systemd-tmpfiles not installed"
  if ! command -v setfacl >/dev/null 2>&1 || ! command -v getfacl >/dev/null 2>&1; then
    skip "setfacl/getfacl not installed"
  fi
  local who probe="$TEST_TMP/acl-probe"
  who="$(id -un nobody 2>/dev/null)" || skip "no user nobody"
  mkdir -p "$probe"
  setfacl -m "u:$who:--x" "$probe" 2>/dev/null || skip "file system without POSIX ACLs"
  setup_release
  mkdir -p "$DEST/etc/libvirt"
  printf 'user = "%s"\ngroup = "kvm"\n' "$who" > "$DEST/etc/libvirt/qemu.conf"
  assert_rc 0 dry_install --runtime-root "$RR"
  local conf="$DEST/etc/tmpfiles.d/vopnsense-runtime-root.conf"
  assert_rc 0 systemd-tmpfiles --create --root="$DEST" "$conf"
  local acl
  acl="$(getfacl -cpe "$DEST$RR")"
  assert_contains "$acl" "user:$who:--x"
  assert_contains "$acl" "default:user:$who:--x"
  assert_contains "$acl" "default:other::---"
  assert_contains "$(getfacl -cpe "$DEST$RR/vm")" "default:user:$who:--x"
  # created later with the default 0777/0666 request modes
  mkdir "$DEST$RR/vm/new-dir"
  : > "$DEST$RR/vm/new-file"
  assert_mode "$DEST$RR/vm/new-dir" 750
  assert_mode "$DEST$RR/vm/new-file" 640
  acl="$(getfacl -cpe "$DEST$RR/vm/new-dir")"
  grep -qE "^user:$who:--x[[:space:]]+#effective:--x\$" <<<"$acl" || fail "directory: search-only entry, effective: $acl"
  acl="$(getfacl -cpe "$DEST$RR/vm/new-file")"
  grep -qE "^user:$who:--x[[:space:]]+#effective:---\$" <<<"$acl" || fail "file: entry must be ineffective: $acl"
  assert_contains "$acl" "other::---"
  # idempotent (a+ appends; reapplying at boot changes nothing)
  assert_rc 0 systemd-tmpfiles --create --root="$DEST" "$conf"
  assert_mode "$DEST$RR" 750
}

# The top-level layout directories of vop-storage (Subdir::rel_path) that the
# installer hands over when adopting a setup-mode root.
storage_top_level_dirs() {
  sed -n -E 's/^[[:space:]]*Subdir::[A-Za-z]+ => "([a-z-]+)(\/[^"]*)?",$/\1/p' \
    "$PROJECT/shared/storage/src/runtime_root.rs" | sort -u
}

test_layout_lists_match_vop_storage() {
  local want got
  want="$(storage_top_level_dirs)"
  [[ -n "$want" ]] || fail "no Subdir paths parsed from runtime_root.rs"
  got="$(sed -n -E 's/^readonly (HELPER_)?LAYOUT_DIRS=\((.*)\)$/\2/p' "$INSTALLER" | tr ' ' '\n' | sort -u)"
  assert_eq "$got" "$want"
}

# A runtime root initialized in setup mode (RuntimeRoot::initialize_new as
# the operator: marker 0640 and the whole layout 0750, owned by the operator)
# is handed over: marker and controller directories recursively to
# vopnsense, host-capture/ to root 0700; each directory frozen root:root
# 0700 before the recursive chown, which never follows symlinks.
test_adopts_root_initialized_in_setup_mode() {
  setup_release
  local root="$DEST$RR" rel top plan="$DEST/.vopnsense-install-plan" n_freeze n_give
  mkdir -p "$root"
  chmod 0750 "$root"
  while read -r rel; do
    mkdir -p "$root/$rel"
    chmod 0750 "$root/$rel"
  done < <(sed -n -E 's/^[[:space:]]*Subdir::[A-Za-z]+ => "([^"]+)",$/\1/p' "$PROJECT/shared/storage/src/runtime_root.rs")
  printf '{"uuid":"5d0e8a6c-1f6b-4c3e-9a51-6f1c2b3d4e5f","created":"2026-12-01T00:00:00Z","schema":1}\n' > "$root/.vopnsense-root"
  chmod 0640 "$root/.vopnsense-root"
  printf 'db\n' > "$root/state/vopnsense.db"
  chmod 0666 "$root/state/vopnsense.db"
  chmod 0777 "$root/telemetry"
  # vm/ set up by hand as the old HW-12 text said (setgid): `chmod 0750`
  # alone keeps the setgid bit on a directory.
  chmod 2750 "$root/vm"
  ln -s /etc "$root/state/link"
  assert_rc 0 dry_install --runtime-root "$RR"
  assert_contains "$OUT" "handing the root over to vopnsense"
  assert_line "$DEST/etc/vopnsense/install.toml" 'runtime_root_uuid = "5d0e8a6c-1f6b-4c3e-9a51-6f1c2b3d4e5f"'
  assert_line "$plan" "[in $RR] chown -h -- vopnsense:vopnsense ./.vopnsense-root"
  assert_mode "$root/.vopnsense-root" 640
  while read -r top; do
    if [[ "$top" == "host-capture" ]]; then
      assert_line "$plan" "[in $RR] chown -R -P --no-dereference -- root:root ./$top"
      assert_mode "$root/$top" 700
      continue
    fi
    n_freeze="$(grep -n -xF "[in $RR] chown -h -- root:root ./$top" "$plan" | cut -d: -f1)"
    n_give="$(grep -n -xF "[in $RR] chown -R -P --no-dereference -- vopnsense:vopnsense ./$top" "$plan" | cut -d: -f1)"
    [[ -n "$n_freeze" && -n "$n_give" && $n_freeze -lt $n_give ]] || fail "$top: freeze ($n_freeze) before hand-over ($n_give)"
    assert_mode "$root/$top" 750
  done < <(storage_top_level_dirs)
  assert_mode "$root/state/vopnsense.db" 640
  assert_mode "$root/telemetry" 750
  assert_mode "$root/telemetry/exports" 750
  [[ -L "$root/state/link" ]] || fail "symlink must be left as is"
  assert_mode /etc 755
  # every recursive or plain chown in the root is no-follow
  if grep -F "[in $RR] chown" "$plan" | grep -v -- ' -h ' | grep -v -- '--no-dereference'; then
    fail "a chown may follow symlinks"
  fi
  # the handover happens while the root itself is still root-owned 0700
  n_freeze="$(grep -n -xF "[in $RR] chown -R -P --no-dereference -- vopnsense:vopnsense ./state" "$plan" | cut -d: -f1)"
  n_give="$(grep -n -xF "[in $RR] chown -h -- vopnsense:vopnsense ." "$plan" | cut -d: -f1)"
  [[ $n_freeze -lt $n_give ]] || fail "root handed over before its content"
}

# libvirt installed after the service: its daemons re-apply the ACL file
# before they start; the drop-ins go with the ACL file.
test_libvirt_dropins_reapply_runtime_root_acl() {
  setup_release
  assert_rc 0 dry_install --runtime-root "$RR"
  local unit f
  for unit in libvirtd.service virtqemud.service; do
    f="$DEST/etc/systemd/system/$unit.d/50-vopnsense-runtime-acl.conf"
    assert_mode "$f" 644
    assert_line "$f" "ExecStartPre=-/usr/bin/systemd-tmpfiles --create /etc/tmpfiles.d/vopnsense-runtime-root.conf"
  done
  # QEMU as root: no ACL, no drop-ins
  mkdir -p "$DEST/etc/libvirt"
  printf 'user = "root"\ngroup = "root"\n' > "$DEST/etc/libvirt/qemu.conf"
  assert_rc 0 dry_install
  assert_no_path "$DEST/etc/systemd/system/libvirtd.service.d"
  rm -f "$DEST/etc/libvirt/qemu.conf"
  assert_rc 0 dry_install
  assert_file "$DEST/etc/systemd/system/virtqemud.service.d/50-vopnsense-runtime-acl.conf"
  assert_rc 0 "$INSTALLER" --dry-run --root "$DEST" --uninstall
  assert_no_path "$DEST/etc/systemd/system/libvirtd.service.d"
  assert_no_path "$DEST/etc/systemd/system/virtqemud.service.d"
}

# HW-12: the VM directories (vm/, cache/, images/) belong to the controller
# user, 0750, without setgid or sticky bit, after every install and upgrade
# (only the directory inodes; before the root itself is handed over).
test_vm_dirs_normalized_on_install_and_upgrade() {
  setup_release
  local plan="$DEST/.vopnsense-install-plan" d n_vm n_root
  assert_rc 0 dry_install --runtime-root "$RR"
  for d in vm cache images; do
    [[ -d "$DEST$RR/$d" && ! -L "$DEST$RR/$d" ]] || fail "missing VM directory on fresh install: $d"
    assert_mode "$DEST$RR/$d" 750
    assert_line "$plan" "[in $RR] chown -h -- vopnsense:vopnsense ./$d"
  done
  chmod 2770 "$DEST$RR/vm"
  chmod 3777 "$DEST$RR/cache"
  chmod 0700 "$DEST$RR/images"
  printf 'existing disk\n' > "$DEST$RR/vm/system.qcow2"
  chmod 0600 "$DEST$RR/vm/system.qcow2"
  # upgrade: the runtime root comes from install.toml
  assert_rc 0 dry_install
  for d in vm cache images; do
    assert_mode "$DEST$RR/$d" 750
    assert_line "$plan" "[in $RR] chown -h -- vopnsense:vopnsense ./$d"
  done
  # files inside keep their mode (normalize_vm_dirs changes only the
  # directory inodes; a dry-run reinstall also re-runs the setup-mode
  # adoption, whose recursive pass leaves a 0600 file as it is)
  assert_mode "$DEST$RR/vm/system.qcow2" 600
  assert_eq "$(cat "$DEST$RR/vm/system.qcow2")" "existing disk"
  n_vm="$(grep -n -xF "[in $RR] chown -h -- vopnsense:vopnsense ./vm" "$plan" | tail -n 1 | cut -d: -f1)"
  n_root="$(grep -n -xF "[in $RR] chown -h -- vopnsense:vopnsense ." "$plan" | tail -n 1 | cut -d: -f1)"
  [[ -n "$n_vm" && -n "$n_root" && $n_vm -lt $n_root ]] || fail "vm/ ($n_vm) normalized before the root is handed over ($n_root)"
  # idempotent
  assert_rc 0 dry_install
  for d in vm cache images; do
    assert_mode "$DEST$RR/$d" 750
  done
}

# Older installers could leave a marked root with downloaded images but
# neither parent directory for qemu-img and fallocate.
test_reinstall_repairs_missing_vm_directories() {
  setup_release
  assert_rc 0 dry_install --runtime-root "$RR"
  local root="$DEST$RR" marker d
  marker="$(cat "$root/.vopnsense-root")"
  printf 'verified image\n' > "$root/images/appliance.img"
  rmdir "$root/vm" "$root/cache"
  assert_rc 0 dry_install
  assert_eq "$(cat "$root/.vopnsense-root")" "$marker"
  assert_eq "$(cat "$root/images/appliance.img")" "verified image"
  for d in vm cache; do
    assert_mode "$root/$d" 750
    assert_line "$DEST/.vopnsense-install-plan" "[in $RR] chown -h -- vopnsense:vopnsense ./$d"
    assert_contains "$(cat "$DEST/etc/tmpfiles.d/vopnsense-runtime-root.conf")" "a+ $RR/$d - - - - u:libvirt-qemu:--x,"
  done
}

# A symlinked VM directory is reported and never followed. The warning text
# is normalize_vm_dirs' own: in dry-run the marker belongs to the test user,
# so adopt_marked_root also runs and logs its "is not a directory" line.
test_vm_dir_symlink_left_untouched() {
  setup_release
  local victim="$TEST_TMP/victim" plan="$DEST/.vopnsense-install-plan"
  mkdir "$victim"
  chmod 2755 "$victim"
  assert_rc 0 dry_install --runtime-root "$RR"
  rmdir "$DEST$RR/vm"
  ln -s "$victim" "$DEST$RR/vm"
  assert_rc 0 dry_install
  assert_contains "$OUT" "VM directory vm is a symlink or not a directory; owner and mode not normalized"
  assert_mode "$victim" 2755
  if grep -qxF "[in $RR] chown -h -- vopnsense:vopnsense ./vm" "$plan"; then
    fail "a symlinked vm/ must not be chowned"
  fi
}
