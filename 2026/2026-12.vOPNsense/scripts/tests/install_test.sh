#!/usr/bin/env bash
# Requirements: APP-002, APP-005, DAT-001, DAT-003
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
  assert_line "$plan" "systemctl enable vopnsense-boot-guard.service vopnsense-privileged.socket vopnsensed.service"
  grep -q '^systemd-creds encrypt --with-key=auto --name=vopnsense-master - ' "$plan" || fail "no systemd-creds step"
  assert_not_contains "$(cat "$plan")" "systemctl start vopnsensed.service" "plan without --start"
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
  assert_line "$DEST/.vopnsense-install-plan" "systemctl start vopnsensed.service"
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
  assert_rc 64 dry_install --runtime-root "$HOME/git/vOPNsense/.data"
  assert_no_path "$DEST/etc/vopnsense/install.toml"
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
  assert_line "$DEST/.vopnsense-install-plan" \
    "systemctl disable --now vopnsensed.service vopnsense-privileged.socket vopnsense-privileged.service vopnsense-boot-guard.service"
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
  assert_line "$DEST/.vopnsense-install-plan" "systemctl start vopnsensed.service"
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
  assert_line "$plan" "systemctl disable --now vopnsensed.service vopnsense-privileged.socket vopnsense-privileged.service"
  if grep -E '^(nft|ip|networkctl|nmcli) ' "$plan"; then
    fail "uninstall changed networking"
  fi
}
