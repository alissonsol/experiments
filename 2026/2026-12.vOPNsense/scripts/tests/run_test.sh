#!/usr/bin/env bash
# Requirements: DEV-006, APP-004
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42b335db-92e0-473d-a743-5f2213d203ff
# run.sh: options, exit 78 without a successful build, delegation to
# dist/current/bin/vopnsensectl open-gui (argv and environment), the native
# default in a graphical session, the sg re-run for a session that lacks the
# operators' group, release mismatch and authorized upgrades, the untested
# warning and --skeleton. All installations and commands are fixtures.
# shellcheck shell=bash disable=SC2329

mk_run_root() {
  R="$TEST_TMP/proj"
  mkdir -p "$R/scripts/dev"
  cp "$PROJECT/run.sh" "$R/"
  # The host's own group database must not decide the tests: by default the
  # operators' group does not exist (getent exits 2), as before installation.
  mkdir -p "$TEST_TMP/bin"
  printf '#!/usr/bin/env bash\nexit 2\n' > "$TEST_TMP/bin/getent"
  chmod 0755 "$TEST_TMP/bin/getent"
  # Never query or start the test host's real services.
  fake_cmd "$TEST_TMP/bin/systemctl" 1
  export PATH="$TEST_TMP/bin:$PATH"
  export VOP_INSTALLED_PREFIX="$TEST_TMP/opt/current"
  unset VOPNSENSE_RUN_SG VOPNSENSE_API_SOCK VOP_UPGRADE_FROM DISPLAY WAYLAND_DISPLAY
}

# mk_admin_group MEMBERS PROCESS_GROUPS: stub getent, id and sg. The group
# database lists MEMBERS in vopnsense-admin; this process is "tester" with
# PROCESS_GROUPS; sg logs its argv and runs the command.
mk_admin_group() {
  cat > "$TEST_TMP/bin/getent" <<STUB
#!/usr/bin/env bash
[[ "\$1 \$2" == "group vopnsense-admin" ]] || exit 2
printf 'vopnsense-admin:x:972:%s\n' "$1"
STUB
  cat > "$TEST_TMP/bin/id" <<STUB
#!/usr/bin/env bash
case "\$1" in
  -un) printf 'tester\n' ;;
  -Gn) printf '%s\n' "$2" ;;
  *) exit 1 ;;
esac
STUB
  cat > "$TEST_TMP/bin/sg" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$TEST_TMP/sg.log"
[[ "\$2" == "-c" ]] || exit 64
exec bash -c "\$3"
STUB
  chmod 0755 "$TEST_TMP/bin/getent" "$TEST_TMP/bin/id" "$TEST_TMP/bin/sg"
}

# mk_current [EXIT]: dist/current -> releases/<id> with BUILD_OK and a stub
# vopnsensectl that logs argv and the release/project environment.
mk_current() {
  local rel="$R/dist/releases/20261214T000000Z-abc"
  mkdir -p "$rel/bin"
  : > "$rel/BUILD_OK"
  cat > "$rel/bin/vopnsensectl" <<STUB
#!/usr/bin/env bash
printf 'argv=%s\n' "\$*" >> "$TEST_TMP/ctl.log"
printf 'release=%s\n' "\$VOPNSENSE_RELEASE_DIR" >> "$TEST_TMP/ctl.log"
printf 'project=%s\n' "\$VOPNSENSE_PROJECT_DIR" >> "$TEST_TMP/ctl.log"
if [[ "\$*" == "operations list" ]]; then
  [[ "\$VOPNSENSE_API_SOCK" == /run/vopnsense/api.sock ]] || exit 69
  if [[ -e "$TEST_TMP/ctl-error" ]]; then exit "\$(cat "$TEST_TMP/ctl-error")"; fi
  cat "$TEST_TMP/operations.json" || exit 69
fi
exit ${1:-0}
STUB
  chmod 0755 "$rel/bin/vopnsensectl"
  ln -sfn releases/20261214T000000Z-abc "$R/dist/current"
  REL="$(cd "$rel" && pwd -P)"
}

test_help_and_usage_errors() {
  mk_run_root
  assert_rc 0 "$R/run.sh" --help
  assert_contains "$OUT" "--browser"
  assert_contains "$OUT" "78 no successful build"
  assert_rc 64 "$R/run.sh" --bogus
  assert_rc 64 "$R/run.sh" --native --browser
  assert_contains "$OUT" "mutually exclusive"
  assert_rc 64 "$R/run.sh" --skeleton --native
  assert_rc 64 "$R/run.sh" --skeleton --upgrade-service
  assert_rc 64 "$R/run.sh" --skeleton -- x
}

test_exit_78_without_successful_build() {
  mk_run_root
  assert_rc 78 "$R/run.sh"
  assert_contains "$OUT" "No successful build. Run ./build.sh"
  # a release without BUILD_OK does not count
  mk_current
  rm "$R/dist/current/BUILD_OK"
  assert_rc 78 "$R/run.sh"
  assert_no_path "$TEST_TMP/ctl.log"
}

test_exit_78_when_build_lacks_vopnsensectl() {
  mk_run_root
  mk_current
  rm "$REL/bin/vopnsensectl"
  assert_rc 78 "$R/run.sh"
  assert_contains "$OUT" "no bin/vopnsensectl"
}

test_delegates_to_open_gui_from_any_directory() {
  mk_run_root
  mk_current
  mkdir -p "$TEST_TMP/elsewhere"
  (cd "$TEST_TMP/elsewhere" && "$R/run.sh") || fail "run.sh failed"
  assert_line "$TEST_TMP/ctl.log" "argv=open-gui"
  assert_line "$TEST_TMP/ctl.log" "release=$REL"
  assert_line "$TEST_TMP/ctl.log" "project=$(cd "$R" && pwd -P)"
  rm "$TEST_TMP/ctl.log"
  assert_rc 0 "$R/run.sh" --browser -- --port 47443
  assert_line "$TEST_TMP/ctl.log" "argv=open-gui --browser --port 47443"
  rm "$TEST_TMP/ctl.log"
  assert_rc 0 "$R/run.sh" --native --native
  assert_line "$TEST_TMP/ctl.log" "argv=open-gui --native"
}

test_native_gui_is_the_default_in_a_graphical_session() {
  mk_run_root
  mk_current
  : > "$REL/bin/vopnsense-native"
  chmod 0755 "$REL/bin/vopnsense-native"
  WAYLAND_DISPLAY=wayland-0 DISPLAY='' assert_rc 0 "$R/run.sh"
  assert_line "$TEST_TMP/ctl.log" "argv=open-gui --native"
  rm "$TEST_TMP/ctl.log"
  WAYLAND_DISPLAY='' DISPLAY=:0 assert_rc 0 "$R/run.sh" --browser
  assert_line "$TEST_TMP/ctl.log" "argv=open-gui --browser"
  rm "$TEST_TMP/ctl.log"
  # no graphical session: open-gui prints the status and the URL
  WAYLAND_DISPLAY='' DISPLAY='' assert_rc 0 "$R/run.sh"
  assert_line "$TEST_TMP/ctl.log" "argv=open-gui"
  rm "$TEST_TMP/ctl.log"
  # a build without the native GUI: open-gui decides (browser URL)
  rm "$REL/bin/vopnsense-native"
  WAYLAND_DISPLAY=wayland-0 assert_rc 0 "$R/run.sh"
  assert_line "$TEST_TMP/ctl.log" "argv=open-gui"
}

test_reruns_through_sg_when_the_session_lacks_the_admin_group() {
  mk_run_root
  mk_current
  mk_admin_group "alice,tester" "tester adm sudo"
  assert_rc 0 "$R/run.sh" --native -- --x "a b"
  assert_contains "$OUT" "continuing through sg vopnsense-admin"
  [[ "$(wc -l < "$TEST_TMP/sg.log")" -eq 1 ]] || fail "sg must run exactly once"
  grep -q '^vopnsense-admin -c ' "$TEST_TMP/sg.log" || fail "sg argv: $(cat "$TEST_TMP/sg.log")"
  # the re-run keeps every argument, quoting included
  assert_line "$TEST_TMP/ctl.log" "argv=open-gui --native --x a b"
}

test_no_sg_when_not_needed_or_not_possible() {
  mk_run_root
  mk_current
  # the process already has the group
  mk_admin_group "tester" "tester vopnsense-admin"
  assert_rc 0 "$R/run.sh" --native
  assert_no_path "$TEST_TMP/sg.log"
  # the group does not list this user (not an operator: the socket refuses)
  mk_admin_group "alice" "tester"
  assert_rc 0 "$R/run.sh" --native
  assert_no_path "$TEST_TMP/sg.log"
  # a name that only contains the user's name is no match
  mk_admin_group "tester2,xtester" "tester"
  assert_rc 0 "$R/run.sh" --native
  assert_no_path "$TEST_TMP/sg.log"
  # loop guard: already re-run once
  mk_admin_group "tester" "tester"
  VOPNSENSE_RUN_SG=1 assert_rc 0 "$R/run.sh" --native
  assert_no_path "$TEST_TMP/sg.log"
}

test_propagates_vopnsensectl_status() {
  mk_run_root
  mk_current 69
  assert_rc 69 "$R/run.sh"
  mk_current 77
  assert_rc 77 "$R/run.sh" --native
}

test_warns_about_untested_build() {
  mk_run_root
  mk_current
  printf '{"tests":"skipped"}\n' > "$REL/BUILD_INFO"
  assert_rc 0 "$R/run.sh"
  assert_contains "$OUT" "UNTESTED"
  printf '{"tests":"run"}\n' > "$REL/BUILD_INFO"
  assert_rc 0 "$R/run.sh"
  assert_not_contains "$OUT" "UNTESTED"
}

# Exercise the real wrapper. A fake pkexec copies only the test release and
# changes the scratch symlink, matching an installed upgrade.
mk_older_install() {
  mk_run_root
  mk_current
  mkdir -p "$R/scripts/host" "$R/scripts/lib"
  cp "$PROJECT/scripts/host/install-service.sh" "$R/scripts/host/"
  cp "$PROJECT/scripts/lib/common.sh" "$R/scripts/lib/"
  fake_cmd "$REL/libexec/vopnsense-install" 99
  printf '{"version":"0.1.0","release":"%s","tests":"run"}\n' "${REL##*/}" > "$REL/BUILD_INFO"
  printf 'local manifest\n' > "$REL/SHA256SUMS"
  OLD="$TEST_TMP/opt/releases/20261213T000000Z-abc"
  mkdir -p "$OLD"
  cp -a "$REL/." "$OLD/"
  printf '{"version":"0.1.0","release":"%s","tests":"run"}\n' "${OLD##*/}" > "$OLD/BUILD_INFO"
  printf 'installed manifest\n' > "$OLD/SHA256SUMS"
  ln -s "$OLD" "$VOP_INSTALLED_PREFIX"
  printf '{"operations":[{"state":"failed"},{"state":"succeeded"}]}\n' > "$TEST_TMP/operations.json"
  fake_cmd "$TEST_TMP/bin/zenity" 1
  fake_cmd "$TEST_TMP/bin/notify-send" 0
  export VOP_PKEXEC="$TEST_TMP/bin/pkexec"
  cat > "$VOP_PKEXEC" <<STUB
#!/usr/bin/env bash
set -eu
printf '%s\n' "\$*" >> "$VOP_PKEXEC.log"
[[ "\$*" == "$VOP_INSTALLED_PREFIX/libexec/vopnsense-install --release $REL --start" ]] || exit 99
cp -a "$REL" "$TEST_TMP/opt/releases/"
ln -sfn "$TEST_TMP/opt/releases/${REL##*/}" "$VOP_INSTALLED_PREFIX"
STUB
  chmod 0755 "$VOP_PKEXEC"
}

test_mismatch_warns_by_release_id_and_preserves_recovery() {
  mk_older_install
  assert_rc 0 "$R/run.sh" --browser
  assert_contains "$OUT" "${OLD##*/}"
  assert_contains "$OUT" "${REL##*/}"
  assert_contains "$OUT" "--upgrade-service"
  assert_line "$TEST_TMP/ctl.log" "argv=open-gui --browser"
  DISPLAY=:0 assert_rc 0 "$R/run.sh" --native
  assert_contains "$(cat "$TEST_TMP/bin/zenity.log")" "--default-cancel"
  assert_line "$TEST_TMP/ctl.log" "argv=open-gui --native"
  assert_not_contains "$(cat "$TEST_TMP/ctl.log")" "operations list"
  assert_no_path "$VOP_PKEXEC.log"
}

test_upgrade_checked_installed_installer_and_rechecks_manifest() {
  mk_older_install
  assert_rc 0 "$R/run.sh" --upgrade-service --browser
  assert_line "$TEST_TMP/ctl.log" "argv=operations list"
  assert_line "$TEST_TMP/ctl.log" "argv=open-gui --browser"
  assert_line "$VOP_PKEXEC.log" "$VOP_INSTALLED_PREFIX/libexec/vopnsense-install --release $REL --start"
  DISPLAY=:0 assert_rc 0 "$R/run.sh"
  assert_not_contains "$OUT" "WARNING"
  assert_no_path "$TEST_TMP/bin/zenity.log"
  assert_rc 0 "$R/run.sh" --upgrade-service
  assert_contains "$OUT" "already installed"
  printf 'different content\n' > "$VOP_INSTALLED_PREFIX/SHA256SUMS"
  assert_rc 0 "$R/run.sh"
  assert_contains "$OUT" "releases differ"
  assert_eq "$(wc -l < "$VOP_PKEXEC.log")" 1
}

test_upgrade_graphical_acceptance_and_authorization_denied() {
  mk_older_install
  fake_cmd "$TEST_TMP/bin/zenity" 0
  fake_cmd "$VOP_PKEXEC" 126
  WAYLAND_DISPLAY=wayland-0 assert_rc 77 "$R/run.sh" --native
  assert_contains "$(cat "$TEST_TMP/bin/zenity.log")" "Upgrade and restart"
  assert_contains "$OUT" "upgrade failed"
  assert_file "$VOP_PKEXEC.log"
  assert_not_contains "$(cat "$TEST_TMP/ctl.log")" "open-gui"
  assert_eq "$(readlink "$VOP_INSTALLED_PREFIX")" "$OLD"
}

test_upgrade_deferred_on_queued_running_or_unknown_operations() {
  mk_older_install
  local response
  for response in '{"operations":[{"state":"running"}]}' '{"operations":[{"state":"queued"}]}' '{}' invalid; do
    printf '%s\n' "$response" > "$TEST_TMP/operations.json"
    assert_rc 75 "$R/run.sh" --upgrade-service
    assert_contains "$OUT" "Upgrade deferred"
  done
  rm "$TEST_TMP/operations.json"
  assert_rc 75 "$R/run.sh" --upgrade-service
  assert_no_path "$VOP_PKEXEC.log"
}

mk_stopped_controller() {
  cat > "$TEST_TMP/unit" <<'STATE'
LoadState=loaded
ActiveState=inactive
SubState=dead
UnitFileState=disabled
Job=
MainPID=0
Result=success
STATE
  cat > "$TEST_TMP/bin/systemctl" <<STUB
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$TEST_TMP/systemctl.log"
case "\$1" in
  show) cat "$TEST_TMP/unit" ;;
  start) [[ "\$2" == vopnsensed.service && ! -e "$TEST_TMP/start-denied" ]] ;;
  *) exit 99 ;;
esac
STUB
  printf '%s\n' 69 > "$TEST_TMP/ctl-error"
}

test_upgrade_after_offline_restore_starts_the_installed_controller() {
  mk_older_install
  mk_stopped_controller
  fake_cmd "$TEST_TMP/bin/zenity" 0
  WAYLAND_DISPLAY=wayland-0 assert_rc 0 "$R/run.sh"
  assert_contains "$OUT" "start it once"
  assert_line "$VOP_PKEXEC.log" "$VOP_INSTALLED_PREFIX/libexec/vopnsense-install --release $REL --start"
  assert_line "$TEST_TMP/ctl.log" "argv=open-gui"
  assert_not_contains "$(cat "$TEST_TMP/systemctl.log")" "start vopnsensed"
}

test_stopped_upgrade_requires_clean_systemd_state_and_unreachable_api() {
  mk_older_install
  local change response
  for change in LoadState=not-found ActiveState=active ActiveState=activating SubState=running UnitFileState=enabled MainPID=32 Job=27 Result=exit-code; do
    mk_stopped_controller
    sed -i "s/^${change%%=*}=.*/$change/" "$TEST_TMP/unit"
    assert_rc 75 "$R/run.sh" --upgrade-service
  done
  mk_stopped_controller
  sed -i '/^Job=/d' "$TEST_TMP/unit"
  assert_rc 75 "$R/run.sh" --upgrade-service
  mk_stopped_controller
  printf '%s\n' 77 > "$TEST_TMP/ctl-error"
  assert_rc 75 "$R/run.sh" --upgrade-service
  rm "$TEST_TMP/ctl-error"
  for response in '{"operations":[{"state":"running"}]}' '{"operations":[{"state":"queued"}]}' '{}' invalid; do
    printf '%s\n' "$response" > "$TEST_TMP/operations.json"
    assert_rc 75 "$R/run.sh" --upgrade-service
  done
  assert_no_path "$VOP_PKEXEC.log"
  assert_not_contains "$(cat "$TEST_TMP/ctl.log")" "open-gui"
}

test_stopped_matching_install_needs_consent_for_one_time_start() {
  mk_older_install
  ln -sfn "$REL" "$VOP_INSTALLED_PREFIX"
  mk_stopped_controller
  assert_rc 69 "$R/run.sh"
  assert_contains "$OUT" "sudo systemctl start vopnsensed.service"
  DISPLAY=:0 assert_rc 69 "$R/run.sh"
  assert_not_contains "$(cat "$TEST_TMP/systemctl.log")" "start vopnsensed"
  assert_no_path "$TEST_TMP/ctl.log"
  fake_cmd "$TEST_TMP/bin/zenity" 0
  touch "$TEST_TMP/start-denied"
  DISPLAY=:0 assert_rc 69 "$R/run.sh"
  assert_contains "$OUT" "Controller start failed"
  assert_no_path "$TEST_TMP/ctl.log"
  rm "$TEST_TMP/start-denied"
  DISPLAY=:0 assert_rc 0 "$R/run.sh"
  assert_line "$TEST_TMP/systemctl.log" "start vopnsensed.service"
  assert_line "$TEST_TMP/ctl.log" "argv=open-gui"
  assert_no_path "$VOP_PKEXEC.log"
}

test_upgrade_skips_custom_socket_missing_or_untested_installs() {
  mk_older_install
  VOPNSENSE_API_SOCK=@developer assert_rc 0 "$R/run.sh"
  assert_not_contains "$OUT" "WARNING"
  VOPNSENSE_API_SOCK=@developer assert_rc 78 "$R/run.sh" --upgrade-service
  printf '{"tests":"skipped"}\n' > "$REL/BUILD_INFO"
  assert_rc 78 "$R/run.sh" --upgrade-service
  assert_contains "$OUT" "UNTESTED"
  rm "$OLD/libexec/vopnsense-install"
  assert_rc 0 "$R/run.sh"
  assert_contains "$OUT" "missing or inaccessible"
  assert_rc 78 "$R/run.sh" --upgrade-service
  rm "$VOP_INSTALLED_PREFIX"
  assert_rc 78 "$R/run.sh" --upgrade-service
  assert_no_path "$VOP_PKEXEC.log"
}

test_upgrade_refuses_downgrade_and_stale_install_success() {
  mk_older_install
  fake_cmd "$VOP_PKEXEC" 0
  assert_rc 78 "$R/run.sh" --upgrade-service
  assert_contains "$OUT" "still differs"
  mv "$OLD" "$TEST_TMP/opt/releases/20261215T000000Z-abc"
  ln -sfn "$TEST_TMP/opt/releases/20261215T000000Z-abc" "$VOP_INSTALLED_PREFIX"
  assert_rc 78 "$R/run.sh" --upgrade-service
  assert_contains "$OUT" "installed build is newer"
  assert_eq "$(wc -l < "$VOP_PKEXEC.log")" 1
}

test_skeleton_runs_tree_check_only() {
  mk_run_root
  fake_cmd "$R/scripts/dev/check-tree.sh" 0
  assert_rc 0 "$R/run.sh" --skeleton
  assert_contains "$OUT" "nothing was launched"
  assert_file "$R/scripts/dev/check-tree.sh.log"
  fake_cmd "$R/scripts/dev/check-tree.sh" 1
  assert_rc 1 "$R/run.sh" --skeleton
}
