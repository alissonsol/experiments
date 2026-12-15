#!/usr/bin/env bash
# Requirements: DEV-006, APP-004
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42b335db-92e0-473d-a743-5f2213d203ff
# run.sh: options, exit 78 without a successful build, delegation to
# dist/current/bin/vopnsensectl open-gui (argv and environment), the
# untested-build warning and --skeleton. Uses a scratch copy of run.sh with a
# fake dist/current and a stub vopnsensectl.
# shellcheck shell=bash disable=SC2329

mk_run_root() {
  R="$TEST_TMP/proj"
  mkdir -p "$R/scripts/dev"
  cp "$PROJECT/run.sh" "$R/"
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

test_skeleton_runs_tree_check_only() {
  mk_run_root
  fake_cmd "$R/scripts/dev/check-tree.sh" 0
  assert_rc 0 "$R/run.sh" --skeleton
  assert_contains "$OUT" "nothing was launched"
  assert_file "$R/scripts/dev/check-tree.sh.log"
  fake_cmd "$R/scripts/dev/check-tree.sh" 1
  assert_rc 1 "$R/run.sh" --skeleton
}
