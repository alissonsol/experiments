#!/usr/bin/env bash
# Requirements: DEV-005, DEV-001
# build.sh: argument parsing and exit codes, step bookkeeping and summary,
# final_status precedence, prerequisite/tree steps, lock-error detection,
# the vitest coverage gate, write_manifest/finalize_stage/copy_packaging (the
# assembled release passes vopnsense-install --dry-run), promotion and
# retention (protected releases). build.sh is sourced from a copy in a
# temporary project (its BASH_SOURCE guard defines the functions only).
# shellcheck shell=bash disable=SC2329,SC2034,SC1091,SC2016

# mk_root: a scratch project with build.sh, packaging/ and version records.
mk_root() {
  P="$TEST_TMP/proj"
  mkdir -p "$P/bazel/dependencies" "$P/scripts/dev" "$P/scripts/bootstrap"
  cp "$PROJECT/build.sh" "$P/"
  cp -R "$PROJECT/packaging" "$P/"
  cp "$PROJECT/Cargo.toml" "$P/"
  cp "$PROJECT/bazel/dependencies/versions.bzl" "$P/bazel/dependencies/"
  printf '9.0.0\n' > "$P/.bazelversion"
}

# load_build: source the copy (defines functions, runs nothing).
load_build() {
  mk_root
  # shellcheck source=/dev/null
  . "$P/build.sh"
  LOG_DIR="$TEST_TMP/logs"
  mkdir -p "$LOG_DIR"
}

test_help_and_usage_exit_codes() {
  mk_root
  assert_rc 0 "$P/build.sh" --help
  assert_contains "$OUT" "--skip-tests"
  assert_contains "$OUT" "--no-native"
  assert_contains "$OUT" "--jobs N"
  assert_contains "$OUT" "--bazel"
  assert_contains "$OUT" "75 lock mismatch"
  assert_rc 0 "$P/build.sh" -h
  assert_rc 64 "$P/build.sh" --bogus
  assert_contains "$OUT" "Unknown option: --bogus"
  assert_rc 64 "$P/build.sh" --jobs
  assert_rc 64 "$P/build.sh" --jobs 0
  assert_rc 64 "$P/build.sh" --jobs abc
  assert_rc 64 "$P/build.sh" --jobs=-3
  assert_rc 64 "$P/build.sh" --skeleton --locked
  assert_rc 64 "$P/build.sh" --skeleton --jobs 2
  assert_no_path "$P/dist/current"
}

test_parse_args_sets_options_and_jobs() {
  load_build
  CARGO_BUILD_JOBS=""
  parse_args --locked --skip-tests --no-native --bazel --offline --skip-prereq --jobs 7
  assert_eq "$LOCKED$SKIP_TESTS$NO_NATIVE$USE_BAZEL$OFFLINE$SKIP_PREREQ" "111111" "flags"
  assert_eq "$JOBS" "7" "jobs"
  assert_eq "$CARGO_BUILD_JOBS" "7" "exported jobs"
}

test_parse_args_jobs_defaults() {
  load_build
  CARGO_BUILD_JOBS=5
  parse_args
  assert_eq "$JOBS" "5" "jobs from CARGO_BUILD_JOBS"
  JOBS=""
  CARGO_BUILD_JOBS=""
  parse_args --jobs=3
  assert_eq "$JOBS" "3" "--jobs=N"
  JOBS=""
  CARGO_BUILD_JOBS="bogus"
  parse_args
  assert_eq "$JOBS" "$(nproc)" "jobs default nproc"
}

test_final_status_precedence() {
  load_build
  assert_eq "$(final_status)" "0" "clean"
  TEST_FAILED=1
  assert_eq "$(final_status)" "71" "test failure"
  BUILD_FAILED=1
  assert_eq "$(final_status)" "70" "build beats test"
  LOCK_FAILED=1
  assert_eq "$(final_status)" "75" "lock beats build"
}

test_record_and_summary_table() {
  load_build
  record "alpha" "PASS" 2>/dev/null
  record "a much longer step name" "SKIPPED (--no-native)" 2>/dev/null
  fail_test "unit tests" "3 failed" 2>/dev/null
  fail_build "release" 2>/dev/null
  local table
  table="$(summary 2>&1)"
  assert_contains "$table" "STEP"
  assert_contains "$table" "alpha                    PASS"
  assert_contains "$table" "a much longer step name  SKIPPED (--no-native)"
  assert_contains "$table" "unit tests               FAIL (3 failed)"
  assert_contains "$table" "release                  FAIL"
  assert_eq "$TEST_FAILED$BUILD_FAILED" "11" "failure classes"
  assert_eq "${#STEP_NAMES[@]}" "4" "steps recorded"
}

test_skip_flags_record_skipped_never_pass() {
  load_build
  SKIP_TESTS=1
  NO_NATIVE=1
  step_cargo_test 2>/dev/null
  step_rust_coverage 2>/dev/null
  step_pester 2>/dev/null
  step_shell_tests 2>/dev/null
  step_native 2>/dev/null
  local r
  for r in "${STEP_RESULTS[@]}"; do
    [[ "$r" == SKIPPED* ]] || fail "expected SKIPPED, got $r"
  done
  assert_eq "${#STEP_RESULTS[@]}" "5" "steps"
  assert_eq "$(final_status)" "0" "skips are not failures"
}

test_ui_without_package_json_is_skipped() {
  load_build
  step_ui 2>/dev/null
  assert_eq "${STEP_RESULTS[*]}" "SKIPPED (no package.json) SKIPPED (no package.json) SKIPPED (no package.json) SKIPPED (no package.json)" "ui"
}

test_prereq_step_exit_69_when_missing() {
  load_build
  fake_cmd "$TEST_TMP/prereq" 1
  PREREQ="$TEST_TMP/prereq"
  SKIP_PREREQ=1
  assert_rc 69 step_prereq
  assert_contains "$OUT" "FAIL (missing; --skip-prereq/--offline set)"
  assert_line "$TEST_TMP/prereq.log" "--check"
  # without --skip-prereq the installer runs; its failure is still 69
  rm -f "$TEST_TMP/prereq.log"
  SKIP_PREREQ=0
  assert_rc 69 step_prereq
  assert_line "$TEST_TMP/prereq.log" "--install"
  fake_cmd "$TEST_TMP/ok" 0
  PREREQ="$TEST_TMP/ok"
  step_prereq 2>/dev/null
  assert_eq "${STEP_RESULTS[-1]}" "PASS" "prereq ok"
}

test_tree_step_failure_is_a_build_failure() {
  load_build
  fake_cmd "$P/scripts/dev/check-tree.sh" 1
  step_tree >/dev/null 2>&1
  assert_eq "$BUILD_FAILED" "1" "build failed"
  assert_eq "$(final_status)" "70" "exit 70"
  assert_contains "${STEP_RESULTS[-1]}" "FAIL (see "
  fake_cmd "$P/scripts/dev/check-tree.sh" 0
  BUILD_FAILED=0
  step_tree >/dev/null 2>&1
  assert_eq "${STEP_RESULTS[-1]}" "PASS" "tree ok"
}

test_lock_errors_detected_only_in_locked_mode() {
  load_build
  local log="$TEST_TMP/l.log"
  printf 'error: the lock file /x/Cargo.lock needs to be updated but --locked was passed to prevent this\n' > "$log"
  is_lock_error "$log" || fail "cargo lock message not detected"
  printf 'ERR_PNPM_OUTDATED_LOCKFILE  Cannot install with "frozen-lockfile"\n' > "$log"
  is_lock_error "$log" || fail "pnpm lock message not detected"
  note_lock "$log"
  assert_eq "$LOCK_FAILED" "0" "resolve mode ignores lock messages"
  LOCKED=1
  note_lock "$log"
  assert_eq "$LOCK_FAILED" "1" "locked mode"
  printf 'error[E0425]: cannot find value `lockfile` in this scope\n' > "$log"
  if is_lock_error "$log"; then fail "compile error misread as lock error"; fi
}

test_vitest_coverage_gate() {
  load_build
  mkdir -p "$P/ui/web/coverage" "$P/ui/shared/coverage"
  printf '{"total": {"lines": {"total": 10, "covered": 9, "skipped": 0, "pct": 95.5}}}\n' > "$P/ui/web/coverage/coverage-summary.json"
  printf '{"total": {"lines": {"total": 10, "covered": 9, "skipped": 0, "pct": 90}}}\n' > "$P/ui/shared/coverage/coverage-summary.json"
  check_vitest_summaries >/dev/null || fail "90% and above must pass"
  printf '{"total": {"lines": {"total": 10, "covered": 8, "skipped": 0, "pct": 89.99}}}\n' > "$P/ui/shared/coverage/coverage-summary.json"
  local msg
  if msg="$(check_vitest_summaries)"; then fail "89.99% must fail"; fi
  assert_contains "$msg" "ui/shared/coverage/coverage-summary.json=89.99%"
}

test_write_manifest_lists_every_file_sorted() {
  load_build
  local d="$TEST_TMP/rel"
  mkdir -p "$d/b" "$d/a"
  printf 'x\n' > "$d/b/z"
  printf 'y\n' > "$d/a/file with space"
  printf 'stale\n' > "$d/SHA256SUMS"
  write_manifest "$d"
  (cd "$d" && sha256sum --check --strict --quiet SHA256SUMS) || fail "manifest does not verify"
  assert_eq "$(sed -E 's/^[0-9a-f]{64}  //' "$d/SHA256SUMS" | tr '\n' '|')" "a/file with space|b/z|" "entries"
  assert_no_path "$d/SHA256SUMS.tmp"
}

# A release assembled like step_assemble (fake binaries) must pass the
# installer's verification: one manifest format end to end.
test_assembled_release_passes_installer_verification() {
  load_build
  RELEASE_ID="20261214T000000Z-abcdef123456"
  BUILD_TS="20261214T000000Z"
  GIT_SHA="abcdef123456"
  MODE=locked
  PIPELINE=cargo
  SKIP_TESTS=1
  local d="$TEST_TMP/dist/releases/$RELEASE_ID" b
  mkdir -p "$d/bin"
  for b in vopnsensed vopnsensectl vopnsense-privileged; do printf '#!/bin/sh\n' > "$d/bin/$b"; done
  copy_packaging "$d"
  [[ -f "$d/packaging/systemd/BUILD.bazel" || -f "$d/packaging/systemd/README.md" ]] && fail "README/BUILD copied into release packaging"
  finalize_stage "$d"
  assert_file "$d/BUILD_OK"
  assert_mode "$d/bin/vopnsensed" 755
  assert_mode "$d/libexec/vopnsense-install" 755
  assert_mode "$d/packaging/systemd/vopnsensed.service" 644
  assert_contains "$(cat "$d/BUILD_INFO")" '"tests":"skipped"'
  assert_contains "$(cat "$d/BUILD_INFO")" "\"release\":\"$RELEASE_ID\""
  assert_contains "$(cat "$d/versions.json")" '"freebsd_major":"'
  mkdir -p "$TEST_TMP/root"
  assert_rc 78 "$d/libexec/vopnsense-install" --dry-run --root "$TEST_TMP/root" --runtime-root /srv/rt
  assert_contains "$OUT" "--skip-tests"
  assert_rc 0 "$d/libexec/vopnsense-install" --dry-run --root "$TEST_TMP/root" --runtime-root /srv/rt --allow-untested
}

# mk_releases N: N fake releases, oldest first.
mk_releases() {
  local i
  for ((i = 1; i <= $1; i++)); do
    mkdir -p "$P/dist/releases/2026120${i}T000000Z-aaaa"
  done
}

test_promote_links_current_and_keeps_three() {
  load_build
  mk_releases 5
  RELEASE_ID="20261209T000000Z-bbbb"
  STAGE_DIR="$P/dist/staging/$RELEASE_ID.partial"
  mkdir -p "$STAGE_DIR"
  : > "$STAGE_DIR/BUILD_OK"
  step_promote 2>/dev/null
  assert_eq "$(readlink "$P/dist/current")" "releases/$RELEASE_ID" "current"
  assert_eq "$(readlink "$P/dist/vopnsense-$(vop_version)")" "releases/$RELEASE_ID" "versioned link"
  assert_file "$P/dist/current/BUILD_OK"
  assert_no_path "$STAGE_DIR"
  assert_eq "$(find "$P/dist/releases" -mindepth 1 -maxdepth 1 | wc -l)" "3" "kept"
  [[ -d "$P/dist/releases/20261205T000000Z-aaaa" ]] || fail "newest old release removed"
  assert_no_path "$P/dist/releases/20261201T000000Z-aaaa"
  assert_no_path "$P/dist/current.tmp"
}

test_promote_never_deletes_protected_releases() {
  mk_root
  local toml="$TEST_TMP/install.toml"
  printf 'schema = 1\nrelease_path = "/opt/vopnsense/releases/20261201T000000Z-aaaa"\n' > "$toml"
  VOP_INSTALL_TOML="$toml"
  # shellcheck source=/dev/null
  . "$P/build.sh"
  mk_releases 6
  # dist/current points at an old release that must survive too
  ln -s releases/20261202T000000Z-aaaa "$P/dist/current"
  RELEASE_ID="20261209T000000Z-bbbb"
  STAGE_DIR="$P/dist/staging/$RELEASE_ID.partial"
  mkdir -p "$STAGE_DIR"
  protected_releases > "$TEST_TMP/protected"
  assert_line "$TEST_TMP/protected" "20261202T000000Z-aaaa"
  assert_line "$TEST_TMP/protected" "20261201T000000Z-aaaa"
  step_promote 2>/dev/null
  [[ -d "$P/dist/releases/20261201T000000Z-aaaa" ]] || fail "installed release deleted"
  # the previous dist/current is no longer protected once current moved
  assert_no_path "$P/dist/releases/20261202T000000Z-aaaa"
  assert_no_path "$P/dist/releases/20261203T000000Z-aaaa"
  [[ -d "$P/dist/releases/20261205T000000Z-aaaa" ]] || fail "recent release deleted"
}

test_assemble_skipped_after_failure() {
  load_build
  TEST_FAILED=1
  step_assemble 2>/dev/null
  assert_eq "${STEP_RESULTS[-1]}" "SKIPPED (earlier step failed)" "assemble"
  assert_no_path "$P/dist/staging"
}

test_assemble_reports_missing_products() {
  load_build
  RELEASE_ID="20261214T000000Z-cccc"
  CARGO_TARGET_DIR="$TEST_TMP/target"
  mkdir -p "$CARGO_TARGET_DIR/release"
  printf 'x\n' > "$CARGO_TARGET_DIR/release/vopnsensed"
  step_assemble 2>/dev/null
  assert_eq "$BUILD_FAILED" "1" "build failed"
  assert_contains "${STEP_RESULTS[-1]}" "bin/vopnsensectl"
  assert_contains "${STEP_RESULTS[-1]}" "FreeBSD binaries not built"
  assert_no_path "$P/dist/current"
}

test_shell_files_cover_every_script() {
  load_build
  local files
  files="$(shell_files | tr '\0' '\n')"
  assert_contains "$files" "$P/packaging/libexec/vopnsense-install"
  assert_contains "$files" "$P/build.sh"
  assert_contains "$files" "$P/run.sh"
}
