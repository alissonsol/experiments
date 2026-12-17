#!/usr/bin/env bash
# Requirements: DEV-005, DEV-001
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 4207cc4a-3b2b-46de-a4d9-c99fe5b49720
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
  mkdir -p "$P/bazel/toolchains"
  cp "$PROJECT/bazel/toolchains/freebsd-guest-lib.sh" "$P/bazel/toolchains/"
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

test_cargo_test_reports_netns_skips() {
  load_build
  local bin="$TEST_TMP/bin"
  mkdir -p "$bin"
  # A passing cargo test whose NET-004 namespace tests skipped: one marker
  # on its own line, one after the harness's "test ... " prefix, and a
  # repeated marker for the same test (counted once).
  cat > "$bin/cargo" <<'FAKE'
#!/usr/bin/env bash
printf 'running 2 tests\n'
printf 'SKIPPED (NET-004 namespace test) prober_on_veth: user namespaces unavailable\n' >&2
printf 'test controller_gate_on_veth ... SKIPPED (NET-004 namespace test) controller_gate_on_veth: EPERM\n'
printf 'SKIPPED (NET-004 namespace test) prober_on_veth: user namespaces unavailable\n' >&2
printf 'test result: ok. 2 passed; 0 failed\n'
FAKE
  chmod 0755 "$bin/cargo"
  PATH="$bin:$PATH"
  step_cargo_test >/dev/null 2>&1
  assert_eq "${STEP_RESULTS[-1]}" "PASS (NET-004 netns tests skipped: 2)" "skips counted"
  # No marker: a plain PASS.
  printf '#!/usr/bin/env bash\nprintf "test result: ok. 2 passed\\n"\n' > "$bin/cargo"
  step_cargo_test >/dev/null 2>&1
  assert_eq "${STEP_RESULTS[-1]}" "PASS" "no skips"
  # A failing run is a FAIL whatever it printed.
  printf '#!/usr/bin/env bash\necho "SKIPPED (NET-004 namespace test) x: y"\nexit 101\n' > "$bin/cargo"
  step_cargo_test >/dev/null 2>&1
  assert_eq "${STEP_RESULTS[-1]}" "FAIL" "failed run"
  assert_eq "$(final_status)" "71" "test failure"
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
  # No summary at all is a failure, not a silent pass.
  rm -f "$P/ui/web/coverage/coverage-summary.json" "$P/ui/shared/coverage/coverage-summary.json"
  if msg="$(check_vitest_summaries)"; then fail "a missing summary must fail"; fi
  assert_contains "$msg" "no coverage-summary.json produced"
  # An unreadable summary is a failure too.
  printf '{"total": {}}\n' > "$P/ui/web/coverage/coverage-summary.json"
  if msg="$(check_vitest_summaries)"; then fail "an unreadable summary must fail"; fi
  assert_contains "$msg" "unreadable"
}

# fake_pnpm: pnpm on PATH that logs its argv; `run coverage` writes the
# summary only when the json-summary reporter was requested.
fake_pnpm() {
  local bin="$TEST_TMP/bin"
  mkdir -p "$bin"
  cat > "$bin/pnpm" <<FAKE
#!/usr/bin/env bash
printf '%s\n' "\$*" >> "$bin/pnpm.log"
if [[ " \$* " == *" run coverage "* && " \$* " == *" --coverage.reporter=json-summary "* ]]; then
  if [[ " \$* " == *" -C $P/ui/native/src-ui "* ]]; then
    out="$P/ui/native/src-ui/coverage" pct="${2:-100}"
  else
    out="$P/ui/web/coverage" pct="${1:-100}"
  fi
  mkdir -p "\$out"
  printf '{"total": {"lines": {"total": 10, "covered": 10, "skipped": 0, "pct": %s}}}\n' "\$pct" \
    > "\$out/coverage-summary.json"
fi
exit 0
FAKE
  chmod 0755 "$bin/pnpm"
  PATH="$bin:$PATH"
}

test_ui_step_requests_json_summary_and_gates_on_it() {
  load_build
  cp "$PROJECT/package.json" "$P/"
  fake_pnpm 97.5
  # A stale summary from an earlier run must not count.
  mkdir -p "$P/ui/shared/coverage"
  printf '{"total": {"lines": {"total": 10, "covered": 1, "skipped": 0, "pct": 10}}}\n' \
    > "$P/ui/shared/coverage/coverage-summary.json"
  step_ui >/dev/null 2>&1
  assert_line "$TEST_TMP/bin/pnpm.log" \
    "-C $P run coverage --coverage.reporter=json-summary --coverage.reporter=text-summary"
  assert_no_path "$P/ui/shared/coverage/coverage-summary.json"
  local i found=0
  for i in "${!STEP_NAMES[@]}"; do
    if [[ "${STEP_NAMES[$i]}" == "ui test + coverage"* ]]; then
      found=1
      assert_eq "${STEP_RESULTS[$i]}" "PASS (lines 97.5%)" "ui coverage"
    fi
  done
  assert_eq "$found" "1" "ui coverage step recorded"
  assert_eq "$TEST_FAILED" "0" "no test failure"
}

test_ui_step_fails_below_threshold() {
  load_build
  cp "$PROJECT/package.json" "$P/"
  fake_pnpm 89.5
  step_ui >/dev/null 2>&1
  assert_eq "$TEST_FAILED" "1" "coverage gate failed"
}

test_native_build_enables_custom_protocol() {
  load_build
  local bin="$TEST_TMP/bin"
  fake_cmd "$bin/cargo" 0
  fake_cmd "$bin/pkg-config" 0
  PATH="$bin:$PATH"
  mkdir -p "$P/ui/native"
  printf '{}\n' > "$P/ui/native/tauri.conf.json"
  setup_cargo
  step_native >/dev/null 2>&1
  assert_eq "${STEP_RESULTS[-1]}" "PASS" "native"
  assert_eq "$NATIVE_BUILT" "1" "native built"
  assert_line "$bin/cargo.log" \
    "build --manifest-path $P/Cargo.toml --locked --release -p vopnsense-native --features tauri/custom-protocol"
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
  assert_contains "$files" "$P/setup.sh"
  assert_contains "$files" "$P/build.sh"
  assert_contains "$files" "$P/run.sh"
}

# mk_base_txz DIR: a tiny base.txz with the sysroot layout; prints its sha256.
mk_base_txz() {
  local d="$1"
  mkdir -p "$d/src/lib" "$d/src/usr/lib" "$d/src/usr/include"
  printf 'crt\n' > "$d/src/usr/lib/crt1.o"
  printf 'libc\n' > "$d/src/lib/libc.so.7"
  printf 'h\n' > "$d/src/usr/include/stdio.h"
  tar -C "$d/src" -cJf "$d/base.txz" ./lib ./usr/lib ./usr/include
  sha256sum -- "$d/base.txz" | cut -d' ' -f1
}

# pin_base_txz SHA: point the scratch project's version record at SHA.
pin_base_txz() {
  sed -i "s/^FREEBSD_BASE_TXZ_SHA256 = .*/FREEBSD_BASE_TXZ_SHA256 = \"$1\"/" "$P/bazel/dependencies/versions.bzl"
}

test_sysroot_uses_caller_provided_sysroot() {
  XDG_CACHE_HOME="$TEST_TMP/xdg"
  load_build
  local sr="$TEST_TMP/sr"
  mkdir -p "$sr/usr/lib"
  : > "$sr/usr/lib/crt1.o"
  VOP_FREEBSD_SYSROOT="$sr"
  DEV_CACHE_BASE_TXZ="$TEST_TMP/none"
  VOP_FREEBSD_BASE_TXZ=""
  step_sysroot 2>/dev/null
  assert_eq "$SYSROOT_OK" "1" "sysroot ok"
  assert_contains "${STEP_RESULTS[-1]}" "caller-provided VOP_FREEBSD_SYSROOT"
  assert_eq "$VOP_FREEBSD_SYSROOT" "$sr" "sysroot kept"
  assert_no_path "$TEST_TMP/xdg/vopnsense"
}

test_sysroot_extracts_verified_local_base_txz() {
  XDG_CACHE_HOME="$TEST_TMP/xdg"
  load_build
  local sha
  sha="$(mk_base_txz "$TEST_TMP/b")"
  pin_base_txz "$sha"
  unset VOP_FREEBSD_SYSROOT
  VOP_FREEBSD_BASE_TXZ=""
  DEV_CACHE_BASE_TXZ="$TEST_TMP/b/base.txz"
  OFFLINE=1
  step_sysroot 2>/dev/null
  assert_eq "$SYSROOT_OK" "1" "sysroot ok"
  assert_contains "${STEP_RESULTS[-1]}" "sha256 verified"
  assert_file "$VOP_FREEBSD_SYSROOT/usr/lib/crt1.o"
  assert_file "$VOP_FREEBSD_SYSROOT/usr/include/stdio.h"
  assert_eq "$(cat "$VOP_FREEBSD_SYSROOT/.sha256")" "$sha" "recorded sha"
  # Second run reuses the cached extraction (no source needed any more).
  DEV_CACHE_BASE_TXZ="$TEST_TMP/none"
  SYSROOT_OK=0
  step_sysroot 2>/dev/null
  assert_eq "$SYSROOT_OK" "1" "cached sysroot ok"
}

test_sysroot_rejects_mismatching_base_txz() {
  XDG_CACHE_HOME="$TEST_TMP/xdg"
  load_build
  mk_base_txz "$TEST_TMP/b" >/dev/null
  pin_base_txz "$(printf '0%.0s' {1..64})"
  unset VOP_FREEBSD_SYSROOT
  VOP_FREEBSD_BASE_TXZ="$TEST_TMP/b/base.txz"
  DEV_CACHE_BASE_TXZ="$TEST_TMP/none"
  OFFLINE=1
  local err
  err="$(step_sysroot 2>&1 >/dev/null)"
  assert_contains "$err" "SHA-256 differs"
  step_sysroot 2>/dev/null
  assert_eq "$SYSROOT_OK" "0" "sysroot not ok"
  assert_eq "$BUILD_FAILED" "1" "build failure"
  assert_contains "${STEP_RESULTS[-1]}" "base.txz not cached; --offline"
  assert_no_path "$TEST_TMP/xdg/vopnsense/freebsd-$(bzl_value FREEBSD_RELEASE)-amd64/sysroot"
}

# The FreeBSD sysroot pin (FG-08) is recorded twice: versions.bzl (read by
# build.sh, versions.json) and toolchains.MODULE.bazel (Bazel's repository
# rule). Both must name the same release, URL and SHA-256, and the release must
# be the guest's (OPNsense 26.7 = FreeBSD 15.1-RELEASE, docs/qualification.md).
test_freebsd_sysroot_pin_is_consistent() {
  local v="$PROJECT/bazel/dependencies/versions.bzl"
  local m="$PROJECT/bazel/dependencies/toolchains.MODULE.bazel"
  local rel url sha
  rel="$(sed -n 's/^FREEBSD_RELEASE = "\(.*\)"$/\1/p' "$v")"
  url="$(sed -n 's/^FREEBSD_BASE_TXZ_URL = "\(.*\)"$/\1/p' "$v")"
  sha="$(sed -n 's/^FREEBSD_BASE_TXZ_SHA256 = "\(.*\)"$/\1/p' "$v")"
  assert_eq "$rel" "15.1-RELEASE" "pinned FreeBSD release"
  assert_eq "$url" "https://download.freebsd.org/releases/amd64/${rel}/base.txz" "base.txz URL"
  assert_eq "${#sha}" "64" "sha256 length"
  assert_contains "$(cat "$m")" "release = \"${rel}\""
  assert_contains "$(cat "$m")" "sha256 = \"${sha}\""
  assert_contains "$(cat "$m")" "urls = [\"${url}\"]"
}

test_guest_build_fails_without_sysroot() {
  XDG_CACHE_HOME="$TEST_TMP/xdg"
  load_build
  SYSROOT_OK=0
  step_guest_build 2>/dev/null
  assert_eq "$BUILD_FAILED" "1" "build failure"
  assert_contains "${STEP_RESULTS[-1]}" "no FreeBSD sysroot"
}

# fake_readelf BYTES: a readelf whose -n output carries the FreeBSD
# NT_VERSION note BYTES (as GNU readelf prints it), e.g. "48 e7 16 00".
fake_readelf() {
  local bin="$TEST_TMP/bin"
  mkdir -p "$bin"
  cat > "$bin/readelf" <<FAKE
#!/usr/bin/env bash
cat <<'NOTES'

Displaying notes found in: .note.tag
  Owner                Data size 	Description
  FreeBSD              0x00000004	NT_VERSION (version)
   description data: $1 
  FreeBSD              0x00000004	NT_ARCH (architecture)
   description data: 00 00 00 00 
NOTES
FAKE
  chmod 0755 "$bin/readelf"
  PATH="$bin:$PATH"
}

# guest_build_env: a sysroot of the pinned release, a fake cargo and a
# scratch Cargo target directory.
guest_build_env() {
  XDG_CACHE_HOME="$TEST_TMP/xdg"
  load_build
  fake_cmd "$TEST_TMP/bin/cargo" 0
  PATH="$TEST_TMP/bin:$PATH"
  VOP_FREEBSD_SYSROOT="$TEST_TMP/sr"
  mkdir -p "$VOP_FREEBSD_SYSROOT/usr/lib" "$VOP_FREEBSD_SYSROOT/usr/include/sys"
  : > "$VOP_FREEBSD_SYSROOT/usr/lib/crt1.o"
  printf '#define __FreeBSD_version 1501000\n' > "$VOP_FREEBSD_SYSROOT/usr/include/sys/param.h"
  export VOP_FREEBSD_SYSROOT
  CARGO_TARGET_DIR="$TEST_TMP/target"
  SYSROOT_OK=1
  setup_cargo
}

# Cargo does not track VOP_FREEBSD_SYSROOT: FreeBSD outputs stamped with
# another sysroot (here: the 15.2 pin before the re-pin) are removed before
# the guest build, host outputs are kept, and the new identity is stamped.
test_guest_build_removes_outputs_of_another_sysroot() {
  guest_build_env
  fake_readelf "48 e7 16 00"
  local t="$CARGO_TARGET_DIR/x86_64-unknown-freebsd"
  mkdir -p "$t/release" "$CARGO_TARGET_DIR/release"
  printf 'release=15.2-RELEASE old\n' > "$t/.vop-sysroot"
  printf 'old\n' > "$t/release/vop-guestd"
  printf 'host\n' > "$CARGO_TARGET_DIR/release/vopnsensectl"
  step_guest_build 2>/dev/null >/dev/null
  assert_no_path "$t/release/vop-guestd"
  assert_file "$CARGO_TARGET_DIR/release/vopnsensectl"
  assert_contains "$(cat "$t/.vop-sysroot")" "release=$(bzl_value FREEBSD_RELEASE) "
  assert_contains "$(cat "$t/.vop-sysroot")" "sysroot=$TEST_TMP/sr "
  assert_contains "$(cat "$t/.vop-sysroot")" "freebsd_version=1501000"
  assert_eq "$GUEST_BUILT" "1" "guest built"
  assert_eq "${STEP_RESULTS[-1]}" "PASS ($(bzl_value FREEBSD_RELEASE), ABI note 1501000)" "result"
  assert_line "$TEST_TMP/bin/cargo.log" \
    "build --manifest-path $P/Cargo.toml --locked --release --target x86_64-unknown-freebsd -p vop-guestd -p vop-icapd"
}

# Outputs without a stamp (built before the stamp existed) are removed too.
test_guest_build_removes_unstamped_outputs() {
  guest_build_env
  fake_readelf "48 e7 16 00"
  local t="$CARGO_TARGET_DIR/x86_64-unknown-freebsd"
  mkdir -p "$t/release"
  printf 'old\n' > "$t/release/vop-icapd"
  step_guest_build 2>/dev/null >/dev/null
  assert_no_path "$t/release/vop-icapd"
  assert_file "$t/.vop-sysroot"
}

test_guest_build_keeps_outputs_of_the_same_sysroot() {
  guest_build_env
  fake_readelf "48 e7 16 00"
  local t="$CARGO_TARGET_DIR/x86_64-unknown-freebsd"
  mkdir -p "$t/release"
  vop_fbsd_sysroot_identity "$(bzl_value FREEBSD_RELEASE)" "$(bzl_value FREEBSD_BASE_TXZ_SHA256)" \
    "$VOP_FREEBSD_SYSROOT" > "$t/.vop-sysroot"
  printf 'fresh\n' > "$t/release/vop-guestd"
  step_guest_build 2>/dev/null >/dev/null
  assert_file "$t/release/vop-guestd"
  assert_eq "$GUEST_BUILT" "1" "guest built"
}

# Binaries whose FreeBSD ABI note is not the pinned release's osreldate
# (here 1502000 = 15.2) fail the build and are never bundled.
test_guest_build_fails_on_foreign_abi_note() {
  guest_build_env
  fake_readelf "30 eb 16 00"
  step_guest_build 2>/dev/null >/dev/null
  assert_eq "$GUEST_BUILT" "0" "guest not built"
  assert_eq "$BUILD_FAILED" "1" "build failure"
  assert_contains "${STEP_RESULTS[-1]}" "FreeBSD ABI note is not 1501000"
  assert_contains "$(cat "$LOG_DIR/cargo-build-freebsd.log")" "FreeBSD ABI note 1502000, expected 1501000"
}

test_guest_build_fails_without_abi_note() {
  guest_build_env
  fake_cmd "$TEST_TMP/bin/readelf" 0
  step_guest_build 2>/dev/null >/dev/null
  assert_eq "$GUEST_BUILT" "0" "guest not built"
  assert_contains "$(cat "$LOG_DIR/cargo-build-freebsd.log")" "no FreeBSD NT_VERSION note"
}

test_guest_build_fails_when_cargo_fails() {
  guest_build_env
  fake_cmd "$TEST_TMP/bin/cargo" 101
  step_guest_build 2>/dev/null >/dev/null
  assert_eq "$GUEST_BUILT" "0" "guest not built"
  assert_eq "${STEP_RESULTS[-1]}" "FAIL" "result"
}

test_fbsd_expected_osreldate() {
  # shellcheck source=/dev/null
  . "$PROJECT/bazel/toolchains/freebsd-guest-lib.sh"
  assert_eq "$(vop_fbsd_expected_osreldate 15.1-RELEASE)" "1501000" "15.1"
  assert_eq "$(vop_fbsd_expected_osreldate 15.2-RELEASE)" "1502000" "15.2"
  assert_eq "$(vop_fbsd_expected_osreldate 14.10-RELEASE)" "1410000" "14.10"
  assert_rc 1 vop_fbsd_expected_osreldate 15.1-STABLE
  assert_rc 1 vop_fbsd_expected_osreldate ""
}

test_fbsd_sysroot_identity_without_metadata() {
  # shellcheck source=/dev/null
  . "$PROJECT/bazel/toolchains/freebsd-guest-lib.sh"
  mkdir -p "$TEST_TMP/sr"
  assert_eq "$(vop_fbsd_sysroot_identity 15.1-RELEASE abc "$TEST_TMP/sr")" \
    "release=15.1-RELEASE pinned_sha256=abc sysroot=$TEST_TMP/sr extracted_sha256=- freebsd_version=-" "identity"
  printf ' def \n' > "$TEST_TMP/sr/.sha256"
  assert_contains "$(vop_fbsd_sysroot_identity 15.1-RELEASE abc "$TEST_TMP/sr")" "extracted_sha256=def "
}

test_fbsd_check_binaries_requires_readelf() {
  # shellcheck source=/dev/null
  . "$PROJECT/bazel/toolchains/freebsd-guest-lib.sh"
  local empty="$TEST_TMP/empty"
  mkdir -p "$empty"
  PATH="$empty" assert_rc 1 vop_fbsd_check_binaries 1501000 /nonexistent
}

# The native frontend (ui/native/src-ui) has its own coverage report; it is
# run and gated too (the root run does not measure it).
test_ui_step_runs_and_gates_native_coverage() {
  load_build
  cp "$PROJECT/package.json" "$P/"
  mkdir -p "$P/ui/native/src-ui"
  printf '{"scripts": {"coverage": "vitest run --coverage"}}\n' > "$P/ui/native/src-ui/package.json"
  fake_pnpm 97.5 95
  step_ui >/dev/null 2>&1
  assert_line "$TEST_TMP/bin/pnpm.log" \
    "-C $P/ui/native/src-ui run coverage --coverage.reporter=json-summary --coverage.reporter=text-summary"
  assert_file "$P/ui/native/src-ui/coverage/coverage-summary.json"
  assert_eq "$TEST_FAILED" "0" "no test failure"
}

test_ui_step_fails_when_native_coverage_is_low() {
  load_build
  cp "$PROJECT/package.json" "$P/"
  mkdir -p "$P/ui/native/src-ui"
  printf '{"scripts": {"coverage": "vitest run --coverage"}}\n' > "$P/ui/native/src-ui/package.json"
  fake_pnpm 97.5 80
  step_ui >/dev/null 2>&1
  assert_eq "$TEST_FAILED" "1" "native coverage gate failed"
}

# Releases ship the committed OpenAPI document (share/doc/api/).
test_copy_docs_ships_openapi() {
  load_build
  mkdir -p "$P/docs/api"
  printf '# Ops\n' > "$P/docs/operations.md"
  printf 'abc  vOPNsense.spec.md\n' > "$P/docs/vOPNsense.spec.sha256"
  printf '{"openapi":"3.1.0"}\n' > "$P/docs/api/openapi.json"
  printf '# API\n' > "$P/docs/api/README.md"
  local d="$TEST_TMP/stage"
  copy_docs "$d" || fail "copy_docs failed"
  assert_file "$d/share/doc/operations.md"
  assert_file "$d/share/doc/vOPNsense.spec.sha256"
  assert_mode "$d/share/doc/api/openapi.json" 644
  cmp -s "$P/docs/api/openapi.json" "$d/share/doc/api/openapi.json" || fail "openapi.json differs"
  assert_file "$d/share/doc/api/README.md"
  assert_no_path "$d/share/doc/README.md"
  # The release manifest covers it.
  write_manifest "$d"
  grep -qE '^[0-9a-f]{64}  share/doc/api/openapi\.json$' "$d/SHA256SUMS" \
    || fail "SHA256SUMS does not list share/doc/api/openapi.json"
  rm "$P/docs/api/openapi.json"
  if copy_docs "$TEST_TMP/stage2"; then fail "missing openapi.json must be reported"; fi
}

test_assemble_reports_missing_openapi() {
  load_build
  RELEASE_ID="20261214T000000Z-dddd"
  CARGO_TARGET_DIR="$TEST_TMP/target"
  mkdir -p "$CARGO_TARGET_DIR/release"
  step_assemble 2>/dev/null
  assert_contains "${STEP_RESULTS[-1]}" "share/doc/api/openapi.json"
}

# The real repository: the committed OpenAPI document exists, so a release
# can ship it.
test_repository_has_openapi_document() {
  [[ -f "$PROJECT/docs/api/openapi.json" ]] || fail "docs/api/openapi.json missing"
  grep -q '"openapi"' "$PROJECT/docs/api/openapi.json" || fail "not an OpenAPI document"
  # It is the copy of the document generated from vop-contracts.
  cmp -s "$PROJECT/shared/contracts/src/openapi.json" "$PROJECT/docs/api/openapi.json" \
    || fail "docs/api/openapi.json differs from shared/contracts/src/openapi.json"
}

# Both pipelines build the UI (ui/native/src-ui/dist) before any Cargo step
# that compiles vopnsense-native (clippy, test, coverage); in the Bazel
# pipeline a cached genrule never writes that directory.
test_ui_step_precedes_native_cargo_steps() {
  load_build
  local order=()
  # shellcheck disable=SC2317  # called by the pipelines
  setup_cargo() { :; }
  for f in step_fmt step_ui step_cargo_clippy step_cargo_test step_rust_coverage \
      step_host_build step_sysroot step_guest_build step_native step_pester \
      step_shellcheck step_shell_tests step_assemble step_bazel_build \
      step_bazel_clippy step_bazel_tests step_bazel_finalize; do
    eval "$f() { order+=($f); }"
  done
  SYSROOT_OK=1 BUILD_FAILED=0
  local p pos_ui pos_cov i
  for p in run_cargo_pipeline run_bazel_pipeline; do
    order=()
    "$p"
    pos_ui=-1 pos_cov=-1
    for i in "${!order[@]}"; do
      [[ "${order[$i]}" == step_ui ]] && pos_ui=$i
      [[ "${order[$i]}" == step_rust_coverage ]] && pos_cov=$i
    done
    [[ $pos_ui -ge 0 && $pos_cov -ge 0 && $pos_ui -lt $pos_cov ]] \
      || fail "$p: step_ui must run before step_rust_coverage (order: ${order[*]})"
  done
}
