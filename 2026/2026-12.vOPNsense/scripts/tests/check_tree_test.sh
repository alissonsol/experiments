#!/usr/bin/env bash
# Requirements: DEV-002, DEV-005
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 420b7fcc-cc9b-4ab0-a25b-d2e04457e4a6
# scripts/dev/check-tree.sh (design 23.1) against a scratch tree that holds
# every required file: passes; then fails for a missing file, a changed
# specification (checksum), a non-executable script and a syntax error.
# shellcheck shell=bash disable=SC2329

# mk_complete_tree: every path of check-tree.sh's required list, the real
# specification and its checksum, executable scripts.
mk_complete_tree() {
  T="$TEST_TMP/tree"
  mkdir -p "$T/scripts/dev"
  cp "$PROJECT/scripts/dev/check-tree.sh" "$T/scripts/dev/"
  local f
  while IFS= read -r f; do
    mkdir -p "$T/$(dirname -- "$f")"
    [[ -f "$T/$f" ]] || printf '#!/usr/bin/env bash\ntrue\n' > "$T/$f"
  done < <(sed -n "/^required=(/,/^)/{s/^  '\\(.*\\)'\$/\\1/p}" "$PROJECT/scripts/dev/check-tree.sh")
  cp "$PROJECT/docs/vOPNsense.spec.md" "$PROJECT/docs/vOPNsense.spec.sha256" "$T/docs/"
  find "$T" -type f \( -name '*.sh' -o -name vopnsense-install -o -name '*-vOPNsenseCA.ps1' \) -exec chmod 0755 {} +
}

test_required_list_parsed() {
  local n
  n="$(sed -n "/^required=(/,/^)/{s/^  '\\(.*\\)'\$/\\1/p}" "$PROJECT/scripts/dev/check-tree.sh" | wc -l)"
  [[ $n -gt 100 ]] || fail "parsed only $n required paths"
}

test_complete_tree_passes() {
  mk_complete_tree
  assert_rc 0 "$T/scripts/dev/check-tree.sh"
  assert_contains "$OUT" "structural check only"
}

test_design_23_1_paths_required() {
  local f
  for f in Cargo.toml package.json docs/vOPNsense.design.md docs/operations.md docs/recovery.md \
      docs/client-enrollment.md services/opnsense/guestd/Cargo.toml services/proxy/icapd/Cargo.toml \
      ui/native/tauri.conf.json ui/shared/src/tabs/monitoring/index.ts ui/shared/src/tabs/configuration/index.ts \
      ui/shared/src/tabs/filtering/index.ts ui/shared/src/tabs/proxy/index.ts \
      packaging/systemd/vopnsensed.service packaging/systemd/vopnsense-privileged.service \
      scripts/client/Remove-vOPNsenseCA.ps1; do
    grep -qxF "  '$f'" "$PROJECT/scripts/dev/check-tree.sh" || fail "check-tree.sh does not require $f"
  done
  if grep -qE "ui/native/src/tabs/|'ui/shared/src/lib.rs'" "$PROJECT/scripts/dev/check-tree.sh"; then
    fail "removed paths still required"
  fi
}

test_missing_file_fails() {
  mk_complete_tree
  rm "$T/docs/operations.md" "$T/package.json"
  assert_rc 70 "$T/scripts/dev/check-tree.sh"
  assert_contains "$OUT" "Missing required file: docs/operations.md"
  assert_contains "$OUT" "2 required file(s) missing."
}

test_changed_specification_fails() {
  mk_complete_tree
  printf '\nedited\n' >> "$T/docs/vOPNsense.spec.md"
  assert_rc 70 "$T/scripts/dev/check-tree.sh"
  assert_contains "$OUT" "does not match docs/vOPNsense.spec.sha256"
}

test_non_executable_script_fails() {
  mk_complete_tree
  chmod 0644 "$T/scripts/ops/status.sh"
  assert_rc 70 "$T/scripts/dev/check-tree.sh"
  assert_contains "$OUT" "Script not executable: scripts/ops/status.sh"
  chmod 0755 "$T/scripts/ops/status.sh"
  chmod 0644 "$T/packaging/libexec/vopnsense-install"
  assert_rc 70 "$T/scripts/dev/check-tree.sh"
  assert_contains "$OUT" "Script not executable: packaging/libexec/vopnsense-install"
  chmod 0755 "$T/packaging/libexec/vopnsense-install"
  chmod 0644 "$T/scripts/client/Remove-vOPNsenseCA.ps1"
  assert_rc 70 "$T/scripts/dev/check-tree.sh"
  assert_contains "$OUT" "Executable flag missing: scripts/client/Remove-vOPNsenseCA.ps1"
}

test_shell_syntax_error_fails() {
  mk_complete_tree
  printf 'if then fi (\n' > "$T/scripts/ops/backup.sh"
  assert_rc 70 "$T/scripts/dev/check-tree.sh"
  assert_contains "$OUT" "Shell syntax error: scripts/ops/backup.sh"
}

test_every_problem_is_reported() {
  mk_complete_tree
  rm "$T/docs/recovery.md"
  chmod 0644 "$T/run.sh"
  printf 'if then fi (\n' > "$T/scripts/ops/status.sh"
  assert_rc 70 "$T/scripts/dev/check-tree.sh"
  assert_contains "$OUT" "Missing required file: docs/recovery.md"
  assert_contains "$OUT" "Script not executable: run.sh"
  assert_contains "$OUT" "Shell syntax error: scripts/ops/status.sh"
  assert_contains "$OUT" "FAILED (3 problem(s))"
}

test_usage_and_help() {
  mk_complete_tree
  assert_rc 0 "$T/scripts/dev/check-tree.sh" --help
  assert_contains "$OUT" "70 check failed"
  assert_rc 64 "$T/scripts/dev/check-tree.sh" --bogus
}

# The real repository: whatever required files other work items still owe,
# check-tree's script checks (executable flag, bash syntax) must pass on every
# script as checked out. Catches a sourced test file committed as 0644.
test_real_repository_scripts_are_executable_and_valid() {
  set +e
  OUT="$("$PROJECT/scripts/dev/check-tree.sh" 2>&1)"
  set -e
  assert_not_contains "$OUT" "Script not executable" "check-tree on the repository"
  assert_not_contains "$OUT" "Shell syntax error" "check-tree on the repository"
  assert_not_contains "$OUT" "Executable flag missing" "check-tree on the repository"
}

# Every tracked scripts/**/*.sh is (or, with the pending working-tree mode
# change, will be committed as) 100755, so a fresh clone passes check-tree.
test_tracked_scripts_are_committed_executable() {
  command -v git >/dev/null 2>&1 || skip "git not installed"
  git -C "$PROJECT" rev-parse --is-inside-work-tree >/dev/null 2>&1 || skip "not a git checkout"
  local mode _obj _stage path bad=""
  while read -r mode _obj _stage path; do
    [[ "$mode" == 100755 ]] && continue
    # 100644 in the index is acceptable only while the working tree already
    # carries the executable bit (git records it on the next commit).
    if [[ -x "$PROJECT/$path" ]] \
        && git -C "$PROJECT" diff --summary -- "$path" | grep -q 'mode change 100644 => 100755'; then
      continue
    fi
    bad+="$path ($mode) "
  done < <(git -C "$PROJECT" ls-files -s -- scripts ':(glob)scripts/**/*.sh' setup.sh build.sh run.sh packaging/libexec/vopnsense-install \
    | awk '$4 ~ /\.sh$/ || $4 ~ /(^|\/)vopnsense-install$/')
  [[ -z "$bad" ]] || fail "scripts not executable in git: $bad"
}
