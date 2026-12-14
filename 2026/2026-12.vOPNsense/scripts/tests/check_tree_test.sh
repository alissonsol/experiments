#!/usr/bin/env bash
# Requirements: DEV-002, DEV-005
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
  find "$T" -type f \( -name '*.sh' -o -name vopnsense-install -o -name 'Install-vOPNsenseCA.ps1' \) -exec chmod 0755 {} +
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
  assert_rc 1 "$T/scripts/dev/check-tree.sh"
  assert_contains "$OUT" "Missing required file: docs/operations.md"
  assert_contains "$OUT" "2 required file(s) missing."
}

test_changed_specification_fails() {
  mk_complete_tree
  printf '\nedited\n' >> "$T/docs/vOPNsense.spec.md"
  assert_rc 1 "$T/scripts/dev/check-tree.sh"
  assert_contains "$OUT" "FAILED"
}

test_non_executable_script_fails() {
  mk_complete_tree
  chmod 0644 "$T/scripts/ops/status.sh"
  assert_rc 1 "$T/scripts/dev/check-tree.sh"
  assert_contains "$OUT" "Script not executable: scripts/ops/status.sh"
  chmod 0755 "$T/scripts/ops/status.sh"
  chmod 0644 "$T/packaging/libexec/vopnsense-install"
  assert_rc 1 "$T/scripts/dev/check-tree.sh"
  assert_contains "$OUT" "Executable flag missing: packaging/libexec/vopnsense-install"
}

test_shell_syntax_error_fails() {
  mk_complete_tree
  printf 'if then fi (\n' > "$T/scripts/ops/backup.sh"
  assert_rc 2 "$T/scripts/dev/check-tree.sh"
}
