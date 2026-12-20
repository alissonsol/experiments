#!/usr/bin/env bash
# Requirements: DEV-006, APP-002, APP-005, NET-010, QUAL-001
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 4249d71c-e9fa-4888-8539-bfceac078618
# scripts/{ops,host,qualification}/*.sh: argv forwarded to vopnsensectl /
# vop-qual / pkexec, exit-code mapping (vop_map_status, vop_pkexec_status),
# the vopnsensectl lookup order and the qualification refusals (77, 78).
# Runs the wrappers from a scratch copy of the tree with stub commands.
# shellcheck shell=bash disable=SC2329

setup_tree() {
  T="$TEST_TMP/tree"
  fake_tree "$T"
  CTL="$TEST_TMP/bin/vopnsensectl"
  fake_cmd "$CTL" 0
  export VOPNSENSECTL="$CTL"
  export VOP_INSTALLED_PREFIX="$TEST_TMP/no-such-install"
}

# set_ctl_exit CODE: the stub vopnsensectl exits CODE.
set_ctl_exit() {
  rm -f "$CTL.log"
  fake_cmd "$CTL" "$1"
}

last_argv() { tail -n1 "$1.log"; }

test_ops_and_host_wrappers_forward_argv() {
  setup_tree
  local out="$TEST_TMP/diag.tar.zst" bak="$TEST_TMP/b.vopbak"
  : > "$bak"
  assert_rc 0 "$T/scripts/ops/status.sh"
  assert_eq "$(last_argv "$CTL")" "status" "status"
  assert_rc 0 "$T/scripts/ops/status.sh" --json
  assert_eq "$(last_argv "$CTL")" "status --json" "status --json"
  assert_rc 0 "$T/scripts/ops/backup.sh" --include-ca-key --output "$TEST_TMP/new.vopbak"
  assert_eq "$(last_argv "$CTL")" "backup create --include-ca-key --output $TEST_TMP/new.vopbak" "backup"
  (cd "$TEST_TMP" && "$T/scripts/ops/restore.sh" b.vopbak) || fail "restore"
  assert_eq "$(last_argv "$CTL")" "backup restore $(cd "$TEST_TMP" && pwd -P)/b.vopbak" "restore absolute path"
  assert_rc 0 "$T/scripts/ops/deactivate.sh"
  assert_eq "$(last_argv "$CTL")" "network deactivate-restore" "deactivate"
  assert_rc 0 "$T/scripts/ops/check-updates.sh"
  assert_eq "$(last_argv "$CTL")" "updates check --wait" "updates"
  assert_rc 0 "$T/scripts/ops/collect-diagnostics.sh" -o "$out"
  assert_eq "$(last_argv "$CTL")" "diagnostics --output $out" "diagnostics"
  assert_rc 0 "$T/scripts/host/check-prerequisites.sh"
  assert_eq "$(last_argv "$CTL")" "host check --json" "host check"
  assert_rc 0 "$T/scripts/host/install-prerequisites.sh"
  assert_eq "$(last_argv "$CTL")" "host install-prereqs" "install-prereqs"
}

test_wrappers_reject_bad_usage() {
  setup_tree
  local s
  for s in ops/status.sh ops/backup.sh ops/deactivate.sh ops/check-updates.sh ops/collect-diagnostics.sh \
      host/check-prerequisites.sh host/install-prerequisites.sh host/install-service.sh host/uninstall-service.sh; do
    assert_rc 64 "$T/scripts/$s" --bogus
    assert_rc 0 "$T/scripts/$s" --help
    assert_contains "$OUT" "Usage:"
  done
  assert_rc 64 "$T/scripts/ops/restore.sh"
  assert_rc 64 "$T/scripts/ops/restore.sh" --bogus
  assert_rc 64 "$T/scripts/ops/backup.sh" --output
  assert_rc 64 "$T/scripts/ops/collect-diagnostics.sh" -o "$TEST_TMP/missing-dir/x"
  assert_no_path "$CTL.log"
}

test_exit_status_mapping() {
  setup_tree
  local pair want got
  for pair in 0:0 64:64 69:69 70:70 75:75 77:77 78:78 1:70 2:70 3:70 126:77 127:69 255:70; do
    got="${pair%%:*}"
    want="${pair##*:}"
    set_ctl_exit "$got"
    assert_rc "$want" "$T/scripts/ops/status.sh"
  done
}

test_missing_vopnsensectl_is_78_or_69() {
  setup_tree
  unset VOPNSENSECTL
  PATH="/usr/bin:/bin" assert_rc 78 "$T/scripts/ops/status.sh"
  assert_contains "$OUT" "Run ./build.sh first"
  # an explicit but non-executable VOPNSENSECTL is not silently replaced
  VOPNSENSECTL="$TEST_TMP/not-executable" PATH="/usr/bin:/bin" assert_rc 78 "$T/scripts/ops/status.sh"
}

test_vopnsensectl_lookup_order() {
  setup_tree
  unset VOPNSENSECTL
  local rel="$T/dist/releases/r1"
  fake_cmd "$rel/bin/vopnsensectl" 0
  ln -s releases/r1 "$T/dist/current"
  fake_cmd "$VOP_INSTALLED_PREFIX/bin/vopnsensectl" 0
  # without BUILD_OK the installed one is used
  PATH="/usr/bin:/bin" assert_rc 0 "$T/scripts/ops/status.sh"
  assert_file "$VOP_INSTALLED_PREFIX/bin/vopnsensectl.log"
  assert_no_path "$rel/bin/vopnsensectl.log"
  : > "$rel/BUILD_OK"
  PATH="/usr/bin:/bin" assert_rc 0 "$T/scripts/ops/status.sh"
  assert_file "$rel/bin/vopnsensectl.log"
}

# ---------------------------------------------------------------------------
# install-service.sh / uninstall-service.sh (pkexec stubbed via VOP_PKEXEC)
# ---------------------------------------------------------------------------
setup_build() {
  setup_tree
  REL="$T/dist/releases/20261214T000000Z-abc"
  fake_cmd "$REL/libexec/vopnsense-install" 0
  : > "$REL/BUILD_OK"
  ln -s releases/20261214T000000Z-abc "$T/dist/current"
  PK="$TEST_TMP/bin/pkexec"
  fake_cmd "$PK" 0
  export VOP_PKEXEC="$PK"
}

test_install_service_first_install_uses_build_installer() {
  setup_build
  assert_rc 0 "$T/scripts/host/install-service.sh" --runtime-root /srv/rt --start --allow-untested
  assert_eq "$(last_argv "$PK")" "$REL/libexec/vopnsense-install --release $(cd "$REL" && pwd -P) --runtime-root /srv/rt --start --allow-untested" "pkexec argv"
  assert_contains "$OUT" "first installation"
}

test_install_service_upgrade_uses_installed_installer() {
  setup_build
  fake_cmd "$VOP_INSTALLED_PREFIX/libexec/vopnsense-install" 0
  assert_rc 0 "$T/scripts/host/install-service.sh"
  assert_eq "$(last_argv "$PK")" "$VOP_INSTALLED_PREFIX/libexec/vopnsense-install --release $(cd "$REL" && pwd -P)" "pkexec argv"
}

test_install_service_rechecks_the_releases_shown_by_run() {
  setup_build
  export VOP_UPGRADE_FROM="$TEST_TMP/older-release" VOPNSENSE_RELEASE_DIR="$REL"
  fake_cmd "$VOP_UPGRADE_FROM/libexec/vopnsense-install"
  fake_cmd "$VOP_INSTALLED_PREFIX/libexec/vopnsense-install"
  # The installed release changed while the prompt was open.
  assert_rc 75 "$T/scripts/host/install-service.sh" --start
  export VOP_UPGRADE_FROM="$VOP_INSTALLED_PREFIX"
  VOPNSENSE_RELEASE_DIR="$T/dist/other" assert_rc 75 "$T/scripts/host/install-service.sh" --start
  # Disappearing installer must never trigger first-install fallback.
  rm "$VOP_INSTALLED_PREFIX/libexec/vopnsense-install"
  assert_rc 78 "$T/scripts/host/install-service.sh" --start
  assert_no_path "$PK.log"
}

test_install_service_exit_codes() {
  setup_build
  fake_cmd "$PK" 126
  assert_rc 77 "$T/scripts/host/install-service.sh"
  fake_cmd "$PK" 127
  assert_rc 77 "$T/scripts/host/install-service.sh"
  fake_cmd "$PK" 78
  assert_rc 78 "$T/scripts/host/install-service.sh"
  fake_cmd "$PK" 5
  assert_rc 70 "$T/scripts/host/install-service.sh"
  VOP_PKEXEC="$TEST_TMP/no-pkexec" assert_rc 69 "$T/scripts/host/install-service.sh"
  assert_rc 64 "$T/scripts/host/install-service.sh" --runtime-root
  rm "$REL/BUILD_OK"
  assert_rc 78 "$T/scripts/host/install-service.sh"
  assert_contains "$OUT" "No successful build"
}

test_uninstall_service_options() {
  setup_build
  assert_rc 0 "$T/scripts/host/uninstall-service.sh"
  assert_eq "$(last_argv "$PK")" "$REL/libexec/vopnsense-install --uninstall" "uninstall argv"
  assert_rc 0 "$T/scripts/host/uninstall-service.sh" --keep-network-guard
  assert_eq "$(last_argv "$PK")" "$REL/libexec/vopnsense-install --uninstall --keep-network-guard" "keep guard"
  assert_rc 64 "$T/scripts/host/uninstall-service.sh" --deactivate --keep-network-guard
  # installed installer preferred
  fake_cmd "$VOP_INSTALLED_PREFIX/libexec/vopnsense-install" 0
  assert_rc 0 "$T/scripts/host/uninstall-service.sh"
  assert_eq "$(last_argv "$PK")" "$VOP_INSTALLED_PREFIX/libexec/vopnsense-install --uninstall" "installed installer"
  fake_cmd "$PK" 126
  assert_rc 77 "$T/scripts/host/uninstall-service.sh"
}

test_uninstall_deactivate_runs_first_and_stops_on_failure() {
  setup_build
  assert_rc 0 "$T/scripts/host/uninstall-service.sh" --deactivate
  assert_eq "$(last_argv "$CTL")" "network deactivate-restore" "deactivate first"
  rm -f "$PK.log"
  set_ctl_exit 69
  assert_rc 69 "$T/scripts/host/uninstall-service.sh" --deactivate
  assert_contains "$OUT" "the service was not removed"
  assert_no_path "$PK.log"
}

test_uninstall_without_anything_installed_is_78() {
  setup_tree
  export VOP_PKEXEC="$TEST_TMP/bin/pkexec"
  fake_cmd "$VOP_PKEXEC" 0
  assert_rc 78 "$T/scripts/host/uninstall-service.sh"
}

# ---------------------------------------------------------------------------
# qualification runners
# ---------------------------------------------------------------------------
setup_qual() {
  setup_tree
  QUAL="$TEST_TMP/bin/vop-qual"
  fake_cmd "$QUAL" 0
  export VOP_QUAL="$QUAL"
  ENVF="$TEST_TMP/env/lab.toml"
  mkdir -p "$TEST_TMP/env"
  printf '# lab\nauthorized_test_environment = true  # approved\n[endpoints]\nwan = "198.51.100.10"\n' > "$ENVF"
}

test_qualification_refuses_without_authorization() {
  setup_qual
  local s
  for s in check-feasibility run-acceptance run-performance run-soak; do
    assert_rc 77 "$T/scripts/qualification/$s.sh" --env "$ENVF"
    assert_contains "$OUT" "--authorized-test-environment was not given"
    assert_rc 78 "$T/scripts/qualification/$s.sh" --authorized-test-environment
    assert_rc 0 "$T/scripts/qualification/$s.sh" --help
  done
  assert_no_path "$QUAL.log"
}

test_qualification_refuses_bad_environment_files() {
  setup_qual
  local s="$T/scripts/qualification/run-acceptance.sh"
  assert_rc 78 "$s" --authorized-test-environment --env "$TEST_TMP/env/missing.toml"
  printf 'authorized_test_environment = false\n' > "$TEST_TMP/env/no.toml"
  assert_rc 78 "$s" --authorized-test-environment --env "$TEST_TMP/env/no.toml"
  printf '# authorized_test_environment = true\n' > "$TEST_TMP/env/comment.toml"
  assert_rc 78 "$s" --authorized-test-environment --env "$TEST_TMP/env/comment.toml"
  printf '[x]\nnot_authorized_test_environment = true\n' > "$TEST_TMP/env/other.toml"
  assert_rc 78 "$s" --authorized-test-environment --env "$TEST_TMP/env/other.toml"
  assert_rc 64 "$s" --authorized-test-environment --env
  assert_rc 64 "$s" --authorized-test-environment --env "$ENVF" --only 'AT-01;rm'
  assert_rc 64 "$s" --bogus
  assert_no_path "$QUAL.log"
}

test_qualification_forwards_to_vop_qual() {
  setup_qual
  local abs
  abs="$(cd "$TEST_TMP/env" && pwd -P)/lab.toml"
  (cd "$TEST_TMP" && "$T/scripts/qualification/run-acceptance.sh" --authorized-test-environment \
    --env env/lab.toml --only AT-01,AT-02 -- --evidence-dir out) || fail "acceptance"
  assert_eq "$(last_argv "$QUAL")" "acceptance --env $abs --authorized-test-environment --only AT-01,AT-02 --evidence-dir out" "argv"
  local s suite
  for s in check-feasibility:feasibility run-performance:performance run-soak:soak; do
    suite="${s##*:}"
    assert_rc 0 "$T/scripts/qualification/${s%%:*}.sh" --authorized-test-environment --env "$ENVF"
    assert_eq "$(last_argv "$QUAL")" "$suite --env $abs --authorized-test-environment" "$suite"
  done
}

test_qualification_exit_codes() {
  setup_qual
  fake_cmd "$QUAL" 1
  assert_rc 70 "$T/scripts/qualification/run-soak.sh" --authorized-test-environment --env "$ENVF"
  fake_cmd "$QUAL" 75
  assert_rc 75 "$T/scripts/qualification/run-soak.sh" --authorized-test-environment --env "$ENVF"
  unset VOP_QUAL
  PATH="/usr/bin:/bin" assert_rc 69 "$T/scripts/qualification/run-soak.sh" --authorized-test-environment --env "$ENVF"
}
