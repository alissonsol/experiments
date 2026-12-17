#!/usr/bin/env bash
# Requirements: DEV-005, PRE-002, APP-002
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42546baf-f851-4b14-92e7-82606523e385
# The shell test runner sources these functions in separate temporary homes.
# shellcheck shell=bash disable=SC2329

load_setup_prereq() {
  export HOME="$TEST_TMP/home"
  mkdir -p "$HOME"
  # shellcheck source=SCRIPTDIR/../bootstrap/install-build-prerequisites.sh
  . "$PROJECT/scripts/bootstrap/install-build-prerequisites.sh"

  # Stand-ins for checks, elevation, downloads and user-level installers.
  dpkg-query() {
    printf '%s\n' "$3" >> "$TEST_TMP/queries"
    [[ "$3" != nftables || -e "$TEST_TMP/installed" ]] || return 1
    printf 'install ok installed\n'
  }
  sudo() {
    printf '%s\n' "$*" >> "$TEST_TMP/sudo"
    if [[ "$2" == install ]]; then touch "$TEST_TMP/installed"; fi
  }
  fake_cmd "$HOME/.local/bin/apt-get" 1
  download() { printf '%s\n' "$1" >> "$TEST_TMP/download"; return 1; }
  rustup() { printf '%s\n' x86_64-unknown-freebsd llvm-tools clippy rustfmt; }
  cargo() { :; }
  bazel() { :; }
  bazelisk() { :; }
  install_rust() { :; }
  install_bazelisk() { :; }
  install_pester() { :; }
  node() { echo "${NODE_TEST_VERSION:-v24.0.0}"; }
  pnpm() { echo "${PNPM_TEST_VERSION:-$(pinned_pnpm)}"; return "${PNPM_TEST_STATUS:-0}"; }
  npm() {
    if [[ "$1" == --version ]]; then return "${NPM_TEST_STATUS:-0}"; fi
    printf '%s\n' "$*" >> "$TEST_TMP/npm"
  }
}

test_setup_host_packages_match_contract() {
  load_setup_prereq
  local contract
  contract="$(sed -n '/^pub const PREREQUISITE_PACKAGES:/,/^];/s/^ *"\([^"]*\)",$/\1/p' \
    "$PROJECT/shared/contracts/src/privileged.rs" | sort)"
  # Some host packages are already required by a plain build.
  assert_eq "$(printf '%s\n' "${APT_HOST[@]}" | sort)" \
    "$(comm -23 <(echo "$contract") <(printf '%s\n' "${APT_REQUIRED[@]}" | sort))"
}

test_setup_host_packages_opt_in_and_recheck() {
  load_setup_prereq
  assert_rc 0 main --check
  assert_not_contains "$(cat "$TEST_TMP/queries")" nftables
  assert_rc 69 main --with-host --check
  assert_contains "$OUT" "MISSING  apt:nftables"
  assert_no_path "$TEST_TMP/sudo"
  local package
  for package in "${APT_HOST[@]}" netplan.io procps xdg-utils libnss3-tools; do
    assert_line "$TEST_TMP/queries" "$package"
  done
  assert_rc 0 main --install --with-host
  assert_eq "$(cat "$TEST_TMP/sudo")" "apt-get update
apt-get install -y --no-install-recommends nftables"
  assert_rc 0 main --with-host --check
  assert_no_path "$TEST_TMP/npm"
  assert_no_path "$TEST_TMP/download"
}

test_setup_node_engine_and_local_upgrade() {
  load_setup_prereq
  NODE_TEST_VERSION=v22.12.0 assert_rc 0 main --check
  NODE_TEST_VERSION=v22.11.0 assert_rc 69 main --check
  assert_contains "$OUT" "MISSING  node"
  NODE_TEST_VERSION=v20.19.0 assert_rc 69 install_node
  assert_line "$TEST_TMP/download" "$NODE_DIST_URL/index.json"
}

test_setup_pnpm_pin_and_missing_npm() {
  load_setup_prereq
  PNPM_TEST_STATUS=1 assert_rc 69 main --check
  assert_contains "$OUT" "MISSING  pnpm $(pinned_pnpm)"
  PNPM_TEST_VERSION=1.0.0 assert_rc 0 install_node
  assert_line "$TEST_TMP/npm" "install --global --prefix $HOME/.local pnpm@$(pinned_pnpm)"
  NPM_TEST_STATUS=1 assert_rc 0 install_node
  assert_no_path "$TEST_TMP/download"
  NPM_TEST_STATUS=1 PNPM_TEST_STATUS=1 assert_rc 69 install_node
  assert_line "$TEST_TMP/download" "$NODE_DIST_URL/index.json"
}
