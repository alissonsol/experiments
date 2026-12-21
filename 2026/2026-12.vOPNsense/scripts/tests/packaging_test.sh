#!/usr/bin/env bash
# Requirements: APP-002, APP-003, APP-005, DAT-003, FAIL-003, GUI-001
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 4275410c-7691-409d-ad79-007423102496
# Contents of the systemd units, sysusers.d, tmpfiles.d, polkit action and
# rules and the desktop entry (design 4.1-4.3), plus `systemd-analyze verify`,
# `desktop-file-validate` and `xmllint` when those tools exist (else skipped).
# shellcheck shell=bash disable=SC2329,SC2016

SD="$PROJECT/packaging/systemd"
AUTH="$PROJECT/packaging/authorization"

test_socket_unit() {
  local f="$SD/vopnsense-privileged.socket"
  assert_line "$f" "ListenSequentialPacket=/run/vopnsense/privileged.sock"
  assert_line "$f" "SocketUser=root"
  assert_line "$f" "SocketGroup=vopnsense"
  assert_line "$f" "SocketMode=0660"
  assert_line "$f" "Accept=no"
  assert_line "$f" "Service=vopnsense-privileged.service"
  assert_line "$f" "WantedBy=sockets.target"
  if grep -qE '^Listen(Stream|Datagram)=' "$f"; then fail "privileged socket must be SOCK_SEQPACKET only"; fi
}

test_controller_unit() {
  local f="$SD/vopnsensed.service"
  assert_line "$f" "Type=notify"
  assert_line "$f" "User=vopnsense"
  assert_line "$f" "Restart=on-failure"
  assert_line "$f" "RestartSec=2"
  assert_line "$f" "WatchdogSec=30"
  assert_line "$f" "LimitNOFILE=65536"
  assert_line "$f" "LoadCredentialEncrypted=vopnsense-master:/etc/vopnsense/master.cred"
  assert_line "$f" "ExecStart=/opt/vopnsense/current/bin/vopnsensed --runtime-root-from /etc/vopnsense/install.toml"
  assert_line "$f" "WantedBy=multi-user.target"
  assert_line "$f" "CapabilityBoundingSet="
  assert_line "$f" "NoNewPrivileges=yes"
  grep -qE '^After=.*network-pre\.target.*libvirtd\.service.*vopnsense-privileged\.socket' "$f" || fail "controller ordering"
  grep -qE '^Wants=.*libvirtd\.service' "$f" || fail "Wants=libvirtd.service"
  if grep -qE '^User=root|^AmbientCapabilities=.+' "$f"; then fail "controller must be unprivileged"; fi
  # Diagnostics read the journal of the vOPNsense units: read-only group.
  # vopnsense-admin: the controller can only hand api.sock to the operators'
  # group when its process is a member (chown EPERM otherwise; no operator
  # could connect).
  assert_line "$f" "SupplementaryGroups=systemd-journal vopnsense-admin"
  if grep -qE '^SupplementaryGroups=.*\b(adm|sudo|root|disk|wheel)\b' "$f"; then fail "over-privileged group"; fi
  # /run/vopnsense comes from tmpfiles.d (shared with privileged.sock and
  # console.sock); a RuntimeDirectory= would delete it at every stop.
  if grep -qE '^RuntimeDirectory=' "$f"; then fail "controller must not own /run/vopnsense as RuntimeDirectory"; fi
  grep -qE '^ReadWritePaths=.*/run/vopnsense( |$)' "$f" || fail "controller.lock needs a writable /run/vopnsense"
}

test_privileged_unit() {
  local f="$SD/vopnsense-privileged.service"
  assert_line "$f" "Type=notify"
  assert_line "$f" "ProtectSystem=strict"
  assert_line "$f" "Requires=vopnsense-privileged.socket"
  grep -qE '^ReadWritePaths=.*/etc/systemd/network.*/etc/vopnsense.*/run/vopnsense.*/var/lib/vopnsense.*/etc/nftables\.d' "$f" \
    || fail "design 4.2 ReadWritePaths"
  assert_line "$f" "ReadWritePaths=-/etc/NetworkManager/conf.d"
  grep -qE '^ReadWritePaths=.*-/etc/ppp' "$f" || fail "/etc/ppp writable (fallback PPPoE)"
  if grep -qE '^ReadWritePaths=.*-?/etc/NetworkManager( |$)' "$f"; then fail "all of /etc/NetworkManager writable"; fi
  if grep -qE '^User=' "$f"; then fail "helper runs as root without User="; fi
  assert_line "$f" "RuntimeDirectory=vopnsense-privileged"
  assert_line "$f" "RuntimeDirectoryMode=0700"
  # The fail-open dnsmasq/pppd files must survive helper restarts.
  assert_line "$f" "RuntimeDirectoryPreserve=yes"
  local cap
  for cap in CAP_NET_ADMIN CAP_SYS_ADMIN CAP_DAC_OVERRIDE CAP_CHOWN CAP_FOWNER CAP_SETUID CAP_SETGID CAP_KILL; do
    grep -qE "^CapabilityBoundingSet=.*\b$cap\b" "$f" || fail "missing $cap"
  done
}

test_boot_guard_unit() {
  local f="$SD/vopnsense-boot-guard.service"
  assert_line "$f" "DefaultDependencies=no"
  assert_line "$f" "Before=network-pre.target shutdown.target"
  assert_line "$f" "Wants=network-pre.target"
  assert_line "$f" "Type=oneshot"
  assert_line "$f" "ExecStart=/usr/sbin/nft -f /etc/nftables.d/vopnsense_boot_guard.nft"
  if grep -q '^ExecStop' "$f"; then fail "stopping the boot guard must not lift it"; fi
  grep -qE '^After=.*vopnsense-boot-guard\.service' "$SD/vopnsensed.service" || fail "controller after boot guard"
}

test_sysusers() {
  local f="$SD/vopnsense.sysusers"
  grep -qE '^u vopnsense - ' "$f" || fail "user vopnsense"
  assert_line "$f" "g vopnsense-admin -"
  assert_line "$f" "m vopnsense libvirt"
  assert_line "$f" "m vopnsense kvm"
}

test_tmpfiles() {
  local f="$SD/vopnsense.tmpfiles"
  grep -qE '^d +/var/lib/vopnsense +0755 +root +vopnsense ' "$f" || fail "/var/lib/vopnsense"
  grep -qE '^d +/var/lib/vopnsense/privileged +0700 +root +root ' "$f" || fail "privileged state dir"
  grep -qE '^d +/var/lib/vopnsense/staged-releases +0750 +vopnsense +vopnsense ' "$f" || fail "staged-releases"
  grep -qE '^d +/run/vopnsense +0750 +vopnsense +vopnsense-admin ' "$f" || fail "/run/vopnsense"
  grep -qE '^d +/etc/vopnsense +0750 +root +vopnsense ' "$f" || fail "/etc/vopnsense"
}

test_polkit_action_and_rules() {
  local f="$AUTH/com.vopnsense.install.policy"
  grep -q '<action id="com.vopnsense.install">' "$f" || fail "action id"
  local k
  for k in allow_any allow_inactive allow_active; do
    grep -q "<$k>auth_admin</$k>" "$f" || fail "$k must be auth_admin"
  done
  if grep -qE '>(yes|auth_admin_keep|auth_self)<' "$f"; then fail "weaker authorization than auth_admin"; fi
  grep -q 'org.freedesktop.policykit.exec.path">/opt/vopnsense/current/libexec/vopnsense-install<' "$f" || fail "exec.path"
  assert_file "$AUTH/00-vopnsense.rules"
  assert_no_path "$AUTH/50-vopnsense.rules"
  grep -q 'action.id === "com.vopnsense.install"' "$AUTH/00-vopnsense.rules" || fail "rule action"
  grep -q 'return polkit.Result.AUTH_ADMIN;' "$AUTH/00-vopnsense.rules" || fail "rule result"
  if grep -qE 'Result\.YES' "$AUTH/00-vopnsense.rules"; then fail "rule grants without authentication"; fi
  if command -v xmllint >/dev/null 2>&1; then
    xmllint --noout --nonet "$f" || fail "policy is not well-formed XML"
  fi
}

test_desktop_entry() {
  local f="$PROJECT/packaging/client/vopnsense.desktop"
  assert_line "$f" "[Desktop Entry]"
  assert_line "$f" "Type=Application"
  assert_line "$f" "Exec=/opt/vopnsense/current/bin/vopnsensectl open-gui --native"
  assert_line "$f" "Terminal=false"
  if command -v desktop-file-validate >/dev/null 2>&1; then
    desktop-file-validate "$f" || fail "desktop-file-validate"
  fi
}

test_installer_ships_every_packaging_file() {
  local f rel
  while IFS= read -r f; do
    rel="${f#"$PROJECT"/}"
    grep -qF "$rel" "$PROJECT/packaging/libexec/vopnsense-install" || fail "installer does not list $rel"
  done < <(find "$SD" "$AUTH" "$PROJECT/packaging/client" -type f ! -name README.md ! -name BUILD.bazel)
  [[ -x "$PROJECT/packaging/libexec/vopnsense-install" ]] || fail "installer not executable"
}

test_bazel_filegroups() {
  local f="$PROJECT/packaging/BUILD.bazel" g
  for g in systemd authorization client installer release_files skeleton; do
    grep -q "name = \"$g\"" "$f" || fail "filegroup $g"
  done
  grep -q '"libexec/\*\*"' "$f" || fail "skeleton covers libexec"
}

test_systemd_analyze_verify() {
  command -v systemd-analyze >/dev/null 2>&1 || skip "systemd-analyze not installed"
  local u out
  for u in vopnsensed.service vopnsense-privileged.service vopnsense-privileged.socket vopnsense-boot-guard.service \
      vopnsense-mgmt-guard.service; do
    # The release binaries do not exist on a build host; everything else
    # must verify cleanly.
    out="$(SYSTEMD_LOG_LEVEL=warning systemd-analyze verify --man=no "$SD/$u" 2>&1 \
      | grep -vE "Command /opt/vopnsense/current/bin/[a-z-]+ is not executable" || true)"
    [[ -z "$out" ]] || fail "systemd-analyze verify $u: $out"
  done
}

# The guest package repository (TCP 47480) is reachable only on vopmgmt0.
test_mgmt_guard_unit_and_ruleset() {
  local f="$SD/vopnsense-mgmt-guard.service" n="$SD/vopnsense-mgmt-guard.nft"
  assert_line "$f" "Type=oneshot"
  assert_line "$f" "RemainAfterExit=yes"
  assert_line "$f" "DefaultDependencies=no"
  assert_line "$f" "Before=network-pre.target shutdown.target"
  assert_line "$f" "ExecStart=/usr/sbin/nft -f /etc/vopnsense/mgmt-guard.nft"
  assert_line "$f" "ExecReload=/usr/sbin/nft -f /etc/vopnsense/mgmt-guard.nft"
  assert_line "$f" "ExecStop=/usr/sbin/nft delete table inet vopnsense_mgmt_guard"
  assert_line "$f" "CapabilityBoundingSet=CAP_NET_ADMIN"
  # A failed Condition*= does not fail the start job of a unit that depends
  # on the guard, so a missing ruleset would let the controller start
  # unguarded: the ruleset is asserted (a failed Assert*= fails the job).
  assert_line "$f" "AssertPathExists=/etc/vopnsense/mgmt-guard.nft"
  if grep -qE '^Condition' "$f"; then fail "the guard must not have Condition*= lines"; fi
  # loaded after nftables.service ("flush ruleset"), again on its reloads
  grep -qE '^After=.*nftables\.service' "$f" || fail "guard after nftables.service"
  assert_line "$f" "ReloadPropagatedFrom=nftables.service"
  # the controller never runs without it (BindsTo=, not just Requires=),
  # starts after it and checks the table is really loaded
  grep -qE '^BindsTo=.*vopnsense-mgmt-guard\.service' "$SD/vopnsensed.service" || fail "controller BindsTo= the guard"
  if grep -qE '^Requires=.*vopnsense-mgmt-guard' "$SD/vopnsensed.service"; then fail "BindsTo= replaces Requires="; fi
  grep -qE '^After=.*vopnsense-mgmt-guard\.service' "$SD/vopnsensed.service" || fail "controller after the guard"
  assert_line "$SD/vopnsensed.service" "ExecStartPre=+/usr/sbin/nft list table inet vopnsense_mgmt_guard"
  # the boot guard is ordered after nftables.service as well
  grep -qE '^After=.*nftables\.service' "$SD/vopnsense-boot-guard.service" || fail "boot guard after nftables.service"
  # ruleset: atomic replacement of one table, drop-only, port 47480 off vopmgmt0
  assert_line "$n" "table inet vopnsense_mgmt_guard {"
  assert_line "$n" "delete table inet vopnsense_mgmt_guard"
  grep -qxE $'\t\ttype filter hook input priority filter - 10; policy accept;' "$n" || fail "input hook, policy accept"
  grep -qxE $'\t\tiifname != "vopmgmt0" meta l4proto \\{ tcp, udp \\} th dport 47480 counter drop' "$n" || fail "port rule"
  if grep -qE '(^|[^_])(accept|flush ruleset)' <(grep -v '^#' "$n" | grep -v 'policy accept'); then
    fail "guard must only drop"
  fi
  local prov="$PROJECT/services/controller/src/areas/lifecycle/provision.rs"
  if [[ -f "$prov" ]]; then
    grep -qF 'PKG_REPO_PORT: u16 = 47480' "$prov" || fail "controller repository port is no longer 47480"
  fi
  command -v nft >/dev/null 2>&1 || skip "nft not installed"
  command -v unshare >/dev/null 2>&1 || skip "unshare not installed"
  unshare -rn true 2>/dev/null || skip "unprivileged user+network namespaces unavailable"
  local out
  out="$(unshare -rn nft -c -f "$n" 2>&1)" || fail "nft -c rejects the ruleset: $out"
  # loaded twice in a private namespace: idempotent replacement
  out="$(unshare -rn sh -c 'nft -f "$1" && nft -f "$1" && nft list table inet vopnsense_mgmt_guard' _ "$n" 2>&1)" \
    || fail "loading the ruleset twice failed: $out"
  assert_contains "$out" 'iifname != "vopmgmt0"'
}

# The guest bundle (share/guest/vop-guest-*.tar.zst, built by
# bazel/rules/guest_bundle.sh for both pipelines) and first-boot.sh agree on
# the layout: one top-level directory that first-boot strips, so
# bin/vop-guestd and rc.d/vop_guestd land directly in /usr/local/vopnsense.
test_guest_bundle_layout_matches_first_boot() {
  local fb="$PROJECT/packaging/opnsense/bootstrap/first-boot.sh.tera"
  grep -qF 'tar -xf "${WORK}/bundle.tar" --strip-components 1 -C {{ install_root }}' "$fb" \
    || fail "first-boot.sh must strip the bundle's top-level directory"
  grep -qF 'vop_guestd_bin="/usr/local/vopnsense/bin/vop-guestd"' "$PROJECT/packaging/opnsense/rc.d/vop_guestd" \
    || fail "rc.d/vop_guestd binary path"
  local script="$PROJECT/bazel/rules/guest_bundle.sh"
  [[ -f "$script" ]] || skip "bazel/rules/guest_bundle.sh not present"
  command -v zstd >/dev/null 2>&1 || skip "zstd not installed"
  local b="$TEST_TMP/bins" out="$TEST_TMP/vop-guest-1.2.3-freebsd15-amd64.tar.zst" pkg=()
  mkdir -p "$b"
  printf '#!/bin/sh\n' > "$b/vop-guestd"
  printf '#!/bin/sh\n' > "$b/vop-icapd"
  mapfile -d '' pkg < <(find "$PROJECT/packaging/opnsense" -type f ! -name README.md ! -name BUILD.bazel -print0 | LC_ALL=C sort -z)
  (umask 002; bash "$script" "$out" 1.2.3 15.0-RELEASE 15 -- "$b/vop-guestd" "$b/vop-icapd" -- "${pkg[@]}") \
    || fail "guest_bundle.sh failed"
  local top
  top="$(zstd -dc "$out" | tar -tf - | cut -d/ -f1 | sort -u)"
  assert_eq "$top" "vop-guest-1.2.3" "single top-level directory"
  mkdir -p "$TEST_TMP/install"
  zstd -dc "$out" | tar -xpf - --strip-components 1 -C "$TEST_TMP/install"
  assert_eq "$(stat -c %a "$TEST_TMP/install/bin")" "755" "private to the installing administrator for writes"
  assert_eq "$(stat -c %a "$TEST_TMP/install/SHA256SUMS")" "644" "manifest must remain read-only to the group"
  [[ -x "$TEST_TMP/install/bin/vop-guestd" ]] || fail "bin/vop-guestd"
  [[ -x "$TEST_TMP/install/bin/vop-icapd" ]] || fail "bin/vop-icapd"
  [[ -x "$TEST_TMP/install/rc.d/vop_guestd" ]] || fail "rc.d/vop_guestd"
  assert_file "$TEST_TMP/install/BUNDLE_INFO"
  (cd "$TEST_TMP/install" && sha256sum --check --quiet SHA256SUMS) || fail "bundle manifest does not verify"
}

# zstd builds the guest bundle (build host) and extracts packagesite.pkg /
# compresses images and backups (appliance host): both prerequisite lists.
test_zstd_is_a_prerequisite() {
  sed -n '/^readonly APT_REQUIRED=(/,/^)/p' "$PROJECT/scripts/bootstrap/install-build-prerequisites.sh" \
    | grep -qw zstd || fail "zstd missing from the build prerequisites"
  local host="$PROJECT/services/host/src/packages.rs"
  if [[ -f "$host" ]]; then
    grep -qF 'p("zstd", true,' "$host" || fail "zstd missing from the blocking host prerequisites"
  fi
}

# install_apt refreshes the package lists before installing (fresh images
# ship stale or empty lists) and, on failure, prints the command to run by
# hand. sudo is a fake that logs its argv; nothing is installed.
test_prereq_apt_updates_before_install() {
  local bin="$TEST_TMP/bin" prereq="$PROJECT/scripts/bootstrap/install-build-prerequisites.sh"
  fake_cmd "$bin/sudo" 0
  fake_cmd "$bin/apt-get" 0
  # shellcheck disable=SC2016  # expanded by the inner bash
  assert_rc 0 env PATH="$bin:/usr/bin:/bin" bash -c 'set -euo pipefail; source "$1"; install_apt clang lld' _ "$prereq"
  assert_eq "$(cat "$bin/sudo.log")" "apt-get update
apt-get install -y --no-install-recommends clang lld"
  # nothing missing: no elevation at all
  rm -f "$bin/sudo.log"
  # shellcheck disable=SC2016
  assert_rc 0 env PATH="$bin:/usr/bin:/bin" bash -c 'set -euo pipefail; source "$1"; install_apt' _ "$prereq"
  assert_no_path "$bin/sudo.log"
  # a failure stops with 69 and names the manual command
  fake_cmd "$bin/sudo" 100
  # shellcheck disable=SC2016
  assert_rc 69 env PATH="$bin:/usr/bin:/bin" bash -c 'set -euo pipefail; source "$1"; rc=0; install_apt clang || rc=$?; exit "$rc"' _ "$prereq"
  assert_contains "$OUT" "apt-get update failed"
  assert_contains "$OUT" "run by hand: sudo apt-get update && sudo apt-get install -y --no-install-recommends clang"
  assert_eq "$(cat "$bin/sudo.log")" "apt-get update"
}

# build.sh's first gate is `cargo fmt --check`: rustfmt is checked like clippy.
test_prereq_checks_rustfmt_component() {
  grep -qF 'MISSING  rust component rustfmt' "$PROJECT/scripts/bootstrap/install-build-prerequisites.sh" \
    || fail "rustfmt component not checked"
  grep -qF -- '--component clippy,rustfmt,llvm-tools-preview' "$PROJECT/scripts/bootstrap/install-build-prerequisites.sh" \
    || fail "rustfmt component not installed"
}
