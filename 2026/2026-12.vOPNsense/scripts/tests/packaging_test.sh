#!/usr/bin/env bash
# Requirements: APP-002, APP-003, APP-005, DAT-003, FAIL-003, GUI-001
# Contents of the systemd units, sysusers.d, tmpfiles.d, polkit action and
# rules and the desktop entry (design 4.1-4.3), plus `systemd-analyze verify`,
# `desktop-file-validate` and `xmllint` when those tools exist (else skipped).
# shellcheck shell=bash disable=SC2329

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
  grep -qE '^d +/run/vopnsense +' "$f" || fail "/run/vopnsense"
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
  for u in vopnsensed.service vopnsense-privileged.service vopnsense-privileged.socket vopnsense-boot-guard.service; do
    # The release binaries do not exist on a build host; everything else
    # must verify cleanly.
    out="$(SYSTEMD_LOG_LEVEL=warning systemd-analyze verify --man=no "$SD/$u" 2>&1 \
      | grep -vE "Command /opt/vopnsense/current/bin/[a-z-]+ is not executable" || true)"
    [[ -z "$out" ]] || fail "systemd-analyze verify $u: $out"
  done
}
