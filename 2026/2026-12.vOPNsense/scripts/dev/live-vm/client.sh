#!/usr/bin/env bash
# Requirements: QUAL-001, PRX-001, PRX-002, PRX-003, PRX-005, SEC-001, AV-001, FG-04
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 426ecd8e-0267-4a4f-85b4-edc90ac6235e
# Optional LAN-side QA client for the live OPNsense VM run (run.sh with
# VOP_QA_CLIENT=1; QA harness only, never product code).
#
# One small VM, vop-qa-client, from the official Ubuntu 26.04 minimal cloud
# image (client-image.sh: OpenPGP-verified SHA256SUMS, cached), with three
# NICs, all on isolated vop-qa-* networks:
#   * vop-qa-lan (52:54:00:51:00:50): the enrolled client; DHCPv4 from the
#     appliance (reservation 192.168.1.50, see the driver's client phase),
#     SLAAC/DHCPv6 in the appliance's LAN prefix fd51:c0de:1::/64;
#   * vop-qa-wan (52:54:00:51:00:60): moved into the network namespace
#     "origin" inside the VM, 198.51.100.1/24 and the ULA fd51:c0de:100::1/64:
#     the QA HTTP/HTTPS origin and the appliance's static WAN gateway (IPv4
#     and IPv6; the LAN prefix fd51:c0de:1::/64 is routed back through the
#     appliance's WAN address fd51:c0de:100::10; the guest still has no
#     Internet);
#   * vop-qa-ctl (52:54:00:51:00:70): 10.255.250.2/24, SSH from the host
#     (10.255.250.1) to drive the client. No default route on it;
#   * with VOP_QA_CONTROLLER=vm only, vop-qa-mgmt (52:54:00:51:00:80):
#     10.255.253.1/30, the controller's management address. The QA driver
#     (the vopnsensed library) then runs here instead of on the host
#     (run.sh: hosts whose firewall drops inbound connections on the
#     management bridge, which the QA harness must never change). The
#     guest's serial console reaches it through the host-initiated SSH
#     session (`client.sh controller`, remote forward to the host's
#     127.0.0.1 console port).
# The origin serves /clean.txt and /eicar.com (the EICAR test string) on
# port 80 and on 443 (TLS, a QA origin CA made on the host; the leaf names
# origin.vop-qa.test and noinspect.vop-qa.test, the SNI exclusion of the
# QA configuration) over IPv4 and IPv6. Every answer carries
# X-Vop-Origin-Peer, the peer address the origin saw (IPv6 is not
# translated, so it tells a direct client from the appliance's proxy).
# The origin CA certificate (public) is also at /opt/vop/origin-ca.pem.
#
# Safety: only vop-qa-* objects; vop-qa-ctl is isolated (no <forward>); the
# SSH key and the QA origin CA key live in $QA_STATE_DIR/secrets (deleted by
# teardown.sh). Everything is removed by teardown.sh.
#
# Usage: client.sh up                 define and start vop-qa-ctl and vop-qa-client
#        client.sh exec CMD           run CMD (one sh string) on the client as ubuntu
#        client.sh put PATH           copy stdin to PATH on the client
#        client.sh origin-ca          print the QA origin CA certificate (PEM)
#        client.sh put-tree DIR REMOTE copy the host directory DIR to REMOTE on the client
#        client.sh get-tree REMOTE DIR copy REMOTE on the client into the host directory DIR
#        client.sh controller CMD...  run CMD on the client with the guest console
#                                     forwarded (VOP_QA_CONTROLLER=vm)
set -euo pipefail

here="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=SCRIPTDIR/common.sh
. "$here/common.sh"

readonly CTL_HOST="10.255.250.1"
readonly CTL_CLIENT="10.255.250.2"
readonly LAN_MAC="52:54:00:51:00:50"
readonly WAN_MAC="52:54:00:51:00:60"
readonly CTL_MAC="52:54:00:51:00:70"
readonly ORIGIN_IP="198.51.100.1"
readonly ORIGIN_IP6="fd51:c0de:100::1"
readonly WAN_IP6="fd51:c0de:100::10"
readonly LAN_PREFIX6="fd51:c0de:1::/64"
readonly MGMT_MAC="52:54:00:51:00:80"
readonly MGMT_HOST="10.255.253.1/30"
readonly CLIENT_CONSOLE_PORT="${VOP_QA_CLIENT_CONSOLE_PORT:-47556}"
readonly GUEST_CONSOLE_PORT="${VOP_QA_CONSOLE_PORT:-47555}"
controller_vm=0
[[ "${VOP_QA_CONTROLLER:-host}" == vm ]] && controller_vm=1
secrets="$QA_STATE_DIR/secrets"
key="$secrets/client_ed25519"
work="$QA_STATE_DIR/work/client"

ssh_opts=(-i "$key" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=10)

# origin_pki: a QA origin CA and a leaf for origin.vop-qa.test,
# noinspect.vop-qa.test, 198.51.100.1 and fd51:c0de:100::1.
origin_pki() {
  local d="$secrets/origin"
  [[ -s "$d/leaf.pem" ]] && return 0
  install -d -m 0700 "$d"
  openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj "/CN=vOPNsense QA origin CA" \
    -keyout "$d/ca.key" -out "$d/ca.pem" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=origin.vop-qa.test" \
    -keyout "$d/leaf.key" -out "$d/leaf.csr" 2>/dev/null
  printf 'subjectAltName=DNS:origin.vop-qa.test,DNS:noinspect.vop-qa.test,IP:%s,IP:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$ORIGIN_IP" "$ORIGIN_IP6" >"$d/ext.cnf"
  openssl x509 -req -in "$d/leaf.csr" -CA "$d/ca.pem" -CAkey "$d/ca.key" -CAcreateserial \
    -days 2 -extfile "$d/ext.cnf" -out "$d/leaf.pem" 2>/dev/null
}

b64() { base64 -w0 -- "$1"; }

user_data() {
  local eicar origin_py local_sh
  # shellcheck disable=SC2016 # the EICAR test string, literally
  eicar="$(printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' | base64 -w0)"
  origin_py="$(base64 -w0 <<'PY'
import http.server, socket, ssl, sys, threading
class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory="/opt/vop/www", **k)
    def end_headers(self):
        self.send_header("X-Vop-Origin-Peer", self.client_address[0])
        super().end_headers()
    def log_message(self, fmt, *args):
        sys.stderr.write("[origin] %s %s\n" % (self.client_address[0], fmt % args))
class S6(http.server.ThreadingHTTPServer):
    address_family = socket.AF_INET6
def serve(addr, port, tls):
    s = (S6 if ":" in addr else http.server.ThreadingHTTPServer)((addr, port), H)
    if tls:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain("/opt/vop/leaf.pem", "/opt/vop/leaf.key")
        s.socket = c.wrap_socket(s.socket, server_side=True)
    s.serve_forever()
for a in ("198.51.100.1", "fd51:c0de:100::1"):
    for p, t in ((443, True), (80, False)):
        threading.Thread(target=serve, args=(a, p, t), daemon=True).start()
threading.Event().wait()
PY
)"
  local_sh="$(base64 -w0 <<'SH'
#!/bin/sh
# client.sh exec/put/origin-ca on the client itself (VOP_QA_CONTROLLER=vm)
cd "$HOME" || exit 1
case "$1" in
  exec) exec bash -c "$2" ;;
  put) exec sh -c 'cat > "$1"' sh "$2" ;;
  origin-ca) exec cat /opt/vop/origin-ca.pem ;;
  *) echo "usage: client-local.sh exec CMD | put PATH | origin-ca" >&2; exit 64 ;;
esac
SH
)"
  cat <<EOF
#cloud-config
hostname: vop-qa-client
users:
  - name: ubuntu
    shell: /bin/bash
    lock_passwd: true
    sudo: "ALL=(ALL) NOPASSWD:ALL"
    ssh_authorized_keys:
      - $(cat -- "$key.pub")
ssh_pwauth: false
package_update: false
package_upgrade: false
write_files:
  - path: /opt/vop/www/clean.txt
    content: "vOPNsense QA clean file\n"
  - path: /opt/vop/www/eicar.com
    encoding: b64
    content: $eicar
  - path: /opt/vop/origin.py
    encoding: b64
    content: $origin_py
  - path: /opt/vop/client-local.sh
    encoding: b64
    permissions: "0755"
    content: $local_sh
  - path: /opt/vop/origin-ca.pem
    encoding: b64
    content: $(b64 "$secrets/origin/ca.pem")
  - path: /opt/vop/leaf.pem
    encoding: b64
    content: $(b64 "$secrets/origin/leaf.pem")
  - path: /opt/vop/leaf.key
    encoding: b64
    permissions: "0600"
    content: $(b64 "$secrets/origin/leaf.key")
runcmd:
  - [sh, -c, "ifc=\$(ip -o link | awk -F': ' '/$WAN_MAC/ {print \$2}'); ip netns add origin; ip link set \"\$ifc\" netns origin; ip -n origin link set lo up; ip -n origin addr add $ORIGIN_IP/24 dev \"\$ifc\"; ip -n origin addr add $ORIGIN_IP6/64 dev \"\$ifc\" nodad; ip -n origin link set \"\$ifc\" up; ip -n origin -6 route add $LAN_PREFIX6 via $WAN_IP6"]
  - [systemd-run, --unit, vop-origin, ip, netns, exec, origin, python3, /opt/vop/origin.py]
EOF
}

network_config() {
  cat <<EOF
version: 2
ethernets:
  lan:
    match: {macaddress: "$LAN_MAC"}
    set-name: vqlan
    dhcp4: true
    dhcp6: true
    accept-ra: true
    optional: true
  ctl:
    match: {macaddress: "$CTL_MAC"}
    set-name: vqctl
    addresses: [$CTL_CLIENT/24]
    optional: true
EOF
  if [[ $controller_vm -eq 1 ]]; then
    cat <<EOF
  mgmt:
    match: {macaddress: "$MGMT_MAC"}
    set-name: vqmgmt
    addresses: [$MGMT_HOST]
    accept-ra: false
    optional: true
EOF
  fi
}

domain_xml() {
  local mem=1024 cpus=1 mgmt=""
  if [[ $controller_vm -eq 1 ]]; then
    mem=3072 cpus=2
    mgmt="<interface type=\"network\"><mac address=\"$MGMT_MAC\"/><source network=\"vop-qa-mgmt\"/><model type=\"virtio\"/></interface>"
  fi
  cat <<EOF
<domain type="kvm">
  <name>$QA_CLIENT_DOMAIN</name>
  <memory unit="MiB">$mem</memory>
  <vcpu>$cpus</vcpu>
  <os><type arch="x86_64" machine="q35">hvm</type><boot dev="hd"/></os>
  <features><acpi/><apic/></features>
  <cpu mode="host-passthrough"/>
  <devices>
    <disk type="file" device="disk">
      <driver name="qemu" type="qcow2"/>
      <source file="$QA_POOL_DIR/$QA_CLIENT_VOLUME"/>
      <target dev="vda" bus="virtio"/>
    </disk>
    <!-- virtio, not a SATA cdrom: the minimal image's kvm kernel has no AHCI driver -->
    <disk type="file" device="disk">
      <driver name="qemu" type="raw"/>
      <source file="$QA_POOL_DIR/$QA_CLIENT_SEED"/>
      <target dev="vdb" bus="virtio"/>
      <readonly/>
    </disk>
    <interface type="network"><mac address="$LAN_MAC"/><source network="vop-qa-lan"/><model type="virtio"/></interface>
    <interface type="network"><mac address="$WAN_MAC"/><source network="vop-qa-wan"/><model type="virtio"/></interface>
    <interface type="network"><mac address="$CTL_MAC"/><source network="vop-qa-ctl"/><model type="virtio"/></interface>
    $mgmt
    <serial type="tcp"><source mode="bind" host="127.0.0.1" service="$CLIENT_CONSOLE_PORT" tls="no"/><protocol type="raw"/><target port="0"/></serial>
    <console type="tcp"><source mode="bind" host="127.0.0.1" service="$CLIENT_CONSOLE_PORT" tls="no"/><protocol type="raw"/><target type="serial" port="0"/></console>
    <rng model="virtio"><backend model="random">/dev/urandom</backend></rng>
  </devices>
</domain>
EOF
}

upload_volume() { # name file format
  local size
  size="$(stat -c %s -- "$2")"
  "${VIRSH[@]}" vol-create-as "$QA_POOL" "$1" "$size" --format "$3" >/dev/null
  "${VIRSH[@]}" vol-upload "$1" "$2" --pool "$QA_POOL"
}

up() {
  local image net
  image="$("$here/client-image.sh" check)"
  qa_name_ok "$QA_CLIENT_DOMAIN"
  qa_name_ok vop-qa-ctl
  "${VIRSH[@]}" pool-info "$QA_POOL" >/dev/null 2>&1 || { qa_log "pool $QA_POOL does not exist (run.sh creates it)"; exit 1; }
  install -d -m 0700 "$secrets" "$work"
  [[ -s "$key" ]] || ssh-keygen -q -t ed25519 -N '' -C vop-qa-client -f "$key"
  origin_pki
  user_data >"$work/user-data"
  network_config >"$work/network-config"
  printf 'instance-id: vop-qa-client-%s\nlocal-hostname: vop-qa-client\n' "$(date +%s)" >"$work/meta-data"
  cloud-localds --network-config="$work/network-config" "$work/seed.iso" "$work/user-data" "$work/meta-data"
  qemu-img convert -q -O qcow2 "$image" "$work/client.qcow2"
  # Controller-VM mode: the controller sizes the Squid cache store from
  # the free space of its runtime root, here on this disk (sparse). 16G left
  # it below the cache reserve (warning cache-admission-stopped, stage 6),
  # 32G left no room for a store after the reserve, the system disk and the
  # budgets (no cache include rendered, the cache untested).
  qemu-img resize -q "$work/client.qcow2" "$([[ $controller_vm -eq 1 ]] && echo 256G || echo 8G)"
  upload_volume "$QA_CLIENT_VOLUME" "$work/client.qcow2" qcow2
  upload_volume "$QA_CLIENT_SEED" "$work/seed.iso" raw
  rm -f -- "$work/client.qcow2" "$work/user-data"
  net="$work/net-ctl.xml"
  printf '<network>\n  <name>vop-qa-ctl</name>\n  <bridge name="vopqactl0" stp="off" delay="0"/>\n  <ip address="%s" prefix="24"/>\n</network>\n' "$CTL_HOST" >"$net"
  if grep -q '<forward' "$net"; then qa_log "refusing non-isolated network"; exit 1; fi
  "${VIRSH[@]}" net-define "$net" >/dev/null
  "${VIRSH[@]}" net-start vop-qa-ctl >/dev/null
  if "${VIRSH[@]}" net-dumpxml vop-qa-ctl | grep -q '<forward'; then qa_log "libvirt added a forward mode to vop-qa-ctl"; exit 1; fi
  domain_xml >"$work/domain.xml"
  "${VIRSH[@]}" define "$work/domain.xml" >/dev/null
  "${VIRSH[@]}" start "$QA_CLIENT_DOMAIN" >/dev/null
  qa_log "started $QA_CLIENT_DOMAIN (LAN $LAN_MAC, origin $ORIGIN_IP in netns, ssh ubuntu@$CTL_CLIENT)"
}

case "${1:-}" in
  up) up ;;
  exec)
    [[ $# -eq 2 ]] || { qa_log "usage: client.sh exec CMD"; exit 64; }
    exec ssh "${ssh_opts[@]}" "ubuntu@$CTL_CLIENT" -- "$2"
    ;;
  put)
    [[ $# -eq 2 && "$2" =~ ^[A-Za-z0-9/._-]+$ ]] || { qa_log "usage: client.sh put PATH"; exit 64; }
    exec ssh "${ssh_opts[@]}" "ubuntu@$CTL_CLIENT" -- "cat > '$2'"
    ;;
  origin-ca) cat -- "$secrets/origin/ca.pem" ;;
  put-tree)
    [[ $# -eq 3 && -d "$2" && "$3" =~ ^[A-Za-z0-9/._-]+$ ]] || { qa_log "usage: client.sh put-tree DIR REMOTE"; exit 64; }
    tar -C "$2" -cf - . | ssh "${ssh_opts[@]}" "ubuntu@$CTL_CLIENT" -- "mkdir -p '$3' && tar -C '$3' -xf -"
    ;;
  get-tree)
    [[ $# -eq 3 && -d "$3" && "$2" =~ ^[A-Za-z0-9/._-]+$ ]] || { qa_log "usage: client.sh get-tree REMOTE DIR"; exit 64; }
    ssh "${ssh_opts[@]}" "ubuntu@$CTL_CLIENT" -- "tar -C '$2' -cf - ." | tar -C "$3" -xf -
    ;;
  controller)
    [[ $# -ge 2 && $controller_vm -eq 1 ]] || { qa_log "usage: VOP_QA_CONTROLLER=vm client.sh controller CMD..."; exit 64; }
    shift
    # Remote forward only: the client reaches the host's console port on its
    # own loopback; the host opens no listener and accepts nothing inbound.
    exec ssh "${ssh_opts[@]}" -o ExitOnForwardFailure=yes \
      -R "127.0.0.1:$GUEST_CONSOLE_PORT:127.0.0.1:$GUEST_CONSOLE_PORT" "ubuntu@$CTL_CLIENT" -- "$(printf '%q ' "$@")"
    ;;
  *) qa_log "usage: client.sh up | exec CMD | put PATH | origin-ca | put-tree DIR REMOTE | get-tree REMOTE DIR | controller CMD..."; exit 64 ;;
esac
