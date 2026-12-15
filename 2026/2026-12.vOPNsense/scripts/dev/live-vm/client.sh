#!/usr/bin/env bash
# Requirements: QUAL-001, PRX-001, PRX-002, PRX-003, PRX-005, SEC-001, AV-001, FG-04
# Optional LAN-side QA client for the live OPNsense VM run (run.sh with
# VOP_QA_CLIENT=1; QA harness only, never product code).
#
# One small VM, vop-qa-client, from the official Ubuntu 26.04 minimal cloud
# image (client-image.sh: OpenPGP-verified SHA256SUMS, cached), with three
# NICs, all on isolated vop-qa-* networks:
#   * vop-qa-lan (52:54:00:51:00:50): the enrolled client; DHCPv4 from the
#     appliance (reservation 192.168.1.50, see the driver's client phase);
#   * vop-qa-wan (52:54:00:51:00:60): moved into the network namespace
#     "origin" inside the VM, 198.51.100.1/24: the QA HTTP/HTTPS origin and
#     the appliance's static WAN gateway (the guest still has no Internet);
#   * vop-qa-ctl (52:54:00:51:00:70): 10.255.250.2/24, SSH from the host
#     (10.255.250.1) to drive the client. No default route on it.
# The origin serves /clean.txt and /eicar.com (the EICAR test string) on
# port 80 and on 443 (TLS, a QA origin CA made on the host).
#
# Safety: only vop-qa-* objects; vop-qa-ctl is isolated (no <forward>); the
# SSH key and the QA origin CA key live in $QA_STATE_DIR/secrets (deleted by
# teardown.sh). Everything is removed by teardown.sh.
#
# Usage: client.sh up                 define and start vop-qa-ctl and vop-qa-client
#        client.sh exec CMD           run CMD (one sh string) on the client as ubuntu
#        client.sh put PATH           copy stdin to PATH on the client
#        client.sh origin-ca          print the QA origin CA certificate (PEM)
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
readonly CLIENT_CONSOLE_PORT="${VOP_QA_CLIENT_CONSOLE_PORT:-47556}"
secrets="$QA_STATE_DIR/secrets"
key="$secrets/client_ed25519"
work="$QA_STATE_DIR/work/client"

ssh_opts=(-i "$key" -o BatchMode=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null
  -o LogLevel=ERROR -o ConnectTimeout=5 -o ServerAliveInterval=10)

# origin_pki: a QA origin CA and a leaf for origin.vop-qa.test / 198.51.100.1.
origin_pki() {
  local d="$secrets/origin"
  [[ -s "$d/leaf.pem" ]] && return 0
  install -d -m 0700 "$d"
  openssl req -x509 -newkey rsa:2048 -nodes -days 3 -subj "/CN=vOPNsense QA origin CA" \
    -keyout "$d/ca.key" -out "$d/ca.pem" \
    -addext "basicConstraints=critical,CA:TRUE" -addext "keyUsage=critical,keyCertSign,cRLSign" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj "/CN=origin.vop-qa.test" \
    -keyout "$d/leaf.key" -out "$d/leaf.csr" 2>/dev/null
  printf 'subjectAltName=DNS:origin.vop-qa.test,IP:%s\nextendedKeyUsage=serverAuth\nbasicConstraints=CA:FALSE\n' "$ORIGIN_IP" >"$d/ext.cnf"
  openssl x509 -req -in "$d/leaf.csr" -CA "$d/ca.pem" -CAkey "$d/ca.key" -CAcreateserial \
    -days 2 -extfile "$d/ext.cnf" -out "$d/leaf.pem" 2>/dev/null
}

b64() { base64 -w0 -- "$1"; }

user_data() {
  local eicar origin_py
  # shellcheck disable=SC2016 # the EICAR test string, literally
  eicar="$(printf '%s' 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*' | base64 -w0)"
  origin_py="$(base64 -w0 <<'PY'
import http.server, ssl, sys, threading
class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory="/opt/vop/www", **k)
    def log_message(self, fmt, *args):
        sys.stderr.write("[origin] %s %s\n" % (self.client_address[0], fmt % args))
def serve(port, tls):
    s = http.server.ThreadingHTTPServer(("198.51.100.1", port), H)
    if tls:
        c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        c.load_cert_chain("/opt/vop/leaf.pem", "/opt/vop/leaf.key")
        s.socket = c.wrap_socket(s.socket, server_side=True)
    s.serve_forever()
threading.Thread(target=serve, args=(443, True), daemon=True).start()
serve(80, False)
PY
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
  - path: /opt/vop/leaf.pem
    encoding: b64
    content: $(b64 "$secrets/origin/leaf.pem")
  - path: /opt/vop/leaf.key
    encoding: b64
    permissions: "0600"
    content: $(b64 "$secrets/origin/leaf.key")
runcmd:
  - [sh, -c, "ifc=\$(ip -o link | awk -F': ' '/$WAN_MAC/ {print \$2}'); ip netns add origin; ip link set \"\$ifc\" netns origin; ip -n origin link set lo up; ip -n origin addr add $ORIGIN_IP/24 dev \"\$ifc\"; ip -n origin link set \"\$ifc\" up"]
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
    optional: true
  ctl:
    match: {macaddress: "$CTL_MAC"}
    set-name: vqctl
    addresses: [$CTL_CLIENT/24]
    optional: true
EOF
}

domain_xml() {
  cat <<EOF
<domain type="kvm">
  <name>$QA_CLIENT_DOMAIN</name>
  <memory unit="MiB">1024</memory>
  <vcpu>1</vcpu>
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
  qemu-img resize -q "$work/client.qcow2" 8G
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
  *) qa_log "usage: client.sh up | exec CMD | put PATH | origin-ca"; exit 64 ;;
esac
