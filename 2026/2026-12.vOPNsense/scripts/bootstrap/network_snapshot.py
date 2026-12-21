# Requirements: NET-010, APP-002, PRE-002
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 42bc400c-1f6a-4abf-89cb-62047f75e6a4
"""Offline Ubuntu network recovery. Installed beside the root-only backup."""

import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import tomllib
from uuid import UUID
from xml.etree import ElementTree

ROOT = Path("/")
STORE = Path("/var/lib/vopnsense-net-reset")
CONFIG = (
    "etc/netplan",
    "etc/NetworkManager/NetworkManager.conf",
    "etc/NetworkManager/system-connections",
    "etc/NetworkManager/conf.d",
    "etc/systemd/network",
    "etc/systemd/networkd.conf",
    "etc/systemd/networkd.conf.d",
    "etc/systemd/resolved.conf",
    "etc/systemd/resolved.conf.d",
    "etc/ppp/resolv.conf",
    "etc/resolv.conf",
)
SYSCTLS = (
    "ipv4/ip_forward",
    "ipv6/conf/all/forwarding",
    "ipv6/conf/default/forwarding",
    "bridge/bridge-nf-call-iptables",
    "bridge/bridge-nf-call-ip6tables",
    "bridge/bridge-nf-call-arptables",
)
MANAGERS = ("systemd-networkd.service", "NetworkManager.service", "systemd-resolved.service")
NETWORKD_SOCKETS = ("systemd-networkd.socket", "systemd-networkd-varlink.socket",
                    "systemd-networkd-resolve-hook.socket")
BRIDGES = ("br-wan", "br-lan")
GUARDS = (
    ("bridge", "vopnsense_host_client"),
    ("inet", "vopnsense_host_client"),
    ("inet", "vopnsense_fallback"),
    ("bridge", "vopnsense_bridge"),
    ("bridge", "vopnsense_boot_guard"),
    ("inet", "vopnsense_failclosed"),
    ("inet", "vopnsense_mgmt_guard"),
)
PRIVATE = "var/lib/vopnsense/privileged"
TAR = ("tar", "--acls", "--xattrs", "--numeric-owner")


def run(*args):
    # Even error messages from Netplan can include Wi-Fi credentials.
    return subprocess.run(args, check=True, capture_output=True, text=True,
                          timeout=120).stdout.strip()


def units(enabled=False, states="active"):
    args = ("list-unit-files", "--state=enabled") if enabled else ("list-units", "--state=" + states)
    listing = run("systemctl", *args, "--no-legend", "--no-pager", "--plain")
    return {line.split()[0] for line in listing.splitlines() if line.strip()}


def nm_profiles():
    profiles = {}
    for line in run("nmcli", "-t", "-f", "UUID,TYPE,DEVICE", "connection",
                    "show", "--active").splitlines():
        uuid, kind, device = line.split(":", 2)
        if kind in ("802-3-ethernet", "ethernet", "802-11-wireless", "wifi") and device:
            profiles[device] = uuid
    return profiles


def sysctls():
    return {key: (ROOT / "proc/sys/net" / key).read_text().strip()
            for key in SYSCTLS if (ROOT / "proc/sys/net" / key).exists()}


def machine_id():
    value = (ROOT / "etc/machine-id").read_text().strip()
    if not re.fullmatch("[0-9a-f]{32}", value):
        raise ValueError("Invalid Ubuntu machine ID")
    return value


def config_paths():
    for name in CONFIG:
        path = ROOT / name
        if path.parent.resolve() != path.parent:
            raise ValueError(f"Unexpected symlink in parent of {path}")
        yield path


def checksum(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def load_snapshot(work):
    digest = (STORE / "current").read_text().strip()
    if not re.fullmatch("[0-9a-f]{64}", digest):
        raise ValueError("Invalid backup reference")
    archive = STORE / (digest + ".tar")
    if checksum(archive) != digest:
        raise ValueError("Network backup checksum mismatch")
    run(*TAR, "-xf", archive, "-C", work)
    info = json.loads((work / "snapshot.json").read_text())
    if info["machine"] != machine_id() or info["paths"] != list(CONFIG):
        raise ValueError("Backup belongs to a different machine or configuration format")
    return info


def capture(work, refresh):
    current = STORE / "current"
    if not refresh:
        if current.exists():
            info = load_snapshot(work)
            print("Keeping the original Ubuntu network backup from", info["date"])
            return
        if any(STORE.glob("*.tar")):
            raise ValueError("Backup reference missing. Check the saved backup before using --refresh-snapshot")

    if owned_bridges([]):
        raise ValueError("Deactivate vOPNsense before saving a new Ubuntu recovery point")

    active, enabled = units(), units(enabled=True)
    info = {
        "date": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()),
        "machine": machine_id(),
        "paths": CONFIG,
        "sysctls": sysctls(),
        "active": sorted(active.intersection(MANAGERS + NETWORKD_SOCKETS)),
        "enabled": sorted(enabled.intersection(MANAGERS)),
        "profiles": nm_profiles() if "NetworkManager.service" in active else {},
        "links": os.listdir(ROOT / "sys/class/net"),
    }
    files = [p.relative_to(ROOT) for p in config_paths() if os.path.lexists(p)]
    (work / "snapshot.json").write_text(json.dumps(info))
    archive = work / "network.tar"
    run(*TAR, "-cf", archive, "-C", work, "snapshot.json", "-C", ROOT, *files)
    digest = checksum(archive)
    # Publish the archive first. A failed refresh leaves the previous reference usable.
    archive.replace(STORE / (digest + ".tar"))
    (work / "current").write_text(digest + "\n")
    (work / "current").replace(current)
    for old in STORE.glob("*.tar"):
        if old.stem != digest and re.fullmatch("[0-9a-f]{64}", old.stem):
            old.unlink()
    print("Saved Ubuntu networking at", info["date"], "in", STORE)


def restore_path(source, dest):
    # Replace the saved tree, including deletions. Never write through a
    # changed symlink, in particular /etc/resolv.conf. Stage on the same FS.
    present = os.path.lexists(source)
    if not present and not os.path.lexists(dest):
        return
    dest.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    with tempfile.TemporaryDirectory(dir=dest.parent) as temp:
        new, old = Path(temp) / "new", Path(temp) / "old"
        if present:
            run("cp", "-a", "--", source, new)
        if os.path.lexists(dest):
            dest.rename(old)
        try:
            if present:
                new.rename(dest)
        except OSError:
            if os.path.lexists(old):
                old.rename(dest)
            raise


def virsh(*args):
    return run("virsh", "-c", "qemu:///system", *args)


def installation_id(installation):
    if installation.resolve() != installation:
        raise ValueError(f"Unexpected symlink in {installation}")
    for path in (installation.parent, installation):
        attrs = path.stat()
        if attrs.st_uid != os.geteuid() or attrs.st_mode & 0o022:
            raise ValueError(f"Unsafe owner or permissions on {path}")
    install_id = tomllib.loads(installation.read_text()).get("runtime_root_uuid")
    if not isinstance(install_id, str) or str(UUID(install_id)) != install_id.lower():
        raise ValueError(f"Cannot verify VM ownership from {installation}")
    return install_id


def stop_guest(install_id, links):
    # VM-001: the display name alone does not identify our VM.
    for uuid in virsh("list", "--all", "--uuid").split():
        xml = ElementTree.fromstring(virsh("dumpxml", uuid))
        identity = xml.find("metadata/{urn:vopnsense}identity")
        if identity is None or identity.get("install") != install_id or identity.get("id") != uuid:
            continue
        virsh("autostart", "--disable", uuid)
        if uuid in virsh("list", "--uuid").split():
            virsh("shutdown", uuid)
            deadline = time.monotonic() + 120
            while uuid in virsh("list", "--uuid").split():
                if time.monotonic() >= deadline:
                    raise ValueError("Guest still running. Stop it and retry. No forced shutdown performed.")
                time.sleep(1)

    name = "vopnsense-mgmt"
    if "vopmgmt0" not in links and name in virsh("net-list", "--all", "--name").split():
        xml = ElementTree.fromstring(virsh("net-dumpxml", name))
        if xml.find("bridge[@name='vopmgmt0']") is not None and xml.find("forward") is None:
            virsh("net-autostart", name, "--disable")
            if name in virsh("net-list", "--name").split():
                virsh("net-destroy", name)


def stop_units(*names):
    # Include crash-looping services and stop socket-activated pairs together.
    enabled = units(enabled=True).intersection(names)
    if enabled:
        run("systemctl", "disable", *sorted(enabled))
    running = units(states="active,activating,reloading,deactivating").intersection(names)
    if running:
        run("systemctl", "stop", *sorted(running))


def owned_bridges(original_links):
    topology = ROOT / PRIVATE / "privileged-topology.json"
    return [br for br in BRIDGES if br not in original_links and (
        topology.exists() or (ROOT / "etc/systemd/network" / f"90-vopnsense-{br}.netdev").exists()
    )]


def remove_host_client(original_links):
    """A deleted bridge leaves its veth ports and Ubuntu routes behind."""
    marker = ROOT / "run/vopnsense-privileged/host-client-link"
    if not marker.is_file():
        return
    links = ROOT / "sys/class/net"
    host, peer = links / "vop-host", links / "vop-host-lan"
    if host.exists() or peer.exists():
        mac = marker.read_text().strip().lower()
        if (host.name in original_links or peer.name in original_links
                or not host.exists() or not peer.exists()
                or not re.fullmatch(r"[0-9a-f][26ae](:[0-9a-f]{2}){5}", mac)
                or (host / "address").read_text().strip().lower() != mac
                or (host / "ifalias").read_text().strip() not in ("", "vopnsense-host-client")
                or (host / "ifindex").read_text() != (peer / "iflink").read_text()
                or (peer / "ifindex").read_text() != (host / "iflink").read_text()):
            raise ValueError("Cannot verify Ubuntu LAN client ownership. Keeping the guards")
        run("ip", "link", "delete", "dev", host.name, "type", "veth")
        if host.exists() or peer.exists():
            raise ValueError("Ubuntu LAN client is still present. Keeping the guards")
    marker.unlink()


def stop_appliance(info):
    stop_units("vopnsensed.service", "vopnsense-privileged.socket",
               "vopnsense-privileged.service")
    stop_units("vopnsense-fallback-dnsmasq.service", "vopnsense-fallback-pppd.service")

    installation = ROOT / "etc/vopnsense/install.toml"
    installed = installation.exists()
    if not installed:
        installation = installation.with_suffix(".toml.removed")
    install_id = installation_id(installation) if installation.exists() else None
    if install_id and shutil.which("virsh"):
        stop_guest(install_id, info["links"])
    for tap in ("vop-wan", "vop-lan", "vop-mgmt"):
        if tap not in info["links"] and (ROOT / "sys/class/net" / tap).exists():
            raise ValueError(f"{tap} is still present. Verify the appliance VM is stopped and retry")
    return install_id if installed else None


def record_restoration(install_id):
    # The stopped controller still has its previous activation state. Give
    # it a root-owned receipt without writing into its runtime directory.
    installation = ROOT / "etc/vopnsense/install.toml"
    if installation_id(installation) != install_id:
        raise ValueError("The installation changed during network recovery")
    with tempfile.TemporaryDirectory(dir=installation.parent) as temp:
        receipt = Path(temp) / "network-restored"
        with receipt.open("x", encoding="ascii") as stream:
            stream.write(install_id + "\n")
            stream.flush()
            os.fchmod(stream.fileno(), 0o644)
            os.fsync(stream.fileno())
        receipt.replace(installation.parent / receipt.name)


def restore_managers(info):
    if shutil.which("netplan"):
        run("netplan", "apply")
    elif any((ROOT / "etc/netplan").glob("*.yaml")):
        raise ValueError("netplan is required to apply the saved Ubuntu configuration")

    active, enabled = units(), units(enabled=True)
    # Enabling networkd also starts its sockets. An active socket can
    # immediately restart a service that was off at the time of setup.
    stop = sorted(active.intersection(MANAGERS + NETWORKD_SOCKETS).difference(info["active"]))
    if stop:
        run("systemctl", "stop", *stop)
    for unit in MANAGERS:
        if unit in info["enabled"] and unit not in enabled:
            run("systemctl", "enable", unit)
        elif unit not in info["enabled"] and unit in enabled:
            run("systemctl", "disable", unit)
        if unit in info["active"]:
            run("systemctl", "restart", unit)

    if info["profiles"]:
        connected = nm_profiles()
        for device, uuid in info["profiles"].items():
            if connected.get(device) != uuid:
                try:
                    run("nmcli", "--wait", "10", "connection", "up", "uuid", uuid, "ifname", device)
                except subprocess.CalledProcessError:
                    print(f"Warning: check the cable or reconnect {device} manually.", file=sys.stderr)


def remove_guards():
    stop_units("vopnsense-boot-guard.service", "vopnsense-mgmt-guard.service")
    if shutil.which("nft"):
        tables = run("nft", "list", "tables").splitlines()
        for family, name in GUARDS:
            if f"table {family} {name}" in tables:
                run("nft", "delete", "table", family, name)
    for _, name in GUARDS:
        (ROOT / "etc/nftables.d" / (name + ".nft")).unlink(missing_ok=True)
    for record in ("topology", "reconnect", "fallback"):
        (ROOT / PRIVATE / f"privileged-{record}.json").unlink(missing_ok=True)


def restore(work):
    info = load_snapshot(work)
    paths = list(config_paths())
    bridges = owned_bridges(info["links"])
    if not shutil.which("nft") and (bridges or any(
            (ROOT / "etc/nftables.d" / (name + ".nft")).exists() for _, name in GUARDS)):
        raise ValueError("nft is required to remove the appliance firewall rules")
    print("Ubuntu networking saved on", info["date"])
    print("Use the local console. This stops vOPNsense routing and protection, disables")
    print("appliance autostart and replaces network profiles and DNS. SSH may disconnect.")
    if input("Type DEACTIVATE to restore: ") != "DEACTIVATE":
        sys.exit("Cancelled. No network changes made.")

    install_id = stop_appliance(info)
    remove_host_client(info["links"])
    for path in paths:
        restore_path(work / path.relative_to(ROOT), path)
    # Netplan leaves old virtual devices behind. Keep guards in place until
    # the appliance links have gone and the saved configuration is active.
    for br in bridges:
        if (ROOT / "sys/class/net" / br / "bridge").is_dir():
            run("ip", "link", "delete", "dev", br, "type", "bridge")
    restore_managers(info)
    if any((ROOT / "sys/class/net" / br).exists() for br in bridges):
        raise ValueError("Appliance bridge still present. Keeping the firewall guards")
    for key in SYSCTLS:
        if key not in info["sysctls"]:
            continue
        value = info["sysctls"][key]
        dest = ROOT / "proc/sys/net" / key
        if dest.exists() and dest.read_text().strip() != value:
            dest.write_text(value + "\n")
    remove_guards()
    if install_id:
        record_restoration(install_id)
    print("Ubuntu network settings restored. Check cabling, ip -brief address, ip route and DNS.")


def operate(mode):
    if mode != "restore":
        STORE.mkdir(mode=0o700, exist_ok=True)
    attrs = STORE.lstat()
    if (not stat.S_ISDIR(attrs.st_mode) or attrs.st_uid != os.geteuid()
            or stat.S_IMODE(attrs.st_mode) != 0o700):
        sys.exit(f"Expected a root-owned 0700 directory at {STORE}")
    with (STORE / "lock").open("a") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        with tempfile.TemporaryDirectory(dir=STORE) as temp:
            work = Path(temp)
            if mode == "restore":
                restore(work)
            else:
                capture(work, mode == "refresh")
                # Recovery does not execute code from a possibly broken checkout.
                shutil.copyfile(__file__, work / "net_reset.py")
                (work / "net_reset.py").replace(STORE / "net_reset.py")


if __name__ == "__main__":
    if len(sys.argv) != 2 or sys.argv[1] not in ("capture", "refresh", "restore"):
        sys.exit("Expected capture, refresh or restore.")
    if os.geteuid() != 0:
        sys.exit("Administrator access required.")
    os.umask(0o077)
    os.environ.clear()
    os.environ.update(PATH="/usr/sbin:/usr/bin:/sbin:/bin", LC_ALL="C", HOME="/root")
    try:
        operate(sys.argv[1])
    except (OSError, ValueError, EOFError, subprocess.SubprocessError, ElementTree.ParseError) as exc:
        sys.exit(f"Network backup/recovery failed: {exc}. Check the error and retry.")
