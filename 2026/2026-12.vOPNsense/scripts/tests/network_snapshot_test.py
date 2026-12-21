# Requirements: NET-010, APP-002
# COPYRIGHT (c) 2026 by Alisson Sol et al.
# GUID 4202b7ce-252d-44f9-a775-8e32ec20b422
"""Real backup archives, file replacement and checksums on a temporary host."""

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "bootstrap"))
import network_snapshot as net

INSTALL_ID = "ac63ef98-9519-44e9-b9ac-8691304ca931"


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.store = self.root / "store"
        self.store.mkdir(mode=0o700)
        self.files = net.run
        self.calls = []
        self.active = {"NetworkManager.service", "systemd-resolved.service"}
        self.enabled = self.active.copy()
        self.connected = True
        self.keep_bridge = False
        self.apply_failure = False
        self.enterContext(patch.multiple(net, ROOT=self.root, STORE=self.store, run=self.command))
        self.enterContext(patch.object(net.shutil, "which", return_value="available"))
        self.confirm = self.enterContext(patch("builtins.input", return_value="DEACTIVATE"))

        self.write("etc/machine-id", "a" * 32)
        self.write("sys/class/net/eth0/ifindex", "2")
        self.write("sys/class/net/br-lan/bridge/value", "pre-existing")
        self.forward = self.write("proc/sys/net/ipv4/ip_forward", "0\n")
        self.write("proc/sys/net/ipv6/conf/all/forwarding", "0\n")
        self.write("proc/sys/net/bridge/bridge-nf-call-iptables", "1\n")
        self.profile_file = self.write("etc/NetworkManager/system-connections/a b", "secret")
        self.profile_file.chmod(0o600)
        self.yaml = self.write("etc/netplan/50.yaml", "original")
        self.resolv = self.root / "etc/resolv.conf"
        self.resolv.symlink_to("/run/systemd/resolve/stub-resolv.conf")
        net.operate("capture")
        self.calls.clear()

    def write(self, name, content):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content)
        return path

    def action(self, fn, *args):
        with tempfile.TemporaryDirectory(dir=self.store) as temp:
            return fn(Path(temp), *args)

    def installation(self):
        conf = self.write("etc/vopnsense/install.toml", f'runtime_root_uuid = "{INSTALL_ID}"\n')
        conf.chmod(0o640)
        conf.parent.chmod(0o750)
        return conf

    def command(self, *args):
        if args[0] in ("tar", "cp"):
            return self.files(*args)
        self.calls.append(args)
        if args[0] == "systemctl":
            if args[1] == "list-unit-files":
                return "\n".join(self.enabled)
            if args[1] == "list-units":
                return "\n".join(self.active)
            if args[1] == "stop":
                self.active.difference_update(args[2:])
            if args[1] == "disable":
                self.enabled.difference_update(args[2:])
        if args[0] == "nmcli" and "show" in args:
            return "my-uuid:802-3-ethernet:eth0" if self.connected else ""
        if args[0] == "ip" and not self.keep_bridge:
            shutil.rmtree(self.root / "sys/class/net" / args[4])
            if args[4] == "vop-host":
                shutil.rmtree(self.root / "sys/class/net/vop-host-lan")
        if args == ("netplan", "apply") and self.apply_failure:
            raise subprocess.CalledProcessError(1, args)
        if args == ("nft", "list", "tables"):
            return "table inet unrelated\ntable inet vopnsense_failclosed"
        return ""

    def test_reset_removes_only_a_verified_host_client(self):
        mac = "02:12:34:56:78:90"
        marker = self.write("run/vopnsense-privileged/host-client-link", mac)
        host = "sys/class/net/vop-host/"
        peer = "sys/class/net/vop-host-lan/"
        self.write(host + "ifindex", "12")
        self.write(host + "iflink", "13")
        self.write(peer + "ifindex", "13")
        self.write(peer + "iflink", "12")
        address = self.write(host + "address", mac)
        alias = self.write(host + "ifalias", "other")
        with self.assertRaises(ValueError):
            net.remove_host_client([])
        alias.write_text("vopnsense-host-client\n")
        address.write_text("02:11:22:33:44:55")
        with self.assertRaises(ValueError):
            net.remove_host_client([])
        address.write_text(mac)
        with self.assertRaises(ValueError):
            net.remove_host_client(["vop-host"])
        self.assertTrue(marker.exists())
        net.operate("restore")
        self.assertFalse(alias.parent.exists())
        self.assertFalse(marker.exists())
        self.assertIn(("ip", "link", "delete", "dev", "vop-host", "type", "veth"), self.calls)

    def test_round_trip(self):
        self.yaml.unlink()
        added = self.write("etc/netplan/new.yaml", "new")
        self.profile_file.write_text("modified")
        self.profile_file.chmod(0o644)
        self.resolv.unlink()
        victim = self.write("unrelated", "keep")
        self.resolv.symlink_to(victim)
        self.forward.write_text("1\n")
        self.connected = False
        self.active.update(("systemd-networkd.service", "systemd-networkd.socket"))
        self.enabled.add("systemd-networkd.service")
        net.operate("restore")
        self.assertFalse((self.root / "etc/vopnsense").exists())
        self.assertEqual(self.yaml.read_text(), "original")
        self.assertFalse(added.exists())
        self.assertEqual(self.profile_file.read_text(), "secret")
        self.assertEqual(self.profile_file.stat().st_mode & 0o777, 0o600)
        self.assertEqual(os.readlink(self.resolv), "/run/systemd/resolve/stub-resolv.conf")
        self.assertEqual(victim.read_text(), "keep")
        self.assertEqual(self.forward.read_text(), "0\n")
        self.assertNotIn("systemd-networkd.service", self.enabled | self.active)
        self.assertNotIn("systemd-networkd.socket", self.active)
        self.assertIn(("nmcli", "--wait", "10", "connection", "up", "uuid",
                       "my-uuid", "ifname", "eth0"), self.calls)

    def test_installed_helper_and_private_storage(self):
        helper = self.store / "net_reset.py"
        self.assertEqual(helper.read_bytes(), Path(net.__file__).read_bytes())
        self.store.chmod(0o755)
        with self.assertRaises(SystemExit):
            net.operate("restore")
        self.confirm.assert_not_called()

    def test_original_and_explicit_refresh(self):
        self.yaml.write_text("replacement")
        self.action(net.capture, False)
        self.assertFalse(self.calls)
        self.action(net.restore)
        self.assertEqual(self.yaml.read_text(), "original")
        self.yaml.write_text("replacement")
        self.action(net.capture, True)
        self.yaml.unlink()
        self.action(net.restore)
        self.assertEqual(self.yaml.read_text(), "replacement")
        self.assertEqual(len(list(self.store.glob("*.tar"))), 1)

    def test_failed_refresh_and_cancel(self):
        original = (self.store / "current").read_bytes()
        self.write(net.PRIVATE + "/privileged-topology.json", "{}")
        with self.assertRaises(ValueError):
            self.action(net.capture, True)
        self.assertEqual((self.store / "current").read_bytes(), original)
        self.confirm.return_value = "no"
        self.yaml.write_text("still here")
        with self.assertRaises(SystemExit):
            self.action(net.restore)
        self.assertEqual(self.yaml.read_text(), "still here")
        self.assertFalse(self.calls)

    def test_wrong_machine_and_corruption_abort_before_shutdown(self):
        self.write("etc/machine-id", "b" * 32)
        with self.assertRaisesRegex(ValueError, "different machine"):
            self.action(net.restore)
        next(self.store.glob("*.tar")).write_bytes(b"corrupt")
        for fn, args in ((net.restore, ()), (net.capture, (False,))):
            with self.assertRaisesRegex(ValueError, "checksum"):
                self.action(fn, *args)
        self.assertFalse(self.calls)
        self.confirm.assert_not_called()

    def prepare_appliance(self):
        self.write("etc/systemd/network/90-vopnsense-br-wan.netdev", "managed")
        self.write("etc/NetworkManager/conf.d/90-vopnsense-unmanaged.conf", "managed")
        self.write("sys/class/net/br-wan/bridge/value", "managed")
        self.marker = self.write(net.PRIVATE + "/privileged-topology.json", "{}")
        self.guard = self.write("etc/nftables.d/vopnsense_failclosed.nft", "guard")
        self.enabled.add("vopnsensed.service")
        self.active.update(("vopnsensed.service", "vopnsense-fallback-pppd.service"))

    def test_cleanup_only_appliance_resources_after_apply(self):
        self.prepare_appliance()
        self.action(net.restore)
        self.assertFalse(self.marker.exists() or self.guard.exists())
        self.assertFalse((self.root / "etc/systemd/network").exists())
        self.assertTrue((self.root / "sys/class/net/br-lan").is_dir())
        self.assertNotIn("vopnsensed.service", self.enabled | self.active)
        self.assertNotIn("vopnsense-fallback-pppd.service", self.active)
        self.assertEqual([c for c in self.calls if c[:2] == ("nft", "delete")],
                         [("nft", "delete", "table", "inet", "vopnsense_failclosed")])
        self.assertLess(self.calls.index(("netplan", "apply")),
                        self.calls.index(("nft", "list", "tables")))
        self.action(net.restore)  # a retry must leave a same-named foreign bridge alone
        self.assertEqual(sum(c[0] == "ip" for c in self.calls), 1)

    def test_incomplete_restore_keeps_guards(self):
        self.prepare_appliance()
        receipt = self.installation().with_name("network-restored")
        self.keep_bridge = True
        with self.assertRaisesRegex(ValueError, "bridge still present"):
            self.action(net.restore)
        self.apply_failure = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.action(net.restore)
        self.assertTrue(self.marker.exists() and self.guard.exists())
        self.assertNotIn(("nft", "list", "tables"), self.calls)
        self.assertFalse(receipt.exists())

    def test_restore_records_only_the_current_installation_after_confirmation(self):
        conf = self.installation()
        original = conf.read_bytes()
        receipt = conf.with_name("network-restored")
        victim = self.write("unrelated", "keep")
        receipt.symlink_to(victim)
        self.confirm.return_value = "no"
        with self.assertRaises(SystemExit):
            self.action(net.restore)
        self.assertTrue(receipt.is_symlink())
        self.confirm.return_value = "DEACTIVATE"
        net.operate("restore")
        self.assertFalse(receipt.is_symlink())
        self.assertEqual(receipt.read_bytes(), (INSTALL_ID + "\n").encode())
        self.assertEqual(receipt.stat().st_uid, os.geteuid())
        self.assertEqual(receipt.stat().st_mode & 0o777, 0o644)
        self.assertEqual(conf.read_bytes(), original)
        self.assertEqual(victim.read_text(), "keep")

    def test_uninstalled_service_gets_no_restore_marker(self):
        conf = self.installation()
        conf.rename(conf.with_suffix(".toml.removed"))
        self.action(net.restore)
        self.assertFalse(conf.with_name("network-restored").exists())

    def test_restore_refuses_symlinked_installation_directory(self):
        directory = self.installation().parent
        redirected = directory.rename(self.root / "redirected")
        directory.symlink_to(redirected)
        with self.assertRaisesRegex(ValueError, "symlink"):
            self.action(net.restore)
        self.assertFalse((redirected / "network-restored").exists())

    def test_live_guest_links_block_cleanup(self):
        self.prepare_appliance()
        self.write("sys/class/net/vop-lan/ifindex", "3")
        with self.assertRaisesRegex(ValueError, "vop-lan is still present"):
            self.action(net.restore)
        self.assertTrue(self.marker.exists() and self.guard.exists())
        self.assertNotIn(("netplan", "apply"), self.calls)

    def test_shutdown_requires_matching_identity(self):
        self.installation()

        def guest(*args):
            if args == ("list", "--all", "--uuid"):
                return "foreign\nmanaged"
            if args[0] == "dumpxml":
                install = INSTALL_ID if args[1] == "managed" else "another"
                return (f'<domain><name>vOPNsense</name><metadata><vop:identity '
                        f'xmlns:vop="urn:vopnsense" install="{install}" id="{args[1]}"/>'
                        '</metadata></domain>')
            if args == ("list", "--uuid"):
                return "" if sleep.call_count >= stopped_at else "managed"
            self.calls.append(args)
            return ""

        with (patch.object(net, "virsh", guest), patch.object(net.time, "sleep") as sleep,
              patch.object(net.time, "monotonic", side_effect=lambda: sleep.call_count)):
            stopped_at = 120
            net.stop_appliance({"links": []})
            self.assertEqual(sleep.call_count, 120)
            sleep.reset_mock()
            stopped_at = 121
            with self.assertRaisesRegex(ValueError, "Guest still running"):
                net.stop_appliance({"links": []})
            self.assertEqual(sleep.call_count, 120)
        self.assertNotIn(("destroy", "managed"), self.calls)
        self.assertIn(("autostart", "--disable", "managed"), self.calls)
        self.assertIn(("shutdown", "managed"), self.calls)
        self.assertFalse(any("foreign" in c for c in self.calls))


if __name__ == "__main__":
    unittest.main()
