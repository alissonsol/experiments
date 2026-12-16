<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 4232219e-7da8-4e32-a3e0-9d5ed680088b -->
# systemd

systemd units, `sysusers.d` and `tmpfiles.d` files of the vOPNsense host
service (design 4.1, 4.2). `libexec/vopnsense-install` installs them; see
[`../README.md`](../README.md) for the installed paths, the sandbox choices
and the recorded deviations from design 4.2.

| File | Installed as |
|---|---|
| `vopnsensed.service` | `/etc/systemd/system/vopnsensed.service` (controller, `User=vopnsense`) |
| `vopnsense-privileged.service` | `/etc/systemd/system/vopnsense-privileged.service` (root helper, socket-activated) |
| `vopnsense-privileged.socket` | `/etc/systemd/system/vopnsense-privileged.socket` (`SOCK_SEQPACKET`, root:vopnsense 0660) |
| `vopnsense-boot-guard.service` | `/etc/systemd/system/vopnsense-boot-guard.service` (fail-closed nftables guard before `network-pre.target`, then the route guard `/etc/nftables.d/vopnsense_failclosed.nft` with `ExecStart=-`; `ReloadPropagatedFrom=nftables.service` with an `ExecReload=-` that reloads the route guard only, skipped while `inet vopnsense_fallback` is loaded; a propagated reload reaches the unit only while it is active, from the first boot after activation; no `ExecStop` by design) |
| `vopnsense-mgmt-guard.service` | `/etc/systemd/system/vopnsense-mgmt-guard.service` (management-link guard: port 47480 only on `vopmgmt0`; `vopnsensed.service` `BindsTo=` it; `AssertPathExists=` on the ruleset; after `nftables.service`, re-loaded on its reloads) |
| `vopnsense-mgmt-guard.nft` | `/etc/vopnsense/mgmt-guard.nft` (ruleset of the management-link guard) |
| `vopnsense.sysusers` | `/etc/sysusers.d/vopnsense.conf` |
| `vopnsense.tmpfiles` | `/etc/tmpfiles.d/vopnsense.conf` |

`/run/vopnsense` is created by `vopnsense.tmpfiles`, not by a
`RuntimeDirectory=` of the controller (it also holds `privileged.sock` and
the VM console socket); the helper's `/run/vopnsense-privileged` is a
`RuntimeDirectory=` with `RuntimeDirectoryPreserve=yes`. The controller gets
journal read access through `SupplementaryGroups=systemd-journal`. See
"Runtime directories, journal, console socket and VM disks" in
[`../README.md`](../README.md).
