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
| `vopnsense-boot-guard.service` | `/etc/systemd/system/vopnsense-boot-guard.service` (fail-closed nftables guard before `network-pre.target`; no `ExecStop` by design) |
| `vopnsense.sysusers` | `/etc/sysusers.d/vopnsense.conf` |
| `vopnsense.tmpfiles` | `/etc/tmpfiles.d/vopnsense.conf` |
