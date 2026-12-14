# client

Desktop integration of the native GUI on the host.

| File | Installed as |
|---|---|
| `vopnsense.desktop` | `/usr/local/share/applications/vopnsense.desktop`: runs `/opt/vopnsense/current/bin/vopnsensectl open-gui --native` |

The Windows client enrollment scripts (`Install-vOPNsenseCA.ps1`,
`Remove-vOPNsenseCA.ps1`) live in `scripts/client/` and are copied into the
release's `share/client/`. A client package never contains an appliance
private key.
