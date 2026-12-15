<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 423d85ef-17df-4346-9e2c-05ebb4d67104 -->
# client

Client-side files of a release (design 2, 16.2, 16.3).

| File | Installed as |
|---|---|
| `vopnsense.desktop` | `/usr/local/share/applications/vopnsense.desktop`: runs `/opt/vopnsense/current/bin/vopnsensectl open-gui --native` |

Client enrollment package (CERT-003–005):

* The Windows trust utility (`Install-vOPNsenseCA.ps1`,
  `Remove-vOPNsenseCA.ps1`) lives in `scripts/client/`. `build.sh` copies it
  into every release as `share/client/`; the controller passes
  `<release>/share/client` to `vop_certs::export::ClientScripts::from_dir`
  when it exports an enrollment package.
* The `INSTALL.md` template and the package manifest (`SHA256SUMS`) are owned
  by `services/certificates` (`src/templates/INSTALL.md.tmpl`, rendered and
  checked against golden files there), so no copy is kept here.

A client package never contains an appliance private key.
