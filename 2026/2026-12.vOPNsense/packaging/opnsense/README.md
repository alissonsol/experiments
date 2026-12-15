<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42d2b95e-494c-4a32-b0e2-d2002d532d47 -->
# opnsense

Official guest provisioning and plugin configuration templates, with no real secrets and no unapproved upstream patches.

The guest bundle (`bazel/rules/guest_bundle.sh`) carries these files next to
`vop-guestd` and `vop-icapd`:

| Path | Purpose |
|---|---|
| `bootstrap/first-boot.sh.tera` | First boot over the serial console (design 11.2): bundle, mTLS identity, `guestd.toml`, and the enable switches of `vop_guestd`, `vop_icapd` and `vop_payload_suricata` in `/etc/rc.conf.d/`. `vop_icapd` and `vop_payload_suricata` start only once vop-guestd wrote their configuration (`required_files`). |
| `rc.d/vop_guestd`, `rc.d/vop_icapd`, `rc.d/vop_payload_suricata` | rc.subr scripts under `daemon(8) -f -r` (see the vop-guestd README, "rc.d"). |
| `libexec/vop-model-defaults.php` | Completes and validates the merged OPNsense model sections after a `config.xml` merge (fail closed; design 0.3 "Model defaults"). |
| `templates/` | Renderer templates of the controller-side crates (Squid includes, c-icap, ClamAV reference `clamd.conf`, payload `suricata.yaml`, exclusions). |
| `opnsense-release-keys.pem` | OPNsense release signing keys for image verification. |

On OPNsense 26.7 the approved clamd limits are enforced by vop-guestd with a
composed configuration (`/usr/local/vopnsense/etc/clamav/clamd.conf` and
`/usr/local/etc/rc.conf.d/clamav_clamd`), because os-clamav's model has no
`StreamMaxLength`, `MaxEmbeddedPE`, `MaxScanTime` or `AlertExceedsMax`
(design 0.3 "ClamAV limits on 26.7").

The vOPNsense c-icap configuration is delivered the same way (design 0.3
"c-icap configuration on 26.7"): vop-guestd fills
`templates/c-icap/virus_scan.conf.tera` and `clamd_mod.conf.tera` into
`/usr/local/vopnsense/etc/c-icap/`, composes os-c-icap's `c-icap.conf`
with them and points `/usr/local/etc/rc.conf.d/c_icap` at the result.
`templates/clamav/clamav.xml.tera` sets `enabletcp` 1 and
`templates/clamav/clamd.conf.tera` binds clamd's TCP listener to
`127.0.0.1:3310` (loopback only): c-icap's `clamd_mod` uses it, because
over the Unix socket it passes file descriptors, which clamd on FreeBSD 15
rejects (live stage 6).

`templates/block-page/block-page.html` is the one vOPNsense block page
(marker `vop-block-page`; placeholders `{{ reason }}`, `{{ signature }}`,
`{{ txn_ref }}`; no `%` characters, because c-icap treats them as format
codes). vop-icapd embeds it for its own `403` answers, and vop-guestd
installs it as c-icap's `virus_scan` `VIRUS_FOUND` template.
