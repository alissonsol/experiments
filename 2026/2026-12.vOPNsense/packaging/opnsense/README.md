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
