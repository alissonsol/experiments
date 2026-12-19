<!-- COPYRIGHT (c) 2026 by Alisson Sol et al. · GUID 42413709-4e48-4d4f-827b-6eeae8611904 -->
# services/opnsense (`vop-opnsense`)

This crate is the OPNsense guest integration boundary (design 11.1–11.5, D07). It covers:

- official image discovery, download, verification and retention,
- unattended provisioning over the serial console,
- the vOPNsense-owned `config.xml` sections,
- the OPNsense REST API and the `vop-guestd` mTLS clients,
- the release capability table, the qualification matrix and firmware update planning,
- the plugin package-cache preflight and the provisioning package-cache server.

**Requirements:** IMG-001..003, PRE-003..005, NET-003/004/005/006/008, UPD-003.

The crate is a library. The controller calls it, and all of its state is passed in by the caller. Real network downloads go through the `sys::HttpFetch` trait, so tests use fakes. The other modules either contain pure logic, work on sockets or streams that the caller hands to them, or run small servers bound to an address the caller gives (`bundle_server`, `repo_server`).

## Files outside `src/`

These files are compiled into the crate with `include_str!`, so Bazel needs them as `compile_data`:

| File | Used by |
|---|---|
| `packaging/opnsense/opnsense-release-keys.pem` | `verify::SHIPPED_RELEASE_KEYS`. This is the pinned OPNsense release key bundle, currently the 26.7 series key. |
| `packaging/opnsense/bootstrap/first-boot.sh.tera` | `first_boot::TEMPLATE` |

## Integrator call order

### 1. Preflight, using the current uplink (PRE-003, IMG-001..003)

1. `images::discover_latest(&fetch, &mirror)` returns a `DiscoveredRelease`.
   `images::discover_qualified(&fetch, &mirror, &qualified)` (IMG-001)
   returns a `ReleaseSelection`: the newest release whose series passes
   `qualified` (the controller uses `compat::lookup`), separately from
   `latest_available` and the `newer_unqualified` releases it skipped
   (never fetched); `ImageError::NoQualifiedRelease` when none qualifies.
   - `fetch` is a `sys::http::ReqwestFetcher::new()?`. It refuses plain HTTP except to loopback test servers, and checks every redirect hop (`sys::http::redirect_allowed`): a chain from a public mirror may only continue to HTTPS on a non-local host (no downgrade to HTTP, no loopback, private, link-local or CGNAT address literals), at most `MAX_REDIRECTS` hops.
   - `mirror` defaults to `images::DEFAULT_MIRROR`.
   - Only stable versions are accepted. Development, beta and RC versions are rejected and listed in `rejected`. The nano image is preferred over the DVD image.
   - **FG-01:** if the release only publishes a DVD image, `requires_installer` is `true`. The scripted serial installer is not implemented, so report this to the operator and do not provision: `bootstrap::Automaton::new` refuses `ImageKind::Dvd` with `BootstrapError::Config`.
2. `verify::KeyRing::shipped()?` loads the pinned keys. Keys are pinned **per release series**. An image of series `S` verifies only with a key pinned for `S`, so a 26.1 key never validates a 26.7 image.
   - When a new series appears (download fails with `VerifyError::NoKeyForSeries`), call `keys.evaluate_new_key(pub, pub_sig, series)`.
   - `Accepted` (its `.pub.sig` verifies with an already pinned key) and `AlreadyPinned` (already pinned for this series) mean you can pin the returned key with `keys.pin(key)`. It is pinned for `series` only.
   - `ApprovalRequired` must be shown to the operator, and the key must not be used until they approve it. This also applies to key material that is pinned only for another series.
3. `download::DownloadPlan::new(files, images_dir)`, then `download::acquire(&fetch, &plan, &keys, DEFAULT_MAX_IMAGE_BYTES, progress).await` returns a `StoredImage`.
   - A temporary interruption allows up to three attempts. The client resumes from the flushed partial file. A partial response must cover the requested offset through the end of the file. A server that ignores the range can return a complete file instead. An invalid range leaves the partial file intact.
   - Bounded metadata and management reads share one deadline across attempts. The HTTP client can repeat a bodyless GET on a transient transport failure or HTTP 408, 429, 502, 503 or 504. It respects short retry delays and returns the error for a longer or unrecognized delay. It never automatically replays a write.
   - The `.bz2` file is checked against the BSD checksums file.
   - The decompressed `.img` is checked against the RSA/SHA-256 `.sig`, using the pinned key for the series.
   - Partial files are deleted when verification fails.
   - A JSON manifest is written next to the image.
4. Retention (IMG-002): `image_store::apply(images_dir, &in_use, storage_allows_previous)` runs `images::retention_plan` over the manifests in `images_dir`, deletes the released images and their manifests (only files directly inside the directory; foreign or broken manifests are skipped and reported) and records the plan with its `limitations` in `images_dir/retention.json` (`image_store::load_report`). `storage_allows_previous` comes from `image_store::storage_allows_previous(fs_total, fs_free, reserve_override)` (keep the previous known-good image only while the CACHE-005 reserve is free). After a successful bootstrap call `image_store::mark_provisioned_ok(images_dir, &image)` so the image counts as known good. The controller runs both after each download and after each successful provisioning.
5. Package cache (`pkgcache`, PRE-003):
   - `pkgcache::repo_url(mirror, caps)` gives the upstream repository URL (`…/FreeBSD:15:amd64/26.7/latest/`). Fetch `packagesite.pkg` from it and extract `packagesite.yaml`. Extraction is the caller's job, because no archive crate is available.
   - `parse_packagesite(text)`, then `plan(mirror, caps, &index, &preinstalled, cache_dir, mgmt_host, port)`, returns a `PkgCachePlan`, which holds the fetch list with SHA-256 values.
     - `preinstalled` is a `BTreeMap<name, version>` of the guest image (`pkg query '%n %v'`). A dependency is fetched unless the image has exactly the repository version. Plugins are often built against newer openssl/php than the image carries.
     - `cache_dir` is `<root>/guest/pkgcache`. Files are laid out as `<cache_dir>/<pkg ABI>/<series>/latest/…` (`plan.repo_dir`), which is the path OPNsense requests after it appends `/${ABI}/<series>/latest` to its firmware mirror.
     - `mgmt_host`/`port` are the host mgmt address and port that the repository server will bind.
   - Download each `fetches[i].url` to `fetches[i].dest` (create the parent directories), then run `verify_fetched(&f, &sha)`.
   - `plan.firmware_mirror_url()` (`http://<mgmt host>:<port>/pkgcache`) is the value for `BootstrapIdentity::pkg_mirror` (step 3).

### 2. Compatibility (PRE-004/005, UPD-003)

- `compat::lookup(version)` returns `ReleaseCapabilities`, which includes:
  - the FreeBSD major and pkg ABI,
  - the DHCP backend and resolver model,
  - the plugins and whether the entry is `confirmed`.

  `compat::series(version)` derives the series it looks up: the first two dot components with any `_N`/`-x` suffix removed (`26.7.11_1` and `26.7.11p1` give `26.7`). The guest reports the full core version as `opnsense-version -v` prints it (`GuestHealth::opnsense_version`, e.g. `26.7.11p1`); the firmware API and `pkg` use the core package spelling (`26.7.11_1`). To compare either with a qualification record's `opnsense`, use `compat::opnsense_version_matches(record, reported)`, not string equality: a record keyed by a bare series (`26.7`) covers every release version of that series (never a pre-release such as `26.7-rc1` or a development build such as `26.7.r1`, which need their own record), and any other record matches only the same patch level in either spelling (`compat::OpnsenseVersion` parses both; `26.7.11_1` matches `26.7.11p1`, never `26.7.11`, `26.7.11_2` or `26.7.12`). `compat::package_version(v)` gives the package spelling, the form `pkg audit`/VuXML ranges compare. vop-maintenance's `versions::opnsense_version_matches` implements the same rule for its `inventory_entry`/`matrix_compatible`; a controller test keeps the two in agreement.

  For 26.7, `confirmed` covers the mirror facts: the nano image, FreeBSD 15 and the `FreeBSD:15:amd64/26.7` repository. The `configctl` actions are still checked at runtime. The 26.1 and 24.7 entries are unconfirmed.
- DHCP backends: on 26.x the choices are dnsmasq (default) and Kea. ISC DHCP is the separate `os-isc-dhcp` plugin on 26.x, which PRE-005 does not allow, so `caps.dhcp_backend(Some(Isc))` falls back to dnsmasq there. All releases in the table use the Unbound MVC model `OPNsense/unboundplus`.
- `compat::assess_candidate(&CandidateObservation)` returns a `CompatibilityReport`. It lists conflicts such as a FreeBSD major mismatch with the guest bundle, missing plugins, missing configctl actions or an unknown release.
- `compat::QualificationMatrix`:
  - `add_candidate` validates the record. The guest bundle version must be semver.
  - `advance(id, to, evidence, advisories, now)` moves a record from candidate to functionally_verified, then security_assessed, then qualified.
  - `mark_incompatible` marks a record incompatible.
  - `decide_upgrade(current, candidate, advisories)` returns `Eligible` or `KeepCurrent{reason}`. An incompatible candidate is never substituted.

### 3. Initial config.xml (D07, NET-003..008)

1. `config_xml::InterfaceMap::assign(&desired, previous)` sets the interface layout:
   - `wan` = vtnet0, `lan` = vtnet1, `opt1` = mgmt (vtnet2).
   - VLAN networks become `opt2..`. Their keys are stable by tag when `previous` is passed.
2. Build a `RenderContext { cfg, map, caps, dhcp: caps.dhcp_backend(pref), rules, pppoe_password, webgui_certref, previous_map: None }`. Policy-routing rules travel in the merged contract `RuleSet::route_to` (`vop_contracts::pfrules::RouteToRule`, re-exported as `vop_opnsense::RouteToRule`): empty with the rdr IPv6 interception form, the proxy's route-to rules with `Ipv6InterceptForm::RouteToLoopback`. The local route-to type of earlier revisions is gone; `RuleSet::validate` and `firewall::render` validate the rules.
3. `config_xml::document::render_document(&ctx, &BootstrapIdentity{..})` returns a `Secret<String>` with the full document. The identity provides:
   - the hostname and time zone,
   - the root password hash (`$2y$`/`$2b$`/`$6$`),
   - the API key and the API secret **hash**,
   - the web GUI cert and key (PEM),
   - an optional pkg mirror and the creation time. During provisioning, pass `Some(plan.firmware_mirror_url().into())` as the pkg mirror. It must be an `http(s)` URL without a trailing slash.

   API user privileges come from `document::API_PRIVILEGES`, which is currently `page-all`.

### 4. Provisioning over the console (PRE-003, design 11.2 step 3)

1. Start the bundle server: `bundle_server::start(BundleServerConfig{ bind: <host mgmt IP>:0, file: bundle.tar, timeout, identity: None, allowed_peer: Some(<guest mgmt IP>) }).await?`.
   - It returns `{url, curl_pin, cert_sha256, file_sha256}`.
   - Wildcard binds are refused. The server delivers the file once, only at an unguessable `/bundle/<token>` path.
   - Other peers are dropped right after `accept`. At most `bundle_server::MAX_CONNECTIONS` (4) connections are handled at once.
   - Start the package-cache server: `repo_server::start(RepoServerConfig::new(<host mgmt IP>:<plan port>, plan.cache_dir, <guest mgmt IP>)).await?`.
     - It serves `GET`/`HEAD` of files below the cache root under `/pkgcache`, over plain HTTP. `pkg` verifies the official catalogue signature and per-package SHA-256 values, and the link is host-only.
     - It only answers the guest, with at most 4 connections, until you call `stop()`.
2. Render the script with `first_boot::render(&FirstBootInput{ .. })`. It returns a `FirstBootScript`, which holds secret text and a SHA-256. The inputs are:
   - `config_xml`, `root_password_hash`,
   - `bundle_url: url.parse()?`, `bundle_pin: curl_pin`, `bundle_sha256: file_sha256`,
   - `guestd_tls{ca_pem, cert_pem, key_pem}`, `guestd_listen: <guest mgmt IP>:8443`,
   - `webgui_cert_pem`, `reboot: true`.

   Every value is validated first. Values that go into the script are either base64 in quoted here-documents or single-quoted values from a restricted character set.
3. Drive the console with `bootstrap::Automaton::new(console_stream, cfg)?` and then `.run(&script).await`.
   - Build `cfg` with `BootstrapConfig::new(bundle_freebsd_major)` and set `cfg.expected_webgui_sha256 = Some(<SHA-256 of the DER web GUI certificate you generated>)`.
   - `cfg.image_kind` defaults to `ImageKind::Nano`. `Dvd` is refused (FG-01).

   The automaton:
   - waits for `login:` and sends a newline only while the console is idle, never after the factory interface-assignment countdown (`prompts::ASSIGNMENT`), because a key press there starts the interactive assignment,
   - logs in as `root`/`opnsense` and chooses menu option 8 (shell); a console that shows the menu without a login is refused (`BootstrapError::Probe { what: "console login" }`): the rendered `config.xml` sets `system/disableconsolemenu`, so provisioned guests also start at `login:` (root + the stored password),
   - opens `/bin/sh` with line editing off (`set +o emacs +o vi`; libedit would echo and discard type-ahead), no echo and known `PS1`/`PS2` markers,
   - runs `exec /bin/sh` with a known prompt,
   - probes `opnsense-version -v` and `uname -r`, and checks the FreeBSD major and, if set, `expected_series`,
   - uploads the script in 4 KiB base64 chunks and checks each chunk's SHA-256 (3 attempts per chunk). Each here-document line waits for the shell's continuation prompt (`PS2_MARKER`) before the next is sent: the guest's uart(4) receive ring holds only 384 bytes and a larger burst loses data (live 26.7 VM),
   - checks the whole script's SHA-256 and runs it.

   - if `expected_webgui_sha256` is set, compares it with the reported `VOP-FB-WEBGUI-SHA256` and fails with `BootstrapError::WebguiFingerprintMismatch` on a difference.

   `Automaton::diagnose(&commands)` logs in with the configured credentials, runs fixed read-only command lines in the same shell and returns `ConsoleCommandOutput { command, status, output }` (redacted), then logs out (`exit`, menu `0`). It serves diagnostics and the live VM checks (`scripts/dev/live-vm`).

   On success it returns a `BootstrapReport { opnsense_version, freebsd_release, freebsd_major, webgui_sha256, first_boot, chunks, chunk_retries }`. Errors use `BootstrapError` and identify the stage.

   Every stage has a 600 s deadline. `automaton.transcript()` is available even after a failure. It replaces the password, chunk contents and `BootstrapConfig::redact` secrets with `<redacted>`.
4. Pin **your own** certificate fingerprint for the API. The reported value is computed on the guest from the PEM you supplied, so on its own it proves nothing. Always set `expected_webgui_sha256` (step 3).
5. Call `bundle_server.wait().await` and expect `Served`.

`first-boot.sh` does the following:

- Writes `/conf/config.xml`. The factory copy is kept as `config.xml.vop-factory`.
- Sets the root hash with `pw usermod root -H 0`.
- Adds the guest's management address (the `guestd_listen` IP, /30 or /64) on `vtnet2` (`config_xml::MGMT_DEV`). The factory configuration is still active until the reboot, so without it the bundle server on the management link is unreachable (found on the live 26.7 VM). The reboot replaces it with the configured interface.
- Fetches the bundle with `curl --pinnedpubkey sha256//… --insecure`. `--insecure` only skips the chain check; the public-key pin is still enforced. It then checks the bundle's SHA-256.
- Extracts the bundle to `/usr/local/vopnsense`.
- Installs `rc.d/*` to `/usr/local/etc/rc.d`.
- Installs the mTLS files to `/usr/local/vopnsense/etc/mtls/{ca.pem,server.pem,server.key}`.
- Writes `etc/guestd.toml` with `[server] listen`.
- Enables `vop_guestd` in `/etc/rc.conf.d/vop_guestd`.
- Prints `VOP-FB-WEBGUI-SHA256 <hex>` and `VOP-FB-RESULT ok|fail <step>`, then reboots.

You can read these markers yourself with `first_boot::parse_markers`.

### 5. After reboot

- OPNsense API: `api::OpnApiClient::connect_pinned(base, ApiCredentials{key, secret}, webgui_sha256_bytes)`. It provides:
  - `firmware_status`, `firmware_check`, `firmware_update`, `firmware_upgrade`, `upgrade_status`, `firmware_info`,
  - `install_plugin_and_wait(name, interval, timeout)`, `services`, `ids_status`, `ids_update_rules`,
  - `firmware_set_mirror(url)` and `firmware_reset_mirror()`.
- Plugins:
  - `plugins::install_plan(&catalog)` lists the required plugins to install (`os-squid`, `os-c-icap`, `os-clamav`). A `-devel` package is never substituted.
  - Install them one at a time with `install_plugin_and_wait`. `upgradestatus` reports the last backend action, so the call works as follows:
    - it records the status log before the POST (`action_baseline`),
    - it accepts a terminal status only once `running` has been seen or the log has changed and names the package (`wait_for_new_action`),
    - it then checks `/api/core/firmware/info` and retries once (`PLUGIN_INSTALL_ATTEMPTS` = 2).
  - After installation, `plugins::verify_installed(&catalog)` checks them.
- End of the offline package path: call `api.firmware_reset_mirror()` to restore the official mirror (OPNsense regenerates the pkg repository configuration), then `repo_server.stop().await`. This returns `RepoStats` for the provisioning report. Without the reset, later firmware updates would keep using the stale local cache.
- guestd: `guest_client::GuestClient::connect(mgmt_ip, 8443, ca, cert, key)`. It provides:
  - `health`, `apply_config(validated)`, `put_alias`, `cache_*`, `quarantine*`, `limits`, `pkg_audit`, `leases`, `import_leases`, `probe_arm`, `enroll_page`,
  - `stream(checkpoint)`, which returns a `RecordStream`. Its `next_record()` drops duplicates using the checkpoint.
- Runtime configuration changes:
  1. Call `config_xml::render_sections(&ctx)?` with `ctx.previous_map = Some(&applied_map)` to get `RenderedSections`.
  2. Call `.to_config_apply_checked(&applied_fingerprint)` to get the validated `ConfigApply` for `GuestClient::apply_config`.
  3. After a successful apply, persist the new `InterfaceMap` and `rendered.extra_fingerprint()`. Persist the initial document's fingerprint after bootstrap.
  - Every section is classified against the guest contract when it is rendered: sections on paths for which `vop_contracts::guest::is_owned_xpath` is true go to `owned` and are applied; the rest go to `extra`. The contract owns `OPNsense/unboundplus`, `gateways`, `staticroutes` and `ppps`, so DNS, gateway, static-route, route-to next-hop and PPPoE changes (for example a new VLAN, which changes Unbound's `active_interface`) are applied by `to_config_apply_checked`. `gateways`, `ppps` and `staticroutes` are always rendered, as empty elements when unused, so switching PPPoE off or removing the last route also clears the guest copy. `configctl interface routes configure` runs before `filter reload`.
  - `extra` is empty with the current contract. `to_config_apply_checked` fails with `ApplyError::Unapplied(xpaths)` only if a future release needs a section on a path the contract does not own and that section changed. Fingerprints persisted before the contract extension (listing the four paths) do not block an apply.
  - `to_config_apply()` skips this check. Use it only when you have just applied the full document.

### 6. Firmware updates (UPD-003)

1. `firmware::plan_update(&status, &matrix, current_id, candidate_id, &advisories)` returns a `FirmwareUpdatePlan`. It returns `NotEligible` unless the matrix says the candidate is eligible.
2. `firmware::execute(&plan, &api, &hooks, poll, timeout).await` runs the update. `hooks` implements `UpdateHooks`: backups, VM snapshot, reboot, verify, revert, restore. It returns `Updated`, `Aborted` or `RolledBack { rollback_errors }`.
3. `firmware::inventory_entry(..)` returns the `VersionInventoryEntry`.

## config.xml section conventions

- Each `XmlSection.xml` element is named after the last component of its xpath. For example, `interfaces` holds `<interfaces><wan>…`, and `OPNsense/Firewall/Alias` holds `<Alias>…`.
- `filter/rule` is a `<filter>` element that wraps the ordered `<rule>` items. `nat/rule` is a `<nat>` element that wraps the ordered port-forward `<rule>` items. Every rendered `<rule>` has a `<descr>` that starts with `vop:`. guestd is expected to replace only those rules (see open issues).
- All vOPNsense filter rules are rendered as floating rules, with `quick` preserved. This keeps group order independent of OPNsense's interface-tab order.
- `RenderedSections::extra` holds sections that the release needs on paths the guest contract does not own (none with the current contract). The initial document includes them. `to_config_apply_checked` reports runtime changes to them as `ApplyError::Unapplied`.
- Policy routing (`RuleSet::route_to`, contract `RouteToRule`, IPv6 `RouteToLoopback` interception, FG-04): each rule is rendered as a floating `pass in quick` rule on its protected interface with `<gateway>VOP_RT_<IF>_<4|6></gateway>`, at the position given by `RuleSet::ordered_filter` (right after the `Quic` group: after the fail-closed blocks, before inter-VLAN exceptions and isolation). `interfaces::render` adds one unmonitored `gateway_item` per distinct next hop (`lo0` / `::1`) to `gateways`. Whether OPNsense 26.7 accepts a gateway on the `lo0` interface is part of FG-04.
- Loopback infrastructure passes (`RuleGroup::Infrastructure`, destination `RuleEndpoint::Addr` `127.0.0.1` / `::1`, e.g. the proxy's pass rules for redirected traffic) render as ordinary interface-bound `direction in` rules with an `<address>` destination, in group order (golden `firewall_route_to.xml`). A pass rule to a loopback destination with an empty interface list is refused (`RenderError::Invalid`): it would float on every interface, WAN included.

## Interface map (public API)

`vop_opnsense::InterfaceMap` (re-exported from `config_xml`) is the single mapping from protected network name to OPNsense interface key and guest device. Persist it with every applied revision.

- `InterfaceMap::assign(&cfg, previous)`: stable assignment (`wan`, `lan`, `opt1` = management, `optN` = VLANs, stable by tag).
- `wan`, `lan`, `mgmt`: `IfAssignment { key, device }`; `vlans: Vec<VlanAssignment { iface, parent, tag, network }>`; `wan_vlan`.
- `key_for_network(&cfg, name)`, `device_for_network(&cfg, name)`, `assignment_for_network(&cfg, name)`, `protected_assignments(&cfg)` (LAN first), `protected_keys(&cfg)`, `by_key(key)`, `network_for_interface(&cfg, key_or_device)` (reverse lookup for guest records that name an interface).
- For `vop_proxy::topology::FirewallTopology`: `wan = map.wan.key`, `wan_device = map.wan.device`, `mgmt = map.mgmt.key`, `mgmt_device = map.mgmt.device`, and one `ProtectedInterface::from_net(net, &a.key, &a.device, ..)` per `protected_assignments` entry.
- Non-quick rules have no `<quick>` element. This matches how the GUI stores an unchecked box, because legacy code tests the field with `isset()`.
- Local names (NET-006) depend on the DHCP backend:
  - **dnsmasq (26.x default):** dnsmasq keeps DHCPv4/v6 and RA, and its DNS listener runs on port `53053` (`dns::DNSMASQ_DNS_PORT`) with `no_hosts`. dnsmasq adds the loopback interface to its `interface` list implicitly.
    - Unbound forwards the local domain(s) and the reverse zones of the protected IPv4 subnets and static IPv6 prefixes to `127.0.0.1:53053`. It does this with `dots/dot` entries of type `forward`, domain set and `<description>vop:local</description>`.
    - `regdhcp` is not set. Unbound's registration reads only ISC data.
    - Tracked (delegated) IPv6 prefixes are not known at render time, so their reverse zones are not forwarded.
    - No pf rule passes client traffic to port 53053.
    - dnsmasq also runs when no network has DHCP or IPv6, because Unbound forwards to it. It then lists every protected interface, has no range and offers nothing (dnsmasq opens no DHCP service without a range).
    - A network without configured DNS servers gets its gateway as option 6, and option6 23 with a static IPv6 gateway: dnsmasq announces itself as the resolver only when its DNS listener is on port 53.
  - **ISC (24.7 compat):** Unbound registers leases and static maps (`regdhcp`, `regdhcpstatic`).
  - **Kea (compat):** neither. Local names are not resolved with Kea (see open issues).
- dnsmasq router advertisements: `dhcp/enable_ra` is set when a protected network has IPv6. `ra_mode` is chosen per network:
  - `ra-stateless` for SLAAC,
  - `slaac` for assisted,
  - empty (dnsmasq's managed default: M flag, no A flag, router lifetime set) for stateful DHCPv6 with a range.
- Removed VLANs: when `ctx.previous_map` has VLAN keys that the new map lacks, `render_sections` emits a tombstone section `interfaces/optN` with body `<optN/>` (`config_xml::tombstone` / `is_tombstone`). guestd must apply it as a deletion of that interface (see open issues). The VLAN is also gone from `vlans`, and no reload is issued for the removed key.
- UUIDs are stable: `stable_uuid(kind, key)` produces the same UUID for the same input, so re-rendering does not churn them.
  - Rule UUIDs derive from the `vop:` description, with `#n` appended for the n-th repetition (`firewall::item_keys`), not from the position. Inserting a rule therefore leaves the UUIDs of the other rules unchanged.

## Known gaps and open issues

- **FG-01:** the DVD/installer path is not implemented. Releases without a nano image are flagged with `requires_installer`, and provisioning them fails closed.
- **guestd:** the contract now owns `OPNsense/unboundplus`, `gateways`, `staticroutes` and `ppps`. Every item vop-opnsense renders in the three routing sections carries a `vop:` descr (`gateway_item` `vop:gw:*`, `route` `vop:route:*`, `ppp` `vop:wan-pppoe`; pinned by `interfaces::tests::routing_items_are_vop_tagged`). guestd's `config_merge::merge_mode` should merge them item by item keyed on that prefix (`gateways` -> `gateway_item`, `staticroutes` -> `route` keeping the `version` attribute, `ppps` -> `ppp`), so an apply, including one with an empty element (`<ppps/>`, `<gateways/>`, `<staticroutes version="1.0.0"/>`), removes only `vop:` items and keeps operator-created ones (design 11.4 step 3). Until guestd does so, these paths fall through to `MergeMode::Replace`, which also deletes non-vOPNsense gateways, routes and PPP links.
- **guestd:** an `interfaces/optN` section whose body is the empty element `<optN/>` must delete that interface.
- **FG-08:** to confirm on 26.7:
  - `POST /api/core/firmware/set {"mirror": ""}`,
  - the dnsmasq fields `no_hosts` and `dhcp/enable_ra`,
  - that the Unbound query-forwarding entries with a domain also mark the domain insecure and private, as the GUI does.
- **Kea:** the Kea backend has no local-name registration in Unbound.

## Tests

- `cargo test -p vop-opnsense --locked` runs hermetic tests: fake fetchers, wiremock (including stale `upgradestatus` sequences), loopback TLS and HTTP servers, and a scripted fake console. Renderer golden files are in `src/config_xml/testdata/`; regenerate them with `VOP_UPDATE_GOLDEN=1`. The `sh -n` check of the rendered `first-boot.sh` uses the host `sh`.
- `verify::tests::real_26_7_nano_image_verifies` is `#[ignore]`d. It verifies a real downloaded 26.7 image against the shipped key.
