# services/proxy (`vop-proxy`)

Squid integration, transparent and explicit interception policy, client classification and enrollment, the controlled trust probe, no-interception exclusions and the LAN enrollment page exposure. Direct routing is a normal mode, never a failure state.

**Requirements:** PRX-001–008, CERT-002, CERT-004, SEC-005 (design sections 15.1–15.7 and 16.2.1).

**Status:** implemented as pure policy and rendering code with unit, golden and property tests. Nothing here has been qualified against a real OPNsense 26.7 / Squid guest. Items marked **[FG-04]** below still need the feasibility gate.

The crate performs no I/O. The controller applies the outputs through `vop-guestd` (`/v1/config/apply`, `/v1/aliases/{name}`, `/v1/probe/arm`, `/v1/enroll-page`). The only system adapter is the OS CSPRNG in `sys::random::SystemRandom`.

## Integration order (controller)

1. **Topology.** Build a `topology::FirewallTopology { wan, mgmt, wan_device, mgmt_device, protected }`. Use `ProtectedInterface::from_net(&NetCfg, opn_key, guest_device, runtime_v6)` for each protected network. The OPNsense interface keys (`lan`, `opt1`, ...) and the WAN/management guest devices come from the `vop-opnsense` interface map; this crate hardcodes no NIC names. `validate()` rejects any protected network that uses the WAN or management key, or the WAN/management device or a VLAN on it (`<dev>_...`). `gateway_addrs()` lists the protected gateway addresses.
2. **Exclusions (PRX-005), before any interception.**
   - `exclusions::ExclusionCatalogue::default_catalogue()?.proposal()` gives the unapproved `ExclusionPolicy` that is shown on Configuration ▸ Inspection.
   - After the operator edits it: `exclusions::approve(&policy, actor, now)?`, then store it in `DesiredConfig.exclusions`.
   - `ExclusionArtifacts::from_policy(&approved)?` returns `ExclusionsNotApproved` unless the policy is approved. Its outputs:
     - `aliases()`: `vop_noinspect_fqdn` (host alias, refresh 300 s), and `vop_noinspect_dst4/6` (network aliases holding the CIDRs and nesting the FQDN alias);
     - `sni_file()`: the content of `/usr/local/etc/squid/vop_noinspect_sni.txt`;
     - `approximate_domains`: domains to disclose as approximate (shared CDN addresses).
3. **Squid.**
   - `squid_conf::include_file(&SquidIncludeParams::from_config(&cfg.proxy, &cfg.enrollment.probe_host, &topo), &SquidCapabilities { txid })?` returns the ready, validated `vop_contracts::guest::GuestFileWrite` for target `SquidVopInclude` (`/usr/local/etc/squid/pre-auth/50-vopnsense.conf`, `squid_conf::INCLUDE_PATH`; `render_include` gives the bare text). `from_config` fills `gateway_addrs` from the topology; with an empty list no probe allow is rendered and enrollment probes cannot complete. `noinspect_sni_file(domains, version)` (dstdomain-form entries, `ExclusionArtifacts::sni_domains`; the file is read by `vop_noinspect_sni` and appended to os-squid's `bump_nobumpsites` ACL) gives the `GuestFileWrite` for target `SquidNoInspectSni` (`vop_noinspect_sni.txt`).
   - **Include layout (one location per file, each loaded once).** os-squid loads `pre-auth/50-vopnsense.conf` through its `pre-auth/*.conf` glob. The include's last directive is `include /usr/local/etc/squid/vop_cache.conf` (`CACHE_INCLUDE_PATH` = the contract path of `GuestFileTarget::SquidCacheInclude`, rendered by `vop-cache` as `squid_cache_conf::CONF_PATH`). This is the one canonical location of the cache include, decided here: it keeps the load order explicit (after the helper and PURGE rules it depends on) and a glob can never pick up a second copy. That path is outside the glob-included `pre-auth/` and `post-auth/` directories (`SQUID_GLOB_DIRS`), so this line is its only loader. It must come after the proxy include because it uses the `vop_enrolled` helper and the PURGE rules defined there. `SquidIncludeParams::validate` accepts no other cache include path (`None` omits the line).
   - **Port model (OPNsense 26.7, live finding FG-04).** os-squid 1.5 binds the explicit listener on each protected interface address (`<lan ip>:3128`) and, with `transparentMode=1`, its own transparent listener on `127.0.0.1:3128`/`[::1]:3128` (`intercept`, the *explicit* port, not explicit + 1), plus the TLS intercept listener on `sslbumpport` (3130). vOPNsense therefore owns two listener sets in the include:
     - **Transparent HTTP.** `http_port 127.0.0.1:<transparent_http_port> intercept` and `http_port [::1]:<transparent_http_port> intercept` (3129), the pf rdr target of enrolled clients' port 80 (design 15.2, unchanged). Because they are separate listeners, Squid's listening port `%lp` (`X-Vop-Local-Port`) still tells explicit (3128) from intercepted (3129) requests for vop-icapd. os-squid's own `127.0.0.1:3128 intercept` listener is never a pf target.
     - **Manager and PURGE.** A non-intercept `http_port 127.0.0.1:3127` (`MANAGER_PORT` = `vop_domain::config::SQUID_MANAGER_PORT`, equal to `vop_cache::admin::DEFAULT_MANAGER_PORT`, guestd's `[squid] port` and icapd's `[squid] purge_addr`). It cannot be the explicit port, which os-squid binds on 127.0.0.1 as an intercept listener (requests there fail the NAT lookup). The domain validation reserves 3127 (no proxy or enrollment-page port may use it).
     - The include defines `acl vop_purge method PURGE`. Defining a PURGE method ACL is what enables PURGE in Squid. Before any other `http_access` rule it renders `allow localhost manager`, `allow localhost vop_purge`, `deny manager` and `deny vop_purge`, so `mgr:*` and PURGE work from the guest itself and are refused for every other source. Squid 7 ships no `squidclient`: `enrollment::active_requests_command()` is `/usr/local/bin/curl -sS -i --noproxy * --max-time 30 http://127.0.0.1:3127/squid-internal-mgr/active_requests`.
   - **Identity helper.** `external_acl_type vop_enrolled concurrency=50 ... %SRC /usr/local/vopnsense/bin/vop-guestd aclhelper vop_enrolled` (`ENROLLED_HELPER`, `HELPER_CONCURRENCY`). The name is the one guestd's `helper_tables` maps to `vop_enrolled4/6`. `concurrency=50` matches guestd's concurrent protocol (`<channel> %SRC` in, `<channel> OK|ERR` out) and the `vop_admission` helper of `vop-cache`.
   - **`http_access` order.** Localhost administration comes first. Then the probe allows: `vop_tls_intercept` plus `localip` = gateway, the NAT original destination of the intercepted TLS connection, so the fake CONNECT with an IP authority passes; the decrypted GET also needs `dstdomain <probe host>`. Then `deny !vop_enrolled` (cheap, no DNS), then the `dst`-based recursion guard `vop_loop` (loopback plus the gateway addresses). Enrolled clients then continue to the os-squid lists, where the interface-subnet ACL (`addACLforInterfaceSubnets=1`) allows them before os-squid's final `deny all`.
   - **Intercepted-port ACLs.** In intercept mode Squid's `localport` and `localip` hold the NAT original destination ("for interception mode this is usually '80'"), not the listening port. So `vop_transparent` is `localport 80 443 3129 3130` and `vop_tls_intercept` is `localport 443 3130`; each lists the original port and, until FG-04 confirms which one Squid reports, the listening port too. The explicit port 3128 is never in them.
   - **Original destination for icapd.** `adaptation_meta X-Vop-Orig-Dst "%>la" vop_transparent` is sent for intercepted connections only. On the explicit port `%>la` would be Squid's own address.
   - The c-icap service is `squid_conf::CICAP_SERVICE` = `avscan`, the same as `vop_malware::cicap_conf::AV_SERVICE_NAME` (`ServiceAlias avscan virus_scan?allow204=on`). Keep them equal.
   - **`logformat vop`.** `%ts.%03tu %>a %>p %<a %<p %Ss/%03>Hs %<st %>st %rm "%ru" %mt <txid> %<bs %<sh %err_code %ssl::bump_mode %Sh`, 17 fields. Field 14 is `%<sh` (reply header bytes sent to the client), not the design's `%>bs`. Squid's logformat byte codes are `%>st`/`%<st` (request and reply totals), `%>sh`/`%<sh` (request and reply header sizes) and `%<bs` (body bytes received from the next hop). There is no `%>bs`, and Squid refuses an unknown `%` code at parse time, so the design's line would stop Squid. Body bytes sent to the client are `%<st - %<sh` (`VopAccessLine::body_to_client`; `vop_cache::access_log` derives the same value). They include any chunked framing Squid adds towards the client.
   - `squid_conf::proxy_model_section(&ProxyModelParams::from_config(&cfg.proxy, protected_keys, ca_refid), wan, mgmt)?` returns the `XmlSection` for `OPNsense/proxy`. The model is the single owner of `sslcrtd_program`/`sslcrtd_children` (`sslcrtd_children`, `ssl_crtd_storage_max_size`); os-squid renders them with its plugin-initialised database, and the include renders no sslcrtd directives. The model **disables** what the includes own, so nothing is configured twice:
     - `general/cache/local/enabled = 0`: no os-squid `cache_dir`. The only store is the one in `vop_cache.conf`; `cache_mem` still carries the memory cache size.
     - `general/logging/enable/storeLog = 1`: os-squid renders `cache_store_log stdio:/var/log/squid/store.log` after the includes (with `0` it renders `cache_store_log none`, which wins); `vop_cache.conf` renders the same value.
     - `forward/icap/enable = 0`: no os-squid `icap_service`/`adaptation_access` lines and no double adaptation. The include itself sets `icap_enable on`, preview and client IP for the `vop_*` chain. This deviates from design 15.1, which says "ICAP enabled" in the model.
   - Reload with `configctl template reload OPNsense/Proxy` plus `configctl proxy restart` (`vop_opnsense::compat::proxy_apply()`; os-squid on 26.7 has no `proxy reconfigure`). guestd then runs `squid -k parse` (fixed argv) and feeds the output to `squid_conf::check_effective_config(&output, &params)` together with `vop_cache::squid_cache_conf::check_effective_config`; any issue fails the apply (`ReloadResult` of the proxy action) and is reported in `/v1/health` as a `squid` configuration fault. It reports `IncludeMissing`, `IncludeLoadedTwice`, `ForeignIcapService` (os-squid's own ICAP lines), `IcapDisabled` (a later `icap_enable off`), `ManagerPortConflict` (the manager port bound twice, with `intercept`, or on a wildcard address), `LogformatRedefined` and `TransparentListenerConflict` (the rdr target listener missing, duplicated or without `intercept`). `src/testdata/os-squid-26.7-listeners.conf` holds os-squid's 26.7 listener lines; the tests check the include against it.
4. **Firewall rules.**
   - `proxy_rules(&topo, &InterceptionParams::from_config(&cfg.proxy, caps), &artifacts, &cfg.enroll_page)?` returns one validated `RuleSet` (aliases, rdr, filter rules ordered by `RuleGroup`). With the IPv6 route-to capability, `RuleSet::route_to` holds the shared `vop_contracts::pfrules::RouteToRule`s (built with `RouteToRule::loopback6`); `RuleSet::ordered_filter()` places them after `ROUTE_TO_AFTER` (the `Quic` group). `interception::interception_rules` returns the interception part alone as a `RuleSet`.
   - Rdr rules have no associated pass (`rdr pass` would bypass the fail-closed blocks). Instead the set has explicit `pass quick` rules in the `Infrastructure` group (after `FailurePolicy`) from `vop_enrolled4/6` to `127.0.0.1`/`::1` ports 3129/3130 and from `vop_probe_clients` to port 3130 only. Port 3129 is the include's own intercept listener (see the port model above).
   - Merge the `RuleSet` with the other producers with `RuleSet::merge` and render it into `filter/rule`, `nat/rule` and `OPNsense/Firewall/Alias`.
   - `pfpreview::render(&set)` gives a pf-like text for the plan/diff view.
5. **DNS.** Pass `dns::probe_overrides(&topo, probe_host)?` (every protected network) plus `dns::enroll_page_overrides(&topo, &enabled_networks)?` to `dns::unbound_overrides_file(&overrides)?`, which returns the validated `GuestFileWrite` for target `UnboundOverrides` (`dns::UNBOUND_INCLUDE_PATH`; `render_unbound_views` gives the bare text). The file holds one Unbound view per network, bound by `access-control-view`, so each network gets its own gateway address. The file declares `local-zone: "vopnsense.internal." static` in `server:` scope (non-selected networks get NXDOMAIN, nothing leaks upstream) and ends by re-opening `server:`, so options after the include are not parsed as view options.
6. **Classification loop (every lease/NDP update).**
   - Feed the guest data into `classification::Classifier`: `ingest_leases(&leases, &bindings)` and `ingest_ndp(&[vop_contracts::guest::NdpObservation])` (the payload of the guestd `ndp` stream) (or `observe(...)` for single observations).
   - Then call `classify(&[(Client, ClientBinding)], &managed_networks(&cfg), &cfg.enrollment, now)`.
   - Push `enrolled4`/`enrolled6` (`AliasUpdate`, with `kill_removed_states`) to `/v1/aliases/{name}`.
   - Raise `alarms[i].to_alarm(now)`.
   - `membership.owners` maps intercepted addresses to clients.
7. **Enrollment.**
   - `enrollment::transition(&client, &EnrollmentEvent, now)?` returns the updated client and the `EnrollmentAction`s to execute: `RefreshTables`, `DisarmProbe`, `KillSessions`, `RaiseAlarm`, `Note`.
   - For `KillSessions`, run `enrollment::active_requests_command()` in the guest, then `DeEnrollPlan::new(&addresses, &output)`. Its `commands` are the fixed-argv `pfctl -k <addr>` kills.
   - Show `TRUST_ANCHOR_NOTE`.
8. **Probe (CERT-004, D14).**
   - `probe::arm(client_id, status, &addrs, ca_gen, &cfg.enrollment, now, &mut SystemRandom)?` returns `(ArmedProbe, ProbeArm)`. POST the `ProbeArm` to `/v1/probe/arm` and keep the `ArmedProbe`. `ArmedProbe::to_api(probe_host)` is the API answer.
   - When the operator types the code, find the record with `probe::find_completed(&records, &armed)`. Then call `probe::verify(&armed, &completed, &probe_key, &active_ca_fp, typed, now)`:
     - `Ok(v)`: apply `v.event(ca_generation)`;
     - `Err(ProxyError::ProbeRejected(r))`: apply `EnrollmentEvent::ProbeFailed { result: r.probe_result() }`.
   - `probe::probe_table(&armed_list, now)` recomputes `vop_probe_clients`.
9. **Trust failures (PRX-007).**
   - Parse Squid lines with `enrollment::parse_cache_log_trust_failure(line, ingest_time)` or `parse_access_trust_failure(line)`.
   - Pass each result to `TrustFailureDetector::record(obs, &membership.owners, &cfg.enrollment)`. It returns `Some(client_id)` once 3 failures occur within 5 min. Then apply `EnrollmentEvent::TrustFailure`: the client stays intercepted and an alarm is raised.
10. **Enrollment page (16.2.1).** `enroll_page::plan(&topo, &cfg.enroll_page, files, enabled_at, now)?` returns the `EnrollPage` rules, the DNS overrides, the `EnrollPageUpdate` for `PUT /v1/enroll-page` and the URLs. After the auto-disable deadline (`disable_deadline`) it produces a disabled update and block-only rules.
11. **Reporting (PRX-008, SEC-005).**
    - `scope::flow_scope(...)` classifies a flow as transparent or explicit interception, approved tunnel, direct route or failure fallback, and flags mandatory scope and QUIC blocks.
    - `classification::direct_reason` and `direct_reason_label` give the reason for direct routing.
    - `exclusions::match_flow` reports "approved flow exclusion".
    - `classification::strength_disclosure(managed)` is the binding-strength text for the GUI.
    - `squid_conf::VopAccessLine::parse` and `Txid::parse` parse `logformat vop` lines and both transaction-id variants. Use `VopAccessLine::trusted_txid(variant)` / `Txid::is_trusted_for(client, port)` for correlation: only `MasterXaction` ids whose embedded client address and port equal the connection's are trusted; `RequestHeader` ids are never trusted (client-suppliable). `vop-icapd` must apply the same check against `X-Client-IP`.

## Guarantees checked by tests

- Every rdr, route-to and QUIC rule is sourced from `vop_enrolled4/6` or `vop_probe_clients`, so unknown, pending, direct and disabled clients are never intercepted or QUIC-blocked (`interception::check_invariants`, `tests/policy_properties.rs`).
- Probe-table clients are redirected only for `(N)` port 443.
- Enrollment page: there is never a pass on WAN or management, each pass is limited to the network's own gateway, and WAN, management and non-selected networks carry explicit blocks (`enroll_page::check_invariants`).
- Golden files are in `tests/golden/`. Regenerate them with `UPDATE_GOLDEN=1 cargo test -p vop-proxy --test golden` and review the diff.

## Guest file writes and shared names

Every file this crate produces is a `vop_contracts::guest::GuestFileWrite` for an allowlisted `GuestFileTarget`, validated before it is returned, and is sent in one `POST /v1/files` (`GuestFileWriteRequest`) followed by the proxy reloads of `vop_opnsense::compat::proxy_apply()` (Squid files) or the Unbound reload:

| Producer | Target | Guest path |
|---|---|---|
| `squid_conf::include_file` | `SquidVopInclude` | `/usr/local/etc/squid/pre-auth/50-vopnsense.conf` |
| `squid_conf::noinspect_sni_file` | `SquidNoInspectSni` | `/usr/local/etc/squid/vop_noinspect_sni.txt` |
| `dns::unbound_overrides_file` | `UnboundOverrides` | `/usr/local/etc/unbound.opnsense.d/vopnsense-overrides.conf` |

pf table names come from `vop_contracts::names` (`interception::ENROLLED4/6`, `PROBE_CLIENTS`, `INSPECT_DOWN4/6`, `QUIC_EXCEPT` and `exclusions::NOINSPECT_DST4/6` are aliases of those constants). NDP observations use `vop_contracts::guest::NdpObservation`, route-to rules `vop_contracts::pfrules::RouteToRule`. The former local copies (`guest_files::GuestFileWrite`, `classification::NdpObservation`, `interception::RouteToRule`, `ProxyRules`) were removed.

## Files outside `src/` used at compile time

- `packaging/opnsense/templates/squid/50-vopnsense.conf.tera` (Squid include template; `vop-cache` tests read it too)
- `packaging/opnsense/templates/exclusions.default.toml` (default exclusion catalogue)

## Open points ([FG-04] and shared-model gaps)

- **Transaction-id variant.** `SquidCapabilities.txid` selects `MasterXaction` (default; `%>a-%>p-%master_xaction`, generated entirely by Squid; the same code is the transaction-id field of `logformat vop`, so the logged id equals the ICAP `X-Vop-Txid` and `VopAccessLine::trusted_txid` parses it; a unit test renders the include and feeds a line of the rendered layout through the parser) or `RequestHeader` (`request_header_add` + `%{X-Vop-Txid}>h`). Do not select `RequestHeader` unless FG-04 shows otherwise: `request_header_add` only affects the request sent to the next hop (after REQMOD), so `%{X-Vop-Txid}>h` sees an empty or client-supplied value, and `request_header_access` (applied before `request_header_add`) does not remove the added header towards origins. The rendered include carries a warning comment in that variant.
- **IPv6 interception.** `InterceptionCapabilities.ipv6` selects `RdrLoopback` (rdr to `::1`) or `RouteToLoopback`, which is `route-to (lo0 ::1)` plus an rdr on `lo0`.
  - The rules are the shared `pfrules::RouteToRule` in `RuleSet::route_to`; `vop-opnsense` renders them in `RuleSet::ordered_filter()` order (after the `FailurePolicy` and `Quic` groups).
- **OPNsense proxy model.** The field names in the `OPNsense/proxy` section follow os-squid. On 26.7 os-squid binds its transparent listener on `127.0.0.1:<explicit port>` (not explicit + 1); the include owns the 3129 listeners and the manager uses 3127 (see the port model above). The transparent HTTP port is therefore not part of the model.
- **Probe ACL.** The include allows intercepted TLS (`localport 443` or `3130`) whose original destination is a protected gateway (`acl vop_probe_dst localip ...`): the fake CONNECT by any method-CONNECT match, the decrypted request only for `dstdomain <probe host>`. pf already limits which non-enrolled clients reach gateway:443 (`vop_probe_clients` rdr). That `localip` carries the NAT original destination in intercept mode is to be confirmed in FG-04.
- **Recursion guard.** `vop_loop` contains the gateway addresses, so enrolled clients cannot use Squid to reach the appliance itself (the probe allow precedes it).
- **[FG-03] proxy model.** `addACLforInterfaceSubnets=1` is the allow rule enrolled clients reach; verify that the qualified os-squid renders it after the pre-auth include and before its `deny all`.
- **Enrolled clients on new addresses (PRX-003, PRX-007).** Classification is by learned L3 address. `classification::newly_enrolled` returns the addresses that joined `vop_enrolled4/6` since the previous push; the controller kills their pf states after the push, so connections opened before the address was learned are re-established through the proxy. Open: link-layer classification (pf `ether` rules tagging enrolled MACs per protected interface, `tagged` interception and a fail-closed block for unlearned addresses of an enrolled MAC) needs `ether` rules in `vop_contracts::pfrules` and in the guest's pf.
- **Shared-model gaps.** Closed: alias names, `NdpObservation`, `RouteToRule` and the guest file-write type now come from `vop_contracts`. Still open: the network-name to OPNsense-interface-key map is passed in through `FirewallTopology` (owned by `vop-opnsense`).

### Residual FG-03 / FG-04 verification items (qualified os-squid on OPNsense 26.7)

1. ICAP single owner. The model renders `forward/icap/enable = 0` (and no `RequestURL`/`ResponseURL`), so os-squid's own `icap_service request_mod`/`response_mod` and `adaptation_access` lines are not generated while the include's `vop_req` / `vop_resp_chain` (`vop_resp` + `cicap_av`) chain is used. To verify: with `icap/enable = 0`, os-squid renders no ICAP directive at all, in particular no `icap_enable off` after the include (Squid uses the last `icap_enable`). `check_effective_config` reports `IcapDisabled` or `ForeignIcapService` otherwise.
2. With `general/cache/local/enabled = 0`, os-squid renders no `cache_dir` and no `cache deny all` before the pre-auth include, and still honours `cache_mem`. `vop_cache::squid_cache_conf::check_effective_config` reports `ForeignCacheDir` and `ForeignRuleFirst`.
3. With `storeLog = 0`, os-squid renders no `cache_store_log none` after the include (`StoreLogOverridden`).
4. os-squid binds the explicit port per interface address, not on a wildcard (confirmed on 26.7), and also on `127.0.0.1`/`::1` as its intercept listener. The manager therefore uses its own port 3127 (`ManagerPortConflict`).
5. Which port `localport` reports for intercepted connections, the original 80/443 or the listening 3129/3130. Both are listed today; drop the unused pair once known. Also confirm that `localip`/`%>la` carry the NAT original destination.
6. The model field names (`port`, `sslbump`, `sslbumpport`, `sslcertificate`, `transparentMode`, `icap/enable`, `cache/local/enabled`, `cache/local/cache_mem`, `logging/enable/storeLog`, `addACLforInterfaceSubnets`).
7. That `squid -k parse` on the qualified Squid accepts the rendered `logformat vop` line (all codes are documented Squid 6 codes; `%master_xaction` needs Squid 4 or later; field 12 is the composite token `%>a-%>p-%master_xaction`, literal `-` between codes).
