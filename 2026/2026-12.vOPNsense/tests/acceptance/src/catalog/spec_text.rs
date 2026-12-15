//! Requirements: QUAL-003, QUAL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429aa054-0d50-4300-83db-8c89a9690512
//!
//! Expected-result text of every AT-01..AT-39 and FG-01..FG-08 row, copied
//! verbatim from the specification (sections 19 and 21). A unit test
//! compares these strings with `docs/vOPNsense.spec.md` so drift is caught.

/// Specification text of AT-01.
pub(crate) const AT_01_EXPECTED: &str = "On supported Ubuntu, `build.sh` builds all components and tests pass; a failed build preserves last successful artifacts; a recorded-version rebuild uses exact dependencies; `run.sh` launches without rebuilding and works from a different working directory.";
/// Specification text of AT-02.
pub(crate) const AT_02_EXPECTED: &str = "Both native and browser GUIs present identical four tabs and full administrative capabilities; edits/status synchronize; unauthorized local access is denied; denying elevation produces no unauthorized modifications.";
/// Specification text of AT-03.
pub(crate) const AT_03_EXPECTED: &str = "Launch a second controller from another authorized session/project path; no second controller or VM is created. Closing both GUIs does not interrupt forwarding, protection or telemetry.";
/// Specification text of AT-04.
pub(crate) const AT_04_EXPECTED: &str = "Missing KVM/software prerequisites and incompatible versions are detected; authorized installation succeeds; failed prerequisite blocks activation. External update outage does not stop an existing qualified appliance.";
/// Specification text of AT-05.
pub(crate) const AT_05_EXPECTED: &str = "Detect running and paused conflicting VMs, request graceful shutdown; deny authorization or simulate unsuccessful shutdown and verify activation aborts without deleting unrelated data. Start another VM after activation and verify critical alert with existing protection preserved.";
/// Specification text of AT-06.
pub(crate) const AT_06_EXPECTED: &str = "Provision the official verified OPNsense image, VM, required plugins and services unattended after approved configuration/cabling. Reject corrupt, incomplete or authenticity-invalid image; retain latest and previous known-good where safe. Record official packaged compatibility and critical-vulnerability assessment.";
/// Specification text of AT-07.
pub(crate) const AT_07_EXPECTED: &str = "Configure actual interfaces and isolated management; reject duplicate WAN/LAN assignments and conflicting subnets; preserve/restore host configuration. Confirm no Wi-Fi use and no unauthorized administrative exposure or forwarding bypass.";
/// Specification text of AT-08.
pub(crate) const AT_08_EXPECTED: &str = "Demonstrate controlled WAN IPv4 DHCP, static IPv4, DHCPv6 prefix delegation, static IPv6, PPPoE, WAN VLAN tagging and configurable MAC; verify normal IP reachability, NAT where required, and correct upstream behavior.";
/// Specification text of AT-09.
pub(crate) const AT_09_EXPECTED: &str = "Preserve an operator-entered existing LAN configuration including DHCP reservations, or configure a new LAN; detect conflicting DHCP; demonstrate DHCPv4, applicable DHCPv6, SLAAC/router advertisements, DNS, native IPv6 and ordinary permitted IPv4/IPv6 connectivity.";
/// Specification text of AT-10.
pub(crate) const AT_10_EXPECTED: &str = "Demonstrate at least two protected LAN VLANs with independent addressing, DHCP, routing, DNS and firewall policy, IPv6 where configured, and optional untagged LAN. Deny unsolicited WAN inbound and inter-VLAN traffic by default; demonstrate explicitly approved exception and inbound forwarding rule without exposing administrative services.";
/// Specification text of AT-11.
pub(crate) const AT_11_EXPECTED: &str = "Default IDS alerts but does not perform IDS-based blocking; IPS blocks an approved harmless test-signature match. Firewall and malware blocking remain active in both modes. New/unreviewed rules alert only; verify rule approval and scoped exception behavior.";
/// Specification text of AT-12.
pub(crate) const AT_12_EXPECTED: &str = "Generate distinct harmless application-payload signatures visible only after HTTPS decryption, in request and response content; demonstrate Suricata detects them in IDS and enforces approved prevention in IPS. Repeat for applicable cached response content, both address families and proxy access mechanisms. Verify actual plaintext coverage and correct attribution; TLS metadata-only alerts do not pass.";
/// Specification text of AT-13.
pub(crate) const AT_13_EXPECTED: &str = "Transparent HTTP/HTTPS on TCP/80 and 443 over IPv4 and IPv6 and explicit proxy operate under equivalent policy on authorized enrolled clients. Test supported TLS 1.2/1.3, OS/browser/CLI matrix after verified CA trust. Unenrolled and incompatible clients are not intercepted or redirected to the proxy; unauthorized explicit proxy and WAN proxy access denied. See AT-34–39.";
/// Specification text of AT-14.
pub(crate) const AT_14_EXPECTED: &str = "Reject invalid, expired, untrusted and hostname-mismatched origin certificates without producing a valid-looking proxied connection. Demonstrate approved pinned/mTLS/sensitive exclusions, mandatory uninspectable-traffic denial, and QUIC blocking unless excepted. No silent bypass or claim of unsupported client compatibility.";
/// Specification text of AT-15.
pub(crate) const AT_15_EXPECTED: &str = "Use standard benign antivirus test fixtures (e.g., EICAR) and safe clean fixtures over HTTP and intercepted HTTPS. Demonstrate actual complete inspection, malware detection and enforced termination; record any body prefix delivered under streaming; demonstrate no further intentional body release after denial and no malicious reusable cache hit.";
/// Specification text of AT-16.
pub(crate) const AT_16_EXPECTED: &str = "Record effective scanner limits; test controlled objects at and beyond relevant supported limits, unsupported formats, scan timeout/error and archive expansion/recursion constraints as applicable. Verify no false clean verdict, mandatory blocking/termination and outside-scope reporting. Known oversized content releases zero body bytes. For late-discovered oversize (Q88-A), verify termination, released-prefix telemetry, quarantine of eligible complete stored content and no reusable responses, including ranges, until complete successful reinspection. If a complete scan remains impossible, object stays unservable or is evicted.";
/// Specification text of AT-17.
pub(crate) const AT_17_EXPECTED: &str = "Cache eligible small and large objects; test 1 byte, the configured maximum inclusive, and one byte above it using a reduced controlled maximum for repeatable boundary tests. Separately demonstrate the default 32 GiB inclusive ceiling using eligible controlled content and sufficient storage, including quarantine if actual scan limits require it. Compare exact content; origin counters prove hits. A lower test ceiling alone does not establish support for 32 GiB.";
/// Specification text of AT-18.
pub(crate) const AT_18_EXPECTED: &str = "Exercise no-store/private, credentialed requests, session cookies, Set-Cookie responses, recognized signed URLs, freshness, no-cache revalidation, changed validators and representation variants. Verify exclusions/no unauthorized reuse and correct origin revalidation/content.";
/// Specification text of AT-19.
pub(crate) const AT_19_EXPECTED: &str = "Verify correct byte ranges from a complete cached representation; request a range without complete cache entry and verify correct origin retrieval; interrupt a download and verify it is never served or reported as complete.";
/// Specification text of AT-20.
pub(crate) const AT_20_EXPECTED: &str = "Force eviction using a small controlled cache quota and equally eligible inactive fresh objects; access an older object, admit new content, and verify oldest remaining last-requested eligible entries are evicted first. Test active transfer protection, quarantine accounting, capacity ceiling and host/guest free-space reserve. Simulate external writes reducing free space and verify new admission restriction and recovery/reporting.";
/// Specification text of AT-21.
pub(crate) const AT_21_EXPECTED: &str = "Verify reusable cache entries and correct metadata across application, VM and Ubuntu restarts; verify actual cache hit and content integrity. Reconcile resident inventory after restart; selected removal and whole-cache purge require appropriate authorization/confirmation.";
/// Specification text of AT-22.
pub(crate) const AT_22_EXPECTED: &str = "For controlled insertions/evictions, compare displayed residency against actual cache state; update within 60 seconds. Verify source, size, last local request, cache status and other available fields; unknown fields unavailable. Historical transactions shall not appear as verified residents. Verify quarantine is not reusable.";
/// Specification text of AT-23.
pub(crate) const AT_23_EXPECTED: &str = "Generate 100 distinct controlled security/proxy events; at least 99 visible in each GUI within ten seconds and all 100 within 60 seconds. Live metrics refresh within five seconds; ordinary interactions acknowledged within one second. Verify accurate action labels, scope, coverage and stale/unavailable indicators.";
/// Specification text of AT-24.
pub(crate) const AT_24_EXPECTED: &str = "Using controlled timestamps/storage fixtures, verify 30-day retention and 20 GiB ceiling independently and jointly. Verify configured overrides, authorized CSV/JSON export, no telemetry uploads and redaction of credentials/tokens/query strings.";
/// Specification text of AT-25.
pub(crate) const AT_25_EXPECTED: &str = "Simulate loss of mandatory enforcement in fail-closed mode; observe WAN and LAN independently and verify no unauthorized forwarding after loss, including existing connections. GUI/telemetry-only failure shall not unnecessarily interrupt intact protection.";
/// Specification text of AT-26.
pub(crate) const AT_26_EXPECTED: &str = "With Ubuntu and controlled WAN available, inject VM failure in fail-open mode. Within 60 seconds verify IPv4/IPv6 routing, IPv4 NAT, gateway identity, DHCP/DNS, basic firewall/inbound and VLAN isolation, and explicit reduced-protection notification. Existing sessions may reset. Verify ordinary routed access for direct-routed and transparent-access clients. Test an explicit-proxy client and report any unavailable service; Q89-A does not require explicit-proxy continuity. Verify recovery back to normal protection within 120 seconds of independently verified VM health.";
/// Specification text of AT-27.
pub(crate) const AT_27_EXPECTED: &str = "Inject repeated VM termination and recovery failure; verify no more than three automatic attempts per rolling ten minutes and required operator intervention after unsuccessful attempts. Verify selected failure behavior during recovery and no unauthorized bypass.";
/// Specification text of AT-28.
pub(crate) const AT_28_EXPECTED: &str = "Reboot configured Ubuntu; automatic protection reaches operational status within 180 seconds after Ubuntu and controlled WAN readiness. No interactive login/elevation required. Valid runtime data persists.";
/// Specification text of AT-29.
pub(crate) const AT_29_EXPECTED: &str = "Simulate incompatible firmware/plugin candidate, interrupted update/configuration and denied update approval; verify no silent substitution, no unauthorized disruption, preserved prior configuration or explicit failed-rollback status. Verify updates checked at startup and within 24 hours. Verify unresolved applicable critical vulnerability blocks qualification.";
/// Specification text of AT-30.
pub(crate) const AT_30_EXPECTED: &str = "Remove/unmount configured runtime storage or make it unwritable under controlled conditions. Verify visible error, correct failure policy, no redirection to OS disk, no destructive reinitialization. Restore storage and verify supported recovery.";
/// Specification text of AT-31.
pub(crate) const AT_31_EXPECTED: &str = "Repeat `run.sh`, reapply unchanged configuration and rebuild; no duplicated VM/network resources and no loss of runtime data. Explicit deactivation restores captured Ubuntu network configuration without deleting VM/cache/telemetry.";
/// Specification text of AT-32.
pub(crate) const AT_32_EXPECTED: &str = "Run TEST-P01–P05; all required individual trials pass under the recorded security configuration; report simultaneous bidirectional throughput, latency, UDP loss and concurrency.";
/// Specification text of AT-33.
pub(crate) const AT_33_EXPECTED: &str = "Complete Section 20 24-hour soak and produce all qualification evidence. No unexplained failures, unapproved bypass or unrecovered resource exhaustion.";
/// Specification text of AT-34.
pub(crate) const AT_34_EXPECTED: &str = "Provision a new appliance CA; verify unique identity, matching key, signing constraints, approved algorithm, validity and usable origin-specific leaves. Record exact SHA-256 fingerprint. Restart application/VM/Ubuntu, reapply configuration and reprovision guest using preserved data; verify identical CA fingerprint and continued trust. Export public package from both GUIs; verify absence of private keys and no unauthorized remote administration. Simulate missing/mismatched key; verify no silent regeneration.";
/// Specification text of AT-35.
pub(crate) const AT_35_EXPECTED: &str = "On supported Windows, Ubuntu and macOS with PowerShell 7, verify install/status/removal utility. Test independently verified fingerprint, authorized system-trust installation, denial of elevation/consent, wrong fingerprint, tampered/non-CA/expired certificate, duplicate installation, controlled trust probe and failure reporting. Confirm unrelated trust roots and TLS validation are unchanged. Reject an untrusted enrollment package without enabling interception.";
/// Specification text of AT-36.
pub(crate) const AT_36_EXPECTED: &str = "Demonstrate a pending client can use direct HTTPS before enrollment. After explicit approval and successful trust verification, demonstrate real transparent HTTPS interception, origin-specific leaf trusted through the appliance CA, decrypted Suricata IDS/IPS, applicable malware scanning and an eligible cache hit; explicit proxy also works. Verify origin certificate errors still fail. Verify trust installation without network enrollment does not enable interception; failed trust probe does not activate interception.";
/// Specification text of AT-37.
pub(crate) const AT_37_EXPECTED: &str = "On a mixed protected network test simultaneously an enrolled desktop and an unenrolled/certificate-incompatible endpoint without installing a CA, agent or proxy settings on the latter. For the direct client, demonstrate IPv4 and IPv6 HTTP/HTTPS, supported QUIC, representative continuous media streaming, and downloads including small and large objects (at least one above the effective scanner limit using controlled fixtures where practicable; exercise independence from cache limit). Verify end-to-end origin certificates, correct content, no Squid transaction/cache entry or falsely asserted payload scan, and applicable baseline firewall/network IDS/IPS. Block unsolicited inbound and unauthorized inter-VLAN traffic. Verify direct routing does not trigger degraded/fail-open state. Record actual Apple TV result if tested; do not claim service-specific compatibility otherwise.";
/// Specification text of AT-38.
pub(crate) const AT_38_EXPECTED: &str = "Change client IPv4/IPv6 addresses and test relevant VLAN admission/classification; verify correct policy, no unintended interception of unknown clients, and consistent GUI status. Simulate enrolled trust failure; mandatory traffic cannot silently bypass inspection. Explicitly de-enroll, verify ordinary direct routing resumes, no unauthorized explicit-proxy access, and applicable firewall/IDS policy remains. Remove the exact client trust anchor using the script; unrelated trust remains unchanged.";
/// Specification text of AT-39.
pub(crate) const AT_39_EXPECTED: &str = "Exercise authorized CA rotation, client distribution/verification, prior-trust retirement, expiry warning, and simulated compromised-key response. Verify no private key distribution, silent root replacement, unauthorized interception or unapproved mandatory-inspection bypass. Confirm certificate/enrollment events and direct-route coverage appear accurately in both GUIs and proxy statistics exclude direct traffic.";
/// Specification text of FG-01.
pub(crate) const FG_01_EXPECTED: &str =
    "Actual Ubuntu 26.04/KVM/hardware, suitable physical links and storage, correct VM operation.";
/// Specification text of FG-02.
pub(crate) const FG_02_EXPECTED: &str =
    "All mandatory routed services, dual stack, WAN modes, VLAN isolation and local management.";
/// Specification text of FG-03.
pub(crate) const FG_03_EXPECTED: &str = "Official stable OPNsense/Squid/Suricata/ClamAV/ICAP compatible combination, with required capabilities and no unresolved applicable critical vulnerability.";
/// Specification text of FG-04.
pub(crate) const FG_04_EXPECTED: &str = "Dual-stack transparent and explicit TLS inspection with verified origin certificates, PowerShell client trust installation/verification, default non-proxied device operation, exclusions, actual decrypted-payload Suricata IDS/IPS, and streaming malware inspection.";
/// Specification text of FG-05.
pub(crate) const FG_05_EXPECTED: &str = "Verified actual cache residency, 32 GiB default ceiling, quarantine/reinspection, standards-correct reuse/ranges, persistent LRU and safe storage control.";
/// Specification text of FG-06.
pub(crate) const FG_06_EXPECTED: &str = "Routed fail-open/closed with essential gateway services, no unintended bypass and required deadlines.";
/// Specification text of FG-07.
pub(crate) const FG_07_EXPECTED: &str =
    "All 1 Gbps payload profiles with active applicable security services on actual hardware.";
/// Specification text of FG-08.
pub(crate) const FG_08_EXPECTED: &str = "Unattended supported provisioning, compatible updates, dual local GUI parity, recovery and required telemetry collection.";
