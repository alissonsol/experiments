//! Requirements: QUAL-001, QUAL-002, QUAL-003, QUAL-004, CERT-006, REL-001, REL-002, REL-003, PERF-001, PERF-002, PERF-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425fb020-35f7-4e58-aeff-2aff38b6b8d6
//!
//! AT-01..AT-39 (spec section 19) as data. Expected results are verbatim
//! spec text; requirement ids follow the design traceability matrix (26)
//! and the requirement areas named in each row. Step lists are the
//! executable procedures.

use super::spec_text::*;
use crate::model::EndpointKind::{AnyClient, Appliance, DirectClient, EnrolledClient, WanServer};
use crate::model::{ApiCheck, EndpointKind, OriginCheck, Step, Suite, TestDef, TestKind};
use vop_domain::capability::CapabilityId as Cap;
use vop_domain::state::AppState;

const fn r(action: &'static str, endpoint: EndpointKind, purpose: &'static str) -> Step {
    Step::Remote {
        action,
        endpoint,
        purpose,
    }
}

const fn api(check: ApiCheck) -> Step {
    Step::Api(check)
}

const fn origin(check: OriginCheck) -> Step {
    Step::Origin(check)
}

const OPERATIONAL: &[AppState] = &[AppState::Operational];
const ACC: &[Suite] = &[Suite::Acceptance];

const fn at(
    id: &'static str,
    title: &'static str,
    requirements: &'static [&'static str],
    expected: &'static str,
    steps: &'static [Step],
) -> TestDef {
    TestDef {
        id,
        kind: TestKind::Acceptance,
        title,
        requirements,
        expected,
        steps,
        suites: ACC,
    }
}

/// AT-01..AT-39 in order.
pub(super) const TESTS: [TestDef; 39] = [
    at(
        "AT-01",
        "Build, locked rebuild and run",
        &["DEV-001", "DEV-002", "DEV-003", "DEV-005", "DEV-006"],
        AT_01_EXPECTED,
        &[
            r(
                "at01.build",
                Appliance,
                "./build.sh builds all components on Ubuntu 26.04; every automated test passes or is reported skipped with its reason",
            ),
            r(
                "at01.failed-build-preserves",
                Appliance,
                "a controlled build failure leaves dist/current pointing at the previous successful release (hash compared)",
            ),
            r(
                "at01.locked-rebuild",
                Appliance,
                "./build.sh --locked rebuilds with exactly the recorded dependency versions (lockfiles unchanged)",
            ),
            r(
                "at01.run-other-cwd",
                Appliance,
                "./run.sh started from a different working directory launches without rebuilding",
            ),
        ],
    ),
    at(
        "AT-02",
        "Dual GUI parity, local authorization and denied elevation",
        &[
            "GUI-001", "GUI-002", "APP-002", "APP-003", "MON-001", "CFG-001",
        ],
        AT_02_EXPECTED,
        &[
            api(ApiCheck::StateReadable),
            api(ApiCheck::AttentionRecorded),
            r(
                "at02.gui-parity",
                Appliance,
                "native and browser GUIs present the identical four tabs and full administrative actions",
            ),
            r(
                "at02.edit-sync",
                Appliance,
                "an edit made in one GUI is shown in the other; status synchronizes",
            ),
            r(
                "at02.unauthorized-denied",
                Appliance,
                "a local user outside vopnsense-admin is denied on the Unix socket and the loopback listener",
            ),
            r(
                "at02.elevation-denied",
                Appliance,
                "denying elevation leaves host configuration unchanged (before/after hashes)",
            ),
        ],
    ),
    at(
        "AT-03",
        "Single controlling instance and GUI independence",
        &["APP-004", "APP-005", "DEV-006"],
        AT_03_EXPECTED,
        &[
            api(ApiCheck::StateIn {
                states: OPERATIONAL,
            }),
            r(
                "at03.second-controller",
                Appliance,
                "a second controller launched from another authorized session and project path is refused; controller and VM counts unchanged",
            ),
            r("at03.close-guis", Appliance, "both GUIs are closed"),
            r(
                "at03.traffic-continuity",
                AnyClient,
                "continuous LAN traffic, protection events and telemetry continue while no GUI is open",
            ),
            api(ApiCheck::StateIn {
                states: OPERATIONAL,
            }),
        ],
    ),
    at(
        "AT-04",
        "Prerequisite detection, installation and update outage",
        &["PRE-001", "PRE-002", "DEV-001", "APP-002", "UPD-001"],
        AT_04_EXPECTED,
        &[
            r(
                "at04.detect-missing",
                Appliance,
                "on a host lacking KVM/software prerequisites and with an incompatible version, discovery reports each item",
            ),
            r(
                "at04.failed-prereq-blocks",
                Appliance,
                "activation is refused while a prerequisite is missing",
            ),
            r(
                "at04.authorized-install",
                Appliance,
                "authorized prerequisite installation succeeds",
            ),
            api(ApiCheck::PrerequisitesSatisfied),
            r(
                "at04.update-outage",
                WanServer,
                "update sources are made unreachable upstream",
            ),
            api(ApiCheck::StateIn {
                states: OPERATIONAL,
            }),
        ],
    ),
    at(
        "AT-05",
        "Conflicting VMs at activation and after",
        &["VM-002", "VM-003", "APP-002"],
        AT_05_EXPECTED,
        &[
            r(
                "at05.conflicting-vms",
                Appliance,
                "running and paused foreign VMs are detected and graceful shutdown is requested",
            ),
            r(
                "at05.deny-shutdown",
                Appliance,
                "denied authorization and a failed shutdown both abort activation; unrelated VM data unchanged (hashes)",
            ),
            r(
                "at05.foreign-vm-after-activation",
                Appliance,
                "another VM is started after activation",
            ),
            api(ApiCheck::AlarmPresent {
                code_prefix: "foreign-vm",
            }),
            api(ApiCheck::CapabilitiesVerified {
                ids: &[Cap::Firewall, Cap::IdsNetwork, Cap::Proxy],
            }),
        ],
    ),
    at(
        "AT-06",
        "Unattended verified OPNsense provisioning",
        &[
            "PRE-003", "PRE-004", "PRE-005", "IMG-001", "IMG-002", "IMG-003", "VM-001", "REQ-005",
        ],
        AT_06_EXPECTED,
        &[
            r(
                "at06.unattended-provision",
                Appliance,
                "the official verified image, VM, plugins and services are provisioned without interaction after approval",
            ),
            r(
                "at06.reject-bad-images",
                Appliance,
                "corrupt, incomplete and authenticity-invalid images are rejected",
            ),
            r(
                "at06.image-retention",
                Appliance,
                "latest and previous known-good images are retained",
            ),
            api(ApiCheck::CapabilitiesVerified {
                ids: &[
                    Cap::Vm,
                    Cap::GuestAgent,
                    Cap::Proxy,
                    Cap::IdsNetwork,
                    Cap::Icap,
                    Cap::Antivirus,
                ],
            }),
            api(ApiCheck::VersionsCompatible),
            api(ApiCheck::AdvisoriesClear),
        ],
    ),
    at(
        "AT-07",
        "Interfaces, isolated management and host configuration",
        &[
            "NET-001", "NET-002", "NET-009", "NET-010", "APP-003", "REQ-006",
        ],
        AT_07_EXPECTED,
        &[
            api(ApiCheck::DraftRejectsDuplicateWanLan),
            r(
                "at07.conflicting-subnets",
                Appliance,
                "a draft with conflicting LAN/VLAN subnets is rejected",
            ),
            r(
                "at07.host-config-capture",
                Appliance,
                "the captured Ubuntu network configuration matches the pre-activation state and is restorable",
            ),
            r(
                "at07.no-wifi-no-exposure",
                Appliance,
                "no Wi-Fi interface is used, no administrative listener outside loopback/UDS, no bridge forwarding bypass",
            ),
            r(
                "at07.wan-scan",
                WanServer,
                "a WAN-side scan finds no administrative service",
            ),
            api(ApiCheck::CapabilitiesVerified {
                ids: &[Cap::Management],
            }),
        ],
    ),
    at(
        "AT-08",
        "WAN modes",
        &["NET-003", "NET-007", "QUAL-004"],
        AT_08_EXPECTED,
        &[
            r(
                "at08.dhcp4",
                WanServer,
                "WAN IPv4 DHCP lease obtained and used",
            ),
            r("at08.static4", WanServer, "static IPv4 WAN works"),
            r(
                "at08.dhcp6-pd",
                WanServer,
                "DHCPv6 prefix delegation obtained and delegated to the LAN",
            ),
            r("at08.static6", WanServer, "static IPv6 WAN works"),
            r(
                "at08.pppoe",
                WanServer,
                "PPPoE session established and used",
            ),
            r("at08.wan-vlan", WanServer, "WAN VLAN tagging is applied"),
            r(
                "at08.mac-override",
                WanServer,
                "the configured WAN MAC address is seen upstream",
            ),
            r(
                "at08.reachability-nat",
                AnyClient,
                "IPv4/IPv6 reachability through each mode; IPv4 NAT where required",
            ),
            api(ApiCheck::CapabilitiesVerified {
                ids: &[Cap::Wan, Cap::Routing4, Cap::Routing6, Cap::Nat4],
            }),
        ],
    ),
    at(
        "AT-09",
        "LAN preservation, DHCP, RA, DNS",
        &["NET-004", "NET-005", "NET-006"],
        AT_09_EXPECTED,
        &[
            r(
                "at09.preserve-lan",
                Appliance,
                "an operator-entered existing LAN configuration with DHCP reservations is preserved",
            ),
            r(
                "at09.conflicting-dhcp",
                AnyClient,
                "a rogue DHCP server on the LAN is detected and reported",
            ),
            r(
                "at09.dhcp-slaac-dns",
                AnyClient,
                "the client obtains DHCPv4, DHCPv6 where applicable, SLAAC from RA and DNS; native IPv6",
            ),
            r(
                "at09.connectivity",
                AnyClient,
                "ordinary permitted IPv4/IPv6 connectivity to the controlled origin",
            ),
            api(ApiCheck::CapabilitiesVerified {
                ids: &[
                    Cap::Dhcp4,
                    Cap::Dhcp6Ra,
                    Cap::Dns,
                    Cap::Routing4,
                    Cap::Routing6,
                ],
            }),
        ],
    ),
    at(
        "AT-10",
        "Protected VLANs and default-deny",
        &["NET-007", "NET-008", "NET-009"],
        AT_10_EXPECTED,
        &[
            r(
                "at10.vlan-services",
                AnyClient,
                "two protected VLANs with independent addressing, DHCP, routing, DNS, policy and IPv6; optional untagged LAN",
            ),
            r(
                "at10.inter-vlan-denied",
                AnyClient,
                "inter-VLAN traffic is denied by default",
            ),
            r(
                "at10.wan-inbound-denied",
                WanServer,
                "unsolicited WAN inbound traffic is denied",
            ),
            r(
                "at10.approved-exception",
                AnyClient,
                "an explicitly approved inter-VLAN exception works",
            ),
            r(
                "at10.port-forward",
                WanServer,
                "an inbound forwarding rule works without exposing administrative services",
            ),
            api(ApiCheck::CapabilitiesVerified {
                ids: &[Cap::Vlan, Cap::Firewall],
            }),
        ],
    ),
    at(
        "AT-11",
        "IDS/IPS modes, rule approval and exceptions",
        &["SEC-001", "SEC-002", "SEC-004", "SEC-005"],
        AT_11_EXPECTED,
        &[
            api(ApiCheck::CapabilitiesVerified {
                ids: &[Cap::IdsNetwork, Cap::Firewall, Cap::Antivirus],
            }),
            origin(OriginCheck::Healthy),
            r(
                "at11.ids-alert-only",
                AnyClient,
                "in IDS mode a harmless test signature alerts and is not blocked",
            ),
            r(
                "at11.ips-block",
                AnyClient,
                "in IPS mode the approved harmless test signature is blocked",
            ),
            r(
                "at11.firewall-malware-both-modes",
                AnyClient,
                "firewall and malware blocking are active in both modes",
            ),
            r(
                "at11.unreviewed-rules-alert-only",
                Appliance,
                "new/unreviewed rules alert only",
            ),
            r(
                "at11.rule-approval-exception",
                AnyClient,
                "rule approval and a scoped exception behave as configured",
            ),
        ],
    ),
    at(
        "AT-12",
        "Decrypted-payload Suricata IDS/IPS",
        &["SEC-003", "SEC-005", "PRX-002", "FLT-001"],
        AT_12_EXPECTED,
        &[
            api(ApiCheck::CapabilitiesVerified {
                ids: &[Cap::IdsPayload, Cap::TlsInspection, Cap::Proxy],
            }),
            origin(OriginCheck::Healthy),
            r(
                "at12.request-signature",
                EnrolledClient,
                "a harmless signature visible only after decryption in request content is detected",
            ),
            r(
                "at12.response-signature",
                EnrolledClient,
                "a harmless signature in decrypted response content is detected",
            ),
            r(
                "at12.ips-enforcement",
                EnrolledClient,
                "approved prevention is enforced in IPS mode",
            ),
            r(
                "at12.cached-content",
                EnrolledClient,
                "detection repeats for applicable cached response content",
            ),
            r(
                "at12.families-access",
                EnrolledClient,
                "IPv4 and IPv6, transparent and explicit access",
            ),
            r(
                "at12.attribution",
                Appliance,
                "events carry the payload category with correct attribution; TLS-metadata-only alerts are not counted",
            ),
        ],
    ),
    at(
        "AT-13",
        "Transparent and explicit proxy for enrolled clients only",
        &[
            "PRX-001", "PRX-002", "PRX-003", "PRX-005", "PRX-006", "CERT-006", "QUAL-002",
        ],
        AT_13_EXPECTED,
        &[
            api(ApiCheck::CapabilitiesVerified {
                ids: &[Cap::Proxy, Cap::TlsInspection],
            }),
            r(
                "at13.transparent",
                EnrolledClient,
                "transparent HTTP/HTTPS on TCP/80 and 443 over IPv4 and IPv6 under policy",
            ),
            r(
                "at13.explicit",
                EnrolledClient,
                "explicit proxy under equivalent policy",
            ),
            r(
                "at13.client-matrix",
                EnrolledClient,
                "TLS 1.2/1.3 with the recorded OS/browser/CLI matrix after verified CA trust",
            ),
            r(
                "at13.unenrolled-not-intercepted",
                DirectClient,
                "unenrolled and incompatible clients are neither intercepted nor redirected",
            ),
            r(
                "at13.unauthorized-explicit-denied",
                DirectClient,
                "unauthorized explicit proxy use is denied",
            ),
            r(
                "at13.wan-proxy-denied",
                WanServer,
                "proxy access from the WAN is denied",
            ),
        ],
    ),
    at(
        "AT-14",
        "Origin certificate validation, exclusions and QUIC",
        &["PRX-004", "PRX-005", "SEC-005"],
        AT_14_EXPECTED,
        &[
            r(
                "at14.bad-origin-certs",
                EnrolledClient,
                "invalid, expired, untrusted and hostname-mismatched origins fail without a valid-looking proxied connection",
            ),
            r(
                "at14.exclusions",
                EnrolledClient,
                "approved pinned/mTLS/sensitive exclusions are honoured",
            ),
            r(
                "at14.uninspectable-denied",
                EnrolledClient,
                "mandatory uninspectable traffic is denied",
            ),
            r(
                "at14.quic-blocked",
                EnrolledClient,
                "QUIC is blocked unless excepted",
            ),
        ],
    ),
    at(
        "AT-15",
        "Malware detection and streaming termination",
        &["AV-001", "AV-003", "AV-004", "AV-006"],
        AT_15_EXPECTED,
        &[
            api(ApiCheck::CapabilitiesVerified {
                ids: &[Cap::Antivirus, Cap::Icap],
            }),
            origin(OriginCheck::Mark { name: "eicar" }),
            r(
                "at15.http-eicar",
                EnrolledClient,
                "EICAR over HTTP is detected and terminated",
            ),
            r(
                "at15.https-eicar",
                EnrolledClient,
                "EICAR over intercepted HTTPS is detected and terminated",
            ),
            r(
                "at15.clean-fixtures",
                EnrolledClient,
                "clean fixtures are delivered intact (hash compared)",
            ),
            origin(OriginCheck::BodyRequestsSince {
                mark: "eicar",
                path_prefix: "/eicar",
                min: 2,
                max: 1_000,
            }),
            r(
                "at15.prefix-recorded",
                Appliance,
                "the released body prefix is recorded and no further body is released after denial",
            ),
            r(
                "at15.no-malicious-cache-hit",
                EnrolledClient,
                "no malicious reusable cache hit is served",
            ),
        ],
    ),
    at(
        "AT-16",
        "Scanner limits, oversize and quarantine",
        &["AV-002", "AV-004", "AV-005", "AV-006"],
        AT_16_EXPECTED,
        &[
            api(ApiCheck::AvLimitsVerified),
            r(
                "at16.limit-boundaries",
                EnrolledClient,
                "objects at and beyond the relevant limits",
            ),
            r(
                "at16.unsupported-formats",
                EnrolledClient,
                "unsupported formats are not given a clean verdict",
            ),
            r(
                "at16.scan-timeout-error",
                Appliance,
                "scan timeout/error leads to blocking and outside-scope reporting",
            ),
            r(
                "at16.archive-recursion",
                EnrolledClient,
                "archive expansion/recursion constraints are enforced",
            ),
            r(
                "at16.known-oversize-zero-bytes",
                EnrolledClient,
                "known oversized content releases zero body bytes",
            ),
            r(
                "at16.late-oversize-quarantine",
                Appliance,
                "late oversize: termination, released-prefix telemetry, quarantine, no reuse including ranges until reinspection",
            ),
            r(
                "at16.unscannable-unservable",
                Appliance,
                "an object that cannot be scanned completely stays unservable or is evicted",
            ),
        ],
    ),
    at(
        "AT-17",
        "Cache size boundaries and 32 GiB ceiling",
        &["CACHE-001", "CACHE-002", "CACHE-005", "PXY-001"],
        AT_17_EXPECTED,
        &[
            origin(OriginCheck::Healthy),
            origin(OriginCheck::ObjectIntegrity {
                size: 1,
                seed: "at17-one",
            }),
            origin(OriginCheck::Mark { name: "boundary" }),
            r(
                "at17.boundary-objects",
                EnrolledClient,
                "with a reduced maximum, objects of 1 byte, the maximum and maximum+1 under /obj/ are each downloaded twice and compared byte-exactly",
            ),
            origin(OriginCheck::BodyRequestsSince {
                mark: "boundary",
                path_prefix: "/obj/",
                min: 4,
                max: 4,
            }),
            r(
                "at17.default-32gib",
                EnrolledClient,
                "the default 32 GiB inclusive ceiling is demonstrated with eligible controlled content",
            ),
        ],
    ),
    at(
        "AT-18",
        "Cache privacy and HTTP semantics",
        &["CACHE-001", "CACHE-003"],
        AT_18_EXPECTED,
        &[
            origin(OriginCheck::Mark { name: "privacy" }),
            r(
                "at18.privacy-matrix",
                EnrolledClient,
                "no-store/private, credentialed, cookie, Set-Cookie and signed-URL responses are never reused",
            ),
            r(
                "at18.freshness-revalidation",
                EnrolledClient,
                "freshness, no-cache revalidation and changed validators behave correctly",
            ),
            r(
                "at18.variants",
                EnrolledClient,
                "representation variants are not mixed",
            ),
            origin(OriginCheck::BodyRequestsSince {
                mark: "privacy",
                path_prefix: "/",
                min: 1,
                max: 100_000,
            }),
        ],
    ),
    at(
        "AT-19",
        "Ranges and incomplete content",
        &["CACHE-004"],
        AT_19_EXPECTED,
        &[
            r(
                "at19.ranges-from-complete",
                EnrolledClient,
                "correct byte ranges from a complete cached representation",
            ),
            r(
                "at19.range-without-entry",
                EnrolledClient,
                "a range without a complete entry is fetched correctly from the origin",
            ),
            r(
                "at19.interrupted-download",
                EnrolledClient,
                "an interrupted download is never served or reported as complete",
            ),
        ],
    ),
    at(
        "AT-20",
        "LRU eviction and storage reserve",
        &["CACHE-005", "CACHE-006"],
        AT_20_EXPECTED,
        &[
            api(ApiCheck::CapabilitiesVerified { ids: &[Cap::Cache] }),
            r(
                "at20.lru-eviction",
                EnrolledClient,
                "with a small quota, the oldest last-requested eligible entries are evicted first",
            ),
            r(
                "at20.active-transfer-protection",
                EnrolledClient,
                "active transfers are protected",
            ),
            r(
                "at20.quarantine-capacity",
                Appliance,
                "quarantine accounting, capacity ceiling and host/guest free-space reserve",
            ),
            r(
                "at20.external-writes",
                Appliance,
                "external writes reducing free space restrict admission; recovery is reported",
            ),
        ],
    ),
    at(
        "AT-21",
        "Cache persistence across restarts",
        &["CACHE-007", "CACHE-008", "PXY-001"],
        AT_21_EXPECTED,
        &[
            r("at21.restart-app", Appliance, "the controller is restarted"),
            r("at21.restart-vm", Appliance, "the VM is restarted"),
            r("at21.restart-host", Appliance, "Ubuntu is restarted"),
            api(ApiCheck::WaitForState {
                states: OPERATIONAL,
                within_secs: 600,
            }),
            r(
                "at21.cache-hit-after-restart",
                EnrolledClient,
                "reusable entries remain hits with intact content",
            ),
            r(
                "at21.removal-purge-authz",
                Appliance,
                "inventory reconciled; selected removal and whole-cache purge require authorization",
            ),
        ],
    ),
    at(
        "AT-22",
        "Verified cache inventory display",
        &["PXY-001", "PXY-002", "PXY-003", "AV-005"],
        AT_22_EXPECTED,
        &[
            r(
                "at22.insert-evict",
                EnrolledClient,
                "controlled insertions and evictions",
            ),
            r(
                "at22.inventory-compare",
                Appliance,
                "displayed residency matches the actual store within 60 s, with fields; unknown fields unavailable; history never resident",
            ),
            r(
                "at22.quarantine-not-reusable",
                EnrolledClient,
                "quarantined content is not reused",
            ),
        ],
    ),
    at(
        "AT-23",
        "Event delivery, freshness and responsiveness",
        &[
            "LOG-003", "GUI-002", "FLT-001", "FLT-002", "MON-001", "PRX-008",
        ],
        AT_23_EXPECTED,
        &[
            r(
                "at23.generate-events",
                EnrolledClient,
                "100 distinct controlled security/proxy events are generated",
            ),
            r(
                "at23.gui-visibility",
                Appliance,
                "at least 99 visible in each GUI within 10 s, all 100 within 60 s",
            ),
            r(
                "at23.metrics-responsiveness",
                Appliance,
                "live metrics refresh within 5 s; interactions acknowledged within 1 s",
            ),
            r(
                "at23.labels-stale",
                Appliance,
                "action labels, scope, coverage and stale/unavailable indicators are accurate",
            ),
        ],
    ),
    at(
        "AT-24",
        "Telemetry retention, export and privacy",
        &["LOG-001", "LOG-002", "DAT-003"],
        AT_24_EXPECTED,
        &[
            r(
                "at24.retention",
                Appliance,
                "30-day retention and the 20 GiB ceiling independently and jointly, with overrides",
            ),
            r("at24.export-authz", Appliance, "authorized CSV/JSON export"),
            r(
                "at24.no-uploads",
                WanServer,
                "no telemetry upload is observed upstream",
            ),
            r(
                "at24.redaction",
                Appliance,
                "credentials, tokens and query strings are redacted",
            ),
        ],
    ),
    at(
        "AT-25",
        "Fail-closed",
        &["FAIL-001", "FAIL-002", "FAIL-003"],
        AT_25_EXPECTED,
        &[
            api(ApiCheck::FailurePolicyRecorded),
            r(
                "at25.inject-enforcement-loss",
                Appliance,
                "mandatory enforcement is lost under fail-closed",
            ),
            api(ApiCheck::WaitForState {
                states: &[AppState::FailClosed],
                within_secs: 60,
            }),
            r(
                "at25.observe-wan",
                WanServer,
                "no unauthorized forwarding on the WAN, including existing connections",
            ),
            r(
                "at25.observe-lan",
                AnyClient,
                "no unauthorized forwarding on the LAN, including existing connections",
            ),
            r("at25.restore", Appliance, "enforcement is restored"),
            api(ApiCheck::WaitForState {
                states: OPERATIONAL,
                within_secs: 300,
            }),
            r(
                "at25.gui-only-failure",
                Appliance,
                "a GUI/telemetry-only failure does not interrupt intact protection",
            ),
        ],
    ),
    at(
        "AT-26",
        "Fail-open within 60 s and recovery within 120 s",
        &["FAIL-004", "FAIL-005", "FAIL-006", "PRX-006"],
        AT_26_EXPECTED,
        &[
            r(
                "at26.inject-vm-failure",
                Appliance,
                "VM failure injected with fail-open selected",
            ),
            api(ApiCheck::WaitForState {
                states: &[AppState::FailOpen],
                within_secs: 60,
            }),
            r(
                "at26.fallback-services",
                AnyClient,
                "within 60 s: IPv4/IPv6 routing, IPv4 NAT, gateway identity, DHCP/DNS, firewall/inbound, VLAN isolation",
            ),
            r(
                "at26.direct-transparent-clients",
                EnrolledClient,
                "ordinary routed access for direct-routed and transparent-access clients",
            ),
            r(
                "at26.explicit-proxy-report",
                EnrolledClient,
                "explicit-proxy client tested; unavailable service reported",
            ),
            r(
                "at26.restore-vm",
                Appliance,
                "VM health restored and independently verified (timestamp recorded)",
            ),
            api(ApiCheck::WaitForState {
                states: OPERATIONAL,
                within_secs: 120,
            }),
        ],
    ),
    at(
        "AT-27",
        "Restart limit and operator intervention",
        &["VM-005", "FAIL-006", "FAIL-001"],
        AT_27_EXPECTED,
        &[
            r(
                "at27.repeated-termination",
                Appliance,
                "the VM is terminated repeatedly and recovery made to fail",
            ),
            api(ApiCheck::AlarmPresent {
                code_prefix: "restart-limit-reached",
            }),
            r(
                "at27.attempt-count",
                Appliance,
                "no more than three automatic attempts per rolling ten minutes (hypervisor log)",
            ),
            r(
                "at27.no-bypass",
                AnyClient,
                "the selected failure behaviour holds during recovery; no unauthorized bypass",
            ),
        ],
    ),
    at(
        "AT-28",
        "Unattended boot to operational within 180 s",
        &["APP-005", "FAIL-005", "DAT-001"],
        AT_28_EXPECTED,
        &[
            r("at28.reboot-host", Appliance, "Ubuntu is rebooted"),
            r(
                "at28.wait-ready",
                WanServer,
                "waits for Ubuntu readiness (READY=1) and controlled WAN readiness and records both timestamps",
            ),
            api(ApiCheck::WaitForState {
                states: OPERATIONAL,
                within_secs: 180,
            }),
            r(
                "at28.no-login-data-persisted",
                Appliance,
                "no interactive login or elevation occurred; runtime data persisted (hashes)",
            ),
        ],
    ),
    at(
        "AT-29",
        "Update safety and vulnerability gate",
        &[
            "UPD-001", "UPD-002", "UPD-003", "UPD-004", "PRE-004", "REQ-005", "IMG-003",
        ],
        AT_29_EXPECTED,
        &[
            api(ApiCheck::UpdatesCheckedWithin { hours: 24 }),
            r(
                "at29.startup-check",
                Appliance,
                "updates are checked at controller start",
            ),
            r(
                "at29.incompatible-candidate",
                Appliance,
                "an incompatible firmware/plugin candidate is not substituted",
            ),
            r(
                "at29.interrupted-update",
                Appliance,
                "an interrupted update/configuration preserves the prior configuration or reports failed rollback",
            ),
            r(
                "at29.denied-approval",
                Appliance,
                "a denied update approval causes no disruption",
            ),
            r(
                "at29.critical-blocks",
                Appliance,
                "an applicable unresolved critical advisory blocks qualification",
            ),
            api(ApiCheck::AdvisoriesClear),
        ],
    ),
    at(
        "AT-30",
        "Runtime storage loss",
        &["DAT-001", "DAT-002", "FAIL-001", "FAIL-002"],
        AT_30_EXPECTED,
        &[
            r(
                "at30.remove-storage",
                Appliance,
                "runtime storage is unmounted or made unwritable",
            ),
            api(ApiCheck::WaitForState {
                states: &[AppState::Error, AppState::FailClosed, AppState::FailOpen],
                within_secs: 120,
            }),
            r(
                "at30.no-redirect",
                Appliance,
                "no redirection to the OS disk and no destructive reinitialization",
            ),
            r("at30.restore-storage", Appliance, "storage is restored"),
            api(ApiCheck::WaitForState {
                states: OPERATIONAL,
                within_secs: 300,
            }),
        ],
    ),
    at(
        "AT-31",
        "Idempotency and deactivation",
        &["DEV-006", "NET-010", "DAT-004", "UPD-004", "CFG-001"],
        AT_31_EXPECTED,
        &[
            r("at31.repeat-run", Appliance, "./run.sh repeated"),
            r(
                "at31.reapply-config",
                Appliance,
                "unchanged configuration reapplied",
            ),
            r("at31.rebuild", Appliance, "rebuild"),
            r(
                "at31.resource-inventory",
                Appliance,
                "no duplicated VM/network resources; runtime data hashes unchanged",
            ),
            r(
                "at31.deactivate-restore",
                Appliance,
                "deactivation restores the captured network without deleting VM/cache/telemetry",
            ),
        ],
    ),
    TestDef {
        id: "AT-32",
        kind: TestKind::Acceptance,
        title: "Performance protocol TEST-P01..P05",
        requirements: &[
            "PERF-001", "PERF-002", "PERF-003", "TEST-P01", "TEST-P02", "TEST-P03", "TEST-P04",
            "TEST-P05", "QUAL-004",
        ],
        expected: AT_32_EXPECTED,
        steps: &[Step::LoadgenMatrix],
        suites: &[Suite::Acceptance, Suite::Performance],
    },
    TestDef {
        id: "AT-33",
        kind: TestKind::Acceptance,
        title: "24-hour soak and qualification evidence",
        requirements: &["REL-001", "REL-002", "REL-003", "QUAL-003"],
        expected: AT_33_EXPECTED,
        steps: &[Step::Soak],
        suites: &[Suite::Acceptance, Suite::Soak],
    },
    at(
        "AT-34",
        "Inspection CA identity and persistence",
        &["CERT-001", "CERT-002", "DAT-003", "DAT-004"],
        AT_34_EXPECTED,
        &[
            api(ApiCheck::CaIdentityRecorded),
            r(
                "at34.ca-properties",
                Appliance,
                "unique identity, matching key, constraints, approved algorithm, validity and usable origin-specific leaves",
            ),
            r(
                "at34.restarts-reprovision",
                Appliance,
                "application, VM and Ubuntu restarts, reapplied configuration and guest reprovisioning",
            ),
            api(ApiCheck::WaitForState {
                states: OPERATIONAL,
                within_secs: 600,
            }),
            api(ApiCheck::CaFingerprintUnchanged),
            r(
                "at34.export-both-guis",
                Appliance,
                "the public package exported from both GUIs contains no private key",
            ),
            r(
                "at34.missing-key",
                Appliance,
                "a missing/mismatched key is not silently regenerated",
            ),
        ],
    ),
    at(
        "AT-35",
        "PowerShell trust utility on Windows, Ubuntu and macOS",
        &["CERT-003", "CERT-004", "CERT-005", "CERT-006", "QUAL-002"],
        AT_35_EXPECTED,
        &[
            r(
                "at35.windows",
                EnrolledClient,
                "install/status/removal with PowerShell 7 on Windows",
            ),
            r(
                "at35.ubuntu",
                EnrolledClient,
                "install/status/removal with PowerShell 7 on Ubuntu",
            ),
            r(
                "at35.macos",
                EnrolledClient,
                "install/status/removal with PowerShell 7 on macOS",
            ),
            r(
                "at35.negative-cases",
                EnrolledClient,
                "wrong fingerprint, tampered/non-CA/expired certificate, denied consent/elevation, duplicate install",
            ),
            r(
                "at35.probe-and-unchanged-roots",
                EnrolledClient,
                "controlled trust probe and failure reporting; unrelated trust roots unchanged",
            ),
            r(
                "at35.untrusted-package",
                EnrolledClient,
                "an untrusted package is rejected and interception stays disabled",
            ),
        ],
    ),
    at(
        "AT-36",
        "Enrollment to verified interception",
        &[
            "PRX-007",
            "PRX-002",
            "CERT-004",
            "SEC-003",
            "AV-001",
            "CACHE-001",
        ],
        AT_36_EXPECTED,
        &[
            r(
                "at36.pending-direct",
                EnrolledClient,
                "a pending client uses direct HTTPS before enrollment",
            ),
            r(
                "at36.trust-without-enrollment",
                EnrolledClient,
                "trust installation without network enrollment does not enable interception",
            ),
            r(
                "at36.failed-probe",
                EnrolledClient,
                "a failed trust probe does not activate interception",
            ),
            r(
                "at36.approve-verify",
                Appliance,
                "explicit approval and the verification code activate interception",
            ),
            r(
                "at36.interception-verified",
                EnrolledClient,
                "transparent interception with an appliance-CA leaf, payload IDS/IPS, malware scan and an eligible cache hit; explicit proxy works",
            ),
            r(
                "at36.origin-errors-fail",
                EnrolledClient,
                "origin certificate errors still fail",
            ),
        ],
    ),
    at(
        "AT-37",
        "Mixed network: direct client alongside enrolled desktop",
        &["PRX-006", "CERT-006", "NET-007", "SEC-001", "FAIL-002"],
        AT_37_EXPECTED,
        &[
            origin(OriginCheck::Healthy),
            r(
                "at37.direct-protocols",
                DirectClient,
                "IPv4/IPv6 HTTP/HTTPS and supported QUIC with end-to-end origin certificates",
            ),
            r(
                "at37.streaming-downloads",
                DirectClient,
                "continuous media streaming and small/large downloads (one above the scanner limit) with correct content",
            ),
            r(
                "at37.enrolled-concurrent",
                EnrolledClient,
                "the enrolled desktop is inspected at the same time",
            ),
            r(
                "at37.no-proxy-record",
                Appliance,
                "no Squid transaction or cache entry and no asserted payload scan for the direct client; baseline firewall/IDS applies",
            ),
            r(
                "at37.inbound-intervlan-blocked",
                WanServer,
                "unsolicited inbound and unauthorized inter-VLAN traffic blocked",
            ),
            api(ApiCheck::StateIn {
                states: OPERATIONAL,
            }),
        ],
    ),
    at(
        "AT-38",
        "Classification changes, trust failure and de-enrollment",
        &["PRX-003", "PRX-007", "CERT-005", "SEC-005"],
        AT_38_EXPECTED,
        &[
            r(
                "at38.address-change",
                EnrolledClient,
                "IPv4/IPv6 address and VLAN changes are classified correctly with consistent GUI status",
            ),
            r(
                "at38.unknown-client",
                DirectClient,
                "unknown clients are not intercepted",
            ),
            r(
                "at38.trust-failure",
                EnrolledClient,
                "a simulated enrolled trust failure does not bypass mandatory inspection",
            ),
            r("at38.de-enroll", Appliance, "explicit de-enrollment"),
            r(
                "at38.direct-after-de-enroll",
                EnrolledClient,
                "direct routing resumes; no explicit-proxy access; firewall/IDS policy remains",
            ),
            r(
                "at38.remove-anchor",
                EnrolledClient,
                "the exact trust anchor is removed by the script; unrelated trust unchanged",
            ),
        ],
    ),
    at(
        "AT-39",
        "CA rotation, expiry and compromise",
        &["CERT-005", "CERT-002", "FLT-002", "PXY-003", "GUI-001"],
        AT_39_EXPECTED,
        &[
            api(ApiCheck::CaIdentityRecorded),
            r("at39.rotate", Appliance, "authorized CA rotation"),
            r(
                "at39.client-distribution",
                EnrolledClient,
                "client distribution and verification of the new CA",
            ),
            r("at39.retire-prior", Appliance, "prior trust retired"),
            r("at39.expiry-warning", Appliance, "expiry warning raised"),
            r(
                "at39.compromise-response",
                Appliance,
                "simulated compromised-key response; no silent root replacement or unapproved bypass",
            ),
            r(
                "at39.gui-events",
                Appliance,
                "certificate/enrollment events and direct-route coverage in both GUIs; proxy statistics exclude direct traffic",
            ),
        ],
    ),
];
