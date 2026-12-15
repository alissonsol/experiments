//! Requirements: QUAL-001, QUAL-002, QUAL-003, PRE-004, PRE-005, REQ-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425905fd-89f2-4c39-af33-b2a0a498eac0
//!
//! FG-01..FG-08 (spec section 21, design section 25) as data. A gate passes
//! only when every step passes. FG-03 combines the controller's version,
//! advisory and capability reports with an independent guest package
//! inventory (`fg03.package-inventory`), so it never passes on the
//! controller's report about itself alone (QUAL-003).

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

const FEAS: &[Suite] = &[Suite::Feasibility];

const fn fg(
    id: &'static str,
    title: &'static str,
    requirements: &'static [&'static str],
    expected: &'static str,
    steps: &'static [Step],
) -> TestDef {
    TestDef {
        id,
        kind: TestKind::Feasibility,
        title,
        requirements,
        expected,
        steps,
        suites: FEAS,
    }
}

/// FG-01..FG-08 in order.
pub(super) const GATES: [TestDef; 8] = [
    fg(
        "FG-01",
        "Actual hardware, links, storage and VM operation",
        &[
            "DEV-001", "APP-001", "VM-001", "VM-004", "QUAL-001", "QUAL-002",
        ],
        FG_01_EXPECTED,
        &[
            api(ApiCheck::HostInventoryRecorded),
            api(ApiCheck::CapabilitiesVerified {
                ids: &[
                    Cap::RuntimeStorage,
                    Cap::Hypervisor,
                    Cap::Vm,
                    Cap::GuestAgent,
                ],
            }),
            Step::Origin(OriginCheck::Healthy),
            Step::Origin(OriginCheck::ObjectIntegrity {
                size: 33_554_432,
                seed: "fg01-capacity",
            }),
            r(
                "fg01.link-capacity",
                WanServer,
                "endpoint and link capacity exceed the 1 Gbps payload target without the appliance",
            ),
            r(
                "fg01.vm-operation",
                Appliance,
                "VM allocations match the configuration and the VM operates correctly",
            ),
        ],
    ),
    fg(
        "FG-02",
        "Routed services, dual stack, WAN modes, VLANs, management",
        &[
            "NET-001", "NET-003", "NET-004", "NET-005", "NET-006", "NET-007", "NET-008", "NET-009",
        ],
        FG_02_EXPECTED,
        &[
            api(ApiCheck::CapabilitiesVerified {
                ids: &[
                    Cap::Routing4,
                    Cap::Routing6,
                    Cap::Nat4,
                    Cap::Dhcp4,
                    Cap::Dhcp6Ra,
                    Cap::Dns,
                    Cap::Firewall,
                    Cap::Vlan,
                    Cap::Wan,
                    Cap::Management,
                ],
            }),
            r(
                "fg02.wan-modes",
                WanServer,
                "every supported WAN mode demonstrated",
            ),
            r(
                "fg02.vlan-isolation",
                AnyClient,
                "dual-stack routed services and VLAN isolation",
            ),
            r(
                "fg02.local-management",
                Appliance,
                "management only over the isolated local network",
            ),
        ],
    ),
    fg(
        "FG-03",
        "Security-compatible component combination",
        &["PRE-004", "PRE-005", "REQ-005", "UPD-003"],
        FG_03_EXPECTED,
        &[
            api(ApiCheck::VersionsCompatible),
            Step::PackageInventory {
                action: "fg03.package-inventory",
            },
            api(ApiCheck::AdvisoriesClear),
            api(ApiCheck::CapabilitiesVerified {
                ids: &[
                    Cap::Proxy,
                    Cap::TlsInspection,
                    Cap::IdsNetwork,
                    Cap::IdsPayload,
                    Cap::Icap,
                    Cap::Antivirus,
                    Cap::Cache,
                ],
            }),
        ],
    ),
    fg(
        "FG-04",
        "TLS inspection, client trust, non-proxied devices, payload IDS, streaming AV",
        &[
            "PRX-002", "PRX-004", "PRX-005", "PRX-006", "CERT-003", "CERT-004", "SEC-003", "AV-003",
        ],
        FG_04_EXPECTED,
        &[
            api(ApiCheck::CapabilitiesVerified {
                ids: &[
                    Cap::TlsInspection,
                    Cap::Proxy,
                    Cap::IdsPayload,
                    Cap::Icap,
                    Cap::Antivirus,
                ],
            }),
            r(
                "fg04.dual-stack-interception",
                EnrolledClient,
                "transparent and explicit inspection over IPv4 and IPv6 with verified origin certificates",
            ),
            r(
                "fg04.powershell-trust",
                EnrolledClient,
                "PowerShell client trust installation and verification",
            ),
            r(
                "fg04.non-proxied",
                DirectClient,
                "default non-proxied device operation",
            ),
            r("fg04.exclusions", EnrolledClient, "exclusions honoured"),
            r(
                "fg04.payload-ids",
                EnrolledClient,
                "decrypted-payload Suricata IDS and IPS",
            ),
            r(
                "fg04.streaming-av",
                EnrolledClient,
                "streaming malware inspection",
            ),
        ],
    ),
    fg(
        "FG-05",
        "Verified cache residency, ceiling, quarantine and LRU",
        &[
            "CACHE-002",
            "CACHE-004",
            "CACHE-005",
            "CACHE-006",
            "CACHE-007",
            "CACHE-008",
            "AV-005",
            "PXY-001",
        ],
        FG_05_EXPECTED,
        &[
            api(ApiCheck::CapabilitiesVerified { ids: &[Cap::Cache] }),
            r(
                "fg05.residency",
                Appliance,
                "verified actual cache residency",
            ),
            r(
                "fg05.ceiling-32gib",
                EnrolledClient,
                "the 32 GiB default ceiling",
            ),
            r(
                "fg05.quarantine-reinspection",
                Appliance,
                "quarantine and reinspection",
            ),
            r(
                "fg05.reuse-ranges",
                EnrolledClient,
                "standards-correct reuse and ranges",
            ),
            r(
                "fg05.persistent-lru",
                Appliance,
                "persistent LRU across restarts",
            ),
            r("fg05.storage-control", Appliance, "safe storage control"),
        ],
    ),
    fg(
        "FG-06",
        "Routed fail-open/closed within deadlines",
        &[
            "FAIL-001", "FAIL-002", "FAIL-003", "FAIL-004", "FAIL-005", "FAIL-006",
        ],
        FG_06_EXPECTED,
        &[
            api(ApiCheck::FailurePolicyRecorded),
            api(ApiCheck::CapabilitiesVerified {
                ids: &[Cap::Fallback],
            }),
            r(
                "fg06.fail-closed",
                Appliance,
                "fail-closed: no forwarding without enforcement",
            ),
            r(
                "fg06.fail-open-deadline",
                AnyClient,
                "fail-open essential gateway services within 60 s; recovery within 120 s",
            ),
            r(
                "fg06.no-bypass",
                WanServer,
                "no unintended bypass observed upstream",
            ),
            api(ApiCheck::WaitForState {
                states: &[AppState::Operational],
                within_secs: 300,
            }),
        ],
    ),
    TestDef {
        id: "FG-07",
        kind: TestKind::Feasibility,
        title: "1 Gbps payload profiles with security services",
        requirements: &[
            "PERF-001", "PERF-002", "PERF-003", "TEST-P01", "TEST-P02", "TEST-P03", "TEST-P04",
            "TEST-P05",
        ],
        expected: FG_07_EXPECTED,
        steps: &[
            api(ApiCheck::CapabilitiesVerified {
                ids: &[
                    Cap::IdsNetwork,
                    Cap::IdsPayload,
                    Cap::Antivirus,
                    Cap::Proxy,
                    Cap::Cache,
                ],
            }),
            Step::LoadgenMatrix,
        ],
        suites: &[Suite::Feasibility, Suite::Performance],
    },
    fg(
        "FG-08",
        "Provisioning, updates, GUI parity, recovery and telemetry",
        &[
            "PRE-003", "UPD-001", "UPD-003", "GUI-001", "GUI-002", "FAIL-006", "LOG-001",
            "LOG-003", "MON-001",
        ],
        FG_08_EXPECTED,
        &[
            api(ApiCheck::StateIn {
                states: &[AppState::Operational],
            }),
            api(ApiCheck::CapabilitiesVerified {
                ids: &[Cap::Telemetry, Cap::Updates, Cap::Gui],
            }),
            api(ApiCheck::UpdatesCheckedWithin { hours: 24 }),
            r(
                "fg08.unattended-provisioning",
                Appliance,
                "unattended supported provisioning",
            ),
            r(
                "fg08.compatible-update",
                Appliance,
                "a compatible update applied with approval",
            ),
            r("fg08.gui-parity", Appliance, "dual local GUI parity"),
            r(
                "fg08.recovery",
                Appliance,
                "recovery after an injected failure",
            ),
            r("fg08.telemetry", Appliance, "required telemetry collected"),
        ],
    ),
];
