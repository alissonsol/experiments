//! Requirements: QUAL-001, QUAL-002, QUAL-003, QUAL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4200dc09-6098-47e2-8a71-8db96e9f1258
//!
//! Data model of the qualification registry: test definitions, the suites
//! they belong to and the typed procedure steps the runner executes. The
//! registry itself is static data (see `catalog`); the behaviour of each
//! step lives in `runner`, `api_checks`, `origin`, `remote`, `loadgen` and
//! `soak`.

use serde::Serialize;
use vop_domain::capability::CapabilityId;
use vop_domain::state::AppState;

/// Kind of a registered test.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TestKind {
    /// Spec section 19 acceptance test (AT-xx).
    Acceptance,
    /// Spec section 21 technical feasibility gate (FG-xx).
    Feasibility,
}

/// A runnable suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Suite {
    /// AT-01..AT-39.
    Acceptance,
    /// FG-01..FG-08.
    Feasibility,
    /// AT-32 and FG-07 (TEST-P01..P05 through `vop-loadgen`).
    Performance,
    /// AT-33 (REL-001..003, 24 h soak).
    Soak,
}

impl Suite {
    /// Stable lowercase name.
    pub fn as_str(self) -> &'static str {
        match self {
            Suite::Acceptance => "acceptance",
            Suite::Feasibility => "feasibility",
            Suite::Performance => "performance",
            Suite::Soak => "soak",
        }
    }
}

/// Which kind of endpoint a remote step must run on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EndpointKind {
    /// The Ubuntu appliance host.
    Appliance,
    /// The WAN-side server (DHCP/DHCPv6-PD/PPPoE/static upstream, traffic peer).
    WanServer,
    /// A LAN client that is (or will be) enrolled for inspection.
    EnrolledClient,
    /// An unenrolled or certificate-incompatible LAN client (direct routing).
    DirectClient,
    /// Any LAN client.
    AnyClient,
}

impl EndpointKind {
    /// Human-readable label.
    pub fn label(self) -> &'static str {
        match self {
            EndpointKind::Appliance => "appliance host",
            EndpointKind::WanServer => "WAN-side server",
            EndpointKind::EnrolledClient => "enrolled LAN client",
            EndpointKind::DirectClient => "unenrolled/incompatible LAN client",
            EndpointKind::AnyClient => "LAN client",
        }
    }
}

/// A check performed against the controller API over its Unix socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "check", rename_all = "snake_case")]
pub enum ApiCheck {
    /// `GET /state` answers with a valid `StateSnapshot`.
    StateReadable,
    /// The current state is one of the listed states.
    StateIn {
        /// Accepted states.
        states: &'static [AppState],
    },
    /// Polls `GET /state` until one of `states` is reached within the
    /// deadline (connection errors while polling are tolerated and logged).
    WaitForState {
        /// Accepted states.
        states: &'static [AppState],
        /// Deadline in seconds.
        within_secs: u64,
    },
    /// Every listed capability is enabled and `verified`.
    CapabilitiesVerified {
        /// Capabilities.
        ids: &'static [CapabilityId],
    },
    /// No active (uncleared) critical alarm.
    NoActiveCriticalAlarm,
    /// An active alarm of at least warning severity with a code that starts
    /// with the prefix is present.
    AlarmPresent {
        /// Alarm code prefix.
        code_prefix: &'static str,
    },
    /// `GET /host/prerequisites` reports everything satisfied.
    PrerequisitesSatisfied,
    /// `GET /host/inventory`: KVM available and at least one NIC (QUAL-001).
    HostInventoryRecorded,
    /// `GET /versions`: non-empty inventory, every entry compatible.
    VersionsCompatible,
    /// `GET /advisories`: no unresolved applicable critical (or
    /// unassessable) advisory.
    AdvisoriesClear,
    /// `GET /updates`: last check within `hours`.
    UpdatesCheckedWithin {
        /// Maximum age in hours.
        hours: u64,
    },
    /// `GET /failure`: readable; records the selected policy.
    FailurePolicyRecorded,
    /// `GET /ca`: exactly one active generation with a SHA-256 fingerprint.
    CaIdentityRecorded,
    /// `GET /ca`: the active fingerprint equals the one recorded earlier in
    /// the same test by `CaIdentityRecorded`.
    CaFingerprintUnchanged,
    /// `GET /av/limits`: effective limits verified and equal to configured.
    AvLimitsVerified,
    /// `GET /operations`: readable; records running and failed operations.
    OperationsRecorded,
    /// `GET /attention`: readable; records unacknowledged items.
    AttentionRecorded,
    /// Creates a draft of the applied configuration with the LAN role on the
    /// WAN NIC, validates it, expects a rejection and discards the draft.
    DraftRejectsDuplicateWanLan,
}

impl ApiCheck {
    /// One-line description used in procedure.md.
    pub fn describe(&self) -> String {
        match self {
            ApiCheck::StateReadable => "GET /api/v1/state returns a valid state snapshot".into(),
            ApiCheck::StateIn { states } => {
                format!("GET /api/v1/state: state is one of {}", state_list(states))
            }
            ApiCheck::WaitForState { states, within_secs } => format!(
                "Poll GET /api/v1/state until the state is one of {} within {within_secs} s",
                state_list(states)
            ),
            ApiCheck::CapabilitiesVerified { ids } => format!(
                "GET /api/v1/capabilities: {} enabled and verified",
                ids.iter().map(|c| c.as_str()).collect::<Vec<_>>().join(", ")
            ),
            ApiCheck::NoActiveCriticalAlarm => "GET /api/v1/alarms: no active critical alarm".into(),
            ApiCheck::AlarmPresent { code_prefix } => format!(
                "GET /api/v1/alarms: an active warning/critical alarm with code `{code_prefix}*` is shown"
            ),
            ApiCheck::PrerequisitesSatisfied => {
                "GET /api/v1/host/prerequisites: every prerequisite satisfied".into()
            }
            ApiCheck::HostInventoryRecorded => {
                "GET /api/v1/host/inventory: record hardware inventory (KVM present, NICs listed)".into()
            }
            ApiCheck::VersionsCompatible => {
                "GET /api/v1/versions: record component versions; every entry is compatible".into()
            }
            ApiCheck::AdvisoriesClear => {
                "GET /api/v1/advisories: no unresolved applicable or unassessed critical advisory".into()
            }
            ApiCheck::UpdatesCheckedWithin { hours } => {
                format!("GET /api/v1/updates: last update check within {hours} h")
            }
            ApiCheck::FailurePolicyRecorded => "GET /api/v1/failure: record the selected failure policy".into(),
            ApiCheck::CaIdentityRecorded => {
                "GET /api/v1/ca: exactly one active CA generation; record its SHA-256 fingerprint".into()
            }
            ApiCheck::CaFingerprintUnchanged => {
                "GET /api/v1/ca: the active CA fingerprint equals the one recorded earlier in this test".into()
            }
            ApiCheck::AvLimitsVerified => {
                "GET /api/v1/av/limits: effective scanner limits verified and equal to configured".into()
            }
            ApiCheck::OperationsRecorded => "GET /api/v1/operations: record operations".into(),
            ApiCheck::AttentionRecorded => "GET /api/v1/attention: record unacknowledged attention items".into(),
            ApiCheck::DraftRejectsDuplicateWanLan => {
                "Create a draft assigning the WAN NIC to the LAN role, validate it (must be rejected), discard it"
                    .into()
            }
        }
    }
}

fn state_list(states: &[AppState]) -> String {
    states
        .iter()
        .map(|s| {
            serde_json::to_value(s)
                .ok()
                .and_then(|v| v.as_str().map(str::to_owned))
                .unwrap_or_else(|| format!("{s:?}"))
        })
        .collect::<Vec<_>>()
        .join("|")
}

/// A check performed against the WAN-side `vop-origin` fixture server.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "check", rename_all = "snake_case")]
pub enum OriginCheck {
    /// `/healthz` answers on the public and administrative listeners.
    Healthy,
    /// Downloads `/obj/{size}/{seed}` directly and compares its SHA-256
    /// with `/hash/{size}/{seed}` (fixture integrity, QUAL-002/003).
    ObjectIntegrity {
        /// Object size in bytes.
        size: u64,
        /// Object seed.
        seed: &'static str,
    },
    /// Records the origin log position (`/admin/stats` `last_id`) as a mark.
    Mark {
        /// Mark name.
        name: &'static str,
    },
    /// Since the mark, the number of completed origin requests under the
    /// path prefix that sent a body lies within `min..=max`.
    BodyRequestsSince {
        /// Mark name.
        mark: &'static str,
        /// Path prefix.
        path_prefix: &'static str,
        /// Minimum count.
        min: u64,
        /// Maximum count.
        max: u64,
    },
}

impl OriginCheck {
    /// One-line description used in procedure.md.
    pub fn describe(&self) -> String {
        match self {
            OriginCheck::Healthy => {
                "Origin: /healthz answers on the public and admin listeners".into()
            }
            OriginCheck::ObjectIntegrity { size, seed } => format!(
                "Origin: download /obj/{size}/{seed} directly and compare SHA-256 with /hash/{size}/{seed}"
            ),
            OriginCheck::Mark { name } => format!("Origin: record log position as mark `{name}`"),
            OriginCheck::BodyRequestsSince {
                mark,
                path_prefix,
                min,
                max,
            } => format!(
                "Origin: since mark `{mark}`, completed body-carrying requests under `{path_prefix}` are within {min}..={max}"
            ),
        }
    }
}

/// One step of a procedure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Step {
    /// Controller API check over the Unix socket.
    Api(ApiCheck),
    /// `vop-origin` check.
    Origin(OriginCheck),
    /// A lab action declared in the environment file, executed with a fixed
    /// argv on an endpoint (over SSH, or locally on the appliance when no SSH
    /// descriptor is given). Exit 0 = pass, 4 = blocked, 255 (SSH failure) =
    /// blocked, anything else = fail.
    Remote {
        /// Action id the environment must define.
        action: &'static str,
        /// Endpoint kind the action must target.
        endpoint: EndpointKind,
        /// What the action demonstrates.
        purpose: &'static str,
    },
    /// An appliance lab action that lists the installed guest package
    /// versions independently of the controller (`<name> <version>` per
    /// line on stdout); the harness compares them with `GET /versions`.
    PackageInventory {
        /// Action id the environment must define (on the appliance).
        action: &'static str,
    },
    /// TEST-P05 matrix verdict computed by `vop-loadgen matrix`.
    LoadgenMatrix,
    /// The 24 h soak (REL-001..003) driven by `tests/soak/mix.toml`.
    Soak,
}

impl Step {
    /// One-line description used in procedure.md.
    pub fn describe(&self) -> String {
        match self {
            Step::Api(c) => c.describe(),
            Step::Origin(c) => c.describe(),
            Step::Remote { action, endpoint, purpose } => {
                format!("Lab action `{action}` on the {}: {purpose}", endpoint.label())
            }
            Step::PackageInventory { action } => format!(
                "Lab action `{action}` on the appliance host: list the installed guest package versions (OPNsense, os-squid, Suricata, ClamAV, c-icap) independently of the controller and compare them with GET /versions; any mismatch fails"
            ),
            Step::LoadgenMatrix => {
                "Run `vop-loadgen matrix` over the recorded TEST-P01..P04 trials; every trial must pass (TEST-P05)"
                    .into()
            }
            Step::Soak => "Run the 24 h mixed-traffic soak defined by tests/soak/mix.toml (REL-001..003)".into(),
        }
    }
}

/// A registered acceptance test or feasibility gate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TestDef {
    /// `AT-xx` or `FG-xx`.
    pub id: &'static str,
    /// Kind.
    pub kind: TestKind,
    /// Short title.
    pub title: &'static str,
    /// Requirement ids covered (spec identifiers).
    pub requirements: &'static [&'static str],
    /// Mandatory expected result, verbatim from the specification.
    pub expected: &'static str,
    /// Executable procedure.
    pub steps: &'static [Step],
    /// Suites that include this test.
    pub suites: &'static [Suite],
}

impl TestDef {
    /// Numbered procedure lines.
    pub fn procedure(&self) -> Vec<String> {
        self.steps
            .iter()
            .enumerate()
            .map(|(i, s)| format!("{}. {}", i + 1, s.describe()))
            .collect()
    }

    /// Remote action ids used by this test.
    pub fn actions(&self) -> Vec<&'static str> {
        self.steps
            .iter()
            .filter_map(|s| match s {
                Step::Remote { action, .. } | Step::PackageInventory { action } => Some(*action),
                _ => None,
            })
            .collect()
    }

    /// True if the test is in the suite.
    pub fn in_suite(&self, suite: Suite) -> bool {
        self.suites.contains(&suite)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn descriptions_cover_every_variant() {
        let steps = [
            Step::Api(ApiCheck::StateReadable),
            Step::Api(ApiCheck::StateIn {
                states: &[AppState::Operational, AppState::FailOpen],
            }),
            Step::Api(ApiCheck::WaitForState {
                states: &[AppState::Operational],
                within_secs: 180,
            }),
            Step::Api(ApiCheck::CapabilitiesVerified {
                ids: &[CapabilityId::Proxy, CapabilityId::Cache],
            }),
            Step::Api(ApiCheck::NoActiveCriticalAlarm),
            Step::Api(ApiCheck::AlarmPresent { code_prefix: "vm." }),
            Step::Api(ApiCheck::PrerequisitesSatisfied),
            Step::Api(ApiCheck::HostInventoryRecorded),
            Step::Api(ApiCheck::VersionsCompatible),
            Step::Api(ApiCheck::AdvisoriesClear),
            Step::Api(ApiCheck::UpdatesCheckedWithin { hours: 24 }),
            Step::Api(ApiCheck::FailurePolicyRecorded),
            Step::Api(ApiCheck::CaIdentityRecorded),
            Step::Api(ApiCheck::CaFingerprintUnchanged),
            Step::Api(ApiCheck::AvLimitsVerified),
            Step::Api(ApiCheck::OperationsRecorded),
            Step::Api(ApiCheck::AttentionRecorded),
            Step::Api(ApiCheck::DraftRejectsDuplicateWanLan),
            Step::Origin(OriginCheck::Healthy),
            Step::Origin(OriginCheck::ObjectIntegrity { size: 1, seed: "a" }),
            Step::Origin(OriginCheck::Mark { name: "m" }),
            Step::Origin(OriginCheck::BodyRequestsSince {
                mark: "m",
                path_prefix: "/obj/",
                min: 1,
                max: 1,
            }),
            Step::Remote {
                action: "at01.x",
                endpoint: EndpointKind::Appliance,
                purpose: "p",
            },
            Step::PackageInventory {
                action: "fg03.package-inventory",
            },
            Step::LoadgenMatrix,
            Step::Soak,
        ];
        for s in steps {
            assert!(!s.describe().is_empty());
        }
        assert!(
            Step::Api(ApiCheck::StateIn {
                states: &[AppState::FailOpen]
            })
            .describe()
            .contains("fail_open")
        );
        for k in [
            EndpointKind::Appliance,
            EndpointKind::WanServer,
            EndpointKind::EnrolledClient,
            EndpointKind::DirectClient,
            EndpointKind::AnyClient,
        ] {
            assert!(!k.label().is_empty());
        }
        for s in [
            Suite::Acceptance,
            Suite::Feasibility,
            Suite::Performance,
            Suite::Soak,
        ] {
            assert!(!s.as_str().is_empty());
        }
    }

    #[test]
    fn procedure_and_actions() {
        const STEPS: &[Step] = &[
            Step::Api(ApiCheck::StateReadable),
            Step::Remote {
                action: "at99.a",
                endpoint: EndpointKind::AnyClient,
                purpose: "x",
            },
        ];
        let t = TestDef {
            id: "AT-99",
            kind: TestKind::Acceptance,
            title: "t",
            requirements: &["QUAL-003"],
            expected: "e",
            steps: STEPS,
            suites: &[Suite::Acceptance],
        };
        assert_eq!(t.procedure().len(), 2);
        assert!(t.procedure()[1].starts_with("2. Lab action `at99.a`"));
        assert_eq!(t.actions(), vec!["at99.a"]);
        assert!(t.in_suite(Suite::Acceptance));
        assert!(!t.in_suite(Suite::Soak));
    }
}
