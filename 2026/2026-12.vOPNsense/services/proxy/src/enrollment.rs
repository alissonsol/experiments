//! Requirements: PRX-003, PRX-007, PRX-008, CERT-004, CERT-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42366f75-31d0-482f-aa4f-1de6158df339
//!
//! Enrollment workflow (design 15.4):
//!
//! ```text
//! pending ──authorize──► authorized_unverified ──probe verified──► active
//! active ──trust failure──► active + trust_failed (still intercepted; alarm)
//! active ──de-enroll(reason)──► direct   (states killed for its addresses)
//! any    ──disable──► disabled           (direct-routed; explicit proxy denied)
//! ```
//!
//! [`transition`] is a pure state machine returning the updated client and
//! the side effects to perform ([`EnrollmentAction`]); [`DeEnrollPlan`]
//! lists the Squid session and pf state kills; [`TrustFailureDetector`]
//! turns Squid `cache.log` / access-log lines into PRX-007 trust failures
//! (3 TLS accept failures in 5 min).

use crate::error::ProxyError;
use crate::squid_conf::VopAccessLine;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, SocketAddr};
use vop_domain::UtcTimestamp;
use vop_domain::alarm::{Alarm, AlarmSeverity};
use vop_domain::config::EnrollmentCfg;
use vop_domain::enrollment::{Client, ClientStatus, DirectReason, ProbeResult, trust_failed};
use vop_domain::ids::ClientId;
use vop_domain::security::Component;

/// Note shown on de-enrollment (PRX-007): network de-enrollment does not
/// remove the client's trust anchor.
pub const TRUST_ANCHOR_NOTE: &str = "the client's local trust anchor is not removed by this; run the script with -Action Remove on the client";
/// Corrective steps for a trust failure (design 15.3).
pub const TRUST_FAILURE_REMEDIATION: &str =
    "re-run Install-vOPNsenseCA.ps1 -Action Verify on the client, or de-enroll it";

/// Operator or system event driving the state machine.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnrollmentEvent {
    /// Operator authorizes the device/binding (or re-enrolls a direct or
    /// disabled client).
    Authorize,
    /// The operator-typed code matched a completed probe.
    ProbeVerified {
        /// CA generation used by the probe.
        ca_generation: u32,
        /// CA fingerprint used by the probe.
        ca_fp: String,
    },
    /// The probe failed (wrong code or expired).
    ProbeFailed {
        /// Result.
        result: ProbeResult,
    },
    /// The trust-failure detector crossed its threshold.
    TrustFailure,
    /// Operator de-enrolls the client to direct routing.
    DeEnroll {
        /// Reason (opted out, incompatible or configured).
        reason: DirectReason,
    },
    /// Operator disables the client.
    Disable {
        /// Optional reason.
        reason: Option<DirectReason>,
    },
}

impl EnrollmentEvent {
    fn name(&self) -> &'static str {
        match self {
            EnrollmentEvent::Authorize => "authorize",
            EnrollmentEvent::ProbeVerified { .. } => "probe_verified",
            EnrollmentEvent::ProbeFailed { .. } => "probe_failed",
            EnrollmentEvent::TrustFailure => "trust_failure",
            EnrollmentEvent::DeEnroll { .. } => "de_enroll",
            EnrollmentEvent::Disable { .. } => "disable",
        }
    }
}

/// Side effect requested by a transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum EnrollmentAction {
    /// Recompute and push `vop_enrolled4/6`.
    RefreshTables,
    /// Remove the client's addresses from `vop_probe_clients`.
    DisarmProbe,
    /// Kill Squid sessions and pf states of the client's addresses
    /// ([`DeEnrollPlan`]).
    KillSessions,
    /// Raise an alarm.
    RaiseAlarm {
        /// Alarm.
        alarm: Alarm,
    },
    /// Show a note to the operator.
    Note {
        /// Text.
        text: String,
    },
}

/// Result of a transition.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Transition {
    /// Updated client.
    pub client: Client,
    /// Side effects, in order.
    pub actions: Vec<EnrollmentAction>,
}

fn status_name(s: ClientStatus) -> String {
    format!("{s:?}")
}

/// Applies an event to a client at `now`.
pub fn transition(
    client: &Client,
    event: &EnrollmentEvent,
    now: UtcTimestamp,
) -> Result<Transition, ProxyError> {
    let deny = || {
        Err(ProxyError::InvalidTransition {
            from: status_name(client.status),
            event: event.name().to_owned(),
        })
    };
    let was_intercepted = client.is_table_eligible();
    let mut c = client.clone();
    c.updated_at = now;
    let mut actions = Vec::new();
    match event {
        EnrollmentEvent::Authorize => match client.status {
            ClientStatus::Pending | ClientStatus::Direct | ClientStatus::Disabled => {
                c.status = ClientStatus::AuthorizedUnverified;
                c.reason = None;
                c.last_probe_result = None;
                c.trust_failed = false;
            }
            _ => return deny(),
        },
        EnrollmentEvent::ProbeVerified {
            ca_generation,
            ca_fp,
        } => match client.status {
            ClientStatus::AuthorizedUnverified | ClientStatus::Active => {
                let fp = vop_domain::enrollment::normalize_fingerprint(ca_fp).ok_or(
                    ProxyError::InvalidValue {
                        field: "ca_fp",
                        reason: "not a SHA-256 fingerprint".into(),
                    },
                )?;
                c.status = ClientStatus::Active;
                c.reason = None;
                c.ca_generation = Some(*ca_generation);
                c.ca_fp_sha256 = Some(fp);
                c.last_probe_at = Some(now);
                c.last_probe_result = Some(ProbeResult::Verified);
                c.trust_failed = false;
                actions.push(EnrollmentAction::DisarmProbe);
                actions.push(EnrollmentAction::RefreshTables);
            }
            _ => return deny(),
        },
        EnrollmentEvent::ProbeFailed { result } => match client.status {
            ClientStatus::AuthorizedUnverified => {
                if *result == ProbeResult::Verified {
                    return deny();
                }
                c.last_probe_at = Some(now);
                c.last_probe_result = Some(*result);
                actions.push(EnrollmentAction::DisarmProbe);
            }
            _ => return deny(),
        },
        EnrollmentEvent::TrustFailure => {
            if !was_intercepted {
                return deny();
            }
            if !client.trust_failed {
                c.trust_failed = true;
                let mut a = Alarm::raise(
                    "client-trust-failed",
                    AlarmSeverity::Warning,
                    Component::Enrollment,
                    format!(
                        "enrolled client {} repeatedly failed TLS trust; its connections fail (it stays intercepted)",
                        client.display_name
                    ),
                    now,
                );
                a.remediation = Some(TRUST_FAILURE_REMEDIATION.to_owned());
                actions.push(EnrollmentAction::RaiseAlarm { alarm: a });
            }
        }
        EnrollmentEvent::DeEnroll { reason } => {
            if !matches!(
                reason,
                DirectReason::OptedOut
                    | DirectReason::Incompatible
                    | DirectReason::Configured { .. }
            ) {
                return Err(ProxyError::InvalidValue {
                    field: "reason",
                    reason: "de-enrollment reason must be opted out, incompatible or configured"
                        .into(),
                });
            }
            match client.status {
                ClientStatus::Pending
                | ClientStatus::AuthorizedUnverified
                | ClientStatus::Active => {
                    c.status = ClientStatus::Direct;
                    c.reason = Some(reason.clone());
                    c.trust_failed = false;
                    push_teardown(&mut actions, was_intercepted, client.status);
                }
                _ => return deny(),
            }
        }
        EnrollmentEvent::Disable { reason } => {
            if client.status == ClientStatus::Disabled {
                return deny();
            }
            c.status = ClientStatus::Disabled;
            c.reason = reason.clone();
            c.trust_failed = false;
            push_teardown(&mut actions, was_intercepted, client.status);
        }
    }
    Ok(Transition { client: c, actions })
}

fn push_teardown(actions: &mut Vec<EnrollmentAction>, was_intercepted: bool, from: ClientStatus) {
    if from == ClientStatus::AuthorizedUnverified {
        actions.push(EnrollmentAction::DisarmProbe);
    }
    if was_intercepted {
        actions.push(EnrollmentAction::RefreshTables);
        actions.push(EnrollmentAction::KillSessions);
    }
    actions.push(EnrollmentAction::Note {
        text: TRUST_ANCHOR_NOTE.to_owned(),
    });
}

/// A fixed-argv command run in the guest by `vop-guestd`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestCommand {
    /// Program (absolute path).
    pub program: String,
    /// Arguments (never interpreted by a shell).
    pub args: Vec<String>,
}

/// `curl` binary in the guest: the cache manager client (Squid 7 on
/// OPNsense 26.7 ships no `squidclient`; the same path as
/// `vop_cache::admin::CURL`).
pub const CURL: &str = "/usr/local/bin/curl";
/// `pfctl` binary in the guest.
pub const PFCTL: &str = "/sbin/pfctl";

/// `curl -sS -i --noproxy * --max-time 30
/// http://127.0.0.1:3127/squid-internal-mgr/active_requests`, against the
/// loopback manager port of the include ([`crate::squid_conf::MANAGER_PORT`]).
/// The output starts with the HTTP status line and headers; only its
/// `remote:` lines are used ([`parse_active_requests`]).
pub fn active_requests_command() -> GuestCommand {
    GuestCommand {
        program: CURL.into(),
        args: vec![
            "-sS".into(),
            "-i".into(),
            "--noproxy".into(),
            "*".into(),
            "--max-time".into(),
            "30".into(),
            format!(
                "http://127.0.0.1:{}/squid-internal-mgr/active_requests",
                crate::squid_conf::MANAGER_PORT
            ),
        ],
    }
}

/// `pfctl -k <addr>`: kills every state sourced from `addr`, including the
/// rdr states towards Squid. The address is typed, so no injection.
pub fn pf_kill_command(addr: IpAddr) -> GuestCommand {
    GuestCommand {
        program: PFCTL.into(),
        args: vec!["-k".into(), addr.to_string()],
    }
}

/// Client endpoints of the active Squid requests (`remote:` lines of
/// `mgr:active_requests`).
pub fn parse_active_requests(output: &str) -> Vec<SocketAddr> {
    output
        .lines()
        .filter_map(|l| l.trim().strip_prefix("remote:"))
        .filter_map(|r| r.trim().parse::<SocketAddr>().ok())
        .collect()
}

/// Session/state teardown for addresses leaving interception (PRX-007).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeEnrollPlan {
    /// Addresses whose states are killed.
    pub addresses: Vec<IpAddr>,
    /// Active Squid sessions from those addresses (informational).
    pub squid_sessions: Vec<SocketAddr>,
    /// Commands to run in the guest, in order.
    pub commands: Vec<GuestCommand>,
    /// Note for the operator.
    pub note: String,
}

impl DeEnrollPlan {
    /// Builds the plan from the client's addresses and the
    /// `mgr:active_requests` output (may be empty if Squid is down).
    pub fn new(addresses: &[IpAddr], active_requests: &str) -> DeEnrollPlan {
        let set: BTreeSet<IpAddr> = addresses
            .iter()
            .copied()
            .filter(|a| !a.is_unspecified() && !a.is_loopback() && !a.is_multicast())
            .collect();
        let squid_sessions = parse_active_requests(active_requests)
            .into_iter()
            .filter(|s| set.contains(&s.ip()))
            .collect();
        DeEnrollPlan {
            commands: set.iter().map(|a| pf_kill_command(*a)).collect(),
            addresses: set.into_iter().collect(),
            squid_sessions,
            note: TRUST_ANCHOR_NOTE.to_owned(),
        }
    }
}

/// A trust failure extracted from a Squid log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustFailureObservation {
    /// Client address.
    pub client: IpAddr,
    /// When.
    pub at: UtcTimestamp,
}

/// Parses a `logformat vop` access-log line with `ERR_SECURE_ACCEPT_FAIL`.
pub fn parse_access_trust_failure(line: &str) -> Option<TrustFailureObservation> {
    let l = VopAccessLine::parse(line)?;
    l.is_tls_accept_failure()
        .then_some(TrustFailureObservation {
            client: l.client,
            at: UtcTimestamp(l.ts_ms),
        })
}

/// Parses a Squid `cache.log` line reporting a client-side TLS accept
/// failure (`SSL_accept`, `unknown ca`, `failure while accepting a TLS
/// connection`) with a `remote=<ip>:<port>` client endpoint. The line
/// timestamp (`YYYY/MM/DD HH:MM:SS`, guest UTC) is used when present,
/// otherwise `observed_at`.
pub fn parse_cache_log_trust_failure(
    line: &str,
    observed_at: UtcTimestamp,
) -> Option<TrustFailureObservation> {
    let lower = line.to_ascii_lowercase();
    let is_failure = lower.contains("ssl_accept")
        || lower.contains("unknown ca")
        || lower.contains("failure while accepting a tls connection")
        || lower.contains("err_secure_accept_fail");
    if !is_failure {
        return None;
    }
    let remote = line
        .split_whitespace()
        .find_map(|t| t.strip_prefix("remote="))?;
    let client = remote
        .parse::<SocketAddr>()
        .map(|s| s.ip())
        .or_else(|_| remote.parse::<IpAddr>())
        .ok()?;
    let at = parse_cache_log_time(line).unwrap_or(observed_at);
    Some(TrustFailureObservation { client, at })
}

fn parse_cache_log_time(line: &str) -> Option<UtcTimestamp> {
    let fmt = time::macros::format_description!("[year]/[month]/[day] [hour]:[minute]:[second]");
    let head = line.get(..19)?;
    let dt = time::PrimitiveDateTime::parse(head, &fmt).ok()?;
    Some(UtcTimestamp::from_datetime(dt.assume_utc()))
}

/// Counts trust failures per enrolled client and reports each client once
/// when it crosses the threshold (PRX-007, design 15.3).
#[derive(Debug, Clone, Default)]
pub struct TrustFailureDetector {
    failures: BTreeMap<ClientId, Vec<UtcTimestamp>>,
    reported: BTreeSet<ClientId>,
}

impl TrustFailureDetector {
    /// Empty detector.
    pub fn new() -> TrustFailureDetector {
        TrustFailureDetector::default()
    }

    /// Records a failure. `owners` maps intercepted addresses to clients
    /// (`TableMembership::owners`); failures from other addresses are
    /// ignored (they are not enrolled). Returns the client when it newly
    /// crosses the threshold, so the caller applies
    /// [`EnrollmentEvent::TrustFailure`].
    pub fn record(
        &mut self,
        obs: TrustFailureObservation,
        owners: &BTreeMap<IpAddr, ClientId>,
        cfg: &EnrollmentCfg,
    ) -> Option<ClientId> {
        let id = *owners.get(&obs.client)?;
        let window = i64::from(cfg.trust_fail_window_secs) * 1000;
        let list = self.failures.entry(id).or_default();
        list.push(obs.at);
        let latest = list.iter().copied().max().unwrap_or(obs.at);
        list.retain(|t| latest.millis_since(*t) <= window);
        if trust_failed(list, latest, cfg.trust_fail_threshold, window) && self.reported.insert(id)
        {
            return Some(id);
        }
        None
    }

    /// Clears the state of a client (after re-verification or de-enrollment).
    pub fn reset(&mut self, id: ClientId) {
        self.failures.remove(&id);
        self.reported.remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::classification::tests::{MIN, client};

    const FP: &str = "ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab:ab";

    fn verified() -> EnrollmentEvent {
        EnrollmentEvent::ProbeVerified {
            ca_generation: 2,
            ca_fp: FP.into(),
        }
    }

    #[test]
    fn happy_path() {
        let p = client(ClientStatus::Pending, None);
        let t = transition(&p, &EnrollmentEvent::Authorize, UtcTimestamp(5)).expect("auth");
        assert_eq!(t.client.status, ClientStatus::AuthorizedUnverified);
        assert!(
            !t.client.is_table_eligible(),
            "authorization alone never intercepts"
        );
        assert!(t.actions.is_empty());
        let t = transition(&t.client, &verified(), UtcTimestamp(9)).expect("verify");
        assert_eq!(t.client.status, ClientStatus::Active);
        assert!(t.client.is_table_eligible());
        assert_eq!(
            t.client.ca_fp_sha256.as_deref(),
            Some("ab".repeat(32).as_str())
        );
        assert_eq!(t.client.ca_generation, Some(2));
        assert_eq!(t.client.last_probe_at, Some(UtcTimestamp(9)));
        assert_eq!(
            t.actions,
            vec![
                EnrollmentAction::DisarmProbe,
                EnrollmentAction::RefreshTables
            ]
        );
        let bad = EnrollmentEvent::ProbeVerified {
            ca_generation: 2,
            ca_fp: "x".into(),
        };
        let au = transition(&p, &EnrollmentEvent::Authorize, UtcTimestamp(5))
            .expect("a")
            .client;
        assert!(matches!(
            transition(&au, &bad, UtcTimestamp(1)),
            Err(ProxyError::InvalidValue { .. })
        ));
    }

    #[test]
    fn probe_failure_and_invalid_transitions() {
        let au = client(ClientStatus::AuthorizedUnverified, None);
        let t = transition(
            &au,
            &EnrollmentEvent::ProbeFailed {
                result: ProbeResult::CodeMismatch,
            },
            UtcTimestamp(3),
        )
        .expect("f");
        assert_eq!(t.client.status, ClientStatus::AuthorizedUnverified);
        assert_eq!(t.client.last_probe_result, Some(ProbeResult::CodeMismatch));
        assert!(
            transition(
                &au,
                &EnrollmentEvent::ProbeFailed {
                    result: ProbeResult::Verified
                },
                UtcTimestamp(3)
            )
            .is_err()
        );
        let p = client(ClientStatus::Pending, None);
        for e in [
            verified(),
            EnrollmentEvent::TrustFailure,
            EnrollmentEvent::ProbeFailed {
                result: ProbeResult::Expired,
            },
        ] {
            assert!(matches!(
                transition(&p, &e, UtcTimestamp(1)),
                Err(ProxyError::InvalidTransition { .. })
            ));
        }
        let a = client(ClientStatus::Active, Some(ProbeResult::Verified));
        assert!(transition(&a, &EnrollmentEvent::Authorize, UtcTimestamp(1)).is_err());
        let d = client(ClientStatus::Disabled, None);
        assert!(
            transition(
                &d,
                &EnrollmentEvent::Disable { reason: None },
                UtcTimestamp(1)
            )
            .is_err()
        );
        assert!(
            transition(
                &d,
                &EnrollmentEvent::DeEnroll {
                    reason: DirectReason::OptedOut
                },
                UtcTimestamp(1)
            )
            .is_err()
        );
        assert!(
            transition(
                &a,
                &EnrollmentEvent::DeEnroll {
                    reason: DirectReason::Unknown
                },
                UtcTimestamp(1)
            )
            .is_err()
        );
        assert!(
            transition(
                &a,
                &EnrollmentEvent::DeEnroll {
                    reason: DirectReason::ApprovedFlowExclusion
                },
                UtcTimestamp(1)
            )
            .is_err()
        );
    }

    #[test]
    fn trust_failure_keeps_interception() {
        let a = client(ClientStatus::Active, Some(ProbeResult::Verified));
        let t = transition(&a, &EnrollmentEvent::TrustFailure, UtcTimestamp(7)).expect("tf");
        assert!(t.client.trust_failed);
        assert!(t.client.is_table_eligible(), "never silently downgraded");
        match &t.actions[..] {
            [EnrollmentAction::RaiseAlarm { alarm }] => {
                assert_eq!(alarm.code, "client-trust-failed");
                assert_eq!(
                    alarm.remediation.as_deref(),
                    Some(TRUST_FAILURE_REMEDIATION)
                );
            }
            other => panic!("unexpected {other:?}"),
        }
        let again =
            transition(&t.client, &EnrollmentEvent::TrustFailure, UtcTimestamp(8)).expect("again");
        assert!(again.actions.is_empty());
        let fixed = transition(&t.client, &verified(), UtcTimestamp(9)).expect("reverify");
        assert!(!fixed.client.trust_failed);
    }

    #[test]
    fn de_enroll_and_disable_teardown() {
        let a = client(ClientStatus::Active, Some(ProbeResult::Verified));
        let t = transition(
            &a,
            &EnrollmentEvent::DeEnroll {
                reason: DirectReason::Incompatible,
            },
            UtcTimestamp(1),
        )
        .expect("d");
        assert_eq!(t.client.status, ClientStatus::Direct);
        assert_eq!(t.client.reason, Some(DirectReason::Incompatible));
        assert!(!t.client.is_table_eligible());
        assert_eq!(
            t.actions,
            vec![
                EnrollmentAction::RefreshTables,
                EnrollmentAction::KillSessions,
                EnrollmentAction::Note {
                    text: TRUST_ANCHOR_NOTE.into()
                }
            ]
        );
        let au = client(ClientStatus::AuthorizedUnverified, None);
        let t = transition(
            &au,
            &EnrollmentEvent::Disable {
                reason: Some(DirectReason::OptedOut),
            },
            UtcTimestamp(1),
        )
        .expect("x");
        assert_eq!(t.client.status, ClientStatus::Disabled);
        assert_eq!(t.actions[0], EnrollmentAction::DisarmProbe);
        assert!(!t.actions.contains(&EnrollmentAction::KillSessions));
        // Re-enrollment from direct needs a new probe.
        let back = transition(&t.client, &EnrollmentEvent::Authorize, UtcTimestamp(2)).expect("re");
        assert_eq!(back.client.status, ClientStatus::AuthorizedUnverified);
        assert_eq!(back.client.reason, None);
        assert!(!back.client.is_table_eligible());
    }

    #[test]
    fn plan_and_commands() {
        let out = "Connection: 0x1\n\tFD 12, read 300, wrote 0\n\tremote: 192.168.1.10:50123\n\tlocal: 127.0.0.1:3129\nConnection: 0x2\n\tremote: [fd00::10]:443\nConnection: 0x3\n\tremote: 192.168.1.99:1\n\tremote: garbage\n";
        let addrs: Vec<IpAddr> = vec![
            "192.168.1.10".parse().expect("a"),
            "fd00::10".parse().expect("a"),
            "127.0.0.1".parse().expect("a"),
        ];
        let p = DeEnrollPlan::new(&addrs, out);
        assert_eq!(p.addresses.len(), 2);
        assert_eq!(p.squid_sessions.len(), 2);
        assert_eq!(
            p.commands[0],
            GuestCommand {
                program: PFCTL.into(),
                args: vec!["-k".into(), "192.168.1.10".into()]
            }
        );
        assert_eq!(p.note, TRUST_ANCHOR_NOTE);
        let cmd = active_requests_command();
        assert_eq!(cmd.program, "/usr/local/bin/curl");
        assert_eq!(
            cmd.args,
            vec![
                "-sS",
                "-i",
                "--noproxy",
                "*",
                "--max-time",
                "30",
                "http://127.0.0.1:3127/squid-internal-mgr/active_requests"
            ]
        );
        // curl -i output: status line and headers before the report.
        let with_headers = format!("HTTP/1.1 200 OK\r\nServer: squid\r\n\r\n{out}");
        assert_eq!(
            DeEnrollPlan::new(&addrs, &with_headers).squid_sessions,
            p.squid_sessions
        );
        assert!(DeEnrollPlan::new(&addrs, "").squid_sessions.is_empty());
    }

    #[test]
    fn log_parsers() {
        let l = "2026/12/13 10:00:00 kid1| ERROR: failure while accepting a TLS connection on conn12 local=127.0.0.1:3130 remote=192.168.1.10:51234 FD 12 flags=33: SQUID_TLS_ERR_ACCEPT+TLS_LIB_ERR=A000418+TLS_IO_ERR=1";
        let o = parse_cache_log_trust_failure(l, UtcTimestamp(0)).expect("p");
        assert_eq!(o.client, "192.168.1.10".parse::<IpAddr>().expect("a"));
        assert_eq!(o.at.to_rfc3339(), "2026-12-13T10:00:00.000Z");
        let l6 = "garbage-time SSL_accept failed remote=[fd00::10]:443 unknown ca";
        let o = parse_cache_log_trust_failure(l6, UtcTimestamp(42)).expect("p6");
        assert_eq!(o.at, UtcTimestamp(42));
        assert!(
            parse_cache_log_trust_failure(
                "2026/12/13 10:00:00 kid1| unknown ca without endpoint",
                UtcTimestamp(0)
            )
            .is_none()
        );
        assert!(
            parse_cache_log_trust_failure(
                "2026/12/13 10:00:00 kid1| normal line remote=1.2.3.4:5",
                UtcTimestamp(0)
            )
            .is_none()
        );
        assert!(
            parse_cache_log_trust_failure("unknown ca remote=bogus", UtcTimestamp(0)).is_none()
        );
        assert!(
            parse_cache_log_trust_failure("unknown ca remote=10.0.0.1", UtcTimestamp(0)).is_some()
        );
        let acc = "1765612801.000 192.168.1.10 51235 - - NONE_NONE/000 0 0 NONE \"error:x\" - - - - ERR_SECURE_ACCEPT_FAIL bump HIER_NONE";
        assert_eq!(
            parse_access_trust_failure(acc).expect("a").at,
            UtcTimestamp(1_765_612_801_000)
        );
        assert!(parse_access_trust_failure(&acc.replace("ERR_SECURE_ACCEPT_FAIL", "-")).is_none());
        assert!(parse_access_trust_failure("junk").is_none());
    }

    #[test]
    fn detector_three_in_five_minutes() {
        let cfg = EnrollmentCfg::default();
        let id = ClientId::new();
        let ip: IpAddr = "192.168.1.10".parse().expect("a");
        let owners: BTreeMap<IpAddr, ClientId> = [(ip, id)].into_iter().collect();
        let mut d = TrustFailureDetector::new();
        let f = |t: i64| TrustFailureObservation {
            client: ip,
            at: UtcTimestamp(t),
        };
        assert_eq!(d.record(f(0), &owners, &cfg), None);
        assert_eq!(d.record(f(MIN), &owners, &cfg), None);
        assert_eq!(
            d.record(f(7 * MIN), &owners, &cfg),
            None,
            "first failure left the window"
        );
        assert_eq!(d.record(f(8 * MIN), &owners, &cfg), None);
        assert_eq!(d.record(f(9 * MIN), &owners, &cfg), Some(id));
        assert_eq!(
            d.record(f(9 * MIN + 1), &owners, &cfg),
            None,
            "reported once"
        );
        d.reset(id);
        let stranger = TrustFailureObservation {
            client: "192.168.1.99".parse().expect("a"),
            at: UtcTimestamp(0),
        };
        assert_eq!(
            d.record(stranger, &owners, &cfg),
            None,
            "non-enrolled clients are ignored"
        );
    }

    /// Every serialized type round-trips through JSON (controller ⇄ store).
    #[test]
    fn serde_round_trips() {
        fn rt<T>(v: &T)
        where
            T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
        {
            let j = serde_json::to_string(v).expect("ser");
            assert_eq!(&serde_json::from_str::<T>(&j).expect("de"), v, "{j}");
        }
        for e in [
            EnrollmentEvent::Authorize,
            EnrollmentEvent::ProbeVerified {
                ca_generation: 2,
                ca_fp: "ab".into(),
            },
            EnrollmentEvent::ProbeFailed {
                result: ProbeResult::Expired,
            },
            EnrollmentEvent::TrustFailure,
            EnrollmentEvent::DeEnroll {
                reason: DirectReason::OptedOut,
            },
            EnrollmentEvent::Disable { reason: None },
        ] {
            rt(&e);
        }
        for a in [
            EnrollmentAction::RefreshTables,
            EnrollmentAction::DisarmProbe,
            EnrollmentAction::KillSessions,
            EnrollmentAction::Note { text: "n".into() },
        ] {
            rt(&a);
        }
        let c = client(ClientStatus::Active, Some(ProbeResult::Verified));
        let t = transition(&c, &EnrollmentEvent::TrustFailure, UtcTimestamp(MIN)).expect("t");
        rt(&t);
        for a in &t.actions {
            rt(a);
        }
        rt(&active_requests_command());
        let addrs: Vec<IpAddr> = vec!["192.168.1.10".parse().expect("a")];
        rt(&DeEnrollPlan::new(&addrs, "\tremote: 192.168.1.10:5\n"));
        rt(&TrustFailureObservation {
            client: addrs[0],
            at: UtcTimestamp(1),
        });
        assert!(serde_json::from_str::<GuestCommand>("{}").is_err());
        assert!(serde_json::from_str::<EnrollmentEvent>(r#"{"kind":"nope"}"#).is_err());
    }
}
