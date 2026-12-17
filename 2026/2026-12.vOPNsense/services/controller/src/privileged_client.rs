//! Requirements: APP-002, NET-010, FAIL-004, UPD-002, VM-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420caab1-fd95-46d6-8eb2-86b56e76dcc9
//!
//! Typed client of `vopnsense-privileged` (design 4.3, 8). Requests are
//! `PrivRequest { request_id, op, approval, policy_grant }` encoded with
//! the contract framing (u32 big-endian length + JSON) and sent over the
//! helper's `SOCK_SEQPACKET` socket in packets of at most 32 KiB; the
//! response frame may span several packets. Operations that need approval
//! carry an [`ApprovalToken`](vop_contracts::privileged::ApprovalToken)
//! minted by [`crate::approvals::Approvals`] after an authenticated operator
//! action; the helper re-checks it. A refusal (`AuthorizationDenied`,
//! `ApprovalInvalid`) changes nothing and is reported to the operator
//! (APP-002).
//!
//! The socket itself lives in [`crate::sys::seqpacket`]; this module holds
//! the port trait, the framing exchange over any [`PacketIo`], the timeout
//! policy and [`FakePrivileged`], which enforces the helper's admission
//! rules in tests.

use crate::approvals::{ApprovalSubject, Approvals};
use async_trait::async_trait;
use parking_lot::Mutex;
use std::collections::{HashMap, VecDeque};
use std::io;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use vop_contracts::errors::{ApiError, ApiErrorCode};
use vop_contracts::privileged::{
    AdmissionContext, AdmissionState, ApprovalKey, FrameDecoder, PrivErrorCode, PrivOp,
    PrivOutcome, PrivOutput, PrivRequest, PrivResponse, encode_frame,
};
use vop_domain::approval::ApprovalKind;
use vop_domain::ids::Actor;

/// Default helper socket.
pub const PRIVILEGED_SOCKET: &str = "/run/vopnsense/privileged.sock";
/// Largest packet sent to the helper (its `server::PACKET_CHUNK`).
pub const PACKET_CHUNK: usize = 32 * 1024;
/// One extra byte distinguishes an oversized packet from a full chunk
/// even when the socket truncates it to the size of the buffer.
const RECV_BUF: usize = PACKET_CHUNK + 1;

/// Failure of a privileged request.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PrivError {
    /// The helper could not be reached.
    #[error("privileged helper unavailable: {0}")]
    Unavailable(String),
    /// The exchange violated the protocol.
    #[error("privileged helper protocol error: {0}")]
    Protocol(String),
    /// The helper refused or failed the operation.
    #[error("privileged operation refused ({code:?}): {message}")]
    Refused {
        /// Helper error code.
        code: PrivErrorCode,
        /// Redacted message.
        message: String,
    },
}

impl PrivError {
    /// The API error reported to the operator.
    pub fn to_api(&self) -> ApiError {
        let code = match self {
            PrivError::Unavailable(_) => ApiErrorCode::ServiceUnavailable,
            PrivError::Protocol(_) => ApiErrorCode::Internal,
            PrivError::Refused { code, .. } => match code {
                PrivErrorCode::AuthorizationDenied => ApiErrorCode::AuthorizationDenied,
                PrivErrorCode::ApprovalInvalid => ApiErrorCode::ApprovalInvalid,
                PrivErrorCode::InvalidArgument => ApiErrorCode::BadRequest,
                PrivErrorCode::ExecutionFailed
                | PrivErrorCode::Protocol
                | PrivErrorCode::Internal => ApiErrorCode::Internal,
            },
        };
        ApiError::new(code, self.to_string())
    }
}

impl From<PrivError> for ApiError {
    fn from(e: PrivError) -> Self {
        e.to_api()
    }
}

/// The privileged helper as seen by the controller.
#[async_trait]
pub trait PrivilegedPort: Send + Sync + std::fmt::Debug {
    /// Sends one request and returns the successful output.
    async fn call(&self, req: PrivRequest) -> Result<PrivOutput, PrivError>;
}

/// One packet-oriented connection (a `SOCK_SEQPACKET` socket in
/// production).
pub trait PacketIo {
    /// Sends one packet; returns the bytes sent.
    fn send_packet(&mut self, buf: &[u8]) -> io::Result<usize>;
    /// Receives one packet into `buf`; `Ok(0)` means the peer closed.
    fn recv_packet(&mut self, buf: &mut [u8]) -> io::Result<usize>;
}

/// An interrupted packet syscall transferred no data. Never resend a
/// completed packet or restart an exchange after a lost reply.
fn packet(mut f: impl FnMut() -> io::Result<usize>) -> Result<usize, PrivError> {
    loop {
        match f() {
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(PrivError::Unavailable(e.to_string())),
            Ok(n) => return Ok(n),
        }
    }
}

/// Sends `req` and reads the response over `io`.
pub fn exchange(io: &mut dyn PacketIo, req: &PrivRequest) -> Result<PrivResponse, PrivError> {
    let frame = encode_frame(req).map_err(|e| PrivError::Protocol(e.to_string()))?;
    for chunk in frame.chunks(PACKET_CHUNK) {
        let sent = packet(|| io.send_packet(chunk))?;
        if sent != chunk.len() {
            return Err(PrivError::Protocol(format!(
                "short send: {sent} of {} bytes",
                chunk.len()
            )));
        }
    }
    let mut decoder = FrameDecoder::new();
    let mut buf = vec![0u8; RECV_BUF];
    loop {
        let n = packet(|| io.recv_packet(&mut buf))?;
        if n == 0 {
            return Err(PrivError::Protocol(
                "the helper closed the connection".to_owned(),
            ));
        }
        if n > PACKET_CHUNK {
            return Err(PrivError::Protocol("oversized helper packet".into()));
        }
        decoder.push(&buf[..n]);
        if let Some(resp) = decoder
            .next_message::<PrivResponse>()
            .map_err(|e| PrivError::Protocol(e.to_string()))?
        {
            if decoder.buffered() != 0 {
                return Err(PrivError::Protocol(
                    "trailing bytes after helper response".into(),
                ));
            }
            return Ok(resp);
        }
    }
}

/// Checks the correlation id and turns the outcome into a result.
pub fn into_result(req: &PrivRequest, resp: PrivResponse) -> Result<PrivOutput, PrivError> {
    match resp.outcome {
        PrivOutcome::Err { code, message }
            if resp.request_id.is_empty() || resp.request_id == req.request_id =>
        {
            Err(PrivError::Refused { code, message })
        }
        _ if resp.request_id != req.request_id => Err(PrivError::Protocol(format!(
            "response for request {} while waiting for {}",
            resp.request_id, req.request_id
        ))),
        PrivOutcome::Ok { output } => {
            // A matching id alone cannot confirm that a requested guard,
            // topology change, or fallback operation took effect.
            let valid = match req.op {
                PrivOp::CaptureHostNetwork => matches!(output, PrivOutput::Captured { .. }),
                PrivOp::ReadJournal { .. } => matches!(output, PrivOutput::Journal { .. }),
                PrivOp::HostForwardingStatus => {
                    matches!(output, PrivOutput::ForwardingStatus { .. })
                }
                PrivOp::FallbackVerify => matches!(output, PrivOutput::FallbackChecks { .. }),
                PrivOp::FallbackDeactivate => matches!(
                    output,
                    PrivOutput::FallbackDeactivated { .. } | PrivOutput::Done { .. }
                ),
                PrivOp::DhcpProbe { .. } => matches!(output, PrivOutput::DhcpProbe { .. }),
                _ => matches!(output, PrivOutput::Done { .. }),
            };
            if valid {
                Ok(output)
            } else {
                Err(PrivError::Protocol(format!(
                    "unexpected response for {}",
                    req.op.name()
                )))
            }
        }
        PrivOutcome::Err { code, message } => Err(PrivError::Refused { code, message }),
    }
}

/// How long to wait for the helper's answer to `op`. Package operations
/// run `apt` to completion before answering.
pub fn timeout_for(op: &PrivOp) -> Duration {
    match op {
        PrivOp::InstallPackages { .. } | PrivOp::AptUpgrade { .. } => Duration::from_secs(6 * 3600),
        PrivOp::InstallRelease { .. }
        | PrivOp::RestoreHostNetwork { .. }
        | PrivOp::ApplyHostTopology { .. } => Duration::from_secs(600),
        _ => Duration::from_secs(120),
    }
}

/// Runs `op` as an authenticated operator action: the request itself is
/// the approval (recorded and audited), the token is bound to this exact
/// operation and the helper re-checks it.
pub async fn run_approved(
    port: &dyn PrivilegedPort,
    approvals: &Approvals,
    actor: &Actor,
    kind: ApprovalKind,
    op: PrivOp,
    summary: &str,
) -> Result<PrivOutput, ApiError> {
    let token = if op.approval_required() {
        Some(approvals.authorize_action(
            actor,
            kind,
            &ApprovalSubject::PrivOp { op: op.clone() },
            summary,
        )?)
    } else {
        None
    };
    port.call(PrivRequest::new(op, token))
        .await
        .map_err(|e| e.to_api())
}

#[derive(Default)]
struct FakeState {
    requests: Vec<PrivRequest>,
    scripted: HashMap<String, VecDeque<Result<PrivOutput, PrivError>>>,
    admission: AdmissionState,
}

/// In-memory helper: records requests, replays scripted results per
/// operation name and, when built with the shared key, enforces the same
/// admission rules as `vopnsense-privileged` (token binding, expiry, single
/// use, policy grants, argument validation).
pub struct FakePrivileged {
    key: Option<ApprovalKey>,
    clock: std::sync::Arc<dyn crate::clock::Clock>,
    state: Mutex<FakeState>,
    deny_all: AtomicBool,
}

impl std::fmt::Debug for FakePrivileged {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakePrivileged").finish_non_exhaustive()
    }
}

impl FakePrivileged {
    /// A permissive fake (no admission check).
    pub fn new(clock: std::sync::Arc<dyn crate::clock::Clock>) -> Self {
        FakePrivileged {
            key: None,
            clock,
            state: Mutex::new(FakeState::default()),
            deny_all: AtomicBool::new(false),
        }
    }

    /// A fake that enforces the helper's admission rules with `key`.
    pub fn with_key(key: ApprovalKey, clock: std::sync::Arc<dyn crate::clock::Clock>) -> Self {
        FakePrivileged {
            key: Some(key),
            ..Self::new(clock)
        }
    }

    /// Queues a result for the next request of operation `name`
    /// (`PrivOp::name`, e.g. `"service_control"`).
    pub fn script(&self, name: &str, result: Result<PrivOutput, PrivError>) {
        self.state
            .lock()
            .scripted
            .entry(name.to_owned())
            .or_default()
            .push_back(result);
    }

    /// Refuses every request with `AuthorizationDenied` (authorization
    /// denied by the operator or polkit).
    pub fn set_deny_all(&self, deny: bool) {
        self.deny_all.store(deny, Ordering::SeqCst);
    }

    /// Requests received so far.
    pub fn requests(&self) -> Vec<PrivRequest> {
        self.state.lock().requests.clone()
    }
}

#[async_trait]
impl PrivilegedPort for FakePrivileged {
    async fn call(&self, req: PrivRequest) -> Result<PrivOutput, PrivError> {
        let mut st = self.state.lock();
        st.requests.push(req.clone());
        if self.deny_all.load(Ordering::SeqCst) {
            return Err(PrivError::Refused {
                code: PrivErrorCode::AuthorizationDenied,
                message: "authorization denied".to_owned(),
            });
        }
        if let Some(key) = &self.key {
            let now = self.clock.now();
            let mut cx = AdmissionContext {
                key,
                now,
                upgradable: &[],
                state: &mut st.admission,
            };
            req.authorize(&mut cx)
                .map_err(|(code, message)| PrivError::Refused { code, message })?;
        }
        let name = req.op.name().to_owned();
        match st.scripted.get_mut(&name).and_then(VecDeque::pop_front) {
            Some(r) => r,
            None => Ok(match &req.op {
                PrivOp::CaptureHostNetwork => {
                    // Unique even when the test clock has not advanced.
                    let capture_id = format!("cap-{}", req.request_id);
                    PrivOutput::Captured {
                        path: std::path::Path::new("host-capture").join(&capture_id),
                        capture_id,
                    }
                }
                // A quiet network: every segment probed, no DHCP server.
                PrivOp::DhcpProbe { probes, .. } => PrivOutput::DhcpProbe {
                    results: probes
                        .iter()
                        .map(|p| vop_contracts::privileged::DhcpProbeOutcome {
                            vlan: p.vlan,
                            families: p.families.clone(),
                            completed: true,
                            offers: Vec::new(),
                            error: None,
                        })
                        .collect(),
                },
                _ => PrivOutput::Done {
                    message: format!("{name} done"),
                },
            }),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::clock::{Clock, ManualClock};
    use std::sync::Arc;
    use vop_contracts::privileged::{ApprovalToken, ServiceAction, decode_frame};
    use vop_domain::UtcTimestamp;

    /// Loopback "socket": records sent packets and replays queued replies.
    struct Loop {
        sent: Vec<Vec<u8>>,
        replies: VecDeque<io::Result<Vec<u8>>>,
        short: bool,
    }

    impl PacketIo for Loop {
        fn send_packet(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.sent.push(buf.to_vec());
            Ok(if self.short { buf.len() - 1 } else { buf.len() })
        }
        fn recv_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            match self.replies.pop_front() {
                Some(Ok(p)) => {
                    buf[..p.len()].copy_from_slice(&p);
                    Ok(p.len())
                }
                Some(Err(e)) => Err(e),
                None => Ok(0),
            }
        }
    }

    fn op() -> PrivOp {
        PrivOp::ServiceControl {
            unit: "vopnsensed.service".into(),
            action: ServiceAction::Disable,
        }
    }

    fn reply_for(req: &PrivRequest, outcome: PrivOutcome) -> Vec<u8> {
        encode_frame(&PrivResponse {
            request_id: req.request_id.clone(),
            outcome,
        })
        .expect("frame")
    }

    #[test]
    fn exchange_chunks_requests_and_reassembles_responses() {
        let big = PrivOp::NftApply {
            table: "vopnsense_bridge".into(),
            ruleset: "#".repeat(80 * 1024),
        };
        let req = PrivRequest::new(big, None);
        let reply = reply_for(
            &req,
            PrivOutcome::Ok {
                output: PrivOutput::Done {
                    message: "ok".into(),
                },
            },
        );
        let (a, b) = reply.split_at(3);
        let mut io = Loop {
            sent: Vec::new(),
            replies: VecDeque::from(vec![Ok(a.to_vec()), Ok(b.to_vec())]),
            short: false,
        };
        let resp = exchange(&mut io, &req).expect("exchange");
        assert!(io.sent.len() >= 3, "80 KiB is sent in ≤ 32 KiB packets");
        assert!(io.sent.iter().all(|p| p.len() <= PACKET_CHUNK));
        let joined: Vec<u8> = io.sent.concat();
        let (decoded, _) = decode_frame::<PrivRequest>(&joined)
            .expect("decode")
            .expect("frame");
        assert_eq!(decoded, req);
        assert_eq!(
            into_result(&req, resp),
            Ok(PrivOutput::Done {
                message: "ok".into()
            })
        );
    }

    #[test]
    fn interrupted_packet_io_resumes_without_replaying_a_mutation() {
        struct Interrupted {
            stream: Loop,
            interrupt_at: Option<usize>,
        }
        impl PacketIo for Interrupted {
            fn send_packet(&mut self, buf: &[u8]) -> io::Result<usize> {
                if self.interrupt_at == Some(self.stream.sent.len()) {
                    self.interrupt_at = None;
                    return Err(io::ErrorKind::Interrupted.into());
                }
                self.stream.send_packet(buf)
            }
            fn recv_packet(&mut self, buf: &mut [u8]) -> io::Result<usize> {
                self.stream.recv_packet(buf)
            }
        }
        let req = PrivRequest::new(
            PrivOp::NftApply {
                table: "vopnsense_bridge".into(),
                ruleset: "#".repeat(PACKET_CHUNK * 2),
            },
            None,
        );
        let reply = reply_for(
            &req,
            PrivOutcome::Ok {
                output: PrivOutput::Done {
                    message: "ok".into(),
                },
            },
        );
        let mut io = Interrupted {
            stream: Loop {
                sent: vec![],
                replies: VecDeque::from([
                    Ok(reply[..3].to_vec()),
                    Err(io::ErrorKind::Interrupted.into()),
                    Ok(reply[3..].to_vec()),
                ]),
                short: false,
            },
            interrupt_at: Some(1),
        };
        let resp = exchange(&mut io, &req).expect("resumed");
        assert!(into_result(&req, resp).is_ok());
        assert_eq!(
            io.stream.sent.concat(),
            encode_frame(&req).expect("request")
        );
    }

    #[test]
    fn incomplete_oversized_and_ambiguous_answers_never_replay() {
        let req = PrivRequest::new(op(), None);
        let reply = reply_for(
            &req,
            PrivOutcome::Ok {
                output: PrivOutput::Done {
                    message: "ok".into(),
                },
            },
        );
        for replies in [
            vec![Ok(reply[..reply.len() - 1].to_vec())],
            vec![Ok([reply.as_slice(), &[0]].concat())],
            vec![Ok([reply.as_slice(), reply.as_slice()].concat())],
            vec![Ok(vec![0; RECV_BUF])],
            vec![Ok(u32::MAX.to_be_bytes().to_vec())],
            vec![Err(io::ErrorKind::TimedOut.into()), Ok(reply.clone())],
            vec![
                Err(io::ErrorKind::ConnectionReset.into()),
                Ok(reply.clone()),
            ],
        ] {
            let mut io = Loop {
                sent: vec![],
                replies: replies.into(),
                short: false,
            };
            assert!(exchange(&mut io, &req).is_err());
            assert_eq!(io.sent, [encode_frame(&req).expect("request")]);
        }
    }

    #[test]
    fn responses_must_match_the_requested_operation() {
        use vop_contracts::privileged::FallbackVerifyReport;
        let cases = [
            (
                op(),
                PrivOutput::Done {
                    message: "ok".into(),
                },
            ),
            (
                PrivOp::CaptureHostNetwork,
                PrivOutput::Captured {
                    capture_id: "c".into(),
                    path: "/backup".into(),
                },
            ),
            (
                PrivOp::ReadJournal { since: None },
                PrivOutput::Journal { entries: vec![] },
            ),
            (
                PrivOp::HostForwardingStatus,
                PrivOutput::ForwardingStatus {
                    status: Default::default(),
                },
            ),
            (
                PrivOp::FallbackVerify,
                PrivOutput::FallbackChecks {
                    report: FallbackVerifyReport {
                        checked_at: UtcTimestamp::from_millis(1),
                        checks: vec![],
                    },
                },
            ),
            (
                PrivOp::FallbackDeactivate,
                PrivOutput::FallbackDeactivated {
                    message: "ok".into(),
                    leases: None,
                },
            ),
            (
                PrivOp::DhcpProbe {
                    nic: "en0".into(),
                    probes: vec![],
                    listen_ms: 1_000,
                },
                PrivOutput::DhcpProbe { results: vec![] },
            ),
        ];
        for (i, (op, _)) in cases.iter().enumerate() {
            let req = PrivRequest::new(op.clone(), None);
            for (j, (_, output)) in cases.iter().enumerate() {
                let resp = PrivResponse {
                    request_id: req.request_id.clone(),
                    outcome: PrivOutcome::Ok {
                        output: output.clone(),
                    },
                };
                let result = into_result(&req, resp);
                if i == j
                    || matches!(
                        (op, output),
                        (PrivOp::FallbackDeactivate, PrivOutput::Done { .. })
                    )
                {
                    assert_eq!(result, Ok(output.clone()));
                } else {
                    assert!(
                        matches!(result, Err(PrivError::Protocol(_))),
                        "{op:?} {output:?}"
                    );
                }
            }
        }
    }

    #[test]
    fn exchange_errors() {
        let req = PrivRequest::new(op(), None);
        let mut closed = Loop {
            sent: Vec::new(),
            replies: VecDeque::new(),
            short: false,
        };
        assert!(matches!(
            exchange(&mut closed, &req),
            Err(PrivError::Protocol(_))
        ));
        let mut short = Loop {
            sent: Vec::new(),
            replies: VecDeque::new(),
            short: true,
        };
        assert!(matches!(
            exchange(&mut short, &req),
            Err(PrivError::Protocol(_))
        ));
        let mut failing = Loop {
            sent: Vec::new(),
            replies: VecDeque::from(vec![Err(io::Error::other("reset"))]),
            short: false,
        };
        assert!(matches!(
            exchange(&mut failing, &req),
            Err(PrivError::Unavailable(_))
        ));
        let mut garbage = Loop {
            sent: Vec::new(),
            replies: VecDeque::from(vec![Ok(vec![0, 0, 0, 2, b'{', b'x'])]),
            short: false,
        };
        assert!(matches!(
            exchange(&mut garbage, &req),
            Err(PrivError::Protocol(_))
        ));
    }

    #[test]
    fn outcome_mapping_and_correlation() {
        let req = PrivRequest::new(op(), None);
        let denied = PrivResponse {
            request_id: String::new(),
            outcome: PrivOutcome::Err {
                code: PrivErrorCode::AuthorizationDenied,
                message: "peer".into(),
            },
        };
        let e = into_result(&req, denied).expect_err("denied");
        assert_eq!(e.to_api().code, ApiErrorCode::AuthorizationDenied);
        let other = PrivResponse {
            request_id: "other".into(),
            outcome: PrivOutcome::Ok {
                output: PrivOutput::Done {
                    message: "x".into(),
                },
            },
        };
        assert!(matches!(
            into_result(&req, other),
            Err(PrivError::Protocol(_))
        ));
        let mismatched_err = PrivResponse {
            request_id: "other".into(),
            outcome: PrivOutcome::Err {
                code: PrivErrorCode::Internal,
                message: "x".into(),
            },
        };
        assert!(matches!(
            into_result(&req, mismatched_err),
            Err(PrivError::Protocol(_))
        ));
        let codes = [
            (
                PrivErrorCode::ApprovalInvalid,
                ApiErrorCode::ApprovalInvalid,
            ),
            (PrivErrorCode::InvalidArgument, ApiErrorCode::BadRequest),
            (PrivErrorCode::ExecutionFailed, ApiErrorCode::Internal),
        ];
        for (c, api) in codes {
            let e = PrivError::Refused {
                code: c,
                message: "m".into(),
            };
            assert_eq!(ApiError::from(e).code, api);
        }
        assert_eq!(
            PrivError::Unavailable("x".into()).to_api().code,
            ApiErrorCode::ServiceUnavailable
        );
        assert_eq!(
            PrivError::Protocol("x".into()).to_api().code,
            ApiErrorCode::Internal
        );
        assert_eq!(
            timeout_for(&PrivOp::AptUpgrade {
                mode: vop_contracts::privileged::AptMode::Safe,
                phased: false
            }),
            Duration::from_secs(21_600)
        );
        assert_eq!(
            timeout_for(&PrivOp::RestoreHostNetwork {
                capture_id: "x".into()
            }),
            Duration::from_secs(600)
        );
        assert_eq!(timeout_for(&op()), Duration::from_secs(120));
    }

    #[tokio::test]
    async fn fake_enforces_helper_admission() {
        let clock = Arc::new(ManualClock::new(UtcTimestamp::from_millis(
            1_765_000_000_000,
        )));
        let key = ApprovalKey::new(vec![9; 32]).expect("key");
        let fake = FakePrivileged::with_key(key.clone(), clock.clone());
        // Missing token for an approval op.
        let e = fake
            .call(PrivRequest::new(op(), None))
            .await
            .expect_err("missing token");
        assert!(matches!(
            e,
            PrivError::Refused {
                code: PrivErrorCode::ApprovalInvalid,
                ..
            }
        ));
        let token = ApprovalToken::issue_op(&key, &op(), clock.now()).expect("token");
        assert!(
            fake.call(PrivRequest::new(op(), Some(token.clone())))
                .await
                .is_ok()
        );
        // Single use.
        assert!(
            fake.call(PrivRequest::new(op(), Some(token)))
                .await
                .is_err()
        );
        fake.script(
            "service_control",
            Err(PrivError::Unavailable("down".into())),
        );
        let t2 = ApprovalToken::issue_op(&key, &op(), clock.now()).expect("token");
        assert_eq!(
            fake.call(PrivRequest::new(op(), Some(t2))).await,
            Err(PrivError::Unavailable("down".into()))
        );
        fake.set_deny_all(true);
        assert!(
            fake.call(PrivRequest::new(PrivOp::CaptureHostNetwork, None))
                .await
                .is_err()
        );
        assert_eq!(fake.requests().len(), 5);
        assert!(format!("{fake:?}").contains("FakePrivileged"));
    }

    #[tokio::test]
    async fn run_approved_mints_a_bound_token() {
        let dir = tempfile::tempdir().expect("tmp");
        let clock = Arc::new(ManualClock::new(UtcTimestamp::from_millis(
            1_765_000_000_000,
        )));
        let db = crate::db::Db::open(&dir.path().join("x.db"), dir.path()).expect("db");
        let bus = Arc::new(crate::events::EventBus::new(clock.clone()));
        let att = Arc::new(crate::attention::AttentionService::new(
            db.clone(),
            bus.clone(),
            clock.clone(),
            None,
        ));
        let state = Arc::new(crate::state::StateService::new(
            bus,
            att.clone(),
            clock.clone(),
        ));
        let key = ApprovalKey::new(vec![3; 32]).expect("key");
        let approvals = Approvals::new(db, att, state, clock.clone(), key.clone());
        let fake = FakePrivileged::with_key(key, clock);
        let actor = Actor {
            uid: 1000,
            user: "op".into(),
        };
        let out = run_approved(
            &fake,
            &approvals,
            &actor,
            ApprovalKind::VmControl,
            op(),
            "disable autostart",
        )
        .await;
        assert!(out.is_ok(), "{out:?}");
        let out = run_approved(
            &fake,
            &approvals,
            &actor,
            ApprovalKind::VmControl,
            PrivOp::CaptureHostNetwork,
            "capture",
        )
        .await;
        assert!(out.is_ok());
        assert!(fake.requests()[1].approval.is_none());
        fake.set_deny_all(true);
        let denied = run_approved(
            &fake,
            &approvals,
            &actor,
            ApprovalKind::VmControl,
            op(),
            "x",
        )
        .await;
        assert_eq!(
            denied.expect_err("denied").code,
            ApiErrorCode::AuthorizationDenied
        );
    }
}
