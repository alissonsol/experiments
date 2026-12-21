//! Requirements: APP-002, FAIL-004, PRE-002, NET-010, VM-002, UPD-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420968e0-a6c4-4944-b6c4-370c383dbaaf
//!
//! Request handling and the connection loop of `vopnsense-privileged`
//! (design 4.3, 8).
//!
//! * [`Helper::handle`] is the complete per-request pipeline: peer UID
//!   check (`SO_PEERCRED` UID must equal the configured controller UID),
//!   request-id sanity, admission ([`PrivRequest::authorize`] through the
//!   persistent [`AdmissionStore`], with the upgradable package list from
//!   the executor when needed), execution through [`OpContext::dispatch`]
//!   serialized per [`LockClass`], a redacted journal entry, and a
//!   structured [`PrivResponse`].
//! * Operations are serialized per class, not globally: package operations
//!   (up to hours of `apt`) never delay the fail-open/fail-closed network
//!   operations (FAIL-005: fallback within 60 s of the VM failure).
//! * [`serve`] checks the peer UID right after `accept` (a foreign peer gets
//!   one `AuthorizationDenied` response, a journal entry, and the
//!   connection is closed before anything is read) and caps concurrent
//!   connections at [`MAX_CONNECTIONS`].
//! * [`serve`] / [`serve_connection`] run the length-prefixed JSON protocol
//!   (`vop_contracts::privileged` framing) over any [`PacketConn`]; the
//!   production transport is the `SOCK_SEQPACKET` Unix socket in
//!   `sys::socket`. Frames are split into packets of at most
//!   [`PACKET_CHUNK`] bytes and reassembled with a [`FrameDecoder`].
//! * [`call`] is the matching client side (used by tests and available to
//!   the controller).

use crate::config::HelperConfig;
use crate::error::OpError;
use crate::exec::Executor;
use crate::journal::{Journal, Redactor};
use crate::neighbor::NeighborAnnouncer;
use crate::ops::{Accounts, Clock, GuardAtStart, OpContext};
use crate::safedir::{check_private_tree, ensure_private_dir};
use crate::state::{AdmissionStore, StateError};
use async_trait::async_trait;
use std::future::Future;
use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Mutex;
use vop_contracts::privileged::{
    FrameDecoder, FrameError, JournalEntry, JournalOutcome, PREREQUISITE_PACKAGES, PrivErrorCode,
    PrivOp, PrivOutcome, PrivOutput, PrivRequest, PrivResponse, encode_frame, op_hash,
};

/// Maximum bytes per packet on the wire.
pub const PACKET_CHUNK: usize = 32 * 1024;
/// A connection idle for longer than this is closed.
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(600);
/// Grace period for in-flight requests at shutdown.
pub const SHUTDOWN_GRACE: Duration = Duration::from_secs(30);
/// Maximum number of concurrently served connections.
pub const MAX_CONNECTIONS: usize = 16;

/// Serialization class of an operation: operations of different classes
/// run concurrently, operations of one class one at a time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LockClass {
    /// `InstallPackages`, `AptUpgrade` (long-running `apt`).
    Package,
    /// Host networking: topology, capture/restore, nft, fallback, link
    /// state, sysctls.
    Network,
    /// Releases, units, runtime root, foreign VMs.
    System,
    /// Read-only (`ReadJournal`).
    None,
}

impl LockClass {
    /// The class of `op`.
    pub fn of(op: &PrivOp) -> LockClass {
        match op {
            PrivOp::InstallPackages { .. } | PrivOp::AptUpgrade { .. } => LockClass::Package,
            PrivOp::CaptureHostNetwork
            | PrivOp::ValidateHostCapture { .. }
            | PrivOp::ApplyHostTopology { .. }
            | PrivOp::RestoreHostNetwork { .. }
            | PrivOp::NftApply { .. }
            | PrivOp::FallbackActivate { .. }
            | PrivOp::FallbackDeactivate
            | PrivOp::FallbackValidate { .. }
            | PrivOp::DhcpProbe { .. }
            | PrivOp::SetLinkState { .. }
            | PrivOp::SetSysctl { .. } => LockClass::Network,
            PrivOp::CreateRuntimeRoot { .. }
            | PrivOp::ServiceControl { .. }
            | PrivOp::InstallRelease { .. }
            | PrivOp::UninstallService { .. }
            | PrivOp::ShutdownForeignVm { .. } => LockClass::System,
            PrivOp::ReadJournal { .. } | PrivOp::HostForwardingStatus | PrivOp::FallbackVerify => {
                LockClass::None
            }
        }
    }
}

/// Result of re-applying the boot guard at start (design 4.2, FAIL-003).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootGuardStatus {
    /// Not attempted yet.
    NotChecked,
    /// No persisted guard exists (first start before the controller set one).
    Absent,
    /// The guard is loaded.
    Applied,
    /// The controller released the guard since this boot, so this start (an
    /// upgrade, a crash) did not load it again.
    Released,
    /// The guard could not be applied; the controller must not start the
    /// guest (the failure is also in the journal as op `boot_guard`).
    Failed(String),
}

/// A connected, message-preserving transport.
#[async_trait]
pub trait PacketConn: Send + Sync {
    /// UID of the peer process (`SO_PEERCRED`).
    fn peer_uid(&self) -> io::Result<u32>;
    /// Receives one packet; `0` means the peer closed the connection.
    async fn recv(&self, buf: &mut [u8]) -> io::Result<usize>;
    /// Sends one packet.
    async fn send(&self, buf: &[u8]) -> io::Result<usize>;
}

/// A listening transport.
#[async_trait]
pub trait PacketListener: Send + Sync {
    /// Connection type.
    type Conn: PacketConn + 'static;
    /// Accepts the next connection.
    async fn accept(&self) -> io::Result<Self::Conn>;
}

/// Errors creating the helper.
#[derive(Debug, thiserror::Error)]
pub enum HelperError {
    /// The admission state could not be loaded.
    #[error(transparent)]
    State(#[from] StateError),
    /// The private state directory (or the journal's directory) is not
    /// safe: not root-owned, writable by others, or replaceable through
    /// an ancestor.
    #[error("{0}")]
    InsecureStateDir(String),
}

/// Protocol-level client errors.
#[derive(Debug, thiserror::Error)]
pub enum ProtocolError {
    /// Transport failure.
    #[error("transport: {0}")]
    Io(#[from] io::Error),
    /// Framing failure.
    #[error("framing: {0}")]
    Frame(#[from] FrameError),
    /// The peer closed the connection before a complete response.
    #[error("connection closed")]
    Closed,
}

/// The privileged helper: configuration, adapters and persistent state.
pub struct Helper {
    ctx: OpContext,
    admission: Mutex<AdmissionStore>,
    package_lock: Mutex<()>,
    network_lock: Mutex<()>,
    system_lock: Mutex<()>,
    boot_guard: std::sync::Mutex<BootGuardStatus>,
}

impl std::fmt::Debug for Helper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Helper")
            .field("ctx", &self.ctx)
            .finish_non_exhaustive()
    }
}

fn request_id_ok(id: &str) -> bool {
    !id.is_empty() && id.len() <= 128 && id.chars().all(|c| c.is_ascii_graphic())
}

fn err_response(request_id: &str, code: PrivErrorCode, message: String) -> PrivResponse {
    PrivResponse {
        request_id: request_id.to_owned(),
        outcome: PrivOutcome::Err { code, message },
    }
}

fn output_detail(out: &PrivOutput) -> String {
    match out {
        PrivOutput::Done { message } => message.clone(),
        PrivOutput::Captured { capture_id, .. } => format!("captured {capture_id}"),
        PrivOutput::Journal { entries } => format!("{} entries", entries.len()),
        PrivOutput::ForwardingStatus { .. } => "forwarding status".into(),
        PrivOutput::FallbackChecks { report } => format!("{} checks", report.checks.len()),
        PrivOutput::FallbackDeactivated { message, .. } => message.clone(),
        PrivOutput::DhcpProbe { results } => format!(
            "{} segment(s) probed, {} offer(s), {} incomplete",
            results.len(),
            results.iter().map(|r| r.offers.len()).sum::<usize>(),
            results.iter().filter(|r| !r.completed).count()
        ),
    }
}

impl Helper {
    /// Builds the helper, loading the persistent admission state.
    pub fn new(
        cfg: HelperConfig,
        exec: Arc<dyn Executor>,
        announcer: Arc<dyn NeighborAnnouncer>,
        accounts: Arc<dyn Accounts>,
        clock: Clock,
    ) -> Result<Self, HelperError> {
        let paths = &cfg.paths;
        ensure_private_dir(&paths.state_dir, 0o700)
            .map_err(|e| HelperError::InsecureStateDir(e.to_string()))?;
        for f in [&paths.journal, &paths.state_file] {
            let dir = f.parent().unwrap_or(Path::new("/"));
            check_private_tree(dir).map_err(|e| HelperError::InsecureStateDir(e.to_string()))?;
        }
        let journal = Arc::new(Journal::new(
            cfg.paths.journal.clone(),
            cfg.journal_max_bytes,
            cfg.journal_keep,
        ));
        let store = AdmissionStore::load(&cfg.paths.state_file, clock())?;
        Ok(Helper {
            ctx: OpContext {
                cfg: Arc::new(cfg),
                exec,
                announcer,
                prober: Arc::new(crate::dhcp_probe::UnavailableProber),
                accounts,
                journal,
                clock,
            },
            admission: Mutex::new(store),
            package_lock: Mutex::new(()),
            network_lock: Mutex::new(()),
            system_lock: Mutex::new(()),
            boot_guard: std::sync::Mutex::new(BootGuardStatus::NotChecked),
        })
    }

    /// Replaces the rogue DHCP prober (production: the raw packet prober;
    /// the default reports every probe as incomplete).
    pub fn with_dhcp_prober(mut self, prober: Arc<dyn crate::dhcp_probe::DhcpProber>) -> Self {
        self.ctx.prober = prober;
        self
    }

    async fn lock(&self, class: LockClass) -> Option<tokio::sync::MutexGuard<'_, ()>> {
        match class {
            LockClass::Package => Some(self.package_lock.lock().await),
            LockClass::Network => Some(self.network_lock.lock().await),
            LockClass::System => Some(self.system_lock.lock().await),
            LockClass::None => None,
        }
    }

    /// The operation context.
    pub fn context(&self) -> &OpContext {
        &self.ctx
    }

    // Reconcile only the client in the last approved host topology.
    // Serialize mutations with apply, guard changes and restore, but
    // release the network lock while waiting on packets from the VM.
    async fn monitor_host_client(&self, mut stop: tokio::sync::watch::Receiver<bool>) {
        use crate::ops::host_client::{Monitor, probe};
        let mut monitor = Monitor::default();
        let mut previous_error = None;
        loop {
            tokio::select! {
                _ = stop.changed() => break,
                () = tokio::time::sleep(Duration::from_secs(5)) => {}
            }
            let prepared = {
                let Ok(_guard) = self.network_lock.try_lock() else {
                    continue;
                };
                monitor.prepare(&self.ctx).await
            };
            let result = match prepared {
                Ok(Some(client)) => {
                    let healthy = probe(&client).await;
                    let _guard = self.network_lock.lock().await;
                    monitor.finish(&self.ctx, client, healthy).await
                }
                Ok(None) => Ok(()),
                Err(e) => Err(e),
            };
            match result {
                Ok(()) => previous_error = None,
                Err(e) => {
                    let message = e.to_string();
                    if previous_error.as_ref() != Some(&message) {
                        tracing::warn!(error = %e, "Ubuntu LAN client unavailable, retaining independent host routes");
                        self.journal_event(
                            "host-client",
                            "host_client",
                            JournalOutcome::Failed,
                            &message,
                        );
                        previous_error = Some(message);
                    }
                    let _guard = self.network_lock.lock().await;
                    monitor.reset(&self.ctx).await;
                }
            }
        }
    }

    /// Re-applies the persisted boot guard table (design 4.2), unless the
    /// controller released it since this boot; returns whether it was
    /// loaded. The result is kept ([`Helper::boot_guard_status`]) and journaled as op
    /// `boot_guard` (outcome `applied` or `failed`), so the controller can
    /// see a failure through `ReadJournal` and keep the guest stopped.
    pub async fn apply_boot_guard(&self) -> Result<bool, OpError> {
        let _g = self.network_lock.lock().await;
        let result = crate::ops::apply_boot_guard(&self.ctx).await;
        let (status, outcome, detail) = match &result {
            Ok(GuardAtStart::Applied) => (
                BootGuardStatus::Applied,
                JournalOutcome::Applied,
                "boot guard applied".to_owned(),
            ),
            Ok(GuardAtStart::Released) => (
                BootGuardStatus::Released,
                JournalOutcome::Applied,
                "boot guard not loaded: released since this boot".to_owned(),
            ),
            Ok(GuardAtStart::Absent) => (
                BootGuardStatus::Absent,
                JournalOutcome::Applied,
                "no persisted boot guard".to_owned(),
            ),
            Err(e) => (
                BootGuardStatus::Failed(e.to_string()),
                JournalOutcome::Failed,
                format!("boot guard not applied: {e}"),
            ),
        };
        if let Ok(mut g) = self.boot_guard.lock() {
            *g = status;
        }
        self.journal_event("boot", "boot_guard", outcome, &detail);
        result.map(|g| g == GuardAtStart::Applied)
    }

    /// Outcome of the last [`Helper::apply_boot_guard`].
    pub fn boot_guard_status(&self) -> BootGuardStatus {
        self.boot_guard
            .lock()
            .map(|g| g.clone())
            .unwrap_or_else(|p| p.into_inner().clone())
    }

    /// Journals an event that is not a request (boot guard, refused peer).
    fn journal_event(&self, request_id: &str, op: &str, outcome: JournalOutcome, detail: &str) {
        self.journal_entry(JournalEntry {
            ts: (self.ctx.clock)(),
            request_id: request_id.to_owned(),
            peer_uid: 0,
            op: op.to_owned(),
            op_hash: String::new(),
            approval_present: false,
            outcome,
            detail: detail.to_owned(),
        });
    }

    fn journal_entry(&self, entry: JournalEntry) {
        if let Err(e) = self.ctx.journal.append(&entry) {
            tracing::error!(error = %e, "privileged journal write failed");
        }
    }

    /// Refuses a connection whose peer is not the controller, before
    /// anything is read from it: journals the denial and returns the
    /// response to send. `None` when the peer is the controller.
    pub fn check_peer(&self, peer_uid: u32) -> Option<PrivResponse> {
        if peer_uid == self.ctx.cfg.controller_uid {
            return None;
        }
        let msg = format!("peer uid {peer_uid} is not the controller");
        tracing::warn!(peer_uid, "privileged connection from foreign uid denied");
        self.journal_entry(JournalEntry {
            ts: (self.ctx.clock)(),
            request_id: String::new(),
            peer_uid,
            op: "connect".into(),
            op_hash: String::new(),
            approval_present: false,
            outcome: JournalOutcome::Denied,
            detail: msg.clone(),
        });
        Some(err_response("", PrivErrorCode::AuthorizationDenied, msg))
    }

    fn journal(
        &self,
        peer_uid: u32,
        req: &PrivRequest,
        hash: &str,
        outcome: JournalOutcome,
        detail: &str,
    ) {
        self.journal_entry(JournalEntry {
            ts: (self.ctx.clock)(),
            request_id: req.request_id.clone(),
            peer_uid,
            op: req.op.name().to_owned(),
            op_hash: hash.to_owned(),
            approval_present: req.approval.is_some(),
            outcome,
            detail: detail.to_owned(),
        });
    }

    async fn upgradable_for(&self, op: &PrivOp) -> Vec<String> {
        let PrivOp::InstallPackages { names } = op else {
            return Vec::new();
        };
        if op.validate().is_err()
            || names
                .iter()
                .all(|n| PREREQUISITE_PACKAGES.contains(&n.as_str()))
        {
            return Vec::new();
        }
        match self.ctx.upgradable().await {
            Ok(list) => list,
            Err(e) => {
                tracing::warn!(error = %e, "apt list --upgradable failed");
                Vec::new()
            }
        }
    }

    /// Handles one request from a peer with UID `peer_uid`.
    pub async fn handle(&self, peer_uid: u32, req: PrivRequest) -> PrivResponse {
        let redactor_base = Redactor::new();
        let hash = op_hash(&req.op).unwrap_or_default();
        if !request_id_ok(&req.request_id) {
            return err_response("", PrivErrorCode::Protocol, "invalid request_id".into());
        }
        if peer_uid != self.ctx.cfg.controller_uid {
            let msg = format!("peer uid {peer_uid} is not the controller");
            tracing::warn!(
                peer_uid,
                op = req.op.name(),
                "privileged request from foreign uid denied"
            );
            self.journal(peer_uid, &req, &hash, JournalOutcome::Denied, &msg);
            return err_response(&req.request_id, PrivErrorCode::AuthorizationDenied, msg);
        }
        let upgradable = self.upgradable_for(&req.op).await;
        let now = (self.ctx.clock)();
        let admitted = self.admission.lock().await.authorize(
            &req,
            &self.ctx.cfg.approval_key,
            now,
            &upgradable,
        );
        if let Err((code, msg)) = admitted {
            let msg = redactor_base.redact(&msg);
            let outcome = if code == PrivErrorCode::InvalidArgument {
                JournalOutcome::Invalid
            } else {
                JournalOutcome::Denied
            };
            tracing::warn!(op = req.op.name(), ?code, "privileged request not admitted");
            self.journal(peer_uid, &req, &hash, outcome, &msg);
            return err_response(&req.request_id, code, msg);
        }
        let mut redactor = redactor_base;
        let result = {
            let _guard = self.lock(LockClass::of(&req.op)).await;
            self.ctx
                .dispatch(&req.request_id, &req.op, &mut redactor)
                .await
        };
        match result {
            Ok(output) => {
                let detail = redactor.redact(&output_detail(&output));
                tracing::info!(op = req.op.name(), request_id = %req.request_id, "privileged operation applied");
                self.journal(peer_uid, &req, &hash, JournalOutcome::Applied, &detail);
                PrivResponse {
                    request_id: req.request_id,
                    outcome: PrivOutcome::Ok { output },
                }
            }
            Err(e) => {
                let msg = redactor.redact(&e.to_string());
                let outcome = match e {
                    OpError::Invalid(_) => JournalOutcome::Invalid,
                    OpError::Refused(_) => JournalOutcome::Denied,
                    _ => JournalOutcome::Failed,
                };
                tracing::warn!(op = req.op.name(), request_id = %req.request_id, error = %msg, "privileged operation failed");
                self.journal(peer_uid, &req, &hash, outcome, &msg);
                err_response(&req.request_id, e.code(), msg)
            }
        }
    }
}

/// Sends one framed message, split into packets.
pub async fn send_message<C: PacketConn + ?Sized, T: serde::Serialize>(
    conn: &C,
    msg: &T,
) -> Result<(), ProtocolError> {
    let frame = encode_frame(msg)?;
    for chunk in frame.chunks(PACKET_CHUNK) {
        let n = conn.send(chunk).await?;
        if n != chunk.len() {
            return Err(ProtocolError::Io(io::Error::new(
                io::ErrorKind::WriteZero,
                "short send",
            )));
        }
    }
    Ok(())
}

/// Receives one framed message (`None` on a clean close before any byte).
pub async fn recv_message<C: PacketConn + ?Sized, T: serde::de::DeserializeOwned>(
    conn: &C,
    decoder: &mut FrameDecoder,
) -> Result<Option<T>, ProtocolError> {
    let mut buf = vec![0u8; PACKET_CHUNK + 4096];
    loop {
        if let Some(m) = decoder.next_message()? {
            return Ok(Some(m));
        }
        let n = conn.recv(&mut buf).await?;
        if n == 0 {
            return if decoder.buffered() == 0 {
                Ok(None)
            } else {
                Err(ProtocolError::Closed)
            };
        }
        decoder.push(&buf[..n]);
    }
}

/// Client side: sends `req` and waits for the response.
pub async fn call<C: PacketConn + ?Sized>(
    conn: &C,
    req: &PrivRequest,
) -> Result<PrivResponse, ProtocolError> {
    send_message(conn, req).await?;
    let mut dec = FrameDecoder::new();
    recv_message(conn, &mut dec)
        .await?
        .ok_or(ProtocolError::Closed)
}

/// Serves one connection until the peer closes it, a protocol error
/// occurs or the connection idles out. A peer that is not the controller
/// gets one `AuthorizationDenied` response and the connection is closed
/// before anything is read.
pub async fn serve_connection<C: PacketConn>(
    helper: Arc<Helper>,
    conn: C,
) -> Result<(), ProtocolError> {
    let (_keep, stop) = tokio::sync::watch::channel(false);
    serve_connection_until(helper, conn, stop).await
}

/// Like [`serve_connection`], but also returns when `stop` becomes `true`
/// while waiting for the next request (a request in progress completes).
pub async fn serve_connection_until<C: PacketConn>(
    helper: Arc<Helper>,
    conn: C,
    mut stop: tokio::sync::watch::Receiver<bool>,
) -> Result<(), ProtocolError> {
    let peer = conn.peer_uid()?;
    if let Some(denied) = helper.check_peer(peer) {
        let _ = send_message(&conn, &denied).await;
        return Ok(());
    }
    let mut dec = FrameDecoder::new();
    loop {
        if *stop.borrow() {
            return Ok(());
        }
        let next = tokio::select! {
            r = tokio::time::timeout(IDLE_TIMEOUT, recv_message::<C, PrivRequest>(&conn, &mut dec)) => r,
            _ = stop.changed() => return Ok(()),
        };
        let req = match next {
            Err(_) => return Ok(()),
            Ok(Ok(None)) => return Ok(()),
            Ok(Ok(Some(req))) => req,
            Ok(Err(ProtocolError::Frame(e))) => {
                tracing::warn!(peer, error = %e, "malformed privileged request");
                let resp = err_response("", PrivErrorCode::Protocol, e.to_string());
                let _ = send_message(&conn, &resp).await;
                return Ok(());
            }
            Ok(Err(e)) => return Err(e),
        };
        let resp = helper.handle(peer, req).await;
        send_message(&conn, &resp).await?;
    }
}

/// Accepts connections until `shutdown` completes, then closes idle
/// connections and waits up to [`SHUTDOWN_GRACE`] for requests in progress.
/// Foreign peers are refused right after `accept`; at most
/// [`MAX_CONNECTIONS`] connections are served at once (more are closed).
pub async fn serve<L, F>(listener: L, helper: Arc<Helper>, shutdown: F) -> io::Result<()>
where
    L: PacketListener,
    F: Future<Output = ()>,
{
    let mut tasks = tokio::task::JoinSet::new();
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let client_helper = helper.clone();
    let client_stop = stop_rx.clone();
    tasks.spawn(async move { client_helper.monitor_host_client(client_stop).await });
    let slots = Arc::new(tokio::sync::Semaphore::new(MAX_CONNECTIONS));
    tokio::pin!(shutdown);
    loop {
        tokio::select! {
            () = &mut shutdown => break,
            accepted = listener.accept() => match accepted {
                Ok(conn) => {
                    match conn.peer_uid() {
                        Ok(uid) => {
                            if let Some(denied) = helper.check_peer(uid) {
                                // bounded: one small packet, never waits for the peer
                                let _ = tokio::time::timeout(Duration::from_secs(1), send_message(&conn, &denied)).await;
                                continue;
                            }
                        }
                        Err(e) => {
                            tracing::warn!(error = %e, "cannot read peer credentials");
                            continue;
                        }
                    }
                    let Ok(permit) = slots.clone().try_acquire_owned() else {
                        tracing::warn!(max = MAX_CONNECTIONS, "too many privileged connections; closing a new one");
                        continue;
                    };
                    let h = helper.clone();
                    let stop = stop_rx.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        if let Err(e) = serve_connection_until(h, conn, stop).await {
                            tracing::debug!(error = %e, "privileged connection ended with an error");
                        }
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "accept failed");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            },
            Some(_) = tasks.join_next(), if !tasks.is_empty() => {}
        }
    }
    let _ = stop_tx.send(true);
    let drain = async { while tasks.join_next().await.is_some() {} };
    if tokio::time::timeout(SHUTDOWN_GRACE, drain).await.is_err() {
        tasks.abort_all();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_ids_and_details() {
        assert!(request_id_ok("abc-1"));
        assert!(!request_id_ok(""));
        assert!(!request_id_ok("a b"));
        assert!(!request_id_ok(&"x".repeat(200)));
        assert_eq!(
            output_detail(&PrivOutput::Captured {
                capture_id: "c".into(),
                path: "/x".into()
            }),
            "captured c"
        );
        assert_eq!(
            output_detail(&PrivOutput::Journal { entries: vec![] }),
            "0 entries"
        );
    }

    #[test]
    fn lock_classes() {
        use vop_contracts::privileged::{AptMode, ServiceAction};
        assert_eq!(
            LockClass::of(&PrivOp::AptUpgrade {
                mode: AptMode::Safe,
                phased: false
            }),
            LockClass::Package
        );
        assert_eq!(
            LockClass::of(&PrivOp::InstallPackages { names: vec![] }),
            LockClass::Package
        );
        assert_eq!(
            LockClass::of(&PrivOp::FallbackDeactivate),
            LockClass::Network
        );
        assert_eq!(
            LockClass::of(&PrivOp::NftApply {
                table: "vopnsense_failclosed".into(),
                ruleset: String::new()
            }),
            LockClass::Network
        );
        assert_eq!(
            LockClass::of(&PrivOp::ServiceControl {
                unit: "vopnsensed".into(),
                action: ServiceAction::Restart
            }),
            LockClass::System
        );
        assert_eq!(
            LockClass::of(&PrivOp::ReadJournal { since: None }),
            LockClass::None
        );
    }
}
