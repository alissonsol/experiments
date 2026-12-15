//! Requirements: QUAL-001, APP-002, D09
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4298bc22-937d-4252-93de-1086b46e6a93
//!
//! The real `vopnsense-privileged` helper (library) serving a
//! `SOCK_SEQPACKET` socket in a temporary directory, with the
//! [`HostModel`](crate::hostmodel::HostModel) as its command executor and
//! its whole filesystem layout (`HelperPaths::under`) below the same
//! directory. The controller reaches it through its production client
//! (`vopnsensed::sys::seqpacket::SeqpacketPrivileged`), wrapped in a
//! [`RecordingPort`] so tests can see the order of the requests.

use crate::hostmodel::HostModel;
use async_trait::async_trait;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use vop_contracts::privileged::{ApprovalKey, JournalEntry, PrivOp, PrivOutput, PrivRequest};
use vop_domain::UtcTimestamp;
use vopnsense_privileged::dhcp_probe::{DhcpProber, ScriptedProber};
use vopnsense_privileged::neighbor::RecordingAnnouncer;
use vopnsense_privileged::ops::StaticAccounts;
use vopnsense_privileged::sys::socket::SeqPacketListener;
use vopnsense_privileged::{Helper, HelperConfig, HelperPaths};
use vopnsensed::privileged_client::{PrivError, PrivilegedPort};
use vopnsensed::sys::seqpacket::SeqpacketPrivileged;

/// Helper start-up failure.
#[derive(Debug, thiserror::Error)]
pub enum HelperStartError {
    /// Filesystem preparation failed.
    #[error("helper directory: {0}")]
    Io(#[from] std::io::Error),
    /// The helper refused its configuration.
    #[error("helper: {0}")]
    Helper(String),
}

/// A running helper.
pub struct RealHelper {
    /// Root of the helper's filesystem (`HelperPaths::under`).
    pub sysroot: PathBuf,
    /// Its paths.
    pub paths: HelperPaths,
    /// The modelled host.
    pub host: Arc<HostModel>,
    /// The helper itself.
    pub helper: Arc<Helper>,
    /// Socket path.
    pub socket: PathBuf,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    task: Option<tokio::task::JoinHandle<std::io::Result<()>>>,
}

impl std::fmt::Debug for RealHelper {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RealHelper")
            .field("socket", &self.socket)
            .finish_non_exhaustive()
    }
}

impl RealHelper {
    /// Starts a helper below `sysroot` (created, mode 0700) that accepts
    /// the current uid as the controller, validates tokens with `key` at
    /// the time given by `clock`, and treats `runtime_root` as the
    /// installed runtime root.
    pub fn start(
        sysroot: &Path,
        key: ApprovalKey,
        clock: Arc<dyn Fn() -> UtcTimestamp + Send + Sync>,
        runtime_root: &Path,
    ) -> Result<Self, HelperStartError> {
        Self::start_for_uid(sysroot, key, clock, runtime_root, my_uid())
    }

    /// Like [`RealHelper::start`] with an explicit controller uid (a
    /// different uid makes the helper refuse every connection).
    pub fn start_for_uid(
        sysroot: &Path,
        key: ApprovalKey,
        clock: Arc<dyn Fn() -> UtcTimestamp + Send + Sync>,
        runtime_root: &Path,
        controller_uid: u32,
    ) -> Result<Self, HelperStartError> {
        Self::start_with(sysroot, key, clock, runtime_root, controller_uid, None)
    }

    /// Like [`RealHelper::start_for_uid`] with the rogue DHCP prober the
    /// helper uses (`None`: a quiet LAN, every probe completes without
    /// offers).
    pub fn start_with(
        sysroot: &Path,
        key: ApprovalKey,
        clock: Arc<dyn Fn() -> UtcTimestamp + Send + Sync>,
        runtime_root: &Path,
        controller_uid: u32,
        prober: Option<Arc<dyn DhcpProber>>,
    ) -> Result<Self, HelperStartError> {
        use std::os::unix::fs::PermissionsExt;
        std::fs::create_dir_all(sysroot)?;
        std::fs::set_permissions(sysroot, std::fs::Permissions::from_mode(0o700))?;
        let mut paths = HelperPaths::under(sysroot);
        paths.runtime_root_override = Some(runtime_root.to_path_buf());
        let host = Arc::new(HostModel::new());
        let mut cfg = HelperConfig::new(controller_uid, key, paths.clone());
        cfg.link_verify_attempts = 3;
        cfg.link_verify_interval = std::time::Duration::from_millis(1);
        let accounts = StaticAccounts(HashMap::from([
            (cfg.controller_user.clone(), my_uid()),
            ("root".to_owned(), 0),
        ]));
        let helper = Helper::new(
            cfg,
            host.clone(),
            Arc::new(RecordingAnnouncer::new()),
            Arc::new(accounts),
            clock,
        )
        .map_err(|e| HelperStartError::Helper(e.to_string()))?
        // Default: a quiet LAN, every rogue DHCP probe completes without
        // offers.
        .with_dhcp_prober(prober.unwrap_or_else(|| Arc::new(ScriptedProber::default())));
        let helper = Arc::new(helper);
        let socket = sysroot.join("run/vopnsense/privileged.sock");
        // Directories the helper creates or checks later (its private
        // fallback run directory) must not have group/other-writable
        // ancestors, whatever the umask.
        for d in ["run", "run/vopnsense"] {
            let p = sysroot.join(d);
            std::fs::create_dir_all(&p)?;
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o755))?;
        }
        let listener = SeqPacketListener::bind(&socket, 0o660, None)?;
        let (stop, rx) = tokio::sync::oneshot::channel::<()>();
        let task = tokio::spawn(vopnsense_privileged::serve(
            listener,
            helper.clone(),
            async move {
                let _ = rx.await;
            },
        ));
        Ok(RealHelper {
            sysroot: sysroot.to_path_buf(),
            paths,
            host,
            helper,
            socket,
            stop: Some(stop),
            task: Some(task),
        })
    }

    /// The controller's production client of this helper.
    pub fn client(&self) -> SeqpacketPrivileged {
        SeqpacketPrivileged::new(&self.socket)
    }

    /// The helper's journal (oldest first).
    pub fn journal(&self) -> Vec<JournalEntry> {
        self.helper
            .context()
            .journal
            .read_since(None, 10_000)
            .unwrap_or_default()
    }

    /// Operation names in the journal with their outcome (`op:outcome`).
    pub fn journal_ops(&self) -> Vec<String> {
        self.journal()
            .iter()
            .map(|e| {
                format!(
                    "{}:{}",
                    e.op,
                    serde_json::to_value(e.outcome)
                        .ok()
                        .and_then(|v| v.as_str().map(str::to_owned))
                        .unwrap_or_default()
                )
            })
            .collect()
    }

    /// Stops serving and waits for the server task.
    pub async fn shutdown(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
        if let Some(t) = self.task.take() {
            let _ = tokio::time::timeout(std::time::Duration::from_secs(40), t).await;
        }
    }
}

impl Drop for RealHelper {
    fn drop(&mut self) {
        if let Some(s) = self.stop.take() {
            let _ = s.send(());
        }
    }
}

/// The current uid.
pub fn my_uid() -> u32 {
    nix::unistd::getuid().as_raw()
}

/// The name a request is shown with in [`RecordingPort::ops`]
/// (`nft_apply:<table>[:remove]` for nftables, else the op name).
pub fn op_label(op: &PrivOp) -> String {
    match op {
        PrivOp::NftApply { table, ruleset } => {
            let removal = !ruleset.contains("chain");
            format!("nft_apply:{table}{}", if removal { ":remove" } else { "" })
        }
        op => op.name().to_owned(),
    }
}

/// A privileged port that records each request (and its result) and
/// forwards it to the inner port.
#[derive(Debug)]
pub struct RecordingPort {
    inner: Arc<dyn PrivilegedPort>,
    log: Mutex<Vec<(PrivRequest, Result<(), String>)>>,
}

impl RecordingPort {
    /// Wraps `inner`.
    pub fn new(inner: Arc<dyn PrivilegedPort>) -> Self {
        RecordingPort {
            inner,
            log: Mutex::new(Vec::new()),
        }
    }

    fn log(&self) -> std::sync::MutexGuard<'_, Vec<(PrivRequest, Result<(), String>)>> {
        self.log
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Every request sent so far.
    pub fn requests(&self) -> Vec<PrivRequest> {
        self.log().iter().map(|(r, _)| r.clone()).collect()
    }

    /// Labels ([`op_label`]) of every request sent so far, in order.
    pub fn ops(&self) -> Vec<String> {
        self.log().iter().map(|(r, _)| op_label(&r.op)).collect()
    }

    /// Labels of the requests the helper refused or that failed.
    pub fn failed(&self) -> Vec<(String, String)> {
        self.log()
            .iter()
            .filter_map(|(r, res)| res.as_ref().err().map(|e| (op_label(&r.op), e.clone())))
            .collect()
    }
}

#[async_trait]
impl PrivilegedPort for RecordingPort {
    async fn call(&self, req: PrivRequest) -> Result<PrivOutput, PrivError> {
        let r = self.inner.call(req.clone()).await;
        self.log()
            .push((req, r.as_ref().map(|_| ()).map_err(ToString::to_string)));
        r
    }
}
