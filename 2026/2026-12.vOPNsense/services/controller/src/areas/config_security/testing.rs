//! Requirements: CFG-001, NET-010
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429c9ccd-3d4a-49b9-a37d-4e27c9b377ee
//!
//! Test doubles of the area ports (used by unit and integration tests):
//! [`RecordingPorts`] records every call in order, keeps what the guest
//! received and fails on request; [`ScriptedStream`] replays stream
//! records; [`RecordingForward`] collects forwarded records.

use super::ingest::{Forward, RecordSource, StreamPort};
use super::ports::{ApplyPorts, PortError, RuleFileText};
use crate::config_txn::SecretInputs;
use crate::ops::StepCx;
use async_trait::async_trait;
use parking_lot::Mutex;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use vop_contracts::guest::{
    AliasUpdate, Checkpoint, ConfigApply, ConfigApplyResult, GuestFileWriteRequest,
    GuestFileWriteResult, GuestHealth, GuestServiceName, Leases, NdpObservation, ReloadResult,
    ServiceHealth, StreamRecord,
};
use vop_contracts::privileged::HostTopologySpec;
use vop_contracts::probe::IcapdEvent;
use vop_domain::UtcTimestamp;
use vop_domain::config::{DesiredConfig, VmResources};
use vop_domain::ids::Actor;
use vop_domain::network::MacAddr;
use vop_domain::secret::{Secret, SecretRef};
use vop_network::{FallbackProfile, HostNics};

/// Every guest service a full delivery may require.
pub const ALL_SERVICES: [GuestServiceName; 7] = [
    GuestServiceName::Unbound,
    GuestServiceName::Dhcp,
    GuestServiceName::SuricataNetwork,
    GuestServiceName::SuricataPayload,
    GuestServiceName::Icapd,
    GuestServiceName::Squid,
    GuestServiceName::Pf,
];

/// A healthy guest reporting `services` as running.
pub fn healthy(services: &[GuestServiceName]) -> GuestHealth {
    GuestHealth {
        collected_at: UtcTimestamp::from_millis(0),
        services: services
            .iter()
            .map(|n| ServiceHealth {
                name: *n,
                running: true,
                detail: String::new(),
            })
            .collect(),
        pf_enabled: true,
        pf_states: 0,
        interfaces: Vec::new(),
        disks: Vec::new(),
        bundle_version: String::new(),
        freebsd_version: String::new(),
        opnsense_version: "26.7".to_owned(),
    }
}

/// State of [`RecordingPorts`].
#[derive(Debug, Default)]
pub struct Recorded {
    /// Calls in order (`guest-config`, `guest-reload`, `guest-files`, ...).
    pub calls: Vec<String>,
    /// Bodies of `POST /v1/config/apply`.
    pub applies: Vec<ConfigApply>,
    /// Bodies of `POST /v1/files`.
    pub files: Vec<GuestFileWriteRequest>,
    /// Alias updates.
    pub aliases: Vec<AliasUpdate>,
    /// Host topologies applied.
    pub topologies: Vec<HostTopologySpec>,
    /// Result message `apply_host_topology` returns (the helper's).
    pub topology_message: String,
    /// VM resources defined.
    pub vms: Vec<VmResources>,
    /// Stored fallback profiles.
    pub fallbacks: Vec<FallbackProfile>,
    /// Stored secrets (id → value).
    pub secrets: BTreeMap<String, String>,
    /// Interface roles whose administration path was checked.
    pub admin_paths: Vec<vop_domain::config::InterfaceRoles>,
}

/// Recording, scriptable ports.
#[derive(Debug)]
pub struct RecordingPorts {
    /// Recorded calls and bodies.
    pub rec: Mutex<Recorded>,
    fail: Mutex<BTreeSet<String>>,
    fail_once: Mutex<BTreeSet<String>>,
    reject: Mutex<BTreeSet<String>>,
    health: Mutex<Result<GuestHealth, PortError>>,
    nics: Mutex<Option<HostNics>>,
    macs: Mutex<Option<(MacAddr, MacAddr)>>,
    rule_files: Mutex<Option<Vec<RuleFileText>>>,
    admin_path_note: Mutex<Option<String>>,
}

impl Default for RecordingPorts {
    fn default() -> Self {
        RecordingPorts {
            rec: Mutex::new(Recorded::default()),
            fail: Mutex::new(BTreeSet::new()),
            fail_once: Mutex::new(BTreeSet::new()),
            reject: Mutex::new(BTreeSet::new()),
            health: Mutex::new(Ok(healthy(&ALL_SERVICES))),
            nics: Mutex::new(HostNics::new("enp1s0", "enp2s0").ok()),
            macs: Mutex::new(None),
            rule_files: Mutex::new(None),
            admin_path_note: Mutex::new(None),
        }
    }
}

impl RecordingPorts {
    /// Every call named `call` fails.
    pub fn fail(&self, call: &str) {
        self.fail.lock().insert(call.to_owned());
    }

    /// The next call named `call` fails.
    pub fn fail_once(&self, call: &str) {
        self.fail_once.lock().insert(call.to_owned());
    }

    /// The next guest call named `call` (`guest-config`, `guest-reload`,
    /// `guest-files`) answers "not applied, rolled back".
    pub fn reject_once(&self, call: &str) {
        self.reject.lock().insert(call.to_owned());
    }

    /// Clears scripted failures.
    pub fn clear_failures(&self) {
        self.fail.lock().clear();
        self.fail_once.lock().clear();
        self.reject.lock().clear();
    }

    fn rejected(&self, call: &str) -> bool {
        self.reject.lock().remove(call)
    }

    /// Sets the guest health answer.
    pub fn set_health(&self, h: Result<GuestHealth, PortError>) {
        *self.health.lock() = h;
    }

    /// Sets the resolved host NICs.
    pub fn set_nics(&self, n: Option<HostNics>) {
        *self.nics.lock() = n;
    }

    /// Sets the guest NIC MACs (enables the fallback profile).
    pub fn set_macs(&self, m: Option<(MacAddr, MacAddr)>) {
        *self.macs.lock() = m;
    }

    /// Sets the guest rule files (`None`: unavailable).
    pub fn set_rule_files(&self, files: Option<Vec<RuleFileText>>) {
        *self.rule_files.lock() = files;
    }

    /// Sets what the host administration path check records on its step
    /// (`None`: no warning).
    pub fn set_admin_path_note(&self, note: Option<String>) {
        *self.admin_path_note.lock() = note;
    }

    /// Recorded call names.
    pub fn calls(&self) -> Vec<String> {
        self.rec.lock().calls.clone()
    }

    /// Clears the recording.
    pub fn reset(&self) {
        *self.rec.lock() = Recorded::default();
    }

    fn call(&self, name: &str) -> Result<(), PortError> {
        self.rec.lock().calls.push(name.to_owned());
        if self.fail.lock().contains(name) || self.fail_once.lock().remove(name) {
            return Err(PortError::Failed(format!("{name} failed (scripted)")));
        }
        Ok(())
    }
}

fn apply_ok(reloads: &[vop_contracts::guest::ConfigctlAction]) -> ConfigApplyResult {
    ConfigApplyResult {
        applied: true,
        backup: "backup-1".to_owned(),
        reloads: reloads
            .iter()
            .map(|r| ReloadResult {
                action: format!("{} {}", r.service, r.action),
                ok: true,
                detail: String::new(),
            })
            .collect(),
        rolled_back: false,
    }
}

#[async_trait]
impl ApplyPorts for RecordingPorts {
    async fn ids_rule_files(&self) -> Result<Vec<RuleFileText>, PortError> {
        self.call("ids-rule-files")?;
        self.rule_files
            .lock()
            .clone()
            .ok_or_else(|| PortError::unavailable("the guest IDS rule files", "not scripted"))
    }
    async fn guest_version(&self) -> Option<String> {
        self.health
            .lock()
            .as_ref()
            .ok()
            .map(|h| h.opnsense_version.clone())
    }
    async fn guest_health(&self) -> Result<GuestHealth, PortError> {
        self.call("guest-health")?;
        self.health.lock().clone()
    }
    async fn leases(&self) -> Result<Leases, PortError> {
        self.call("leases")?;
        Ok(Leases::default())
    }
    async fn acknowledge_host_access(
        &self,
        _cx: &StepCx,
        _actor: Option<&Actor>,
        next: &DesiredConfig,
    ) -> Result<Option<String>, PortError> {
        self.call("host-admin-path")?;
        self.rec.lock().admin_paths.push(next.interfaces.clone());
        Ok(self.admin_path_note.lock().clone())
    }
    async fn rogue_dhcp_check(
        &self,
        _applied: Option<&DesiredConfig>,
        next: &DesiredConfig,
    ) -> Result<String, PortError> {
        // Like the live port: the probe needs the LAN NIC.
        self.host_nics(next)?;
        self.call("rogue-dhcp-check")?;
        Ok("no other DHCP server answers (scripted)".to_owned())
    }
    fn host_nics(&self, _cfg: &DesiredConfig) -> Result<HostNics, PortError> {
        self.nics
            .lock()
            .clone()
            .ok_or_else(|| PortError::unavailable("the host NICs", "not resolved"))
    }
    fn guest_macs(&self) -> Option<(MacAddr, MacAddr)> {
        *self.macs.lock()
    }
    async fn secret(&self, r: &SecretRef) -> Option<Secret<String>> {
        self.rec
            .lock()
            .secrets
            .get(r.as_str())
            .cloned()
            .map(Secret::new)
    }
    async fn store_secrets(&self, secrets: &SecretInputs) -> Result<(), PortError> {
        self.call("store-secrets")?;
        let mut g = self.rec.lock();
        for (k, v) in secrets {
            g.secrets.insert(k.as_str().to_owned(), v.expose().clone());
        }
        Ok(())
    }
    async fn capture_host_network(&self) -> Result<(), PortError> {
        self.call("capture-host-network")
    }
    async fn apply_host_topology(
        &self,
        _actor: &Actor,
        spec: &HostTopologySpec,
    ) -> Result<String, PortError> {
        self.call("host-topology")?;
        let mut rec = self.rec.lock();
        rec.topologies.push(spec.clone());
        Ok(rec.topology_message.clone())
    }
    async fn define_vm(&self, _actor: &Actor, cfg: &DesiredConfig) -> Result<(), PortError> {
        self.call("define-vm")?;
        self.rec.lock().vms.push(cfg.resources.clone());
        Ok(())
    }
    async fn guest_apply(&self, body: &ConfigApply) -> Result<ConfigApplyResult, PortError> {
        let name = if body.sections.is_empty() {
            "guest-reload"
        } else {
            "guest-config"
        };
        self.call(name)?;
        self.rec.lock().applies.push(body.clone());
        let mut r = apply_ok(&body.reloads);
        if self.rejected(name) {
            r.applied = false;
            r.rolled_back = true;
            if let Some(x) = r.reloads.first_mut() {
                x.ok = false;
                x.detail = "exit 1".to_owned();
            }
        }
        Ok(r)
    }
    async fn guest_files(
        &self,
        body: &GuestFileWriteRequest,
    ) -> Result<GuestFileWriteResult, PortError> {
        self.call("guest-files")?;
        self.rec.lock().files.push(body.clone());
        let rejected = self.rejected("guest-files");
        Ok(GuestFileWriteResult {
            applied: !rejected,
            files: Vec::new(),
            reloads: if rejected {
                vec![ReloadResult {
                    action: "suricata reload".to_owned(),
                    ok: false,
                    detail: "exit 1".to_owned(),
                }]
            } else {
                Vec::new()
            },
            rolled_back: rejected,
        })
    }
    async fn put_alias(&self, update: &AliasUpdate) -> Result<(), PortError> {
        self.call("put-alias")?;
        self.rec.lock().aliases.push(update.clone());
        Ok(())
    }
    async fn save_fallback(&self, profile: &FallbackProfile) -> Result<(), PortError> {
        self.call("save-fallback")?;
        self.rec.lock().fallbacks.push(profile.clone());
        Ok(())
    }
}

/// One scripted connection: records, then an optional error.
#[derive(Debug, Clone, Default)]
pub struct ScriptedConnection {
    /// Records delivered in order.
    pub records: Vec<StreamRecord>,
    /// Error ending the connection (instead of a clean end).
    pub error: Option<String>,
}

/// A stream port replaying scripted connections; records the checkpoint
/// of every open. After the script it fails to connect.
#[derive(Debug, Default)]
pub struct ScriptedStream {
    conns: Mutex<VecDeque<ScriptedConnection>>,
    /// Checkpoints passed to `open`.
    pub opened: Mutex<Vec<Checkpoint>>,
}

impl ScriptedStream {
    /// Port replaying `conns`.
    pub fn new(conns: Vec<ScriptedConnection>) -> Self {
        ScriptedStream {
            conns: Mutex::new(conns.into()),
            opened: Mutex::new(Vec::new()),
        }
    }
}

struct Replay(VecDeque<StreamRecord>, Option<String>);

#[async_trait]
impl RecordSource for Replay {
    async fn next_record(&mut self) -> Option<Result<StreamRecord, String>> {
        match self.0.pop_front() {
            Some(r) => Some(Ok(r)),
            None => self.1.take().map(Err),
        }
    }
}

#[async_trait]
impl StreamPort for ScriptedStream {
    async fn open(&self, checkpoint: Checkpoint) -> Result<Box<dyn RecordSource>, PortError> {
        self.opened.lock().push(checkpoint);
        match self.conns.lock().pop_front() {
            Some(c) => Ok(Box::new(Replay(c.records.into(), c.error))),
            None => Err(PortError::unavailable(
                "the guest stream",
                "script exhausted",
            )),
        }
    }
}

/// Collects forwarded records.
#[derive(Debug, Default)]
pub struct RecordingForward {
    /// icapd events.
    pub icapd: Mutex<Vec<IcapdEvent>>,
    /// NDP observations.
    pub ndp: Mutex<Vec<NdpObservation>>,
    /// Enrollment page downloads.
    pub downloads: Mutex<u64>,
    /// Forwarded Squid lines (source, line).
    pub squid: Mutex<Vec<(vop_contracts::guest::StreamSource, String)>>,
}

impl Forward for RecordingForward {
    fn icapd(&self, event: &IcapdEvent) {
        self.icapd.lock().push(event.clone());
    }
    fn ndp(&self, entries: &[NdpObservation]) {
        self.ndp.lock().extend_from_slice(entries);
    }
    fn enroll_download(&self) {
        *self.downloads.lock() += 1;
    }
    fn squid_line(
        &self,
        source: vop_contracts::guest::StreamSource,
        line: &str,
        _at: vop_domain::UtcTimestamp,
    ) {
        self.squid.lock().push((source, line.to_owned()));
    }
}

/// A fake application with the area's pipeline and [`RecordingPorts`]
/// installed, and an API router reached as the admin operator over the
/// Unix socket.
pub struct Harness {
    /// The fake application.
    pub app: crate::app::FakeApp,
    /// The API router.
    pub router: axum::Router,
    /// The recording ports.
    pub ports: std::sync::Arc<RecordingPorts>,
}

/// An API answer.
#[derive(Debug, Clone)]
pub struct Answer {
    /// HTTP status.
    pub status: u16,
    /// JSON body (`Null` when not JSON).
    pub body: serde_json::Value,
    /// Raw body.
    pub text: String,
}

impl Harness {
    /// Application with its state in `dir`.
    pub fn new(dir: &std::path::Path) -> Self {
        let app = match crate::app::AppContext::fake(dir) {
            Ok(a) => a,
            Err(e) => panic!("fake application: {e}"),
        };
        let ports = std::sync::Arc::new(RecordingPorts::default());
        let area = &app.ctx.areas.config_security;
        area.set_ports(ports.clone());
        area.set_kdf_params(vop_storage::secrets::KdfParams {
            m_cost_kib: vop_storage::secrets::KdfParams::MIN_PROTECT_M_COST_KIB,
            t_cost: 2,
            p_cost: 1,
        });
        app.ctx
            .config_txn
            .set_pipeline(super::apply_pipeline(&app.ctx));
        let router = crate::api::router(app.ctx.clone());
        Harness { app, router, ports }
    }

    /// The context.
    pub fn ctx(&self) -> &crate::app::AppState {
        &self.app.ctx
    }

    /// Calls `/api/v1{path}` as the admin operator.
    pub async fn call(&self, method: &str, path: &str, body: Option<serde_json::Value>) -> Answer {
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let mut b = axum::http::Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"));
        if body.is_some() {
            b = b.header("content-type", "application/json");
        }
        let mut req = match b.body(body.map_or_else(axum::body::Body::empty, |v| {
            axum::body::Body::from(v.to_string())
        })) {
            Ok(r) => r,
            Err(e) => panic!("request: {e}"),
        };
        req.extensions_mut().insert(crate::auth::ConnInfo::Uds {
            uid: 1000,
            gid: 1000,
            pid: Some(1),
        });
        let resp = match self.router.clone().oneshot(req).await {
            Ok(r) => r,
            Err(e) => match e {},
        };
        let status = resp.status().as_u16();
        let bytes = match resp.into_body().collect().await {
            Ok(b) => b.to_bytes(),
            Err(e) => panic!("body: {e}"),
        };
        Answer {
            status,
            body: serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
            text: String::from_utf8_lossy(&bytes).into_owned(),
        }
    }

    /// Waits for the operation named in a `202` answer.
    pub async fn wait(&self, a: &Answer) -> vop_domain::operation::Operation {
        assert_eq!(a.status, 202, "{}", a.text);
        let id: vop_domain::ids::OperationId =
            match serde_json::from_value(a.body["operation_id"].clone()) {
                Ok(i) => i,
                Err(e) => panic!("operation id: {e}"),
            };
        match self.app.ctx.ops.wait(id).await {
            Some(op) => op,
            None => panic!("operation {id} unknown"),
        }
    }

    /// Draft → plan → approve → apply of `cfg` (with `secrets`); returns
    /// the revision and the finished operation.
    pub async fn apply_with(
        &self,
        cfg: DesiredConfig,
        secrets: SecretInputs,
    ) -> (
        vop_domain::ids::RevisionId,
        vop_domain::operation::Operation,
    ) {
        let actor = crate::testkit::operator();
        let txn = &self.app.ctx.config_txn;
        let draft = match txn.create_draft(
            &actor,
            vop_contracts::api::CreateDraft {
                base: None,
                config: Some(cfg),
                secrets,
            },
        ) {
            Ok(d) => d,
            Err(e) => panic!("draft: {}", e.message),
        };
        let plan = match txn.plan(draft.id).await {
            Ok(p) => p,
            Err(e) => panic!("plan: {}", e.message),
        };
        let confirmation = plan
            .is_disruptive()
            .then(|| crate::confirm::APPLY.to_owned());
        if let Err(e) = txn.approve(
            &actor,
            draft.id,
            &vop_contracts::api::ApproveDraft {
                plan_hash: plan.plan_hash.clone(),
                confirmation,
            },
        ) {
            panic!("approve: {}", e.message);
        }
        let id = match txn
            .apply(
                &actor,
                crate::ops::Origin::Ctl,
                draft.id,
                &vop_contracts::api::ApplyDraft {
                    plan_hash: plan.plan_hash,
                },
            )
            .await
        {
            Ok(i) => i,
            Err(e) => panic!("apply: {}", e.message),
        };
        match self.app.ctx.ops.wait(id).await {
            Some(op) => (draft.id, op),
            None => panic!("operation {id} unknown"),
        }
    }

    /// [`Harness::apply_with`] without secrets.
    pub async fn apply(
        &self,
        cfg: DesiredConfig,
    ) -> (
        vop_domain::ids::RevisionId,
        vop_domain::operation::Operation,
    ) {
        self.apply_with(cfg, SecretInputs::new()).await
    }
}
