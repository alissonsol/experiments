//! Requirements: QUAL-001, APP-003, FAIL-001, VM-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429395d8-11ac-46b1-8b7c-fcc5db4ccb5a
//!
//! A fake `vop-guestd`: an axum server emulating the `/v1/*` guest
//! contract (`vop_contracts::guest`) over **mutual TLS** on `127.0.0.1`,
//! with certificates from the controller's own provisioning code
//! (`GuestMaterial::generate`: management CA, guestd server certificate
//! for the guest address, controller client certificate; all from
//! `vop-certs`). Connections without a client certificate of the
//! management CA fail in the handshake and are counted.
//!
//! Failures are scripted per path ([`FakeGuestd::fail`]) and the health
//! answer can be withdrawn ([`FakeGuestd::set_health`]) to emulate a dead
//! guest agent. [`MtlsProvisioner`] is the lifecycle `Provisioner` that
//! "bootstraps" the VM by pointing the controller's `GuestLink` at this
//! server over mTLS.

use axum::Router;
use axum::body::Bytes;
use axum::extract::{Path as AxPath, State};
use axum::http::{Method, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use vop_contracts::api;
use vop_contracts::guest::{
    AliasUpdate, CacheAdmission, CacheAdmissionStatus, ConfigApply, ConfigApplyResult,
    GuestFileWriteRequest, GuestFileWriteResult, GuestHealth, GuestServiceName, IdsRuleFiles,
    InspectionCaEntry, InspectionTrustResult, InspectionTrustStatus, InspectionTrustUpdate, Leases,
    PfKillStates, PfKillStatesResult,
};
use vop_domain::config::{DesiredConfig, VmResources};
use vopnsensed::areas::lifecycle::fakes::healthy_guest;
use vopnsensed::areas::lifecycle::ports::{BootstrapRequest, PreparedImage, Provisioner, Reporter};
use vopnsensed::areas::lifecycle::provision::GuestMaterial;
use vopnsensed::guest::{GuestLink, OpnApiLink};

/// Address the fake guest listens on (stands in for the mgmt address).
pub const GUEST_ADDR: IpAddr = IpAddr::V4(Ipv4Addr::LOCALHOST);

/// Fake guestd start-up failure.
#[derive(Debug, thiserror::Error)]
pub enum GuestdError {
    /// Certificate generation or TLS configuration failed.
    #[error("guestd TLS: {0}")]
    Tls(String),
    /// Binding failed.
    #[error("guestd bind: {0}")]
    Io(#[from] std::io::Error),
}

/// The mTLS material shared by the fake guest and the controller.
#[derive(Debug, Clone)]
pub struct MtlsMaterial {
    /// Management CA (PEM).
    pub ca_pem: String,
    /// guestd server certificate (PEM).
    pub server_cert_pem: String,
    /// guestd server key (PEM).
    pub server_key_pem: String,
    /// Controller client certificate (PEM).
    pub client_cert_pem: String,
    /// Controller client key (PEM).
    pub client_key_pem: String,
}

impl MtlsMaterial {
    /// Generates fresh material for a guest at [`GUEST_ADDR`] with the
    /// controller's provisioning code.
    pub fn generate() -> Result<Self, GuestdError> {
        let mut cfg = vopnsensed::testkit::valid_config();
        cfg.mgmt.guest4 = Ipv4Addr::LOCALHOST;
        let m =
            GuestMaterial::generate(uuid::Uuid::new_v4(), &cfg, time::OffsetDateTime::now_utc())
                .map_err(|e| GuestdError::Tls(e.to_string()))?;
        let tls = m.guestd_tls();
        Ok(MtlsMaterial {
            ca_pem: tls.ca_pem,
            server_cert_pem: tls.cert_pem,
            server_key_pem: tls.key_pem.expose().clone(),
            client_cert_pem: m.client.cert_pem(),
            client_key_pem: m.client.key_pem().expose().clone(),
        })
    }

    /// TLS 1.3 server configuration requiring a client certificate from
    /// the management CA.
    pub fn server_config(&self) -> Result<Arc<rustls::ServerConfig>, GuestdError> {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};
        let e = |x: &dyn std::fmt::Display| GuestdError::Tls(x.to_string());
        let provider = crate::http::provider();
        let mut roots = rustls::RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(self.ca_pem.as_bytes()) {
            roots.add(c.map_err(|x| e(&x))?).map_err(|x| e(&x))?;
        }
        let verifier = rustls::server::WebPkiClientVerifier::builder_with_provider(
            Arc::new(roots),
            provider.clone(),
        )
        .build()
        .map_err(|x| e(&x))?;
        let chain = CertificateDer::pem_slice_iter(self.server_cert_pem.as_bytes())
            .collect::<Result<Vec<_>, _>>()
            .map_err(|x| e(&x))?;
        let key =
            PrivateKeyDer::from_pem_slice(self.server_key_pem.as_bytes()).map_err(|x| e(&x))?;
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|x| e(&x))?
            .with_client_cert_verifier(verifier)
            .with_single_cert(chain, key)
            .map_err(|x| e(&x))?;
        Ok(Arc::new(cfg))
    }

    /// Points `link` at `port` on [`GUEST_ADDR`] over mTLS (the
    /// controller's production connector).
    pub fn connect(&self, link: &GuestLink, port: u16) -> Result<(), String> {
        link.connect_mtls(
            GUEST_ADDR,
            port,
            &self.ca_pem,
            &self.client_cert_pem,
            &self.client_key_pem,
        )
        .map_err(|e| e.to_string())
    }
}

#[derive(Debug, Default)]
struct GuestState {
    health: Option<GuestHealth>,
    aliases: Vec<AliasUpdate>,
    killed: Vec<PfKillStates>,
    imported: Vec<Leases>,
    admission: Vec<CacheAdmission>,
    leases: Leases,
    requests: Vec<String>,
    faults: HashMap<String, (u16, Option<u32>)>,
    import_notes: Vec<serde_json::Value>,
    trust: InspectionTrustStatus,
    trust_updates: Vec<InspectionTrustUpdate>,
    config_applies: Vec<ConfigApply>,
    files: Vec<GuestFileWriteRequest>,
    ids_rules: Option<IdsRuleFiles>,
}

/// Called when a lease import arrives, before it is acknowledged; its
/// result is kept in arrival order (see [`FakeGuestd::import_notes`]).
pub type ImportHook = Arc<dyn Fn() -> serde_json::Value + Send + Sync>;

#[derive(Clone)]
struct Shared {
    st: Arc<Mutex<GuestState>>,
    health_calls: Arc<AtomicU32>,
    on_import: Arc<Mutex<Option<ImportHook>>>,
}

impl Shared {
    fn lock(&self) -> std::sync::MutexGuard<'_, GuestState> {
        self.st
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Records the request and returns the scripted failure, if any.
    fn enter(&self, method: &Method, path: &str) -> Option<Response> {
        let mut st = self.lock();
        st.requests.push(format!("{method} {path}"));
        let (status, left) = st.faults.get_mut(path)?;
        match left {
            Some(0) => None,
            Some(n) => {
                *n -= 1;
                Some(*status)
            }
            None => Some(*status),
        }
        .map(|s| {
            let code = StatusCode::from_u16(s).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
            (
                code,
                axum::Json(serde_json::json!({"code": "internal", "message": "scripted failure"})),
            )
                .into_response()
        })
    }
}

async fn g_health(State(s): State<Shared>) -> Response {
    s.health_calls.fetch_add(1, Ordering::SeqCst);
    if let Some(r) = s.enter(&Method::GET, vop_contracts::guest::paths::HEALTH) {
        return r;
    }
    match s.lock().health.clone() {
        Some(mut h) => {
            h.collected_at = vop_domain::UtcTimestamp::now();
            axum::Json(h).into_response()
        }
        None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn g_alias(
    State(s): State<Shared>,
    AxPath(name): AxPath<String>,
    axum::Json(u): axum::Json<AliasUpdate>,
) -> Response {
    if let Some(r) = s.enter(&Method::PUT, &format!("/v1/aliases/{name}")) {
        return r;
    }
    s.lock().aliases.push(u);
    axum::Json(serde_json::json!({})).into_response()
}

async fn g_kill(State(s): State<Shared>, axum::Json(k): axum::Json<PfKillStates>) -> Response {
    if let Some(r) = s.enter(&Method::POST, vop_contracts::guest::paths::PF_KILL_STATES) {
        return r;
    }
    let killed = u64::try_from(k.addrs.len()).unwrap_or(0);
    s.lock().killed.push(k);
    axum::Json(PfKillStatesResult { killed }).into_response()
}

async fn g_import(State(s): State<Shared>, axum::Json(l): axum::Json<Leases>) -> Response {
    if let Some(r) = s.enter(&Method::POST, vop_contracts::guest::paths::LEASES_IMPORT) {
        return r;
    }
    let hook = s
        .on_import
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone();
    let note = hook.map(|f| f());
    let mut st = s.lock();
    st.imported.push(l);
    if let Some(n) = note {
        st.import_notes.push(n);
    }
    drop(st);
    axum::Json(serde_json::json!({})).into_response()
}

async fn g_leases(State(s): State<Shared>) -> Response {
    if let Some(r) = s.enter(&Method::GET, vop_contracts::guest::paths::LEASES) {
        return r;
    }
    axum::Json(s.lock().leases.clone()).into_response()
}

async fn g_admission(
    State(s): State<Shared>,
    axum::Json(a): axum::Json<CacheAdmission>,
) -> Response {
    if let Some(r) = s.enter(&Method::POST, vop_contracts::guest::paths::CACHE_ADMISSION) {
        return r;
    }
    s.lock().admission.push(a);
    axum::Json(CacheAdmissionStatus {
        state: a.state,
        since: a.since,
        changed: true,
    })
    .into_response()
}

fn applied() -> ConfigApplyResult {
    ConfigApplyResult {
        applied: true,
        backup: "config-fake.xml".into(),
        reloads: Vec::new(),
        rolled_back: false,
    }
}

async fn g_trust(State(s): State<Shared>) -> Response {
    if let Some(r) = s.enter(&Method::GET, vop_contracts::guest::paths::INSPECTION_CA) {
        return r;
    }
    axum::Json(s.lock().trust.clone()).into_response()
}

/// Replaces the vOPNsense CA entries like guestd: every trusted
/// certificate, the key on the signing generation only.
async fn g_set_trust(
    State(s): State<Shared>,
    axum::Json(u): axum::Json<InspectionTrustUpdate>,
) -> Response {
    if let Some(r) = s.enter(&Method::PUT, vop_contracts::guest::paths::INSPECTION_CA) {
        return r;
    }
    if u.validate().is_err() {
        return (
            StatusCode::UNPROCESSABLE_ENTITY,
            axum::Json(
                serde_json::json!({"code": "validation_failed", "message": "invalid trust update"}),
            ),
        )
            .into_response();
    }
    let signing = u.signing.as_ref().map(|k| k.generation);
    let status = InspectionTrustStatus {
        entries: u
            .trusted
            .iter()
            .map(|c| InspectionCaEntry {
                generation: c.generation,
                refid: vop_contracts::guest::trust::inspection_ca_refid(c.generation),
                sha256: c.fingerprint().unwrap_or_default(),
                has_key: Some(c.generation) == signing,
            })
            .collect(),
    };
    let mut st = s.lock();
    st.trust = status.clone();
    st.trust_updates.push(u);
    drop(st);
    axum::Json(InspectionTrustResult {
        status,
        apply: applied(),
        backups_scrubbed: 0,
        key_files_removed: Vec::new(),
    })
    .into_response()
}

async fn g_config_apply(
    State(s): State<Shared>,
    axum::Json(request): axum::Json<ConfigApply>,
) -> Response {
    if let Some(r) = s.enter(&Method::POST, vop_contracts::guest::paths::CONFIG_APPLY) {
        return r;
    }
    if request.validate().is_err() {
        return StatusCode::UNPROCESSABLE_ENTITY.into_response();
    }
    s.lock().config_applies.push(request);
    axum::Json(applied()).into_response()
}

async fn g_files(
    State(s): State<Shared>,
    axum::Json(req): axum::Json<GuestFileWriteRequest>,
) -> Response {
    if let Some(r) = s.enter(&Method::POST, vop_contracts::guest::paths::FILES) {
        return r;
    }
    s.lock().files.push(req);
    axum::Json(GuestFileWriteResult {
        applied: true,
        files: Vec::new(),
        reloads: Vec::new(),
        rolled_back: false,
    })
    .into_response()
}

async fn g_ids_rules(State(s): State<Shared>) -> Response {
    if let Some(r) = s.enter(&Method::GET, vop_contracts::guest::paths::IDS_RULES) {
        return r;
    }
    match s.lock().ids_rules.clone() {
        Some(f) => axum::Json(f).into_response(),
        None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn g_other(State(s): State<Shared>, method: Method, uri: Uri, _body: Bytes) -> Response {
    if let Some(r) = s.enter(&method, uri.path()) {
        return r;
    }
    (
        StatusCode::NOT_FOUND,
        axum::Json(serde_json::json!({"code": "not_found", "message": "not emulated"})),
    )
        .into_response()
}

/// The fake guest agent.
#[derive(Clone)]
pub struct FakeGuestd {
    addr: SocketAddr,
    shared: Shared,
    handshakes: Arc<AtomicU32>,
    refused: Arc<AtomicU32>,
    material: MtlsMaterial,
    stop: Arc<tokio::sync::watch::Sender<bool>>,
}

impl std::fmt::Debug for FakeGuestd {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FakeGuestd")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

impl FakeGuestd {
    /// Starts a healthy fake guest with fresh mTLS material.
    pub async fn start() -> Result<Self, GuestdError> {
        Self::start_with(MtlsMaterial::generate()?).await
    }

    /// Starts a healthy fake guest serving with `material`.
    pub async fn start_with(material: MtlsMaterial) -> Result<Self, GuestdError> {
        use vop_contracts::guest::paths as gp;
        let shared = Shared {
            st: Arc::new(Mutex::new(GuestState {
                health: Some(healthy_guest()),
                ..GuestState::default()
            })),
            health_calls: Arc::new(AtomicU32::new(0)),
            on_import: Arc::new(Mutex::new(None)),
        };
        let app: Router = Router::new()
            .route(gp::HEALTH, get(g_health))
            .route(gp::ALIAS, put(g_alias))
            .route(gp::PF_KILL_STATES, post(g_kill))
            .route(gp::LEASES_IMPORT, post(g_import))
            .route(gp::LEASES, get(g_leases))
            .route(gp::CACHE_ADMISSION, post(g_admission))
            .route(gp::INSPECTION_CA, get(g_trust).put(g_set_trust))
            .route(gp::CONFIG_APPLY, post(g_config_apply))
            .route(gp::FILES, post(g_files))
            .route(gp::IDS_RULES, get(g_ids_rules))
            .fallback(g_other)
            .with_state(shared.clone());
        let tls = material.server_config()?;
        let listener = tokio::net::TcpListener::bind(SocketAddr::new(GUEST_ADDR, 0)).await?;
        let addr = listener.local_addr()?;
        let handshakes = Arc::new(AtomicU32::new(0));
        let refused = Arc::new(AtomicU32::new(0));
        let stop = Arc::new(tokio::sync::watch::channel(false).0);
        let (h, r, mut stopped) = (handshakes.clone(), refused.clone(), stop.subscribe());
        tokio::spawn(async move {
            let acceptor = tokio_rustls::TlsAcceptor::from(tls);
            loop {
                let accepted = tokio::select! {
                    _ = stopped.changed() => break,
                    a = listener.accept() => a,
                };
                let Ok((tcp, _)) = accepted else { continue };
                let (acceptor, app, h, r) = (acceptor.clone(), app.clone(), h.clone(), r.clone());
                tokio::spawn(async move {
                    match acceptor.accept(tcp).await {
                        Ok(stream) => {
                            h.fetch_add(1, Ordering::SeqCst);
                            let svc = hyper_util::service::TowerToHyperService::new(app);
                            let _ = hyper_util::server::conn::auto::Builder::new(
                                hyper_util::rt::TokioExecutor::new(),
                            )
                            .serve_connection(hyper_util::rt::TokioIo::new(stream), svc)
                            .await;
                        }
                        Err(_) => {
                            r.fetch_add(1, Ordering::SeqCst);
                        }
                    }
                });
            }
        });
        Ok(FakeGuestd {
            addr,
            shared,
            handshakes,
            refused,
            material,
            stop,
        })
    }

    /// Listening address.
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// The mTLS material.
    pub fn material(&self) -> &MtlsMaterial {
        &self.material
    }

    /// Stops accepting new connections.
    pub fn stop(&self) {
        self.shared.lock().health = None;
        let _ = self.stop.send(true);
    }

    /// Sets the health answer (`None`: 503, guest agent down).
    pub fn set_health(&self, h: Option<GuestHealth>) {
        self.shared.lock().health = h;
    }

    /// Stops or starts one service in the health answer.
    pub fn set_service(&self, name: GuestServiceName, running: bool) {
        if let Some(h) = self.shared.lock().health.as_mut() {
            for s in &mut h.services {
                if s.name == name {
                    s.running = running;
                }
            }
        }
    }

    /// Answers `path` with HTTP `status` (`times` times, `None`: always).
    pub fn fail(&self, path: &str, status: u16, times: Option<u32>) {
        self.shared
            .lock()
            .faults
            .insert(path.to_owned(), (status, times));
    }

    /// Removes every scripted failure.
    pub fn clear_faults(&self) {
        self.shared.lock().faults.clear();
    }

    /// Sets the leases `GET /v1/leases` answers with.
    pub fn set_leases(&self, l: Leases) {
        self.shared.lock().leases = l;
    }

    /// Alias updates received.
    pub fn aliases(&self) -> Vec<AliasUpdate> {
        self.shared.lock().aliases.clone()
    }

    /// Installs the hook run on every lease import.
    pub fn on_import(&self, hook: ImportHook) {
        *self
            .shared
            .on_import
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook);
    }

    /// Results of the import hook, one per import received while installed.
    pub fn import_notes(&self) -> Vec<serde_json::Value> {
        self.shared.lock().import_notes.clone()
    }

    /// Lease imports received.
    pub fn imported(&self) -> Vec<Leases> {
        self.shared.lock().imported.clone()
    }

    /// State-kill requests received.
    pub fn killed(&self) -> Vec<PfKillStates> {
        self.shared.lock().killed.clone()
    }

    /// Cache admission changes received.
    pub fn admission(&self) -> Vec<CacheAdmission> {
        self.shared.lock().admission.clone()
    }

    /// Trust-store updates accepted (`PUT /v1/trust/inspection-ca`).
    pub fn trust_updates(&self) -> Vec<InspectionTrustUpdate> {
        self.shared.lock().trust_updates.clone()
    }

    /// The emulated vOPNsense CA entries.
    pub fn trust(&self) -> InspectionTrustStatus {
        self.shared.lock().trust.clone()
    }

    /// Configuration sections and reloads accepted (`POST /v1/config/apply`).
    pub fn config_applies(&self) -> Vec<ConfigApply> {
        self.shared.lock().config_applies.clone()
    }

    /// File writes accepted (`POST /v1/files`).
    pub fn files(&self) -> Vec<GuestFileWriteRequest> {
        self.shared.lock().files.clone()
    }

    /// Sets the IDS rule files `GET /v1/ids/rules` answers with (`None`:
    /// 503).
    pub fn set_ids_rules(&self, f: Option<IdsRuleFiles>) {
        self.shared.lock().ids_rules = f;
    }

    /// Every request (`METHOD /path`) served, in order.
    pub fn requests(&self) -> Vec<String> {
        self.shared.lock().requests.clone()
    }

    /// Health requests served.
    pub fn health_calls(&self) -> u32 {
        self.shared.health_calls.load(Ordering::SeqCst)
    }

    /// Completed mTLS handshakes.
    pub fn handshakes(&self) -> u32 {
        self.handshakes.load(Ordering::SeqCst)
    }

    /// Handshakes refused (no or foreign client certificate).
    pub fn refused(&self) -> u32 {
        self.refused.load(Ordering::SeqCst)
    }
}

/// Lifecycle provisioner that records the stages, can fail one, and
/// connects the controller's guest link to a [`FakeGuestd`] over mTLS.
#[derive(Debug)]
pub struct MtlsProvisioner {
    guest: FakeGuestd,
    calls: Mutex<Vec<String>>,
    fail: Mutex<Option<String>>,
}

impl MtlsProvisioner {
    /// A provisioner for `guest`.
    pub fn new(guest: FakeGuestd) -> Self {
        MtlsProvisioner {
            guest,
            calls: Mutex::new(Vec::new()),
            fail: Mutex::new(None),
        }
    }

    /// Makes the stage `name` (`prepare_image`, `prepare_disks`,
    /// `bootstrap`, `reconnect`) fail; `None` clears it.
    pub fn fail(&self, name: Option<&str>) {
        *self
            .fail
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = name.map(str::to_owned);
    }

    /// Recorded stages.
    pub fn calls(&self) -> Vec<String> {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn enter(&self, name: &str) -> Result<(), String> {
        self.calls
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .push(name.to_owned());
        if self
            .fail
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .as_deref()
            == Some(name)
        {
            return Err(format!("{name} failed (injected)"));
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl Provisioner for MtlsProvisioner {
    async fn prepare_image(
        &self,
        root: &Path,
        _cfg: &DesiredConfig,
        report: Reporter,
    ) -> Result<PreparedImage, String> {
        self.enter("prepare_image")?;
        report("image verified".into());
        Ok(PreparedImage {
            version: "26.7".into(),
            path: root.join("images/26.7/OPNsense-26.7-nano-amd64.img"),
            sha256: "00".repeat(32),
            ids_sha256: None,
            av_sha256: None,
        })
    }

    async fn prepare_disks(
        &self,
        _root: &Path,
        _image: &PreparedImage,
        _res: &VmResources,
        _report: Reporter,
    ) -> Result<(), String> {
        self.enter("prepare_disks")
    }

    async fn ensure_disks(
        &self,
        _root: &Path,
        _res: &VmResources,
        _running: bool,
        _report: Reporter,
    ) -> Result<(), String> {
        Ok(())
    }

    async fn bootstrap(
        &self,
        _req: &BootstrapRequest,
        link: &GuestLink,
        _opn: &OpnApiLink,
        report: Reporter,
    ) -> Result<(), String> {
        self.enter("bootstrap")?;
        report("first boot done".into());
        self.guest
            .material()
            .connect(link, self.guest.addr().port())
    }

    async fn reconnect(
        &self,
        _root: &Path,
        _cfg: &DesiredConfig,
        link: &GuestLink,
        _opn: &OpnApiLink,
    ) -> Result<bool, String> {
        self.enter("reconnect")?;
        self.guest
            .material()
            .connect(link, self.guest.addr().port())
            .map(|()| true)
    }
}

/// Health with every service running (re-export for tests).
pub fn healthy() -> GuestHealth {
    healthy_guest()
}

/// An empty prerequisite report (tests that need one).
pub fn no_prerequisites() -> api::PrerequisiteReport {
    api::PrerequisiteReport {
        items: vec![],
        conditions: vec![],
        advisories: vec![],
        notes: vec![],
    }
}
