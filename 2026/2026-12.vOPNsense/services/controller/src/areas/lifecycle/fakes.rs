//! Requirements: QUAL-001, PRE-001, PRE-003, VM-002, FAIL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42074ca2-dd52-494d-99a3-0460e6c513f5
//!
//! In-memory fakes of the lifecycle ports and a fake `vop-guestd` (an HTTP
//! server on `127.0.0.1` that the [`crate::guest::GuestLink`] points at),
//! for the unit tests of the area and the `tests/lifecycle_*.rs`
//! integration tests. Nothing here touches the host.

use super::ports::{
    BootstrapRequest, ConsolePort, GateSummary, HostPort, InstallerPort, LifecyclePorts, NicList,
    PreparedImage, PrereqSummary, Provisioner, Reporter,
};
use crate::app::AppState;
use crate::guest::{GuestLink, OpnApiLink};
use crate::privileged_client::FakePrivileged;
use async_trait::async_trait;
use axum::extract::{Path as AxPath, State};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post, put};
use parking_lot::Mutex;
use std::collections::{BTreeMap, VecDeque};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use uuid::Uuid;
use vop_contracts::api;
use vop_contracts::guest::{
    AliasUpdate, CacheAdmission, CacheAdmissionStatus, DiskUse, GuestHealth, GuestServiceName,
    IfaceCarrier, Leases, PfKillStates, PfKillStatesResult, ServiceHealth,
};
use vop_contracts::privileged::{
    FallbackCheckKind, FallbackCheckResult, FallbackVerifyReport, HostForwardingStatus, PrivOp,
    PrivOutput, SysctlReading,
};
use vop_domain::config::{DesiredConfig, VmResources};
use vop_domain::{Bytes, UtcTimestamp};
use vop_host::advisories::HostChecks;
use vop_host::hypervisors::{
    DetectionStatus, DetectorReport, EvidenceSource, ExclusivityReport, ForeignVmEntry,
    HypervisorKind, VmRunState,
};
use vop_network::mgmt::MgmtDiscovery;
use vop_storage::fsprobe::FakeFsProbe;

/// A guest whose every service runs, pf enabled.
pub fn healthy_guest() -> GuestHealth {
    use GuestServiceName as S;
    GuestHealth {
        collected_at: UtcTimestamp::now(),
        services: [
            S::Squid,
            S::SquidCache,
            S::CIcap,
            S::Clamd,
            S::Freshclam,
            S::SuricataNetwork,
            S::SuricataPayload,
            S::Icapd,
            S::Unbound,
            S::Dhcp,
            S::Pf,
        ]
        .into_iter()
        .map(|name| ServiceHealth {
            name,
            running: true,
            detail: String::new(),
        })
        .collect(),
        pf_enabled: true,
        pf_states: 10,
        interfaces: vec![IfaceCarrier {
            name: "vtnet0".into(),
            carrier: true,
            speed_mbps: Some(10_000),
        }],
        disks: vec![DiskUse {
            mount: "/".into(),
            total: Bytes::new(40 << 30),
            used: Bytes::new(4 << 30),
        }],
        bundle_version: "1.0.0".into(),
        freebsd_version: "15.0-RELEASE".into(),
        opnsense_version: "26.7".into(),
    }
}

/// The NIC list matching [`crate::testkit::valid_config`] (enp1s0 WAN,
/// enp2s0 LAN).
pub fn inventory_nics() -> Vec<api::NicInfo> {
    let cfg = crate::testkit::valid_config();
    [cfg.interfaces.wan, cfg.interfaces.lan]
        .into_iter()
        .flatten()
        .map(|identity| api::NicInfo {
            identity,
            driver: "igc".into(),
            carrier: Some(true),
            speed_mbps: Some(2500),
            addresses: vec![],
            default_route: false,
            iommu_group: None,
            sriov: false,
            role: None,
            master: None,
            networkd_file: None,
            nm_state: None,
            nm_connection: None,
        })
        .collect()
}

/// A foreign VM entry (VM-002 tests).
pub fn foreign_vm(name: &str) -> ForeignVmEntry {
    ForeignVmEntry {
        kind: HypervisorKind::LibvirtSystem,
        name: name.into(),
        id: name.into(),
        state: VmRunState::Running,
        owner: None,
        pid: Some(4242),
        source: EvidenceSource::Cli,
        project: None,
    }
}

/// An exclusivity report with `vms` detected by libvirt.
pub fn exclusivity_with(vms: Vec<ForeignVmEntry>) -> ExclusivityReport {
    let status = if vms.is_empty() {
        DetectionStatus::NotPresent
    } else {
        DetectionStatus::Detected { vms }
    };
    ExclusivityReport::from_detectors(vec![DetectorReport {
        kind: HypervisorKind::LibvirtSystem,
        scope: "libvirt (qemu:///system)".into(),
        status,
        methods: vec!["cli".into()],
        scan_only: false,
        notes: vec![],
    }])
}

/// An exclusivity report with one inaccessible detector.
pub fn exclusivity_inaccessible() -> ExclusivityReport {
    ExclusivityReport::from_detectors(vec![DetectorReport {
        kind: HypervisorKind::VirtualBox,
        scope: "VirtualBox".into(),
        status: DetectionStatus::Inaccessible {
            reason: "VBoxManage failed".into(),
        },
        methods: vec!["cli".into()],
        scan_only: false,
        notes: vec![],
    }])
}

#[derive(Debug)]
struct HostState {
    gate: GateSummary,
    prereq: PrereqSummary,
    nics: Vec<api::NicInfo>,
    exclusivity: VecDeque<ExclusivityReport>,
    last_exclusivity: ExclusivityReport,
    mgmt: MgmtDiscovery,
    inventories: u32,
    bridges: BTreeMap<String, Vec<String>>,
    advisories: HostChecks,
    advisory_roles: Vec<BTreeMap<String, String>>,
    nic_lists: u32,
    nic_errors: Vec<String>,
}

/// Fake host discovery.
#[derive(Debug)]
pub struct FakeHost {
    st: Mutex<HostState>,
}

impl Default for FakeHost {
    fn default() -> Self {
        Self::new()
    }
}

impl FakeHost {
    /// A host that passes the gate, has every prerequisite and no foreign
    /// VM.
    pub fn new() -> Self {
        FakeHost {
            st: Mutex::new(HostState {
                gate: GateSummary {
                    passed: true,
                    reasons: vec![],
                },
                prereq: PrereqSummary {
                    report: api::PrerequisiteReport {
                        items: vec![api::PrerequisiteItem {
                            package: "qemu-system-x86".into(),
                            installed: Some("1:10.0".into()),
                            candidate: Some("1:10.0".into()),
                            satisfied: true,
                        }],
                        conditions: vec![],
                        advisories: vec![],
                        notes: vec![],
                    },
                    blocking: vec![],
                    install_plan: None,
                    service_plan: vec![],
                    gate_passed: true,
                },
                nics: inventory_nics(),
                exclusivity: VecDeque::new(),
                last_exclusivity: exclusivity_with(vec![]),
                mgmt: MgmtDiscovery::default(),
                inventories: 0,
                bridges: inventory_nics()
                    .into_iter()
                    .zip(["br-wan", "br-lan"])
                    .map(|(n, b)| (b.to_owned(), vec![n.identity.name]))
                    .collect(),
                advisories: HostChecks::default(),
                advisory_roles: Vec::new(),
                nic_lists: 0,
                nic_errors: Vec::new(),
            }),
        }
    }

    /// Fails the OS gate with `reason`.
    pub fn fail_gate(&self, reason: &str) {
        let mut s = self.st.lock();
        s.gate = GateSummary {
            passed: false,
            reasons: vec![reason.into()],
        };
    }

    /// Passes the OS gate again.
    pub fn pass_gate(&self) {
        self.st.lock().gate = GateSummary {
            passed: true,
            reasons: vec![],
        };
    }

    /// Makes `package` missing (blocking, with an install plan).
    pub fn missing_package(&self, package: &str) {
        let mut s = self.st.lock();
        s.prereq.report.items.push(api::PrerequisiteItem {
            package: package.into(),
            installed: None,
            candidate: Some("1.0".into()),
            satisfied: false,
        });
        s.prereq
            .blocking
            .push(format!("{package} is not installed"));
        s.prereq.install_plan = Some(PrivOp::InstallPackages {
            names: vec![package.into()],
        });
    }

    /// Marks every package installed again.
    pub fn satisfy_packages(&self) {
        let mut s = self.st.lock();
        for i in &mut s.prereq.report.items {
            i.satisfied = true;
        }
        s.prereq.blocking.clear();
        s.prereq.install_plan = None;
    }

    /// Queues exclusivity reports (the last one repeats).
    pub fn queue_exclusivity(&self, reports: Vec<ExclusivityReport>) {
        let mut s = self.st.lock();
        s.exclusivity.extend(reports);
    }

    /// Replaces the NIC list.
    pub fn set_nics(&self, nics: Vec<api::NicInfo>) {
        self.st.lock().nics = nics;
    }

    /// Replaces the management discovery.
    pub fn set_mgmt(&self, mgmt: MgmtDiscovery) {
        self.st.lock().mgmt = mgmt;
    }

    /// Replaces the members of `bridge` (`None` removes the bridge).
    pub fn set_bridge(&self, bridge: &str, members: Option<Vec<String>>) {
        let mut s = self.st.lock();
        match members {
            Some(m) => s.bridges.insert(bridge.to_owned(), m),
            None => s.bridges.remove(bridge),
        };
    }

    /// Number of inventories collected.
    pub fn inventories(&self) -> u32 {
        self.st.lock().inventories
    }

    /// Replaces the host advisories and notes ([`HostPort::advisories`]).
    pub fn set_advisories(&self, advisories: Vec<api::HostAdvisory>, notes: Vec<String>) {
        self.st.lock().advisories = HostChecks { advisories, notes };
    }

    /// The roles passed to the last [`HostPort::advisories`] call.
    pub fn advisory_roles(&self) -> Option<BTreeMap<String, String>> {
        self.st.lock().advisory_roles.last().cloned()
    }

    /// The roles passed to every [`HostPort::advisories`] call, in order.
    pub fn advisory_role_calls(&self) -> Vec<BTreeMap<String, String>> {
        self.st.lock().advisory_roles.clone()
    }

    /// Number of [`HostPort::nics`] calls.
    pub fn nic_lists(&self) -> u32 {
        self.st.lock().nic_lists
    }

    /// Collection errors [`HostPort::nics`] reports next to the NICs.
    pub fn set_nic_errors(&self, errors: Vec<String>) {
        self.st.lock().nic_errors = errors;
    }
}

#[async_trait]
impl HostPort for FakeHost {
    async fn gate(&self) -> GateSummary {
        self.st.lock().gate.clone()
    }

    async fn prerequisites(&self) -> PrereqSummary {
        self.st.lock().prereq.clone()
    }

    async fn inventory(
        &self,
        _runtime_root: Option<&Path>,
        _own_vm: Option<Uuid>,
        roles: &BTreeMap<String, String>,
    ) -> api::HostInventory {
        let mut s = self.st.lock();
        s.inventories += 1;
        let nics = s
            .nics
            .iter()
            .cloned()
            .map(|mut n| {
                n.role = roles.get(&n.identity.stable_id()).cloned();
                n
            })
            .collect();
        api::HostInventory {
            collected_at: UtcTimestamp::now(),
            os: "Ubuntu 26.04 LTS".into(),
            kernel: "7.0.0".into(),
            cpus: 16,
            memory: Bytes::new(32 << 30),
            kvm: true,
            iommu: true,
            nics,
            fs_total: Some(Bytes::new(1 << 40)),
            fs_free: Some(Bytes::new(1 << 39)),
            ..Default::default()
        }
    }

    async fn advisories(&self, roles: &BTreeMap<String, String>) -> HostChecks {
        let mut s = self.st.lock();
        s.advisory_roles.push(roles.clone());
        s.advisories.clone()
    }

    async fn nics(&self, roles: &BTreeMap<String, String>) -> NicList {
        let mut s = self.st.lock();
        s.nic_lists += 1;
        NicList {
            nics: s
                .nics
                .iter()
                .cloned()
                .map(|mut n| {
                    n.role = roles.get(&n.identity.stable_id()).cloned();
                    n
                })
                .collect(),
            errors: s.nic_errors.clone(),
        }
    }

    async fn exclusivity(&self, _own_vm: Option<Uuid>) -> ExclusivityReport {
        let mut s = self.st.lock();
        if let Some(r) = s.exclusivity.pop_front() {
            s.last_exclusivity = r;
        }
        s.last_exclusivity.clone()
    }

    async fn mgmt_discovery(&self) -> MgmtDiscovery {
        self.st.lock().mgmt.clone()
    }

    async fn bridge_members(&self, bridge: &str) -> Option<Vec<String>> {
        self.st.lock().bridges.get(bridge).cloned()
    }
}

/// Fake provisioner: records the calls, can fail a stage, and connects the
/// guest link to a [`FakeGuest`].
#[derive(Debug, Default)]
pub struct FakeProvisioner {
    calls: Mutex<Vec<String>>,
    fail: Mutex<Option<String>>,
    guest_url: Mutex<Option<String>>,
    disks: Mutex<Vec<(VmResources, bool)>>,
}

impl FakeProvisioner {
    /// A provisioner whose bootstrap connects to `guest`.
    pub fn new(guest: Option<&FakeGuest>) -> Self {
        FakeProvisioner {
            calls: Mutex::new(Vec::new()),
            fail: Mutex::new(None),
            guest_url: Mutex::new(guest.map(FakeGuest::url)),
            disks: Mutex::new(Vec::new()),
        }
    }

    /// Recorded `ensure_disks` requests (resources, VM running).
    pub fn disks(&self) -> Vec<(VmResources, bool)> {
        self.disks.lock().clone()
    }

    /// Makes the stage `name` (`prepare_image`, `prepare_disks`,
    /// `bootstrap`) fail.
    pub fn fail(&self, name: &str) {
        *self.fail.lock() = Some(name.to_owned());
    }

    /// Recorded stages.
    pub fn calls(&self) -> Vec<String> {
        self.calls.lock().clone()
    }

    fn enter(&self, name: &str) -> Result<(), String> {
        self.calls.lock().push(name.to_owned());
        if self.fail.lock().as_deref() == Some(name) {
            return Err(format!("{name} failed (injected)"));
        }
        Ok(())
    }

    fn connect(&self, link: &GuestLink) -> Result<bool, String> {
        let Some(url) = self.guest_url.lock().clone() else {
            return Ok(false);
        };
        let base = reqwest::Url::parse(&url).map_err(|e| e.to_string())?;
        let http = reqwest::Client::builder()
            .no_proxy()
            .build()
            .map_err(|e| e.to_string())?;
        link.set(base, http);
        Ok(true)
    }
}

#[async_trait]
impl Provisioner for FakeProvisioner {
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
        _resources: &VmResources,
        _report: Reporter,
    ) -> Result<(), String> {
        self.enter("prepare_disks")
    }

    async fn ensure_disks(
        &self,
        _root: &Path,
        resources: &VmResources,
        running: bool,
        _report: Reporter,
    ) -> Result<(), String> {
        self.disks.lock().push((resources.clone(), running));
        if self.fail.lock().as_deref() == Some("ensure_disks") {
            return Err("ensure_disks failed (injected)".into());
        }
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
        self.connect(link).map(|_| ())
    }

    async fn reconnect(
        &self,
        _root: &Path,
        _cfg: &DesiredConfig,
        link: &GuestLink,
        _opn: &OpnApiLink,
    ) -> Result<bool, String> {
        self.enter("reconnect")?;
        self.connect(link)
    }
}

/// Fake console.
#[derive(Debug, Default)]
pub struct FakeConsole {
    /// Lines returned.
    pub lines: Mutex<Vec<String>>,
}

#[async_trait]
impl ConsolePort for FakeConsole {
    async fn tail(&self, max_lines: usize) -> Result<api::ConsoleTail, String> {
        let lines = self.lines.lock().clone();
        if lines.is_empty() {
            return Err("console not available".into());
        }
        let skip = lines.len().saturating_sub(max_lines);
        Ok(api::ConsoleTail {
            truncated: skip > 0,
            lines: lines.into_iter().skip(skip).collect(),
        })
    }
}

/// Fake installer.
#[derive(Debug, Default)]
pub struct FakeInstaller {
    /// Runtime roots installed for.
    pub installs: Mutex<Vec<PathBuf>>,
    /// Refuse (authorization denied).
    pub deny: AtomicBool,
}

#[async_trait]
impl InstallerPort for FakeInstaller {
    async fn install_service(&self, runtime_root: &Path) -> Result<(), String> {
        if self.deny.load(Ordering::SeqCst) {
            return Err("authorization denied (polkit)".into());
        }
        self.installs.lock().push(runtime_root.to_path_buf());
        Ok(())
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
    applies: Vec<vop_contracts::guest::ConfigApply>,
    link_layer: Vec<vop_contracts::pfrules::ether::LinkLayerPolicy>,
    /// HTTP status of the link-layer endpoint (0 = 200).
    link_layer_status: u16,
    link_layer_ineffective: bool,
}

/// A fake `vop-guestd` over plain HTTP on `127.0.0.1`.
#[derive(Debug, Clone)]
pub struct FakeGuest {
    addr: SocketAddr,
    st: Arc<Mutex<GuestState>>,
    health_calls: Arc<AtomicU32>,
}

type GuestShared = (Arc<Mutex<GuestState>>, Arc<AtomicU32>);

async fn g_health(State((st, n)): State<GuestShared>) -> Response {
    n.fetch_add(1, Ordering::SeqCst);
    match st.lock().health.clone() {
        Some(h) => axum::Json(h).into_response(),
        None => StatusCode::SERVICE_UNAVAILABLE.into_response(),
    }
}

async fn g_alias(
    State((st, _)): State<GuestShared>,
    AxPath(_name): AxPath<String>,
    axum::Json(u): axum::Json<AliasUpdate>,
) -> Response {
    st.lock().aliases.push(u);
    axum::Json(serde_json::json!({})).into_response()
}

async fn g_kill(
    State((st, _)): State<GuestShared>,
    axum::Json(k): axum::Json<PfKillStates>,
) -> Response {
    let killed = u64::try_from(k.addrs.len()).unwrap_or(0);
    st.lock().killed.push(k);
    axum::Json(PfKillStatesResult { killed }).into_response()
}

async fn g_import(
    State((st, _)): State<GuestShared>,
    axum::Json(l): axum::Json<Leases>,
) -> Response {
    st.lock().imported.push(l);
    axum::Json(serde_json::json!({})).into_response()
}

async fn g_link_layer(
    State((st, _)): State<GuestShared>,
    axum::Json(p): axum::Json<vop_contracts::pfrules::ether::LinkLayerPolicy>,
) -> Response {
    let mut s = st.lock();
    if s.link_layer_status > 299 {
        return StatusCode::from_u16(s.link_layer_status)
            .unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
            .into_response();
    }
    let effective = !s.link_layer_ineffective;
    let status = vop_contracts::pfrules::ether::LinkLayerStatus {
        ether_rules: p.ether.len(),
        tagged_rules: p.tagged.len(),
        anchor_loaded: true,
        hooks_loaded: effective,
        hooks_restored: false,
        effective,
        detail: (!effective).then(|| "hooks missing".to_owned()),
        policy_sha256: Some(p.digest()),
    };
    s.link_layer.push(p);
    axum::Json(status).into_response()
}

async fn g_apply(
    State((st, _)): State<GuestShared>,
    axum::Json(a): axum::Json<vop_contracts::guest::ConfigApply>,
) -> Response {
    st.lock().applies.push(a);
    axum::Json(vop_contracts::guest::ConfigApplyResult {
        applied: true,
        backup: "/conf/backup/config-1.xml".into(),
        reloads: Vec::new(),
        rolled_back: false,
    })
    .into_response()
}

async fn g_leases(State((st, _)): State<GuestShared>) -> Response {
    axum::Json(st.lock().leases.clone()).into_response()
}

async fn g_admission(
    State((st, _)): State<GuestShared>,
    axum::Json(a): axum::Json<CacheAdmission>,
) -> Response {
    st.lock().admission.push(a);
    axum::Json(CacheAdmissionStatus {
        state: a.state,
        since: a.since,
        changed: true,
    })
    .into_response()
}

impl FakeGuest {
    /// Starts the fake guest (healthy) on an ephemeral loopback port.
    pub async fn start() -> std::io::Result<Self> {
        use vop_contracts::guest::paths as gp;
        let st = Arc::new(Mutex::new(GuestState {
            health: Some(healthy_guest()),
            ..GuestState::default()
        }));
        let n = Arc::new(AtomicU32::new(0));
        let app = axum::Router::new()
            .route(gp::HEALTH, get(g_health))
            .route(gp::ALIAS, put(g_alias))
            .route(gp::PF_KILL_STATES, post(g_kill))
            .route(gp::LEASES_IMPORT, post(g_import))
            .route(gp::LEASES, get(g_leases))
            .route(gp::CACHE_ADMISSION, post(g_admission))
            .route(gp::CONFIG_APPLY, post(g_apply))
            .route(
                vop_contracts::pfrules::ether::LINK_LAYER_PATH,
                put(g_link_layer),
            )
            .with_state((st.clone(), n.clone()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        tokio::spawn(async move {
            if let Err(e) = axum::serve(listener, app).await {
                tracing::warn!(error = %e, "fake guest stopped");
            }
        });
        Ok(FakeGuest {
            addr,
            st,
            health_calls: n,
        })
    }

    /// Base URL.
    pub fn url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    /// Sets the health answer (`None`: 503, guest agent down).
    pub fn set_health(&self, h: Option<GuestHealth>) {
        self.st.lock().health = h;
    }

    /// Stops or starts one service.
    pub fn set_service(&self, name: GuestServiceName, running: bool) {
        if let Some(h) = self.st.lock().health.as_mut() {
            for s in &mut h.services {
                if s.name == name {
                    s.running = running;
                }
            }
        }
    }

    /// Sets the leases `GET /v1/leases` answers with.
    pub fn set_leases(&self, leases: Leases) {
        self.st.lock().leases = leases;
    }

    /// Alias updates received.
    pub fn aliases(&self) -> Vec<AliasUpdate> {
        self.st.lock().aliases.clone()
    }

    /// Lease imports received.
    pub fn imported(&self) -> Vec<Leases> {
        self.st.lock().imported.clone()
    }

    /// State-kill requests received.
    pub fn killed(&self) -> Vec<PfKillStates> {
        self.st.lock().killed.clone()
    }

    /// Cache admission changes received.
    pub fn admission(&self) -> Vec<CacheAdmission> {
        self.st.lock().admission.clone()
    }

    /// Configuration applies received.
    pub fn applies(&self) -> Vec<vop_contracts::guest::ConfigApply> {
        self.st.lock().applies.clone()
    }

    /// Link-layer policies received.
    pub fn link_layer(&self) -> Vec<vop_contracts::pfrules::ether::LinkLayerPolicy> {
        self.st.lock().link_layer.clone()
    }

    /// Answers the link-layer endpoint with `status` (200 = normal).
    pub fn set_link_layer_status(&self, status: u16) {
        self.st.lock().link_layer_status = status;
    }

    /// Reports the link-layer classification as not effective (200 with
    /// `effective: false`).
    pub fn set_link_layer_ineffective(&self, ineffective: bool) {
        self.st.lock().link_layer_ineffective = ineffective;
    }

    /// Health requests served.
    pub fn health_calls(&self) -> u32 {
        self.health_calls.load(Ordering::SeqCst)
    }
}

/// A host forwarding status: boot guard, fallback table and route guard
/// as given, forwarding on only with the fallback.
pub fn forwarding(boot_guard: bool, fallback: bool, route_guard: bool) -> HostForwardingStatus {
    HostForwardingStatus {
        boot_guard_loaded: boot_guard,
        bridge_table_loaded: true,
        fallback_loaded: fallback,
        route_guard_loaded: route_guard,
        forwarding: ["net.ipv4.ip_forward", "net.ipv6.conf.all.forwarding"]
            .iter()
            .map(|k| SysctlReading {
                key: (*k).to_owned(),
                value: Some(if fallback { "1" } else { "0" }.to_owned()),
            })
            .collect(),
    }
}

/// A fallback verification with every check passed.
pub fn fallback_passed() -> FallbackVerifyReport {
    FallbackVerifyReport {
        checked_at: UtcTimestamp::now(),
        checks: vop_contracts::privileged::REQUIRED_FALLBACK_CHECKS
            .iter()
            .chain([FallbackCheckKind::FallbackTable].iter())
            .map(|k| FallbackCheckResult {
                check: *k,
                passed: true,
                detail: String::new(),
            })
            .collect(),
    }
}

/// Queues `n` answers for the read-only helper queries recovery makes
/// (forwarding status with both guards loaded, fallback verification passed,
/// fallback deactivation with empty leases).
pub fn script_helper_queries(p: &FakePrivileged, n: usize) {
    for _ in 0..n {
        p.script(
            PrivOp::HostForwardingStatus.name(),
            Ok(PrivOutput::ForwardingStatus {
                status: forwarding(true, false, true),
            }),
        );
        p.script(
            PrivOp::FallbackVerify.name(),
            Ok(PrivOutput::FallbackChecks {
                report: fallback_passed(),
            }),
        );
        p.script(
            PrivOp::FallbackDeactivate.name(),
            Ok(PrivOutput::FallbackDeactivated {
                message: "fallback down".into(),
                leases: Some(Leases::default()),
            }),
        );
    }
}

/// The fakes installed by [`install`].
#[derive(Debug, Clone)]
pub struct Fakes {
    /// Host.
    pub host: Arc<FakeHost>,
    /// Provisioner.
    pub provisioner: Arc<FakeProvisioner>,
    /// Console.
    pub console: Arc<FakeConsole>,
    /// Installer.
    pub installer: Arc<FakeInstaller>,
    /// Filesystem probe (ext4 everywhere under `/`).
    pub fs_probe: Arc<FakeFsProbe>,
    /// Guest.
    pub guest: FakeGuest,
}

/// Starts a [`FakeGuest`], installs fake ports and fast timings on `ctx`.
pub async fn install(ctx: &AppState) -> std::io::Result<Fakes> {
    let guest = FakeGuest::start().await?;
    let f = Fakes {
        host: Arc::new(FakeHost::new()),
        provisioner: Arc::new(FakeProvisioner::new(Some(&guest))),
        console: Arc::new(FakeConsole::default()),
        installer: Arc::new(FakeInstaller::default()),
        fs_probe: Arc::new(FakeFsProbe::ext4("/", u64::MAX / 4)),
        guest,
    };
    ctx.areas.lifecycle.install_ports(LifecyclePorts {
        host: f.host.clone(),
        provisioner: f.provisioner.clone(),
        console: f.console.clone(),
        installer: f.installer.clone(),
        fs_probe: f.fs_probe.clone(),
        forbidden_roots: vec![],
    });
    ctx.areas.lifecycle.set_tuning(super::Tuning::fast());
    super::hooks::install(ctx);
    Ok(f)
}

/// An in-process controller with the lifecycle fakes, driven through the
/// HTTP router (integration tests).
#[derive(Debug, Clone)]
pub struct Harness {
    /// The fake application.
    pub app: crate::app::FakeApp,
    /// Lifecycle fakes.
    pub fakes: Fakes,
    /// The API router.
    pub router: axum::Router,
}

impl Harness {
    /// A harness with its state below `dir`.
    pub async fn new(dir: &Path, mode: crate::app::Mode) -> Result<Self, String> {
        let app = crate::app::AppContext::fake_with(dir, mode).map_err(|e| e.to_string())?;
        let fakes = install(&app.ctx).await.map_err(|e| e.to_string())?;
        script_helper_queries(&app.privileged, 2_000);
        let router = crate::api::router(app.ctx.clone());
        Ok(Harness { app, fakes, router })
    }

    /// The application.
    pub fn ctx(&self) -> &AppState {
        &self.app.ctx
    }

    /// Initializes a runtime root at `path` (fake ext4 filesystem).
    pub fn runtime_root(&self, path: &Path) -> Result<(), String> {
        let probe = Arc::new(FakeFsProbe::ext4("/", u64::MAX / 4));
        let root = vop_storage::RuntimeRoot::initialize_new_with(
            path,
            probe,
            vop_storage::RootPolicy {
                forbidden_prefixes: vec![],
                min_free_bytes: 0,
            },
        )
        .map_err(|e| e.to_string())?;
        self.ctx().set_runtime_root(root);
        Ok(())
    }

    /// `method /api/v1<path>` as the admin operator over the socket.
    pub async fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> (u16, serde_json::Value) {
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let mut b = axum::http::Request::builder()
            .method(method)
            .uri(format!("/api/v1{path}"));
        if body.is_some() {
            b = b.header("content-type", "application/json");
        }
        let Ok(mut req) = b.body(axum::body::Body::from(
            body.map(|v| v.to_string()).unwrap_or_default(),
        )) else {
            return (0, serde_json::Value::Null);
        };
        req.extensions_mut().insert(crate::auth::ConnInfo::Uds {
            uid: crate::testkit::operator().uid,
            gid: crate::testkit::operator().uid,
            pid: Some(1),
        });
        let Ok(resp) = self.router.clone().oneshot(req).await;
        let status = resp.status().as_u16();
        let bytes = resp
            .into_body()
            .collect()
            .await
            .map(|b| b.to_bytes())
            .unwrap_or_default();
        (
            status,
            serde_json::from_slice(&bytes).unwrap_or(serde_json::Value::Null),
        )
    }

    /// Creates and plans a draft of `cfg`; returns its id and plan hash.
    pub async fn planned_draft(
        &self,
        cfg: DesiredConfig,
    ) -> Result<(vop_domain::ids::RevisionId, String), String> {
        let ctx = self.ctx();
        let d = ctx
            .config_txn
            .create_draft(
                &crate::testkit::operator(),
                api::CreateDraft {
                    config: Some(cfg),
                    ..api::CreateDraft::default()
                },
            )
            .map_err(|e| e.message)?;
        let p = ctx.config_txn.plan(d.id).await.map_err(|e| e.message)?;
        Ok((d.id, p.plan_hash))
    }

    /// Waits for operation `id` (given as the JSON of `OperationAccepted`).
    pub async fn wait_op(
        &self,
        accepted: &serde_json::Value,
    ) -> Option<vop_domain::operation::Operation> {
        let id: vop_domain::ids::OperationId =
            serde_json::from_value(accepted.get("operation_id")?.clone()).ok()?;
        tokio::time::timeout(std::time::Duration::from_secs(60), self.ctx().ops.wait(id))
            .await
            .ok()
            .flatten()
    }

    /// Polls `f` every 10 ms for up to `secs` seconds.
    pub async fn until(&self, secs: u64, f: impl Fn(&Self) -> bool) -> bool {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(secs);
        loop {
            if f(self) {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    }

    /// Names of the privileged operations requested so far, in order.
    pub fn priv_ops(&self) -> Vec<String> {
        self.app
            .privileged
            .requests()
            .iter()
            .map(|r| match &r.op {
                PrivOp::NftApply { table, ruleset } => {
                    let removal = !ruleset.contains("chain");
                    format!("nft_apply:{table}{}", if removal { ":remove" } else { "" })
                }
                op => op.name().to_owned(),
            })
            .collect()
    }

    /// The managed domain UUID.
    pub fn vm(&self) -> Option<Uuid> {
        super::support::vm_uuid(self.ctx())
    }

    /// True when both forwarding links of the managed domain are up.
    pub fn links_up(&self) -> bool {
        use vop_virt::domain_xml::{LinkState, TAP_LAN, TAP_WAN};
        let Some(d) = self.vm().and_then(|u| self.app.hypervisor.domain(u)) else {
            return false;
        };
        [TAP_WAN, TAP_LAN]
            .iter()
            .all(|t| d.links.get(*t) == Some(&LinkState::Up))
    }

    /// True when the managed domain runs.
    pub fn vm_running(&self) -> bool {
        self.vm()
            .and_then(|u| self.app.hypervisor.domain(u))
            .is_some_and(|d| d.state == vop_virt::DomainState::Running)
    }

    /// Activates `cfg` through `POST /setup/activate` (runtime root under
    /// `root`, every approval of the flow granted) and waits for the
    /// operation.
    pub async fn activate(
        &self,
        root: &Path,
        cfg: DesiredConfig,
    ) -> Result<vop_domain::operation::Operation, String> {
        if self.ctx().runtime_root().is_none() {
            self.runtime_root(root)?;
        }
        let (draft, plan_hash) = self.planned_draft(cfg).await?;
        let (status, body) = self
            .call(
                "POST",
                "/setup/activate",
                Some(serde_json::json!({ "draft": draft, "plan_hash": plan_hash, "confirmation": "ACTIVATE" })),
            )
            .await;
        if status != 202 {
            return Err(format!("activate: {status} {body}"));
        }
        self.wait_op(&body)
            .await
            .ok_or_else(|| "activation did not finish".to_owned())
    }

    /// Enrolls an active client on `LAN` (MAC `02:00:00:00:00:01`) whose
    /// addresses the guest reports (DHCPv4 lease `192.168.1.10`, NDP
    /// `fd00::abcd`) and runs the proxy area's classification once (lease
    /// ingestion, table push, forwarding to recovery). Returns the
    /// client's IPv4 and IPv6 host entries.
    pub async fn enroll_client(&self) -> Result<(ipnet::IpNet, ipnet::IpNet), String> {
        use vop_domain::enrollment::{
            Client, ClientBinding, ClientKind, ClientStatus, ProbeResult,
        };
        let ctx = self.ctx();
        let now = ctx.clock.now();
        let c = Client {
            id: vop_domain::ids::ClientId::new(),
            display_name: "laptop".into(),
            kind: ClientKind::Device,
            status: ClientStatus::Active,
            reason: None,
            policy_id: None,
            ca_generation: Some(1),
            ca_fp_sha256: None,
            last_probe_at: Some(now),
            last_probe_result: Some(ProbeResult::Verified),
            trust_failed: false,
            created_at: now,
            updated_at: now,
        };
        let mac: vop_domain::network::MacAddr =
            "02:00:00:00:00:01".parse().map_err(|_| "mac".to_owned())?;
        let v4: std::net::Ipv4Addr = "192.168.1.10".parse().map_err(|_| "v4".to_owned())?;
        let v6: std::net::Ipv6Addr = "fd00::abcd".parse().map_err(|_| "v6".to_owned())?;
        let b = ClientBinding {
            client_id: c.id,
            mac,
            dhcp4_reservation: Some(v4),
            duid: None,
            ipv6_static: None,
            vlan_id: None,
            network_id: "LAN".into(),
            verified_at: Some(now),
            conflict: false,
        };
        crate::areas::proxy_ca_cache::store::insert(&ctx.db, &c, &b).map_err(|e| e.message)?;
        self.fakes.guest.set_leases(Leases {
            collected_at: now,
            dhcp4: vec![vop_contracts::guest::Lease4 {
                network: "LAN".into(),
                mac,
                ip: v4,
                hostname: None,
                client_id: None,
                expires_at: UtcTimestamp(now.0 + 3_600_000),
            }],
            ..Leases::default()
        });
        ctx.areas
            .proxy_ca_cache
            .ingest_ndp(&[vop_contracts::guest::NdpObservation {
                network: "LAN".into(),
                address: v6,
                mac,
                seen_at: now,
            }]);
        crate::areas::proxy_ca_cache::clients::periodic(ctx)
            .await
            .map_err(|e| e.message)?;
        Ok((
            ipnet::IpNet::V4(ipnet::Ipv4Net::from(v4)),
            ipnet::IpNet::V6(ipnet::Ipv6Net::from(v6)),
        ))
    }

    /// Simulates a controller restart of the in-memory state the
    /// lifecycle and proxy areas keep: background work stopped, the
    /// forwarded enrolled set and the classification (observations, pushed
    /// tables) forgotten, persisted lifecycle facts read again from disk.
    pub fn forget_process_state(&self) {
        let ctx = self.ctx();
        ctx.areas.lifecycle.stop();
        *ctx.areas.lifecycle.enrolled.lock() = None;
        ctx.areas.lifecycle.store(ctx).invalidate();
        *ctx.areas.proxy_ca_cache.enroll.lock() = Default::default();
    }

    /// The last update of pf table `name` the guest received.
    pub fn last_alias(&self, name: &str) -> Option<AliasUpdate> {
        self.fakes
            .guest
            .aliases()
            .into_iter()
            .rev()
            .find(|a| a.name == name)
    }

    /// Decides every pending approval (`approve` or `deny`) through the
    /// API; returns how many were decided.
    pub async fn decide_pending(&self, approve: bool) -> usize {
        let (_, body) = self.call("GET", "/approvals", None).await;
        let mut n = 0;
        let items = body
            .get("approvals")
            .and_then(|a| a.as_array())
            .cloned()
            .unwrap_or_default();
        for a in items {
            if !a.get("decision").is_none_or(serde_json::Value::is_null) {
                continue;
            }
            let Some(id) = a.get("id").and_then(|v| v.as_str()) else {
                continue;
            };
            let verb = if approve { "approve" } else { "deny" };
            let (s, _) = self
                .call(
                    "POST",
                    &format!("/approvals/{id}/{verb}"),
                    Some(serde_json::json!({ "confirmation": "APPROVE", "comment": null })),
                )
                .await;
            if s == 200 {
                n += 1;
            }
        }
        n
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn fake_guest_serves_the_contract() {
        let g = FakeGuest::start().await.expect("guest");
        let link = GuestLink::new();
        let p = FakeProvisioner::new(Some(&g));
        assert!(p.connect(&link).expect("connect"));
        let c = link.client().expect("client");
        assert!(c.health().await.expect("health").pf_enabled);
        g.set_service(GuestServiceName::Squid, false);
        assert!(
            !c.health()
                .await
                .expect("health")
                .is_running(GuestServiceName::Squid)
        );
        g.set_health(None);
        assert!(c.health().await.is_err());
        assert!(g.health_calls() >= 3);
        c.put_alias(&AliasUpdate {
            name: "vop_enrolled4".into(),
            entries: vec![],
            persist: true,
            kill_removed_states: true,
        })
        .await
        .expect("alias");
        c.import_leases(&Leases::default()).await.expect("import");
        assert_eq!(c.leases().await.expect("leases"), Leases::default());
        let leases = Leases {
            wan_client_id: Some("01aa".into()),
            ..Leases::default()
        };
        g.set_leases(leases.clone());
        assert_eq!(c.leases().await.expect("leases"), leases);
        assert_eq!(g.aliases().len(), 1);
        assert_eq!(g.imported().len(), 1);
        assert!(g.killed().is_empty() && g.admission().is_empty());
        let none = FakeProvisioner::new(None);
        assert!(!none.connect(&link).expect("no guest"));
    }

    #[tokio::test]
    async fn fake_host_and_console() {
        let h = FakeHost::default();
        assert!(h.gate().await.passed);
        h.fail_gate("not ubuntu");
        assert!(!h.gate().await.passed);
        h.missing_package("ovmf");
        assert!(h.prerequisites().await.blocks());
        h.satisfy_packages();
        assert!(!h.prerequisites().await.blocks());
        h.queue_exclusivity(vec![
            exclusivity_with(vec![foreign_vm("win")]),
            exclusivity_inaccessible(),
        ]);
        assert_eq!(h.exclusivity(None).await.conflicts.len(), 1);
        assert!(!h.exclusivity(None).await.verified);
        assert!(!h.exclusivity(None).await.verified, "last report repeats");
        h.set_nics(vec![]);
        let inv = h.inventory(None, None, &BTreeMap::new()).await;
        assert!(inv.nics.is_empty());
        assert_eq!(h.inventories(), 1);
        h.set_mgmt(MgmtDiscovery::default());
        assert!(h.mgmt_discovery().await.routes.is_empty());
        let c = FakeConsole::default();
        assert!(c.tail(5).await.is_err());
        c.lines
            .lock()
            .extend(["a".to_owned(), "b".to_owned(), "c".to_owned()]);
        let t = c.tail(2).await.expect("tail");
        assert!(t.truncated);
        assert_eq!(t.lines, vec!["b", "c"]);
        let i = FakeInstaller::default();
        i.install_service(Path::new("/srv/x"))
            .await
            .expect("install");
        i.deny.store(true, Ordering::SeqCst);
        assert!(i.install_service(Path::new("/srv/x")).await.is_err());
        assert!(forwarding(true, true, false).fallback_loaded);
        assert!(forwarding(true, false, true).forwarding_disabled());
        assert!(!forwarding(true, true, false).forwarding_disabled());
        assert!(fallback_passed().passed());
    }
}
