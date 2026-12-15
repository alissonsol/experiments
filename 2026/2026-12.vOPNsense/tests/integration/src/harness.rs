//! Requirements: QUAL-001, APP-001, APP-002, APP-003, APP-005, GUI-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bca34d-d07b-4efe-9971-5f1bc7f15b4a
//!
//! The integration harness: one in-process controller (`vopnsensed`
//! library, wired with `AppContext::build`) whose side-effect ports are
//!
//! * the fake hypervisor of `vop-virt` (in-memory libvirt);
//! * the **real** `vopnsense-privileged` helper on a `SOCK_SEQPACKET`
//!   socket in the test directory ([`RealHelper`]), reached through the
//!   controller's production client and a [`RecordingPort`];
//! * a fake `vop-guestd` over mutual TLS ([`FakeGuestd`]), which the
//!   lifecycle provisioner ([`MtlsProvisioner`]) connects at bootstrap;
//! * the lifecycle host/console/installer fakes and a fake account
//!   database with a configurable admin group.
//!
//! The API is served on the controller's real transports: a Unix socket
//! in the test directory (peer credentials) and, optionally, loopback
//! HTTPS with the admin TLS identity. Everything lives below one
//! temporary directory; nothing touches the host.

use crate::guestd::{FakeGuestd, GuestdError, MtlsProvisioner};
use crate::helper::{HelperStartError, RealHelper, RecordingPort};
use crate::http::{HttpError, Resp, uds};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use vop_contracts::api::{ADMIN_GROUP, CreateDraft};
use vop_contracts::names::{TAP_LAN, TAP_WAN};
use vop_contracts::privileged::ApprovalKey;
use vop_domain::config::DesiredConfig;
use vop_domain::ids::{OperationId, RevisionId};
use vop_domain::operation::Operation;
use vop_storage::{FakeFsProbe, RootPolicy, RuntimeRoot};
use vopnsense_privileged::dhcp_probe::DhcpProber;
use vopnsensed::app::{AppContext, AppState, FakeApp, Mode, Ports, Settings};
use vopnsensed::areas::lifecycle::fakes::{FakeConsole, FakeHost, FakeInstaller};
use vopnsensed::areas::lifecycle::{LifecyclePorts, Tuning};
use vopnsensed::auth::FakeAccounts;
use vopnsensed::clock::{Clock, ManualClock};

/// uid of the admin operator in the fake account database. Far outside
/// the range of real login uids, so it never collides with the uid that
/// runs the tests (whose fake entry is registered last regardless).
pub const OPERATOR_UID: u32 = 3_900_000_000;
/// uid of a user outside the admin group (see [`OPERATOR_UID`]).
pub const GUEST_UID: u32 = 3_900_000_001;

/// Harness start-up failure.
#[derive(Debug, thiserror::Error)]
pub enum HarnessError {
    /// Temporary directory or socket failure.
    #[error("io: {0}")]
    Io(#[from] std::io::Error),
    /// Controller wiring failed.
    #[error("controller: {0}")]
    App(String),
    /// Helper start failed.
    #[error(transparent)]
    Helper(#[from] HelperStartError),
    /// Fake guest start failed.
    #[error(transparent)]
    Guest(#[from] GuestdError),
}

/// Harness options.
#[derive(Clone)]
pub struct Builder {
    mode: Mode,
    admin_group: String,
    https: bool,
    self_admin: bool,
    dhcp_prober: Option<Arc<dyn DhcpProber>>,
}

impl std::fmt::Debug for Builder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Builder")
            .field("mode", &self.mode)
            .field("admin_group", &self.admin_group)
            .field("https", &self.https)
            .field("self_admin", &self.self_admin)
            .field("dhcp_prober", &self.dhcp_prober.is_some())
            .finish()
    }
}

impl Default for Builder {
    fn default() -> Self {
        Builder {
            mode: Mode::Normal,
            admin_group: ADMIN_GROUP.to_owned(),
            https: false,
            self_admin: true,
            dhcp_prober: None,
        }
    }
}

impl Builder {
    /// Normal mode, default admin group, Unix socket only.
    pub fn new() -> Self {
        Self::default()
    }

    /// Controller mode.
    pub fn mode(mut self, mode: Mode) -> Self {
        self.mode = mode;
        self
    }

    /// Name of the admin group (`Settings::admin_group`).
    pub fn admin_group(mut self, group: &str) -> Self {
        self.admin_group = group.to_owned();
        self
    }

    /// Also serve loopback HTTPS on an ephemeral port.
    pub fn https(mut self) -> Self {
        self.https = true;
        self
    }

    /// Whether the uid running the tests is a member of the admin group
    /// (default true).
    pub fn self_admin(mut self, admin: bool) -> Self {
        self.self_admin = admin;
        self
    }

    /// The rogue DHCP prober of the real helper (default: a quiet LAN,
    /// every probe completes without offers).
    pub fn dhcp_prober(mut self, prober: Arc<dyn DhcpProber>) -> Self {
        self.dhcp_prober = Some(prober);
        self
    }

    /// Starts the harness.
    pub async fn start(self) -> Result<Itest, HarnessError> {
        Itest::start(self).await
    }
}

/// A running integration harness.
pub struct Itest {
    /// Test directory (removed on drop).
    pub dir: tempfile::TempDir,
    /// Donor fake application: provides the fake hypervisor (`fake.hypervisor`).
    pub fake: FakeApp,
    /// The controller under test.
    pub ctx: AppState,
    /// Its manual clock (shared with the helper's token checks).
    pub clock: Arc<ManualClock>,
    /// Fake account database.
    pub accounts: Arc<FakeAccounts>,
    /// The real privileged helper.
    pub helper: RealHelper,
    /// The controller's helper port (records requests).
    pub privileged: Arc<RecordingPort>,
    /// Fake guest agent (mTLS).
    pub guest: FakeGuestd,
    /// Lifecycle provisioner.
    pub provisioner: Arc<MtlsProvisioner>,
    /// Lifecycle host fake.
    pub host: Arc<FakeHost>,
    /// Lifecycle console fake.
    pub console: Arc<FakeConsole>,
    /// Lifecycle installer fake.
    pub installer: Arc<FakeInstaller>,
    /// API Unix socket.
    pub api_socket: PathBuf,
    /// Loopback HTTPS port, when served.
    pub https_port: Option<u16>,
    /// Runtime root used by activation.
    pub root_path: PathBuf,
    /// The admin group.
    pub admin_group: String,
}

impl std::fmt::Debug for Itest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Itest")
            .field("dir", &self.dir.path())
            .finish_non_exhaustive()
    }
}

/// The approval key shared by the controller and the helper.
pub fn approval_key() -> Result<ApprovalKey, HarnessError> {
    ApprovalKey::new(vec![0x5a; 32]).map_err(|e| HarnessError::App(e.to_string()))
}

impl Itest {
    /// A harness with default options.
    pub async fn new() -> Result<Self, HarnessError> {
        Builder::new().start().await
    }

    async fn start(b: Builder) -> Result<Self, HarnessError> {
        let dir = tempfile::tempdir()?;
        // The helper refuses state directories below group/other-writable
        // ancestors; keep the test root private regardless of the umask.
        std::fs::set_permissions(
            dir.path(),
            std::os::unix::fs::PermissionsExt::from_mode(0o700),
        )?;
        let base = dir.path().to_path_buf();
        let fake = AppContext::fake_with(&base.join("donor"), b.mode)
            .map_err(|e| HarnessError::App(e.to_string()))?;
        let now_ms = time::OffsetDateTime::now_utc().unix_timestamp_nanos() / 1_000_000;
        let clock = Arc::new(ManualClock::new(vop_domain::UtcTimestamp::from_millis(
            i64::try_from(now_ms).unwrap_or(0),
        )));
        let key = approval_key()?;
        let root_path = base.join("root");
        let helper_clock = clock.clone();
        let helper = RealHelper::start_with(
            &base.join("helper"),
            key.clone(),
            Arc::new(move || helper_clock.now()),
            &root_path,
            crate::helper::my_uid(),
            b.dhcp_prober.clone(),
        )?;
        let privileged = Arc::new(RecordingPort::new(Arc::new(helper.client())));
        let accounts = Arc::new(FakeAccounts::new());
        accounts.add_user(OPERATOR_UID, "operator", &[b.admin_group.as_str()]);
        accounts.add_user(GUEST_UID, "guest", &["users"]);
        // Registered last: the test uid's entry always reflects `self_admin`.
        let groups: Vec<&str> = if b.self_admin {
            vec![b.admin_group.as_str()]
        } else {
            vec!["users"]
        };
        accounts.add_user(crate::helper::my_uid(), "tester", &groups);
        let ports = Ports {
            hypervisor: fake.hypervisor.clone(),
            privileged: privileged.clone(),
            guest: Arc::new(vopnsensed::guest::GuestLink::new()),
            opn_api: Arc::new(vopnsensed::guest::OpnApiLink::new()),
            host: fake.ctx.ports.host.clone(),
            accounts: accounts.clone(),
        };
        let https = if b.https {
            Some(
                vopnsensed::server::bind_loopback(
                    "127.0.0.1:0"
                        .parse()
                        .map_err(|_| HarnessError::App("addr".into()))?,
                )
                .await?,
            )
        } else {
            None
        };
        let https_port = match &https {
            Some(l) => Some(l.local_addr()?.port()),
            None => None,
        };
        let mut settings = Settings::in_dir(b.mode, &base.join("state"));
        settings.admin_group = b.admin_group.clone();
        if let Some(p) = https_port {
            settings.https_port = p;
        }
        let tls = vopnsensed::admin_tls::ephemeral(time::OffsetDateTime::now_utc())
            .map_err(|e| HarnessError::App(e.to_string()))?;
        let ctx = AppContext::build(settings, ports, clock.clone(), key, tls, None)
            .map_err(|e| HarnessError::App(e.to_string()))?;

        let guest = FakeGuestd::start().await?;
        let provisioner = Arc::new(MtlsProvisioner::new(guest.clone()));
        let host = Arc::new(FakeHost::new());
        let console = Arc::new(FakeConsole::default());
        let installer = Arc::new(FakeInstaller::default());
        ctx.areas.lifecycle.install_ports(LifecyclePorts {
            host: host.clone(),
            provisioner: provisioner.clone(),
            console: console.clone(),
            installer: installer.clone(),
            fs_probe: Arc::new(FakeFsProbe::ext4("/", u64::MAX / 4)),
            forbidden_roots: vec![],
        });
        ctx.areas.lifecycle.set_tuning(Tuning::fast());
        vopnsensed::areas::lifecycle::hooks::install(&ctx);

        let router = vopnsensed::api::router(ctx.clone());
        let api_socket = base.join("api.sock");
        let listener = vopnsensed::server::bind_path(&api_socket, None)?;
        tokio::spawn(vopnsensed::server::serve_unix(
            listener,
            router.clone(),
            ctx.shutdown.clone(),
        ));
        if let Some(l) = https {
            tokio::spawn(vopnsensed::server::serve_https(
                l,
                ctx.clone(),
                router,
                ctx.shutdown.clone(),
            ));
        }
        Ok(Itest {
            dir,
            fake,
            ctx,
            clock,
            accounts,
            helper,
            privileged,
            guest,
            provisioner,
            host,
            console,
            installer,
            api_socket,
            https_port,
            root_path,
            admin_group: b.admin_group,
        })
    }

    /// `method /api/v1<path>` over the Unix socket as the test uid.
    pub async fn call(
        &self,
        method: &str,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> Result<Resp, HttpError> {
        uds(
            &self.api_socket,
            method,
            &format!("/api/v1{path}"),
            body,
            &[],
        )
        .await
    }

    /// Like [`Itest::call`] returning `(status, json)`; transport errors
    /// become status 0.
    pub async fn json(
        &self,
        method: &str,
        path: &str,
        body: Option<serde_json::Value>,
    ) -> (u16, serde_json::Value) {
        match self.call(method, path, body).await {
            Ok(r) => (r.status, r.json()),
            Err(e) => (0, serde_json::Value::String(e.to_string())),
        }
    }

    /// Initializes the runtime root (fake ext4 filesystem) at
    /// [`Itest::root_path`].
    pub fn init_runtime_root(&self) -> Result<(), String> {
        let probe = Arc::new(FakeFsProbe::ext4("/", u64::MAX / 4));
        let root = RuntimeRoot::initialize_new_with(
            &self.root_path,
            probe,
            RootPolicy {
                forbidden_prefixes: vec![],
                min_free_bytes: 0,
            },
        )
        .map_err(|e| e.to_string())?;
        self.ctx.set_runtime_root(root);
        Ok(())
    }

    /// Creates and plans a draft of `cfg`; returns its id and plan hash.
    pub async fn planned_draft(&self, cfg: DesiredConfig) -> Result<(RevisionId, String), String> {
        let d = self
            .ctx
            .config_txn
            .create_draft(
                &vopnsensed::testkit::operator(),
                CreateDraft {
                    config: Some(cfg),
                    ..CreateDraft::default()
                },
            )
            .map_err(|e| e.message)?;
        let p = self
            .ctx
            .config_txn
            .plan(d.id)
            .await
            .map_err(|e| e.message)?;
        Ok((d.id, p.plan_hash))
    }

    /// Waits up to 60 s for operation `id`.
    pub async fn wait_op(&self, id: OperationId) -> Option<Operation> {
        tokio::time::timeout(Duration::from_secs(60), self.ctx.ops.wait(id))
            .await
            .ok()
            .flatten()
    }

    /// Waits for the operation of an `OperationAccepted` body.
    pub async fn wait_accepted(&self, accepted: &serde_json::Value) -> Option<Operation> {
        let id: OperationId = serde_json::from_value(accepted.get("operation_id")?.clone()).ok()?;
        self.wait_op(id).await
    }

    /// Activates `cfg` through `POST /setup/activate` (typed `ACTIVATE`)
    /// and waits for the operation.
    pub async fn activate(&self, cfg: DesiredConfig) -> Result<Operation, String> {
        if self.ctx.runtime_root().is_none() {
            self.init_runtime_root()?;
        }
        let (draft, plan_hash) = self.planned_draft(cfg).await?;
        let (status, body) = self
            .json(
                "POST",
                "/setup/activate",
                Some(serde_json::json!({ "draft": draft, "plan_hash": plan_hash, "confirmation": "ACTIVATE" })),
            )
            .await;
        if status != 202 {
            return Err(format!("activate: {status} {body}"));
        }
        self.wait_accepted(&body)
            .await
            .ok_or_else(|| "activation did not finish".to_owned())
    }

    /// Polls `f` every 10 ms for up to `secs` seconds.
    pub async fn until(&self, secs: u64, f: impl Fn(&Self) -> bool) -> bool {
        let deadline = std::time::Instant::now() + Duration::from_secs(secs);
        loop {
            if f(self) {
                return true;
            }
            if std::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Labels of the privileged requests sent so far.
    pub fn priv_ops(&self) -> Vec<String> {
        self.privileged.ops()
    }

    /// The managed domain UUID.
    pub fn vm(&self) -> Option<uuid::Uuid> {
        vopnsensed::areas::lifecycle::support::vm_uuid(&self.ctx)
    }

    /// Times the managed domain was started.
    pub fn vm_starts(&self) -> u32 {
        self.vm()
            .and_then(|u| self.fake.hypervisor.domain(u))
            .map_or(0, |d| d.starts)
    }

    /// True when the managed domain runs.
    pub fn vm_running(&self) -> bool {
        self.vm()
            .and_then(|u| self.fake.hypervisor.domain(u))
            .is_some_and(|d| format!("{:?}", d.state) == "Running")
    }

    /// True when both forwarding links of the managed domain are up.
    pub fn links_up(&self) -> bool {
        let Some(d) = self.vm().and_then(|u| self.fake.hypervisor.domain(u)) else {
            return false;
        };
        [TAP_WAN, TAP_LAN]
            .iter()
            .all(|t| d.links.get(*t).is_some_and(|l| format!("{l:?}") == "Up"))
    }

    /// Records, at every lease import the fake guest receives, whether the
    /// VM links were up and which helper operations had been requested so
    /// far (`{"links_up": bool, "ops": [..]}`, see
    /// [`FakeGuestd::import_notes`]).
    pub fn observe_lease_imports(&self) {
        let ctx = self.ctx.clone();
        let hv = self.fake.hypervisor.clone();
        let privileged = self.privileged.clone();
        self.guest.on_import(Arc::new(move || {
            let links_up = vopnsensed::areas::lifecycle::support::vm_uuid(&ctx)
                .and_then(|u| hv.domain(u))
                .is_some_and(|d| {
                    [TAP_WAN, TAP_LAN]
                        .iter()
                        .any(|t| d.links.get(*t).is_some_and(|l| format!("{l:?}") == "Up"))
                });
            serde_json::json!({"links_up": links_up, "ops": privileged.ops()})
        }));
    }

    /// Crashes the managed domain (libvirt `Crashed` event).
    pub fn crash_vm(&self) -> bool {
        match self.vm() {
            Some(u) => {
                self.fake.hypervisor.inject_crash(u);
                true
            }
            None => false,
        }
    }

    /// Current application state.
    pub fn shown_state(&self) -> vop_domain::state::AppState {
        self.ctx.state.snapshot().state
    }

    /// Path of the helper's view of a host path (`/etc/...` below its
    /// sysroot).
    pub fn host_path(&self, logical: &str) -> PathBuf {
        self.helper.paths.host_path(Path::new(logical))
    }

    /// Stops background work (recovery, supervision, transports).
    pub fn stop(&self) {
        self.ctx.areas.lifecycle.stop();
        self.ctx.shutdown.cancel();
    }
}

/// A browser session on the loopback HTTPS endpoint (one-time login token
/// from the socket, then cookies and the CSRF double submit).
#[derive(Debug, Clone)]
pub struct Browser {
    /// HTTPS client trusting the admin CA.
    pub client: reqwest::Client,
    /// `https://127.0.0.1:<port>`.
    pub base: String,
    /// Session cookie value.
    pub session: String,
    /// CSRF token (cookie and header).
    pub csrf: String,
}

/// Browser request options.
#[derive(Debug, Clone, Copy, Default)]
pub struct Send<'a> {
    /// Send the CSRF header.
    pub csrf: bool,
    /// Override the `Host` header.
    pub host: Option<&'a str>,
    /// `Origin` header.
    pub origin: Option<&'a str>,
    /// Omit the session cookie.
    pub anonymous: bool,
}

impl Browser {
    /// `method /api/v1<path>` with the session cookie; `opts` selects the
    /// CSRF header and header overrides.
    pub async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<serde_json::Value>,
        opts: Send<'_>,
    ) -> Result<Resp, HttpError> {
        let m = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| HttpError::Tls(e.to_string()))?;
        let mut rb = self
            .client
            .request(m, format!("{}/api/v1{path}", self.base));
        if !opts.anonymous {
            rb = rb.header(
                "cookie",
                format!("vop_session={}; vop_csrf={}", self.session, self.csrf),
            );
        }
        if opts.csrf {
            rb = rb.header(vop_contracts::api::CSRF_HEADER, &self.csrf);
        }
        if let Some(h) = opts.host {
            rb = rb.header("host", h);
        }
        if let Some(o) = opts.origin {
            rb = rb.header("origin", o);
        }
        if let Some(b) = body {
            rb = rb.json(&b);
        }
        let r = rb.send().await?;
        let status = r.status().as_u16();
        let mut headers = hyper::header::HeaderMap::new();
        for (k, v) in r.headers() {
            headers.append(k.clone(), v.clone());
        }
        let body = r.bytes().await?.to_vec();
        Ok(Resp {
            status,
            headers,
            body,
        })
    }
}

impl Itest {
    /// The one-time login token from `POST /session/login-token` on the
    /// socket (the part after `#ott=`).
    pub async fn login_token(&self) -> Result<String, String> {
        let r = self
            .call("POST", vopnsensed::api::SESSION_LOGIN_TOKEN, None)
            .await
            .map_err(|e| e.to_string())?;
        let url = r.json()["url"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| format!("login-token: {} {}", r.status, r.text()))?;
        url.split_once("#ott=")
            .map(|(_, t)| t.to_owned())
            .ok_or_else(|| format!("no token in {url}"))
    }

    /// An HTTPS client of the loopback listener (trusts the admin CA only).
    pub fn https_client(&self) -> Result<(reqwest::Client, String), String> {
        let port = self
            .https_port
            .ok_or("HTTPS is not served by this harness")?;
        let client = crate::http::https_client(&self.ctx.admin_tls().ca.cert_der)
            .map_err(|e| e.to_string())?;
        Ok((client, format!("https://127.0.0.1:{port}")))
    }

    /// Logs in like the browser GUI: one-time token from the socket, then
    /// `POST /session/login` over HTTPS.
    pub async fn browser_login(&self) -> Result<Browser, String> {
        let token = self.login_token().await?;
        let (client, base) = self.https_client()?;
        let r = client
            .post(format!("{base}/api/v1/session/login"))
            .json(&serde_json::json!({ "ott": token }))
            .send()
            .await
            .map_err(|e| e.to_string())?;
        let status = r.status().as_u16();
        let cookies: Vec<String> = r
            .headers()
            .get_all("set-cookie")
            .iter()
            .filter_map(|v| v.to_str().ok().map(str::to_owned))
            .collect();
        if status != 200 {
            return Err(format!("login: {status}"));
        }
        let session = crate::http::cookie(&cookies, vop_contracts::api::SESSION_COOKIE)
            .ok_or("no session cookie")?;
        let csrf =
            crate::http::cookie(&cookies, vopnsensed::auth::CSRF_COOKIE).ok_or("no csrf cookie")?;
        Ok(Browser {
            client,
            base,
            session,
            csrf,
        })
    }
}

impl Drop for Itest {
    fn drop(&mut self) {
        self.stop();
        self.guest.stop();
    }
}
