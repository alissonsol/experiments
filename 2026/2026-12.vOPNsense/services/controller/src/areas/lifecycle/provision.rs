//! Requirements: PRE-003, IMG-001, IMG-002, APP-003, DAT-003, NET-009
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f65a6e-a3db-4bcd-9c20-7d3afcb8e449
//!
//! Unattended provisioning of the OPNsense guest (design 11.1–11.2).
//!
//! * [`preflight_packages`]: the offline plugin package cache, fetched
//!   through the host's current uplink before the cables move (design 11.2,
//!   "Before replacing the existing router");
//! * [`GuestMaterial`]: the identity material generated per provisioning:
//!   root password and its SHA-512 crypt hash, the API key and secret of
//!   the `vopnsense` API user, the management mTLS CA with the guestd
//!   server and controller client certificates, and the pinned web GUI
//!   certificate;
//! * [`bootstrap`]: the console automaton run (design 11.2 step 3) with
//!   the one-shot bundle server and the package repository server on the
//!   management link, then guestd over mTLS, the OPNsense API with the
//!   pinned certificate and the required plugins (steps 4–5);
//! * [`reconnect`]: the guest links of an already provisioned guest
//!   (controller restart).
//!
//! Secrets go to the secret store (DAT-003) before the guest is changed,
//! so a failed run never loses the new credentials; the root password of
//! the previous run is kept as well, and the earlier values are restored
//! when the console run fails before `first-boot.sh` executes. A guest
//! that already completed its first boot is resumed over the management
//! link (guestd health, plugins) instead of repeating the console run. The default console
//! credentials are only used by the automaton and never stored. Public
//! facts (certificates, fingerprints, versions) are kept in
//! `<root>/guest/provision.json`; the redacted console transcript in
//! `<root>/guest/bootstrap-transcript.log`.
//!
//! All side effects go through [`ProvisionIo`] (production adapter in
//! `sys/`).

pub(crate) mod antivirus;
pub(super) mod ids;

use super::ports::{BootstrapRequest, Reporter};
use super::support;
use crate::guest::{GuestLink, OpnApiLink};
use async_trait::async_trait;
use futures::StreamExt;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha512};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use time::OffsetDateTime;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use uuid::Uuid;
use vop_certs::ca::ApplianceIdentity;
use vop_certs::issue::CertAndKey;
use vop_domain::Secret;
use vop_domain::config::{DesiredConfig, WanMode};
use vop_opnsense::api::ApiCredentials;
use vop_opnsense::bootstrap::{Automaton, BootstrapConfig, BootstrapError, Stage};
use vop_opnsense::bundle_server::{BundleOutcome, BundleServerConfig};
use vop_opnsense::compat::ReleaseCapabilities;
use vop_opnsense::config_xml::document::{BootstrapIdentity, render_document};
use vop_opnsense::config_xml::{InterfaceMap, RenderContext};
use vop_opnsense::first_boot::{FirstBootInput, GuestdTls};
use vop_opnsense::pkgcache;
use vop_opnsense::pkgsum as pkgcache_sum;
use vop_opnsense::plugins::{self, PackageInfo};
use vop_opnsense::repo_server::{RepoServer, RepoServerConfig};
use vop_opnsense::sys::HttpFetch;
use vop_opnsense::x509::SelfSigned;

/// Port of the package repository server on the host management address
/// (baked into the initial `system/firmware/mirror`).
pub const PKG_REPO_PORT: u16 = 47480;
/// Host name of the guest.
pub const GUEST_HOSTNAME: &str = "vopnsense";
/// Time zone of the guest (the controller works in UTC).
pub const GUEST_TIMEZONE: &str = "Etc/UTC";
/// Validity of the generated web GUI certificate.
pub const WEBGUI_VALIDITY_DAYS: u32 = 825;
/// Public provisioning facts, relative to the runtime root.
pub const FACTS_FILE: &str = "guest/provision.json";
/// Redacted console transcript, relative to the runtime root.
pub const TRANSCRIPT_FILE: &str = "guest/bootstrap-transcript.log";
/// Offline package cache, relative to the runtime root.
pub const PKGCACHE_DIR: &str = "guest/pkgcache";
/// The bundle server lives through this many console stages (login,
/// upload, execution).
pub const BUNDLE_STAGES: u32 = 3;
/// Size limit of the downloaded package catalogue.
pub const MAX_CATALOGUE_BYTES: usize = 64 << 20;

/// Secret store identifiers (DAT-003).
pub mod secret_ids {
    /// Root password of the guest.
    pub const ROOT_PASSWORD: &str = "guest.root-password";
    /// Secret of the `vopnsense` API user.
    pub const API_SECRET: &str = "opnsense.api-secret";
    /// Private key of the management CA.
    pub const MTLS_CA_KEY: &str = "guest.mtls-ca-key";
    /// Controller client key for guestd.
    pub const MTLS_CLIENT_KEY: &str = "guest.mtls-client-key";
    /// Web GUI private key.
    pub const WEBGUI_KEY: &str = "guest.webgui-key";
    /// Root password of an earlier run whose `first-boot.sh` may have
    /// reached the guest (tried at the console after the default).
    pub const ROOT_PASSWORD_PREVIOUS: &str = "guest.root-password-previous";
    /// Every identifier written by provisioning.
    pub const ALL: &[&str] = &[
        ROOT_PASSWORD,
        API_SECRET,
        MTLS_CA_KEY,
        MTLS_CLIENT_KEY,
        WEBGUI_KEY,
        ROOT_PASSWORD_PREVIOUS,
    ];
}

/// Provisioning failures (secret-free, shown as step errors).
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ProvisionError {
    /// The release is not in the compatibility table.
    #[error("OPNsense {0} is not a known release; provisioning needs a supported release")]
    UnknownRelease(String),
    /// Identity material could not be generated.
    #[error("generating the guest credentials failed: {0}")]
    Material(String),
    /// A required input is missing.
    #[error("{0}")]
    Missing(String),
    /// Rendering the initial configuration or script failed.
    #[error("rendering the first-boot configuration failed: {0}")]
    Render(String),
    /// The package cache could not be prepared.
    #[error("the offline package cache failed: {0}")]
    Preflight(String),
    /// Offline network IDS rule preparation or delivery failed.
    #[error("offline IDS rules: {0}")]
    Ids(String),
    /// Offline ClamAV database preparation or delivery failed.
    #[error("offline ClamAV databases: {0}")]
    Antivirus(String),
    /// A provisioning server on the management link failed.
    #[error("the management link server failed: {0}")]
    Server(String),
    /// The console automaton failed.
    #[error("the console bootstrap failed: {0}")]
    Console(String),
    /// The guest did not fetch its bundle.
    #[error("the guest did not fetch the vOPNsense bundle")]
    BundleNotFetched,
    /// guestd did not answer.
    #[error("vop-guestd did not answer over the management link: {0}")]
    Guest(String),
    /// Plugin installation failed.
    #[error("installing the OPNsense plugins failed: {0}")]
    Plugins(String),
    /// Persisting secrets or facts failed.
    #[error("storing the provisioning results failed: {0}")]
    Store(String),
}

impl From<ProvisionError> for String {
    fn from(e: ProvisionError) -> String {
        e.to_string()
    }
}

// --- SHA-512 crypt -------------------------------------------------------

/// Alphabet of crypt(3) salts and hashes.
const CRYPT_ALPHABET: &[u8; 64] =
    b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
/// Alphabet of generated passwords and API credentials (base64).
const TOKEN_ALPHABET: &[u8; 64] =
    b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
/// Byte order of the SHA-512 crypt encoding.
const SHA512_ORDER: [(usize, usize, usize); 21] = [
    (0, 21, 42),
    (22, 43, 1),
    (44, 2, 23),
    (3, 24, 45),
    (25, 46, 4),
    (47, 5, 26),
    (6, 27, 48),
    (28, 49, 7),
    (50, 8, 29),
    (9, 30, 51),
    (31, 52, 10),
    (53, 11, 32),
    (12, 33, 54),
    (34, 55, 13),
    (56, 14, 35),
    (15, 36, 57),
    (37, 58, 16),
    (59, 17, 38),
    (18, 39, 60),
    (40, 61, 19),
    (62, 20, 41),
];
/// Default number of SHA-512 crypt rounds (no `rounds=` field).
pub const SHA512_CRYPT_ROUNDS: u32 = 5000;

fn repeat_to(digest: &[u8], len: usize) -> Vec<u8> {
    digest.iter().copied().cycle().take(len).collect()
}

fn b64_24(out: &mut String, b2: u8, b1: u8, b0: u8, n: usize) {
    let mut w = (u32::from(b2) << 16) | (u32::from(b1) << 8) | u32::from(b0);
    for _ in 0..n {
        out.push(char::from(CRYPT_ALPHABET[(w & 0x3f) as usize]));
        w >>= 6;
    }
}

/// SHA-512 crypt (`$6$`, Drepper's specification, as FreeBSD `crypt(3)`
/// and PHP `password_verify` read it). The salt is cut to 16 bytes;
/// `rounds` is clamped to 1000..=999 999 999 and written only when given.
pub fn sha512_crypt(password: &[u8], salt: &str, rounds: Option<u32>) -> String {
    let salt = &salt.as_bytes()[..salt.len().min(16)];
    let n = rounds.map_or(SHA512_CRYPT_ROUNDS, |r| r.clamp(1000, 999_999_999));
    let b = Sha512::new()
        .chain_update(password)
        .chain_update(salt)
        .chain_update(password)
        .finalize();
    let mut ha = Sha512::new().chain_update(password).chain_update(salt);
    let mut cnt = password.len();
    while cnt > 64 {
        ha.update(b.as_slice());
        cnt -= 64;
    }
    ha.update(&b[..cnt]);
    let mut cnt = password.len();
    while cnt > 0 {
        if cnt & 1 == 1 {
            ha.update(b.as_slice());
        } else {
            ha.update(password);
        }
        cnt >>= 1;
    }
    let a = ha.finalize();
    let mut hp = Sha512::new();
    for _ in 0..password.len() {
        hp.update(password);
    }
    let p = repeat_to(hp.finalize().as_slice(), password.len());
    let mut hs = Sha512::new();
    for _ in 0..16 + usize::from(a[0]) {
        hs.update(salt);
    }
    let s = repeat_to(hs.finalize().as_slice(), salt.len());
    let mut c = a.as_slice().to_vec();
    for i in 0..n {
        let mut h = Sha512::new();
        if i & 1 == 1 {
            h.update(&p);
        } else {
            h.update(&c);
        }
        if i % 3 != 0 {
            h.update(&s);
        }
        if i % 7 != 0 {
            h.update(&p);
        }
        if i & 1 == 1 {
            h.update(&c);
        } else {
            h.update(&p);
        }
        c = h.finalize().as_slice().to_vec();
    }
    let mut out = String::from("$6$");
    if rounds.is_some() {
        out.push_str(&format!("rounds={n}$"));
    }
    out.push_str(&String::from_utf8_lossy(salt));
    out.push('$');
    for (x, y, z) in SHA512_ORDER {
        b64_24(&mut out, c[x], c[y], c[z], 4);
    }
    b64_24(&mut out, 0, 0, c[63], 2);
    out
}

/// A random string of `len` characters from a 64-character alphabet (no
/// modulo bias).
fn random_from(alphabet: &[u8; 64], len: usize) -> String {
    let mut buf = vec![0u8; len];
    rand::fill(&mut buf[..]);
    buf.iter()
        .map(|b| char::from(alphabet[usize::from(*b & 0x3f)]))
        .collect()
}

/// SHA-512 crypt hash of `password` with a fresh 16-character salt.
pub fn hash_password(password: &str) -> String {
    sha512_crypt(password.as_bytes(), &random_from(CRYPT_ALPHABET, 16), None)
}

// --- identity material ---------------------------------------------------

/// Credentials and certificates of one provisioning run.
pub struct GuestMaterial {
    /// New root password.
    pub root_password: Secret<String>,
    /// Its crypt hash (config.xml and `pw usermod -H`).
    pub root_password_hash: Secret<String>,
    /// API key of the `vopnsense` user.
    pub api_key: String,
    /// API secret.
    pub api_secret: Secret<String>,
    /// Its crypt hash (config.xml).
    pub api_secret_hash: Secret<String>,
    /// Management CA.
    pub mgmt_ca: CertAndKey,
    /// guestd server certificate (mgmt address).
    pub guestd: CertAndKey,
    /// Controller client certificate.
    pub client: CertAndKey,
    /// Web GUI certificate, pinned by the controller.
    pub webgui: SelfSigned,
}

impl std::fmt::Debug for GuestMaterial {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GuestMaterial")
            .field("api_key", &self.api_key)
            .field("webgui_sha256", &hex::encode(self.webgui.cert_sha256()))
            .finish_non_exhaustive()
    }
}

impl GuestMaterial {
    /// Generates fresh material for the guest at `cfg.mgmt.guest4`.
    pub fn generate(
        id: Uuid,
        cfg: &DesiredConfig,
        now: OffsetDateTime,
    ) -> Result<Self, ProvisionError> {
        let m = |e: &dyn std::fmt::Display| ProvisionError::Material(e.to_string());
        let short: String = id.simple().to_string().chars().take(8).collect();
        let appliance = ApplianceIdentity {
            short_id: short.clone(),
            root_uuid_prefix: short,
        };
        let guest_ip = IpAddr::V4(cfg.mgmt.guest4);
        let mgmt_ca = vop_certs::mtls::generate_mgmt_ca(&appliance, now).map_err(|e| m(&e))?;
        let guestd =
            vop_certs::mtls::issue_guestd_server(&mgmt_ca, guest_ip, now).map_err(|e| m(&e))?;
        let client = vop_certs::mtls::issue_controller_client(&mgmt_ca, now).map_err(|e| m(&e))?;
        let webgui =
            SelfSigned::generate(guest_ip, now, WEBGUI_VALIDITY_DAYS).map_err(|e| m(&e))?;
        let root_password = random_from(TOKEN_ALPHABET, 32);
        let api_secret = random_from(TOKEN_ALPHABET, 80);
        Ok(GuestMaterial {
            root_password_hash: Secret::new(hash_password(&root_password)),
            root_password: Secret::new(root_password),
            api_key: random_from(TOKEN_ALPHABET, 80),
            api_secret_hash: Secret::new(hash_password(&api_secret)),
            api_secret: Secret::new(api_secret),
            mgmt_ca,
            guestd,
            client,
            webgui,
        })
    }

    /// The values that go to the secret store.
    pub fn secrets(&self) -> Vec<(String, Secret<String>)> {
        [
            (secret_ids::ROOT_PASSWORD, self.root_password.clone()),
            (secret_ids::API_SECRET, self.api_secret.clone()),
            (secret_ids::MTLS_CA_KEY, self.mgmt_ca.key_pem()),
            (secret_ids::MTLS_CLIENT_KEY, self.client.key_pem()),
            (secret_ids::WEBGUI_KEY, self.webgui.key_pem()),
        ]
        .into_iter()
        .map(|(k, v)| (k.to_owned(), v))
        .collect()
    }

    /// The identity of the initial `config.xml`.
    pub fn identity(&self, pkg_mirror: Option<String>) -> BootstrapIdentity {
        BootstrapIdentity {
            hostname: GUEST_HOSTNAME.to_owned(),
            timezone: GUEST_TIMEZONE.to_owned(),
            root_password_hash: self.root_password_hash.clone(),
            api_key: self.api_key.clone(),
            api_secret_hash: self.api_secret_hash.clone(),
            webgui_cert_pem: self.webgui.cert_pem(),
            webgui_key_pem: self.webgui.key_pem(),
            pkg_mirror,
            created_at: vop_domain::UtcTimestamp::now(),
        }
    }

    /// The guestd TLS material written by `first-boot.sh`.
    pub fn guestd_tls(&self) -> GuestdTls {
        GuestdTls {
            ca_pem: self.mgmt_ca.cert_pem(),
            cert_pem: self.guestd.cert_pem(),
            key_pem: self.guestd.key_pem(),
        }
    }
}

/// Public facts of a provisioned guest (`<root>/guest/provision.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestFacts {
    /// `opnsense-version -v` at first boot.
    pub opnsense_version: String,
    /// `uname -r` at first boot.
    pub freebsd_release: String,
    /// API key of the `vopnsense` user.
    pub api_key: String,
    /// Pinned web GUI certificate SHA-256 (hex, DER).
    pub webgui_sha256: String,
    /// Management CA (PEM).
    pub mgmt_ca_pem: String,
    /// Controller client certificate (PEM).
    pub client_cert_pem: String,
    /// Required plugins with their installed versions.
    #[serde(default)]
    pub plugins: Vec<(String, String)>,
    /// Completion time (RFC 3339).
    pub provisioned_at: String,
}

impl GuestFacts {
    /// Reads the facts below `root` (`None` when never provisioned).
    pub fn load(root: &Path) -> Result<Option<GuestFacts>, ProvisionError> {
        let path = root.join(FACTS_FILE);
        if !path.exists() {
            return Ok(None);
        }
        vop_storage::atomic::read_json(&path)
            .map(Some)
            .map_err(|e| ProvisionError::Store(e.to_string()))
    }

    fn save(&self, root: &Path) -> Result<(), ProvisionError> {
        write_file(
            root,
            FACTS_FILE,
            &serde_json::to_vec_pretty(self).map_err(|e| ProvisionError::Store(e.to_string()))?,
            0o640,
        )
    }

    fn pin(&self) -> Result<[u8; 32], ProvisionError> {
        vop_opnsense::tls::parse_fingerprint(&self.webgui_sha256)
            .map_err(|e| ProvisionError::Store(e.to_string()))
    }
}

fn write_file(root: &Path, rel: &str, data: &[u8], mode: u32) -> Result<(), ProvisionError> {
    let path = root.join(rel);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| ProvisionError::Store(e.to_string()))?;
    }
    vop_storage::atomic::atomic_write_mode(&path, data, mode)
        .map_err(|e| ProvisionError::Store(e.to_string()))
}

// --- ports ---------------------------------------------------------------

/// A serial console stream.
pub trait ConsoleIo: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> ConsoleIo for T {}

/// Why a plugin installation failed.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PluginInstallError {
    /// OPNsense installs plugins only on a core that matches the
    /// repository (live 26.7 finding); the core update comes first.
    #[error("the OPNsense core is older than the repository's ({0})")]
    CoreOutOfDate(String),
    /// Any other failure.
    #[error("{0}")]
    Failed(String),
}

/// One look at a running core update (`/api/core/firmware/upgradestatus`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdatePoll {
    /// Still running (or the status still shows the previous action).
    Running,
    /// Finished.
    Done,
    /// Failed, with the end of its log.
    Failed(String),
    /// The web GUI does not answer (connection refused, or HTTP 404 from
    /// a lighttpd left running with the replaced core, live 26.7 finding).
    Unavailable,
}

/// OPNsense firmware calls used for the plugins (design 11.2 step 5).
#[async_trait]
pub trait Firmware: Send + Sync {
    /// The package catalogue (`/api/core/firmware/info`).
    async fn catalog(&self) -> Result<Vec<PackageInfo>, String>;
    /// Installs one plugin and waits for the backend.
    async fn install(&self, plugin: &str) -> Result<(), PluginInstallError>;
    /// Starts the update of the OPNsense packages (core included) from the
    /// current mirror (`/api/core/firmware/update`); the returned baseline
    /// tells this update's status from the previous action's.
    async fn start_update(&self) -> Result<vop_opnsense::api::ActionBaseline, String>;
    /// Match the live VM provisioning cadence. The controller's 500 ms
    /// health poll would try to restart the GUI during package replacement.
    fn update_poll_interval(&self) -> std::time::Duration {
        std::time::Duration::from_secs(5)
    }
    /// Polls the update started with `baseline`.
    async fn poll_update(&self, baseline: &vop_opnsense::api::ActionBaseline) -> UpdatePoll;
    /// Points the guest's firmware mirror at `url` (the host package
    /// repository) before the plugins are installed.
    async fn set_mirror(&self, url: &str) -> Result<(), String>;
    /// Restores the official firmware mirror.
    async fn reset_mirror(&self) -> Result<(), String>;
}

/// Side effects of provisioning.
#[async_trait]
pub trait ProvisionIo: Send + Sync {
    /// Host and guest management addresses the one-shot servers use.
    fn mgmt_addrs(&self, cfg: &DesiredConfig) -> (Ipv4Addr, Ipv4Addr) {
        (cfg.mgmt.host4, cfg.mgmt.guest4)
    }
    /// Port of the package repository server ([`PKG_REPO_PORT`]).
    fn repo_port(&self) -> u16 {
        PKG_REPO_PORT
    }
    /// The guest bundle of this release built for `freebsd_major`.
    fn guest_bundle(&self, freebsd_major: u32) -> Result<PathBuf, String>;
    /// Opens the serial console of the managed domain.
    async fn open_console(&self) -> Result<Box<dyn ConsoleIo>, String>;
    /// Stores secrets below `root`.
    async fn store_secrets(
        &self,
        root: &Path,
        items: Vec<(String, Secret<String>)>,
    ) -> Result<(), String>;
    /// Reads one secret.
    async fn secret(&self, root: &Path, id: &str) -> Result<Option<Secret<String>>, String>;
    /// Connects the guestd link over mTLS.
    fn connect_guest(
        &self,
        link: &GuestLink,
        addr: SocketAddr,
        ca_pem: &str,
        cert_pem: &str,
        key_pem: &str,
    ) -> Result<(), String>;
    /// Connects the OPNsense API link with the pinned certificate.
    fn connect_api(
        &self,
        link: &OpnApiLink,
        addr: SocketAddr,
        creds: ApiCredentials,
        pin: [u8; 32],
    ) -> Result<Arc<dyn Firmware>, String>;
    /// Extracts `packagesite.yaml` from a `packagesite.pkg` archive.
    async fn extract_packagesite(&self, archive: &Path) -> Result<String, String>;
}

// --- preflight -----------------------------------------------------------

/// Result of the package preflight.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PkgCacheSummary {
    /// Release series.
    pub series: String,
    /// Packages in the cache (`name-version`).
    pub packages: Vec<String>,
    /// Package bytes.
    pub total_bytes: u64,
    /// Files fetched in this run (others were already cached).
    pub fetched: usize,
}

/// True when `v` belongs to a qualified series (a compatibility entry
/// exists, IMG-001): only such releases are provisioned.
pub fn is_qualified(v: &vop_opnsense::images::ReleaseVersion) -> bool {
    vop_opnsense::compat::lookup(&v.to_string()).is_some()
}

fn caps_of(version: &str) -> Result<&'static ReleaseCapabilities, ProvisionError> {
    vop_opnsense::compat::lookup(version)
        .ok_or_else(|| ProvisionError::UnknownRelease(version.to_owned()))
}

/// Failure of one repository download.
#[derive(Debug)]
enum FetchFailure {
    /// A permanent HTTP, integrity or local I/O failure.
    Permanent(String),
    /// An interrupted transfer (retried, see [`FETCH_ATTEMPTS`]).
    Interrupted(String),
}

impl FetchFailure {
    fn message(self) -> String {
        match self {
            FetchFailure::Permanent(m) | FetchFailure::Interrupted(m) => m,
        }
    }
}

/// Attempts per repository file: the official mirror closes kept-alive
/// connections after some requests, and a request sent on such a
/// connection fails with a transport error (live finding).
pub const FETCH_ATTEMPTS: u32 = 3;
/// Pause before the second attempt (doubled for each further one).
pub const FETCH_RETRY_DELAY: std::time::Duration = std::time::Duration::from_millis(500);

/// Streams `url` to `dest`; `Ok(false)` when the content does not have the
/// planned checksum (verified while streaming, BLAKE2b or SHA-256 as the
/// catalogue publishes it).
async fn fetch_to(
    fetch: &dyn HttpFetch,
    url: &reqwest::Url,
    dest: &Path,
    mut hasher: Option<pkgcache_sum::SumHasher>,
) -> Result<bool, FetchFailure> {
    let io = |e: std::io::Error| FetchFailure::Permanent(format!("{}: {e}", dest.display()));
    let net = |e: vop_opnsense::sys::FetchError| match e {
        vop_opnsense::sys::FetchError::Status(s) => {
            FetchFailure::Permanent(format!("{url}: HTTP {s}"))
        }
        vop_opnsense::sys::FetchError::Interrupted(reason) => {
            FetchFailure::Interrupted(format!("{url}: {reason}"))
        }
        other => FetchFailure::Permanent(format!("{url}: {other}")),
    };
    if let Some(dir) = dest.parent() {
        tokio::fs::create_dir_all(dir).await.map_err(io)?;
    }
    let resp = fetch.get_stream(url, 0).await.map_err(net)?;
    if resp.status != 200 {
        return Err(FetchFailure::Permanent(format!(
            "{url}: HTTP {}",
            resp.status
        )));
    }
    let partial = dest.with_extension("partial");
    let mut file = tokio::fs::File::create(&partial).await.map_err(io)?;
    let mut body = resp.body;
    let mut received = 0_u64;
    while let Some(chunk) = body.next().await {
        let chunk = chunk.map_err(net)?;
        received = received
            .checked_add(chunk.len() as u64)
            .filter(|n| resp.content_length.is_none_or(|expected| *n <= expected))
            .ok_or_else(|| {
                FetchFailure::Permanent(format!("{url}: response exceeds declared length"))
            })?;
        if let Some(h) = hasher.as_mut() {
            h.update(&chunk);
        }
        file.write_all(&chunk).await.map_err(io)?;
    }
    if let Some(expected) = resp.content_length
        && received != expected
    {
        return Err(FetchFailure::Interrupted(format!(
            "{url}: received {received} of {expected} bytes"
        )));
    }
    file.sync_all().await.map_err(io)?;
    drop(file);
    if !hasher.is_none_or(pkgcache_sum::SumHasher::matches) {
        let _ = tokio::fs::remove_file(&partial).await;
        return Ok(false);
    }
    tokio::fs::rename(&partial, dest).await.map_err(io)?;
    Ok(true)
}

/// [`fetch_to`] with up to [`FETCH_ATTEMPTS`] attempts on transport
/// failures.
async fn fetch_with_retry(
    fetch: &dyn HttpFetch,
    url: &reqwest::Url,
    f: &pkgcache::PkgFetch,
) -> Result<bool, String> {
    let mut delay = FETCH_RETRY_DELAY;
    let mut attempt = 1;
    loop {
        match fetch_to(fetch, url, &f.dest, f.hasher()).await {
            Ok(v) => return Ok(v),
            Err(FetchFailure::Interrupted(m)) if attempt < FETCH_ATTEMPTS => {
                tracing::debug!(url = %url, attempt, error = %m, "repository download retried");
                tokio::time::sleep(delay).await;
                delay = delay.saturating_mul(2);
                attempt += 1;
            }
            Err(e) => return Err(e.message()),
        }
    }
}

/// True when the cached file exists with the planned checksum.
fn cached(f: &pkgcache::PkgFetch) -> bool {
    f.sum.is_some() && std::fs::read(&f.dest).is_ok_and(|data| pkgcache::verify_fetched(f, &data))
}

/// Fetches the plugin packages and their dependencies into
/// `<root>/guest/pkgcache` (design 11.2 preflight). Already cached files
/// with the catalogue checksum are kept.
pub async fn preflight_packages(
    io: &dyn ProvisionIo,
    fetch: &dyn HttpFetch,
    mirror: &reqwest::Url,
    root: &Path,
    cfg: &DesiredConfig,
    version: &str,
    report: &Reporter,
) -> Result<PkgCacheSummary, ProvisionError> {
    let pre = |e: &dyn std::fmt::Display| ProvisionError::Preflight(e.to_string());
    let caps = caps_of(version)?;
    let cache_dir = root.join(PKGCACHE_DIR);
    let repo = pkgcache::repo_url(mirror, caps).map_err(|e| pre(&e))?;
    let index_dir = cache_dir.join(".catalogue");
    std::fs::create_dir_all(&index_dir).map_err(|e| pre(&e))?;
    let site = repo.join("packagesite.pkg").map_err(|e| pre(&e))?;
    let bytes = fetch
        .get_bytes(&site, MAX_CATALOGUE_BYTES)
        .await
        .map_err(|e| pre(&e))?;
    let archive = index_dir.join("packagesite.pkg");
    vop_storage::atomic::atomic_write(&archive, &bytes).map_err(|e| pre(&e))?;
    let yaml = io
        .extract_packagesite(&archive)
        .await
        .map_err(|e| pre(&e))?;
    let index = pkgcache::parse_packagesite(&yaml).map_err(|e| pre(&e))?;
    let (host, _) = io.mgmt_addrs(cfg);
    let plan = pkgcache::plan(
        mirror,
        caps,
        &index,
        &BTreeMap::new(),
        &cache_dir,
        host,
        io.repo_port(),
    )
    .map_err(|e| pre(&e))?;
    report(format!(
        "package cache: {} packages, {} bytes",
        plan.packages.len(),
        plan.total_bytes
    ));
    let mut fetched = 0;
    for f in &plan.fetches {
        if cached(f) {
            continue;
        }
        let url = reqwest::Url::parse(&f.url).map_err(|e| pre(&e))?;
        match fetch_with_retry(fetch, &url, f).await {
            Ok(true) => fetched += 1,
            Ok(false) => {
                let _ = std::fs::remove_file(&f.dest);
                return Err(ProvisionError::Preflight(format!(
                    "checksum mismatch for {}",
                    f.url
                )));
            }
            Err(e) if f.required => return Err(ProvisionError::Preflight(e)),
            Err(e) => {
                tracing::debug!(url = %f.url, error = %e, "optional repository file not fetched")
            }
        }
    }
    let summary = PkgCacheSummary {
        series: caps.series.to_owned(),
        packages: plan.packages,
        total_bytes: plan.total_bytes,
        fetched,
    };
    report(format!("package cache ready ({fetched} files fetched)"));
    Ok(summary)
}

/// True when a package cache for `caps` exists below `root`.
fn cache_ready(root: &Path, caps: &ReleaseCapabilities) -> bool {
    pkgcache::repo_dir(&root.join(PKGCACHE_DIR), caps)
        .join("packagesite.pkg")
        .is_file()
}

// --- bootstrap -----------------------------------------------------------

async fn pppoe_password(
    io: &dyn ProvisionIo,
    root: &Path,
    cfg: &DesiredConfig,
) -> Result<Option<Secret<String>>, ProvisionError> {
    match &cfg.wan.mode4 {
        WanMode::Pppoe { secret, .. } => io
            .secret(root, secret.as_str())
            .await
            .map_err(ProvisionError::Store)?
            .map(Some)
            .ok_or_else(|| {
                ProvisionError::Missing("the PPPoE password is not in the secret store".into())
            }),
        _ => Ok(None),
    }
}

/// Renders the initial `config.xml`: interfaces, management, web GUI,
/// API user and the package mirror. The full vOPNsense-owned
/// configuration is applied afterwards through guestd.
pub fn initial_document(
    cfg: &DesiredConfig,
    caps: &ReleaseCapabilities,
    material: &GuestMaterial,
    pppoe: Option<&Secret<String>>,
    pkg_mirror: Option<String>,
) -> Result<Secret<String>, ProvisionError> {
    let r = |e: &dyn std::fmt::Display| ProvisionError::Render(e.to_string());
    // The same form as `config_security::render` uses.
    let resolved = vop_network::lan::resolve_static_tracks(cfg);
    let cfg = resolved.as_ref();
    let map = InterfaceMap::assign(cfg, None).map_err(|e| r(&e))?;
    // The controller's base policy (as `config_security::render` uses it):
    // without its management pass rules the guest blocks the API and guestd
    // ports after the first-boot reboot (live 26.7 VM finding).
    let rules = vop_network::base_policy(
        cfg,
        &crate::areas::config_security::render::network_map(cfg, &map),
    )
    .map_err(|e| r(&e))?;
    let rctx = RenderContext {
        cfg,
        map: &map,
        caps,
        dhcp: caps.dhcp_backend(None),
        rules: &rules,
        pppoe_password: pppoe,
        webgui_certref: crate::areas::config_security::render::DEFAULT_WEBGUI_CERTREF,
        previous_map: None,
    };
    render_document(&rctx, &material.identity(pkg_mirror)).map_err(|e| r(&e))
}

/// Servers on the management link during the first boot.
struct LinkServers {
    repo: Option<RepoServer>,
    bundle: vop_opnsense::bundle_server::BundleServer,
}

impl LinkServers {
    async fn stop(self) {
        self.bundle.abort();
        if let Some(r) = self.repo {
            r.stop().await;
        }
    }
}

/// Starts the guest-only package server when an offline cache exists.
async fn start_repo(
    root: &Path,
    caps: &ReleaseCapabilities,
    host: Ipv4Addr,
    guest: Ipv4Addr,
    repo_port: u16,
) -> Result<Option<RepoServer>, ProvisionError> {
    if !cache_ready(root, caps) {
        return Ok(None);
    }
    let cfg = RepoServerConfig::new(
        SocketAddr::new(host.into(), repo_port),
        root.join(PKGCACHE_DIR),
        guest.into(),
    );
    let r = vop_opnsense::repo_server::start(cfg)
        .await
        .map_err(|e| ProvisionError::Server(e.to_string()))?;
    Ok(Some(r))
}

async fn stop_repo(repo: Option<RepoServer>, report: &Reporter) {
    if let Some(r) = repo {
        let stats = r.stop().await;
        report(format!(
            "package repository served {} files ({} bytes)",
            stats.files, stats.bytes
        ));
    }
}

#[allow(clippy::too_many_arguments)]
async fn start_servers(
    root: &Path,
    caps: &ReleaseCapabilities,
    bundle: PathBuf,
    host: Ipv4Addr,
    guest: Ipv4Addr,
    repo_port: u16,
    timeout: std::time::Duration,
) -> Result<LinkServers, ProvisionError> {
    let repo = start_repo(root, caps, host, guest, repo_port).await?;
    let bundle = vop_opnsense::bundle_server::start(BundleServerConfig {
        bind: SocketAddr::new(host.into(), 0),
        file: bundle,
        timeout,
        identity: None,
        allowed_peer: Some(guest.into()),
    })
    .await;
    match bundle {
        Ok(bundle) => Ok(LinkServers { repo, bundle }),
        Err(e) => {
            if let Some(r) = repo {
                r.stop().await;
            }
            Err(ProvisionError::Server(e.to_string()))
        }
    }
}

/// The guest bundle built for `freebsd_major` among `candidates` (file
/// paths named `vop-guest-<version>-freebsd<major>-amd64.tar.zst`); the
/// highest version wins, compared component by component (numerically
/// where both components are numbers), design 11.2.
pub fn select_guest_bundle(
    candidates: impl IntoIterator<Item = PathBuf>,
    freebsd_major: u32,
) -> Result<PathBuf, String> {
    let suffix = format!("-freebsd{freebsd_major}-amd64.tar.zst");
    let version_key = |v: &str| -> Vec<(u64, String)> {
        v.split(['.', '-', '_'])
            .map(|c| {
                c.parse::<u64>()
                    .map_or_else(|_| (u64::MAX, c.to_owned()), |n| (n, String::new()))
            })
            .collect()
    };
    let mut seen = 0usize;
    let best = candidates
        .into_iter()
        .filter_map(|p| {
            let name = p.file_name()?.to_str()?.to_owned();
            let rest = name.strip_prefix("vop-guest-")?;
            if !rest.ends_with(".tar.zst") {
                return None;
            }
            seen += 1;
            let version = rest.strip_suffix(&suffix)?;
            (!version.is_empty()).then(|| (version_key(version), p))
        })
        .max_by(|a, b| a.0.cmp(&b.0));
    match best {
        Some((_, p)) => Ok(p),
        None if seen > 0 => Err(format!(
            "no guest bundle for FreeBSD {freebsd_major}: the shipped bundles were built for another FreeBSD release"
        )),
        None => Err("no guest bundle in this build".to_owned()),
    }
}

/// Credentials of the management links after the first boot.
struct LinkCreds {
    client_key: Secret<String>,
    api_key: String,
    api_secret: Secret<String>,
    pin: [u8; 32],
}

impl LinkCreds {
    fn of(material: &GuestMaterial) -> Self {
        LinkCreds {
            client_key: material.client.key_pem(),
            api_key: material.api_key.clone(),
            api_secret: material.api_secret.clone(),
            pin: material.webgui.cert_sha256(),
        }
    }
}

/// Facts and stored credentials of a guest that completed its first boot
/// (`None` when never provisioned or the credentials are gone).
async fn prior_link(
    io: &dyn ProvisionIo,
    root: &Path,
) -> Result<Option<(GuestFacts, LinkCreds)>, ProvisionError> {
    let Some(facts) = GuestFacts::load(root)? else {
        return Ok(None);
    };
    let (Some(client_key), Some(api_secret)) = (
        io.secret(root, secret_ids::MTLS_CLIENT_KEY)
            .await
            .map_err(ProvisionError::Store)?,
        io.secret(root, secret_ids::API_SECRET)
            .await
            .map_err(ProvisionError::Store)?,
    ) else {
        return Ok(None);
    };
    let creds = LinkCreds {
        client_key,
        api_key: facts.api_key.clone(),
        api_secret,
        pin: facts.pin()?,
    };
    Ok(Some((facts, creds)))
}

/// Secret values present before this run (restored when the console run
/// fails before the guest was changed).
async fn stored_secrets(
    io: &dyn ProvisionIo,
    root: &Path,
) -> Result<Vec<(String, Secret<String>)>, ProvisionError> {
    let mut out = Vec::new();
    for id in secret_ids::ALL {
        if let Some(v) = io.secret(root, id).await.map_err(ProvisionError::Store)? {
            out.push(((*id).to_owned(), v));
        }
    }
    Ok(out)
}

fn stored(prior: &[(String, Secret<String>)], id: &str) -> Option<Secret<String>> {
    prior.iter().find(|(k, _)| k == id).map(|(_, v)| v.clone())
}

/// True when a failed console run stopped before `first-boot.sh` ran, so
/// the guest still has its previous credentials.
fn guest_untouched(e: &BootstrapError) -> bool {
    match e {
        BootstrapError::Timeout(s)
        | BootstrapError::Closed(s)
        | BootstrapError::Io { stage: s, .. }
        | BootstrapError::Command { stage: s, .. } => *s != Stage::Execute,
        BootstrapError::LoginRefused
        | BootstrapError::Probe { .. }
        | BootstrapError::FreeBsdMismatch { .. }
        | BootstrapError::SeriesMismatch { .. }
        | BootstrapError::ChunkFailed { .. }
        | BootstrapError::ScriptDigest
        | BootstrapError::Config(_) => true,
        BootstrapError::ScriptFailed { .. }
        | BootstrapError::SecurityContent { .. }
        | BootstrapError::MissingFingerprint
        | BootstrapError::WebguiFingerprintMismatch { .. } => false,
    }
}

/// Console failure and whether the guest is known to be unchanged.
struct ConsoleFailure {
    error: ProvisionError,
    untouched: bool,
}

/// Runs the automaton, logging in with each candidate root password in
/// turn (the image default first, then the passwords of earlier runs whose
/// `first-boot.sh` may have reached the guest).
async fn run_console(
    io: &dyn ProvisionIo,
    root: &Path,
    base: &BootstrapConfig,
    passwords: &[Secret<String>],
    script: &vop_opnsense::first_boot::FirstBootScript,
    report: &Reporter,
) -> Result<vop_opnsense::bootstrap::BootstrapReport, ConsoleFailure> {
    let untouched = |error| ConsoleFailure {
        error,
        untouched: true,
    };
    let mut last = untouched(ProvisionError::Console(
        "no console login was attempted".into(),
    ));
    for (i, pw) in passwords.iter().enumerate() {
        if i > 0 {
            report("console: the default login was refused, trying the root password of an earlier run".into());
        }
        let console = io
            .open_console()
            .await
            .map_err(|e| untouched(ProvisionError::Console(e)))?;
        let mut bc = base.clone();
        bc.password = pw.clone();
        let mut automaton = Automaton::new(console, bc)
            .map_err(|e| untouched(ProvisionError::Console(e.to_string())))?;
        if i == 0 {
            report("console: logging in and uploading first-boot.sh".into());
        }
        let run = automaton.run(script).await;
        let transcript = automaton.into_transcript().render();
        if let Err(e) = write_file(root, TRANSCRIPT_FILE, transcript.as_bytes(), 0o600) {
            tracing::warn!(error = %e, "bootstrap transcript not saved");
        }
        match run {
            Ok(b) => return Ok(b),
            Err(e @ BootstrapError::LoginRefused) => {
                last = untouched(ProvisionError::Console(e.to_string()))
            }
            Err(e) => {
                return Err(ConsoleFailure {
                    untouched: guest_untouched(&e),
                    error: ProvisionError::Console(e.to_string()),
                });
            }
        }
    }
    Err(last)
}

/// Runs the console automaton and the first-boot script (design 11.2 step
/// 3), then connects guestd and the OPNsense API and installs the
/// required plugins (steps 4–5). Returns the persisted facts.
///
/// Re-provisioning is safe: a guest that already completed its first boot
/// (facts and credentials stored) is resumed over the management link
/// without the console; when guestd does not answer, the console run logs
/// in with the stored root password, and a console run that fails before
/// `first-boot.sh` executes restores the previously stored credentials.
pub async fn bootstrap(
    io: &dyn ProvisionIo,
    req: &BootstrapRequest,
    guest: &GuestLink,
    opn: &OpnApiLink,
    report: &Reporter,
) -> Result<GuestFacts, ProvisionError> {
    let root = req.runtime_root.as_path();
    let cfg = &req.config;
    let caps = caps_of(&req.image.version)?;
    let bundle = io
        .guest_bundle(caps.freebsd_major)
        .map_err(ProvisionError::Missing)?;
    let (host, guest_ip) = io.mgmt_addrs(cfg);
    let pppoe = pppoe_password(io, root, cfg).await?;

    if let Some((facts, creds)) = prior_link(io, root).await? {
        report(
            "the guest completed its first boot earlier: resuming over the management link".into(),
        );
        match resume(io, req, caps, facts, &creds, guest, opn, report).await {
            Ok(f) => return Ok(f),
            Err(ProvisionError::Guest(e)) => {
                report(format!(
                    "vop-guestd does not answer ({e}): bootstrapping again over the console"
                ));
            }
            Err(e) => return Err(e),
        }
    }

    let prior = stored_secrets(io, root).await?;
    let material = GuestMaterial::generate(req.vm_uuid, cfg, OffsetDateTime::now_utc())?;
    let mut items = material.secrets();
    let old_root = stored(&prior, secret_ids::ROOT_PASSWORD);
    if let Some(old) = &old_root {
        items.push((secret_ids::ROOT_PASSWORD_PREVIOUS.to_owned(), old.clone()));
    }
    io.store_secrets(root, items)
        .await
        .map_err(ProvisionError::Store)?;
    report("guest credentials generated and stored".into());

    let servers = start_servers(
        root,
        caps,
        bundle,
        host,
        guest_ip,
        io.repo_port(),
        req.stage_timeout.saturating_mul(BUNDLE_STAGES),
    )
    .await?;
    let mirror = servers.repo.as_ref().map(|r| r.base_url.clone());
    if mirror.is_none() {
        report("no offline package cache: the plugins come from the official mirror".into());
    }
    let script = initial_document(cfg, caps, &material, pppoe.as_ref(), mirror).and_then(|doc| {
        let url = reqwest::Url::parse(&servers.bundle.url)
            .map_err(|e| ProvisionError::Render(e.to_string()))?;
        vop_opnsense::first_boot::render(&FirstBootInput {
            config_xml: doc,
            root_password_hash: material.root_password_hash.clone(),
            bundle_url: url,
            bundle_pin: servers.bundle.curl_pin.clone(),
            bundle_sha256: servers.bundle.file_sha256.clone(),
            bundle_timeout_secs: u32::try_from(req.stage_timeout.as_secs())
                .unwrap_or(u32::MAX)
                .clamp(10, 86_400),
            guestd_tls: material.guestd_tls(),
            guestd_listen: SocketAddr::new(guest_ip.into(), cfg.mgmt.guestd_port),
            webgui_cert_pem: material.webgui.cert_pem(),
            reboot: true,
        })
        .map_err(|e| ProvisionError::Render(e.to_string()))
    });
    let script = match script {
        Ok(s) => s,
        Err(e) => {
            servers.stop().await;
            restore_secrets(io, root, prior).await;
            return Err(e);
        }
    };

    let mut bc = BootstrapConfig::new(caps.freebsd_major);
    bc.stage_timeout = req.stage_timeout;
    bc.execute_timeout = req.stage_timeout;
    bc.expected_series = Some(caps.series.to_owned());
    bc.expected_webgui_sha256 = Some(material.webgui.cert_sha256());
    let mut passwords = vec![bc.password.clone()];
    for old in [old_root, stored(&prior, secret_ids::ROOT_PASSWORD_PREVIOUS)]
        .into_iter()
        .flatten()
    {
        if !passwords.iter().any(|p| p.expose() == old.expose()) {
            passwords.push(old);
        }
    }
    bc.redact = vec![material.root_password.clone(), material.api_secret.clone()];
    bc.redact.extend(passwords.iter().skip(1).cloned());
    let boot = match run_console(io, root, &bc, &passwords, &script, report).await {
        Ok(b) => b,
        Err(f) => {
            servers.stop().await;
            if f.untouched {
                restore_secrets(io, root, prior).await;
            }
            return Err(f.error);
        }
    };
    report(format!(
        "first boot done on OPNsense {} (FreeBSD {})",
        boot.opnsense_version, boot.freebsd_release
    ));
    let LinkServers { repo, bundle } = servers;
    match bundle.wait().await {
        Ok(BundleOutcome::Served { .. }) => {}
        Ok(BundleOutcome::TimedOut) | Err(_) => {
            if let Some(r) = repo {
                r.stop().await;
            }
            return Err(ProvisionError::BundleNotFetched);
        }
    }
    let mut facts = GuestFacts {
        opnsense_version: boot.opnsense_version,
        freebsd_release: boot.freebsd_release,
        api_key: material.api_key.clone(),
        webgui_sha256: hex::encode(material.webgui.cert_sha256()),
        mgmt_ca_pem: material.mgmt_ca.cert_pem(),
        client_cert_pem: material.client.cert_pem(),
        plugins: Vec::new(),
        provisioned_at: vop_domain::UtcTimestamp::now().to_rfc3339(),
    };
    let result = after_reboot(
        io,
        req,
        &LinkCreds::of(&material),
        &mut facts,
        guest,
        opn,
        repo.as_ref(),
        report,
    )
    .await;
    stop_repo(repo, report).await;
    result?;
    facts.save(root)?;
    Ok(facts)
}

/// Puts back the secrets of an earlier run (best effort; the guest was not
/// changed, so they are still the ones it knows).
async fn restore_secrets(io: &dyn ProvisionIo, root: &Path, prior: Vec<(String, Secret<String>)>) {
    if prior.is_empty() {
        return;
    }
    if let Err(e) = io.store_secrets(root, prior).await {
        tracing::warn!(error = %e, "the previous guest credentials could not be restored");
    }
}

/// Stage the guest agent, its startup script and the ICAP responder on a
/// running appliance. Leave config.xml, client trust, console credentials
/// and inspection data alone. The changes take effect at the next VM start.
pub async fn stage_cache_agent(
    io: &dyn ProvisionIo,
    root: &Path,
    cfg: &DesiredConfig,
    health: &vop_contracts::guest::GuestHealth,
) -> Result<(), String> {
    let caps = caps_of(&health.opnsense_version).map_err(|e| e.to_string())?;
    if vop_opnsense::bootstrap::freebsd_major(&health.freebsd_version) != Some(caps.freebsd_major) {
        return Err("guest kernel does not match the supported FreeBSD release".into());
    }
    let file = io.guest_bundle(caps.freebsd_major)?;
    let mut boot = BootstrapConfig::new(caps.freebsd_major);
    boot.nudge_interval = std::time::Duration::from_secs(1);
    boot.stage_timeout = std::time::Duration::from_secs(120);
    boot.password = io
        .secret(root, secret_ids::ROOT_PASSWORD)
        .await?
        .ok_or("the stored guest console credential is missing")?;
    let mut session = Automaton::new(io.open_console().await?, boot).map_err(|e| e.to_string())?;
    let (host, guest) = io.mgmt_addrs(cfg);
    let bundle = vop_opnsense::bundle_server::start(BundleServerConfig {
        bind: SocketAddr::new(host.into(), 0),
        file,
        timeout: std::time::Duration::from_secs(240),
        identity: None,
        allowed_peer: Some(guest.into()),
    })
    .await
    .map_err(|e| e.to_string())?;
    let result = session.stage_cache_agent(&bundle).await;
    bundle.abort();
    result.map_err(|e| format!("staging the guest agent and ICAP responder: {e}"))
}

/// Steps 4–5 for a guest that already completed its first boot.
#[allow(clippy::too_many_arguments)]
async fn resume(
    io: &dyn ProvisionIo,
    req: &BootstrapRequest,
    caps: &ReleaseCapabilities,
    mut facts: GuestFacts,
    creds: &LinkCreds,
    guest: &GuestLink,
    opn: &OpnApiLink,
    report: &Reporter,
) -> Result<GuestFacts, ProvisionError> {
    let root = req.runtime_root.as_path();
    let (host, guest_ip) = io.mgmt_addrs(&req.config);
    // The guest's firmware mirror may still point at the host repository.
    let repo = start_repo(root, caps, host, guest_ip, io.repo_port()).await?;
    let result = after_reboot(
        io,
        req,
        creds,
        &mut facts,
        guest,
        opn,
        repo.as_ref(),
        report,
    )
    .await;
    stop_repo(repo, report).await;
    result?;
    facts.provisioned_at = vop_domain::UtcTimestamp::now().to_rfc3339();
    facts.save(root)?;
    Ok(facts)
}

#[allow(clippy::too_many_arguments)]
async fn after_reboot(
    io: &dyn ProvisionIo,
    req: &BootstrapRequest,
    creds: &LinkCreds,
    facts: &mut GuestFacts,
    guest: &GuestLink,
    opn: &OpnApiLink,
    repo: Option<&RepoServer>,
    report: &Reporter,
) -> Result<(), ProvisionError> {
    let root = req.runtime_root.as_path();
    let cfg = &req.config;
    // Saved before the plugins, so a controller restart can reconnect and
    // a retry resumes here instead of repeating the console bootstrap.
    facts.save(root)?;
    let (_, guest_ip) = io.mgmt_addrs(cfg);
    io.connect_guest(
        guest,
        SocketAddr::new(guest_ip.into(), cfg.mgmt.guestd_port),
        &facts.mgmt_ca_pem,
        &facts.client_cert_pem,
        creds.client_key.expose(),
    )
    .map_err(ProvisionError::Guest)?;
    let healthy = support::wait_until(req.stage_timeout, req.poll, || async {
        match guest.client() {
            Ok(c) => c.health().await.is_ok(),
            Err(_) => false,
        }
    })
    .await;
    if !healthy {
        return Err(ProvisionError::Guest(
            "no health answer after the reboot".into(),
        ));
    }
    report("vop-guestd answers over mTLS".into());
    let fw = io
        .connect_api(
            opn,
            SocketAddr::new(guest_ip.into(), cfg.mgmt.opnsense_api_port),
            ApiCredentials {
                key: creds.api_key.clone(),
                secret: creds.api_secret.clone(),
            },
            creds.pin,
        )
        .map_err(ProvisionError::Plugins)?;
    // The initial config.xml already names the host repository; a guest
    // resumed after an earlier attempt may have the official mirror again
    // (restored by that attempt), so it is set explicitly.
    let result = match repo {
        Some(r) => match fw.set_mirror(&r.base_url).await {
            Ok(()) => install_plugins(fw.as_ref(), guest, req, facts, report).await,
            Err(e) => Err(ProvisionError::Plugins(format!(
                "pointing the firmware mirror at the host package repository: {e}"
            ))),
        },
        None => install_plugins(fw.as_ref(), guest, req, facts, report).await,
    };
    // The host repository stops after provisioning: the official mirror is
    // restored whether or not the plugins succeeded.
    if repo.is_some() {
        match fw.reset_mirror().await {
            Ok(()) => report("official firmware mirror restored".into()),
            Err(e) if result.is_ok() => return Err(ProvisionError::Plugins(e)),
            Err(e) => tracing::warn!(error = %e, "the official firmware mirror was not restored"),
        }
    }
    result?;
    install_offline_content(io, req, repo, report).await
}

/// After plugin installation, on both first boot and resume, the guest
/// still has only its management link. Supply the expected digests over
/// the authenticated console, independently of the package server.
async fn install_offline_content(
    io: &dyn ProvisionIo,
    req: &BootstrapRequest,
    repo: Option<&RepoServer>,
    report: &Reporter,
) -> Result<(), ProvisionError> {
    if req.image.ids_sha256.is_none() && req.image.av_sha256.is_none() {
        return Ok(());
    }
    let Some(SocketAddr::V4(addr)) = repo.map(|r| r.local_addr) else {
        return Err(ProvisionError::Server(
            "the management repository is unavailable for offline content".into(),
        ));
    };
    let mut cfg = BootstrapConfig::new(caps_of(&req.image.version)?.freebsd_major);
    cfg.stage_timeout = req.stage_timeout;
    // Guest health already answered. Both installers log out to a login
    // prompt, so the second login must be able to wake an idle console.
    cfg.nudge_interval = std::time::Duration::from_secs(1);
    cfg.password = io
        .secret(&req.runtime_root, secret_ids::ROOT_PASSWORD)
        .await
        .map_err(ProvisionError::Store)?
        .ok_or_else(|| {
            ProvisionError::Missing("the stored guest console credential is missing".into())
        })?;
    let console = io.open_console().await.map_err(ProvisionError::Console)?;
    let mut session =
        Automaton::new(console, cfg).map_err(|e| ProvisionError::Console(e.to_string()))?;
    if let Some(digest) = req.image.ids_sha256 {
        report("installing ET Open rules over the guest management link".into());
        session
            .install_security_content(addr, digest)
            .await
            .map_err(|e| ProvisionError::Ids(e.to_string()))?;
        report("guest verified and staged ET Open rules for the IDS reload".into());
    }
    if let Some(digests) = req.image.av_sha256 {
        report("installing ClamAV databases over the guest management link".into());
        session
            .install_antivirus_content(addr, digests)
            .await
            .map_err(|e| ProvisionError::Antivirus(e.to_string()))?;
        report("guest prepared ClamAV databases for offline startup".into());
    }
    Ok(())
}

/// Polls in a row without an API answer before the web GUI is restarted
/// through guestd during a core update.
pub const GUI_LOST_POLLS: u32 = 12;

/// Runs the core update to its end. Live 26.7 finding: once the core
/// package is replaced, the running lighttpd answers every API path with
/// 404 (update.sh's own web GUI restart leaves it running), so a GUI that
/// stays unavailable for [`GUI_LOST_POLLS`] polls is restarted through
/// guestd, and the web GUI is restarted once more after the update.
async fn update_core(
    fw: &dyn Firmware,
    guest: &GuestLink,
    req: &BootstrapRequest,
) -> Result<(), String> {
    let baseline = fw.start_update().await?;
    let poll = fw.update_poll_interval();
    let mut missing = None;
    tokio::time::timeout(UPDATE_TIMEOUT, async {
        let mut unavailable = 0u32;
        loop {
            match fw.poll_update(&baseline).await {
                UpdatePoll::Done => return Ok(()),
                UpdatePoll::Failed(log) => return Err(format!("the update failed: {log}")),
                UpdatePoll::Running => {
                    unavailable = 0;
                    missing = None;
                }
                UpdatePoll::Unavailable => {
                    unavailable += 1;
                    if unavailable >= GUI_LOST_POLLS {
                        // The recovery request is best-effort while pkg is
                        // replacing configctl. Keep polling the same update.
                        missing = restart_gui_only(guest).await?;
                        unavailable = 0;
                    }
                }
            }
            tokio::time::sleep(poll).await;
        }
    })
    .await
    .map_err(|_| {
        let detail = missing.map_or_else(String::new, |e| format!(": {e}"));
        format!("the update did not finish within {UPDATE_TIMEOUT:?}{detail}")
    })??;
    restart_web_gui(fw, guest, req).await
}

/// Limit of the core update.
pub const UPDATE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(1800);

/// `configctl webgui restart` through guestd (a reload-only apply).
/// Returns the retryable spawn error if configctl or its interpreter
/// is absent. All other failures, including denied actions, are fatal.
async fn restart_gui_only(guest: &GuestLink) -> Result<Option<String>, String> {
    let c = guest.client().map_err(|e| e.to_string())?;
    let apply = vop_contracts::guest::ConfigApply {
        sections: Vec::new(),
        reloads: vec![vop_contracts::guest::ConfigctlAction::new(
            "webgui",
            "restart",
            &[],
        )],
    };
    let r = c.apply_config(&apply).await.map_err(|e| e.to_string())?;
    if r.applied {
        return Ok(None);
    }
    // Existing guestd releases send the OS error only in ReloadResult.detail.
    if let [reload] = r.reloads.as_slice()
        && !reload.ok
        && reload.action == apply.reloads[0].command_line()
        && reload
            .detail
            .starts_with("cannot start /usr/local/sbin/configctl: ")
        && reload.detail.ends_with("(os error 2)")
    {
        tracing::warn!(detail = %reload.detail, "configctl missing during core update, will retry");
        return Ok(Some(reload.detail.clone()));
    }
    Err(format!("web GUI restart failed: {:?}", r.reloads))
}

/// Restarts the web GUI through guestd and waits until the OPNsense API
/// answers again (the API itself may be the broken part).
async fn restart_web_gui(
    fw: &dyn Firmware,
    guest: &GuestLink,
    req: &BootstrapRequest,
) -> Result<(), String> {
    // Once the update reports completion a successful restart is mandatory.
    // Allow one GUI outage window for the executable to become available.
    let mut retries = GUI_LOST_POLLS;
    while let Some(detail) = restart_gui_only(guest).await? {
        if retries == 0 {
            return Err(format!(
                "web GUI restart failed after the core update: {detail}"
            ));
        }
        retries -= 1;
        tokio::time::sleep(fw.update_poll_interval()).await;
    }
    let up = support::wait_until(req.stage_timeout, req.poll, || async {
        fw.catalog().await.is_ok()
    })
    .await;
    if up {
        Ok(())
    } else {
        Err("the OPNsense API does not answer after the web GUI restart".into())
    }
}

async fn install_plugins(
    fw: &dyn Firmware,
    guest: &GuestLink,
    req: &BootstrapRequest,
    facts: &mut GuestFacts,
    report: &Reporter,
) -> Result<(), ProvisionError> {
    let catalog = fw.catalog().await.map_err(ProvisionError::Plugins)?;
    let plan =
        plugins::install_plan(&catalog).map_err(|e| ProvisionError::Plugins(e.to_string()))?;
    let mut core_updated = false;
    for p in &plan.install {
        report(format!("installing {p}"));
        loop {
            match fw.install(p).await {
                Ok(()) => break,
                // The package cache holds the core closure
                // (`pkgcache::CORE_PACKAGE`): update once, then retry.
                Err(PluginInstallError::CoreOutOfDate(why)) if !core_updated => {
                    report(format!(
                        "updating the OPNsense packages from the package cache first: {why}"
                    ));
                    update_core(fw, guest, req)
                        .await
                        .map_err(|e| ProvisionError::Plugins(format!("core update: {e}")))?;
                    core_updated = true;
                    report(format!("installing {p}"));
                }
                Err(e) => return Err(ProvisionError::Plugins(format!("{p}: {e}"))),
            }
        }
    }
    let catalog = fw.catalog().await.map_err(ProvisionError::Plugins)?;
    facts.plugins =
        plugins::verify_installed(&catalog).map_err(|e| ProvisionError::Plugins(e.to_string()))?;
    Ok(())
}

/// Reconnects the guest links of a provisioned guest. `Ok(false)` when the
/// guest was never provisioned (or its credentials are gone).
pub async fn reconnect(
    io: &dyn ProvisionIo,
    root: &Path,
    cfg: &DesiredConfig,
    guest: &GuestLink,
    opn: &OpnApiLink,
) -> Result<bool, ProvisionError> {
    let Some((facts, creds)) = prior_link(io, root).await? else {
        return Ok(false);
    };
    let (_, guest_ip) = io.mgmt_addrs(cfg);
    io.connect_guest(
        guest,
        SocketAddr::new(guest_ip.into(), cfg.mgmt.guestd_port),
        &facts.mgmt_ca_pem,
        &facts.client_cert_pem,
        creds.client_key.expose(),
    )
    .map_err(ProvisionError::Guest)?;
    io.connect_api(
        opn,
        SocketAddr::new(guest_ip.into(), cfg.mgmt.opnsense_api_port),
        ApiCredentials {
            key: creds.api_key,
            secret: creds.api_secret,
        },
        creds.pin,
    )
    .map_err(ProvisionError::Plugins)?;
    Ok(true)
}

#[cfg(test)]
mod tests;
