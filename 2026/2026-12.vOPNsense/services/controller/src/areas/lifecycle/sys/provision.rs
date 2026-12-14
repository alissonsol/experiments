//! Requirements: PRE-003, IMG-002, DAT-003
//!
//! Production side effects of provisioning (excluded from coverage): the
//! guest bundle of the release, the serial console socket, the secret
//! store under the systemd master credential, the guestd mTLS link, the
//! pinned OPNsense API client and `tar` for the package catalogue.

use crate::areas::lifecycle::provision::{ConsoleIo, Firmware, ProvisionIo, select_guest_bundle};
use crate::guest::{GuestLink, OpnApiLink};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use vop_domain::Secret;
use vop_opnsense::api::{ApiCredentials, OpnApiClient};
use vop_opnsense::plugins::PackageInfo;

/// Secret store below the runtime root.
const SECRET_STORE: &str = "secrets/secrets.enc";
/// Size limit of `packagesite.yaml`.
const MAX_CATALOGUE_TEXT: usize = 256 << 20;
/// Poll interval and limit of one plugin installation.
const PLUGIN_POLL: Duration = Duration::from_secs(5);
const PLUGIN_TIMEOUT: Duration = Duration::from_secs(1800);

/// Production provisioning I/O.
#[derive(Debug)]
pub struct SysProvisionIo {
    /// Release directory (`<release>/share/guest/vop-guest-*.tar.zst`).
    pub release: Option<PathBuf>,
    /// Serial console socket of the managed domain.
    pub console_socket: PathBuf,
    /// The controller's shared secret store service.
    pub secrets: Arc<crate::secrets::SecretService>,
}

struct ApiFirmware(Arc<OpnApiClient>);

#[async_trait]
impl Firmware for ApiFirmware {
    async fn catalog(&self) -> Result<Vec<PackageInfo>, String> {
        self.0.firmware_info().await.map_err(|e| e.to_string())
    }

    async fn install(&self, plugin: &str) -> Result<(), String> {
        self.0
            .install_plugin_and_wait(plugin, PLUGIN_POLL, PLUGIN_TIMEOUT)
            .await
            .map(|_| ())
            .map_err(|e| e.to_string())
    }

    async fn reset_mirror(&self) -> Result<(), String> {
        self.0
            .firmware_reset_mirror()
            .await
            .map_err(|e| e.to_string())
    }
}

fn https_base(addr: SocketAddr) -> Result<reqwest::Url, String> {
    reqwest::Url::parse(&format!("https://{addr}/")).map_err(|e| e.to_string())
}

#[async_trait]
impl ProvisionIo for SysProvisionIo {
    fn guest_bundle(&self, freebsd_major: u32) -> Result<PathBuf, String> {
        let dir = self
            .release
            .as_ref()
            .map(|r| r.join("share").join("guest"))
            .ok_or("the release directory is unknown")?;
        let entries: Vec<PathBuf> = std::fs::read_dir(&dir)
            .map_err(|e| format!("{}: {e}", dir.display()))?
            .filter_map(Result::ok)
            .map(|e| e.path())
            .collect();
        select_guest_bundle(entries, freebsd_major).map_err(|e| format!("{e} ({})", dir.display()))
    }

    async fn open_console(&self) -> Result<Box<dyn ConsoleIo>, String> {
        let s = tokio::net::UnixStream::connect(&self.console_socket)
            .await
            .map_err(|e| format!("{}: {e}", self.console_socket.display()))?;
        Ok(Box::new(s))
    }

    async fn store_secrets(
        &self,
        root: &Path,
        items: Vec<(String, Secret<String>)>,
    ) -> Result<(), String> {
        let path = root.join(SECRET_STORE);
        let svc = self.secrets.clone();
        tokio::task::spawn_blocking(move || {
            // Read-modify-write under the shared service's lock
            // (`secrets.enc.lock`), like every other writer.
            let items = items
                .into_iter()
                .map(|(id, v)| (id, v.expose().as_bytes().to_vec()))
                .collect();
            svc.put_all(&path, items).map_err(|e| e.to_string())
        })
        .await
        .map_err(|e| e.to_string())?
    }

    async fn secret(&self, root: &Path, id: &str) -> Result<Option<Secret<String>>, String> {
        let (path, id) = (root.join(SECRET_STORE), id.to_owned());
        let svc = self.secrets.clone();
        tokio::task::spawn_blocking(move || svc.get_string(&path, &id).map_err(|e| e.to_string()))
            .await
            .map_err(|e| e.to_string())?
    }

    fn connect_guest(
        &self,
        link: &GuestLink,
        addr: SocketAddr,
        ca_pem: &str,
        cert_pem: &str,
        key_pem: &str,
    ) -> Result<(), String> {
        link.connect_mtls(addr.ip(), addr.port(), ca_pem, cert_pem, key_pem)
            .map_err(|e| e.to_string())
    }

    fn connect_api(
        &self,
        link: &OpnApiLink,
        addr: SocketAddr,
        creds: ApiCredentials,
        pin: [u8; 32],
    ) -> Result<Arc<dyn Firmware>, String> {
        let client = OpnApiClient::connect_pinned(https_base(addr)?, creds, pin)
            .map_err(|e| e.to_string())?;
        link.set(client);
        let c = link.client().map_err(|e| e.to_string())?;
        Ok(Arc::new(ApiFirmware(c)))
    }

    async fn extract_packagesite(&self, archive: &Path) -> Result<String, String> {
        let out = tokio::process::Command::new("/usr/bin/tar")
            .arg("-xOf")
            .arg(archive)
            .arg("packagesite.yaml")
            .env_clear()
            .env("PATH", crate::sys::ctl::SAFE_PATH)
            .kill_on_drop(true)
            .output()
            .await
            .map_err(|e| e.to_string())?;
        if !out.status.success() {
            return Err(format!(
                "tar failed: {}",
                String::from_utf8_lossy(&out.stderr)
                    .lines()
                    .last()
                    .unwrap_or_default()
            ));
        }
        if out.stdout.len() > MAX_CATALOGUE_TEXT {
            return Err("the package catalogue is too large".into());
        }
        String::from_utf8(out.stdout).map_err(|e| e.to_string())
    }
}
