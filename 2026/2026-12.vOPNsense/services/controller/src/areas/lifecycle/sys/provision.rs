//! Requirements: PRE-003, IMG-002, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428c1943-4848-42bb-a449-90be96170a56
//!
//! Production side effects of provisioning (excluded from coverage): the
//! guest bundle of the release, the serial console socket, the secret
//! store under the systemd master credential, the guestd mTLS link, the
//! pinned OPNsense API client and `tar` for the package catalogue.

use crate::areas::lifecycle::provision::{
    ConsoleIo, Firmware, PluginInstallError, ProvisionIo, UpdatePoll, select_guest_bundle,
};
use crate::guest::{GuestLink, OpnApiLink};
use async_trait::async_trait;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use vop_domain::Secret;
use vop_opnsense::api::{ActionBaseline, ActionProgress, OpnApiError};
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

    async fn install(&self, plugin: &str) -> Result<(), PluginInstallError> {
        install_with(&self.0, plugin).await
    }

    async fn start_update(&self) -> Result<ActionBaseline, String> {
        start_update_with(&self.0).await
    }

    async fn poll_update(&self, baseline: &ActionBaseline) -> UpdatePoll {
        poll_update_with(&self.0, baseline).await
    }

    async fn set_mirror(&self, url: &str) -> Result<(), String> {
        self.0
            .firmware_set_mirror(url)
            .await
            .map_err(|e| e.to_string())
    }

    async fn reset_mirror(&self) -> Result<(), String> {
        self.0
            .firmware_reset_mirror()
            .await
            .map_err(|e| e.to_string())
    }
}

/// [`Firmware::install`] over an API client (also used by clients with
/// another transport, e.g. the live QA driver).
pub async fn install_with(c: &OpnApiClient, plugin: &str) -> Result<(), PluginInstallError> {
    match c
        .install_plugin_and_wait(plugin, PLUGIN_POLL, PLUGIN_TIMEOUT)
        .await
    {
        Ok(_) => Ok(()),
        Err(OpnApiError::CoreOutOfDate(line)) => Err(PluginInstallError::CoreOutOfDate(line)),
        Err(e) => Err(PluginInstallError::Failed(e.to_string())),
    }
}

/// [`Firmware::start_update`] over an API client.
pub async fn start_update_with(c: &OpnApiClient) -> Result<ActionBaseline, String> {
    let baseline = c.action_baseline(Some("UPDATE")).await;
    c.firmware_update().await.map_err(|e| e.to_string())?;
    Ok(baseline)
}

/// [`Firmware::poll_update`] over an API client. A requested reboot (base
/// or kernel sets) is a failure: provisioning serves packages only.
pub async fn poll_update_with(c: &OpnApiClient, baseline: &ActionBaseline) -> UpdatePoll {
    match c.upgrade_status().await {
        Ok(st) => match st.progress {
            ActionProgress::Running => UpdatePoll::Running,
            _ if !baseline.is_fresh(&st.log) => UpdatePoll::Running,
            ActionProgress::Done => UpdatePoll::Done,
            ActionProgress::Reboot => {
                UpdatePoll::Failed("the update asks for a reboot (base or kernel sets)".into())
            }
            ActionProgress::Error => UpdatePoll::Failed(log_tail(&st.log)),
        },
        // While the update replaces the GUI packages the API answers 404
        // (stale lighttpd) or 5xx (php-fpm or configd restarting), or not at
        // all: transient, the update keeps running (live OPNsense 26.7).
        Err(OpnApiError::Transport(_)) => UpdatePoll::Unavailable,
        Err(OpnApiError::Http { status, .. }) if status == 404 || status >= 500 => {
            UpdatePoll::Unavailable
        }
        Err(e) => UpdatePoll::Failed(e.to_string()),
    }
}

fn log_tail(log: &str) -> String {
    let lines: Vec<&str> = log.lines().collect();
    lines[lines.len().saturating_sub(5)..].join("\n")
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::matchers::{method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    fn client(uri: &str) -> OpnApiClient {
        OpnApiClient::with_client(
            reqwest::Url::parse(uri).expect("url"),
            ApiCredentials {
                key: "k".into(),
                secret: Secret::new("s".into()),
            },
            reqwest::Client::new(),
        )
    }

    async fn status(body: serde_json::Value) -> UpdatePoll {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/core/firmware/upgradestatus"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(&server)
            .await;
        let baseline = ActionBaseline {
            log: Some("old".into()),
            marker: Some("UPDATE".into()),
        };
        poll_update_with(&client(&server.uri()), &baseline).await
    }

    #[tokio::test]
    async fn update_polls_map_the_upgrade_status() {
        let fresh = "***GOT REQUEST TO UPDATE***";
        assert_eq!(
            status(json!({"status": "running", "log": "x"})).await,
            UpdatePoll::Running
        );
        // The previous action's `done` is not this update's.
        assert_eq!(
            status(json!({"status": "done", "log": "old"})).await,
            UpdatePoll::Running
        );
        assert_eq!(
            status(json!({"status": "done", "log": fresh})).await,
            UpdatePoll::Done
        );
        assert!(matches!(
            status(json!({"status": "reboot", "log": fresh})).await,
            UpdatePoll::Failed(m) if m.contains("reboot")
        ));
        assert!(matches!(
            status(json!({"status": "error", "log": format!("{fresh}\na\nb\nc\nd\ne\npkg: failed")})).await,
            UpdatePoll::Failed(m) if m.ends_with("pkg: failed") && !m.contains("GOT REQUEST")
        ));
        assert!(matches!(
            status(json!({"status": "bogus"})).await,
            UpdatePoll::Failed(_)
        ));
        // Live 26.7: php-fpm restarting answers 500.
        let busy = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/core/firmware/upgradestatus"))
            .respond_with(ResponseTemplate::new(500))
            .mount(&busy)
            .await;
        assert_eq!(
            poll_update_with(&client(&busy.uri()), &ActionBaseline::default()).await,
            UpdatePoll::Unavailable
        );
        let denied = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/core/firmware/upgradestatus"))
            .respond_with(ResponseTemplate::new(403))
            .mount(&denied)
            .await;
        assert!(matches!(
            poll_update_with(&client(&denied.uri()), &ActionBaseline::default()).await,
            UpdatePoll::Failed(_)
        ));
        // Live 26.7: a stale lighttpd answers 404; a closed port refuses.
        let server = MockServer::start().await;
        assert_eq!(
            poll_update_with(&client(&server.uri()), &ActionBaseline::default()).await,
            UpdatePoll::Unavailable
        );
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind")
            .local_addr()
            .expect("addr")
            .port();
        assert_eq!(
            poll_update_with(
                &client(&format!("http://127.0.0.1:{port}/")),
                &ActionBaseline::default()
            )
            .await,
            UpdatePoll::Unavailable
        );
        // A refused start is an error.
        assert!(start_update_with(&client(&server.uri())).await.is_err());
    }
}
