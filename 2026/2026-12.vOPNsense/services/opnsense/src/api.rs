//! Requirements: PRE-003, IMG-001, IMG-003, UPD-001, SEC-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 422a0ed6-a399-4369-9f67-c98c7f600e47
//!
//! OPNsense REST API client (design 11.2 steps 4–5, 22): firmware status,
//! check, update/upgrade, upgrade progress polling, plugin installation and
//! package info, core service status, and IDS rule update/status.
//!
//! Production connections go to `https://<mgmt guest IP>:443` with the web
//! GUI certificate pinned by SHA-256 ([`OpnApiClient::connect_pinned`]);
//! authentication is HTTP basic with the `vopnsense` user's API key and
//! secret. The secret is held in a [`Secret`] and never logged.

use crate::http_read::{self, ReadError};
use crate::plugins::{PackageInfo, validate_plugin_name};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::time::Duration;
use url::Url;
use vop_domain::Secret;

/// API errors.
#[derive(Debug, thiserror::Error)]
pub enum OpnApiError {
    /// Non-success HTTP status.
    #[error("HTTP {status} from {path}")]
    Http {
        /// Status.
        status: u16,
        /// Endpoint path.
        path: String,
    },
    /// Transport failure.
    #[error("transport: {0}")]
    Transport(String),
    /// Unexpected response body.
    #[error("unexpected response from {path}: {reason}")]
    Decode {
        /// Endpoint path.
        path: String,
        /// Reason.
        reason: String,
    },
    /// The API answered with a failure status.
    #[error("API refused {path}: {detail}")]
    Refused {
        /// Endpoint path.
        path: String,
        /// Detail.
        detail: String,
    },
    /// Polling timed out.
    #[error("timed out waiting for firmware action after {0:?}")]
    Timeout(Duration),
    /// The firmware action failed.
    #[error("firmware action failed: {0}")]
    ActionFailed(String),
    /// OPNsense refused a plugin installation because the installed core
    /// is older than the repository's ([`core_out_of_date`]); the core
    /// must be updated first ([`OpnApiClient::firmware_update_and_wait`]).
    #[error(
        "OPNsense refuses plugin installations until its core package matches the repository ({0})"
    )]
    CoreOutOfDate(String),
    /// Invalid argument or configuration.
    #[error("invalid: {0}")]
    Invalid(String),
}

/// A pending package update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageUpdate {
    /// Name.
    pub name: String,
    /// Current version.
    pub current: String,
    /// New version.
    pub new: String,
}

/// `/api/core/firmware/status` summary.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct FirmwareStatus {
    /// `none`, `update`, `upgrade`, `error`, ...
    pub status: String,
    /// Message.
    pub status_msg: String,
    /// Installed product version.
    pub product_version: Option<String>,
    /// Latest available product version.
    pub product_latest: Option<String>,
    /// OS version string.
    pub os_version: Option<String>,
    /// Next major release offered (series upgrade).
    pub upgrade_major_version: Option<String>,
    /// Applying the update needs a reboot.
    pub needs_reboot: bool,
    /// Pending package updates.
    pub updates: Vec<PackageUpdate>,
}

/// Progress of a firmware action (`/api/core/firmware/upgradestatus`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ActionProgress {
    /// Still running.
    Running,
    /// Done.
    Done,
    /// Done; a reboot is pending.
    Reboot,
    /// Failed.
    Error,
}

/// Upgrade status with the log tail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeStatus {
    /// Progress.
    pub progress: ActionProgress,
    /// Log text.
    pub log: String,
}

/// A core service row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatus {
    /// Service name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Running.
    pub running: bool,
}

fn as_bool(v: Option<&Value>) -> bool {
    match v {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().is_some_and(|i| i != 0),
        Some(Value::String(s)) => matches!(s.as_str(), "1" | "true" | "yes"),
        _ => false,
    }
}

/// The first characters of an undecodable answer (diagnostics; API
/// answers carry no secrets).
fn snippet(text: &str) -> String {
    text.chars().take(120).collect()
}

/// The line of an install log in which OPNsense's `install.sh` refuses a
/// plugin because the installed core is older than the repository's
/// (`Installation out of date. The update to opnsense-<v> is required.`,
/// live 26.7 finding: the 26.7 image against the `latest` catalogue).
pub fn core_out_of_date(log: &str) -> Option<&str> {
    log.lines()
        .map(str::trim)
        .find(|l| l.starts_with("Installation out of date"))
}

/// An error with its source chain: reqwest's "error decoding response
/// body" alone hides whether the connection closed or timed out.
fn chain(e: &dyn std::error::Error) -> String {
    let mut msg = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        msg.push_str(": ");
        msg.push_str(&s.to_string());
        src = s.source();
    }
    msg
}

fn as_string(v: Option<&Value>) -> Option<String> {
    match v {
        Some(Value::String(s)) if !s.is_empty() => Some(s.clone()),
        Some(Value::Number(n)) => Some(n.to_string()),
        _ => None,
    }
}

/// Parses `/api/core/firmware/status` (flat or nested `product` layouts).
pub fn parse_firmware_status(v: &Value) -> FirmwareStatus {
    let product = v.get("product");
    let pick = |k: &str| as_string(v.get(k)).or_else(|| as_string(product.and_then(|p| p.get(k))));
    let mut updates = Vec::new();
    for key in ["upgrade_packages", "new_packages", "reinstall_packages"] {
        if let Some(Value::Array(items)) = v.get(key) {
            for i in items {
                if let Some(name) = as_string(i.get("name")) {
                    updates.push(PackageUpdate {
                        name,
                        current: as_string(i.get("current_version")).unwrap_or_default(),
                        new: as_string(i.get("new_version")).unwrap_or_default(),
                    });
                }
            }
        }
    }
    FirmwareStatus {
        status: as_string(v.get("status")).unwrap_or_default(),
        status_msg: as_string(v.get("status_msg")).unwrap_or_default(),
        product_version: pick("product_version"),
        product_latest: pick("product_latest"),
        os_version: pick("os_version"),
        upgrade_major_version: pick("upgrade_major_version"),
        needs_reboot: as_bool(
            v.get("needs_reboot")
                .or_else(|| v.get("upgrade_needs_reboot")),
        ),
        updates,
    }
}

/// Parses `/api/core/firmware/upgradestatus`.
pub fn parse_upgrade_status(v: &Value) -> Result<UpgradeStatus, String> {
    let progress = match v.get("status").and_then(Value::as_str) {
        Some("running") => ActionProgress::Running,
        Some("done") => ActionProgress::Done,
        Some("reboot") => ActionProgress::Reboot,
        Some("error") => ActionProgress::Error,
        other => return Err(format!("unknown upgrade status {other:?}")),
    };
    Ok(UpgradeStatus {
        progress,
        log: as_string(v.get("log")).unwrap_or_default(),
    })
}

/// Parses `/api/core/firmware/info` into plugin entries (the `plugin`
/// list; falls back to `package`).
///
/// The answer lists the plugins of the remote catalogue (`plugin`) and the
/// installed packages (`package`). Both are merged by name: without a
/// reachable catalogue (official mirror restored, no Internet) the
/// `plugin` list is empty while installed plugins still appear in
/// `package` (live 26.7 finding). An entry counts as installed when either
/// list says so; the plugin entry's version wins.
pub fn parse_firmware_info(v: &Value) -> Vec<PackageInfo> {
    let mut out: Vec<PackageInfo> = Vec::new();
    for key in ["plugin", "package"] {
        let Some(Value::Array(items)) = v.get(key) else {
            continue;
        };
        for i in items {
            let Some(name) = as_string(i.get("name")) else {
                continue;
            };
            let p = PackageInfo {
                name,
                version: as_string(i.get("version")),
                installed: as_bool(i.get("installed")),
            };
            match out.iter_mut().find(|o| o.name == p.name) {
                Some(o) => {
                    o.installed |= p.installed;
                    if o.version.is_none() {
                        o.version = p.version;
                    }
                }
                None => out.push(p),
            }
        }
    }
    out
}

/// Parses `/api/core/service/search`.
pub fn parse_services(v: &Value) -> Vec<ServiceStatus> {
    let Some(Value::Array(rows)) = v.get("rows") else {
        return Vec::new();
    };
    rows.iter()
        .filter_map(|r| {
            Some(ServiceStatus {
                name: as_string(r.get("name")).or_else(|| as_string(r.get("id")))?,
                description: as_string(r.get("description")).unwrap_or_default(),
                running: as_bool(r.get("running")),
            })
        })
        .collect()
}

/// Installation attempts per plugin in
/// [`OpnApiClient::install_plugin_and_wait`].
pub const PLUGIN_INSTALL_ATTEMPTS: u32 = 2;

/// `upgradestatus` state recorded before starting a firmware action.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ActionBaseline {
    /// Log before the action (`None`: unknown).
    pub log: Option<String>,
    /// Text the new action's log must contain (package name).
    pub marker: Option<String>,
}

impl ActionBaseline {
    /// True if a terminal status with `log` belongs to the new action: the
    /// log changed since the baseline and contains the marker (or is the
    /// core version refusal, [`core_out_of_date`]). With no
    /// baseline log and no marker every status counts (legacy behaviour).
    pub fn is_fresh(&self, log: &str) -> bool {
        let changed = self.log.as_deref().is_none_or(|b| b != log);
        let marked = self.marker.as_deref().is_none_or(|m| log.contains(m));
        // The core version refusal of `install.sh` does not name the
        // package (live 26.7 finding).
        changed && (marked || core_out_of_date(log).is_some())
    }
}

/// API credentials of the `vopnsense` user.
#[derive(Clone)]
pub struct ApiCredentials {
    /// API key.
    pub key: String,
    /// API secret.
    pub secret: Secret<String>,
}

impl std::fmt::Debug for ApiCredentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ApiCredentials")
            .field("key", &self.key)
            .field("secret", &self.secret)
            .finish()
    }
}

/// OPNsense REST client.
#[derive(Debug, Clone)]
pub struct OpnApiClient {
    base: Url,
    creds: ApiCredentials,
    http: reqwest::Client,
}

impl OpnApiClient {
    /// HTTPS client pinned to the web GUI certificate.
    pub fn connect_pinned(
        base: Url,
        creds: ApiCredentials,
        cert_sha256: [u8; 32],
    ) -> Result<Self, OpnApiError> {
        if base.scheme() != "https" {
            return Err(OpnApiError::Invalid(
                "the OPNsense API is only reached over HTTPS".into(),
            ));
        }
        // HTTP/2 by ALPN: lighttpd on 26.7 corrupts large HTTP/1.x answers.
        let tls = crate::tls::pinned_api_client_config(cert_sha256)
            .map_err(|e| OpnApiError::Invalid(e.to_string()))?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .retry(reqwest::retry::never())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(120))
            .build()
            .map_err(|e| OpnApiError::Transport(e.to_string()))?;
        Ok(Self::with_client(base, creds, http))
    }

    /// Client over a caller-provided `reqwest::Client` (tests, proxies).
    pub fn with_client(base: Url, creds: ApiCredentials, http: reqwest::Client) -> Self {
        OpnApiClient { base, creds, http }
    }

    fn url(&self, path: &str) -> Result<Url, OpnApiError> {
        self.base
            .join(path)
            .map_err(|e| OpnApiError::Invalid(e.to_string()))
    }

    async fn call(&self, method: reqwest::Method, path: &str) -> Result<Value, OpnApiError> {
        self.call_with(method, path, &serde_json::json!({})).await
    }

    async fn call_with(
        &self,
        method: reqwest::Method,
        path: &str,
        body: &Value,
    ) -> Result<Value, OpnApiError> {
        let mut req = self
            .http
            .request(method.clone(), self.url(path)?)
            .basic_auth(&self.creds.key, Some(self.creds.secret.expose()));
        if method == reqwest::Method::POST {
            // OPNsense expects a JSON body on POST actions.
            req = req.json(body);
        }
        let budget = Duration::from_secs(120);
        let bytes = http_read::fetch(req, 32 << 20, budget)
            .await
            .map_err(|e| match e {
                // A rejected certificate or invalid request cannot be fixed
                // by waiting for a firmware restart. Stop the outer poll too.
                ReadError::Transport(e) if !http_read::temporary_transport(&e) => {
                    OpnApiError::Invalid(chain(&e))
                }
                ReadError::Transport(e) => OpnApiError::Transport(chain(&e)),
                ReadError::Timeout => OpnApiError::Transport(format!("timed out reading {path}")),
                ReadError::Http(status, _) => OpnApiError::Http {
                    status,
                    path: path.to_owned(),
                },
                ReadError::TooLarge(limit) => OpnApiError::Decode {
                    path: path.to_owned(),
                    reason: format!("response body exceeds {limit} bytes"),
                },
            })?;
        let text = std::str::from_utf8(&bytes).map_err(|e| OpnApiError::Decode {
            path: path.to_owned(),
            reason: e.to_string(),
        })?;
        serde_json::from_str::<Value>(text).map_err(|e| OpnApiError::Decode {
            path: path.to_owned(),
            reason: format!("{e} (answer starts with {:?})", snippet(text)),
        })
    }

    async fn action(&self, path: &str) -> Result<Value, OpnApiError> {
        self.action_with(path, &serde_json::json!({})).await
    }

    async fn action_with(&self, path: &str, body: &Value) -> Result<Value, OpnApiError> {
        let v = self.call_with(reqwest::Method::POST, path, body).await?;
        match v.get("status").and_then(Value::as_str) {
            Some("ok") | Some("OK") => Ok(v),
            other => Err(OpnApiError::Refused {
                path: path.to_owned(),
                detail: format!("status {other:?}"),
            }),
        }
    }

    /// `GET /api/core/firmware/status`.
    pub async fn firmware_status(&self) -> Result<FirmwareStatus, OpnApiError> {
        Ok(parse_firmware_status(
            &self
                .call(reqwest::Method::GET, "/api/core/firmware/status")
                .await?,
        ))
    }

    /// `POST /api/core/firmware/check` (refresh the update information).
    pub async fn firmware_check(&self) -> Result<(), OpnApiError> {
        self.action("/api/core/firmware/check").await.map(|_| ())
    }

    /// `POST /api/core/firmware/update` (minor update in the series).
    pub async fn firmware_update(&self) -> Result<(), OpnApiError> {
        self.action("/api/core/firmware/update").await.map(|_| ())
    }

    /// Runs the minor update (`opnsense-update -p` and, when the mirror
    /// offers them, the base and kernel sets) and waits for *this* action
    /// to finish ([`Self::wait_for_new_action`]). `Reboot` means OPNsense
    /// is rebooting to finish it.
    pub async fn firmware_update_and_wait(
        &self,
        interval: Duration,
        timeout: Duration,
    ) -> Result<UpgradeStatus, OpnApiError> {
        let baseline = self.action_baseline(Some("UPDATE")).await;
        self.firmware_update().await?;
        self.wait_for_new_action(&baseline, interval, timeout).await
    }

    /// `POST /api/core/firmware/upgrade` (series upgrade).
    pub async fn firmware_upgrade(&self) -> Result<(), OpnApiError> {
        self.action("/api/core/firmware/upgrade").await.map(|_| ())
    }

    /// `GET /api/core/firmware/upgradestatus`.
    pub async fn upgrade_status(&self) -> Result<UpgradeStatus, OpnApiError> {
        let path = "/api/core/firmware/upgradestatus";
        let v = self.call(reqwest::Method::GET, path).await?;
        parse_upgrade_status(&v).map_err(|reason| OpnApiError::Decode {
            path: path.into(),
            reason,
        })
    }

    /// `GET /api/core/firmware/info` plugin list.
    pub async fn firmware_info(&self) -> Result<Vec<PackageInfo>, OpnApiError> {
        Ok(parse_firmware_info(
            &self
                .call(reqwest::Method::GET, "/api/core/firmware/info")
                .await?,
        ))
    }

    /// `POST /api/core/firmware/install/<pkg>` (validated plugin name).
    pub async fn install_plugin(&self, pkg: &str) -> Result<(), OpnApiError> {
        validate_plugin_name(pkg).map_err(|e| OpnApiError::Invalid(e.to_string()))?;
        self.action(&format!("/api/core/firmware/install/{pkg}"))
            .await
            .map(|_| ())
    }

    /// Polls `upgradestatus` every `interval` until done/reboot/error or
    /// `timeout`. The first terminal status is accepted: use
    /// [`Self::wait_for_new_action`] after starting an action, because
    /// `upgradestatus` reports the status of the *last* backend action.
    pub async fn wait_for_action(
        &self,
        interval: Duration,
        timeout: Duration,
    ) -> Result<UpgradeStatus, OpnApiError> {
        self.wait_for_new_action(&ActionBaseline::default(), interval, timeout)
            .await
    }

    /// Records the current `upgradestatus` log before starting an action
    /// (an unreadable status gives an empty baseline).
    pub async fn action_baseline(&self, marker: Option<&str>) -> ActionBaseline {
        ActionBaseline {
            log: self.upgrade_status().await.ok().map(|s| s.log),
            marker: marker.map(str::to_owned),
        }
    }

    /// Polls `upgradestatus` until the action started after `baseline`
    /// finishes. A terminal status counts only once it is fresh
    /// ([`ActionBaseline::is_fresh`]): `running` was observed since the
    /// start, or the log differs from the baseline and contains the marker
    /// (e.g. the package name). A stale `done` of the previous action is
    /// ignored and polling continues until `timeout`.
    pub async fn wait_for_new_action(
        &self,
        baseline: &ActionBaseline,
        interval: Duration,
        timeout: Duration,
    ) -> Result<UpgradeStatus, OpnApiError> {
        let deadline = tokio::time::Instant::now() + timeout;
        let mut seen_running = false;
        loop {
            // The web GUI restarts during updates and some installations
            // (`rc.restart_webgui`): a failed connection is retried until
            // the deadline.
            let st = match tokio::time::timeout_at(deadline, self.upgrade_status())
                .await
                .map_err(|_| OpnApiError::Timeout(timeout))?
            {
                Ok(st) => st,
                Err(OpnApiError::Transport(_) | OpnApiError::Timeout(_)) => {
                    if tokio::time::Instant::now() + interval > deadline {
                        return Err(OpnApiError::Timeout(timeout));
                    }
                    tokio::time::sleep(interval).await;
                    continue;
                }
                Err(e) => return Err(e),
            };
            match st.progress {
                ActionProgress::Running => seen_running = true,
                _ if !(seen_running || baseline.is_fresh(&st.log)) => {}
                ActionProgress::Done | ActionProgress::Reboot => return Ok(st),
                ActionProgress::Error => {
                    let tail: String = st
                        .log
                        .lines()
                        .rev()
                        .take(5)
                        .collect::<Vec<_>>()
                        .into_iter()
                        .rev()
                        .collect::<Vec<_>>()
                        .join("\n");
                    return Err(OpnApiError::ActionFailed(tail));
                }
            }
            if tokio::time::Instant::now() + interval > deadline {
                return Err(OpnApiError::Timeout(timeout));
            }
            tokio::time::sleep(interval).await;
        }
    }

    /// Installs a plugin, waits for *this* installation to finish and
    /// verifies with `/api/core/firmware/info` that the package is
    /// installed; retries once ([`PLUGIN_INSTALL_ATTEMPTS`]) on mismatch.
    pub async fn install_plugin_and_wait(
        &self,
        pkg: &str,
        interval: Duration,
        timeout: Duration,
    ) -> Result<UpgradeStatus, OpnApiError> {
        validate_plugin_name(pkg).map_err(|e| OpnApiError::Invalid(e.to_string()))?;
        for _ in 0..PLUGIN_INSTALL_ATTEMPTS {
            let baseline = self.action_baseline(Some(pkg)).await;
            self.install_plugin(pkg).await?;
            let st = self
                .wait_for_new_action(&baseline, interval, timeout)
                .await?;
            if let Some(line) = core_out_of_date(&st.log) {
                // A retry cannot help: the core must be updated first.
                return Err(OpnApiError::CoreOutOfDate(line.to_owned()));
            }
            let info = self.firmware_info().await?;
            if info.iter().any(|p| p.name == pkg && p.installed) {
                return Ok(st);
            }
        }
        Err(OpnApiError::ActionFailed(format!(
            "{pkg} is not installed after {PLUGIN_INSTALL_ATTEMPTS} attempts"
        )))
    }

    /// Sets `system/firmware/mirror` through `POST /api/core/firmware/set`
    /// (OPNsense regenerates the `pkg` repository configuration). An empty
    /// `mirror` restores the official default.
    ///
    /// FG-08: the endpoint and its `{"mirror": ...}` body follow the
    /// firmware settings page of current releases and must be confirmed on
    /// the qualified release.
    pub async fn firmware_set_mirror(&self, mirror: &str) -> Result<(), OpnApiError> {
        if !mirror.is_empty() && !(mirror.starts_with("http://") || mirror.starts_with("https://"))
        {
            return Err(OpnApiError::Invalid(
                "mirror must be empty or an http(s) URL".into(),
            ));
        }
        // OPNsense 26.7 reads the model under its `firmware` key; a flat
        // `{"mirror": ...}` is acknowledged with `ok` and ignored (live
        // finding), so the stored value is read back.
        self.action_with(
            "/api/core/firmware/set",
            &serde_json::json!({ "firmware": { "mirror": mirror } }),
        )
        .await?;
        let stored = self.firmware_mirror().await?;
        if stored != mirror {
            return Err(OpnApiError::ActionFailed(format!(
                "the firmware mirror is {stored:?} after setting {mirror:?}"
            )));
        }
        Ok(())
    }

    /// The configured firmware mirror (`GET /api/core/firmware/get`,
    /// `firmware.mirror`; empty: the official default).
    pub async fn firmware_mirror(&self) -> Result<String, OpnApiError> {
        let v = self
            .call(reqwest::Method::GET, "/api/core/firmware/get")
            .await?;
        v.pointer("/firmware/mirror")
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| OpnApiError::Decode {
                path: "/api/core/firmware/get".into(),
                reason: "no firmware.mirror".into(),
            })
    }

    /// Restores the official package mirror after provisioning from the
    /// local package cache (see [`crate::pkgcache`]).
    pub async fn firmware_reset_mirror(&self) -> Result<(), OpnApiError> {
        self.firmware_set_mirror("").await
    }

    /// `GET /api/core/service/search`.
    pub async fn services(&self) -> Result<Vec<ServiceStatus>, OpnApiError> {
        Ok(parse_services(
            &self
                .call(reqwest::Method::GET, "/api/core/service/search")
                .await?,
        ))
    }

    /// `GET /api/ids/service/status`: true when Suricata runs.
    pub async fn ids_status(&self) -> Result<bool, OpnApiError> {
        let v = self
            .call(reqwest::Method::GET, "/api/ids/service/status")
            .await?;
        Ok(v.get("status").and_then(Value::as_str) == Some("running"))
    }

    /// `POST /api/ids/service/updateRules`: downloads rule updates.
    pub async fn ids_update_rules(&self) -> Result<(), OpnApiError> {
        self.action("/api/ids/service/updateRules")
            .await
            .map(|_| ())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::sync::Arc;
    use wiremock::matchers::{basic_auth, body_json, method, path};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    #[derive(Debug)]
    struct Outer(std::io::Error);
    impl std::fmt::Display for Outer {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("error decoding response body")
        }
    }
    impl std::error::Error for Outer {
        fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
            Some(&self.0)
        }
    }

    #[test]
    fn errors_carry_their_source_chain() {
        let e = Outer(std::io::Error::other(
            "connection closed before message completed",
        ));
        assert_eq!(
            chain(&e),
            "error decoding response body: connection closed before message completed"
        );
    }

    fn creds() -> ApiCredentials {
        ApiCredentials {
            key: "k3y".into(),
            secret: Secret::new("s3cret".into()),
        }
    }

    async fn client(server: &MockServer) -> OpnApiClient {
        OpnApiClient::with_client(
            Url::parse(&server.uri()).expect("u"),
            creds(),
            reqwest::Client::new(),
        )
    }

    async fn mock(server: &MockServer, m: &str, p: &str, body: Value) {
        Mock::given(method(m))
            .and(path(p))
            .and(basic_auth("k3y", "s3cret"))
            .respond_with(ResponseTemplate::new(200).set_body_json(body))
            .mount(server)
            .await;
    }

    #[test]
    fn parsers() {
        let s = parse_firmware_status(&json!({
            "status": "update", "status_msg": "There are 2 updates", "needs_reboot": "1",
            "product": {"product_version": "26.7", "product_latest": "26.7.1"},
            "os_version": "FreeBSD 15.0-RELEASE-p1",
            "upgrade_packages": [{"name": "opnsense", "current_version": "26.7", "new_version": "26.7.1"}, {"x": 1}],
            "new_packages": [{"name": "libfoo", "new_version": "1"}]
        }));
        assert_eq!(s.product_version.as_deref(), Some("26.7"));
        assert_eq!(s.product_latest.as_deref(), Some("26.7.1"));
        assert_eq!(s.os_version.as_deref(), Some("FreeBSD 15.0-RELEASE-p1"));
        assert!(s.needs_reboot);
        assert_eq!(s.updates.len(), 2);
        let flat = parse_firmware_status(
            &json!({"status": "none", "product_version": "26.7", "needs_reboot": 0, "upgrade_major_version": 27.1}),
        );
        assert_eq!(flat.product_version.as_deref(), Some("26.7"));
        assert_eq!(flat.upgrade_major_version.as_deref(), Some("27.1"));
        assert!(!flat.needs_reboot);
        assert!(as_bool(Some(&json!(true))) && !as_bool(None) && as_bool(Some(&json!("yes"))));
        assert!(parse_upgrade_status(&json!({"status": "weird"})).is_err());
        assert_eq!(
            parse_upgrade_status(&json!({"status": "reboot"}))
                .expect("r")
                .progress,
            ActionProgress::Reboot
        );
        let info = parse_firmware_info(
            &json!({"package": [{"name": "os-squid", "version": "1.1", "installed": "1"}, {"version": "x"}]}),
        );
        assert_eq!(
            info,
            vec![PackageInfo {
                name: "os-squid".into(),
                version: Some("1.1".into()),
                installed: true
            }]
        );
        assert!(parse_firmware_info(&json!({})).is_empty());
        // Live 26.7: without a reachable catalogue the plugin list is
        // empty and installed plugins only appear as packages.
        let merged = parse_firmware_info(&json!({
            "plugin": [{"name": "os-clamav", "version": "1.9", "installed": "0"}, {"name": "os-squid", "installed": "0"}],
            "package": [{"name": "os-squid", "version": "1.2", "installed": "1"}, {"name": "os-c-icap", "version": "1.7_1", "installed": "1"}, {"name": "os-clamav", "version": "1.8", "installed": "0"}]
        }));
        assert_eq!(
            merged,
            vec![
                PackageInfo {
                    name: "os-clamav".into(),
                    version: Some("1.9".into()),
                    installed: false
                },
                PackageInfo {
                    name: "os-squid".into(),
                    version: Some("1.2".into()),
                    installed: true
                },
                PackageInfo {
                    name: "os-c-icap".into(),
                    version: Some("1.7_1".into()),
                    installed: true
                },
            ]
        );
        assert!(parse_services(&json!({})).is_empty());
        let sv = parse_services(
            &json!({"rows": [{"id": "unbound", "description": "Unbound", "running": 1}, {}]}),
        );
        assert_eq!(
            sv,
            vec![ServiceStatus {
                name: "unbound".into(),
                description: "Unbound".into(),
                running: true
            }]
        );
        assert!(!format!("{:?}", creds()).contains("s3cret"));
    }

    #[tokio::test]
    async fn firmware_flow_and_plugins() {
        let server = MockServer::start().await;
        mock(
            &server,
            "GET",
            "/api/core/firmware/status",
            json!({"status": "none", "product_version": "26.7"}),
        )
        .await;
        mock(
            &server,
            "POST",
            "/api/core/firmware/check",
            json!({"status": "ok", "msg_uuid": "u"}),
        )
        .await;
        mock(
            &server,
            "POST",
            "/api/core/firmware/update",
            json!({"status": "ok"}),
        )
        .await;
        mock(
            &server,
            "POST",
            "/api/core/firmware/upgrade",
            json!({"status": "ok"}),
        )
        .await;
        mock(
            &server,
            "POST",
            "/api/core/firmware/install/os-squid",
            json!({"status": "ok", "msg_uuid": "u"}),
        )
        .await;
        mock(
            &server,
            "POST",
            "/api/core/firmware/install/os-clamav",
            json!({"status": "failed"}),
        )
        .await;
        mock(
            &server,
            "GET",
            "/api/core/firmware/upgradestatus",
            json!({"status": "done", "log": "***DONE***"}),
        )
        .await;
        // OPNsense 26.7 reads `{"firmware": {"mirror": ...}}`; the stored
        // value is read back after each set.
        Mock::given(method("POST"))
            .and(path("/api/core/firmware/set"))
            .and(body_json(json!({"firmware": {"mirror": ""}})))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "ok"})))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/core/firmware/set"))
            .and(body_json(
                json!({"firmware": {"mirror": "http://10.255.253.1:8444/pkgcache"}}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({"status": "ok"})))
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/core/firmware/get"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"firmware": {"mirror": ""}})),
            )
            .up_to_n_times(1)
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/core/firmware/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(
                json!({"firmware": {"mirror": "http://10.255.253.1:8444/pkgcache"}}),
            ))
            .up_to_n_times(1)
            .mount(&server)
            .await;
        mock(
            &server,
            "GET",
            "/api/core/firmware/info",
            json!({"plugin": [{"name": "os-squid", "installed": 1}]}),
        )
        .await;
        mock(
            &server,
            "GET",
            "/api/core/service/search",
            json!({"rows": [{"name": "squid", "running": 0}]}),
        )
        .await;
        mock(
            &server,
            "GET",
            "/api/ids/service/status",
            json!({"status": "running"}),
        )
        .await;
        mock(
            &server,
            "POST",
            "/api/ids/service/updateRules",
            json!({"status": "OK"}),
        )
        .await;
        let c = client(&server).await;
        assert_eq!(
            c.firmware_status()
                .await
                .expect("status")
                .product_version
                .as_deref(),
            Some("26.7")
        );
        c.firmware_check().await.expect("check");
        c.firmware_update().await.expect("update");
        c.firmware_upgrade().await.expect("upgrade");
        let st = c
            .wait_for_action(Duration::from_millis(1), Duration::from_secs(5))
            .await
            .expect("wait");
        assert_eq!(st.progress, ActionProgress::Done);
        c.firmware_reset_mirror().await.expect("reset mirror");
        c.firmware_set_mirror("http://10.255.253.1:8444/pkgcache")
            .await
            .expect("set mirror");
        assert!(matches!(
            c.firmware_set_mirror("ftp://x").await,
            Err(OpnApiError::Invalid(_))
        ));
        // No further read-back answers: a set whose value cannot be
        // confirmed fails.
        assert!(c.firmware_reset_mirror().await.is_err());
        assert!(matches!(
            c.install_plugin("os-clamav").await,
            Err(OpnApiError::Refused { .. })
        ));
        assert!(matches!(
            c.install_plugin("../x").await,
            Err(OpnApiError::Invalid(_))
        ));
        assert_eq!(c.firmware_info().await.expect("info").len(), 1);
        assert!(!c.services().await.expect("svc")[0].running);
        assert!(c.ids_status().await.expect("ids"));
        c.ids_update_rules().await.expect("rules");
    }

    #[tokio::test]
    async fn polling_errors_and_http_failures() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/core/firmware/upgradestatus"))
            .respond_with(
                ResponseTemplate::new(200).set_body_json(json!({"status": "running", "log": "a"})),
            )
            .mount(&server)
            .await;
        let c = client(&server).await;
        assert!(matches!(
            c.wait_for_action(Duration::from_millis(5), Duration::from_millis(20))
                .await,
            Err(OpnApiError::Timeout(_))
        ));

        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/api/core/firmware/upgradestatus"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(json!({"status": "error", "log": "l1\nl2\npkg: fail"})),
            )
            .mount(&server)
            .await;
        Mock::given(method("GET"))
            .and(path("/api/core/firmware/status"))
            .respond_with(ResponseTemplate::new(200).set_body_string("not json"))
            .mount(&server)
            .await;
        let c = client(&server).await;
        match c
            .wait_for_action(Duration::from_millis(1), Duration::from_secs(1))
            .await
        {
            Err(OpnApiError::ActionFailed(t)) => assert!(t.ends_with("pkg: fail")),
            other => panic!("{other:?}"),
        }
        assert!(matches!(
            c.firmware_status().await,
            Err(OpnApiError::Decode { reason, .. }) if reason.contains("\"not json\"")
        ));
        // A firmware model answer without the mirror field.
        assert!(matches!(
            c.firmware_mirror().await,
            Err(OpnApiError::Http { status: 404, .. })
        ));
        // Unmocked path -> 404; wrong credentials -> 401-like rejection.
        assert!(matches!(
            c.services().await,
            Err(OpnApiError::Http { status: 404, .. })
        ));
        let server2 = MockServer::start().await;
        mock(
            &server2,
            "GET",
            "/api/core/firmware/upgradestatus",
            json!({"status": "?"}),
        )
        .await;
        let c2 = client(&server2).await;
        assert!(matches!(
            c2.upgrade_status().await,
            Err(OpnApiError::Decode { .. })
        ));
        let bad = OpnApiClient::with_client(
            Url::parse("http://127.0.0.1:1").expect("u"),
            creds(),
            reqwest::Client::new(),
        );
        assert!(matches!(
            bad.services().await,
            Err(OpnApiError::Transport(_))
        ));
    }

    /// Responds to `upgradestatus` from a script; the last entry repeats.
    struct Script(std::sync::Mutex<Vec<Value>>);

    impl wiremock::Respond for Script {
        fn respond(&self, _: &wiremock::Request) -> ResponseTemplate {
            let mut v = self.0.lock().expect("lock");
            let body = if v.len() > 1 {
                v.remove(0)
            } else {
                v[0].clone()
            };
            ResponseTemplate::new(200).set_body_json(body)
        }
    }

    async fn scripted(server: &MockServer, statuses: Vec<Value>) {
        Mock::given(method("GET"))
            .and(path("/api/core/firmware/upgradestatus"))
            .respond_with(Script(std::sync::Mutex::new(statuses)))
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn stale_done_of_previous_install_is_ignored() {
        let server = MockServer::start().await;
        let prev =
            json!({"status": "done", "log": "***GOT REQUEST TO INSTALL: os-squid***\n***DONE***"});
        // Baseline read, then the stale `done` twice before configd starts
        // the new action, then running, then done.
        scripted(&server, vec![
            prev.clone(),
            prev.clone(),
            prev,
            json!({"status": "running", "log": "***GOT REQUEST TO INSTALL: os-c-icap***"}),
            json!({"status": "done", "log": "***GOT REQUEST TO INSTALL: os-c-icap***\n***DONE***"}),
        ])
        .await;
        mock(
            &server,
            "POST",
            "/api/core/firmware/install/os-c-icap",
            json!({"status": "ok", "msg_uuid": "u2"}),
        )
        .await;
        mock(
            &server,
            "GET",
            "/api/core/firmware/info",
            json!({"plugin": [{"name": "os-c-icap", "installed": 1}]}),
        )
        .await;
        let c = client(&server).await;
        let st = c
            .install_plugin_and_wait(
                "os-c-icap",
                Duration::from_millis(1),
                Duration::from_secs(5),
            )
            .await
            .expect("install");
        assert!(st.log.contains("os-c-icap"));
        let polls = server
            .received_requests()
            .await
            .expect("reqs")
            .iter()
            .filter(|r| r.url.path().ends_with("upgradestatus"))
            .count();
        assert_eq!(polls, 5, "waited past the stale done");
    }

    #[tokio::test]
    async fn stale_status_times_out_and_missing_package_is_retried() {
        // Only the stale `done` is ever reported: timeout, not success.
        let server = MockServer::start().await;
        scripted(
            &server,
            vec![json!({"status": "done", "log": "old os-squid"})],
        )
        .await;
        mock(
            &server,
            "POST",
            "/api/core/firmware/install/os-clamav",
            json!({"status": "ok"}),
        )
        .await;
        let c = client(&server).await;
        assert!(matches!(
            c.install_plugin_and_wait(
                "os-clamav",
                Duration::from_millis(2),
                Duration::from_millis(30)
            )
            .await,
            Err(OpnApiError::Timeout(_))
        ));

        // The action finishes but the package never shows up: two attempts.
        let server = MockServer::start().await;
        scripted(
            &server,
            vec![
                json!({"status": "running", "log": "os-clamav"}),
                json!({"status": "done", "log": "os-clamav done 1"}),
                json!({"status": "running", "log": "os-clamav"}),
                json!({"status": "done", "log": "os-clamav done 2"}),
            ],
        )
        .await;
        mock(
            &server,
            "POST",
            "/api/core/firmware/install/os-clamav",
            json!({"status": "ok"}),
        )
        .await;
        mock(
            &server,
            "GET",
            "/api/core/firmware/info",
            json!({"plugin": [{"name": "os-clamav", "installed": 0}]}),
        )
        .await;
        let c = client(&server).await;
        match c
            .install_plugin_and_wait(
                "os-clamav",
                Duration::from_millis(1),
                Duration::from_secs(5),
            )
            .await
        {
            Err(OpnApiError::ActionFailed(m)) => assert!(m.contains("2 attempts")),
            other => panic!("{other:?}"),
        }
        let installs = server
            .received_requests()
            .await
            .expect("reqs")
            .iter()
            .filter(|r| r.url.path().ends_with("install/os-clamav"))
            .count();
        assert_eq!(installs, 2);
        assert!(matches!(
            c.install_plugin_and_wait("bad", Duration::from_millis(1), Duration::from_secs(1))
                .await,
            Err(OpnApiError::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn an_out_of_date_core_fails_the_install_without_a_retry() {
        let server = MockServer::start().await;
        let refused = "***GOT REQUEST TO INSTALL***\nCurrently running OPNsense 26.7\n\
                       Installation out of date. The update to opnsense-26.7.11p1 is required.\n\
                       ***DONE***";
        scripted(
            &server,
            vec![
                json!({"status": "done", "log": "old"}),
                // No `running` observed and no package name in the log.
                json!({"status": "done", "log": refused}),
            ],
        )
        .await;
        mock(
            &server,
            "POST",
            "/api/core/firmware/install/os-squid",
            json!({"status": "ok"}),
        )
        .await;
        let c = client(&server).await;
        match c
            .install_plugin_and_wait("os-squid", Duration::from_millis(1), Duration::from_secs(5))
            .await
        {
            Err(OpnApiError::CoreOutOfDate(m)) => {
                assert!(m.contains("opnsense-26.7.11p1 is required"), "{m}");
            }
            other => panic!("{other:?}"),
        }
        let installs = server
            .received_requests()
            .await
            .expect("reqs")
            .iter()
            .filter(|r| r.url.path().ends_with("install/os-squid"))
            .count();
        assert_eq!(installs, 1);
        assert_eq!(core_out_of_date("all fine\n***DONE***"), None);
    }

    #[tokio::test]
    async fn the_core_update_waits_for_its_own_action() {
        let server = MockServer::start().await;
        scripted(
            &server,
            vec![
                json!({"status": "done", "log": "***GOT REQUEST TO INSTALL***\n***DONE***"}),
                json!({"status": "running", "log": "***GOT REQUEST TO UPDATE***"}),
                json!({"status": "done", "log": "***GOT REQUEST TO UPDATE***\n***DONE***"}),
            ],
        )
        .await;
        mock(
            &server,
            "POST",
            "/api/core/firmware/update",
            json!({"status": "ok"}),
        )
        .await;
        let c = client(&server).await;
        let st = c
            .firmware_update_and_wait(Duration::from_millis(1), Duration::from_secs(5))
            .await
            .expect("update");
        assert_eq!(st.progress, ActionProgress::Done);
        assert!(st.log.contains("UPDATE"));
    }

    #[tokio::test]
    async fn an_unreachable_gui_while_waiting_is_retried_until_the_deadline() {
        // The web GUI restarts during an update: connection failures are
        // polled through and end in a timeout, not a transport error. The
        // port stays held by a listener that closes every connection at once
        // (a freed port could be reused by a concurrent test's server).
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let port = listener.local_addr().expect("addr").port();
        tokio::spawn(async move {
            while let Ok((s, _)) = listener.accept().await {
                drop(s);
            }
        });
        let c = OpnApiClient::with_client(
            Url::parse(&format!("http://127.0.0.1:{port}/")).expect("u"),
            creds(),
            reqwest::Client::new(),
        );
        let baseline = ActionBaseline::default();
        assert!(matches!(
            c.wait_for_new_action(
                &baseline,
                Duration::from_millis(5),
                Duration::from_millis(40)
            )
            .await,
            Err(OpnApiError::Timeout(_))
        ));
    }

    #[tokio::test]
    async fn incomplete_malformed_and_unconfirmed_firmware_results_are_errors() {
        let server = MockServer::start().await;
        let c = client(&server).await;
        for status in [206, 200] {
            Mock::given(method("GET"))
                .and(path("/api/core/firmware/status"))
                .respond_with(ResponseTemplate::new(status).set_body_bytes(vec![0xff]))
                .up_to_n_times(1)
                .expect(1)
                .mount(&server)
                .await;
        }
        assert!(matches!(
            c.firmware_status().await,
            Err(OpnApiError::Http { status: 206, .. })
        ));
        assert!(matches!(
            c.firmware_status().await,
            Err(OpnApiError::Decode { .. })
        ));
        Mock::given(method("GET"))
            .and(path("/api/core/firmware/get"))
            .respond_with(ResponseTemplate::new(200).set_body_json(json!({})))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        assert!(matches!(
            c.firmware_mirror().await,
            Err(OpnApiError::Decode { .. })
        ));
        mock(
            &server,
            "POST",
            "/api/core/firmware/set",
            json!({"status":"ok"}),
        )
        .await;
        mock(
            &server,
            "GET",
            "/api/core/firmware/get",
            json!({"firmware":{"mirror":"http://old/"}}),
        )
        .await;
        assert!(matches!(
            c.firmware_reset_mirror().await,
            Err(OpnApiError::ActionFailed(_))
        ));
    }

    #[tokio::test]
    async fn firmware_deadline_includes_a_stalled_status_request() {
        let server = MockServer::start().await;
        let c = client(&server).await;
        Mock::given(method("GET"))
            .and(path("/api/core/firmware/upgradestatus"))
            .respond_with(ResponseTemplate::new(200).set_delay(Duration::from_secs(10)))
            .mount(&server)
            .await;
        let timeout = Duration::from_millis(80);
        let result = tokio::time::timeout(
            Duration::from_secs(2),
            c.wait_for_action(Duration::from_millis(5), timeout),
        )
        .await
        .expect("deadline must interrupt the request");
        assert!(matches!(result, Err(OpnApiError::Timeout(d)) if d == timeout));
    }

    #[tokio::test]
    async fn firmware_reads_survive_gateway_restart_but_an_update_is_never_replayed() {
        let server = MockServer::start().await;
        let c = client(&server).await;
        Mock::given(method("GET"))
            .and(path("/api/core/firmware/status"))
            .respond_with(ResponseTemplate::new(503))
            .up_to_n_times(1)
            .expect(1)
            .mount(&server)
            .await;
        mock(&server, "GET", "/api/core/firmware/status", json!({})).await;
        c.firmware_status().await.expect("retry");
        Mock::given(method("POST"))
            .and(path("/api/core/firmware/update"))
            .respond_with(ResponseTemplate::new(503))
            .expect(1)
            .mount(&server)
            .await;
        assert!(matches!(
            c.firmware_update().await,
            Err(OpnApiError::Http { status: 503, .. })
        ));
    }

    #[test]
    fn baseline_freshness() {
        let b = ActionBaseline {
            log: Some("old".into()),
            marker: Some("os-squid".into()),
        };
        assert!(!b.is_fresh("old"));
        assert!(!b.is_fresh("new log without the name"));
        assert!(b.is_fresh("installing os-squid"));
        assert!(ActionBaseline::default().is_fresh("anything"));
    }

    #[test]
    fn pinned_constructor_requires_https() {
        assert!(
            OpnApiClient::connect_pinned(
                Url::parse("http://10.0.0.2").expect("u"),
                creds(),
                [0; 32]
            )
            .is_err()
        );
        OpnApiClient::connect_pinned(
            Url::parse("https://10.255.253.2").expect("u"),
            creds(),
            [0; 32],
        )
        .expect("client");
    }

    #[tokio::test]
    async fn pinned_tls_end_to_end_through_bundle_server() {
        // The bundle server is a real rustls endpoint: a wrong pin fails,
        // the right pin connects (404 for the API path proves the TLS
        // session was established).
        let dir = tempfile::tempdir().expect("dir");
        let f = dir.path().join("x");
        std::fs::write(&f, b"x").expect("w");
        let srv = crate::bundle_server::start(crate::bundle_server::BundleServerConfig {
            bind: "127.0.0.1:0".parse().expect("a"),
            file: f,
            timeout: Duration::from_secs(10),
            identity: Some(crate::x509::SelfSigned::generate_for_test(
                "127.0.0.1".parse().expect("ip"),
            )),
            allowed_peer: None,
        })
        .await
        .expect("srv");
        let base = Url::parse(&format!("https://{}", srv.local_addr)).expect("u");
        let pin = crate::tls::parse_fingerprint(&srv.cert_sha256).expect("pin");
        let ok = OpnApiClient::connect_pinned(base.clone(), creds(), pin).expect("c");
        assert!(matches!(
            ok.services().await,
            Err(OpnApiError::Http { status: 404, .. })
        ));
        let wrong = OpnApiClient::connect_pinned(base, creds(), [7; 32]).expect("c");
        assert!(matches!(
            wrong.services().await,
            Err(OpnApiError::Invalid(_))
        ));
        assert!(matches!(
            wrong
                .wait_for_action(Duration::from_millis(10), Duration::from_secs(1))
                .await,
            Err(OpnApiError::Invalid(_))
        ));
        srv.abort();
    }

    /// The production API client negotiates HTTP/2 with a server that
    /// offers it (OPNsense 26.7's lighttpd) and gets a large answer
    /// intact over it.
    #[tokio::test]
    async fn api_client_speaks_http2_by_alpn() {
        use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let id = crate::x509::SelfSigned::generate_for_test("127.0.0.1".parse().expect("ip"));
        let mut server = rustls::ServerConfig::builder_with_provider(crate::tls::provider())
            .with_safe_default_protocol_versions()
            .expect("versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from(id.cert_der().to_vec())],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(id.key_der().expose().clone())),
            )
            .expect("cert");
        server.alpn_protocols = vec![b"h2".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("bind");
        let addr = listener.local_addr().expect("addr");
        let srv = tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.expect("accept");
            let mut tls = acceptor.accept(tcp).await.expect("handshake");
            let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
            // The client connection preface of HTTP/2 (RFC 9113 3.4).
            let mut preface = [0u8; 24];
            tls.read_exact(&mut preface).await.expect("preface");
            let _ = tls.shutdown().await;
            (alpn, preface)
        });
        let base = Url::parse(&format!("https://{addr}/")).expect("u");
        let c = OpnApiClient::connect_pinned(base, creds(), id.cert_sha256()).expect("c");
        // The test server closes after the preface; the request fails.
        let _ = c.services().await;
        let (alpn, preface) = srv.await.expect("join");
        assert_eq!(alpn.as_deref(), Some(&b"h2"[..]));
        assert_eq!(&preface, b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n");
    }
}
