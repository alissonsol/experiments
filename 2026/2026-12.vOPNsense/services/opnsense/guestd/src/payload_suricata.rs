//! Requirements: SEC-003, SEC-005, FAIL-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428de647-90cd-4b0b-a947-6b31746bf5e3
//!
//! Control of the second ("payload") Suricata instance (design 14.3): it
//! runs in IDS capture mode on `tap0`, fed by `vop-icapd`'s synthetic
//! plaintext flows, under the rc.d script `vop_payload_suricata`.
//!
//! * [`validate_config`] checks a controller-rendered
//!   `suricata-payload.yaml` for the properties the design requires
//!   (capture on `tap0`, unlimited stream depth and HTTP body limits,
//!   eve-log to the unix socket read by icapd, no inline/IPS capture);
//! * [`PayloadSuricata::deploy`] writes it atomically and restarts the
//!   instance only when the content changed;
//! * [`PayloadSuricata::control`] runs `service vop_payload_suricata
//!   start|stop|restart|status` with a fixed argv.

use crate::apply::atomic_write;
use crate::error::GuestdError;
use crate::sys::{Cmd, CmdOutput, CommandRunner};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

/// rc.d script name.
pub const RC_NAME: &str = "vop_payload_suricata";
/// eve unix socket read by `vop-icapd`.
pub const EVE_SOCKET: &str = vop_contracts::names::PAYLOAD_EVE_SOCKET;

/// rc actions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RcAction {
    /// Start.
    Start,
    /// Stop.
    Stop,
    /// Restart.
    Restart,
    /// Status.
    Status,
}

impl RcAction {
    fn verb(self) -> &'static str {
        match self {
            RcAction::Start => "start",
            RcAction::Stop => "stop",
            RcAction::Restart => "restart",
            RcAction::Status => "status",
        }
    }
}

/// Problems of a payload Suricata configuration.
pub fn validate_config(yaml: &str) -> Vec<String> {
    let mut issues = Vec::new();
    let has = |needle: &str| {
        yaml.lines()
            .any(|l| l.split('#').next().unwrap_or("").contains(needle))
    };
    if !yaml.starts_with("%YAML 1.1") {
        issues.push("missing %YAML 1.1 header".to_owned());
    }
    if !has("interface: tap0") {
        issues.push("capture interface must be tap0".to_owned());
    }
    if !has(EVE_SOCKET) {
        issues.push(format!("eve-log must write to {EVE_SOCKET}"));
    }
    for (key, label) in [
        ("depth: 0", "stream.reassembly.depth must be 0"),
        ("request-body-limit: 0", "request-body-limit must be 0"),
        ("response-body-limit: 0", "response-body-limit must be 0"),
    ] {
        if !has(key) {
            issues.push(label.to_owned());
        }
    }
    if has("copy-mode: ips") || has("netmap:") || has("nfq:") {
        issues.push("the payload instance must not run inline (no IPS capture)".to_owned());
    }
    issues
}

/// Result of a deployment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeployResult {
    /// Content changed.
    pub changed: bool,
    /// Restarted.
    pub restarted: bool,
    /// Running after the deployment.
    pub running: bool,
}

/// Payload Suricata controller.
pub struct PayloadSuricata {
    runner: Arc<dyn CommandRunner>,
    service: String,
    conf: PathBuf,
}

impl std::fmt::Debug for PayloadSuricata {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PayloadSuricata")
            .field("conf", &self.conf)
            .finish()
    }
}

impl PayloadSuricata {
    /// Creates the controller.
    pub fn new(runner: Arc<dyn CommandRunner>, service_bin: &str, conf: &Path) -> PayloadSuricata {
        PayloadSuricata {
            runner,
            service: service_bin.to_owned(),
            conf: conf.to_path_buf(),
        }
    }

    /// Runs an rc action.
    pub async fn control(&self, action: RcAction) -> Result<CmdOutput, GuestdError> {
        let cmd = Cmd::new(&self.service, &[RC_NAME, action.verb()])?
            .with_timeout(Duration::from_secs(120));
        Ok(self.runner.run(&cmd).await?)
    }

    /// True if the instance runs (`status` exits 0).
    pub async fn running(&self) -> bool {
        self.control(RcAction::Status)
            .await
            .is_ok_and(|o| o.success())
    }

    /// Validates, writes and (if changed) restarts.
    pub async fn deploy(&self, yaml: &str) -> Result<DeployResult, GuestdError> {
        let issues = validate_config(yaml);
        if !issues.is_empty() {
            return Err(GuestdError::BadRequest(format!(
                "payload Suricata config: {}",
                issues.join("; ")
            )));
        }
        let changed = std::fs::read_to_string(&self.conf).map_or(true, |cur| cur != yaml);
        let mut restarted = false;
        if changed {
            if let Some(dir) = self.conf.parent() {
                std::fs::create_dir_all(dir).map_err(|e| GuestdError::io(dir, e))?;
            }
            atomic_write(&self.conf, yaml.as_bytes(), 0o644)?;
            let out = self.control(RcAction::Restart).await?;
            if !out.success() {
                return Err(GuestdError::Command {
                    program: format!("service {RC_NAME} restart"),
                    detail: out.detail(),
                });
            }
            restarted = true;
        }
        Ok(DeployResult {
            changed,
            restarted,
            running: self.running().await,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::fake::FakeRunner;

    pub(crate) const GOOD: &str = "%YAML 1.1\n---\nvars:\n  address-groups:\n    HOME_NET: \"[192.168.1.0/24]\"\npcap:\n  - interface: tap0\noutputs:\n  - eve-log:\n      enabled: yes\n      filetype: unix_stream\n      filename: /var/run/vopnsense/payload-eve.sock\nstream:\n  reassembly:\n    depth: 0\napp-layer:\n  protocols:\n    http:\n      libhtp:\n        default-config:\n          request-body-limit: 0\n          response-body-limit: 0\n";

    #[test]
    fn validation() {
        assert!(
            validate_config(GOOD).is_empty(),
            "{:?}",
            validate_config(GOOD)
        );
        let bad = GOOD.replace("tap0", "vtnet1").replace("%YAML 1.1", "")
            + "af-packet:\n  - copy-mode: ips\n";
        let issues = validate_config(&bad);
        assert_eq!(issues.len(), 3, "{issues:?}");
        let commented = GOOD.replace("    depth: 0", "    # depth: 0");
        assert!(
            validate_config(&commented)
                .iter()
                .any(|i| i.contains("depth"))
        );
        assert_eq!(validate_config("").len(), 6);
    }

    #[tokio::test]
    async fn deploy_writes_and_restarts_only_on_change() {
        let dir = tempfile::tempdir().expect("tmp");
        let conf = dir.path().join("etc/suricata-payload.yaml");
        let runner = Arc::new(FakeRunner::new());
        runner.on(
            &["/usr/sbin/service", RC_NAME],
            CmdOutput::ok("vop_payload_suricata is running as pid 7."),
        );
        let p = PayloadSuricata::new(runner.clone(), "/usr/sbin/service", &conf);
        let r = p.deploy(GOOD).await.expect("deploy");
        assert_eq!(
            r,
            DeployResult {
                changed: true,
                restarted: true,
                running: true
            }
        );
        assert_eq!(std::fs::read_to_string(&conf).expect("r"), GOOD);
        let r = p.deploy(GOOD).await.expect("again");
        assert!(!r.changed && !r.restarted);
        assert!(p.deploy("garbage").await.is_err());
        runner.on(
            &["/usr/sbin/service", RC_NAME, "restart"],
            CmdOutput::failed(1, "failed to start"),
        );
        assert!(p.deploy(&format!("{GOOD}# v2\n")).await.is_err());
        runner.on(
            &["/usr/sbin/service", RC_NAME, "status"],
            CmdOutput::failed(1, "not running"),
        );
        assert!(!p.running().await);
        assert_eq!(
            runner.call_lines()[0],
            "/usr/sbin/service vop_payload_suricata restart"
        );
        assert!(p.control(RcAction::Stop).await.is_ok());
        assert!(p.control(RcAction::Start).await.is_ok());
        assert!(format!("{p:?}").contains("suricata-payload"));
    }
}
