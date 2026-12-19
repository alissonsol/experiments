//! Requirements: SEC-003, SEC-005, AV-002, AV-005, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b36c9d-8e00-4b47-bd34-d652351701d0
//!
//! `/usr/local/vopnsense/etc/icapd.toml`: listen address (loopback only,
//! default `127.0.0.1:1345`), payload IDS/IPS mode, tail-hold window and
//! deadlines, size limits, quarantine quota and every path icapd uses.
//! Unknown keys are rejected so typos never silently fall back to defaults.

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use vop_contracts::guest::GuestFileTarget;
use vop_contracts::names;
use vop_domain::config::{AvLimits, DEFAULT_PROBE_HOST, IdsMode};
use vop_domain::units::Bytes;

use crate::icap::ServerLimits;
use crate::tomlish;

/// Default configuration file.
pub const DEFAULT_CONFIG_PATH: &str = names::ICAPD_CONFIG_PATH;

/// Configuration errors.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// File unreadable.
    #[error("cannot read {path}: {source}")]
    Read {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// Syntax error.
    #[error("syntax: {0}")]
    Syntax(#[from] tomlish::TomlError),
    /// Type or unknown-key error.
    #[error("invalid configuration: {0}")]
    Invalid(#[from] serde_json::Error),
    /// Semantic validation failure.
    #[error("invalid configuration: {0}")]
    Validation(String),
}

/// Tail-hold and verdict timing (design 14.3 step 4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HoldCfg {
    /// Bytes held back until the verdict (default 256 KiB).
    pub window: u64,
    /// Deadline for the payload Suricata flow end after origin EOF.
    pub flow_close_deadline_ms: u64,
    /// IPS mode: how long REQMOD waits for request-side drop alerts.
    pub request_verdict_wait_ms: u64,
    /// Grace after the eve `http` record of the replayed transaction before
    /// inspection counts as complete without the `flow` record (late
    /// stream alerts still arrive in this window). `0` disables the `http`
    /// record as an end-of-inspection marker; then only the `flow` record
    /// (or a blocking alert) ends the hold.
    pub http_end_grace_ms: u64,
}

impl Default for HoldCfg {
    fn default() -> Self {
        HoldCfg {
            window: 256 * 1024,
            flow_close_deadline_ms: 2000,
            request_verdict_wait_ms: 50,
            http_end_grace_ms: 250,
        }
    }
}

/// Limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct LimitsCfg {
    /// Effective AV limit (verified, design 17.2): larger objects are oversize.
    pub effective_av_limit: u64,
    /// Largest request body inspected (larger uploads are blocked).
    pub max_request_body: u64,
    /// Cache maximum object size (quarantine ceiling).
    pub cache_max_object: u64,
    /// Quarantine quota.
    pub quarantine_quota: u64,
    /// ICAP head limit.
    pub max_icap_head: u64,
    /// Encapsulated header limit.
    pub max_encapsulated_headers: u64,
    /// Per-read timeout.
    pub read_timeout_ms: u64,
    /// Keep-alive idle timeout.
    pub idle_timeout_ms: u64,
    /// REQMOD without RESPMOD expires after this.
    pub txn_idle_timeout_ms: u64,
    /// Waiting for a busy 5-tuple.
    pub flow_acquire_timeout_ms: u64,
}

impl Default for LimitsCfg {
    fn default() -> Self {
        LimitsCfg {
            effective_av_limit: 64 * 1024 * 1024,
            max_request_body: 64 * 1024 * 1024,
            cache_max_object: 4 * 1024 * 1024 * 1024,
            quarantine_quota: 10 * 1024 * 1024 * 1024,
            max_icap_head: 64 * 1024,
            max_encapsulated_headers: 256 * 1024,
            read_timeout_ms: 30_000,
            idle_timeout_ms: 120_000,
            txn_idle_timeout_ms: 30_000,
            flow_acquire_timeout_ms: 30_000,
        }
    }
}

/// Paths.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PathsCfg {
    /// Quarantine directory.
    pub quarantine_dir: PathBuf,
    /// Verdict store.
    pub verdicts_db: PathBuf,
    /// Event stream file.
    pub events_log: PathBuf,
    /// Payload eve socket (icapd listens, Suricata connects).
    pub eve_socket: PathBuf,
    /// Local control socket (limits probe, quarantine API; used by guestd).
    pub control_socket: PathBuf,
    /// Approved drop policy (JSON).
    pub drop_policy: PathBuf,
    /// Current verdict versions (JSON).
    pub versions: PathBuf,
    /// Probe arm state written by guestd (JSON).
    pub probe_arm: PathBuf,
    /// Probe MAC key.
    pub probe_key: PathBuf,
    /// Active inspection CA fingerprint.
    pub ca_fingerprint: PathBuf,
    /// clamd socket.
    pub clamd_socket: PathBuf,
}

impl Default for PathsCfg {
    fn default() -> Self {
        PathsCfg {
            quarantine_dir: "/var/db/vopnsense/quarantine".into(),
            verdicts_db: "/var/db/vopnsense/verdicts.sqlite".into(),
            events_log: names::ICAPD_EVENTS_PATH.into(),
            eve_socket: names::PAYLOAD_EVE_SOCKET.into(),
            control_socket: names::ICAPD_CONTROL_SOCKET.into(),
            drop_policy: GuestFileTarget::IcapdDropPolicy.path().into(),
            versions: GuestFileTarget::VerdictVersions.path().into(),
            probe_arm: names::PROBE_ARM_STATE_PATH.into(),
            probe_key: GuestFileTarget::ProbeKey.path().into(),
            ca_fingerprint: GuestFileTarget::CaFingerprint.path().into(),
            clamd_socket: "/var/run/clamav/clamd.sock".into(),
        }
    }
}

/// Replay output.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ReplayCfg {
    /// `tap(4)` device name.
    pub device: String,
    /// Diagnostic alternative: write a pcap file instead of the tap device.
    pub pcap: Option<PathBuf>,
    /// The payload Suricata's `HOME_NET` (CIDRs). Used only to check that
    /// the synthetic placeholder ranges ([`PLACEHOLDER_NETS`]) stay outside
    /// it, so `$EXTERNAL_NET` rules keep matching replayed origins whose
    /// real address is unknown at REQMOD.
    pub home_net: Vec<String>,
}

impl Default for ReplayCfg {
    fn default() -> Self {
        ReplayCfg {
            device: "tap0".into(),
            pcap: None,
            home_net: Vec::new(),
        }
    }
}

/// Ranges [`placeholder_addr`](crate::replay::tcp_synth::placeholder_addr)
/// draws from when a real address is unknown.
pub const PLACEHOLDER_NETS: [&str; 2] = ["198.18.0.0/15", "2001:db8:7670::/48"];

/// Longest `istag_prefix`: RFC 3507 4.7 limits the ISTag to 32 bytes and
/// icapd appends `-` plus up to 24 characters of the policy version.
pub const MAX_ISTAG_PREFIX: usize = 7;

/// Payload Suricata `flow-timeouts.tcp.closed` (seconds) of the stock
/// `suricata.yaml`; the eve `flow` record of a closed flow normally arrives
/// only after it.
pub const STOCK_TCP_CLOSED_TIMEOUT_S: u64 = 60;

/// Event log rotation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct TelemetryCfg {
    /// Rotate when the file exceeds this size.
    pub max_bytes: u64,
    /// Rotated files kept.
    pub keep: u32,
}

impl Default for TelemetryCfg {
    fn default() -> Self {
        TelemetryCfg {
            max_bytes: 16 * 1024 * 1024,
            keep: 5,
        }
    }
}

/// Squid integration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct SquidCfg {
    /// Squid address accepting `PURGE` from localhost: the include's
    /// manager listener `127.0.0.1:3127`
    /// ([`vop_domain::config::SQUID_MANAGER_PORT`]), never the explicit
    /// port, which os-squid 26.7 also binds on 127.0.0.1 as an intercept
    /// listener.
    pub purge_addr: SocketAddr,
    /// Explicit proxy port (treatment attribution).
    pub explicit_port: u16,
}

impl Default for SquidCfg {
    fn default() -> Self {
        SquidCfg {
            purge_addr: SocketAddr::from(([127, 0, 0, 1], vop_domain::config::SQUID_MANAGER_PORT)),
            explicit_port: 3128,
        }
    }
}

/// Probe responder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ProbeCfg {
    /// Probe host name.
    pub host: String,
}

impl Default for ProbeCfg {
    fn default() -> Self {
        ProbeCfg {
            host: DEFAULT_PROBE_HOST.into(),
        }
    }
}

/// Complete configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct IcapdConfig {
    /// ICAP listen address (loopback only).
    pub listen: SocketAddr,
    /// Payload IDS/IPS mode.
    pub mode: IdsMode,
    /// Mandatory inspection scope (SEC-005): uninspectable content and
    /// scan errors block/terminate.
    pub mandatory_scope: bool,
    /// ISTag prefix (the policy version is appended).
    pub istag_prefix: String,
    /// Concurrent ICAP connections.
    pub max_connections: u32,
    /// Hold settings.
    pub hold: HoldCfg,
    /// Limits.
    pub limits: LimitsCfg,
    /// Configured clamd limits (the `clamd.conf` values the limits probe
    /// verifies; a present section must list every field).
    pub clamav: AvLimits,
    /// Paths.
    pub paths: PathsCfg,
    /// Replay.
    pub replay: ReplayCfg,
    /// Telemetry.
    pub telemetry: TelemetryCfg,
    /// Squid.
    pub squid: SquidCfg,
    /// Probe.
    pub probe: ProbeCfg,
}

impl Default for IcapdConfig {
    fn default() -> Self {
        IcapdConfig {
            listen: SocketAddr::from(([127, 0, 0, 1], 1345)),
            mode: IdsMode::Ids,
            mandatory_scope: true,
            istag_prefix: "vop".into(),
            max_connections: 128,
            hold: HoldCfg::default(),
            limits: LimitsCfg::default(),
            clamav: AvLimits::proposal(Bytes::from_mib(64)),
            paths: PathsCfg::default(),
            replay: ReplayCfg::default(),
            telemetry: TelemetryCfg::default(),
            squid: SquidCfg::default(),
            probe: ProbeCfg::default(),
        }
    }
}

impl IcapdConfig {
    /// Parses and validates a document.
    pub fn parse(text: &str) -> Result<Self, ConfigError> {
        let value = tomlish::parse(text)?;
        let cfg: IcapdConfig = serde_json::from_value(value)?;
        cfg.validate()?;
        Ok(cfg)
    }

    /// Loads `path`.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.to_owned(),
            source,
        })?;
        Self::parse(&text)
    }

    /// Semantic checks.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let v = |m: &str| Err(ConfigError::Validation(m.to_owned()));
        if !self.listen.ip().is_loopback() {
            return v("listen must be a loopback address");
        }
        if self.max_connections == 0 {
            return v("max_connections must be > 0");
        }
        if self.limits.effective_av_limit == 0
            || self.limits.max_icap_head < 1024
            || self.limits.max_encapsulated_headers < 1024
        {
            return v("limits too small");
        }
        if self.limits.effective_av_limit > self.clamav.effective().0 {
            return v("limits.effective_av_limit exceeds the configured clamav limits");
        }
        if self.hold.flow_close_deadline_ms == 0 || self.hold.flow_close_deadline_ms > 60_000 {
            return v("flow_close_deadline_ms must be 1..=60000");
        }
        if self.istag_prefix.is_empty()
            || !self
                .istag_prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        {
            return v("istag_prefix must be alphanumeric");
        }
        if self.istag_prefix.len() > MAX_ISTAG_PREFIX {
            return v("istag_prefix must be at most 7 characters (ISTag is limited to 32 bytes)");
        }
        if self.hold.http_end_grace_ms > 10_000 {
            return v("hold.http_end_grace_ms must be 0..=10000");
        }
        for net in &self.replay.home_net {
            let Ok(n) = net.trim().parse::<ipnet::IpNet>() else {
                return v("replay.home_net entries must be CIDRs");
            };
            if PLACEHOLDER_NETS
                .iter()
                .filter_map(|p| p.parse::<ipnet::IpNet>().ok())
                .any(|p| nets_overlap(&n, &p))
            {
                return v(
                    "replay.home_net overlaps the synthetic placeholder ranges (198.18.0.0/15, 2001:db8:7670::/48)",
                );
            }
        }
        if self.replay.device.is_empty()
            || self.replay.device.len() > 15
            || !self
                .replay
                .device
                .bytes()
                .all(|b| b.is_ascii_alphanumeric())
        {
            return v("replay.device must be an interface name");
        }
        if self.probe.host.is_empty()
            || !self
                .probe
                .host
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        {
            return v("probe.host invalid");
        }
        if self.telemetry.max_bytes < 4096 {
            return v("telemetry.max_bytes too small");
        }
        Ok(())
    }

    /// Operational warnings that do not make the configuration invalid but
    /// usually mean most mandatory-scope responses end in `ScanError`
    /// (logged at startup and by `check-config`).
    pub fn warnings(&self) -> Vec<String> {
        let mut w = Vec::new();
        if self.hold.http_end_grace_ms == 0
            && self.hold.flow_close_deadline_ms < STOCK_TCP_CLOSED_TIMEOUT_S * 1000
        {
            w.push(format!(
                "hold.http_end_grace_ms = 0 makes the eve `flow` record the only end-of-inspection marker, but \
                 hold.flow_close_deadline_ms = {} is below the stock flow-timeouts.tcp.closed ({} s): the payload \
                 suricata.yaml must set flow-timeouts tcp closed: 0 and emergency-closed: 0 with a short flow-manager interval",
                self.hold.flow_close_deadline_ms, STOCK_TCP_CLOSED_TIMEOUT_S
            ));
        }
        if self.replay.home_net.is_empty() {
            w.push("replay.home_net is empty: the placeholder ranges cannot be checked against the payload HOME_NET".into());
        }
        if self.mode == IdsMode::Ips && !self.mandatory_scope {
            w.push("IPS mode without mandatory_scope: incomplete payload inspection releases the held tail".into());
        }
        w
    }

    /// ICAP server limits.
    pub fn server_limits(&self) -> ServerLimits {
        ServerLimits {
            max_head: usize::try_from(self.limits.max_icap_head).unwrap_or(usize::MAX),
            max_encap_headers: usize::try_from(self.limits.max_encapsulated_headers)
                .unwrap_or(usize::MAX),
            read_timeout: Duration::from_millis(self.limits.read_timeout_ms),
            idle_timeout: Duration::from_millis(self.limits.idle_timeout_ms),
            max_connections: self.max_connections as usize,
        }
    }
}

fn nets_overlap(a: &ipnet::IpNet, b: &ipnet::IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_paths_are_the_shared_names() {
        let p = PathsCfg::default();
        assert_eq!(p.events_log, Path::new("/var/log/vopnsense/icapd.events"));
        assert_eq!(p.events_log, Path::new(names::ICAPD_EVENTS_PATH));
        assert_eq!(p.control_socket, Path::new(names::ICAPD_CONTROL_SOCKET));
        assert_eq!(p.eve_socket, Path::new(names::PAYLOAD_EVE_SOCKET));
        assert_eq!(p.probe_arm, Path::new(names::PROBE_ARM_STATE_PATH));
        // Files the controller delivers through guestd's POST /v1/files.
        assert_eq!(
            GuestFileTarget::from_path(&p.drop_policy.to_string_lossy()),
            Some(GuestFileTarget::IcapdDropPolicy)
        );
        assert_eq!(
            GuestFileTarget::from_path(&p.versions.to_string_lossy()),
            Some(GuestFileTarget::VerdictVersions)
        );
        assert_eq!(
            GuestFileTarget::from_path(&p.probe_key.to_string_lossy()),
            Some(GuestFileTarget::ProbeKey)
        );
        assert_eq!(
            GuestFileTarget::from_path(&p.ca_fingerprint.to_string_lossy()),
            Some(GuestFileTarget::CaFingerprint)
        );
        assert_eq!(
            GuestFileTarget::from_path(DEFAULT_CONFIG_PATH),
            Some(GuestFileTarget::IcapdConfig)
        );
    }

    /// The controller-rendered `icapd.toml` (golden written by vopnsensed's
    /// `icapd_toml_matches_the_icapd_contract_golden`) parses with every
    /// key known and validates.
    #[test]
    fn controller_rendered_config_parses() {
        let c = IcapdConfig::parse(include_str!("testdata/controller.icapd.toml"))
            .expect("controller-rendered icapd.toml");
        assert_eq!(c.mode, IdsMode::Ips);
        assert_eq!(c.limits.effective_av_limit, 64 * 1024 * 1024);
        assert_eq!(c.squid.explicit_port, 8080);
        assert_eq!(c.squid.purge_addr.to_string(), "127.0.0.1:3127");
        assert_eq!(c.squid.purge_addr, SquidCfg::default().purge_addr);
        assert_eq!(c.replay.home_net, vec!["192.168.1.0/24", "fd00:20::/64"]);
        assert_eq!(c.replay.device, ReplayCfg::default().device);
        assert_eq!(c.hold.window, 131_072, "proxy.hold_window");
        assert_eq!(
            c.hold.flow_close_deadline_ms,
            HoldCfg::default().flow_close_deadline_ms
        );
    }

    #[test]
    fn defaults_and_shipped_example_parse() {
        let d = IcapdConfig::default();
        assert!(d.validate().is_ok());
        assert_eq!(d.listen.to_string(), "127.0.0.1:1345");
        assert_eq!(d.hold.window, 262_144);
        assert_eq!(IcapdConfig::parse("").unwrap(), d);
        let ex = IcapdConfig::parse(include_str!("testdata/icapd.example.toml")).unwrap();
        assert_eq!(ex.mode, IdsMode::Ips);
        assert_eq!(ex.limits.effective_av_limit, 128 * 1024 * 1024);
        assert_eq!(ex.clamav.effective(), Bytes::from_mib(128));
        assert_eq!(ex.clamav.max_recursion, 16);
        assert_eq!(
            d.paths.control_socket,
            PathBuf::from("/var/run/vopnsense/icapd-control.sock")
        );
        assert_eq!(
            d.paths.probe_arm,
            PathBuf::from("/var/run/vopnsense/probe-arm.json")
        );
        assert_eq!(ex.replay.pcap, None);
        let l = ex.server_limits();
        assert_eq!(l.max_connections, 64);
        assert_eq!(l.read_timeout, Duration::from_secs(30));
    }

    #[test]
    fn rejects_bad_values() {
        assert!(matches!(
            IcapdConfig::parse("bogus = 1"),
            Err(ConfigError::Invalid(_))
        ));
        assert!(matches!(
            IcapdConfig::parse("[hold]\nwindoww = 1"),
            Err(ConfigError::Invalid(_))
        ));
        assert!(matches!(
            IcapdConfig::parse("listen = "),
            Err(ConfigError::Syntax(_))
        ));
        for doc in [
            "listen = \"0.0.0.0:1345\"",
            "max_connections = 0",
            "[limits]\neffective_av_limit = 0",
            "[limits]\neffective_av_limit = 134217728",
            "[hold]\nflow_close_deadline_ms = 0",
            "istag_prefix = \"a b\"",
            "[replay]\ndevice = \"tap0;rm\"",
            "[probe]\nhost = \"a/b\"",
            "[telemetry]\nmax_bytes = 1",
            "istag_prefix = \"vopnsense\"",
            "[hold]\nhttp_end_grace_ms = 10001",
            "[replay]\nhome_net = [\"10.0.0.0/8\", \"nope\"]",
            "[replay]\nhome_net = [\"198.0.0.0/8\"]",
            "[replay]\nhome_net = [\"2001:db8::/32\"]",
            "[replay]\nhome_net = [\"198.19.4.0/24\"]",
        ] {
            assert!(
                matches!(IcapdConfig::parse(doc), Err(ConfigError::Validation(_))),
                "{doc}"
            );
        }
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            IcapdConfig::load(&dir.path().join("none.toml")),
            Err(ConfigError::Read { .. })
        ));
        let p = dir.path().join("ok.toml");
        std::fs::write(&p, "mode = \"ips\"\n").unwrap();
        assert_eq!(IcapdConfig::load(&p).unwrap().mode, IdsMode::Ips);
        assert!(IcapdConfig::parse("istag_prefix = \"vop-abc\"").is_ok());
    }

    #[test]
    fn warnings_flag_risky_settings() {
        let d = IcapdConfig::default();
        let w = d.warnings();
        assert_eq!(w.len(), 1, "{w:?}");
        assert!(w[0].contains("home_net"));
        let mut c = IcapdConfig::parse("mode = \"ips\"\nmandatory_scope = false\n[hold]\nhttp_end_grace_ms = 0\n[replay]\nhome_net = [\"192.168.0.0/16\", \"fd00::/8\"]").unwrap();
        let w = c.warnings();
        assert_eq!(w.len(), 2, "{w:?}");
        assert!(w[0].contains("flow-timeouts tcp closed: 0"));
        assert!(w[1].contains("mandatory_scope"));
        c.hold.flow_close_deadline_ms = 60_000;
        c.mandatory_scope = true;
        assert!(c.warnings().is_empty());
    }
}
