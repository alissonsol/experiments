//! Requirements: PRE-003, APP-003, NET-004, LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42af66d3-0f5f-4d74-babb-470f4e7187d4
//!
//! `guestd.toml` (`/usr/local/vopnsense/etc/guestd.toml`): listener and mTLS
//! material, file locations on the OPNsense guest, log sources, DHCP backend
//! and protected networks. Every key has a production default; the file
//! only overrides. Unknown keys are rejected.

use crate::sys::platform::Bins;
use crate::toml_lite::{TomlDoc, TomlTable, TomlValue};
use ipnet::IpNet;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};

/// Default configuration file.
pub const DEFAULT_CONFIG_PATH: &str = vop_contracts::names::GUESTD_CONFIG_PATH;

/// Squid `logformat vop` access log written by the proxy include
/// (`vop_proxy::squid_conf::ACCESS_LOG_PATH`).
pub const DEFAULT_SQUID_ACCESS: &str = "/var/log/squid/vop_access.log";
/// `vop-icapd` event stream (`vop_icapd` `paths.events_log` default; the
/// shared constant both crates use).
pub const DEFAULT_ICAPD_EVENTS: &str = vop_contracts::names::ICAPD_EVENTS_PATH;
/// Payload Suricata eve file (`vop_filtering::payload_suricata` default
/// `eve_file`).
pub const DEFAULT_EVE_PAYLOAD: &str = "/var/log/vopnsense/payload-suricata/eve.json";
/// clamd log: the `LogFile` guestd's composed clamd configuration sets
/// (`clamd_limits`; os-clamav's template logs through syslog only) and
/// `vop_malware::clamd_conf`'s default `log_file`.
pub const DEFAULT_CLAMD_LOG: &str = "/var/log/clamav/clamd.log";
/// Model defaults script of the guest bundle (`packaging/opnsense/**` is
/// installed under `templates/`).
pub const MODEL_DEFAULTS_SCRIPT: &str =
    "/usr/local/vopnsense/templates/libexec/vop-model-defaults.php";

/// Configuration errors.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// File not readable.
    #[error("cannot read {path}: {source}")]
    Read {
        /// Path.
        path: String,
        /// Cause.
        source: std::io::Error,
    },
    /// TOML syntax.
    #[error("{path}: {source}")]
    Syntax {
        /// Path.
        path: String,
        /// Cause.
        source: crate::toml_lite::TomlError,
    },
    /// Semantic error.
    #[error("{0}")]
    Invalid(String),
}

/// DHCP server backend of the qualified release.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DhcpBackend {
    /// ISC dhcpd.
    Isc,
    /// Kea.
    Kea,
    /// dnsmasq.
    Dnsmasq,
}

impl DhcpBackend {
    /// Process name (for `pgrep -x`).
    pub fn process(self) -> &'static str {
        match self {
            DhcpBackend::Isc => "dhcpd",
            DhcpBackend::Kea => "kea-dhcp4",
            DhcpBackend::Dnsmasq => "dnsmasq",
        }
    }

    /// `configctl` service name.
    pub fn configctl_service(self) -> &'static str {
        match self {
            DhcpBackend::Isc => "dhcpd",
            DhcpBackend::Kea => "kea",
            DhcpBackend::Dnsmasq => "dnsmasq",
        }
    }
}

/// mTLS listener.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerConfig {
    /// Management address and port (the only bound address).
    pub listen: SocketAddr,
    /// mgmt CA (client certificates must chain to it).
    pub ca_file: PathBuf,
    /// Server certificate chain (PEM).
    pub cert_file: PathBuf,
    /// Server key (PEM).
    pub key_file: PathBuf,
    /// Maximum request body.
    pub max_body_bytes: usize,
}

/// Guest file locations.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Paths {
    /// `/conf/config.xml`.
    pub config_xml: PathBuf,
    /// `/conf/backup`.
    pub backup_dir: PathBuf,
    /// Backups kept (OPNsense default 60).
    pub backup_keep: usize,
    /// `configd` action definitions.
    pub actions_dir: PathBuf,
    /// Persistent guestd state (root-only; not the shared, vopicap-writable
    /// `/var/db/vopnsense`).
    pub state_dir: PathBuf,
    /// Runtime files shared with Squid helpers and icapd.
    pub run_dir: PathBuf,
    /// guestd-written NDJSON logs (NDP, leases, enrollment downloads);
    /// root-only, not the shared `/var/log/vopnsense`.
    pub log_dir: PathBuf,
    /// Enrollment page content.
    pub enroll_www: PathBuf,
    /// `vop-icapd` control socket.
    pub icapd_control: PathBuf,
    /// Squid `cache_dir`.
    pub squid_cache_dir: PathBuf,
    /// Payload Suricata configuration.
    pub payload_suricata_conf: PathBuf,
    /// Root under which the absolute paths of the allowlisted guest files
    /// (`vop_contracts::guest::GuestFileTarget::path`) are resolved; `/` in
    /// production (a test or staging root otherwise).
    pub files_root: PathBuf,
    /// Bundle script completing merged OPNsense model sections with the
    /// model defaults (`packaging/opnsense/libexec/vop-model-defaults.php`).
    pub model_defaults: PathBuf,
}

impl Paths {
    /// Live pf table snapshot read by the Squid ACL helper.
    pub fn acl_snapshot(&self) -> PathBuf {
        self.run_dir.join("acl-tables.json")
    }

    /// Probe arm state read by `vop-icapd`.
    pub fn probe_arm(&self) -> PathBuf {
        self.run_dir.join("probe-arm.json")
    }

    /// Persisted table contents.
    pub fn tables_dir(&self) -> PathBuf {
        self.state_dir.join("tables")
    }

    /// Enrollment page state.
    pub fn enroll_state(&self) -> PathBuf {
        self.state_dir.join("enroll-page.json")
    }

    /// NDP delta log.
    pub fn ndp_log(&self) -> PathBuf {
        self.log_dir.join("ndp-events.ndjson")
    }

    /// Lease change log.
    pub fn lease_log(&self) -> PathBuf {
        self.log_dir.join("lease-events.ndjson")
    }

    /// Enrollment download log.
    pub fn enroll_log(&self) -> PathBuf {
        self.log_dir.join("enroll-downloads.ndjson")
    }

    /// Last pushed cache admission state.
    pub fn admission_state(&self) -> PathBuf {
        self.state_dir.join("cache-admission.json")
    }

    /// Where an allowlisted guest file lives on this system.
    pub fn guest_file(&self, target: vop_contracts::guest::GuestFileTarget) -> PathBuf {
        self.files_root.join(target.path().trim_start_matches('/'))
    }
}

/// Log files tailed by the stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogPaths {
    /// Network Suricata eve.
    pub eve_network: PathBuf,
    /// Payload Suricata eve.
    pub eve_payload: PathBuf,
    /// pf filterlog (OPNsense: `/var/log/filter/latest.log`).
    pub filterlog: PathBuf,
    /// Squid access log (`logformat vop`).
    pub squid_access: PathBuf,
    /// Squid store.log.
    pub squid_store: PathBuf,
    /// Squid cache.log.
    pub squid_cache: PathBuf,
    /// `vop-icapd` events.
    pub icapd_events: PathBuf,
    /// clamd log; also the `LogFile` of guestd's composed clamd
    /// configuration (`clamd_limits::OverlayPaths::for_config`).
    pub clamd: PathBuf,
}

/// Squid cache manager access.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SquidConfig {
    /// Host of the Squid cache manager (`http://<host>:<port>/`).
    pub host: String,
    /// Port of the Squid cache manager.
    pub port: u16,
}

/// DHCP sources.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhcpConfig {
    /// Backend.
    pub backend: DhcpBackend,
    /// WAN interface (dhclient lease file suffix).
    pub wan_interface: String,
    /// dnsmasq lease file.
    pub dnsmasq_leases: PathBuf,
    /// ISC dhcpd lease file.
    pub isc_leases: PathBuf,
    /// ISC dhcpd6 lease file.
    pub isc_leases6: PathBuf,
    /// Kea DHCPv4 memfile.
    pub kea_leases4: PathBuf,
    /// Kea DHCPv6 memfile.
    pub kea_leases6: PathBuf,
    /// Directory holding `dhclient.leases.<if>`.
    pub dhclient_dir: PathBuf,
    /// `dhcp6c` DUID file.
    pub dhcp6c_duid: PathBuf,
}

/// A protected network (maps lease addresses to network names).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkDef {
    /// Network name.
    pub name: String,
    /// OPNsense interface key (`lan`, `opt1`, ...).
    pub interface: String,
    /// Subnets.
    pub subnets: Vec<IpNet>,
}

/// Health collection.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HealthConfig {
    /// Interfaces reported (empty = every physical/VLAN interface).
    pub interfaces: Vec<String>,
    /// Mount points reported.
    pub mounts: Vec<PathBuf>,
}

/// `vop-icapd` control socket client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcapdClientConfig {
    /// Default per-call timeout (quarantine operations), seconds.
    pub control_timeout_secs: u64,
    /// Timeout of the effective-limits probe (design 17.2: fixtures up to
    /// 4 GiB scanned through clamd), seconds.
    pub limits_probe_timeout_secs: u64,
}

/// Network Suricata rule files (`GET /v1/ids/rules`, `GET /v1/versions`,
/// offline rule installation and the rule set check of `crate::ids_rules`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IdsConfig {
    /// Directory of the *installed* `*.rules` files Suricata loads
    /// (OPNsense IDS `opnsense.rules`, rewritten by `installRules.py`)
    /// **[FG-08]**.
    pub rules_dir: PathBuf,
    /// File holding the upstream ruleset version (ET Open `version.txt`),
    /// optional **[FG-08]**. Not in `rules_dir`: `installRules.py` deletes
    /// every `*.txt` there.
    pub version_file: PathBuf,
    /// OPNsense's rule *source* directory (`rule-updater.py` downloads,
    /// `installRules.py` input).
    pub source_dir: PathBuf,
    /// Offline rule files (a guest without Internet): the enabled ones are
    /// installed through `source_dir` and `configctl ids reload`.
    pub offline_dir: PathBuf,
    /// Suricata log with the rule load lines (OPNsense syslog target).
    pub load_log: PathBuf,
}

/// ClamAV signature databases (`GET /v1/versions`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClamavConfig {
    /// freshclam database directory.
    pub db_dir: PathBuf,
}

/// Inspection CA trust store (`/v1/trust/inspection-ca`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustConfig {
    /// Files os-squid derives from the signing CA (certificate and key);
    /// deleted when the key is withdrawn **[FG-04]**.
    pub squid_ca_files: Vec<PathBuf>,
}

/// Stream behavior.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StreamConfig {
    /// Poll interval in ms.
    pub poll_ms: u64,
    /// Heartbeat interval in seconds.
    pub heartbeat_secs: u64,
    /// NDP/lease watcher interval in seconds.
    pub watch_secs: u64,
}

/// Complete configuration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GuestdConfig {
    /// Guest bundle version reported in health.
    pub bundle_version: String,
    /// Listener.
    pub server: ServerConfig,
    /// Paths.
    pub paths: Paths,
    /// Logs.
    pub logs: LogPaths,
    /// Squid.
    pub squid: SquidConfig,
    /// DHCP.
    pub dhcp: DhcpConfig,
    /// Networks.
    pub networks: Vec<NetworkDef>,
    /// Health.
    pub health: HealthConfig,
    /// Stream.
    pub stream: StreamConfig,
    /// `vop-icapd` control client.
    pub icapd: IcapdClientConfig,
    /// IDS rule files.
    pub ids: IdsConfig,
    /// ClamAV databases.
    pub clamav: ClamavConfig,
    /// Inspection CA trust store.
    pub trust: TrustConfig,
    /// Program paths.
    pub bins: Bins,
}

/// Default request body limit: the largest `POST /v1/files` the contract
/// accepts (`GUEST_FILES_TOTAL_MAX_LEN` decoded bytes, base64 in JSON, so
/// 4/3 of it) plus 1 MiB for the JSON around it, so a request within the
/// contract never fails with 413 before its own validation.
pub const DEFAULT_MAX_BODY_BYTES: usize =
    vop_contracts::guest::GUEST_FILES_TOTAL_MAX_LEN.div_ceil(3) * 4 + 1024 * 1024;

impl Default for GuestdConfig {
    fn default() -> Self {
        let etc = PathBuf::from("/usr/local/vopnsense/etc");
        GuestdConfig {
            bundle_version: env!("CARGO_PKG_VERSION").to_owned(),
            server: ServerConfig {
                listen: SocketAddr::from(([10, 255, 255, 2], 8443)),
                ca_file: etc.join("mtls/ca.pem"),
                cert_file: etc.join("mtls/server.pem"),
                key_file: etc.join("mtls/server.key"),
                max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            },
            paths: Paths {
                config_xml: "/conf/config.xml".into(),
                backup_dir: "/conf/backup".into(),
                backup_keep: 60,
                actions_dir: "/usr/local/opnsense/service/conf/actions.d".into(),
                state_dir: "/var/db/vopnsense/guestd".into(),
                run_dir: "/var/run/vopnsense".into(),
                log_dir: "/var/log/vopnsense/guestd".into(),
                enroll_www: "/usr/local/vopnsense/www/enroll".into(),
                icapd_control: vop_contracts::names::ICAPD_CONTROL_SOCKET.into(),
                squid_cache_dir: "/var/squid/cache".into(),
                payload_suricata_conf: vop_contracts::guest::GuestFileTarget::PayloadSuricataYaml
                    .path()
                    .into(),
                files_root: "/".into(),
                model_defaults: MODEL_DEFAULTS_SCRIPT.into(),
            },
            logs: LogPaths {
                eve_network: "/var/log/suricata/eve.json".into(),
                eve_payload: DEFAULT_EVE_PAYLOAD.into(),
                filterlog: "/var/log/filter/latest.log".into(),
                squid_access: DEFAULT_SQUID_ACCESS.into(),
                squid_store: "/var/log/squid/store.log".into(),
                squid_cache: "/var/log/squid/cache.log".into(),
                icapd_events: DEFAULT_ICAPD_EVENTS.into(),
                clamd: DEFAULT_CLAMD_LOG.into(),
            },
            squid: SquidConfig {
                host: "127.0.0.1".into(),
                // The include's manager listener, not the explicit port
                // (os-squid 26.7 binds 127.0.0.1:3128 as an intercept
                // listener; manager requests there get no reply).
                port: vop_domain::config::SQUID_MANAGER_PORT,
            },
            dhcp: DhcpConfig {
                backend: DhcpBackend::Dnsmasq,
                wan_interface: "vtnet0".into(),
                dnsmasq_leases: "/var/db/dnsmasq.leases".into(),
                isc_leases: "/var/dhcpd/var/db/dhcpd.leases".into(),
                isc_leases6: "/var/dhcpd/var/db/dhcpd6.leases".into(),
                kea_leases4: "/var/db/kea/kea-leases4.csv".into(),
                kea_leases6: "/var/db/kea/kea-leases6.csv".into(),
                dhclient_dir: "/var/db".into(),
                dhcp6c_duid: "/var/db/dhcp6c_duid".into(),
            },
            networks: Vec::new(),
            health: HealthConfig {
                interfaces: vec!["vtnet0".into(), "vtnet1".into(), "vtnet2".into()],
                mounts: vec!["/".into(), "/var/squid/cache".into()],
            },
            stream: StreamConfig {
                poll_ms: 250,
                heartbeat_secs: 15,
                watch_secs: 10,
            },
            icapd: IcapdClientConfig {
                control_timeout_secs: 30,
                limits_probe_timeout_secs: 15 * 60,
            },
            ids: IdsConfig {
                rules_dir: "/usr/local/etc/suricata/opnsense.rules".into(),
                version_file: "/var/db/vopnsense/ids-rules/version.txt".into(),
                source_dir: "/usr/local/etc/suricata/rules".into(),
                offline_dir: "/var/db/vopnsense/ids-rules".into(),
                load_log: "/var/log/suricata/latest.log".into(),
            },
            clamav: ClamavConfig {
                db_dir: "/var/db/clamav".into(),
            },
            trust: TrustConfig {
                squid_ca_files: vec!["/var/squid/ssl/ca.pem".into()],
            },
            bins: Bins::default(),
        }
    }
}

struct Section<'a> {
    name: &'a str,
    table: TomlTable,
}

impl Section<'_> {
    fn take(&mut self, key: &str) -> Option<TomlValue> {
        self.table.remove(key)
    }

    fn string(&mut self, key: &str, out: &mut String) -> Result<(), ConfigError> {
        match self.take(key) {
            None => Ok(()),
            Some(TomlValue::Str(s)) => {
                *out = s;
                Ok(())
            }
            Some(_) => Err(self.wrong(key, "a string")),
        }
    }

    fn path(&mut self, key: &str, out: &mut PathBuf) -> Result<(), ConfigError> {
        let mut s = out.display().to_string();
        self.string(key, &mut s)?;
        if !s.starts_with('/') {
            return Err(self.wrong(key, "an absolute path"));
        }
        *out = PathBuf::from(s);
        Ok(())
    }

    fn int(&mut self, key: &str, min: i64, max: i64) -> Result<Option<i64>, ConfigError> {
        match self.take(key) {
            None => Ok(None),
            Some(TomlValue::Int(i)) if (min..=max).contains(&i) => Ok(Some(i)),
            Some(_) => Err(self.wrong(key, &format!("an integer in {min}..={max}"))),
        }
    }

    fn strings(&mut self, key: &str) -> Result<Option<Vec<String>>, ConfigError> {
        match self.take(key) {
            None => Ok(None),
            Some(TomlValue::Array(items)) => items
                .into_iter()
                .map(|v| match v {
                    TomlValue::Str(s) => Ok(s),
                    _ => Err(self.wrong(key, "an array of strings")),
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Some),
            Some(_) => Err(self.wrong(key, "an array of strings")),
        }
    }

    fn wrong(&self, key: &str, what: &str) -> ConfigError {
        ConfigError::Invalid(format!("[{}] {key} must be {what}", self.name))
    }

    fn finish(self) -> Result<(), ConfigError> {
        match self.table.keys().next() {
            None => Ok(()),
            Some(k) => Err(ConfigError::Invalid(format!(
                "unknown key {k:?} in [{}]",
                self.name
            ))),
        }
    }
}

impl GuestdConfig {
    /// Loads the file at `path`.
    pub fn load(path: &Path) -> Result<GuestdConfig, ConfigError> {
        let text = std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
            path: path.display().to_string(),
            source,
        })?;
        GuestdConfig::from_toml(&text).map_err(|e| match e {
            ConfigError::Syntax { source, .. } => ConfigError::Syntax {
                path: path.display().to_string(),
                source,
            },
            other => other,
        })
    }

    /// Parses configuration text over the defaults.
    pub fn from_toml(text: &str) -> Result<GuestdConfig, ConfigError> {
        let mut doc = TomlDoc::parse(text).map_err(|source| ConfigError::Syntax {
            path: String::new(),
            source,
        })?;
        let mut c = GuestdConfig::default();
        let mut tables: BTreeMap<String, TomlTable> = std::mem::take(&mut doc.tables);
        let mut sec = |name: &'static str| Section {
            name,
            table: tables.remove(name).unwrap_or_default(),
        };

        let mut root = sec("");
        root.string("bundle_version", &mut c.bundle_version)?;
        root.finish()?;

        let mut s = sec("server");
        let mut listen = c.server.listen.to_string();
        s.string("listen", &mut listen)?;
        c.server.listen = listen.parse().map_err(|_| {
            ConfigError::Invalid(format!("[server] listen {listen:?} is not ip:port"))
        })?;
        if c.server.listen.ip().is_unspecified() {
            return Err(ConfigError::Invalid(
                "[server] listen must be the management address, not a wildcard".into(),
            ));
        }
        s.path("ca_file", &mut c.server.ca_file)?;
        s.path("cert_file", &mut c.server.cert_file)?;
        s.path("key_file", &mut c.server.key_file)?;
        if let Some(v) = s.int("max_body_bytes", 1024, 1 << 30)? {
            c.server.max_body_bytes = v as usize;
        }
        s.finish()?;

        let mut p = sec("paths");
        let paths = &mut c.paths;
        p.path("config_xml", &mut paths.config_xml)?;
        p.path("backup_dir", &mut paths.backup_dir)?;
        if let Some(v) = p.int("backup_keep", 1, 10_000)? {
            paths.backup_keep = v as usize;
        }
        p.path("actions_dir", &mut paths.actions_dir)?;
        p.path("state_dir", &mut paths.state_dir)?;
        p.path("run_dir", &mut paths.run_dir)?;
        p.path("log_dir", &mut paths.log_dir)?;
        p.path("enroll_www", &mut paths.enroll_www)?;
        p.path("icapd_control", &mut paths.icapd_control)?;
        p.path("squid_cache_dir", &mut paths.squid_cache_dir)?;
        p.path("payload_suricata_conf", &mut paths.payload_suricata_conf)?;
        p.path("files_root", &mut paths.files_root)?;
        p.path("model_defaults", &mut paths.model_defaults)?;
        p.finish()?;

        let mut l = sec("logs");
        let logs = &mut c.logs;
        l.path("eve_network", &mut logs.eve_network)?;
        l.path("eve_payload", &mut logs.eve_payload)?;
        l.path("filterlog", &mut logs.filterlog)?;
        l.path("squid_access", &mut logs.squid_access)?;
        l.path("squid_store", &mut logs.squid_store)?;
        l.path("squid_cache", &mut logs.squid_cache)?;
        l.path("icapd_events", &mut logs.icapd_events)?;
        l.path("clamd", &mut logs.clamd)?;
        l.finish()?;

        let mut q = sec("squid");
        q.string("host", &mut c.squid.host)?;
        if let Some(v) = q.int("port", 1, 65535)? {
            c.squid.port = v as u16;
        }
        q.finish()?;

        let mut d = sec("dhcp");
        let mut backend = String::new();
        d.string("backend", &mut backend)?;
        c.dhcp.backend = match backend.as_str() {
            "" => c.dhcp.backend,
            "isc" => DhcpBackend::Isc,
            "kea" => DhcpBackend::Kea,
            "dnsmasq" => DhcpBackend::Dnsmasq,
            other => {
                return Err(ConfigError::Invalid(format!(
                    "[dhcp] backend {other:?} is not isc|kea|dnsmasq"
                )));
            }
        };
        d.string("wan_interface", &mut c.dhcp.wan_interface)?;
        if !crate::health::valid_ifname(&c.dhcp.wan_interface) {
            return Err(ConfigError::Invalid(
                "[dhcp] wan_interface is not an interface name".into(),
            ));
        }
        d.path("dnsmasq_leases", &mut c.dhcp.dnsmasq_leases)?;
        d.path("isc_leases", &mut c.dhcp.isc_leases)?;
        d.path("isc_leases6", &mut c.dhcp.isc_leases6)?;
        d.path("kea_leases4", &mut c.dhcp.kea_leases4)?;
        d.path("kea_leases6", &mut c.dhcp.kea_leases6)?;
        d.path("dhclient_dir", &mut c.dhcp.dhclient_dir)?;
        d.path("dhcp6c_duid", &mut c.dhcp.dhcp6c_duid)?;
        d.finish()?;

        let mut h = sec("health");
        if let Some(v) = h.strings("interfaces")? {
            if let Some(bad) = v.iter().find(|i| !crate::health::valid_ifname(i)) {
                return Err(ConfigError::Invalid(format!(
                    "[health] interface {bad:?} is invalid"
                )));
            }
            c.health.interfaces = v;
        }
        if let Some(v) = h.strings("mounts")? {
            if v.iter().any(|m| !m.starts_with('/')) {
                return Err(ConfigError::Invalid(
                    "[health] mounts must be absolute paths".into(),
                ));
            }
            c.health.mounts = v.into_iter().map(PathBuf::from).collect();
        }
        h.finish()?;

        let mut st = sec("stream");
        if let Some(v) = st.int("poll_ms", 10, 60_000)? {
            c.stream.poll_ms = v as u64;
        }
        if let Some(v) = st.int("heartbeat_secs", 1, 3600)? {
            c.stream.heartbeat_secs = v as u64;
        }
        if let Some(v) = st.int("watch_secs", 1, 3600)? {
            c.stream.watch_secs = v as u64;
        }
        st.finish()?;

        let mut ic = sec("icapd");
        if let Some(v) = ic.int("control_timeout_secs", 1, 3600)? {
            c.icapd.control_timeout_secs = v as u64;
        }
        if let Some(v) = ic.int("limits_probe_timeout_secs", 10, 86_400)? {
            c.icapd.limits_probe_timeout_secs = v as u64;
        }
        ic.finish()?;

        let mut ids = sec("ids");
        ids.path("rules_dir", &mut c.ids.rules_dir)?;
        ids.path("version_file", &mut c.ids.version_file)?;
        ids.path("source_dir", &mut c.ids.source_dir)?;
        ids.path("offline_dir", &mut c.ids.offline_dir)?;
        ids.path("load_log", &mut c.ids.load_log)?;
        ids.finish()?;

        let mut av = sec("clamav");
        av.path("db_dir", &mut c.clamav.db_dir)?;
        av.finish()?;

        let mut tr = sec("trust");
        if let Some(v) = tr.strings("squid_ca_files")? {
            if v.iter().any(|p| !p.starts_with('/') || p.contains("..")) {
                return Err(ConfigError::Invalid(
                    "[trust] squid_ca_files must be absolute paths".into(),
                ));
            }
            c.trust.squid_ca_files = v.into_iter().map(PathBuf::from).collect();
        }
        tr.finish()?;

        if let Some(name) = tables.keys().find(|k| !k.is_empty()) {
            return Err(ConfigError::Invalid(format!("unknown table [{name}]")));
        }

        for (name, items) in std::mem::take(&mut doc.table_arrays) {
            if name != "network" {
                return Err(ConfigError::Invalid(format!(
                    "unknown table array [[{name}]]"
                )));
            }
            for t in items {
                let mut n = Section {
                    name: "network",
                    table: t,
                };
                let mut def = NetworkDef {
                    name: String::new(),
                    interface: String::new(),
                    subnets: Vec::new(),
                };
                n.string("name", &mut def.name)?;
                n.string("interface", &mut def.interface)?;
                for s in n.strings("subnets")?.unwrap_or_default() {
                    def.subnets.push(s.parse().map_err(|_| {
                        ConfigError::Invalid(format!("[[network]] subnet {s:?} is not a CIDR"))
                    })?);
                }
                n.finish()?;
                if def.name.is_empty() || def.interface.is_empty() {
                    return Err(ConfigError::Invalid(
                        "[[network]] needs name and interface".into(),
                    ));
                }
                c.networks.push(def);
            }
        }
        Ok(c)
    }

    /// Startup warnings about settings other components cannot follow:
    /// Squid's ACL helpers run as `squid` and cannot read this root-only
    /// file, so a changed `run_dir` reaches them only through `--snapshot`
    /// on their command line.
    pub fn warnings(&self) -> Vec<String> {
        let default = GuestdConfig::default();
        let mut w = Vec::new();
        if self.paths.files_root == default.paths.files_root
            && self.paths.run_dir != default.paths.run_dir
        {
            w.push(format!(
                "run_dir {} differs from {}: the Squid ACL helpers read {} unless their command line passes --snapshot {}",
                self.paths.run_dir.display(),
                default.paths.run_dir.display(),
                default.paths.acl_snapshot().display(),
                self.paths.acl_snapshot().display()
            ));
        }
        w
    }

    /// Network name for an address (`"unknown"` when no subnet matches).
    pub fn network_of(&self, ip: std::net::IpAddr) -> String {
        self.networks
            .iter()
            .find(|n| n.subnets.iter().any(|s| s.contains(&ip)))
            .map(|n| n.name.clone())
            .unwrap_or_else(|| "unknown".to_owned())
    }

    /// Network name for an OPNsense interface key.
    pub fn network_of_interface(&self, key: &str) -> String {
        self.networks
            .iter()
            .find(|n| n.interface == key)
            .map(|n| n.name.clone())
            .unwrap_or_else(|| key.to_owned())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn warns_about_a_run_dir_the_helpers_cannot_learn() {
        assert!(GuestdConfig::default().warnings().is_empty());
        let mut c = GuestdConfig::default();
        c.paths.run_dir = "/var/run/other".into();
        let w = c.warnings();
        assert_eq!(w.len(), 1);
        assert!(
            w[0].contains("--snapshot /var/run/other/acl-tables.json"),
            "{w:?}"
        );
        // A staged tree (tests, image builds) is not production.
        c.paths.files_root = "/stage".into();
        assert!(c.warnings().is_empty());
    }

    #[test]
    fn default_body_limit_admits_the_largest_valid_file_write() {
        use vop_contracts::guest::{
            GUEST_FILE_MAX_LEN, GUEST_FILES_TOTAL_MAX_LEN, GUEST_RULES_FILE_MAX_LEN,
            GuestFileTarget as T, GuestFileWrite, GuestFileWriteRequest,
        };
        let mut files = vec![GuestFileWrite::new(
            T::PayloadSuricataRules,
            vec![b'a'; GUEST_RULES_FILE_MAX_LEN],
        )];
        let mut left = GUEST_FILES_TOTAL_MAX_LEN - GUEST_RULES_FILE_MAX_LEN;
        for t in [
            T::SquidCacheInclude,
            T::SquidVopInclude,
            T::IcapdConfig,
            T::UnboundOverrides,
            T::SquidNoInspectSni,
        ] {
            let n = left.min(GUEST_FILE_MAX_LEN);
            if n == 0 {
                break;
            }
            files.push(GuestFileWrite::new(t, vec![b'a'; n]));
            left -= n;
        }
        let req = GuestFileWriteRequest {
            files,
            reloads: vec![],
        };
        req.validate().expect("at the contract limit");
        assert_eq!(
            req.files.iter().map(|f| f.content.len()).sum::<usize>(),
            GUEST_FILES_TOTAL_MAX_LEN
        );
        let body = serde_json::to_vec(&req).expect("json");
        assert!(
            body.len() <= GuestdConfig::default().server.max_body_bytes,
            "{} bytes",
            body.len()
        );
        const { assert!(DEFAULT_MAX_BODY_BYTES < 72 * 1024 * 1024) };
    }

    #[test]
    fn defaults_and_overrides() {
        let c = GuestdConfig::from_toml("").expect("empty");
        assert_eq!(c, GuestdConfig::default());
        assert_eq!(
            c.paths.acl_snapshot(),
            PathBuf::from("/var/run/vopnsense/acl-tables.json")
        );
        assert_eq!(
            c.paths.probe_arm(),
            PathBuf::from("/var/run/vopnsense/probe-arm.json")
        );
        assert_eq!(
            c.paths.tables_dir(),
            PathBuf::from("/var/db/vopnsense/guestd/tables")
        );
        assert!(c.paths.enroll_state().ends_with("enroll-page.json"));
        assert!(c.paths.ndp_log().ends_with("ndp-events.ndjson"));
        assert!(c.paths.lease_log().ends_with("lease-events.ndjson"));
        assert!(c.paths.enroll_log().ends_with("enroll-downloads.ndjson"));
        assert_eq!(
            c.paths.admission_state(),
            PathBuf::from("/var/db/vopnsense/guestd/cache-admission.json")
        );
        assert_eq!(c.paths.files_root, PathBuf::from("/"));
        assert_eq!(
            c.paths
                .guest_file(vop_contracts::guest::GuestFileTarget::SquidCacheInclude),
            PathBuf::from("/usr/local/etc/squid/vop_cache.conf")
        );
        assert_eq!(
            c.paths.payload_suricata_conf,
            c.paths
                .guest_file(vop_contracts::guest::GuestFileTarget::PayloadSuricataYaml)
        );
        let c = GuestdConfig::from_toml(
            r#"
bundle_version = "1.2.3"
[server]
listen = "10.255.255.2:9443"
ca_file = "/x/ca.pem"
cert_file = "/x/s.pem"
key_file = "/x/s.key"
max_body_bytes = 4096
[paths]
config_xml = "/tmp/c.xml"
backup_dir = "/tmp/b"
backup_keep = 5
actions_dir = "/a"
state_dir = "/s"
run_dir = "/r"
log_dir = "/l"
enroll_www = "/w"
icapd_control = "/r/c.sock"
squid_cache_dir = "/c"
payload_suricata_conf = "/p.yaml"
files_root = "/stage"
[logs]
eve_network = "/1"
eve_payload = "/2"
filterlog = "/3"
squid_access = "/4"
squid_store = "/5"
squid_cache = "/6"
icapd_events = "/7"
clamd = "/8"
[squid]
host = "::1"
port = 3129
[dhcp]
backend = "kea"
wan_interface = "vtnet0"
dnsmasq_leases = "/d"
isc_leases = "/i"
isc_leases6 = "/i6"
kea_leases4 = "/k4"
kea_leases6 = "/k6"
dhclient_dir = "/dc"
dhcp6c_duid = "/duid"
[health]
interfaces = ["vtnet0", "vtnet1_vlan20"]
mounts = ["/"]
[stream]
poll_ms = 100
heartbeat_secs = 5
watch_secs = 2
[icapd]
control_timeout_secs = 20
limits_probe_timeout_secs = 3600
[ids]
rules_dir = "/r"
version_file = "/r/v.txt"
source_dir = "/src"
offline_dir = "/off"
load_log = "/log"
[clamav]
db_dir = "/av"
[trust]
squid_ca_files = ["/s/ca.pem", "/s/ca.key"]
[[network]]
name = "LAN"
interface = "lan"
subnets = ["192.168.1.0/24", "fd00:1::/64"]
[[network]]
name = "IOT"
interface = "opt1"
"#,
        )
        .expect("full");
        assert_eq!(c.bundle_version, "1.2.3");
        assert_eq!(c.server.listen.port(), 9443);
        assert_eq!(c.server.max_body_bytes, 4096);
        assert_eq!(c.paths.backup_keep, 5);
        assert_eq!(
            c.paths
                .guest_file(vop_contracts::guest::GuestFileTarget::ProbeKey),
            PathBuf::from("/stage/usr/local/vopnsense/etc/probe.key")
        );
        assert_eq!(c.dhcp.backend, DhcpBackend::Kea);
        assert_eq!(c.squid.port, 3129);
        assert_eq!(c.health.interfaces.len(), 2);
        assert_eq!(c.stream.watch_secs, 2);
        assert_eq!(
            c.icapd,
            IcapdClientConfig {
                control_timeout_secs: 20,
                limits_probe_timeout_secs: 3600
            }
        );
        assert_eq!(
            c.ids,
            IdsConfig {
                rules_dir: "/r".into(),
                version_file: "/r/v.txt".into(),
                source_dir: "/src".into(),
                offline_dir: "/off".into(),
                load_log: "/log".into(),
            }
        );
        assert_eq!(c.clamav.db_dir, PathBuf::from("/av"));
        assert_eq!(
            c.trust.squid_ca_files,
            vec![PathBuf::from("/s/ca.pem"), PathBuf::from("/s/ca.key")]
        );
        assert_eq!(c.networks.len(), 2);
        assert_eq!(c.network_of("192.168.1.7".parse().expect("ip")), "LAN");
        assert_eq!(c.network_of("10.9.9.9".parse().expect("ip")), "unknown");
        assert_eq!(c.network_of_interface("opt1"), "IOT");
        assert_eq!(c.network_of_interface("opt9"), "opt9");
        for b in [DhcpBackend::Isc, DhcpBackend::Kea, DhcpBackend::Dnsmasq] {
            assert!(!b.process().is_empty() && !b.configctl_service().is_empty());
        }
    }

    /// The log defaults must be the paths the producers write; guestd has
    /// no dependency on those crates, so the test checks their sources.
    #[test]
    fn log_defaults_match_producers() {
        let c = GuestdConfig::default();
        assert_eq!(
            c.logs.squid_access,
            PathBuf::from("/var/log/squid/vop_access.log")
        );
        assert_eq!(
            c.logs.icapd_events,
            PathBuf::from("/var/log/vopnsense/icapd.events")
        );
        assert_eq!(
            c.logs.eve_payload,
            PathBuf::from("/var/log/vopnsense/payload-suricata/eve.json")
        );
        assert_eq!(
            c.paths.icapd_control,
            PathBuf::from("/var/run/vopnsense/icapd-control.sock")
        );
        assert_eq!(
            c.paths.probe_arm(),
            PathBuf::from("/var/run/vopnsense/probe-arm.json")
        );
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../..");
        // vop-icapd takes the same paths from the shared constants.
        assert_eq!(
            c.logs.icapd_events,
            PathBuf::from(vop_contracts::names::ICAPD_EVENTS_PATH)
        );
        assert_eq!(
            c.paths.icapd_control,
            PathBuf::from(vop_contracts::names::ICAPD_CONTROL_SOCKET)
        );
        assert_eq!(
            c.paths.probe_arm(),
            PathBuf::from(vop_contracts::names::PROBE_ARM_STATE_PATH)
        );
        assert_eq!(DEFAULT_CONFIG_PATH, "/usr/local/vopnsense/etc/guestd.toml");
        let producers: [(&str, &[&str]); 3] = [
            ("services/proxy/src/squid_conf.rs", &[DEFAULT_SQUID_ACCESS]),
            (
                "services/filtering/src/payload_suricata.rs",
                &[DEFAULT_EVE_PAYLOAD],
            ),
            ("services/malware/src/clamd_conf.rs", &[DEFAULT_CLAMD_LOG]),
        ];
        for (file, needles) in producers {
            // Absent in a sandbox that only ships this crate: nothing to compare.
            let Ok(src) = std::fs::read_to_string(root.join(file)) else {
                continue;
            };
            for n in needles {
                assert!(
                    src.contains(&format!("\"{n}\"")),
                    "{file} no longer writes {n}"
                );
            }
        }
    }

    #[test]
    fn rejects_invalid() {
        for bad in [
            "[server]\nlisten = \"0.0.0.0:8443\"",
            "[server]\nlisten = \"nope\"",
            "[server]\nca_file = \"relative\"",
            "[server]\nca_file = 5",
            "[server]\nmax_body_bytes = 1",
            "[server]\nbogus = 1",
            "[dhcp]\nbackend = \"x\"",
            "[dhcp]\nwan_interface = \"a b\"",
            "[health]\ninterfaces = [\"a;b\"]",
            "[health]\nmounts = [\"rel\"]",
            "[health]\nmounts = [1]",
            "[health]\nmounts = \"/\"",
            "[icapd]\nlimits_probe_timeout_secs = 1",
            "[icapd]\nbogus = 1",
            "[ids]\nrules_dir = \"rel\"",
            "[clamav]\nbogus = 1",
            "[trust]\nsquid_ca_files = [\"rel\"]",
            "[trust]\nsquid_ca_files = [\"/a/../b\"]",
            "[trust]\nsquid_ca_files = \"/x\"",
            "[nope]\nx = 1",
            "[[other]]\nx = 1",
            "[[network]]\nname = \"x\"",
            "[[network]]\nname = \"x\"\ninterface = \"lan\"\nsubnets = [\"bad\"]",
            "x = = 1",
        ] {
            assert!(GuestdConfig::from_toml(bad).is_err(), "{bad}");
        }
        let dir = tempfile::tempdir().expect("tmp");
        let p = dir.path().join("g.toml");
        assert!(matches!(
            GuestdConfig::load(&p),
            Err(ConfigError::Read { .. })
        ));
        std::fs::write(&p, "[a b]").expect("w");
        let e = GuestdConfig::load(&p).expect_err("syntax");
        assert!(e.to_string().contains("g.toml"), "{e}");
        std::fs::write(&p, "[squid]\nport = 3129").expect("w");
        assert_eq!(GuestdConfig::load(&p).expect("ok").squid.port, 3129);
    }
}
