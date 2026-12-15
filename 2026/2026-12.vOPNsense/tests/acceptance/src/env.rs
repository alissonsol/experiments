//! Requirements: QUAL-001, QUAL-002, QUAL-003, QUAL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4273b5cd-2ab1-4fa9-9df4-d5b39c2517aa
//!
//! The qualification environment file (`qual-env.toml`, design 24.2): the
//! appliance host and its controller API socket, WAN-side `vop-origin`
//! servers, the WAN-side DHCP/DHCPv6-PD/PPPoE/static server, LAN clients
//! (SSH or WinRM descriptors, recorded versions), the switch VLAN layout,
//! lab actions (fixed argv per endpoint) and the authorization flag.
//! Parsing is strict (unknown keys are rejected) and validation collects
//! every problem before anything is contacted.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// Schema identifier the file must declare.
pub const ENV_SCHEMA: &str = "vop-qual/env/v1";

/// Reserved endpoint name of the appliance host.
pub const APPLIANCE_ENDPOINT: &str = "appliance";
/// Reserved endpoint name of the WAN-side server.
pub const WAN_SERVER_ENDPOINT: &str = "wan-server";

/// Errors loading the environment file.
#[derive(Debug, thiserror::Error)]
pub enum EnvError {
    /// The file could not be read.
    #[error("cannot read environment file {path}: {source}")]
    Read {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// TOML syntax or schema error.
    #[error("environment file is not valid TOML for {ENV_SCHEMA}: {0}")]
    Parse(String),
    /// Semantic validation failed.
    #[error("environment file is invalid:\n  - {}", .0.join("\n  - "))]
    Invalid(Vec<String>),
}

/// The whole environment file.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QualEnv {
    /// Must equal [`ENV_SCHEMA`].
    pub schema: String,
    /// Authorization statement.
    pub authorization: Authorization,
    /// The appliance under test.
    pub appliance: Appliance,
    /// WAN-side origin servers (`vop-origin`).
    #[serde(default, rename = "origin")]
    pub origins: Vec<Origin>,
    /// WAN-side server (DHCP/DHCPv6-PD/PPPoE/static upstream, traffic peer).
    #[serde(default)]
    pub wan_server: Option<WanServer>,
    /// LAN clients.
    #[serde(default, rename = "client")]
    pub clients: Vec<Client>,
    /// Switch VLAN layout.
    #[serde(default)]
    pub switch: Option<Switch>,
    /// External tools.
    #[serde(default)]
    pub tools: Tools,
    /// Lab actions referenced by remote steps.
    #[serde(default, rename = "action")]
    pub actions: Vec<Action>,
    /// Default evidence directory (overridden by `--evidence-dir`).
    #[serde(default)]
    pub evidence_dir: Option<PathBuf>,
}

/// Authorization flag and statement.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Authorization {
    /// The environment is a controlled, authorized qualification environment.
    pub authorized_test_environment: bool,
    /// Who authorized it.
    #[serde(default)]
    pub approved_by: Option<String>,
    /// Scope statement (lab, isolation, date).
    #[serde(default)]
    pub statement: Option<String>,
}

/// SSH access descriptor (key-based, batch mode only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SshAccess {
    /// Host name or address.
    pub host: String,
    /// Remote user.
    pub user: String,
    /// Port.
    #[serde(default = "default_ssh_port")]
    pub port: u16,
    /// Private key file (absolute path).
    #[serde(default)]
    pub identity_file: Option<PathBuf>,
    /// Known-hosts file (absolute path); host keys are always checked.
    #[serde(default)]
    pub known_hosts: Option<PathBuf>,
}

fn default_ssh_port() -> u16 {
    22
}

/// The appliance host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Appliance {
    /// Display name.
    pub name: String,
    /// Controller API socket: an absolute path (possibly an SSH-forwarded
    /// socket) or `@name` for an abstract socket.
    #[serde(default = "default_api_socket")]
    pub api_socket: String,
    /// Runtime root on the appliance (default evidence location).
    #[serde(default)]
    pub runtime_root: Option<PathBuf>,
    /// SSH access; when absent, appliance actions run locally.
    #[serde(default)]
    pub ssh: Option<SshAccess>,
}

fn default_api_socket() -> String {
    vop_contracts::api::API_SOCKET.to_owned()
}

/// Address family coverage of an origin.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Family {
    /// IPv4 only.
    Ipv4,
    /// IPv6 only.
    Ipv6,
    /// Both.
    Dual,
}

/// A `vop-origin` server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Origin {
    /// Name.
    pub name: String,
    /// Public HTTP listener base URL as seen by the harness.
    pub base_url: String,
    /// Public HTTPS listener base URL (used by client actions).
    #[serde(default)]
    pub https_base_url: Option<String>,
    /// Administrative listener base URL (log, stats).
    pub admin_url: String,
    /// Name of the process environment variable holding the admin token
    /// (the token itself never appears in the file or in evidence).
    #[serde(default)]
    pub admin_token_env: Option<String>,
    /// Address families served.
    pub family: Family,
}

/// WAN-side server capabilities.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WanServer {
    /// Display name.
    pub name: String,
    /// SSH access.
    pub ssh: SshAccess,
    /// Provides DHCPv4.
    #[serde(default)]
    pub dhcp4: bool,
    /// Provides DHCPv6 prefix delegation.
    #[serde(default)]
    pub dhcp6_pd: bool,
    /// Provides PPPoE.
    #[serde(default)]
    pub pppoe: bool,
    /// Supports static IPv4.
    #[serde(default)]
    pub static4: bool,
    /// Supports static IPv6.
    #[serde(default)]
    pub static6: bool,
    /// WAN VLAN tag offered, if any.
    #[serde(default)]
    pub vlan_tag: Option<u16>,
}

/// Client operating system.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientOs {
    /// Ubuntu.
    Ubuntu,
    /// Windows.
    Windows,
    /// macOS.
    Macos,
    /// Any other (e.g. an Apple TV-equivalent fixture).
    Other,
}

/// Remote-execution transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    /// OpenSSH (all OSes, including Windows OpenSSH).
    Ssh,
    /// WinRM (declared for inventory; actions are not executed over it).
    Winrm,
}

/// Role of a LAN client.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClientRole {
    /// Enrolled (or to be enrolled) for inspection.
    Enrolled,
    /// Unenrolled, direct-routed.
    Direct,
    /// Certificate-incompatible, direct-routed.
    Incompatible,
}

/// A LAN client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Client {
    /// Unique endpoint name.
    pub name: String,
    /// OS.
    pub os: ClientOs,
    /// Role.
    pub role: ClientRole,
    /// Transport.
    pub transport: Transport,
    /// Access (host, user, key).
    pub access: SshAccess,
    /// VLAN the client sits on (must exist in the switch layout).
    #[serde(default)]
    pub vlan: Option<u16>,
    /// Recorded client software versions (QUAL-002).
    #[serde(default)]
    pub versions: BTreeMap<String, String>,
}

/// Switch layout.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Switch {
    /// Description (model, firmware).
    pub description: String,
    /// VLANs.
    #[serde(default, rename = "vlan")]
    pub vlans: Vec<SwitchVlan>,
}

/// A VLAN on the switch.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SwitchVlan {
    /// VLAN id.
    pub id: u16,
    /// Name.
    pub name: String,
    /// Ports.
    #[serde(default)]
    pub ports: Vec<String>,
    /// Tagged towards the appliance LAN NIC.
    #[serde(default)]
    pub tagged: bool,
}

/// External tool locations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tools {
    /// `ssh` binary.
    #[serde(default = "default_ssh")]
    pub ssh: PathBuf,
    /// `vop-loadgen` binary.
    #[serde(default = "default_loadgen")]
    pub loadgen: PathBuf,
    /// Evidence root of the performance trials (`--evidence-root`).
    #[serde(default)]
    pub loadgen_evidence_root: Option<PathBuf>,
    /// Run id of the performance trials (`--run-id`).
    #[serde(default)]
    pub loadgen_run_id: Option<String>,
    /// Soak mix file.
    #[serde(default)]
    pub soak_mix: Option<PathBuf>,
}

impl Default for Tools {
    fn default() -> Self {
        Tools {
            ssh: default_ssh(),
            loadgen: default_loadgen(),
            loadgen_evidence_root: None,
            loadgen_run_id: None,
            soak_mix: None,
        }
    }
}

fn default_ssh() -> PathBuf {
    PathBuf::from("ssh")
}

fn default_loadgen() -> PathBuf {
    PathBuf::from("vop-loadgen")
}

/// A lab action: fixed argv run on one endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    /// Action id referenced by a remote step (e.g. `at28.reboot-host`).
    pub id: String,
    /// Endpoint name: `appliance`, `wan-server` or a client name.
    pub endpoint: String,
    /// Fixed argv.
    pub argv: Vec<String>,
    /// Timeout.
    #[serde(default = "default_action_timeout")]
    pub timeout_secs: u64,
}

fn default_action_timeout() -> u64 {
    900
}

impl QualEnv {
    /// Reads, parses and validates a file.
    pub fn load(path: &Path) -> Result<QualEnv, EnvError> {
        let text = std::fs::read_to_string(path).map_err(|source| EnvError::Read {
            path: path.to_path_buf(),
            source,
        })?;
        QualEnv::parse(&text)
    }

    /// Parses and validates TOML text.
    pub fn parse(text: &str) -> Result<QualEnv, EnvError> {
        let env: QualEnv = toml::from_str(text).map_err(|e| EnvError::Parse(e.to_string()))?;
        let problems = env.validate();
        if problems.is_empty() {
            Ok(env)
        } else {
            Err(EnvError::Invalid(problems))
        }
    }

    /// True when the file itself declares an authorized environment with an
    /// approver and a statement.
    pub fn declares_authorization(&self) -> bool {
        self.authorization.authorized_test_environment
            && non_blank(self.authorization.approved_by.as_deref())
            && non_blank(self.authorization.statement.as_deref())
    }

    /// Looks up an action.
    pub fn action(&self, id: &str) -> Option<&Action> {
        self.actions.iter().find(|a| a.id == id)
    }

    /// Looks up a client by name.
    pub fn client(&self, name: &str) -> Option<&Client> {
        self.clients.iter().find(|c| c.name == name)
    }

    /// Every problem in the file (empty when valid).
    pub fn validate(&self) -> Vec<String> {
        let mut p = Vec::new();
        if self.schema != ENV_SCHEMA {
            p.push(format!(
                "schema must be \"{ENV_SCHEMA}\", found \"{}\"",
                self.schema
            ));
        }
        if self.authorization.authorized_test_environment {
            if !non_blank(self.authorization.approved_by.as_deref()) {
                p.push(
                    "authorization.approved_by is required when authorized_test_environment = true"
                        .into(),
                );
            }
            if !non_blank(self.authorization.statement.as_deref()) {
                p.push(
                    "authorization.statement is required when authorized_test_environment = true"
                        .into(),
                );
            }
        }
        if self.appliance.name.trim().is_empty() {
            p.push("appliance.name must not be empty".into());
        }
        let sock = &self.appliance.api_socket;
        let abstract_ok = sock.len() > 1 && sock.starts_with('@') && !sock.contains('\0');
        if !(abstract_ok || Path::new(sock).is_absolute()) {
            p.push(format!(
                "appliance.api_socket must be an absolute path or @abstract name, found {sock:?}"
            ));
        }
        if let Some(root) = &self.appliance.runtime_root
            && !root.is_absolute()
        {
            p.push("appliance.runtime_root must be absolute".into());
        }
        if let Some(ssh) = &self.appliance.ssh {
            check_ssh("appliance.ssh", ssh, &mut p);
        }
        let mut origin_names = BTreeSet::new();
        for (i, o) in self.origins.iter().enumerate() {
            let ctx = format!("origin[{i}]");
            if !is_name(&o.name) {
                p.push(format!(
                    "{ctx}.name {:?} must match [a-z0-9][a-z0-9_.-]*",
                    o.name
                ));
            }
            if !origin_names.insert(o.name.as_str()) {
                p.push(format!("{ctx}.name {:?} is duplicated", o.name));
            }
            check_url(
                &format!("{ctx}.base_url"),
                &o.base_url,
                &["http", "https"],
                &mut p,
            );
            check_url(
                &format!("{ctx}.admin_url"),
                &o.admin_url,
                &["http", "https"],
                &mut p,
            );
            if let Some(u) = &o.https_base_url {
                check_url(&format!("{ctx}.https_base_url"), u, &["https"], &mut p);
            }
            if let Some(v) = &o.admin_token_env
                && !is_env_var_name(v)
            {
                p.push(format!(
                    "{ctx}.admin_token_env {v:?} is not a valid variable name"
                ));
            }
        }
        if let Some(w) = &self.wan_server {
            check_ssh("wan_server.ssh", &w.ssh, &mut p);
            if let Some(tag) = w.vlan_tag
                && !(1..=4094).contains(&tag)
            {
                p.push(format!("wan_server.vlan_tag {tag} must be within 1..=4094"));
            }
        }
        let mut vlan_ids = BTreeSet::new();
        if let Some(sw) = &self.switch {
            if sw.description.trim().is_empty() {
                p.push("switch.description must not be empty".into());
            }
            for v in &sw.vlans {
                if !(1..=4094).contains(&v.id) {
                    p.push(format!("switch.vlan id {} must be within 1..=4094", v.id));
                }
                if !vlan_ids.insert(v.id) {
                    p.push(format!("switch.vlan id {} is duplicated", v.id));
                }
            }
        }
        let mut endpoints: BTreeSet<&str> = [APPLIANCE_ENDPOINT].into_iter().collect();
        if self.wan_server.is_some() {
            endpoints.insert(WAN_SERVER_ENDPOINT);
        }
        for (i, c) in self.clients.iter().enumerate() {
            let ctx = format!("client[{i}]");
            if !is_name(&c.name) {
                p.push(format!(
                    "{ctx}.name {:?} must match [a-z0-9][a-z0-9_.-]*",
                    c.name
                ));
            }
            if c.name == APPLIANCE_ENDPOINT || c.name == WAN_SERVER_ENDPOINT {
                p.push(format!("{ctx}.name {:?} is reserved", c.name));
            } else if !endpoints.insert(c.name.as_str()) {
                p.push(format!("{ctx}.name {:?} is duplicated", c.name));
            }
            check_ssh(&format!("{ctx}.access"), &c.access, &mut p);
            if let Some(v) = c.vlan {
                if self.switch.is_none() {
                    p.push(format!(
                        "{ctx}.vlan {v} given but no [switch] layout is declared"
                    ));
                } else if !vlan_ids.contains(&v) {
                    p.push(format!("{ctx}.vlan {v} is not in the switch layout"));
                }
            }
        }
        let mut action_ids = BTreeSet::new();
        for (i, a) in self.actions.iter().enumerate() {
            let ctx = format!("action[{i}]");
            if !is_action_id(&a.id) {
                p.push(format!(
                    "{ctx}.id {:?} must look like `at28.reboot-host`",
                    a.id
                ));
            }
            if !action_ids.insert(a.id.as_str()) {
                p.push(format!("{ctx}.id {:?} is duplicated", a.id));
            }
            if !endpoints.contains(a.endpoint.as_str()) {
                p.push(format!(
                    "{ctx}.endpoint {:?} is not a declared endpoint",
                    a.endpoint
                ));
            }
            if a.argv.is_empty() || a.argv[0].is_empty() {
                p.push(format!("{ctx}.argv must not be empty"));
            }
            if a.argv.iter().any(|s| s.contains('\0')) {
                p.push(format!("{ctx}.argv must not contain NUL bytes"));
            }
            if !(1..=172_800).contains(&a.timeout_secs) {
                p.push(format!("{ctx}.timeout_secs must be within 1..=172800"));
            }
        }
        if let Some(id) = &self.tools.loadgen_run_id
            && !is_name(id)
        {
            p.push(format!(
                "tools.loadgen_run_id {id:?} must match [a-z0-9][a-z0-9_.-]*"
            ));
        }
        p
    }
}

fn non_blank(v: Option<&str>) -> bool {
    v.is_some_and(|s| !s.trim().is_empty())
}

fn is_name(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_lowercase() || c.is_ascii_digit())
        && chars
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '.' | '-'))
        && s.len() <= 64
}

fn is_action_id(s: &str) -> bool {
    match s.split_once('.') {
        Some((prefix, rest)) => {
            (prefix.starts_with("at") || prefix.starts_with("fg") || prefix == "soak")
                && prefix.chars().all(|c| c.is_ascii_alphanumeric())
                && is_name(rest)
        }
        None => false,
    }
}

fn is_env_var_name(s: &str) -> bool {
    let mut chars = s.chars();
    matches!(chars.next(), Some(c) if c.is_ascii_uppercase() || c == '_')
        && chars.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_')
}

fn check_url(ctx: &str, value: &str, schemes: &[&str], p: &mut Vec<String>) {
    match reqwest::Url::parse(value) {
        Ok(u) if schemes.contains(&u.scheme()) && u.host_str().is_some() => {}
        Ok(u) => p.push(format!(
            "{ctx} {value:?}: scheme {:?} not allowed or host missing",
            u.scheme()
        )),
        Err(e) => p.push(format!("{ctx} {value:?} is not a URL: {e}")),
    }
}

fn check_ssh(ctx: &str, ssh: &SshAccess, p: &mut Vec<String>) {
    let host_ok = !ssh.host.is_empty()
        && !ssh.host.starts_with('-')
        && ssh
            .host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']' | '%'));
    if !host_ok {
        p.push(format!(
            "{ctx}.host {:?} is not a valid host name or address",
            ssh.host
        ));
    }
    let user_ok = !ssh.user.is_empty()
        && !ssh.user.starts_with('-')
        && ssh
            .user
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-'));
    if !user_ok {
        p.push(format!(
            "{ctx}.user {:?} is not a valid user name",
            ssh.user
        ));
    }
    if ssh.port == 0 {
        p.push(format!("{ctx}.port must be within 1..=65535"));
    }
    for (k, v) in [
        ("identity_file", &ssh.identity_file),
        ("known_hosts", &ssh.known_hosts),
    ] {
        if let Some(path) = v
            && !path.is_absolute()
        {
            p.push(format!("{ctx}.{k} must be an absolute path"));
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const VALID: &str = r#"
schema = "vop-qual/env/v1"
evidence_dir = "/srv/evidence"

[authorization]
authorized_test_environment = true
approved_by = "lab operator"
statement = "Isolated qualification lab 3"

[appliance]
name = "appliance-01"
api_socket = "/run/vopnsense/api.sock"
runtime_root = "/srv/vopnsense"

[[origin]]
name = "origin-a"
base_url = "http://198.51.100.10:8080"
https_base_url = "https://origin.test:8443"
admin_url = "http://198.51.100.10:9090"
admin_token_env = "VOP_ORIGIN_ADMIN_TOKEN"
family = "dual"

[wan_server]
name = "wan-1"
dhcp4 = true
dhcp6_pd = true
pppoe = true
static4 = true
static6 = true
vlan_tag = 7
[wan_server.ssh]
host = "198.51.100.2"
user = "qual"
identity_file = "/home/qual/.ssh/id_ed25519"
known_hosts = "/home/qual/.ssh/known_hosts"

[[client]]
name = "ubuntu-1"
os = "ubuntu"
role = "enrolled"
transport = "ssh"
vlan = 10
access = { host = "192.0.2.50", user = "qual" }
versions = { firefox = "150.0", pwsh = "7.6.0" }

[[client]]
name = "win-1"
os = "windows"
role = "direct"
transport = "winrm"
vlan = 20
access = { host = "192.0.2.60", user = "qual" }

[switch]
description = "lab switch"
[[switch.vlan]]
id = 10
name = "lan-a"
ports = ["1", "2"]
tagged = true
[[switch.vlan]]
id = 20
name = "lan-b"
tagged = true

[tools]
ssh = "/usr/bin/ssh"
loadgen = "/opt/vop/bin/vop-loadgen"
loadgen_evidence_root = "/srv/perf"
loadgen_run_id = "perf-1"

[[action]]
id = "at28.reboot-host"
endpoint = "appliance"
argv = ["sudo", "-n", "systemctl", "reboot"]
timeout_secs = 60

[[action]]
id = "at09.connectivity"
endpoint = "ubuntu-1"
argv = ["/opt/qual/at09-connectivity.sh", "it's"]
"#;

    #[test]
    fn valid_file_parses() {
        let env = QualEnv::parse(VALID).unwrap();
        assert!(env.declares_authorization());
        assert_eq!(env.appliance.ssh, None);
        assert_eq!(env.origins.len(), 1);
        assert_eq!(env.clients.len(), 2);
        assert_eq!(env.action("at28.reboot-host").unwrap().timeout_secs, 60);
        assert_eq!(env.action("at09.connectivity").unwrap().timeout_secs, 900);
        assert!(env.action("nope").is_none());
        assert_eq!(env.client("win-1").unwrap().transport, Transport::Winrm);
        assert!(env.client("x").is_none());
        assert_eq!(env.wan_server.as_ref().unwrap().ssh.port, 22);
    }

    #[test]
    fn minimal_file_defaults() {
        let env = QualEnv::parse(
            "schema = \"vop-qual/env/v1\"\n[authorization]\nauthorized_test_environment = false\n[appliance]\nname = \"a\"\n",
        )
        .unwrap();
        assert!(!env.declares_authorization());
        assert_eq!(env.appliance.api_socket, "/run/vopnsense/api.sock");
        assert_eq!(env.tools, Tools::default());
        assert_eq!(env.tools.ssh, PathBuf::from("ssh"));
    }

    #[test]
    fn unknown_keys_and_bad_toml_rejected() {
        let e = QualEnv::parse("schema = \"vop-qual/env/v1\"\nbogus = 1\n").unwrap_err();
        assert!(matches!(e, EnvError::Parse(_)), "{e}");
        assert!(QualEnv::parse("not toml = = 1").is_err());
    }

    #[test]
    fn load_reads_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("env.toml");
        std::fs::write(&path, VALID).unwrap();
        assert!(QualEnv::load(&path).is_ok());
        let missing = QualEnv::load(&dir.path().join("missing.toml")).unwrap_err();
        assert!(matches!(missing, EnvError::Read { .. }));
        assert!(missing.to_string().contains("missing.toml"));
    }

    fn problems(text: &str) -> Vec<String> {
        match QualEnv::parse(text) {
            Err(EnvError::Invalid(p)) => p,
            other => panic!("expected Invalid, got {other:?}"),
        }
    }

    #[test]
    fn semantic_errors_are_all_reported() {
        let bad = VALID
            .replace("vop-qual/env/v1", "v0")
            .replace("approved_by = \"lab operator\"", "approved_by = \" \"")
            .replace("statement = \"Isolated qualification lab 3\"", "")
            .replace("name = \"appliance-01\"", "name = \"\"")
            .replace(
                "api_socket = \"/run/vopnsense/api.sock\"",
                "api_socket = \"relative.sock\"",
            )
            .replace(
                "runtime_root = \"/srv/vopnsense\"",
                "runtime_root = \"rel\"",
            )
            .replace("name = \"origin-a\"", "name = \"Origin A\"")
            .replace(
                "base_url = \"http://198.51.100.10:8080\"",
                "base_url = \"ftp://x\"",
            )
            .replace(
                "https_base_url = \"https://origin.test:8443\"",
                "https_base_url = \"not a url\"",
            )
            .replace(
                "admin_token_env = \"VOP_ORIGIN_ADMIN_TOKEN\"",
                "admin_token_env = \"bad-name\"",
            )
            .replace("vlan_tag = 7", "vlan_tag = 5000")
            .replace("host = \"198.51.100.2\"", "host = \"-oProxyCommand=x\"")
            .replace(
                "user = \"qual\"\nidentity_file",
                "user = \"bad user\"\nport = 0\nidentity_file",
            )
            .replace("\"/home/qual/.ssh/id_ed25519\"", "\"id_ed25519\"")
            .replace("vlan = 20", "vlan = 30")
            .replace("name = \"win-1\"", "name = \"ubuntu-1\"")
            .replace("id = 20\n", "id = 10\n")
            .replace("loadgen_run_id = \"perf-1\"", "loadgen_run_id = \"Perf 1\"")
            .replace("id = \"at28.reboot-host\"", "id = \"reboot\"")
            .replace("endpoint = \"appliance\"", "endpoint = \"nowhere\"")
            .replace(
                "argv = [\"sudo\", \"-n\", \"systemctl\", \"reboot\"]",
                "argv = []",
            )
            .replace("timeout_secs = 60", "timeout_secs = 0");
        let p = problems(&bad);
        let joined = p.join("\n");
        for needle in [
            "schema must be",
            "approved_by is required",
            "statement is required",
            "appliance.name",
            "api_socket",
            "runtime_root",
            "origin[0].name",
            "origin[0].base_url",
            "https_base_url",
            "admin_token_env",
            "vlan_tag",
            "wan_server.ssh.host",
            "wan_server.ssh.user",
            "wan_server.ssh.port",
            "identity_file must be an absolute",
            "client[1].name \"ubuntu-1\" is duplicated",
            "client[1].vlan 30",
            "switch.vlan id 10 is duplicated",
            "loadgen_run_id",
            "action[0].id",
            "action[0].endpoint",
            "action[0].argv must not be empty",
            "timeout_secs",
        ] {
            assert!(joined.contains(needle), "missing {needle:?} in:\n{joined}");
        }
        let err = EnvError::Invalid(p).to_string();
        assert!(err.contains("  - "));
    }

    #[test]
    fn more_semantic_errors() {
        let base = "schema = \"vop-qual/env/v1\"\n[authorization]\nauthorized_test_environment = false\n[appliance]\nname = \"a\"\n";
        let p = problems(&format!(
            "{base}[[client]]\nname = \"appliance\"\nos = \"macos\"\nrole = \"incompatible\"\ntransport = \"ssh\"\nvlan = 5\naccess = {{ host = \"h\", user = \"u\", known_hosts = \"kh\" }}\n[[action]]\nid = \"soak.x\"\nendpoint = \"wan-server\"\nargv = [\"a\\u0000b\"]\n[[action]]\nid = \"soak.x\"\nendpoint = \"appliance\"\nargv = [\"\"]\n[[origin]]\nname = \"o\"\nbase_url = \"http://h\"\nadmin_url = \"http://h\"\nfamily = \"ipv4\"\n[[origin]]\nname = \"o\"\nbase_url = \"http://h\"\nadmin_url = \"mailto:x@y\"\nfamily = \"ipv6\"\n"
        ));
        let joined = p.join("\n");
        for needle in [
            "client[0].name \"appliance\" is reserved",
            "no [switch] layout",
            "known_hosts must be an absolute",
            "endpoint \"wan-server\" is not a declared endpoint",
            "NUL",
            "action[1].id \"soak.x\" is duplicated",
            "action[1].argv must not be empty",
            "origin[1].name \"o\" is duplicated",
            "origin[1].admin_url",
        ] {
            assert!(joined.contains(needle), "missing {needle:?} in:\n{joined}");
        }
        let p = problems(&format!(
            "{base}[switch]\ndescription = \" \"\n[[switch.vlan]]\nid = 0\nname = \"x\"\n"
        ));
        assert!(p.iter().any(|s| s.contains("switch.description")));
        assert!(p.iter().any(|s| s.contains("within 1..=4094")));
        let p = problems(&format!(
            "{base}[[action]]\nid = \"xx.y\"\nendpoint = \"appliance\"\nargv = [\"a\"]\n"
        ));
        assert_eq!(p.len(), 1);
        assert!(
            QualEnv::parse(&base.replace(
                "name = \"a\"",
                "name = \"a\"\napi_socket = \"@vopnsense-controller\""
            ))
            .is_ok()
        );
        assert!(
            QualEnv::parse(&base.replace("name = \"a\"", "name = \"a\"\napi_socket = \"@\""))
                .is_err()
        );
    }

    #[test]
    fn example_file_is_valid_and_not_authorized() {
        let env = QualEnv::load(Path::new(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/qual-env.example.toml"
        )))
        .unwrap();
        assert!(!env.declares_authorization());
        assert_eq!(env.clients.len(), 3);
        assert!(env.action("at28.reboot-host").is_some());
    }

    #[test]
    fn helpers() {
        assert!(is_action_id("at01.build"));
        assert!(is_action_id("fg07.x-y"));
        assert!(is_action_id("soak.routed"));
        assert!(!is_action_id("at01"));
        assert!(!is_action_id("zz.a"));
        assert!(!is_action_id("at-1.a"));
        assert!(is_env_var_name("_A1"));
        assert!(!is_env_var_name("1A"));
        assert!(!is_name(""));
        assert!(!is_name(&"a".repeat(65)));
    }
}
