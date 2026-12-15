//! Requirements: APP-002, PRE-002, UPD-002, VM-002, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42612f4e-72fe-4bab-93b5-62319616e660
//!
//! Allowlists enforced by the helper on top of the contract's syntactic
//! validation (`PrivOp::validate`):
//!
//! * [`WriteRoots`]: the directory roots under which the helper may create,
//!   replace or delete files; every write is checked lexically against
//!   them (absolute, no `.`/`..`, under a root).
//! * unit names: [`check_service_unit`] (operator `ServiceControl`, the
//!   contract allowlist), [`transient_unit`] (helper-created transient
//!   units `vopnsense-apt-*` and `vopnsense-fallback-*`),
//!   [`is_release_unit_file`] (unit files installed from a release).
//! * sysctls: [`check_sysctl`] (the contract allowlist).
//! * fallback profile inputs: interfaces ([`check_fallback_iface`]),
//!   networkd paths ([`check_fallback_networkd_rel`]: VLAN device files
//!   `90-vopnsense-fallback-*.{netdev,network}` and the bridge drop-ins
//!   `90-vopnsense-br-{wan,lan}.network.d/50-vopnsense-fallback.conf`) and
//!   dnsmasq options ([`DNSMASQ_ALLOWED_OPTIONS`]).
//! * commands: [`check_argv`] refuses forbidden programs and arguments
//!   (`do-release-upgrade`, forced VM stops or deletions) as a last line of
//!   defence before anything is executed.

use once_cell::sync::Lazy;
use regex::Regex;
use std::path::{Component, Path, PathBuf};
use vop_contracts::privileged::{validate_sysctl, validate_unit};

use crate::error::OpError;

static TRANSIENT_SUFFIX_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^[a-z0-9][a-z0-9-]{0,47}$").ok());
static FALLBACK_IFACE_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^br-(wan|lan)(\.[0-9]{1,4})?$").ok());
static FALLBACK_NETWORKD_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(r"^90-vopnsense-fallback-[a-z0-9][a-z0-9.-]{0,40}\.(network|netdev)$").ok()
});
static RELEASE_UNIT_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^vopnsense(d|-[a-z0-9][a-z0-9-]*)\.(service|socket|timer)$").ok());

fn re_match(re: &Lazy<Option<Regex>>, s: &str) -> bool {
    re.as_ref().is_some_and(|r| r.is_match(s))
}

/// Directory roots under which the helper may write.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WriteRoots(Vec<PathBuf>);

impl WriteRoots {
    /// Builds the set from absolute roots.
    pub fn new(roots: impl IntoIterator<Item = PathBuf>) -> Self {
        WriteRoots(roots.into_iter().collect())
    }

    /// Adds a root.
    pub fn push(&mut self, root: PathBuf) {
        self.0.push(root);
    }

    /// The roots.
    pub fn roots(&self) -> &[PathBuf] {
        &self.0
    }

    /// Checks that `path` is absolute, contains no `.`/`..` components and
    /// lies strictly under one of the roots (or is one of them).
    pub fn check(&self, path: &Path) -> Result<(), OpError> {
        if !path.is_absolute() {
            return Err(OpError::Refused(format!(
                "{} is not absolute",
                path.display()
            )));
        }
        if path
            .components()
            .any(|c| matches!(c, Component::ParentDir | Component::CurDir))
        {
            return Err(OpError::Refused(format!(
                "{} contains . or ..",
                path.display()
            )));
        }
        if self.0.iter().any(|r| path.starts_with(r)) {
            Ok(())
        } else {
            Err(OpError::Refused(format!(
                "{} is outside the allowed write roots",
                path.display()
            )))
        }
    }
}

/// Validates a unit for `ServiceControl` (contract allowlist:
/// `vopnsensed`, `vopnsense-*`, `libvirtd`, `systemd-networkd`).
pub fn check_service_unit(unit: &str) -> Result<(), OpError> {
    validate_unit(unit).map_err(|e| OpError::Refused(e.to_string()))
}

/// Validates a sysctl key/value against the contract allowlist.
pub fn check_sysctl(key: &str, value: &str) -> Result<(), OpError> {
    validate_sysctl(key, value).map_err(|e| OpError::Refused(e.to_string()))
}

/// Builds the name of a helper-created transient unit,
/// `vopnsense-<kind>-<suffix>`; `kind` is `apt` or `fallback`.
pub fn transient_unit(kind: &str, suffix: &str) -> Result<String, OpError> {
    if !matches!(kind, "apt" | "fallback") || !re_match(&TRANSIENT_SUFFIX_RE, suffix) {
        return Err(OpError::Invalid(format!(
            "invalid transient unit vopnsense-{kind}-{suffix}"
        )));
    }
    Ok(format!("vopnsense-{kind}-{suffix}"))
}

/// Derives a transient-unit suffix from a request identifier: lowercase
/// alphanumerics and `-`, at most 36 characters; falls back to a random
/// identifier when nothing usable remains.
pub fn unit_suffix_from_request(request_id: &str) -> String {
    let s: String = request_id
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
        .map(|c| c.to_ascii_lowercase())
        .take(36)
        .collect();
    let s = s.trim_matches('-').to_owned();
    if s.is_empty() {
        uuid::Uuid::new_v4().simple().to_string()
    } else {
        s
    }
}

/// True for unit file names a release may install
/// (`vopnsensed.service`, `vopnsense-*.{service,socket,timer}`).
pub fn is_release_unit_file(name: &str) -> bool {
    re_match(&RELEASE_UNIT_RE, name)
}

/// Interfaces the fallback may configure: `br-wan`, `br-lan` and VLAN
/// devices `br-lan.<vid>` / `br-wan.<vid>`.
pub fn check_fallback_iface(iface: &str) -> Result<(), OpError> {
    if re_match(&FALLBACK_IFACE_RE, iface) {
        Ok(())
    } else {
        Err(OpError::Invalid(format!(
            "fallback interface {iface:?} is not allowed"
        )))
    }
}

/// True for a VLAN device the fallback may create (`br-lan.<vid>`,
/// `br-wan.<vid>`).
pub fn is_fallback_vlan(iface: &str) -> bool {
    check_fallback_iface(iface).is_ok() && iface.contains('.')
}

/// Fallback VLAN device files are named `90-vopnsense-fallback-*.{network,netdev}`.
pub fn check_fallback_networkd_name(name: &str) -> Result<(), OpError> {
    if re_match(&FALLBACK_NETWORKD_RE, name) {
        Ok(())
    } else {
        Err(OpError::Invalid(format!(
            "fallback networkd file {name:?} is not allowed"
        )))
    }
}

/// Validates a fallback networkd path relative to the networkd directory:
/// a VLAN device file ([`check_fallback_networkd_name`]) or the fail-open
/// drop-in of one of the two bridge files.
pub fn check_fallback_networkd_rel(rel: &str) -> Result<(), OpError> {
    if let Some((dir, name)) = rel.split_once('/') {
        if crate::render::is_vopnsense_dropin_dir(dir)
            && name == crate::render::FALLBACK_DROPIN_NAME
        {
            return Ok(());
        }
        return Err(OpError::Invalid(format!(
            "fallback networkd file {rel:?} is not allowed"
        )));
    }
    check_fallback_networkd_name(rel)
}

/// dnsmasq options a fallback profile may use. Anything that runs programs
/// (`dhcp-script`, `dhcp-luascript`), includes other files (`conf-file`,
/// `conf-dir`, `addn-hosts`, `servers-file`), changes the user, or places
/// the lease or pid file is rejected; the helper adds its own
/// `dhcp-leasefile` and `pid-file`.
pub const DNSMASQ_ALLOWED_OPTIONS: [&str; 34] = [
    "interface",
    "except-interface",
    "no-dhcp-interface",
    "bind-interfaces",
    "bind-dynamic",
    "listen-address",
    "port",
    "no-resolv",
    "no-hosts",
    "no-poll",
    "server",
    "local",
    "domain",
    "expand-hosts",
    "domain-needed",
    "bogus-priv",
    "cache-size",
    "host-record",
    "dhcp-range",
    "dhcp-host",
    "dhcp-option",
    "dhcp-option-force",
    "dhcp-authoritative",
    "dhcp-rapid-commit",
    "dhcp-lease-max",
    "dhcp-client-update",
    "dhcp-fqdn",
    "enable-ra",
    "ra-param",
    "quiet-dhcp",
    "quiet-dhcp6",
    "quiet-ra",
    "log-dhcp",
    "dns-forward-max",
];

/// Upstream resolver lists `resolv-file=` may name: systemd-resolved's
/// upstream list (DHCP/static WAN) and the list pppd writes with
/// `usepeerdns` (PPPoE WAN). Both contain only `nameserver` lines.
pub const DNSMASQ_RESOLV_FILES: [&str; 2] =
    ["/run/systemd/resolve/resolv.conf", "/etc/ppp/resolv.conf"];

/// Validates a dnsmasq configuration text line by line against
/// [`DNSMASQ_ALLOWED_OPTIONS`] (plus `resolv-file=` with one of
/// [`DNSMASQ_RESOLV_FILES`]); returns the normalized text.
pub fn check_dnsmasq_conf(text: &str) -> Result<String, OpError> {
    let mut out = String::new();
    for (n, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.chars().any(char::is_control) {
            return Err(OpError::Invalid(format!(
                "dnsmasq.conf line {}: control characters",
                n + 1
            )));
        }
        let (key, value) = line
            .split_once('=')
            .map_or((line, ""), |(k, v)| (k.trim(), v.trim()));
        if key == "resolv-file" {
            if !DNSMASQ_RESOLV_FILES.contains(&value) {
                return Err(OpError::Invalid(format!(
                    "dnsmasq.conf line {}: resolv-file {value:?} is not allowed",
                    n + 1
                )));
            }
        } else if !DNSMASQ_ALLOWED_OPTIONS.contains(&key) {
            return Err(OpError::Invalid(format!(
                "dnsmasq.conf line {}: option {key:?} is not allowed",
                n + 1
            )));
        }
        out.push_str(line);
        out.push('\n');
    }
    if out.is_empty() {
        return Err(OpError::Invalid("dnsmasq.conf is empty".into()));
    }
    Ok(out)
}

/// Arguments that must never reach an executed command: release upgrades
/// (PRE-002) and destructive foreign-VM actions (VM-002).
const FORBIDDEN_ARGS: [&str; 9] = [
    "do-release-upgrade",
    "--force",
    "-f", // `lxc stop -f`
    "destroy",
    "undefine",
    "unregistervm",
    "poweroff",
    "delete",
    "purge",
];

/// Programs that must never be executed.
const FORBIDDEN_PROGRAMS: [&str; 2] = ["do-release-upgrade", "sh"];

/// Last-line check of an argv before execution. `allow` lists arguments
/// from [`FORBIDDEN_ARGS`] that the specific call legitimately uses (for
/// example `nft -f <file>` or `networkctl delete <bridge>`).
pub fn check_argv(program: &str, args: &[String], allow: &[&str]) -> Result<(), OpError> {
    let base = program.rsplit('/').next().unwrap_or(program);
    if FORBIDDEN_PROGRAMS.contains(&base) || !program.starts_with('/') {
        return Err(OpError::Refused(format!(
            "program {program} is not allowed"
        )));
    }
    for a in args {
        if a.contains("do-release-upgrade") {
            return Err(OpError::Refused(
                "release upgrades are never performed".into(),
            ));
        }
        if FORBIDDEN_ARGS.contains(&a.as_str()) && !allow.contains(&a.as_str()) {
            return Err(OpError::Refused(format!(
                "argument {a:?} is not allowed here"
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn write_roots() {
        let r = WriteRoots::new([
            PathBuf::from("/etc/systemd/network"),
            PathBuf::from("/var/lib/vopnsense"),
        ]);
        assert!(
            r.check(Path::new("/etc/systemd/network/90-vopnsense-x.network"))
                .is_ok()
        );
        assert!(r.check(Path::new("/var/lib/vopnsense")).is_ok());
        assert!(
            r.check(Path::new("/etc/systemd/network/../../shadow"))
                .is_err()
        );
        assert!(r.check(Path::new("/etc/systemd/networkd")).is_err());
        assert!(r.check(Path::new("relative")).is_err());
        assert!(r.check(Path::new("/etc/passwd")).is_err());
        let mut r2 = r.clone();
        r2.push(PathBuf::from("/opt/vopnsense"));
        assert_eq!(r2.roots().len(), 3);
    }

    #[test]
    fn units() {
        assert!(check_service_unit("vopnsensed").is_ok());
        assert!(check_service_unit("vopnsense-privileged.socket").is_ok());
        assert!(check_service_unit("ssh.service").is_err());
        assert_eq!(
            transient_unit("apt", "abc-1").ok().as_deref(),
            Some("vopnsense-apt-abc-1")
        );
        assert!(transient_unit("apt", "../x").is_err());
        assert!(transient_unit("other", "x").is_err());
        assert_eq!(unit_suffix_from_request("Req_42-ab"), "req42-ab");
        assert_eq!(unit_suffix_from_request("___").len(), 32);
        assert!(is_release_unit_file("vopnsensed.service"));
        assert!(is_release_unit_file("vopnsense-privileged.socket"));
        assert!(!is_release_unit_file("ssh.service"));
        assert!(!is_release_unit_file("vopnsense-x.conf"));
    }

    #[test]
    fn sysctl_and_fallback_names() {
        assert!(check_sysctl("net.ipv4.ip_forward", "1").is_ok());
        assert!(check_sysctl("kernel.modprobe", "1").is_err());
        assert!(check_fallback_iface("br-lan.20").is_ok());
        assert!(check_fallback_iface("eth0").is_err());
        assert!(check_fallback_networkd_name("90-vopnsense-fallback-br-lan.20.network").is_ok());
        assert!(check_fallback_networkd_name("90-vopnsense-fallback-x.link").is_err());
        assert!(
            check_fallback_networkd_rel("90-vopnsense-br-wan.network.d/50-vopnsense-fallback.conf")
                .is_ok()
        );
        assert!(check_fallback_networkd_rel("90-vopnsense-br-wan.network.d/other.conf").is_err());
        assert!(
            check_fallback_networkd_rel("10-netplan-x.network.d/50-vopnsense-fallback.conf")
                .is_err()
        );
        assert!(check_fallback_networkd_rel("90-vopnsense-fallback-br-lan.20.netdev").is_ok());
        assert!(is_fallback_vlan("br-lan.20"));
        assert!(!is_fallback_vlan("br-lan"));
        assert!(check_fallback_networkd_name("10-evil.network").is_err());
        assert!(check_fallback_networkd_name("90-vopnsense-fallback-../x.network").is_err());
    }

    #[test]
    fn dnsmasq_conf() {
        let ok = check_dnsmasq_conf(
            "# c\ninterface=br-lan\n\nbind-interfaces\ndhcp-range=10.0.0.10,10.0.0.200,12h\n",
        );
        assert_eq!(
            ok.ok().as_deref(),
            Some("interface=br-lan\nbind-interfaces\ndhcp-range=10.0.0.10,10.0.0.200,12h\n")
        );
        assert!(check_dnsmasq_conf("dhcp-script=/tmp/x").is_err());
        assert!(check_dnsmasq_conf("conf-dir=/etc").is_err());
        assert!(check_dnsmasq_conf("dhcp-leasefile=/etc/shadow").is_err());
        assert!(check_dnsmasq_conf("# only comments\n").is_err());
        assert!(check_dnsmasq_conf("interface=br-lan\u{7}").is_err());
        assert!(check_dnsmasq_conf("resolv-file=/etc/ppp/resolv.conf\n").is_ok());
        assert!(check_dnsmasq_conf("resolv-file = /run/systemd/resolve/resolv.conf\n").is_ok());
        assert!(check_dnsmasq_conf("resolv-file=/etc/shadow\n").is_err());
    }

    #[test]
    fn argv_guard() {
        let a = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(check_argv("/usr/bin/apt-get", &a(&["upgrade"]), &[]).is_ok());
        assert!(check_argv("/usr/bin/do-release-upgrade", &[], &[]).is_err());
        assert!(check_argv("/usr/bin/x", &a(&["--do-release-upgrade=1"]), &[]).is_err());
        assert!(check_argv("/snap/bin/lxc", &a(&["stop", "vm", "--force"]), &[]).is_err());
        assert!(check_argv("/usr/sbin/nft", &a(&["-f", "/x"]), &["-f"]).is_ok());
        assert!(check_argv("/usr/sbin/nft", &a(&["-f", "/x"]), &[]).is_err());
        assert!(check_argv("relative", &[], &[]).is_err());
        assert!(check_argv("/bin/sh", &a(&["-c", "x"]), &[]).is_err());
    }
}
