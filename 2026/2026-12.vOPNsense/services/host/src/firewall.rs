//! Requirements: PRE-001, PRE-002, NET-009, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4280ee7e-033f-45f5-8dea-5358d7bd9f45
//!
//! Host firewall facts and advisories (HW-03). The guest fetches its
//! bundle and packages from the controller over the management bridge
//! `vopmgmt0`; a host firewall that drops inbound connections there makes
//! activation stall. vOPNsense never changes the host firewall, so the
//! findings are advisories with operator text.
//!
//! Sources, all readable without root:
//!
//! * ufw: `ENABLED` in `/etc/ufw/ufw.conf` decides whether ufw filters.
//!   The state of `ufw.service` does not: it is a oneshot that is "active
//!   (exited)" whether or not ufw loaded any rules. The default policies
//!   come from `/etc/default/ufw`. `/etc/ufw/user.rules` (root 0640 on
//!   Ubuntu) tells whether a rule already allows `vopmgmt0`; when it cannot
//!   be read the finding says so instead of guessing.
//! * firewalld: `firewalld.service` active.
//! * nftables: `nftables.service` active or enabled, and a token heuristic
//!   over `/etc/nftables.conf` (input chain with `policy drop`, `include`
//!   lines, `flush ruleset`). The stock unit stops with `nft flush
//!   ruleset` whatever the file says, so an active or enabled unit is a
//!   hazard for vOPNsense's own tables on its own; `flush ruleset` in the
//!   file extends it to a reload.
//!
//! Not visible without root, and therefore not checked: the live ruleset
//! (`nft list ruleset`), firewalld zone membership, rules loaded by other
//! tools (iptables-persistent, Docker). A note says so whenever a firewall
//! is enabled.

use std::io;

use serde::{Deserialize, Serialize};
use vop_contracts::api::{HostAdvisory, HostAdvisoryLevel};
use vop_contracts::names::BRIDGE_MGMT;

use crate::advisories::advisory;
use crate::os::parse_assignments;
use crate::services::{UnitState, unit};
use crate::source::FileSource;

/// ufw's main configuration (`ENABLED=yes|no`), 0644.
pub const UFW_CONF: &str = "/etc/ufw/ufw.conf";
/// ufw's default policies, 0644.
pub const UFW_DEFAULTS: &str = "/etc/default/ufw";
/// ufw's user rules (iptables-restore format), usually root 0640.
pub const UFW_USER_RULES: &str = "/etc/ufw/user.rules";
/// The ruleset `nftables.service` loads.
pub const NFTABLES_CONF: &str = "/etc/nftables.conf";

/// Requirement IDs of the management-bridge findings.
const REQ_MGMT: &str = "PRE-001, NET-009";
/// Remedy of the ufw input finding.
const UFW_REMEDY: &str = "sudo ufw allow in on vopmgmt0";

/// Ids of the warnings about a host firewall that drops the guest's
/// connections to the controller on `vopmgmt0` (the input path). The
/// controller names the first one when the unattended bootstrap times out
/// (HW-03); `firewall.ufw_forward` and `firewall.nftables_flush` are about
/// other paths and are not among them. The list lives in the contracts
/// ([`vop_contracts::api::GUEST_INPUT_FIREWALL_IDS`]), which also export it
/// to the UI.
pub const GUEST_INPUT_IDS: [&str; 3] = vop_contracts::api::GUEST_INPUT_FIREWALL_IDS;

/// True for a warning that a host firewall may drop the guest's
/// connections to the controller on `vopmgmt0` ([`GUEST_INPUT_IDS`]).
pub fn drops_guest_connections(a: &HostAdvisory) -> bool {
    a.level == HostAdvisoryLevel::Warning && GUEST_INPUT_IDS.contains(&a.id.as_str())
}

/// A default chain policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Policy {
    /// Accept.
    Accept,
    /// Drop.
    Drop,
    /// Reject.
    Reject,
}

impl Policy {
    /// Parses a ufw policy value; anything other than `ACCEPT` or `REJECT`
    /// is `DROP`, ufw's own default.
    pub fn from_ufw(v: Option<&str>) -> Self {
        match v.map(str::to_ascii_uppercase).as_deref() {
            Some("ACCEPT") => Self::Accept,
            Some("REJECT") => Self::Reject,
            _ => Self::Drop,
        }
    }

    /// Drops or rejects by default.
    pub fn denies(self) -> bool {
        self != Self::Accept
    }

    /// `ACCEPT`, `DROP`, `REJECT`.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Accept => "ACCEPT",
            Self::Drop => "DROP",
            Self::Reject => "REJECT",
        }
    }
}

/// Whether a ufw rule allows inbound traffic on `vopmgmt0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MgmtAllow {
    /// `user.rules` has an interface-wide allow on `vopmgmt0`.
    Allowed,
    /// `user.rules` was read (or does not exist) and has none.
    NotAllowed,
    /// `user.rules` could not be read (root only).
    Unverified,
}

/// ufw facts. Present when ufw is installed (`ufw.conf` or `ufw.service`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UfwFacts {
    /// `ENABLED` in `ufw.conf`; `None` when the file could not be read.
    pub enabled: Option<bool>,
    /// `ufw.service` is active (says nothing about filtering).
    pub service_active: bool,
    /// `DEFAULT_INPUT_POLICY`.
    pub input_policy: Policy,
    /// `DEFAULT_FORWARD_POLICY`.
    pub forward_policy: Policy,
    /// Whether a rule allows `vopmgmt0`; only evaluated when ufw is enabled.
    pub mgmt_allow: Option<MgmtAllow>,
}

/// `nftables.service` and `/etc/nftables.conf` facts. Present when the
/// unit is installed or the file exists.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct NftablesFacts {
    /// `nftables.service` active.
    pub service_active: bool,
    /// `nftables.service` enabled (loads the file at boot).
    pub service_enabled: bool,
    /// The file was read.
    pub conf_readable: bool,
    /// An input-hook chain has `policy drop` or `policy reject`.
    pub input_drop: bool,
    /// The file includes other files (not inspected).
    pub includes: bool,
    /// The file contains `flush ruleset` (a reload flushes too; a stop or
    /// restart always does, through the unit's `ExecStop`).
    pub flush_ruleset: bool,
}

impl NftablesFacts {
    /// `nftables.service` loads the file now or at boot.
    pub fn in_use(&self) -> bool {
        self.service_active || self.service_enabled
    }
}

/// Host firewall facts.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct HostFirewall {
    /// ufw, when installed.
    pub ufw: Option<UfwFacts>,
    /// `firewalld.service` active.
    pub firewalld_active: bool,
    /// nftables, when installed.
    pub nftables: Option<NftablesFacts>,
    /// Facts that could not be read.
    pub notes: Vec<String>,
}

impl HostFirewall {
    /// Some host firewall is enabled or active.
    pub fn any_enabled(&self) -> bool {
        self.ufw.as_ref().is_some_and(|u| u.enabled == Some(true))
            || self.firewalld_active
            || self.nftables.as_ref().is_some_and(NftablesFacts::in_use)
    }
}

/// `ENABLED=yes` or `ENABLED=YES` in `ufw.conf`, the two values for which
/// `ufw_start` (`/lib/ufw/ufw-init-functions`, which sources the file)
/// loads the rules. Any other spelling (`Yes`) leaves ufw stopped at boot.
pub fn ufw_enabled(conf: &str) -> bool {
    parse_assignments(conf)
        .get("ENABLED")
        .is_some_and(|v| v == "yes" || v == "YES")
}

/// True when `user.rules` has an interface-wide allow on `iface`: a
/// `-A ufw-user-input` rule with `-i <iface>` and `-j ACCEPT`, without a
/// port restriction (`--dport`, `--dports`, `multiport`) and either for
/// all protocols or TCP. A source restriction (`-s`) is accepted. Route
/// rules (`ufw-user-forward`) do not count.
pub fn ufw_allows_iface(user_rules: &str, iface: &str) -> bool {
    user_rules.lines().any(|line| {
        let t: Vec<&str> = line.split_whitespace().collect();
        let has_pair = |a: &str, b: &str| t.windows(2).any(|w| w[0] == a && w[1] == b);
        t.len() >= 2
            && t[0] == "-A"
            && t[1] == "ufw-user-input"
            && has_pair("-i", iface)
            && has_pair("-j", "ACCEPT")
            && !t
                .iter()
                .any(|x| matches!(*x, "--dport" | "--dports" | "multiport"))
            && t.windows(2)
                .filter(|w| w[0] == "-p")
                .all(|w| w[1] == "tcp" || w[1] == "all")
    })
}

/// Token heuristic over an nftables ruleset file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct NftConfScan {
    /// A chain with `hook input` has `policy drop` or `policy reject`.
    pub input_drop: bool,
    /// The file has `include` statements.
    pub includes: bool,
    /// The file contains `flush ruleset`.
    pub flush_ruleset: bool,
}

/// Scans nftables ruleset text: comments are dropped, `chain ... { ... }`
/// blocks are matched by braces, and each block is checked for an input
/// hook with a denying policy. Not a full parser: a ruleset that builds
/// its chains differently is not recognized (the finding then does not
/// fire; the note about unreadable live rules still applies).
pub fn scan_nftables_conf(text: &str) -> NftConfScan {
    let lines: Vec<String> = text
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default().to_owned())
        .collect();
    let includes = lines.iter().any(|l| l.trim_start().starts_with("include "));
    let flush_ruleset = lines.iter().any(|l| {
        let t: Vec<&str> = l
            .split(|c: char| c.is_whitespace() || c == ';')
            .filter(|x| !x.is_empty())
            .collect();
        t.windows(2).any(|w| w == ["flush", "ruleset"])
    });
    let joined = lines.join("\n");
    let tokens: Vec<String> = joined
        .replace('{', " { ")
        .replace('}', " } ")
        .replace(';', " ; ")
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let mut input_drop = false;
    let mut i = 0;
    while i < tokens.len() {
        if tokens[i] == "chain" {
            // Find the opening brace of this chain, then its matching close.
            let Some(open) = tokens[i..].iter().position(|t| t == "{").map(|p| p + i) else {
                break;
            };
            let mut depth = 0usize;
            let mut end = tokens.len();
            for (j, t) in tokens.iter().enumerate().skip(open) {
                match t.as_str() {
                    "{" => depth += 1,
                    "}" => {
                        depth = depth.saturating_sub(1);
                        if depth == 0 {
                            end = j;
                            break;
                        }
                    }
                    _ => {}
                }
            }
            let block = &tokens[open..end];
            let has = |a: &str, b: &str| block.windows(2).any(|w| w[0] == a && w[1] == b);
            if has("hook", "input") && (has("policy", "drop") || has("policy", "reject")) {
                input_drop = true;
            }
            i = end.max(i + 1);
        } else {
            i += 1;
        }
    }
    NftConfScan {
        input_drop,
        includes,
        flush_ruleset,
    }
}

fn read_opt(files: &dyn FileSource, path: &str, notes: &mut Vec<String>) -> Option<String> {
    match files.read_to_string(path) {
        Ok(t) => Some(t),
        Err(e) if e.kind() == io::ErrorKind::NotFound => None,
        Err(e) => {
            notes.push(format!("{path} could not be read: {e}"));
            None
        }
    }
}

/// Collects the firewall facts from the files and the unit states
/// (`units` empty when systemctl failed; the caller notes that).
pub fn collect(files: &dyn FileSource, units: &[UnitState]) -> HostFirewall {
    let mut notes = Vec::new();
    let active = |id: &str| unit(units, id).is_some_and(UnitState::active);
    let installed = |id: &str| unit(units, id).is_some_and(UnitState::installed);

    let ufw_conf = files.read_to_string(UFW_CONF);
    let ufw = if ufw_conf.is_ok() || installed("ufw.service") {
        let enabled = match &ufw_conf {
            Ok(t) => Some(ufw_enabled(t)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                notes.push(format!(
                    "ufw.service is installed but {UFW_CONF} does not exist; whether ufw filters is unknown"
                ));
                None
            }
            Err(e) => {
                notes.push(format!(
                    "{UFW_CONF} could not be read ({e}); whether ufw filters is unknown"
                ));
                None
            }
        };
        let defaults = read_opt(files, UFW_DEFAULTS, &mut notes)
            .map(|t| parse_assignments(&t))
            .unwrap_or_default();
        let mgmt_allow =
            (enabled == Some(true)).then(|| match files.read_to_string(UFW_USER_RULES) {
                Ok(t) if ufw_allows_iface(&t, BRIDGE_MGMT) => MgmtAllow::Allowed,
                Ok(_) => MgmtAllow::NotAllowed,
                Err(e) if e.kind() == io::ErrorKind::NotFound => MgmtAllow::NotAllowed,
                Err(_) => MgmtAllow::Unverified,
            });
        Some(UfwFacts {
            enabled,
            service_active: active("ufw.service"),
            input_policy: Policy::from_ufw(
                defaults.get("DEFAULT_INPUT_POLICY").map(String::as_str),
            ),
            forward_policy: Policy::from_ufw(
                defaults.get("DEFAULT_FORWARD_POLICY").map(String::as_str),
            ),
            mgmt_allow,
        })
    } else {
        None
    };

    let nft_conf = read_opt(files, NFTABLES_CONF, &mut notes);
    let nftables = (nft_conf.is_some() || installed("nftables.service")).then(|| {
        let scan = nft_conf
            .as_deref()
            .map(scan_nftables_conf)
            .unwrap_or_default();
        NftablesFacts {
            service_active: active("nftables.service"),
            service_enabled: unit(units, "nftables.service").is_some_and(UnitState::enabled),
            conf_readable: nft_conf.is_some(),
            input_drop: scan.input_drop,
            includes: scan.includes,
            flush_ruleset: scan.flush_ruleset,
        }
    });

    let fw = HostFirewall {
        ufw,
        firewalld_active: active("firewalld.service"),
        nftables,
        notes,
    };
    let mut fw = fw;
    if fw.any_enabled() {
        fw.notes.push(
            "the live firewall ruleset is not readable without root: rules loaded by other tools (iptables-persistent, Docker, a hand-loaded nft ruleset) are not checked".into(),
        );
    }
    fw
}

/// Appends the firewall advisories.
pub fn advisories(fw: &HostFirewall, out: &mut Vec<HostAdvisory>) {
    use HostAdvisoryLevel::{Note, Warning};
    if let Some(u) = &fw.ufw {
        match u.enabled {
            Some(false) => out.push(advisory(
                "firewall.ufw",
                Note,
                REQ_MGMT,
                Some("ufw"),
                format!(
                    "ufw is installed but not enabled (ENABLED=no in {UFW_CONF}): it filters nothing{}",
                    if u.service_active {
                        "; ufw.service shows active (exited) either way, which does not mean ufw filters"
                    } else {
                        ""
                    }
                ),
                Some(format!(
                    "if you enable ufw later, first allow the guest's connections on the management bridge: {UFW_REMEDY}"
                )),
            )),
            Some(true) => {
                let not_loaded = if u.service_active {
                    String::new()
                } else {
                    "; ufw.service is not active, so its rules may not be loaded now (they are at the next boot)".to_owned()
                };
                let policy = u.input_policy.as_str();
                match (u.input_policy.denies(), u.mgmt_allow) {
                    (false, _) => out.push(advisory(
                        "firewall.ufw",
                        Note,
                        REQ_MGMT,
                        Some("ufw"),
                        format!(
                            "ufw is enabled with default input policy {policy}: the guest's connections to the controller on vopmgmt0 pass unless a rule drops them{not_loaded}"
                        ),
                        None,
                    )),
                    (true, Some(MgmtAllow::Allowed)) => out.push(advisory(
                        "firewall.ufw",
                        Note,
                        REQ_MGMT,
                        Some("ufw"),
                        format!(
                            "ufw is enabled with default input policy {policy}, and {UFW_USER_RULES} allows inbound traffic on vopmgmt0{not_loaded}"
                        ),
                        None,
                    )),
                    (true, allow) => {
                        let unverified = if allow == Some(MgmtAllow::Unverified) {
                            format!(
                                "; whether a rule already allows vopmgmt0 cannot be checked without root ({UFW_USER_RULES} is readable only by root): if `sudo ufw status` lists ALLOW IN on vopmgmt0, nothing needs to change"
                            )
                        } else {
                            String::new()
                        };
                        out.push(advisory(
                            "firewall.ufw",
                            Warning,
                            REQ_MGMT,
                            Some("ufw"),
                            format!(
                                "ufw is enabled with default input policy {policy}: it drops the guest's connections to the controller on vopmgmt0 (bundle server and package repository), and activation stalls while the guest waits{unverified}{not_loaded}"
                            ),
                            Some(format!("before activation: {UFW_REMEDY}")),
                        ));
                    }
                }
                if u.forward_policy.denies() {
                    let input = if u.input_policy.denies() {
                        "; its input policy also drops the DHCP and DNS requests that the fallback's dnsmasq answers on br-lan"
                    } else {
                        ""
                    };
                    out.push(advisory(
                        "firewall.ufw_forward",
                        Warning,
                        "FAIL-004, NET-009",
                        Some("ufw"),
                        format!(
                            "ufw is enabled with default forward policy {}: its FORWARD chain drops every routed packet, including the LAN traffic the fail-open fallback routes through the host (design 13.3), and the fallback's verification does not check for it{input}",
                            u.forward_policy.as_str()
                        ),
                        Some(
                            "before relying on fail-open, allow the routed traffic, for example `sudo ufw route allow in on br-lan out on br-wan` (`out on vop-ppp0` for PPPoE) plus `sudo ufw allow in on br-lan to any port 53,67 proto udp`, or set DEFAULT_FORWARD_POLICY=\"ACCEPT\" in /etc/default/ufw and run `sudo ufw reload`; verify it in FG-06".into(),
                        ),
                    ));
                }
            }
            None => {}
        }
    }
    if fw.firewalld_active {
        out.push(advisory(
            "firewall.firewalld",
            Warning,
            REQ_MGMT,
            Some("firewalld.service"),
            "firewalld is active: libvirt puts its bridges, vopmgmt0 included, in the `libvirt` zone, which rejects connections to the host other than DHCP, DNS, SSH and TFTP, so the guest's connections to the controller can be rejected and activation stalls; zone membership is not visible without root",
            Some(
                "allow the guest's management address in the libvirt zone before activation: sudo firewall-cmd --permanent --zone=libvirt --add-rich-rule='rule family=\"ipv4\" source address=\"<guest management address>\" accept' && sudo firewall-cmd --reload (the address is in the wizard's management network step, by default 10.255.253.2)".into(),
            ),
        ));
    }
    if let Some(n) = fw.nftables.as_ref().filter(|n| n.in_use()) {
        let how = if n.service_active {
            "active"
        } else {
            "enabled"
        };
        if n.input_drop {
            out.push(advisory(
                "firewall.nftables",
                Warning,
                REQ_MGMT,
                Some("nftables.service"),
                format!(
                    "nftables.service is {how} and {NFTABLES_CONF} has an input chain with policy drop: unless the chain accepts vopmgmt0, it drops the guest's connections to the controller and activation stalls{}",
                    if n.includes {
                        "; files it includes were not inspected"
                    } else {
                        ""
                    }
                ),
                Some(format!(
                    "add `iifname \"vopmgmt0\" accept` to the input chain of {NFTABLES_CONF} and, before activation, run `sudo systemctl reload nftables`{}",
                    if n.flush_ruleset || !n.conf_readable {
                        "; once vOPNsense is active, do not reload nftables while the file contains `flush ruleset` (see firewall.nftables_flush): add the rule to the loaded chain instead, `sudo nft insert rule <family> <table> <chain> iifname \"vopmgmt0\" accept`"
                    } else {
                        ""
                    }
                )),
            ));
        }
        // The stock unit's ExecStop is `nft flush ruleset`, independent of
        // the file: a stop or restart always removes every table. The file
        // decides only whether a reload flushes too.
        let reload = if n.flush_ruleset {
            format!(
                "; {NFTABLES_CONF} also contains `flush ruleset`, so a reload removes the boot guard as well (the management-link guard is loaded again after a reload)"
            )
        } else if !n.conf_readable {
            format!(
                "; {NFTABLES_CONF} could not be read, so whether a reload flushes as well is unknown"
            )
        } else {
            String::new()
        };
        let reload_remedy = if n.flush_ruleset || !n.conf_readable {
            format!(
                " (nor reload it while {NFTABLES_CONF} contains `flush ruleset`: delete only the host's own tables there instead)"
            )
        } else {
            String::new()
        };
        out.push(advisory(
            "firewall.nftables_flush",
            Warning,
            "FAIL-003, NET-009",
            Some("nftables.service"),
            format!(
                "nftables.service is {how}: stopping or restarting it runs `nft flush ruleset` (the unit's ExecStop, whatever {NFTABLES_CONF} contains), which removes every nftables table on the host, vOPNsense's included: the route guard (loaded again when vopnsensed starts, or at the next boot), the boot guard while it is loaded, and the management-link guard (TCP 47480 is then no longer limited to vopmgmt0 until that guard is reloaded){reload}"
            ),
            Some(format!(
                "do not stop or restart nftables.service while vOPNsense is active{reload_remedy}; after a flush run `sudo systemctl reload vopnsense-mgmt-guard.service`, then `sudo systemctl restart vopnsensed.service` (the controller loads the route guard again when it starts, except while the fail-open fallback is active). Do not restart vopnsense-privileged.service for this while the VM runs: its start loads the boot guard as well, which drops all bridged LAN and WAN traffic until the VM is started again"
            )),
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::services::parse_systemctl_show;
    use crate::source::FakeFiles;

    const UFW_CONF_DISABLED: &str = include_str!("../tests/fixtures/ufw.conf.ms-a2");
    const UFW_DEFAULTS_UBUNTU: &str = include_str!("../tests/fixtures/default-ufw.ms-a2");
    const NFT_UBUNTU: &str = include_str!("../tests/fixtures/nftables.conf.ms-a2");
    const NFT_DROP: &str = include_str!("../tests/fixtures/nftables.conf.drop");
    const RULES_EMPTY: &str = include_str!("../tests/fixtures/ufw-user.rules.empty");
    const RULES_MGMT: &str = include_str!("../tests/fixtures/ufw-user.rules.vopmgmt0");
    const RULES_PORT: &str = include_str!("../tests/fixtures/ufw-user.rules.port-only");
    const SHOW: &str = include_str!("../tests/fixtures/systemctl-show.txt");

    fn units() -> Vec<UnitState> {
        parse_systemctl_show(SHOW)
    }

    fn set(units: &mut [UnitState], id: &str, active: &str, file: &str) {
        let u = units.iter_mut().find(|u| u.id == id).expect("unit");
        u.load_state = "loaded".into();
        u.active_state = active.into();
        u.unit_file_state = file.into();
    }

    fn ms_a2() -> FakeFiles {
        FakeFiles::new()
            .file(UFW_CONF, UFW_CONF_DISABLED)
            .file(UFW_DEFAULTS, UFW_DEFAULTS_UBUNTU)
            .error(UFW_USER_RULES, io::ErrorKind::PermissionDenied)
            .file(NFTABLES_CONF, NFT_UBUNTU)
    }

    fn enabled(files: FakeFiles) -> FakeFiles {
        files.file(
            UFW_CONF,
            UFW_CONF_DISABLED.replace("ENABLED=no", "ENABLED=yes"),
        )
    }

    fn run(files: &FakeFiles, units: &[UnitState]) -> (HostFirewall, Vec<HostAdvisory>) {
        let fw = collect(files, units);
        let mut out = Vec::new();
        advisories(&fw, &mut out);
        (fw, out)
    }

    #[test]
    fn ufw_disabled_is_a_note_not_a_warning() {
        // The MS-A2: ufw.service active (exited), ENABLED=no, input and
        // forward policy DROP (inert), stock nftables.conf, service off.
        let (fw, a) = run(&ms_a2(), &units());
        let u = fw.ufw.as_ref().expect("ufw installed");
        assert_eq!(u.enabled, Some(false));
        assert!(u.service_active);
        assert_eq!(u.input_policy, Policy::Drop);
        assert_eq!(u.mgmt_allow, None, "rules not looked at while disabled");
        assert_eq!(a.len(), 1, "{a:?}");
        assert_eq!(a[0].id, "firewall.ufw");
        assert_eq!(a[0].level, HostAdvisoryLevel::Note);
        assert!(a[0].message.contains("ENABLED=no"));
        assert!(a[0].message.contains("active (exited)"));
        assert!(
            a[0].remedy
                .as_deref()
                .is_some_and(|r| r.contains(UFW_REMEDY))
        );
        let n = fw.nftables.as_ref().expect("nftables.conf present");
        assert!(!n.in_use() && n.flush_ruleset && !n.input_drop);
        assert!(fw.notes.is_empty(), "nothing enabled: {:?}", fw.notes);
    }

    #[test]
    fn ufw_default_drop_with_unreadable_rules_warns() {
        let (fw, a) = run(&enabled(ms_a2()), &units());
        assert_eq!(
            fw.ufw.as_ref().and_then(|u| u.mgmt_allow),
            Some(MgmtAllow::Unverified)
        );
        let w: Vec<_> = a.iter().map(|x| (x.id.as_str(), x.level)).collect();
        assert_eq!(
            w,
            vec![
                ("firewall.ufw", HostAdvisoryLevel::Warning),
                ("firewall.ufw_forward", HostAdvisoryLevel::Warning)
            ]
        );
        assert!(a[0].message.contains("readable only by root"));
        assert!(a[0].message.contains("activation stalls"));
        assert_eq!(
            a[0].remedy.as_deref(),
            Some("before activation: sudo ufw allow in on vopmgmt0")
        );
        assert!(a[1].message.contains("fail-open"));
        assert!(a[1].message.contains("DHCP and DNS"));
        assert!(a[1].remedy.as_deref().is_some_and(|r| r.contains("FG-06")));
        // A firewall is enabled: the live-ruleset limitation is disclosed.
        assert_eq!(fw.notes.len(), 1);
        assert!(fw.notes[0].contains("not readable without root"));
    }

    #[test]
    fn only_input_warnings_name_the_bootstrap_cause() {
        // The MS-A2 (ufw disabled): a note, which is no cause.
        let (_, a) = run(&ms_a2(), &units());
        assert!(!a.iter().any(drops_guest_connections), "{a:?}");
        // ufw enabled with DROP: the input warning, not the forward one.
        let (_, a) = run(&enabled(ms_a2()), &units());
        let causes: Vec<&str> = a
            .iter()
            .filter(|x| drops_guest_connections(x))
            .map(|x| x.id.as_str())
            .collect();
        assert_eq!(causes, vec!["firewall.ufw"]);
        // nftables in use with an input drop: the flush hazard is no cause.
        let mut u = units();
        set(&mut u, "nftables.service", "active", "enabled");
        let files = ms_a2().file(NFTABLES_CONF, NFT_DROP);
        let (_, a) = run(&files, &u);
        let causes: Vec<&str> = a
            .iter()
            .filter(|x| drops_guest_connections(x))
            .map(|x| x.id.as_str())
            .collect();
        assert_eq!(causes, vec!["firewall.nftables"], "{a:?}");
        assert!(a.iter().any(|x| x.id == "firewall.nftables_flush"));
    }

    #[test]
    fn ufw_bridge_rule_downgrades_to_note() {
        let files = enabled(ms_a2()).file(UFW_USER_RULES, RULES_MGMT);
        let (fw, a) = run(&files, &units());
        assert_eq!(
            fw.ufw.as_ref().and_then(|u| u.mgmt_allow),
            Some(MgmtAllow::Allowed)
        );
        let input: Vec<_> = a.iter().filter(|x| x.id == "firewall.ufw").collect();
        assert_eq!(input.len(), 1);
        assert_eq!(input[0].level, HostAdvisoryLevel::Note);
        // The forward policy finding is independent of the input rule.
        assert!(a.iter().any(|x| x.id == "firewall.ufw_forward"));
    }

    #[test]
    fn ufw_port_restricted_or_route_rule_does_not_count() {
        assert!(!ufw_allows_iface(RULES_PORT, "vopmgmt0"));
        assert!(!ufw_allows_iface(RULES_EMPTY, "vopmgmt0"));
        assert!(ufw_allows_iface(RULES_MGMT, "vopmgmt0"));
        assert!(!ufw_allows_iface(RULES_MGMT, "vopmgmt"));
        assert!(ufw_allows_iface(
            "-A ufw-user-input -i vopmgmt0 -p tcp -s 10.255.253.2 -j ACCEPT\n",
            "vopmgmt0"
        ));
        assert!(!ufw_allows_iface(
            "-A ufw-user-input -i vopmgmt0 -p udp -j ACCEPT\n",
            "vopmgmt0"
        ));
        assert!(!ufw_allows_iface(
            "-A ufw-user-input -i vopmgmt0 -j DROP\n",
            "vopmgmt0"
        ));
        let files = enabled(ms_a2()).file(UFW_USER_RULES, RULES_PORT);
        let (fw, a) = run(&files, &units());
        assert_eq!(
            fw.ufw.as_ref().and_then(|u| u.mgmt_allow),
            Some(MgmtAllow::NotAllowed)
        );
        let w = a.iter().find(|x| x.id == "firewall.ufw").expect("ufw");
        assert_eq!(w.level, HostAdvisoryLevel::Warning);
        assert!(!w.message.contains("readable only by root"));
        // A missing user.rules counts as "no rule".
        let files = enabled(FakeFiles::new()).file(UFW_DEFAULTS, UFW_DEFAULTS_UBUNTU);
        let (fw, _) = run(&files, &units());
        assert_eq!(
            fw.ufw.as_ref().and_then(|u| u.mgmt_allow),
            Some(MgmtAllow::NotAllowed)
        );
    }

    #[test]
    fn ufw_policy_parsing_and_accept() {
        assert_eq!(Policy::from_ufw(Some("ACCEPT")), Policy::Accept);
        assert_eq!(Policy::from_ufw(Some("reject")), Policy::Reject);
        assert_eq!(Policy::from_ufw(Some("DROP")), Policy::Drop);
        assert_eq!(Policy::from_ufw(None), Policy::Drop);
        // ufw_start loads the rules only for "yes" or "YES".
        assert!(ufw_enabled("ENABLED=yes\n") && ufw_enabled("ENABLED=YES\n"));
        assert!(ufw_enabled("ENABLED=\"yes\"\n"));
        assert!(!ufw_enabled("ENABLED=Yes\n") && !ufw_enabled("# ENABLED=yes\n"));
        assert!(!ufw_enabled("ENABLED=no\n") && !ufw_enabled(""));
        let defaults = "DEFAULT_INPUT_POLICY=\"ACCEPT\"\nDEFAULT_FORWARD_POLICY=\"ACCEPT\"\n";
        let mut u = units();
        set(&mut u, "ufw.service", "inactive", "disabled");
        let files = enabled(FakeFiles::new()).file(UFW_DEFAULTS, defaults);
        let (_, a) = run(&files, &u);
        assert_eq!(a.len(), 1);
        assert_eq!(a[0].level, HostAdvisoryLevel::Note);
        assert!(a[0].message.contains("ACCEPT"));
        assert!(a[0].message.contains("may not be loaded"));
    }

    #[test]
    fn ufw_conf_unreadable_is_a_note_only() {
        let files = FakeFiles::new().error(UFW_CONF, io::ErrorKind::PermissionDenied);
        let (fw, a) = run(&files, &units());
        assert_eq!(fw.ufw.as_ref().map(|u| u.enabled), Some(None));
        assert!(a.is_empty());
        assert_eq!(fw.notes.len(), 1);
        assert!(fw.notes[0].contains("whether ufw filters is unknown"));
    }

    #[test]
    fn firewalld_active_warns_with_libvirt_zone_remedy() {
        let mut u = units();
        set(&mut u, "firewalld.service", "active", "enabled");
        let (fw, a) = run(&FakeFiles::new(), &u);
        assert!(fw.firewalld_active && fw.ufw.is_some());
        let f = a
            .iter()
            .find(|x| x.id == "firewall.firewalld")
            .expect("firewalld");
        assert_eq!(f.level, HostAdvisoryLevel::Warning);
        assert!(
            f.remedy
                .as_deref()
                .is_some_and(|r| r.contains("--zone=libvirt"))
        );
        // Installed but inactive: nothing.
        let mut u = units();
        set(&mut u, "firewalld.service", "inactive", "disabled");
        let (_, a) = run(&FakeFiles::new(), &u);
        assert!(a.iter().all(|x| x.id != "firewall.firewalld"));
    }

    #[test]
    fn nftables_scan_and_advisories() {
        let s = scan_nftables_conf(NFT_UBUNTU);
        assert_eq!(
            s,
            NftConfScan {
                input_drop: false,
                includes: false,
                flush_ruleset: true
            }
        );
        let d = scan_nftables_conf(NFT_DROP);
        assert!(d.input_drop && d.includes && !d.flush_ruleset);
        // policy drop on the forward hook only, or in a comment, is not an
        // input drop.
        assert!(
            !scan_nftables_conf(
                "table inet f {\n chain forward { type filter hook forward priority 0; policy drop; }\n chain input { type filter hook input priority 0; } # policy drop\n}\n"
            )
            .input_drop
        );
        assert!(
            scan_nftables_conf(
                "table inet f { chain input { type filter hook input priority 0; policy reject; } }"
            )
            .input_drop
        );
        assert!(!scan_nftables_conf("chain x").input_drop);
        assert!(!scan_nftables_conf("# flush ruleset\n").flush_ruleset);
        assert!(scan_nftables_conf("flush ruleset;\n").flush_ruleset);

        // Stock file, service enabled: only the flush hazard, for a stop or
        // restart (the unit's ExecStop) and, through the file, a reload.
        let mut u = units();
        set(&mut u, "nftables.service", "inactive", "enabled");
        let files = FakeFiles::new().file(NFTABLES_CONF, NFT_UBUNTU);
        let (fw, a) = run(&files, &u);
        let ids: Vec<_> = a.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids, vec!["firewall.nftables_flush"]);
        assert_eq!(a[0].level, HostAdvisoryLevel::Warning);
        assert!(a[0].message.contains("is enabled"));
        assert!(a[0].message.contains("boot guard"));
        assert!(a[0].message.contains("ExecStop"));
        assert!(a[0].message.contains("TCP 47480"));
        assert!(a[0].message.contains("a reload removes the boot guard"));
        let r = a[0].remedy.as_deref().expect("remedy");
        assert!(r.contains("do not stop or restart") && r.contains("nor reload"));
        // After a flush: the management-link guard, then the controller
        // (it loads the route guard again). Never the helper while the VM
        // runs: its start loads the boot guard too, which cuts LAN<->WAN.
        assert!(
            r.contains("reload vopnsense-mgmt-guard.service")
                && r.contains("restart vopnsensed.service"),
            "{r}"
        );
        assert!(
            r.contains("Do not restart vopnsense-privileged.service"),
            "{r}"
        );
        assert!(!r.contains("and restart vopnsense-privileged"), "{r}");
        // ufw.service is installed in the unit fixture but this tree has
        // no ufw.conf: a note for that, and the live-ruleset note.
        assert_eq!(fw.notes.len(), 2, "{:?}", fw.notes);
        assert!(fw.notes[1].contains("not readable without root"));
        // Active with an input drop and includes, and no `flush ruleset`
        // in the file: the input finding, and the stop/restart hazard
        // still applies (removing `flush ruleset` does not clear it).
        set(&mut u, "nftables.service", "active", "enabled");
        let files = FakeFiles::new().file(NFTABLES_CONF, NFT_DROP);
        let (_, a) = run(&files, &u);
        let ids: Vec<_> = a.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids, vec!["firewall.nftables", "firewall.nftables_flush"]);
        assert!(a[0].message.contains("is active"));
        assert!(a[0].message.contains("not inspected"));
        let r0 = a[0].remedy.as_deref().expect("remedy");
        assert!(r0.contains("before activation, run `sudo systemctl reload nftables`"));
        assert!(!r0.contains("insert rule"), "no flush ruleset: {r0}");
        assert!(a[1].message.contains("is active"));
        assert!(a[1].message.contains("stopping or restarting it"));
        assert!(!a[1].message.contains("a reload"), "{}", a[1].message);
        assert!(
            !a[1]
                .remedy
                .as_deref()
                .unwrap_or_default()
                .contains("nor reload")
        );
        // An input drop in a file that also flushes: the input remedy's
        // reload is for before activation only and points at the flush
        // finding, so the two remedies never contradict each other.
        let files = FakeFiles::new().file(NFTABLES_CONF, format!("flush ruleset\n{NFT_DROP}"));
        let (_, a) = run(&files, &u);
        let ids: Vec<_> = a.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids, vec!["firewall.nftables", "firewall.nftables_flush"]);
        let r0 = a[0].remedy.as_deref().expect("remedy");
        assert!(r0.contains("before activation, run `sudo systemctl reload nftables`"));
        assert!(r0.contains("see firewall.nftables_flush") && r0.contains("nft insert rule"));
        assert!(
            a[1].remedy
                .as_deref()
                .is_some_and(|r| r.contains("nor reload"))
        );
        // Unreadable file: a note, and the stop/restart hazard (the reload
        // part is unknown).
        let files = FakeFiles::new().error(NFTABLES_CONF, io::ErrorKind::PermissionDenied);
        let (fw, a) = run(&files, &u);
        let ids: Vec<_> = a.iter().map(|x| x.id.as_str()).collect();
        assert_eq!(ids, vec!["firewall.nftables_flush"]);
        assert!(
            a[0].message
                .contains("whether a reload flushes as well is unknown")
        );
        assert!(fw.notes.iter().any(|n| n.contains("could not be read")));
        assert!(!fw.nftables.expect("installed").conf_readable);
        // Installed, inactive and disabled (the MS-A2): nothing, even with
        // the stock file.
        let mut u = units();
        set(&mut u, "nftables.service", "inactive", "disabled");
        let files = FakeFiles::new().file(NFTABLES_CONF, NFT_UBUNTU);
        let (_, a) = run(&files, &u);
        assert!(a.is_empty(), "{a:?}");
    }

    #[test]
    fn nothing_installed_gives_nothing() {
        let (fw, a) = run(&FakeFiles::new(), &[]);
        assert_eq!(fw, HostFirewall::default());
        assert!(a.is_empty());
    }
}
