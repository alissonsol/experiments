//! Requirements: DEV-001, PRE-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42252c39-4592-4e7c-9133-7f8558480c84
//!
//! Operating-system gate (design 9): `/etc/os-release` parsing and the pure
//! evaluation of the host gate (Ubuntu 26.04, x86_64, `vmx`/`svm`,
//! `/dev/kvm`, `kvm_intel`/`kvm_amd`). A failed gate means
//! `ConfigurationRequired`: the controller makes no modification to the
//! host (DEV-001). Every failed check carries an operator-facing remedy.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::cpu::VirtExtension;

/// Required distribution ID.
pub const REQUIRED_OS_ID: &str = "ubuntu";
/// Required distribution version.
pub const REQUIRED_OS_VERSION: &str = "26.04";
/// Required machine architecture.
pub const REQUIRED_ARCH: &str = "x86_64";

/// Parsed `/etc/os-release` (os-release(5)).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct OsRelease {
    /// `ID`.
    pub id: String,
    /// `VERSION_ID`.
    pub version_id: Option<String>,
    /// `PRETTY_NAME`.
    pub pretty_name: Option<String>,
    /// `VERSION_CODENAME`.
    pub codename: Option<String>,
    /// `ID_LIKE` entries.
    pub id_like: Vec<String>,
    /// Every key, as parsed.
    pub fields: BTreeMap<String, String>,
}

impl OsRelease {
    /// Display name (`PRETTY_NAME`, else `ID VERSION_ID`).
    pub fn display(&self) -> String {
        self.pretty_name
            .clone()
            .unwrap_or_else(|| match &self.version_id {
                Some(v) => format!("{} {v}", self.id),
                None => self.id.clone(),
            })
    }
}

/// Parses os-release text. Unknown keys are kept in `fields`; malformed
/// lines are ignored, as os-release(5) requires.
pub fn parse_os_release(text: &str) -> OsRelease {
    let fields = parse_assignments(text);
    let get = |k: &str| fields.get(k).cloned().filter(|v: &String| !v.is_empty());
    OsRelease {
        // os-release(5): ID defaults to "linux".
        id: get("ID").unwrap_or_else(|| "linux".to_owned()),
        version_id: get("VERSION_ID"),
        pretty_name: get("PRETTY_NAME"),
        codename: get("VERSION_CODENAME"),
        id_like: get("ID_LIKE")
            .map(|v| v.split_whitespace().map(str::to_owned).collect())
            .unwrap_or_default(),
        fields,
    }
}

/// Parses shell-style `KEY=value` assignment files (os-release, `/etc/default/*`,
/// `/etc/ufw/ufw.conf`): blank lines and `#` comments are skipped, a leading
/// `export ` is ignored, keys must be `[A-Za-z0-9_]+`, and one level of
/// single or double quotes is removed from the value. Nothing is expanded
/// (`$VAR` and backquotes stay literal). A later assignment of the same key
/// wins, as in the shell.
pub fn parse_assignments(text: &str) -> BTreeMap<String, String> {
    let mut fields = BTreeMap::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let Some((key, raw)) = line.split_once('=') else {
            continue;
        };
        let key = key.trim();
        if key.is_empty() || !key.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
            continue;
        }
        fields.insert(key.to_owned(), unquote(raw.trim()));
    }
    fields
}

fn unquote(raw: &str) -> String {
    let bytes = raw.as_bytes();
    let quoted = bytes.len() >= 2
        && (bytes[0] == b'"' || bytes[0] == b'\'')
        && bytes[bytes.len() - 1] == bytes[0];
    if !quoted {
        return raw.to_owned();
    }
    let inner = &raw[1..raw.len() - 1];
    let mut out = String::with_capacity(inner.len());
    let mut chars = inner.chars();
    while let Some(c) = chars.next() {
        if c == '\\' && bytes[0] == b'"' {
            if let Some(n) = chars.next() {
                out.push(n);
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// One gate check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateCheckId {
    /// Distribution is Ubuntu.
    OsId,
    /// Distribution version is 26.04.
    OsVersion,
    /// Machine architecture is x86_64.
    Architecture,
    /// CPU advertises VT-x (`vmx`) or AMD-V (`svm`).
    CpuVirtualization,
    /// `/dev/kvm` exists.
    KvmDevice,
    /// `kvm_intel` or `kvm_amd` is loaded.
    KvmModule,
}

/// Result of one check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CheckStatus {
    /// Requirement met.
    Pass,
    /// Requirement not met.
    Fail,
    /// The input could not be read; treated as a failure.
    Unknown,
}

/// Outcome of one gate check with its operator-facing explanation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GateCheck {
    /// Check.
    pub id: GateCheckId,
    /// Status.
    pub status: CheckStatus,
    /// What was observed.
    pub detail: String,
    /// What the operator can do (empty on success).
    pub remedy: String,
}

/// Host gate result (DEV-001).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HostGate {
    /// True when every check passed.
    pub passed: bool,
    /// Every check, in a fixed order.
    pub checks: Vec<GateCheck>,
}

impl HostGate {
    /// Failed or unknown checks.
    pub fn failures(&self) -> Vec<&GateCheck> {
        self.checks
            .iter()
            .filter(|c| c.status != CheckStatus::Pass)
            .collect()
    }

    /// One-line reasons (`detail — remedy`) of every failed check.
    pub fn reasons(&self) -> Vec<String> {
        self.failures()
            .iter()
            .map(|c| format!("{}; {}", c.detail, c.remedy))
            .collect()
    }
}

/// Inputs of the gate, gathered by [`crate::discovery::HostDiscovery`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GateInputs {
    /// Parsed os-release, or the read error.
    pub os_release: Result<OsRelease, String>,
    /// Machine architecture (`uname -m`).
    pub arch: Option<String>,
    /// CPU virtualization extension (`None` when cpuinfo was unreadable).
    pub cpu_virt: Option<VirtExtension>,
    /// `/dev/kvm` exists.
    pub dev_kvm: bool,
    /// Loaded KVM vendor modules (`kvm_intel`, `kvm_amd`).
    pub kvm_modules: Vec<String>,
}

/// Evaluates the gate. Pure.
pub fn evaluate_gate(i: &GateInputs) -> HostGate {
    let mut checks = Vec::with_capacity(6);
    let check = |id, ok: Option<bool>, detail: String, remedy: &str| GateCheck {
        id,
        status: match ok {
            Some(true) => CheckStatus::Pass,
            Some(false) => CheckStatus::Fail,
            None => CheckStatus::Unknown,
        },
        remedy: if ok == Some(true) {
            String::new()
        } else {
            remedy.to_owned()
        },
        detail,
    };
    let reinstall = "install Ubuntu 26.04 LTS (amd64) on the appliance; vOPNsense supports no other distribution";
    match &i.os_release {
        Ok(os) => {
            checks.push(check(
                GateCheckId::OsId,
                Some(os.id == REQUIRED_OS_ID),
                format!("distribution ID is {:?} ({})", os.id, os.display()),
                reinstall,
            ));
            let v = os.version_id.clone().unwrap_or_default();
            checks.push(check(
                GateCheckId::OsVersion,
                Some(v == REQUIRED_OS_VERSION),
                format!("distribution version is {v:?}, {REQUIRED_OS_VERSION:?} is required"),
                "use Ubuntu 26.04 LTS; distribution upgrades or downgrades are not performed by vOPNsense",
            ));
        }
        Err(e) => {
            let detail = format!("/etc/os-release could not be read: {e}");
            checks.push(check(GateCheckId::OsId, None, detail.clone(), reinstall));
            checks.push(check(GateCheckId::OsVersion, None, detail, reinstall));
        }
    }
    checks.push(match &i.arch {
        Some(a) => check(
            GateCheckId::Architecture,
            Some(a == REQUIRED_ARCH),
            format!("machine architecture is {a}"),
            "vOPNsense requires an x86-64 (amd64) appliance",
        ),
        None => check(
            GateCheckId::Architecture,
            None,
            "machine architecture could not be determined".into(),
            "check that /proc is mounted and uname is available",
        ),
    });
    checks.push(match i.cpu_virt {
        Some(VirtExtension::None) => check(
            GateCheckId::CpuVirtualization,
            Some(false),
            "the CPU does not advertise vmx (Intel VT-x) or svm (AMD-V)".into(),
            "enable Intel VT-x or AMD-V (SVM) in the firmware setup; if this host is itself a VM, enable nested virtualization",
        ),
        Some(v) => check(GateCheckId::CpuVirtualization, Some(true), format!("CPU advertises {}", v.flag()), ""),
        None => check(
            GateCheckId::CpuVirtualization,
            None,
            "/proc/cpuinfo could not be read".into(),
            "check that /proc is mounted",
        ),
    });
    checks.push(check(
        GateCheckId::KvmDevice,
        Some(i.dev_kvm),
        if i.dev_kvm { "/dev/kvm is present".into() } else { "/dev/kvm is missing".into() },
        "enable hardware virtualization in the firmware and load the kvm module (it is loaded automatically when VT-x/AMD-V is enabled)",
    ));
    let expected = match i.cpu_virt {
        Some(VirtExtension::Vmx) => Some("kvm_intel"),
        Some(VirtExtension::Svm) => Some("kvm_amd"),
        _ => None,
    };
    let module_ok = match expected {
        Some(m) => i.kvm_modules.iter().any(|x| x == m),
        None => i
            .kvm_modules
            .iter()
            .any(|x| x == "kvm_intel" || x == "kvm_amd"),
    };
    checks.push(check(
        GateCheckId::KvmModule,
        Some(module_ok),
        if i.kvm_modules.is_empty() {
            "neither kvm_intel nor kvm_amd is loaded".into()
        } else {
            format!("loaded KVM modules: {}", i.kvm_modules.join(", "))
        },
        match expected {
            Some("kvm_intel") => "load kvm_intel; if it fails, VT-x is disabled in the firmware",
            Some(_) => "load kvm_amd; if it fails, SVM is disabled in the firmware",
            None => "load kvm_intel or kvm_amd after enabling hardware virtualization",
        },
    ));
    HostGate {
        passed: checks.iter().all(|c| c.status == CheckStatus::Pass),
        checks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const UBUNTU: &str = include_str!("../tests/fixtures/os-release.ubuntu-26.04");

    #[test]
    fn assignments_of_default_files() {
        // /etc/default/ufw and /etc/ufw/ufw.conf as shipped on Ubuntu 26.04.
        let a = parse_assignments(
            "# comment\nIPV6=yes\nDEFAULT_INPUT_POLICY=\"DROP\"\n\n  ENABLED=no\nexport GRUB_TIMEOUT='0'\nbad key=1\n=x\nnoequals\nGRUB_CMDLINE=\"$X quiet\"\nIPV6=no\n",
        );
        assert_eq!(
            a.get("DEFAULT_INPUT_POLICY").map(String::as_str),
            Some("DROP")
        );
        assert_eq!(a.get("ENABLED").map(String::as_str), Some("no"));
        assert_eq!(a.get("GRUB_TIMEOUT").map(String::as_str), Some("0"));
        assert_eq!(a.get("GRUB_CMDLINE").map(String::as_str), Some("$X quiet"));
        // The last assignment wins.
        assert_eq!(a.get("IPV6").map(String::as_str), Some("no"));
        assert_eq!(a.len(), 5);
        // os-release goes through the same parser.
        assert_eq!(parse_os_release(UBUNTU).fields, parse_assignments(UBUNTU));
    }

    fn good() -> GateInputs {
        GateInputs {
            os_release: Ok(parse_os_release(UBUNTU)),
            arch: Some("x86_64".into()),
            cpu_virt: Some(VirtExtension::Svm),
            dev_kvm: true,
            kvm_modules: vec!["kvm_amd".into()],
        }
    }

    #[test]
    fn parses_ubuntu() {
        let os = parse_os_release(UBUNTU);
        assert_eq!(os.id, "ubuntu");
        assert_eq!(os.version_id.as_deref(), Some("26.04"));
        assert_eq!(os.pretty_name.as_deref(), Some("Ubuntu 26.04.1 LTS"));
        assert_eq!(os.codename.as_deref(), Some("resolute"));
        assert_eq!(os.id_like, vec!["debian"]);
        assert_eq!(os.display(), "Ubuntu 26.04.1 LTS");
    }

    #[test]
    fn parses_quoting_and_junk() {
        let os = parse_os_release(
            "# c\nNAME='Deb ian'\nBAD LINE\n=x\nK-Y=1\nPRETTY_NAME=\"a \\\"b\\\" \\\\c\"\nVERSION_ID=\nID_LIKE=\"\"\n",
        );
        assert_eq!(os.id, "linux");
        assert_eq!(os.fields["NAME"], "Deb ian");
        assert_eq!(os.pretty_name.as_deref(), Some("a \"b\" \\c"));
        assert!(!os.fields.contains_key("K-Y"));
        assert_eq!(os.version_id, None);
        assert_eq!(os.display(), "a \"b\" \\c");
        let bare = parse_os_release("ID=debian\nVERSION_ID=13\n");
        assert_eq!(bare.display(), "debian 13");
        assert_eq!(parse_os_release("ID=arch").display(), "arch");
    }

    #[test]
    fn gate_passes_on_supported_host() {
        let g = evaluate_gate(&good());
        assert!(g.passed, "{:?}", g.reasons());
        assert_eq!(g.checks.len(), 6);
        assert!(g.reasons().is_empty());
        assert!(g.checks.iter().all(|c| c.remedy.is_empty()));
    }

    #[test]
    fn gate_rejects_other_distributions_and_versions() {
        let mut i = good();
        i.os_release = Ok(parse_os_release(include_str!(
            "../tests/fixtures/os-release.ubuntu-24.04"
        )));
        let g = evaluate_gate(&i);
        assert!(!g.passed);
        assert_eq!(g.failures().len(), 1);
        assert_eq!(g.failures()[0].id, GateCheckId::OsVersion);
        assert!(g.reasons()[0].contains("\"24.04\""));
        i.os_release = Ok(parse_os_release("ID=debian\nVERSION_ID=\"13\"\n"));
        let ids: Vec<_> = evaluate_gate(&i).failures().iter().map(|c| c.id).collect();
        assert_eq!(ids, vec![GateCheckId::OsId, GateCheckId::OsVersion]);
        i.os_release = Err("not found".into());
        let g = evaluate_gate(&i);
        assert_eq!(g.failures().len(), 2);
        assert!(
            g.failures()
                .iter()
                .all(|c| c.status == CheckStatus::Unknown)
        );
    }

    #[test]
    fn gate_rejects_arch_and_virtualization() {
        let mut i = good();
        i.arch = Some("aarch64".into());
        i.cpu_virt = Some(VirtExtension::None);
        i.dev_kvm = false;
        i.kvm_modules = vec![];
        let g = evaluate_gate(&i);
        let ids: Vec<_> = g.failures().iter().map(|c| c.id).collect();
        assert_eq!(
            ids,
            vec![
                GateCheckId::Architecture,
                GateCheckId::CpuVirtualization,
                GateCheckId::KvmDevice,
                GateCheckId::KvmModule
            ]
        );
        assert!(g.reasons().iter().any(|r| r.contains("firmware")));
        i.arch = None;
        i.cpu_virt = None;
        let g = evaluate_gate(&i);
        assert_eq!(g.checks[2].status, CheckStatus::Unknown);
        assert_eq!(g.checks[3].status, CheckStatus::Unknown);
    }

    #[test]
    fn gate_module_must_match_vendor() {
        let mut i = good();
        i.cpu_virt = Some(VirtExtension::Vmx);
        let g = evaluate_gate(&i);
        assert_eq!(g.failures()[0].id, GateCheckId::KvmModule);
        assert!(g.failures()[0].remedy.contains("kvm_intel"));
        i.kvm_modules = vec!["kvm_intel".into()];
        assert!(evaluate_gate(&i).passed);
        i.cpu_virt = None;
        let g = evaluate_gate(&i);
        assert_eq!(g.checks[5].status, CheckStatus::Pass);
        i.kvm_modules.clear();
        assert!(
            evaluate_gate(&i)
                .failures()
                .iter()
                .any(|c| c.remedy.contains("kvm_intel or kvm_amd"))
        );
        i.cpu_virt = Some(VirtExtension::Svm);
        assert!(
            evaluate_gate(&i)
                .failures()
                .iter()
                .any(|c| c.remedy.contains("kvm_amd"))
        );
    }

    #[test]
    fn gate_serializes() {
        let g = evaluate_gate(&good());
        let s = serde_json::to_string(&g).unwrap();
        assert!(s.contains("\"cpu_virtualization\""));
        let back: HostGate = serde_json::from_str(&s).unwrap();
        assert_eq!(back, g);
    }
}
