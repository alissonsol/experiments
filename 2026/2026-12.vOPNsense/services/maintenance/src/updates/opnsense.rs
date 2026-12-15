//! Requirements: UPD-001, UPD-003, IMG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426bc9a8-3f8c-4c2c-8c76-045cd2016c0f
//! Parsers for the OPNsense firmware API: `/api/core/firmware/status`
//! (update discovery) and `/api/core/firmware/upgradestatus` (progress of a
//! running update). OPNsense returns many numeric fields as strings
//! (`"needs_reboot": "1"`), so the parsers read through `serde_json::Value`
//! and accept both forms.

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::error::{MaintenanceError, MaintenanceResult};

/// `status` field of the firmware status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FirmwareState {
    /// No updates.
    None,
    /// Updates within the current series.
    Update,
    /// A major upgrade (new series) is available.
    Upgrade,
    /// The check failed (mirror unreachable, repository error).
    Error,
}

/// What happens to a package in the pending update.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageAction {
    /// Upgraded.
    Upgrade,
    /// Newly installed.
    New,
    /// Reinstalled.
    Reinstall,
    /// Removed.
    Remove,
    /// Downgraded (never applied silently, UPD-003).
    Downgrade,
}

/// One package of a pending firmware update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwarePackage {
    /// Package name.
    pub name: String,
    /// Action.
    pub action: PackageAction,
    /// Installed version.
    pub current: Option<String>,
    /// Version after the update.
    pub new: Option<String>,
}

/// Parsed `/api/core/firmware/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FirmwareStatus {
    /// Overall state.
    pub state: FirmwareState,
    /// Installed product version.
    pub product_version: Option<String>,
    /// Latest version in the series, when reported.
    pub product_latest: Option<String>,
    /// FreeBSD version string (`FreeBSD 15.0-RELEASE-p2`).
    pub os_version: Option<String>,
    /// The pending update requires a reboot.
    pub needs_reboot: bool,
    /// Major upgrade target version, when offered.
    pub major_upgrade: Option<String>,
    /// The major upgrade requires a reboot.
    pub major_needs_reboot: bool,
    /// Download size text.
    pub download_size: Option<String>,
    /// Last check time text as reported by the guest.
    pub last_check: Option<String>,
    /// Status message.
    pub message: Option<String>,
    /// Whether the mirror connection and repository were usable.
    pub repository_ok: bool,
    /// Pending packages.
    pub packages: Vec<FirmwarePackage>,
}

impl FirmwareStatus {
    /// Pending package with this name.
    pub fn package(&self, name: &str) -> Option<&FirmwarePackage> {
        self.packages.iter().find(|p| p.name == name)
    }

    /// Target version of the `opnsense` core package, or `product_latest`.
    pub fn target_version(&self) -> Option<&str> {
        self.package("opnsense")
            .and_then(|p| p.new.as_deref())
            .or(self.product_latest.as_deref())
    }

    /// True if the update contains downgrades.
    pub fn has_downgrades(&self) -> bool {
        self.packages
            .iter()
            .any(|p| p.action == PackageAction::Downgrade)
    }
}

fn text(v: &Value, key: &str) -> Option<String> {
    match v.get(key)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_owned()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn flag(v: &Value, key: &str) -> bool {
    match v.get(key) {
        Some(Value::Bool(b)) => *b,
        Some(Value::Number(n)) => n.as_i64().is_some_and(|x| x != 0),
        Some(Value::String(s)) => matches!(s.trim(), "1" | "true" | "yes"),
        _ => false,
    }
}

fn packages(
    v: &Value,
    key: &str,
    action: PackageAction,
    out: &mut Vec<FirmwarePackage>,
) -> MaintenanceResult<()> {
    let Some(list) = v.get(key) else {
        return Ok(());
    };
    let Value::Array(items) = list else {
        return Err(MaintenanceError::parse(
            "firmware status",
            format!("{key} is not an array"),
        ));
    };
    for item in items {
        let name = text(item, "name").ok_or_else(|| {
            MaintenanceError::parse("firmware status", format!("{key} entry without name"))
        })?;
        let (current, new) = match action {
            PackageAction::Upgrade | PackageAction::Downgrade => {
                (text(item, "current_version"), text(item, "new_version"))
            }
            PackageAction::New => (
                None,
                text(item, "version").or_else(|| text(item, "new_version")),
            ),
            PackageAction::Reinstall => {
                let v = text(item, "version").or_else(|| text(item, "current_version"));
                (v.clone(), v)
            }
            PackageAction::Remove => (
                text(item, "version").or_else(|| text(item, "current_version")),
                None,
            ),
        };
        out.push(FirmwarePackage {
            name,
            action,
            current,
            new,
        });
    }
    Ok(())
}

/// Parses the JSON body of `/api/core/firmware/status`.
pub fn parse_firmware_status(json: &str) -> MaintenanceResult<FirmwareStatus> {
    let v: Value =
        serde_json::from_str(json).map_err(|e| MaintenanceError::parse("firmware status", e))?;
    if !v.is_object() {
        return Err(MaintenanceError::parse(
            "firmware status",
            "not a JSON object",
        ));
    }
    let state = match text(&v, "status").as_deref() {
        Some("none") => FirmwareState::None,
        Some("update") => FirmwareState::Update,
        Some("upgrade") => FirmwareState::Upgrade,
        Some("error") => FirmwareState::Error,
        other => {
            return Err(MaintenanceError::parse(
                "firmware status",
                format!("unknown status {other:?}"),
            ));
        }
    };
    let mut pkgs = Vec::new();
    packages(&v, "upgrade_packages", PackageAction::Upgrade, &mut pkgs)?;
    packages(&v, "new_packages", PackageAction::New, &mut pkgs)?;
    packages(
        &v,
        "reinstall_packages",
        PackageAction::Reinstall,
        &mut pkgs,
    )?;
    packages(&v, "remove_packages", PackageAction::Remove, &mut pkgs)?;
    packages(
        &v,
        "downgrade_packages",
        PackageAction::Downgrade,
        &mut pkgs,
    )?;
    let product = v.get("product");
    let product_version =
        text(&v, "product_version").or_else(|| product.and_then(|p| text(p, "product_version")));
    let product_latest = product.and_then(|p| text(p, "product_latest"));
    let repository_ok = text(&v, "connection").as_deref() != Some("error")
        && !matches!(
            text(&v, "repository").as_deref(),
            Some("error" | "untrusted" | "revoked" | "incomplete")
        )
        && state != FirmwareState::Error;
    Ok(FirmwareStatus {
        state,
        product_version,
        product_latest,
        os_version: text(&v, "os_version"),
        needs_reboot: flag(&v, "needs_reboot"),
        major_upgrade: text(&v, "upgrade_major_version"),
        major_needs_reboot: flag(&v, "upgrade_needs_reboot"),
        download_size: text(&v, "download_size"),
        last_check: text(&v, "last_check"),
        message: text(&v, "status_msg"),
        repository_ok,
        packages: pkgs,
    })
}

/// State of a running firmware action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpgradeProgressState {
    /// Still running.
    Running,
    /// Finished without reboot.
    Done,
    /// Finished; the guest reboots.
    Reboot,
    /// Failed.
    Error,
}

/// Parsed `/api/core/firmware/upgradestatus`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeProgress {
    /// State.
    pub state: UpgradeProgressState,
    /// Last log lines (at most [`LOG_TAIL_LINES`]).
    pub log_tail: Vec<String>,
}

/// Number of log lines kept in [`UpgradeProgress::log_tail`].
pub const LOG_TAIL_LINES: usize = 20;

/// Parses the JSON body of `/api/core/firmware/upgradestatus`. The log is
/// also scanned for `***DONE***`/`***REBOOT***` markers, which older
/// releases print before the status flips.
pub fn parse_upgrade_status(json: &str) -> MaintenanceResult<UpgradeProgress> {
    let v: Value =
        serde_json::from_str(json).map_err(|e| MaintenanceError::parse("upgrade status", e))?;
    let log = text(&v, "log").unwrap_or_default();
    let mut state = match text(&v, "status").as_deref() {
        Some("running") => UpgradeProgressState::Running,
        Some("done") => UpgradeProgressState::Done,
        Some("reboot") => UpgradeProgressState::Reboot,
        Some("error") => UpgradeProgressState::Error,
        other => {
            return Err(MaintenanceError::parse(
                "upgrade status",
                format!("unknown status {other:?}"),
            ));
        }
    };
    if state == UpgradeProgressState::Running {
        if log.contains("***REBOOT***") {
            state = UpgradeProgressState::Reboot;
        } else if log.contains("***DONE***") {
            state = UpgradeProgressState::Done;
        }
    }
    let lines: Vec<&str> = log.lines().filter(|l| !l.trim().is_empty()).collect();
    let start = lines.len().saturating_sub(LOG_TAIL_LINES);
    Ok(UpgradeProgress {
        state,
        log_tail: lines[start..].iter().map(|s| (*s).to_owned()).collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_update_status() {
        let s = parse_firmware_status(include_str!("../testdata/opnsense_firmware_status.json"))
            .unwrap();
        assert_eq!(s.state, FirmwareState::Update);
        assert_eq!(s.product_version.as_deref(), Some("26.7.1"));
        assert_eq!(s.product_latest.as_deref(), Some("26.7.2"));
        assert_eq!(s.target_version(), Some("26.7.2"));
        assert!(s.needs_reboot);
        assert!(s.repository_ok);
        assert_eq!(s.major_upgrade, None);
        assert_eq!(s.packages.len(), 9);
        let squid = s.package("squid").unwrap();
        assert_eq!(
            (squid.current.as_deref(), squid.new.as_deref()),
            (Some("7.1"), Some("7.1_1"))
        );
        assert_eq!(
            s.package("py311-legacy").unwrap().action,
            PackageAction::Remove
        );
        assert_eq!(
            s.package("py311-cryptography-vectors")
                .unwrap()
                .new
                .as_deref(),
            Some("45.0.7")
        );
        assert!(!s.has_downgrades());
        assert_eq!(s.os_version.as_deref(), Some("FreeBSD 15.0-RELEASE-p2"));
    }

    #[test]
    fn parses_major_and_none() {
        let s = parse_firmware_status(include_str!(
            "../testdata/opnsense_firmware_status_major.json"
        ))
        .unwrap();
        assert_eq!(s.state, FirmwareState::Upgrade);
        assert_eq!(s.major_upgrade.as_deref(), Some("27.1"));
        assert!(s.major_needs_reboot);
        assert!(!s.needs_reboot);
        assert_eq!(s.target_version(), None);
        let s = parse_firmware_status(include_str!(
            "../testdata/opnsense_firmware_status_none.json"
        ))
        .unwrap();
        assert_eq!(s.state, FirmwareState::None);
        assert!(s.packages.is_empty());
    }

    #[test]
    fn firmware_status_errors_and_variants() {
        assert!(parse_firmware_status("[]").is_err());
        assert!(parse_firmware_status("nope").is_err());
        assert!(parse_firmware_status(r#"{"status":"weird"}"#).is_err());
        assert!(parse_firmware_status(r#"{"status":"update","upgrade_packages":{}}"#).is_err());
        assert!(
            parse_firmware_status(r#"{"status":"update","upgrade_packages":[{"x":1}]}"#).is_err()
        );
        let s = parse_firmware_status(
            r#"{"status":"error","connection":"error","needs_reboot":true,
                "reinstall_packages":[{"name":"a","version":"1"}],
                "downgrade_packages":[{"name":"b","current_version":"2","new_version":"1"}]}"#,
        )
        .unwrap();
        assert!(!s.repository_ok);
        assert!(s.needs_reboot);
        assert!(s.has_downgrades());
        assert_eq!(s.package("a").unwrap().current.as_deref(), Some("1"));
        let s = parse_firmware_status(
            r#"{"status":"none","repository":"untrusted","needs_reboot":"x"}"#,
        )
        .unwrap();
        assert!(!s.repository_ok);
        assert!(!s.needs_reboot);
    }

    #[test]
    fn parses_upgrade_progress() {
        let p =
            parse_upgrade_status(include_str!("../testdata/opnsense_upgradestatus.json")).unwrap();
        assert_eq!(p.state, UpgradeProgressState::Running);
        assert_eq!(
            p.log_tail.last().map(String::as_str),
            Some("[1/7] Upgrading curl from 8.17.0 to 8.17.0_1...")
        );
        let p = parse_upgrade_status(r#"{"status":"running","log":"x\n***REBOOT***\n"}"#).unwrap();
        assert_eq!(p.state, UpgradeProgressState::Reboot);
        let p = parse_upgrade_status(r#"{"status":"running","log":"x\n***DONE***\n"}"#).unwrap();
        assert_eq!(p.state, UpgradeProgressState::Done);
        assert_eq!(
            parse_upgrade_status(r#"{"status":"done"}"#).unwrap().state,
            UpgradeProgressState::Done
        );
        assert_eq!(
            parse_upgrade_status(r#"{"status":"reboot"}"#)
                .unwrap()
                .state,
            UpgradeProgressState::Reboot
        );
        assert_eq!(
            parse_upgrade_status(r#"{"status":"error"}"#).unwrap().state,
            UpgradeProgressState::Error
        );
        assert!(parse_upgrade_status(r#"{"status":"?"}"#).is_err());
        assert!(parse_upgrade_status("{").is_err());
        let long: String = (0..50).map(|i| format!("line {i}\\n")).collect();
        let p = parse_upgrade_status(&format!(r#"{{"status":"running","log":"{long}"}}"#)).unwrap();
        assert_eq!(p.log_tail.len(), LOG_TAIL_LINES);
        assert_eq!(p.log_tail[0], "line 30");
    }
}
