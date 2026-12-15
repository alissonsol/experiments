//! Requirements: PRE-003, PRE-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429fa876-5fed-4fea-87d6-7fe98274db38
//!
//! Required plugin set and its installation plan (design 11.2 step 5):
//! `os-squid`, `os-c-icap`, `os-clamav`. Suricata is in core. No other
//! plugin is installed and nothing is substituted (no `-devel` or
//! alternative proxy/AV package stands in for a missing one, PRE-005).

pub use crate::compat::REQUIRED_PLUGINS;
use serde::{Deserialize, Serialize};

/// A package or plugin as reported by `/api/core/firmware/info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageInfo {
    /// Name.
    pub name: String,
    /// Version.
    pub version: Option<String>,
    /// Installed.
    pub installed: bool,
}

/// Plugin errors.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PluginError {
    /// A required plugin is not offered by the catalog.
    #[error("required plugins not offered by the official catalog: {0:?} (no substitute is used)")]
    NotAvailable(Vec<String>),
    /// Required plugins are missing after installation.
    #[error("required plugins not installed: {0:?}")]
    Missing(Vec<String>),
    /// Invalid package name.
    #[error("invalid package name {0:?}")]
    InvalidName(String),
}

/// Validates an OPNsense plugin name (`os-[a-z0-9-]+`).
pub fn validate_plugin_name(name: &str) -> Result<(), PluginError> {
    let ok = name.len() <= 64
        && name.strip_prefix("os-").is_some_and(|r| {
            !r.is_empty()
                && !r.starts_with('-')
                && r.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        });
    if ok {
        Ok(())
    } else {
        Err(PluginError::InvalidName(name.to_owned()))
    }
}

/// Installation plan.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PluginPlan {
    /// Plugins to install, in order.
    pub install: Vec<String>,
    /// Required plugins already installed, with versions.
    pub already_installed: Vec<(String, Option<String>)>,
}

impl PluginPlan {
    /// Nothing to do.
    pub fn is_complete(&self) -> bool {
        self.install.is_empty()
    }
}

/// Plans the installation of the required set from the plugin catalog.
/// Fails if any required plugin is not offered.
pub fn install_plan(catalog: &[PackageInfo]) -> Result<PluginPlan, PluginError> {
    let mut plan = PluginPlan::default();
    let mut missing = Vec::new();
    for name in REQUIRED_PLUGINS {
        match catalog.iter().find(|p| p.name == name) {
            Some(p) if p.installed => plan
                .already_installed
                .push((p.name.clone(), p.version.clone())),
            Some(p) => plan.install.push(p.name.clone()),
            None => missing.push(name.to_owned()),
        }
    }
    if missing.is_empty() {
        Ok(plan)
    } else {
        Err(PluginError::NotAvailable(missing))
    }
}

/// Verifies that every required plugin is installed; returns versions.
pub fn verify_installed(catalog: &[PackageInfo]) -> Result<Vec<(String, String)>, PluginError> {
    let mut out = Vec::new();
    let mut missing = Vec::new();
    for name in REQUIRED_PLUGINS {
        match catalog.iter().find(|p| p.name == name && p.installed) {
            Some(p) => out.push((p.name.clone(), p.version.clone().unwrap_or_default())),
            None => missing.push(name.to_owned()),
        }
    }
    if missing.is_empty() {
        Ok(out)
    } else {
        Err(PluginError::Missing(missing))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(name: &str, installed: bool) -> PackageInfo {
        PackageInfo {
            name: name.into(),
            version: Some("1.0".into()),
            installed,
        }
    }

    #[test]
    fn names() {
        for ok in REQUIRED_PLUGINS {
            validate_plugin_name(ok).expect(ok);
        }
        for bad in ["squid", "os-", "os--x", "os-Squid", "os-a;b", "os-a b"] {
            assert!(validate_plugin_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn plan_and_verify() {
        let catalog = vec![
            p("os-squid", true),
            p("os-c-icap", false),
            p("os-clamav", false),
            p("os-squid-devel", false),
        ];
        let plan = install_plan(&catalog).expect("plan");
        assert_eq!(plan.install, vec!["os-c-icap", "os-clamav"]);
        assert_eq!(
            plan.already_installed,
            vec![("os-squid".to_owned(), Some("1.0".to_owned()))]
        );
        assert!(!plan.is_complete());
        assert_eq!(
            verify_installed(&catalog),
            Err(PluginError::Missing(vec![
                "os-c-icap".into(),
                "os-clamav".into()
            ]))
        );
        let done: Vec<_> = REQUIRED_PLUGINS.iter().map(|n| p(n, true)).collect();
        assert!(install_plan(&done).expect("plan").is_complete());
        assert_eq!(verify_installed(&done).expect("ok").len(), 3);
        // A -devel variant never substitutes.
        let devel = vec![
            p("os-squid-devel", false),
            p("os-c-icap", false),
            p("os-clamav", false),
        ];
        assert_eq!(
            install_plan(&devel),
            Err(PluginError::NotAvailable(vec!["os-squid".into()]))
        );
    }
}
