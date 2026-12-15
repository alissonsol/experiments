//! Requirements: PRE-002, UPD-002, APP-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42972285-bac5-4602-b4c7-1e04a9f3fb73
//!
//! `InstallPackages` and `AptUpgrade` (design 8, 9, 22). apt runs inside a
//! transient `systemd-run --unit=vopnsense-apt-<id> --wait --pipe` unit
//! because the helper's sandbox keeps `/usr` read-only. Package names were
//! admitted against the prerequisite allowlist or the helper's own
//! `apt list --upgradable` ([`upgradable`]). `APT::Get::Always-Include-Phased-Updates`
//! follows the operator's choice; release upgrades are never performed.

use super::{OpContext, Warnings, done};
use crate::allowlist::{transient_unit, unit_suffix_from_request};
use crate::commands;
use crate::error::OpError;
use vop_contracts::privileged::{AptMode, PrivOutput, validate_package_name};

/// Parses `apt list --upgradable` output (`name/suite version arch [...]`)
/// into package names; lines that are not package entries are skipped.
pub fn parse_upgradable(text: &str) -> Vec<String> {
    let mut out: Vec<String> = text
        .lines()
        .filter_map(|l| l.split_once('/').map(|(name, _)| name.trim()))
        .filter(|name| validate_package_name(name).is_ok())
        .map(str::to_owned)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// The helper's own list of upgradable packages.
pub(super) async fn upgradable(ctx: &OpContext) -> Result<Vec<String>, OpError> {
    let out = ctx.run(commands::apt_list_upgradable(), &[]).await?;
    Ok(parse_upgradable(&out.stdout_text()))
}

pub(super) async fn install(
    ctx: &OpContext,
    request_id: &str,
    names: &[String],
) -> Result<PrivOutput, OpError> {
    let unit = transient_unit("apt", &unit_suffix_from_request(request_id))?;
    let mut w = Warnings::default();
    ctx.run_tolerant(commands::apt_update(&format!("{unit}-update")), &[], &mut w)
        .await;
    ctx.run(commands::apt_install(&unit, names), &[]).await?;
    Ok(done(format!("installed {}{}", names.join(" "), w.suffix())))
}

pub(super) async fn upgrade(
    ctx: &OpContext,
    request_id: &str,
    mode: AptMode,
    phased: bool,
) -> Result<PrivOutput, OpError> {
    let unit = transient_unit("apt", &unit_suffix_from_request(request_id))?;
    ctx.run(commands::apt_update(&format!("{unit}-update")), &[])
        .await?;
    ctx.run(commands::apt_upgrade(&unit, mode, phased), &[])
        .await?;
    Ok(done(format!(
        "{} completed (phased updates {})",
        match mode {
            AptMode::Safe => "upgrade",
            AptMode::Full => "dist-upgrade",
        },
        if phased { "included" } else { "excluded" }
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse() {
        let text = "Listing... Done\nbash/resolute-updates 5.3-1 amd64 [upgradable from: 5.2-1]\nlibc6/resolute 2.42 amd64 [upgradable from: 2.41]\nWARNING: x\nBAD/x\nbash/other\n";
        assert_eq!(parse_upgradable(text), vec!["bash", "libc6"]);
    }
}
