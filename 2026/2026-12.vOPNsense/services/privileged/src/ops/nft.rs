//! Requirements: FAIL-003, FAIL-004, NET-007, APP-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429e4778-cf40-4c27-ae0a-9c4b8e549f97
//!
//! `NftApply` (design 8): only tables named `vopnsense_*` whose script
//! passes the contract's allowlist grammar (`validate_ruleset`, checked at
//! admission). The script is written to a helper-private file, checked with
//! `nft -c -f`, applied atomically with `nft -f`, and persisted to
//! `/etc/nftables.d/<table>.nft` so the boot guard and the route guard
//! can be re-applied at helper start ([`apply_boot_guard`], design 4.2;
//! `vopnsense-boot-guard.service` loads both files at boot). The helper
//! start also turns bridge netfilter off again while a topology is
//! applied (the route guard needs it off; `sysctl -w` does not survive a
//! reboot).
//!
//! The boot guard is for the time before enforcement exists. Once the
//! controller has released it, a helper that merely restarts (an upgrade, a
//! crash) must not load it again: that would cut all bridged traffic of the
//! running VM. Releasing it therefore leaves a marker in the helper's
//! private `/run` directory, which survives a restart of the helper and is
//! gone after a reboot. Without a marker that checks out, the guard loads.
//!
//! Only scripts that leave the table *declared* ([`declares_table`]) are
//! persisted. A script that only flushes or deletes a table is applied but
//! never replaces the persisted definition of the boot guard (FAIL-003: a
//! guard must exist at every boot); for other tables, the route guard
//! `inet vopnsense_failclosed` included, a deleting script removes the
//! persisted file (deactivate-and-restore).

use super::{OpContext, done};
use crate::commands;
use crate::error::OpError;
pub use crate::fallback_profile::ROUTE_GUARD_TABLE;
use crate::fsutil::read_text_no_follow;
use vop_contracts::privileged::{PrivOutput, validate_ruleset};

/// Content of the marker of a released boot guard.
const RELEASED: &str = "released\n";

/// What [`apply_boot_guard`] did with the boot guard.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GuardAtStart {
    /// No persisted definition (never activated, or deactivated).
    Absent,
    /// Loaded.
    Applied,
    /// The controller released it since this boot: left as it is.
    Released,
}

/// True only for an intact marker in an intact private directory. Anything
/// else counts as "not released" (FAIL-003).
pub(super) fn guard_released(ctx: &OpContext) -> bool {
    let paths = &ctx.cfg.paths;
    crate::safedir::check_private_tree(&paths.run_dir).is_ok()
        && read_text_no_follow(&paths.guard_released_file(), 64).is_ok_and(|t| t == RELEASED)
}

fn mark_released(ctx: &OpContext) -> Result<(), OpError> {
    let paths = &ctx.cfg.paths;
    crate::safedir::ensure_private_dir(&paths.run_dir, 0o700)
        .map_err(|e| OpError::io(&paths.run_dir, e))?;
    ctx.write_file(&paths.guard_released_file(), RELEASED.as_bytes(), 0o600)
}

/// Table applied at boot before the controller starts the guest.
pub const BOOT_GUARD_TABLE: &str = vop_contracts::privileged::NFT_BOOT_GUARD_TABLE;

/// Idempotent script that removes the route guard (`inet
/// vopnsense_failclosed`) whether or not it is loaded, without touching
/// its persisted file: the fail-open fallback deletes the table while it
/// routes, and a reboot during fail-open comes back closed (FAIL-003).
pub(super) fn route_guard_removal() -> String {
    format!("table inet {ROUTE_GUARD_TABLE} {{\n}}\ndelete table inet {ROUTE_GUARD_TABLE}\n")
}

/// Checks and applies a validated ruleset for `table` (no persistence).
pub(super) async fn check_and_load(
    ctx: &OpContext,
    table: &str,
    ruleset: &str,
) -> Result<(), OpError> {
    let scratch = ctx.cfg.paths.scratch_dir().join(format!("{table}.nft"));
    ctx.write_file(&scratch, ruleset.as_bytes(), 0o600)?;
    let result = async {
        ctx.run(commands::nft_check(&scratch), &["-f"]).await?;
        ctx.run(commands::nft_apply(&scratch), &["-f"]).await
    }
    .await;
    let _ = ctx.remove_file(&scratch);
    result.map(|_| ())
}

/// Checks a validated ruleset for `table` with `nft -c` only (dry run, no
/// change; a scratch name of its own so it never meets an apply).
pub(super) async fn check_only(ctx: &OpContext, table: &str, ruleset: &str) -> Result<(), OpError> {
    let scratch = ctx
        .cfg
        .paths
        .scratch_dir()
        .join(format!("{table}.check.nft"));
    ctx.write_file(&scratch, ruleset.as_bytes(), 0o600)?;
    let result = ctx.run(commands::nft_check(&scratch), &["-f"]).await;
    let _ = ctx.remove_file(&scratch);
    result.map(|_| ())
}

/// Top-level statements of an nft script: the first words of each
/// statement at brace depth 0 (comments stripped, `;` and newlines
/// separate statements), with a flag telling whether it opened a block.
fn top_level_statements(script: &str) -> Vec<(Vec<String>, bool)> {
    let mut out = Vec::new();
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    let mut depth = 0usize;
    let mut block = false;
    let mut in_str = false;
    let mut chars = script.chars().peekable();
    let flush_word = |word: &mut String, words: &mut Vec<String>, depth: usize| {
        if !word.is_empty() {
            if depth == 0 {
                words.push(std::mem::take(word));
            } else {
                word.clear();
            }
        }
    };
    while let Some(c) = chars.next() {
        if in_str {
            if c == '"' {
                in_str = false;
            }
            continue;
        }
        match c {
            '"' => in_str = true,
            '#' => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        break;
                    }
                }
                flush_word(&mut word, &mut words, depth);
                if depth == 0 && !words.is_empty() {
                    out.push((std::mem::take(&mut words), std::mem::take(&mut block)));
                }
            }
            '{' => {
                flush_word(&mut word, &mut words, depth);
                if depth == 0 {
                    block = true;
                }
                depth += 1;
            }
            '}' => {
                flush_word(&mut word, &mut words, depth);
                depth = depth.saturating_sub(1);
            }
            ';' | '\n' if depth == 0 => {
                flush_word(&mut word, &mut words, depth);
                if !words.is_empty() {
                    out.push((std::mem::take(&mut words), std::mem::take(&mut block)));
                }
            }
            c if c.is_whitespace() => flush_word(&mut word, &mut words, depth),
            c => word.push(c),
        }
    }
    flush_word(&mut word, &mut words, depth);
    if !words.is_empty() {
        out.push((words, block));
    }
    out
}

/// True when the script leaves `table` declared with a definition: its
/// last `table`/`delete table`/`destroy table` statement for the table is
/// a `table ... { ... }` block.
pub fn declares_table(script: &str, table: &str) -> bool {
    let mut declared = false;
    for (words, block) in top_level_statements(script) {
        let names_table = words.last().is_some_and(|w| w == table);
        match words.first().map(String::as_str) {
            Some("table") if names_table && block => declared = true,
            Some("delete" | "destroy") if names_table => declared = false,
            _ => {}
        }
    }
    declared
}

pub(super) async fn apply(
    ctx: &OpContext,
    table: &str,
    ruleset: &str,
) -> Result<PrivOutput, OpError> {
    validate_ruleset(table, ruleset).map_err(|e| OpError::Invalid(e.to_string()))?;
    let declares = declares_table(ruleset, table);
    // The marker goes before the guard loads and comes after it is gone, so
    // an interruption leaves the closed combination. A marker that cannot be
    // removed fails the operation, but only once the guard is loaded.
    let unmarked = if table == BOOT_GUARD_TABLE && declares {
        ctx.remove_file(&ctx.cfg.paths.guard_released_file())
            .map(|_| ())
    } else {
        Ok(())
    };
    check_and_load(ctx, table, ruleset).await?;
    let persisted = ctx.cfg.paths.nft_dir.join(format!("{table}.nft"));
    if declares {
        ctx.write_file(&persisted, ruleset.as_bytes(), 0o600)?;
        unmarked?;
        Ok(done(format!("nftables table {table} applied")))
    } else if table == BOOT_GUARD_TABLE {
        let note = match mark_released(ctx) {
            Ok(()) => String::new(),
            Err(e) => {
                tracing::warn!(error = %e, "release of the boot guard not recorded; the next helper start loads it again");
                format!("; release not recorded: {e}")
            }
        };
        Ok(done(format!(
            "nftables table {table} applied (persisted boot guard definition kept{note})"
        )))
    } else {
        ctx.remove_file(&persisted)?;
        Ok(done(format!(
            "nftables table {table} applied (not persisted)"
        )))
    }
}

/// The persisted definition of `table` (`<nft_dir>/<table>.nft`),
/// validated and required to declare the table; `None` when absent.
pub(super) fn persisted_definition(
    ctx: &OpContext,
    table: &str,
) -> Result<Option<String>, OpError> {
    let path = ctx.cfg.paths.nft_dir.join(format!("{table}.nft"));
    let text = match read_text_no_follow(&path, vop_contracts::privileged::MAX_RULESET_LEN as u64) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(OpError::io(&path, e)),
    };
    validate_ruleset(table, &text)
        .map_err(|e| OpError::Invalid(format!("{}: {e}", path.display())))?;
    if !declares_table(&text, table) {
        return Err(OpError::Invalid(format!(
            "{} does not declare table {table}",
            path.display()
        )));
    }
    Ok(Some(text))
}

/// Re-applies the persisted boot guard (`<nft_dir>/vopnsense_boot_guard.nft`)
/// if present and not released since this boot, then the persisted route guard
/// (`<nft_dir>/vopnsense_failclosed.nft`) if present, unless the helper's
/// fail-open record says the fallback is active (it deleted the route
/// guard on purpose; deactivation loads it again). Returns what happened to
/// the boot guard; a route guard that fails to load is an error like a
/// failing boot guard.
///
/// While a host topology is applied (the helper's topology record
/// exists), it then turns bridge netfilter off again: `br_netfilter`
/// loaded at boot (listed in `modules-load.d`, or loaded by another
/// service before the helper starts) comes back with
/// `bridge-nf-call-*=1`, and the route guard would then drop every bridged
/// LAN/WAN frame (design 12.1). A failure there is logged, not an error:
/// both guards are in place and the host stays closed.
pub async fn apply_boot_guard(ctx: &OpContext) -> Result<GuardAtStart, OpError> {
    let applied = match persisted_definition(ctx, BOOT_GUARD_TABLE)? {
        Some(_) if guard_released(ctx) => GuardAtStart::Released,
        Some(text) => {
            check_and_load(ctx, BOOT_GUARD_TABLE, &text).await?;
            GuardAtStart::Applied
        }
        None => GuardAtStart::Absent,
    };
    // A record that cannot be read counts as no fallback: closing is the
    // safe side.
    let fallback_active = matches!(super::fallback::load_state(ctx), Ok(Some(_)));
    if !fallback_active && let Some(text) = persisted_definition(ctx, ROUTE_GUARD_TABLE)? {
        check_and_load(ctx, ROUTE_GUARD_TABLE, &text)
            .await
            .map_err(|e| OpError::Failed(format!("route guard {ROUTE_GUARD_TABLE}: {e}")))?;
    }
    if ctx.cfg.paths.topology_file().exists() {
        match super::hostnet::disable_bridge_netfilter(ctx).await {
            Ok(keys) if !keys.is_empty() => {
                tracing::info!(keys = %keys.join(", "), "bridge netfilter turned off");
            }
            Ok(_) => {}
            Err(e) => tracing::warn!(
                error = %e,
                "bridge netfilter could not be turned off; bridged LAN/WAN traffic is dropped by the route guard"
            ),
        }
    }
    Ok(applied)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_declaration_detection() {
        let t = "vopnsense_boot_guard";
        assert!(declares_table(
            "table bridge vopnsense_boot_guard {\n chain f { }\n}\n",
            t
        ));
        assert!(declares_table(
            "table bridge vopnsense_boot_guard\ndelete table bridge vopnsense_boot_guard\ntable bridge vopnsense_boot_guard { chain f { type filter hook forward priority 0; policy drop; } }",
            t
        ));
        assert!(!declares_table(
            "delete table bridge vopnsense_boot_guard\n",
            t
        ));
        assert!(!declares_table(
            "flush table bridge vopnsense_boot_guard\n",
            t
        ));
        assert!(!declares_table("table bridge vopnsense_boot_guard\n", t));
        assert!(!declares_table(
            "table bridge vopnsense_boot_guard { }\ndelete table bridge vopnsense_boot_guard;",
            t
        ));
        assert!(!declares_table("table bridge vopnsense_other { }", t));
        // comments and strings do not confuse the scanner
        assert!(declares_table(
            "# delete table bridge vopnsense_boot_guard\ntable bridge vopnsense_boot_guard { chain c { comment \"}{ delete\"; } } # x",
            t
        ));
        assert!(declares_table(
            "table bridge vopnsense_boot_guard { chain c { } }",
            t
        ));
    }

    /// The guard table names live in the contracts; the unit file, the
    /// installer and the tmpfiles entry spell the persisted files out.
    #[test]
    fn packaging_names_the_contract_guard_tables() {
        let unit = include_str!("../../../../packaging/systemd/vopnsense-boot-guard.service");
        let install = include_str!("../../../../packaging/libexec/vopnsense-install");
        let boot = format!("/etc/nftables.d/{BOOT_GUARD_TABLE}.nft");
        let route = format!("/etc/nftables.d/{ROUTE_GUARD_TABLE}.nft");
        assert!(unit.contains(&format!("ExecStart=/usr/sbin/nft -f {boot}\n")));
        assert!(unit.contains(&format!("ExecStart=-/usr/sbin/nft -f {route}\n")));
        assert!(unit.contains(&format!("ConditionPathExists={boot}\n")));
        assert!(unit.contains(&format!("nft -f {route}'")), "ExecReload");
        assert!(install.contains(&format!("readonly BOOT_GUARD_NFT=\"{boot}\"")));
        assert!(install.contains(&format!("readonly ROUTE_GUARD_NFT=\"{route}\"")));
        assert_eq!(
            vop_contracts::privileged::NFT_APPROVAL_EXEMPT_TABLES,
            [BOOT_GUARD_TABLE, ROUTE_GUARD_TABLE]
        );
    }

    #[test]
    fn route_guard_removal_is_valid_and_deletes() {
        let r = route_guard_removal();
        validate_ruleset(ROUTE_GUARD_TABLE, &r).expect("grammar");
        assert!(!declares_table(&r, ROUTE_GUARD_TABLE));
        assert!(r.ends_with("delete table inet vopnsense_failclosed\n"));
    }
}
