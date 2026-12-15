//! Requirements: FAIL-003, FAIL-004, NET-007, APP-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429e4778-cf40-4c27-ae0a-9c4b8e549f97
//!
//! `NftApply` (design 8): only tables named `vopnsense_*` whose script
//! passes the contract's allowlist grammar (`validate_ruleset`, checked at
//! admission). The script is written to a helper-private file, checked with
//! `nft -c -f`, applied atomically with `nft -f`, and persisted to
//! `/etc/nftables.d/<table>.nft` so the boot guard can be re-applied at
//! helper start ([`apply_boot_guard`], design 4.2).
//!
//! Only scripts that leave the table *declared* ([`declares_table`]) are
//! persisted. A script that only flushes or deletes a table is applied but
//! never replaces the persisted definition of the boot guard (FAIL-003: a
//! guard must exist at every boot); for other tables a deleting script
//! removes the persisted file.

use super::{OpContext, done};
use crate::commands;
use crate::error::OpError;
use crate::fsutil::read_text_no_follow;
use vop_contracts::privileged::{PrivOutput, validate_ruleset};

/// Table applied at boot before the controller starts the guest.
pub const BOOT_GUARD_TABLE: &str = "vopnsense_boot_guard";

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
    check_and_load(ctx, table, ruleset).await?;
    let persisted = ctx.cfg.paths.nft_dir.join(format!("{table}.nft"));
    if declares_table(ruleset, table) {
        ctx.write_file(&persisted, ruleset.as_bytes(), 0o600)?;
        Ok(done(format!("nftables table {table} applied")))
    } else if table == BOOT_GUARD_TABLE {
        Ok(done(format!(
            "nftables table {table} applied (persisted boot guard definition kept)"
        )))
    } else {
        ctx.remove_file(&persisted)?;
        Ok(done(format!(
            "nftables table {table} applied (not persisted)"
        )))
    }
}

/// Re-applies the persisted boot guard (`<nft_dir>/vopnsense_boot_guard.nft`)
/// if present. Returns whether a guard was applied.
pub async fn apply_boot_guard(ctx: &OpContext) -> Result<bool, OpError> {
    let path = ctx
        .cfg
        .paths
        .nft_dir
        .join(format!("{BOOT_GUARD_TABLE}.nft"));
    let text = match read_text_no_follow(&path, vop_contracts::privileged::MAX_RULESET_LEN as u64) {
        Ok(t) => t,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(e) => return Err(OpError::io(&path, e)),
    };
    validate_ruleset(BOOT_GUARD_TABLE, &text).map_err(|e| OpError::Invalid(e.to_string()))?;
    if !declares_table(&text, BOOT_GUARD_TABLE) {
        return Err(OpError::Invalid(format!(
            "{} does not declare table {BOOT_GUARD_TABLE}",
            path.display()
        )));
    }
    check_and_load(ctx, BOOT_GUARD_TABLE, &text).await?;
    Ok(true)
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
}
