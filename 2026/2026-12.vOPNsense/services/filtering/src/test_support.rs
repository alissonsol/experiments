//! Requirements: SEC-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420885e1-5e2f-4980-9576-21c884604ac7
//!
//! Shared unit-test helpers.

use crate::inventory::InventoryRule;
use crate::rules::{RuleAction, RuleOrigin};
use vop_domain::units::UtcTimestamp;

/// 2026-12-13T10:15:42Z.
pub fn ts() -> UtcTimestamp {
    UtcTimestamp::parse_rfc3339("2026-12-13T10:15:42Z").unwrap_or(UtcTimestamp::EPOCH)
}

/// An inventory rule with the given identity.
pub fn inv_rule(
    source: RuleOrigin,
    sid: u32,
    rev: u32,
    msg: &str,
    classtype: Option<&str>,
) -> InventoryRule {
    InventoryRule {
        source,
        sid,
        gid: 1,
        rev,
        msg: msg.to_owned(),
        classtype: classtype.map(str::to_owned),
        default_action: RuleAction::Alert,
        enabled: true,
        file: "test.rules".into(),
        body_hash: format!("body-{sid}"),
    }
}
