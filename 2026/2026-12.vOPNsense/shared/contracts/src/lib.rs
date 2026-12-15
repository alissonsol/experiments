//! Requirements: APP-002, APP-003, APP-006, GUI-001, GUI-002, LOG-003, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42091bd0-01f1-42b4-aa0e-f2f3f7e0ae69
//!
//! `vop-contracts`: versioned wire contracts between vOPNsense processes.
//!
//! * [`api`] — the administrative HTTP API under `/api/v1` (design 20):
//!   path constants, the endpoint table and request/response DTOs;
//! * [`errors`] — API error codes, their HTTP status and the error body;
//! * [`privileged`] — the closed operation set of `vopnsense-privileged`
//!   (design 8) with argument validation, approval tokens (HMAC-SHA256
//!   bound to the canonical operation hash) and length-prefixed framing;
//! * [`openapi`] — the OpenAPI document of the API (design 20.2) and its
//!   drift test against the committed `openapi.json`;
//! * [`guest`] — the `vop-guestd` protocol (design 11.5, 16.2.1),
//!   including the single cache key definition [`cache_key_hash`];
//! * [`names`] — pf table, interface and guest path names shared by
//!   several crates;
//! * [`confirm`] — typed-confirmation phrases checked by the controller
//!   and `vop-maintenance`;
//! * [`metrics`] — monitoring metric names;
//! * [`pfrules`] — neutral firewall/NAT/alias model produced by policy
//!   crates and rendered into `config.xml` by `vop-opnsense`;
//! * [`probe`] — enrollment trust-probe MAC/code protocol and the typed
//!   `vop-icapd` stream envelope ([`probe::IcapdEvent`]);
//! * [`ts_export`] — writes TypeScript bindings for every API type, and
//!   the phrase and metric constants, into `ui/shared/src/generated/`.

pub mod api;
pub mod confirm;
pub mod errors;
pub mod guest;
pub mod metrics;
pub mod names;
pub mod openapi;
pub mod pfrules;
pub mod privileged;
pub mod probe;
pub mod ts_export;

pub use guest::cache_key_hash;

/// Contract version announced by the controller and guest agent. Bumped on
/// any incompatible wire change.
pub const CONTRACT_VERSION: u32 = 1;

#[cfg(test)]
pub(crate) mod test_support {
    use serde::{Serialize, de::DeserializeOwned};
    use std::fmt::Debug;

    /// Serializes `value` to JSON and back and asserts equality.
    pub fn json_round_trip<T>(value: &T)
    where
        T: Serialize + DeserializeOwned + PartialEq + Debug,
    {
        let text = serde_json::to_string(value).expect("serialize");
        let back: T = serde_json::from_str(&text).expect("deserialize");
        assert_eq!(&back, value, "JSON round trip changed the value: {text}");
    }
}
