//! Requirements: REQ-003, APP-006, DAT-003, NET-001, FAIL-002, SEC-001, PRX-003, CACHE-005, LOG-001, GUI-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42755844-9984-4b95-878c-0fe71e1d7768
//!
//! `vop-domain`: canonical, I/O-free domain types shared by every vOPNsense
//! crate and (through generated TypeScript bindings) by both GUIs.
//!
//! The crate contains only data types and pure functions:
//!
//! * [`units`] and [`ids`]: explicit unit newtypes and identifiers;
//! * [`config`] and [`validation`]: the desired configuration and its checks;
//! * [`state`], [`capability`], [`alarm`], [`attention`], [`operation`],
//!   [`approval`]: the controller's observable state;
//! * [`policy`], [`enrollment`], [`cache`], [`security`], [`versions`]:
//!   domain rules (failure classification, client binding, capacity math,
//!   security events, advisories);
//! * [`events`]: the [`events::DomainEvent`] enum carried by the SSE stream.
//!
//! Every type that crosses the administrative API derives `serde` and
//! `ts_rs::TS` with `#[ts(export)]`; the bindings are written into
//! `ui/shared/src/generated/` (see [`TS_EXPORT_DIR`]).

pub mod alarm;
pub mod approval;
pub mod attention;
pub mod cache;
pub mod capability;
pub mod config;
pub mod enrollment;
pub mod events;
pub mod ids;
pub mod network;
pub mod operation;
pub mod policy;
pub mod secret;
pub mod security;
pub mod state;
pub mod units;
pub mod validation;
pub mod versions;

pub use ids::{
    Actor, AlarmId, ApprovalId, AttentionId, ClientId, EventId, ExceptionId, OperationId,
    QuarantineId, RevisionId,
};
pub use secret::{Secret, SecretInput, SecretRef};
pub use units::{BitsPerSecond, Bytes, UtcTimestamp};

/// Export location of the generated TypeScript bindings, relative to the
/// ts-rs base directory (`TS_RS_EXPORT_DIR`, default `./bindings` inside the
/// crate being tested).
///
/// Both `shared/domain` and `shared/contracts` sit two levels below the
/// repository root, so this relative path resolves to
/// `<repo>/ui/shared/src/generated/` for the automatic `#[ts(export)]` tests
/// of either crate. The explicit exporter in `vop-contracts::ts_export`
/// writes to an absolute directory instead.
pub const TS_EXPORT_DIR: &str = "../../../ui/shared/src/generated/";

/// Shared test helpers (only compiled for tests).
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

    /// Maps a JSON value to the subset TOML can represent, the way a TOML
    /// serializer would: `null` object members are omitted (`None`
    /// fields), while `null` array elements, integers above `i64::MAX` and
    /// non-table roots are errors.
    ///
    /// The `toml` crate is not a dependency of this crate, so TOML
    /// compatibility is checked structurally with this emulation.
    pub fn to_toml_shape(v: &serde_json::Value, path: &str) -> Result<serde_json::Value, String> {
        use serde_json::Value;
        match v {
            Value::Object(map) => {
                let mut out = serde_json::Map::new();
                for (k, val) in map {
                    if !val.is_null() {
                        out.insert(k.clone(), to_toml_shape(val, &format!("{path}.{k}"))?);
                    }
                }
                Ok(Value::Object(out))
            }
            Value::Array(items) => items
                .iter()
                .enumerate()
                .map(|(i, x)| {
                    if x.is_null() {
                        Err(format!("{path}[{i}]: null array element"))
                    } else {
                        to_toml_shape(x, &format!("{path}[{i}]"))
                    }
                })
                .collect::<Result<Vec<_>, _>>()
                .map(Value::Array),
            Value::Number(n) if n.as_u64().is_some_and(|u| u > i64::MAX as u64) => {
                Err(format!("{path}: integer {n} exceeds the TOML range"))
            }
            other => Ok(other.clone()),
        }
    }

    /// Asserts that `value` survives a TOML-shaped round trip unchanged.
    pub fn toml_round_trip<T>(value: &T)
    where
        T: Serialize + DeserializeOwned + PartialEq + Debug,
    {
        let json = serde_json::to_value(value).expect("serialize");
        assert!(json.is_object(), "a TOML document must be a table");
        let shaped =
            to_toml_shape(&json, "$").unwrap_or_else(|e| panic!("not TOML-representable: {e}"));
        let back: T = serde_json::from_value(shaped).expect("deserialize TOML-shaped value");
        assert_eq!(&back, value, "TOML-shaped round trip changed the value");
    }

    #[test]
    fn toml_shape_rules() {
        use serde_json::json;
        assert_eq!(
            to_toml_shape(&json!({"a": null, "b": [1, {"c": null}]}), "$"),
            Ok(json!({"b": [1, {}]}))
        );
        assert!(to_toml_shape(&json!({"a": [null]}), "$").is_err());
        assert!(to_toml_shape(&json!({"a": u64::MAX}), "$").is_err());
        assert!(to_toml_shape(&json!({"a": i64::MAX}), "$").is_ok());
    }
}
