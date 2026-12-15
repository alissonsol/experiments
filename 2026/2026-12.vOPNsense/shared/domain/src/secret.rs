//! Requirements: DAT-003, APP-003, LOG-002, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b2bda8-8b47-4ceb-885e-fdd34f4a32f7
//!
//! Secret handling primitives.
//!
//! * [`SecretRef`] is an opaque reference to an entry of the encrypted
//!   secret store (`secrets.enc`). Configuration revisions only ever contain
//!   references, so configuration files and exports are secret-free.
//! * [`Secret<T>`] wraps a secret value in memory. `Debug` and `Display`
//!   print `***`, and serialization writes the redacted marker `"***"`, so a
//!   secret can never leak through logs, tracing fields or API responses by
//!   accident. Code that genuinely needs the value calls [`Secret::expose`]
//!   (and serializes the exposed reference explicitly if it must).
//!   Use it for responses, logs and persisted views.
//! * [`SecretInput<T>`] is the write-only input form used in request bodies
//!   (login token, backup passphrase, draft secret values). It serializes
//!   the **real** value, so Rust clients (`vopnsensectl`, the Tauri bridge,
//!   tests) can send it, while `Debug`/`Display` stay redacted. It is never
//!   placed in a response type.

use once_cell::sync::Lazy;
use regex::Regex;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use ts_rs::TS;

/// Syntax of a secret reference: 1–64 of `[a-z0-9._-]`, starting with a
/// letter or digit (it is used as a key in `secrets.enc`).
static SECRET_REF_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"^[a-z0-9][a-z0-9._-]{0,63}$").ok());

/// The marker written in place of a secret value.
pub const REDACTED: &str = "***";

/// Opaque identifier of a secret held in the encrypted secret store.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize, TS,
)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct SecretRef(pub String);

impl SecretRef {
    /// Creates a reference from its identifier.
    pub fn new(id: impl Into<String>) -> Self {
        SecretRef(id.into())
    }

    /// The identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// True when the reference is empty (no secret selected).
    pub fn is_empty(&self) -> bool {
        self.0.trim().is_empty()
    }

    /// True when the identifier has the canonical syntax (1–64 of
    /// `[a-z0-9._-]`, starting with a letter or digit, no `..`).
    pub fn is_well_formed(&self) -> bool {
        SECRET_REF_RE.as_ref().is_some_and(|r| r.is_match(&self.0)) && !self.0.contains("..")
    }
}

impl fmt::Display for SecretRef {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "secret:{}", self.0)
    }
}

/// An in-memory secret value whose textual and serialized forms are redacted.
///
/// Deserialization accepts the real value (so requests can carry secrets
/// in), but serialization always produces `"***"`.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct Secret<T>(T);

impl<T> Secret<T> {
    /// Wraps a secret value.
    pub const fn new(value: T) -> Self {
        Secret(value)
    }

    /// Returns a reference to the secret value. Every call site is an
    /// explicit, reviewable exposure point.
    pub fn expose(&self) -> &T {
        &self.0
    }

    /// Consumes the wrapper and returns the secret value.
    pub fn into_exposed(self) -> T {
        self.0
    }
}

impl<T> From<T> for Secret<T> {
    fn from(value: T) -> Self {
        Secret(value)
    }
}

impl<T> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<T> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<T> Serialize for Secret<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(REDACTED)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Secret<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(Secret)
    }
}

/// A write-only secret value carried **into** the controller in a request
/// body.
///
/// Unlike [`Secret`], serialization emits the real value (a client must be
/// able to send it); `Debug` and `Display` print `***` so it never reaches
/// logs. The server converts it with [`SecretInput::into_secret`] right
/// after deserialization.
#[derive(Clone, PartialEq, Eq, Default)]
pub struct SecretInput<T>(T);

impl<T> SecretInput<T> {
    /// Wraps a value to send.
    pub const fn new(value: T) -> Self {
        SecretInput(value)
    }

    /// Returns a reference to the value (explicit exposure point).
    pub fn expose(&self) -> &T {
        &self.0
    }

    /// Converts into a redacting [`Secret`] for storage in memory.
    pub fn into_secret(self) -> Secret<T> {
        Secret(self.0)
    }
}

impl<T> From<T> for SecretInput<T> {
    fn from(value: T) -> Self {
        SecretInput(value)
    }
}

impl<T> fmt::Debug for SecretInput<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<T> fmt::Display for SecretInput<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

impl<T: Serialize> Serialize for SecretInput<T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.0.serialize(serializer)
    }
}

impl<'de, T: Deserialize<'de>> Deserialize<'de> for SecretInput<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        T::deserialize(deserializer).map(SecretInput)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;

    #[test]
    fn secret_never_prints_or_serializes_value() {
        let s = Secret::new(String::from("hunter2"));
        assert_eq!(format!("{s:?}"), "***");
        assert_eq!(format!("{s}"), "***");
        assert_eq!(serde_json::to_string(&s).expect("ser"), "\"***\"");
        assert_eq!(s.expose(), "hunter2");
        // explicit exposure serializes the real value
        assert_eq!(
            serde_json::to_string(s.expose()).expect("ser"),
            "\"hunter2\""
        );
        assert_eq!(s.clone().into_exposed(), "hunter2");
        let from: Secret<u32> = 5.into();
        assert_eq!(*from.expose(), 5);
    }

    #[test]
    fn secret_deserializes_real_value() {
        let s: Secret<String> = serde_json::from_str("\"pw\"").expect("de");
        assert_eq!(s.expose(), "pw");
        #[derive(Debug, Deserialize, Serialize)]
        struct Req {
            pass: Secret<String>,
        }
        let r: Req = serde_json::from_str(r#"{"pass":"abc"}"#).expect("de");
        assert_eq!(format!("{r:?}"), "Req { pass: *** }");
        assert_eq!(serde_json::to_string(&r).expect("ser"), r#"{"pass":"***"}"#);
    }

    #[test]
    fn secret_ref_basics() {
        let r = SecretRef::new("pppoe-wan");
        assert_eq!(r.as_str(), "pppoe-wan");
        assert!(!r.is_empty());
        assert!(SecretRef::new("  ").is_empty());
        assert_eq!(r.to_string(), "secret:pppoe-wan");
        json_round_trip(&r);
        assert!(r.is_well_formed());
        for bad in ["", "-x", "A", "a b", "a/b", "a..b", &"a".repeat(65)] {
            assert!(!SecretRef::new(bad).is_well_formed(), "{bad:?}");
        }
    }

    #[test]
    fn secret_input_sends_value_but_never_prints_it() {
        #[derive(Debug, Serialize, Deserialize, PartialEq)]
        struct Req {
            pass: SecretInput<String>,
        }
        let r = Req {
            pass: SecretInput::new("hunter2".to_owned()),
        };
        assert_eq!(format!("{r:?}"), "Req { pass: *** }");
        assert_eq!(r.pass.to_string(), "***");
        let wire = serde_json::to_string(&r).expect("ser");
        assert_eq!(wire, r#"{"pass":"hunter2"}"#);
        let back: Req = serde_json::from_str(&wire).expect("de");
        assert_eq!(back, r);
        assert_eq!(back.pass.expose(), "hunter2");
        let stored = back.pass.into_secret();
        assert_eq!(stored.expose(), "hunter2");
        assert_eq!(serde_json::to_string(&stored).expect("ser"), "\"***\"");
        let from: SecretInput<u8> = 3.into();
        assert_eq!(*from.expose(), 3);
    }
}
