//! Requirements: LOG-003, CFG-001, GUI-002, PRX-003, SEC-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e48e15-df76-43e7-ae0e-622d3e3eb7ff
//!
//! Strongly typed identifiers. Random identifiers are UUID v4 newtypes
//! serialized as strings; [`EventId`] is the source-derived dedupe key of a
//! telemetry record (LOG-003) and [`RevisionId`] is the monotonically
//! increasing configuration revision number (CFG-001).

use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use ts_rs::TS;
use uuid::Uuid;

/// Error returned when parsing an identifier fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid {kind} identifier: {value:?}")]
pub struct IdParseError {
    /// The identifier kind (type name).
    pub kind: &'static str,
    /// The rejected input.
    pub value: String,
}

macro_rules! uuid_id {
    ($(#[$meta:meta])* $name:ident) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
        #[ts(export, export_to = crate::TS_EXPORT_DIR)]
        pub struct $name(pub Uuid);

        impl $name {
            /// Generates a new random identifier.
            pub fn new() -> Self {
                Self(Uuid::new_v4())
            }

            /// Wraps an existing UUID.
            pub const fn from_uuid(uuid: Uuid) -> Self {
                Self(uuid)
            }

            /// Returns the wrapped UUID.
            pub const fn as_uuid(&self) -> &Uuid {
                &self.0
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                fmt::Display::fmt(&self.0.hyphenated(), f)
            }
        }

        impl FromStr for $name {
            type Err = IdParseError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                Uuid::parse_str(s).map(Self).map_err(|_| IdParseError {
                    kind: stringify!($name),
                    value: s.to_owned(),
                })
            }
        }
    };
}

uuid_id!(
    /// Identifier of an enrolled or known client device.
    ClientId
);
uuid_id!(
    /// Identifier of a long-running operation.
    OperationId
);
uuid_id!(
    /// Identifier of a pending or decided approval.
    ApprovalId
);
uuid_id!(
    /// Identifier of an alarm.
    AlarmId
);
uuid_id!(
    /// Identifier of an audible attention item (D11).
    AttentionId
);
uuid_id!(
    /// Identifier of a policy exception (SEC-004).
    ExceptionId
);
uuid_id!(
    /// Identifier of a quarantined object (AV-005).
    QuarantineId
);

/// Source-derived event identifier used as the dedupe key (LOG-003), e.g.
/// `eve-network:<flow_id>:<event_type>:<ts>:<sid>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct EventId(pub String);

impl EventId {
    /// Builds an identifier from a source name and source-specific parts,
    /// joined with `:`. Identical inputs always give identical identifiers.
    pub fn derive(source: &str, parts: &[&str]) -> Self {
        let mut s = String::from(source);
        for p in parts {
            s.push(':');
            s.push_str(p);
        }
        EventId(s)
    }

    /// Returns the identifier text.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for EventId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Configuration revision number (CFG-001). Revision 0 means "nothing
/// applied yet".
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize, TS,
)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct RevisionId(#[ts(type = "number")] pub u64);

impl RevisionId {
    /// The initial, empty revision.
    pub const INITIAL: RevisionId = RevisionId(0);

    /// The next revision number (saturating).
    pub const fn next(self) -> RevisionId {
        RevisionId(self.0.saturating_add(1))
    }
}

impl fmt::Display for RevisionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "r{}", self.0)
    }
}

/// An authenticated operator (Unix UID plus user name), used for audit
/// attribution of approvals, acknowledgements and operations.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, TS)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct Actor {
    /// Unix user ID (from `SO_PEERCRED` or the session).
    pub uid: u32,
    /// User name.
    pub user: String,
}

impl fmt::Display for Actor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} (uid {})", self.user, self.uid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;

    #[test]
    fn uuid_ids_are_unique_and_parse() {
        let a = ClientId::new();
        let b = ClientId::default();
        assert_ne!(a, b);
        let parsed: ClientId = a.to_string().parse().expect("parse");
        assert_eq!(parsed, a);
        assert_eq!(a.as_uuid(), &a.0);
        assert_eq!(ClientId::from_uuid(*a.as_uuid()), a);
        let err = "nope".parse::<OperationId>().expect_err("must fail");
        assert_eq!(err.kind, "OperationId");
        assert!(err.to_string().contains("nope"));
        json_round_trip(&ApprovalId::new());
        json_round_trip(&AlarmId::new());
        json_round_trip(&AttentionId::new());
        json_round_trip(&ExceptionId::new());
        json_round_trip(&QuarantineId::new());
        let s = serde_json::to_string(&a).expect("ser");
        assert_eq!(s, format!("\"{a}\""));
    }

    #[test]
    fn event_id_is_deterministic() {
        let a = EventId::derive("eve-network", &["123", "alert", "1700", "2000001"]);
        let b = EventId::derive("eve-network", &["123", "alert", "1700", "2000001"]);
        assert_eq!(a, b);
        assert_eq!(a.as_str(), "eve-network:123:alert:1700:2000001");
        assert_eq!(a.to_string(), a.0);
        json_round_trip(&a);
    }

    #[test]
    fn actor_display() {
        let a = Actor {
            uid: 1000,
            user: "op".into(),
        };
        assert_eq!(a.to_string(), "op (uid 1000)");
        json_round_trip(&a);
    }

    #[test]
    fn revision_ids() {
        assert_eq!(RevisionId::INITIAL.next(), RevisionId(1));
        assert_eq!(RevisionId(u64::MAX).next(), RevisionId(u64::MAX));
        assert_eq!(RevisionId(7).to_string(), "r7");
        json_round_trip(&RevisionId(42));
    }
}
