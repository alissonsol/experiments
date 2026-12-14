//! Requirements: PRX-001, PRX-005, CERT-004
//!
//! Guest file writes produced by this crate (the Squid include, the SNI
//! no-inspection list and the Unbound overrides).
//!
//! The frozen guest contract (`vop_contracts::guest`) has no file-write
//! payload, so [`GuestFileWrite`] is defined here with exactly the JSON
//! shape of `vop_cache::admin::GuestFileWrite` (`{"path", "content"}`),
//! which the controller hands to guestd the same way. Both should move to
//! the shared contract together.

use serde::{Deserialize, Serialize};

/// A file guestd writes atomically at an absolute guest path.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestFileWrite {
    /// Absolute guest path.
    pub path: String,
    /// Content.
    pub content: String,
}

impl GuestFileWrite {
    /// A write of `content` to `path`.
    pub fn new(path: &str, content: String) -> GuestFileWrite {
        GuestFileWrite {
            path: path.to_owned(),
            content,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_shape_matches_the_cache_crate() {
        let f = GuestFileWrite::new("/usr/local/etc/squid/x.txt", "a\n".into());
        assert_eq!(
            serde_json::to_string(&f).expect("json"),
            r#"{"path":"/usr/local/etc/squid/x.txt","content":"a\n"}"#
        );
        let back: GuestFileWrite =
            serde_json::from_str(r#"{"path":"/p","content":""}"#).expect("parse");
        assert_eq!(back, GuestFileWrite::new("/p", String::new()));
    }
}
