//! Requirements: CACHE-002, CACHE-003, CACHE-008, PXY-001
//!
//! Guest file writes produced by this crate: `vop_cache.conf`
//! ([`crate::squid_cache_conf::conf_file`]) and `vop_signed_url.txt`
//! ([`crate::signed_url::signed_url_file`]).
//!
//! The frozen guest contract (`vop_contracts::guest`) has no file-write
//! payload, so [`GuestFileWrite`] is defined here. `vop_proxy` defines the
//! same JSON shape (`{"path", "content"}`) for its own files; both should
//! move to the shared contract together.

use serde::{Deserialize, Serialize};

/// A file guestd writes atomically (mode `0644`, owner `root:squid`).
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
        GuestFileWrite { path: path.to_owned(), content }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn json_shape_matches_the_proxy_crate() {
        let f = GuestFileWrite::new("/usr/local/etc/squid/vop_cache.conf", "x\n".into());
        assert_eq!(
            serde_json::to_string(&f).expect("json"),
            r#"{"path":"/usr/local/etc/squid/vop_cache.conf","content":"x\n"}"#
        );
    }
}
