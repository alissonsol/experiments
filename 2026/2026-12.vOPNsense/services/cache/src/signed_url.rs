//! Requirements: CACHE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428bedb3-3bb1-4651-a4c6-c0322a9ee000
//!
//! Recognized signed-URL schemes (design 18.2). The pattern list is the
//! content of `/usr/local/etc/squid/vop_signed_url.txt`, referenced by
//! `acl vop_signed url_regex -i`, and is also used by the pure
//! [`is_signed_url`] predicate so telemetry classifies exactly as Squid
//! does.
//!
//! Supported recognition policy (CACHE-003 asks to document it and not to
//! claim more): AWS SigV4 query auth (`X-Amz-Signature`), Google Cloud
//! Storage V4 (`X-Goog-Signature`), CloudFront/legacy `Signature` +
//! `Expires`, Azure SAS (`sig` + `se`), generic `token=` parameters and
//! CloudFront custom policy (`Policy` + `Key-Pair-Id`). Matching is
//! case-insensitive and only on query parameters. Other proprietary
//! signing schemes are not detected.

use once_cell::sync::Lazy;
use regex::{Regex, RegexBuilder};
use vop_contracts::guest::{GuestFileTarget, GuestFileWrite};

/// File content installed as `vop_signed_url.txt` (one POSIX ERE per line).
pub const SIGNED_URL_PATTERNS_FILE: &str =
    include_str!("../../../packaging/opnsense/templates/squid-cache/vop_signed_url.txt");

/// Guest path of the pattern file ([`GuestFileTarget::SquidSignedUrlList`]).
pub const SIGNED_URL_FILE_PATH: &str = "/usr/local/etc/squid/vop_signed_url.txt";

/// The pattern list as a ready guest file write for
/// [`GuestFileTarget::SquidSignedUrlList`] ([`SIGNED_URL_FILE_PATH`]).
/// The content is the shipped constant list, so it always passes
/// [`GuestFileWrite::validate`] (asserted by the tests).
pub fn signed_url_file() -> GuestFileWrite {
    GuestFileWrite::new(
        GuestFileTarget::SquidSignedUrlList,
        SIGNED_URL_PATTERNS_FILE,
    )
}

/// The individual patterns.
pub fn patterns() -> impl Iterator<Item = &'static str> {
    SIGNED_URL_PATTERNS_FILE
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
}

static COMPILED: Lazy<Vec<Regex>> = Lazy::new(|| {
    patterns()
        .filter_map(|p| RegexBuilder::new(p).case_insensitive(true).build().ok())
        .collect()
});

/// True if `url` matches any recognized signed-URL pattern (same semantics
/// as Squid's `url_regex -i`).
pub fn is_signed_url(url: &str) -> bool {
    COMPILED.iter().any(|r| r.is_match(url))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_pattern_compiles_and_is_plain_ere() {
        let n = patterns().count();
        assert_eq!(n, 9);
        assert_eq!(COMPILED.len(), n, "a pattern failed to compile");
        for p in patterns() {
            // Only constructs shared by POSIX ERE and the regex crate.
            assert!(!p.contains('\\'), "{p}");
            assert!(!p.contains("(?"), "{p}");
            assert!(p.starts_with("[?&]"), "{p}");
        }
        assert!(SIGNED_URL_PATTERNS_FILE.ends_with('\n'));
        assert!(
            !SIGNED_URL_PATTERNS_FILE.contains('#'),
            "Squid acl files must not carry comments here"
        );
        let f = signed_url_file();
        assert_eq!(f.target, GuestFileTarget::SquidSignedUrlList);
        assert_eq!(
            (f.path(), f.content.as_slice()),
            (SIGNED_URL_FILE_PATH, SIGNED_URL_PATTERNS_FILE.as_bytes())
        );
        f.validate()
            .expect("the shipped list is a valid guest file");
    }

    #[test]
    fn signed_samples_match() {
        let signed = [
            "https://bucket.s3.eu-west-1.amazonaws.com/f.tar?X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=a&X-Amz-Date=20261213T000000Z&X-Amz-Expires=300&X-Amz-SignedHeaders=host&X-Amz-Signature=abcdef",
            "https://storage.googleapis.com/b/o.bin?X-Goog-Algorithm=GOOG4-RSA-SHA256&X-Goog-Signature=0a1b",
            "https://d111.cloudfront.net/v.mp4?Expires=1767225600&Signature=abc~&Key-Pair-Id=K2",
            "https://d111.cloudfront.net/v.mp4?Signature=abc&Expires=1",
            "https://acct.blob.core.windows.net/c/b.vhd?sv=2022-11-02&se=2026-12-31T00%3A00%3A00Z&sr=b&sp=r&sig=abc%3D",
            "https://acct.blob.core.windows.net/c/b.vhd?sig=abc&sv=1&se=2026",
            "https://cdn.example.com/file.zip?token=abc123",
            "https://cdn.example.com/file.zip?a=1&TOKEN=abc123",
            "https://d.cloudfront.net/x?Policy=eyJ&Signature=s&Key-Pair-Id=K",
            "https://d.cloudfront.net/x?Key-Pair-Id=K&Policy=eyJ",
            "https://bucket.s3.amazonaws.com/f?x-amz-signature=lower",
        ];
        for u in signed {
            assert!(is_signed_url(u), "{u}");
        }
    }

    #[test]
    fn unsigned_samples_do_not_match() {
        let plain = [
            "https://ex.com/download/setup.exe",
            "https://ex.com/a?version=2&arch=amd64",
            "https://ex.com/signature.pdf",
            "https://ex.com/Expires/Signature/x",
            "https://ex.com/x?sig=abc",       // sig alone (no se)
            "https://ex.com/x?se=abc",        // se alone
            "https://ex.com/x?Signature=abc", // without Expires
            "https://ex.com/x?mytoken=abc",   // not a token= parameter
            "https://ex.com/x?Policy=p",      // without Key-Pair-Id
            "https://registry-1.docker.io/v2/library/alpine/blobs/sha256:abc",
        ];
        for u in plain {
            assert!(!is_signed_url(u), "{u}");
        }
    }
}
