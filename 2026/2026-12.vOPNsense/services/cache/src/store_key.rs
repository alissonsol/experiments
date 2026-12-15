//! Requirements: CACHE-003, PXY-002, AV-006, LOG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 421b938a-1ba1-4296-9e18-9a9831573242
//!
//! Cache identity and display helpers.
//!
//! * [`cache_key_hash`] (re-exported from `vop_contracts::guest`, the
//!   single definition shared with `vop-icapd` and `vop-guestd`) is the
//!   inventory identity of a representation: SHA-256 (lowercase hex) of
//!   `"<METHOD> <full URL>"`, the same inputs as Squid's public store key
//!   (method plus the full URL including the query). `HEAD` maps to `GET`
//!   because Squid answers `HEAD` from the `GET` entry, so verdict
//!   enrichment and the purge-on-stale-verdict join match.
//! * [`sanitize_url`] produces the display-only URL (no user info, query or
//!   fragment; token-like path segments such as signed-URL tokens replaced
//!   by [`REDACTED`], matrix parameters dropped: the LOG-002 rule of
//!   `vop_telemetry::redact::sanitize_url`, design 19). It is never used as
//!   an identity (CACHE-003).
//! * [`display_name`] derives the filename shown in the inventory.

use percent_encoding::percent_decode_str;
use url::Url;

pub use vop_contracts::guest::{cache_key_hash, is_cache_key_hash};

/// Method under which Squid stores a request's response (`HEAD` → `GET`),
/// uppercased; the same normalisation [`cache_key_hash`] applies.
pub fn store_method(method: &str) -> String {
    let m = method.trim().to_ascii_uppercase();
    if m == "HEAD" { "GET".to_owned() } else { m }
}

/// True if `s` is a Squid MD5 store key as printed in `store.log` and
/// `mgr:objects` (32 hex digits, either case).
pub fn is_md5_key(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Replacement text for removed token-like content (the same text as
/// `vop_telemetry::redact::REDACTED`).
pub const REDACTED: &str = "{redacted}";
/// Minimum length of a base64url token (design 19).
const MIN_B64_TOKEN: usize = 24;
/// Minimum length of a hex token (design 19).
const MIN_HEX_TOKEN: usize = 32;

fn is_b64url(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

fn is_jwt_shape(s: &str) -> bool {
    let parts: Vec<&str> = s.split('.').collect();
    if parts.len() != 3 || !is_b64url(parts[0]) || !is_b64url(parts[1]) {
        return false;
    }
    if !parts[2].is_empty() && !is_b64url(parts[2]) {
        return false;
    }
    (parts[0].starts_with("eyJ") && parts[0].len() >= 10 && parts[1].len() >= 4)
        || (parts[0].len() >= 16 && parts[1].len() >= 16)
}

/// True if `s` (percent-decoded) looks like a token: ≥ 24 base64url
/// characters (optional `=` padding), hex ≥ 32 or JWT shape (design 19,
/// identical to `vop_telemetry::redact::is_token_like`).
pub fn is_token_like(s: &str) -> bool {
    let core = s.trim_end_matches('=');
    if is_b64url(core) && core.len() >= MIN_B64_TOKEN {
        return true;
    }
    if core.len() >= MIN_HEX_TOKEN && core.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    is_jwt_shape(s)
}

/// Redacts one encoded path segment: matrix parameters are dropped, a
/// token-like segment (or the value of a `key=value` segment) is replaced.
fn redact_segment(seg: &str) -> String {
    let head = seg.split(';').next().unwrap_or("");
    let decoded = percent_decode_str(head).decode_utf8_lossy();
    if is_token_like(&decoded) {
        return REDACTED.to_owned();
    }
    if let Some((_, v)) = decoded.split_once('=')
        && !v.is_empty()
        && is_token_like(v)
    {
        let key = head.split('=').next().unwrap_or("");
        return format!("{key}={REDACTED}");
    }
    head.to_owned()
}

/// Redacts every `/`-separated segment of a path.
pub fn redact_path(path: &str) -> String {
    path.split('/')
        .map(redact_segment)
        .collect::<Vec<_>>()
        .join("/")
}

/// Display-only URL: scheme, host, port and path. User info, query and
/// fragment are removed and token-like path segments are replaced by
/// [`REDACTED`] (LOG-002). Unparseable input is cut at the first `?` or
/// `#`.
pub fn sanitize_url(raw: &str) -> String {
    match Url::parse(raw.trim()) {
        Ok(mut u) if u.has_host() => {
            // Errors here only mean the URL cannot carry credentials.
            let _ = u.set_username("");
            let _ = u.set_password(None);
            u.set_query(None);
            u.set_fragment(None);
            format!(
                "{}{}",
                &u[..url::Position::BeforePath],
                redact_path(u.path())
            )
        }
        _ => {
            let t = raw.trim();
            let end = t.find(['?', '#']).unwrap_or(t.len());
            let cut = &t[..end];
            let Some(s) = cut.find("://") else {
                return redact_path(cut);
            };
            let path_start = cut[s + 3..]
                .find('/')
                .map(|p| p + s + 3)
                .unwrap_or(cut.len());
            let (authority, path) = cut.split_at(path_start);
            // Drop user info of authority-form-like strings.
            let authority = match authority.rfind('@') {
                Some(at) if at > s => format!("{}{}", &authority[..s + 3], &authority[at + 1..]),
                _ => authority.to_owned(),
            };
            format!("{authority}{}", redact_path(path))
        }
    }
}

/// Origin host of a URL (lowercase), or of an authority-form `host:port`
/// (CONNECT). `None` if no host can be determined.
pub fn origin_host(raw: &str) -> Option<String> {
    let t = raw.trim();
    if let Ok(u) = Url::parse(t)
        && let Some(h) = u.host_str()
    {
        return Some(
            h.trim_start_matches('[')
                .trim_end_matches(']')
                .to_ascii_lowercase(),
        );
    }
    // Authority form `host:port` (CONNECT lines); the port is required.
    if !t.contains('/') {
        let (host, port) = if let Some(rest) = t.strip_prefix('[') {
            let (h, p) = rest.split_once(']')?;
            (h, p.strip_prefix(':')?)
        } else {
            t.rsplit_once(':')?
        };
        if !host.is_empty() && port.parse::<u16>().is_ok() {
            return Some(host.to_ascii_lowercase());
        }
    }
    None
}

/// Filename shown for an object: the `filename` of a `Content-Disposition`
/// value if given, else the last non-empty path segment (percent-decoded),
/// else the host, else `"-"`.
pub fn display_name(url: &str, content_disposition: Option<&str>) -> String {
    if let Some(name) = content_disposition.and_then(disposition_filename) {
        return name;
    }
    let sanitized = sanitize_url(url);
    let after_scheme = sanitized
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(&sanitized);
    let path = after_scheme.split_once('/').map(|(_, p)| p).unwrap_or("");
    if let Some(seg) = path.split('/').rev().find(|s| !s.is_empty()) {
        return percent_decode_str(seg).decode_utf8_lossy().into_owned();
    }
    origin_host(url).unwrap_or_else(|| "-".to_owned())
}

/// Extracts `filename=` (or `filename*=UTF-8''...`) from a
/// `Content-Disposition` value.
fn disposition_filename(cd: &str) -> Option<String> {
    let mut plain = None;
    for part in cd.split(';').map(str::trim) {
        let Some((k, v)) = part.split_once('=') else {
            continue;
        };
        let k = k.trim().to_ascii_lowercase();
        let v = v.trim();
        if k == "filename*" {
            let enc = v.split_once("''").map(|(_, rest)| rest).unwrap_or(v);
            let decoded = percent_decode_str(enc.trim_matches('"'))
                .decode_utf8_lossy()
                .into_owned();
            if let Some(n) = clean_filename(&decoded) {
                return Some(n);
            }
        } else if k == "filename" {
            plain = clean_filename(v.trim_matches('"'));
        }
    }
    plain
}

/// Keeps only the final component of a path-like filename.
fn clean_filename(v: &str) -> Option<String> {
    let base = v.rsplit(['/', '\\']).next().unwrap_or(v).trim();
    (!base.is_empty()).then(|| base.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_hash_is_stable_and_maps_head() {
        let a = cache_key_hash("GET", "https://ex.com/a?b=1");
        assert!(is_cache_key_hash(&a));
        assert_eq!(a, cache_key_hash("head", "https://ex.com/a?b=1"));
        assert_ne!(a, cache_key_hash("GET", "https://ex.com/a?b=2"));
        assert_ne!(a, cache_key_hash("POST", "https://ex.com/a?b=1"));
        // sha256("GET http://x/") computed independently.
        assert_eq!(
            cache_key_hash("GET", "http://x/"),
            "58fa1dcd0797fb68058546c8b49bb9ceb9d3a1d19e805941cf8abda8e477ddd2"
        );
        assert!(!is_cache_key_hash("ABC"));
        assert!(!is_cache_key_hash(&a.to_uppercase()));
        assert!(is_md5_key("4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C"));
        assert!(!is_md5_key("4F5A"));
        assert_eq!(store_method(" head "), "GET");
        assert_eq!(
            cache_key_hash(&store_method("post"), "https://ex.com/"),
            cache_key_hash("POST", "https://ex.com/")
        );
    }

    #[test]
    fn sanitizing() {
        assert_eq!(
            sanitize_url("https://user:pw@ex.com:8443/p/a.iso?X-Amz-Signature=1#f"),
            "https://ex.com:8443/p/a.iso"
        );
        assert_eq!(sanitize_url("http://ex.com/x?token=abc"), "http://ex.com/x");
        assert_eq!(sanitize_url("ex.com:443"), "ex.com:443");
        assert_eq!(sanitize_url("not a url?secret=1"), "not a url");
        assert_eq!(sanitize_url("weird://u@h/p?q"), "weird://h/p");
        assert_eq!(sanitize_url("x://h/p@q?z"), "x://h/p@q");
    }

    #[test]
    fn token_like_path_segments_are_redacted() {
        let tok = "AbCdEfGhIjKlMnOpQrStUvWxYz012345";
        assert_eq!(
            sanitize_url(&format!("https://cdn.ex.com/dl/{tok}/file.iso?sig=1")),
            "https://cdn.ex.com/dl/{redacted}/file.iso"
        );
        let hex = "0123456789abcdef0123456789abcdef";
        assert_eq!(
            sanitize_url(&format!("http://ex.com/a/{hex}")),
            "http://ex.com/a/{redacted}"
        );
        assert_eq!(
            sanitize_url("http://ex.com/x/eyJhbGciOi.eyJzdWIi.sig/y"),
            "http://ex.com/x/{redacted}/y"
        );
        assert_eq!(
            sanitize_url(&format!("http://ex.com/s/token={tok}/f;jsessionid=abc")),
            "http://ex.com/s/token={redacted}/f"
        );
        // ordinary names stay
        assert_eq!(
            sanitize_url("https://ex.com/ubuntu-26.04-desktop-amd64.iso"),
            "https://ex.com/ubuntu-26.04-desktop-amd64.iso"
        );
        assert_eq!(sanitize_url("http://ex.com/k=v"), "http://ex.com/k=v");
        // unparseable input is redacted textually as well
        assert_eq!(
            sanitize_url(&format!("weird://u@h/{tok}/x?q")),
            "weird://h/{redacted}/x"
        );
        assert_eq!(
            sanitize_url(&format!("/origin/{tok}?a")),
            "/origin/{redacted}"
        );
        // the display name never shows a token either
        assert_eq!(
            display_name(&format!("https://ex.com/dl/{tok}"), None),
            REDACTED
        );
        assert!(is_token_like("aGVsbG8gd29ybGQgaGVsbG8gd29ybGQ="));
        assert!(!is_token_like("short"));
        assert!(!is_jwt_shape("a.b"));
        assert!(!is_jwt_shape("abc.def.g h"));
        assert!(is_jwt_shape("abcdefghijklmnop.abcdefghijklmnop."));
    }

    #[test]
    fn hosts() {
        assert_eq!(
            origin_host("https://Download.Example.com/x").as_deref(),
            Some("download.example.com")
        );
        assert_eq!(
            origin_host("http://[2001:db8::1]:8080/x").as_deref(),
            Some("2001:db8::1")
        );
        assert_eq!(
            origin_host("updates.example.org:443").as_deref(),
            Some("updates.example.org")
        );
        assert_eq!(
            origin_host("[2001:db8::2]:443").as_deref(),
            Some("2001:db8::2")
        );
        assert_eq!(origin_host("/relative/path"), None);
        assert_eq!(origin_host("garbage"), None);
        assert_eq!(origin_host("host:notaport"), None);
        assert_eq!(origin_host("[::1"), None);
        assert_eq!(origin_host("[::1]"), None);
        assert_eq!(origin_host(""), None);
    }

    #[test]
    fn names() {
        assert_eq!(
            display_name("https://ex.com/dl/model%20v2.bin?sig=1", None),
            "model v2.bin"
        );
        assert_eq!(display_name("https://ex.com/dl/", None), "dl");
        assert_eq!(display_name("https://ex.com/", None), "ex.com");
        assert_eq!(
            display_name(
                "https://ex.com/x",
                Some("attachment; filename=\"setup.exe\"")
            ),
            "setup.exe"
        );
        assert_eq!(
            display_name(
                "https://ex.com/x",
                Some("attachment; filename=\"a.txt\"; filename*=UTF-8''%C3%A9t%C3%A9.zip")
            ),
            "été.zip"
        );
        assert_eq!(
            display_name(
                "https://ex.com/x",
                Some("attachment; filename=\"../../etc/passwd\"")
            ),
            "passwd"
        );
        assert_eq!(display_name("https://ex.com/x", Some("inline")), "x");
        assert_eq!(
            display_name("https://ex.com/x", Some("attachment; filename=\"\"")),
            "x"
        );
        assert_eq!(display_name("garbage", None), "-");
    }
}
