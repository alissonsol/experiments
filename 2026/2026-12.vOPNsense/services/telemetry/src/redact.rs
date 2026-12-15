//! Requirements: LOG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426afec8-ac17-43fb-957a-39dd6537a6bc
//!
//! Privacy redaction applied before anything is stored and again on export
//! (design 19, `redact.rs`):
//!
//! * URLs keep scheme, host, port and path only. Credentials (userinfo),
//!   the query and the fragment are removed. Path segments that look like
//!   tokens (≥ 24 base64url characters, JWT shape, hex ≥ 32) become
//!   [`REDACTED`]; matrix parameters (`;jsessionid=...`) are dropped.
//! * Headers are dropped unless allowlisted ([`HEADER_ALLOWLIST`]).
//! * Bodies are never accepted by any type of this crate.
//! * Free text ([`redact_text`]) has embedded URLs and origin-form paths
//!   (`GET /a/b?x`) sanitized like [`sanitize_url`], any query after a
//!   path-like token stripped (with or without `=`), `Cookie`,
//!   `Set-Cookie`, `Authorization` and `Proxy-Authorization` values removed
//!   up to the end of the line, and other credential-looking values
//!   (`Bearer ...`, `password=...`) replaced.

use once_cell::sync::Lazy;
use percent_encoding::percent_decode_str;
use regex::Regex;
use std::borrow::Cow;
use vop_domain::events::ProxyTransaction;
use vop_domain::security::SecurityEvent;

use crate::model::{OperationalEvent, TelemetryRecord};

/// Replacement text for removed token-like content.
pub const REDACTED: &str = "{redacted}";

/// Headers that may be recorded (LOG-002); compared case-insensitively.
pub const HEADER_ALLOWLIST: [&str; 4] = ["Host", "Content-Type", "Content-Length", "User-Agent"];

/// Maximum stored length of an allowlisted header value.
pub const MAX_HEADER_VALUE: usize = 512;

/// Minimum length of a base64url token (design 19).
pub const MIN_B64_TOKEN: usize = 24;
/// Minimum length of a hex token (design 19).
pub const MIN_HEX_TOKEN: usize = 32;

fn is_b64url_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'-' || b == b'_'
}

fn is_b64url(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(is_b64url_byte)
}

/// True for a JWT-shaped value: three base64url parts separated by dots,
/// with a JSON header (`eyJ...`) or two long leading parts.
pub fn is_jwt_shape(s: &str) -> bool {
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

/// True if `s` (already percent-decoded) matches a token pattern:
/// ≥ 24 base64url characters (optional `=` padding), hex ≥ 32 or JWT shape.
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

/// Redacts one path segment (encoded form). Matrix parameters are dropped;
/// the segment, or the value of a `key=value` segment, is replaced when
/// token-like.
fn redact_segment(seg: &str) -> Cow<'_, str> {
    let head = seg.split(';').next().unwrap_or("");
    let decoded = percent_decode_str(head).decode_utf8_lossy();
    if is_token_like(&decoded) {
        return Cow::Borrowed(REDACTED);
    }
    if let Some((_, v)) = decoded.split_once('=')
        && !v.is_empty()
        && is_token_like(v)
    {
        let key_enc = head.split('=').next().unwrap_or("");
        return Cow::Owned(format!("{key_enc}={REDACTED}"));
    }
    if head.len() == seg.len() {
        Cow::Borrowed(seg)
    } else {
        Cow::Owned(head.to_owned())
    }
}

/// Redacts every `/`-separated segment of a path.
pub fn redact_path(path: &str) -> String {
    path.split('/')
        .map(redact_segment)
        .collect::<Vec<_>>()
        .join("/")
}

/// Removes `userinfo@` from an authority.
fn strip_userinfo(authority: &str) -> &str {
    match authority.rfind('@') {
        Some(i) => &authority[i + 1..],
        None => authority,
    }
}

/// Sanitizes a URL for storage (LOG-002): no credentials, no query, no
/// fragment, token-like path segments replaced by [`REDACTED`].
///
/// Accepts absolute URLs, origin-form paths (`/a/b?x`) and authority-form
/// targets (`host:443`, as used by `CONNECT`).
pub fn sanitize_url(input: &str) -> String {
    let trimmed = input.trim();
    let cut = trimmed.split(['#', '?']).next().unwrap_or("");
    if let Some(idx) = cut.find("://") {
        if let Ok(u) = url::Url::parse(cut) {
            if let Some(host) = u.host_str() {
                let mut out = format!("{}://{}", u.scheme(), host);
                if let Some(p) = u.port() {
                    out.push(':');
                    out.push_str(&p.to_string());
                }
                out.push_str(&redact_path(u.path()));
                return out;
            }
            return format!("{}:{REDACTED}", u.scheme());
        }
        // Unparseable: handle textually.
        let scheme = &cut[..idx];
        let rest = &cut[idx + 3..];
        let (authority, path) = match rest.find('/') {
            Some(i) => (&rest[..i], &rest[i..]),
            None => (rest, ""),
        };
        return format!(
            "{scheme}://{}{}",
            strip_userinfo(authority),
            redact_path(path)
        );
    }
    if cut.starts_with('/') {
        return redact_path(cut);
    }
    match cut.find('/') {
        Some(i) => format!("{}{}", strip_userinfo(&cut[..i]), redact_path(&cut[i..])),
        None => {
            let a = strip_userinfo(cut);
            if is_token_like(a) {
                REDACTED.to_owned()
            } else {
                a.to_owned()
            }
        }
    }
}

/// Sanitizes a file name: only the last path component is kept, any query
/// is removed and a token-like name is replaced by [`REDACTED`].
pub fn sanitize_filename(name: &str) -> String {
    let no_query = name.split(['?', '#']).next().unwrap_or("");
    let last = no_query.rsplit(['/', '\\']).next().unwrap_or("");
    let decoded = percent_decode_str(last).decode_utf8_lossy();
    if is_token_like(&decoded) {
        REDACTED.to_owned()
    } else {
        decoded.into_owned()
    }
}

/// True if the header may be recorded.
pub fn is_allowed_header(name: &str) -> bool {
    HEADER_ALLOWLIST
        .iter()
        .any(|h| h.eq_ignore_ascii_case(name.trim()))
}

/// Keeps allowlisted headers only (canonical name case, values truncated
/// to [`MAX_HEADER_VALUE`] bytes on a character boundary).
pub fn filter_headers<'a, I>(headers: I) -> Vec<(String, String)>
where
    I: IntoIterator<Item = (&'a str, &'a str)>,
{
    headers
        .into_iter()
        .filter_map(|(n, v)| {
            let canon = HEADER_ALLOWLIST
                .iter()
                .find(|h| h.eq_ignore_ascii_case(n.trim()))?;
            let mut end = v.len().min(MAX_HEADER_VALUE);
            while !v.is_char_boundary(end) {
                end -= 1;
            }
            Some(((*canon).to_owned(), v[..end].to_owned()))
        })
        .collect()
}

static URL_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r#"(?i)\b[a-z][a-z0-9+.\-]*://[^\s"'<>]+"#).ok());
static AUTH_SCHEME_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r"(?i)\b(bearer|basic|digest|negotiate)\s+[A-Za-z0-9._~+/=\-]+").ok());
/// Header-like credentials whose value is a list (`Cookie: a=b; c=d`) or
/// a scheme plus credentials: redacted up to the end of the line or field.
static CRED_HEADER_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(
        r#"(?i)\b(authorization|proxy-authorization|cookie|set-cookie)(\s*[:=]\s*)[^\r\n"']+"#,
    )
    .ok()
});
static CRED_KV_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(
        r#"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|access[_-]?token|session[_-]?id|jsessionid|phpsessid|sid)(\s*[:=]\s*)[^\s,;&"']+"#,
    )
    .ok()
});
/// Origin-form paths in free text (`GET /a/b?x`), preceded by start of
/// text or whitespace.
static PATH_RE: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r#"(^|\s)(/[^\s"'<>]+)"#).ok());
/// Any query after a path-like token (contains `/`), with or without `=`.
static PATH_QUERY_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r#"(/[^\s?"'<>]*)\?[^\s"'<>]*"#).ok());
/// `key=value` queries after any token (`index.php?id=7`).
static QUERY_RE: Lazy<Option<Regex>> = Lazy::new(|| Regex::new(r#"\?[^\s"'<>]*=[^\s"'<>]*"#).ok());
static TOKEN_RUN_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(r"[A-Za-z0-9_\-]{10,}(?:\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]*)?={0,2}").ok()
});

fn replace_all<'t>(
    re: &Option<Regex>,
    text: Cow<'t, str>,
    f: impl Fn(&regex::Captures<'_>) -> String,
) -> Cow<'t, str> {
    let Some(re) = re.as_ref() else { return text };
    if !re.is_match(&text) {
        return text;
    }
    Cow::Owned(
        re.replace_all(&text, |c: &regex::Captures<'_>| f(c))
            .into_owned(),
    )
}

/// Heuristic for free text: a long base64url run is a token when it mixes
/// at least three digits and three letters, or is hex ≥ 32 / JWT-shaped.
/// (Signature names such as `ET_POLICY_Something_Long` stay readable.)
fn text_token(s: &str) -> bool {
    let core = s.trim_end_matches('=');
    if is_jwt_shape(core) {
        return true;
    }
    if core.len() >= MIN_HEX_TOKEN && core.bytes().all(|b| b.is_ascii_hexdigit()) {
        return true;
    }
    let digits = core.bytes().filter(u8::is_ascii_digit).count();
    let letters = core.bytes().filter(u8::is_ascii_alphabetic).count();
    core.len() >= MIN_B64_TOKEN && digits >= 3 && letters >= 3
}

/// Redacts free text (descriptions, messages, reasons).
pub fn redact_text(text: &str) -> String {
    let t = Cow::Borrowed(text);
    let t = replace_all(&URL_RE, t, |c| sanitize_url(&c[0]));
    let t = replace_all(&PATH_RE, t, |c| format!("{}{}", &c[1], sanitize_url(&c[2])));
    let t = replace_all(&CRED_HEADER_RE, t, |c| {
        format!("{}{}{REDACTED}", &c[1], &c[2])
    });
    let t = replace_all(&AUTH_SCHEME_RE, t, |c| format!("{} {REDACTED}", &c[1]));
    let t = replace_all(&CRED_KV_RE, t, |c| format!("{}{}{REDACTED}", &c[1], &c[2]));
    let t = replace_all(&PATH_QUERY_RE, t, |c| c[1].to_owned());
    let t = replace_all(&QUERY_RE, t, |_| String::new());
    let t = replace_all(&TOKEN_RUN_RE, t, |c| {
        if text_token(&c[0]) {
            REDACTED.to_owned()
        } else {
            c[0].to_owned()
        }
    });
    t.into_owned()
}

/// Applies redaction to a security event in place.
pub fn redact_security_event(e: &mut SecurityEvent) {
    e.description = redact_text(&e.description);
    if let Some(r) = e.rule.as_mut()
        && let Some(m) = r.msg.as_mut()
    {
        *m = redact_text(m);
    }
}

/// Applies redaction to a proxy transaction in place.
pub fn redact_proxy_transaction(p: &mut ProxyTransaction) {
    p.sanitized_url = sanitize_url(&p.sanitized_url);
    p.origin_host =
        strip_userinfo(p.origin_host.split(['/', '?', '#']).next().unwrap_or("")).to_owned();
    if let Some(r) = p.reason.as_mut() {
        *r = redact_text(r);
    }
}

/// Applies redaction to an operational event in place.
pub fn redact_operational(e: &mut OperationalEvent) {
    e.description = redact_text(&e.description);
    if let Some(o) = e.outcome.as_mut() {
        *o = redact_text(o);
    }
}

/// Applies the redaction matching the record kind (metrics carry no free
/// text besides their labels, whose values are sanitized as text).
pub fn redact_record(r: &mut TelemetryRecord) {
    match r {
        TelemetryRecord::Security(e) => redact_security_event(e),
        TelemetryRecord::Proxy(p) => redact_proxy_transaction(p),
        TelemetryRecord::Operational(o) => redact_operational(o),
        TelemetryRecord::Metric(m) => {
            for v in m.labels.values_mut() {
                *v = redact_text(v);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    const TOK: &str = "AbCdEfGhIjKlMnOpQrStUvWxYz012345";
    const JWT: &str = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl";

    #[test]
    fn url_cases() {
        let cases = [
            (
                "https://user:pw@example.com:8443/a/b?token=x#frag",
                "https://example.com:8443/a/b",
            ),
            (
                &format!("https://example.com/s/{TOK}/file.zip"),
                "https://example.com/s/{redacted}/file.zip",
            ),
            (&format!("http://h/{JWT}"), "http://h/{redacted}"),
            (
                "http://h/d41d8cd98f00b204e9800998ecf8427e",
                "http://h/{redacted}",
            ),
            (
                "http://h/short_seg/report.pdf",
                "http://h/short_seg/report.pdf",
            ),
            ("http://h/a;jsessionid=ABC/b", "http://h/a/b"),
            (
                &format!("http://h/session={TOK}/x"),
                "http://h/session={redacted}/x",
            ),
            ("/path/x?q=1", "/path/x"),
            ("example.com:443", "example.com:443"),
            ("user@example.com:443", "example.com:443"),
            ("host/a?b", "host/a"),
            (TOK, "{redacted}"),
            ("mailto://", "mailto:{redacted}"),
            ("http://[::1]:80/", "http://[::1]/"),
            ("ht tp://u:p@h/x?y", "ht tp://h/x"),
            ("  https://e.com  ", "https://e.com/"),
        ];
        for (input, want) in cases {
            assert_eq!(sanitize_url(input), want, "input {input}");
        }
        // Percent-encoded token is detected after decoding.
        assert_eq!(
            sanitize_url("http://h/AAAAAAAAAAAA%41AAAAAAAAAAAAA"),
            "http://h/{redacted}"
        );
    }

    #[test]
    fn token_detection() {
        assert!(is_token_like(TOK));
        assert!(is_token_like(&format!("{TOK}==")));
        assert!(is_token_like(JWT));
        assert!(!is_token_like("main.bundle.js"));
        assert!(!is_token_like("short"));
        assert!(is_jwt_shape("abcdefghijklmnop.abcdefghijklmnop."));
        assert!(!is_jwt_shape("a.b.c!"));
        assert!(!is_jwt_shape("a b.c.d"));
        assert!(!is_jwt_shape("eyJabcdefgh.ab.c"));
    }

    #[test]
    fn filenames_and_headers() {
        assert_eq!(sanitize_filename("/dl/setup.exe?sig=1"), "setup.exe");
        assert_eq!(sanitize_filename("C:\\x\\a%20b.txt"), "a b.txt");
        assert_eq!(sanitize_filename(TOK), REDACTED);
        let long = "é".repeat(400);
        let kept = filter_headers([
            ("host", "example.com"),
            ("Authorization", "Bearer x"),
            ("Cookie", "a=b"),
            ("content-type", "text/html"),
            ("CONTENT-LENGTH", "5"),
            ("User-Agent", long.as_str()),
            ("X-Api-Key", "k"),
        ]);
        let names: Vec<&str> = kept.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(
            names,
            ["Host", "Content-Type", "Content-Length", "User-Agent"]
        );
        assert!(kept[3].1.len() <= MAX_HEADER_VALUE);
        assert!(is_allowed_header(" user-agent "));
        assert!(!is_allowed_header("set-cookie"));
    }

    #[test]
    fn text_redaction() {
        let t = format!(
            "blocked https://u:p@e.com/x/{TOK}?a=1\nAuthorization: Bearer abc.def\npassword=hunter2 GET /p?id=7 tok {TOK} {JWT} name ET_POLICY_Something_Long_Name ok?"
        );
        let r = redact_text(&t);
        assert!(!r.contains(TOK), "{r}");
        assert!(!r.contains("hunter2"), "{r}");
        assert!(!r.contains("abc.def"), "{r}");
        assert!(!r.contains("?a=1") && !r.contains("?id=7"), "{r}");
        assert!(!r.contains(JWT), "{r}");
        assert!(!r.contains("u:p@"), "{r}");
        assert!(r.contains("ET_POLICY_Something_Long_Name"), "{r}");
        assert!(r.contains("ok?"), "{r}");
        assert_eq!(redact_text("plain text"), "plain text");
        assert!(redact_text(&"f".repeat(40)).contains(REDACTED));
        assert!(r.contains("Authorization: {redacted}\n"), "{r}");

        // Every cookie of a list goes, not only the first.
        let r = redact_text("req Cookie: a=b; sessionid2=XYZ; theme=dark\nnext line");
        assert_eq!(r, "req Cookie: {redacted}\nnext line");
        let r = redact_text("Set-Cookie: id=QWERTY; Path=/; HttpOnly");
        assert!(!r.contains("QWERTY") && !r.contains("HttpOnly"), "{r}");
        // Queries without `=` after a path are removed.
        assert_eq!(redact_text("GET /dl?AbCdEfgh done"), "GET /dl done");
        assert_eq!(redact_text("fetch host/x/y?opaque"), "fetch host/x/y");
        // Scheme-less origin-form paths get token segments redacted.
        assert_eq!(
            redact_text("GET /s/AbCdEfGhIjKlMnOpQrStUvWxYz/f HTTP/1.1"),
            "GET /s/{redacted}/f HTTP/1.1"
        );
        assert_eq!(redact_text("/a;jsessionid=X/b"), "/a/b");
        assert_eq!(redact_text("what? why?"), "what? why?");
    }

    #[test]
    fn record_redaction() {
        let mut p = crate::model::tests::proxy("t", 1);
        p.sanitized_url = format!("https://e.com/{TOK}?x=1");
        p.origin_host = "u:p@e.com/x?y".into();
        p.reason = Some("token=abc".into());
        let mut r = TelemetryRecord::Proxy(p);
        redact_record(&mut r);
        let TelemetryRecord::Proxy(p) = &r else {
            panic!()
        };
        assert_eq!(p.sanitized_url, "https://e.com/{redacted}");
        assert_eq!(p.origin_host, "e.com");
        assert_eq!(p.reason.as_deref(), Some("token={redacted}"));

        let mut s = crate::model::tests::security("a:b", 1);
        s.description = "see http://e.com/?k=v".into();
        if let Some(rule) = s.rule.as_mut() {
            rule.msg = Some("password: x".into());
        }
        let mut r = TelemetryRecord::Security(s);
        redact_record(&mut r);
        let TelemetryRecord::Security(s) = &r else {
            panic!()
        };
        assert_eq!(s.description, "see http://e.com/");
        assert_eq!(
            s.rule.as_ref().and_then(|r| r.msg.clone()).as_deref(),
            Some("password: {redacted}")
        );

        let mut o = crate::model::tests::op("1", 1);
        o.description = "Bearer abc".into();
        o.outcome = Some("secret=1".into());
        let mut r = TelemetryRecord::Operational(o);
        redact_record(&mut r);
        let TelemetryRecord::Operational(o) = &r else {
            panic!()
        };
        assert_eq!(o.description, "Bearer {redacted}");
        assert_eq!(o.outcome.as_deref(), Some("secret={redacted}"));

        let mut m = crate::model::tests::metric("m", 1, None);
        m.labels.insert("url".into(), "http://e/?a=b".into());
        let mut r = TelemetryRecord::Metric(m);
        redact_record(&mut r);
        let TelemetryRecord::Metric(m) = &r else {
            panic!()
        };
        assert_eq!(m.labels["url"], "http://e/");
    }

    fn token_strategy() -> impl Strategy<Value = String> {
        prop_oneof![
            "[A-Za-z0-9_-]{24,64}",
            "[0-9a-f]{32,64}",
            "eyJ[A-Za-z0-9_-]{8,30}\\.[A-Za-z0-9_-]{4,40}\\.[A-Za-z0-9_-]{0,40}",
        ]
    }

    proptest! {
        #[test]
        fn sanitized_urls_never_keep_queries_or_tokens(
            scheme in prop_oneof![Just("http"), Just("https")],
            host in "[a-z]{1,10}\\.(com|net|org)",
            segs in proptest::collection::vec("[a-z]{1,8}", 0..4),
            token in token_strategy(),
            pos in 0usize..4,
            query in "[a-z]{1,6}=[A-Za-z0-9]{1,30}(&[a-z]{1,6}=[A-Za-z0-9]{1,30}){0,3}",
            frag in proptest::option::of("[a-z0-9]{1,10}"),
            creds in proptest::option::of("[a-z]{1,8}:[A-Za-z0-9]{1,12}"),
        ) {
            let mut path = segs.clone();
            path.insert(pos.min(path.len()), token.clone());
            let auth = creds.as_ref().map(|c| format!("{c}@")).unwrap_or_default();
            let mut u = format!("{scheme}://{auth}{host}/{}?{query}", path.join("/"));
            if let Some(f) = &frag { u.push('#'); u.push_str(f); }
            let out = sanitize_url(&u);
            prop_assert!(!out.contains('?'), "{}", out);
            prop_assert!(!out.contains('#'), "{}", out);
            prop_assert!(!out.contains(&token), "{}", out);
            prop_assert!(!out.contains('@'), "{}", out);
            prop_assert!(out.contains(REDACTED), "{}", out);
            prop_assert!(out.starts_with(&format!("{scheme}://{host}/")), "{}", out);
            let text = redact_text(&format!("event for {u} done"));
            prop_assert!(!text.contains(&token), "{}", text);
            prop_assert!(!text.contains(&query), "{}", text);
        }

        #[test]
        fn free_text_paths_and_cookies_never_leak(
            prefix in "(GET|POST|blocked|fetch) ",
            segs in proptest::collection::vec("[a-z]{1,8}", 0..4),
            token in token_strategy(),
            pos in 0usize..4,
            query in "Q[A-Za-z0-9]{3,12}(=[A-Za-z0-9]{1,20})?(&[a-z]{1,6}=[A-Za-z0-9]{1,20}){0,2}",
            cookies in proptest::collection::vec("[a-z]{1,6}=[0-9][A-Za-z0-9]{6,20}", 1..4),
            header in prop_oneof![Just("Cookie"), Just("Set-Cookie"), Just("cookie"), Just("Proxy-Authorization"), Just("Authorization")],
        ) {
            let mut path = segs.clone();
            path.insert(pos.min(path.len()), token.clone());
            let text = format!("{prefix}/{}?{query} done", path.join("/"));
            let out = redact_text(&text);
            prop_assert!(!out.contains('?'), "{}", out);
            prop_assert!(!out.contains(&token), "{}", out);
            prop_assert!(!out.contains(&query), "{}", out);
            prop_assert!(out.ends_with(" done"), "{}", out);
            let line = format!("{header}: {}\nafter", cookies.join("; "));
            let out = redact_text(&line);
            for c in &cookies {
                let v = c.split_once('=').map(|(_, v)| v).unwrap_or("");
                prop_assert!(!out.contains(v), "{}", out);
            }
            prop_assert!(out.ends_with("\nafter"), "{}", out);
        }

        #[test]
        fn origin_form_paths_never_keep_queries(path in "(/[a-zA-Z0-9._-]{0,12}){1,5}", q in "[a-z]{1,5}=[^#\\s]{0,20}") {
            let out = sanitize_url(&format!("{path}?{q}"));
            prop_assert!(!out.contains('?'));
            let needle = format!("?{}", q);
            prop_assert!(!out.contains(&needle), "{}", out);
        }
    }
}
