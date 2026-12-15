//! Requirements: CACHE-001, CACHE-002, CACHE-003, CACHE-004, CACHE-005, AV-006, PXY-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423c60ca-745f-4081-a260-83b4773718af
//!
//! Pure cache-eligibility predicate mirroring the `vop_cache.conf` ACLs and
//! Squid's RFC 9111 behaviour, used to classify transactions for telemetry
//! (exclusion reasons, PXY-003) and to explain why an object is not cached.
//! It never decides what Squid stores; Squid does.
//!
//! Rules, in order of report:
//! 1. traffic must be proxied and decrypted (no direct flows or tunnels);
//! 2. method `GET`/`HEAD`;
//! 3. privacy: no `Authorization`/`Proxy-Authorization`, no `Cookie`, no
//!    `Set-Cookie`, no recognized signed URL (D16, CACHE-003);
//! 4. `no-store` (request or response), `private`, `Vary: *`;
//! 5. status cacheable (heuristically cacheable statuses, or explicit
//!    freshness / `public` for the others); `206` is never stored as a
//!    complete object;
//! 6. complete body within the inclusive maximum (CACHE-002);
//! 7. incomplete transfers are never complete objects (CACHE-004);
//! 8. security admission (AV-006) and storage admission (CACHE-005).
//!
//! `no-cache` keeps the response eligible but marks it
//! revalidation-required.

use crate::signed_url::is_signed_url;
use serde::{Deserialize, Serialize};
use vop_domain::cache::Freshness;
use vop_domain::security::InspectionOutcome;
use vop_domain::units::Bytes;

/// Why a response is not (or not yet) a cache object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExclusionReason {
    /// Direct-routed flow or undecrypted tunnel (never cached).
    NotProxied,
    /// Method other than GET/HEAD.
    Method,
    /// `Authorization` or `Proxy-Authorization` request header.
    Credentials,
    /// `Cookie` request header (session-bound, D16).
    Cookie,
    /// `Set-Cookie` response header.
    SetCookie,
    /// Recognized signed URL.
    SignedUrl,
    /// `Cache-Control: no-store` (request or response).
    NoStore,
    /// `Cache-Control: private`.
    Private,
    /// `Vary: *`.
    VaryStar,
    /// Status not cacheable without explicit freshness.
    Status,
    /// Partial content (206) is not stored as a complete object.
    PartialContent,
    /// Body larger than the configured maximum.
    TooLarge,
    /// Transfer incomplete or aborted.
    Incomplete,
    /// Inspection outcome forbids admission.
    Security,
    /// Admission stopped (reserve protection).
    AdmissionStopped,
}

impl ExclusionReason {
    /// Short label for the GUI.
    pub fn label(self) -> &'static str {
        match self {
            ExclusionReason::NotProxied => "not proxied (direct or tunnel)",
            ExclusionReason::Method => "method not cacheable",
            ExclusionReason::Credentials => "credentialed request",
            ExclusionReason::Cookie => "request carries cookies",
            ExclusionReason::SetCookie => "response sets cookies",
            ExclusionReason::SignedUrl => "signed URL",
            ExclusionReason::NoStore => "no-store",
            ExclusionReason::Private => "private response",
            ExclusionReason::VaryStar => "Vary: *",
            ExclusionReason::Status => "status not cacheable",
            ExclusionReason::PartialContent => "partial content",
            ExclusionReason::TooLarge => "larger than maximum object size",
            ExclusionReason::Incomplete => "incomplete transfer",
            ExclusionReason::Security => "security policy",
            ExclusionReason::AdmissionStopped => "admission stopped (storage reserve)",
        }
    }

    /// True for the privacy ACLs of `vop_cache.conf` (CACHE-003).
    pub fn is_privacy(self) -> bool {
        matches!(
            self,
            ExclusionReason::Credentials
                | ExclusionReason::Cookie
                | ExclusionReason::SetCookie
                | ExclusionReason::SignedUrl
        )
    }
}

/// Parsed `Cache-Control` directives relevant to storage.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheControl {
    /// `no-store`.
    pub no_store: bool,
    /// `no-cache` (unqualified or qualified).
    pub no_cache: bool,
    /// `private`.
    pub private: bool,
    /// `public`.
    pub public: bool,
    /// `max-age`.
    pub max_age: Option<u64>,
    /// `s-maxage`.
    pub s_maxage: Option<u64>,
}

impl CacheControl {
    /// Parses one or more comma-separated `Cache-Control` values.
    pub fn parse(value: &str) -> Self {
        let mut cc = CacheControl::default();
        for d in split_directives(value) {
            let (name, arg) = match d.split_once('=') {
                Some((n, a)) => (
                    n.trim().to_ascii_lowercase(),
                    Some(a.trim().trim_matches('"')),
                ),
                None => (d.trim().to_ascii_lowercase(), None),
            };
            match name.as_str() {
                "no-store" => cc.no_store = true,
                "no-cache" => cc.no_cache = true,
                "private" => cc.private = true,
                "public" => cc.public = true,
                "max-age" => cc.max_age = arg.and_then(|a| a.parse().ok()),
                "s-maxage" => cc.s_maxage = arg.and_then(|a| a.parse().ok()),
                _ => {}
            }
        }
        cc
    }
}

/// Splits on commas outside quoted strings.
fn split_directives(v: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut start = 0;
    let mut quoted = false;
    for (i, c) in v.char_indices() {
        match c {
            '"' => quoted = !quoted,
            ',' if !quoted => {
                out.push(&v[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(&v[start..]);
    out.into_iter()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .collect()
}

/// Request facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequestFacts {
    /// Proxied and decrypted (or plain HTTP through the proxy).
    pub proxied: bool,
    /// Method.
    pub method: String,
    /// Full URL including query.
    pub url: String,
    /// `Authorization` present.
    pub authorization: bool,
    /// `Proxy-Authorization` present.
    pub proxy_authorization: bool,
    /// `Cookie` present.
    pub cookie: bool,
    /// Request `Cache-Control`.
    pub cache_control: CacheControl,
}

/// Response facts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseFacts {
    /// Status code.
    pub status: u16,
    /// Response `Cache-Control`.
    pub cache_control: CacheControl,
    /// `Expires` present and valid.
    pub has_expires: bool,
    /// `Set-Cookie` present.
    pub set_cookie: bool,
    /// `Vary` contains `*`.
    pub vary_star: bool,
    /// Complete body size if known (Content-Length or observed).
    pub body_size: Option<Bytes>,
    /// The transfer completed.
    pub complete: bool,
}

/// Policy context.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EligibilityContext {
    /// Inclusive maximum object size.
    pub max_object: Bytes,
    /// Admission currently allowed (CACHE-005).
    pub admission_allowed: bool,
    /// Inspection outcome so far, if known.
    pub inspection: Option<InspectionOutcome>,
}

/// Result of the predicate.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Eligibility {
    /// Every reason that applies, in rule order (empty = eligible).
    pub reasons: Vec<ExclusionReason>,
    /// Freshness hint (`no-cache` ⇒ revalidation required).
    pub freshness: Freshness,
}

impl Eligibility {
    /// True if no reason applies.
    pub fn is_eligible(&self) -> bool {
        self.reasons.is_empty()
    }

    /// The first (primary) reason.
    pub fn primary(&self) -> Option<ExclusionReason> {
        self.reasons.first().copied()
    }
}

/// Statuses cacheable by default (RFC 9110 §15.1 "heuristically cacheable").
pub const HEURISTIC_STATUSES: [u16; 12] =
    [200, 203, 204, 206, 300, 301, 308, 404, 405, 410, 414, 501];

/// True if the method is one Squid stores.
pub fn method_cacheable(method: &str) -> bool {
    method.eq_ignore_ascii_case("GET") || method.eq_ignore_ascii_case("HEAD")
}

/// True if `status` may be stored given the explicit freshness info.
pub fn status_cacheable(status: u16, cc: &CacheControl, has_expires: bool) -> bool {
    HEURISTIC_STATUSES.contains(&status)
        || ((200..600).contains(&status)
            && (cc.public || cc.max_age.is_some() || cc.s_maxage.is_some() || has_expires))
}

/// True if the body size is within the inclusive maximum (CACHE-002).
pub fn size_within(size: Bytes, max: Bytes) -> bool {
    size <= max
}

/// Evaluates the predicate.
pub fn evaluate(req: &RequestFacts, resp: &ResponseFacts, ctx: &EligibilityContext) -> Eligibility {
    let mut r = Vec::new();
    let mut push = |x| {
        if !r.contains(&x) {
            r.push(x);
        }
    };
    if !req.proxied {
        push(ExclusionReason::NotProxied);
    }
    if !method_cacheable(&req.method) {
        push(ExclusionReason::Method);
    }
    if req.authorization || req.proxy_authorization {
        push(ExclusionReason::Credentials);
    }
    if req.cookie {
        push(ExclusionReason::Cookie);
    }
    if resp.set_cookie {
        push(ExclusionReason::SetCookie);
    }
    if is_signed_url(&req.url) {
        push(ExclusionReason::SignedUrl);
    }
    if req.cache_control.no_store || resp.cache_control.no_store {
        push(ExclusionReason::NoStore);
    }
    if resp.cache_control.private {
        push(ExclusionReason::Private);
    }
    if resp.vary_star {
        push(ExclusionReason::VaryStar);
    }
    if resp.status == 206 {
        push(ExclusionReason::PartialContent);
    } else if !status_cacheable(resp.status, &resp.cache_control, resp.has_expires) {
        push(ExclusionReason::Status);
    }
    if let Some(size) = resp.body_size
        && !size_within(size, ctx.max_object)
    {
        push(ExclusionReason::TooLarge);
    }
    if !resp.complete {
        push(ExclusionReason::Incomplete);
    }
    if ctx
        .inspection
        .as_ref()
        .is_some_and(InspectionOutcome::blocks_mandatory_delivery)
    {
        push(ExclusionReason::Security);
    }
    if !ctx.admission_allowed {
        push(ExclusionReason::AdmissionStopped);
    }
    let freshness = if resp.cache_control.no_cache {
        Freshness::RevalidationRequired
    } else {
        Freshness::Unknown
    };
    Eligibility {
        reasons: r,
        freshness,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_domain::config::DEFAULT_CACHE_MAX_OBJECT;

    fn req(url: &str) -> RequestFacts {
        RequestFacts {
            proxied: true,
            method: "GET".into(),
            url: url.into(),
            authorization: false,
            proxy_authorization: false,
            cookie: false,
            cache_control: CacheControl::default(),
        }
    }

    fn resp(status: u16, size: u64) -> ResponseFacts {
        ResponseFacts {
            status,
            cache_control: CacheControl::default(),
            has_expires: false,
            set_cookie: false,
            vary_star: false,
            body_size: Some(Bytes(size)),
            complete: true,
        }
    }

    fn ctx() -> EligibilityContext {
        EligibilityContext {
            max_object: DEFAULT_CACHE_MAX_OBJECT,
            admission_allowed: true,
            inspection: Some(InspectionOutcome::Clean),
        }
    }

    #[test]
    fn plain_download_is_eligible_including_one_byte_and_exact_max() {
        let e = evaluate(&req("https://ex.com/a.iso"), &resp(200, 1), &ctx());
        assert!(e.is_eligible(), "{:?}", e.reasons);
        assert_eq!(e.primary(), None);
        let e = evaluate(
            &req("https://ex.com/a.iso"),
            &resp(200, 34_359_738_368),
            &ctx(),
        );
        assert!(e.is_eligible());
        let e = evaluate(
            &req("https://ex.com/a.iso"),
            &resp(200, 34_359_738_369),
            &ctx(),
        );
        assert_eq!(e.reasons, vec![ExclusionReason::TooLarge]);
        let mut unknown = resp(200, 0);
        unknown.body_size = None;
        assert!(evaluate(&req("https://ex.com/a"), &unknown, &ctx()).is_eligible());
        let mut head = req("https://ex.com/a");
        head.method = "head".into();
        assert!(evaluate(&head, &resp(200, 0), &ctx()).is_eligible());
    }

    #[test]
    fn privacy_exclusions() {
        let mut r = req("https://ex.com/a");
        r.authorization = true;
        assert_eq!(
            evaluate(&r, &resp(200, 5), &ctx()).primary(),
            Some(ExclusionReason::Credentials)
        );
        let mut r = req("https://ex.com/a");
        r.proxy_authorization = true;
        assert_eq!(
            evaluate(&r, &resp(200, 5), &ctx()).primary(),
            Some(ExclusionReason::Credentials)
        );
        let mut r = req("https://ex.com/a");
        r.cookie = true;
        assert_eq!(
            evaluate(&r, &resp(200, 5), &ctx()).primary(),
            Some(ExclusionReason::Cookie)
        );
        let mut s = resp(200, 5);
        s.set_cookie = true;
        assert_eq!(
            evaluate(&req("https://ex.com/a"), &s, &ctx()).primary(),
            Some(ExclusionReason::SetCookie)
        );
        let e = evaluate(
            &req("https://b.s3.amazonaws.com/o?X-Amz-Signature=1"),
            &resp(200, 5),
            &ctx(),
        );
        assert_eq!(e.reasons, vec![ExclusionReason::SignedUrl]);
        assert!(e.reasons.iter().all(|x| x.is_privacy()));
        assert!(!ExclusionReason::Status.is_privacy());
    }

    #[test]
    fn rfc9111_basics() {
        let mut s = resp(200, 5);
        s.cache_control = CacheControl::parse("private, max-age=60");
        assert_eq!(
            evaluate(&req("https://ex.com/a"), &s, &ctx()).reasons,
            vec![ExclusionReason::Private]
        );
        s.cache_control = CacheControl::parse("no-store");
        assert_eq!(
            evaluate(&req("https://ex.com/a"), &s, &ctx()).reasons,
            vec![ExclusionReason::NoStore]
        );
        let mut r = req("https://ex.com/a");
        r.cache_control = CacheControl::parse("no-store");
        assert_eq!(
            evaluate(&r, &resp(200, 5), &ctx()).reasons,
            vec![ExclusionReason::NoStore]
        );
        s.cache_control = CacheControl::parse("no-cache");
        let e = evaluate(&req("https://ex.com/a"), &s, &ctx());
        assert!(e.is_eligible());
        assert_eq!(e.freshness, Freshness::RevalidationRequired);
        let mut v = resp(200, 5);
        v.vary_star = true;
        assert_eq!(
            evaluate(&req("https://ex.com/a"), &v, &ctx()).reasons,
            vec![ExclusionReason::VaryStar]
        );
        assert_eq!(
            evaluate(&req("https://ex.com/a"), &resp(206, 5), &ctx()).reasons,
            vec![ExclusionReason::PartialContent]
        );
        assert_eq!(
            evaluate(&req("https://ex.com/a"), &resp(302, 0), &ctx()).reasons,
            vec![ExclusionReason::Status]
        );
        let mut p = resp(302, 0);
        p.cache_control = CacheControl::parse("public");
        assert!(evaluate(&req("https://ex.com/a"), &p, &ctx()).is_eligible());
        let mut x = resp(500, 0);
        x.has_expires = true;
        assert!(evaluate(&req("https://ex.com/a"), &x, &ctx()).is_eligible());
        assert!(!status_cacheable(
            100,
            &CacheControl::parse("max-age=5"),
            false
        ));
        assert!(status_cacheable(404, &CacheControl::default(), false));
        assert!(status_cacheable(
            307,
            &CacheControl::parse("s-maxage=5"),
            false
        ));
    }

    #[test]
    fn method_scope_incomplete_security_admission() {
        let mut r = req("https://ex.com/a");
        r.method = "POST".into();
        r.proxied = false;
        let mut s = resp(200, 5);
        s.complete = false;
        let c = EligibilityContext {
            max_object: Bytes(1),
            admission_allowed: false,
            inspection: Some(InspectionOutcome::MalwareDetected {
                name: "Eicar".into(),
            }),
        };
        let e = evaluate(&r, &s, &c);
        assert_eq!(
            e.reasons,
            vec![
                ExclusionReason::NotProxied,
                ExclusionReason::Method,
                ExclusionReason::TooLarge,
                ExclusionReason::Incomplete,
                ExclusionReason::Security,
                ExclusionReason::AdmissionStopped
            ]
        );
        for x in e.reasons {
            assert!(!x.label().is_empty());
        }
        for x in [
            ExclusionReason::Credentials,
            ExclusionReason::Cookie,
            ExclusionReason::SetCookie,
            ExclusionReason::SignedUrl,
            ExclusionReason::NoStore,
            ExclusionReason::Private,
            ExclusionReason::VaryStar,
            ExclusionReason::Status,
            ExclusionReason::PartialContent,
        ] {
            assert!(!x.label().is_empty());
        }
        let c = EligibilityContext {
            inspection: None,
            ..ctx()
        };
        assert!(evaluate(&req("https://ex.com/a"), &resp(200, 1), &c).is_eligible());
    }

    #[test]
    fn cache_control_parsing() {
        let cc = CacheControl::parse(
            "public, max-age=3600, s-maxage=\"60\", no-cache=\"Set-Cookie, X\", foo",
        );
        assert!(cc.public && cc.no_cache && !cc.no_store && !cc.private);
        assert_eq!(cc.max_age, Some(3600));
        assert_eq!(cc.s_maxage, Some(60));
        let cc = CacheControl::parse("max-age=abc,,PRIVATE");
        assert_eq!(cc.max_age, None);
        assert!(cc.private);
        assert_eq!(CacheControl::parse(""), CacheControl::default());
    }
}
