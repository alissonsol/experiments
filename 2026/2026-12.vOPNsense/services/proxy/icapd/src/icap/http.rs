//! Requirements: SEC-003, AV-005, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4262a2f4-55e0-4e0d-8efb-d8e64d03dd2f
//!
//! Encapsulated HTTP/1.1 message heads (request and response) carried in
//! ICAP `req-hdr` / `res-hdr` sections: parsing, serialization and the
//! derived facts icapd needs (absolute URL, host, Content-Length, chunked,
//! content coding).

use super::headers::{HeaderError, Headers, split_lines};

/// Error parsing an HTTP head.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HttpError {
    /// Not valid UTF-8 / ASCII.
    #[error("HTTP head is not text")]
    NotText,
    /// Empty head.
    #[error("empty HTTP head")]
    Empty,
    /// Malformed start line.
    #[error("malformed HTTP start line")]
    StartLine,
    /// Malformed header.
    #[error("malformed HTTP header: {0}")]
    Header(#[from] HeaderError),
    /// Conflicting or invalid Content-Length values.
    #[error("invalid Content-Length")]
    ContentLength,
}

fn head_text(bytes: &[u8]) -> Result<&str, HttpError> {
    let text = std::str::from_utf8(bytes).map_err(|_| HttpError::NotText)?;
    let text = text
        .strip_suffix("\r\n\r\n")
        .or_else(|| text.strip_suffix("\n\n"))
        .unwrap_or(text);
    if text.trim().is_empty() {
        return Err(HttpError::Empty);
    }
    Ok(text)
}

fn valid_version(v: &str) -> bool {
    matches!(v, "HTTP/1.0" | "HTTP/1.1")
}

/// An HTTP/1.x request head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestHead {
    /// Method token.
    pub method: String,
    /// Request target as sent (absolute-form or origin-form).
    pub target: String,
    /// Version (`HTTP/1.1`).
    pub version: String,
    /// Headers.
    pub headers: Headers,
}

/// An HTTP/1.x response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponseHead {
    /// Version.
    pub version: String,
    /// Status code.
    pub status: u16,
    /// Reason phrase.
    pub reason: String,
    /// Headers.
    pub headers: Headers,
}

/// Content-Length of a header block: `Ok(None)` if absent, error when
/// malformed or conflicting.
pub fn content_length(headers: &Headers) -> Result<Option<u64>, HttpError> {
    let mut found: Option<u64> = None;
    for v in headers.get_all("Content-Length") {
        for part in v.split(',') {
            let part = part.trim();
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) || part.len() > 19 {
                return Err(HttpError::ContentLength);
            }
            let n: u64 = part.parse().map_err(|_| HttpError::ContentLength)?;
            if found.is_some_and(|f| f != n) {
                return Err(HttpError::ContentLength);
            }
            found = Some(n);
        }
    }
    Ok(found)
}

/// True if the last transfer coding is `chunked`.
pub fn is_chunked(headers: &Headers) -> bool {
    headers
        .get_all("Transfer-Encoding")
        .flat_map(|v| v.split(','))
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .last()
        .is_some_and(|s| s.eq_ignore_ascii_case("chunked"))
}

/// Content codings applied (lowercase, in order), excluding `identity`.
pub fn content_codings(headers: &Headers) -> Vec<String> {
    headers
        .get_all("Content-Encoding")
        .flat_map(|v| v.split(','))
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty() && s != "identity")
        .collect()
}

impl HttpRequestHead {
    /// Parses a request head (with or without the terminating empty line).
    pub fn parse(bytes: &[u8]) -> Result<Self, HttpError> {
        let text = head_text(bytes)?;
        let mut lines = split_lines(text);
        let start = lines.next().ok_or(HttpError::Empty)?;
        let mut parts = start.split(' ');
        let (Some(method), Some(target), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(HttpError::StartLine);
        };
        if method.is_empty()
            || !method.bytes().all(super::headers::is_tchar)
            || target.is_empty()
            || !valid_version(version)
        {
            return Err(HttpError::StartLine);
        }
        if target.bytes().any(|b| b <= 0x20 || b == 0x7f) {
            return Err(HttpError::StartLine);
        }
        let headers = Headers::parse_lines(lines)?;
        Ok(HttpRequestHead {
            method: method.to_owned(),
            target: target.to_owned(),
            version: version.to_owned(),
            headers,
        })
    }

    /// Serializes including the terminating empty line.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = format!("{} {} {}\r\n", self.method, self.target, self.version).into_bytes();
        self.headers.write_to(&mut out);
        out.extend_from_slice(b"\r\n");
        out
    }

    /// Host without port, lowercase (from an absolute target or `Host`).
    pub fn host(&self) -> Option<String> {
        let authority = match split_absolute(&self.target) {
            Some((_, authority, _)) => authority.to_owned(),
            None => self.headers.get("Host")?.to_owned(),
        };
        let authority = authority
            .rsplit_once('@')
            .map_or(authority.as_str(), |(_, h)| h);
        let host = if let Some(rest) = authority.strip_prefix('[') {
            rest.split_once(']').map(|(h, _)| h)?
        } else {
            authority.split(':').next().unwrap_or("")
        };
        if host.is_empty() {
            None
        } else {
            Some(host.to_ascii_lowercase())
        }
    }

    /// Explicit port of the authority, if any.
    pub fn explicit_port(&self) -> Option<u16> {
        let authority = match split_absolute(&self.target) {
            Some((_, a, _)) => a.to_owned(),
            None => self.headers.get("Host")?.to_owned(),
        };
        let after = match authority.rfind(']') {
            Some(i) => &authority[i + 1..],
            None => authority.as_str(),
        };
        after.rsplit_once(':').and_then(|(_, p)| p.parse().ok())
    }

    /// Scheme (`http`/`https`); origin-form targets default to `http`.
    pub fn scheme(&self) -> String {
        split_absolute(&self.target)
            .map_or_else(|| "http".to_owned(), |(s, _, _)| s.to_ascii_lowercase())
    }

    /// Path and query (origin-form).
    pub fn path_and_query(&self) -> &str {
        match split_absolute(&self.target) {
            Some((_, _, p)) => p,
            None => &self.target,
        }
    }

    /// Path without the query.
    pub fn path(&self) -> &str {
        self.path_and_query()
            .split(['?', '#'])
            .next()
            .unwrap_or("/")
    }

    /// Value of query parameter `name` (first occurrence, not decoded
    /// beyond `+`/percent for hex-safe values).
    pub fn query_param(&self, name: &str) -> Option<&str> {
        let query = self.path_and_query().split_once('?')?.1;
        let query = query.split('#').next().unwrap_or("");
        query.split('&').find_map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (k == name).then_some(v)
        })
    }

    /// Absolute URL of the request.
    pub fn absolute_url(&self) -> String {
        if split_absolute(&self.target).is_some() {
            return self.target.clone();
        }
        let host = self.headers.get("Host").unwrap_or("");
        format!("http://{host}{}", self.target)
    }

    /// Default server port for the request.
    pub fn server_port(&self) -> u16 {
        self.explicit_port()
            .unwrap_or(if self.scheme() == "https" { 443 } else { 80 })
    }

    /// Content-Length of the request.
    pub fn content_length(&self) -> Result<Option<u64>, HttpError> {
        content_length(&self.headers)
    }
}

/// Splits an absolute-form target into `(scheme, authority, path-and-query)`.
fn split_absolute(target: &str) -> Option<(&str, &str, &str)> {
    let (scheme, rest) = target.split_once("://")?;
    if scheme.is_empty()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'-' || b == b'.')
    {
        return None;
    }
    let idx = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(idx);
    Some((scheme, authority, if path.is_empty() { "/" } else { path }))
}

/// Sanitized URL for display and logs (LOG-002): scheme, host, port and
/// path only; userinfo, query and fragment removed.
pub fn sanitize_url(url: &str) -> String {
    match split_absolute(url) {
        Some((scheme, authority, path)) => {
            let authority = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
            let path = path.split(['?', '#']).next().unwrap_or("/");
            format!(
                "{}://{}{}",
                scheme.to_ascii_lowercase(),
                authority.to_ascii_lowercase(),
                path
            )
        }
        None => url.split(['?', '#']).next().unwrap_or("").to_owned(),
    }
}

impl HttpResponseHead {
    /// Parses a response head.
    pub fn parse(bytes: &[u8]) -> Result<Self, HttpError> {
        let text = head_text(bytes)?;
        let mut lines = split_lines(text);
        let start = lines.next().ok_or(HttpError::Empty)?;
        let mut parts = start.splitn(3, ' ');
        let version = parts.next().unwrap_or("");
        let code = parts.next().unwrap_or("");
        let reason = parts.next().unwrap_or("");
        if !valid_version(version) || code.len() != 3 || !code.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HttpError::StartLine);
        }
        let status: u16 = code.parse().map_err(|_| HttpError::StartLine)?;
        if !(100..=599).contains(&status) {
            return Err(HttpError::StartLine);
        }
        let headers = Headers::parse_lines(lines)?;
        Ok(HttpResponseHead {
            version: version.to_owned(),
            status,
            reason: reason.to_owned(),
            headers,
        })
    }

    /// Builds a response head.
    pub fn new(status: u16, reason: &str) -> Self {
        HttpResponseHead {
            version: "HTTP/1.1".into(),
            status,
            reason: reason.into(),
            headers: Headers::new(),
        }
    }

    /// Serializes including the terminating empty line.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = format!("{} {} {}\r\n", self.version, self.status, self.reason).into_bytes();
        self.headers.write_to(&mut out);
        out.extend_from_slice(b"\r\n");
        out
    }

    /// Content-Length of the response.
    pub fn content_length(&self) -> Result<Option<u64>, HttpError> {
        content_length(&self.headers)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_absolute_and_origin_form() {
        let r = HttpRequestHead::parse(b"GET https://user@Example.COM:8443/a/b?x=1&nonce=abc#f HTTP/1.1\r\nHost: example.com\r\n\r\n").unwrap();
        assert_eq!(r.host().as_deref(), Some("example.com"));
        assert_eq!(r.explicit_port(), Some(8443));
        assert_eq!(r.server_port(), 8443);
        assert_eq!(r.scheme(), "https");
        assert_eq!(r.path(), "/a/b");
        assert_eq!(r.query_param("nonce"), Some("abc"));
        assert_eq!(r.query_param("x"), Some("1"));
        assert_eq!(r.query_param("zz"), None);
        assert_eq!(r.absolute_url(), r.target);
        assert_eq!(sanitize_url(&r.target), "https://example.com:8443/a/b");

        let o = HttpRequestHead::parse(
            b"POST /up?q HTTP/1.0\nHost: [2001:db8::1]:81\nContent-Length: 5\n\n",
        )
        .unwrap();
        assert_eq!(o.host().as_deref(), Some("2001:db8::1"));
        assert_eq!(o.explicit_port(), Some(81));
        assert_eq!(o.scheme(), "http");
        assert_eq!(o.absolute_url(), "http://[2001:db8::1]:81/up?q");
        assert_eq!(o.query_param("q"), Some(""));
        assert_eq!(o.content_length(), Ok(Some(5)));
        let bytes = o.to_bytes();
        assert_eq!(HttpRequestHead::parse(&bytes).unwrap(), o);

        let nohost = HttpRequestHead::parse(b"GET / HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(nohost.host(), None);
        assert_eq!(nohost.explicit_port(), None);
        assert_eq!(nohost.server_port(), 80);
        let bare = HttpRequestHead::parse(b"GET http://h HTTP/1.1\r\n\r\n").unwrap();
        assert_eq!(bare.path(), "/");
        assert_eq!(bare.server_port(), 80);
        assert_eq!(sanitize_url("/rel?x"), "/rel");
        assert_eq!(sanitize_url("bad scheme://x"), "bad scheme://x");
        let v6 = HttpRequestHead::parse(b"GET / HTTP/1.1\r\nHost: [::1\r\n\r\n").unwrap();
        assert_eq!(v6.host(), None);
    }

    #[test]
    fn request_errors() {
        assert_eq!(HttpRequestHead::parse(b"\xff"), Err(HttpError::NotText));
        assert_eq!(HttpRequestHead::parse(b"\r\n\r\n"), Err(HttpError::Empty));
        assert_eq!(
            HttpRequestHead::parse(b"GET /\r\n\r\n"),
            Err(HttpError::StartLine)
        );
        assert_eq!(
            HttpRequestHead::parse(b"GET / HTTP/2\r\n\r\n"),
            Err(HttpError::StartLine)
        );
        assert_eq!(
            HttpRequestHead::parse(b"G(T / HTTP/1.1\r\n\r\n"),
            Err(HttpError::StartLine)
        );
        assert_eq!(
            HttpRequestHead::parse(b"GET / HTTP/1.1 x\r\n\r\n"),
            Err(HttpError::StartLine)
        );
        assert_eq!(
            HttpRequestHead::parse(b"GET /\x7f HTTP/1.1\r\n\r\n"),
            Err(HttpError::StartLine)
        );
        assert!(matches!(
            HttpRequestHead::parse(b"GET / HTTP/1.1\r\nbad\r\n\r\n"),
            Err(HttpError::Header(_))
        ));
    }

    #[test]
    fn response_parse_and_facts() {
        let r = HttpResponseHead::parse(
            b"HTTP/1.1 200 OK fine\r\nContent-Length: 10, 10\r\nTransfer-Encoding: gzip, chunked\r\nContent-Encoding: identity, GZIP\r\n\r\n",
        )
        .unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.reason, "OK fine");
        assert_eq!(r.content_length(), Ok(Some(10)));
        assert!(is_chunked(&r.headers));
        assert_eq!(content_codings(&r.headers), vec!["gzip".to_owned()]);
        assert_eq!(HttpResponseHead::parse(&r.to_bytes()).unwrap(), r);
        let mut n = HttpResponseHead::new(403, "Forbidden");
        n.headers.push("Content-Length", "0");
        assert!(
            String::from_utf8(n.to_bytes())
                .unwrap()
                .starts_with("HTTP/1.1 403 Forbidden\r\n")
        );
        assert!(!is_chunked(&n.headers));
    }

    #[test]
    fn response_errors_and_content_length() {
        assert_eq!(
            HttpResponseHead::parse(b"HTTP/1.1 20 OK\r\n\r\n"),
            Err(HttpError::StartLine)
        );
        assert_eq!(
            HttpResponseHead::parse(b"HTTP/1.1 600 X\r\n\r\n"),
            Err(HttpError::StartLine)
        );
        assert_eq!(
            HttpResponseHead::parse(b"ICAP/1.0 200 X\r\n\r\n"),
            Err(HttpError::StartLine)
        );
        let bad = |v: &str| {
            let h = Headers::parse_lines([format!("Content-Length: {v}").as_str()]).unwrap();
            content_length(&h)
        };
        assert_eq!(bad("1, 2"), Err(HttpError::ContentLength));
        assert_eq!(bad("-1"), Err(HttpError::ContentLength));
        assert_eq!(bad(""), Err(HttpError::ContentLength));
        assert_eq!(bad("99999999999999999999"), Err(HttpError::ContentLength));
        assert_eq!(bad("18446744073709551616"), Err(HttpError::ContentLength));
        assert_eq!(content_length(&Headers::new()), Ok(None));
    }
}
