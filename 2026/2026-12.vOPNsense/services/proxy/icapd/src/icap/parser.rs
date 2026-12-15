//! Requirements: SEC-003, AV-003, AV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42dc9f44-6926-473e-b981-e971ee40edf4
//!
//! RFC 3507 request heads and the `Encapsulated` header: pure parsers with
//! strict validation (method, URI, version, offsets ascending, exactly one
//! trailing body part valid for the method). Errors map to ICAP status codes.

use super::headers::{HeaderError, Headers, split_lines};

/// ICAP methods.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Method {
    /// `OPTIONS`.
    Options,
    /// `REQMOD`.
    Reqmod,
    /// `RESPMOD`.
    Respmod,
}

impl Method {
    /// Wire token.
    pub fn as_str(self) -> &'static str {
        match self {
            Method::Options => "OPTIONS",
            Method::Reqmod => "REQMOD",
            Method::Respmod => "RESPMOD",
        }
    }
}

/// Errors parsing an ICAP request; each maps to a response status.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IcapParseError {
    /// Head is not text or the request line is malformed.
    #[error("malformed ICAP request line")]
    RequestLine,
    /// Unknown method.
    #[error("method not implemented: {0}")]
    UnknownMethod(String),
    /// Version other than `ICAP/1.0`.
    #[error("ICAP version not supported")]
    Version,
    /// Bad URI.
    #[error("invalid ICAP URI")]
    Uri,
    /// Header error.
    #[error("invalid ICAP header: {0}")]
    Header(#[from] HeaderError),
    /// Missing or invalid `Encapsulated` header.
    #[error("invalid Encapsulated header: {0}")]
    Encapsulated(&'static str),
    /// Invalid `Preview` value.
    #[error("invalid Preview header")]
    Preview,
}

impl IcapParseError {
    /// ICAP status code to answer with.
    pub fn status(&self) -> u16 {
        match self {
            IcapParseError::UnknownMethod(_) => 501,
            IcapParseError::Version => 505,
            _ => 400,
        }
    }
}

/// A parsed ICAP request head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcapRequestHead {
    /// Method.
    pub method: Method,
    /// Full ICAP URI.
    pub uri: String,
    /// Service name (first path segment, e.g. `req`).
    pub service: String,
    /// Query string of the URI, if any.
    pub query: Option<String>,
    /// Headers.
    pub headers: Headers,
}

impl IcapRequestHead {
    /// Parses a request head (with or without the terminating empty line).
    pub fn parse(bytes: &[u8]) -> Result<Self, IcapParseError> {
        let text = std::str::from_utf8(bytes).map_err(|_| IcapParseError::RequestLine)?;
        let mut lines = split_lines(text);
        let start = lines.next().ok_or(IcapParseError::RequestLine)?;
        let mut parts = start.split(' ');
        let (Some(m), Some(uri), Some(version), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(IcapParseError::RequestLine);
        };
        let method = match m {
            "OPTIONS" => Method::Options,
            "REQMOD" => Method::Reqmod,
            "RESPMOD" => Method::Respmod,
            other if !other.is_empty() && other.bytes().all(super::headers::is_tchar) => {
                return Err(IcapParseError::UnknownMethod(
                    other.chars().take(32).collect(),
                ));
            }
            _ => return Err(IcapParseError::RequestLine),
        };
        if !version.starts_with("ICAP/") {
            return Err(IcapParseError::RequestLine);
        }
        if version != "ICAP/1.0" {
            return Err(IcapParseError::Version);
        }
        let (service, query) = parse_icap_uri(uri)?;
        let headers = Headers::parse_lines(lines)?;
        Ok(IcapRequestHead {
            method,
            uri: uri.to_owned(),
            service,
            query,
            headers,
        })
    }

    /// `Preview` size, if offered.
    pub fn preview(&self) -> Result<Option<usize>, IcapParseError> {
        match self.headers.get("Preview") {
            None => Ok(None),
            Some(v) => {
                let v = v.trim();
                if v.is_empty() || v.len() > 9 || !v.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(IcapParseError::Preview);
                }
                v.parse().map(Some).map_err(|_| IcapParseError::Preview)
            }
        }
    }

    /// True if the client allows `204 No Content` outside preview.
    pub fn allows_204(&self) -> bool {
        self.headers.has_token("Allow", "204")
    }

    /// True if the client asked to close the connection.
    pub fn wants_close(&self) -> bool {
        self.headers.has_token("Connection", "close")
    }
}

/// Splits `icap://host[:port]/service[?query]` into service and query.
fn parse_icap_uri(uri: &str) -> Result<(String, Option<String>), IcapParseError> {
    let rest = uri
        .strip_prefix("icap://")
        .or_else(|| uri.strip_prefix("ICAP://"))
        .ok_or(IcapParseError::Uri)?;
    if uri.bytes().any(|b| b <= 0x20 || b == 0x7f) || uri.len() > 2048 {
        return Err(IcapParseError::Uri);
    }
    let (authority, path) = match rest.find('/') {
        Some(i) => rest.split_at(i),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(IcapParseError::Uri);
    }
    let (path, query) = match path.split_once('?') {
        Some((p, q)) => (p, Some(q.to_owned())),
        None => (path, None),
    };
    let service = path
        .trim_start_matches('/')
        .split('/')
        .next()
        .unwrap_or("")
        .to_owned();
    Ok((service, query))
}

/// One section named in the `Encapsulated` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EncapPart {
    /// `req-hdr`.
    ReqHdr,
    /// `res-hdr`.
    ResHdr,
    /// `req-body`.
    ReqBody,
    /// `res-body`.
    ResBody,
    /// `null-body`.
    NullBody,
    /// `opt-body`.
    OptBody,
}

impl EncapPart {
    fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "req-hdr" => EncapPart::ReqHdr,
            "res-hdr" => EncapPart::ResHdr,
            "req-body" => EncapPart::ReqBody,
            "res-body" => EncapPart::ResBody,
            "null-body" => EncapPart::NullBody,
            "opt-body" => EncapPart::OptBody,
            _ => return None,
        })
    }

    /// Wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            EncapPart::ReqHdr => "req-hdr",
            EncapPart::ResHdr => "res-hdr",
            EncapPart::ReqBody => "req-body",
            EncapPart::ResBody => "res-body",
            EncapPart::NullBody => "null-body",
            EncapPart::OptBody => "opt-body",
        }
    }

    fn is_body(self) -> bool {
        matches!(
            self,
            EncapPart::ReqBody | EncapPart::ResBody | EncapPart::NullBody | EncapPart::OptBody
        )
    }
}

/// A validated `Encapsulated` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Encapsulated {
    /// Sections and their offsets, ascending.
    pub parts: Vec<(EncapPart, usize)>,
}

impl Encapsulated {
    /// Parses and validates the header value (structure only).
    pub fn parse(value: &str) -> Result<Self, IcapParseError> {
        let mut parts = Vec::new();
        for item in value.split(',') {
            let item = item.trim();
            let (name, off) = item
                .split_once('=')
                .ok_or(IcapParseError::Encapsulated("missing '='"))?;
            let part = EncapPart::parse(name.trim())
                .ok_or(IcapParseError::Encapsulated("unknown section"))?;
            let off = off.trim();
            if off.is_empty() || off.len() > 9 || !off.bytes().all(|b| b.is_ascii_digit()) {
                return Err(IcapParseError::Encapsulated("bad offset"));
            }
            let off: usize = off
                .parse()
                .map_err(|_| IcapParseError::Encapsulated("bad offset"))?;
            parts.push((part, off));
        }
        if parts.is_empty() || parts.len() > 3 {
            return Err(IcapParseError::Encapsulated("section count"));
        }
        if parts[0].1 != 0 {
            return Err(IcapParseError::Encapsulated("first offset not zero"));
        }
        for w in parts.windows(2) {
            if w[1].1 <= w[0].1 {
                return Err(IcapParseError::Encapsulated("offsets not ascending"));
            }
        }
        let bodies = parts.iter().filter(|(p, _)| p.is_body()).count();
        if bodies != 1 || !parts.last().is_some_and(|(p, _)| p.is_body()) {
            return Err(IcapParseError::Encapsulated(
                "exactly one trailing body section required",
            ));
        }
        let mut seen = std::collections::HashSet::new();
        if !parts.iter().all(|(p, _)| seen.insert(*p)) {
            return Err(IcapParseError::Encapsulated("duplicate section"));
        }
        Ok(Encapsulated { parts })
    }

    /// The `null-body` value used by bodiless messages.
    pub fn null() -> Self {
        Encapsulated {
            parts: vec![(EncapPart::NullBody, 0)],
        }
    }

    /// Validates the sections allowed for `method` (RFC 3507 4.4.1).
    pub fn validate_for(&self, method: Method) -> Result<(), IcapParseError> {
        let ok = self.parts.iter().all(|(p, _)| match method {
            Method::Reqmod => matches!(
                p,
                EncapPart::ReqHdr | EncapPart::ReqBody | EncapPart::NullBody
            ),
            Method::Respmod => matches!(
                p,
                EncapPart::ReqHdr | EncapPart::ResHdr | EncapPart::ResBody | EncapPart::NullBody
            ),
            Method::Options => matches!(p, EncapPart::NullBody | EncapPart::OptBody),
        });
        if !ok {
            return Err(IcapParseError::Encapsulated("section not valid for method"));
        }
        if method == Method::Reqmod && !self.has(EncapPart::ReqHdr) {
            return Err(IcapParseError::Encapsulated("REQMOD without req-hdr"));
        }
        if method == Method::Respmod && !self.has(EncapPart::ResHdr) && self.has(EncapPart::ResBody)
        {
            return Err(IcapParseError::Encapsulated("res-body without res-hdr"));
        }
        Ok(())
    }

    /// True if `part` is present.
    pub fn has(&self, part: EncapPart) -> bool {
        self.parts.iter().any(|(p, _)| *p == part)
    }

    /// Total length of the header sections (offset of the body section).
    pub fn headers_len(&self) -> usize {
        self.parts.last().map_or(0, |(_, o)| *o)
    }

    /// Byte range of a header section within the header bytes.
    pub fn range(&self, part: EncapPart) -> Option<std::ops::Range<usize>> {
        let idx = self.parts.iter().position(|(p, _)| *p == part)?;
        let start = self.parts[idx].1;
        let end = self.parts.get(idx + 1).map_or(start, |(_, o)| *o);
        Some(start..end)
    }

    /// True if a chunked body follows.
    pub fn has_body(&self) -> bool {
        self.parts.last().is_some_and(|(p, _)| {
            matches!(
                p,
                EncapPart::ReqBody | EncapPart::ResBody | EncapPart::OptBody
            )
        })
    }

    /// Serializes as a header value.
    pub fn to_value(&self) -> String {
        self.parts
            .iter()
            .map(|(p, o)| format!("{}={o}", p.as_str()))
            .collect::<Vec<_>>()
            .join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn parses_request_heads() {
        let h = IcapRequestHead::parse(
            b"RESPMOD icap://127.0.0.1:1345/resp?x=1 ICAP/1.0\r\nHost: 127.0.0.1\r\nAllow: 204\r\nPreview: 0\r\nConnection: close\r\nEncapsulated: req-hdr=0, res-hdr=10, res-body=20\r\n\r\n",
        )
        .unwrap();
        assert_eq!(h.method, Method::Respmod);
        assert_eq!(h.service, "resp");
        assert_eq!(h.query.as_deref(), Some("x=1"));
        assert_eq!(h.preview(), Ok(Some(0)));
        assert!(h.allows_204());
        assert!(h.wants_close());
        let o = IcapRequestHead::parse(b"OPTIONS icap://h ICAP/1.0\r\n\r\n").unwrap();
        assert_eq!(o.service, "");
        assert_eq!(o.preview(), Ok(None));
        assert!(!o.allows_204());
        assert_eq!(Method::Options.as_str(), "OPTIONS");
        assert_eq!(Method::Reqmod.as_str(), "REQMOD");
        assert_eq!(Method::Respmod.as_str(), "RESPMOD");
    }

    #[test]
    fn request_head_errors_map_to_status() {
        let e = |b: &[u8]| IcapRequestHead::parse(b).unwrap_err();
        assert_eq!(e(b"GET icap://h/x ICAP/1.0\r\n\r\n").status(), 501);
        assert_eq!(e(b"REQMOD icap://h/x ICAP/2.0\r\n\r\n").status(), 505);
        assert_eq!(e(b"REQMOD icap://h/x HTTP/1.1\r\n\r\n").status(), 400);
        assert_eq!(
            e(b"REQMOD http://h/x ICAP/1.0\r\n\r\n"),
            IcapParseError::Uri
        );
        assert_eq!(e(b"REQMOD icap:///x ICAP/1.0\r\n\r\n"), IcapParseError::Uri);
        assert_eq!(
            e(b"REQMOD icap://h/x\x7f ICAP/1.0\r\n\r\n"),
            IcapParseError::Uri
        );
        assert_eq!(
            e(b"REQMOD icap://h/x ICAP/1.0 extra\r\n\r\n"),
            IcapParseError::RequestLine
        );
        assert_eq!(e(b"\xff\xfe"), IcapParseError::RequestLine);
        assert_eq!(e(b""), IcapParseError::RequestLine);
        assert_eq!(
            e(b"(( icap://h/x ICAP/1.0\r\n\r\n"),
            IcapParseError::RequestLine
        );
        assert!(matches!(
            e(b"REQMOD icap://h/x ICAP/1.0\r\nbad\r\n\r\n"),
            IcapParseError::Header(_)
        ));
        let p =
            IcapRequestHead::parse(b"REQMOD icap://h/x ICAP/1.0\r\nPreview: x\r\n\r\n").unwrap();
        assert_eq!(p.preview(), Err(IcapParseError::Preview));
        let p =
            IcapRequestHead::parse(b"REQMOD icap://h/x ICAP/1.0\r\nPreview: 9999999999\r\n\r\n")
                .unwrap();
        assert_eq!(p.preview(), Err(IcapParseError::Preview));
    }

    #[test]
    fn encapsulated_parsing_and_validation() {
        let e = Encapsulated::parse("req-hdr=0, res-hdr=137, res-body=296").unwrap();
        assert_eq!(e.headers_len(), 296);
        assert_eq!(e.range(EncapPart::ReqHdr), Some(0..137));
        assert_eq!(e.range(EncapPart::ResHdr), Some(137..296));
        assert_eq!(e.range(EncapPart::ReqBody), None);
        assert!(e.has_body());
        assert!(e.validate_for(Method::Respmod).is_ok());
        assert!(e.validate_for(Method::Reqmod).is_err());
        assert_eq!(e.to_value(), "req-hdr=0, res-hdr=137, res-body=296");

        let n = Encapsulated::parse("req-hdr=0, null-body=50").unwrap();
        assert!(!n.has_body());
        assert!(n.validate_for(Method::Reqmod).is_ok());
        assert!(n.validate_for(Method::Respmod).is_ok());
        assert_eq!(Encapsulated::null().to_value(), "null-body=0");
        assert!(Encapsulated::null().validate_for(Method::Options).is_ok());
        assert!(Encapsulated::null().validate_for(Method::Reqmod).is_err());
        assert!(
            Encapsulated::parse("res-body=0")
                .unwrap()
                .validate_for(Method::Respmod)
                .is_err()
        );
        assert!(Encapsulated::parse("opt-body=0").unwrap().has_body());

        for bad in [
            "",
            "req-hdr",
            "foo=0",
            "req-hdr=1, null-body=5",
            "req-hdr=0, res-hdr=0, null-body=5",
            "req-hdr=0",
            "req-body=0, null-body=4",
            "req-hdr=0, req-hdr=5, null-body=9",
            "req-hdr=x",
            "req-hdr=0, res-hdr=1, req-body=2, null-body=3",
            "null-body=0, req-hdr=4",
        ] {
            assert!(Encapsulated::parse(bad).is_err(), "{bad}");
        }
    }

    proptest! {
        #[test]
        fn icap_head_parser_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..512)) {
            let _ = IcapRequestHead::parse(&bytes);
        }

        #[test]
        fn encapsulated_parser_never_panics(s in "[a-z=, 0-9-]{0,80}") {
            if let Ok(e) = Encapsulated::parse(&s) {
                // Valid values round-trip.
                prop_assert_eq!(Encapsulated::parse(&e.to_value()).unwrap(), e.clone());
                let _ = e.validate_for(Method::Respmod);
            }
        }

        #[test]
        fn encapsulated_round_trip(a in 1usize..10_000, b in 1usize..10_000) {
            let v = format!("req-hdr=0, res-hdr={a}, res-body={}", a + b);
            let e = Encapsulated::parse(&v).unwrap();
            prop_assert_eq!(e.to_value(), v);
            prop_assert_eq!(e.headers_len(), a + b);
        }
    }
}
