//! Requirements: SEC-003, AV-003, AV-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42af0d77-4cb4-416d-bdf9-ecd8e59e6caf
//!
//! ICAP response heads (RFC 3507 4.3.3): status line, `ISTag`, computed
//! `Encapsulated` header, and the `OPTIONS` response (4.10.2) with
//! `Methods`, `Preview`, `Transfer-Preview`, `Allow: 204`, `ISTag` and
//! `Max-Connections`.

use super::headers::Headers;
use super::parser::{EncapPart, Encapsulated, Method};

/// Reason phrase for an ICAP status code.
pub fn reason(status: u16) -> &'static str {
    match status {
        100 => "Continue",
        200 => "OK",
        204 => "No Content",
        400 => "Bad Request",
        404 => "ICAP Service Not Found",
        405 => "Method Not Allowed For Service",
        408 => "Request Timeout",
        413 => "Request Entity Too Large",
        500 => "Server Error",
        501 => "Method Not Implemented",
        503 => "Service Overloaded",
        505 => "ICAP Version Not Supported",
        _ => "Unknown",
    }
}

/// An ICAP response head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcapResponseHead {
    /// Status code.
    pub status: u16,
    /// Headers (ISTag and Encapsulated are added by [`Self::to_bytes`]).
    pub headers: Headers,
    /// Encapsulated sections.
    pub encapsulated: Encapsulated,
}

impl IcapResponseHead {
    /// New head with a null body.
    pub fn new(status: u16) -> Self {
        IcapResponseHead {
            status,
            headers: Headers::new(),
            encapsulated: Encapsulated::null(),
        }
    }

    /// Sets the encapsulated sections from `(part, length)` pairs: offsets
    /// are the running sum of the preceding lengths.
    pub fn with_sections(mut self, sections: &[(EncapPart, usize)]) -> Self {
        let mut off = 0;
        let mut parts = Vec::with_capacity(sections.len());
        for (p, len) in sections {
            parts.push((*p, off));
            off += len;
        }
        self.encapsulated = Encapsulated { parts };
        self
    }

    /// Serializes the head (including the empty line).
    pub fn to_bytes(&self, istag: &str) -> Vec<u8> {
        let mut out = format!("ICAP/1.0 {} {}\r\n", self.status, reason(self.status)).into_bytes();
        out.extend_from_slice(format!("ISTag: \"{istag}\"\r\n").as_bytes());
        self.headers.write_to(&mut out);
        if self.status != 100 {
            out.extend_from_slice(
                format!("Encapsulated: {}\r\n", self.encapsulated.to_value()).as_bytes(),
            );
        }
        out.extend_from_slice(b"\r\n");
        out
    }
}

/// What a service advertises in its `OPTIONS` response.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceOptions {
    /// Supported method (one per service).
    pub method: Method,
    /// Service description.
    pub service: String,
    /// Preview size offered to the client.
    pub preview: Option<usize>,
    /// `Transfer-Preview: *`.
    pub transfer_preview_all: bool,
    /// `Allow: 204`.
    pub allow_204: bool,
    /// `Options-TTL` in seconds.
    pub ttl_secs: u32,
}

/// Builds the `OPTIONS` response head.
pub fn options_response(opts: &ServiceOptions, max_connections: usize) -> IcapResponseHead {
    let mut r = IcapResponseHead::new(200);
    r.headers.push("Methods", opts.method.as_str());
    r.headers.push("Service", opts.service.clone());
    r.headers
        .push("Max-Connections", max_connections.to_string());
    r.headers.push("Options-TTL", opts.ttl_secs.to_string());
    if opts.allow_204 {
        r.headers.push("Allow", "204");
    }
    if let Some(p) = opts.preview {
        r.headers.push("Preview", p.to_string());
    }
    if opts.transfer_preview_all {
        r.headers.push("Transfer-Preview", "*");
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn heads_and_options() {
        let h = IcapResponseHead::new(204).to_bytes("t1");
        assert_eq!(
            h,
            b"ICAP/1.0 204 No Content\r\nISTag: \"t1\"\r\nEncapsulated: null-body=0\r\n\r\n"
        );
        let c = IcapResponseHead::new(100).to_bytes("t");
        assert_eq!(c, b"ICAP/1.0 100 Continue\r\nISTag: \"t\"\r\n\r\n");
        let s = IcapResponseHead::new(200)
            .with_sections(&[(EncapPart::ResHdr, 40), (EncapPart::ResBody, 0)]);
        assert_eq!(s.encapsulated.to_value(), "res-hdr=0, res-body=40");
        let o = options_response(
            &ServiceOptions {
                method: Method::Respmod,
                service: "vOPNsense icapd".into(),
                preview: Some(0),
                transfer_preview_all: true,
                allow_204: true,
                ttl_secs: 300,
            },
            64,
        );
        let text = String::from_utf8(o.to_bytes("x")).unwrap();
        for needle in [
            "Methods: RESPMOD",
            "Preview: 0",
            "Transfer-Preview: *",
            "Allow: 204",
            "Max-Connections: 64",
            "ISTag: \"x\"",
        ] {
            assert!(text.contains(needle), "{needle}");
        }
        for code in [
            100, 200, 204, 400, 404, 405, 408, 413, 500, 501, 503, 505, 999,
        ] {
            assert!(!reason(code).is_empty());
        }
    }
}
