//! Requirements: SEC-003, AV-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b57eb9-1fc2-498f-9bec-b40d43f5e4a7
//!
//! Header blocks shared by ICAP (RFC 3507) and the encapsulated HTTP/1.1
//! messages: an ordered, case-insensitive multimap that preserves the
//! original spelling and order so echoed messages stay byte-faithful.

use std::fmt;

/// Error raised while parsing a header block.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HeaderError {
    /// A header line has no colon.
    #[error("header line without colon")]
    MissingColon,
    /// The header name is empty or contains non-token characters.
    #[error("invalid header name")]
    InvalidName,
    /// Obsolete line folding (RFC 9112 5.2) is rejected.
    #[error("obsolete header line folding")]
    ObsFold,
    /// Control characters in a header value.
    #[error("invalid header value")]
    InvalidValue,
    /// Too many header lines.
    #[error("too many header lines")]
    TooMany,
}

/// Maximum number of header lines accepted in one block.
pub const MAX_HEADER_LINES: usize = 256;

/// Ordered header list with case-insensitive lookup.
#[derive(Clone, Default, PartialEq, Eq)]
pub struct Headers(Vec<(String, String)>);

impl fmt::Debug for Headers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Values may carry cookies or credentials: print names only.
        f.debug_list()
            .entries(self.0.iter().map(|(n, _)| n))
            .finish()
    }
}

/// True for an RFC 9110 `token` character.
pub fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

impl Headers {
    /// Empty header list.
    pub fn new() -> Self {
        Headers(Vec::new())
    }

    /// Parses header lines (each without the line terminator).
    pub fn parse_lines<'a, I: IntoIterator<Item = &'a str>>(lines: I) -> Result<Self, HeaderError> {
        let mut out = Vec::new();
        for line in lines {
            if line.starts_with(' ') || line.starts_with('\t') {
                return Err(HeaderError::ObsFold);
            }
            let (name, value) = line.split_once(':').ok_or(HeaderError::MissingColon)?;
            if name.is_empty() || !name.bytes().all(is_tchar) {
                return Err(HeaderError::InvalidName);
            }
            let value = value.trim_matches(|c| c == ' ' || c == '\t');
            if value.bytes().any(|b| (b < 0x20 && b != b'\t') || b == 0x7f) {
                return Err(HeaderError::InvalidValue);
            }
            if out.len() >= MAX_HEADER_LINES {
                return Err(HeaderError::TooMany);
            }
            out.push((name.to_owned(), value.to_owned()));
        }
        Ok(Headers(out))
    }

    /// First value of `name`.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// Every value of `name`, in order.
    pub fn get_all<'a>(&'a self, name: &'a str) -> impl Iterator<Item = &'a str> + 'a {
        self.0
            .iter()
            .filter(move |(n, _)| n.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }

    /// True if `name` is present.
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }

    /// True if any comma-separated element of any `name` value equals
    /// `token` (case-insensitive), e.g. `Connection: close`.
    pub fn has_token(&self, name: &str, token: &str) -> bool {
        self.get_all(name).flat_map(|v| v.split(',')).any(|t| {
            t.trim()
                .split(';')
                .next()
                .unwrap_or("")
                .trim()
                .eq_ignore_ascii_case(token)
        })
    }

    /// Appends a header.
    pub fn push(&mut self, name: impl Into<String>, value: impl Into<String>) {
        self.0.push((name.into(), value.into()));
    }

    /// Replaces every `name` header by one with `value`.
    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        self.remove(name);
        self.0.push((name.to_owned(), value.into()));
    }

    /// Removes every `name` header; returns how many were removed.
    pub fn remove(&mut self, name: &str) -> usize {
        let before = self.0.len();
        self.0.retain(|(n, _)| !n.eq_ignore_ascii_case(name));
        before - self.0.len()
    }

    /// Iterates `(name, value)` pairs in order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    /// Number of header lines.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// True if empty.
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Serializes as `Name: value\r\n` lines (no terminating empty line).
    pub fn write_to(&self, out: &mut Vec<u8>) {
        for (n, v) in &self.0 {
            out.extend_from_slice(n.as_bytes());
            out.extend_from_slice(b": ");
            out.extend_from_slice(v.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
    }
}

/// Splits a header block into lines, accepting CRLF or bare LF terminators.
/// The block must not include the terminating empty line.
pub fn split_lines(block: &str) -> impl Iterator<Item = &str> {
    block
        .split('\n')
        .map(|l| l.strip_suffix('\r').unwrap_or(l))
        .filter(|l| !l.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_lookup_and_mutation() {
        let mut h = Headers::parse_lines([
            "Host: a",
            "X-A:  1 ",
            "x-a: 2",
            "Connection: keep-alive, Close",
        ])
        .unwrap();
        assert_eq!(h.get("HOST"), Some("a"));
        assert_eq!(h.get_all("X-A").collect::<Vec<_>>(), vec!["1", "2"]);
        assert!(h.has_token("connection", "close"));
        assert!(!h.has_token("connection", "upgrade"));
        assert!(h.contains("x-a"));
        h.set("x-a", "3");
        assert_eq!(h.get_all("X-A").collect::<Vec<_>>(), vec!["3"]);
        assert_eq!(h.remove("nope"), 0);
        h.push("New", "v");
        assert_eq!(h.len(), 4);
        assert!(!h.is_empty());
        let mut out = Vec::new();
        h.write_to(&mut out);
        assert!(String::from_utf8(out).unwrap().ends_with("New: v\r\n"));
        assert_eq!(
            format!("{h:?}"),
            "[\"Host\", \"Connection\", \"x-a\", \"New\"]"
        );
        assert_eq!(h.iter().count(), 4);
        assert!(Headers::new().is_empty());
    }

    #[test]
    fn rejects_malformed_lines() {
        assert_eq!(
            Headers::parse_lines(["nocolon"]),
            Err(HeaderError::MissingColon)
        );
        assert_eq!(Headers::parse_lines([": v"]), Err(HeaderError::InvalidName));
        assert_eq!(
            Headers::parse_lines(["Bad Name: v"]),
            Err(HeaderError::InvalidName)
        );
        assert_eq!(
            Headers::parse_lines(["A: b", " folded"]),
            Err(HeaderError::ObsFold)
        );
        assert_eq!(
            Headers::parse_lines(["A: b\u{1}"]),
            Err(HeaderError::InvalidValue)
        );
        let many: Vec<String> = (0..=MAX_HEADER_LINES).map(|i| format!("H{i}: v")).collect();
        assert_eq!(
            Headers::parse_lines(many.iter().map(String::as_str)),
            Err(HeaderError::TooMany)
        );
    }

    #[test]
    fn split_lines_handles_crlf_and_lf() {
        let v: Vec<_> = split_lines("A: 1\r\nB: 2\nC: 3\r\n").collect();
        assert_eq!(v, vec!["A: 1", "B: 2", "C: 3"]);
    }
}
