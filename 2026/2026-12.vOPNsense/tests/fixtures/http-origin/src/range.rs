//! Requirements: CACHE-001, CACHE-004, QUAL-003
//!
//! HTTP byte-range evaluation (RFC 9110 section 14) for fixture objects:
//! single ranges, multiple ranges (`multipart/byteranges`) and unsatisfiable
//! ranges. Syntactically invalid `Range` headers are ignored, as RFC 9110
//! permits, and the full representation is served.

/// Maximum number of ranges honored in one request; longer lists are ignored.
pub const MAX_RANGES: usize = 64;

/// An inclusive byte range `[start, end]` within a representation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ByteRange {
    /// First byte offset.
    pub start: u64,
    /// Last byte offset (inclusive).
    pub end: u64,
}

impl ByteRange {
    /// Number of bytes in the range.
    pub fn len(&self) -> u64 {
        self.end - self.start + 1
    }

    /// Always false: a satisfiable range holds at least one byte.
    pub fn is_empty(&self) -> bool {
        false
    }

    /// `Content-Range` header value for this range.
    pub fn content_range(&self, size: u64) -> String {
        format!("bytes {}-{}/{}", self.start, self.end, size)
    }
}

/// Result of evaluating a `Range` header against a representation size.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RangeOutcome {
    /// Serve the full representation (no header, invalid header or ignored).
    Full,
    /// Serve the listed satisfiable ranges (206).
    Partial(Vec<ByteRange>),
    /// No range was satisfiable (416).
    Unsatisfiable,
}

enum Spec {
    Bounded(u64, Option<u64>),
    Suffix(u64),
}

fn parse_spec(spec: &str) -> Option<Spec> {
    let (first, last) = spec.split_once('-')?;
    let first = first.trim();
    let last = last.trim();
    let num = |s: &str| -> Option<u64> {
        if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
            None
        } else {
            s.parse().ok()
        }
    };
    if first.is_empty() {
        return num(last).map(Spec::Suffix);
    }
    let start = num(first)?;
    if last.is_empty() {
        return Some(Spec::Bounded(start, None));
    }
    let end = num(last)?;
    (start <= end).then_some(Spec::Bounded(start, Some(end)))
}

/// Evaluates an optional `Range` header value for a representation of `size`
/// bytes.
pub fn evaluate(header: Option<&str>, size: u64) -> RangeOutcome {
    let Some(header) = header else {
        return RangeOutcome::Full;
    };
    let header = header.trim();
    let Some((unit, list)) = header.split_once('=') else {
        return RangeOutcome::Full;
    };
    if !unit.trim().eq_ignore_ascii_case("bytes") {
        return RangeOutcome::Full;
    }
    let mut specs = Vec::new();
    for part in list.split(',') {
        let part = part.trim();
        if part.is_empty() {
            continue;
        }
        match parse_spec(part) {
            Some(spec) => specs.push(spec),
            None => return RangeOutcome::Full,
        }
    }
    if specs.is_empty() || specs.len() > MAX_RANGES {
        return RangeOutcome::Full;
    }
    let ranges: Vec<ByteRange> = specs
        .into_iter()
        .filter_map(|spec| match spec {
            Spec::Bounded(start, end) if start < size => Some(ByteRange {
                start,
                end: end.map_or(size - 1, |e| e.min(size - 1)),
            }),
            Spec::Suffix(n) if n > 0 && size > 0 => Some(ByteRange {
                start: size - n.min(size),
                end: size - 1,
            }),
            _ => None,
        })
        .collect();
    if ranges.is_empty() {
        RangeOutcome::Unsatisfiable
    } else {
        RangeOutcome::Partial(ranges)
    }
}

/// One part of a `multipart/byteranges` body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartPart {
    /// Delimiter and part headers preceding the range bytes.
    pub header: String,
    /// The range carried by this part.
    pub range: ByteRange,
}

/// Layout of a complete `multipart/byteranges` body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MultipartLayout {
    /// Parts in order.
    pub parts: Vec<MultipartPart>,
    /// Closing delimiter.
    pub trailer: String,
    /// Exact body length in bytes.
    pub total_len: u64,
}

/// Builds the body layout for a multi-range response.
pub fn multipart_layout(
    ranges: &[ByteRange],
    size: u64,
    boundary: &str,
    content_type: &str,
) -> MultipartLayout {
    let mut total = 0u64;
    let parts = ranges
        .iter()
        .map(|range| {
            let header = format!(
                "\r\n--{boundary}\r\nContent-Type: {content_type}\r\nContent-Range: {}\r\n\r\n",
                range.content_range(size)
            );
            total += header.len() as u64 + range.len();
            MultipartPart {
                header,
                range: *range,
            }
        })
        .collect();
    let trailer = format!("\r\n--{boundary}--\r\n");
    total += trailer.len() as u64;
    MultipartLayout {
        parts,
        trailer,
        total_len: total,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn r(start: u64, end: u64) -> ByteRange {
        ByteRange { start, end }
    }

    #[test]
    fn no_header_or_foreign_unit_is_full() {
        assert_eq!(evaluate(None, 10), RangeOutcome::Full);
        assert_eq!(evaluate(Some("items=0-1"), 10), RangeOutcome::Full);
        assert_eq!(evaluate(Some("bytes"), 10), RangeOutcome::Full);
        assert_eq!(evaluate(Some("bytes="), 10), RangeOutcome::Full);
        assert_eq!(evaluate(Some("bytes= , "), 10), RangeOutcome::Full);
    }

    #[test]
    fn invalid_specs_are_ignored() {
        for bad in [
            "bytes=a-b",
            "bytes=5-2",
            "bytes=-",
            "bytes=1",
            "bytes=+1-2",
            "bytes=0-1,x",
        ] {
            assert_eq!(evaluate(Some(bad), 10), RangeOutcome::Full, "{bad}");
        }
        let many = format!("bytes={}", vec!["0-0"; MAX_RANGES + 1].join(","));
        assert_eq!(evaluate(Some(&many), 10), RangeOutcome::Full);
    }

    #[test]
    fn single_ranges() {
        assert_eq!(
            evaluate(Some("bytes=0-0"), 10),
            RangeOutcome::Partial(vec![r(0, 0)])
        );
        assert_eq!(
            evaluate(Some("BYTES=2-"), 10),
            RangeOutcome::Partial(vec![r(2, 9)])
        );
        assert_eq!(
            evaluate(Some("bytes=5-100"), 10),
            RangeOutcome::Partial(vec![r(5, 9)])
        );
        assert_eq!(
            evaluate(Some("bytes=-3"), 10),
            RangeOutcome::Partial(vec![r(7, 9)])
        );
        assert_eq!(
            evaluate(Some("bytes=-30"), 10),
            RangeOutcome::Partial(vec![r(0, 9)])
        );
        assert_eq!(
            evaluate(Some(" bytes = 1 - 2 "), 10),
            RangeOutcome::Partial(vec![r(1, 2)])
        );
    }

    #[test]
    fn unsatisfiable_ranges() {
        assert_eq!(evaluate(Some("bytes=10-"), 10), RangeOutcome::Unsatisfiable);
        assert_eq!(evaluate(Some("bytes=-0"), 10), RangeOutcome::Unsatisfiable);
        assert_eq!(evaluate(Some("bytes=0-"), 0), RangeOutcome::Unsatisfiable);
        assert_eq!(evaluate(Some("bytes=-5"), 0), RangeOutcome::Unsatisfiable);
    }

    #[test]
    fn multiple_ranges_drop_unsatisfiable_members() {
        assert_eq!(
            evaluate(Some("bytes=0-1, 20-30, -2,"), 10),
            RangeOutcome::Partial(vec![r(0, 1), r(8, 9)])
        );
    }

    #[test]
    fn range_helpers() {
        let range = r(3, 7);
        assert_eq!(range.len(), 5);
        assert!(!range.is_empty());
        assert_eq!(range.content_range(10), "bytes 3-7/10");
    }

    #[test]
    fn multipart_layout_length_is_exact() {
        let ranges = [r(0, 1), r(8, 9)];
        let layout = multipart_layout(&ranges, 10, "B", "application/octet-stream");
        let body_len: u64 = layout
            .parts
            .iter()
            .map(|p| p.header.len() as u64 + p.range.len())
            .sum::<u64>()
            + layout.trailer.len() as u64;
        assert_eq!(layout.total_len, body_len);
        assert!(
            layout.parts[1]
                .header
                .contains("Content-Range: bytes 8-9/10")
        );
        assert_eq!(layout.trailer, "\r\n--B--\r\n");
    }
}
