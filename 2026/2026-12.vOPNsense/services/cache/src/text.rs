//! Requirements: PXY-001, PXY-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d7bfdb-728e-4273-bb8b-02b9ea2b6eb0
//!
//! Small text helpers shared by the Squid log parsers.

use crate::error::ParseError;
use std::io::BufRead;
use vop_domain::units::UtcTimestamp;

/// Parses `secs[.frac]` (Squid `%ts.%03tu` / store.log time) into a
/// millisecond timestamp.
pub(crate) fn parse_epoch(text: &str, kind: &'static str) -> Result<UtcTimestamp, ParseError> {
    let bad = || ParseError::new(kind, format!("bad timestamp {text:?}"));
    let (secs, frac) = text.split_once('.').unwrap_or((text, ""));
    if secs.is_empty()
        || !secs.bytes().all(|b| b.is_ascii_digit())
        || !frac.bytes().all(|b| b.is_ascii_digit())
    {
        return Err(bad());
    }
    let s: i64 = secs.parse().map_err(|_| bad())?;
    let mut ms: i64 = 0;
    for (i, b) in frac.bytes().take(3).enumerate() {
        ms += i64::from(b - b'0') * [100, 10, 1][i];
    }
    s.checked_mul(1000)
        .and_then(|v| v.checked_add(ms))
        .map(UtcTimestamp::from_millis)
        .ok_or_else(bad)
}

/// `-`/`?`/empty → `None`.
pub(crate) fn opt(tok: &str) -> Option<&str> {
    match tok {
        "-" | "?" | "" => None,
        t => Some(t),
    }
}

/// Iterates over the non-blank lines of a reader, yielding `(line_no,
/// line)`. Invalid UTF-8 is decoded lossily (a large dump keeps
/// streaming); a read error is yielded once as an `Err` item and ends the
/// iteration.
pub(crate) fn numbered_lines<R: BufRead>(
    mut reader: R,
) -> impl Iterator<Item = (usize, std::io::Result<String>)> {
    let mut n = 0usize;
    let mut buf = Vec::new();
    let mut failed = false;
    std::iter::from_fn(move || {
        if failed {
            return None;
        }
        loop {
            buf.clear();
            match reader.read_until(b'\n', &mut buf) {
                Ok(0) => return None,
                Ok(_) => {
                    n += 1;
                    let s = String::from_utf8_lossy(&buf);
                    let s = s.trim_end_matches(['\n', '\r']);
                    if s.trim().is_empty() {
                        continue;
                    }
                    return Some((n, Ok(s.to_owned())));
                }
                Err(e) => {
                    n += 1;
                    failed = true;
                    return Some((n, Err(e)));
                }
            }
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn epochs() {
        assert_eq!(
            parse_epoch("1765584000.123", "t").expect("p"),
            UtcTimestamp::from_millis(1_765_584_000_123)
        );
        assert_eq!(
            parse_epoch("1765584000", "t").expect("p"),
            UtcTimestamp::from_millis(1_765_584_000_000)
        );
        assert_eq!(
            parse_epoch("1.5", "t").expect("p"),
            UtcTimestamp::from_millis(1500)
        );
        assert_eq!(
            parse_epoch("1.98765", "t").expect("p"),
            UtcTimestamp::from_millis(1987)
        );
        for bad in ["", ".5", "a.1", "1.x", "-1.0", "99999999999999999999"] {
            assert!(parse_epoch(bad, "t").is_err(), "{bad}");
        }
    }

    #[test]
    fn opts() {
        assert_eq!(opt("-"), None);
        assert_eq!(opt("?"), None);
        assert_eq!(opt(""), None);
        assert_eq!(opt("x"), Some("x"));
    }

    struct Failing(bool);
    impl std::io::Read for Failing {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Err(std::io::Error::other("boom"))
        }
    }
    impl BufRead for Failing {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            if self.0 {
                self.0 = false;
                Err(std::io::Error::other("boom"))
            } else {
                Ok(&[])
            }
        }
        fn consume(&mut self, _: usize) {}
    }

    #[test]
    fn lines() {
        let v: Vec<_> = numbered_lines(&b"a\r\n\n  \nb\xff\nc"[..])
            .map(|(n, l)| (n, l.expect("ok")))
            .collect();
        assert_eq!(
            v,
            vec![
                (1, "a".to_owned()),
                (4, "b\u{fffd}".to_owned()),
                (5, "c".to_owned())
            ]
        );
        let v: Vec<_> = numbered_lines(Failing(true)).collect();
        assert_eq!(v.len(), 1);
        assert!(v[0].1.is_err());
    }
}
