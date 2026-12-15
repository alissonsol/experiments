//! Requirements: PXY-001, CACHE-006, CACHE-007
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42376b35-c332-4ccf-8fb0-407a570693cb
//!
//! Parser for Squid `store.log` lines (Squid 6/7 `storeLog()` format):
//!
//! ```text
//! time action dir_num file_num md5_key status date lastmod expires mime expected/real method url
//! 1765584000.123 SWAPOUT 00 0000001A 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C  200 1765583999 1700000000        -1 application/octet-stream 1048576/1048576 GET https://ex.com/a.iso
//! ```
//!
//! Entries without a memory object (e.g. a `RELEASE` of an on-disk entry)
//! carry `?` placeholders. A file number `FFFFFFFF` (dir `-1`) means the
//! entry has no swap file.

use crate::error::ParseError;
use crate::text::{numbered_lines, opt, parse_epoch};
use serde::{Deserialize, Serialize};
use std::io::BufRead;
use vop_domain::units::UtcTimestamp;

const KIND: &str = "store.log";

/// Store log action tag.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum StoreAction {
    /// Entry created (rarely logged).
    Create,
    /// Object read from disk (a disk hit).
    Swapin,
    /// Object completely written to disk: resident.
    Swapout,
    /// Object removed from the store.
    Release,
    /// Swap-out failed.
    SoFail,
}

impl StoreAction {
    fn parse(t: &str) -> Option<Self> {
        Some(match t {
            "CREATE" => StoreAction::Create,
            "SWAPIN" => StoreAction::Swapin,
            "SWAPOUT" => StoreAction::Swapout,
            "RELEASE" => StoreAction::Release,
            "SO_FAIL" => StoreAction::SoFail,
            _ => return None,
        })
    }
}

/// One parsed `store.log` record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoreLogEntry {
    /// Event time.
    pub ts: UtcTimestamp,
    /// Action.
    pub action: StoreAction,
    /// Cache directory index (`-1` = none).
    pub dir: i32,
    /// Swap file number (`None` for `FFFFFFFF`).
    pub file: Option<u32>,
    /// Squid MD5 store key (uppercase hex).
    pub md5: String,
    /// HTTP status.
    pub status: Option<u16>,
    /// `Date` (epoch seconds).
    pub date: Option<i64>,
    /// `Last-Modified` (epoch seconds).
    pub last_modified: Option<i64>,
    /// `Expires` (epoch seconds).
    pub expires: Option<i64>,
    /// Content type.
    pub mime: Option<String>,
    /// Expected length (Content-Length).
    pub expected_len: Option<u64>,
    /// Real stored body length.
    pub real_len: Option<u64>,
    /// Request method.
    pub method: Option<String>,
    /// URL (store key URL, full).
    pub url: Option<String>,
}

impl StoreLogEntry {
    /// True if the record refers to an on-disk swap file.
    pub fn has_swap_file(&self) -> bool {
        self.dir >= 0 && self.file.is_some()
    }
}

fn epoch_secs(t: &str) -> Option<i64> {
    opt(t)
        .and_then(|v| v.parse::<i64>().ok())
        .filter(|v| *v >= 0)
}

fn len(t: &str) -> Option<u64> {
    opt(t)
        .and_then(|v| v.parse::<i64>().ok())
        .and_then(|v| u64::try_from(v).ok())
}

/// Parses one line.
pub fn parse_line(line: &str) -> Result<StoreLogEntry, ParseError> {
    let toks: Vec<&str> = line.split_whitespace().collect();
    if toks.len() < 13 {
        return Err(ParseError::new(
            KIND,
            format!("expected at least 13 fields, got {}", toks.len()),
        ));
    }
    let ts = parse_epoch(toks[0], KIND)?;
    let action = StoreAction::parse(toks[1])
        .ok_or_else(|| ParseError::new(KIND, format!("unknown action {:?}", toks[1])))?;
    let dir: i32 = toks[2]
        .parse()
        .map_err(|_| ParseError::new(KIND, format!("bad dir number {:?}", toks[2])))?;
    let filen = u32::from_str_radix(toks[3], 16)
        .map_err(|_| ParseError::new(KIND, format!("bad file number {:?}", toks[3])))?;
    let md5 = toks[4];
    if !crate::store_key::is_md5_key(md5) {
        return Err(ParseError::new(KIND, format!("bad store key {md5:?}")));
    }
    let status = opt(toks[5]).and_then(|s| s.parse::<u16>().ok());
    let (expected_len, real_len) = match toks[10].split_once('/') {
        Some((e, r)) => (len(e), len(r)),
        None => return Err(ParseError::new(KIND, format!("bad sizes {:?}", toks[10]))),
    };
    let url = toks[12..].join(" ");
    Ok(StoreLogEntry {
        ts,
        action,
        dir,
        file: (filen != u32::MAX).then_some(filen),
        md5: md5.to_ascii_uppercase(),
        status,
        date: epoch_secs(toks[6]),
        last_modified: epoch_secs(toks[7]),
        expires: epoch_secs(toks[8]),
        mime: opt(toks[9])
            .filter(|m| *m != "?/?" && *m != "unknown")
            .map(str::to_owned),
        expected_len,
        real_len,
        method: opt(toks[11]).map(str::to_owned),
        url: opt(&url).map(str::to_owned),
    })
}

/// Streams a `store.log`, yielding `(line_no, result)`; malformed lines are
/// reported and skipped; a read error is a fatal item that ends the stream.
pub fn parse_stream<R: BufRead>(
    reader: R,
) -> impl Iterator<Item = (usize, Result<StoreLogEntry, ParseError>)> {
    numbered_lines(reader).map(|(n, l)| {
        (
            n,
            l.map_err(|e| ParseError::fatal(KIND, e.to_string()))
                .and_then(|l| parse_line(&l)),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SWAPOUT: &str = "1765584000.123 SWAPOUT 00 0000001A 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C  200 1765583999 1700000000        -1 application/octet-stream 1048576/1048576 GET https://ex.com/a.iso";

    #[test]
    fn swapout() {
        let e = parse_line(SWAPOUT).expect("parse");
        assert_eq!(e.action, StoreAction::Swapout);
        assert_eq!(e.ts, UtcTimestamp::from_millis(1_765_584_000_123));
        assert_eq!((e.dir, e.file), (0, Some(0x1a)));
        assert!(e.has_swap_file());
        assert_eq!(e.md5, "4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C");
        assert_eq!(e.status, Some(200));
        assert_eq!(e.date, Some(1_765_583_999));
        assert_eq!(e.last_modified, Some(1_700_000_000));
        assert_eq!(e.expires, None);
        assert_eq!(e.mime.as_deref(), Some("application/octet-stream"));
        assert_eq!(
            (e.expected_len, e.real_len),
            (Some(1_048_576), Some(1_048_576))
        );
        assert_eq!(e.method.as_deref(), Some("GET"));
        assert_eq!(e.url.as_deref(), Some("https://ex.com/a.iso"));
    }

    #[test]
    fn release_without_memobject_and_variants() {
        let l = "1765584100.000 RELEASE 00 0000001A 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C   ?         ?         ?         ? ?/? ?/? ? ?";
        let e = parse_line(l).expect("parse");
        assert_eq!(e.action, StoreAction::Release);
        assert_eq!(e.file, Some(0x1a));
        assert_eq!(
            (e.status, e.mime.clone(), e.method.clone(), e.url.clone()),
            (None, None, None, None)
        );
        assert_eq!((e.expected_len, e.real_len), (None, None));
        let l = "1765584100.000 RELEASE -1 FFFFFFFF 0123456789abcdef0123456789ABCDEF  200 1765584099        -1        -1 text/html -1/5120 GET http://ex.com/";
        let e = parse_line(l).expect("parse");
        assert!(!e.has_swap_file());
        assert_eq!(e.file, None);
        assert_eq!(e.md5, "0123456789ABCDEF0123456789ABCDEF");
        assert_eq!((e.expected_len, e.real_len), (None, Some(5120)));
        for (tag, a) in [
            ("CREATE", StoreAction::Create),
            ("SWAPIN", StoreAction::Swapin),
            ("SO_FAIL", StoreAction::SoFail),
        ] {
            assert_eq!(
                parse_line(&SWAPOUT.replace("SWAPOUT", tag))
                    .expect("p")
                    .action,
                a
            );
        }
        let e = parse_line(
            &SWAPOUT
                .replace(" unknown", " x")
                .replace("application/octet-stream", "unknown"),
        )
        .expect("p");
        assert_eq!(e.mime, None);
    }

    #[test]
    fn errors() {
        assert!(parse_line("1765584000.123 SWAPOUT 00").is_err());
        assert!(parse_line(&SWAPOUT.replace("SWAPOUT", "BOGUS")).is_err());
        assert!(parse_line(&SWAPOUT.replace(" 00 ", " xx ")).is_err());
        assert!(parse_line(&SWAPOUT.replace("0000001A", "ZZZZ")).is_err());
        assert!(
            parse_line(&SWAPOUT.replace("4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C", "nothex")).is_err()
        );
        assert!(parse_line(&SWAPOUT.replace("1048576/1048576", "1048576")).is_err());
        assert!(parse_line(&SWAPOUT.replace("1765584000.123", "x")).is_err());
    }

    #[test]
    fn stream_skips_bad_lines() {
        let text = format!(
            "{SWAPOUT}\ngarbage\n\n{}\n",
            SWAPOUT.replace("SWAPOUT", "RELEASE")
        );
        let v: Vec<_> = parse_stream(text.as_bytes()).collect();
        assert_eq!(v.len(), 3);
        assert_eq!(v[0].0, 1);
        assert!(v[1].1.is_err());
        assert_eq!(v[2].0, 4);
        assert_eq!(v[2].1.as_ref().expect("ok").action, StoreAction::Release);
    }

    #[test]
    fn url_with_space_is_joined() {
        let e = parse_line(&SWAPOUT.replace("https://ex.com/a.iso", "https://ex.com/a b.iso"))
            .expect("p");
        assert_eq!(e.url.as_deref(), Some("https://ex.com/a b.iso"));
    }
}
