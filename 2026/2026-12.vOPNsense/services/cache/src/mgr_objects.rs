//! Requirements: PXY-001, CACHE-007
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cd72e5-7d14-46b2-9226-5434210171c8
//!
//! Streaming parser for `squidclient mgr:objects` (Squid 6/7
//! `statStoreEntry()` output). One entry is held in memory at a time, so
//! multi-gigabyte dumps parse in constant memory.
//!
//! [`parse_stream`] parses squidclient output: the first line must be an
//! `HTTP/1.x 200` status line. `squidclient` exits 0 on HTTP error
//! replies, so a `403`/`404` error page (or output without a status line)
//! yields a fatal [`ParseError`] instead of an empty dump — otherwise a
//! full reconciliation would drop every entry. Response headers before
//! the first `KEY` line are skipped; unknown lines are ignored.
//! [`parse_entries`] parses a bare body (no HTTP envelope).
//!
//! ```text
//! KEY 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C
//!     STORE_OK      NOT_IN_MEMORY SWAPOUT_DONE PING_NONE
//!     VALIDATED
//!     LV:1765583999 LU:1765584000 LM:1700000000 EX:-1
//!     0 locks, 0 clients, 2 refs
//!     Swap Dir 0, File 0X00001A
//!     GET https://ex.com/a.iso          (only when a memory object exists)
//!     inmem_lo: 0
//!     inmem_hi: 1048576
//! ```

use crate::error::ParseError;
use crate::text::numbered_lines;
use serde::{Deserialize, Serialize};
use std::io::BufRead;

const KIND: &str = "mgr:objects";

/// Swap-out status of an entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SwapStatus {
    /// Not swapped out.
    None,
    /// Being written.
    Writing,
    /// Completely on disk.
    Done,
    /// Swap-out failed.
    Failed,
    /// Not reported.
    Unknown,
}

/// One entry of the dump.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MgrObject {
    /// MD5 store key (uppercase hex).
    pub md5: String,
    /// `STORE_OK` (complete) rather than `STORE_PENDING`.
    pub store_ok: bool,
    /// Held in memory.
    pub in_memory: bool,
    /// Swap status.
    pub swap_status: SwapStatus,
    /// Entry flags (`VALIDATED`, `RELEASE_REQUEST`, ...).
    pub flags: Vec<String>,
    /// `LV` (reply timestamp, epoch seconds).
    pub timestamp: Option<i64>,
    /// `LU` (last reference).
    pub last_ref: Option<i64>,
    /// `LM` (last modified).
    pub last_modified: Option<i64>,
    /// `EX` (expires).
    pub expires: Option<i64>,
    /// Locks (active transfers hold locks).
    pub locks: u32,
    /// Reference count.
    pub refs: u32,
    /// Swap directory (`-1` = none).
    pub swap_dir: i32,
    /// Swap file number.
    pub swap_file: Option<u32>,
    /// Method (memory object only).
    pub method: Option<String>,
    /// URL (memory object only).
    pub url: Option<String>,
    /// Bytes held in memory (memory object only).
    pub inmem_hi: Option<u64>,
}

impl MgrObject {
    fn new(md5: String) -> Self {
        MgrObject {
            md5,
            store_ok: false,
            in_memory: false,
            swap_status: SwapStatus::Unknown,
            flags: Vec::new(),
            timestamp: None,
            last_ref: None,
            last_modified: None,
            expires: None,
            locks: 0,
            refs: 0,
            swap_dir: -1,
            swap_file: None,
            method: None,
            url: None,
            inmem_hi: None,
        }
    }

    /// Complete, fully swapped out, with a swap file, and not scheduled
    /// for release: verified disk residency.
    pub fn is_disk_resident(&self) -> bool {
        self.store_ok
            && self.swap_status == SwapStatus::Done
            && self.swap_dir >= 0
            && self.swap_file.is_some()
            && !self
                .flags
                .iter()
                .any(|f| f == "RELEASE_REQUEST" || f == "ABORTED" || f == "BAD_LENGTH")
    }

    fn apply_line(&mut self, line: &str) {
        let t = line.trim();
        let first = t.split_whitespace().next().unwrap_or("");
        if first.starts_with("STORE_") {
            for tok in t.split_whitespace() {
                match tok {
                    "STORE_OK" => self.store_ok = true,
                    "STORE_PENDING" => self.store_ok = false,
                    "IN_MEMORY" => self.in_memory = true,
                    "NOT_IN_MEMORY" => self.in_memory = false,
                    "SWAPOUT_NONE" => self.swap_status = SwapStatus::None,
                    "SWAPOUT_WRITING" => self.swap_status = SwapStatus::Writing,
                    "SWAPOUT_DONE" => self.swap_status = SwapStatus::Done,
                    "SWAPOUT_FAILED" => self.swap_status = SwapStatus::Failed,
                    _ => {}
                }
            }
        } else if t.starts_with("LV:") {
            for tok in t.split_whitespace() {
                let Some((k, v)) = tok.split_once(':') else {
                    continue;
                };
                let v = v.parse::<i64>().ok().filter(|v| *v >= 0);
                match k {
                    "LV" => self.timestamp = v,
                    "LU" => self.last_ref = v,
                    "LM" => self.last_modified = v,
                    "EX" => self.expires = v,
                    _ => {}
                }
            }
        } else if t.contains(" locks,") {
            let nums: Vec<u32> = t.split([' ', ',']).filter_map(|x| x.parse().ok()).collect();
            if let [locks, _clients, refs, ..] = nums[..] {
                self.locks = locks;
                self.refs = refs;
            }
        } else if let Some(rest) = t.strip_prefix("Swap Dir ") {
            if let Some((d, f)) = rest.split_once(", File ") {
                self.swap_dir = d.trim().parse().unwrap_or(-1);
                let f = f.trim();
                let hex = f
                    .strip_prefix("0X")
                    .or_else(|| f.strip_prefix("0x"))
                    .unwrap_or(f);
                self.swap_file = u32::from_str_radix(hex, 16).ok().filter(|v| *v != u32::MAX);
            }
        } else if let Some(v) = t.strip_prefix("inmem_hi:") {
            self.inmem_hi = v.trim().parse().ok();
        } else if !t.contains(':')
            && first
                .bytes()
                .all(|b| b.is_ascii_uppercase() || b == b'_' || b == b',')
        {
            if t.split_whitespace().count() == 1 {
                self.flags = first
                    .split(',')
                    .filter(|f| !f.is_empty())
                    .map(str::to_owned)
                    .collect();
            }
        } else if self.url.is_none()
            && !first.is_empty()
            && first.bytes().all(|b| b.is_ascii_uppercase())
            && let Some(url) = t.split_whitespace().nth(1)
        {
            self.method = Some(first.to_owned());
            self.url = Some(t[t.find(url).unwrap_or(0)..].to_owned());
        }
    }
}

/// Streaming iterator over the entries of a dump.
pub struct MgrObjectsParser<I> {
    lines: I,
    current: Option<MgrObject>,
    queued: Option<ParseError>,
    done: bool,
    /// The HTTP status line is still expected.
    expect_status: bool,
}

/// Checks an HTTP status line: `Ok` only for `HTTP/1.x 200`.
fn check_status_line(line: &str) -> Result<(), String> {
    let mut it = line.split_whitespace();
    match (it.next(), it.next()) {
        (Some(v), Some("200")) if v.starts_with("HTTP/1.") => Ok(()),
        (Some(v), Some(code)) if v.starts_with("HTTP/") => {
            Err(format!("cache manager answered HTTP status {code}"))
        }
        _ => Err("missing HTTP status line (not a cache manager reply)".to_owned()),
    }
}

/// Parses `squidclient mgr:objects` output (HTTP status line, headers,
/// body) from a reader. A status other than `200`, a missing status line
/// or a read failure yields a [`ParseError::fatal`] item and ends the
/// stream; the partially read entry is discarded.
pub fn parse_stream<R: BufRead>(
    reader: R,
) -> MgrObjectsParser<impl Iterator<Item = (usize, std::io::Result<String>)>> {
    MgrObjectsParser {
        lines: numbered_lines(reader),
        current: None,
        queued: None,
        done: false,
        expect_status: true,
    }
}

/// Parses a bare `mgr:objects` body (no HTTP status line or headers).
pub fn parse_entries<R: BufRead>(
    reader: R,
) -> MgrObjectsParser<impl Iterator<Item = (usize, std::io::Result<String>)>> {
    MgrObjectsParser {
        lines: numbered_lines(reader),
        current: None,
        queued: None,
        done: false,
        expect_status: false,
    }
}

impl<I: Iterator<Item = (usize, std::io::Result<String>)>> Iterator for MgrObjectsParser<I> {
    type Item = Result<MgrObject, ParseError>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(e) = self.queued.take() {
            return Some(Err(e));
        }
        if self.done {
            return None;
        }
        loop {
            match self.lines.next() {
                None if self.expect_status => {
                    self.done = true;
                    return Some(Err(ParseError::fatal(
                        KIND,
                        "empty output: missing HTTP status line",
                    )));
                }
                None => {
                    self.done = true;
                    return self.current.take().map(Ok);
                }
                Some((n, Err(e))) => {
                    self.done = true;
                    self.current = None;
                    return Some(Err(ParseError::fatal(
                        KIND,
                        format!("line {n}: read error: {e}"),
                    )));
                }
                Some((n, Ok(line))) if self.expect_status => {
                    self.expect_status = false;
                    if let Err(reason) = check_status_line(&line) {
                        self.done = true;
                        return Some(Err(ParseError::fatal(KIND, format!("line {n}: {reason}"))));
                    }
                }
                Some((n, Ok(line))) => {
                    if let Some(key) = line.strip_prefix("KEY ") {
                        let key = key.trim();
                        let prev = self.current.take();
                        if crate::store_key::is_md5_key(key) {
                            self.current = Some(MgrObject::new(key.to_ascii_uppercase()));
                            if let Some(p) = prev {
                                return Some(Ok(p));
                            }
                        } else {
                            // Lines up to the next valid KEY are ignored.
                            let err = ParseError::new(KIND, format!("line {n}: bad key {key:?}"));
                            return Some(match prev {
                                Some(p) => {
                                    self.queued = Some(err);
                                    Ok(p)
                                }
                                None => Err(err),
                            });
                        }
                    } else if let Some(cur) = self.current.as_mut() {
                        cur.apply_line(&line);
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub(crate) const SAMPLE: &str = "HTTP/1.1 200 OK\r\nServer: squid/6.10\r\nContent-Type: text/plain;charset=utf-8\r\n\r\n\
KEY 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C\n\
\tSTORE_OK      NOT_IN_MEMORY SWAPOUT_DONE PING_NONE   \n\
\tVALIDATED\n\
\tLV:1765583999 LU:1765584000 LM:1700000000 EX:-1       \n\
\t0 locks, 0 clients, 2 refs\n\
\tSwap Dir 0, File 0X00001A\n\
\n\
KEY 0123456789ABCDEF0123456789ABCDEF\n\
\tSTORE_PENDING IN_MEMORY     SWAPOUT_WRITING PING_DONE   \n\
\tDISPATCHED,VALIDATED\n\
\tLV:1765584010 LU:1765584010 LM:-1        EX:1765590000\n\
\t2 locks, 1 clients, 1 refs\n\
\tSwap Dir 0, File 0X00001B\n\
\tGET https://ex.com/big.iso\n\
\tinmem_lo: 0\n\
\tinmem_hi: 65536\n\
\tswapout: 65536 bytes queued\n\
\tClient #0, 0x55d0c\n\
\t\tcopy_offset: 0\n\
\n\
KEY AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA\n\
\tSTORE_OK      IN_MEMORY     SWAPOUT_NONE PING_NONE   \n\
\t\n\
\tLV:1765584020 LU:1765584020 LM:-1        EX:-1       \n\
\t1 locks, 0 clients, 1 refs\n\
\tSwap Dir -1, File 0XFFFFFFFF\n\
\tGET http://ex.com/small.txt\n\
\tinmem_hi: 12\n";

    #[test]
    fn parses_realistic_dump() {
        let v: Vec<MgrObject> = parse_stream(SAMPLE.as_bytes())
            .map(|r| r.expect("ok"))
            .collect();
        assert_eq!(v.len(), 3);
        let a = &v[0];
        assert_eq!(a.md5, "4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C");
        assert!(a.store_ok && !a.in_memory);
        assert_eq!(a.swap_status, SwapStatus::Done);
        assert_eq!(a.flags, vec!["VALIDATED"]);
        assert_eq!(
            (a.timestamp, a.last_ref, a.last_modified, a.expires),
            (
                Some(1_765_583_999),
                Some(1_765_584_000),
                Some(1_700_000_000),
                None
            )
        );
        assert_eq!((a.locks, a.refs), (0, 2));
        assert_eq!((a.swap_dir, a.swap_file), (0, Some(0x1a)));
        assert_eq!(a.url, None);
        assert!(a.is_disk_resident());

        let b = &v[1];
        assert!(!b.store_ok && b.in_memory);
        assert_eq!(b.swap_status, SwapStatus::Writing);
        assert_eq!(b.flags, vec!["DISPATCHED", "VALIDATED"]);
        assert_eq!(b.method.as_deref(), Some("GET"));
        assert_eq!(b.url.as_deref(), Some("https://ex.com/big.iso"));
        assert_eq!(b.inmem_hi, Some(65536));
        assert_eq!(b.locks, 2);
        assert_eq!(b.expires, Some(1_765_590_000));
        assert!(!b.is_disk_resident(), "pending transfer is not resident");

        let c = &v[2];
        assert_eq!(c.swap_status, SwapStatus::None);
        assert_eq!((c.swap_dir, c.swap_file), (-1, None));
        assert!(c.flags.is_empty());
        assert!(
            !c.is_disk_resident(),
            "memory-only entries are not persistent residents"
        );
    }

    #[test]
    fn release_request_and_failed_are_not_resident() {
        let t = "KEY 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C\n\tSTORE_OK NOT_IN_MEMORY SWAPOUT_DONE PING_NONE\n\tRELEASE_REQUEST,VALIDATED\n\tSwap Dir 0, File 0x00000001\n\
KEY 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0D\n\tSTORE_OK NOT_IN_MEMORY SWAPOUT_FAILED PING_NONE\n\tSwap Dir 0, File 0X2\n";
        let v: Vec<MgrObject> = parse_entries(t.as_bytes())
            .map(|r| r.expect("ok"))
            .collect();
        assert_eq!(v[0].swap_file, Some(1));
        assert!(!v[0].is_disk_resident());
        assert_eq!(v[1].swap_status, SwapStatus::Failed);
        assert!(!v[1].is_disk_resident());
    }

    #[test]
    fn bad_keys_and_garbage() {
        let t = "garbage before\nKEY nothex\n\tSTORE_OK\nKEY 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C\n\tSTORE_OK NOT_IN_MEMORY SWAPOUT_DONE\n\tSwap Dir 0, File 0X1\nKEY bad\n\tSTORE_OK\nKEY 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0E\n\tSTORE_OK\n\tSwap Dir x, File zz\n\tweird: line\n\t1 locks\n";
        let v: Vec<_> = parse_entries(t.as_bytes()).collect();
        assert_eq!(v.len(), 4, "{v:?}");
        assert!(v[0].is_err());
        assert!(v[1].as_ref().expect("ok").is_disk_resident());
        assert!(v[2].as_ref().is_err_and(|e| !e.fatal));
        let last = v[3].as_ref().expect("ok");
        assert_eq!(last.md5, "4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0E");
        assert_eq!((last.swap_dir, last.swap_file), (-1, None));
        assert_eq!(parse_entries(&b""[..]).count(), 0);
    }

    #[test]
    fn large_dump_streams() {
        let mut s = String::from("HTTP/1.1 200 OK\r\nServer: squid/7.1\r\n\r\n");
        for i in 0..20_000u32 {
            s.push_str(&format!("KEY {:032X}\n\tSTORE_OK NOT_IN_MEMORY SWAPOUT_DONE PING_NONE\n\tVALIDATED\n\tSwap Dir 0, File 0X{:08X}\n\n", i, i));
        }
        let mut n = 0;
        for o in parse_stream(s.as_bytes()) {
            let o = o.expect("ok");
            assert!(o.is_disk_resident());
            n += 1;
        }
        assert_eq!(n, 20_000);
    }

    #[test]
    fn http_errors_are_fatal_not_empty() {
        let cases = [
            "HTTP/1.1 403 Forbidden\r\nServer: squid/6.10\r\nContent-Type: text/html\r\n\r\n<html><body>Access Denied</body></html>\n",
            "HTTP/1.1 404 Not Found\r\nServer: squid/6.10\r\n\r\n",
            "<html>ERROR: The requested URL could not be retrieved</html>\nKEY 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C\n",
            "KEY 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C\n\tSTORE_OK NOT_IN_MEMORY SWAPOUT_DONE\n",
            "",
            "HTTP/2 200\r\n\r\n",
        ];
        for c in cases {
            let v: Vec<_> = parse_stream(c.as_bytes()).collect();
            assert_eq!(v.len(), 1, "{c:?}: {v:?}");
            assert!(v[0].as_ref().is_err_and(|e| e.fatal), "{c:?}");
        }
        let v: Vec<_> = parse_stream("HTTP/1.1 403 Forbidden\r\n".as_bytes()).collect();
        assert!(v[0].as_ref().is_err_and(|e| e.reason.contains("403")));
        // A 200 reply with an empty store is a valid empty dump.
        assert_eq!(
            parse_stream("HTTP/1.0 200 OK\r\n\r\n".as_bytes()).count(),
            0
        );
    }

    struct FailAfter(Vec<u8>, usize);
    impl std::io::Read for FailAfter {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            Ok(0)
        }
    }
    impl BufRead for FailAfter {
        fn fill_buf(&mut self) -> std::io::Result<&[u8]> {
            if self.1 < self.0.len() {
                Ok(&self.0[self.1..])
            } else {
                Err(std::io::Error::other("reset"))
            }
        }
        fn consume(&mut self, n: usize) {
            self.1 += n;
        }
    }

    #[test]
    fn read_error_ends_stream() {
        let r = FailAfter(b"KEY 4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C\n".to_vec(), 0);
        let v: Vec<_> = parse_entries(r).collect();
        assert_eq!(v.len(), 1);
        assert!(
            v[0].as_ref().is_err_and(|e| e.fatal),
            "a truncated dump must not confirm the partial entry"
        );
    }
}
