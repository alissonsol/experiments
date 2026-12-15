//! Requirements: PXY-001, CACHE-007
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4225127d-1f46-414a-bbd5-9f8a39c12dba
//!
//! Squid swap file evidence (design 18.4 step 2): the path of a swap file
//! in an `aufs`/`ufs` `cache_dir`, and a parser for the swap metadata
//! header (`STORE_META_OK`, native-endian length, then type/length/value
//! records) that carries the MD5 store key, the URL and the object size.
//!
//! The guest is FreeBSD amd64, so native endianness is little-endian.

use crate::error::ParseError;
use serde::{Deserialize, Serialize};

const KIND: &str = "swap meta";
/// First byte of a valid swap header.
pub const STORE_META_OK: u8 = 0x03;
/// TLV: MD5 store key (16 bytes).
pub const STORE_META_KEY_MD5: u8 = 3;
/// TLV: URL (NUL-terminated).
pub const STORE_META_URL: u8 = 4;
/// TLV: standard metadata, large-file layout.
pub const STORE_META_STD_LFS: u8 = 9;
/// TLV: object size (headers + body, 64-bit).
pub const STORE_META_OBJSIZE: u8 = 10;
/// Upper bound on a plausible header (defends against garbage).
pub const MAX_HEADER: usize = 64 * 1024;

/// Relative path of swap file `filen` for `l1`/`l2` directories:
/// `%02X/%02X/%08X`.
pub fn swap_file_relpath(filen: u32, l1: u32, l2: u32) -> String {
    let l1 = l1.max(1);
    let l2 = l2.max(1);
    format!(
        "{:02X}/{:02X}/{:08X}",
        (filen / l2 / l2) % l1,
        (filen / l2) % l2,
        filen
    )
}

/// Parsed swap metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SwapMeta {
    /// Total header length (prefix included); the stored object follows.
    pub header_len: usize,
    /// MD5 store key (uppercase hex).
    pub md5: Option<String>,
    /// URL.
    pub url: Option<String>,
    /// Object size (reply headers + body) if recorded.
    pub object_size: Option<u64>,
}

fn read_i32(b: &[u8], at: usize) -> Option<i32> {
    b.get(at..at + 4)
        .and_then(|s| s.try_into().ok())
        .map(i32::from_le_bytes)
}

/// Parses the header at the start of a swap file. `head` must contain at
/// least the complete header (read [`MAX_HEADER`] bytes or the file).
pub fn parse(head: &[u8]) -> Result<SwapMeta, ParseError> {
    if head.first() != Some(&STORE_META_OK) {
        return Err(ParseError::new(KIND, "missing STORE_META_OK"));
    }
    let total = read_i32(head, 1)
        .and_then(|v| usize::try_from(v).ok())
        .filter(|v| (5..=MAX_HEADER).contains(v))
        .ok_or_else(|| ParseError::new(KIND, "bad header length"))?;
    if head.len() < total {
        return Err(ParseError::new(KIND, "header truncated"));
    }
    let mut meta = SwapMeta {
        header_len: total,
        md5: None,
        url: None,
        object_size: None,
    };
    let mut at = 5;
    while at < total {
        let t = head[at];
        let len = read_i32(head, at + 1)
            .and_then(|v| usize::try_from(v).ok())
            .filter(|l| at + 5 + l <= total)
            .ok_or_else(|| ParseError::new(KIND, format!("bad TLV length at {at}")))?;
        let v = &head[at + 5..at + 5 + len];
        match t {
            STORE_META_KEY_MD5 if len == 16 => meta.md5 = Some(hex::encode_upper(v)),
            STORE_META_URL => {
                let s = v.split(|b| *b == 0).next().unwrap_or(v);
                meta.url = Some(String::from_utf8_lossy(s).into_owned());
            }
            STORE_META_OBJSIZE if len == 8 => {
                let mut a = [0u8; 8];
                a.copy_from_slice(v);
                meta.object_size = u64::try_from(i64::from_le_bytes(a)).ok();
            }
            _ => {}
        }
        at += 5 + len;
    }
    Ok(meta)
}

/// Body size of the stored object: `object_size` minus the HTTP reply
/// header block that follows the swap header in `head` (`None` if either
/// is unknown or the header block is not entirely within `head`).
pub fn body_size(meta: &SwapMeta, head: &[u8]) -> Option<u64> {
    let obj = meta.object_size?;
    let reply = head.get(meta.header_len..)?;
    let end = reply.windows(4).position(|w| w == b"\r\n\r\n")? + 4;
    obj.checked_sub(end as u64)
}

/// Builds a header (used by tests and fakes; mirrors Squid's layout).
pub fn build(md5: &[u8; 16], url: &str, object_size: Option<u64>) -> Vec<u8> {
    let mut tlvs = Vec::new();
    let mut push = |t: u8, v: &[u8]| {
        tlvs.push(t);
        tlvs.extend_from_slice(&(v.len() as i32).to_le_bytes());
        tlvs.extend_from_slice(v);
    };
    push(STORE_META_KEY_MD5, md5);
    let mut u = url.as_bytes().to_vec();
    u.push(0);
    push(STORE_META_URL, &u);
    push(STORE_META_STD_LFS, &[0u8; 40]);
    if let Some(s) = object_size {
        push(STORE_META_OBJSIZE, &(s as i64).to_le_bytes());
    }
    let total = 5 + tlvs.len();
    let mut out = vec![STORE_META_OK];
    out.extend_from_slice(&(total as i32).to_le_bytes());
    out.extend_from_slice(&tlvs);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn paths() {
        assert_eq!(swap_file_relpath(0x1a, 64, 256), "00/00/0000001A");
        assert_eq!(swap_file_relpath(0x12345, 64, 256), "01/23/00012345");
        assert_eq!(swap_file_relpath(0x00ABCDEF, 64, 256), "2B/CD/00ABCDEF");
        assert_eq!(swap_file_relpath(5, 0, 0), "00/00/00000005");
    }

    #[test]
    fn round_trip() {
        let key = [
            0x4fu8, 0x5a, 0x3c, 0x1b, 0x2d, 0x0e, 0x9f, 0x8a, 0x7b, 0x6c, 0x5d, 0x4e, 0x3f, 0x2a,
            0x1b, 0x0c,
        ];
        let mut h = build(&key, "https://ex.com/a.iso", Some(1_048_976));
        let m = parse(&h).expect("parse");
        assert_eq!(m.md5.as_deref(), Some("4F5A3C1B2D0E9F8A7B6C5D4E3F2A1B0C"));
        assert_eq!(m.url.as_deref(), Some("https://ex.com/a.iso"));
        assert_eq!(m.object_size, Some(1_048_976));
        assert_eq!(m.header_len, h.len());
        h.extend_from_slice(b"HTTP/1.1 200 OK\r\n");
        assert_eq!(parse(&h).expect("parse with body").header_len, m.header_len);
        let m = parse(&build(&key, "u", None)).expect("p");
        assert_eq!(m.object_size, None);
        assert_eq!(body_size(&m, &h), None);
        let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello";
        let mut f = build(&key, "u", Some(reply.len() as u64));
        let m = parse(&f).expect("p");
        f.extend_from_slice(reply);
        assert_eq!(body_size(&m, &f), Some(5));
        assert_eq!(body_size(&m, &f[..m.header_len + 10]), None);
        let small = SwapMeta {
            object_size: Some(3),
            ..m.clone()
        };
        assert_eq!(body_size(&small, &f), None);
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse(b"").is_err());
        assert!(parse(b"\x04abcd").is_err());
        assert!(parse(&[3, 1, 0, 0, 0]).is_err());
        assert!(parse(&[3, 0xff, 0xff, 0xff, 0x7f]).is_err());
        let key = [1u8; 16];
        let h = build(&key, "https://ex.com/", None);
        assert!(parse(&h[..h.len() - 3]).is_err());
        let mut bad = h.clone();
        bad[6] = 0xff; // first TLV length overflows the header
        assert!(parse(&bad).is_err());
    }
}
