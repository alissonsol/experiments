//! Requirements: PRE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b9d342-29b4-418e-a233-e183388111df
//!
//! Package checksums of the `pkg` repository catalogue (`packagesite.yaml`,
//! field `sum`), used to verify the offline package cache on the host
//! before the guest's `pkg` verifies it again.
//!
//! `pkg` writes `<type>$<digest>` (libpkg `pkg_checksum.c`, hash type
//! index before the `$`) or, before pkg 1.x checksum versioning, a bare
//! SHA-256 hex digest. The OPNsense 26.7 repository (pkg 2.x) uses type
//! `2`, BLAKE2b-512 in pkg's base32 alphabet (live finding: e.g.
//! `zip-3.0_7.pkg` has `2$xdged1i5…`). Supported:
//!
//! | catalogue value         | digest                          |
//! |-------------------------|---------------------------------|
//! | 64 hex characters       | SHA-256, hex                    |
//! | `0$<base32>`            | SHA-256, pkg base32             |
//! | `1$<hex>`               | SHA-256, hex                    |
//! | `2$<base32>`            | BLAKE2b-512, pkg base32         |
//!
//! BLAKE2b (RFC 7693) is implemented here so the verification needs no
//! further dependency.

use sha2::{Digest, Sha256};

/// pkg's base32 alphabet (`pkg_checksum_encode_base32`).
const PKG_B32: &[u8; 32] = b"ybndrfg8ejkmcpqxot1uwisza345h769";

/// Encodes `input` like libpkg's `pkg_checksum_encode_base32` (5-bit
/// groups, least significant bits first).
pub fn pkg_base32(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len() * 8 / 5 + 1);
    let mut push = |x: u32| out.push(char::from(PKG_B32[(x & 0x1f) as usize]));
    let mut remain: Option<u32> = None;
    for (i, &b) in input.iter().enumerate() {
        let b = u32::from(b);
        let r = remain.unwrap_or(0);
        remain = match i % 5 {
            0 => {
                push(b);
                Some(b >> 5)
            }
            1 => {
                let x = r | b << 3;
                push(x);
                push(x >> 5);
                Some(x >> 10)
            }
            2 => {
                let x = r | b << 1;
                push(x);
                Some(x >> 5)
            }
            3 => {
                let x = r | b << 4;
                push(x);
                push(x >> 5);
                Some((x >> 10) & 0x3)
            }
            _ => {
                let x = r | b << 2;
                push(x);
                push(x >> 5);
                None
            }
        };
    }
    if let Some(r) = remain {
        push(r);
    }
    out
}

/// A parsed catalogue checksum.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PkgSum {
    /// SHA-256, lower-case hex.
    Sha256Hex(String),
    /// SHA-256 in pkg base32.
    Sha256Base32(String),
    /// BLAKE2b-512 in pkg base32.
    Blake2bBase32(String),
}

impl PkgSum {
    /// Parses a catalogue `sum` value (`None`: unknown or malformed).
    pub fn parse(value: &str) -> Option<PkgSum> {
        let b32 = |s: &str, len: usize| {
            (s.len() == len && s.bytes().all(|c| PKG_B32.contains(&c))).then(|| s.to_owned())
        };
        let hex = |s: &str| {
            (s.len() == 64 && s.bytes().all(|c| c.is_ascii_hexdigit()))
                .then(|| s.to_ascii_lowercase())
        };
        match value.split_once('$') {
            None => hex(value).map(PkgSum::Sha256Hex),
            Some(("0", d)) => b32(d, 52).map(PkgSum::Sha256Base32),
            Some(("1", d)) => hex(d).map(PkgSum::Sha256Hex),
            Some(("2", d)) => b32(d, 103).map(PkgSum::Blake2bBase32),
            Some(_) => None,
        }
    }

    /// The catalogue form of a BLAKE2b-512 checksum of `data` (what the
    /// OPNsense 26.7 repository publishes).
    pub fn blake2b_of(data: &[u8]) -> String {
        let mut h = Blake2b512::new();
        h.update(data);
        format!("2${}", pkg_base32(&h.finalize()))
    }

    /// A streaming verifier.
    pub fn hasher(&self) -> SumHasher {
        let state = match self {
            PkgSum::Sha256Hex(_) | PkgSum::Sha256Base32(_) => HashState::Sha256(Sha256::new()),
            PkgSum::Blake2bBase32(_) => HashState::Blake2b(Box::default()),
        };
        SumHasher {
            expected: self.clone(),
            state,
        }
    }

    /// True when `data` has this checksum.
    pub fn verify(&self, data: &[u8]) -> bool {
        let mut h = self.hasher();
        h.update(data);
        h.matches()
    }
}

enum HashState {
    Sha256(Sha256),
    Blake2b(Box<Blake2b512>),
}

/// Incremental verification of one file against its [`PkgSum`].
pub struct SumHasher {
    expected: PkgSum,
    state: HashState,
}

impl std::fmt::Debug for SumHasher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SumHasher")
            .field("expected", &self.expected)
            .finish_non_exhaustive()
    }
}

impl SumHasher {
    /// Feeds data.
    pub fn update(&mut self, data: &[u8]) {
        match &mut self.state {
            HashState::Sha256(h) => h.update(data),
            HashState::Blake2b(h) => h.update(data),
        }
    }

    /// True when the data fed so far has the expected checksum.
    pub fn matches(self) -> bool {
        match (self.state, &self.expected) {
            (HashState::Sha256(h), PkgSum::Sha256Hex(e)) => hex::encode(h.finalize()) == *e,
            (HashState::Sha256(h), PkgSum::Sha256Base32(e)) => pkg_base32(&h.finalize()) == *e,
            (HashState::Blake2b(h), PkgSum::Blake2bBase32(e)) => pkg_base32(&h.finalize()) == *e,
            _ => false,
        }
    }
}

// --- BLAKE2b-512 (RFC 7693, unkeyed) ---------------------------------------

const IV: [u64; 8] = [
    0x6a09_e667_f3bc_c908,
    0xbb67_ae85_84ca_a73b,
    0x3c6e_f372_fe94_f82b,
    0xa54f_f53a_5f1d_36f1,
    0x510e_527f_ade6_82d1,
    0x9b05_688c_2b3e_6c1f,
    0x1f83_d9ab_fb41_bd6b,
    0x5be0_cd19_137e_2179,
];

const SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

const BLOCK: usize = 128;
const OUT: usize = 64;

/// Streaming BLAKE2b with a 64-byte digest and no key.
#[derive(Clone)]
pub struct Blake2b512 {
    h: [u64; 8],
    /// Bytes compressed so far.
    t: u128,
    buf: [u8; BLOCK],
    len: usize,
}

impl Default for Blake2b512 {
    fn default() -> Self {
        Self::new()
    }
}

impl Blake2b512 {
    /// A fresh state (parameter block: digest length 64, no key, fanout
    /// and depth 1).
    pub fn new() -> Self {
        let mut h = IV;
        h[0] ^= 0x0101_0000 ^ OUT as u64;
        Blake2b512 {
            h,
            t: 0,
            buf: [0; BLOCK],
            len: 0,
        }
    }

    /// Feeds data. The last block is kept until [`Self::finalize`], which
    /// compresses it with the final-block flag.
    pub fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            if self.len == BLOCK {
                self.t += BLOCK as u128;
                self.compress(false);
                self.len = 0;
            }
            let take = (BLOCK - self.len).min(data.len());
            self.buf[self.len..self.len + take].copy_from_slice(&data[..take]);
            self.len += take;
            data = &data[take..];
        }
    }

    /// The 64-byte digest.
    pub fn finalize(mut self) -> [u8; OUT] {
        self.t += self.len as u128;
        self.buf[self.len..].fill(0);
        self.compress(true);
        let mut out = [0u8; OUT];
        for (chunk, w) in out.as_chunks_mut::<8>().0.iter_mut().zip(self.h) {
            *chunk = w.to_le_bytes();
        }
        out
    }

    fn compress(&mut self, last: bool) {
        let mut m = [0u64; 16];
        for (w, chunk) in m.iter_mut().zip(self.buf.as_chunks::<8>().0) {
            *w = u64::from_le_bytes(*chunk);
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&IV);
        // The counter is split into its low and high 64-bit words.
        v[12] ^= self.t as u64;
        v[13] ^= (self.t >> 64) as u64;
        if last {
            v[14] = !v[14];
        }
        for s in &SIGMA {
            g(&mut v, 0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(&mut v, 1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(&mut v, 2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(&mut v, 3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(&mut v, 0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(&mut v, 1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(&mut v, 2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(&mut v, 3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for i in 0..8 {
            self.h[i] ^= v[i] ^ v[i + 8];
        }
    }
}

#[inline]
fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize, x: u64, y: u64) {
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
    v[d] = (v[d] ^ v[a]).rotate_right(32);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(24);
    v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
    v[d] = (v[d] ^ v[a]).rotate_right(16);
    v[c] = v[c].wrapping_add(v[d]);
    v[b] = (v[b] ^ v[c]).rotate_right(63);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn b2(data: &[u8]) -> String {
        let mut h = Blake2b512::new();
        h.update(data);
        hex::encode(h.finalize())
    }

    #[test]
    fn blake2b_matches_the_reference_vectors() {
        // RFC 7693 appendix A and the reference implementation.
        assert_eq!(
            b2(b"abc"),
            "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
             7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923"
        );
        assert_eq!(
            b2(b""),
            "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419\
             d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce"
        );
        // Block boundaries (128 and 129 bytes) and a large streamed input,
        // against Python's hashlib.blake2b.
        let bytes: Vec<u8> = (0..=255u8).collect();
        assert_eq!(
            b2(&bytes[..129]),
            "f59711d44a031d5f97a9413c065d1e614c417ede998590325f49bad2fd444d3e\
             4418be19aec4e11449ac1a57207898bc57d76a1bcf3566292c20c683a5c4648f"
        );
        let big: Vec<u8> = (0..1_000_003u32)
            .map(|i| ((i * 7 + 3) % 251) as u8)
            .collect();
        let mut h = Blake2b512::new();
        for chunk in big.chunks(4093) {
            h.update(chunk);
        }
        assert_eq!(
            hex::encode(h.finalize()),
            "06bed871da13733ede068633eb2c3cc546e74c31ddcb4f5f05c2884baf9192d3\
             0dd765f9f3cb3cd5d08053516b90f7843dd7203678925061f019a9b3fe6d2bf4"
        );
        let mut one = Blake2b512::default();
        one.update(&big);
        assert_eq!(one.clone().finalize(), {
            let mut h = Blake2b512::new();
            h.update(&big);
            h.finalize()
        });
    }

    #[test]
    fn base32_matches_libpkg() {
        assert_eq!(
            pkg_base32(&[0, 1, 2, 3, 4, 5, 255, 254, 253]),
            "yeyroboyfa9796d"
        );
        assert_eq!(pkg_base32(&[]), "");
        let mut h = Blake2b512::new();
        h.update(b"abc");
        assert_eq!(
            pkg_base32(&h.finalize()),
            "4fym49yuheu4yi7rzwp9jja6j8un1zoneuseh5qj1aq9sp99npw5zdsa3tks4hifnswkpxzeubumjcc4krkz7am14kq8nds7wgy13ty"
        );
        assert_eq!(
            pkg_base32(&Sha256::digest(b"abc")),
            "4f6ct96tbaui6yfey1z5fzkrdbc8oopwshfw8q1soa9dg3dyiemb"
        );
    }

    #[test]
    fn catalogue_sums_are_parsed_and_verified() {
        let data = b"package body";
        let b = PkgSum::blake2b_of(data);
        assert!(b.starts_with("2$") && b.len() == 105, "{b}");
        let sum = PkgSum::parse(&b).expect("blake2b");
        assert!(matches!(sum, PkgSum::Blake2bBase32(_)));
        assert!(sum.verify(data));
        assert!(!sum.verify(b"package bodY"));
        let mut h = sum.hasher();
        h.update(b"package ");
        h.update(b"body");
        assert!(h.matches());
        assert!(format!("{:?}", sum.hasher()).contains("Blake2b"));

        let hex = hex::encode(Sha256::digest(data));
        for v in [hex.clone(), hex.to_uppercase(), format!("1${hex}")] {
            let s = PkgSum::parse(&v).expect("sha256");
            assert!(s.verify(data), "{v}");
        }
        let b32 = format!("0${}", pkg_base32(&Sha256::digest(data)));
        assert!(PkgSum::parse(&b32).expect("b32").verify(data));
        for bad in ["", "zz", "3$abc", "2$short", "0$", "1$xyz", &"g".repeat(64)] {
            assert_eq!(PkgSum::parse(bad), None, "{bad}");
        }
        // Mismatched digest kinds never verify.
        let wrong = SumHasher {
            expected: PkgSum::Blake2bBase32("y".repeat(103)),
            state: HashState::Sha256(Sha256::new()),
        };
        assert!(!wrong.matches());
    }

    /// Live 26.7 repository vector: `zip-3.0_7.pkg` (157303 bytes) is
    /// published as `2$xdged1i5…`; its BLAKE2b-512 hex digest is below.
    #[test]
    fn the_live_repository_sum_format_round_trips() {
        let digest = hex::decode(
            "6f183464ddcd0f0e8fbe8645d318debde26e2a6898e9d6c85cd677b4c8c817c0\
             4fc283afa4f3798f3c7cd5a2cfb7386b685496cd5d4deff905846dc966d7e5f4",
        )
        .expect("hex");
        assert_eq!(
            format!("2${}", pkg_base32(&digest)),
            "2$xdged1i5p6dho84zgctgpca57ia7giypac4pprums67emrd3zyo9rbxoxfj89h7thb9kpt63zfqsgwtkscu5ig773xbeasf3g5imq4d"
        );
    }
}
