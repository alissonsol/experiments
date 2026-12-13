//! Requirements: TEST-P02, TEST-P03, TEST-P04, TEST-P05, QUAL-003
//!
//! Deterministic, incompressible fixture content.
//!
//! Every object is named by `(size, seed)`. The byte at offset `p` is byte
//! `p % 8` (little endian) of the 64-bit word `w(p / 8)`, where `w(i)` is the
//! SplitMix64 output for counter `i` keyed by the first eight bytes of
//! `SHA-256("vop-origin/v1/" || seed)`. The generator is counter based, so any
//! byte range can be produced without generating the preceding bytes (range
//! requests), and its output does not compress.
//!
//! This file is also compiled into `vop-loadgen`'s hermetic test origin via
//! `#[path]`, so it only depends on crates both packages declare.

use bytes::Bytes;
use sha2::{Digest, Sha256};

/// Largest object the origin will describe (64 GiB). The specification's
/// largest verified object is 32 GiB.
pub const MAX_OBJECT_SIZE: u64 = 64 * 1024 * 1024 * 1024;

/// Largest accepted seed length in bytes.
pub const MAX_SEED_LEN: usize = 128;

/// Size of the chunks produced by [`object_chunks`].
pub const DEFAULT_CHUNK: usize = 64 * 1024;

const GOLDEN: u64 = 0x9E37_79B9_7F4A_7C15;

/// Errors for object naming.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ContentError {
    /// The size string could not be parsed.
    #[error("invalid object size {0:?}")]
    InvalidSize(String),
    /// The size exceeds [`MAX_OBJECT_SIZE`].
    #[error("object size {0} exceeds the maximum of {MAX_OBJECT_SIZE} bytes")]
    TooLarge(u64),
    /// The seed is empty, too long or has characters outside `[A-Za-z0-9._-]`.
    #[error("invalid seed {0:?}: use 1-128 characters from [A-Za-z0-9._-]")]
    InvalidSeed(String),
}

/// Parses an object size: a decimal byte count, optionally followed by a
/// binary suffix (`K`, `KiB`, `M`, `MiB`, `G`, `GiB`) or a decimal suffix
/// (`kB`, `MB`, `GB`).
pub fn parse_size(text: &str) -> Result<u64, ContentError> {
    let invalid = || ContentError::InvalidSize(text.to_owned());
    let trimmed = text.trim();
    let split = trimmed
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(trimmed.len());
    let (digits, suffix) = trimmed.split_at(split);
    if digits.is_empty() {
        return Err(invalid());
    }
    let base: u64 = digits.parse().map_err(|_| invalid())?;
    let multiplier: u64 = match suffix {
        "" | "B" => 1,
        "K" | "k" | "KiB" => 1 << 10,
        "M" | "MiB" => 1 << 20,
        "G" | "GiB" => 1 << 30,
        "kB" | "KB" => 1_000,
        "MB" => 1_000_000,
        "GB" => 1_000_000_000,
        _ => return Err(invalid()),
    };
    let size = base.checked_mul(multiplier).ok_or_else(invalid)?;
    if size > MAX_OBJECT_SIZE {
        return Err(ContentError::TooLarge(size));
    }
    Ok(size)
}

/// Checks that a seed is a safe object name component.
pub fn validate_seed(seed: &str) -> Result<(), ContentError> {
    let ok = !seed.is_empty()
        && seed.len() <= MAX_SEED_LEN
        && seed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(ContentError::InvalidSeed(seed.to_owned()))
    }
}

/// Keyed generator for one object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ObjectKey {
    key: u64,
}

impl ObjectKey {
    /// Derives the generator key for `seed`.
    pub fn new(seed: &str) -> Self {
        let digest = Sha256::new()
            .chain_update(b"vop-origin/v1/")
            .chain_update(seed.as_bytes())
            .finalize();
        let mut first = [0u8; 8];
        first.copy_from_slice(&digest[..8]);
        Self {
            key: u64::from_le_bytes(first),
        }
    }

    /// Returns 64-bit word `index` of the object stream.
    #[inline]
    pub fn word(&self, index: u64) -> u64 {
        let mut z = self
            .key
            .wrapping_add(index.wrapping_add(1).wrapping_mul(GOLDEN));
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    /// Fills `buf` with the object bytes starting at `offset`.
    pub fn fill(&self, offset: u64, buf: &mut [u8]) {
        let mut pos = offset;
        let mut out = buf;
        // Unaligned head.
        let head = (pos % 8) as usize;
        if head != 0 && !out.is_empty() {
            let bytes = self.word(pos / 8).to_le_bytes();
            let take = (8 - head).min(out.len());
            out[..take].copy_from_slice(&bytes[head..head + take]);
            out = &mut out[take..];
            pos += take as u64;
        }
        let (words, tail) = out.as_chunks_mut::<8>();
        let mut index = pos / 8;
        for chunk in words {
            *chunk = self.word(index).to_le_bytes();
            index += 1;
        }
        if !tail.is_empty() {
            let bytes = self.word(index).to_le_bytes();
            let len = tail.len();
            tail.copy_from_slice(&bytes[..len]);
        }
    }

    /// Returns `len` object bytes starting at `offset`.
    pub fn bytes(&self, offset: u64, len: usize) -> Bytes {
        let mut buf = vec![0u8; len];
        self.fill(offset, &mut buf);
        Bytes::from(buf)
    }
}

/// Computes the SHA-256 of the complete object `(size, seed)`.
pub fn object_sha256(size: u64, seed: &str) -> [u8; 32] {
    let key = ObjectKey::new(seed);
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    let mut offset = 0u64;
    while offset < size {
        let len = usize::try_from((size - offset).min(buf.len() as u64)).unwrap_or(buf.len());
        key.fill(offset, &mut buf[..len]);
        hasher.update(&buf[..len]);
        offset += len as u64;
    }
    hasher.finalize().into()
}

/// Hex form of [`object_sha256`].
pub fn object_sha256_hex(size: u64, seed: &str) -> String {
    hex::encode(object_sha256(size, seed))
}

/// Iterator over the bytes `[start, end)` of an object in chunks of at most
/// `chunk` bytes.
#[derive(Debug, Clone)]
pub struct ObjectChunks {
    key: ObjectKey,
    pos: u64,
    end: u64,
    chunk: usize,
}

impl Iterator for ObjectChunks {
    type Item = Bytes;

    fn next(&mut self) -> Option<Bytes> {
        if self.pos >= self.end {
            return None;
        }
        let len =
            usize::try_from((self.end - self.pos).min(self.chunk as u64)).unwrap_or(self.chunk);
        let out = self.key.bytes(self.pos, len);
        self.pos += len as u64;
        Some(out)
    }
}

/// Returns the chunks for bytes `[start, end)` of the object named by `seed`.
pub fn object_chunks(seed: &str, start: u64, end: u64, chunk: usize) -> ObjectChunks {
    ObjectChunks {
        key: ObjectKey::new(seed),
        pos: start,
        end: end.max(start),
        chunk: chunk.max(1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_size_accepts_suffixes() {
        assert_eq!(parse_size("0"), Ok(0));
        assert_eq!(parse_size("33554432"), Ok(33_554_432));
        assert_eq!(parse_size("32MiB"), Ok(33_554_432));
        assert_eq!(parse_size("32M"), Ok(33_554_432));
        assert_eq!(parse_size("4K"), Ok(4096));
        assert_eq!(parse_size("4k"), Ok(4096));
        assert_eq!(parse_size("4KiB"), Ok(4096));
        assert_eq!(parse_size("2G"), Ok(2 << 30));
        assert_eq!(parse_size("2GiB"), Ok(2 << 30));
        assert_eq!(parse_size("5kB"), Ok(5000));
        assert_eq!(parse_size("5KB"), Ok(5000));
        assert_eq!(parse_size("5MB"), Ok(5_000_000));
        assert_eq!(parse_size("5GB"), Ok(5_000_000_000));
        assert_eq!(parse_size("7B"), Ok(7));
        assert_eq!(parse_size(" 12 "), Ok(12));
    }

    #[test]
    fn parse_size_rejects_garbage() {
        for bad in ["", "MiB", "-1", "1.5M", "12X", "99999999999999999999"] {
            assert!(
                matches!(parse_size(bad), Err(ContentError::InvalidSize(_))),
                "{bad}"
            );
        }
        assert_eq!(parse_size("65G"), Err(ContentError::TooLarge(65 << 30)));
        assert!(matches!(
            parse_size("18446744073709551615G"),
            Err(ContentError::InvalidSize(_))
        ));
    }

    #[test]
    fn seeds_are_validated() {
        assert!(validate_seed("abc-DEF_1.2").is_ok());
        assert!(validate_seed("").is_err());
        assert!(validate_seed("a/b").is_err());
        assert!(validate_seed(&"x".repeat(MAX_SEED_LEN)).is_ok());
        assert!(validate_seed(&"x".repeat(MAX_SEED_LEN + 1)).is_err());
        let err = validate_seed("a b").unwrap_err();
        assert!(err.to_string().contains("invalid seed"));
    }

    #[test]
    fn fill_is_random_access_consistent() {
        let key = ObjectKey::new("seed");
        let mut whole = vec![0u8; 257];
        key.fill(0, &mut whole);
        for start in 0..20u64 {
            for len in [0usize, 1, 3, 7, 8, 9, 16, 31, 100] {
                let mut part = vec![0u8; len];
                key.fill(start, &mut part);
                let s = start as usize;
                assert_eq!(&part[..], &whole[s..s + len], "start {start} len {len}");
            }
        }
    }

    #[test]
    fn seeds_produce_different_streams() {
        let a = ObjectKey::new("a").bytes(0, 64);
        let b = ObjectKey::new("b").bytes(0, 64);
        assert_ne!(a, b);
        assert_eq!(a, ObjectKey::new("a").bytes(0, 64));
    }

    #[test]
    fn chunks_reassemble_to_object_and_hash() {
        let size = 200_003u64;
        let mut hasher = Sha256::new();
        let mut total = 0u64;
        for chunk in object_chunks("x", 0, size, 4096) {
            total += chunk.len() as u64;
            hasher.update(&chunk);
        }
        assert_eq!(total, size);
        let digest: [u8; 32] = hasher.finalize().into();
        assert_eq!(digest, object_sha256(size, "x"));
        assert_eq!(object_sha256_hex(size, "x"), hex::encode(digest));
        assert_eq!(object_chunks("x", 10, 5, 0).count(), 0);
        assert_eq!(object_chunks("x", 0, 3, 0).count(), 3);
    }

    #[test]
    fn empty_object_hash_is_sha256_of_nothing() {
        assert_eq!(
            object_sha256_hex(0, "any"),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
    }

    #[test]
    fn content_is_incompressible_by_byte_histogram() {
        let data = ObjectKey::new("histogram").bytes(0, 1 << 20);
        let mut counts = [0u32; 256];
        for b in data.iter() {
            counts[*b as usize] += 1;
        }
        let expected = (1u32 << 20) / 256;
        for c in counts {
            assert!(c > expected * 9 / 10 && c < expected * 11 / 10);
        }
    }
}
