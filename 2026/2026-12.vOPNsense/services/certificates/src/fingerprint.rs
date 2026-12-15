//! Requirements: CERT-002, CERT-004, CERT-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4288c612-904f-4fa9-a662-7d7a80b80b16
//!
//! Certificate fingerprints: SHA-256 over the DER certificate bytes, shown
//! as grouped hex (`AB:CD:...`) and as a 4-word checksum phrase for verbal
//! confirmation (design 16.2).
//!
//! The phrase folds all 32 fingerprint bytes into 4 bytes (byte `i` is the
//! XOR of fingerprint bytes `i, i+4, i+8, ...`) and maps each byte to a word
//! of the fixed embedded [`WORDLIST`]. Every fingerprint byte therefore
//! influences the phrase. The phrase is a convenience for reading the value
//! aloud, not a replacement for the full fingerprint comparison.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;

/// Fixed list of 256 short, distinct, easily spoken words. Never reorder:
/// the phrase of an existing CA must stay stable across versions.
pub const WORDLIST: [&str; 256] = [
    "acid", "acorn", "actor", "agent", "album", "alley", "amber", "angle", //
    "ankle", "apple", "apron", "arena", "arrow", "atlas", "attic", "audio", //
    "bacon", "badge", "baker", "bamboo", "banjo", "barrel", "basil", "basket", //
    "beach", "beacon", "beaver", "bench", "berry", "bison", "blade", "blanket", //
    "bloom", "board", "bonus", "border", "bottle", "bracket", "bread", "brick", //
    "bridge", "broom", "bucket", "buffalo", "bundle", "butter", "cabin", "cactus", //
    "camel", "candle", "canoe", "canyon", "carbon", "carpet", "castle", "cedar", //
    "cello", "chalk", "cherry", "chess", "cider", "circus", "clover", "cobalt", //
    "cocoa", "comet", "copper", "coral", "cotton", "cougar", "crane", "crayon", //
    "cricket", "crown", "crystal", "cumin", "dagger", "daisy", "delta", "denim", //
    "desert", "diesel", "dinner", "doctor", "dolphin", "donkey", "dragon", "drum", //
    "eagle", "easel", "echo", "elbow", "ember", "engine", "falcon", "fabric", //
    "feather", "fern", "fiddle", "finch", "flute", "forest", "fossil", "fountain", //
    "galaxy", "garden", "garlic", "gecko", "ginger", "glacier", "globe", "goblet", //
    "granite", "gravel", "guitar", "hammer", "harbor", "harvest", "hazel", "helmet", //
    "heron", "hockey", "honey", "horizon", "hornet", "igloo", "indigo", "island", //
    "ivory", "jacket", "jaguar", "jasmine", "jelly", "jigsaw", "jungle", "kayak", //
    "kernel", "kettle", "kiwi", "koala", "ladder", "lagoon", "lantern", "laser", //
    "lemon", "lentil", "lilac", "linen", "lizard", "lobster", "locket", "lotus", //
    "magnet", "mango", "maple", "marble", "meadow", "melon", "meteor", "mirror", //
    "mitten", "monsoon", "mosaic", "muffin", "napkin", "nectar", "needle", "nickel", //
    "nutmeg", "oasis", "ocean", "olive", "onion", "orbit", "orchid", "otter", //
    "oyster", "paddle", "panda", "paper", "parrot", "peanut", "pebble", "pepper", //
    "piano", "pigeon", "pillow", "pirate", "planet", "plum", "pocket", "pollen", //
    "pony", "potato", "prism", "puffin", "pumpkin", "puzzle", "quartz", "quill", //
    "rabbit", "radar", "radish", "raven", "ribbon", "river", "robin", "rocket", //
    "saddle", "salmon", "sandal", "satin", "scarf", "shovel", "silver", "sketch", //
    "socket", "spider", "spruce", "statue", "summit", "sunset", "swan", "tablet", //
    "tango", "teapot", "temple", "thistle", "thunder", "tiger", "timber", "toast", //
    "tomato", "torch", "tractor", "trumpet", "tulip", "tunnel", "turtle", "umbrella", //
    "valley", "velvet", "violin", "volcano", "wafer", "walnut", "walrus", "wizard", //
    "willow", "window", "winter", "yacht", "yogurt", "zebra", "zenith", "zipper", //
];

/// A SHA-256 certificate fingerprint.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Fingerprint([u8; 32]);

impl Fingerprint {
    /// Fingerprint of DER certificate bytes.
    pub fn of_der(der: &[u8]) -> Self {
        let digest = Sha256::digest(der);
        let mut out = [0u8; 32];
        out.copy_from_slice(digest.as_slice());
        Fingerprint(out)
    }

    /// Parses 64 hex digits, colons allowed, any case.
    pub fn parse(text: &str) -> Option<Self> {
        let compact: String = text.trim().chars().filter(|c| *c != ':').collect();
        let bytes = hex::decode(compact).ok()?;
        let arr: [u8; 32] = bytes.try_into().ok()?;
        Some(Fingerprint(arr))
    }

    /// Raw digest bytes.
    pub fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// 64 lowercase hex characters (the stored and compared form).
    pub fn hex(&self) -> String {
        hex::encode(self.0)
    }

    /// Grouped uppercase hex `AB:CD:...` (the displayed form).
    pub fn grouped(&self) -> String {
        self.0
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(":")
    }

    /// First 8 lowercase hex characters (used in package file names).
    pub fn short8(&self) -> String {
        hex::encode(&self.0[..4])
    }

    /// First 16 lowercase hex characters (the client utility's file suffix).
    pub fn short16(&self) -> String {
        hex::encode(&self.0[..8])
    }

    /// The four words of the checksum phrase.
    pub fn phrase_words(&self) -> [&'static str; 4] {
        let mut folded = [0u8; 4];
        for (i, b) in self.0.iter().enumerate() {
            folded[i % 4] ^= b;
        }
        folded.map(|b| WORDLIST[usize::from(b)])
    }

    /// The checksum phrase, words separated by single spaces.
    pub fn phrase(&self) -> String {
        self.phrase_words().join(" ")
    }

    /// Constant-time comparison with another fingerprint given as text.
    pub fn matches_text(&self, text: &str) -> bool {
        match Fingerprint::parse(text) {
            Some(other) => {
                self.0
                    .iter()
                    .zip(other.0.iter())
                    .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                    == 0
            }
            None => false,
        }
    }
}

impl fmt::Debug for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Fingerprint({})", self.hex())
    }
}

impl fmt::Display for Fingerprint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.grouped())
    }
}

impl Serialize for Fingerprint {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.hex())
    }
}

impl<'de> Deserialize<'de> for Fingerprint {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let text = String::deserialize(d)?;
        Fingerprint::parse(&text)
            .ok_or_else(|| serde::de::Error::custom("expected a SHA-256 fingerprint"))
    }
}

/// Lowercase hex SHA-256 of arbitrary bytes (package files, zips).
pub fn sha256_hex(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn wordlist_is_256_distinct_lowercase_words() {
        let set: HashSet<&str> = WORDLIST.iter().copied().collect();
        assert_eq!(set.len(), 256);
        for w in WORDLIST {
            assert!(w.len() >= 3 && w.len() <= 8, "{w}");
            assert!(w.bytes().all(|b| b.is_ascii_lowercase()), "{w}");
        }
    }

    #[test]
    fn formats() {
        let fp = Fingerprint::of_der(b"abc");
        // SHA-256("abc")
        assert_eq!(
            fp.hex(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert!(fp.grouped().starts_with("BA:78:16:BF:"));
        assert_eq!(fp.grouped().len(), 32 * 3 - 1);
        assert_eq!(fp.to_string(), fp.grouped());
        assert_eq!(fp.short8(), "ba7816bf");
        assert_eq!(fp.short16(), "ba7816bf8f01cfea");
        assert_eq!(format!("{fp:?}"), format!("Fingerprint({})", fp.hex()));
        assert_eq!(fp.as_bytes().len(), 32);
        assert_eq!(sha256_hex(b"abc"), fp.hex());
    }

    #[test]
    fn phrase_is_stable_and_depends_on_every_byte() {
        let fp = Fingerprint::of_der(b"abc");
        // Golden value: changing the wordlist or folding breaks this.
        assert_eq!(fp.phrase(), "crown lilac crystal elbow");
        assert_eq!(fp.phrase().split(' ').count(), 4);
        for i in 0..32 {
            let mut b = *fp.as_bytes();
            b[i] ^= 0x01;
            assert_ne!(Fingerprint(b).phrase(), fp.phrase(), "byte {i}");
        }
    }

    #[test]
    fn parse_and_match() {
        let fp = Fingerprint::of_der(b"abc");
        assert_eq!(Fingerprint::parse(&fp.grouped()), Some(fp));
        assert_eq!(Fingerprint::parse(&fp.hex().to_uppercase()), Some(fp));
        assert!(Fingerprint::parse("abcd").is_none());
        assert!(Fingerprint::parse(&"zz".repeat(32)).is_none());
        assert!(fp.matches_text(&fp.grouped()));
        assert!(!fp.matches_text(&Fingerprint::of_der(b"x").hex()));
        assert!(!fp.matches_text("garbage"));
        let json = serde_json::to_string(&fp).expect("ser");
        assert_eq!(json, format!("\"{}\"", fp.hex()));
        assert_eq!(serde_json::from_str::<Fingerprint>(&json).expect("de"), fp);
        assert!(serde_json::from_str::<Fingerprint>("\"xx\"").is_err());
    }
}
