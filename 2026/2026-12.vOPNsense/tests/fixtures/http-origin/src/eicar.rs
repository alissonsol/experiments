//! Requirements: AV-001, AV-003, QUAL-002
//!
//! Harmless antivirus test fixture. The industry-standard EICAR test string is
//! assembled at runtime from two XOR-masked halves, so the literal never
//! appears in the repository (keeping developer machines' scanners quiet)
//! while the origin can still serve it to the appliance's antivirus path.

use sha2::{Digest, Sha256};

const MASK_A: u8 = 0x5A;
const HALF_A: [u8; 34] = [
    2, 111, 21, 123, 10, 127, 26, 27, 10, 1, 110, 6, 10, 0, 2, 111, 110, 114, 10, 4, 115, 109, 25,
    25, 115, 109, 39, 126, 31, 19, 25, 27, 8, 119,
];
const MASK_B: u8 = 0xA5;
const HALF_B: [u8; 34] = [
    246, 241, 228, 235, 225, 228, 247, 225, 136, 228, 235, 241, 236, 243, 236, 247, 240, 246, 136,
    241, 224, 246, 241, 136, 227, 236, 233, 224, 132, 129, 237, 142, 237, 143,
];

/// SHA-256 of the assembled test string (published value).
pub const EICAR_SHA256: &str = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

/// Length of the assembled test string.
pub const EICAR_LEN: usize = 68;

/// Assembles the EICAR antivirus test string.
pub fn eicar_bytes() -> Vec<u8> {
    HALF_A
        .iter()
        .map(|b| b ^ MASK_A)
        .chain(HALF_B.iter().map(|b| b ^ MASK_B))
        .collect()
}

/// Hex SHA-256 of [`eicar_bytes`].
pub fn eicar_sha256_hex() -> String {
    hex::encode(Sha256::digest(eicar_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn assembles_the_published_test_string() {
        let bytes = eicar_bytes();
        assert_eq!(bytes.len(), EICAR_LEN);
        assert_eq!(eicar_sha256_hex(), EICAR_SHA256);
        assert!(bytes.iter().all(|b| b.is_ascii_graphic()));
    }
}
