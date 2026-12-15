//! Requirements: CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e77152-ae2c-40dc-b410-a448fa8ca5c7
//!
//! OS random source for probe arm nonces (`getrandom` through
//! `rand::rngs::SysRng`).

use crate::error::ProxyError;
use crate::probe::NonceSource;
use rand::TryRng;
use rand::rngs::SysRng;

/// Nonce source backed by the operating system CSPRNG.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemRandom;

impl NonceSource for SystemRandom {
    fn fill(&mut self, buf: &mut [u8; 16]) -> Result<(), ProxyError> {
        SysRng
            .try_fill_bytes(buf)
            .map_err(|e| ProxyError::InvalidValue {
                field: "nonce",
                reason: format!("OS random source failed: {e}"),
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::probe::generate_arm_nonce;

    #[test]
    fn system_nonces_are_distinct() {
        let a = generate_arm_nonce(&mut SystemRandom).expect("a");
        let b = generate_arm_nonce(&mut SystemRandom).expect("b");
        assert_eq!(a.len(), 32);
        assert_ne!(a, b);
    }
}
