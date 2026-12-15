//! Requirements: PRE-001, QUAL-001, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423bf3c0-ca39-4e4a-b06c-2ab79e4dd68c
//!
//! `/proc/meminfo` parsing: total, available, swap and huge pages.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use vop_domain::Bytes;

/// Memory inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemInfo {
    /// `MemTotal`.
    pub total: Bytes,
    /// `MemAvailable` (falls back to `MemFree` on very old kernels).
    pub available: Bytes,
    /// `SwapTotal`.
    pub swap_total: Bytes,
    /// `SwapFree`.
    pub swap_free: Bytes,
    /// `HugePages_Total` (pages).
    pub hugepages_total: u64,
    /// `HugePages_Free` (pages).
    pub hugepages_free: u64,
    /// `Hugepagesize`.
    pub hugepage_size: Bytes,
}

impl MemInfo {
    /// Used memory (`total - available`).
    pub fn used(&self) -> Bytes {
        Bytes(self.total.0.saturating_sub(self.available.0))
    }

    /// True when static huge pages are configured.
    pub fn hugepages_configured(&self) -> bool {
        self.hugepages_total > 0
    }
}

/// Error parsing meminfo.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("meminfo has no MemTotal")]
pub struct MemInfoError;

/// Parses `/proc/meminfo`. Values with a `kB` suffix are KiB; values
/// without a unit (huge page counts) are plain numbers.
pub fn parse_meminfo(text: &str) -> Result<MemInfo, MemInfoError> {
    let mut m: BTreeMap<&str, u64> = BTreeMap::new();
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        let mut parts = v.split_whitespace();
        let Some(n) = parts.next().and_then(|n| n.parse::<u64>().ok()) else {
            continue;
        };
        let value = match parts.next() {
            Some("kB") => n.saturating_mul(1024),
            _ => n,
        };
        m.insert(k.trim(), value);
    }
    let total = *m.get("MemTotal").ok_or(MemInfoError)?;
    let get = |k: &str| m.get(k).copied().unwrap_or(0);
    Ok(MemInfo {
        total: Bytes(total),
        available: Bytes(
            m.get("MemAvailable")
                .copied()
                .unwrap_or_else(|| get("MemFree")),
        ),
        swap_total: Bytes(get("SwapTotal")),
        swap_free: Bytes(get("SwapFree")),
        hugepages_total: get("HugePages_Total"),
        hugepages_free: get("HugePages_Free"),
        hugepage_size: Bytes(get("Hugepagesize")),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_fixture() {
        let m = parse_meminfo(include_str!("../tests/fixtures/meminfo.32g")).unwrap();
        assert_eq!(m.total, Bytes(32_617_564 * 1024));
        assert_eq!(m.available, Bytes(21_353_280 * 1024));
        assert_eq!(m.swap_total, Bytes(8_388_604 * 1024));
        assert_eq!(m.swap_free, m.swap_total);
        assert_eq!(m.hugepage_size, Bytes(2 * 1024 * 1024));
        assert!(!m.hugepages_configured());
        assert_eq!(m.used(), Bytes((32_617_564 - 21_353_280) * 1024));
    }

    #[test]
    fn hugepages_and_fallbacks() {
        let m = parse_meminfo("MemTotal: 100 kB\nMemFree: 10 kB\nHugePages_Total: 512\nHugePages_Free: 500\ngarbage\nX: y\n").unwrap();
        assert_eq!(m.available, Bytes(10 * 1024));
        assert_eq!((m.hugepages_total, m.hugepages_free), (512, 500));
        assert!(m.hugepages_configured());
        assert_eq!(parse_meminfo("MemFree: 1 kB\n"), Err(MemInfoError));
    }
}
