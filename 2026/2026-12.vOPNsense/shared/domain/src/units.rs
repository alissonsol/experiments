//! Requirements: LOG-001, CACHE-002, CACHE-005, MON-001, GUI-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c3f5b1-9593-4a22-bd82-a1716cf22d47
//!
//! Explicit unit newtypes: [`Bytes`], [`BitsPerSecond`] and [`UtcTimestamp`]
//! (UTC milliseconds since the Unix epoch). Values are serialized as plain
//! JSON numbers; the formatting helpers produce the strings shown in the GUIs
//! and logs. All arithmetic helpers saturate instead of overflowing.

use serde::{Deserialize, Serialize};
use std::fmt;
use std::iter::Sum;
use std::ops::{Add, AddAssign};
use std::str::FromStr;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use ts_rs::TS;

/// A byte count (storage, transfer or memory size).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize, TS,
)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct Bytes(#[ts(type = "number")] pub u64);

impl Bytes {
    /// Zero bytes.
    pub const ZERO: Bytes = Bytes(0);
    /// 1 KiB.
    pub const KIB: u64 = 1024;
    /// 1 MiB.
    pub const MIB: u64 = 1024 * 1024;
    /// 1 GiB.
    pub const GIB: u64 = 1024 * 1024 * 1024;
    /// 1 TiB.
    pub const TIB: u64 = 1024 * 1024 * 1024 * 1024;

    /// Creates a value from a byte count.
    pub const fn new(bytes: u64) -> Self {
        Bytes(bytes)
    }

    /// Creates a value from KiB (saturating).
    pub const fn from_kib(kib: u64) -> Self {
        Bytes(kib.saturating_mul(Self::KIB))
    }

    /// Creates a value from MiB (saturating).
    pub const fn from_mib(mib: u64) -> Self {
        Bytes(mib.saturating_mul(Self::MIB))
    }

    /// Creates a value from GiB (saturating).
    pub const fn from_gib(gib: u64) -> Self {
        Bytes(gib.saturating_mul(Self::GIB))
    }

    /// Returns the raw byte count.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Saturating addition.
    pub const fn saturating_add(self, other: Bytes) -> Bytes {
        Bytes(self.0.saturating_add(other.0))
    }

    /// Saturating subtraction (never below zero).
    pub const fn saturating_sub(self, other: Bytes) -> Bytes {
        Bytes(self.0.saturating_sub(other.0))
    }

    /// Checked addition.
    pub fn checked_add(self, other: Bytes) -> Option<Bytes> {
        self.0.checked_add(other.0).map(Bytes)
    }

    /// Multiplies by a ratio `num / den` using 128-bit intermediate math,
    /// rounding down. Returns zero when `den` is zero.
    pub fn mul_ratio(self, num: u64, den: u64) -> Bytes {
        if den == 0 {
            return Bytes::ZERO;
        }
        let v = u128::from(self.0) * u128::from(num) / u128::from(den);
        Bytes(u64::try_from(v).unwrap_or(u64::MAX))
    }

    /// `pct` percent of this value, rounded down.
    pub fn percent(self, pct: u64) -> Bytes {
        self.mul_ratio(pct, 100)
    }

    /// Human-readable binary representation, e.g. `"1.50 GiB"`.
    ///
    /// Values below 1 KiB are printed exactly (`"512 B"`).
    pub fn human(self) -> String {
        const UNITS: [&str; 6] = ["KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];
        if self.0 < Self::KIB {
            return format!("{} B", self.0);
        }
        let mut value = self.0 as f64;
        let mut unit = "B";
        for u in UNITS {
            if value < 1024.0 {
                break;
            }
            value /= 1024.0;
            unit = u;
        }
        format!("{value:.2} {unit}")
    }

    /// Exact representation with thousands separators, e.g.
    /// `"34,359,738,368 bytes"` (CACHE-002: "expressed unambiguously").
    pub fn exact(self) -> String {
        format!("{} bytes", group_thousands(self.0))
    }
}

fn group_thousands(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::with_capacity(digits.len() + digits.len() / 3);
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

impl fmt::Display for Bytes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.human())
    }
}

impl Add for Bytes {
    type Output = Bytes;
    fn add(self, rhs: Bytes) -> Bytes {
        self.saturating_add(rhs)
    }
}

impl AddAssign for Bytes {
    fn add_assign(&mut self, rhs: Bytes) {
        *self = self.saturating_add(rhs);
    }
}

impl Sum for Bytes {
    fn sum<I: Iterator<Item = Bytes>>(iter: I) -> Bytes {
        iter.fold(Bytes::ZERO, |a, b| a + b)
    }
}

impl From<u64> for Bytes {
    fn from(v: u64) -> Self {
        Bytes(v)
    }
}

/// A data rate in bits per second.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize, TS,
)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct BitsPerSecond(#[ts(type = "number")] pub u64);

impl BitsPerSecond {
    /// One gigabit per second (decimal).
    pub const GBPS: BitsPerSecond = BitsPerSecond(1_000_000_000);

    /// Average rate of `bytes` transferred over `millis` milliseconds.
    /// Returns `None` for a zero interval (rate unavailable, not zero).
    pub fn from_transfer(bytes: Bytes, millis: u64) -> Option<BitsPerSecond> {
        if millis == 0 {
            return None;
        }
        let bits = u128::from(bytes.0) * 8 * 1000 / u128::from(millis);
        Some(BitsPerSecond(u64::try_from(bits).unwrap_or(u64::MAX)))
    }

    /// Returns the raw value.
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Human-readable decimal representation, e.g. `"940.00 Mbit/s"`.
    pub fn human(self) -> String {
        const UNITS: [&str; 4] = ["kbit/s", "Mbit/s", "Gbit/s", "Tbit/s"];
        if self.0 < 1000 {
            return format!("{} bit/s", self.0);
        }
        let mut value = self.0 as f64;
        let mut unit = "bit/s";
        for u in UNITS {
            if value < 1000.0 {
                break;
            }
            value /= 1000.0;
            unit = u;
        }
        format!("{value:.2} {unit}")
    }
}

impl fmt::Display for BitsPerSecond {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.human())
    }
}

/// Error returned when parsing a timestamp fails.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TimestampError {
    /// The text is not an RFC 3339 timestamp.
    #[error("invalid RFC 3339 timestamp: {0}")]
    Parse(String),
    /// The value is outside the representable range.
    #[error("timestamp out of range")]
    OutOfRange,
}

/// A UTC instant with millisecond precision (milliseconds since the Unix
/// epoch). Every persisted and transmitted time uses this type (LOG-001).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default, Serialize, Deserialize, TS,
)]
#[ts(export, export_to = crate::TS_EXPORT_DIR)]
pub struct UtcTimestamp(#[ts(type = "number")] pub i64);

impl UtcTimestamp {
    /// The Unix epoch.
    pub const EPOCH: UtcTimestamp = UtcTimestamp(0);

    /// Current time from the system clock.
    pub fn now() -> Self {
        Self::from_datetime(OffsetDateTime::now_utc())
    }

    /// From milliseconds since the epoch.
    pub const fn from_millis(ms: i64) -> Self {
        UtcTimestamp(ms)
    }

    /// From whole seconds since the epoch (saturating).
    pub const fn from_secs(secs: i64) -> Self {
        UtcTimestamp(secs.saturating_mul(1000))
    }

    /// Milliseconds since the epoch.
    pub const fn as_millis(self) -> i64 {
        self.0
    }

    /// Converts from a `time` date-time (any offset), truncating to ms.
    pub fn from_datetime(dt: OffsetDateTime) -> Self {
        let ms = dt.unix_timestamp_nanos() / 1_000_000;
        UtcTimestamp(i64::try_from(ms).unwrap_or(if ms < 0 { i64::MIN } else { i64::MAX }))
    }

    /// Converts to a UTC `time` date-time.
    pub fn to_datetime(self) -> Result<OffsetDateTime, TimestampError> {
        OffsetDateTime::from_unix_timestamp_nanos(i128::from(self.0) * 1_000_000)
            .map_err(|_| TimestampError::OutOfRange)
    }

    /// RFC 3339 with millisecond precision and a `Z` suffix, e.g.
    /// `"2026-12-13T10:15:30.250Z"`. Out-of-range values print the raw
    /// millisecond count with an `ms` suffix.
    pub fn to_rfc3339(self) -> String {
        match self.to_datetime() {
            Ok(dt) => format!(
                "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
                dt.year(),
                u8::from(dt.month()),
                dt.day(),
                dt.hour(),
                dt.minute(),
                dt.second(),
                dt.millisecond()
            ),
            Err(_) => format!("{}ms", self.0),
        }
    }

    /// Parses an RFC 3339 timestamp (any offset) into UTC milliseconds.
    pub fn parse_rfc3339(text: &str) -> Result<Self, TimestampError> {
        OffsetDateTime::parse(text, &Rfc3339)
            .map(Self::from_datetime)
            .map_err(|e| TimestampError::Parse(e.to_string()))
    }

    /// Adds milliseconds (saturating).
    pub const fn plus_millis(self, ms: i64) -> Self {
        UtcTimestamp(self.0.saturating_add(ms))
    }

    /// Adds seconds (saturating).
    pub const fn plus_secs(self, secs: i64) -> Self {
        self.plus_millis(secs.saturating_mul(1000))
    }

    /// Subtracts milliseconds (saturating).
    pub const fn minus_millis(self, ms: i64) -> Self {
        UtcTimestamp(self.0.saturating_sub(ms))
    }

    /// Milliseconds elapsed from `earlier` to `self` (negative if `earlier`
    /// is in the future), saturating.
    pub const fn millis_since(self, earlier: UtcTimestamp) -> i64 {
        self.0.saturating_sub(earlier.0)
    }

    /// Human-readable age relative to `now`, e.g. `"5 s ago"`, `"3 min ago"`,
    /// `"2 h ago"`, `"4 d ago"` or `"in 10 s"` for future instants.
    pub fn age_relative_to(self, now: UtcTimestamp) -> String {
        let delta = now.millis_since(self);
        let (abs, future) = if delta < 0 {
            (delta.unsigned_abs(), true)
        } else {
            (delta.unsigned_abs(), false)
        };
        let secs = abs / 1000;
        let text = if secs < 60 {
            format!("{secs} s")
        } else if secs < 3600 {
            format!("{} min", secs / 60)
        } else if secs < 86_400 {
            format!("{} h", secs / 3600)
        } else {
            format!("{} d", secs / 86_400)
        };
        if future {
            format!("in {text}")
        } else {
            format!("{text} ago")
        }
    }
}

impl fmt::Display for UtcTimestamp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc3339())
    }
}

impl FromStr for UtcTimestamp {
    type Err = TimestampError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Self::parse_rfc3339(s)
    }
}

/// Milliseconds per second.
pub const MS_PER_SEC: i64 = 1000;
/// Milliseconds per minute.
pub const MS_PER_MIN: i64 = 60 * MS_PER_SEC;
/// Milliseconds per hour.
pub const MS_PER_HOUR: i64 = 60 * MS_PER_MIN;
/// Milliseconds per day.
pub const MS_PER_DAY: i64 = 24 * MS_PER_HOUR;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;
    use proptest::prelude::*;

    #[test]
    fn byte_constants_and_constructors() {
        assert_eq!(Bytes::from_gib(32).get(), 34_359_738_368);
        assert_eq!(Bytes::from_gib(20).get(), 21_474_836_480);
        assert_eq!(Bytes::from_mib(1).get(), 1_048_576);
        assert_eq!(Bytes::from_kib(256).get(), 262_144);
        assert_eq!(Bytes::from_gib(u64::MAX), Bytes(u64::MAX));
        assert_eq!(Bytes::new(5).get(), 5);
        assert_eq!(Bytes::from(7u64), Bytes(7));
    }

    #[test]
    fn byte_arithmetic_saturates() {
        assert_eq!(Bytes(u64::MAX) + Bytes(1), Bytes(u64::MAX));
        assert_eq!(Bytes(1).saturating_sub(Bytes(2)), Bytes::ZERO);
        assert_eq!(Bytes(1).checked_add(Bytes(u64::MAX)), None);
        assert_eq!(Bytes(1).checked_add(Bytes(2)), Some(Bytes(3)));
        let mut b = Bytes(1);
        b += Bytes(2);
        assert_eq!(b, Bytes(3));
        let total: Bytes = [Bytes(1), Bytes(2), Bytes(3)].into_iter().sum();
        assert_eq!(total, Bytes(6));
        assert_eq!(Bytes(1000).percent(10), Bytes(100));
        assert_eq!(Bytes(1000).mul_ratio(1, 0), Bytes::ZERO);
        assert_eq!(Bytes(u64::MAX).mul_ratio(2, 1), Bytes(u64::MAX));
    }

    #[test]
    fn byte_formatting() {
        assert_eq!(Bytes(512).human(), "512 B");
        assert_eq!(Bytes(1536).human(), "1.50 KiB");
        assert_eq!(Bytes::from_gib(32).human(), "32.00 GiB");
        assert_eq!(Bytes(u64::MAX).human(), "16.00 EiB");
        assert_eq!(Bytes::from_gib(32).exact(), "34,359,738,368 bytes");
        assert_eq!(Bytes(0).exact(), "0 bytes");
        assert_eq!(Bytes(999).exact(), "999 bytes");
        assert_eq!(Bytes(1000).exact(), "1,000 bytes");
        assert_eq!(format!("{}", Bytes(2048)), "2.00 KiB");
    }

    #[test]
    fn rate_formatting_and_transfer() {
        assert_eq!(BitsPerSecond(999).human(), "999 bit/s");
        assert_eq!(BitsPerSecond::GBPS.human(), "1.00 Gbit/s");
        assert_eq!(BitsPerSecond(940_000_000).to_string(), "940.00 Mbit/s");
        assert_eq!(BitsPerSecond(u64::MAX).human(), "18446744.07 Tbit/s");
        assert_eq!(
            BitsPerSecond::from_transfer(Bytes(125_000_000), 1000),
            Some(BitsPerSecond::GBPS)
        );
        assert_eq!(BitsPerSecond::from_transfer(Bytes(1), 0), None);
        assert_eq!(
            BitsPerSecond::from_transfer(Bytes(u64::MAX), 1).map(|b| b.get()),
            Some(u64::MAX)
        );
    }

    #[test]
    fn timestamp_formatting_and_parsing() {
        let ts = UtcTimestamp::parse_rfc3339("2026-12-13T10:15:30.250Z").expect("parse");
        assert_eq!(ts.to_rfc3339(), "2026-12-13T10:15:30.250Z");
        assert_eq!(ts.to_string(), "2026-12-13T10:15:30.250Z");
        let with_offset: UtcTimestamp = "2026-12-13T11:15:30.250+01:00".parse().expect("parse");
        assert_eq!(with_offset, ts);
        assert!(UtcTimestamp::parse_rfc3339("yesterday").is_err());
        assert_eq!(UtcTimestamp::EPOCH.to_rfc3339(), "1970-01-01T00:00:00.000Z");
        assert_eq!(
            UtcTimestamp(i64::MAX).to_rfc3339(),
            format!("{}ms", i64::MAX)
        );
        assert_eq!(
            UtcTimestamp(i64::MAX).to_datetime(),
            Err(TimestampError::OutOfRange)
        );
        assert_eq!(UtcTimestamp::from_secs(2).as_millis(), 2000);
        assert_eq!(
            UtcTimestamp::from_millis(5).plus_secs(1).minus_millis(1),
            UtcTimestamp(1004)
        );
        assert_eq!(
            UtcTimestamp(i64::MAX).plus_millis(1),
            UtcTimestamp(i64::MAX)
        );
        assert!(
            UtcTimestamp::now() > UtcTimestamp::parse_rfc3339("2020-01-01T00:00:00Z").expect("p")
        );
        let far = OffsetDateTime::from_unix_timestamp(253_402_300_799).expect("max");
        assert!(UtcTimestamp::from_datetime(far).as_millis() > 0);
    }

    #[test]
    fn timestamp_relative_age() {
        let now = UtcTimestamp::from_secs(1_000_000);
        assert_eq!(now.minus_millis(5_000).age_relative_to(now), "5 s ago");
        assert_eq!(
            now.minus_millis(3 * MS_PER_MIN).age_relative_to(now),
            "3 min ago"
        );
        assert_eq!(
            now.minus_millis(2 * MS_PER_HOUR).age_relative_to(now),
            "2 h ago"
        );
        assert_eq!(
            now.minus_millis(4 * MS_PER_DAY).age_relative_to(now),
            "4 d ago"
        );
        assert_eq!(now.plus_millis(10_000).age_relative_to(now), "in 10 s");
        assert_eq!(now.millis_since(now.minus_millis(7)), 7);
    }

    #[test]
    fn units_serialize_as_numbers() {
        assert_eq!(serde_json::to_string(&Bytes(5)).expect("ser"), "5");
        assert_eq!(serde_json::to_string(&UtcTimestamp(-5)).expect("ser"), "-5");
        assert_eq!(serde_json::to_string(&BitsPerSecond(9)).expect("ser"), "9");
        json_round_trip(&Bytes(u64::MAX));
        json_round_trip(&UtcTimestamp(1_765_000_000_000));
        json_round_trip(&BitsPerSecond(1));
    }

    proptest! {
        #[test]
        fn prop_timestamp_rfc3339_round_trip(ms in -62_135_596_800_000i64..253_402_300_799_999i64) {
            let ts = UtcTimestamp(ms);
            let text = ts.to_rfc3339();
            prop_assert_eq!(UtcTimestamp::parse_rfc3339(&text).expect("parse"), ts);
        }

        #[test]
        fn prop_bytes_add_never_panics(a in any::<u64>(), b in any::<u64>()) {
            let s = Bytes(a) + Bytes(b);
            prop_assert!(s >= Bytes(a.max(b)));
            prop_assert!(Bytes(a).saturating_sub(Bytes(b)) <= Bytes(a));
        }

        #[test]
        fn prop_percent_bounded(a in any::<u64>(), pct in 0u64..=100) {
            prop_assert!(Bytes(a).percent(pct) <= Bytes(a));
        }
    }
}
