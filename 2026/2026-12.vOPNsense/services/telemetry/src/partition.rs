//! Requirements: LOG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f30dc4-645d-4cbd-8c31-1ce085312baf
//!
//! Daily partition naming. Each UTC day of telemetry lives in its own
//! SQLite file `telemetry/YYYY/MM/DD.db` (design 19), so retention removes
//! whole days by deleting files and time-range queries open only the days
//! they cover.

use std::fmt;
use std::path::{Path, PathBuf};
use time::{Date, Month, OffsetDateTime};
use vop_domain::UtcTimestamp;

use crate::error::{TelemetryError, TelemetryResult};

/// Milliseconds per day.
pub const DAY_MS: i64 = 86_400_000;

/// A UTC calendar day identifying one partition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PartitionDay(Date);

impl PartitionDay {
    /// The day containing `ts` (UTC).
    pub fn of(ts: UtcTimestamp) -> TelemetryResult<Self> {
        let dt = OffsetDateTime::from_unix_timestamp(ts.as_millis().div_euclid(1000))
            .map_err(|_| TelemetryError::TimestampOutOfRange(ts.as_millis()))?;
        Ok(PartitionDay(dt.date()))
    }

    /// Builds a day from its calendar parts.
    pub fn from_ymd(year: i32, month: u8, day: u8) -> Option<Self> {
        let m = Month::try_from(month).ok()?;
        Date::from_calendar_date(year, m, day)
            .ok()
            .map(PartitionDay)
    }

    /// Calendar parts `(year, month, day)`.
    pub fn ymd(self) -> (i32, u8, u8) {
        (self.0.year(), u8::from(self.0.month()), self.0.day())
    }

    /// Julian day number (a dense ordinal used in cursors).
    pub fn ordinal(self) -> i32 {
        self.0.to_julian_day()
    }

    /// Inverse of [`PartitionDay::ordinal`].
    pub fn from_ordinal(n: i32) -> Option<Self> {
        Date::from_julian_day(n).ok().map(PartitionDay)
    }

    /// First millisecond of the day.
    pub fn start(self) -> UtcTimestamp {
        UtcTimestamp(i64::from(self.ordinal() - UNIX_EPOCH_JULIAN) * DAY_MS)
    }

    /// First millisecond of the following day (exclusive end).
    pub fn end(self) -> UtcTimestamp {
        UtcTimestamp(self.start().as_millis() + DAY_MS)
    }

    /// The previous day.
    pub fn prev(self) -> Option<Self> {
        self.0.previous_day().map(PartitionDay)
    }

    /// The next day.
    pub fn next(self) -> Option<Self> {
        self.0.next_day().map(PartitionDay)
    }

    /// Relative file path `YYYY/MM/DD.db`.
    pub fn rel_path(self) -> PathBuf {
        let (y, m, d) = self.ymd();
        PathBuf::from(format!("{y:04}"))
            .join(format!("{m:02}"))
            .join(format!("{d:02}.db"))
    }

    /// Absolute database path below `root`.
    pub fn db_path(self, root: &Path) -> PathBuf {
        root.join(self.rel_path())
    }

    /// The database file plus its `-wal` and `-shm` companions.
    pub fn files(self, root: &Path) -> [PathBuf; 3] {
        let db = self.db_path(root);
        let mut wal = db.clone().into_os_string();
        wal.push("-wal");
        let mut shm = db.clone().into_os_string();
        shm.push("-shm");
        [db, PathBuf::from(wal), PathBuf::from(shm)]
    }

    /// Parses a relative path `YYYY/MM/DD.db`.
    pub fn from_rel_path(rel: &Path) -> Option<Self> {
        let parts: Vec<String> = rel
            .iter()
            .map(|c| c.to_string_lossy().into_owned())
            .collect();
        let [y, m, f] = parts.as_slice() else {
            return None;
        };
        let d = f.strip_suffix(".db")?;
        if y.len() != 4 || m.len() != 2 || d.len() != 2 {
            return None;
        }
        let day = Self::from_ymd(y.parse().ok()?, m.parse().ok()?, d.parse().ok()?)?;
        (day.rel_path() == rel).then_some(day)
    }

    /// Scans `root` for partition files, oldest first. Unrelated files and
    /// directories are ignored.
    pub fn scan(root: &Path) -> TelemetryResult<Vec<PartitionDay>> {
        let mut out = Vec::new();
        for y in read_dir_sorted(root)? {
            if !y.is_dir() {
                continue;
            }
            for m in read_dir_sorted(&y)? {
                if !m.is_dir() {
                    continue;
                }
                for f in read_dir_sorted(&m)? {
                    if let Ok(rel) = f.strip_prefix(root)
                        && let Some(day) = Self::from_rel_path(rel)
                    {
                        out.push(day);
                    }
                }
            }
        }
        out.sort();
        Ok(out)
    }
}

/// Julian day number of 1970-01-01.
const UNIX_EPOCH_JULIAN: i32 = 2_440_588;

fn read_dir_sorted(dir: &Path) -> TelemetryResult<Vec<PathBuf>> {
    let rd = match std::fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(TelemetryError::io(dir, e)),
    };
    let mut v = Vec::new();
    for entry in rd {
        let entry = entry.map_err(|e| TelemetryError::io(dir, e))?;
        v.push(entry.path());
    }
    v.sort();
    Ok(v)
}

impl fmt::Display for PartitionDay {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (y, m, d) = self.ymd();
        write!(f, "{y:04}-{m:02}-{d:02}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn day_math() {
        let ts = UtcTimestamp::parse_rfc3339("2026-12-13T23:59:59.999Z").expect("ts");
        let d = PartitionDay::of(ts).expect("day");
        assert_eq!(d.ymd(), (2026, 12, 13));
        assert_eq!(d.to_string(), "2026-12-13");
        assert_eq!(d.end().as_millis(), ts.as_millis() + 1);
        assert_eq!(PartitionDay::of(d.end()).expect("d").ymd(), (2026, 12, 14));
        assert_eq!(d.next().and_then(PartitionDay::prev), Some(d));
        assert_eq!(PartitionDay::from_ordinal(d.ordinal()), Some(d));
        assert_eq!(
            PartitionDay::of(UtcTimestamp(0)).expect("e").start(),
            UtcTimestamp(0)
        );
        assert_eq!(
            PartitionDay::of(UtcTimestamp(-1)).expect("e").ymd(),
            (1969, 12, 31)
        );
        assert!(PartitionDay::of(UtcTimestamp(i64::MAX)).is_err());
        assert!(PartitionDay::from_ymd(2026, 13, 1).is_none());
    }

    #[test]
    fn paths_and_scan() {
        let d = PartitionDay::from_ymd(2026, 1, 2).expect("d");
        assert_eq!(d.rel_path(), PathBuf::from("2026/01/02.db"));
        let files = d.files(Path::new("/r"));
        assert_eq!(files[1], PathBuf::from("/r/2026/01/02.db-wal"));
        assert_eq!(files[2], PathBuf::from("/r/2026/01/02.db-shm"));
        assert_eq!(
            PartitionDay::from_rel_path(Path::new("2026/01/02.db")),
            Some(d)
        );
        assert_eq!(PartitionDay::from_rel_path(Path::new("2026/1/02.db")), None);
        assert_eq!(
            PartitionDay::from_rel_path(Path::new("2026/01/02.txt")),
            None
        );
        assert_eq!(
            PartitionDay::from_rel_path(Path::new("2026/02/30.db")),
            None
        );
        assert_eq!(
            PartitionDay::from_rel_path(Path::new("x/2026/01/02.db")),
            None
        );

        let tmp = tempfile::tempdir().expect("tmp");
        assert!(
            PartitionDay::scan(&tmp.path().join("missing"))
                .expect("scan")
                .is_empty()
        );
        for rel in [
            "2026/01/02.db",
            "2025/12/31.db",
            "2026/01/02.db-wal",
            "2026/01/notes.txt",
        ] {
            let p = tmp.path().join(rel);
            std::fs::create_dir_all(p.parent().expect("parent")).expect("mkdir");
            std::fs::write(p, b"").expect("write");
        }
        std::fs::create_dir_all(tmp.path().join("exports")).expect("mkdir");
        std::fs::write(tmp.path().join("checkpoint.json"), b"{}").expect("write");
        std::fs::write(tmp.path().join("2026/stray"), b"").expect("write");
        let days = PartitionDay::scan(tmp.path()).expect("scan");
        assert_eq!(
            days,
            vec![PartitionDay::from_ymd(2025, 12, 31).expect("d"), d]
        );
    }
}
