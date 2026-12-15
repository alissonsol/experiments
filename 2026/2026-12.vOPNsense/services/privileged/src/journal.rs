//! Requirements: APP-002, LOG-002, CFG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d82b1b-cc47-4249-8347-27ac3fa76791
//!
//! Privileged journal (design 8): append-only JSON Lines, one
//! [`JournalEntry`] per request, file mode `0600` (root only), rotated by
//! size into `<path>.1` … `<path>.<keep>`, and read back with
//! [`Journal::read_since`] for the `ReadJournal` operation.
//!
//! Entry details are passed through [`Redactor`] first: registered secret
//! values (for example the PPPoE password read during fallback activation)
//! and `password=`/`secret:`-style assignments are replaced by `***`.

use once_cell::sync::Lazy;
use regex::Regex;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use vop_contracts::privileged::JournalEntry;
use vop_domain::secret::REDACTED;
use vop_domain::units::UtcTimestamp;

/// Maximum number of entries returned by one read.
pub const MAX_READ_ENTRIES: usize = 2000;
/// Maximum length of a journaled detail string.
pub const MAX_DETAIL_LEN: usize = 4096;

/// `key=value` / `key: value` assignments of secret-looking keys.
static ASSIGN_RE: Lazy<Option<Regex>> = Lazy::new(|| {
    Regex::new(r#"(?i)\b(password|passwd|secret|token|psk|passphrase)("?\s*[=:]\s*)("[^"]*"|\S+)"#)
        .ok()
});
/// pppd option style: `password "value"`.
static OPTION_RE: Lazy<Option<Regex>> =
    Lazy::new(|| Regex::new(r#"(?i)\b(password|passwd)(\s+)("[^"]*")"#).ok());

/// Removes secrets from free text.
#[derive(Debug, Clone, Default)]
pub struct Redactor {
    secrets: Vec<String>,
}

impl Redactor {
    /// An empty redactor (pattern redaction only).
    pub fn new() -> Self {
        Redactor::default()
    }

    /// Registers a secret value; occurrences are replaced by `***`. Values
    /// shorter than 3 characters are ignored (too unspecific).
    pub fn add_secret(&mut self, value: &str) {
        if value.len() >= 3 && !self.secrets.iter().any(|s| s == value) {
            self.secrets.push(value.to_owned());
            // replace longer secrets first so substrings do not break them
            self.secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
        }
    }

    /// Redacts `text`.
    pub fn redact(&self, text: &str) -> String {
        let mut out = text.to_owned();
        for s in &self.secrets {
            out = out.replace(s.as_str(), REDACTED);
        }
        for re in [&ASSIGN_RE, &OPTION_RE]
            .into_iter()
            .filter_map(|r| r.as_ref())
        {
            out = re
                .replace_all(&out, |c: &regex::Captures<'_>| {
                    format!("{}{}{REDACTED}", &c[1], &c[2])
                })
                .into_owned();
        }
        out
    }
}

/// Journal errors.
#[derive(Debug, thiserror::Error)]
pub enum JournalError {
    /// I/O failure.
    #[error("journal {path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: io::Error,
    },
    /// Serialization failure.
    #[error("journal entry serialization: {0}")]
    Serialize(String),
}

/// Append-only JSONL journal with size-based rotation.
#[derive(Debug)]
pub struct Journal {
    path: PathBuf,
    max_bytes: u64,
    keep: usize,
    lock: Mutex<()>,
}

impl Journal {
    /// A journal at `path`, rotated above `max_bytes`, keeping `keep`
    /// rotated files (at least 1).
    pub fn new(path: PathBuf, max_bytes: u64, keep: usize) -> Self {
        Journal {
            path,
            max_bytes: max_bytes.max(1024),
            keep: keep.max(1),
            lock: Mutex::new(()),
        }
    }

    /// Journal path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    fn rotated(&self, n: usize) -> PathBuf {
        let mut s = self.path.as_os_str().to_owned();
        s.push(format!(".{n}"));
        PathBuf::from(s)
    }

    fn io_err(&self, source: io::Error) -> JournalError {
        JournalError::Io {
            path: self.path.clone(),
            source,
        }
    }

    fn rotate(&self) -> io::Result<()> {
        for n in (1..self.keep).rev() {
            let from = self.rotated(n);
            if from.exists() {
                fs::rename(&from, self.rotated(n + 1))?;
            }
        }
        fs::rename(&self.path, self.rotated(1))
    }

    /// Appends one entry (its detail is truncated to [`MAX_DETAIL_LEN`];
    /// callers redact beforehand).
    pub fn append(&self, entry: &JournalEntry) -> Result<(), JournalError> {
        let mut entry = entry.clone();
        if entry.detail.len() > MAX_DETAIL_LEN {
            let mut end = MAX_DETAIL_LEN;
            while !entry.detail.is_char_boundary(end) {
                end -= 1;
            }
            entry.detail.truncate(end);
            entry.detail.push('…');
        }
        let mut line =
            serde_json::to_string(&entry).map_err(|e| JournalError::Serialize(e.to_string()))?;
        line.push('\n');
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(dir) = self.path.parent() {
            fs::create_dir_all(dir).map_err(|e| self.io_err(e))?;
        }
        if let Ok(meta) = fs::symlink_metadata(&self.path)
            && meta.len() + line.len() as u64 > self.max_bytes
        {
            self.rotate().map_err(|e| self.io_err(e))?;
        }
        let mut f = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&self.path)
            .map_err(|e| self.io_err(e))?;
        f.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|e| self.io_err(e))?;
        f.write_all(line.as_bytes()).map_err(|e| self.io_err(e))?;
        f.sync_data().map_err(|e| self.io_err(e))
    }

    /// Entries with `ts >= since` (all when `None`), oldest first, at most
    /// `limit` (the most recent ones). Unparseable lines are skipped.
    pub fn read_since(
        &self,
        since: Option<UtcTimestamp>,
        limit: usize,
    ) -> Result<Vec<JournalEntry>, JournalError> {
        let _guard = self
            .lock
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut files: Vec<PathBuf> = (1..=self.keep).rev().map(|n| self.rotated(n)).collect();
        files.push(self.path.clone());
        let mut out = Vec::new();
        for f in files {
            let file = match OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(&f)
            {
                Ok(file) => file,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => return Err(self.io_err(e)),
            };
            for line in BufReader::new(file).lines() {
                let line = line.map_err(|e| self.io_err(e))?;
                if let Ok(entry) = serde_json::from_str::<JournalEntry>(&line)
                    && since.is_none_or(|s| entry.ts >= s)
                {
                    out.push(entry);
                }
            }
        }
        let limit = limit.min(MAX_READ_ENTRIES);
        if out.len() > limit {
            out.drain(..out.len() - limit);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_contracts::privileged::JournalOutcome;

    fn entry(ts: i64, detail: &str) -> JournalEntry {
        JournalEntry {
            ts: UtcTimestamp::from_millis(ts),
            request_id: format!("r{ts}"),
            peer_uid: 1000,
            op: "capture_host_network".into(),
            op_hash: "00".repeat(32),
            approval_present: false,
            outcome: JournalOutcome::Applied,
            detail: detail.into(),
        }
    }

    #[test]
    fn redaction() {
        let mut r = Redactor::new();
        r.add_secret("s3cr3t-pw");
        r.add_secret("ab");
        r.add_secret("s3cr3t-pw");
        assert_eq!(
            r.redact("pppd: auth with s3cr3t-pw failed"),
            "pppd: auth with *** failed"
        );
        assert_eq!(r.redact("password \"hunter2\" x"), "password *** x");
        assert_eq!(r.redact("PSK=abc; token: xyz"), "PSK=*** token: ***");
        assert_eq!(r.redact("nothing here"), "nothing here");
        assert_eq!(
            r.redact("approval token already used"),
            "approval token already used"
        );
    }

    #[test]
    fn append_rotate_read() {
        let d = tempfile::tempdir().expect("tmp");
        let j = Journal::new(d.path().join("sub/j.jsonl"), 1024, 2);
        assert!(j.read_since(None, 10).expect("empty").is_empty());
        for i in 0..40 {
            j.append(&entry(i, "x")).expect("append");
        }
        let meta = fs::metadata(j.path()).expect("meta");
        assert_eq!(meta.permissions().mode() & 0o777, 0o600);
        assert!(meta.len() <= 1024);
        assert!(j.rotated(1).exists());
        assert!(j.rotated(2).exists());
        assert!(!j.rotated(3).exists());
        let all = j.read_since(None, 1000).expect("read");
        assert!(!all.is_empty() && all.len() < 40);
        assert_eq!(all.last().map(|e| e.ts.as_millis()), Some(39));
        assert!(all.windows(2).all(|w| w[0].ts <= w[1].ts));
        let recent = j
            .read_since(Some(UtcTimestamp::from_millis(37)), 1000)
            .expect("since");
        assert_eq!(recent.len(), 3);
        assert_eq!(j.read_since(None, 2).expect("limit").len(), 2);
    }

    #[test]
    fn long_detail_truncated_and_garbage_skipped() {
        let d = tempfile::tempdir().expect("tmp");
        let j = Journal::new(d.path().join("j.jsonl"), 1 << 20, 1);
        j.append(&entry(1, &"é".repeat(5000))).expect("append");
        fs::OpenOptions::new()
            .append(true)
            .open(j.path())
            .and_then(|mut f| f.write_all(b"not json\n"))
            .expect("garbage");
        let e = j.read_since(None, 10).expect("read");
        assert_eq!(e.len(), 1);
        assert!(e[0].detail.len() <= MAX_DETAIL_LEN + 4);
    }

    #[test]
    fn errors_reported() {
        let d = tempfile::tempdir().expect("tmp");
        // journal path is a directory: append fails
        let j = Journal::new(d.path().to_path_buf(), 1 << 20, 1);
        let err = j.append(&entry(1, "x")).err().map(|e| e.to_string());
        assert!(err.is_some());
        // rotated file unreadable as directory is skipped only when missing
        fs::create_dir(d.path().join("k.1")).expect("dir");
        let j2 = Journal::new(d.path().join("k"), 1 << 20, 1);
        assert!(j2.read_since(None, 10).is_err());
    }
}
