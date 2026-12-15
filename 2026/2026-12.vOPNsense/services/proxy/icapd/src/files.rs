//! Requirements: SEC-002, AV-006, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42448f78-c241-42aa-be13-da2d23b76e29
//!
//! State files written by `vop-guestd` and read by icapd on demand: the
//! approved drop policy, the current verdict versions and the probe arm
//! state (JSON), reloaded when their identity (inode, ctime, mtime, size)
//! changes, or when the bytes differ while the file is "racily clean"
//! (modified within [`RACY_WINDOW`] of the cached read, where a same-size
//! rewrite can keep every timestamp); and the probe MAC key and CA
//! fingerprint files.

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use vop_contracts::probe::{PROBE_KEY_MIN_LEN, normalize_fp};
use vop_domain::Secret;

/// Errors reading a state file.
#[derive(Debug, thiserror::Error)]
pub enum FileError {
    /// Missing or unreadable.
    #[error("cannot read {path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// Malformed JSON.
    #[error("malformed {path}: {source}")]
    Json {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: serde_json::Error,
    },
    /// Content invalid.
    #[error("invalid {path}: {msg}")]
    Invalid {
        /// Path.
        path: PathBuf,
        /// Reason.
        msg: &'static str,
    },
}

/// A file whose modification time is this close to (or after) the time it
/// was read is re-read and compared by content.
pub const RACY_WINDOW: Duration = Duration::from_secs(2);

/// File identity used for change detection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    mtime: SystemTime,
    len: u64,
    ino: u64,
    dev: u64,
    ctime: (i64, i64),
}

impl Stamp {
    fn of(md: &std::fs::Metadata) -> Self {
        #[cfg(unix)]
        let (ino, dev, ctime) = {
            use std::os::unix::fs::MetadataExt;
            (md.ino(), md.dev(), (md.ctime(), md.ctime_nsec()))
        };
        #[cfg(not(unix))]
        let (ino, dev, ctime) = (0, 0, (0, 0));
        Stamp {
            mtime: md.modified().unwrap_or(SystemTime::UNIX_EPOCH),
            len: md.len(),
            ino,
            dev,
            ctime,
        }
    }
}

struct Entry<T> {
    stamp: Stamp,
    read_at: SystemTime,
    digest: [u8; 32],
    value: Arc<T>,
}

type Cached<T> = Option<Entry<T>>;

fn digest(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}

/// A JSON file reloaded when it changes.
pub struct JsonFile<T> {
    path: PathBuf,
    cache: Mutex<Cached<T>>,
}

impl<T: DeserializeOwned> JsonFile<T> {
    /// Watches `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        JsonFile {
            path: path.into(),
            cache: Mutex::new(None),
        }
    }

    /// Path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Forgets the cached content: the next [`JsonFile::get`] reads and
    /// parses the file again (explicit reload, SIGHUP).
    pub fn invalidate(&self) {
        *self.cache.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }

    /// Current content (re-read if changed).
    pub fn get(&self) -> Result<Arc<T>, FileError> {
        let io = |source| FileError::Io {
            path: self.path.clone(),
            source,
        };
        let md = std::fs::metadata(&self.path).map_err(io)?;
        let stamp = Stamp::of(&md);
        let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(e) = cache.as_ref()
            && e.stamp == stamp
            && !racy(stamp.mtime, e.read_at)
        {
            return Ok(e.value.clone());
        }
        let read_at = SystemTime::now();
        let bytes = std::fs::read(&self.path).map_err(io)?;
        let d = digest(&bytes);
        if let Some(e) = cache.as_mut()
            && e.digest == d
        {
            e.stamp = stamp;
            e.read_at = read_at;
            return Ok(e.value.clone());
        }
        let v: T = serde_json::from_slice(&bytes).map_err(|source| FileError::Json {
            path: self.path.clone(),
            source,
        })?;
        let v = Arc::new(v);
        *cache = Some(Entry {
            stamp,
            read_at,
            digest: d,
            value: v.clone(),
        });
        Ok(v)
    }
}

/// True if a file modified at `mtime` may have changed again after a read
/// at `read_at` without any timestamp moving (coarse timestamp granularity).
fn racy(mtime: SystemTime, read_at: SystemTime) -> bool {
    mtime + RACY_WINDOW >= read_at
}

/// Loads the probe MAC key: lowercase/uppercase hex text (≥ 64 hex
/// characters) or raw bytes (≥ 32 bytes).
pub fn load_probe_key(path: &Path) -> Result<Secret<Vec<u8>>, FileError> {
    let bytes = std::fs::read(path).map_err(|source| FileError::Io {
        path: path.to_owned(),
        source,
    })?;
    let text = std::str::from_utf8(&bytes).ok().map(str::trim);
    let key = match text {
        Some(t)
            if t.len() >= 2 * PROBE_KEY_MIN_LEN
                && t.len().is_multiple_of(2)
                && t.bytes().all(|b| b.is_ascii_hexdigit()) =>
        {
            hex::decode(t).map_err(|_| FileError::Invalid {
                path: path.to_owned(),
                msg: "bad hex",
            })?
        }
        _ => bytes,
    };
    if key.len() < PROBE_KEY_MIN_LEN {
        return Err(FileError::Invalid {
            path: path.to_owned(),
            msg: "probe key too short",
        });
    }
    Ok(Secret::new(key))
}

/// Loads the CA fingerprint file (first token; colons allowed).
pub fn load_ca_fp(path: &Path) -> Result<String, FileError> {
    let text = std::fs::read_to_string(path).map_err(|source| FileError::Io {
        path: path.to_owned(),
        source,
    })?;
    let token = text.split_whitespace().next().unwrap_or("");
    normalize_fp(token).map_err(|_| FileError::Invalid {
        path: path.to_owned(),
        msg: "not a SHA-256 fingerprint",
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_domain::security::VerdictVersions;

    #[test]
    fn json_file_reloads_on_change() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.json");
        let f: JsonFile<VerdictVersions> = JsonFile::new(&p);
        assert!(matches!(f.get(), Err(FileError::Io { .. })));
        std::fs::write(
            &p,
            r#"{"payload_rules_version":"r1","av_sig_version":"a","policy_version":"p"}"#,
        )
        .unwrap();
        assert_eq!(f.get().unwrap().payload_rules_version, "r1");
        assert_eq!(f.get().unwrap().payload_rules_version, "r1");
        // Same length, rewritten in place within the timestamp granularity.
        std::fs::write(
            &p,
            r#"{"payload_rules_version":"r2","av_sig_version":"a","policy_version":"p"}"#,
        )
        .unwrap();
        assert_eq!(f.get().unwrap().payload_rules_version, "r2");
        // Atomic replace (new inode), same length.
        let tmp = dir.path().join("v.tmp");
        std::fs::write(
            &tmp,
            r#"{"payload_rules_version":"r3","av_sig_version":"a","policy_version":"p"}"#,
        )
        .unwrap();
        std::fs::rename(&tmp, &p).unwrap();
        assert_eq!(f.get().unwrap().payload_rules_version, "r3");
        std::fs::write(
            &p,
            r#"{"payload_rules_version":"r22","av_sig_version":"a","policy_version":"p"}"#,
        )
        .unwrap();
        assert_eq!(f.get().unwrap().payload_rules_version, "r22");
        std::fs::write(&p, "nope").unwrap();
        assert!(matches!(f.get(), Err(FileError::Json { .. })));
        assert_eq!(f.path(), p.as_path());
        std::fs::write(
            &p,
            r#"{"payload_rules_version":"r9","av_sig_version":"a","policy_version":"p"}"#,
        )
        .unwrap();
        let a = f.get().unwrap();
        f.invalidate();
        let b = f.get().unwrap();
        assert!(!Arc::ptr_eq(&a, &b), "re-parsed after invalidate");
    }

    #[test]
    fn stable_old_file_is_served_from_cache() {
        let now = SystemTime::now();
        assert!(racy(now, now));
        assert!(racy(now - Duration::from_secs(1), now));
        assert!(!racy(now - Duration::from_secs(10), now));
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("v.json");
        std::fs::write(
            &p,
            r#"{"payload_rules_version":"r1","av_sig_version":"a","policy_version":"p"}"#,
        )
        .unwrap();
        let old = std::fs::File::options().write(true).open(&p).unwrap();
        old.set_modified(now - Duration::from_secs(3600)).unwrap();
        drop(old);
        let f: JsonFile<VerdictVersions> = JsonFile::new(&p);
        let a = f.get().unwrap();
        let b = f.get().unwrap();
        assert!(Arc::ptr_eq(&a, &b), "unchanged file is not re-parsed");
    }

    #[test]
    fn probe_key_and_fp() {
        let dir = tempfile::tempdir().unwrap();
        let k = dir.path().join("k");
        std::fs::write(&k, format!("{}\n", "ab".repeat(32))).unwrap();
        assert_eq!(load_probe_key(&k).unwrap().expose(), &vec![0xab; 32]);
        std::fs::write(&k, [9u8; 40]).unwrap();
        assert_eq!(load_probe_key(&k).unwrap().expose().len(), 40);
        std::fs::write(&k, b"short").unwrap();
        assert!(matches!(load_probe_key(&k), Err(FileError::Invalid { .. })));
        assert!(load_probe_key(&dir.path().join("none")).is_err());
        let fp = dir.path().join("fp");
        std::fs::write(&fp, format!("{}  ca.crt\n", "AB:".repeat(31) + "AB")).unwrap();
        assert_eq!(load_ca_fp(&fp).unwrap(), "ab".repeat(32));
        std::fs::write(&fp, "xyz").unwrap();
        assert!(load_ca_fp(&fp).is_err());
        assert!(load_ca_fp(&dir.path().join("none")).is_err());
    }
}
