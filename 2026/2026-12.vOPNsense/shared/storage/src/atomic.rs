//! Requirements: DAT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ef3ee2-922b-42f3-9c26-73ee91e571fc
//! Crash-safe file replacement: write a temporary file in the destination
//! directory, `fsync` it, `rename` it over the target and `fsync` the
//! directory. A crash at any point leaves either the old or the new content,
//! never a torn file. Leftover temporary files are removed on error and can be
//! swept with [`cleanup_stale_temps`].

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::error::{StorageError, StorageResult};

/// Suffix carried by every temporary file this module creates.
pub const TEMP_SUFFIX: &str = ".vop-tmp";

/// Default mode for files written atomically (owner rw, group r).
pub const DEFAULT_MODE: u32 = 0o640;

/// Writes `data` to `path` atomically with [`DEFAULT_MODE`].
pub fn atomic_write(path: &Path, data: &[u8]) -> StorageResult<()> {
    atomic_write_mode(path, data, DEFAULT_MODE)
}

/// Writes `data` to `path` atomically and sets the permission bits to `mode`.
///
/// The parent directory must exist. On any failure the temporary file is
/// removed and the previous content of `path` is untouched.
pub fn atomic_write_mode(path: &Path, data: &[u8], mode: u32) -> StorageResult<()> {
    let dir = parent_dir(path)?;
    let file_name = path
        .file_name()
        .ok_or_else(|| StorageError::InvalidInput(format!("{} has no file name", path.display())))?
        .to_string_lossy()
        .into_owned();
    let mut tmp = tempfile::Builder::new()
        .prefix(&format!(".{file_name}."))
        .suffix(TEMP_SUFFIX)
        .tempfile_in(&dir)
        .map_err(|e| StorageError::io(&dir, e))?;
    let tmp_path = tmp.path().to_path_buf();
    tmp.write_all(data)
        .and_then(|()| {
            tmp.as_file()
                .set_permissions(fs::Permissions::from_mode(mode))
        })
        .and_then(|()| tmp.as_file().sync_all())
        .map_err(|e| StorageError::io(&tmp_path, e))?;
    // On failure `persist` hands the temp file back; dropping it deletes it.
    tmp.persist(path)
        .map_err(|e| StorageError::io(path, e.error))?;
    fsync_dir(&dir)
}

/// Serializes `value` as pretty JSON and writes it atomically.
pub fn atomic_write_json<T: Serialize>(path: &Path, value: &T, mode: u32) -> StorageResult<()> {
    let mut data = serde_json::to_vec_pretty(value).map_err(|e| StorageError::format(path, e))?;
    data.push(b'\n');
    atomic_write_mode(path, &data, mode)
}

/// Serializes `value` as TOML and writes it atomically.
pub fn atomic_write_toml<T: Serialize>(path: &Path, value: &T, mode: u32) -> StorageResult<()> {
    let text = toml::to_string_pretty(value).map_err(|e| StorageError::format(path, e))?;
    atomic_write_mode(path, text.as_bytes(), mode)
}

/// Reads and parses a JSON file.
pub fn read_json<T: DeserializeOwned>(path: &Path) -> StorageResult<T> {
    let data = fs::read(path).map_err(|e| StorageError::io(path, e))?;
    serde_json::from_slice(&data).map_err(|e| StorageError::format(path, e))
}

/// Reads and parses a TOML file.
pub fn read_toml<T: DeserializeOwned>(path: &Path) -> StorageResult<T> {
    let text = fs::read_to_string(path).map_err(|e| StorageError::io(path, e))?;
    toml::from_str(&text).map_err(|e| StorageError::format(path, e))
}

/// `fsync`s a directory so that a preceding rename is durable.
pub fn fsync_dir(dir: &Path) -> StorageResult<()> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| StorageError::io(dir, e))
}

/// Removes temporary files left in `dir` by an interrupted atomic write.
/// Returns the removed paths. Only files matching `.<name>.<random>.vop-tmp`
/// are touched.
pub fn cleanup_stale_temps(dir: &Path) -> StorageResult<Vec<PathBuf>> {
    let mut removed = Vec::new();
    let entries = fs::read_dir(dir).map_err(|e| StorageError::io(dir, e))?;
    for entry in entries {
        let entry = entry.map_err(|e| StorageError::io(dir, e))?;
        let name = entry.file_name();
        let name = name.to_string_lossy();
        let is_file = entry.file_type().map(|t| t.is_file()).unwrap_or(false);
        if is_file && name.starts_with('.') && name.ends_with(TEMP_SUFFIX) {
            let p = entry.path();
            fs::remove_file(&p).map_err(|e| StorageError::io(&p, e))?;
            removed.push(p);
        }
    }
    if !removed.is_empty() {
        fsync_dir(dir)?;
    }
    Ok(removed)
}

fn parent_dir(path: &Path) -> StorageResult<PathBuf> {
    match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => Ok(p.to_path_buf()),
        _ => Ok(PathBuf::from(".")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::Deserialize;

    #[derive(Debug, Serialize, Deserialize, PartialEq)]
    struct Doc {
        name: String,
        n: u32,
    }

    fn temps(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .map(|rd| {
                rd.filter_map(Result::ok)
                    .map(|e| e.file_name().to_string_lossy().into_owned())
                    .filter(|n| n.ends_with(TEMP_SUFFIX))
                    .collect()
            })
            .unwrap_or_default()
    }

    #[test]
    fn writes_and_replaces_with_mode() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("a.txt");
        atomic_write(&p, b"one").unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"one");
        atomic_write_mode(&p, b"two", 0o600).unwrap();
        assert_eq!(fs::read(&p).unwrap(), b"two");
        let mode = fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(temps(dir.path()).is_empty());
    }

    #[test]
    fn json_and_toml_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let doc = Doc {
            name: "x".into(),
            n: 7,
        };
        let j = dir.path().join("d.json");
        let t = dir.path().join("d.toml");
        atomic_write_json(&j, &doc, 0o640).unwrap();
        atomic_write_toml(&t, &doc, 0o640).unwrap();
        assert_eq!(read_json::<Doc>(&j).unwrap(), doc);
        assert_eq!(read_toml::<Doc>(&t).unwrap(), doc);
        fs::write(&j, b"{not json").unwrap();
        assert!(matches!(
            read_json::<Doc>(&j),
            Err(StorageError::Format { .. })
        ));
        fs::write(&t, b"= broken").unwrap();
        assert!(matches!(
            read_toml::<Doc>(&t),
            Err(StorageError::Format { .. })
        ));
        assert!(matches!(
            read_json::<Doc>(&dir.path().join("missing")),
            Err(StorageError::Io { .. })
        ));
        assert!(matches!(
            read_toml::<Doc>(&dir.path().join("missing")),
            Err(StorageError::Io { .. })
        ));
    }

    #[test]
    fn failed_rename_keeps_old_content_and_removes_temp() {
        let dir = tempfile::tempdir().unwrap();
        // The target is a non-empty directory: rename(2) fails after the
        // temporary file was fully written and synced.
        let target = dir.path().join("target");
        fs::create_dir(&target).unwrap();
        fs::write(target.join("keep"), b"old").unwrap();
        let err = atomic_write(&target, b"new").unwrap_err();
        assert!(matches!(err, StorageError::Io { .. }));
        assert_eq!(fs::read(target.join("keep")).unwrap(), b"old");
        assert!(temps(dir.path()).is_empty(), "temp file leaked");
    }

    #[test]
    fn missing_parent_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("nope").join("f");
        assert!(matches!(
            atomic_write(&p, b"x"),
            Err(StorageError::Io { .. })
        ));
        assert!(matches!(
            atomic_write(Path::new("/"), b"x"),
            Err(StorageError::InvalidInput(_))
        ));
    }

    #[test]
    fn relative_path_uses_current_dir_parent() {
        assert_eq!(parent_dir(Path::new("f")).unwrap(), PathBuf::from("."));
    }

    #[test]
    fn sweeps_stale_temps_after_crash() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("state.toml");
        atomic_write(&p, b"good").unwrap();
        // Simulate a crash between temp creation and rename.
        let stale = dir.path().join(".state.toml.abc123.vop-tmp");
        fs::write(&stale, b"partial").unwrap();
        fs::write(dir.path().join("unrelated.vop-tmp"), b"x").unwrap();
        fs::create_dir(dir.path().join(".dir.vop-tmp")).unwrap();
        let removed = cleanup_stale_temps(dir.path()).unwrap();
        assert_eq!(removed, vec![stale.clone()]);
        assert!(!stale.exists());
        assert_eq!(fs::read(&p).unwrap(), b"good");
        assert!(cleanup_stale_temps(dir.path()).unwrap().is_empty());
        assert!(cleanup_stale_temps(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn json_serialization_error_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        // Non-string map keys cannot be represented in JSON or TOML.
        let mut m = std::collections::BTreeMap::new();
        m.insert((1, 2), 3);
        assert!(atomic_write_json(&dir.path().join("x.json"), &m, 0o600).is_err());
        assert!(atomic_write_toml(&dir.path().join("x.toml"), &m, 0o600).is_err());
    }
}
