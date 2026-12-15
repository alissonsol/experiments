//! Requirements: APP-002, NET-010, DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424f0327-8ef5-49e3-baa6-1722ef373d10
//!
//! Filesystem primitives used by the privileged operations. All of them are
//! defensive against a less privileged user preparing the filesystem:
//!
//! * [`atomic_write`] writes a temp file created with `O_EXCL` in the same
//!   directory, `fsync`s it, renames it over the target (replacing a
//!   symlink rather than following it) and `fsync`s the directory.
//! * [`read_no_follow`] opens with `O_NOFOLLOW`, requires a regular file and
//!   bounds the size.
//! * [`ensure_real_dir`] creates a directory or verifies that an existing
//!   one is a real directory (not a symlink).
//! * [`list_dir`] lists the entries of a directory with their kind.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Writes `bytes` to `path` atomically with permissions `mode`.
pub fn atomic_write(path: &Path, bytes: &[u8], mode: u32) -> io::Result<()> {
    let dir = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no parent"))?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?;
    let tmp = dir.join(format!(
        ".{}.tmp-{}",
        name.to_string_lossy(),
        uuid::Uuid::new_v4().simple()
    ));
    let result = (|| {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp)?;
        f.set_permissions(fs::Permissions::from_mode(mode))?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result
}

/// Reads a regular file without following a final symlink, refusing files
/// larger than `max_len`.
pub fn read_no_follow(path: &Path, max_len: u64) -> io::Result<Vec<u8>> {
    let f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let meta = f.metadata()?;
    if !meta.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    if meta.len() > max_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
    }
    let mut buf = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    f.take(max_len + 1).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_len {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
    }
    Ok(buf)
}

/// Like [`read_no_follow`] but returns UTF-8 text.
pub fn read_text_no_follow(path: &Path, max_len: u64) -> io::Result<String> {
    String::from_utf8(read_no_follow(path, max_len)?)
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "not UTF-8"))
}

/// Ensures `path` is a real directory (creating it with `mode` if absent).
/// An existing symlink or non-directory is an error.
pub fn ensure_real_dir(path: &Path, mode: u32) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.is_dir() => Ok(()),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "exists and is not a directory (or is a symlink)",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            fs::create_dir_all(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))
        }
        Err(e) => Err(e),
    }
}

/// Kind of a directory entry (never follows symlinks).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryKind {
    /// Regular file.
    File,
    /// Directory.
    Dir,
    /// Symbolic link.
    Symlink,
    /// Anything else.
    Other,
}

/// Lists `dir` sorted by name; a missing directory yields an empty list.
pub fn list_dir(dir: &Path) -> io::Result<Vec<(String, PathBuf, EntryKind)>> {
    let rd = match fs::read_dir(dir) {
        Ok(rd) => rd,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e),
    };
    let mut out = Vec::new();
    for entry in rd {
        let entry = entry?;
        let ft = entry.file_type()?;
        let kind = if ft.is_symlink() {
            EntryKind::Symlink
        } else if ft.is_dir() {
            EntryKind::Dir
        } else if ft.is_file() {
            EntryKind::File
        } else {
            EntryKind::Other
        };
        out.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
            kind,
        ));
    }
    out.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(out)
}

/// Removes a file if it exists (symlinks are removed, not followed).
pub fn remove_file_if_exists(path: &Path) -> io::Result<bool> {
    match fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// True when `path` exists (without following a final symlink).
pub fn exists_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok()
}

/// Maps an absolute logical path (`/etc/x`) under `sysroot`.
pub fn under_sysroot(sysroot: &Path, logical: &Path) -> PathBuf {
    match logical.strip_prefix("/") {
        Ok(rel) => sysroot.join(rel),
        Err(_) => sysroot.join(logical),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn atomic_write_and_read() {
        let d = tempfile::tempdir().expect("tmp");
        let p = d.path().join("f.txt");
        atomic_write(&p, b"one", 0o600).expect("write");
        atomic_write(&p, b"two", 0o640).expect("rewrite");
        assert_eq!(read_text_no_follow(&p, 10).expect("read"), "two");
        assert_eq!(
            fs::metadata(&p).expect("meta").permissions().mode() & 0o777,
            0o640
        );
        assert!(read_no_follow(&p, 2).is_err());
        // a symlink at the target is replaced, not followed
        let victim = d.path().join("victim");
        fs::write(&victim, "keep").expect("victim");
        let link = d.path().join("link");
        symlink(&victim, &link).expect("symlink");
        assert!(read_no_follow(&link, 100).is_err());
        atomic_write(&link, b"new", 0o600).expect("replace link");
        assert_eq!(fs::read_to_string(&victim).expect("victim"), "keep");
        assert!(read_no_follow(d.path(), 100).is_err());
        assert!(atomic_write(Path::new("/"), b"x", 0o600).is_err());
        assert!(atomic_write(&d.path().join("missing/x"), b"x", 0o600).is_err());
        let bad = d.path().join("bad");
        fs::write(&bad, [0xff, 0xfe]).expect("bad");
        assert!(read_text_no_follow(&bad, 10).is_err());
    }

    #[test]
    fn dirs_and_listing() {
        let d = tempfile::tempdir().expect("tmp");
        let sub = d.path().join("a/b");
        ensure_real_dir(&sub, 0o700).expect("mkdir");
        ensure_real_dir(&sub, 0o700).expect("idempotent");
        assert_eq!(
            fs::metadata(&sub).expect("m").permissions().mode() & 0o777,
            0o700
        );
        fs::write(d.path().join("file"), "x").expect("f");
        assert!(ensure_real_dir(&d.path().join("file"), 0o700).is_err());
        symlink(&sub, d.path().join("ln")).expect("ln");
        assert!(ensure_real_dir(&d.path().join("ln"), 0o700).is_err());
        let l = list_dir(d.path()).expect("list");
        let kinds: Vec<_> = l.iter().map(|(n, _, k)| (n.as_str(), *k)).collect();
        assert_eq!(
            kinds,
            vec![
                ("a", EntryKind::Dir),
                ("file", EntryKind::File),
                ("ln", EntryKind::Symlink)
            ]
        );
        assert!(
            list_dir(&d.path().join("none"))
                .expect("missing")
                .is_empty()
        );
        assert!(list_dir(&d.path().join("file")).is_err());
        assert!(remove_file_if_exists(&d.path().join("ln")).expect("rm"));
        assert!(!remove_file_if_exists(&d.path().join("ln")).expect("rm2"));
        assert!(exists_no_follow(&d.path().join("file")));
        assert_eq!(
            under_sysroot(Path::new("/r"), Path::new("/etc/x")),
            PathBuf::from("/r/etc/x")
        );
        assert_eq!(
            under_sysroot(Path::new("/r"), Path::new("x")),
            PathBuf::from("/r/x")
        );
    }
}
