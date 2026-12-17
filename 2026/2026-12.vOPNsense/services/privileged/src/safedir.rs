//! Requirements: APP-002, NET-010, FAIL-004, DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f26836-c149-4207-928d-c17db06f5a3d
//!
//! Descriptor-relative filesystem access for directories a less privileged
//! user can modify (the controller-owned runtime root), and ownership
//! checks for the helper's private directories.
//!
//! * [`DirHandle`] pins a directory by an open descriptor (opened with
//!   `O_DIRECTORY | O_NOFOLLOW`) and resolves every child with `openat`,
//!   `mkdirat`, `renameat` and `O_NOFOLLOW`, one path component at a time.
//!   Renaming or replacing a directory by a symlink after it was opened
//!   cannot redirect a root write. Files are created with `O_EXCL`, their
//!   owner and mode are set on the descriptor (`fchown`/`fchmod`) and
//!   `fsync`ed *before* they are published with `renameat`.
//! * [`check_private_tree`] / [`ensure_private_dir`] verify that a
//!   directory is a real directory owned by the helper, without group or
//!   other write permission, and that no ancestor can be renamed or
//!   replaced by another user (every ancestor is owned by root or the
//!   helper and is not group/other-writable unless it is sticky).

use nix::fcntl::{OFlag, openat, renameat};
use nix::sys::stat::{FileStat, Mode, fchmod, fstat, mkdirat};
use nix::unistd::{Gid, Uid, UnlinkatFlags, fchown, fsync, unlinkat};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};

fn nix_io(e: nix::Error) -> io::Error {
    io::Error::from(e)
}

fn mode_of(bits: u32) -> Mode {
    Mode::from_bits_truncate(bits & 0o7777)
}

/// Validates a single path component (no `/`, not empty, `.` or `..`).
pub fn check_component(name: &str) -> io::Result<()> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("{name:?} is not a single path component"),
        ));
    }
    Ok(())
}

fn components(rel: &Path) -> io::Result<Vec<String>> {
    let mut out = Vec::new();
    for c in rel.components() {
        match c {
            Component::Normal(s) => {
                let s = s.to_str().ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidInput, "path is not UTF-8")
                })?;
                check_component(s)?;
                out.push(s.to_owned());
            }
            Component::CurDir => {}
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("{} is not a relative path without ..", rel.display()),
                ));
            }
        }
    }
    Ok(out)
}

const DIR_FLAGS: OFlag = OFlag::O_RDONLY
    .union(OFlag::O_DIRECTORY)
    .union(OFlag::O_NOFOLLOW)
    .union(OFlag::O_CLOEXEC);

/// A directory pinned by an open descriptor.
#[derive(Debug)]
pub struct DirHandle {
    fd: OwnedFd,
    path: PathBuf,
}

impl DirHandle {
    /// Opens `path` as a directory; a symlink as the final component is
    /// refused (`ELOOP`/`ENOTDIR`).
    pub fn open(path: &Path) -> io::Result<Self> {
        let f = fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)?;
        Ok(DirHandle {
            fd: OwnedFd::from(f),
            path: path.to_path_buf(),
        })
    }

    /// The path this handle was opened at (for messages only; never used
    /// to resolve children).
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// `fstat` of the directory itself.
    pub fn stat(&self) -> io::Result<FileStat> {
        fstat(&self.fd).map_err(nix_io)
    }

    /// Opens the child directory `name` without following symlinks.
    pub fn open_dir(&self, name: &str) -> io::Result<DirHandle> {
        check_component(name)?;
        let fd = openat(&self.fd, name, DIR_FLAGS, Mode::empty()).map_err(nix_io)?;
        Ok(DirHandle {
            fd,
            path: self.path.join(name),
        })
    }

    /// Opens the child directory `name`, creating it with `mode` if absent.
    pub fn ensure_dir(&self, name: &str, mode: u32) -> io::Result<DirHandle> {
        check_component(name)?;
        let created = match mkdirat(&self.fd, name, mode_of(mode)) {
            Ok(()) => true,
            Err(nix::Error::EEXIST) => false,
            Err(e) => return Err(nix_io(e)),
        };
        let d = self.open_dir(name)?;
        if created {
            fchmod(&d.fd, mode_of(mode)).map_err(nix_io)?;
            // Persist the new directory entry itself. A later fsync on a
            // file inside the directory does not flush this parent.
            fsync(&self.fd).map_err(nix_io)?;
        }
        Ok(d)
    }

    /// Creates the child directory `name` (it must not exist).
    pub fn create_dir(&self, name: &str, mode: u32) -> io::Result<DirHandle> {
        check_component(name)?;
        mkdirat(&self.fd, name, mode_of(mode)).map_err(nix_io)?;
        let d = self.open_dir(name)?;
        fchmod(&d.fd, mode_of(mode)).map_err(nix_io)?;
        fsync(&self.fd).map_err(nix_io)?;
        Ok(d)
    }

    /// Walks a relative path component by component; missing directories
    /// are created with `create_mode` when given.
    pub fn open_path(&self, rel: &Path, create_mode: Option<u32>) -> io::Result<DirHandle> {
        let mut cur = DirHandle {
            fd: self.fd.try_clone()?,
            path: self.path.clone(),
        };
        for c in components(rel)? {
            cur = match create_mode {
                Some(m) => cur.ensure_dir(&c, m)?,
                None => cur.open_dir(&c)?,
            };
        }
        Ok(cur)
    }

    /// True when the child `name` exists (without following symlinks).
    pub fn exists(&self, name: &str) -> bool {
        check_component(name).is_ok()
            && nix::sys::stat::fstatat(&self.fd, name, nix::fcntl::AtFlags::AT_SYMLINK_NOFOLLOW)
                .is_ok()
    }

    /// Atomically writes the child file `name`: a new temp file
    /// (`O_CREAT | O_EXCL | O_NOFOLLOW`) gets `mode`, the optional owner
    /// and the content, is `fsync`ed, then renamed over `name`.
    pub fn write(
        &self,
        name: &str,
        bytes: &[u8],
        mode: u32,
        owner: Option<(u32, u32)>,
    ) -> io::Result<()> {
        check_component(name)?;
        let tmp = format!(".{name}.tmp-{}", uuid::Uuid::new_v4().simple());
        let result = (|| {
            let fd = openat(
                &self.fd,
                tmp.as_str(),
                OFlag::O_WRONLY
                    | OFlag::O_CREAT
                    | OFlag::O_EXCL
                    | OFlag::O_NOFOLLOW
                    | OFlag::O_CLOEXEC,
                mode_of(mode),
            )
            .map_err(nix_io)?;
            fchmod(&fd, mode_of(mode)).map_err(nix_io)?;
            if let Some((uid, gid)) = owner {
                fchown(&fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))).map_err(nix_io)?;
            }
            let mut f = File::from(fd);
            f.write_all(bytes)?;
            f.sync_all()?;
            drop(f);
            renameat(&self.fd, tmp.as_str(), &self.fd, name).map_err(nix_io)?;
            fsync(&self.fd).map_err(nix_io)
        })();
        if result.is_err() {
            let _ = unlinkat(&self.fd, tmp.as_str(), UnlinkatFlags::NoRemoveDir);
        }
        result
    }

    /// Reads the regular child file `name` (no symlinks), at most
    /// `max_len` bytes.
    pub fn read(&self, name: &str, max_len: u64) -> io::Result<Vec<u8>> {
        check_component(name)?;
        let fd = openat(
            &self.fd,
            name,
            OFlag::O_RDONLY | OFlag::O_NOFOLLOW | OFlag::O_NONBLOCK | OFlag::O_CLOEXEC,
            Mode::empty(),
        )
        .map_err(nix_io)?;
        let f = File::from(fd);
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
        let mut buf = Vec::new();
        f.take(max_len + 1).read_to_end(&mut buf)?;
        if buf.len() as u64 > max_len {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "file too large"));
        }
        Ok(buf)
    }

    /// Names of the directory's entries (except `.` and `..`), listed
    /// through the pinned descriptor (`/proc/self/fd/<n>`), so a rename or
    /// symlink swap of the path cannot redirect the listing.
    pub fn entry_names(&self) -> io::Result<Vec<String>> {
        use std::os::fd::AsRawFd;
        let proc_path = PathBuf::from(format!("/proc/self/fd/{}", self.fd.as_raw_fd()));
        let mut out = Vec::new();
        for e in fs::read_dir(proc_path)? {
            out.push(e?.file_name().to_string_lossy().into_owned());
        }
        Ok(out)
    }

    /// Sets owner and mode of the directory itself through its descriptor
    /// (`fchown`, then `fchmod`).
    pub fn set_owner_mode(&self, uid: u32, gid: u32, mode: u32) -> io::Result<()> {
        fchown(&self.fd, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))).map_err(nix_io)?;
        fchmod(&self.fd, mode_of(mode)).map_err(nix_io)
    }

    /// Fails unless the directory is owned by root or the effective user
    /// and is not writable by group or others (unless sticky): no other
    /// user can rename, replace or add entries to it.
    pub fn check_trusted(&self) -> io::Result<()> {
        let st = self.stat()?;
        let euid = nix::unistd::geteuid().as_raw();
        if st.st_uid != 0 && st.st_uid != euid {
            return Err(insecure(
                &self.path,
                &format!("owned by uid {}, not root", st.st_uid),
            ));
        }
        let mode = st.st_mode;
        if mode & 0o022 != 0 && mode & 0o1000 == 0 {
            return Err(insecure(&self.path, "writable by group or others"));
        }
        Ok(())
    }

    /// Reads a regular file at a relative path (every directory component
    /// resolved without following symlinks).
    pub fn read_path(&self, rel: &Path, max_len: u64) -> io::Result<Vec<u8>> {
        let parent = rel.parent().unwrap_or(Path::new(""));
        let name = rel.file_name().and_then(|n| n.to_str()).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "path has no UTF-8 file name")
        })?;
        self.open_path(parent, None)?.read(name, max_len)
    }
}

/// Insecure ownership or permissions of a helper directory.
fn insecure(path: &Path, why: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{} is not a safe helper directory: {why}", path.display()),
    )
}

/// Checks that `path` is a real directory owned by the effective user with
/// no group/other write permission, and that every ancestor is owned by
/// root or the effective user and is not writable by group or others
/// unless it has the sticky bit (so no other user can rename or replace
/// any component).
pub fn check_private_tree(path: &Path) -> io::Result<()> {
    let euid = nix::unistd::geteuid().as_raw();
    let leaf = fs::symlink_metadata(path)?;
    if !leaf.is_dir() {
        return Err(insecure(path, "not a real directory"));
    }
    if leaf.uid() != euid {
        return Err(insecure(path, "not owned by the helper user"));
    }
    if leaf.mode() & 0o022 != 0 {
        return Err(insecure(path, "writable by group or others"));
    }
    let canonical = fs::canonicalize(path)?;
    let mut cur = canonical.parent();
    while let Some(dir) = cur {
        let m = fs::metadata(dir)?;
        if m.uid() != 0 && m.uid() != euid {
            return Err(insecure(
                path,
                &format!("ancestor {} is owned by uid {}", dir.display(), m.uid()),
            ));
        }
        if m.mode() & 0o022 != 0 && m.mode() & 0o1000 == 0 {
            return Err(insecure(
                path,
                &format!("ancestor {} is writable by group or others", dir.display()),
            ));
        }
        cur = dir.parent();
    }
    Ok(())
}

/// Creates `path` (missing ancestors with `0755`, the leaf with `mode`) if
/// absent, then runs [`check_private_tree`].
pub fn ensure_private_dir(path: &Path, mode: u32) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            if let Some(parent) = path.parent() {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o755)
                    .create(parent)?;
            }
            fs::DirBuilder::new().mode(mode).create(path)?;
            fs::set_permissions(path, fs::Permissions::from_mode(mode))?;
        }
        Err(e) => return Err(e),
    }
    check_private_tree(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    #[test]
    fn handle_resolves_without_following() {
        let d = tempfile::tempdir().expect("tmp");
        let root = DirHandle::open(d.path()).expect("open");
        assert_eq!(root.path(), d.path());
        let a = root.ensure_dir("a", 0o700).expect("a");
        assert_eq!(a.stat().expect("stat").st_mode & 0o777, 0o700);
        root.ensure_dir("a", 0o700).expect("idempotent");
        assert!(root.create_dir("a", 0o700).is_err());
        let b = root.create_dir("b", 0o750).expect("b");
        b.write("f", b"hello", 0o640, None).expect("write");
        assert_eq!(b.read("f", 10).expect("read"), b"hello");
        assert!(b.read("f", 2).is_err());
        assert_eq!(
            fs::metadata(d.path().join("b/f")).expect("m").mode() & 0o777,
            0o640
        );
        assert!(b.exists("f"));
        assert!(!b.exists("g"));
        assert!(!b.exists("../b"));
        // nested paths
        let deep = root
            .open_path(Path::new("x/y/z"), Some(0o700))
            .expect("deep");
        deep.write("n", b"1", 0o600, None).expect("w");
        assert_eq!(root.read_path(Path::new("x/y/z/n"), 10).expect("rp"), b"1");
        assert!(root.open_path(Path::new("../x"), None).is_err());
        assert!(root.open_path(Path::new("/x"), None).is_err());
        assert!(root.read_path(Path::new(""), 10).is_err());
        assert!(root.open_path(Path::new("./x"), None).is_ok());
        // symlinked directories and files are refused
        symlink("/etc", d.path().join("ln")).expect("ln");
        assert!(root.open_dir("ln").is_err());
        assert!(root.ensure_dir("ln", 0o700).is_err());
        symlink("/etc/hostname", d.path().join("b/lf")).expect("lf");
        assert!(b.read("lf", 100).is_err());
        assert!(b.read("..", 100).is_err());
        assert!(root.read("a", 100).is_err());
        assert!(DirHandle::open(&d.path().join("ln")).is_err());
        assert!(check_component("a/b").is_err());
        assert!(check_component("").is_err());
        assert!(b.write("../escape", b"x", 0o600, None).is_err());
        // writing into a missing handle target fails and leaves no temp file
        let gone = root.create_dir("gone", 0o700).expect("gone");
        fs::remove_dir(d.path().join("gone")).expect("rmdir");
        assert!(gone.write("f", b"x", 0o600, None).is_err());
    }

    #[test]
    fn pinned_directory_survives_swap() {
        let d = tempfile::tempdir().expect("tmp");
        fs::create_dir(d.path().join("dir")).expect("mkdir");
        let h = DirHandle::open(&d.path().join("dir")).expect("open");
        // the directory is renamed away and replaced by a symlink to a victim
        fs::rename(d.path().join("dir"), d.path().join("moved")).expect("mv");
        fs::create_dir(d.path().join("victim")).expect("victim");
        symlink(d.path().join("victim"), d.path().join("dir")).expect("ln");
        h.write("out", b"data", 0o600, None).expect("write");
        assert!(d.path().join("moved/out").exists());
        assert!(!d.path().join("victim/out").exists());
    }

    #[test]
    fn write_sets_owner_on_descriptor() {
        let d = tempfile::tempdir().expect("tmp");
        let h = DirHandle::open(d.path()).expect("open");
        let uid = nix::unistd::getuid().as_raw();
        let gid = nix::unistd::getgid().as_raw();
        // the target name is a symlink to a victim: it is replaced, the
        // victim keeps its content and owner
        let victim = d.path().join("victim");
        fs::write(&victim, "keep").expect("victim");
        symlink(&victim, d.path().join("out")).expect("ln");
        h.write("out", b"leases", 0o640, Some((uid, gid)))
            .expect("write");
        assert_eq!(fs::read_to_string(&victim).expect("v"), "keep");
        let m = fs::symlink_metadata(d.path().join("out")).expect("m");
        assert!(m.is_file());
        assert_eq!(m.uid(), uid);
        // chown to a foreign uid fails for an unprivileged user (no temp left)
        if uid != 0 {
            assert!(h.write("x", b"1", 0o600, Some((0, 0))).is_err());
            let leftovers: Vec<_> = fs::read_dir(d.path())
                .expect("rd")
                .filter_map(Result::ok)
                .filter(|e| e.file_name().to_string_lossy().starts_with(".x.tmp"))
                .collect();
            assert!(leftovers.is_empty());
        }
    }

    #[test]
    fn private_tree_checks() {
        let d = tempfile::tempdir().expect("tmp");
        // independent of the umask the tests run with
        fs::set_permissions(d.path(), fs::Permissions::from_mode(0o700)).expect("chmod");
        let p = d.path().join("var/lib/vopnsense/privileged");
        ensure_private_dir(&p, 0o700).expect("create");
        assert_eq!(fs::metadata(&p).expect("m").mode() & 0o777, 0o700);
        ensure_private_dir(&p, 0o700).expect("idempotent");
        // group-writable leaf
        fs::set_permissions(&p, fs::Permissions::from_mode(0o770)).expect("chmod");
        assert!(check_private_tree(&p).is_err());
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).expect("chmod");
        // group-writable ancestor without sticky bit
        let parent = d.path().join("var/lib/vopnsense");
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).expect("chmod");
        assert!(check_private_tree(&p).is_err());
        // sticky is fine
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o1777)).expect("chmod");
        assert!(check_private_tree(&p).is_ok());
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).expect("chmod");
        // a symlink as the leaf, or a file
        let ln = d.path().join("ln");
        symlink(&p, &ln).expect("ln");
        assert!(check_private_tree(&ln).is_err());
        assert!(ensure_private_dir(&ln, 0o700).is_err());
        let f = d.path().join("file");
        fs::write(&f, "x").expect("f");
        assert!(check_private_tree(&f).is_err());
        assert!(check_private_tree(&d.path().join("missing")).is_err());
    }
}
