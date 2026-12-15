//! Requirements: DAT-001, DAT-002, DAT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4292c9ed-879e-4e92-86ee-bf0b62a3aef4
//! The operator-selected runtime root (design 5.1): path validation, local
//! persistent filesystem check, the `.vopnsense-root` marker, the subdirectory
//! layout and health classification.
//!
//! The marker and the root directory are **never** re-created automatically:
//! a missing or foreign root is reported as unhealthy and only the explicit
//! [`RuntimeRoot::initialize_new`] (empty or non-existent directory only)
//! creates them.

use std::fmt;
use std::fs;
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::atomic;
use crate::error::{StorageError, StorageResult};
use crate::fsprobe::{FsInfo, FsProbe};
use crate::sys::LinuxFsProbe;

/// Name of the marker file at the top of the runtime root.
pub const MARKER_FILE: &str = ".vopnsense-root";
/// Current marker schema version.
pub const MARKER_SCHEMA: u32 = 1;
/// Mode for the root and its subdirectories.
pub const DIR_MODE: u32 = 0o750;
/// Mode for the marker file.
pub const MARKER_MODE: u32 = 0o640;
/// Relative path of the state database.
pub const DB_REL: &str = "state/vopnsense.db";
/// Relative path of the encrypted secret store.
pub const SECRETS_REL: &str = "secrets/secrets.enc";
/// Relative path of the encrypted inspection CA key.
pub const INSPECTION_CA_KEY_REL: &str = "ca/inspection/ca.key.enc";
/// Health tick interval used by the controller (design 5.1).
pub const HEALTH_TICK_SECS: u64 = 10;

const HEALTH_PROBE_PREFIX: &str = ".vopnsense-health";

/// Subdirectories of the runtime root (design 5.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Subdir {
    /// `images/`: OPNsense images.
    Images,
    /// `vm/`: VM disk, NVRAM, domain XML, seed.
    Vm,
    /// `vm/seed/`.
    VmSeed,
    /// `cache/`: guest cache and quarantine disk.
    Cache,
    /// `state/`: database and configuration revisions.
    State,
    /// `state/config/revisions/`.
    ConfigRevisions,
    /// `telemetry/`: daily partitions.
    Telemetry,
    /// `telemetry/exports/`.
    TelemetryExports,
    /// `ca/`.
    Ca,
    /// `ca/inspection/`.
    CaInspection,
    /// `ca/admin/`.
    CaAdmin,
    /// `ca/mtls/`.
    CaMtls,
    /// `secrets/`.
    Secrets,
    /// `backups/`.
    Backups,
    /// `host-capture/`.
    HostCapture,
    /// `fallback/`.
    Fallback,
    /// `guest/`.
    Guest,
    /// `evidence/`.
    Evidence,
}

impl Subdir {
    /// Every subdirectory, parents before children.
    pub const ALL: [Subdir; 18] = [
        Subdir::Images,
        Subdir::Vm,
        Subdir::VmSeed,
        Subdir::Cache,
        Subdir::State,
        Subdir::ConfigRevisions,
        Subdir::Telemetry,
        Subdir::TelemetryExports,
        Subdir::Ca,
        Subdir::CaInspection,
        Subdir::CaAdmin,
        Subdir::CaMtls,
        Subdir::Secrets,
        Subdir::Backups,
        Subdir::HostCapture,
        Subdir::Fallback,
        Subdir::Guest,
        Subdir::Evidence,
    ];

    /// Path relative to the runtime root.
    pub const fn rel_path(self) -> &'static str {
        match self {
            Subdir::Images => "images",
            Subdir::Vm => "vm",
            Subdir::VmSeed => "vm/seed",
            Subdir::Cache => "cache",
            Subdir::State => "state",
            Subdir::ConfigRevisions => "state/config/revisions",
            Subdir::Telemetry => "telemetry",
            Subdir::TelemetryExports => "telemetry/exports",
            Subdir::Ca => "ca",
            Subdir::CaInspection => "ca/inspection",
            Subdir::CaAdmin => "ca/admin",
            Subdir::CaMtls => "ca/mtls",
            Subdir::Secrets => "secrets",
            Subdir::Backups => "backups",
            Subdir::HostCapture => "host-capture",
            Subdir::Fallback => "fallback",
            Subdir::Guest => "guest",
            Subdir::Evidence => "evidence",
        }
    }
}

/// Content of `.vopnsense-root`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RootMarker {
    /// Identity of this runtime root; recorded in `install.toml`.
    pub uuid: Uuid,
    /// Creation time (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub created: OffsetDateTime,
    /// Marker schema version.
    pub schema: u32,
}

impl RootMarker {
    /// A fresh marker with a random UUID.
    pub fn new(now: OffsetDateTime) -> Self {
        Self {
            uuid: Uuid::new_v4(),
            created: now,
            schema: MARKER_SCHEMA,
        }
    }

    /// Reads the marker of the root at `root`.
    pub fn read(root: &Path) -> StorageResult<Self> {
        atomic::read_json(&root.join(MARKER_FILE))
    }
}

/// Location and capacity rules applied to a runtime root.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RootPolicy {
    /// The root must not be at or under any of these paths (project tree,
    /// `$HOME/git`).
    pub forbidden_prefixes: Vec<PathBuf>,
    /// Minimum free space in bytes (design 18.1); 0 disables the check.
    pub min_free_bytes: u64,
}

impl RootPolicy {
    /// Location policy derived from the process environment: forbids
    /// `$HOME/git` (when `HOME` is set) with no free-space minimum. Used by
    /// the convenience constructors [`RuntimeRoot::open`] and
    /// [`RuntimeRoot::initialize_new`]; callers that know the project tree or
    /// the Section 18.1 space minimum use the `*_with` variants.
    pub fn from_env() -> Self {
        Self::from_home(std::env::var_os("HOME").map(PathBuf::from))
    }

    fn from_home(home: Option<PathBuf>) -> Self {
        let home = home.filter(|h| h.is_absolute());
        Self::new(None, home.as_deref(), 0)
    }

    /// Policy forbidding the project tree and `$HOME/git`.
    pub fn new(project_root: Option<&Path>, home: Option<&Path>, min_free_bytes: u64) -> Self {
        let mut forbidden_prefixes = Vec::new();
        if let Some(p) = project_root {
            forbidden_prefixes.push(p.to_path_buf());
        }
        if let Some(h) = home {
            forbidden_prefixes.push(h.join("git"));
        }
        Self {
            forbidden_prefixes,
            min_free_bytes,
        }
    }
}

/// Classified health of a runtime root (AT-30).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HealthStatus {
    /// Present, marked with the expected identity, writable, with space.
    Ok,
    /// The directory or its marker is absent.
    Missing {
        /// What is missing.
        detail: String,
    },
    /// The marker identity differs from the expected one, or is unreadable.
    MarkerMismatch {
        /// Expected UUID (from `install.toml`).
        expected: Uuid,
        /// UUID found, or a description of why none could be read.
        found: String,
    },
    /// The filesystem is mounted read-only (`EROFS`).
    ReadOnly,
    /// Access was denied (`EACCES`/`EPERM`).
    PermissionDenied {
        /// Operation that was denied.
        detail: String,
    },
    /// Not enough free space (`ENOSPC` or below the policy minimum).
    NoSpace {
        /// Bytes available.
        available: u64,
        /// Bytes required by policy.
        required: u64,
    },
    /// Any other I/O failure.
    IoError {
        /// Description of the failure.
        detail: String,
    },
}

impl HealthStatus {
    /// True for [`HealthStatus::Ok`].
    pub fn is_ok(&self) -> bool {
        matches!(self, Self::Ok)
    }

    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Missing { .. } => "missing",
            Self::MarkerMismatch { .. } => "marker-mismatch",
            Self::ReadOnly => "read-only",
            Self::PermissionDenied { .. } => "permission-denied",
            Self::NoSpace { .. } => "no-space",
            Self::IoError { .. } => "io-error",
        }
    }

    fn from_io(err: &io::Error, what: &str, space: Option<FsInfo>, required: u64) -> Self {
        match err.raw_os_error() {
            Some(libc::EROFS) => Self::ReadOnly,
            Some(libc::EACCES) | Some(libc::EPERM) => Self::PermissionDenied {
                detail: format!("{what}: {err}"),
            },
            Some(libc::ENOSPC) | Some(libc::EDQUOT) => Self::NoSpace {
                available: space.map_or(0, |s| s.available_bytes),
                required,
            },
            _ if err.kind() == io::ErrorKind::NotFound => Self::Missing {
                detail: format!("{what}: {err}"),
            },
            _ => Self::IoError {
                detail: format!("{what}: {err}"),
            },
        }
    }
}

impl fmt::Display for HealthStatus {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ok => write!(f, "ok"),
            Self::Missing { detail } => write!(f, "missing ({detail})"),
            Self::MarkerMismatch { expected, found } => {
                write!(f, "marker mismatch (expected {expected}, found {found})")
            }
            Self::ReadOnly => write!(f, "read-only filesystem"),
            Self::PermissionDenied { detail } => write!(f, "permission denied ({detail})"),
            Self::NoSpace {
                available,
                required,
            } => write!(
                f,
                "no space ({available} bytes available, {required} required)"
            ),
            Self::IoError { detail } => write!(f, "I/O error ({detail})"),
        }
    }
}

/// Validates the lexical location rules for a runtime root path.
pub fn validate_root_path(path: &Path, policy: &RootPolicy) -> StorageResult<()> {
    let invalid = |reason: &str| StorageError::InvalidRootPath {
        path: path.to_path_buf(),
        reason: reason.to_owned(),
    };
    if !path.is_absolute() {
        return Err(invalid("path must be absolute"));
    }
    // `Path::components` folds interior `.` segments, so inspect the raw bytes.
    if path
        .as_os_str()
        .as_encoded_bytes()
        .split(|b| *b == b'/')
        .any(|seg| seg == b"." || seg == b"..")
    {
        return Err(invalid("path must not contain '.' or '..' components"));
    }
    if path.parent().is_none() {
        return Err(invalid("the filesystem root cannot be the runtime root"));
    }
    let canonical = nearest_existing_ancestor(path)
        .and_then(|(anc, rest)| fs::canonicalize(&anc).ok().map(|c| c.join(rest)));
    for prefix in &policy.forbidden_prefixes {
        let canon_prefix = fs::canonicalize(prefix).unwrap_or_else(|_| prefix.clone());
        let hit = path.starts_with(prefix)
            || canonical
                .as_ref()
                .is_some_and(|c| c.starts_with(&canon_prefix) || c.starts_with(prefix));
        if hit {
            return Err(invalid(&format!(
                "path is inside {}, which is not allowed",
                prefix.display()
            )));
        }
    }
    Ok(())
}

/// Returns the nearest existing ancestor of `path` (possibly `path` itself)
/// and the remaining relative part.
fn nearest_existing_ancestor(path: &Path) -> Option<(PathBuf, PathBuf)> {
    let mut rest = Vec::new();
    let mut cur = path;
    loop {
        if fs::symlink_metadata(cur).is_ok() {
            let tail: PathBuf = rest.iter().rev().collect();
            return Some((cur.to_path_buf(), tail));
        }
        rest.push(cur.file_name()?.to_os_string());
        cur = cur.parent()?;
    }
}

/// Checks that `info` describes an accepted local persistent filesystem.
fn check_fs(path: &Path, info: &FsInfo) -> StorageResult<()> {
    let kind = info.kind();
    if kind.is_supported() {
        Ok(())
    } else {
        Err(StorageError::UnsupportedFilesystem {
            path: path.to_path_buf(),
            fs: kind.describe(),
        })
    }
}

/// Classifies the health of the runtime root at `path` without opening it.
///
/// This never creates the directory or the marker; the only write is a
/// short-lived probe file inside an existing, correctly marked root.
pub fn health_check(
    path: &Path,
    expected: Uuid,
    probe: &dyn FsProbe,
    policy: &RootPolicy,
) -> HealthStatus {
    let required = policy.min_free_bytes;
    match fs::metadata(path) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => {
            return HealthStatus::Missing {
                detail: format!("{} is not a directory", path.display()),
            };
        }
        Err(e) => return HealthStatus::from_io(&e, "runtime root directory", None, required),
    }
    let marker_path = path.join(MARKER_FILE);
    match fs::read(&marker_path) {
        Ok(bytes) => match serde_json::from_slice::<RootMarker>(&bytes) {
            Ok(marker) if marker.uuid == expected => {}
            Ok(marker) => {
                return HealthStatus::MarkerMismatch {
                    expected,
                    found: marker.uuid.to_string(),
                };
            }
            Err(e) => {
                return HealthStatus::MarkerMismatch {
                    expected,
                    found: format!("unreadable marker: {e}"),
                };
            }
        },
        Err(e) => return HealthStatus::from_io(&e, "root marker", None, required),
    }
    let space = match probe.probe(path) {
        Ok(info) => info,
        Err(e) => return HealthStatus::from_io(&e, "filesystem probe", None, required),
    };
    if space.read_only {
        return HealthStatus::ReadOnly;
    }
    if space.available_bytes < required {
        return HealthStatus::NoSpace {
            available: space.available_bytes,
            required,
        };
    }
    if let Err(e) = write_probe(path) {
        return HealthStatus::from_io(&e, "write probe", Some(space), required);
    }
    HealthStatus::Ok
}

fn write_probe(root: &Path) -> io::Result<()> {
    let name = format!(
        "{HEALTH_PROBE_PREFIX}.{}.{}",
        std::process::id(),
        Uuid::new_v4().simple()
    );
    let p = root.join(name);
    let result = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&p)
        .and_then(|mut f| {
            f.write_all(b"ok")?;
            f.sync_all()
        });
    let removed = fs::remove_file(&p);
    result?;
    match removed {
        Err(e) if e.kind() != io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// An opened, validated runtime root. Every runtime write goes through it.
#[derive(Debug, Clone)]
pub struct RuntimeRoot {
    path: PathBuf,
    marker: RootMarker,
    policy: RootPolicy,
    probe: Arc<dyn FsProbe>,
}

impl RuntimeRoot {
    /// Opens the runtime root at `path`, expecting marker identity
    /// `expected_uuid`, with the real Linux filesystem probe and the
    /// environment policy ([`RootPolicy::from_env`]).
    pub fn open(path: impl AsRef<Path>, expected_uuid: Uuid) -> StorageResult<Self> {
        Self::open_with(
            path,
            expected_uuid,
            Arc::new(LinuxFsProbe),
            RootPolicy::from_env(),
        )
    }

    /// Opens with an explicit probe and policy.
    pub fn open_with(
        path: impl AsRef<Path>,
        expected_uuid: Uuid,
        probe: Arc<dyn FsProbe>,
        policy: RootPolicy,
    ) -> StorageResult<Self> {
        let path = path.as_ref();
        validate_root_path(path, &policy)?;
        let status = health_check(path, expected_uuid, probe.as_ref(), &policy);
        if !status.is_ok() {
            return Err(StorageError::RootUnhealthy {
                path: path.to_path_buf(),
                status,
            });
        }
        let info = probe.probe(path).map_err(|e| StorageError::io(path, e))?;
        check_fs(path, &info)?;
        let marker = RootMarker::read(path)?;
        Ok(Self {
            path: path.to_path_buf(),
            marker,
            policy,
            probe,
        })
    }

    /// Initializes a new runtime root with the real probe and the environment
    /// policy ([`RootPolicy::from_env`]).
    pub fn initialize_new(path: impl AsRef<Path>) -> StorageResult<Self> {
        Self::initialize_new_with(path, Arc::new(LinuxFsProbe), RootPolicy::from_env())
    }

    /// Initializes a new runtime root at `path`, which must be an empty
    /// directory or must not exist. Writes a new marker and the layout.
    ///
    /// A directory left behind by an interrupted initialization (no marker,
    /// only empty layout directories and stale temporary files) counts as
    /// empty, so the operator's "Re-initialize" action can always complete.
    pub fn initialize_new_with(
        path: impl AsRef<Path>,
        probe: Arc<dyn FsProbe>,
        policy: RootPolicy,
    ) -> StorageResult<Self> {
        let path = path.as_ref();
        validate_root_path(path, &policy)?;
        let (ancestor, _) =
            nearest_existing_ancestor(path).ok_or_else(|| StorageError::InvalidRootPath {
                path: path.to_path_buf(),
                reason: "no existing ancestor".to_owned(),
            })?;
        let info = probe
            .probe(&ancestor)
            .map_err(|e| StorageError::io(&ancestor, e))?;
        check_fs(path, &info)?;
        if info.read_only {
            return Err(StorageError::RootUnhealthy {
                path: path.to_path_buf(),
                status: HealthStatus::ReadOnly,
            });
        }
        if info.available_bytes < policy.min_free_bytes {
            return Err(StorageError::RootUnhealthy {
                path: path.to_path_buf(),
                status: HealthStatus::NoSpace {
                    available: info.available_bytes,
                    required: policy.min_free_bytes,
                },
            });
        }
        match fs::metadata(path) {
            Ok(m) if !m.is_dir() => {
                return Err(StorageError::InvalidRootPath {
                    path: path.to_path_buf(),
                    reason: "exists and is not a directory".to_owned(),
                });
            }
            Ok(_) => {
                let reusable = only_init_leftovers(path, Path::new(""))
                    .map_err(|e| StorageError::io(path, e))?;
                if !reusable {
                    return Err(StorageError::NotEmpty {
                        path: path.to_path_buf(),
                    });
                }
                let swept = atomic::cleanup_stale_temps(path)?;
                if !swept.is_empty() {
                    tracing::info!(root = %path.display(), count = swept.len(), "removed temporary files of an interrupted initialization");
                }
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                fs::DirBuilder::new()
                    .recursive(true)
                    .mode(DIR_MODE)
                    .create(path)
                    .map_err(|e| StorageError::io(path, e))?;
            }
            Err(e) => return Err(StorageError::io(path, e)),
        }
        fs::set_permissions(path, fs::Permissions::from_mode(DIR_MODE))
            .map_err(|e| StorageError::io(path, e))?;
        create_layout(path)?;
        let marker = RootMarker::new(OffsetDateTime::now_utc());
        // The marker is written last: a crash before this point leaves an
        // unmarked directory, which is reported as missing, never adopted.
        atomic::atomic_write_json(&path.join(MARKER_FILE), &marker, MARKER_MODE)?;
        tracing::info!(root = %path.display(), uuid = %marker.uuid, "initialized runtime root");
        Ok(Self {
            path: path.to_path_buf(),
            marker,
            policy,
            probe,
        })
    }

    /// Root directory.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Marker read at open.
    pub fn marker(&self) -> &RootMarker {
        &self.marker
    }

    /// Identity of this root.
    pub fn uuid(&self) -> Uuid {
        self.marker.uuid
    }

    /// Policy used to open the root.
    pub fn policy(&self) -> &RootPolicy {
        &self.policy
    }

    /// Absolute path of a layout subdirectory.
    pub fn dir(&self, sub: Subdir) -> PathBuf {
        self.path.join(sub.rel_path())
    }

    /// Absolute path of the state database.
    pub fn db_path(&self) -> PathBuf {
        self.path.join(DB_REL)
    }

    /// Absolute path of the encrypted secret store.
    pub fn secrets_path(&self) -> PathBuf {
        self.path.join(SECRETS_REL)
    }

    /// Absolute path of the encrypted inspection CA key.
    pub fn inspection_ca_key_path(&self) -> PathBuf {
        self.path.join(INSPECTION_CA_KEY_REL)
    }

    /// Resolves a plain relative path inside the root.
    pub fn resolve(&self, rel: impl AsRef<Path>) -> StorageResult<PathBuf> {
        let rel = rel.as_ref();
        let plain = !rel.as_os_str().is_empty()
            && rel.components().all(|c| matches!(c, Component::Normal(_)));
        if plain {
            Ok(self.path.join(rel))
        } else {
            Err(StorageError::PathEscape(rel.to_path_buf()))
        }
    }

    /// Full health classification (run on open and on every health tick).
    pub fn health_check(&self) -> HealthStatus {
        health_check(
            &self.path,
            self.marker.uuid,
            self.probe.as_ref(),
            &self.policy,
        )
    }

    /// Filesystem facts for the root (free space, read-only flag).
    pub fn space(&self) -> StorageResult<FsInfo> {
        self.probe
            .probe(&self.path)
            .map_err(|e| StorageError::io(&self.path, e))
    }

    /// Cheap guard before writes: the marker must still be present and
    /// carry this root's identity.
    pub fn guard(&self) -> StorageResult<()> {
        let unhealthy = |status| StorageError::RootUnhealthy {
            path: self.path.clone(),
            status,
        };
        match RootMarker::read(&self.path) {
            Ok(m) if m.uuid == self.marker.uuid => Ok(()),
            Ok(m) => Err(unhealthy(HealthStatus::MarkerMismatch {
                expected: self.marker.uuid,
                found: m.uuid.to_string(),
            })),
            Err(StorageError::Io { source, .. }) => Err(unhealthy(HealthStatus::from_io(
                &source,
                "root marker",
                None,
                self.policy.min_free_bytes,
            ))),
            Err(e) => Err(unhealthy(HealthStatus::MarkerMismatch {
                expected: self.marker.uuid,
                found: e.to_string(),
            })),
        }
    }

    /// Re-creates missing layout subdirectories of a healthy, marked root.
    /// Returns the directories created. Refuses when the marker is absent.
    pub fn ensure_layout(&self) -> StorageResult<Vec<PathBuf>> {
        self.guard()?;
        create_layout(&self.path)
    }

    /// Atomically writes `data` to `rel` inside the root after checking the
    /// marker. The parent directory must already exist.
    pub fn write_file(&self, rel: impl AsRef<Path>, data: &[u8], mode: u32) -> StorageResult<()> {
        let target = self.resolve(rel)?;
        self.guard()?;
        atomic::atomic_write_mode(&target, data, mode)
    }

    /// Reads a file inside the root.
    pub fn read_file(&self, rel: impl AsRef<Path>) -> StorageResult<Vec<u8>> {
        let target = self.resolve(rel)?;
        fs::read(&target).map_err(|e| StorageError::io(&target, e))
    }
}

/// True when the directory `root/rel` contains nothing but what an
/// interrupted [`RuntimeRoot::initialize_new_with`] can leave behind: empty
/// layout directories (and their intermediate parents) and, at the top level,
/// stale atomic-write temporaries. The marker itself never counts.
fn only_init_leftovers(root: &Path, rel: &Path) -> io::Result<bool> {
    for entry in fs::read_dir(root.join(rel))? {
        let entry = entry?;
        let name = entry.file_name();
        let child = rel.join(&name);
        let ft = entry.file_type()?;
        let is_layout_dir = ft.is_dir()
            && Subdir::ALL
                .iter()
                .any(|s| Path::new(s.rel_path()).starts_with(&child));
        let text = name.to_string_lossy();
        let is_stale_temp = ft.is_file()
            && rel.as_os_str().is_empty()
            && text.starts_with('.')
            && text.ends_with(atomic::TEMP_SUFFIX);
        if is_layout_dir {
            if !only_init_leftovers(root, &child)? {
                return Ok(false);
            }
        } else if !is_stale_temp {
            return Ok(false);
        }
    }
    Ok(true)
}

fn create_layout(root: &Path) -> StorageResult<Vec<PathBuf>> {
    let mut created = Vec::new();
    for sub in Subdir::ALL {
        let p = root.join(sub.rel_path());
        if p.is_dir() {
            continue;
        }
        fs::DirBuilder::new()
            .recursive(true)
            .mode(DIR_MODE)
            .create(&p)
            .map_err(|e| StorageError::io(&p, e))?;
        created.push(p);
    }
    atomic::fsync_dir(root)?;
    Ok(created)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fsprobe::{FakeFsProbe, magic};

    const GIB: u64 = 1 << 30;

    fn is_root() -> bool {
        nix::unistd::geteuid().is_root()
    }

    fn fake_for(dir: &Path) -> Arc<FakeFsProbe> {
        Arc::new(FakeFsProbe::ext4(dir, 100 * GIB))
    }

    fn init(dir: &Path) -> (RuntimeRoot, Arc<FakeFsProbe>) {
        let probe = fake_for(dir);
        let root = RuntimeRoot::initialize_new_with(
            dir.join("root"),
            probe.clone(),
            RootPolicy::default(),
        )
        .unwrap();
        (root, probe)
    }

    #[test]
    fn initialize_creates_marker_and_layout() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, probe) = init(tmp.path());
        assert!(root.path().join(MARKER_FILE).is_file());
        for sub in Subdir::ALL {
            assert!(root.dir(sub).is_dir(), "{sub:?}");
        }
        let mode = fs::metadata(root.path()).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, DIR_MODE);
        assert_eq!(root.marker().schema, MARKER_SCHEMA);
        assert_eq!(root.db_path(), root.path().join("state/vopnsense.db"));
        assert_eq!(root.secrets_path(), root.path().join("secrets/secrets.enc"));
        assert_eq!(
            root.inspection_ca_key_path(),
            root.path().join("ca/inspection/ca.key.enc")
        );
        assert_eq!(root.policy(), &RootPolicy::default());
        assert_eq!(root.health_check(), HealthStatus::Ok);
        assert_eq!(root.space().unwrap().available_bytes, 100 * GIB);

        let reopened =
            RuntimeRoot::open_with(root.path(), root.uuid(), probe, RootPolicy::default()).unwrap();
        assert_eq!(reopened.marker(), root.marker());
        // No health-probe leftovers.
        let leftovers: Vec<_> = fs::read_dir(root.path())
            .unwrap()
            .filter_map(Result::ok)
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(HEALTH_PROBE_PREFIX)
            })
            .collect();
        assert!(leftovers.is_empty());
    }

    #[test]
    fn initialize_accepts_existing_empty_dir_and_rejects_non_empty() {
        let tmp = tempfile::tempdir().unwrap();
        let probe = fake_for(tmp.path());
        let empty = tmp.path().join("empty");
        fs::create_dir(&empty).unwrap();
        RuntimeRoot::initialize_new_with(&empty, probe.clone(), RootPolicy::default()).unwrap();
        // Second initialization of the same directory is refused.
        let err = RuntimeRoot::initialize_new_with(&empty, probe.clone(), RootPolicy::default())
            .unwrap_err();
        assert!(matches!(err, StorageError::NotEmpty { .. }));
        let file = tmp.path().join("file");
        fs::write(&file, b"x").unwrap();
        let err =
            RuntimeRoot::initialize_new_with(&file, probe, RootPolicy::default()).unwrap_err();
        assert!(matches!(err, StorageError::InvalidRootPath { .. }));
    }

    #[test]
    fn initialize_rejects_bad_filesystems_and_space() {
        let tmp = tempfile::tempdir().unwrap();
        let probe = Arc::new(FakeFsProbe::new());
        for m in [magic::TMPFS, magic::NFS, magic::CIFS] {
            probe.set(
                tmp.path(),
                FsInfo {
                    magic: m,
                    read_only: false,
                    available_bytes: GIB,
                    total_bytes: GIB,
                },
            );
            let err = RuntimeRoot::initialize_new_with(
                tmp.path().join("r"),
                probe.clone(),
                RootPolicy::default(),
            )
            .unwrap_err();
            assert!(
                matches!(err, StorageError::UnsupportedFilesystem { .. }),
                "{err}"
            );
        }
        probe.set(
            tmp.path(),
            FsInfo {
                magic: magic::XFS,
                read_only: true,
                available_bytes: GIB,
                total_bytes: GIB,
            },
        );
        let err = RuntimeRoot::initialize_new_with(
            tmp.path().join("r"),
            probe.clone(),
            RootPolicy::default(),
        )
        .unwrap_err();
        assert!(matches!(
            err,
            StorageError::RootUnhealthy {
                status: HealthStatus::ReadOnly,
                ..
            }
        ));
        probe.update(tmp.path(), |i| i.read_only = false);
        let policy = RootPolicy {
            min_free_bytes: 2 * GIB,
            ..RootPolicy::default()
        };
        let err = RuntimeRoot::initialize_new_with(tmp.path().join("r"), probe.clone(), policy)
            .unwrap_err();
        assert!(matches!(
            err,
            StorageError::RootUnhealthy {
                status: HealthStatus::NoSpace { .. },
                ..
            }
        ));
        // Nothing was created by the failed attempts.
        assert!(!tmp.path().join("r").exists());
        // Unknown filesystem probe failure.
        let empty_probe = Arc::new(FakeFsProbe::new());
        assert!(matches!(
            RuntimeRoot::initialize_new_with(
                tmp.path().join("r"),
                empty_probe,
                RootPolicy::default()
            ),
            Err(StorageError::Io { .. })
        ));
    }

    #[test]
    fn path_validation() {
        let p = RootPolicy::new(
            Some(Path::new("/home/u/git/vOPNsense")),
            Some(Path::new("/home/u")),
            0,
        );
        assert_eq!(p.forbidden_prefixes.len(), 2);
        assert!(validate_root_path(Path::new("/srv/vopnsense"), &p).is_ok());
        for bad in [
            "relative/path",
            "/srv/../etc",
            "/srv/./x",
            "/",
            "/home/u/git/other",
            "/home/u/git/vOPNsense/.data/root",
        ] {
            assert!(
                matches!(
                    validate_root_path(Path::new(bad), &p),
                    Err(StorageError::InvalidRootPath { .. })
                ),
                "{bad}"
            );
        }
        // Symlinked path into a forbidden tree is detected via canonicalization.
        let tmp = tempfile::tempdir().unwrap();
        let forbidden = tmp.path().join("project");
        fs::create_dir(&forbidden).unwrap();
        std::os::unix::fs::symlink(&forbidden, tmp.path().join("link")).unwrap();
        let p = RootPolicy::new(Some(&forbidden), None, 0);
        assert!(validate_root_path(&tmp.path().join("link/root"), &p).is_err());
        assert!(validate_root_path(&tmp.path().join("elsewhere/root"), &p).is_ok());
    }

    #[test]
    fn missing_root_is_reported_and_never_recreated() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, probe) = init(tmp.path());
        let uuid = root.uuid();
        let path = root.path().to_path_buf();
        fs::remove_dir_all(&path).unwrap();

        let status = root.health_check();
        assert_eq!(status.code(), "missing");
        assert!(status.to_string().contains("missing"));
        let err =
            RuntimeRoot::open_with(&path, uuid, probe.clone(), RootPolicy::default()).unwrap_err();
        assert!(matches!(
            err,
            StorageError::RootUnhealthy {
                status: HealthStatus::Missing { .. },
                ..
            }
        ));
        assert!(root.write_file("state/x", b"x", 0o600).is_err());
        assert!(root.ensure_layout().is_err());
        assert!(!path.exists(), "runtime root was silently recreated");

        // Directory restored but marker absent: still missing.
        fs::create_dir(&path).unwrap();
        assert!(matches!(root.health_check(), HealthStatus::Missing { .. }));
        assert!(matches!(
            root.guard(),
            Err(StorageError::RootUnhealthy {
                status: HealthStatus::Missing { .. },
                ..
            })
        ));
        assert!(!path.join(MARKER_FILE).exists());

        // A plain file in place of the root.
        fs::remove_dir(&path).unwrap();
        fs::write(&path, b"").unwrap();
        assert!(matches!(root.health_check(), HealthStatus::Missing { .. }));
    }

    #[test]
    fn marker_mismatch_is_detected() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, probe) = init(tmp.path());
        let other = Uuid::new_v4();
        let err = RuntimeRoot::open_with(root.path(), other, probe.clone(), RootPolicy::default())
            .unwrap_err();
        match err {
            StorageError::RootUnhealthy {
                status: HealthStatus::MarkerMismatch { expected, found },
                ..
            } => {
                assert_eq!(expected, other);
                assert_eq!(found, root.uuid().to_string());
            }
            e => panic!("unexpected {e}"),
        }
        // Replace the marker with a foreign one (e.g. a different disk mounted).
        let foreign = RootMarker::new(OffsetDateTime::now_utc());
        atomic::atomic_write_json(&root.path().join(MARKER_FILE), &foreign, 0o640).unwrap();
        let status = root.health_check();
        assert_eq!(status.code(), "marker-mismatch");
        assert!(status.to_string().contains(&foreign.uuid.to_string()));
        assert!(root.write_file("state/a", b"a", 0o600).is_err());
        assert!(!root.path().join("state/a").exists());
        // Corrupted marker.
        fs::write(root.path().join(MARKER_FILE), b"garbage").unwrap();
        match root.health_check() {
            HealthStatus::MarkerMismatch { found, .. } => assert!(found.contains("unreadable")),
            s => panic!("unexpected {s}"),
        }
        assert!(matches!(
            root.guard(),
            Err(StorageError::RootUnhealthy {
                status: HealthStatus::MarkerMismatch { .. },
                ..
            })
        ));
    }

    #[test]
    fn read_only_and_permission_denied_are_classified() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, probe) = init(tmp.path());
        // Read-only mount reported by statvfs.
        probe.update(tmp.path(), |i| i.read_only = true);
        assert_eq!(root.health_check(), HealthStatus::ReadOnly);
        assert_eq!(HealthStatus::ReadOnly.code(), "read-only");
        assert!(HealthStatus::ReadOnly.to_string().contains("read-only"));
        probe.update(tmp.path(), |i| i.read_only = false);

        if is_root() {
            return; // root bypasses mode bits; the chmod case cannot be observed.
        }
        // Directory made read-only with chmod: writes are denied.
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o555)).unwrap();
        let status = root.health_check();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o750)).unwrap();
        assert!(
            matches!(status, HealthStatus::PermissionDenied { .. }),
            "{status}"
        );
        assert_eq!(status.code(), "permission-denied");
        assert!(status.to_string().contains("permission denied"));

        // Unreadable marker.
        let marker = root.path().join(MARKER_FILE);
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o000)).unwrap();
        let status = root.health_check();
        let guard = root.guard();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(
            matches!(status, HealthStatus::PermissionDenied { .. }),
            "{status}"
        );
        assert!(matches!(
            guard,
            Err(StorageError::RootUnhealthy {
                status: HealthStatus::PermissionDenied { .. },
                ..
            })
        ));
        assert_eq!(root.health_check(), HealthStatus::Ok);
    }

    #[test]
    fn low_space_and_probe_failures() {
        let tmp = tempfile::tempdir().unwrap();
        let probe = fake_for(tmp.path());
        let policy = RootPolicy {
            min_free_bytes: 10 * GIB,
            ..RootPolicy::default()
        };
        let root =
            RuntimeRoot::initialize_new_with(tmp.path().join("r"), probe.clone(), policy).unwrap();
        probe.update(tmp.path(), |i| i.available_bytes = GIB);
        let status = root.health_check();
        assert_eq!(
            status,
            HealthStatus::NoSpace {
                available: GIB,
                required: 10 * GIB
            }
        );
        assert_eq!(status.code(), "no-space");
        assert!(status.to_string().contains("no space"));

        // Probe failure (e.g. stale mount) is classified, not panicking.
        let empty = Arc::new(FakeFsProbe::new());
        let status = health_check(
            root.path(),
            root.uuid(),
            empty.as_ref(),
            &RootPolicy::default(),
        );
        assert_eq!(status.code(), "missing");
        assert!(matches!(
            RuntimeRoot::open_with(root.path(), root.uuid(), empty, RootPolicy::default()),
            Err(StorageError::RootUnhealthy { .. })
        ));
    }

    #[test]
    fn io_error_classification() {
        let mk = |code| io::Error::from_raw_os_error(code);
        let space = FsInfo {
            magic: magic::EXT4,
            read_only: false,
            available_bytes: 5,
            total_bytes: 10,
        };
        assert_eq!(
            HealthStatus::from_io(&mk(libc::EROFS), "w", None, 0),
            HealthStatus::ReadOnly
        );
        assert_eq!(
            HealthStatus::from_io(&mk(libc::EPERM), "w", None, 0).code(),
            "permission-denied"
        );
        assert_eq!(
            HealthStatus::from_io(&mk(libc::ENOSPC), "w", Some(space), 7),
            HealthStatus::NoSpace {
                available: 5,
                required: 7
            }
        );
        assert_eq!(
            HealthStatus::from_io(&mk(libc::EDQUOT), "w", None, 1).code(),
            "no-space"
        );
        let other = HealthStatus::from_io(&mk(libc::EIO), "w", None, 0);
        assert_eq!(other.code(), "io-error");
        assert!(other.to_string().contains("I/O error"));
        assert!(!other.is_ok());
        assert!(HealthStatus::Ok.is_ok());
        assert_eq!(HealthStatus::Ok.to_string(), "ok");
        assert_eq!(HealthStatus::Ok.code(), "ok");
    }

    #[test]
    fn open_rejects_unsupported_filesystem() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, probe) = init(tmp.path());
        probe.set(
            root.path(),
            FsInfo {
                magic: magic::TMPFS,
                read_only: false,
                available_bytes: GIB,
                total_bytes: GIB,
            },
        );
        let err = RuntimeRoot::open_with(root.path(), root.uuid(), probe, RootPolicy::default())
            .unwrap_err();
        assert!(
            matches!(err, StorageError::UnsupportedFilesystem { .. }),
            "{err}"
        );
        assert!(err.to_string().contains("tmpfs"));
    }

    #[test]
    fn resolve_write_read_and_layout_repair() {
        let tmp = tempfile::tempdir().unwrap();
        let (root, _) = init(tmp.path());
        root.write_file("state/hello.toml", b"a = 1\n", 0o640)
            .unwrap();
        assert_eq!(root.read_file("state/hello.toml").unwrap(), b"a = 1\n");
        assert!(root.read_file("state/none").is_err());
        for bad in ["", "/etc/passwd", "../x", "state/../../x", "./x"] {
            assert!(
                matches!(root.resolve(bad), Err(StorageError::PathEscape(_))),
                "{bad}"
            );
        }
        fs::remove_dir_all(root.dir(Subdir::Evidence)).unwrap();
        let created = root.ensure_layout().unwrap();
        assert_eq!(created, vec![root.dir(Subdir::Evidence)]);
        assert!(root.ensure_layout().unwrap().is_empty());
    }

    #[test]
    fn real_probe_open_and_initialize() {
        // Uses the real statfs probe: the temp directory may be on tmpfs, in
        // which case the filesystem rule must reject it.
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("real");
        match RuntimeRoot::initialize_new(&target) {
            Ok(root) => {
                let reopened = RuntimeRoot::open(&target, root.uuid()).unwrap();
                assert_eq!(reopened.uuid(), root.uuid());
            }
            Err(StorageError::UnsupportedFilesystem { .. }) => {
                assert!(RuntimeRoot::open(&target, Uuid::new_v4()).is_err());
            }
            Err(e) => panic!("unexpected {e}"),
        }
    }

    #[test]
    fn subdir_paths_are_unique_and_relative() {
        let mut seen = std::collections::HashSet::new();
        for s in Subdir::ALL {
            assert!(!s.rel_path().starts_with('/'));
            assert!(seen.insert(s.rel_path()));
        }
        assert_eq!(HEALTH_TICK_SECS, 10);
    }

    #[test]
    fn env_policy_forbids_home_git() {
        let p = RootPolicy::from_home(Some(PathBuf::from("/home/u")));
        assert_eq!(p.forbidden_prefixes, vec![PathBuf::from("/home/u/git")]);
        assert_eq!(p.min_free_bytes, 0);
        assert!(RootPolicy::from_home(None).forbidden_prefixes.is_empty());
        assert!(
            RootPolicy::from_home(Some(PathBuf::from("rel")))
                .forbidden_prefixes
                .is_empty()
        );

        // The convenience constructors apply the environment policy.
        let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
            return;
        };
        if !home.is_absolute() {
            return;
        }
        assert_eq!(
            RootPolicy::from_env(),
            RootPolicy::from_home(Some(home.clone()))
        );
        let target = home
            .join("git")
            .join(format!("vop-storage-test-{}", Uuid::new_v4()));
        assert!(matches!(
            RuntimeRoot::open(&target, Uuid::new_v4()),
            Err(StorageError::InvalidRootPath { .. })
        ));
        assert!(matches!(
            RuntimeRoot::initialize_new(&target),
            Err(StorageError::InvalidRootPath { .. })
        ));
        assert!(
            !target.exists(),
            "validation must run before anything is created"
        );
    }

    #[test]
    fn interrupted_initialization_can_be_reinitialized() {
        let tmp = tempfile::tempdir().unwrap();
        let probe = fake_for(tmp.path());
        let path = tmp.path().join("root");
        fs::create_dir(&path).unwrap();
        // Simulate a crash after the layout was created and while the marker
        // temp file was being written.
        create_layout(&path).unwrap();
        let stale = path.join(format!(".{MARKER_FILE}.abc123{}", atomic::TEMP_SUFFIX));
        fs::write(&stale, b"{").unwrap();
        assert!(matches!(
            health_check(
                &path,
                Uuid::new_v4(),
                probe.as_ref(),
                &RootPolicy::default()
            ),
            HealthStatus::Missing { .. }
        ));
        let root =
            RuntimeRoot::initialize_new_with(&path, probe.clone(), RootPolicy::default()).unwrap();
        assert!(!stale.exists());
        assert_eq!(root.health_check(), HealthStatus::Ok);

        // Real data anywhere in the tree keeps the directory non-empty.
        let cases: [(&str, bool); 4] = [
            ("state/vopnsense.db", false),
            ("unrelated-dir/", false),
            ("state/config/revisions/.x.vop-tmp", false),
            ("ca/", true),
        ];
        for (i, (entry, ok)) in cases.into_iter().enumerate() {
            let p = tmp.path().join(format!("case{i}"));
            fs::create_dir(&p).unwrap();
            create_layout(&p).unwrap();
            if let Some(dir) = entry.strip_suffix('/') {
                fs::create_dir_all(p.join(dir)).unwrap();
            } else {
                fs::write(p.join(entry), b"x").unwrap();
            }
            let res = RuntimeRoot::initialize_new_with(&p, probe.clone(), RootPolicy::default());
            assert_eq!(res.is_ok(), ok, "{entry}: {res:?}");
            if !ok {
                assert!(matches!(res, Err(StorageError::NotEmpty { .. })));
            }
        }
        // A marked root is never treated as leftovers, even if otherwise empty.
        let marked = tmp.path().join("marked");
        fs::create_dir(&marked).unwrap();
        fs::write(marked.join(MARKER_FILE), b"{}").unwrap();
        assert!(matches!(
            RuntimeRoot::initialize_new_with(&marked, probe, RootPolicy::default()),
            Err(StorageError::NotEmpty { .. })
        ));
    }

    #[test]
    fn nearest_ancestor() {
        let tmp = tempfile::tempdir().unwrap();
        let (anc, rest) = nearest_existing_ancestor(&tmp.path().join("a/b")).unwrap();
        assert_eq!(anc, tmp.path());
        assert_eq!(rest, PathBuf::from("a/b"));
    }
}
