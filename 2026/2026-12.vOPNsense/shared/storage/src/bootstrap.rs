//! Requirements: DAT-001, APP-005, DEV-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425d6b2c-9f1d-4613-9ae0-a39766861e38
//! Bootstrap pointer files (design 4.1):
//!
//! * `/etc/vopnsense/install.toml` (root:vopnsense 0640) records the runtime
//!   root path and its marker UUID, the installed release path and the
//!   install time. The controller opens the runtime root from it.
//! * `<project>/.data/bootstrap.toml` mirrors the runtime root for `run.sh`
//!   convenience only; it is never authoritative and never holds runtime data.
//!
//! Paths are injectable so tests never touch `/etc`.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::atomic;
use crate::error::{StorageError, StorageResult};
use crate::runtime_root::{RootPolicy, validate_root_path};

/// Default location of the install pointer.
pub const INSTALL_TOML_PATH: &str = "/etc/vopnsense/install.toml";
/// Mode of `install.toml`.
pub const INSTALL_TOML_MODE: u32 = 0o640;
/// Project-relative path of the bootstrap mirror.
pub const BOOTSTRAP_MIRROR_REL: &str = ".data/bootstrap.toml";
/// Current schema of both files.
pub const BOOTSTRAP_SCHEMA: u32 = 1;

/// Content of `/etc/vopnsense/install.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct InstallToml {
    /// File schema version.
    pub schema: u32,
    /// Absolute runtime root path.
    pub runtime_root: PathBuf,
    /// UUID expected in the runtime root marker.
    pub runtime_root_uuid: Uuid,
    /// Installed release directory, e.g. `/opt/vopnsense/releases/<id>`.
    pub release_path: PathBuf,
    /// Installation time (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub installed_at: OffsetDateTime,
}

impl InstallToml {
    /// Default path of the install pointer.
    pub fn default_path() -> &'static Path {
        Path::new(INSTALL_TOML_PATH)
    }

    /// Builds a pointer with the current schema.
    pub fn new(
        runtime_root: PathBuf,
        runtime_root_uuid: Uuid,
        release_path: PathBuf,
        installed_at: OffsetDateTime,
    ) -> Self {
        Self {
            schema: BOOTSTRAP_SCHEMA,
            runtime_root,
            runtime_root_uuid,
            release_path,
            installed_at,
        }
    }

    /// Checks schema and that both paths are absolute.
    pub fn validate(&self, path: &Path) -> StorageResult<()> {
        if self.schema != BOOTSTRAP_SCHEMA {
            return Err(StorageError::format(
                path,
                format!("unsupported schema {}", self.schema),
            ));
        }
        for (name, p) in [
            ("runtime_root", &self.runtime_root),
            ("release_path", &self.release_path),
        ] {
            if !p.is_absolute() {
                return Err(StorageError::format(
                    path,
                    format!("{name} must be absolute"),
                ));
            }
        }
        Ok(())
    }

    /// Reads and validates the pointer at `path`.
    pub fn read(path: &Path) -> StorageResult<Self> {
        let v: Self = atomic::read_toml(path)?;
        v.validate(path)?;
        Ok(v)
    }

    /// Validates and writes the pointer atomically (mode 0640).
    pub fn write(&self, path: &Path) -> StorageResult<()> {
        self.validate(path)?;
        atomic::atomic_write_toml(path, self, INSTALL_TOML_MODE)
    }
}

/// Content of `<project>/.data/bootstrap.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootstrapMirror {
    /// File schema version.
    pub schema: u32,
    /// Runtime root path (copied from `install.toml`).
    pub runtime_root: PathBuf,
    /// Runtime root UUID.
    pub runtime_root_uuid: Uuid,
    /// Last update time (UTC).
    #[serde(with = "time::serde::rfc3339")]
    pub updated_at: OffsetDateTime,
}

impl BootstrapMirror {
    /// Mirror of `install`.
    pub fn from_install(install: &InstallToml, now: OffsetDateTime) -> Self {
        Self {
            schema: BOOTSTRAP_SCHEMA,
            runtime_root: install.runtime_root.clone(),
            runtime_root_uuid: install.runtime_root_uuid,
            updated_at: now,
        }
    }

    /// Path of the mirror inside `project_root`.
    pub fn path_in(project_root: &Path) -> PathBuf {
        project_root.join(BOOTSTRAP_MIRROR_REL)
    }

    /// Reads the mirror of `project_root`, if present.
    pub fn read(project_root: &Path) -> StorageResult<Option<Self>> {
        let p = Self::path_in(project_root);
        if !p.exists() {
            return Ok(None);
        }
        let v: Self = atomic::read_toml(&p)?;
        if v.schema != BOOTSTRAP_SCHEMA {
            return Err(StorageError::format(
                &p,
                format!("unsupported schema {}", v.schema),
            ));
        }
        Ok(Some(v))
    }

    /// Writes the mirror into `project_root/.data/` (created if needed; the
    /// directory is Git-ignored). Refuses a runtime root that is relative,
    /// contains `.`/`..` segments, or resolves (through symlinks) inside the
    /// project tree.
    pub fn write(&self, project_root: &Path) -> StorageResult<()> {
        validate_root_path(
            &self.runtime_root,
            &RootPolicy::new(Some(project_root), None, 0),
        )?;
        let p = Self::path_in(project_root);
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir).map_err(|e| StorageError::io(dir, e))?;
        }
        atomic::atomic_write_toml(&p, self, 0o644)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use time::macros::datetime;

    fn sample() -> InstallToml {
        InstallToml::new(
            PathBuf::from("/srv/vopnsense"),
            Uuid::new_v4(),
            PathBuf::from("/opt/vopnsense/releases/1"),
            datetime!(2026-12-13 10:00:00 UTC),
        )
    }

    #[test]
    fn install_toml_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("install.toml");
        let v = sample();
        v.write(&p).unwrap();
        assert_eq!(InstallToml::read(&p).unwrap(), v);
        let mode = std::fs::metadata(&p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, INSTALL_TOML_MODE);
        let text = std::fs::read_to_string(&p).unwrap();
        assert!(text.contains("runtime_root = \"/srv/vopnsense\""));
        assert!(text.contains("2026-12-13T10:00:00Z"));
        assert_eq!(
            InstallToml::default_path(),
            Path::new("/etc/vopnsense/install.toml")
        );
    }

    #[test]
    fn install_toml_validation() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("install.toml");
        let mut v = sample();
        v.runtime_root = PathBuf::from("relative");
        assert!(matches!(v.write(&p), Err(StorageError::Format { .. })));
        let mut v = sample();
        v.release_path = PathBuf::from("rel");
        assert!(v.write(&p).is_err());
        let mut v = sample();
        v.schema = 99;
        assert!(v.write(&p).is_err());
        assert!(!p.exists());
        std::fs::write(&p, "schema = 1\nunknown = 2\n").unwrap();
        assert!(InstallToml::read(&p).is_err());
        let mut v = sample();
        v.schema = 2;
        atomic::atomic_write_toml(&p, &v, 0o640).unwrap();
        assert!(InstallToml::read(&p).is_err());
        assert!(InstallToml::read(&dir.path().join("missing")).is_err());
    }

    #[test]
    fn mirror_round_trip() {
        let project = tempfile::tempdir().unwrap();
        assert_eq!(BootstrapMirror::read(project.path()).unwrap(), None);
        let install = sample();
        let now = datetime!(2026-12-13 11:00:00 UTC);
        let m = BootstrapMirror::from_install(&install, now);
        m.write(project.path()).unwrap();
        let got = BootstrapMirror::read(project.path()).unwrap().unwrap();
        assert_eq!(got, m);
        assert_eq!(got.runtime_root_uuid, install.runtime_root_uuid);
        assert!(project.path().join(".data/bootstrap.toml").is_file());

        let mut inside = m.clone();
        inside.runtime_root = project.path().join("data");
        assert!(matches!(
            inside.write(project.path()),
            Err(StorageError::InvalidRootPath { .. })
        ));
        let mut bad = m;
        bad.schema = 7;
        atomic::atomic_write_toml(&BootstrapMirror::path_in(project.path()), &bad, 0o644).unwrap();
        assert!(BootstrapMirror::read(project.path()).is_err());
    }

    #[test]
    fn mirror_rejects_relative_dotdot_and_symlinked_roots() {
        let base = tempfile::tempdir().unwrap();
        let project = base.path().join("project");
        std::fs::create_dir(&project).unwrap();
        std::os::unix::fs::symlink(&project, base.path().join("alias")).unwrap();
        let mut m = BootstrapMirror::from_install(&sample(), datetime!(2026-12-13 11:00:00 UTC));
        for bad in [
            PathBuf::from("relative/root"),
            project.join("../project/data"),
            base.path().join("elsewhere/../project/data"),
            base.path().join("alias/data"),
        ] {
            m.runtime_root = bad.clone();
            assert!(
                matches!(m.write(&project), Err(StorageError::InvalidRootPath { .. })),
                "{}",
                bad.display()
            );
        }
        assert!(!BootstrapMirror::path_in(&project).exists());
        m.runtime_root = base.path().join("runtime");
        m.write(&project).unwrap();
    }

    #[test]
    fn mirror_write_fails_when_data_dir_is_a_file() {
        let project = tempfile::tempdir().unwrap();
        std::fs::write(project.path().join(".data"), b"").unwrap();
        let m = BootstrapMirror::from_install(&sample(), datetime!(2026-12-13 11:00:00 UTC));
        assert!(matches!(
            m.write(project.path()),
            Err(StorageError::Io { .. })
        ));
    }
}
