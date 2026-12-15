//! Requirements: FAIL-004, DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4285f1ce-532f-4531-9845-9a31bcae8dbf
//!
//! [`ProfileStore`]: persistence of [`FallbackProfile`]s.
//! [`FsProfileStore`] writes `<root>/fallback/<profile_id>/` (every file
//! at its profile-relative path, i.e. the layout `vopnsense-privileged`
//! reads, plus the store's own `bundle.json` and `SHA256SUMS`, which the
//! helper ignores)
//! through a temporary directory and an atomic rename, then points
//! `<root>/fallback/current` at it. Saving an existing profile is a no-op
//! (idempotent). [`MemProfileStore`] is the in-memory fake for tests.

use crate::error::{NetworkError, Result};
use crate::fallback_render::FallbackProfile;
use crate::helper_profile::{PPPOE_SECRET_FILE, pppoe_secret_content};
use std::collections::BTreeMap;
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _, PermissionsExt as _};
use std::path::{Component, Path, PathBuf};
use std::sync::Mutex;
use std::time::SystemTime;
use vop_domain::Secret;

/// Number of non-current profiles kept by [`FsProfileStore`] (for a
/// rollback or an activation racing a regeneration).
pub const KEEP_PREVIOUS: usize = 2;
/// Mode of every directory the store creates.
pub const DIR_MODE: u32 = 0o700;
/// Mode of the store's own metadata files (`profile.json` embeds every
/// rendered file, including client MACs and host names).
pub const META_MODE: u32 = 0o600;
const TMP_PREFIX: &str = ".tmp-";
/// The store's metadata file (the whole [`FallbackProfile`]).
pub const BUNDLE_JSON: &str = "bundle.json";

/// Persistence of fallback profiles.
pub trait ProfileStore {
    /// Stores the profile (idempotent) and marks it current. Returns its
    /// location.
    fn save(&self, profile: &FallbackProfile) -> Result<PathBuf>;
    /// Loads a stored profile and verifies its checksums.
    fn load(&self, profile_id: &str) -> Result<FallbackProfile>;
    /// Identifier of the current profile.
    fn current(&self) -> Result<Option<String>>;
    /// Writes the PPPoE password into a stored profile
    /// ([`PPPOE_SECRET_FILE`], mode 0600) for the helper to read at
    /// activation. The content is validated against the helper's rules.
    fn write_pppoe_secret(&self, profile_id: &str, password: &Secret<String>) -> Result<()>;
}

fn io_err(path: &Path, e: &std::io::Error) -> NetworkError {
    NetworkError::Io {
        path: path.to_path_buf(),
        reason: e.to_string(),
    }
}

fn safe_rel(rel: &str) -> Result<PathBuf> {
    let p = PathBuf::from(rel);
    if rel.is_empty() || !p.components().all(|c| matches!(c, Component::Normal(_))) {
        return Err(NetworkError::invalid(
            "rel_path",
            format!("{rel:?} is not a safe relative path"),
        ));
    }
    Ok(p)
}

/// Creates `dir` (and missing parents) with [`DIR_MODE`] and enforces the
/// mode on `dir` itself.
fn make_dir(dir: &Path) -> Result<()> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(DIR_MODE)
        .create(dir)
        .map_err(|e| io_err(dir, &e))?;
    fs::set_permissions(dir, fs::Permissions::from_mode(DIR_MODE)).map_err(|e| io_err(dir, &e))
}

/// Writes `bytes` to a new file with exactly `mode` (independent of the
/// process umask) and syncs it.
fn write_file(path: &Path, bytes: &[u8], mode: u32) -> Result<()> {
    if let Some(parent) = path.parent() {
        make_dir(parent)?;
    }
    let mode = mode & 0o777;
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(path)
        .map_err(|e| io_err(path, &e))?;
    f.set_permissions(fs::Permissions::from_mode(mode))
        .map_err(|e| io_err(path, &e))?;
    f.write_all(bytes).map_err(|e| io_err(path, &e))?;
    f.sync_all().map_err(|e| io_err(path, &e))
}

/// fsyncs a directory so renames inside it are durable.
fn sync_dir(dir: &Path) -> Result<()> {
    fs::File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(|e| io_err(dir, &e))
}

/// File-system store under `<runtime root>/fallback`.
///
/// Every directory is created 0700 and every file with the mode of its
/// [`crate::files::RenderedFile`] (metadata 0600). After each save the
/// store keeps only the current profile and the [`KEEP_PREVIOUS`] most
/// recent others, and removes temporary directories left by a crash.
#[derive(Debug, Clone)]
pub struct FsProfileStore {
    base: PathBuf,
}

impl FsProfileStore {
    /// Store rooted at `<runtime_root>/fallback`.
    pub fn new(runtime_root: &Path) -> Self {
        FsProfileStore {
            base: runtime_root.join("fallback"),
        }
    }

    fn dir(&self, id: &str) -> Result<PathBuf> {
        vop_contracts::privileged::validate_ident("profile_id", id)
            .map_err(|e| NetworkError::invalid("profile_id", e.to_string()))?;
        Ok(self.base.join(id))
    }

    /// Removes `.tmp-*` leftovers (the store has a single writer).
    fn remove_temporaries(&self) -> Result<()> {
        let rd = fs::read_dir(&self.base).map_err(|e| io_err(&self.base, &e))?;
        for entry in rd.flatten() {
            if entry.file_name().to_string_lossy().starts_with(TMP_PREFIX) {
                let p = entry.path();
                let r = if p.is_dir() {
                    fs::remove_dir_all(&p)
                } else {
                    fs::remove_file(&p)
                };
                r.map_err(|e| io_err(&p, &e))?;
            }
        }
        Ok(())
    }

    /// Stored profile identifiers with their age, newest first.
    fn stored(&self) -> Result<Vec<(SystemTime, String)>> {
        let rd = fs::read_dir(&self.base).map_err(|e| io_err(&self.base, &e))?;
        let mut v = Vec::new();
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let meta = entry.path().join(BUNDLE_JSON);
            if name.starts_with('.') || !entry.path().is_dir() || self.dir(&name).is_err() {
                continue;
            }
            let at = fs::metadata(&meta)
                .and_then(|m| m.modified())
                .unwrap_or(SystemTime::UNIX_EPOCH);
            v.push((at, name));
        }
        v.sort_by(|a, b| b.cmp(a));
        Ok(v)
    }

    /// Deletes every stored profile except `current` and the
    /// [`KEEP_PREVIOUS`] most recent others.
    fn prune(&self, current: &str) -> Result<()> {
        let old = self
            .stored()?
            .into_iter()
            .filter(|(_, id)| id != current)
            .skip(KEEP_PREVIOUS);
        for (_, id) in old {
            let p = self.base.join(&id);
            fs::remove_dir_all(&p).map_err(|e| io_err(&p, &e))?;
        }
        Ok(())
    }
}

impl ProfileStore for FsProfileStore {
    fn save(&self, profile: &FallbackProfile) -> Result<PathBuf> {
        profile.verify_checksums()?;
        let dir = self.dir(&profile.profile_id)?;
        make_dir(&self.base)?;
        self.remove_temporaries()?;
        if !dir.join(BUNDLE_JSON).exists() {
            let tmp = self.base.join(format!(
                "{TMP_PREFIX}{}-{}",
                profile.profile_id,
                std::process::id()
            ));
            make_dir(&tmp)?;
            for f in &profile.files {
                write_file(
                    &tmp.join(safe_rel(&f.rel_path)?),
                    f.content.as_bytes(),
                    f.mode,
                )?;
            }
            let json = serde_json::to_vec_pretty(profile)
                .map_err(|e| NetworkError::invalid("profile", e.to_string()))?;
            write_file(&tmp.join(BUNDLE_JSON), &json, META_MODE)?;
            write_file(
                &tmp.join("SHA256SUMS"),
                profile.manifest().as_bytes(),
                META_MODE,
            )?;
            if dir.exists() {
                fs::remove_dir_all(&dir).map_err(|e| io_err(&dir, &e))?;
            }
            fs::rename(&tmp, &dir).map_err(|e| io_err(&dir, &e))?;
        }
        let cur_tmp = self.base.join(format!("{TMP_PREFIX}current"));
        write_file(&cur_tmp, profile.profile_id.as_bytes(), META_MODE)?;
        let cur = self.base.join("current");
        fs::rename(&cur_tmp, &cur).map_err(|e| io_err(&cur, &e))?;
        sync_dir(&self.base)?;
        self.prune(&profile.profile_id)?;
        Ok(dir)
    }

    fn load(&self, profile_id: &str) -> Result<FallbackProfile> {
        let path = self.dir(profile_id)?.join(BUNDLE_JSON);
        let bytes = fs::read(&path).map_err(|e| io_err(&path, &e))?;
        let p: FallbackProfile = serde_json::from_slice(&bytes)
            .map_err(|e| NetworkError::invalid(BUNDLE_JSON, e.to_string()))?;
        p.verify_checksums()?;
        Ok(p)
    }

    fn current(&self) -> Result<Option<String>> {
        let cur = self.base.join("current");
        match fs::read_to_string(&cur) {
            Ok(s) => Ok(Some(s.trim().to_owned())),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_err(&cur, &e)),
        }
    }

    fn write_pppoe_secret(&self, profile_id: &str, password: &Secret<String>) -> Result<()> {
        let dir = self.dir(profile_id)?;
        if !dir.join(BUNDLE_JSON).is_file() {
            return Err(NetworkError::invalid("profile_id", "unknown profile"));
        }
        let content = pppoe_secret_content(password)?;
        let tmp = dir.join(format!("{TMP_PREFIX}{PPPOE_SECRET_FILE}"));
        write_file(&tmp, content.expose().as_bytes(), META_MODE)?;
        let dest = dir.join(PPPOE_SECRET_FILE);
        fs::rename(&tmp, &dest).map_err(|e| io_err(&dest, &e))?;
        sync_dir(&dir)
    }
}

/// In-memory fake.
#[derive(Debug, Default)]
pub struct MemProfileStore {
    inner: Mutex<(BTreeMap<String, FallbackProfile>, Option<String>)>,
    secrets: Mutex<BTreeMap<String, Secret<String>>>,
}

impl MemProfileStore {
    /// The `pppoe.secret` content written for `profile_id`, if any.
    pub fn pppoe_secret(&self, profile_id: &str) -> Option<Secret<String>> {
        self.secrets
            .lock()
            .ok()
            .and_then(|g| g.get(profile_id).cloned())
    }
}

impl ProfileStore for MemProfileStore {
    fn save(&self, profile: &FallbackProfile) -> Result<PathBuf> {
        profile.verify_checksums()?;
        let mut g = self
            .inner
            .lock()
            .map_err(|_| NetworkError::invalid("store", "poisoned"))?;
        g.0.insert(profile.profile_id.clone(), profile.clone());
        g.1 = Some(profile.profile_id.clone());
        Ok(PathBuf::from(format!("mem:{}", profile.profile_id)))
    }

    fn load(&self, profile_id: &str) -> Result<FallbackProfile> {
        let g = self
            .inner
            .lock()
            .map_err(|_| NetworkError::invalid("store", "poisoned"))?;
        g.0.get(profile_id)
            .cloned()
            .ok_or_else(|| NetworkError::invalid("profile_id", "unknown profile"))
    }

    fn current(&self) -> Result<Option<String>> {
        let g = self
            .inner
            .lock()
            .map_err(|_| NetworkError::invalid("store", "poisoned"))?;
        Ok(g.1.clone())
    }

    fn write_pppoe_secret(&self, profile_id: &str, password: &Secret<String>) -> Result<()> {
        self.load(profile_id)?;
        let content = pppoe_secret_content(password)?;
        let mut g = self
            .secrets
            .lock()
            .map_err(|_| NetworkError::invalid("store", "poisoned"))?;
        g.insert(profile_id.to_owned(), content);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fallback_render::render_fallback_profile;
    use crate::model::HostNics;
    use crate::test_fixtures::{NOW, dual_stack, guest_lan_mac, guest_wan_mac, leases};

    fn profile() -> FallbackProfile {
        let ctx = crate::fallback_render::FallbackContext {
            nics: HostNics::new("enp1s0", "enp2s0").expect("nics"),
            guest_wan_mac: guest_wan_mac(),
            guest_lan_mac: guest_lan_mac(),
            probe_port: None,
            now: NOW,
        };
        render_fallback_profile(&dual_stack(), &leases(), &ctx).expect("profile")
    }

    #[test]
    fn fs_store_round_trip() {
        let dir = tempfile::tempdir().expect("tmp");
        let store = FsProfileStore::new(dir.path());
        assert_eq!(store.current().expect("cur"), None);
        let p = profile();
        let at = store.save(&p).expect("save");
        assert!(
            at.join("networkd/90-vopnsense-br-lan.network.d/50-vopnsense-fallback.conf")
                .is_file()
        );
        assert!(at.join("profile.json").is_file());
        assert!(at.join("SHA256SUMS").is_file());
        assert_eq!(store.save(&p).expect("again"), at);
        assert_eq!(store.current().expect("cur"), Some(p.profile_id.clone()));
        assert_eq!(store.load(&p.profile_id).expect("load"), p);
        assert!(store.load("../etc").is_err());
        assert!(store.load("missing").is_err());
        let mut bad = p.clone();
        bad.files[0].content.push('x');
        assert!(store.save(&bad).is_err());
        // Modes: directories 0700, files per RenderedFile.mode, metadata 0600.
        let mode = |p: &Path| fs::metadata(p).expect("meta").permissions().mode() & 0o777;
        assert_eq!(mode(&dir.path().join("fallback")), 0o700);
        assert_eq!(mode(&at), 0o700);
        assert_eq!(mode(&at.join("networkd")), 0o700);
        for f in &p.files {
            assert_eq!(
                mode(&at.join(&f.rel_path)),
                f.mode & 0o777,
                "{}",
                f.rel_path
            );
        }
        assert_eq!(mode(&at.join(BUNDLE_JSON)), 0o600);
        assert_eq!(mode(&at.join("profile.json")), 0o600);
        assert_eq!(mode(&dir.path().join("fallback/current")), 0o600);
        // PPPoE secret: validated, 0600, only for stored profiles.
        store
            .write_pppoe_secret(&p.profile_id, &Secret::new("pw-1".into()))
            .expect("secret");
        assert_eq!(
            fs::read_to_string(at.join("pppoe.secret")).expect("read"),
            "pw-1\n"
        );
        assert_eq!(mode(&at.join("pppoe.secret")), 0o600);
        assert!(
            store
                .write_pppoe_secret(&p.profile_id, &Secret::new("a\"b".into()))
                .is_err()
        );
        assert!(
            store
                .write_pppoe_secret("r1-missing", &Secret::new("pw".into()))
                .is_err()
        );
        assert!(
            store
                .write_pppoe_secret("../x", &Secret::new("pw".into()))
                .is_err()
        );
        assert!(safe_rel("../x").is_err());
        assert!(safe_rel("/etc/x").is_err());
        assert!(safe_rel("").is_err());
    }

    #[test]
    fn fs_store_prunes_and_cleans() {
        let dir = tempfile::tempdir().expect("tmp");
        let store = FsProfileStore::new(dir.path());
        let base = dir.path().join("fallback");
        let mut ids = Vec::new();
        for i in 0..5 {
            let mut p = profile();
            p.files[0].content.push_str(&format!("# variant {i}\n"));
            p.checksums
                .insert(p.files[0].rel_path.clone(), p.files[0].sha256());
            p.manifest_sha256 = crate::files::sha256_hex(p.manifest().as_bytes());
            p.profile_id = format!("r42-v{i}");
            // A crash leftover and a stray file must not survive a save.
            fs::create_dir_all(base.join(".tmp-crash/x")).expect("mk");
            store.save(&p).expect("save");
            assert!(!base.join(".tmp-crash").exists());
            ids.push(p.profile_id);
        }
        let left: Vec<String> = store
            .stored()
            .expect("stored")
            .into_iter()
            .map(|(_, id)| id)
            .collect();
        assert_eq!(left.len(), 1 + KEEP_PREVIOUS, "{left:?}");
        assert!(left.contains(&"r42-v4".to_owned()));
        assert_eq!(store.current().expect("cur").as_deref(), Some("r42-v4"));
        assert!(store.load("r42-v4").is_ok());
        // Unrelated entries are ignored by the pruning.
        fs::write(base.join("README"), "x").expect("w");
        fs::create_dir_all(base.join("not valid!")).expect("mk");
        store.prune("r42-v4").expect("prune");
        assert!(base.join("README").exists());
    }

    #[test]
    fn mem_store() {
        let s = MemProfileStore::default();
        let p = profile();
        s.save(&p).expect("save");
        assert_eq!(s.current().expect("cur"), Some(p.profile_id.clone()));
        assert_eq!(s.load(&p.profile_id).expect("load"), p);
        assert!(s.load("x").is_err());
        s.write_pppoe_secret(&p.profile_id, &Secret::new("pw".into()))
            .expect("secret");
        assert_eq!(
            s.pppoe_secret(&p.profile_id).map(|x| x.expose().clone()),
            Some("pw\n".to_owned())
        );
        assert!(
            s.write_pppoe_secret("x", &Secret::new("pw".into()))
                .is_err()
        );
        assert!(
            s.write_pppoe_secret(&p.profile_id, &Secret::new(String::new()))
                .is_err()
        );
    }
}
