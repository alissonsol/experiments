//! Requirements: DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4279be5f-7d16-4dde-924f-981d59791c4a
//!
//! The shared secret store service (design 5.3). Every area that reads or
//! changes `<root>/secrets/secrets.enc` goes through the one
//! [`SecretService`] on [`crate::app::AppContext`]:
//!
//! * the master key comes from one [`MasterKeySource`] (production: the
//!   systemd credential `vopnsense-master`, loaded once; tests install a
//!   fixed key);
//! * every access holds an in-process mutex and an exclusive `flock` on
//!   `<store>.lock` (`secrets/secrets.enc.lock`), so concurrent
//!   read-modify-write cycles of the lifecycle, configuration and
//!   maintenance areas (and of other processes taking the same lock) never
//!   lose entries.
//!
//! Error messages never contain secret values.

use parking_lot::{Mutex, RwLock};
use std::path::{Path, PathBuf};
use std::sync::{Arc, OnceLock};
use vop_domain::Secret;
use vop_storage::secrets::{MasterKey, SecretStore, SubKey};

/// Failure of a secret store access (secret-free).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SecretError {
    /// The master key is not available.
    #[error("master key: {0}")]
    MasterKey(String),
    /// The store or its lock could not be read or written.
    #[error("secret store: {0}")]
    Store(String),
}

/// Where the master key comes from.
pub trait MasterKeySource: Send + Sync + std::fmt::Debug {
    /// The master key.
    fn load(&self) -> Result<Arc<MasterKey>, SecretError>;
}

/// The systemd credential `vopnsense-master` (`$CREDENTIALS_DIRECTORY`),
/// loaded on first successful use and kept.
#[derive(Debug, Default)]
pub struct CredentialKeySource {
    key: OnceLock<Arc<MasterKey>>,
}

impl MasterKeySource for CredentialKeySource {
    fn load(&self) -> Result<Arc<MasterKey>, SecretError> {
        if let Some(k) = self.key.get() {
            return Ok(k.clone());
        }
        let k = Arc::new(
            MasterKey::load_from_credentials()
                .map_err(|e| SecretError::MasterKey(e.to_string()))?,
        );
        Ok(self.key.get_or_init(|| k).clone())
    }
}

/// A fixed key (tests, tools).
#[derive(Debug, Clone)]
pub struct FixedKeySource(pub Arc<MasterKey>);

impl MasterKeySource for FixedKeySource {
    fn load(&self) -> Result<Arc<MasterKey>, SecretError> {
        Ok(self.0.clone())
    }
}

/// The shared, lock-protected secret store service.
#[derive(Debug)]
pub struct SecretService {
    source: RwLock<Arc<dyn MasterKeySource>>,
    lock: Mutex<()>,
}

impl Default for SecretService {
    fn default() -> Self {
        Self::new(Arc::new(CredentialKeySource::default()))
    }
}

/// Lock file of the store at `store` (`secrets.enc` → `secrets.enc.lock`).
pub fn lock_path(store: &Path) -> PathBuf {
    let mut name = store
        .file_name()
        .map(std::ffi::OsStr::to_os_string)
        .unwrap_or_default();
    name.push(".lock");
    store.with_file_name(name)
}

fn store_err(e: impl std::fmt::Display) -> SecretError {
    SecretError::Store(e.to_string())
}

fn lock_file(store: &Path) -> Result<std::fs::File, SecretError> {
    let path = lock_path(store);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| store_err(format!("{}: {e}", dir.display())))?;
    }
    let f = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .write(true)
        .open(&path)
        .map_err(|e| store_err(format!("{}: {e}", path.display())))?;
    f.lock()
        .map_err(|e| store_err(format!("{}: {e}", path.display())))?;
    Ok(f)
}

impl SecretService {
    /// A service over `source`.
    pub fn new(source: Arc<dyn MasterKeySource>) -> Self {
        SecretService {
            source: RwLock::new(source),
            lock: Mutex::new(()),
        }
    }

    /// Replaces the master key source.
    pub fn set_key_source(&self, source: Arc<dyn MasterKeySource>) {
        *self.source.write() = source;
    }

    /// Installs a fixed master key.
    pub fn set_master_key(&self, key: MasterKey) {
        self.set_key_source(Arc::new(FixedKeySource(Arc::new(key))));
    }

    /// The master key.
    pub fn master_key(&self) -> Result<Arc<MasterKey>, SecretError> {
        let src = self.source.read().clone();
        src.load()
    }

    /// The subkey for `label` (HKDF of the master key).
    pub fn subkey(&self, label: &str) -> Result<SubKey, SecretError> {
        self.master_key()?
            .derive(label)
            .map_err(|e| SecretError::MasterKey(e.to_string()))
    }

    /// Runs `f` on the store at `store` (`None` when it does not exist)
    /// under the lock. Blocking: call from the blocking pool.
    pub fn read<R>(
        &self,
        store: &Path,
        f: impl FnOnce(Option<&SecretStore>) -> R,
    ) -> Result<R, SecretError> {
        let key = self.master_key()?;
        let _g = self.lock.lock();
        let _f = lock_file(store)?;
        if !store.exists() {
            return Ok(f(None));
        }
        let s = SecretStore::open(store, &key).map_err(store_err)?;
        Ok(f(Some(&s)))
    }

    /// A snapshot of the store (`None` when it does not exist).
    pub fn snapshot(&self, store: &Path) -> Result<Option<SecretStore>, SecretError> {
        let key = self.master_key()?;
        let _g = self.lock.lock();
        let _f = lock_file(store)?;
        if !store.exists() {
            return Ok(None);
        }
        SecretStore::open(store, &key).map(Some).map_err(store_err)
    }

    /// One value.
    pub fn get(&self, store: &Path, id: &str) -> Result<Option<Secret<Vec<u8>>>, SecretError> {
        self.read(store, |s| {
            s.and_then(|s| s.get(id)).map(|v| Secret::new(v.to_vec()))
        })
    }

    /// One UTF-8 value.
    pub fn get_string(
        &self,
        store: &Path,
        id: &str,
    ) -> Result<Option<Secret<String>>, SecretError> {
        Ok(self
            .get(store, id)?
            .and_then(|v| String::from_utf8(v.expose().clone()).ok())
            .map(Secret::new))
    }

    /// Read-modify-write under the lock: opens (or creates) the store and
    /// runs `f`, then saves it when `f` succeeds (`SecretStore::put`
    /// already persists each entry it writes). Blocking: call from the
    /// blocking pool.
    pub fn update<R>(
        &self,
        store: &Path,
        f: impl FnOnce(&mut SecretStore) -> Result<R, String>,
    ) -> Result<R, SecretError> {
        let key = self.master_key()?;
        let _g = self.lock.lock();
        let _f = lock_file(store)?;
        let mut s = if store.exists() {
            SecretStore::open(store, &key)
        } else {
            if let Some(dir) = store.parent() {
                std::fs::create_dir_all(dir)
                    .map_err(|e| store_err(format!("{}: {e}", dir.display())))?;
            }
            SecretStore::create(store, &key)
        }
        .map_err(store_err)?;
        let out = f(&mut s).map_err(SecretError::Store)?;
        s.save().map_err(store_err)?;
        Ok(out)
    }

    /// Stores every `(id, value)` pair.
    pub fn put_all(&self, store: &Path, items: Vec<(String, Vec<u8>)>) -> Result<(), SecretError> {
        self.update(store, |s| {
            for (id, v) in items {
                s.put(&id, v).map_err(|e| e.to_string())?;
            }
            Ok(())
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn svc() -> SecretService {
        let s = SecretService::default();
        s.set_master_key(MasterKey::from_bytes([3; 32]));
        s
    }

    #[test]
    fn paths_and_missing_key() {
        assert_eq!(
            lock_path(Path::new("/r/secrets/secrets.enc")),
            PathBuf::from("/r/secrets/secrets.enc.lock")
        );
        let none = SecretService::new(Arc::new(CredentialKeySource::default()));
        // No systemd credential in tests (unless the environment sets one).
        if std::env::var_os("CREDENTIALS_DIRECTORY").is_none() {
            assert!(matches!(none.master_key(), Err(SecretError::MasterKey(_))));
        }
        assert!(format!("{none:?}").contains("SecretService"));
    }

    #[test]
    fn fixed_source_from_a_credentials_dir() {
        let dir = tempfile::tempdir().expect("tmp");
        std::fs::write(dir.path().join("vopnsense-master"), [9u8; 32]).expect("write");
        let k = MasterKey::load_from_credentials_dir(dir.path()).expect("key");
        let s = SecretService::new(Arc::new(FixedKeySource(Arc::new(k))));
        assert!(s.subkey("probe").is_ok());
    }

    #[test]
    fn read_update_and_concurrency() {
        let dir = tempfile::tempdir().expect("tmp");
        let store = dir.path().join("secrets").join("secrets.enc");
        let s = Arc::new(svc());
        assert!(s.get(&store, "a").expect("get").is_none());
        assert!(s.snapshot(&store).expect("snap").is_none());
        s.put_all(&store, vec![("a".into(), b"1".to_vec())])
            .expect("put");
        assert_eq!(s.get(&store, "a").expect("get").expect("a").expose(), b"1");
        assert_eq!(
            s.get_string(&store, "a").expect("get").expect("a").expose(),
            "1"
        );
        assert!(
            s.snapshot(&store)
                .expect("snap")
                .expect("store")
                .contains("a")
        );
        assert!(lock_path(&store).exists());
        // A failing update reports the error.
        let e = s.update(&store, |st| {
            st.put("b", b"2".to_vec()).map_err(|e| e.to_string())?;
            Err::<(), _>("refused".to_owned())
        });
        assert_eq!(e, Err(SecretError::Store("refused".into())));
        // Concurrent writers never lose an entry.
        let mut threads = Vec::new();
        for i in 0..8 {
            let s = s.clone();
            let store = store.clone();
            threads.push(std::thread::spawn(move || {
                s.put_all(&store, vec![(format!("k{i}"), vec![i])])
                    .expect("put");
            }));
        }
        for t in threads {
            t.join().expect("join");
        }
        let n = s
            .read(&store, |st| st.map_or(0, |st| st.ids().len()))
            .expect("read");
        assert_eq!(n, 10, "a, b (persisted by put) and k0..k7");
        // A wrong key cannot open the store.
        let other = SecretService::default();
        other.set_master_key(MasterKey::from_bytes([4; 32]));
        assert!(matches!(other.get(&store, "a"), Err(SecretError::Store(_))));
        assert!(
            SecretError::MasterKey("x".into())
                .to_string()
                .contains("master key")
        );
    }
}
