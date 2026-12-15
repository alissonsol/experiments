//! Requirements: SEC-002, DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42201c25-69ab-4641-9e15-c311d3196a70
//!
//! Side-effecting adapters. The only one is the versioned inventory store
//! (`ids_inventory_<ts>.json` under the runtime state directory, design
//! 14.2). [`FsInventoryStore`] writes atomically (temporary file, fsync,
//! rename); [`MemoryInventoryStore`] is the in-memory fake used by tests
//! and by the integration harness.

use crate::inventory::{Inventory, InventoryError};
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

/// Inventory store errors.
#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    /// File system error.
    #[error("inventory store I/O on {path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// Invalid stored document.
    #[error(transparent)]
    Inventory(#[from] InventoryError),
    /// The in-memory store's lock was poisoned.
    #[error("inventory store lock poisoned")]
    Poisoned,
}

/// Persistence of versioned inventories.
pub trait InventoryStore: Send + Sync {
    /// Stores an inventory under its file name; returns that name.
    fn save(&self, inv: &Inventory) -> Result<String, StoreError>;
    /// Loads the most recent inventory, if any.
    fn load_latest(&self) -> Result<Option<Inventory>, StoreError>;
}

/// Directory-backed store.
#[derive(Debug, Clone)]
pub struct FsInventoryStore {
    dir: PathBuf,
}

impl FsInventoryStore {
    /// Store in `dir` (the runtime `state/` directory).
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        FsInventoryStore { dir: dir.into() }
    }

    fn io(path: &Path, source: std::io::Error) -> StoreError {
        StoreError::Io {
            path: path.to_owned(),
            source,
        }
    }
}

impl InventoryStore for FsInventoryStore {
    fn save(&self, inv: &Inventory) -> Result<String, StoreError> {
        let name = inv.file_name();
        let path = self.dir.join(&name);
        let tmp = self.dir.join(format!(".{name}.tmp"));
        let text = inv.to_json()?;
        // The store directory (`<runtime>/state/ids-inventory`) does not
        // exist before the first rule inventory (live OPNsense 26.7 run:
        // the first save failed with ENOENT, so no inventory was ever kept).
        std::fs::create_dir_all(&self.dir).map_err(|e| Self::io(&self.dir, e))?;
        let mut f = std::fs::File::create(&tmp).map_err(|e| Self::io(&tmp, e))?;
        f.write_all(text.as_bytes())
            .map_err(|e| Self::io(&tmp, e))?;
        f.sync_all().map_err(|e| Self::io(&tmp, e))?;
        drop(f);
        std::fs::rename(&tmp, &path).map_err(|e| Self::io(&path, e))?;
        Ok(name)
    }

    fn load_latest(&self) -> Result<Option<Inventory>, StoreError> {
        let rd = match std::fs::read_dir(&self.dir) {
            Ok(rd) => rd,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(Self::io(&self.dir, e)),
        };
        let mut names: Vec<String> = rd
            .filter_map(Result::ok)
            .filter_map(|e| e.file_name().into_string().ok())
            .filter(|n| n.starts_with("ids_inventory_") && n.ends_with(".json"))
            .collect();
        names.sort();
        match names.last() {
            None => Ok(None),
            Some(n) => {
                let p = self.dir.join(n);
                let text = std::fs::read_to_string(&p).map_err(|e| Self::io(&p, e))?;
                Ok(Some(Inventory::from_json(&text)?))
            }
        }
    }
}

/// In-memory fake.
#[derive(Debug, Default)]
pub struct MemoryInventoryStore {
    items: Mutex<Vec<(String, Inventory)>>,
}

impl InventoryStore for MemoryInventoryStore {
    fn save(&self, inv: &Inventory) -> Result<String, StoreError> {
        let name = inv.file_name();
        let mut g = self.items.lock().map_err(|_| StoreError::Poisoned)?;
        g.retain(|(n, _)| n != &name);
        g.push((name.clone(), inv.clone()));
        g.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(name)
    }

    fn load_latest(&self) -> Result<Option<Inventory>, StoreError> {
        let g = self.items.lock().map_err(|_| StoreError::Poisoned)?;
        Ok(g.last().map(|(_, i)| i.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::RuleOrigin;
    use crate::test_support::{inv_rule, ts};
    use vop_domain::units::UtcTimestamp;

    fn check(store: &dyn InventoryStore) {
        assert!(store.load_latest().expect("empty").is_none());
        let a = Inventory::build(vec![inv_rule(RuleOrigin::EtOpen, 1, 1, "a", None)], ts());
        let b = Inventory::build(
            vec![inv_rule(RuleOrigin::EtOpen, 1, 2, "a", None)],
            UtcTimestamp(ts().0 + 60_000),
        );
        assert_eq!(store.save(&b).expect("save"), b.file_name());
        store.save(&a).expect("save");
        assert_eq!(store.load_latest().expect("load"), Some(b));
    }

    #[test]
    fn stores() {
        check(&MemoryInventoryStore::default());
        let dir = tempfile::tempdir().expect("tmp");
        check(&FsInventoryStore::new(dir.path()));
        assert!(
            FsInventoryStore::new(dir.path().join("missing"))
                .load_latest()
                .expect("none")
                .is_none()
        );
    }

    #[test]
    fn the_first_save_creates_the_store_directory() {
        let dir = tempfile::tempdir().expect("tmp");
        let store = FsInventoryStore::new(dir.path().join("state/ids-inventory"));
        let inv = Inventory::build(vec![inv_rule(RuleOrigin::EtOpen, 1, 1, "a", None)], ts());
        assert_eq!(store.save(&inv).expect("save"), inv.file_name());
        assert_eq!(store.load_latest().expect("load"), Some(inv));
    }
}
