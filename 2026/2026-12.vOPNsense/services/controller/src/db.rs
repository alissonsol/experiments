//! Requirements: DAT-002, DAT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420da420-8a1f-4e2f-8cc8-ef9dd4e52514
//!
//! Shared handle on the state database (`vop-storage`). `rusqlite`
//! connections are not `Sync`, so the controller serializes access through
//! one mutex; every critical section is a single short statement or
//! transaction (no `.await` while the lock is held).

use parking_lot::Mutex;
use std::path::Path;
use std::sync::Arc;
use vop_storage::StorageResult;
use vop_storage::db::Database;

/// Cloneable, thread-safe database handle.
#[derive(Debug, Clone)]
pub struct Db(Arc<Mutex<Database>>);

impl Db {
    /// Wraps an open database.
    pub fn new(db: Database) -> Self {
        Db(Arc::new(Mutex::new(db)))
    }

    /// Opens and migrates the database at `path` (pre-migration backups go
    /// to `backup_dir`).
    pub fn open(path: &Path, backup_dir: &Path) -> StorageResult<Self> {
        Ok(Db::new(Database::open_and_migrate(path, backup_dir)?))
    }

    /// Runs `f` with exclusive access to the database.
    pub fn with<R>(&self, f: impl FnOnce(&mut Database) -> R) -> R {
        let mut guard = self.0.lock();
        f(&mut guard)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_and_migrates() {
        let dir = tempfile::tempdir().expect("tmp");
        let db = Db::open(&dir.path().join("t.db"), dir.path()).expect("open");
        let v = db.with(|d| d.schema_version()).expect("version");
        assert!(v >= 1);
        let clone = db.clone();
        assert!(
            clone
                .with(|d| d.head_revision_id())
                .expect("head")
                .is_none()
        );
    }
}
