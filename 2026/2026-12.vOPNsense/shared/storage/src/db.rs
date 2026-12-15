//! Requirements: DAT-002, DAT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428647ea-9712-4621-8027-6f088ad24dec
//! The SQLite state database `state/vopnsense.db` (design 5.2): connection
//! setup (WAL, busy timeout, foreign keys, full sync), the embedded migration
//! runner with a pre-migration online backup, and typed record helpers in
//! [`records`].

pub mod records;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use sha2::{Digest, Sha256};
use time::OffsetDateTime;
use time::macros::format_description;

use crate::atomic;
use crate::error::{StorageError, StorageResult};

/// Busy timeout applied to every connection.
pub const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

/// One embedded schema migration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Migration {
    /// Version reached after this migration (1, 2, ...).
    pub version: i64,
    /// File name, `NNNN_description.sql`.
    pub name: &'static str,
    /// SQL batch.
    pub sql: &'static str,
}

impl Migration {
    /// SHA-256 of the SQL text, recorded to detect edited migrations.
    pub fn checksum(&self) -> String {
        hex::encode(Sha256::digest(self.sql.as_bytes()))
    }
}

/// Migrations embedded from `src/migrations/NNNN_*.sql`.
pub const MIGRATIONS: &[Migration] = &[Migration {
    version: 1,
    name: "0001_initial.sql",
    sql: include_str!("migrations/0001_initial.sql"),
}];

/// Result of [`Database::migrate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MigrationReport {
    /// Schema version before.
    pub from: i64,
    /// Schema version after.
    pub to: i64,
    /// Versions applied by this run.
    pub applied: Vec<i64>,
    /// Pre-migration backup written, if any.
    pub backup: Option<PathBuf>,
}

/// Validates that `migrations` are numbered 1..=n contiguously, with names
/// that match `NNNN_*.sql` and the version.
pub fn validate_migrations(migrations: &[Migration]) -> StorageResult<()> {
    let re = regex::Regex::new(r"^(\d{4})_[a-z0-9_]+\.sql$")
        .map_err(|e| StorageError::InvalidMigrations(e.to_string()))?;
    for (idx, m) in migrations.iter().enumerate() {
        let expected = i64::try_from(idx).unwrap_or(i64::MAX).saturating_add(1);
        if m.version != expected {
            return Err(StorageError::InvalidMigrations(format!(
                "{} has version {}, expected {expected}",
                m.name, m.version
            )));
        }
        let number = re
            .captures(m.name)
            .and_then(|c| c.get(1))
            .and_then(|n| n.as_str().parse::<i64>().ok());
        if number != Some(m.version) {
            return Err(StorageError::InvalidMigrations(format!(
                "file name {} does not match version {}",
                m.name, m.version
            )));
        }
    }
    Ok(())
}

/// Handle on the state database.
#[derive(Debug)]
pub struct Database {
    conn: Connection,
    path: PathBuf,
}

impl Database {
    /// Opens (creating if needed) the database at `path` with WAL journaling,
    /// a busy timeout, foreign keys and `synchronous=FULL`. Does not migrate.
    pub fn open(path: impl AsRef<Path>) -> StorageResult<Self> {
        let path = path.as_ref().to_path_buf();
        let conn = Connection::open_with_flags(
            &path,
            OpenFlags::SQLITE_OPEN_READ_WRITE
                | OpenFlags::SQLITE_OPEN_CREATE
                | OpenFlags::SQLITE_OPEN_NO_MUTEX,
        )?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        let mode: String =
            conn.pragma_update_and_check(None, "journal_mode", "WAL", |r| r.get(0))?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(StorageError::InvalidInput(format!(
                "could not enable WAL journaling (got {mode})"
            )));
        }
        conn.pragma_update(None, "foreign_keys", true)?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        Ok(Self { conn, path })
    }

    /// Opens the database and applies all embedded migrations, backing up
    /// into `backup_dir` first when an existing schema is upgraded.
    pub fn open_and_migrate(path: impl AsRef<Path>, backup_dir: &Path) -> StorageResult<Self> {
        let mut db = Self::open(path)?;
        db.migrate(backup_dir, OffsetDateTime::now_utc())?;
        Ok(db)
    }

    /// Path of the database file.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Underlying connection, for queries not covered by typed helpers.
    pub fn conn(&self) -> &Connection {
        &self.conn
    }

    /// Mutable connection, for explicit transactions.
    pub fn conn_mut(&mut self) -> &mut Connection {
        &mut self.conn
    }

    /// Current schema version (`PRAGMA user_version`).
    pub fn schema_version(&self) -> StorageResult<i64> {
        Ok(self
            .conn
            .pragma_query_value(None, "user_version", |r| r.get(0))?)
    }

    /// Copies the live database to `dest` with the SQLite online backup API.
    ///
    /// The copy is written to a temporary file next to `dest`, `fsync`ed,
    /// given mode [`BACKUP_MODE`] and renamed into place, so a crash never
    /// leaves a truncated file under the final name.
    pub fn backup_to(&self, dest: &Path) -> StorageResult<()> {
        backup_connection(&self.conn, dest)
    }

    /// Applies the embedded [`MIGRATIONS`].
    pub fn migrate(
        &mut self,
        backup_dir: &Path,
        now: OffsetDateTime,
    ) -> StorageResult<MigrationReport> {
        self.migrate_with(MIGRATIONS, backup_dir, now)
    }

    /// Applies `migrations` that are newer than the current schema version in
    /// a single exclusive transaction. When the database already has a schema
    /// (version > 0) a backup copy is written to `backup_dir` first, while the
    /// write lock is held, so no other connection can commit between the
    /// backup and the migration. Running it again is a no-op.
    pub fn migrate_with(
        &mut self,
        migrations: &[Migration],
        backup_dir: &Path,
        now: OffsetDateTime,
    ) -> StorageResult<MigrationReport> {
        validate_migrations(migrations)?;
        let latest = migrations.last().map_or(0, |m| m.version);
        let tx = self
            .conn
            .transaction_with_behavior(TransactionBehavior::Exclusive)?;
        let from: i64 = tx.pragma_query_value(None, "user_version", |r| r.get(0))?;
        if from > latest {
            return Err(StorageError::SchemaTooNew {
                found: from,
                supported: latest,
            });
        }
        verify_applied_checksums(&tx, migrations, from)?;
        let pending: Vec<&Migration> = migrations.iter().filter(|m| m.version > from).collect();
        if pending.is_empty() {
            tx.commit()?;
            return Ok(MigrationReport {
                from,
                to: from,
                applied: Vec::new(),
                backup: None,
            });
        }
        let backup = if from > 0 {
            let stamp = now
                .format(format_description!(
                    "[year][month][day]T[hour][minute][second]Z"
                ))
                .map_err(|e| StorageError::InvalidInput(e.to_string()))?;
            let file = backup_dir.join(format!(
                "vopnsense.db.pre-migration-v{from}-to-v{latest}-{stamp}.sqlite"
            ));
            // The exclusive transaction holds the write lock but has not
            // written yet; a separate WAL reader therefore copies exactly the
            // committed pre-migration state, and no other writer can commit
            // until the migration is done.
            backup_database_file(&self.path, &file)?;
            tracing::info!(backup = %file.display(), from, to = latest, "pre-migration backup written");
            Some(file)
        } else {
            None
        };
        tx.execute_batch(
            "CREATE TABLE IF NOT EXISTS schema_migration (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                sha256 TEXT NOT NULL,
                applied_at INTEGER NOT NULL)",
        )?;
        let mut applied = Vec::new();
        for m in &pending {
            tx.execute_batch(m.sql)
                .map_err(|e| StorageError::InvalidMigrations(format!("{} failed: {e}", m.name)))?;
            tx.execute(
                "INSERT INTO schema_migration (version, name, sha256, applied_at) VALUES (?1, ?2, ?3, ?4)",
                params![m.version, m.name, m.checksum(), records::to_ms(now)],
            )?;
            applied.push(m.version);
        }
        tx.pragma_update(None, "user_version", latest)?;
        tx.commit()?;
        tracing::info!(from, to = latest, "database migrated");
        Ok(MigrationReport {
            from,
            to: latest,
            applied,
            backup,
        })
    }
}

/// Mode of database backup files.
pub const BACKUP_MODE: u32 = 0o640;

/// Online backup of the database file at `db_path` through a separate
/// read-only connection.
fn backup_database_file(db_path: &Path, dest: &Path) -> StorageResult<()> {
    let reader = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    reader.busy_timeout(BUSY_TIMEOUT)?;
    backup_connection(&reader, dest)
}

/// Online backup of `conn` into `dest` via a fsynced temporary file and an
/// atomic rename.
fn backup_connection(conn: &Connection, dest: &Path) -> StorageResult<()> {
    let dir = match dest.parent() {
        Some(p) if !p.as_os_str().is_empty() => p.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let name = dest
        .file_name()
        .ok_or_else(|| StorageError::InvalidInput(format!("{} has no file name", dest.display())))?
        .to_string_lossy()
        .into_owned();
    let tmp = dir.join(format!(
        ".{name}.{}{}",
        uuid::Uuid::new_v4().simple(),
        atomic::TEMP_SUFFIX
    ));
    let result = write_backup(conn, &tmp, dest, &dir);
    if result.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    result
}

fn write_backup(conn: &Connection, tmp: &Path, dest: &Path, dir: &Path) -> StorageResult<()> {
    conn.backup(
        rusqlite::MAIN_DB,
        tmp,
        None::<fn(rusqlite::backup::Progress)>,
    )?;
    let file = std::fs::OpenOptions::new()
        .write(true)
        .open(tmp)
        .map_err(|e| StorageError::io(tmp, e))?;
    file.set_permissions(std::fs::Permissions::from_mode(BACKUP_MODE))
        .and_then(|()| file.sync_all())
        .map_err(|e| StorageError::io(tmp, e))?;
    drop(file);
    std::fs::rename(tmp, dest).map_err(|e| StorageError::io(dest, e))?;
    atomic::fsync_dir(dir)
}

fn verify_applied_checksums(
    conn: &Connection,
    migrations: &[Migration],
    current: i64,
) -> StorageResult<()> {
    if current == 0 {
        return Ok(());
    }
    let mut stmt = conn.prepare("SELECT version, sha256 FROM schema_migration ORDER BY version")?;
    let rows = stmt.query_map([], |r| Ok((r.get::<_, i64>(0)?, r.get::<_, String>(1)?)))?;
    for row in rows {
        let (version, sum) = row?;
        let known = migrations.iter().find(|m| m.version == version);
        match known {
            Some(m) if m.checksum() == sum => {}
            _ => {
                return Err(StorageError::InvalidMigrations(format!(
                    "applied migration {version} differs from the embedded one"
                )));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    const NOW: OffsetDateTime = datetime!(2026-12-13 10:00:00 UTC);

    #[test]
    fn opens_with_wal_and_foreign_keys() {
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open(dir.path().join("t.db")).unwrap();
        let mode: String = db
            .conn()
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
        let fk: i64 = db
            .conn()
            .pragma_query_value(None, "foreign_keys", |r| r.get(0))
            .unwrap();
        assert_eq!(fk, 1);
        assert_eq!(db.path(), dir.path().join("t.db"));
        assert_eq!(db.schema_version().unwrap(), 0);
    }

    #[test]
    fn embedded_migrations_are_valid_and_create_all_tables() {
        validate_migrations(MIGRATIONS).unwrap();
        let dir = tempfile::tempdir().unwrap();
        let db = Database::open_and_migrate(dir.path().join("t.db"), dir.path()).unwrap();
        let expected = [
            "config_revision",
            "applied_state",
            "approval",
            "operation",
            "audit",
            "client",
            "client_binding",
            "client_address",
            "exception",
            "ids_rule_policy",
            "ca_generation",
            "version_inventory",
            "advisory",
            "restart_attempt",
            "failure_event",
            "image",
            "attention",
            "qual_run",
            "schema_migration",
        ];
        for t in expected {
            let n: i64 = db
                .conn()
                .query_row(
                    "SELECT count(*) FROM sqlite_master WHERE type='table' AND name=?1",
                    [t],
                    |r| r.get(0),
                )
                .unwrap();
            assert_eq!(n, 1, "table {t}");
        }
        assert_eq!(db.schema_version().unwrap(), 1);
    }

    #[test]
    fn migration_is_idempotent_and_backs_up_before_upgrade() {
        let dir = tempfile::tempdir().unwrap();
        let backups = dir.path().join("backups");
        std::fs::create_dir(&backups).unwrap();
        let path = dir.path().join("t.db");
        let mut db = Database::open(&path).unwrap();

        let first = db.migrate(&backups, NOW).unwrap();
        assert_eq!(first.from, 0);
        assert_eq!(first.to, 1);
        assert_eq!(first.applied, vec![1]);
        assert!(
            first.backup.is_none(),
            "nothing to back up for a fresh database"
        );

        db.conn()
            .execute(
                "INSERT INTO restart_attempt (ts_utc, reason, outcome) VALUES (1, 'x', 'y')",
                [],
            )
            .unwrap();
        let again = db.migrate(&backups, NOW).unwrap();
        assert!(again.applied.is_empty());
        assert_eq!(again.from, 1);
        assert_eq!(again.to, 1);
        assert_eq!(std::fs::read_dir(&backups).unwrap().count(), 0);

        let extended = [
            MIGRATIONS[0],
            Migration {
                version: 2,
                name: "0002_extra.sql",
                sql: "CREATE TABLE extra (id INTEGER PRIMARY KEY);",
            },
        ];
        let upgrade = db.migrate_with(&extended, &backups, NOW).unwrap();
        assert_eq!(upgrade.applied, vec![2]);
        let backup = upgrade.backup.unwrap();
        assert!(backup.ends_with("vopnsense.db.pre-migration-v1-to-v2-20261213T100000Z.sqlite"));
        let mode = std::fs::metadata(&backup).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, BACKUP_MODE);
        assert_eq!(
            std::fs::read_dir(&backups).unwrap().count(),
            1,
            "only the final backup file remains (no temporaries)"
        );
        // The backup holds the pre-migration schema and data.
        let copy = Connection::open(&backup).unwrap();
        let v: i64 = copy
            .pragma_query_value(None, "user_version", |r| r.get(0))
            .unwrap();
        assert_eq!(v, 1);
        let rows: i64 = copy
            .query_row("SELECT count(*) FROM restart_attempt", [], |r| r.get(0))
            .unwrap();
        assert_eq!(rows, 1);
        let has_extra: i64 = copy
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name='extra'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(has_extra, 0);
        // Re-running the extended set is a no-op.
        assert!(
            db.migrate_with(&extended, &backups, NOW)
                .unwrap()
                .applied
                .is_empty()
        );
        // Older build sees a newer schema: refuse rather than downgrade.
        assert!(matches!(
            db.migrate(&backups, NOW),
            Err(StorageError::SchemaTooNew {
                found: 2,
                supported: 1
            })
        ));
    }

    #[test]
    fn failed_migration_rolls_back_entirely() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = Database::open(dir.path().join("t.db")).unwrap();
        db.migrate(dir.path(), NOW).unwrap();
        let broken = [
            MIGRATIONS[0],
            Migration {
                version: 2,
                name: "0002_good.sql",
                sql: "CREATE TABLE good (id INTEGER);",
            },
            Migration {
                version: 3,
                name: "0003_bad.sql",
                sql: "CREATE TABLE bad (id INTEGER); THIS IS NOT SQL;",
            },
        ];
        let err = db.migrate_with(&broken, dir.path(), NOW).unwrap_err();
        assert!(matches!(err, StorageError::InvalidMigrations(_)));
        assert_eq!(db.schema_version().unwrap(), 1);
        let n: i64 = db
            .conn()
            .query_row(
                "SELECT count(*) FROM sqlite_master WHERE name IN ('good','bad')",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn edited_migration_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = Database::open(dir.path().join("t.db")).unwrap();
        db.migrate(dir.path(), NOW).unwrap();
        let edited = [Migration {
            version: 1,
            name: "0001_initial.sql",
            sql: "CREATE TABLE something_else (x);",
        }];
        assert!(matches!(
            db.migrate_with(&edited, dir.path(), NOW),
            Err(StorageError::InvalidMigrations(_))
        ));
    }

    #[test]
    fn migration_set_validation() {
        let m = |version, name| Migration {
            version,
            name,
            sql: "",
        };
        assert!(validate_migrations(&[]).is_ok());
        assert!(validate_migrations(&[m(2, "0002_a.sql")]).is_err());
        assert!(validate_migrations(&[m(1, "0002_a.sql")]).is_err());
        assert!(validate_migrations(&[m(1, "1_a.sql")]).is_err());
        assert!(validate_migrations(&[m(1, "0001_A.sql")]).is_err());
        assert!(validate_migrations(&[m(1, "0001_a.sql"), m(3, "0003_b.sql")]).is_err());
        assert_eq!(m(1, "0001_a.sql").checksum().len(), 64);
    }

    #[test]
    fn failed_backup_aborts_migration_and_leaves_no_temp() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = Database::open(dir.path().join("t.db")).unwrap();
        db.migrate(dir.path(), NOW).unwrap();
        let extended = [
            MIGRATIONS[0],
            Migration {
                version: 2,
                name: "0002_extra.sql",
                sql: "CREATE TABLE extra (id INTEGER PRIMARY KEY);",
            },
        ];
        // The backup directory is missing: the migration must not proceed.
        let missing = dir.path().join("no-such-dir");
        assert!(db.migrate_with(&extended, &missing, NOW).is_err());
        assert_eq!(db.schema_version().unwrap(), 1);
        // The final name is occupied by a directory: rename fails, temp removed.
        let backups = dir.path().join("b");
        std::fs::create_dir(&backups).unwrap();
        let occupied = backups.join("vopnsense.db.pre-migration-v1-to-v2-20261213T100000Z.sqlite");
        std::fs::create_dir(&occupied).unwrap();
        std::fs::write(occupied.join("keep"), b"x").unwrap();
        assert!(db.migrate_with(&extended, &backups, NOW).is_err());
        assert_eq!(db.schema_version().unwrap(), 1);
        let names: Vec<_> = std::fs::read_dir(&backups)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 1, "{names:?}");
        // With a usable directory the migration then succeeds.
        std::fs::remove_dir_all(&occupied).unwrap();
        assert_eq!(
            db.migrate_with(&extended, &backups, NOW).unwrap().applied,
            vec![2]
        );
    }

    #[test]
    fn migration_holds_write_lock_across_backup() {
        // A second connection cannot commit while the migration transaction
        // (which includes the backup) is open; once it is done, the other
        // connection sees the migrated schema.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        let mut db = Database::open(&path).unwrap();
        db.migrate(dir.path(), NOW).unwrap();
        let other = Database::open(&path).unwrap();
        other
            .conn()
            .busy_timeout(Duration::from_millis(10))
            .unwrap();
        let tx = db
            .conn_mut()
            .transaction_with_behavior(TransactionBehavior::Exclusive)
            .unwrap();
        tx.execute(
            "INSERT INTO restart_attempt (ts_utc, reason, outcome) VALUES (2, 'u', 'v')",
            [],
        )
        .unwrap();
        backup_database_file(&path, &dir.path().join("inside-tx.sqlite")).unwrap();
        assert!(
            other
                .conn()
                .execute(
                    "INSERT INTO restart_attempt (ts_utc, reason, outcome) VALUES (1, 'x', 'y')",
                    []
                )
                .is_err(),
            "writer must be blocked while the lock is held"
        );
        drop(tx);
        // The copy holds the committed state only, not the open transaction.
        let copy = Connection::open(dir.path().join("inside-tx.sqlite")).unwrap();
        let n: i64 = copy
            .query_row("SELECT count(*) FROM restart_attempt", [], |r| r.get(0))
            .unwrap();
        assert_eq!(n, 0);
    }

    #[test]
    fn backup_to_unwritable_destination_fails() {
        let dir = tempfile::tempdir().unwrap();
        let mut db = Database::open(dir.path().join("t.db")).unwrap();
        db.migrate(dir.path(), NOW).unwrap();
        assert!(
            db.backup_to(&dir.path().join("missing/dir/b.sqlite"))
                .is_err()
        );
        db.backup_to(&dir.path().join("b.sqlite")).unwrap();
        assert!(db.backup_to(Path::new("/")).is_err());
        assert!(dir.path().join("b.sqlite").is_file());
        let _ = db.conn_mut();
    }

    #[test]
    fn open_fails_for_directory() {
        let dir = tempfile::tempdir().unwrap();
        assert!(Database::open(dir.path()).is_err());
    }
}
