//! Requirements: LOG-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 424aa946-1d1a-477e-885d-37597defa115
//!
//! Persistence of the guest telemetry stream checkpoint (design 19: "the
//! guestd stream (NDJSON, resumable by `(source,inode,offset)` checkpoint
//! stored in the controller)"). The ingest writer advances the checkpoint
//! only after the records read up to that position are committed, so a
//! resume after a crash replays at most an uncommitted tail, which the
//! dedupe index absorbs.

use std::path::{Path, PathBuf};
use vop_contracts::guest::{Checkpoint, StreamPosition, StreamSource};

use crate::error::TelemetryResult;

/// File name of the checkpoint below the telemetry root.
pub const CHECKPOINT_FILE: &str = "stream-checkpoint.json";

/// A position reached in one guest stream source.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct StreamCursor {
    /// Source.
    pub source: StreamSource,
    /// Inode of the source file.
    pub inode: u64,
    /// Byte offset of the end of the last processed line.
    pub offset: u64,
}

impl StreamCursor {
    /// Cursor from a stream record's position.
    pub fn of(r: &vop_contracts::guest::StreamRecord) -> Self {
        StreamCursor {
            source: r.source,
            inode: r.inode,
            offset: r.offset,
        }
    }
}

/// Advances `cp` to `c`. A new inode (rotation) replaces the position; on
/// the same inode the offset never moves backwards. Returns whether the
/// checkpoint changed.
pub fn advance(cp: &mut Checkpoint, c: StreamCursor) -> bool {
    match cp.positions.get(&c.source) {
        Some(p) if p.inode == c.inode && c.offset <= p.offset => false,
        _ => {
            cp.positions.insert(
                c.source,
                StreamPosition {
                    inode: c.inode,
                    offset: c.offset,
                },
            );
            true
        }
    }
}

/// File-backed checkpoint (atomic replace on every save).
#[derive(Debug, Clone)]
pub struct CheckpointStore {
    path: PathBuf,
}

impl CheckpointStore {
    /// Store at `path`.
    pub fn new(path: impl Into<PathBuf>) -> Self {
        CheckpointStore { path: path.into() }
    }

    /// Store at `<telemetry root>/stream-checkpoint.json`.
    pub fn in_root(root: &Path) -> Self {
        Self::new(root.join(CHECKPOINT_FILE))
    }

    /// File path.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads the checkpoint; a missing file gives an empty checkpoint.
    pub fn load(&self) -> TelemetryResult<Checkpoint> {
        if !self.path.exists() {
            return Ok(Checkpoint::default());
        }
        Ok(vop_storage::atomic::read_json(&self.path)?)
    }

    /// Saves atomically (mode 0640).
    pub fn save(&self, cp: &Checkpoint) -> TelemetryResult<()> {
        if let Some(dir) = self.path.parent() {
            std::fs::create_dir_all(dir).map_err(|e| crate::error::TelemetryError::io(dir, e))?;
        }
        vop_storage::atomic::atomic_write_json(&self.path, cp, 0o640)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_contracts::guest::{StreamKind, StreamRecord};

    #[test]
    fn advance_rules() {
        let mut cp = Checkpoint::default();
        let c = |inode, offset| StreamCursor {
            source: StreamSource::EveNetwork,
            inode,
            offset,
        };
        assert!(advance(&mut cp, c(1, 100)));
        assert!(!advance(&mut cp, c(1, 50)));
        assert!(!advance(&mut cp, c(1, 100)));
        assert!(advance(&mut cp, c(1, 150)));
        assert!(advance(&mut cp, c(2, 10)), "rotation resets the offset");
        assert_eq!(
            cp.positions[&StreamSource::EveNetwork],
            StreamPosition {
                inode: 2,
                offset: 10
            }
        );
        let r = StreamRecord {
            source: StreamSource::SquidAccess,
            inode: 7,
            offset: 9,
            kind: StreamKind::Data,
            payload: String::new(),
        };
        assert_eq!(
            StreamCursor::of(&r),
            StreamCursor {
                source: StreamSource::SquidAccess,
                inode: 7,
                offset: 9
            }
        );
    }

    #[test]
    fn persistence() {
        let tmp = tempfile::tempdir().expect("tmp");
        let store = CheckpointStore::in_root(&tmp.path().join("sub"));
        assert_eq!(store.load().expect("load"), Checkpoint::default());
        let mut cp = Checkpoint::default();
        advance(
            &mut cp,
            StreamCursor {
                source: StreamSource::Filterlog,
                inode: 3,
                offset: 4,
            },
        );
        store.save(&cp).expect("save");
        assert_eq!(store.load().expect("load"), cp);
        assert!(store.path().ends_with(CHECKPOINT_FILE));
        std::fs::write(store.path(), b"not json").expect("w");
        assert!(store.load().is_err());
    }
}
