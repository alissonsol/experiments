//! Requirements: PXY-001, CACHE-007
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e0b04e-6ffe-40fa-9b7c-f2901e52f912
//!
//! Residency verification drivers (design 18.4 step 2) on top of the pure
//! [`Inventory`] engine. Side effects go through two traits implemented in
//! [`crate::sys`] (real) and by in-memory fakes in tests:
//!
//! * [`SwapFiles`] reads the head and size of a swap file;
//! * [`CacheManager`] streams `mgr:objects`.
//!
//! Call order (guestd or controller): [`verify_pending`] every 15 s batch
//! (PXY-001 60 s budget), [`identify_unknown`] after it, and
//! [`full_reconcile`] at guest start, after reconnects and every 15 min
//! ([`Inventory::reconciliation_due`]).

use crate::error::CacheError;
use crate::inventory::{Evidence, Inventory, InventoryChange, ReconcileReport, VerifyRequest};
use crate::mgr_objects::parse_stream;
use crate::swap_meta::{MAX_HEADER, body_size, parse};
use std::io::BufRead;
use vop_domain::units::UtcTimestamp;

/// Read access to swap files.
pub trait SwapFiles {
    /// Reads up to `max` bytes from the start of swap file `file` in cache
    /// directory `dir`, with the file's size. `Ok(None)` if it does not
    /// exist.
    fn read_head(&self, dir: i32, file: u32, max: usize)
    -> std::io::Result<Option<(Vec<u8>, u64)>>;
}

/// Squid cache manager access.
pub trait CacheManager {
    /// Streams the `mgr:objects` dump. A failure of the underlying
    /// process must surface as a read error at the end of the stream.
    fn objects(&self) -> Result<Box<dyn BufRead + Send>, CacheError>;
}

/// Outcome of a verification batch.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct BatchOutcome {
    /// Visible changes.
    pub changes: Vec<InventoryChange>,
    /// Entries left pending because evidence could not be read.
    pub deferred: u64,
    /// Entries without a swap location (left for full reconciliation).
    pub without_location: u64,
}

fn evidence_for(
    files: &dyn SwapFiles,
    req: &VerifyRequest,
) -> Result<Option<Evidence>, std::io::Error> {
    let Some((dir, file)) = req.swap else {
        return Ok(None);
    };
    Ok(Some(match files.read_head(dir, file, MAX_HEADER)? {
        None => Evidence::Missing,
        Some((head, file_size)) => match parse(&head) {
            Ok(meta) => Evidence::SwapFile {
                body_size: body_size(&meta, &head),
                meta,
                file_size,
            },
            // The slot holds something that is not this object.
            Err(_) => Evidence::Missing,
        },
    }))
}

fn run(
    inv: &mut Inventory,
    files: &dyn SwapFiles,
    reqs: Vec<VerifyRequest>,
    now: UtcTimestamp,
) -> BatchOutcome {
    let mut out = BatchOutcome::default();
    for req in reqs {
        match evidence_for(files, &req) {
            Ok(Some(ev)) => out.changes.extend(inv.apply_evidence(&req.md5, ev, now)),
            Ok(None) => out.without_location += 1,
            Err(e) => {
                tracing::warn!(key = %req.md5, error = %e, "swap file verification deferred");
                out.deferred += 1;
            }
        }
    }
    out
}

/// Verifies every pending entry from its swap file.
pub fn verify_pending(
    inv: &mut Inventory,
    files: &dyn SwapFiles,
    now: UtcTimestamp,
) -> BatchOutcome {
    let reqs = inv.verification_requests();
    run(inv, files, reqs, now)
}

/// Identifies verified entries whose URL is unknown from the swap header.
pub fn identify_unknown(
    inv: &mut Inventory,
    files: &dyn SwapFiles,
    now: UtcTimestamp,
) -> BatchOutcome {
    let reqs = inv.identification_requests();
    run(inv, files, reqs, now)
}

/// Runs a full reconciliation against the cache manager dump. On a
/// truncated or failed dump nothing is dropped and an error is returned.
pub fn full_reconcile(
    inv: &mut Inventory,
    mgr: &dyn CacheManager,
    now: UtcTimestamp,
) -> Result<(ReconcileReport, Vec<InventoryChange>), CacheError> {
    let reader = mgr.objects()?;
    let mut rec = inv.begin_reconciliation(now);
    for item in parse_stream(reader) {
        rec.observe(item);
    }
    inv.finish_reconciliation(rec, now)
        .map_err(|e| CacheError::Command(e.to_string()))
}

#[cfg(test)]
pub(crate) mod fakes {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Mutex;

    /// In-memory swap files keyed by `(dir, file)`.
    #[derive(Default)]
    pub struct FakeSwapFiles {
        pub files: Mutex<HashMap<(i32, u32), Vec<u8>>>,
        pub fail: Mutex<bool>,
    }

    impl FakeSwapFiles {
        pub fn put(&self, dir: i32, file: u32, content: Vec<u8>) {
            self.files
                .lock()
                .expect("lock")
                .insert((dir, file), content);
        }
        pub fn remove(&self, dir: i32, file: u32) {
            self.files.lock().expect("lock").remove(&(dir, file));
        }
    }

    impl SwapFiles for FakeSwapFiles {
        fn read_head(
            &self,
            dir: i32,
            file: u32,
            max: usize,
        ) -> std::io::Result<Option<(Vec<u8>, u64)>> {
            if *self.fail.lock().expect("lock") {
                return Err(std::io::Error::other("EIO"));
            }
            Ok(self
                .files
                .lock()
                .expect("lock")
                .get(&(dir, file))
                .map(|c| (c[..c.len().min(max)].to_vec(), c.len() as u64)))
        }
    }

    /// Cache manager returning a fixed dump, optionally failing midway.
    pub struct FakeManager {
        pub dump: String,
        pub fail_after: Option<usize>,
        pub unavailable: bool,
    }

    struct Truncated(std::io::Cursor<Vec<u8>>, usize);
    impl std::io::Read for Truncated {
        fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
            if self.0.position() as usize >= self.1 {
                return Err(std::io::Error::other("squidclient exited with status 1"));
            }
            let n = (self.1 - self.0.position() as usize).min(buf.len());
            std::io::Read::read(&mut self.0, &mut buf[..n])
        }
    }

    impl CacheManager for FakeManager {
        fn objects(&self) -> Result<Box<dyn BufRead + Send>, CacheError> {
            if self.unavailable {
                return Err(CacheError::Command(
                    "squidclient: connection refused".into(),
                ));
            }
            let bytes = self.dump.clone().into_bytes();
            Ok(match self.fail_after {
                None => Box::new(std::io::Cursor::new(bytes)),
                Some(n) => Box::new(std::io::BufReader::new(Truncated(
                    std::io::Cursor::new(bytes),
                    n,
                ))),
            })
        }
    }
}
