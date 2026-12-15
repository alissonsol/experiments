//! Requirements: LOG-001, LOG-002, LOG-003, MON-001, FLT-001, FLT-002, PXY-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4264a766-0804-4635-a69d-e9d46c889fb3
//!
//! `vop-telemetry`: local telemetry persistence, query and export for the
//! vOPNsense controller (design 19).
//!
//! * [`store`]: daily SQLite partitions `telemetry/YYYY/MM/DD.db` (WAL),
//!   dedupe on `(source, source_event_id)`, FTS5 descriptions;
//! * [`ingest`]: the writer task batching bus records every 250 ms or 1000
//!   rows, freshness histogram (LOG-003) and guest stream checkpoints;
//! * [`retention`]: time window and size ceiling enforcement (LOG-001);
//! * [`query`]: filtered, sorted, cursor-paginated reads (FLT-001, PXY-003,
//!   MON-001) and [`stats`]: FLT-002 statistics and PXY-003 proxy metrics;
//! * [`export`]: CSV / JSON / JSON-lines exports honouring redaction;
//! * [`redact`]: LOG-002 URL, header and text sanitization;
//! * [`metrics`]: 1 s → 1 min rollup, series queries and host sampling.
//!
//! Nothing in this crate sends telemetry anywhere (LOG-002): there is no
//! network client code.

pub mod checkpoint;
pub mod clock;
pub mod error;
pub mod export;
pub mod ingest;
pub mod latency;
pub mod metrics;
pub mod model;
pub mod partition;
pub mod query;
pub mod redact;
pub mod retention;
pub mod stats;
pub mod store;
pub mod sys;

pub use checkpoint::{CheckpointStore, StreamCursor};
pub use clock::{Clock, ManualClock};
pub use error::{TelemetryError, TelemetryResult};
pub use ingest::{IngestConfig, IngestHandle, IngestStats};
pub use model::{IngestRecord, OperationalEvent, RecordKind, TelemetryRecord};
pub use partition::PartitionDay;
pub use retention::{RetentionPolicy, RetentionReport};
pub use store::{Store, StoreConfig};
