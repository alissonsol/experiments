//! Requirements: QUAL-002, QUAL-003, TEST-P02, TEST-P03, TEST-P04, TEST-P05
//!
//! `vop-origin`: the controlled HTTP/HTTPS origin used by the integration,
//! acceptance and performance suites. It serves deterministic incompressible
//! objects named by `(size, seed)` with strong SHA-256 entity tags, range
//! requests, chunked and slow-drip bodies, cache-policy variants and a
//! harmless antivirus test file, and logs every request with the body bytes
//! sent so tests can prove cache misses and hits from origin evidence.

pub mod app;
pub mod cli;
pub mod content;
pub mod eicar;
pub mod log;
pub mod range;
pub mod server;
pub mod tls;

pub use app::{AppConfig, AppState, ConnInfo};
pub use server::{OriginConfig, RunningOrigin, ServerError, TlsSettings};
