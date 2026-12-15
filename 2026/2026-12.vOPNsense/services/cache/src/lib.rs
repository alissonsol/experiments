//! Requirements: CACHE-001, CACHE-002, CACHE-003, CACHE-004, CACHE-005, CACHE-006, CACHE-007, CACHE-008, PXY-001, PXY-002, PXY-003, AV-005, AV-006
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423fd09b-0e66-4258-9e1a-812611c799c9
//!
//! `vop-cache`: the Squid content cache of vOPNsense (design 18).
//!
//! Pure logic:
//! * [`capacity`] — host/guest sizing, binding constraint, admission
//!   hysteresis, reclamation tuning (18.1);
//! * [`squid_cache_conf`] and [`signed_url`] — `vop_cache.conf` and the
//!   signed-URL list (18.2);
//! * [`eligibility`] — the cacheability predicate mirroring the ACLs;
//! * [`store_log`], [`mgr_objects`], [`swap_meta`], [`access_log`] —
//!   Squid parsers;
//! * [`inventory`] — the verified inventory engine (18.4);
//! * [`metrics`] — hit ratios and traffic buckets (18.5);
//! * [`admin`] — enable/disable, removal and purge plans (18.6);
//! * [`store_key`] — identity and display helpers.
//!
//! Guest files: [`squid_cache_conf::conf_file`] and
//! [`signed_url::signed_url_file`] return ready
//! `vop_contracts::guest::GuestFileWrite`s for the contract targets
//! `SquidCacheInclude` and `SquidSignedUrlList` (`POST /v1/files`).
//!
//! Side effects: [`verify`] drives verification through traits whose real
//! implementations live in [`sys`].

pub mod access_log;
pub mod admin;
pub mod capacity;
pub mod eligibility;
pub mod error;
pub mod inventory;
pub mod metrics;
pub mod mgr_objects;
pub mod signed_url;
pub mod squid_cache_conf;
pub mod store_key;
pub mod store_log;
pub mod swap_meta;
pub mod sys;
mod text;
pub mod verify;

pub use error::{CacheError, ParseError};
