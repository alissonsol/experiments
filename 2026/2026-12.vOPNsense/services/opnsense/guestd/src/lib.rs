//! Requirements: PRE-003, APP-003, LOG-003, PXY-001, AV-002, CERT-002, CERT-004, FAIL-004, OPS-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e93b27-29c1-420d-b84d-2201b9903378
//!
//! `vop-guestd`: the vOPNsense agent inside the OPNsense guest (design 11.4,
//! 11.5). It owns the controller-facing mTLS API (`server`), merges
//! controller-owned sections into `/conf/config.xml` byte-preservingly
//! (`config_merge`, `apply`), runs allowlisted `configctl` actions
//! (`configctl`), maintains pf tables and the Squid ACL snapshot
//! (`aliases`, `aclhelper`), streams logs as NDJSON with checkpoint resume
//! (`tailer`, `stream`, `ndp`, `leases`), reconciles the Squid cache
//! inventory (`cache_inventory`), arms enrollment probes (`probe_arm`),
//! serves the enrollment page (`enroll_page`), reports health (`health`),
//! proxies icapd limits/quarantine (`limits`), writes allowlisted guest
//! files with their reloads (`guest_files`), kills pf states (`aliases`),
//! pushes the cache admission state to the Squid ACL helper
//! (`cache_admission`), keeps the inspection CA in the OPNsense trust store
//! (`trust_store`) and serves the IDS rule files, content versions and the
//! `config.xml` export (`content`).
//!
//! Every side effect goes through the traits in [`sys`]; `sys::fake`
//! provides deterministic fakes for tests.

pub mod aclhelper;
pub mod aliases;
pub mod app;
pub mod apply;
pub mod cache_admission;
mod cache_health;
pub mod cache_inventory;
pub mod cicap_overlay;
pub mod clamd_limits;
pub mod config;
pub mod config_merge;
pub mod configctl;
pub mod content;
pub mod enroll_page;
pub mod error;
pub mod guest_files;
pub mod health;
pub mod ids_rules;
pub mod leases;
pub mod limits;
pub mod link_layer;
pub mod ndp;
pub mod payload_suricata;
pub mod pkg_audit;
pub mod probe_arm;
pub mod probe_origin;
pub mod server;
pub mod squid_check;
pub mod stream;
pub mod sys;
pub mod tailer;
pub mod toml_lite;
pub mod trust_store;
pub mod xml_dom;

pub use app::{Deps, Guestd};
pub use config::GuestdConfig;
pub use error::GuestdError;
