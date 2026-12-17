//! Requirements: IMG-001, IMG-002, IMG-003, PRE-003, PRE-004, PRE-005, NET-003, NET-004, NET-005, NET-006, NET-008, UPD-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420f03c0-aa1a-4459-84ec-67bae68b0164
//!
//! `vop-opnsense`: the OPNsense guest integration boundary (design 11.1–11.5,
//! D07).
//!
//! * [`images`], [`verify`], [`download`]: official release discovery,
//!   resumable download, SHA-256 and RSA signature verification against
//!   pinned release keys, key-chain acceptance and image retention;
//! * [`bootstrap`] and [`first_boot`]: the serial-console automaton that
//!   provisions a fresh nano image and the `first-boot.sh` script it streams;
//! * [`bundle_server`]: the one-shot HTTPS server that hands the guest
//!   bundle to the first-boot script over the management network;
//! * [`repo_server`]: the provisioning package-cache server for the
//!   guest's `pkg` (offline plugin installation);
//! * [`config_xml`]: renderers for the vOPNsense-owned `config.xml`
//!   sections and the full initial document;
//! * [`api`]: OPNsense REST client (pinned web GUI certificate);
//! * [`guest_client`]: mTLS client of `vop-guestd`;
//! * [`plugins`], [`compat`], [`firmware`], [`pkgcache`]: required plugin
//!   set, release capability table and qualification matrix, firmware
//!   update planning and the provisioning package-cache preflight.
//!
//! Side effects (real HTTP downloads) sit behind traits in [`sys`]; every
//! other module is pure logic or talks to sockets it is handed.

pub mod api;
pub mod bootstrap;
pub mod bundle_server;
pub mod compat;
pub mod config_xml;
pub mod download;
pub mod firmware;
pub mod first_boot;
pub mod guest_client;
mod http_read;
pub mod image_store;
pub mod images;
pub mod pkgcache;
pub mod pkgsum;
pub mod plugins;
pub mod repo_server;
pub mod rsa_pkcs1;
pub mod sys;
pub mod tls;
pub mod verify;
pub mod x509;

/// Policy-routing rule (contract type `vop_contracts::pfrules::RouteToRule`,
/// carried in `RuleSet::route_to`) rendered by the firewall renderer.
pub use config_xml::firewall::RouteToRule;
/// Network-name → OPNsense interface key / guest device mapping, for the
/// controller, `vop-proxy` (`FirewallTopology`) and `vop-network`.
pub use config_xml::{IfAssignment, InterfaceMap, VlanAssignment};

#[cfg(test)]
pub(crate) mod test_support;
