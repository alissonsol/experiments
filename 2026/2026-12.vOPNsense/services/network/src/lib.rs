//! Requirements: NET-001, NET-002, NET-003, NET-004, NET-005, NET-006, NET-007, NET-008, NET-009, NET-010, FAIL-003, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e29558-f19c-4b01-8011-be6fc9909a52
//!
//! `vop-network`: pure renderers and planners for the routed network
//! (design 12, 13.3). Nothing here touches the host: renderers return
//! [`files::RenderedFile`]s, [`nft::NftTable`]s and typed step lists that
//! the privileged helper (`vopnsense-privileged`) applies; the only side
//! effect, storing fallback profiles under the runtime root, sits behind
//! [`sys::ProfileStore`].
//!
//! * [`validate`] — role resolution by stable identity (no substitution),
//!   Wi-Fi rejection, inventory conflicts (NET-002, NET-009);
//! * [`mgmt`] — non-conflicting management /30 + ULA /64 proposal
//!   (NET-009);
//! * [`capture`] — capture-before-change and deactivate-and-restore plans
//!   (NET-010);
//! * [`host_topology`], [`nm`], [`vlan`] — `90-vopnsense-*`
//!   systemd-networkd files and the NetworkManager drop-in (design 12.1);
//! * [`nft`] — `vopnsense_bridge`, `vopnsense_boot_guard` and
//!   `vopnsense_fallback` rulesets (FAIL-003/004);
//! * [`firewall`] — the base pf policy as a
//!   [`vop_contracts::pfrules::RuleSet`] with an [`firewall::InterfaceMap`]
//!   (NET-007, design 12.4);
//! * [`wan`], [`lan`], [`dnsmasq`], [`sysctl`], [`fallback_render`] — the
//!   fail-open fallback profile (design 13.3, FAIL-004), laid out by
//!   [`helper_profile`] exactly as `vopnsense-privileged` consumes it;
//! * [`rogue_dhcp`] — the rogue DHCP gate: which networks need a probe
//!   before their DHCP is enabled and the decision from the probe results
//!   (NET-004, design 12.3).

pub mod capture;
pub mod dnsmasq;
pub mod error;
pub mod fallback_render;
pub mod files;
pub mod firewall;
pub mod helper_profile;
pub mod host_topology;
pub mod lan;
pub mod mgmt;
pub mod model;
pub mod networkd;
pub mod nft;
pub mod nm;
pub mod rogue_dhcp;
pub mod sys;
pub mod sysctl;
pub mod validate;
pub mod vlan;
pub mod wan;

pub use error::{NetworkError, Result};
pub use fallback_render::{FallbackContext, FallbackProfile, render_fallback_profile};
pub use files::RenderedFile;
pub use firewall::{InterfaceMap, base_policy};
pub use host_topology::{HostTopology, TopologyFiles};
pub use model::HostNics;
pub use nft::NftTable;

#[cfg(test)]
mod golden_tests;
#[cfg(test)]
pub(crate) mod test_fixtures;
