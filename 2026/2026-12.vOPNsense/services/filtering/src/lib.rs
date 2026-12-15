//! Requirements: SEC-001, SEC-002, SEC-003, SEC-004, SEC-005, FLT-001, FLT-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4231695e-49d1-4009-9713-81b2337f293b
//!
//! `vop-filtering`: Suricata rule inventory and approval, the network IDS
//! policy rendered into the OPNsense IDS model, SEC-004 IDS exceptions,
//! the payload Suricata configuration (design 14.3, configuration only;
//! the runtime replay lives in `vop-icapd`), event normalisation (eve JSON
//! and pf filterlog into [`vop_domain::security::SecurityEvent`]) and the
//! coverage statement with per-treatment counters (design 14.4).
//!
//! Pure logic lives in the top-level modules. The only side effect (storing
//! versioned inventories under the runtime state directory) sits behind the
//! [`sys::InventoryStore`] trait.
//!
//! Typical controller sequence after a rule update (see `README.md`):
//!
//! 1. [`rules::parse_rules`] every rule file, then [`inventory::Inventory::build`];
//! 2. [`inventory::diff`] against the previous inventory and the stored
//!    `ids_rule_policy`, then [`inventory::reconcile`] to update the policy
//!    and fill the review queue;
//! 3. [`exceptions::compile`] the active SEC-004 exceptions;
//! 4. [`approvals::decide_all`] for the network scope and the payload scope;
//! 5. [`ids_policy::render_ids_section`] (network Suricata),
//!    [`exceptions::render_threshold_config`],
//!    [`payload_suricata::render_payload_yaml`] and
//!    [`payload_suricata::render_payload_rules`] (payload Suricata);
//! 6. [`guest_files::ids_guest_files`] turns the threshold file, the payload
//!    configuration and the payload rules into guest file writes.

pub mod approvals;
pub mod coverage;
pub mod events;
pub mod exceptions;
pub mod guest_files;
pub mod ids_policy;
pub mod inventory;
pub mod net;
pub mod payload_suricata;
pub mod rules;
pub mod sys;

#[cfg(test)]
pub(crate) mod test_support;
