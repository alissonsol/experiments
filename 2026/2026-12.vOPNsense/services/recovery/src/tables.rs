//! Requirements: FAIL-003, FAIL-004, PRX-002
//!
//! The guest pf tables recovery manipulates during an in-guest inspection
//! outage (design 13.2) and the diff between two table states. The tables
//! are declarative: the engine computes the desired [`TableState`] for the
//! current policy and classes, and [`diff`] produces the guestd alias
//! updates plus the sources whose pf states must be killed.

use crate::events::{
    ALIAS_ENROLLED4, ALIAS_ENROLLED6, ALIAS_FAILOPEN, ALIAS_INSPECT_DOWN4, ALIAS_INSPECT_DOWN6,
    EnrolledSet,
};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use vop_contracts::guest::AliasUpdate;

/// The recovery-relevant pf tables, in the order updates are sent (blocks
/// first, so that a fail-closed block is in place before anything else
/// changes).
pub const TABLE_NAMES: [&str; 5] = [
    ALIAS_INSPECT_DOWN4,
    ALIAS_INSPECT_DOWN6,
    ALIAS_ENROLLED4,
    ALIAS_ENROLLED6,
    ALIAS_FAILOPEN,
];

/// Tables whose added entries guestd itself kills the states of
/// (`KILL_ON_ADD` in `vop-guestd`); no separate state kill is sent.
pub const GUEST_KILLS_ON_ADD: [&str; 2] = [ALIAS_INSPECT_DOWN4, ALIAS_INSPECT_DOWN6];

/// Contents of the recovery-relevant pf tables.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct TableState {
    /// `vop_inspect_down4` (IPv4 entries only).
    pub inspect_down4: Vec<IpNet>,
    /// `vop_inspect_down6` (IPv6 entries only).
    pub inspect_down6: Vec<IpNet>,
    /// `vop_enrolled4`.
    pub enrolled4: Vec<IpNet>,
    /// `vop_enrolled6`.
    pub enrolled6: Vec<IpNet>,
    /// `vop_failopen`.
    pub failopen: Vec<IpNet>,
}

impl TableState {
    /// Normal operation: enrolled clients in the rdr tables, nothing
    /// blocked, nothing failed open.
    pub fn normal(enrolled: &EnrolledSet) -> Self {
        TableState {
            inspect_down4: Vec::new(),
            inspect_down6: Vec::new(),
            enrolled4: enrolled.v4_nets(),
            enrolled6: enrolled.v6_nets(),
            failopen: Vec::new(),
        }
    }

    /// Sets both block tables from a mixed list, splitting by family.
    pub fn set_inspect_down(&mut self, block: Vec<IpNet>) {
        let (v4, v6): (Vec<IpNet>, Vec<IpNet>) = block.into_iter().partition(|n| matches!(n, IpNet::V4(_)));
        self.inspect_down4 = normalized(v4);
        self.inspect_down6 = normalized(v6);
    }

    /// Every blocked entry (IPv4 first).
    pub fn inspect_down(&self) -> Vec<IpNet> {
        let mut v = self.inspect_down4.clone();
        v.extend(self.inspect_down6.iter().copied());
        v
    }

    /// Entries of the named table (empty for an unknown name).
    pub fn get(&self, name: &str) -> &[IpNet] {
        match name {
            ALIAS_INSPECT_DOWN4 => &self.inspect_down4,
            ALIAS_INSPECT_DOWN6 => &self.inspect_down6,
            ALIAS_ENROLLED4 => &self.enrolled4,
            ALIAS_ENROLLED6 => &self.enrolled6,
            ALIAS_FAILOPEN => &self.failopen,
            _ => &[],
        }
    }

    /// Replaces the entries of the named table (ignores unknown names).
    pub fn set(&mut self, name: &str, entries: Vec<IpNet>) {
        match name {
            ALIAS_INSPECT_DOWN4 => self.inspect_down4 = entries,
            ALIAS_INSPECT_DOWN6 => self.inspect_down6 = entries,
            ALIAS_ENROLLED4 => self.enrolled4 = entries,
            ALIAS_ENROLLED6 => self.enrolled6 = entries,
            ALIAS_FAILOPEN => self.failopen = entries,
            _ => {}
        }
    }
}

/// Entries of `new` not in `old`.
pub fn added(old: &[IpNet], new: &[IpNet]) -> Vec<IpNet> {
    new.iter().filter(|n| !old.contains(n)).copied().collect()
}

/// Sorted, de-duplicated copy.
pub fn normalized(mut v: Vec<IpNet>) -> Vec<IpNet> {
    v.sort();
    v.dedup();
    v
}

/// One table change.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableChange {
    /// The alias update to send.
    pub update: AliasUpdate,
    /// Sources whose states recovery must kill once the update is in place:
    /// sources returned to the rdr tables (existing direct flows must
    /// re-establish through inspection, FAIL-004 "resume"). Newly blocked
    /// sources are killed by guestd itself ([`GUEST_KILLS_ON_ADD`]).
    pub kill: Vec<IpNet>,
}

/// The alias update for one table with recovery's persistence rules:
/// every table is persisted (`persist: true`) so that a filter reload, a
/// guestd restart or a guest reboot during an episode keeps the policy in
/// effect; the enrolled tables use `kill_removed_states: true` exactly like
/// `vop-proxy`'s classification pushes, so the two writers never disagree
/// on semantics.
pub fn update_for(name: &str, entries: &[IpNet]) -> AliasUpdate {
    AliasUpdate {
        name: name.to_owned(),
        entries: entries.to_vec(),
        persist: true,
        kill_removed_states: matches!(name, ALIAS_ENROLLED4 | ALIAS_ENROLLED6),
    }
}

/// The change for one table from `from` to `to` (sent even if equal).
pub fn change(name: &str, from: &TableState, to: &TableState) -> TableChange {
    let kill = match name {
        ALIAS_ENROLLED4 | ALIAS_ENROLLED6 => added(from.get(name), to.get(name)),
        _ => Vec::new(),
    };
    TableChange { update: update_for(name, to.get(name)), kill }
}

/// Changes needed to go from `from` to `to`, in [`TABLE_NAMES`] order.
pub fn diff(from: &TableState, to: &TableState) -> Vec<TableChange> {
    TABLE_NAMES
        .iter()
        .filter(|name| from.get(name) != to.get(name))
        .map(|name| change(name, from, to))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_contracts::guest::validate_alias_name;

    fn net(s: &str) -> IpNet {
        s.parse().expect("net")
    }

    #[test]
    fn names_are_valid_aliases() {
        for n in TABLE_NAMES {
            assert!(validate_alias_name(n).is_ok(), "{n}");
        }
    }

    /// The table names are shared with `vop-proxy` (pf rules) and
    /// `vop-guestd` (kill-on-add); the crates do not depend on each other,
    /// so the names are pinned here and cross-checked against the sibling
    /// sources when they are available (cargo workspace checkout).
    #[test]
    fn names_match_proxy_and_guestd() {
        assert_eq!(ALIAS_INSPECT_DOWN4, "vop_inspect_down4");
        assert_eq!(ALIAS_INSPECT_DOWN6, "vop_inspect_down6");
        assert_eq!(ALIAS_ENROLLED4, "vop_enrolled4");
        assert_eq!(ALIAS_ENROLLED6, "vop_enrolled6");
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let checks: [(&str, &[&str]); 3] = [
            (
                "proxy/src/interception.rs",
                &[
                    "INSPECT_DOWN4: &str = \"vop_inspect_down4\"",
                    "INSPECT_DOWN6: &str = \"vop_inspect_down6\"",
                    "ENROLLED4: &str = \"vop_enrolled4\"",
                    "ENROLLED6: &str = \"vop_enrolled6\"",
                ],
            ),
            ("opnsense/guestd/src/aliases.rs", &["KILL_ON_ADD: [&str; 2] = [\"vop_inspect_down4\", \"vop_inspect_down6\"]"]),
            ("proxy/src/classification.rs", &["persist: true", "kill_removed_states: true"]),
        ];
        for (file, needles) in checks {
            let Ok(text) = std::fs::read_to_string(root.join(file)) else {
                eprintln!("{file} not available in this sandbox; name cross-check skipped");
                continue;
            };
            for n in needles {
                assert!(text.contains(n), "{file} no longer contains {n:?}");
            }
        }
        assert_eq!(GUEST_KILLS_ON_ADD, [ALIAS_INSPECT_DOWN4, ALIAS_INSPECT_DOWN6]);
    }

    #[test]
    fn normal_and_accessors() {
        let e = EnrolledSet { v4: vec!["10.0.0.5/32".parse().expect("v4")], v6: vec!["2001:db8::5/128".parse().expect("v6")] };
        let mut t = TableState::normal(&e);
        assert_eq!(t.get(ALIAS_ENROLLED4), &[net("10.0.0.5/32")]);
        assert_eq!(t.get(ALIAS_ENROLLED6), &[net("2001:db8::5/128")]);
        assert!(t.get(ALIAS_INSPECT_DOWN4).is_empty());
        assert!(t.get("vop_other").is_empty());
        t.set(ALIAS_FAILOPEN, vec![net("10.0.0.5/32")]);
        t.set(ALIAS_INSPECT_DOWN4, vec![net("10.0.0.6/32")]);
        t.set(ALIAS_INSPECT_DOWN6, vec![net("2001:db8::6/128")]);
        t.set("vop_other", vec![net("10.0.0.7/32")]);
        assert_eq!(t.failopen.len(), 1);
        assert_eq!(t.inspect_down(), vec![net("10.0.0.6/32"), net("2001:db8::6/128")]);
        t.set(ALIAS_ENROLLED4, vec![]);
        t.set(ALIAS_ENROLLED6, vec![]);
        assert!(t.enrolled4.is_empty() && t.enrolled6.is_empty());
        t.set_inspect_down(vec![net("2001:db8::9/128"), net("10.0.0.9/32"), net("10.0.0.9/32")]);
        assert_eq!(t.inspect_down4, vec![net("10.0.0.9/32")]);
        assert_eq!(t.inspect_down6, vec![net("2001:db8::9/128")]);
    }

    #[test]
    fn diff_persistence_and_kill_sources() {
        let e = EnrolledSet { v4: vec!["10.0.0.5/32".parse().expect("v4")], v6: vec![] };
        let normal = TableState::normal(&e);
        let mut blocked = normal.clone();
        blocked.inspect_down4 = vec![net("10.0.0.5/32")];
        let d = diff(&normal, &blocked);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].update.name, ALIAS_INSPECT_DOWN4);
        assert!(d[0].kill.is_empty(), "guestd kills on add");
        assert!(d[0].update.persist);
        assert!(!d[0].update.kill_removed_states);
        let back = diff(&blocked, &normal);
        assert_eq!(back.len(), 1);
        assert!(back[0].kill.is_empty());
        let mut open = normal.clone();
        open.enrolled4.clear();
        open.failopen = vec![net("10.0.0.5/32")];
        let d = diff(&normal, &open);
        assert_eq!(d.iter().map(|c| c.update.name.as_str()).collect::<Vec<_>>(), vec![ALIAS_ENROLLED4, ALIAS_FAILOPEN]);
        assert!(d.iter().all(|c| c.kill.is_empty() && c.update.persist));
        assert!(d[0].update.kill_removed_states, "same semantics as vop-proxy");
        assert!(!d[1].update.kill_removed_states);
        let restore = diff(&open, &normal);
        assert_eq!(restore[0].kill, vec![net("10.0.0.5/32")]);
        assert!(diff(&normal, &normal).is_empty());
        assert_eq!(change(ALIAS_ENROLLED4, &normal, &normal).update.entries, vec![net("10.0.0.5/32")]);
        assert_eq!(normalized(vec![net("10.0.0.2/32"), net("10.0.0.1/32"), net("10.0.0.2/32")]), vec![net("10.0.0.1/32"), net("10.0.0.2/32")]);
    }
}
