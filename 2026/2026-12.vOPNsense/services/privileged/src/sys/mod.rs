//! Requirements: APP-002, FAIL-004
//!
//! Side-effecting adapters: process execution ([`process::TokioExecutor`]),
//! the `SOCK_SEQPACKET` Unix socket with systemd socket activation
//! ([`socket`]), the raw-packet gateway announcer
//! ([`neighbor::RawPacketAnnouncer`]), the rogue DHCP probe
//! ([`dhcp_probe::RawDhcpProber`]) and account lookup
//! ([`accounts::SystemAccounts`]). Everything here is behind a trait with a
//! test double elsewhere in the crate.

pub mod accounts;
pub mod dhcp_probe;
pub mod neighbor;
pub mod process;
pub mod socket;
