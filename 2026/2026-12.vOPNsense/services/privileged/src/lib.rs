//! Requirements: APP-002, PRE-002, NET-010, FAIL-004, UPD-002, VM-002, NET-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bb5e57-e305-4c6d-b430-cac14ea80147
//!
//! `vopnsense-privileged`: the root helper that executes the closed set of
//! typed privileged operations (`vop_contracts::privileged::PrivOp`) for
//! the controller (design 4.2, 4.3, 8, 13.3).
//!
//! Layout:
//!
//! * [`server`]: request pipeline ([`server::Helper::handle`]) and the
//!   framed connection loop over a [`server::PacketConn`];
//! * [`ops`]: one handler per operation, all external programs through
//!   [`exec::Executor`] with fixed argv built in [`commands`];
//! * [`state`]: persistent admission state (replay guard, policy floor);
//! * [`journal`]: append-only, root-only, rotated JSONL audit with
//!   secret redaction;
//! * [`allowlist`]: unit, sysctl, path-root and argument allowlists;
//! * [`render`], [`fallback_profile`], [`leases`], [`neighbor`],
//!   [`dhcp_probe`]: pure renderers, profile validation, the dnsmasq lease
//!   parser and frame builders/parsers;
//! * [`safedir`]: descriptor-pinned writes below controller-owned
//!   directories and ownership checks of the helper's private directories;
//! * [`sys`]: side-effecting adapters (process, socket, raw packets,
//!   accounts).

pub mod allowlist;
pub mod commands;
pub mod config;
pub mod dhcp_probe;
pub mod error;
pub mod exec;
pub mod fallback_profile;
pub mod fsutil;
pub mod journal;
pub mod leases;
pub mod neighbor;
pub mod ops;
pub mod render;
pub mod safedir;
pub mod server;
pub mod state;
pub mod sys;

pub use config::{HelperConfig, HelperPaths};
pub use error::OpError;
pub use exec::{CommandOutput, CommandSpec, ExecError, Executor, FakeExecutor};
pub use server::{Helper, call, serve, serve_connection};
