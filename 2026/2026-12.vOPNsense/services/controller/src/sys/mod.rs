//! Requirements: APP-002, APP-004, GUI-002
//!
//! Operating-system adapters of the controller (excluded from the unit
//! coverage gate; exercised by integration tests): account and group
//! lookups, the `SOCK_SEQPACKET` privileged-helper socket and systemd
//! notifications. Every adapter implements a trait defined next to its
//! user, which also provides the in-memory fake.

pub mod accounts;
pub mod ctl;
pub mod notify;
pub mod seqpacket;
pub mod wiring;
