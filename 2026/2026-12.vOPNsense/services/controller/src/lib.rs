//! Requirements: APP-001, APP-002, APP-003, APP-004, APP-005, APP-006, GUI-001, GUI-002, DAT-001, DAT-002, DAT-003, DAT-004, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428f2252-5f23-4b45-84ef-e035e92f70d6
//!
//! `vopnsensed`: the single controlling process of the appliance (design 1.3,
//! 4, 5, 7, 20). The library holds the core (state, operation engine,
//! approvals, attention, configuration transactions, authentication,
//! transports, API router) and the four functional areas.

pub mod admin_tls;
pub mod api;
pub mod app;
pub mod approvals;
pub mod areas;
pub mod attention;
pub mod auth;
pub mod clock;
pub mod config_txn;
pub mod confirm;
pub mod convert;
pub mod ctl;
pub mod daemon;
pub mod db;
pub mod error;
pub mod events;
pub mod guest;
pub mod instance;
pub mod ops;
pub mod privileged_client;
pub mod secrets;
pub mod server;
pub mod state;
pub mod sys;
pub mod testkit;
pub mod ticks;
pub mod wiring;
