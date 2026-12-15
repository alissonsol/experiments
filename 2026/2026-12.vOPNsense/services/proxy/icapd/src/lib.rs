//! Requirements: SEC-003, SEC-005, AV-003, AV-004, AV-005, AV-006, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bb50de-4fae-47d6-91b8-13c98184c82d
//!
//! `vop-icapd`: the vOPNsense ICAP service inside the OPNsense guest
//! (design D04, D12, D17, 14.3, 15.5, 17.3, 17.4). It answers Squid's
//! REQMOD and RESPMOD, replays every decrypted HTTP exchange as a synthetic
//! TCP flow to the payload Suricata on `tap0`, applies the payload IDS/IPS
//! policy with a tail-hold window, handles oversize objects and quarantine,
//! records object verdicts for cache reuse, and answers the enrollment
//! trust probe. See `README.md` for the integration order.

pub mod app;
pub mod block_page;
pub mod clamd;
pub mod config;
pub mod control;
pub mod engine;
pub mod eve;
pub mod files;
pub mod icap;
pub mod oversize;
pub mod probe;
pub mod quarantine;
pub mod replay;
pub mod sys;
pub mod telemetry;
pub mod tomlish;
pub mod txn;
pub mod verdict;
pub mod verdicts;
