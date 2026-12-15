//! Requirements: GUI-001, GUI-002, APP-003, APP-005, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f83bf0-7ee1-49d4-be04-4d25fcb8a6d9
//!
//! `vopnsense-native`: the Tauri 2 shell of the native GUI (design 21.1,
//! 21.4, D02). The webview runs the same TypeScript frontend as the browser
//! GUI (`ui/shared` through `ui/native/src-ui`); this crate only provides
//!
//! * [`uds_bridge`] / [`request`]: the `api` command, forwarding validated
//!   `/api/v1/` requests to the controller's Unix socket (no network
//!   listener, no network client);
//! * [`relay`] / [`sse`]: the live event stream relayed as the Tauri event
//!   `vop-event`, with reconnect, backoff and resync;
//! * [`shell`], [`tray`], [`notify`]: the tray icon in the state colour,
//!   flashing while attention items are unacknowledged, and desktop
//!   notifications for critical alarms and attention items (design 21.3);
//! * [`instance`]: the per-user single-instance guard (a relaunch shows the
//!   running window);
//! * `app`: the Tauri runtime glue (window close-to-tray, tray menu, plugin
//!   and command registration), excluded from unit coverage like `sys/`
//!   adapters elsewhere because it needs a display.

pub mod app;
pub mod instance;
pub mod notify;
pub mod relay;
pub mod request;
pub mod shell;
pub mod sse;
pub mod tray;
pub mod uds_bridge;

#[cfg(test)]
mod testutil;

pub use app::run;
