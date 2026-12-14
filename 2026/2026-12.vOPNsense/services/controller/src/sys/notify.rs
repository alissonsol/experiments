//! Requirements: APP-005
//!
//! systemd notifications (`Type=notify`, `WatchdogSec=`): readiness,
//! watchdog keep-alive and stopping. Outside systemd every call is a no-op.

use std::time::Duration;

/// Reports readiness.
pub fn ready() {
    if let Err(e) = sd_notify::notify(&[sd_notify::NotifyState::Ready]) {
        tracing::debug!(error = %e, "sd_notify READY failed");
    }
}

/// Reports that shutdown started.
pub fn stopping() {
    if let Err(e) = sd_notify::notify(&[sd_notify::NotifyState::Stopping]) {
        tracing::debug!(error = %e, "sd_notify STOPPING failed");
    }
}

/// Sends one watchdog keep-alive.
pub fn watchdog() {
    if let Err(e) = sd_notify::notify(&[sd_notify::NotifyState::Watchdog]) {
        tracing::debug!(error = %e, "sd_notify WATCHDOG failed");
    }
}

/// Keep-alive interval (half the configured watchdog timeout), if the
/// watchdog is enabled for this process.
pub fn watchdog_interval() -> Option<Duration> {
    sd_notify::watchdog_enabled()
        .filter(|d| !d.is_zero())
        .map(|d| d / 2)
}
