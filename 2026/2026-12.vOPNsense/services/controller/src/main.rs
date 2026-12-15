//! Requirements: APP-001, APP-004, APP-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42009a5a-94ee-4784-b163-4eb69e41b9c1
//!
//! `vopnsensed` entry point: parses the command line, installs logging
//! (journal-friendly, no timestamps under systemd) and SIGTERM/SIGINT
//! handling, and runs [`vopnsensed::daemon`]. Exit codes: 0 clean stop,
//! 69 unavailable, 70 internal, 75 another instance, 78 configuration.

use clap::Parser;
use std::sync::Arc;
use tokio_util::sync::CancellationToken;
use vopnsensed::daemon::{self, Args};

fn init_logging(level: &str) {
    let filter = tracing_subscriber::EnvFilter::try_new(level)
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let under_systemd = std::env::var_os("JOURNAL_STREAM").is_some();
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    if under_systemd {
        builder.without_time().with_ansi(false).init();
    } else {
        builder.init();
    }
}

async fn wait_for_signal(shutdown: CancellationToken) {
    use tokio::signal::unix::{SignalKind, signal};
    let (Ok(mut term), Ok(mut int)) = (
        signal(SignalKind::terminate()),
        signal(SignalKind::interrupt()),
    ) else {
        tracing::error!("signal handlers unavailable");
        return;
    };
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
    vopnsensed::sys::notify::stopping();
    shutdown.cancel();
}

fn main() {
    let args = Args::parse();
    init_logging(&args.log_level);
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("vopnsensed: cannot start the async runtime: {e}");
            std::process::exit(70);
        }
    };
    let code = runtime.block_on(async move {
        let accounts = Arc::new(vopnsensed::sys::accounts::SystemAccounts);
        let prepared = match daemon::prepare(&args, accounts) {
            Ok(p) => p,
            Err(e) => {
                tracing::error!(error = %e, "vopnsensed cannot start");
                return e.exit_code();
            }
        };
        let shutdown = CancellationToken::new();
        tokio::spawn(wait_for_signal(shutdown.clone()));
        match daemon::serve(prepared, shutdown, vopnsensed::sys::notify::ready).await {
            Ok(()) => 0,
            Err(e) => {
                tracing::error!(error = %e, "vopnsensed failed");
                e.exit_code()
            }
        }
    });
    std::process::exit(code);
}
