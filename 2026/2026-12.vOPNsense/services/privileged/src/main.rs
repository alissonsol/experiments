//! Requirements: APP-002, APP-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429af915-1673-4ded-b254-1eff4ae01d64
//!
//! `vopnsense-privileged` binary: parses arguments, loads the approval key
//! and admission state, re-applies the persisted boot guard, listens on the
//! socket-activated (or self-bound) `SOCK_SEQPACKET` socket, signals
//! `READY=1` and serves until SIGTERM/SIGINT.

use clap::Parser;
use std::path::PathBuf;
use std::sync::Arc;
use vop_domain::units::UtcTimestamp;
use vopnsense_privileged::config::{HelperConfig, HelperPaths, load_approval_key};
use vopnsense_privileged::server::{Helper, serve};
use vopnsense_privileged::sys::accounts::{
    SystemAccounts, lookup_gid, lookup_group_gid, lookup_uid,
};
use vopnsense_privileged::sys::dhcp_probe::RawDhcpProber;
use vopnsense_privileged::sys::neighbor::RawPacketAnnouncer;
use vopnsense_privileged::sys::process::TokioExecutor;
use vopnsense_privileged::sys::socket::SeqPacketListener;

/// vOPNsense privileged helper.
#[derive(Debug, Parser)]
#[command(name = "vopnsense-privileged", version)]
struct Args {
    /// Socket path (used when not socket-activated).
    #[arg(long, default_value = "/run/vopnsense/privileged.sock")]
    socket: PathBuf,
    /// UID allowed to connect (default: the `vopnsense` user).
    #[arg(long)]
    controller_uid: Option<u32>,
    /// Base state directory. The helper keeps its admission state, journal
    /// and records in `<state-dir>/privileged` (root, 0700; the helper
    /// refuses to start when it or an ancestor is writable by another
    /// user).
    #[arg(long, default_value = "/var/lib/vopnsense")]
    state_dir: PathBuf,
    /// Journal path (default: <state-dir>/privileged/privileged-journal.jsonl).
    #[arg(long)]
    journal: Option<PathBuf>,
    /// Approval key file (hex, shared with the controller).
    #[arg(long, default_value = "/etc/vopnsense/approval.key")]
    approval_key: PathBuf,
    /// Runtime root (default: from /etc/vopnsense/install.toml).
    #[arg(long)]
    runtime_root: Option<PathBuf>,
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let term = signal(SignalKind::terminate());
    let int = signal(SignalKind::interrupt());
    match (term, int) {
        (Ok(mut t), Ok(mut i)) => {
            tokio::select! {
                _ = t.recv() => {}
                _ = i.recv() => {}
            }
        }
        _ => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

async fn run(args: Args) -> anyhow::Result<()> {
    let controller_uid = match args.controller_uid {
        Some(u) => u,
        None => lookup_uid("vopnsense")
            .ok_or_else(|| anyhow::anyhow!("user vopnsense not found; pass --controller-uid"))?,
    };
    let key = load_approval_key(&args.approval_key)?;
    let paths = HelperPaths::production(args.state_dir, args.journal, args.runtime_root);
    let mut cfg = HelperConfig::new(controller_uid, key, paths);
    cfg.controller_gid = lookup_group_gid(&cfg.controller_group);
    let helper = Arc::new(
        Helper::new(
            cfg,
            Arc::new(TokioExecutor),
            Arc::new(RawPacketAnnouncer),
            Arc::new(SystemAccounts),
            Arc::new(UtcTimestamp::now),
        )?
        .with_dhcp_prober(Arc::new(RawDhcpProber)),
    );
    match helper.apply_boot_guard().await {
        Ok(true) => tracing::info!("boot guard applied"),
        Ok(false) => tracing::info!(status = ?helper.boot_guard_status(), "boot guard not loaded"),
        Err(e) => tracing::error!(
            error = %e,
            "boot guard could not be applied; journaled as op boot_guard (the controller must not start the guest)"
        ),
    }
    let listener = match SeqPacketListener::from_systemd()? {
        Some(l) => l,
        None => {
            if let Some(dir) = args.socket.parent() {
                std::fs::create_dir_all(dir)?;
            }
            SeqPacketListener::bind(&args.socket, 0o660, lookup_gid("vopnsense"))?
        }
    };
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Ready]);
    tracing::info!(controller_uid, "vopnsense-privileged ready");
    serve(listener, helper, shutdown_signal()).await?;
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Stopping]);
    tracing::info!("vopnsense-privileged stopped");
    Ok(())
}

#[tokio::main]
async fn main() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    let args = Args::parse();
    if let Err(e) = run(args).await {
        tracing::error!(error = %e, "vopnsense-privileged failed");
        eprintln!("vopnsense-privileged: {e:#}");
        std::process::exit(1);
    }
}
