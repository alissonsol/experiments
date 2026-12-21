//! Requirements: PRE-003, APP-003, PXY-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4238d11f-237e-4eab-a166-b55df328de8a
//!
//! `vop-guestd` binary. Subcommands:
//!
//! * `serve` (default): loads `/usr/local/vopnsense/etc/guestd.toml`, binds
//!   the mTLS API on the management address only, starts background tasks
//!   and runs until SIGTERM/SIGINT;
//! * `aclhelper <name>`: Squid external ACL helper answering membership of
//!   the client address in the named vop table from the ACL snapshot;
//! * `enroll-serve --www <dir> --user <name>`: the confined, unprivileged
//!   enrollment page server guestd starts itself (listener sockets on
//!   stdin, design 16.2.1); never run by hand.

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use vop_guestd::config::{DEFAULT_CONFIG_PATH, GuestdConfig};
use vop_guestd::sys::SystemClock;
use vop_guestd::sys::enroll_isolation::ProcessIsolation;
use vop_guestd::sys::icapd_uds::UdsIcapdControl;
use vop_guestd::sys::platform::{ENROLL_USER, RealHost};
use vop_guestd::sys::process::TokioRunner;
use vop_guestd::{Deps, Guestd, server};

#[derive(Parser)]
#[command(name = "vop-guestd", version, about = "vOPNsense guest agent")]
struct Cli {
    /// Configuration file.
    #[arg(long, global = true, default_value = DEFAULT_CONFIG_PATH)]
    config: PathBuf,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the agent API (default).
    Serve,
    /// Squid external ACL helper for the named table.
    Aclhelper {
        /// Table/ACL name (e.g. vop_enrolled).
        name: String,
        /// Snapshot file (default: <run_dir>/acl-tables.json from the config).
        #[arg(long)]
        snapshot: Option<PathBuf>,
    },
    /// Short-lived cache storage check, run as the Squid account.
    #[command(hide = true)]
    CacheStoreProbe { generation: String, size_mib: u64 },
    /// Confined enrollment page server (started by guestd).
    #[command(hide = true)]
    EnrollServe {
        /// Page directory (becomes the chroot).
        #[arg(long)]
        www: PathBuf,
        /// Unprivileged account to run as.
        #[arg(long)]
        user: String,
    },
}

fn main() -> std::process::ExitCode {
    let cli = Cli::parse();
    match cli.cmd.unwrap_or(Cmd::Serve) {
        Cmd::Serve => serve(cli.config),
        Cmd::Aclhelper { name, snapshot } => aclhelper(cli.config, name, snapshot),
        Cmd::CacheStoreProbe {
            generation,
            size_mib,
        } => match vop_guestd::sys::cache_store::check_as_squid(&generation, size_mib) {
            Ok(detail) => {
                println!("{detail}");
                std::process::ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("{e}");
                std::process::ExitCode::FAILURE
            }
        },
        Cmd::EnrollServe { www, user } => {
            init_tracing();
            vop_guestd::sys::enroll_isolation::child_main(&www, &user)
        }
    }
}

fn aclhelper(config: PathBuf, name: String, snapshot: Option<PathBuf>) -> std::process::ExitCode {
    let snapshot = match snapshot {
        Some(p) => p,
        None => match vop_guestd::aclhelper::resolve_snapshot(&config) {
            Ok((p, note)) => {
                if let Some(note) = note {
                    eprintln!("vop-guestd aclhelper: {note}");
                }
                p
            }
            Err(e) => {
                eprintln!("vop-guestd aclhelper: {e}");
                return std::process::ExitCode::from(2);
            }
        },
    };
    let mut helper = match vop_guestd::aclhelper::AclHelper::new(&name, &snapshot) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("vop-guestd aclhelper: {e}");
            return std::process::ExitCode::from(2);
        }
    };
    let stdin = std::io::stdin();
    let stdout = std::io::stdout();
    match helper.run(stdin.lock(), stdout.lock()) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vop-guestd aclhelper: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn init_tracing() {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stderr()))
        .init();
}

fn serve(config: PathBuf) -> std::process::ExitCode {
    init_tracing();
    let rt = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            tracing::error!(error = %e, "cannot start runtime");
            return std::process::ExitCode::FAILURE;
        }
    };
    match rt.block_on(run(config)) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            tracing::error!(error = %e, "vop-guestd failed");
            std::process::ExitCode::FAILURE
        }
    }
}

async fn run(config: PathBuf) -> anyhow::Result<()> {
    let cfg = GuestdConfig::load(&config)?;
    for w in cfg.warnings() {
        tracing::warn!("{w}");
    }
    let tls = server::tls_config(
        &cfg.server.ca_file,
        &cfg.server.cert_file,
        &cfg.server.key_file,
    )?;
    let listener = tokio::net::TcpListener::bind(cfg.server.listen).await?;
    tracing::info!(listen = %cfg.server.listen, "guest API listening (mTLS)");
    let deps = Deps {
        runner: Arc::new(TokioRunner),
        clock: Arc::new(SystemClock),
        host: Arc::new(RealHost),
        icapd: Arc::new(UdsIcapdControl {
            path: cfg.paths.icapd_control.clone(),
            timeout: Duration::from_secs(cfg.icapd.control_timeout_secs),
        }),
        enroll_isolation: Some(Arc::new(ProcessIsolation::new(
            &std::env::current_exe()?,
            &cfg.paths.enroll_www,
            ENROLL_USER,
        ))),
    };
    let g = Guestd::new(cfg, deps);
    g.startup().await;
    let (tx, rx) = tokio::sync::watch::channel(false);
    let tasks = g.spawn_background(rx.clone());
    let srv = tokio::spawn(server::serve_tls(
        listener,
        tls,
        server::router(g.clone()),
        rx,
    ));
    wait_for_signal().await?;
    tracing::info!("shutting down");
    let _ = tx.send(true);
    let _ = srv.await;
    for t in tasks {
        t.abort();
    }
    Ok(())
}

async fn wait_for_signal() -> std::io::Result<()> {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate())?;
    let mut int = signal(SignalKind::interrupt())?;
    tokio::select! {
        _ = term.recv() => {},
        _ = int.recv() => {},
    }
    Ok(())
}
