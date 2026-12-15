//! Requirements: SEC-003, SEC-005, AV-003, AV-004, AV-005, AV-006, CERT-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 425bf93a-5e42-4e55-a57b-7d0a424ce779
//!
//! `vop-icapd` binary (rc.d `vop_icapd` in the OPNsense guest): loads
//! `/usr/local/vopnsense/etc/icapd.toml`, opens the tap device (or a pcap
//! file for diagnostics), connects the Squid purger and the clamd scanner
//! and serves ICAP until SIGTERM/SIGINT. SIGHUP re-reads the state files
//! (drop policy, verdict versions, probe arms, probe key, CA fingerprint).

use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use vop_icapd::app::{Adapters, start};
use vop_icapd::config::{DEFAULT_CONFIG_PATH, IcapdConfig};
use vop_icapd::replay::{FrameSink, PcapSink};
use vop_icapd::sys::{SquidPurger, SystemClock, TapSink, UnixClamd};

#[derive(Parser)]
#[command(
    name = "vop-icapd",
    version,
    about = "vOPNsense ICAP service (payload IDS/IPS replay, oversize, quarantine, probe)"
)]
struct Cli {
    /// Configuration file.
    #[arg(long, default_value = DEFAULT_CONFIG_PATH)]
    config: PathBuf,
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
enum Command {
    /// Serve ICAP (default).
    Run,
    /// Validate the configuration and exit.
    CheckConfig,
}

fn sink(cfg: &IcapdConfig) -> std::io::Result<Arc<dyn FrameSink>> {
    match &cfg.replay.pcap {
        Some(p) => {
            let start = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_micros() as u64)
                .unwrap_or(0);
            Ok(Arc::new(PcapSink::create(p, start)?))
        }
        None => Ok(Arc::new(TapSink::open(&cfg.replay.device)?)),
    }
}

async fn run(cfg: IcapdConfig) -> Result<(), String> {
    let adapters = Adapters {
        sink: sink(&cfg).map_err(|e| format!("replay sink: {e}"))?,
        purger: Arc::new(SquidPurger::new(
            cfg.squid.purge_addr,
            Duration::from_secs(5),
        )),
        scanner: Arc::new(UnixClamd::new(
            cfg.paths.clamd_socket.clone(),
            Duration::from_secs(300),
        )),
        clock: Arc::new(SystemClock),
        events: None,
    };
    let running = start(cfg, adapters).await.map_err(|e| e.to_string())?;
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).map_err(|e| e.to_string())?;
    let mut hup = signal(SignalKind::hangup()).map_err(|e| e.to_string())?;
    loop {
        tokio::select! {
            _ = term.recv() => break,
            _ = tokio::signal::ctrl_c() => break,
            // SIGHUP (rc.d `reload`): re-read the state files; the result
            // is logged by the engine.
            _ = hup.recv() => {
                running.engine.reload_files();
            }
        }
    }
    tracing::info!("shutting down");
    running.shutdown().await;
    Ok(())
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = Cli::parse();
    let cfg = match IcapdConfig::load(&cli.config) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("vop-icapd: {e}");
            return ExitCode::from(78);
        }
    };
    match cli.command.unwrap_or(Command::Run) {
        Command::CheckConfig => {
            for w in cfg.warnings() {
                eprintln!("vop-icapd: warning: {w}");
            }
            println!("configuration OK");
            ExitCode::SUCCESS
        }
        Command::Run => {
            let rt = match tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
            {
                Ok(rt) => rt,
                Err(e) => {
                    eprintln!("vop-icapd: runtime: {e}");
                    return ExitCode::FAILURE;
                }
            };
            match rt.block_on(run(cfg)) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => {
                    eprintln!("vop-icapd: {e}");
                    ExitCode::FAILURE
                }
            }
        }
    }
}
