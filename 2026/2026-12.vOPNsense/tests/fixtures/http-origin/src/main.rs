//! Requirements: QUAL-002
//!
//! `vop-origin` binary entry point.

use clap::Parser;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info")),
        )
        .with_writer(std::io::stderr)
        .init();
    let cli = vop_origin::cli::Cli::parse();
    let shutdown = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    match vop_origin::cli::run(cli, &mut std::io::stdout(), shutdown).await {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("vop-origin: {e:#}");
            std::process::ExitCode::FAILURE
        }
    }
}
