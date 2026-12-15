//! Requirements: QUAL-001, QUAL-002, QUAL-003, QUAL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fa6cef-7127-4876-a961-11a5076591be
//!
//! `vop-qual` entry point; all logic lives in `vop_qual::cli`.

use std::process::ExitCode;

#[tokio::main]
async fn main() -> ExitCode {
    // Diagnostics go to stderr, off unless RUST_LOG asks for them.
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .with_writer(std::io::stderr)
        .init();
    let mut out = std::io::stdout().lock();
    let mut err = std::io::stderr().lock();
    let code = vop_qual::cli::main_with(
        std::env::args_os(),
        &mut out,
        &mut err,
        &vop_qual::cli::RealDeps,
    )
    .await;
    ExitCode::from(code)
}
