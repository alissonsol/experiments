//! Requirements: TEST-P01, TEST-P02, TEST-P03, TEST-P04, TEST-P05
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42265106-d917-44df-8b4b-1b7e106c438b
//!
//! `vop-loadgen` binary entry point. Exit codes: 0 pass, 3 fail, 4 blocked,
//! 2 usage or runtime error.

use clap::Parser;

#[tokio::main]
async fn main() -> std::process::ExitCode {
    let cli = vop_loadgen::cli::Cli::parse();
    let runner = vop_loadgen::sys::process::SystemRunner;
    match vop_loadgen::cli::run(cli, &mut std::io::stdout(), &runner).await {
        Ok(verdict) => std::process::ExitCode::from(vop_loadgen::cli::exit_code(verdict)),
        Err(e) => {
            eprintln!("vop-loadgen: {e:#}");
            std::process::ExitCode::from(2)
        }
    }
}
