//! Requirements: GUI-002, APP-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42343e66-e1d0-434c-a163-5d614149df7f
//!
//! `vopnsensectl` entry point: parses the command line (usage errors exit
//! 64), reads the environment and runs [`vopnsensed::ctl::run`].

use clap::Parser;
use std::time::Duration;
use vopnsensed::ctl::{self, Cli, CtlEnv, Io};

fn main() {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let code = if e.use_stderr() {
                ctl::exit::USAGE
            } else {
                ctl::exit::OK
            };
            let _ = e.print();
            std::process::exit(code);
        }
    };
    let release_dir = std::env::var_os("VOPNSENSE_RELEASE_DIR")
        .map(std::path::PathBuf::from)
        .or_else(|| {
            std::env::current_exe().ok().and_then(|p| {
                p.parent()
                    .and_then(|b| b.parent())
                    .map(std::path::Path::to_path_buf)
            })
        });
    let env = CtlEnv {
        api_sock: std::env::var(ctl::client::SOCKET_ENV).ok(),
        installed_socket: ctl::client::installed_socket().to_path_buf(),
        install_toml: vop_storage::bootstrap::InstallToml::default_path().to_path_buf(),
        release_dir,
        home: std::env::var_os("HOME").map(std::path::PathBuf::from),
        runtime_dir: std::env::var_os("XDG_RUNTIME_DIR").map(std::path::PathBuf::from),
        graphical: std::env::var_os("DISPLAY").is_some()
            || std::env::var_os("WAYLAND_DISPLAY").is_some(),
        timeout: Duration::from_secs(5),
        poll: Duration::from_millis(500),
        start_wait: Duration::from_secs(15),
    };
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("vopnsensectl: {e}");
            std::process::exit(ctl::exit::FAILURE);
        }
    };
    let mut out = std::io::stdout();
    let mut err = std::io::stderr();
    let code = runtime.block_on(async {
        let mut io = Io {
            out: &mut out,
            err: &mut err,
        };
        ctl::run(cli, &env, &vopnsensed::sys::ctl::RealCtlSys, &mut io).await
    });
    std::process::exit(code);
}
