//! Requirements: QUAL-002, QUAL-003
//!
//! Command-line interface of `vop-origin`: `serve`, `gen-cert` and `hash`.

use std::future::Future;
use std::io::Write;
use std::net::SocketAddr;
use std::path::PathBuf;

use anyhow::Context;
use clap::{Parser, Subcommand};

use crate::app::{AppConfig, DEFAULT_OBJECT_CACHE_CONTROL};
use crate::server::{OriginConfig, RunningOrigin, TlsSettings};
use crate::{content, tls};

/// Controlled HTTP/HTTPS origin for vOPNsense qualification.
#[derive(Debug, Parser)]
#[command(name = "vop-origin", version)]
pub struct Cli {
    /// Command.
    #[command(subcommand)]
    pub command: Command,
}

/// Subcommands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Serve fixtures until interrupted.
    Serve(ServeArgs),
    /// Generate (or regenerate) the synthetic CA and server certificate.
    GenCert {
        /// Output directory.
        #[arg(long)]
        cert_dir: PathBuf,
        /// Subject alternative name (repeatable).
        #[arg(long = "san")]
        sans: Vec<String>,
    },
    /// Print the SHA-256 of object (size, seed).
    Hash {
        /// Size (bytes or with K/M/G suffix).
        size: String,
        /// Seed.
        seed: String,
    },
}

/// Arguments of `serve`.
#[derive(Debug, clap::Args)]
pub struct ServeArgs {
    /// Plain HTTP listen address, e.g. `0.0.0.0:8080`.
    #[arg(long)]
    pub http: Option<SocketAddr>,
    /// HTTPS listen address, e.g. `0.0.0.0:8443`.
    #[arg(long)]
    pub https: Option<SocketAddr>,
    /// Directory for the synthetic TLS material.
    #[arg(long)]
    pub cert_dir: Option<PathBuf>,
    /// Subject alternative name for a generated certificate (repeatable).
    #[arg(long = "san")]
    pub sans: Vec<String>,
    /// Separate plain-HTTP listener for `/admin/*` (e.g. a loopback or
    /// direct WAN-side address); the fixture listeners then do not serve it.
    #[arg(long)]
    pub admin_listen: Option<SocketAddr>,
    /// Serve `/admin/*` without a token on a non-loopback address.
    #[arg(long)]
    pub insecure_open_admin: bool,
    /// Regenerate TLS material even if present.
    #[arg(long)]
    pub regenerate: bool,
    /// Token required in `x-vop-admin-token` for `/admin/*`.
    #[arg(long, env = "VOP_ORIGIN_ADMIN_TOKEN")]
    pub admin_token: Option<String>,
    /// Export the request log as JSON to this file on shutdown.
    #[arg(long)]
    pub log_export: Option<PathBuf>,
    /// Cache-Control of `/obj` responses.
    #[arg(long, default_value = DEFAULT_OBJECT_CACHE_CONTROL)]
    pub object_cache_control: String,
    /// Maximum retained log entries.
    #[arg(long, default_value_t = crate::log::DEFAULT_CAPACITY)]
    pub log_capacity: usize,
}

impl ServeArgs {
    /// Converts the arguments into a server configuration.
    pub fn into_config(self) -> anyhow::Result<OriginConfig> {
        crate::app::validate_directive(&self.object_cache_control)
            .map_err(|e| anyhow::anyhow!("{e}"))?;
        let tls = match (self.https, self.cert_dir) {
            (Some(_), None) => anyhow::bail!("--https requires --cert-dir"),
            (_, dir) => dir.map(|cert_dir| TlsSettings {
                cert_dir,
                sans: if self.sans.is_empty() {
                    tls::default_sans()
                } else {
                    self.sans
                },
                regenerate: self.regenerate,
            }),
        };
        Ok(OriginConfig {
            http: self.http,
            https: self.https,
            admin: self.admin_listen,
            insecure_open_admin: self.insecure_open_admin,
            tls,
            app: AppConfig {
                admin_token: self.admin_token.filter(|t| !t.is_empty()),
                object_cache_control: self.object_cache_control,
                log_capacity: self.log_capacity,
            },
            log_export: self.log_export,
        })
    }
}

/// Runs a parsed command, writing machine-readable output to `out`. `serve`
/// runs until `shutdown` resolves.
pub async fn run(
    cli: Cli,
    out: &mut impl Write,
    shutdown: impl Future<Output = ()>,
) -> anyhow::Result<()> {
    match cli.command {
        Command::Hash { size, seed } => {
            let size = content::parse_size(&size)?;
            content::validate_seed(&seed)?;
            writeln!(out, "{}", content::object_sha256_hex(size, &seed))?;
        }
        Command::GenCert { cert_dir, sans } => {
            let sans = if sans.is_empty() {
                tls::default_sans()
            } else {
                sans
            };
            let files = tls::generate(&cert_dir, &sans)?;
            writeln!(out, "{}", files.ca_cert.display())?;
        }
        Command::Serve(args) => {
            let config = args.into_config()?;
            let origin = RunningOrigin::start(config)
                .await
                .context("starting origin")?;
            let ready = serde_json::json!({
                "http": origin.http_addr().map(|a| a.to_string()),
                "https": origin.https_addr().map(|a| a.to_string()),
                "admin": origin.admin_addr().map(|a| a.to_string()),
                "ca_cert": origin.tls_files().map(|f| f.ca_cert.display().to_string()),
            });
            writeln!(out, "{ready}")?;
            out.flush()?;
            shutdown.await;
            origin.shutdown().await?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Cli {
        Cli::try_parse_from(std::iter::once("vop-origin").chain(args.iter().copied())).unwrap()
    }

    #[tokio::test]
    async fn hash_command_prints_digest() {
        let mut out = Vec::new();
        run(parse(&["hash", "1K", "abc"]), &mut out, async {})
            .await
            .unwrap();
        let text = String::from_utf8(out).unwrap();
        assert_eq!(text.trim(), content::object_sha256_hex(1024, "abc"));
        let err = run(parse(&["hash", "1K", "a/b"]), &mut Vec::new(), async {}).await;
        assert!(err.is_err());
        let err = run(parse(&["hash", "x", "a"]), &mut Vec::new(), async {}).await;
        assert!(err.is_err());
    }

    #[tokio::test]
    async fn gen_cert_writes_files() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap();
        let mut out = Vec::new();
        run(parse(&["gen-cert", "--cert-dir", d]), &mut out, async {})
            .await
            .unwrap();
        assert!(dir.path().join("ca.pem").is_file());
        let mut out = Vec::new();
        run(
            parse(&["gen-cert", "--cert-dir", d, "--san", "o.test"]),
            &mut out,
            async {},
        )
        .await
        .unwrap();
        assert!(String::from_utf8(out).unwrap().contains("ca.pem"));
    }

    #[tokio::test]
    async fn serve_starts_and_stops() {
        let dir = tempfile::tempdir().unwrap();
        let d = dir.path().to_str().unwrap();
        let export = dir.path().join("log.json");
        let cli = parse(&[
            "serve",
            "--http",
            "127.0.0.1:0",
            "--https",
            "127.0.0.1:0",
            "--cert-dir",
            d,
            "--san",
            "origin.test",
            "--regenerate",
            "--admin-token",
            "t",
            "--log-export",
            export.to_str().unwrap(),
            "--admin-listen",
            "127.0.0.1:0",
        ]);
        let mut out = Vec::new();
        run(cli, &mut out, async {}).await.unwrap();
        let ready: serde_json::Value = serde_json::from_slice(&out).unwrap();
        assert!(ready["http"].as_str().unwrap().starts_with("127.0.0.1:"));
        assert!(ready["ca_cert"].as_str().unwrap().ends_with("ca.pem"));
        assert!(ready["admin"].as_str().unwrap().starts_with("127.0.0.1:"));
        assert!(export.is_file());
    }

    #[test]
    fn serve_argument_validation() {
        let Command::Serve(args) = parse(&["serve", "--https", "127.0.0.1:0"]).command else {
            panic!("expected serve");
        };
        assert!(args.into_config().is_err());
        let Command::Serve(args) = parse(&[
            "serve",
            "--http",
            "127.0.0.1:0",
            "--object-cache-control",
            "a\tb",
        ])
        .command
        else {
            panic!("expected serve");
        };
        assert!(args.into_config().is_err());
        let Command::Serve(args) =
            parse(&["serve", "--http", "127.0.0.1:0", "--admin-token", ""]).command
        else {
            panic!("expected serve");
        };
        let config = args.into_config().unwrap();
        assert!(config.app.admin_token.is_none());
        assert!(config.tls.is_none());
        let Command::Serve(args) = parse(&[
            "serve",
            "--http",
            "0.0.0.0:0",
            "--admin-listen",
            "127.0.0.1:0",
            "--insecure-open-admin",
        ])
        .command
        else {
            panic!("expected serve");
        };
        let config = args.into_config().unwrap();
        assert!(config.insecure_open_admin);
        assert_eq!(config.admin, Some("127.0.0.1:0".parse().unwrap()));
    }

    #[tokio::test]
    async fn serve_refuses_open_admin_off_host() {
        let err = run(
            parse(&["serve", "--http", "0.0.0.0:0"]),
            &mut Vec::new(),
            async {},
        )
        .await
        .unwrap_err();
        assert!(
            format!("{err:#}").contains("--insecure-open-admin"),
            "{err:#}"
        );
    }

    #[tokio::test]
    async fn serve_without_listener_fails() {
        let err = run(parse(&["serve"]), &mut Vec::new(), async {})
            .await
            .unwrap_err();
        assert!(format!("{err:#}").contains("no listener"));
    }
}
