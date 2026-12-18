//! Requirements: SEC-001, SEC-002, PRE-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42bfcd12-cb4b-428b-b65b-5c21f56d5ae5
//!
//! Seed network Suricata before its first reload. The host still has
//! internet access during preflight. The guest only has its isolated
//! management link until the entire configuration has verified.

use super::{
    Automaton, BootstrapConfig, BootstrapRequest, DesiredConfig, HttpFetch, PKGCACHE_DIR,
    ProvisionError, ProvisionIo, RepoServer, Reporter, caps_of, secret_ids,
};
use sha2::{Digest, Sha256};
use std::net::SocketAddr;
use std::path::Path;
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use vop_domain::config::RuleSource;
use vop_filtering::ids_policy::source_files;

// OPNsense 26.7 et-open.xml uses the Suricata 8.0 feed.
pub(super) const ET_OPEN: &str =
    "https://rules.emergingthreats.net/open/suricata-8.0/emerging.rules.tar.gz";

/// Fetch over verified HTTPS. The vendor checksum detects an inconsistent
/// download. Only the resulting allowlisted tar is published to the guest.
pub(crate) async fn prepare(
    fetch: &dyn HttpFetch,
    root: &Path,
    cfg: &DesiredConfig,
    report: &Reporter,
) -> Result<Option<[u8; 32]>, ProvisionError> {
    if !cfg.ids.sources.contains(&RuleSource::EtOpen) {
        return Ok(None);
    }
    report("preparing ET Open network IDS rules before host bridge changes".into());
    let err = |e: &dyn std::fmt::Display| ProvisionError::Ids(format!("ET Open preflight: {e}"));
    let url = reqwest::Url::parse(ET_OPEN).map_err(|e| err(&e))?;
    let checksum = reqwest::Url::parse(&format!("{ET_OPEN}.md5")).map_err(|e| err(&e))?;
    let md5 = fetch.get_bytes(&checksum, 512).await.map_err(|e| err(&e))?;
    let expected = std::str::from_utf8(&md5)
        .ok()
        .and_then(|s| s.split_ascii_whitespace().next())
        .filter(|s| s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit()))
        .ok_or_else(|| err(&"invalid published checksum"))?;
    let data = fetch.get_bytes(&url, 32 << 20).await.map_err(|e| err(&e))?;
    // The embedded helper reads a bounded archive from stdin and writes
    // a new tar to stdout. It never extracts upstream paths to disk.
    let mut child = tokio::process::Command::new("/usr/bin/python3")
        .args(["-I", "-B", "-c", include_str!("prepare_ids.py"), expected])
        .args(source_files(RuleSource::EtOpen))
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| err(&e))?;
    let mut input = child
        .stdin
        .take()
        .ok_or_else(|| err(&"missing archive pipe"))?;
    let out = tokio::time::timeout(Duration::from_secs(90), async move {
        input.write_all(&data).await?;
        drop(input);
        child.wait_with_output().await
    })
    .await
    .map_err(|_| err(&"archive validation timed out"))?
    .map_err(|e| err(&e))?;
    if !out.status.success() || out.stdout.is_empty() {
        let detail = String::from_utf8_lossy(&out.stderr);
        return Err(err(&detail
            .lines()
            .last()
            .unwrap_or("invalid rule archive")));
    }
    let cache = root.join(PKGCACHE_DIR);
    let digest = tokio::task::spawn_blocking(move || {
        let digest: [u8; 32] = Sha256::digest(&out.stdout).into();
        std::fs::create_dir_all(&cache).map_err(|e| e.to_string())?;
        vop_storage::atomic::atomic_write(&cache.join("security.tar"), &out.stdout)
            .map_err(|e| e.to_string())?;
        Ok::<_, String>(digest)
    })
    .await
    .map_err(|e| err(&e))?
    .map_err(ProvisionError::Ids)?;
    report(format!(
        "ET Open network rules prepared (SHA-256 {})",
        hex::encode(digest)
    ));
    Ok(Some(digest))
}

/// Runs for first boot and resume, while the guest-only package server is
/// still available. Send the digest independently over the serial console.
/// Never fall back to factory credentials or reinitialise a provisioned VM.
pub(super) async fn install(
    io: &dyn ProvisionIo,
    req: &BootstrapRequest,
    repo: Option<&RepoServer>,
    digest: [u8; 32],
    report: &Reporter,
) -> Result<(), ProvisionError> {
    let Some(SocketAddr::V4(addr)) = repo.map(|r| r.local_addr) else {
        return Err(ProvisionError::Ids(
            "the management repository is unavailable".into(),
        ));
    };
    let mut cfg = BootstrapConfig::new(caps_of(&req.image.version)?.freebsd_major);
    cfg.stage_timeout = req.stage_timeout;
    cfg.password = io
        .secret(&req.runtime_root, secret_ids::ROOT_PASSWORD)
        .await
        .map_err(ProvisionError::Store)?
        .ok_or_else(|| {
            ProvisionError::Ids("the stored guest console credential is missing".into())
        })?;
    report("installing ET Open rules over the guest management link".into());
    let console = io.open_console().await.map_err(ProvisionError::Ids)?;
    let mut session =
        Automaton::new(console, cfg).map_err(|e| ProvisionError::Ids(e.to_string()))?;
    session
        .install_security_content(addr, digest)
        .await
        .map_err(|e| ProvisionError::Ids(e.to_string()))?;
    report("guest verified and staged ET Open rules for the IDS reload".into());
    Ok(())
}
