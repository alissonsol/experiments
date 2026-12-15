//! Requirements: QUAL-001, FG-03, FG-04, FG-06, FG-08, AV-001, SEC-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42d50559-7335-4a0d-9e33-b739f9dc9f72
//!
//! `vop-live-vm verify`: checks of the activated QA guest after the
//! controller-driven activation (`activate.rs`):
//!
//! * a minimal HTTP origin on the host's QA management address serving
//!   the EICAR test file and a clean file (the guest has no Internet, so
//!   the proxy fetches from here);
//! * the guest's own LAN and loopback addresses are pushed into the
//!   `vop_enrolled4` table (test-only: the proxy serves enrolled clients
//!   only, and the QA run has no LAN client VM);
//! * the console checks of `activation-checks.txt`, one per line as
//!   `name :: expect :: command`: `expect` must occur in the output and
//!   the command must exit 0 (`-` marks an informational check). `{proxy}`
//!   and `{origin}` are replaced by the explicit proxy and origin URLs;
//! * guestd health: every service the configuration needs is running;
//!   the `c_icap` detail (guestd's AV self-check through the c-icap
//!   overlay, design 17.1) is recorded as an informational check.
//!
//! Evidence: `evidence/activation-checks.json`; exits non-zero when a
//! required check failed.

use crate::{Args, activate, console_run, evidence, guest_client, outcome};
use anyhow::{Result, anyhow, bail};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use vop_contracts::guest::{AliasUpdate, GuestHealth, GuestServiceName};

/// Port of the QA origin on the host management address.
pub const ORIGIN_PORT: u16 = 47481;
/// Body of the clean test file.
pub const CLEAN_BODY: &str = "vOPNsense QA clean test file\n";

/// Part of guestd's `c_icap` health detail once its AV self-check passed
/// (`cicap_overlay::judge_selfcheck`: "c-icap blocked the EICAR test file
/// with the vOPNsense block page ..."). The leading "with" matters: the
/// failure wording ("..., but not with the vOPNsense block page") must not
/// match, so the match also requires `running`.
pub const CICAP_SELFCHECK_DETAIL: &str =
    "blocked the EICAR test file with the vOPNsense block page";

/// Informational check of guestd's `c_icap` health detail: whether guestd
/// reports c-icap as verified by its self-check with the vOPNsense block
/// page (the composed overlay in effect).
pub fn cicap_health_detail(h: &GuestHealth) -> serde_json::Value {
    match h
        .services
        .iter()
        .find(|s| s.name == GuestServiceName::CIcap)
    {
        Some(s) => serde_json::json!({
            "reported": true,
            "running": s.running,
            "detail": s.detail,
            "expect": CICAP_SELFCHECK_DETAIL,
            "block_page_self_check": s.running && s.detail.contains(CICAP_SELFCHECK_DETAIL),
        }),
        None => serde_json::json!({
            "reported": false,
            "expect": CICAP_SELFCHECK_DETAIL,
            "block_page_self_check": false,
        }),
    }
}

/// One console check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Check {
    pub name: String,
    /// Required substring of the output (`None`: informational).
    pub expect: Option<String>,
    pub command: String,
}

/// Parses `name :: expect :: command` lines (`#` comments, blank lines
/// skipped).
pub fn parse_checks(text: &str, vars: &[(&str, String)]) -> Result<Vec<Check>> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.splitn(3, " :: ");
        let (Some(name), Some(expect), Some(command)) = (parts.next(), parts.next(), parts.next())
        else {
            bail!("line {}: expected `name :: expect :: command`", i + 1);
        };
        let mut command = command.trim().to_owned();
        for (k, v) in vars {
            command = command.replace(&format!("{{{k}}}"), v);
        }
        if command.len() > vop_opnsense::bootstrap::MAX_DIAGNOSTIC_COMMAND {
            bail!(
                "line {}: the command has {} bytes, the console takes at most {} (split it: the session's shell keeps variables)",
                i + 1,
                command.len(),
                vop_opnsense::bootstrap::MAX_DIAGNOSTIC_COMMAND
            );
        }
        out.push(Check {
            name: name.trim().to_owned(),
            expect: match expect.trim() {
                "-" => None,
                e => Some(e.to_owned()),
            },
            command,
        });
    }
    Ok(out)
}

fn response(status: &str, ctype: &str, body: &[u8]) -> Vec<u8> {
    let mut r = format!(
        "HTTP/1.1 {status}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    )
    .into_bytes();
    r.extend_from_slice(body);
    r
}

/// Serves `/eicar.com` and `/clean.txt` until the task is dropped; every
/// request line is printed (evidence of what reached the origin).
async fn serve_origin(listener: TcpListener) {
    loop {
        let Ok((mut s, peer)) = listener.accept().await else {
            return;
        };
        tokio::spawn(async move {
            let mut buf = vec![0u8; 8192];
            let mut n = 0;
            while n < buf.len() {
                match s.read(&mut buf[n..]).await {
                    Ok(0) | Err(_) => break,
                    Ok(k) => n += k,
                }
                if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let head = String::from_utf8_lossy(&buf[..n]);
            let line = head.lines().next().unwrap_or_default().to_owned();
            println!("[origin] {peer} {line}");
            let path = line.split_whitespace().nth(1).unwrap_or("/");
            let reply = match path {
                "/eicar.com" => response(
                    "200 OK",
                    "application/octet-stream",
                    &vop_origin::eicar::eicar_bytes(),
                ),
                "/clean.txt" => response("200 OK", "text/plain", CLEAN_BODY.as_bytes()),
                _ => response("404 Not Found", "text/plain", b"not found\n"),
            };
            let _ = s.write_all(&reply).await;
            let _ = s.shutdown().await;
        });
    }
}

/// `verify`.
pub async fn verify(a: &Args) -> Result<()> {
    let state = a.path("state")?;
    let console: SocketAddr = a.get("console")?.parse()?;
    let cfg = activate::activation_config(&state.join("runtime"), false)?;
    let lan_gw = cfg
        .lan
        .untagged
        .as_ref()
        .and_then(|n| n.gw4)
        .ok_or_else(|| anyhow!("the QA configuration has no untagged LAN gateway"))?;
    let origin_addr = SocketAddr::new(IpAddr::V4(cfg.mgmt.host4), ORIGIN_PORT);
    let listener = TcpListener::bind(origin_addr).await?;
    let origin = tokio::spawn(serve_origin(listener));
    let vars = [
        ("origin", format!("http://{origin_addr}")),
        (
            "proxy",
            format!("http://{lan_gw}:{}", cfg.proxy.explicit_port),
        ),
    ];
    let checks = parse_checks(&crate::read(&a.path("commands")?)?, &vars)?;

    let client = guest_client(&state, &cfg)?;
    let enrolled = AliasUpdate {
        name: "vop_enrolled4".into(),
        entries: [IpAddr::V4(Ipv4Addr::LOCALHOST), IpAddr::V4(lan_gw)]
            .into_iter()
            .map(Into::into)
            .collect(),
        persist: false,
        kill_removed_states: false,
    };
    let mut results = serde_json::Map::new();
    let mut failures = Vec::new();
    let put = client.put_alias(&enrolled).await;
    if let Err(e) = &put {
        failures.push(format!("enroll the guest's own addresses: {e}"));
    }
    results.insert(
        "PUT /v1/aliases/vop_enrolled4 (test clients)".into(),
        outcome(put),
    );

    let commands: Vec<String> = checks.iter().map(|c| c.command.clone()).collect();
    let out = console_run(
        &state,
        console,
        &commands,
        a.secs("timeout", 300)?,
        "activation-transcript.log",
    )
    .await;
    origin.abort();
    let out = out?;
    let mut list = Vec::new();
    for (c, o) in checks.iter().zip(&out) {
        let passed = c
            .expect
            .as_ref()
            .map(|e| o.status == 0 && o.output.contains(e.as_str()));
        if passed == Some(false) {
            failures.push(format!(
                "{}: status {}, expected {:?}",
                c.name,
                o.status,
                c.expect.as_deref().unwrap_or("")
            ));
        }
        list.push(serde_json::json!({
            "name": c.name, "command": c.command, "expect": c.expect,
            "status": o.status, "passed": passed, "output": o.output,
        }));
    }
    results.insert("console".into(), serde_json::Value::Array(list));

    let trusted = out
        .iter()
        .zip(&checks)
        .find(|(_, c)| c.name == "pkg-trusted-fingerprints")
        .map(|(o, _)| o.output.clone())
        .unwrap_or_default();
    let catalogue = verify_catalogue(&state, &trusted);
    if let Err(e) = &catalogue {
        failures.push(format!("package catalogue signature: {e}"));
    }
    results.insert(
        "package catalogue signature (host)".into(),
        outcome(catalogue),
    );

    let health = client.health().await;
    if let Ok(h) = &health {
        let cicap = cicap_health_detail(h);
        println!("[driver] guestd health c_icap detail (informational): {cicap}");
        results.insert("guestd health c_icap detail (informational)".into(), cicap);
        let needed = [
            GuestServiceName::Squid,
            GuestServiceName::CIcap,
            GuestServiceName::Clamd,
            GuestServiceName::Icapd,
            GuestServiceName::SuricataNetwork,
            GuestServiceName::Unbound,
            GuestServiceName::Dhcp,
            GuestServiceName::Pf,
        ];
        let down: Vec<String> = needed
            .iter()
            .filter(|s| !h.is_running(**s))
            .map(|s| format!("{s:?}"))
            .collect();
        if !down.is_empty() {
            failures.push(format!("guestd health: not running: {}", down.join(", ")));
        }
    } else if let Err(e) = &health {
        failures.push(format!("guestd health: {e}"));
    }
    results.insert("GET /v1/health".into(), outcome(health));
    for (name, r) in [
        ("GET /v1/limits", outcome(client.limits().await)),
        (
            "GET /v1/ids/rules",
            outcome(client.ids_rules().await.map(|r| r.files.len())),
        ),
        (
            "GET /v1/cache/inventory",
            outcome(client.cache_inventory(None).await.map(|_| "ok")),
        ),
        (
            "GET /v1/content/versions",
            outcome(client.content_versions().await),
        ),
    ] {
        results.insert(name.into(), r);
    }
    results.insert("failures".into(), serde_json::json!(failures));
    evidence(
        &state,
        "activation-checks.json",
        &serde_json::Value::Object(results),
    )?;
    write_summary(&state, &checks, &out)?;
    if !failures.is_empty() {
        bail!(
            "{} activation check(s) failed:\n  {}",
            failures.len(),
            failures.join("\n  ")
        );
    }
    println!("[driver] all activation checks passed");
    Ok(())
}

/// Host-side check of the cached repository catalogue, as the guest's
/// `pkg` does it for `signature_type: fingerprints`: the SHA-256 of
/// `packagesite.yaml.pub` must be one of the image's trusted OPNsense
/// fingerprints (`trusted`: the guest's
/// `/usr/local/etc/pkg/fingerprints/OPNsense/trusted/*`, from a
/// signature-verified image), and `packagesite.yaml.sig` must be its
/// RSA-SHA256 signature over the hex SHA-256 of `packagesite.yaml`.
/// Catalogue files that run.sh extracted on the host (controller-VM mode),
/// relative to the state directory.
const STAGED_CATALOGUE: &str = "work/catalogue-extracted";

fn verify_catalogue(state: &Path, trusted: &str) -> Result<serde_json::Value> {
    use sha2::{Digest, Sha256};
    let caps = crate::caps()?;
    let archive =
        vop_opnsense::pkgcache::repo_dir(&state.join("pkgcache"), caps).join("packagesite.pkg");
    // Controller-VM mode: the QA client VM has no zstd, so run.sh extracts
    // the catalogue of the same cached archive on the host and stages it.
    let staged = state.join(STAGED_CATALOGUE);
    let dir = if staged.join("packagesite.yaml").is_file() {
        staged
    } else {
        let dir = state.join("work/catalogue");
        std::fs::create_dir_all(&dir)?;
        let status = std::process::Command::new("/usr/bin/tar")
            .arg("-xf")
            .arg(&archive)
            .arg("-C")
            .arg(&dir)
            .args([
                "packagesite.yaml",
                "packagesite.yaml.pub",
                "packagesite.yaml.sig",
            ])
            .env_clear()
            .env("PATH", "/usr/bin:/bin")
            .status()?;
        if !status.success() {
            bail!("{} could not be extracted", archive.display());
        }
        dir
    };
    let yaml = std::fs::read(dir.join("packagesite.yaml"))?;
    let public = std::fs::read_to_string(dir.join("packagesite.yaml.pub"))?;
    let sig = std::fs::read(dir.join("packagesite.yaml.sig"))?;
    let fingerprint = hex::encode(Sha256::digest(public.as_bytes()));
    let trusted_list: Vec<String> = trusted
        .lines()
        .filter_map(|l| l.trim().strip_prefix("fingerprint:"))
        .map(|f| f.trim().trim_matches('"').to_ascii_lowercase())
        .collect();
    let key = vop_opnsense::verify::PinnedKey::from_pem(&public, None)?;
    let signed: [u8; 32] = Sha256::digest(hex::encode(Sha256::digest(&yaml)).as_bytes()).into();
    let signature_ok = key.verify_digest(&signed, &sig);
    if !dir.ends_with(STAGED_CATALOGUE) {
        let _ = std::fs::remove_dir_all(&dir);
    }
    let fingerprint_trusted = trusted_list.contains(&fingerprint);
    let v = serde_json::json!({
        "archive": archive.display().to_string(),
        "public_key_sha256": fingerprint,
        "trusted_fingerprints": trusted_list,
        "fingerprint_trusted": fingerprint_trusted,
        "signature_valid": signature_ok,
    });
    if !(fingerprint_trusted && signature_ok) {
        bail!("catalogue not verified: {v}");
    }
    Ok(v)
}

fn write_summary(
    state: &Path,
    checks: &[Check],
    out: &[vop_opnsense::bootstrap::ConsoleCommandOutput],
) -> Result<()> {
    let mut s = String::new();
    for (c, o) in checks.iter().zip(out) {
        let verdict = match &c.expect {
            None => "info",
            Some(e) if o.status == 0 && o.output.contains(e.as_str()) => "PASS",
            Some(_) => "FAIL",
        };
        s.push_str(&format!(
            "== {verdict} {} (status {})\n$ {}\n{}\n",
            c.name,
            o.status,
            c.command,
            o.output.trim_end()
        ));
    }
    crate::write_public(&state.join("evidence/activation-checks.txt"), s.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checks_are_parsed_with_variables() {
        let c = parse_checks(
            "# c\n\nparse :: VOP_OK :: squid -k parse && echo VOP_OK\ninfo :: - :: fetch -o - {origin}/x\n",
            &[("origin", "http://h:1".into())],
        )
        .expect("parse");
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].expect.as_deref(), Some("VOP_OK"));
        assert_eq!(c[1].expect, None);
        assert_eq!(c[1].command, "fetch -o - http://h:1/x");
        assert!(parse_checks("bad line", &[]).is_err());
        assert!(parse_checks(&format!("long :: - :: {}", "x".repeat(400)), &[]).is_err());
    }

    /// Every activation check fits the console line with the longest
    /// possible variable values.
    #[test]
    fn the_activation_checks_fit_the_console() {
        let text = std::fs::read_to_string(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../activation-checks.txt"),
        )
        .expect("checks");
        let vars = [
            ("origin", "http://255.255.255.255:65535".to_owned()),
            ("proxy", "http://255.255.255.255:65535".to_owned()),
        ];
        let c = parse_checks(&text, &vars).expect("parse");
        assert!(c.iter().any(|c| c.name == "eicar-via-proxy-blocked"));
        for name in [
            "cicap-overlay-rc",
            "cicap-overlay-args",
            "cicap-overlay-files",
            "eicar-clamd-lines",
            "eicar-selfcheck-guard",
            "eicar-clamd-evidence",
            "eicar-cicap-evidence",
        ] {
            assert!(c.iter().any(|c| c.name == name), "{name}");
        }
        let names: Vec<&str> = c.iter().map(|c| c.name.as_str()).collect();
        let at = |n: &str| names.iter().position(|x| *x == n).expect("check");
        // the evidence lines read the variables of the preparation and
        // decide before the verdict
        assert!(at("eicar-prepare-pids") < at("eicar-fetch"));
        assert!(at("eicar-selfcheck-guard") < at("eicar-clamd-evidence"));
        assert!(at("eicar-icapd-evidence") < at("eicar-via-proxy-blocked"));
        let mut seen = std::collections::HashSet::new();
        assert!(
            c.iter().all(|c| seen.insert(c.name.clone())),
            "unique names"
        );
    }

    fn health(detail: Option<&str>) -> GuestHealth {
        health_with(detail, true)
    }

    fn health_with(detail: Option<&str>, running: bool) -> GuestHealth {
        GuestHealth {
            collected_at: vop_domain::UtcTimestamp::from_millis(0),
            services: detail
                .map(|d| vop_contracts::guest::ServiceHealth {
                    name: GuestServiceName::CIcap,
                    running,
                    detail: d.into(),
                })
                .into_iter()
                .collect(),
            pf_enabled: true,
            pf_states: 0,
            interfaces: Vec::new(),
            disks: Vec::new(),
            bundle_version: String::new(),
            freebsd_version: String::new(),
            opnsense_version: String::new(),
        }
    }

    #[test]
    fn the_cicap_health_detail_is_recorded() {
        let v = cicap_health_detail(&health(Some(
            "pid 1; c-icap blocked the EICAR test file with the vOPNsense block page (signature \"Eicar-Test-Signature\")",
        )));
        assert_eq!(v["block_page_self_check"], true);
        assert_eq!(v["running"], true);
        let v = cicap_health_detail(&health(Some("pid 1")));
        assert_eq!(v["block_page_self_check"], false);
        let v = cicap_health_detail(&health(None));
        assert_eq!(v["reported"], false);
        assert_eq!(v["block_page_self_check"], false);
    }

    #[test]
    fn the_cicap_overlay_not_in_effect_is_not_a_block_page_self_check() {
        let failure = "c-icap configuration not in effect: c-icap AV self-check failed: c-icap blocked the EICAR test file, but not with the vOPNsense block page (the composed TemplateDir is not in effect)";
        let v = cicap_health_detail(&health_with(Some(failure), false));
        assert_eq!(v["reported"], true);
        assert_eq!(v["running"], false);
        assert_eq!(v["block_page_self_check"], false);
        // The wording alone does not match either, even if running.
        let v = cicap_health_detail(&health_with(Some(failure), true));
        assert_eq!(v["block_page_self_check"], false);
        // A success wording with running=false is not a pass.
        let ok = "pid 1; c-icap blocked the EICAR test file with the vOPNsense block page (signature \"Eicar-Test-Signature\")";
        let v = cicap_health_detail(&health_with(Some(ok), false));
        assert_eq!(v["block_page_self_check"], false);
    }
}
