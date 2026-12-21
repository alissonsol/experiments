//! Requirements: CACHE-005, CACHE-008, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429de232-ab2c-4fb6-9f31-fdba4e564d3b
//!
//! Check the running Squid store separately from proxy availability.
//! A cache hit depends on an enrolled client and an eligible response.
//! Testing storage must not make guestd an enrolled client, change access
//! rules or insert synthetic objects into the shared cache.

use crate::config::GuestdConfig;
use crate::sys::{Cmd, CommandRunner};
use anyhow::{Context, Result, ensure};
use std::io::Read;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use vop_cache::squid_cache_conf::{GUESTD_PATH, validate_cache_dir_path};
use vop_contracts::guest::{GuestFileTarget, GuestServiceName, ServiceHealth};

pub(crate) const INTERVAL: Duration = Duration::from_secs(10);
const MAX_AGE: Duration = Duration::from_secs(25);
const TIMEOUT: Duration = Duration::from_secs(3);

#[derive(Default)]
pub(crate) struct CacheHealth {
    last: Mutex<Option<(Instant, ServiceHealth)>>,
}

impl CacheHealth {
    pub(crate) async fn refresh(&self, cfg: &GuestdConfig, runner: &dyn CommandRunner) {
        let check = probe(cfg, runner).await;
        let state = ServiceHealth {
            name: GuestServiceName::SquidCache,
            running: check.is_ok(),
            detail: check.unwrap_or_else(|e| format!("Squid cache: {e}")),
        };
        *self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some((Instant::now(), state));
    }

    pub(crate) fn report(&self, squid: bool) -> ServiceHealth {
        let mut last = self
            .last
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let reason = match last.as_ref() {
            _ if !squid => {
                *last = None;
                "Squid unavailable"
            }
            Some((time, state)) if time.elapsed() <= MAX_AGE => return state.clone(),
            Some(_) => "cache storage check expired",
            None => "awaiting cache storage check",
        };
        ServiceHealth {
            name: GuestServiceName::SquidCache,
            running: false,
            detail: reason.into(),
        }
    }
}

fn configured_store(include: &str) -> Result<(&str, u64)> {
    let mut store = None;
    let mut enabled = false;
    let mut admission = false;
    for line in include.lines().map(str::trim) {
        match line {
            "cache deny all" | "store_miss deny all" | "send_hit deny all" => {
                anyhow::bail!("disk caching disabled")
            }
            "cache allow all" => enabled = true,
            "store_miss deny !vop_admission" => admission = true,
            _ => {}
        }
        let mut fields = line.split_ascii_whitespace();
        if fields.next() == Some("cache_dir") {
            ensure!(
                store.is_none() && fields.next() == Some("aufs"),
                "unexpected cache store"
            );
            let path = fields.next().context("missing cache directory")?;
            validate_cache_dir_path(path)?;
            let size = fields
                .next()
                .and_then(|v| v.parse::<u32>().ok())
                .filter(|v| *v > 0)
                .context("invalid cache capacity")?;
            store = Some((path, u64::from(size)));
        }
    }
    ensure!(enabled && admission, "missing cache admission policy");
    store.context("no cache store configured")
}

// mgr:storedir exposes the active AUFS directory, maximum in KiB and
// read-only state without enumerating URLs or downloading cached data.
fn check_manager(text: &str, path: &str, size_mib: u64) -> Result<()> {
    let mut lines = text.lines().map(str::trim);
    let status = lines.next().and_then(|l| l.split_whitespace().nth(1));
    ensure!(
        status == Some("200"),
        "Squid cache manager did not return HTTP 200"
    );
    let mut stores = lines.clone().filter(|l| l.starts_with("Store Directory #"));
    ensure!(
        stores
            .next()
            .and_then(|l| l.split_whitespace().next_back())
            .is_some_and(|dir| dir.trim_end_matches('/') == path)
            && stores.next().is_none(),
        "running cache directory differs from the configuration"
    );
    let kib = lines.clone().find_map(|l| {
        l.strip_prefix("Maximum Size:")?
            .trim()
            .strip_suffix(" KB")?
            .parse::<u64>()
            .ok()
    });
    ensure!(
        kib == Some(size_mib * 1024),
        "running cache capacity differs from the configuration"
    );
    let flags = lines
        .find_map(|l| l.strip_prefix("Flags:"))
        .context("missing cache store status")?;
    ensure!(!flags.contains("READ-ONLY"), "Squid cache is read-only");
    Ok(())
}

async fn probe(cfg: &GuestdConfig, runner: &dyn CommandRunner) -> Result<String> {
    let conf = cfg.paths.guest_file(GuestFileTarget::SquidCacheInclude);
    let mut include = String::new();
    let len = std::fs::File::open(conf)
        .context("cache include unavailable")?
        .take(65537)
        .read_to_string(&mut include)?;
    ensure!(len <= 65536, "cache include too large");
    let (path, size) = configured_store(&include)?;
    let host = match cfg.squid.host.as_str() {
        "127.0.0.1" | "localhost" => "127.0.0.1",
        "::1" | "[::1]" => "[::1]",
        _ => anyhow::bail!("cache manager must use loopback"),
    };
    let url = format!(
        "http://{host}:{}/squid-internal-mgr/storedir",
        cfg.squid.port
    );
    let cmd = Cmd::new(
        &cfg.bins.curl,
        &[
            "-q",
            "-sS",
            "-i",
            "--noproxy",
            "*",
            "--max-time",
            "2",
            "--max-filesize",
            "65536",
            &url,
        ],
    )?
    .with_timeout(TIMEOUT);
    let out = runner.run(&cmd).await?;
    ensure!(out.success(), "Squid cache manager unavailable");
    check_manager(&out.stdout, path, size)?;
    let cmd = Cmd::new(GUESTD_PATH, &["cache-store-probe", path, &size.to_string()])?
        .with_timeout(TIMEOUT);
    let child = runner.run(&cmd).await?;
    ensure!(child.success(), "{}", child.detail());
    Ok(format!(
        "Squid cache {size} MiB, admission and disk read/write verified ({})",
        child.detail()
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::CmdOutput;
    use crate::sys::fake::FakeRunner;
    use vop_cache::squid_cache_conf::{CacheConfInput, DEFAULT_CACHE_DIR, render};

    const STATS: &str = "HTTP/1.1 200 OK\r\n\r\nStore Directory #0 (aufs): /var/squid/cache/g0\nMaximum Size: 10485760 KB\nCurrent Size: 0.00 KB\nFlags: SELECTED\n";

    #[test]
    fn active_store_must_be_the_expected_writable_generation_and_size() {
        check_manager(STATS, DEFAULT_CACHE_DIR, 10240).expect("exact match");
        for bad in [
            STATS.replace("200", "403"),
            STATS.replace("/g0", "/g1"),
            STATS.replace("SELECTED", "READ-ONLY"),
            STATS.replace("Flags:", ""),
            STATS.replace("10485760", "10485761"),
            format!("{STATS}Store Directory #1: /other"),
        ] {
            assert!(check_manager(&bad, DEFAULT_CACHE_DIR, 10240).is_err());
        }
    }

    #[test]
    fn only_the_generated_enabled_cache_is_probed() {
        let input = CacheConfInput::normal(10240);
        let include = render(&input).expect("render").content;
        assert_eq!(
            configured_store(&include).expect("store"),
            (DEFAULT_CACHE_DIR, 10240)
        );
        for bad in [
            include.replace("g0", ".."),
            include.replace("10240", "0"),
            include.replace("!vop_admission", "other"),
            include.repeat(2),
            render(&CacheConfInput {
                enabled: false,
                ..input
            })
            .expect("disabled")
            .content,
        ] {
            assert!(configured_store(&bad).is_err());
        }
    }

    #[tokio::test]
    async fn independent_probe_is_bounded_and_never_reused_when_stale_or_squid_is_down() {
        let tmp = tempfile::tempdir().expect("temp");
        let cfg = crate::app::tests::test_config(tmp.path());
        let conf = cfg.paths.guest_file(GuestFileTarget::SquidCacheInclude);
        std::fs::create_dir_all(conf.parent().expect("parent")).expect("mkdir");
        std::fs::write(
            &conf,
            render(&CacheConfInput::normal(10240))
                .expect("render")
                .content,
        )
        .expect("write");
        let runner = FakeRunner::new();
        let cache = CacheHealth::default();
        assert!(!cache.report(true).running);
        cache.refresh(&cfg, &runner).await;
        assert!(!cache.report(true).running);
        runner.on(&[&cfg.bins.curl], CmdOutput::ok(STATS));
        cache.refresh(&cfg, &runner).await;
        assert!(!cache.report(true).running);
        runner.on(
            &[GUESTD_PATH, "cache-store-probe", DEFAULT_CACHE_DIR, "10240"],
            CmdOutput::ok("ok"),
        );
        cache.refresh(&cfg, &runner).await;
        assert!(cache.report(true).running);
        assert!(runner.calls().iter().all(|cmd| cmd.timeout == TIMEOUT));
        let calls = runner.calls();
        assert_eq!(calls.len(), 5);
        assert!(
            calls[0]
                .display()
                .ends_with("http://127.0.0.1:3127/squid-internal-mgr/storedir")
        );
        cache.last.lock().expect("lock").as_mut().expect("sample").0 -= MAX_AGE;
        assert!(!cache.report(true).running);
        cache.refresh(&cfg, &runner).await;
        assert!(!cache.report(false).running);
        assert!(!cache.report(true).running);
    }
}
