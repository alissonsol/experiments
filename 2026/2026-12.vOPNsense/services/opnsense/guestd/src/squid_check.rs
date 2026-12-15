//! Requirements: PRX-002, PRX-008, CACHE-002, CACHE-008, REQ-005, FAIL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 429995a9-7afb-4ef5-a20c-927556e293a5
//!
//! Effective Squid configuration check (design 11.4 step 6, 15.1, 18.2):
//! after every successful proxy (re)start or reload guestd runs `squid -k
//! parse` (fixed argv) and checks its output against the vOPNsense
//! includes on disk with `vop_proxy::squid_conf::check_effective_include`
//! and `vop_cache::squid_cache_conf::check_effective_include`. Any issue —
//! e.g. the cache manager listener colliding with os-squid's own intercept
//! listener (live OPNsense 26.7, FG-04), a foreign ICAP service, a later
//! `icap_enable off`, a foreign `cache_dir` or an overridden
//! `maximum_object_size` — fails the proxy action (the apply rolls back)
//! and is kept as a Squid configuration fault for `/v1/health`, which then
//! reports Squid as not running (fail closed).
//!
//! The check only runs once the vOPNsense proxy include exists on disk:
//! before the first `guest-files` delivery os-squid runs with its own
//! configuration only, and the inspection CA delivery restarts the proxy
//! before that.

use crate::sys::{Cmd, CommandRunner};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use vop_contracts::guest::ConfigctlAction;

/// Timeout of `squid -k parse`.
pub const PARSE_TIMEOUT: Duration = Duration::from_secs(60);
/// Longest fault detail kept (and returned in a reload result).
const MAX_DETAIL: usize = 1024;

/// True for the proxy actions after which the effective configuration
/// is checked (`proxy start|restart|reload|reconfigure`).
pub fn applies_to(a: &ConfigctlAction) -> bool {
    a.service == "proxy"
        && a.args.is_empty()
        && matches!(
            a.action.as_str(),
            "start" | "restart" | "reload" | "reconfigure"
        )
}

/// The issues of a `squid -k parse` run (combined stdout and stderr,
/// exit status) against the include texts; empty means clean.
pub fn evaluate(
    parse_output: &str,
    parse_ok: bool,
    include: &str,
    cache_include: Option<&str>,
) -> Vec<String> {
    let mut issues = Vec::new();
    if !parse_ok {
        let last = parse_output
            .lines()
            .rfind(|l| l.contains("FATAL") || l.contains("ERROR"))
            .unwrap_or("no FATAL line")
            .trim()
            .to_owned();
        issues.push(format!("squid -k parse failed: {last}"));
    }
    issues.extend(
        vop_proxy::squid_conf::check_effective_include(parse_output, include)
            .iter()
            .map(vop_proxy::squid_conf::EffectiveSquidIssue::describe),
    );
    if let Some(cache) = cache_include {
        issues.extend(
            vop_cache::squid_cache_conf::check_effective_include(parse_output, cache)
                .iter()
                .map(vop_cache::squid_cache_conf::EffectiveConfIssue::describe),
        );
    }
    issues
}

/// Runs the check and keeps the last fault.
pub struct SquidEffectiveCheck {
    runner: Arc<dyn CommandRunner>,
    squid: String,
    squid_conf: PathBuf,
    include: PathBuf,
    cache_include: PathBuf,
    fault: Mutex<Option<String>>,
}

impl std::fmt::Debug for SquidEffectiveCheck {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SquidEffectiveCheck")
            .field("include", &self.include)
            .finish_non_exhaustive()
    }
}

impl SquidEffectiveCheck {
    /// `squid` binary, main `squid.conf`, and the vOPNsense proxy and cache
    /// includes (resolved under the guest files root).
    pub fn new(
        runner: Arc<dyn CommandRunner>,
        squid: &str,
        squid_conf: &Path,
        include: &Path,
        cache_include: &Path,
    ) -> SquidEffectiveCheck {
        SquidEffectiveCheck {
            runner,
            squid: squid.to_owned(),
            squid_conf: squid_conf.to_path_buf(),
            include: include.to_path_buf(),
            cache_include: cache_include.to_path_buf(),
            fault: Mutex::new(None),
        }
    }

    /// The last recorded fault (`None` = clean or not checked yet).
    pub fn fault(&self) -> Option<String> {
        self.fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    fn set_fault(&self, fault: Option<String>) {
        *self
            .fault
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = fault;
    }

    /// Runs `squid -k parse -f <squid.conf>` and checks it. `Ok(None)`:
    /// skipped (no vOPNsense include yet); `Ok(Some(summary))`: clean;
    /// `Err(detail)`: the fault, also kept for [`Self::fault`].
    pub async fn run(&self) -> Result<Option<String>, String> {
        let Ok(include) = std::fs::read_to_string(&self.include) else {
            self.set_fault(None);
            return Ok(None);
        };
        let cache = std::fs::read_to_string(&self.cache_include).ok();
        let conf = self.squid_conf.display().to_string();
        let out = match Cmd::new(&self.squid, &["-k", "parse", "-f", conf.as_str()]) {
            Ok(cmd) => self.runner.run(&cmd.with_timeout(PARSE_TIMEOUT)).await,
            Err(e) => Err(e),
        };
        let issues = match out {
            Ok(o) => {
                let text = format!("{}\n{}", o.stdout, o.stderr);
                evaluate(&text, o.success(), &include, cache.as_deref())
            }
            Err(e) => vec![format!("squid -k parse not run: {e}")],
        };
        if issues.is_empty() {
            self.set_fault(None);
            return Ok(Some("effective squid configuration verified".into()));
        }
        let mut detail = format!("squid configuration fault: {}", issues.join("; "));
        if detail.len() > MAX_DETAIL {
            let mut cut = MAX_DETAIL;
            while !detail.is_char_boundary(cut) {
                cut -= 1;
            }
            detail.truncate(cut);
            detail.push('…');
        }
        tracing::error!(%detail, "effective squid configuration conflicts with the vOPNsense includes");
        self.set_fault(Some(detail.clone()));
        Err(detail)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::CmdOutput;
    use crate::sys::fake::FakeRunner;
    use vop_proxy::squid_conf::{SquidCapabilities, SquidIncludeParams, render_include};

    const SQUID: &str = "/usr/local/sbin/squid";
    /// os-squid 26.7 listener lines (as on the live guest).
    const OS_SQUID: &str = include_str!("../../../proxy/src/testdata/os-squid-26.7-listeners.conf");

    fn include() -> String {
        render_include(
            &SquidIncludeParams::default(),
            &SquidCapabilities::default(),
        )
        .expect("render")
    }

    fn cache_include() -> String {
        vop_cache::squid_cache_conf::render(&vop_cache::squid_cache_conf::CacheConfInput::normal(
            2048,
        ))
        .expect("render")
        .content
    }

    /// `squid -k parse` diagnostics: every directive as `Processing:`.
    fn parse_output(conf: &str) -> String {
        conf.lines()
            .filter(|l| !l.trim().is_empty() && !l.starts_with('#'))
            .map(|l| format!("2026/12/15 10:00:00| Processing: {l}\n"))
            .collect()
    }

    struct Env {
        _dir: tempfile::TempDir,
        runner: Arc<FakeRunner>,
        check: SquidEffectiveCheck,
        include: PathBuf,
    }

    fn env(with_include: bool) -> Env {
        let dir = tempfile::tempdir().expect("tmp");
        let inc = dir.path().join("50-vopnsense.conf");
        let cache = dir.path().join("vop_cache.conf");
        if with_include {
            std::fs::write(&inc, include()).expect("w");
            std::fs::write(&cache, cache_include()).expect("w");
        }
        let runner = Arc::new(FakeRunner::new());
        let check = SquidEffectiveCheck::new(
            runner.clone(),
            SQUID,
            Path::new("/usr/local/etc/squid/squid.conf"),
            &inc,
            &cache,
        );
        Env {
            _dir: dir,
            runner,
            check,
            include: inc,
        }
    }

    #[test]
    fn proxy_actions_only() {
        for (svc, act, yes) in [
            ("proxy", "restart", true),
            ("proxy", "reload", true),
            ("proxy", "start", true),
            ("proxy", "reconfigure", true),
            ("proxy", "stop", false),
            ("proxy", "status", false),
            ("cicap", "restart", false),
        ] {
            assert_eq!(
                applies_to(&ConfigctlAction::new(svc, act, &[])),
                yes,
                "{svc} {act}"
            );
        }
        assert!(!applies_to(&ConfigctlAction::new(
            "proxy",
            "restart",
            &["x"]
        )));
    }

    #[test]
    fn clean_26_7_layout() {
        let conf = format!("{OS_SQUID}{}{}", include(), cache_include());
        assert_eq!(
            evaluate(
                &parse_output(&conf),
                true,
                &include(),
                Some(&cache_include())
            ),
            Vec::<String>::new()
        );
    }

    /// os-squid renders its `cache_store_log` line after the includes
    /// (live 26.7): with `storeLog = 1` it carries the include's value and
    /// the check passes; `storeLog = 0` renders `none`, which wins.
    #[test]
    fn os_squid_store_log_line_after_the_includes() {
        let tail = |v: &str| {
            format!(
                "{OS_SQUID}{}{}cache_store_log {v}\n",
                include(),
                cache_include()
            )
        };
        let ok = tail(vop_cache::squid_cache_conf::STORE_LOG);
        assert!(evaluate(&parse_output(&ok), true, &include(), Some(&cache_include())).is_empty());
        let none = evaluate(
            &parse_output(&tail("none")),
            true,
            &include(),
            Some(&cache_include()),
        );
        assert_eq!(none.len(), 1, "{none:?}");
        assert!(none[0].contains("cache_store_log is none"), "{none:?}");
    }

    /// The live 26.7 finding: the include's manager listener on the
    /// explicit port collides with os-squid's intercept listener.
    #[test]
    fn manager_on_the_intercept_port_is_a_fault() {
        let old = include()
            .replace("http_port 127.0.0.1:3127\n", "http_port 127.0.0.1:3128\n")
            .replace("http_port 127.0.0.1:3129 intercept\n", "")
            .replace("http_port [::1]:3129 intercept\n", "");
        let conf = format!("{OS_SQUID}{old}{}", cache_include());
        let issues = evaluate(&parse_output(&conf), true, &old, Some(&cache_include()));
        assert_eq!(issues.len(), 3, "{issues:?}");
        assert!(
            issues[0].contains("http_port 127.0.0.1:3128 intercept"),
            "{issues:?}"
        );
        assert!(
            issues[2].contains("transparent HTTP listener"),
            "{issues:?}"
        );
    }

    #[test]
    fn parse_failure_and_cache_conflicts() {
        let conf = format!(
            "{OS_SQUID}{}{}maximum_object_size 4 MB\n",
            include(),
            cache_include()
        );
        let mut out = parse_output(&conf);
        out.push_str("2026/12/15 10:00:01| FATAL: Bungled squid.conf line 7: foo\n");
        let issues = evaluate(&out, false, &include(), Some(&cache_include()));
        assert!(
            issues[0].starts_with("squid -k parse failed: "),
            "{issues:?}"
        );
        assert!(issues[0].contains("Bungled"));
        assert!(
            issues[1].contains("maximum_object_size is 4 MB"),
            "{issues:?}"
        );
        let issues = evaluate("", false, &include(), None);
        assert!(issues[0].ends_with("no FATAL line"), "{issues:?}");
    }

    #[tokio::test]
    async fn run_records_and_clears_the_fault() {
        let e = env(true);
        let bad = format!("{OS_SQUID}{}icap_enable off\n", include());
        e.runner.on(
            &[SQUID, "-k", "parse"],
            CmdOutput {
                status: Some(0),
                stdout: String::new(),
                stderr: parse_output(&format!("{bad}{}", cache_include())),
            },
        );
        let err = e.check.run().await.expect_err("fault");
        assert!(err.starts_with("squid configuration fault: "), "{err}");
        assert!(err.contains("icap_enable"), "{err}");
        assert_eq!(e.check.fault(), Some(err));
        assert_eq!(
            e.runner.call_lines(),
            vec!["/usr/local/sbin/squid -k parse -f /usr/local/etc/squid/squid.conf"]
        );
        // A clean parse clears it.
        let e2 = env(true);
        e2.runner.on(
            &[SQUID, "-k", "parse"],
            CmdOutput::ok(&parse_output(&format!(
                "{OS_SQUID}{}{}",
                include(),
                cache_include()
            ))),
        );
        e2.check.set_fault(Some("old".into()));
        assert!(e2.check.run().await.expect("clean").is_some());
        assert_eq!(e2.check.fault(), None);
        // squid missing: a fault.
        let e3 = env(true);
        let err = e3.check.run().await.expect_err("no squid");
        assert!(err.contains("squid"), "{err}");
        assert!(format!("{:?}", e3.check).contains("SquidEffectiveCheck"));
        let _ = &e3.include;
    }

    #[tokio::test]
    async fn skipped_without_the_include_and_long_details_are_cut() {
        let e = env(false);
        e.check.set_fault(Some("stale".into()));
        assert_eq!(e.check.run().await, Ok(None));
        assert_eq!(e.check.fault(), None);
        assert!(e.runner.calls().is_empty());
        // Many foreign ICAP services: the detail is bounded.
        let e = env(true);
        let many: String = (0..200)
            .map(|i| format!("icap_service foreign_{i} reqmod_precache icap://127.0.0.1:1/x\n"))
            .collect();
        e.runner.on(
            &[SQUID, "-k", "parse"],
            CmdOutput::ok(&format!("{OS_SQUID}{}{}{many}", include(), cache_include())),
        );
        let err = e.check.run().await.expect_err("fault");
        assert!(err.len() <= MAX_DETAIL + '…'.len_utf8(), "{}", err.len());
        assert!(err.ends_with('…'));
        std::fs::remove_file(&e.include).expect("rm");
    }
}
