//! Requirements: PRE-004, PRE-005, REQ-005, REL-003, QUAL-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ef94ef-b590-4636-837b-cd55bab2970a
//!
//! FG-03 independent package inventory. The controller's `GET /versions`
//! is the controller's own report about itself; QUAL-003 requires an
//! independent observation. An appliance lab action (for example
//! `pkg query '%n %v' opnsense os-squid squid suricata clamav c-icap` run in
//! the guest over its console or SSH) prints one `<name> <version>` line per
//! installed package. The harness compares every line with the version the
//! controller reports for the same component and fails on any mismatch or
//! on a required component that either side does not report.

use crate::api_checks::StepRun;
use crate::remote::{CommandRunner, Prepared, classify, render_log};
use crate::results::StepOutcome;
use crate::uds::ApiTransport;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::time::Duration;
use vop_contracts::api::{API_PREFIX, VersionsReport, paths};

/// Components the security-compatible combination consists of; each must
/// be observed in the guest and reported by the controller.
pub const REQUIRED_COMPONENTS: &[&str] = &["opnsense", "os-squid", "suricata", "clamav", "c-icap"];

/// Canonical component name: lowercase, without a `guest:` prefix, `_` as
/// `-` (so `c_icap`, `guest:c-icap` and `c-icap` compare equal).
pub fn normalize(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    lower
        .strip_prefix("guest:")
        .unwrap_or(&lower)
        .replace('_', "-")
}

/// Parses the action's stdout (`<name> <version>` per line; blank lines
/// and `#` comments ignored).
pub fn parse_inventory(stdout: &str) -> Result<BTreeMap<String, String>, String> {
    let mut out = BTreeMap::new();
    for (i, line) in stdout.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let words: Vec<&str> = line.split_whitespace().collect();
        let [name, version] = words.as_slice() else {
            return Err(format!(
                "line {} is not `<name> <version>`: {line:?}",
                i + 1
            ));
        };
        let key = normalize(name);
        if let Some(prev) = out.insert(key.clone(), (*version).to_owned())
            && prev != *version
        {
            return Err(format!(
                "package {key} is listed with two versions ({prev}, {version})"
            ));
        }
    }
    if out.is_empty() {
        return Err("the inventory action printed no packages".into());
    }
    Ok(out)
}

/// Every difference between the guest inventory and the controller report
/// (empty when they agree).
pub fn compare(observed: &BTreeMap<String, String>, report: &VersionsReport) -> Vec<String> {
    let controller: BTreeMap<String, Option<&str>> = report
        .inventory
        .iter()
        .map(|e| (normalize(&e.component), e.installed.as_deref()))
        .collect();
    let mut problems = Vec::new();
    for required in REQUIRED_COMPONENTS {
        if !observed.contains_key(*required) {
            problems.push(format!(
                "{required} is not installed in the guest (not in the independent inventory)"
            ));
        }
        if !controller.contains_key(*required) {
            problems.push(format!("the controller does not report {required}"));
        }
    }
    for (name, version) in observed {
        match controller.get(name) {
            Some(Some(reported)) if reported == version => {}
            Some(Some(reported)) => problems.push(format!(
                "{name}: guest has {version}, controller reports {reported}"
            )),
            Some(None) => problems.push(format!(
                "{name}: guest has {version}, controller reports it as not installed"
            )),
            None => {}
        }
    }
    problems
}

/// Runs the inventory action and compares it with `GET /versions`.
pub async fn run(
    api: &dyn ApiTransport,
    runner: &dyn CommandRunner,
    prepared: &Prepared,
) -> StepRun {
    let timeout = Duration::from_secs(prepared.action.timeout_secs);
    let mut raw = json!({
        "action": prepared.action.id,
        "endpoint": prepared.target.endpoint,
        "argv": prepared.argv,
    });
    let out = match runner.run(&prepared.argv, timeout).await {
        Ok(o) => o,
        Err(e) => {
            let msg = format!("cannot execute `{}`: {e}", prepared.action.id);
            return StepRun {
                outcome: StepOutcome::blocked(msg.clone()),
                observed: msg,
                raw,
                log: None,
            };
        }
    };
    let log = Some(render_log(&prepared.argv, &out));
    raw["status"] = json!(out.status);
    raw["stdout"] = json!(String::from_utf8_lossy(&out.stdout));
    let outcome = classify(&out, prepared.target.ssh.is_some());
    if outcome != StepOutcome::Pass {
        let observed = match &outcome {
            StepOutcome::Fail { reason } | StepOutcome::Blocked { reason } => reason.clone(),
            _ => String::new(),
        };
        return StepRun {
            outcome,
            observed,
            raw,
            log,
        };
    }
    let blocked = |msg: String, raw: Value, log: Option<Vec<u8>>| StepRun {
        outcome: StepOutcome::blocked(msg.clone()),
        observed: msg,
        raw,
        log,
    };
    let observed = match parse_inventory(&String::from_utf8_lossy(&out.stdout)) {
        Ok(o) => o,
        Err(e) => return blocked(format!("unusable inventory output: {e}"), raw, log),
    };
    raw["guest_inventory"] = json!(observed);
    let full = format!("{API_PREFIX}{}", paths::VERSIONS);
    let resp = match api.request("GET", &full, None).await {
        Ok(r) => r,
        Err(e) => return blocked(format!("controller API unavailable: {e}"), raw, log),
    };
    raw["versions"] = json!({
        "status": resp.status,
        "body": serde_json::from_slice::<Value>(&resp.body).unwrap_or(Value::Null),
    });
    let report = match resp.is_success() {
        true => serde_json::from_slice::<VersionsReport>(&resp.body)
            .map_err(|e| format!("GET {full}: response does not match the contract: {e}")),
        false => Err(format!("GET {full} returned HTTP {}", resp.status)),
    };
    let report = match report {
        Ok(r) => r,
        Err(e) => {
            return StepRun {
                outcome: StepOutcome::fail(e.clone()),
                observed: e,
                raw,
                log,
            };
        }
    };
    let problems = compare(&observed, &report);
    raw["mismatches"] = json!(problems);
    if problems.is_empty() {
        StepRun {
            outcome: StepOutcome::Pass,
            observed: format!(
                "{} guest packages observed independently; versions agree with GET /versions",
                observed.len()
            ),
            raw,
            log,
        }
    } else {
        let msg = format!(
            "guest inventory differs from the controller: {}",
            problems.join("; ")
        );
        StepRun {
            outcome: StepOutcome::fail(msg.clone()),
            observed: msg,
            raw,
            log,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalizes() {
        let inv = parse_inventory("# pkg query\nOPNsense 26.7\n\nguest:c_icap 0.6.2\n").unwrap();
        assert_eq!(inv["opnsense"], "26.7");
        assert_eq!(inv["c-icap"], "0.6.2");
        assert!(parse_inventory("squid").unwrap_err().contains("line 1"));
        assert!(
            parse_inventory("squid 1\nsquid 2\n")
                .unwrap_err()
                .contains("two versions")
        );
        assert!(parse_inventory("squid 1\nsquid 1\n").is_ok());
        assert!(
            parse_inventory("\n# none\n")
                .unwrap_err()
                .contains("no packages")
        );
        assert_eq!(normalize(" Guest:C_ICAP "), "c-icap");
    }
}
