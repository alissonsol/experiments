//! Requirements: NET-001, NET-003, NET-005, NET-007, NET-008, FAIL-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42436d74-7642-499b-993f-33da5df8b2dc
//!
//! Golden tests: every renderer's output for the dual-stack, PPPoE and
//! static-WAN fixtures is compared byte-for-byte with the checked-in files
//! under `src/testdata/golden/`. Set `VOP_UPDATE_GOLDEN=1` to rewrite them
//! (then review the diff). Semantic assertions live next to each renderer.

use crate::fallback_render::{FallbackContext, render_fallback_profile};
use crate::firewall::{InterfaceMap, base_policy};
use crate::host_topology::HostTopology;
use crate::model::HostNics;
use crate::nft::{boot_guard_off, boot_guard_on, bridge_table, route_guard, route_guard_off};
use crate::test_fixtures::{
    NOW, dual_stack, guest_lan_mac, guest_wan_mac, leases, pppoe, static_wan,
};
use vop_contracts::privileged::validate_ruleset;
use vop_domain::config::DesiredConfig;

fn check(name: &str, expected: &str, actual: &str) {
    if std::env::var_os("VOP_UPDATE_GOLDEN").is_some() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("src/testdata/golden")
            .join(name);
        std::fs::write(&path, actual).expect("write golden");
        return;
    }
    assert!(
        expected == actual,
        "golden mismatch for {name}; rerun with VOP_UPDATE_GOLDEN=1 and review.\n--- actual ---\n{actual}"
    );
}

macro_rules! golden {
    ($name:literal, $actual:expr) => {
        check(
            $name,
            include_str!(concat!("testdata/golden/", $name)),
            &$actual,
        )
    };
}

fn ctx() -> FallbackContext {
    FallbackContext {
        nics: HostNics::new("enp1s0", "enp2s0").expect("nics"),
        guest_wan_mac: guest_wan_mac(),
        guest_lan_mac: guest_lan_mac(),
        probe_port: Some("vop-probe".into()),
        now: NOW,
    }
}

/// Concatenates files as `==> rel_path <==` sections (like `head`).
fn bundle(files: &[crate::files::RenderedFile]) -> String {
    let mut out = String::new();
    for f in files {
        out.push_str(&format!("==> {} <==\n", f.rel_path));
        out.push_str(&f.content);
        out.push('\n');
    }
    out
}

fn profile_text(cfg: &DesiredConfig) -> String {
    let p = render_fallback_profile(cfg, &leases(), &ctx()).expect("profile");
    p.verify_checksums().expect("checksums");
    let mut steps = serde_json::json!({
        "activation": p.activation,
        "deactivation": p.deactivation,
        "absent_protections": p.absent_protections,
        "limitations": p.limitations,
        "checksums": p.checksums,
    });
    // Rulesets are in the bundle; keep the step JSON short.
    strip_rulesets(&mut steps);
    let files: Vec<_> = p
        .files
        .iter()
        .filter(|f| !f.rel_path.starts_with("restore/"))
        .cloned()
        .collect();
    format!(
        "{}==> steps.json <==\n{}\n",
        bundle(&files),
        serde_json::to_string_pretty(&steps).expect("json")
    )
}

fn strip_rulesets(v: &mut serde_json::Value) {
    match v {
        serde_json::Value::Object(m) => {
            if m.contains_key("ruleset") {
                m.insert(
                    "ruleset".into(),
                    serde_json::Value::String("<see nft/*.nft>".into()),
                );
            }
            m.values_mut().for_each(strip_rulesets);
        }
        serde_json::Value::Array(a) => a.iter_mut().for_each(strip_rulesets),
        _ => {}
    }
}

#[test]
fn golden_host_topology() {
    let cfg = dual_stack();
    let nics = HostNics::from_config(&cfg).expect("nics");
    let files = HostTopology::from_config(&cfg, &nics)
        .expect("t")
        .render()
        .expect("render");
    golden!("host_topology_dual_stack.txt", bundle(&files.all()));
}

#[test]
fn golden_bridge_and_boot_guard() {
    let nics = HostNics::new("enp1s0", "enp2s0").expect("nics");
    let b = bridge_table(&nics, Some("vop-probe")).expect("bridge");
    let on = boot_guard_on(&nics).expect("on");
    let off = boot_guard_off().expect("off");
    for t in [&b, &on, &off] {
        validate_ruleset(&t.name, &t.ruleset).expect("privileged grammar");
    }
    golden!("nft_bridge.nft", b.ruleset);
    golden!("nft_boot_guard_on.nft", on.ruleset);
    golden!("nft_boot_guard_off.nft", off.ruleset);
}

#[test]
fn golden_route_guard() {
    let on = route_guard().expect("route guard");
    let off = route_guard_off().expect("off");
    for t in [&on, &off] {
        validate_ruleset(&t.name, &t.ruleset).expect("privileged grammar");
    }
    golden!("nft_route_guard.nft", on.ruleset);
    golden!("nft_route_guard_off.nft", off.ruleset);
}

#[test]
fn golden_fallback_profiles() {
    golden!("fallback_dual_stack.txt", profile_text(&dual_stack()));
    golden!("fallback_pppoe.txt", profile_text(&pppoe()));
    golden!("fallback_static.txt", profile_text(&static_wan()));
}

#[test]
fn golden_base_policy() {
    for (name, cfg) in [
        ("dual", dual_stack()),
        ("pppoe", pppoe()),
        ("static", static_wan()),
    ] {
        let set = base_policy(&cfg, &InterfaceMap::standard(&cfg)).expect(name);
        set.validate().expect("contract");
        let text = serde_json::to_string_pretty(&set).expect("json") + "\n";
        match name {
            "dual" => golden!("pf_base_dual_stack.json", text),
            "pppoe" => golden!("pf_base_pppoe.json", text),
            _ => golden!("pf_base_static.json", text),
        }
    }
}

/// Loads every rendered ruleset with the real `nft -c` inside a fresh
/// unprivileged user and network namespace (`unshare -rn`), which touches
/// nothing on the host. Skipped when `unshare` or `nft` is unavailable
/// (e.g. in a build sandbox).
#[test]
fn nft_syntax_check_in_private_namespace() {
    use std::process::Command;
    let usable = Command::new("unshare")
        .args(["-rn", "nft", "--version"])
        .output()
        .is_ok_and(|o| o.status.success());
    if !usable {
        eprintln!("skipped: unshare -rn nft is not available");
        return;
    }
    let nics = HostNics::new("enp1s0", "enp2s0").expect("nics");
    let mut tables = vec![
        bridge_table(&nics, Some("vop-probe")).expect("bridge"),
        boot_guard_on(&nics).expect("on"),
        boot_guard_off().expect("off"),
        route_guard().expect("route guard"),
        route_guard_off().expect("route guard off"),
    ];
    for cfg in [dual_stack(), pppoe(), static_wan()] {
        let p = render_fallback_profile(&cfg, &leases(), &ctx()).expect("profile");
        for s in &p.activation {
            if let crate::fallback_render::ActivationStep::LoadNft { tables: t } = s {
                tables.extend(t.iter().cloned());
            }
        }
    }
    let dir = tempfile::tempdir().expect("tmp");
    for (i, t) in tables.iter().enumerate() {
        let path = dir.path().join(format!("{i}.nft"));
        std::fs::write(&path, &t.ruleset).expect("write");
        let out = Command::new("unshare")
            .args(["-rn", "nft", "-c", "-f"])
            .arg(&path)
            .output()
            .expect("run nft");
        assert!(
            out.status.success(),
            "{}: {}\n{}",
            t.name,
            String::from_utf8_lossy(&out.stderr),
            t.ruleset
        );
    }
}

/// Every rendered file that systemd-networkd reads: the normal topology
/// and the fallback variants of all three fixtures.
fn all_networkd_files() -> Vec<crate::files::RenderedFile> {
    let cfg = dual_stack();
    let nics = HostNics::from_config(&cfg).expect("nics");
    let mut files = HostTopology::from_config(&cfg, &nics)
        .expect("t")
        .render()
        .expect("render")
        .networkd;
    for cfg in [dual_stack(), pppoe(), static_wan()] {
        let p = render_fallback_profile(&cfg, &leases(), &ctx()).expect("profile");
        files.extend(
            p.files
                .into_iter()
                .filter(|f| f.rel_path.starts_with("networkd/")),
        );
    }
    files
}

/// Checks every `[Section] Key=` directive of the rendered networkd files
/// against the directive table compiled into the installed
/// `systemd-networkd` (its gperf tables embed `Section.Key` strings), so a
/// misspelled or unsupported directive fails here instead of being
/// ignored with a warning on the appliance. Skipped when the binary is
/// absent.
#[test]
fn networkd_directives_known_to_installed_networkd() {
    let Ok(bin) = std::fs::read("/usr/lib/systemd/systemd-networkd") else {
        eprintln!("skipped: /usr/lib/systemd/systemd-networkd is not installed");
        return;
    };
    let known = |needle: &str| bin.windows(needle.len()).any(|w| w == needle.as_bytes());
    assert!(
        !known("Bogus.NotADirective"),
        "sanity: the lookup must be able to fail"
    );
    let mut checked = std::collections::BTreeSet::new();
    for f in all_networkd_files() {
        let unit = crate::networkd::UnitFile::parse(&f.content).expect("parse");
        assert!(!unit.sections.is_empty(), "{}", f.rel_path);
        for s in &unit.sections {
            for (k, _) in &s.entries {
                let d = format!("{}.{k}", s.name);
                if checked.insert(d.clone()) {
                    assert!(
                        known(&d),
                        "{}: directive {d} unknown to the installed systemd-networkd",
                        f.rel_path
                    );
                }
            }
        }
    }
    assert!(
        checked.contains("DHCPv6.IAID") && checked.contains("BridgeVLAN.PVID"),
        "{checked:?}"
    );
}

/// Runs the installed `dnsmasq --test` (syntax check only; no daemon, no
/// sockets) on the rendered fallback configuration of every fixture.
/// Skipped when dnsmasq is not installed.
#[test]
fn dnsmasq_syntax_check() {
    use std::process::Command;
    if Command::new("dnsmasq").arg("--version").output().is_err() {
        eprintln!("skipped: dnsmasq is not installed");
        return;
    }
    let dir = tempfile::tempdir().expect("tmp");
    let bad = dir.path().join("bad.conf");
    std::fs::write(&bad, "not-a-dnsmasq-option=1\n").expect("write");
    let out = Command::new("dnsmasq")
        .arg("--test")
        .arg(format!("--conf-file={}", bad.display()))
        .output()
        .expect("run");
    assert!(
        !out.status.success(),
        "sanity: dnsmasq --test must reject unknown options"
    );
    for (name, cfg) in [
        ("dual", dual_stack()),
        ("pppoe", pppoe()),
        ("static", static_wan()),
    ] {
        let files = crate::dnsmasq::render_dnsmasq(&cfg, &leases(), NOW).expect(name);
        let path = dir.path().join(format!("{name}.conf"));
        std::fs::write(&path, &files.conf.content).expect("write");
        let out = Command::new("dnsmasq")
            .arg("--test")
            .arg(format!("--conf-file={}", path.display()))
            .output()
            .expect("run");
        assert!(
            out.status.success(),
            "{name}: {}{}\n{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr),
            files.conf.content
        );
    }
}

/// Directory with the profiles `vopnsense-privileged`'s end-to-end test
/// (`tests/network_profiles.rs`) activates through its fake executor.
fn privileged_fixture_dir() -> std::path::PathBuf {
    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../privileged/src/testdata/network-profiles")
}

/// Every regular file below `dir` as `(relative path, content)`, sorted.
fn tree(dir: &std::path::Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in std::fs::read_dir(&d).expect("read_dir").flatten() {
            let p = e.path();
            if p.is_dir() {
                stack.push(p);
            } else {
                let rel = p
                    .strip_prefix(dir)
                    .expect("rel")
                    .to_string_lossy()
                    .into_owned();
                out.push((rel, std::fs::read_to_string(&p).expect("read")));
            }
        }
    }
    out.sort();
    out
}

/// Cross-crate contract: the profile directory the store writes for each
/// fixture is exactly what the privileged helper's end-to-end test
/// activates. The helper-consumed files are pinned in the helper's
/// testdata; set `VOP_UPDATE_GOLDEN=1` to rewrite them after a deliberate
/// change (then run `cargo test -p vopnsense-privileged`).
#[test]
fn helper_profile_directories_match_privileged_fixtures() {
    use crate::sys::{FsProfileStore, ProfileStore, profile_store::BUNDLE_JSON};
    let update = std::env::var_os("VOP_UPDATE_GOLDEN").is_some();
    for (name, cfg) in [
        ("dual_stack", dual_stack()),
        ("pppoe", pppoe()),
        ("static", static_wan()),
    ] {
        let p = render_fallback_profile(&cfg, &leases(), &ctx()).expect(name);
        let root = tempfile::tempdir().expect("tmp");
        let at = FsProfileStore::new(root.path()).save(&p).expect("save");
        std::fs::remove_file(at.join(BUNDLE_JSON)).expect("bundle");
        std::fs::remove_file(at.join("SHA256SUMS")).expect("sums");
        let actual = tree(&at);
        let fixture = privileged_fixture_dir().join(name);
        if update {
            let _ = std::fs::remove_dir_all(&fixture);
            for (rel, content) in &actual {
                let path = fixture.join(rel);
                std::fs::create_dir_all(path.parent().expect("parent")).expect("mkdir");
                std::fs::write(&path, content).expect("write");
            }
            continue;
        }
        let expected = tree(&fixture);
        let names = |v: &[(String, String)]| v.iter().map(|(n, _)| n.clone()).collect::<Vec<_>>();
        assert_eq!(
            names(&actual),
            names(&expected),
            "{name}: file list; rerun with VOP_UPDATE_GOLDEN=1"
        );
        for ((rel, a), (_, e)) in actual.iter().zip(&expected) {
            assert!(
                a == e,
                "{name}/{rel} differs from the privileged fixture; rerun with VOP_UPDATE_GOLDEN=1\n{a}"
            );
        }
    }
}
