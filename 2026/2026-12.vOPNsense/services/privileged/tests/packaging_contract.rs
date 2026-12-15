//! Requirements: APP-002, FAIL-004, NET-010
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42ffaae7-992f-4443-a176-9f44e111a167
//!
//! The helper refuses to start, or to activate the fallback, unless
//! packaging provides its directories and sandbox exceptions
//! (README "Packaging requirements", `services/network/README.md`
//! "Packaging contract"). The helper's fragments
//! `packaging/host/vopnsense-privileged.{tmpfiles,sysusers}` are the
//! source of truth; this test checks that the installed
//! `packaging/systemd/vopnsense.tmpfiles` / `vopnsense.sysusers` carry
//! them and that `vopnsense-privileged.service` has the sandbox
//! exceptions. A missing packaging file fails the test (Bazel provides
//! them as test data through `//:packaging_files`).

use std::path::Path;

fn packaging(rel: &str) -> String {
    let p = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../packaging")
        .join(rel);
    std::fs::read_to_string(&p)
        .unwrap_or_else(|e| panic!("packaging/{rel} must be present ({}): {e}", p.display()))
}

fn normalized_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

#[test]
fn packaging_contract_is_met() {
    let tmpfiles = packaging("systemd/vopnsense.tmpfiles");
    let unit = packaging("systemd/vopnsense-privileged.service");
    let lines = normalized_lines(&tmpfiles);
    let required = [
        "d /var/lib/vopnsense 0755 root vopnsense -",
        "d /var/lib/vopnsense/privileged 0700 root root -",
        "d /var/lib/vopnsense/staged-releases 0750 vopnsense vopnsense -",
        "d /etc/nftables.d 0755 root root -",
    ];
    for r in required {
        assert!(
            lines.iter().any(|l| l == r),
            "vopnsense.tmpfiles lacks {r:?}"
        );
    }
    // the helper's fragment lists exactly these and is carried verbatim
    let frag = normalized_lines(&packaging("host/vopnsense-privileged.tmpfiles"));
    assert_eq!(
        frag,
        required.map(str::to_owned).to_vec(),
        "packaging/host fragment drifted"
    );
    for l in &frag {
        assert!(
            lines.contains(l),
            "vopnsense.tmpfiles lacks fragment line {l:?}"
        );
    }
    let installed = normalized_lines(&packaging("systemd/vopnsense.sysusers"));
    let fragment = normalized_lines(&packaging("host/vopnsense-privileged.sysusers"));
    assert!(!fragment.is_empty(), "the sysusers fragment is empty");
    for l in fragment {
        let user = l.split_whitespace().take(2).collect::<Vec<_>>().join(" ");
        assert_eq!(user, "u vopnsense");
        assert!(
            installed.iter().any(|i| i.starts_with("u vopnsense ")),
            "vopnsense.sysusers lacks {l:?}"
        );
    }
    let unit_lines = normalized_lines(&unit);
    let has = |key: &str, word: &str| {
        unit_lines
            .iter()
            .filter_map(|l| l.strip_prefix(&format!("{key}=")))
            .any(|v| v.split_whitespace().any(|w| w == word))
    };
    assert!(has("RuntimeDirectory", "vopnsense-privileged"));
    assert!(has("RuntimeDirectoryMode", "0700"));
    for p in [
        "/etc/systemd/network",
        "/var/lib/vopnsense",
        "/etc/nftables.d",
    ] {
        assert!(has("ReadWritePaths", p), "ReadWritePaths lacks {p}");
    }
    for p in ["-/etc/netplan", "-/etc/ppp"] {
        assert!(has("ReadWritePaths", p), "ReadWritePaths lacks {p}");
    }
    // NetworkManager: the whole directory or both directories the helper
    // writes (conf.d drop-in, restored system-connections)
    assert!(
        has("ReadWritePaths", "-/etc/NetworkManager")
            || (has("ReadWritePaths", "-/etc/NetworkManager/conf.d")
                && has("ReadWritePaths", "-/etc/NetworkManager/system-connections")),
        "ReadWritePaths lacks /etc/NetworkManager (conf.d and system-connections)"
    );
    for cap in ["CAP_NET_ADMIN", "CAP_NET_RAW"] {
        assert!(
            has("CapabilityBoundingSet", cap),
            "CapabilityBoundingSet lacks {cap}"
        );
    }
}

/// `RuntimeDirectory=` is deleted whenever the unit stops (also on
/// `Restart=on-failure` and on the restart after a release activation), but the
/// transient `vopnsense-fallback-dnsmasq` / `vopnsense-fallback-pppd` units
/// keep running during fail-open and need `dnsmasq.conf`, the lease file
/// and `pppoe.options` in `/run/vopnsense-privileged/fallback`; the leases
/// are exported at `FallbackDeactivate` (FAIL-004 handback). So the unit
/// must keep the directory across restarts.
#[test]
fn runtime_directory_survives_helper_restarts() {
    let unit = packaging("systemd/vopnsense-privileged.service");
    let preserved = normalized_lines(&unit)
        .iter()
        .filter_map(|l| l.strip_prefix("RuntimeDirectoryPreserve="))
        .any(|v| v.trim() == "yes");
    assert!(
        preserved,
        "vopnsense-privileged.service lacks RuntimeDirectoryPreserve=yes"
    );
}
