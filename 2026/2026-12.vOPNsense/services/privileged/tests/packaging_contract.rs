//! Requirements: APP-002, FAIL-004, NET-010
//!
//! The helper refuses to start, or to activate the fallback, unless
//! packaging provides its directories and sandbox exceptions
//! (README "Packaging requirements", `services/network/README.md`
//! "Packaging contract"). This test checks the shipped
//! `packaging/systemd/vopnsense.tmpfiles` and
//! `vopnsense-privileged.service` for exactly those lines. It skips when
//! the packaging files are not available (e.g. in a build sandbox that only
//! ships this crate).

use std::path::Path;

fn packaging(rel: &str) -> Option<String> {
    let p = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../packaging").join(rel);
    std::fs::read_to_string(p).ok()
}

fn normalized_lines(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

#[test]
fn packaging_contract_is_met() {
    let (Some(tmpfiles), Some(unit)) =
        (packaging("systemd/vopnsense.tmpfiles"), packaging("systemd/vopnsense-privileged.service"))
    else {
        eprintln!("skipped: packaging/systemd is not available");
        return;
    };
    let lines = normalized_lines(&tmpfiles);
    for required in [
        "d /var/lib/vopnsense 0755 root vopnsense -",
        "d /var/lib/vopnsense/privileged 0700 root root -",
        "d /var/lib/vopnsense/staged-releases 0750 vopnsense vopnsense -",
        "d /etc/nftables.d 0755 root root -",
    ] {
        assert!(lines.iter().any(|l| l == required), "vopnsense.tmpfiles lacks {required:?}");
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
    for p in ["/etc/systemd/network", "/var/lib/vopnsense", "/etc/nftables.d"] {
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
        assert!(has("CapabilityBoundingSet", cap), "CapabilityBoundingSet lacks {cap}");
    }
}
