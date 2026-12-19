//! Requirements: APP-002, DAT-001, NET-010
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 420b96ee-ec20-4911-a639-7c26950fa974
//!
//! Helper configuration: the controller identity, the approval key and every
//! filesystem location the helper reads or writes. All locations are
//! injectable ([`HelperPaths::under`] places them below one directory for
//! tests); [`HelperPaths::production`] gives the installed layout
//! (design 4.1, 4.2, 5.1, 8).

use crate::allowlist::WriteRoots;
use crate::fsutil::{read_text_no_follow, under_sysroot};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use vop_contracts::privileged::ApprovalKey;

/// Name of the runtime-root marker file (design 5.1).
pub const ROOT_MARKER: &str = ".vopnsense-root";
/// Default helper state file name inside the state directory.
pub const STATE_FILE_NAME: &str = "privileged-state.json";
/// Default journal file name inside the state directory.
pub const JOURNAL_FILE_NAME: &str = "privileged-journal.jsonl";
/// Name of the helper-private subdirectory of the base state directory.
pub const PRIVATE_DIR_NAME: &str = "privileged";

/// Configuration errors.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// The approval key file could not be read.
    #[error("cannot read approval key {path}: {source}")]
    KeyRead {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// The approval key file is readable by others.
    #[error("approval key {0} must not be accessible by other users (mode & 0o007 == 0)")]
    KeyPermissions(PathBuf),
    /// The approval key is malformed.
    #[error("approval key {0} is not valid: expected at least 64 hexadecimal characters")]
    KeyFormat(PathBuf),
}

/// Every filesystem location used by the helper.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HelperPaths {
    /// Prefix applied to operator-supplied absolute paths
    /// (`CreateRuntimeRoot`) and to the runtime root read from
    /// `install.toml`; `/` in production.
    pub sysroot: PathBuf,
    /// Helper-private state directory (`/var/lib/vopnsense/privileged`):
    /// root-owned, `0700`, every ancestor root-owned and not writable by
    /// others (checked at start, [`crate::safedir::check_private_tree`]).
    pub state_dir: PathBuf,
    /// Persistent admission state (`privileged-state.json`).
    pub state_file: PathBuf,
    /// Journal (`privileged-journal.jsonl`).
    pub journal: PathBuf,
    /// `/etc/vopnsense/install.toml`.
    pub install_toml: PathBuf,
    /// Explicit runtime root (overrides `install.toml`); physical path.
    pub runtime_root_override: Option<PathBuf>,
    /// `/etc/systemd/network`.
    pub networkd_dir: PathBuf,
    /// `/etc/NetworkManager/conf.d`.
    pub nm_conf_dir: PathBuf,
    /// Directories captured by `CaptureHostNetwork` and restored by
    /// `RestoreHostNetwork`.
    pub capture_sources: Vec<PathBuf>,
    /// `/etc/nftables.d` (persisted vOPNsense tables, boot guard).
    pub nft_dir: PathBuf,
    /// Helper-private runtime directory on tmpfs
    /// (`/run/vopnsense-privileged`, root `0700`): fallback dnsmasq/pppd
    /// files. It must not be writable by the controller, because programs
    /// running as root read their configuration from it.
    pub run_dir: PathBuf,
    /// `/opt/vopnsense` (`releases/<id>`, `current` symlink).
    pub opt_dir: PathBuf,
    /// `/etc/systemd/system`.
    pub unit_dir: PathBuf,
}

impl HelperPaths {
    /// Installed layout below the base state directory `base_state_dir`
    /// (`/var/lib/vopnsense`): the helper-private directory is
    /// `<base>/privileged`. `journal` defaults to
    /// `<base>/privileged/privileged-journal.jsonl`.
    pub fn production(
        base_state_dir: PathBuf,
        journal: Option<PathBuf>,
        runtime_root: Option<PathBuf>,
    ) -> Self {
        let state_dir = base_state_dir.join(PRIVATE_DIR_NAME);
        let journal = journal.unwrap_or_else(|| state_dir.join(JOURNAL_FILE_NAME));
        HelperPaths {
            sysroot: PathBuf::from("/"),
            state_file: state_dir.join(STATE_FILE_NAME),
            state_dir,
            journal,
            install_toml: PathBuf::from("/etc/vopnsense/install.toml"),
            runtime_root_override: runtime_root,
            networkd_dir: PathBuf::from("/etc/systemd/network"),
            nm_conf_dir: PathBuf::from("/etc/NetworkManager/conf.d"),
            capture_sources: vop_contracts::privileged::HOST_NETWORK_CAPTURE_DIRS
                .iter()
                .map(PathBuf::from)
                .collect(),
            nft_dir: PathBuf::from("/etc/nftables.d"),
            run_dir: PathBuf::from("/run/vopnsense-privileged"),
            opt_dir: PathBuf::from("/opt/vopnsense"),
            unit_dir: PathBuf::from("/etc/systemd/system"),
        }
    }

    /// The same layout rooted under `root` (tests): every path, including
    /// the sysroot, lives below `root`.
    pub fn under(root: &Path) -> Self {
        let p = Self::production(PathBuf::from("/var/lib/vopnsense"), None, None);
        let m = |x: &Path| under_sysroot(root, x);
        HelperPaths {
            sysroot: root.to_path_buf(),
            state_dir: m(&p.state_dir),
            state_file: m(&p.state_file),
            journal: m(&p.journal),
            install_toml: m(&p.install_toml),
            runtime_root_override: None,
            networkd_dir: m(&p.networkd_dir),
            nm_conf_dir: m(&p.nm_conf_dir),
            capture_sources: p.capture_sources.iter().map(|s| m(s)).collect(),
            nft_dir: m(&p.nft_dir),
            run_dir: m(&p.run_dir),
            opt_dir: m(&p.opt_dir),
            unit_dir: m(&p.unit_dir),
        }
    }

    /// Maps an operator-supplied absolute path onto the sysroot.
    pub fn host_path(&self, logical: &Path) -> PathBuf {
        under_sysroot(&self.sysroot, logical)
    }

    /// The runtime root: the override, or `runtime_root` from
    /// `install.toml` (mapped onto the sysroot). `None` before installation.
    pub fn runtime_root(&self) -> Option<PathBuf> {
        if let Some(r) = &self.runtime_root_override {
            return Some(r.clone());
        }
        let text = read_text_no_follow(&self.install_toml, 64 * 1024).ok()?;
        parse_install_toml_runtime_root(&text).map(|p| self.host_path(&p))
    }

    /// Helper-owned topology record written by `ApplyHostTopology`.
    pub fn topology_file(&self) -> PathBuf {
        self.state_dir.join("privileged-topology.json")
    }

    /// Wired profiles that failed to reconnect during the last restore.
    pub fn reconnect_file(&self) -> PathBuf {
        self.state_dir.join("privileged-reconnect.json")
    }

    /// Helper-owned record of an active fallback.
    pub fn fallback_state_file(&self) -> PathBuf {
        self.state_dir.join("privileged-fallback.json")
    }

    /// Helper-private scratch directory (nft scripts before apply).
    pub fn scratch_dir(&self) -> PathBuf {
        self.state_dir.join("privileged-scratch")
    }

    /// Marker on tmpfs: the boot guard was released since this boot.
    pub fn guard_released_file(&self) -> PathBuf {
        self.run_dir.join("boot-guard-released")
    }

    /// Fallback runtime directory on tmpfs.
    pub fn fallback_run_dir(&self) -> PathBuf {
        self.run_dir.join("fallback")
    }

    /// The fixed write roots for path-based writes. All of them are
    /// root-owned directories; the controller-owned runtime root is not a
    /// write root: writes there go through
    /// [`DirHandle`](crate::safedir::DirHandle) instead.
    pub fn write_roots(&self) -> WriteRoots {
        let mut roots = vec![
            self.state_dir.clone(),
            self.networkd_dir.clone(),
            self.nm_conf_dir.clone(),
            self.nft_dir.clone(),
            self.run_dir.clone(),
            self.opt_dir.clone(),
            self.unit_dir.clone(),
        ];
        roots.extend(self.capture_sources.iter().cloned());
        WriteRoots::new(roots)
    }
}

/// Extracts the top-level `runtime_root = "..."` value from the text of
/// `install.toml` (basic TOML string with `\\` and `\"` escapes).
pub fn parse_install_toml_runtime_root(text: &str) -> Option<PathBuf> {
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            return None;
        }
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        if k.trim() != "runtime_root" {
            continue;
        }
        let v = v.trim();
        let inner = v.strip_prefix('"')?;
        let mut out = String::new();
        let mut chars = inner.chars();
        loop {
            match chars.next()? {
                '"' => break,
                '\\' => match chars.next()? {
                    '\\' => out.push('\\'),
                    '"' => out.push('"'),
                    _ => return None,
                },
                c => out.push(c),
            }
        }
        let p = PathBuf::from(out);
        return p.is_absolute().then_some(p);
    }
    None
}

/// Loads the approval key shared with the controller: a file containing at
/// least 64 hexadecimal characters (32 bytes), not accessible by others.
pub fn load_approval_key(path: &Path) -> Result<ApprovalKey, ConfigError> {
    let read_err = |source| ConfigError::KeyRead {
        path: path.to_path_buf(),
        source,
    };
    let meta = std::fs::symlink_metadata(path).map_err(read_err)?;
    if meta.permissions().mode() & 0o007 != 0 {
        return Err(ConfigError::KeyPermissions(path.to_path_buf()));
    }
    let text = read_text_no_follow(path, 4096).map_err(read_err)?;
    let bytes = hex::decode(text.trim()).map_err(|_| ConfigError::KeyFormat(path.to_path_buf()))?;
    ApprovalKey::new(bytes).map_err(|_| ConfigError::KeyFormat(path.to_path_buf()))
}

/// Complete helper configuration.
#[derive(Debug, Clone)]
pub struct HelperConfig {
    /// The only UID allowed to connect (the `vopnsense` controller user).
    pub controller_uid: u32,
    /// Owner user for files handed to the controller (`vopnsense`).
    pub controller_user: String,
    /// Owner group for files handed to the controller (`vopnsense`).
    pub controller_group: String,
    /// Numeric GID of `controller_group` (resolved at start); operations
    /// that hand a directory to the controller (`CreateRuntimeRoot`) are
    /// refused while it is unknown.
    pub controller_gid: Option<u32>,
    /// HMAC key shared with the controller.
    pub approval_key: ApprovalKey,
    /// Filesystem locations.
    pub paths: HelperPaths,
    /// Rotate the journal when it exceeds this size.
    pub journal_max_bytes: u64,
    /// Number of rotated journal files kept.
    pub journal_keep: usize,
    /// How often `ApplyHostTopology` checks that the NICs joined their
    /// bridges after `networkctl reconfigure` before it fails.
    pub link_verify_attempts: u32,
    /// Delay between two such checks.
    pub link_verify_interval: Duration,
}

impl HelperConfig {
    /// A configuration with default owner names and journal limits.
    pub fn new(controller_uid: u32, approval_key: ApprovalKey, paths: HelperPaths) -> Self {
        HelperConfig {
            controller_uid,
            controller_user: "vopnsense".into(),
            controller_group: "vopnsense".into(),
            controller_gid: None,
            approval_key,
            paths,
            journal_max_bytes: 8 * 1024 * 1024,
            journal_keep: 4,
            link_verify_attempts: 20,
            link_verify_interval: Duration::from_millis(250),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn capture_sources_are_the_contract_list() {
        // HW-05 G4b: `vop_network::capture::CAPTURE_DIRS` (the controller's
        // capture summary) is the same contract list.
        let p = HelperPaths::production(PathBuf::from("/var/lib/vopnsense"), None, None);
        let expected: Vec<PathBuf> = vop_contracts::privileged::HOST_NETWORK_CAPTURE_DIRS
            .iter()
            .map(PathBuf::from)
            .collect();
        assert_eq!(p.capture_sources, expected);
    }

    #[test]
    fn install_toml_parsing() {
        assert_eq!(
            parse_install_toml_runtime_root("# x\nruntime_root = \"/srv/vop\"\n[other]\n"),
            Some(PathBuf::from("/srv/vop"))
        );
        assert_eq!(
            parse_install_toml_runtime_root("runtime_root = \"/srv/a\\\"b\\\\c\""),
            Some(PathBuf::from("/srv/a\"b\\c"))
        );
        assert_eq!(
            parse_install_toml_runtime_root("[s]\nruntime_root = \"/x\""),
            None
        );
        assert_eq!(
            parse_install_toml_runtime_root("runtime_root = \"rel\""),
            None
        );
        assert_eq!(parse_install_toml_runtime_root("runtime_root = /x"), None);
        assert_eq!(
            parse_install_toml_runtime_root("runtime_root = \"/x\\n\""),
            None
        );
        assert_eq!(parse_install_toml_runtime_root("runtime_root = \"/x"), None);
        assert_eq!(
            parse_install_toml_runtime_root("other = 1\nnoequals\n"),
            None
        );
    }

    #[test]
    fn paths_layout() {
        let p = HelperPaths::production(PathBuf::from("/var/lib/vopnsense"), None, None);
        assert_eq!(
            p.state_file,
            PathBuf::from("/var/lib/vopnsense/privileged/privileged-state.json")
        );
        assert_eq!(
            p.journal,
            PathBuf::from("/var/lib/vopnsense/privileged/privileged-journal.jsonl")
        );
        assert_eq!(p.run_dir, PathBuf::from("/run/vopnsense-privileged"));
        assert_eq!(p.host_path(Path::new("/srv/x")), PathBuf::from("/srv/x"));
        let d = tempfile::tempdir().expect("tmp");
        let t = HelperPaths::under(d.path());
        assert!(t.networkd_dir.starts_with(d.path()));
        assert_eq!(t.runtime_root(), None);
        fs::create_dir_all(t.install_toml.parent().expect("parent")).expect("mkdir");
        fs::write(&t.install_toml, "runtime_root = \"/srv/vop\"\n").expect("write");
        assert_eq!(t.runtime_root(), Some(d.path().join("srv/vop")));
        // the controller-owned runtime root is never a path-based write root
        assert!(t.write_roots().check(&d.path().join("srv/vop/x")).is_err());
        assert!(t.write_roots().check(&t.state_dir.join("x")).is_ok());
        let mut o = t.clone();
        o.runtime_root_override = Some(PathBuf::from("/data"));
        assert_eq!(o.runtime_root(), Some(PathBuf::from("/data")));
        assert!(t.topology_file().starts_with(&t.state_dir));
        assert!(t.fallback_state_file().starts_with(&t.state_dir));
        assert!(t.scratch_dir().starts_with(&t.state_dir));
        assert!(t.fallback_run_dir().starts_with(&t.run_dir));
    }

    #[test]
    fn approval_key_file() {
        let d = tempfile::tempdir().expect("tmp");
        let p = d.path().join("k");
        fs::write(&p, format!("{}\n", "ab".repeat(32))).expect("w");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o640)).expect("chmod");
        assert!(load_approval_key(&p).is_ok());
        fs::set_permissions(&p, fs::Permissions::from_mode(0o644)).expect("chmod");
        assert!(matches!(
            load_approval_key(&p),
            Err(ConfigError::KeyPermissions(_))
        ));
        fs::write(&p, "abcd").expect("w");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).expect("chmod");
        assert!(matches!(
            load_approval_key(&p),
            Err(ConfigError::KeyFormat(_))
        ));
        fs::write(&p, "zz".repeat(40)).expect("w");
        assert!(matches!(
            load_approval_key(&p),
            Err(ConfigError::KeyFormat(_))
        ));
        assert!(matches!(
            load_approval_key(&d.path().join("none")),
            Err(ConfigError::KeyRead { .. })
        ));
        let cfg = HelperConfig::new(
            1000,
            ApprovalKey::new(vec![1; 32]).expect("k"),
            HelperPaths::under(d.path()),
        );
        assert_eq!(cfg.controller_user, "vopnsense");
        assert!(cfg.journal_keep > 0);
    }
}
