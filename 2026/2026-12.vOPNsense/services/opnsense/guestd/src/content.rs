//! Requirements: SEC-002, SEC-004, AV-001, UPD-001, UPD-002, DAT-004, CERT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428bffc5-1399-4c2f-be8e-1d753db4241e
//!
//! Read-only content endpoints:
//!
//! * `GET /v1/ids/rules` ([`read_rule_files`]): the `*.rules` files of
//!   OPNsense's IDS rule directory (regular files only, names checked by
//!   the contract, size-bounded) with the ruleset version;
//! * `GET /v1/versions` ([`content_versions`]): the IDS ruleset version
//!   (an empty or stub installed rule set, [`crate::ids_rules`], is listed
//!   in `errors`)
//!   ([`ruleset_version`]: the files are stream-hashed with bounded memory
//!   and without the transfer limits, giving the same digest as
//!   `GET /v1/ids/rules`) and the ClamAV engine/signature version (`clamdscan --version`, or
//!   `freshclam --version` when clamd is down) with the newest database
//!   modification time as freshclam's last update;
//! * `GET /v1/config/export` ([`export_config`]): `config.xml` read under
//!   the config lock; `<ca>` private keys are removed unless requested.

use crate::apply::ConfigApplier;
use crate::config::{ClamavConfig, IdsConfig};
use crate::config_merge::{self, CaKeyScope};
use crate::error::GuestdError;
use crate::sys::platform::Bins;
use crate::sys::{Clock, Cmd, CommandRunner};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, UNIX_EPOCH};
use vop_contracts::guest::content::ruleset_digest;
use vop_contracts::guest::content::{
    CONFIG_EXPORT_MAX_LEN, IDS_RULE_FILE_MAX_LEN, IDS_RULE_FILES_MAX, IDS_RULES_TOTAL_MAX_LEN,
    validate_rule_file_name,
};
use vop_contracts::guest::{
    AvSignatureVersion, ConfigExport, ConfigExportQuery, GuestContentVersions, IdsRuleFile,
    IdsRuleFiles, IdsRulesetVersion,
};
use vop_domain::units::UtcTimestamp;

/// Timeout of the ClamAV version commands.
pub const VERSION_TIMEOUT: Duration = Duration::from_secs(15);
/// Longest accepted upstream version string.
pub const VERSION_MAX_LEN: usize = 64;

fn mtime(meta: &std::fs::Metadata) -> Option<UtcTimestamp> {
    let d = meta.modified().ok()?.duration_since(UNIX_EPOCH).ok()?;
    Some(UtcTimestamp(i64::try_from(d.as_millis()).ok()?))
}

/// The upstream ruleset version of `cfg` (blocking): the version file,
/// when it describes the installed set
/// ([`crate::ids_rules::offline_version_applies`]: an offline
/// `version.txt` no longer does once online downloads replaced files).
pub fn installed_upstream_version(cfg: &IdsConfig) -> Option<String> {
    crate::ids_rules::offline_version_applies(cfg)
        .then(|| read_upstream_version(&cfg.version_file))
        .flatten()
}

/// Upstream version from the first line of `path` (printable ASCII, at
/// most [`VERSION_MAX_LEN`]); `None` when absent or not a version.
pub fn read_upstream_version(path: &Path) -> Option<String> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 4096 {
        return None;
    }
    let text = std::fs::read_to_string(path).ok()?;
    let v = text.lines().next()?.trim();
    let ok = !v.is_empty()
        && v.len() <= VERSION_MAX_LEN
        && v.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'+' | b':'));
    ok.then(|| v.to_owned())
}

/// Read size of [`lossy_sha256`].
pub const HASH_CHUNK: usize = 64 * 1024;

/// SHA-256 (lowercase hex) of `String::from_utf8_lossy` of everything
/// `r` yields, computed in `chunk`-sized reads: valid UTF-8 is hashed as
/// is, every invalid sequence as U+FFFD (an incomplete sequence is carried
/// into the next read; one left at EOF counts as one U+FFFD), exactly as
/// the lossy conversion replaces them.
pub fn lossy_sha256(mut r: impl Read, chunk: usize) -> std::io::Result<String> {
    const REPLACEMENT: &[u8] = "\u{fffd}".as_bytes();
    let mut h = Sha256::new();
    let mut buf = vec![0u8; chunk.max(4)];
    // Bytes of an incomplete sequence carried over (at most 3).
    let mut carry = 0usize;
    loop {
        let n = r.read(&mut buf[carry..])?;
        if n == 0 {
            if carry > 0 {
                h.update(REPLACEMENT);
            }
            return Ok(hex::encode(h.finalize()));
        }
        let data = &buf[..carry + n];
        let mut pos = 0;
        carry = 0;
        while pos < data.len() {
            match std::str::from_utf8(&data[pos..]) {
                Ok(_) => {
                    h.update(&data[pos..]);
                    pos = data.len();
                }
                Err(e) => {
                    h.update(&data[pos..pos + e.valid_up_to()]);
                    pos += e.valid_up_to();
                    match e.error_len() {
                        Some(len) => {
                            h.update(REPLACEMENT);
                            pos += len;
                        }
                        None => {
                            carry = data.len() - pos;
                            break;
                        }
                    }
                }
            }
        }
        if carry > 0 {
            let start = pos;
            buf.copy_within(start..start + carry, 0);
        }
    }
}

/// The rule files of `dir`: valid names, regular files only.
fn rule_candidates(dir: &Path) -> Result<Vec<(String, PathBuf, std::fs::Metadata)>, GuestdError> {
    let entries = std::fs::read_dir(dir).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => GuestdError::Unavailable(format!(
            "IDS rule directory {} does not exist",
            dir.display()
        )),
        _ => GuestdError::io(dir, e),
    })?;
    let mut out = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|e| GuestdError::io(dir, e))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if validate_rule_file_name(&name).is_err() {
            continue;
        }
        let path = entry.path();
        let meta = std::fs::symlink_metadata(&path).map_err(|e| GuestdError::io(&path, e))?;
        if !meta.is_file() {
            tracing::warn!(file = %path.display(), "skipping a rule file that is not a regular file");
            continue;
        }
        out.push((name, path, meta));
    }
    Ok(out)
}

/// The ruleset version of `cfg.rules_dir` without reading the files into
/// memory (blocking): each file is stream-hashed ([`lossy_sha256`]), so
/// the digest equals the one of [`read_rule_files`]. The transfer limits
/// of `GET /v1/ids/rules` do not apply here.
pub fn ruleset_version(cfg: &IdsConfig) -> Result<IdsRulesetVersion, GuestdError> {
    let mut hashed = Vec::new();
    let mut newest: Option<UtcTimestamp> = None;
    for (name, path, meta) in rule_candidates(&cfg.rules_dir)? {
        let file = std::fs::File::open(&path).map_err(|e| GuestdError::io(&path, e))?;
        let sha = lossy_sha256(file, HASH_CHUNK).map_err(|e| GuestdError::io(&path, e))?;
        newest = newest.max(mtime(&meta));
        hashed.push((name, sha));
    }
    Ok(IdsRulesetVersion {
        version: installed_upstream_version(cfg),
        digest: ruleset_digest(hashed.iter().map(|(n, h)| (n.as_str(), h.as_str()))),
        updated_at: newest,
        files: u32::try_from(hashed.len()).unwrap_or(u32::MAX),
    })
}

/// Reads the rule files of `cfg.rules_dir` (blocking).
pub fn read_rule_files(cfg: &IdsConfig, now: UtcTimestamp) -> Result<IdsRuleFiles, GuestdError> {
    // Pass 1: stat every candidate and check the limits, so an oversized
    // rule set is refused before anything is read.
    let mut candidates = Vec::new();
    let mut total = 0usize;
    for (name, path, meta) in rule_candidates(&cfg.rules_dir)? {
        let len = usize::try_from(meta.len()).unwrap_or(usize::MAX);
        if len > IDS_RULE_FILE_MAX_LEN {
            return Err(GuestdError::Conflict(format!(
                "rule file {name} exceeds {IDS_RULE_FILE_MAX_LEN} bytes"
            )));
        }
        total = total.saturating_add(len);
        candidates.push((name, path, mtime(&meta)));
    }
    if total > IDS_RULES_TOTAL_MAX_LEN || candidates.len() > IDS_RULE_FILES_MAX {
        return Err(GuestdError::Conflict(
            "the IDS rule files exceed the contract limits".into(),
        ));
    }
    // Pass 2: read.
    let mut files = Vec::with_capacity(candidates.len());
    let mut newest: Option<UtcTimestamp> = None;
    for (name, path, modified) in candidates {
        let bytes = std::fs::read(&path).map_err(|e| GuestdError::io(&path, e))?;
        newest = newest.max(modified);
        files.push(IdsRuleFile::new(
            name,
            String::from_utf8_lossy(&bytes).into_owned(),
        ));
    }
    let out = IdsRuleFiles::new(now, installed_upstream_version(cfg), newest, files);
    out.validate()?;
    Ok(out)
}

/// Newest modification time of a signature database (`*.cvd`, `*.cld`,
/// `*.cud`) in `cfg.db_dir`.
pub fn newest_database(cfg: &ClamavConfig) -> Option<UtcTimestamp> {
    std::fs::read_dir(&cfg.db_dir)
        .ok()?
        .filter_map(Result::ok)
        .filter(|e| {
            let n = e.file_name().to_string_lossy().into_owned();
            [".cvd", ".cld", ".cud"].iter().any(|x| n.ends_with(x))
        })
        .filter_map(|e| {
            std::fs::symlink_metadata(e.path())
                .ok()
                .filter(std::fs::Metadata::is_file)
        })
        .filter_map(|m| mtime(&m))
        .max()
}

/// ClamAV engine and signature version: `clamdscan --version`, falling
/// back to `freshclam --version`.
pub async fn av_version(
    runner: &dyn CommandRunner,
    bins: &Bins,
    cfg: &ClamavConfig,
) -> Result<AvSignatureVersion, GuestdError> {
    let mut failures = Vec::new();
    for program in [&bins.clamdscan, &bins.freshclam] {
        let cmd = Cmd::new(program, &["--version"])?.with_timeout(VERSION_TIMEOUT);
        match runner.run(&cmd).await {
            Ok(out) if out.success() => match AvSignatureVersion::parse(&out.stdout) {
                Some(mut v) => {
                    let cfg = cfg.clone();
                    v.freshclam_last_update =
                        tokio::task::spawn_blocking(move || newest_database(&cfg))
                            .await
                            .ok()
                            .flatten();
                    return Ok(v);
                }
                None => failures.push(format!("{program}: unrecognised version line")),
            },
            Ok(out) => failures.push(format!("{program}: {}", out.detail())),
            Err(e) => failures.push(e.to_string()),
        }
    }
    Err(GuestdError::Unavailable(format!(
        "ClamAV version unavailable: {}",
        failures.join("; ")
    )))
}

/// True while the network IDS is in use: the IDS model of `config_xml` is
/// enabled or the network Suricata pid file names a live process.
pub async fn network_ids_active(
    runner: &dyn CommandRunner,
    bins: &Bins,
    config_xml: &Path,
) -> bool {
    let path = config_xml.to_path_buf();
    let enabled = tokio::task::spawn_blocking(move || crate::ids_rules::read_ids_model(&path))
        .await
        .ok()
        .and_then(Result::ok)
        .is_some_and(|m| m.enabled);
    if enabled {
        return true;
    }
    let Ok(cmd) = Cmd::new(
        &bins.pgrep,
        &["-F", crate::health::SURICATA_NETWORK_PID, "suricata"],
    ) else {
        return false;
    };
    runner
        .run(&cmd.with_timeout(crate::health::PROBE_TIMEOUT))
        .await
        .is_ok_and(|o| o.success())
}

/// `GET /v1/versions`: every part that can be read, with the reasons for
/// the others. An empty or stub network rule set is an error only while
/// the network IDS is in use ([`network_ids_active`]); otherwise its
/// summary is left to the version.
pub async fn content_versions(
    runner: &dyn CommandRunner,
    bins: &Bins,
    ids: &IdsConfig,
    config_xml: &Path,
    clamav: &ClamavConfig,
    clock: &dyn Clock,
) -> GuestContentVersions {
    let now = clock.now();
    let mut errors = Vec::new();
    let ids_cfg = ids.clone();
    let mut ids_fault = None;
    let ids_rules = match tokio::task::spawn_blocking(move || {
        (
            ruleset_version(&ids_cfg),
            crate::ids_rules::installed_fault(&ids_cfg),
        )
    })
    .await
    {
        Ok((Ok(version), fault)) => {
            ids_fault = fault;
            Some(version)
        }
        Ok((Err(e), _)) => {
            errors.push(format!("ids rules: {e}"));
            None
        }
        Err(e) => {
            errors.push(format!("ids rules: {e}"));
            None
        }
    };
    let av_signatures = match av_version(runner, bins, clamav).await {
        Ok(v) => Some(v),
        Err(e) => {
            errors.push(format!("av signatures: {e}"));
            None
        }
    };
    // A stub or empty network rule set is reported, not hidden behind its
    // file count (fail closed, see `crate::ids_rules`).
    if let Some(f) = ids_fault
        && network_ids_active(runner, bins, config_xml).await
    {
        errors.push(format!("ids rules: {f}"));
    }
    GuestContentVersions {
        collected_at: now,
        ids_rules,
        av_signatures,
        errors,
    }
}

/// `GET /v1/config/export`.
pub async fn export_config(
    applier: &ConfigApplier,
    clock: &dyn Clock,
    query: ConfigExportQuery,
) -> Result<ConfigExport, GuestdError> {
    let doc = applier.read_locked().await?;
    if doc.len() > CONFIG_EXPORT_MAX_LEN {
        return Err(GuestdError::Conflict(format!(
            "config.xml exceeds {CONFIG_EXPORT_MAX_LEN} bytes"
        )));
    }
    let (xml, stripped) = if query.include_ca_keys {
        (doc, 0)
    } else {
        config_merge::strip_ca_keys(&doc, CaKeyScope::All)?
    };
    let export = ConfigExport::new(clock.now(), query.include_ca_keys, stripped, xml);
    export.verify()?;
    tracing::info!(
        ca_keys_included = query.include_ca_keys,
        ca_keys_stripped = stripped,
        "config.xml exported"
    );
    Ok(export)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configctl::{Allowlist, Configctl};
    use crate::sys::CmdOutput;
    use crate::sys::fake::{FakeClock, FakeReply, FakeRunner};
    use std::sync::Arc;

    fn ids_cfg(dir: &Path) -> IdsConfig {
        IdsConfig {
            rules_dir: dir.join("rules"),
            version_file: dir.join("rules/version.txt"),
            source_dir: dir.join("source"),
            offline_dir: dir.join("offline"),
            load_log: dir.join("suricata.log"),
        }
    }

    #[test]
    fn reads_rule_files_and_version() {
        let dir = tempfile::tempdir().expect("tmp");
        let cfg = ids_cfg(dir.path());
        assert!(matches!(
            read_rule_files(&cfg, UtcTimestamp(1)),
            Err(GuestdError::Unavailable(_))
        ));
        std::fs::create_dir_all(&cfg.rules_dir).expect("mk");
        std::fs::write(
            cfg.rules_dir.join("emerging-scan.rules"),
            "alert tcp any any -> any any (sid:1;)\n",
        )
        .expect("w");
        std::fs::write(cfg.rules_dir.join("abuse.rules"), [b'a', 0xff, b'\n']).expect("w");
        std::fs::write(cfg.rules_dir.join("notes.txt"), "ignored").expect("w");
        std::fs::create_dir(cfg.rules_dir.join("sub.rules")).expect("dir skipped");
        std::os::unix::fs::symlink("/etc/hostname", cfg.rules_dir.join("link.rules"))
            .expect("symlink skipped");
        let r = read_rule_files(&cfg, UtcTimestamp(9)).expect("read");
        assert_eq!(
            r.files.iter().map(|f| f.name.as_str()).collect::<Vec<_>>(),
            ["abuse.rules", "emerging-scan.rules"]
        );
        assert_eq!(r.files[0].text, "a\u{fffd}\n");
        assert_eq!(r.collected_at, UtcTimestamp(9));
        assert_eq!(r.version.version, None);
        assert!(r.version.updated_at.is_some());
        r.validate().expect("valid");
        std::fs::write(&cfg.version_file, "10915\n").expect("w");
        assert_eq!(
            read_rule_files(&cfg, UtcTimestamp(9))
                .expect("read")
                .version
                .label(),
            "10915"
        );
        std::fs::write(&cfg.version_file, "bad version!\n").expect("w");
        assert_eq!(read_upstream_version(&cfg.version_file), None);
        assert_eq!(read_upstream_version(&dir.path().join("none")), None);
        std::fs::write(&cfg.version_file, "x".repeat(5000)).expect("w");
        assert_eq!(read_upstream_version(&cfg.version_file), None);
        // Over the per-file limit.
        let big = std::fs::File::create(cfg.rules_dir.join("big.rules")).expect("create");
        big.set_len((IDS_RULE_FILE_MAX_LEN + 1) as u64)
            .expect("sparse");
        assert!(matches!(
            read_rule_files(&cfg, UtcTimestamp(9)),
            Err(GuestdError::Conflict(_))
        ));
        // Not a directory.
        let not_dir = IdsConfig {
            rules_dir: cfg.version_file.clone(),
            ..cfg.clone()
        };
        assert!(matches!(
            read_rule_files(&not_dir, UtcTimestamp(9)),
            Err(GuestdError::Io { .. })
        ));
    }

    #[test]
    fn rule_file_total_limit() {
        let dir = tempfile::tempdir().expect("tmp");
        let cfg = ids_cfg(dir.path());
        std::fs::create_dir_all(&cfg.rules_dir).expect("mk");
        for i in 0..5 {
            let f =
                std::fs::File::create(cfg.rules_dir.join(format!("f{i}.rules"))).expect("create");
            f.set_len(IDS_RULE_FILE_MAX_LEN as u64).expect("sparse");
        }
        assert!(matches!(
            read_rule_files(&cfg, UtcTimestamp(1)),
            Err(GuestdError::Conflict(_))
        ));
    }

    #[test]
    fn lossy_hash_matches_the_lossy_conversion() {
        let cases: Vec<Vec<u8>> = vec![
            b"".to_vec(),
            b"plain ascii\n".to_vec(),
            "caf\u{e9} \u{1f600}".as_bytes().to_vec(),
            vec![b'a', 0xff, b'b', 0xc3],
            vec![0xe2, 0x82],
            vec![0xf0, 0x9f, 0x98, 0x80, 0xed, 0xa0, 0x80, 0x80, b'z'],
        ];
        for data in cases {
            let want = vop_contracts::guest::content::sha256_hex(
                String::from_utf8_lossy(&data).as_bytes(),
            );
            for chunk in [1, 2, 3, 4, 5, 7, HASH_CHUNK] {
                assert_eq!(
                    lossy_sha256(data.as_slice(), chunk).expect("hash"),
                    want,
                    "{data:?} chunk {chunk}"
                );
            }
        }
    }

    proptest::proptest! {
        #[test]
        fn lossy_hash_prop(data in proptest::collection::vec(proptest::prelude::any::<u8>(), 0..64), chunk in 1usize..9) {
            let want = vop_contracts::guest::content::sha256_hex(String::from_utf8_lossy(&data).as_bytes());
            proptest::prop_assert_eq!(lossy_sha256(data.as_slice(), chunk).expect("hash"), want);
        }
    }

    #[test]
    fn ruleset_version_matches_the_transfer_and_ignores_its_limits() {
        let dir = tempfile::tempdir().expect("tmp");
        let cfg = ids_cfg(dir.path());
        assert!(matches!(
            ruleset_version(&cfg),
            Err(GuestdError::Unavailable(_))
        ));
        std::fs::create_dir_all(&cfg.rules_dir).expect("mk");
        std::fs::write(
            cfg.rules_dir.join("emerging-scan.rules"),
            "alert tcp any any -> any any (sid:1;)\n",
        )
        .expect("w");
        std::fs::write(cfg.rules_dir.join("abuse.rules"), [b'a', 0xff, b'\n', 0xe2]).expect("w");
        std::fs::write(&cfg.version_file, "10915\n").expect("w");
        let full = read_rule_files(&cfg, UtcTimestamp(1)).expect("read");
        assert_eq!(ruleset_version(&cfg).expect("version"), full.version);
        // More files than one transfer may carry: the version is still
        // reported.
        for i in 0..=IDS_RULE_FILES_MAX {
            std::fs::write(cfg.rules_dir.join(format!("f{i}.rules")), "x").expect("w");
        }
        assert!(matches!(
            read_rule_files(&cfg, UtcTimestamp(1)),
            Err(GuestdError::Conflict(_))
        ));
        let v = ruleset_version(&cfg).expect("version");
        assert_eq!(v.files as usize, IDS_RULE_FILES_MAX + 3);
        assert_eq!(v.label(), "10915");
    }

    #[tokio::test]
    async fn versions_from_clamdscan_or_freshclam() {
        let dir = tempfile::tempdir().expect("tmp");
        let ids = ids_cfg(dir.path());
        let av = ClamavConfig {
            db_dir: dir.path().join("clamav"),
        };
        std::fs::create_dir_all(&av.db_dir).expect("mk");
        std::fs::write(av.db_dir.join("daily.cld"), "x").expect("w");
        std::fs::write(av.db_dir.join("freshclam.dat"), "x").expect("w");
        let bins = Bins::default();
        let clock = FakeClock::at(77);
        let runner = FakeRunner::new();
        runner.on(
            &[bins.clamdscan.as_str()],
            CmdOutput::ok("ClamAV 1.4.1/27500/Mon Dec  9 09:35:43 2024\n"),
        );
        let v = content_versions(
            &runner,
            &bins,
            &ids,
            &dir.path().join("config.xml"),
            &av,
            &clock,
        )
        .await;
        assert_eq!(v.collected_at, UtcTimestamp(77));
        let sig = v.av_signatures.expect("av");
        assert_eq!(sig.signature_version.as_deref(), Some("27500"));
        assert!(sig.freshclam_last_update.is_some());
        assert!(v.ids_rules.is_none());
        assert_eq!(v.errors.len(), 1, "{:?}", v.errors);
        assert!(v.errors[0].starts_with("ids rules:"));

        // clamd down: freshclam reads the local databases.
        let runner = FakeRunner::new();
        runner.on(
            &[bins.clamdscan.as_str()],
            CmdOutput::failed(2, "ERROR: Could not connect to clamd"),
        );
        runner.on(
            &[bins.freshclam.as_str()],
            CmdOutput::ok("ClamAV 1.4.1/27499/Sun Dec  8 09:00:00 2024\n"),
        );
        let sig = av_version(&runner, &bins, &av).await.expect("fallback");
        assert_eq!(sig.signature_version.as_deref(), Some("27499"));
        assert_eq!(
            runner.call_lines(),
            vec![
                format!("{} --version", bins.clamdscan),
                format!("{} --version", bins.freshclam)
            ]
        );

        // Both unusable.
        let runner = FakeRunner::new();
        runner.on(&[bins.clamdscan.as_str()], CmdOutput::ok("garbage"));
        runner.on_seq(&[bins.freshclam.as_str()], vec![FakeReply::Timeout]);
        std::fs::create_dir_all(&ids.rules_dir).expect("mk");
        let v = content_versions(
            &runner,
            &bins,
            &ids,
            &dir.path().join("config.xml"),
            &av,
            &clock,
        )
        .await;
        assert!(v.av_signatures.is_none() && v.ids_rules.is_some());
        assert!(
            v.errors[0].contains("unrecognised version line") && v.errors[0].contains("timed out"),
            "{:?}",
            v.errors
        );
        assert_eq!(
            newest_database(&ClamavConfig {
                db_dir: dir.path().join("none")
            }),
            None
        );
    }

    /// A stub rule set is a `/v1/versions` error only while the network
    /// IDS is in use.
    #[tokio::test]
    async fn stub_rule_set_is_an_error_only_while_ids_is_in_use() {
        let dir = tempfile::tempdir().expect("tmp");
        let ids = ids_cfg(dir.path());
        let av = ClamavConfig {
            db_dir: dir.path().join("clamav"),
        };
        std::fs::create_dir_all(&ids.rules_dir).expect("mk");
        std::fs::write(
            ids.rules_dir.join(crate::ids_rules::OPNSENSE_USER_RULES),
            "",
        )
        .expect("w");
        let xml = dir.path().join("config.xml");
        let model = |on: u8| {
            format!(
                "<opnsense><OPNsense><IDS><general><enabled>{on}</enabled></general></IDS></OPNsense></opnsense>"
            )
        };
        let bins = Bins::default();
        let clock = FakeClock::at(1);
        let runner = FakeRunner::new();
        runner.on(
            &[bins.clamdscan.as_str()],
            CmdOutput::ok("ClamAV 1.4.1/27500/x\n"),
        );
        runner.on(&[bins.pgrep.as_str()], CmdOutput::failed(1, ""));
        let ids_errors = |v: &GuestContentVersions| {
            v.errors
                .iter()
                .filter(|e| e.starts_with("ids rules:"))
                .count()
        };
        // IDS off (and no config.xml at all): no false alarm, the version
        // is still reported.
        let v = content_versions(&runner, &bins, &ids, &xml, &av, &clock).await;
        assert_eq!(ids_errors(&v), 0, "{:?}", v.errors);
        assert_eq!(v.ids_rules.expect("ids").files, 1);
        std::fs::write(&xml, model(0)).expect("w");
        let v = content_versions(&runner, &bins, &ids, &xml, &av, &clock).await;
        assert_eq!(ids_errors(&v), 0, "{:?}", v.errors);
        // The model enabled: the stub is a fault.
        std::fs::write(&xml, model(1)).expect("w");
        let v = content_versions(&runner, &bins, &ids, &xml, &av, &clock).await;
        assert_eq!(ids_errors(&v), 1, "{:?}", v.errors);
        assert!(v.errors.iter().any(|e| e.contains("rule set is empty")));
        // The model off but the network instance still running: a fault.
        std::fs::write(&xml, model(0)).expect("w");
        runner.on(&[bins.pgrep.as_str()], CmdOutput::ok("42\n"));
        assert!(network_ids_active(&runner, &bins, &xml).await);
        let v = content_versions(&runner, &bins, &ids, &xml, &av, &clock).await;
        assert_eq!(ids_errors(&v), 1, "{:?}", v.errors);
        assert!(
            runner
                .call_lines()
                .iter()
                .any(|l| l == &format!("{} -F /var/run/suricata.pid suricata", bins.pgrep))
        );
    }

    #[tokio::test]
    async fn exports_config_with_or_without_ca_keys() {
        let dir = tempfile::tempdir().expect("tmp");
        let cfg = dir.path().join("config.xml");
        let doc = "<?xml version=\"1.0\"?>\n<opnsense>\n  <ca>\n    <descr>x</descr>\n    <prv>a2V5</prv>\n  </ca>\n  <cert>\n    <prv>Y2VydA==</prv>\n  </cert>\n</opnsense>\n";
        std::fs::write(&cfg, doc).expect("w");
        let runner = Arc::new(FakeRunner::new());
        let cc = Arc::new(Configctl::new(
            runner,
            "/usr/local/sbin/configctl",
            dir.path(),
            Allowlist::default(),
        ));
        let clock = Arc::new(FakeClock::at(5));
        let applier = ConfigApplier::new(&cfg, &dir.path().join("backup"), 3, cc, clock.clone());
        let e = export_config(&applier, clock.as_ref(), ConfigExportQuery::default())
            .await
            .expect("export");
        assert!(!e.ca_keys_included && e.ca_keys_stripped == 1);
        assert!(!e.xml.contains("a2V5") && e.xml.contains("Y2VydA=="));
        e.verify().expect("verify");
        let full = export_config(
            &applier,
            clock.as_ref(),
            ConfigExportQuery {
                include_ca_keys: true,
            },
        )
        .await
        .expect("export");
        assert_eq!(full.xml, doc);
        assert_eq!(full.exported_at, UtcTimestamp(5));
        std::fs::write(&cfg, "<other/>").expect("w");
        assert!(
            export_config(&applier, clock.as_ref(), ConfigExportQuery::default())
                .await
                .is_err()
        );
        assert!(
            export_config(
                &applier,
                clock.as_ref(),
                ConfigExportQuery {
                    include_ca_keys: true
                }
            )
            .await
            .is_err()
        );
    }
}
