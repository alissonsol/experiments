//! Requirements: SEC-002, SEC-004, AV-001, UPD-001, UPD-002, DAT-004, CERT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42001300-51e3-4ca8-8004-740a0ec6a2e8
//!
//! Read-only guest content endpoints:
//!
//! * `GET /v1/ids/rules` — [`IdsRuleFiles`]: the network Suricata rule
//!   files after a rule update (design 14.2, the source of the controller's
//!   rule inventory and review) with the ruleset version;
//! * `GET /v1/versions` — [`GuestContentVersions`]: the IDS ruleset
//!   version and the ClamAV engine and signature versions with freshclam's
//!   last database update (design 22 inventory, UPD-001);
//! * `GET /v1/config/export` — [`ConfigExport`]: OPNsense's `config.xml`
//!   for backups (design 5.4, 22). The private keys of `<ca>` entries are
//!   stripped unless [`ConfigExportQuery::include_ca_keys`] is set (design
//!   16.1).

use super::GuestContractError;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use vop_domain::units::UtcTimestamp;

/// Maximum number of rule files in one response.
pub const IDS_RULE_FILES_MAX: usize = 1024;
/// Maximum size of one rule file.
pub const IDS_RULE_FILE_MAX_LEN: usize = 32 * 1024 * 1024;
/// Maximum total size of the rule files in one response.
pub const IDS_RULES_TOTAL_MAX_LEN: usize = 128 * 1024 * 1024;
/// Maximum length of a rule file name.
pub const IDS_RULE_FILE_NAME_MAX: usize = 128;
/// Maximum `config.xml` size served by the export.
pub const CONFIG_EXPORT_MAX_LEN: usize = 64 * 1024 * 1024;

fn rules_err(msg: impl Into<String>) -> GuestContractError {
    GuestContractError::InvalidRuleFiles(msg.into())
}

/// Lowercase hex SHA-256 of `data`.
pub fn sha256_hex(data: &[u8]) -> String {
    hex::encode(Sha256::digest(data))
}

/// Checks a rule file name: `[A-Za-z0-9._-]`, not starting with `.`,
/// ending in `.rules`, at most [`IDS_RULE_FILE_NAME_MAX`] bytes. A name
/// can therefore never address another directory.
pub fn validate_rule_file_name(name: &str) -> Result<(), GuestContractError> {
    let ok = name.len() <= IDS_RULE_FILE_NAME_MAX
        && name.len() > ".rules".len()
        && name.ends_with(".rules")
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(rules_err(format!("invalid rule file name {name:?}")))
    }
}

/// Ruleset digest: SHA-256 over `"<name>\0<sha256>\n"` of every file in
/// name order. Identifies the exact rule content independent of mtimes.
pub fn ruleset_digest<'a>(files: impl IntoIterator<Item = (&'a str, &'a str)>) -> String {
    let mut sorted: Vec<(&str, &str)> = files.into_iter().collect();
    sorted.sort_unstable();
    let mut h = Sha256::new();
    for (name, sha) in sorted {
        h.update(name.as_bytes());
        h.update([0u8]);
        h.update(sha.as_bytes());
        h.update(b"\n");
    }
    hex::encode(h.finalize())
}

/// Version of the network IDS ruleset on the guest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdsRulesetVersion {
    /// Upstream version string when the ruleset publishes one (ET Open
    /// `version.txt`), else `None` **[FG-08]**.
    pub version: Option<String>,
    /// [`ruleset_digest`] of the rule files.
    pub digest: String,
    /// Newest modification time of a rule file (last successful update).
    pub updated_at: Option<UtcTimestamp>,
    /// Number of rule files.
    pub files: u32,
}

impl IdsRulesetVersion {
    /// Display label: the upstream version, or `sha256:<first 12 hex>` of
    /// the digest.
    pub fn label(&self) -> String {
        match &self.version {
            Some(v) => v.clone(),
            None => format!("sha256:{}", self.digest.get(..12).unwrap_or(&self.digest)),
        }
    }
}

/// One Suricata rule file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdsRuleFile {
    /// File name ([`validate_rule_file_name`]).
    pub name: String,
    /// Content (UTF-8; invalid bytes replaced).
    pub text: String,
    /// SHA-256 of `text` (lowercase hex).
    pub sha256: String,
}

impl IdsRuleFile {
    /// Builds a file entry with its digest.
    pub fn new(name: impl Into<String>, text: impl Into<String>) -> Self {
        let text = text.into();
        IdsRuleFile {
            name: name.into(),
            sha256: sha256_hex(text.as_bytes()),
            text,
        }
    }
}

/// `GET /v1/ids/rules` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdsRuleFiles {
    /// Collection time.
    pub collected_at: UtcTimestamp,
    /// Ruleset version of exactly these files.
    pub version: IdsRulesetVersion,
    /// Files in name order.
    pub files: Vec<IdsRuleFile>,
}

impl IdsRuleFiles {
    /// Builds a response; the version's digest and file count are computed
    /// from `files` (sorted by name).
    pub fn new(
        collected_at: UtcTimestamp,
        upstream_version: Option<String>,
        updated_at: Option<UtcTimestamp>,
        mut files: Vec<IdsRuleFile>,
    ) -> Self {
        files.sort_by(|a, b| a.name.cmp(&b.name));
        let digest = ruleset_digest(files.iter().map(|f| (f.name.as_str(), f.sha256.as_str())));
        let version = IdsRulesetVersion {
            version: upstream_version,
            digest,
            updated_at,
            files: u32::try_from(files.len()).unwrap_or(u32::MAX),
        };
        IdsRuleFiles {
            collected_at,
            version,
            files,
        }
    }

    /// Checks names (valid, unique), per-file digests, limits and the
    /// version's digest and count.
    pub fn validate(&self) -> Result<(), GuestContractError> {
        if self.files.len() > IDS_RULE_FILES_MAX {
            return Err(rules_err(format!(
                "more than {IDS_RULE_FILES_MAX} rule files"
            )));
        }
        let mut names = BTreeSet::new();
        let mut total = 0usize;
        for f in &self.files {
            validate_rule_file_name(&f.name)?;
            if !names.insert(f.name.as_str()) {
                return Err(rules_err(format!("rule file {} listed twice", f.name)));
            }
            if f.text.len() > IDS_RULE_FILE_MAX_LEN {
                return Err(rules_err(format!("rule file {} too large", f.name)));
            }
            total += f.text.len();
            if sha256_hex(f.text.as_bytes()) != f.sha256 {
                return Err(rules_err(format!("rule file {}: sha256 mismatch", f.name)));
            }
        }
        if total > IDS_RULES_TOTAL_MAX_LEN {
            return Err(rules_err("rule files exceed the total size limit"));
        }
        let digest = ruleset_digest(
            self.files
                .iter()
                .map(|f| (f.name.as_str(), f.sha256.as_str())),
        );
        if digest != self.version.digest || self.version.files as usize != self.files.len() {
            return Err(rules_err(
                "version digest or file count does not match the files",
            ));
        }
        Ok(())
    }
}

/// ClamAV engine and signature versions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AvSignatureVersion {
    /// Engine version (`1.4.1`).
    pub engine_version: String,
    /// Signature (daily database) version (`27500`), when reported.
    pub signature_version: Option<String>,
    /// Signature build date as reported by ClamAV.
    pub signature_date: Option<String>,
    /// Time freshclam last wrote a signature database (newest
    /// `*.cvd`/`*.cld` modification time).
    pub freshclam_last_update: Option<UtcTimestamp>,
}

impl AvSignatureVersion {
    /// Parses ClamAV's version line `ClamAV <engine>[/<sigver>/<date>]`
    /// (`clamdscan --version`, `freshclam --version`, clamd `VERSION`).
    pub fn parse(line: &str) -> Option<AvSignatureVersion> {
        let rest = line.trim().strip_prefix("ClamAV ")?;
        let mut parts = rest.splitn(3, '/');
        let engine = parts.next()?.trim();
        if engine.is_empty()
            || !engine
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return None;
        }
        let sig = parts
            .next()
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()));
        let date = parts
            .next()
            .map(|d| d.split_whitespace().collect::<Vec<_>>().join(" "))
            .filter(|d| !d.is_empty());
        Some(AvSignatureVersion {
            engine_version: engine.to_owned(),
            signature_version: sig.map(str::to_owned),
            signature_date: date,
            freshclam_last_update: None,
        })
    }
}

/// `GET /v1/versions` response. A part that could not be read is `None`
/// with a reason in `errors`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuestContentVersions {
    /// Collection time.
    pub collected_at: UtcTimestamp,
    /// Network IDS ruleset.
    pub ids_rules: Option<IdsRulesetVersion>,
    /// ClamAV signatures.
    pub av_signatures: Option<AvSignatureVersion>,
    /// Why a part is missing.
    #[serde(default)]
    pub errors: Vec<String>,
}

/// `GET /v1/config/export` query.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct ConfigExportQuery {
    /// Keep the private keys of `<ca>` entries (the backup's CA option).
    #[serde(default)]
    pub include_ca_keys: bool,
}

impl ConfigExportQuery {
    /// Query string (`include_ca_keys=true|false`).
    pub fn to_query(self) -> String {
        format!("include_ca_keys={}", self.include_ca_keys)
    }

    /// Parses the `include_ca_keys` query value (absent: false).
    pub fn from_value(v: Option<&str>) -> Result<Self, GuestContractError> {
        match v.map(str::trim) {
            None | Some("") | Some("false") | Some("0") => Ok(ConfigExportQuery {
                include_ca_keys: false,
            }),
            Some("true") | Some("1") => Ok(ConfigExportQuery {
                include_ca_keys: true,
            }),
            Some(other) => Err(GuestContractError::InvalidExport(format!(
                "include_ca_keys={other:?} is not a boolean"
            ))),
        }
    }
}

/// `GET /v1/config/export` response.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigExport {
    /// Export time.
    pub exported_at: UtcTimestamp,
    /// `<ca>` private keys are included.
    pub ca_keys_included: bool,
    /// Number of `<ca>` private keys removed.
    #[serde(default)]
    pub ca_keys_stripped: u32,
    /// SHA-256 of `xml` (lowercase hex).
    pub sha256: String,
    /// The document.
    pub xml: String,
}

impl std::fmt::Debug for ConfigExport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The document holds secrets (keys, password hashes).
        f.debug_struct("ConfigExport")
            .field("exported_at", &self.exported_at)
            .field("ca_keys_included", &self.ca_keys_included)
            .field("ca_keys_stripped", &self.ca_keys_stripped)
            .field("sha256", &self.sha256)
            .field("len", &self.xml.len())
            .finish()
    }
}

impl ConfigExport {
    /// Builds an export with its digest.
    pub fn new(
        exported_at: UtcTimestamp,
        ca_keys_included: bool,
        ca_keys_stripped: u32,
        xml: String,
    ) -> Self {
        ConfigExport {
            exported_at,
            ca_keys_included,
            ca_keys_stripped,
            sha256: sha256_hex(xml.as_bytes()),
            xml,
        }
    }

    /// Checks size, digest and the `<opnsense>` root.
    pub fn verify(&self) -> Result<(), GuestContractError> {
        let err = |m: &str| GuestContractError::InvalidExport(m.to_owned());
        if self.xml.len() > CONFIG_EXPORT_MAX_LEN {
            return Err(err("config.xml export too large"));
        }
        if sha256_hex(self.xml.as_bytes()) != self.sha256 {
            return Err(err("config.xml export digest mismatch"));
        }
        if !self.xml.contains("<opnsense") || !self.xml.trim_end().ends_with("</opnsense>") {
            return Err(err("config.xml export has no <opnsense> root"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_file_names() {
        for ok in ["emerging-scan.rules", "abuse.ch.sslbl.rules", "a_b-1.rules"] {
            validate_rule_file_name(ok).expect(ok);
        }
        for bad in [
            ".rules",
            ".hidden.rules",
            "x.txt",
            "../x.rules",
            "a/b.rules",
            "a b.rules",
            "",
        ] {
            assert!(validate_rule_file_name(bad).is_err(), "{bad}");
        }
        assert!(
            validate_rule_file_name(&format!("{}.rules", "a".repeat(IDS_RULE_FILE_NAME_MAX)))
                .is_err()
        );
    }

    #[test]
    fn rule_files_build_and_validate() {
        let files = IdsRuleFiles::new(
            UtcTimestamp(5),
            None,
            Some(UtcTimestamp(4)),
            vec![
                IdsRuleFile::new("b.rules", "alert ip any any -> any any (sid:2;)\n"),
                IdsRuleFile::new("a.rules", ""),
            ],
        );
        files.validate().expect("valid");
        assert_eq!(files.files[0].name, "a.rules", "sorted");
        assert_eq!(files.version.files, 2);
        assert_eq!(
            files.version.label(),
            format!("sha256:{}", &files.version.digest[..12])
        );
        let v = IdsRulesetVersion {
            version: Some("10915".into()),
            ..files.version.clone()
        };
        assert_eq!(v.label(), "10915");
        // Digest independent of order, sensitive to content.
        let d1 = ruleset_digest([("a", "1"), ("b", "2")]);
        assert_eq!(d1, ruleset_digest([("b", "2"), ("a", "1")]));
        assert_ne!(d1, ruleset_digest([("a", "1"), ("b", "3")]));
        let back: IdsRuleFiles =
            serde_json::from_str(&serde_json::to_string(&files).expect("s")).expect("d");
        assert_eq!(back, files);

        let mut tampered = files.clone();
        tampered.files[1].text.push('x');
        assert!(tampered.validate().is_err());
        let mut dup = files.clone();
        dup.files.push(dup.files[0].clone());
        assert!(dup.validate().is_err());
        let mut bad_name = files.clone();
        bad_name.files[0].name = "../x.rules".into();
        assert!(bad_name.validate().is_err());
        let mut bad_version = files.clone();
        bad_version.version.files = 3;
        assert!(bad_version.validate().is_err());
        let big = IdsRuleFiles::new(
            UtcTimestamp(0),
            None,
            None,
            vec![IdsRuleFile::new(
                "x.rules",
                "a".repeat(IDS_RULE_FILE_MAX_LEN + 1),
            )],
        );
        assert!(big.validate().is_err());
        let many = IdsRuleFiles::new(
            UtcTimestamp(0),
            None,
            None,
            (0..=IDS_RULE_FILES_MAX)
                .map(|i| IdsRuleFile::new(format!("f{i}.rules"), ""))
                .collect(),
        );
        assert!(many.validate().is_err());
        let total = IdsRuleFiles::new(
            UtcTimestamp(0),
            None,
            None,
            (0..5)
                .map(|i| IdsRuleFile::new(format!("f{i}.rules"), "a".repeat(IDS_RULE_FILE_MAX_LEN)))
                .collect(),
        );
        assert!(total.validate().is_err());
    }

    #[test]
    fn clamav_version_lines() {
        let v = AvSignatureVersion::parse("ClamAV 1.4.1/27500/Mon Dec  9 09:35:43 2024\n")
            .expect("full");
        assert_eq!(v.engine_version, "1.4.1");
        assert_eq!(v.signature_version.as_deref(), Some("27500"));
        assert_eq!(v.signature_date.as_deref(), Some("Mon Dec 9 09:35:43 2024"));
        assert_eq!(v.freshclam_last_update, None);
        let e = AvSignatureVersion::parse("ClamAV 1.5.0").expect("engine only");
        assert_eq!((e.signature_version, e.signature_date), (None, None));
        let odd = AvSignatureVersion::parse("ClamAV 1.5.0/x/").expect("odd");
        assert_eq!((odd.signature_version, odd.signature_date), (None, None));
        for bad in ["", "clamav 1.0", "ClamAV ", "ClamAV a b/1"] {
            assert!(AvSignatureVersion::parse(bad).is_none(), "{bad}");
        }
        let gv = GuestContentVersions {
            collected_at: UtcTimestamp(1),
            ids_rules: None,
            av_signatures: Some(v),
            errors: vec!["ids: x".into()],
        };
        let back: GuestContentVersions =
            serde_json::from_str(&serde_json::to_string(&gv).expect("s")).expect("d");
        assert_eq!(back, gv);
    }

    #[test]
    fn config_export_query_and_verify() {
        assert_eq!(
            ConfigExportQuery::default().to_query(),
            "include_ca_keys=false"
        );
        assert_eq!(
            ConfigExportQuery {
                include_ca_keys: true
            }
            .to_query(),
            "include_ca_keys=true"
        );
        for (v, want) in [
            (None, false),
            (Some("false"), false),
            (Some("0"), false),
            (Some(""), false),
            (Some("true"), true),
            (Some("1"), true),
        ] {
            assert_eq!(
                ConfigExportQuery::from_value(v)
                    .expect("ok")
                    .include_ca_keys,
                want
            );
        }
        assert!(ConfigExportQuery::from_value(Some("yes")).is_err());

        let doc = "<?xml version=\"1.0\"?>\n<opnsense>\n  <ca><prv>x</prv></ca>\n</opnsense>\n"
            .to_owned();
        let e = ConfigExport::new(UtcTimestamp(1), true, 0, doc.clone());
        e.verify().expect("valid");
        let dbg = format!("{e:?}");
        assert!(!dbg.contains("<prv>") && dbg.contains("len"), "{dbg}");
        let mut t = e.clone();
        t.xml.push(' ');
        assert!(t.verify().is_err());
        assert!(
            ConfigExport::new(UtcTimestamp(1), false, 0, "<x/>".into())
                .verify()
                .is_err()
        );
        let back: ConfigExport =
            serde_json::from_str(&serde_json::to_string(&e).expect("s")).expect("d");
        assert_eq!(back, e);
        let big = ConfigExport {
            xml: "a".repeat(CONFIG_EXPORT_MAX_LEN + 1),
            ..e
        };
        assert!(big.verify().is_err());
    }
}
