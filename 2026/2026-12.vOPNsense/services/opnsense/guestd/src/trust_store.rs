//! Requirements: CERT-001, CERT-005, PRX-004, UPD-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428592b0-c16c-412a-8a88-c7dce78eb618
//!
//! Inspection CA trust store (design 16.1, 16.4):
//! `GET|PUT /v1/trust/inspection-ca`.
//!
//! The vOPNsense CA generations live as `<ca>` entries at the root of
//! `config.xml` (`refid` = `vop_contracts::guest::inspection_ca_refid`,
//! `<descr>` = `vop:inspection-ca:gen<n>`, `<crt>`/`<prv>` base64 of the
//! PEM as OPNsense stores them), where os-squid reads the signing CA. An
//! update replaces only those entries ([`crate::config_merge::merge_root_items`])
//! through the normal apply workflow (config lock, backup, reloads).
//!
//! A signing key must belong to its certificate ([`check_key_pair`]:
//! SubjectPublicKeyInfo comparison), so a mismatched pair is refused with
//! 422 instead of surfacing later as a failed Squid reload.
//!
//! Withdrawing the key (`signing: None`, compromise) is fail-safe: a
//! failed reload never rolls the old document (with the key) back; after
//! the merge the key is scrubbed from every `config.xml` backup first and
//! then the files os-squid derived from the CA are deleted. Both steps
//! always run; a failure of either is reported together with what was
//! already done ([`GuestdError::KeyWithdrawalIncomplete`]) so the
//! controller retries. **[FG-04]** The derived file list is a
//! configuration default to verify on OPNsense 26.7.

use crate::apply::{ConfigApplier, atomic_write};
use crate::config::TrustConfig;
use crate::config_merge::{self, CaKeyScope, INSPECTION_CA_ITEMS};
use crate::error::GuestdError;
use crate::xml_dom;
use sha2::{Digest, Sha256};
use std::path::Path;
use vop_contracts::guest::trust::{
    encode_stored_pem, generation_of_descr, inspection_ca_descr, stored_cert_fingerprint,
};
use vop_contracts::guest::{
    GuestContractError, InspectionCaEntry, InspectionTrustResult, InspectionTrustStatus,
    InspectionTrustUpdate, inspection_ca_refid,
};

/// Checks that `key_pem` is the private key of the certificate in
/// `cert_pem` (SubjectPublicKeyInfo of the key equals the certificate's).
/// Never echoes key material.
pub fn check_key_pair(cert_pem: &str, key_pem: &str) -> Result<(), GuestContractError> {
    use rustls::sign::CertifiedKey;
    use rustls::{Error, InconsistentKeys};
    let invalid = |m: &str| GuestContractError::InvalidTrust(m.to_owned());
    let cert = rustls_pemfile::certs(&mut cert_pem.as_bytes())
        .next()
        .and_then(Result::ok)
        .ok_or_else(|| invalid("signing certificate is not a PEM certificate"))?;
    let key = rustls_pemfile::private_key(&mut key_pem.as_bytes())
        .ok()
        .flatten()
        .ok_or_else(|| invalid("signing key is not a PEM private key"))?;
    let signer = rustls::crypto::ring::sign::any_supported_type(&key).map_err(|_| {
        invalid("signing key type is not supported (RSA, ECDSA P-256/P-384 or Ed25519)")
    })?;
    match CertifiedKey::new(vec![cert], signer).keys_match() {
        Ok(()) => Ok(()),
        Err(Error::InconsistentKeys(InconsistentKeys::KeyMismatch)) => Err(invalid(
            "signing key does not belong to the signing generation's certificate",
        )),
        // Every ring key exposes its public key; kept for completeness.
        Err(Error::InconsistentKeys(InconsistentKeys::Unknown)) => Ok(()),
        Err(_) => Err(invalid("signing certificate cannot be parsed")),
    }
}

/// [`check_key_pair`] for the signing generation of `update` (validated).
pub fn check_signing_pair(update: &InspectionTrustUpdate) -> Result<(), GuestContractError> {
    let Some(key) = &update.signing else {
        return Ok(());
    };
    let cert = update
        .trusted
        .iter()
        .find(|c| c.generation == key.generation)
        .ok_or_else(|| {
            GuestContractError::InvalidTrust("signing generation is not trusted".into())
        })?;
    check_key_pair(&cert.cert_pem, &key.key_pem)
}

/// Stable UUID of a generation's `<ca>` entry (OPNsense MVC items carry
/// one): name-based from SHA-256, RFC 4122 variant, version 5 layout.
pub fn ca_uuid(generation: u32) -> String {
    let d = Sha256::digest(format!("vopnsense:inspection-ca:{generation}").as_bytes());
    let mut b = [0u8; 16];
    b.copy_from_slice(&d[..16]);
    b[6] = (b[6] & 0x0f) | 0x50;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = hex::encode(b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..]
    )
}

/// The `<ca>` elements of `update` (validated by the caller).
pub fn ca_items(update: &InspectionTrustUpdate) -> Vec<String> {
    let signing = update.signing.as_ref();
    update
        .trusted
        .iter()
        .map(|c| {
            let mut x = format!(
                "<ca uuid=\"{}\">\n  <refid>{}</refid>\n  <descr>{}</descr>\n  <crt>{}</crt>",
                ca_uuid(c.generation),
                inspection_ca_refid(c.generation),
                inspection_ca_descr(c.generation),
                encode_stored_pem(&c.cert_pem)
            );
            if let Some(k) = signing.filter(|k| k.generation == c.generation) {
                x.push_str(&format!("\n  <prv>{}</prv>", encode_stored_pem(&k.key_pem)));
            }
            x.push_str("\n  <serial>0</serial>\n</ca>");
            x
        })
        .collect()
}

/// The vOPNsense CA entries of a `config.xml` document.
pub fn read_status(doc: &str) -> Result<InspectionTrustStatus, GuestdError> {
    let root = xml_dom::parse_document(doc)?;
    if root.name != config_merge::ROOT {
        return Err(xml_dom::XmlError::Structure(format!(
            "root element is <{}>, expected <opnsense>",
            root.name
        ))
        .into());
    }
    let key = INSPECTION_CA_ITEMS.key;
    let entries = root
        .children_named(INSPECTION_CA_ITEMS.item)
        .filter_map(|ca| {
            let descr = ca.child_text(key.field())?;
            let generation = generation_of_descr(&descr)?;
            Some(InspectionCaEntry {
                generation,
                refid: ca.child_text("refid").unwrap_or_default(),
                sha256: stored_cert_fingerprint(&ca.child_text("crt").unwrap_or_default())
                    .unwrap_or_default(),
                has_key: ca.child_text("prv").is_some_and(|p| !p.is_empty()),
            })
        })
        .collect();
    Ok(InspectionTrustStatus { entries })
}

/// Removes inspection CA keys from every `config-*.xml` backup in `dir`;
/// returns the number of files rewritten. A backup that cannot be parsed
/// is reported as an error (the key may still be in it).
pub fn scrub_backups(dir: &Path) -> Result<u32, GuestdError> {
    let entries = match std::fs::read_dir(dir) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(GuestdError::io(dir, e)),
    };
    let mut rewritten = 0u32;
    let mut failures = Vec::new();
    for entry in entries.filter_map(Result::ok) {
        let path = entry.path();
        let name = entry.file_name().to_string_lossy().into_owned();
        if !(name.starts_with("config-") && name.ends_with(".xml")) {
            continue;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let text = match std::fs::read(&path).map(String::from_utf8) {
            Ok(Ok(t)) => t,
            Ok(Err(_)) | Err(_) => {
                failures.push(name);
                continue;
            }
        };
        if !text.contains("<prv>") {
            continue;
        }
        match config_merge::strip_ca_keys(&text, CaKeyScope::Inspection) {
            Ok((_, 0)) => {}
            Ok((clean, _)) => {
                atomic_write(&path, clean.as_bytes(), 0o640)?;
                rewritten += 1;
            }
            Err(_) => failures.push(name),
        }
    }
    if failures.is_empty() {
        Ok(rewritten)
    } else {
        failures.sort();
        Err(GuestdError::parse(
            "config.xml backups",
            format!("cannot scrub the CA key from {}", failures.join(", ")),
        ))
    }
}

/// Outcome of [`remove_derived_files`].
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct DerivedRemoval {
    /// Files that existed and were deleted.
    pub removed: Vec<String>,
    /// Files that could not be deleted (`<path>: <error>`).
    pub failed: Vec<String>,
}

/// Deletes the derived CA files. Every file is attempted; one that cannot
/// be deleted does not stop the others.
pub fn remove_derived_files(files: &[std::path::PathBuf]) -> DerivedRemoval {
    let mut out = DerivedRemoval::default();
    for f in files {
        match std::fs::remove_file(f) {
            Ok(()) => out.removed.push(f.display().to_string()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => out.failed.push(format!("{}: {e}", f.display())),
        }
    }
    out
}

/// Key withdrawal after the merge: scrubs the backups first (the backup
/// just taken still holds the key), then deletes the derived files. Both
/// steps run whatever the other's outcome; the combined error names what
/// was done and what failed.
pub fn withdraw_key_copies(
    backup_dir: &Path,
    derived: &[std::path::PathBuf],
) -> Result<(u32, Vec<String>), GuestdError> {
    let scrubbed = scrub_backups(backup_dir);
    let removal = remove_derived_files(derived);
    let mut problems = Vec::new();
    if let Err(e) = &scrubbed {
        problems.push(format!("backups: {e}"));
    }
    if !removal.failed.is_empty() {
        problems.push(format!("derived files: {}", removal.failed.join(", ")));
    }
    match scrubbed {
        Ok(n) if problems.is_empty() => Ok((n, removal.removed)),
        scrubbed => Err(GuestdError::KeyWithdrawalIncomplete {
            done: format!(
                "key removed from config.xml; {} backup(s) scrubbed; derived files removed: [{}]",
                scrubbed.map_or_else(|_| "some".to_owned(), |n| n.to_string()),
                removal.removed.join(", ")
            ),
            failed: problems.join("; "),
        }),
    }
}

/// Inspection CA trust store operations.
#[derive(Debug, Clone)]
pub struct TrustStore {
    cfg: TrustConfig,
}

impl TrustStore {
    /// Creates the service.
    pub fn new(cfg: TrustConfig) -> TrustStore {
        TrustStore { cfg }
    }

    /// `GET /v1/trust/inspection-ca`.
    pub async fn status(
        &self,
        applier: &ConfigApplier,
    ) -> Result<InspectionTrustStatus, GuestdError> {
        read_status(&applier.read_locked().await?)
    }

    /// `PUT /v1/trust/inspection-ca`.
    pub async fn update(
        &self,
        applier: &ConfigApplier,
        update: &InspectionTrustUpdate,
    ) -> Result<InspectionTrustResult, GuestdError> {
        update.validate()?;
        check_signing_pair(update)?;
        let items = ca_items(update);
        let withdraw_key = update.signing.is_none();
        let merge = |doc: &str| -> Result<config_merge::MergeOutcome, GuestdError> {
            // A refid of ours must not collide with an operator CA.
            let status_root = xml_dom::parse_document(doc)?;
            for ca in status_root.children_named("ca") {
                let ours = ca
                    .child_text("descr")
                    .is_some_and(|d| d.starts_with(INSPECTION_CA_ITEMS.key.prefix()));
                let refid = ca.child_text("refid").unwrap_or_default();
                if !ours
                    && update
                        .trusted
                        .iter()
                        .any(|c| inspection_ca_refid(c.generation) == refid)
                {
                    return Err(GuestdError::Conflict(format!(
                        "an operator CA already uses refid {refid}"
                    )));
                }
            }
            Ok(config_merge::merge_root_items(
                doc,
                "ca",
                &INSPECTION_CA_ITEMS,
                &items,
            )?)
        };
        // Never roll a withdrawn key back in.
        let apply = applier
            .apply_merge(&merge, &update.reloads, !withdraw_key)
            .await?;
        let (backups_scrubbed, key_files_removed) = if withdraw_key {
            withdraw_key_copies(applier.backup_dir(), &self.cfg.squid_ca_files)?
        } else {
            (0, Vec::new())
        };
        if withdraw_key {
            tracing::warn!(backups_scrubbed, files = ?key_files_removed, "inspection CA key withdrawn from the guest");
        }
        let status = self.status(applier).await?;
        Ok(InspectionTrustResult {
            status,
            apply,
            backups_scrubbed,
            key_files_removed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::configctl::{Allowlist, Configctl};
    use crate::sys::CmdOutput;
    use crate::sys::fake::{FakeClock, FakeRunner};
    use std::collections::BTreeMap;
    use std::sync::{Arc, Mutex, OnceLock};
    use vop_contracts::guest::{ConfigctlAction, InspectionCaCert, InspectionCaKey};

    const BIN: &str = "/usr/local/sbin/configctl";
    const DOC: &str = "<?xml version=\"1.0\"?>\n<opnsense>\n  <ca>\n    <refid>6750b7f3a1c2c</refid>\n    <descr>operator CA</descr>\n    <crt>eA==</crt>\n    <prv>b3BlcmF0b3I=</prv>\n  </ca>\n</opnsense>\n";

    /// PEM of `der` (`encode_stored_pem` of raw bytes is plain base64).
    fn pem(label: &str, der: &[u8]) -> String {
        let body = encode_stored_pem(std::str::from_utf8(der).expect("ascii test bytes"));
        format!("-----BEGIN {label}-----\n{body}\n-----END {label}-----\n")
    }

    /// A real certificate/key pair per generation, stable within the test
    /// binary.
    fn pair(g: u32) -> (String, String) {
        static PAIRS: OnceLock<Mutex<BTreeMap<u32, (String, String)>>> = OnceLock::new();
        let mut m = PAIRS.get_or_init(Mutex::default).lock().expect("lock");
        m.entry(g)
            .or_insert_with(|| {
                let ck = rcgen::generate_simple_self_signed(vec![format!("vop-ca-{g}.test")])
                    .expect("rcgen");
                (ck.cert.pem(), ck.signing_key.serialize_pem())
            })
            .clone()
    }

    fn cert(g: u32) -> InspectionCaCert {
        InspectionCaCert::new(g, pair(g).0).expect("cert")
    }

    fn key(g: u32) -> InspectionCaKey {
        InspectionCaKey {
            generation: g,
            key_pem: pair(g).1,
        }
    }

    struct Env {
        dir: tempfile::TempDir,
        runner: Arc<FakeRunner>,
        applier: ConfigApplier,
        store: TrustStore,
    }

    fn env() -> Env {
        let dir = tempfile::tempdir().expect("tmp");
        let cfg = dir.path().join("config.xml");
        std::fs::write(&cfg, DOC).expect("w");
        let mut al = Allowlist::default();
        // os-squid on OPNsense 26.7: no `proxy reconfigure` (live finding).
        al.parse_file("proxy", "[restart]\ntype:script\n");
        al.parse_file("template", "[reload]\nparameters:%s\ntype:script\n");
        let runner = Arc::new(FakeRunner::new());
        let cc = Arc::new(Configctl::new(runner.clone(), BIN, dir.path(), al));
        let applier = ConfigApplier::new(
            &cfg,
            &dir.path().join("backup"),
            10,
            cc,
            Arc::new(FakeClock::at(1_765_600_000_000)),
        );
        let derived = vec![dir.path().join("ca.pem"), dir.path().join("absent.pem")];
        Env {
            store: TrustStore::new(TrustConfig {
                squid_ca_files: derived,
            }),
            dir,
            runner,
            applier,
        }
    }

    /// The reloads production sends (`vop_opnsense::compat::proxy_apply()`,
    /// used by the controller's `wiring::trust`): render the Squid
    /// templates, then restart the proxy.
    fn reconfigure() -> Vec<ConfigctlAction> {
        vec![
            ConfigctlAction::new("template", "reload", &["OPNsense/Proxy"]),
            ConfigctlAction::new("proxy", "restart", &[]),
        ]
    }

    #[test]
    fn items_and_uuids() {
        let upd = InspectionTrustUpdate {
            trusted: vec![cert(1), cert(2)],
            signing: Some(key(2)),
            reloads: vec![],
        };
        let items = ca_items(&upd);
        assert_eq!(items.len(), 2);
        assert!(items[0].contains("<refid>vopica1</refid>") && !items[0].contains("<prv>"));
        assert!(
            items[1].contains("<descr>vop:inspection-ca:gen2</descr>")
                && items[1].contains("<prv>")
        );
        assert_eq!(ca_uuid(1), ca_uuid(1));
        assert_ne!(ca_uuid(1), ca_uuid(2));
        let u = ca_uuid(7);
        assert_eq!(u.len(), 36);
        assert_eq!(&u[14..15], "5");
        assert!(matches!(&u[19..20], "8" | "9" | "a" | "b"));
    }

    #[tokio::test]
    async fn installs_rotates_and_withdraws() {
        let e = env();
        e.runner.on(&[BIN], CmdOutput::ok("OK"));
        let install = InspectionTrustUpdate {
            trusted: vec![cert(1)],
            signing: Some(key(1)),
            reloads: reconfigure(),
        };
        let r = e.store.update(&e.applier, &install).await.expect("install");
        assert!(r.apply.applied && !r.apply.rolled_back, "{r:?}");
        assert!(r.status.matches(&install), "{:?}", r.status);
        assert_eq!(r.status.signing_refid(), Some("vopica1"));
        assert_eq!(
            r.status.entries[0].sha256,
            cert(1).fingerprint().expect("fp")
        );
        assert_eq!((r.backups_scrubbed, r.key_files_removed.len()), (0, 0));
        assert_eq!(
            e.runner.call_lines(),
            vec![
                format!("{BIN} template reload OPNsense/Proxy"),
                format!("{BIN} proxy restart"),
            ]
        );
        let doc = std::fs::read_to_string(e.dir.path().join("config.xml")).expect("doc");
        assert!(
            doc.contains("operator CA") && doc.contains("b3BlcmF0b3I="),
            "operator CA untouched"
        );

        // Rotation: both distributed, generation 2 signs.
        let rotate = InspectionTrustUpdate {
            trusted: vec![cert(1), cert(2)],
            signing: Some(key(2)),
            reloads: vec![],
        };
        let r = e.store.update(&e.applier, &rotate).await.expect("rotate");
        assert!(r.status.matches(&rotate));
        assert_eq!(e.store.status(&e.applier).await.expect("status"), r.status);

        // Compromise: the key goes, from config.xml, the backups and the
        // derived files.
        std::fs::write(e.dir.path().join("ca.pem"), "derived").expect("w");
        let withdraw = InspectionTrustUpdate {
            trusted: vec![cert(1), cert(2)],
            signing: None,
            reloads: vec![],
        };
        let r = e
            .store
            .update(&e.applier, &withdraw)
            .await
            .expect("withdraw");
        assert!(r.status.key_absent() && r.status.matches(&withdraw));
        assert!(r.backups_scrubbed >= 2, "{r:?}");
        assert_eq!(
            r.key_files_removed,
            vec![e.dir.path().join("ca.pem").display().to_string()]
        );
        for b in std::fs::read_dir(e.dir.path().join("backup")).expect("backups") {
            let text = std::fs::read_to_string(b.expect("entry").path()).expect("read");
            assert!(
                !text.contains(&encode_stored_pem(&key(1).key_pem))
                    && !text.contains(&encode_stored_pem(&key(2).key_pem)),
                "{text}"
            );
            assert!(
                text.contains("b3BlcmF0b3I="),
                "operator key kept in backups"
            );
        }
        // Removing everything.
        let r = e
            .store
            .update(&e.applier, &InspectionTrustUpdate::remove_all(vec![]))
            .await
            .expect("remove all");
        assert!(r.status.entries.is_empty());
        let doc = std::fs::read_to_string(e.dir.path().join("config.xml")).expect("doc");
        assert!(!doc.contains("vop:inspection-ca") && doc.contains("operator CA"));
    }

    #[tokio::test]
    async fn failed_reload_rolls_back_an_install_but_never_a_withdrawal() {
        let e = env();
        e.runner.on(&[BIN], CmdOutput::failed(1, "boom"));
        let install = InspectionTrustUpdate {
            trusted: vec![cert(1)],
            signing: Some(key(1)),
            reloads: reconfigure(),
        };
        let r = e.store.update(&e.applier, &install).await.expect("apply");
        assert!(!r.apply.applied && r.apply.rolled_back);
        assert!(r.status.entries.is_empty(), "rolled back to the original");

        e.runner.on(&[BIN], CmdOutput::ok("OK"));
        e.store
            .update(
                &e.applier,
                &InspectionTrustUpdate {
                    reloads: vec![],
                    ..install.clone()
                },
            )
            .await
            .expect("install");
        e.runner.on(&[BIN], CmdOutput::failed(1, "boom"));
        let withdraw = InspectionTrustUpdate {
            trusted: vec![cert(1)],
            signing: None,
            reloads: reconfigure(),
        };
        let r = e
            .store
            .update(&e.applier, &withdraw)
            .await
            .expect("withdraw");
        assert!(!r.apply.applied && !r.apply.rolled_back, "{r:?}");
        assert!(r.status.key_absent(), "the key stays withdrawn");
    }

    #[tokio::test]
    async fn refuses_invalid_and_conflicting_updates() {
        let e = env();
        let bad = InspectionTrustUpdate {
            trusted: vec![cert(1)],
            signing: Some(key(2)),
            reloads: vec![],
        };
        assert!(matches!(
            e.store.update(&e.applier, &bad).await,
            Err(GuestdError::Contract(_))
        ));
        let unknown = InspectionTrustUpdate {
            trusted: vec![],
            signing: None,
            reloads: vec![ConfigctlAction::new("squid", "restart", &[])],
        };
        assert!(matches!(
            e.store.update(&e.applier, &unknown).await,
            Err(GuestdError::ActionRefused(_))
        ));
        let clash = DOC.replace("6750b7f3a1c2c", "vopica1");
        std::fs::write(e.dir.path().join("config.xml"), &clash).expect("w");
        let upd = InspectionTrustUpdate {
            trusted: vec![cert(1)],
            signing: None,
            reloads: vec![],
        };
        assert!(matches!(
            e.store.update(&e.applier, &upd).await,
            Err(GuestdError::Conflict(_))
        ));
        assert_eq!(
            std::fs::read_to_string(e.dir.path().join("config.xml")).expect("r"),
            clash
        );
        std::fs::write(e.dir.path().join("config.xml"), "<nope/>").expect("w");
        assert!(e.store.status(&e.applier).await.is_err());
    }

    #[test]
    fn scrub_and_remove_edge_cases() {
        let dir = tempfile::tempdir().expect("tmp");
        assert_eq!(
            scrub_backups(&dir.path().join("none")).expect("missing dir"),
            0
        );
        std::fs::write(dir.path().join("other.txt"), "<prv>").expect("w");
        std::fs::write(
            dir.path().join("config-1.xml"),
            "<opnsense><ca><descr>x</descr><prv>k</prv></ca></opnsense>",
        )
        .expect("w");
        std::fs::write(dir.path().join("config-2.xml"), "<opnsense/>").expect("w");
        assert_eq!(scrub_backups(dir.path()).expect("nothing to scrub"), 0);
        std::os::unix::fs::symlink("/etc/hostname", dir.path().join("config-3.xml")).expect("link");
        std::fs::write(dir.path().join("config-4.xml"), "<prv><broken").expect("w");
        std::fs::write(dir.path().join("config-5.xml"), [0xff, 0xfe]).expect("w");
        let err = scrub_backups(dir.path()).expect_err("unparsable backups are reported");
        assert!(
            err.to_string().contains("config-4.xml") && err.to_string().contains("config-5.xml"),
            "{err}"
        );
        let file = dir.path().join("other.txt");
        assert!(scrub_backups(&file).is_err(), "not a directory");
        let both = [dir.path().to_path_buf(), file.clone()];
        let r = remove_derived_files(&both);
        assert_eq!(
            r.removed,
            vec![file.display().to_string()],
            "a failure does not stop the others"
        );
        assert_eq!(r.failed.len(), 1, "a directory cannot be removed as a file");
        // Both steps of a withdrawal fail: the error names both.
        let err =
            withdraw_key_copies(dir.path(), &[dir.path().to_path_buf()]).expect_err("incomplete");
        let msg = err.to_string();
        assert!(
            msg.contains("backups:")
                && msg.contains("derived files:")
                && msg.contains("some backup"),
            "{msg}"
        );
        assert_eq!(err.api_error().http_status(), 500);
    }

    #[tokio::test]
    async fn withdrawal_scrubs_backups_even_when_a_derived_file_is_stuck() {
        let e = env();
        e.store
            .update(
                &e.applier,
                &InspectionTrustUpdate {
                    trusted: vec![cert(1)],
                    signing: Some(key(1)),
                    reloads: vec![],
                },
            )
            .await
            .expect("install");
        // A non-empty directory where a derived file is expected cannot be
        // deleted with remove_file.
        std::fs::create_dir_all(e.dir.path().join("ca.pem/sub")).expect("mk");
        let withdraw = InspectionTrustUpdate {
            trusted: vec![cert(1)],
            signing: None,
            reloads: vec![],
        };
        let err = e
            .store
            .update(&e.applier, &withdraw)
            .await
            .expect_err("incomplete");
        let msg = err.to_string();
        assert!(
            matches!(err, GuestdError::KeyWithdrawalIncomplete { .. }),
            "{msg}"
        );
        assert!(
            msg.contains("ca.pem") && msg.contains("backup(s) scrubbed"),
            "{msg}"
        );
        assert!(
            e.store
                .status(&e.applier)
                .await
                .expect("status")
                .key_absent()
        );
        let secret = encode_stored_pem(&key(1).key_pem);
        let mut backups = 0;
        for b in std::fs::read_dir(e.dir.path().join("backup")).expect("backups") {
            backups += 1;
            let text = std::fs::read_to_string(b.expect("entry").path()).expect("read");
            assert!(!text.contains(&secret), "key left in a backup");
        }
        assert!(
            backups >= 2,
            "the backup of the keyed document exists and was scrubbed"
        );
        // The retry succeeds once the obstacle is gone.
        std::fs::remove_dir_all(e.dir.path().join("ca.pem")).expect("rm");
        let r = e.store.update(&e.applier, &withdraw).await.expect("retry");
        assert!(r.status.key_absent());
    }

    #[tokio::test]
    async fn mismatched_or_unusable_key_pairs_are_refused() {
        let e = env();
        // Generation 1's certificate with generation 2's key.
        let wrong = InspectionTrustUpdate {
            trusted: vec![cert(1)],
            signing: Some(InspectionCaKey {
                generation: 1,
                key_pem: key(2).key_pem,
            }),
            reloads: vec![],
        };
        let err = e
            .store
            .update(&e.applier, &wrong)
            .await
            .expect_err("mismatch");
        assert!(
            matches!(&err, GuestdError::Contract(GuestContractError::InvalidTrust(m)) if m.contains("does not belong")),
            "{err}"
        );
        assert_eq!(err.api_error().http_status(), 422);
        assert_eq!(
            std::fs::read_to_string(e.dir.path().join("config.xml")).expect("r"),
            DOC,
            "nothing applied"
        );

        let (c, k) = pair(1);
        check_key_pair(&c, &k).expect("matching pair");
        let msg = |r: Result<(), GuestContractError>| r.expect_err("refused").to_string();
        assert!(msg(check_key_pair(&k, &k)).contains("not a PEM certificate"));
        assert!(msg(check_key_pair(&c, &c)).contains("not a PEM private key"));
        assert!(msg(check_key_pair(&c, &pem("PRIVATE KEY", b"junk"))).contains("not supported"));
        assert!(msg(check_key_pair(&pem("CERTIFICATE", b"junk"), &k)).contains("cannot be parsed"));
        let orphan = InspectionTrustUpdate {
            trusted: vec![],
            signing: Some(key(1)),
            reloads: vec![],
        };
        assert!(check_signing_pair(&orphan).is_err());
        assert!(
            !msg(check_key_pair(&c, &key(2).key_pem)).contains("PRIVATE"),
            "no key material echoed"
        );
    }
}
