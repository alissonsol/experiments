//! Requirements: TEST-P03, TEST-P04, QUAL-002
//!
//! Synthetic TLS identity for the controlled HTTPS origin. A private test CA
//! and a server certificate signed by it are generated with `rcgen` and
//! written to a caller-chosen directory. Test clients (or the appliance's
//! Squid trust store, during qualification) trust only `ca.pem`.
//!
//! Because that CA is installed in an upstream trust store, it is kept as
//! harmless as possible: it is name-constrained to exactly the configured
//! subject alternative names, valid for [`VALIDITY_DAYS`] only, and its
//! private key is never written to disk (it is discarded after the server
//! certificate is issued; regenerating creates a new CA). Private files are
//! always created fresh with mode 0600 and moved into place, so a
//! regenerated key never inherits looser permissions from an old file.

use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use rcgen::{
    BasicConstraints, CertificateParams, CidrSubnet, DistinguishedName, DnType,
    ExtendedKeyUsagePurpose, GeneralSubtree, IsCa, Issuer, KeyPair, KeyUsagePurpose,
    NameConstraints,
};
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime};
use time::{Duration, OffsetDateTime};

/// File name of the CA certificate.
pub const CA_CERT: &str = "ca.pem";
/// File name of the server certificate.
pub const SERVER_CERT: &str = "server.pem";
/// File name of the server private key.
pub const SERVER_KEY: &str = "server.key";
/// CA private key file written by earlier versions; removed on generation.
pub const LEGACY_CA_KEY: &str = "ca.key";
/// Validity of the generated CA and server certificate (the qualification
/// window).
pub const VALIDITY_DAYS: i64 = 30;

/// Default subject alternative names.
pub fn default_sans() -> Vec<String> {
    vec!["localhost".into(), "127.0.0.1".into(), "::1".into()]
}

/// TLS errors.
#[derive(Debug, thiserror::Error)]
pub enum TlsError {
    /// Filesystem failure.
    #[error("TLS material I/O error at {path}: {source}")]
    Io {
        /// Path involved.
        path: PathBuf,
        /// Cause.
        source: std::io::Error,
    },
    /// Certificate generation failure.
    #[error("certificate generation failed: {0}")]
    Generate(#[from] rcgen::Error),
    /// PEM parsing failure.
    #[error("cannot parse PEM in {path}: {message}")]
    Pem {
        /// Path involved.
        path: PathBuf,
        /// Cause.
        message: String,
    },
    /// rustls rejected the configuration.
    #[error("TLS configuration rejected: {0}")]
    Rustls(#[from] rustls::Error),
    /// No subject alternative names were provided.
    #[error("at least one subject alternative name is required")]
    NoNames,
}

/// Paths of the generated TLS material.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsFiles {
    /// CA certificate (PEM).
    pub ca_cert: PathBuf,
    /// Server certificate (PEM).
    pub server_cert: PathBuf,
    /// Server key (PEM, mode 0600).
    pub server_key: PathBuf,
}

impl TlsFiles {
    /// Paths inside `dir`.
    pub fn in_dir(dir: &Path) -> Self {
        Self {
            ca_cert: dir.join(CA_CERT),
            server_cert: dir.join(SERVER_CERT),
            server_key: dir.join(SERVER_KEY),
        }
    }

    fn all_exist(&self) -> bool {
        [&self.ca_cert, &self.server_cert, &self.server_key]
            .iter()
            .all(|p| p.is_file())
    }

    /// Reads the CA certificate PEM.
    pub fn ca_pem(&self) -> Result<String, TlsError> {
        read(&self.ca_cert)
    }
}

fn io_err(path: &Path) -> impl FnOnce(std::io::Error) -> TlsError + '_ {
    move |source| TlsError::Io {
        path: path.to_path_buf(),
        source,
    }
}

fn read(path: &Path) -> Result<String, TlsError> {
    std::fs::read_to_string(path).map_err(io_err(path))
}

/// Writes `contents` to `path` through a freshly created temporary file with
/// the final mode, then renames it into place. The resulting file therefore
/// always has `mode`, whatever the permissions of a file it replaces.
fn write_file(path: &Path, contents: &str, private: bool) -> Result<(), TlsError> {
    use std::os::unix::fs::OpenOptionsExt;
    let mode = if private { 0o600 } else { 0o644 };
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(format!(".tmp-{}", uuid::Uuid::new_v4().simple()));
    let tmp = PathBuf::from(tmp);
    let written = (|| {
        let mut file = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&tmp)?;
        file.write_all(contents.as_bytes())?;
        file.sync_all()
    })();
    if let Err(e) = written {
        let _ = std::fs::remove_file(&tmp);
        return Err(io_err(&tmp)(e));
    }
    std::fs::rename(&tmp, path).map_err(|e| {
        let _ = std::fs::remove_file(&tmp);
        io_err(path)(e)
    })
}

/// Name constraint subtree permitting exactly `san` (and, for DNS names,
/// its subdomains).
fn permitted_subtree(san: &str) -> GeneralSubtree {
    match san.parse::<IpAddr>() {
        Ok(ip) => {
            let prefix = if ip.is_ipv4() { 32 } else { 128 };
            GeneralSubtree::IpAddress(CidrSubnet::from_addr_prefix(ip, prefix))
        }
        Err(_) => GeneralSubtree::DnsName(san.trim_start_matches("*.").to_owned()),
    }
}

/// Generates a new CA and server certificate for `sans` in `dir`,
/// overwriting existing files. The CA key is not persisted.
pub fn generate(dir: &Path, sans: &[String]) -> Result<TlsFiles, TlsError> {
    if sans.is_empty() {
        return Err(TlsError::NoNames);
    }
    std::fs::create_dir_all(dir).map_err(io_err(dir))?;
    let now = OffsetDateTime::now_utc();

    let ca_key = KeyPair::generate()?;
    let mut ca_params = CertificateParams::new(Vec::<String>::new())?;
    let mut ca_dn = DistinguishedName::new();
    ca_dn.push(DnType::CommonName, "vOPNsense synthetic test origin CA");
    ca_dn.push(DnType::OrganizationName, "vOPNsense test fixtures");
    ca_params.distinguished_name = ca_dn;
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    ca_params.name_constraints = Some(NameConstraints {
        permitted_subtrees: sans.iter().map(|s| permitted_subtree(s)).collect(),
        excluded_subtrees: Vec::new(),
    });
    ca_params.not_before = now - Duration::hours(1);
    ca_params.not_after = now + Duration::days(VALIDITY_DAYS);
    let ca_cert = ca_params.self_signed(&ca_key)?;

    let server_key = KeyPair::generate()?;
    let mut params = CertificateParams::new(sans.to_vec())?;
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, sans[0].as_str());
    params.distinguished_name = dn;
    params.is_ca = IsCa::ExplicitNoCa;
    params.key_usages = vec![
        KeyUsagePurpose::DigitalSignature,
        KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
    params.use_authority_key_identifier_extension = true;
    params.not_before = now - Duration::hours(1);
    params.not_after = now + Duration::days(VALIDITY_DAYS);
    let issuer = Issuer::from_params(&ca_params, &ca_key);
    let server_cert = params.signed_by(&server_key, &issuer)?;
    // The CA key goes out of scope here and is never serialized.
    drop(issuer);
    drop(ca_key);

    let files = TlsFiles::in_dir(dir);
    write_file(&files.server_key, &server_key.serialize_pem(), true)?;
    write_file(&files.server_cert, &server_cert.pem(), false)?;
    write_file(&files.ca_cert, &ca_cert.pem(), false)?;
    let legacy = dir.join(LEGACY_CA_KEY);
    match std::fs::remove_file(&legacy) {
        Ok(()) => tracing::info!(path = %legacy.display(), "removed persisted CA key"),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(&legacy)(e)),
    }
    Ok(files)
}

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    // The workspace pins rustls to the `ring` provider; post-quantum key
    // exchange is irrelevant for this synthetic test origin.
    #[allow(deprecated)]
    let provider = Arc::new(rustls::crypto::ring::default_provider());
    provider
}

fn load_certs(path: &Path) -> Result<Vec<CertificateDer<'static>>, TlsError> {
    let pem = read(path)?;
    let certs = CertificateDer::pem_slice_iter(pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| pem_err(path, e))?;
    if certs.is_empty() {
        return Err(pem_err(path, "no certificate found"));
    }
    Ok(certs)
}

/// Checks that the material in `files` is currently valid and that its
/// server certificate, verified against `ca.pem` (including the CA's name
/// constraints), covers every name in `sans`. Returns the reason otherwise.
pub fn covers(files: &TlsFiles, sans: &[String]) -> Result<(), String> {
    let mut roots = rustls::RootCertStore::empty();
    for ca in load_certs(&files.ca_cert).map_err(|e| e.to_string())? {
        roots
            .add(ca)
            .map_err(|e| format!("{}: {e}", files.ca_cert.display()))?;
    }
    let verifier = WebPkiServerVerifier::builder_with_provider(Arc::new(roots), provider())
        .build()
        .map_err(|e| e.to_string())?;
    let chain = load_certs(&files.server_cert).map_err(|e| e.to_string())?;
    let (leaf, intermediates) = chain
        .split_first()
        .ok_or_else(|| "empty server certificate chain".to_owned())?;
    for san in sans {
        let name =
            ServerName::try_from(san.as_str()).map_err(|e| format!("invalid name {san:?}: {e}"))?;
        verifier
            .verify_server_cert(leaf, intermediates, &name, &[], UnixTime::now())
            .map_err(|e| format!("certificate does not cover {san:?}: {e}"))?;
    }
    Ok(())
}

/// Reuses the material in `dir` when it is complete, currently valid and
/// covers every requested name; otherwise generates new material (a new CA,
/// which must then be trusted again).
pub fn ensure(dir: &Path, sans: &[String]) -> Result<TlsFiles, TlsError> {
    if sans.is_empty() {
        return Err(TlsError::NoNames);
    }
    let files = TlsFiles::in_dir(dir);
    if !files.all_exist() {
        return generate(dir, sans);
    }
    match covers(&files, sans) {
        Ok(()) => Ok(files),
        Err(reason) => {
            tracing::warn!(%reason, dir = %dir.display(), "regenerating TLS material; the new CA must be trusted again");
            generate(dir, sans)
        }
    }
}

fn pem_err(path: &Path, e: impl std::fmt::Display) -> TlsError {
    TlsError::Pem {
        path: path.to_path_buf(),
        message: e.to_string(),
    }
}

/// Builds a rustls server configuration (TLS 1.2 and 1.3, ALPN h2 and
/// http/1.1) that presents the server certificate followed by the CA.
pub fn server_config(files: &TlsFiles) -> Result<Arc<rustls::ServerConfig>, TlsError> {
    let mut chain = load_certs(&files.server_cert)?;
    chain.extend(load_certs(&files.ca_cert)?);
    let key_pem = read(&files.server_key)?;
    let key = PrivateKeyDer::from_pem_slice(key_pem.as_bytes())
        .map_err(|e| pem_err(&files.server_key, e))?;
    let mut config = rustls::ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()?
        .with_no_client_auth()
        .with_single_cert(chain, key)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Arc::new(config))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn mode(path: &Path) -> u32 {
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[test]
    fn generates_reuses_and_loads() {
        let dir = tempfile::tempdir().unwrap();
        let files = ensure(dir.path(), &default_sans()).unwrap();
        let ca = files.ca_pem().unwrap();
        assert!(ca.contains("BEGIN CERTIFICATE"));
        assert_eq!(mode(&files.server_key), 0o600);
        assert_eq!(mode(&files.server_cert), 0o644);
        // The CA key is never persisted.
        let names: Vec<String> = std::fs::read_dir(dir.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 3, "{names:?}");
        assert!(!dir.path().join(LEGACY_CA_KEY).exists());
        // Reuse keeps the same CA when the names are covered (also a subset).
        let again = ensure(dir.path(), &default_sans()).unwrap();
        assert_eq!(again.ca_pem().unwrap(), ca);
        let again = ensure(dir.path(), &["127.0.0.1".into()]).unwrap();
        assert_eq!(again.ca_pem().unwrap(), ca);
        assert!(covers(&files, &default_sans()).is_ok());
        let config = server_config(&files).unwrap();
        assert_eq!(config.alpn_protocols.len(), 2);
    }

    #[test]
    fn changed_names_regenerate() {
        let dir = tempfile::tempdir().unwrap();
        let files = ensure(dir.path(), &["origin.test".into()]).unwrap();
        let ca = files.ca_pem().unwrap();
        let err = covers(&files, &["other.test".into()]).unwrap_err();
        assert!(err.contains("other.test"), "{err}");
        let files = ensure(dir.path(), &["other.test".into(), "198.51.100.10".into()]).unwrap();
        assert_ne!(files.ca_pem().unwrap(), ca);
        assert!(covers(&files, &["other.test".into(), "198.51.100.10".into()]).is_ok());
        assert!(covers(&files, &["198.51.100.11".into()]).is_err());
        assert!(covers(&files, &["not a name!".into()]).is_err());
        // Unreadable material also regenerates.
        std::fs::write(&files.server_cert, "garbage").unwrap();
        assert!(covers(&files, &["other.test".into()]).is_err());
        let files = ensure(dir.path(), &["other.test".into()]).unwrap();
        assert!(covers(&files, &["other.test".into()]).is_ok());
        std::fs::write(&files.ca_cert, "garbage").unwrap();
        assert!(covers(&files, &["other.test".into()]).is_err());
        assert!(matches!(ensure(dir.path(), &[]), Err(TlsError::NoNames)));
    }

    #[test]
    fn name_constraints_bind_the_ca() {
        // A leaf for a name outside the CA's constraints is rejected even
        // though it chains to the CA (simulated by verifying another name).
        assert_eq!(
            permitted_subtree("*.origin.test"),
            GeneralSubtree::DnsName("origin.test".into())
        );
        assert!(matches!(
            permitted_subtree("::1"),
            GeneralSubtree::IpAddress(_)
        ));
        let dir = tempfile::tempdir().unwrap();
        let files = generate(dir.path(), &["a.test".into()]).unwrap();
        assert!(covers(&files, &["sub.a.test".into()]).is_err());
    }

    #[test]
    fn regeneration_tightens_permissions_and_removes_legacy_ca_key() {
        let dir = tempfile::tempdir().unwrap();
        let files = TlsFiles::in_dir(dir.path());
        std::fs::write(&files.server_key, "old").unwrap();
        std::fs::set_permissions(&files.server_key, std::fs::Permissions::from_mode(0o644))
            .unwrap();
        let legacy = dir.path().join(LEGACY_CA_KEY);
        std::fs::write(&legacy, "old ca key").unwrap();
        generate(dir.path(), &default_sans()).unwrap();
        assert_eq!(mode(&files.server_key), 0o600);
        assert!(!legacy.exists());
        // A legacy path that cannot be removed is an error.
        std::fs::create_dir(&legacy).unwrap();
        std::fs::write(legacy.join("x"), "x").unwrap();
        assert!(matches!(
            generate(dir.path(), &default_sans()),
            Err(TlsError::Io { .. })
        ));
    }

    #[test]
    fn write_failures_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        // Renaming onto a non-empty directory fails; the temp file is removed.
        let target = dir.path().join("t");
        std::fs::create_dir(&target).unwrap();
        std::fs::write(target.join("x"), "x").unwrap();
        assert!(write_file(&target, "data", true).is_err());
        assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
        // Creating the temp file in a missing directory fails.
        assert!(write_file(&dir.path().join("missing").join("f"), "d", false).is_err());
    }

    #[test]
    fn rejects_bad_inputs() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(generate(dir.path(), &[]), Err(TlsError::NoNames)));
        let files = TlsFiles::in_dir(dir.path());
        assert!(matches!(server_config(&files), Err(TlsError::Io { .. })));
        assert!(files.ca_pem().unwrap_err().to_string().contains("ca.pem"));

        let files = generate(dir.path(), &["origin.test".into()]).unwrap();
        std::fs::write(&files.server_cert, "garbage").unwrap();
        let err = server_config(&files).unwrap_err();
        assert!(err.to_string().contains("server.pem"), "{err}");

        let files = generate(dir.path(), &["origin.test".into()]).unwrap();
        std::fs::write(&files.server_key, "garbage").unwrap();
        assert!(matches!(server_config(&files), Err(TlsError::Pem { .. })));

        let blocker = dir.path().join("file");
        std::fs::write(&blocker, "x").unwrap();
        assert!(matches!(
            generate(&blocker.join("sub"), &default_sans()),
            Err(TlsError::Io { .. })
        ));
    }

    #[test]
    fn pem_with_bad_base64_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let files = generate(dir.path(), &default_sans()).unwrap();
        std::fs::write(
            &files.ca_cert,
            "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
        )
        .unwrap();
        assert!(matches!(server_config(&files), Err(TlsError::Pem { .. })));
    }
}
