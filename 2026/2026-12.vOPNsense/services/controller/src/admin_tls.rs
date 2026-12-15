//! Requirements: GUI-002, DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42f82b22-b306-47be-abe1-b735bd5305e6
//!
//! The local admin CA and loopback server certificate (design 7.2, D08).
//! In normal mode they live in `<runtime root>/ca/admin/` (keys 0600) and
//! are created on first start; the server certificate is reissued from the
//! existing CA when it is close to expiry. Setup mode uses an ephemeral
//! pair that is never written.

use std::fs;
use std::io;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;
use vop_certs::admin_tls::AdminTls;
use vop_certs::ca::ApplianceIdentity;
use vop_certs::issue::CertAndKey;
use vop_certs::keys::{cert_der_from_bytes, key_from_pem};

/// File names inside the admin CA directory.
const CA_CRT: &str = "ca.crt";
const CA_KEY: &str = "ca.key";
const SERVER_CRT: &str = "server.crt";
const SERVER_KEY: &str = "server.key";

/// Admin TLS failure.
#[derive(Debug, thiserror::Error)]
pub enum AdminTlsError {
    /// Filesystem error.
    #[error("admin TLS file {path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Cause.
        source: io::Error,
    },
    /// Certificate error.
    #[error("admin TLS certificate: {0}")]
    Cert(#[from] vop_certs::CertError),
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> AdminTlsError + '_ {
    move |source| AdminTlsError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// Appliance identity used in the admin CA subject.
pub fn identity_for(root_uuid: uuid::Uuid) -> ApplianceIdentity {
    let simple = root_uuid.simple().to_string();
    let short: String = simple.chars().take(8).collect();
    ApplianceIdentity {
        short_id: short.clone(),
        root_uuid_prefix: short,
    }
}

/// A fresh in-memory pair (setup mode, tests).
pub fn ephemeral(now: OffsetDateTime) -> Result<AdminTls, AdminTlsError> {
    let id = identity_for(uuid::Uuid::new_v4());
    Ok(AdminTls::generate(&id, now)?)
}

fn read_pair(dir: &Path, crt: &str, key: &str) -> Result<CertAndKey, AdminTlsError> {
    let crt_path = dir.join(crt);
    let key_path = dir.join(key);
    let cert = fs::read(&crt_path).map_err(io_err(&crt_path))?;
    let key_text = fs::read_to_string(&key_path).map_err(io_err(&key_path))?;
    Ok(CertAndKey {
        cert_der: cert_der_from_bytes(&cert)?,
        key: key_from_pem(&key_text)?,
    })
}

fn write_file(path: &Path, data: &[u8], mode: u32) -> Result<(), AdminTlsError> {
    use std::io::Write;
    let tmp = path.with_extension("tmp");
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(mode)
        .open(&tmp)
        .map_err(io_err(&tmp))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).map_err(io_err(&tmp))?;
    f.write_all(data)
        .and_then(|()| f.sync_all())
        .map_err(io_err(&tmp))?;
    fs::rename(&tmp, path).map_err(io_err(path))
}

fn write_pair(dir: &Path, pair: &CertAndKey, crt: &str, key: &str) -> Result<(), AdminTlsError> {
    write_file(&dir.join(key), pair.key_pem().expose().as_bytes(), 0o600)?;
    write_file(&dir.join(crt), pair.cert_pem().as_bytes(), 0o644)
}

/// Loads the admin CA and server certificate from `dir`, creating them on
/// first use and reissuing the server certificate when needed.
pub fn load_or_create(
    dir: &Path,
    root_uuid: uuid::Uuid,
    now: OffsetDateTime,
) -> Result<AdminTls, AdminTlsError> {
    fs::create_dir_all(dir).map_err(io_err(dir))?;
    if !dir.join(CA_CRT).exists() || !dir.join(CA_KEY).exists() {
        let tls = AdminTls::generate(&identity_for(root_uuid), now)?;
        write_pair(dir, &tls.ca, CA_CRT, CA_KEY)?;
        write_pair(dir, &tls.server, SERVER_CRT, SERVER_KEY)?;
        return Ok(tls);
    }
    let ca = read_pair(dir, CA_CRT, CA_KEY)?;
    let current = match read_pair(dir, SERVER_CRT, SERVER_KEY) {
        Ok(server) => AdminTls { ca, server },
        Err(e) => {
            tracing::warn!(error = %e, "admin server certificate unreadable; reissuing");
            let tls = AdminTls {
                server: ca.clone(),
                ca,
            };
            let fresh = tls.reissue_server(now)?;
            write_pair(dir, &fresh.server, SERVER_CRT, SERVER_KEY)?;
            return Ok(fresh);
        }
    };
    if current.server_needs_reissue(now) {
        let fresh = current.reissue_server(now)?;
        write_pair(dir, &fresh.server, SERVER_CRT, SERVER_KEY)?;
        return Ok(fresh);
    }
    Ok(current)
}

/// Reissues the server certificate of a running controller when it is in
/// its renewal window: the new pair is written to `dir` (normal mode;
/// `None` keeps it in memory, setup mode) and returned. `Ok(None)` when no
/// reissue is due.
pub fn renew_if_due(
    current: &AdminTls,
    dir: Option<&Path>,
    now: OffsetDateTime,
) -> Result<Option<AdminTls>, AdminTlsError> {
    if !current.server_needs_reissue(now) {
        return Ok(None);
    }
    let fresh = current.reissue_server(now)?;
    if let Some(dir) = dir {
        write_pair(dir, &fresh.server, SERVER_CRT, SERVER_KEY)?;
    }
    Ok(Some(fresh))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_reloads_and_reissues() {
        let dir = tempfile::tempdir().expect("tmp");
        let admin = dir.path().join("ca/admin");
        let now = OffsetDateTime::now_utc();
        let uuid = uuid::Uuid::new_v4();
        let a = load_or_create(&admin, uuid, now).expect("create");
        let mode = fs::metadata(admin.join(CA_KEY))
            .expect("meta")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600);
        let b = load_or_create(&admin, uuid, now).expect("reload");
        assert_eq!(a.ca_fingerprint(), b.ca_fingerprint());
        assert_eq!(a.server_fingerprint(), b.server_fingerprint());
        // Near expiry: new server certificate from the same CA.
        let later = now + time::Duration::days(380);
        let c = load_or_create(&admin, uuid, later).expect("reissue");
        assert_eq!(c.ca_fingerprint(), a.ca_fingerprint());
        assert_ne!(c.server_fingerprint(), a.server_fingerprint());
        // Missing server certificate: reissued.
        fs::remove_file(admin.join(SERVER_CRT)).expect("rm");
        let d = load_or_create(&admin, uuid, now).expect("recreate server");
        assert_eq!(d.ca_fingerprint(), a.ca_fingerprint());
        assert!(d.server_config().is_ok());
        // Corrupt CA: an error, never a silent replacement.
        fs::write(admin.join(CA_CRT), b"garbage").expect("write");
        assert!(load_or_create(&admin, uuid, now).is_err());
    }

    #[test]
    fn running_controllers_renew_in_the_window() {
        let dir = tempfile::tempdir().expect("tmp");
        let admin = dir.path().join("ca/admin");
        let now = OffsetDateTime::now_utc();
        let a = load_or_create(&admin, uuid::Uuid::new_v4(), now).expect("create");
        assert!(
            renew_if_due(&a, Some(&admin), now)
                .expect("early")
                .is_none()
        );
        let later = now + time::Duration::days(380);
        let b = renew_if_due(&a, Some(&admin), later)
            .expect("renew")
            .expect("due");
        assert_eq!(b.ca_fingerprint(), a.ca_fingerprint());
        assert_ne!(b.server_fingerprint(), a.server_fingerprint());
        let reloaded = load_or_create(&admin, uuid::Uuid::new_v4(), later).expect("reload");
        assert_eq!(reloaded.server_fingerprint(), b.server_fingerprint());
        let mem = renew_if_due(&a, None, later).expect("renew").expect("due");
        assert_ne!(mem.server_fingerprint(), a.server_fingerprint());
        let file = dir.path().join("file");
        fs::write(&file, b"x").expect("write");
        assert!(renew_if_due(&a, Some(&file.join("sub")), later).is_err());
    }

    #[test]
    fn ephemeral_and_identity() {
        let t = ephemeral(OffsetDateTime::now_utc()).expect("eph");
        assert!(t.server_config().is_ok());
        let id = identity_for(uuid::Uuid::nil());
        assert_eq!(id.short_id, "00000000");
        let e = AdminTlsError::Io {
            path: "/x".into(),
            source: io::Error::other("boom"),
        };
        assert!(e.to_string().contains("/x"));
    }
}
