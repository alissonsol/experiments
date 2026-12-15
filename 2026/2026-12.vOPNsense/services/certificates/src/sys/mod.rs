//! Requirements: CERT-001, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423082f9-564f-4898-b263-db933c1b2fee
//!
//! Side-effecting adapters of the certificate library.
//!
//! [`OpenSslRsaKeySource`] implements [`crate::keys::RsaKeySource`] by
//! running `openssl genpkey` (the `ring` backend of `rcgen` cannot generate
//! RSA keys). The command uses a fixed argument vector (no shell), a cleared
//! environment, and writes the PKCS#8 PEM key to a pipe (`genpkey -outform
//! DER` would emit PKCS#1 for RSA), so the key never
//! touches the file system or a log. The result is re-validated by
//! [`crate::keys::KeyGenerator`].

use crate::error::CertError;
use crate::keys::{PrivateKeyDer, RsaKeySource, key_from_pem};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use vop_domain::Secret;

/// Default location of the OpenSSL CLI on Ubuntu.
pub const DEFAULT_OPENSSL: &str = "/usr/bin/openssl";

/// RSA key source backed by the OpenSSL command-line tool.
#[derive(Debug, Clone)]
pub struct OpenSslRsaKeySource {
    binary: PathBuf,
}

impl Default for OpenSslRsaKeySource {
    fn default() -> Self {
        OpenSslRsaKeySource {
            binary: PathBuf::from(DEFAULT_OPENSSL),
        }
    }
}

impl OpenSslRsaKeySource {
    /// Uses `binary` (must be an absolute path).
    pub fn with_binary(binary: &Path) -> Result<Self, CertError> {
        if !binary.is_absolute() {
            return Err(CertError::param("openssl", "must be an absolute path"));
        }
        Ok(OpenSslRsaKeySource {
            binary: binary.to_path_buf(),
        })
    }

    /// The fixed argument vector for `bits`.
    pub fn argv(bits: u32) -> Result<Vec<String>, CertError> {
        if !matches!(bits, 2048 | 3072 | 4096) {
            return Err(CertError::param("rsa_bits", "must be 2048, 3072 or 4096"));
        }
        Ok(vec![
            "genpkey".into(),
            "-algorithm".into(),
            "RSA".into(),
            "-pkeyopt".into(),
            format!("rsa_keygen_bits:{bits}"),
            "-outform".into(),
            "PEM".into(),
        ])
    }
}

impl RsaKeySource for OpenSslRsaKeySource {
    fn generate_rsa_pkcs8(&self, bits: u32) -> Result<PrivateKeyDer, CertError> {
        let argv = Self::argv(bits)?;
        let out = Command::new(&self.binary)
            .args(&argv)
            .env_clear()
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .output()
            .map_err(|e| {
                CertError::KeyGeneration(format!("cannot run {}: {e}", self.binary.display()))
            })?;
        if !out.status.success() {
            let err = String::from_utf8_lossy(&out.stderr);
            let first = err
                .lines()
                .next()
                .unwrap_or("")
                .chars()
                .take(200)
                .collect::<String>();
            return Err(CertError::KeyGeneration(format!(
                "openssl genpkey failed ({}): {first}",
                out.status
            )));
        }
        let text = Secret::new(
            String::from_utf8(out.stdout)
                .map_err(|_| CertError::KeyGeneration("openssl output is not PEM".into()))?,
        );
        key_from_pem(text.expose())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keys::{KeyGenerator, KeyKind, key_kind};
    use std::sync::Arc;
    use vop_domain::config::CaAlgorithm;

    #[test]
    fn argv_is_fixed_and_validated() {
        assert_eq!(
            OpenSslRsaKeySource::argv(3072).expect("argv")[4],
            "rsa_keygen_bits:3072"
        );
        assert!(OpenSslRsaKeySource::argv(1024).is_err());
        assert!(OpenSslRsaKeySource::with_binary(Path::new("openssl")).is_err());
    }

    #[test]
    fn missing_binary_fails_cleanly() {
        let s = OpenSslRsaKeySource::with_binary(Path::new("/nonexistent/openssl")).expect("abs");
        assert!(matches!(
            s.generate_rsa_pkcs8(2048),
            Err(CertError::KeyGeneration(_))
        ));
        let f = OpenSslRsaKeySource::with_binary(Path::new("/bin/false")).expect("abs");
        assert!(f.generate_rsa_pkcs8(2048).is_err());
    }

    #[test]
    fn real_openssl_when_available() {
        if !Path::new(DEFAULT_OPENSSL).exists() {
            return;
        }
        let g = KeyGenerator::new(Arc::new(OpenSslRsaKeySource::default()));
        let k = g.generate(CaAlgorithm::Rsa2048).expect("rsa");
        assert_eq!(key_kind(k.expose()).expect("kind"), KeyKind::Rsa(2048));
    }
}
