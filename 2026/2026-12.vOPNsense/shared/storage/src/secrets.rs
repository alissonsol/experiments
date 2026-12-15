//! Requirements: DAT-003, CERT-005
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42836d6d-7de3-471c-b237-d1c7f83def1f
//! Encrypted secret storage (design 5.3).
//!
//! * The 256-bit master key arrives through the systemd credential
//!   `vopnsense-master` (`$CREDENTIALS_DIRECTORY/vopnsense-master`) or an
//!   explicit path, and never appears in plain project files.
//! * Purpose-specific subkeys are derived with HKDF-SHA256 using labels such
//!   as `secrets-store`, `inspection-ca`, `session` and `approval`.
//! * Sealed containers use ChaCha20-Poly1305 with random 96-bit nonces and a
//!   versioned header bound as associated data.
//! * `secrets.enc` is a CBOR map `{id: bytes}` sealed with the
//!   `secrets-store` subkey.
//! * Protected exports re-encrypt under an operator passphrase with Argon2id.
//!
//! Key material and decrypted values are zeroized on drop and never printed.

use std::collections::BTreeMap;
use std::fmt;
use std::path::{Path, PathBuf};

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::Aead;
use chacha20poly1305::aead::Payload;
use chacha20poly1305::{ChaCha20Poly1305, KeyInit, Nonce};
use ciborium::Value;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use crate::atomic;
use crate::error::{StorageError, StorageResult};

/// Name of the systemd credential carrying the master key.
pub const CREDENTIAL_NAME: &str = "vopnsense-master";
/// Mode of `secrets.enc` and other sealed files.
pub const SECRET_FILE_MODE: u32 = 0o600;
/// Minimum passphrase length for protected exports, in bytes.
pub const MIN_PASSPHRASE_LEN: usize = 12;

const KEY_LEN: usize = 32;
const NONCE_LEN: usize = 12;
const SALT_LEN: usize = 16;
const HKDF_SALT: &[u8] = b"vopnsense/hkdf/v1";
const SEALED_MAGIC: &[u8; 4] = b"VOPS";
const SEALED_VERSION: u8 = 1;
const EXPORT_MAGIC: &[u8; 4] = b"VOPX";
const EXPORT_VERSION: u8 = 1;
const MAX_ID_LEN: usize = 128;

/// HKDF labels for subkeys.
pub mod labels {
    /// Key for `secrets/secrets.enc`.
    pub const SECRETS_STORE: &str = "secrets-store";
    /// Key for `ca/inspection/ca.key.enc`.
    pub const INSPECTION_CA: &str = "inspection-ca";
    /// Session HMAC key.
    pub const SESSION: &str = "session";
    /// Approval token HMAC key.
    pub const APPROVAL: &str = "approval";
}

/// Wrapper that hides its content from `Debug`/`Display` and zeroizes it on
/// drop. Use it for secret values passed through logging-capable code.
pub struct Secret<T: Zeroize>(T);

impl<T: Zeroize> Secret<T> {
    /// Wraps a value.
    pub fn new(value: T) -> Self {
        Self(value)
    }

    /// Borrows the secret value.
    pub fn expose(&self) -> &T {
        &self.0
    }
}

impl<T: Zeroize> Drop for Secret<T> {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl<T: Zeroize> fmt::Debug for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

impl<T: Zeroize> fmt::Display for Secret<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("***")
    }
}

fn random_bytes<const N: usize>() -> [u8; N] {
    let mut buf = [0u8; N];
    rand::fill(&mut buf[..]);
    buf
}

/// The 256-bit master key.
pub struct MasterKey(Zeroizing<[u8; KEY_LEN]>);

impl fmt::Debug for MasterKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MasterKey(***)")
    }
}

impl MasterKey {
    /// Wraps raw key bytes.
    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// Generates a new random key (used by the installer).
    pub fn generate() -> Self {
        Self::from_bytes(random_bytes::<KEY_LEN>())
    }

    /// Parses credential content: 32 raw bytes, or 64 hexadecimal characters
    /// optionally surrounded by whitespace.
    pub fn parse(content: &[u8]) -> StorageResult<Self> {
        if content.len() == KEY_LEN {
            let mut k = [0u8; KEY_LEN];
            k.copy_from_slice(content);
            return Ok(Self::from_bytes(k));
        }
        let text = content.trim_ascii();
        if text.len() == KEY_LEN * 2 {
            let mut k = Zeroizing::new([0u8; KEY_LEN]);
            hex::decode_to_slice(text, &mut k[..])
                .map_err(|_| StorageError::Key("master key is not valid hex".to_owned()))?;
            return Ok(Self(k));
        }
        Err(StorageError::Key(format!(
            "master key must be {KEY_LEN} raw bytes or {} hex characters",
            KEY_LEN * 2
        )))
    }

    /// Loads the key from an explicit file.
    pub fn load_from_path(path: &Path) -> StorageResult<Self> {
        let content = Zeroizing::new(std::fs::read(path).map_err(|e| StorageError::io(path, e))?);
        Self::parse(&content)
    }

    /// Loads `vopnsense-master` from a systemd credentials directory.
    pub fn load_from_credentials_dir(dir: &Path) -> StorageResult<Self> {
        Self::load_from_path(&dir.join(CREDENTIAL_NAME))
    }

    /// Loads `vopnsense-master` from `$CREDENTIALS_DIRECTORY`.
    pub fn load_from_credentials() -> StorageResult<Self> {
        Self::load_from_credentials_var(std::env::var_os("CREDENTIALS_DIRECTORY"))
    }

    fn load_from_credentials_var(dir: Option<std::ffi::OsString>) -> StorageResult<Self> {
        let dir = dir.ok_or_else(|| {
            StorageError::Key("CREDENTIALS_DIRECTORY is not set (no systemd credential)".to_owned())
        })?;
        Self::load_from_credentials_dir(Path::new(&dir))
    }

    /// Derives the subkey for `label` with HKDF-SHA256.
    pub fn derive(&self, label: &str) -> StorageResult<SubKey> {
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), &self.0[..]);
        let mut okm = Zeroizing::new([0u8; KEY_LEN]);
        hk.expand(label.as_bytes(), &mut okm[..])
            .map_err(|_| StorageError::Key("HKDF expansion failed".to_owned()))?;
        Ok(SubKey {
            label: label.to_owned(),
            key: okm,
        })
    }
}

/// A purpose-bound key derived from the master key.
pub struct SubKey {
    label: String,
    key: Zeroizing<[u8; KEY_LEN]>,
}

impl fmt::Debug for SubKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SubKey({}, ***)", self.label)
    }
}

impl SubKey {
    /// HKDF label of this key.
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Raw key bytes, for use as an HMAC key by other components.
    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.key
    }

    fn cipher(&self) -> StorageResult<ChaCha20Poly1305> {
        ChaCha20Poly1305::new_from_slice(&self.key[..]).map_err(|_| StorageError::Encrypt)
    }

    fn header(&self) -> StorageResult<Vec<u8>> {
        let label_len = u8::try_from(self.label.len())
            .map_err(|_| StorageError::Key("subkey label longer than 255 bytes".to_owned()))?;
        let mut h = Vec::with_capacity(6 + self.label.len());
        h.extend_from_slice(SEALED_MAGIC);
        h.push(SEALED_VERSION);
        h.push(label_len);
        h.extend_from_slice(self.label.as_bytes());
        Ok(h)
    }

    /// Encrypts `plaintext` into a sealed container:
    /// `"VOPS" | version | label_len | label | nonce(12) | ciphertext+tag`.
    /// The header is authenticated as associated data.
    pub fn seal(&self, plaintext: &[u8]) -> StorageResult<Vec<u8>> {
        let header = self.header()?;
        let nonce_bytes = random_bytes::<NONCE_LEN>();
        let nonce = Nonce::from(nonce_bytes);
        let ct = self
            .cipher()?
            .encrypt(
                &nonce,
                Payload {
                    msg: plaintext,
                    aad: &header,
                },
            )
            .map_err(|_| StorageError::Encrypt)?;
        let mut out = header;
        out.extend_from_slice(&nonce_bytes);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// Decrypts a container produced by [`SubKey::seal`] with the same label.
    pub fn open(&self, sealed: &[u8]) -> StorageResult<Zeroizing<Vec<u8>>> {
        let header = self.header()?;
        if sealed.len() < 6 || &sealed[..4] != SEALED_MAGIC {
            return Err(StorageError::Container(
                "not a sealed vOPNsense container".to_owned(),
            ));
        }
        if sealed[4] != SEALED_VERSION {
            return Err(StorageError::Container(format!(
                "unsupported container version {}",
                sealed[4]
            )));
        }
        if !sealed.starts_with(&header) {
            return Err(StorageError::Container(format!(
                "container is not sealed for key label {}",
                self.label
            )));
        }
        let rest = &sealed[header.len()..];
        if rest.len() < NONCE_LEN + 16 {
            return Err(StorageError::Container("container truncated".to_owned()));
        }
        let (nonce_bytes, ct) = rest.split_at(NONCE_LEN);
        let mut n = [0u8; NONCE_LEN];
        n.copy_from_slice(nonce_bytes);
        let pt = self
            .cipher()?
            .decrypt(
                &Nonce::from(n),
                Payload {
                    msg: ct,
                    aad: &header,
                },
            )
            .map_err(|_| StorageError::Decrypt)?;
        Ok(Zeroizing::new(pt))
    }
}

/// Validates a secret identifier: `[a-z0-9][a-z0-9._-]{0,127}`.
pub fn validate_id(id: &str) -> StorageResult<()> {
    let ok = !id.is_empty()
        && id.len() <= MAX_ID_LEN
        && id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
        && id.as_bytes()[0].is_ascii_alphanumeric();
    if ok {
        Ok(())
    } else {
        Err(StorageError::InvalidInput(format!(
            "invalid secret id {id:?}"
        )))
    }
}

/// Decrypted secrets keyed by id.
pub type SecretMap = BTreeMap<String, Zeroizing<Vec<u8>>>;

fn encode_map(entries: &SecretMap) -> StorageResult<Zeroizing<Vec<u8>>> {
    let mut value = Value::Map(
        entries
            .iter()
            .map(|(k, v)| (Value::Text(k.clone()), Value::Bytes(v.to_vec())))
            .collect(),
    );
    let mut out = Zeroizing::new(Vec::new());
    let result = ciborium::into_writer(&value, &mut *out);
    if let Value::Map(pairs) = &mut value {
        for (_, v) in pairs.iter_mut() {
            if let Value::Bytes(b) = v {
                b.zeroize();
            }
        }
    }
    result.map_err(|e| StorageError::Container(format!("CBOR encoding failed: {e}")))?;
    Ok(out)
}

fn decode_map(bytes: &[u8]) -> StorageResult<SecretMap> {
    let value: Value = ciborium::from_reader(bytes)
        .map_err(|e| StorageError::Container(format!("CBOR decoding failed: {e}")))?;
    let Value::Map(pairs) = value else {
        return Err(StorageError::Container(
            "secret store is not a CBOR map".to_owned(),
        ));
    };
    let mut map = SecretMap::new();
    for (k, v) in pairs {
        match (k, v) {
            (Value::Text(id), Value::Bytes(data)) => {
                map.insert(id, Zeroizing::new(data));
            }
            (_, Value::Bytes(mut data)) => {
                data.zeroize();
                return Err(StorageError::Container("secret id is not text".to_owned()));
            }
            _ => {
                return Err(StorageError::Container(
                    "secret value is not bytes".to_owned(),
                ));
            }
        }
    }
    Ok(map)
}

/// Argon2id parameters for passphrase-protected exports.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KdfParams {
    /// Memory cost in KiB.
    pub m_cost_kib: u32,
    /// Iterations.
    pub t_cost: u32,
    /// Parallelism.
    pub p_cost: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            m_cost_kib: 64 * 1024,
            t_cost: 3,
            p_cost: 1,
        }
    }
}

impl KdfParams {
    /// Upper bound on memory accepted when reading an export header
    /// (DoS guard against hostile import files): 1 GiB.
    pub const MAX_M_COST_KIB: u32 = 1024 * 1024;
    /// Maximum iterations accepted.
    pub const MAX_T_COST: u32 = 16;
    /// Maximum parallelism accepted.
    pub const MAX_P_COST: u32 = 8;
    /// Minimum memory for new protected exports (OWASP Argon2id guidance:
    /// 19 MiB).
    pub const MIN_PROTECT_M_COST_KIB: u32 = 19 * 1024;
    /// Minimum iterations for new protected exports.
    pub const MIN_PROTECT_T_COST: u32 = 2;

    /// Checks that these parameters are strong enough to protect a new
    /// export (DAT-003) and within the accepted upper bounds.
    pub fn validate_for_protect(&self) -> StorageResult<()> {
        if self.m_cost_kib < Self::MIN_PROTECT_M_COST_KIB || self.t_cost < Self::MIN_PROTECT_T_COST
        {
            return Err(StorageError::InvalidInput(format!(
                "KDF parameters too weak for a protected export (need m_cost >= {} KiB and t_cost >= {})",
                Self::MIN_PROTECT_M_COST_KIB,
                Self::MIN_PROTECT_T_COST
            )));
        }
        self.check_bounds()
    }

    fn check_bounds(&self) -> StorageResult<()> {
        if self.m_cost_kib > Self::MAX_M_COST_KIB
            || self.t_cost > Self::MAX_T_COST
            || self.p_cost > Self::MAX_P_COST
        {
            return Err(StorageError::Container(
                "KDF parameters out of range".to_owned(),
            ));
        }
        Ok(())
    }

    fn derive(&self, passphrase: &[u8], salt: &[u8]) -> StorageResult<Zeroizing<[u8; KEY_LEN]>> {
        self.check_bounds()?;
        let params = Params::new(self.m_cost_kib, self.t_cost, self.p_cost, Some(KEY_LEN))
            .map_err(|e| StorageError::Container(format!("invalid KDF parameters: {e}")))?;
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into(passphrase, salt, &mut key[..])
            .map_err(|e| StorageError::Key(format!("passphrase derivation failed: {e}")))?;
        Ok(key)
    }
}

const EXPORT_HEADER_LEN: usize = 4 + 1 + 12 + SALT_LEN;

/// Encrypts `plaintext` under `passphrase`:
/// `"VOPX" | version | m_cost | t_cost | p_cost (u32 BE) | salt(16) | nonce(12) | ciphertext+tag`.
///
/// `params` must pass [`KdfParams::validate_for_protect`].
pub fn protect_with_passphrase(
    plaintext: &[u8],
    passphrase: &[u8],
    params: KdfParams,
) -> StorageResult<Vec<u8>> {
    params.validate_for_protect()?;
    protect_unchecked(plaintext, passphrase, params)
}

/// [`protect_with_passphrase`] without the strength floor; only the unit
/// tests use weak parameters, to keep Argon2 fast.
fn protect_unchecked(
    plaintext: &[u8],
    passphrase: &[u8],
    params: KdfParams,
) -> StorageResult<Vec<u8>> {
    if passphrase.len() < MIN_PASSPHRASE_LEN {
        return Err(StorageError::InvalidInput(format!(
            "passphrase must be at least {MIN_PASSPHRASE_LEN} bytes"
        )));
    }
    let salt = random_bytes::<SALT_LEN>();
    let key = params.derive(passphrase, &salt)?;
    let mut header = Vec::with_capacity(EXPORT_HEADER_LEN);
    header.extend_from_slice(EXPORT_MAGIC);
    header.push(EXPORT_VERSION);
    header.extend_from_slice(&params.m_cost_kib.to_be_bytes());
    header.extend_from_slice(&params.t_cost.to_be_bytes());
    header.extend_from_slice(&params.p_cost.to_be_bytes());
    header.extend_from_slice(&salt);
    let nonce_bytes = random_bytes::<NONCE_LEN>();
    let cipher = ChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| StorageError::Encrypt)?;
    let ct = cipher
        .encrypt(
            &Nonce::from(nonce_bytes),
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| StorageError::Encrypt)?;
    let mut out = header;
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    Ok(out)
}

fn be_u32(b: &[u8]) -> u32 {
    let mut a = [0u8; 4];
    a.copy_from_slice(&b[..4]);
    u32::from_be_bytes(a)
}

/// Decrypts a blob produced by [`protect_with_passphrase`].
pub fn unprotect_with_passphrase(
    blob: &[u8],
    passphrase: &[u8],
) -> StorageResult<Zeroizing<Vec<u8>>> {
    if blob.len() < EXPORT_HEADER_LEN + NONCE_LEN + 16 || &blob[..4] != EXPORT_MAGIC {
        return Err(StorageError::Container(
            "not a protected vOPNsense export".to_owned(),
        ));
    }
    if blob[4] != EXPORT_VERSION {
        return Err(StorageError::Container(format!(
            "unsupported export version {}",
            blob[4]
        )));
    }
    let params = KdfParams {
        m_cost_kib: be_u32(&blob[5..9]),
        t_cost: be_u32(&blob[9..13]),
        p_cost: be_u32(&blob[13..17]),
    };
    let header = &blob[..EXPORT_HEADER_LEN];
    let salt = &blob[17..EXPORT_HEADER_LEN];
    let (nonce_bytes, ct) = blob[EXPORT_HEADER_LEN..].split_at(NONCE_LEN);
    let key = params.derive(passphrase, salt)?;
    let mut n = [0u8; NONCE_LEN];
    n.copy_from_slice(nonce_bytes);
    let cipher = ChaCha20Poly1305::new_from_slice(&key[..]).map_err(|_| StorageError::Decrypt)?;
    let pt = cipher
        .decrypt(
            &Nonce::from(n),
            Payload {
                msg: ct,
                aad: header,
            },
        )
        .map_err(|_| StorageError::Decrypt)?;
    Ok(Zeroizing::new(pt))
}

/// Encrypted secret store backed by `secrets/secrets.enc`.
pub struct SecretStore {
    path: PathBuf,
    key: SubKey,
    entries: SecretMap,
}

impl fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecretStore")
            .field("path", &self.path)
            .field("ids", &self.entries.keys().collect::<Vec<_>>())
            .finish()
    }
}

impl SecretStore {
    /// Creates a new, empty store at `path`. Fails if the file exists, so an
    /// existing store is never silently replaced.
    pub fn create(path: impl Into<PathBuf>, master: &MasterKey) -> StorageResult<Self> {
        let path = path.into();
        if path.exists() {
            return Err(StorageError::io(
                &path,
                std::io::Error::new(std::io::ErrorKind::AlreadyExists, "secret store exists"),
            ));
        }
        let store = Self {
            path,
            key: master.derive(labels::SECRETS_STORE)?,
            entries: SecretMap::new(),
        };
        store.save()?;
        Ok(store)
    }

    /// Opens and decrypts an existing store.
    pub fn open(path: impl Into<PathBuf>, master: &MasterKey) -> StorageResult<Self> {
        let path = path.into();
        let key = master.derive(labels::SECRETS_STORE)?;
        let sealed = std::fs::read(&path).map_err(|e| StorageError::io(&path, e))?;
        let plain = key.open(&sealed)?;
        let entries = decode_map(&plain)?;
        Ok(Self { path, key, entries })
    }

    /// File backing this store.
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Returns a secret value.
    pub fn get(&self, id: &str) -> Option<&[u8]> {
        self.entries.get(id).map(|v| v.as_slice())
    }

    /// Whether `id` is present.
    pub fn contains(&self, id: &str) -> bool {
        self.entries.contains_key(id)
    }

    /// Stored ids, sorted.
    pub fn ids(&self) -> Vec<String> {
        self.entries.keys().cloned().collect()
    }

    /// Inserts or replaces a secret and persists the store atomically.
    pub fn put(&mut self, id: &str, value: impl Into<Vec<u8>>) -> StorageResult<()> {
        validate_id(id)?;
        let previous = self
            .entries
            .insert(id.to_owned(), Zeroizing::new(value.into()));
        if let Err(e) = self.save() {
            match previous {
                Some(p) => {
                    self.entries.insert(id.to_owned(), p);
                }
                None => {
                    self.entries.remove(id);
                }
            }
            return Err(e);
        }
        Ok(())
    }

    /// Removes a secret; returns whether it existed.
    pub fn delete(&mut self, id: &str) -> StorageResult<bool> {
        let Some(previous) = self.entries.remove(id) else {
            return Ok(false);
        };
        if let Err(e) = self.save() {
            self.entries.insert(id.to_owned(), previous);
            return Err(e);
        }
        Ok(true)
    }

    /// Encrypts and writes the store (mode 0600, atomic).
    pub fn save(&self) -> StorageResult<()> {
        let plain = encode_map(&self.entries)?;
        let sealed = self.key.seal(&plain)?;
        atomic::atomic_write_mode(&self.path, &sealed, SECRET_FILE_MODE)
    }

    /// Exports all secrets (or those in `ids`, when given) re-encrypted under
    /// a passphrase. The caller must have obtained operator re-approval.
    pub fn export_protected(
        &self,
        ids: Option<&[&str]>,
        passphrase: &[u8],
        params: KdfParams,
    ) -> StorageResult<Vec<u8>> {
        params.validate_for_protect()?;
        self.export_unchecked(ids, passphrase, params)
    }

    fn export_unchecked(
        &self,
        ids: Option<&[&str]>,
        passphrase: &[u8],
        params: KdfParams,
    ) -> StorageResult<Vec<u8>> {
        let selected: SecretMap = match ids {
            None => self.entries.clone(),
            Some(list) => {
                let mut m = SecretMap::new();
                for id in list {
                    let v = self
                        .entries
                        .get(*id)
                        .ok_or_else(|| StorageError::NotFound(format!("secret {id}")))?;
                    m.insert((*id).to_owned(), v.clone());
                }
                m
            }
        };
        let plain = encode_map(&selected)?;
        protect_unchecked(&plain, passphrase, params)
    }

    /// Decrypts a protected export into a map without touching any store.
    pub fn read_protected_export(blob: &[u8], passphrase: &[u8]) -> StorageResult<SecretMap> {
        let plain = unprotect_with_passphrase(blob, passphrase)?;
        let map = decode_map(&plain)?;
        for id in map.keys() {
            validate_id(id)?;
        }
        Ok(map)
    }

    /// Imports `entries` (from a protected export) and persists the store.
    /// Existing ids are replaced only when `overwrite` is set; returns the
    /// imported ids.
    pub fn import(&mut self, entries: SecretMap, overwrite: bool) -> StorageResult<Vec<String>> {
        if !overwrite && let Some(dup) = entries.keys().find(|k| self.entries.contains_key(*k)) {
            return Err(StorageError::Conflict(format!(
                "secret {dup} already exists"
            )));
        }
        for id in entries.keys() {
            validate_id(id)?;
        }
        let backup = self.entries.clone();
        let ids: Vec<String> = entries.keys().cloned().collect();
        self.entries.extend(entries);
        if let Err(e) = self.save() {
            self.entries = backup;
            return Err(e);
        }
        Ok(ids)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn fast() -> KdfParams {
        KdfParams {
            m_cost_kib: 64,
            t_cost: 1,
            p_cost: 1,
        }
    }

    const PASS: &[u8] = b"correct horse battery staple";

    #[test]
    fn master_key_parsing_and_loading() {
        let raw = [7u8; 32];
        assert!(MasterKey::parse(&raw).is_ok());
        let hexed = format!("{}\n", hex::encode(raw));
        let a = MasterKey::parse(hexed.as_bytes()).unwrap();
        let b = MasterKey::from_bytes(raw);
        assert_eq!(
            a.derive("x").unwrap().expose(),
            b.derive("x").unwrap().expose(),
            "hex and raw forms are the same key"
        );
        assert!(MasterKey::parse(b"short").is_err());
        assert!(MasterKey::parse(&[b'z'; 64]).is_err());

        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join(CREDENTIAL_NAME), raw).unwrap();
        let loaded = MasterKey::load_from_credentials_dir(dir.path()).unwrap();
        assert_eq!(
            loaded.derive("x").unwrap().expose(),
            b.derive("x").unwrap().expose()
        );
        assert!(MasterKey::load_from_path(&dir.path().join("missing")).is_err());
        assert_eq!(format!("{loaded:?}"), "MasterKey(***)");
    }

    #[test]
    fn master_key_from_credentials_env() {
        let dir = tempfile::tempdir().unwrap();
        let key = MasterKey::generate();
        std::fs::write(dir.path().join(CREDENTIAL_NAME), key.0.as_slice()).unwrap();
        let loaded =
            MasterKey::load_from_credentials_var(Some(dir.path().as_os_str().to_owned())).unwrap();
        assert_eq!(
            loaded.derive("a").unwrap().expose(),
            key.derive("a").unwrap().expose()
        );
        assert!(matches!(
            MasterKey::load_from_credentials_var(None),
            Err(StorageError::Key(_))
        ));
        // The real environment lookup either finds a credential or reports it missing.
        let _ = MasterKey::load_from_credentials();
    }

    #[test]
    fn subkeys_are_label_specific() {
        let m = MasterKey::generate();
        let a = m.derive(labels::INSPECTION_CA).unwrap();
        let b = m.derive(labels::SESSION).unwrap();
        assert_ne!(a.expose(), b.expose());
        assert_eq!(
            a.expose(),
            m.derive(labels::INSPECTION_CA).unwrap().expose()
        );
        assert_eq!(a.label(), "inspection-ca");
        assert!(format!("{a:?}").contains("***"));
        assert!(!format!("{a:?}").contains(&hex::encode(a.expose())));
        assert_ne!(
            MasterKey::generate()
                .derive(labels::APPROVAL)
                .unwrap()
                .expose(),
            m.derive(labels::APPROVAL).unwrap().expose()
        );
    }

    #[test]
    fn seal_open_tamper_wrong_key() {
        let m = MasterKey::generate();
        let k = m.derive(labels::INSPECTION_CA).unwrap();
        let sealed = k.seal(b"-----BEGIN PRIVATE KEY-----").unwrap();
        assert_eq!(
            &k.open(&sealed).unwrap()[..],
            b"-----BEGIN PRIVATE KEY-----"
        );
        // Random nonces: sealing twice differs.
        assert_ne!(sealed, k.seal(b"-----BEGIN PRIVATE KEY-----").unwrap());

        // Tampering with any ciphertext byte fails authentication.
        let mut bad = sealed.clone();
        let last = bad.len() - 1;
        bad[last] ^= 1;
        assert!(matches!(k.open(&bad), Err(StorageError::Decrypt)));
        let mut bad = sealed.clone();
        let idx = 6 + k.label().len() + NONCE_LEN;
        bad[idx] ^= 0x80;
        assert!(matches!(k.open(&bad), Err(StorageError::Decrypt)));

        // Wrong master key with the same label.
        let other = MasterKey::generate().derive(labels::INSPECTION_CA).unwrap();
        assert!(matches!(other.open(&sealed), Err(StorageError::Decrypt)));
        // Right master, wrong purpose.
        let wrong_label = m.derive(labels::SESSION).unwrap();
        assert!(matches!(
            wrong_label.open(&sealed),
            Err(StorageError::Container(_))
        ));
        // Malformed containers.
        assert!(matches!(k.open(b"xx"), Err(StorageError::Container(_))));
        let mut v2 = sealed.clone();
        v2[4] = 9;
        assert!(matches!(k.open(&v2), Err(StorageError::Container(_))));
        assert!(matches!(
            k.open(&sealed[..6 + k.label().len() + 4]),
            Err(StorageError::Container(_))
        ));
        let long = m.derive(&"x".repeat(300)).unwrap();
        assert!(matches!(long.seal(b"a"), Err(StorageError::Key(_))));
        assert!(matches!(long.open(b"VOPS"), Err(StorageError::Key(_))));
    }

    #[test]
    fn store_put_get_delete_persist() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("secrets.enc");
        let m = MasterKey::generate();
        let mut s = SecretStore::create(&path, &m).unwrap();
        assert!(s.ids().is_empty());
        s.put("opnsense-root-password", b"hunter2-but-longer".to_vec())
            .unwrap();
        s.put("pppoe-password", "pw").unwrap();
        assert!(s.contains("pppoe-password"));
        assert!(matches!(
            s.put("Bad Id", "x"),
            Err(StorageError::InvalidInput(_))
        ));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        // The plaintext does not appear in the file.
        let raw = std::fs::read(&path).unwrap();
        assert!(!raw.windows(7).any(|w| w == b"hunter2"));
        assert!(!raw.windows(6).any(|w| w == b"pppoe-"));

        let reopened = SecretStore::open(&path, &m).unwrap();
        assert_eq!(reopened.get("pppoe-password"), Some(&b"pw"[..]));
        assert_eq!(
            reopened.ids(),
            vec!["opnsense-root-password", "pppoe-password"]
        );
        assert_eq!(reopened.path(), path);
        let dbg = format!("{reopened:?}");
        assert!(dbg.contains("pppoe-password") && !dbg.contains("hunter2"));

        assert!(s.delete("pppoe-password").unwrap());
        assert!(!s.delete("pppoe-password").unwrap());
        assert_eq!(
            SecretStore::open(&path, &m).unwrap().get("pppoe-password"),
            None
        );

        // Wrong key and tampered file.
        assert!(matches!(
            SecretStore::open(&path, &MasterKey::generate()),
            Err(StorageError::Decrypt)
        ));
        let mut raw = std::fs::read(&path).unwrap();
        let mid = raw.len() / 2 + 10;
        raw[mid] ^= 0xff;
        std::fs::write(&path, &raw).unwrap();
        assert!(matches!(
            SecretStore::open(&path, &m),
            Err(StorageError::Decrypt)
        ));

        // Never silently replaced.
        assert!(matches!(
            SecretStore::create(&path, &m),
            Err(StorageError::Io { .. })
        ));
        assert!(SecretStore::open(dir.path().join("none"), &m).is_err());
    }

    #[test]
    fn failed_save_rolls_back_memory() {
        let dir = tempfile::tempdir().unwrap();
        let sub = dir.path().join("sub");
        std::fs::create_dir(&sub).unwrap();
        let path = sub.join("secrets.enc");
        let m = MasterKey::generate();
        let mut s = SecretStore::create(&path, &m).unwrap();
        s.put("a", "1").unwrap();
        std::fs::remove_dir_all(&sub).unwrap();
        assert!(s.put("b", "2").is_err());
        assert!(!s.contains("b"));
        assert!(s.put("a", "changed").is_err());
        assert_eq!(s.get("a"), Some(&b"1"[..]));
        assert!(s.delete("a").is_err());
        assert!(s.contains("a"));
        let mut extra = SecretMap::new();
        extra.insert("c".into(), Zeroizing::new(b"3".to_vec()));
        assert!(s.import(extra, true).is_err());
        assert!(!s.contains("c"));
    }

    #[test]
    fn protected_export_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let m = MasterKey::generate();
        let mut s = SecretStore::create(dir.path().join("s.enc"), &m).unwrap();
        s.put("api-key", "k").unwrap();
        s.put("api-secret", "s").unwrap();
        let blob = s.export_unchecked(None, PASS, fast()).unwrap();
        let map = SecretStore::read_protected_export(&blob, PASS).unwrap();
        assert_eq!(map.len(), 2);
        assert_eq!(&map["api-key"][..], b"k");

        let partial = s
            .export_unchecked(Some(&["api-secret"]), PASS, fast())
            .unwrap();
        let map = SecretStore::read_protected_export(&partial, PASS).unwrap();
        assert_eq!(map.keys().collect::<Vec<_>>(), vec!["api-secret"]);
        assert!(matches!(
            s.export_unchecked(Some(&["nope"]), PASS, fast()),
            Err(StorageError::NotFound(_))
        ));

        // Import into a store protected by a different master key.
        let mut other =
            SecretStore::create(dir.path().join("o.enc"), &MasterKey::generate()).unwrap();
        other.put("api-key", "old").unwrap();
        let map = SecretStore::read_protected_export(&blob, PASS).unwrap();
        assert!(matches!(
            other.import(map, false),
            Err(StorageError::Conflict(_))
        ));
        let map = SecretStore::read_protected_export(&blob, PASS).unwrap();
        assert_eq!(
            other.import(map, true).unwrap(),
            vec!["api-key", "api-secret"]
        );
        assert_eq!(other.get("api-key"), Some(&b"k"[..]));

        // Wrong passphrase, tampering, bad headers.
        assert!(matches!(
            SecretStore::read_protected_export(&blob, b"wrong passphrase!!"),
            Err(StorageError::Decrypt)
        ));
        let mut bad = blob.clone();
        bad[20] ^= 1; // salt byte (authenticated header)
        assert!(matches!(
            SecretStore::read_protected_export(&bad, PASS),
            Err(StorageError::Decrypt)
        ));
        let mut v = blob.clone();
        v[4] = 2;
        assert!(matches!(
            unprotect_with_passphrase(&v, PASS),
            Err(StorageError::Container(_))
        ));
        assert!(matches!(
            unprotect_with_passphrase(b"VOPX", PASS),
            Err(StorageError::Container(_))
        ));
        let mut huge = blob.clone();
        huge[5..9].copy_from_slice(&u32::MAX.to_be_bytes());
        assert!(matches!(
            unprotect_with_passphrase(&huge, PASS),
            Err(StorageError::Container(_))
        ));
        let mut tiny = blob.clone();
        tiny[5..9].copy_from_slice(&1u32.to_be_bytes());
        assert!(matches!(
            unprotect_with_passphrase(&tiny, PASS),
            Err(StorageError::Container(_))
        ));
        assert!(matches!(
            protect_unchecked(b"x", b"short", fast()),
            Err(StorageError::InvalidInput(_))
        ));
        assert_eq!(KdfParams::default().m_cost_kib, 65536);
    }

    #[test]
    fn weak_or_oversized_kdf_parameters_are_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = SecretStore::create(dir.path().join("s.enc"), &MasterKey::generate()).unwrap();
        s.put("k", "v").unwrap();
        let floor = KdfParams {
            m_cost_kib: KdfParams::MIN_PROTECT_M_COST_KIB,
            t_cost: KdfParams::MIN_PROTECT_T_COST,
            p_cost: 1,
        };
        assert!(KdfParams::default().validate_for_protect().is_ok());
        assert!(floor.validate_for_protect().is_ok());
        for weak in [
            fast(),
            KdfParams {
                m_cost_kib: floor.m_cost_kib - 1,
                ..floor
            },
            KdfParams { t_cost: 1, ..floor },
        ] {
            assert!(matches!(
                weak.validate_for_protect(),
                Err(StorageError::InvalidInput(_))
            ));
            assert!(matches!(
                s.export_protected(None, PASS, weak),
                Err(StorageError::InvalidInput(_))
            ));
            assert!(matches!(
                protect_with_passphrase(b"x", PASS, weak),
                Err(StorageError::InvalidInput(_))
            ));
        }
        for big in [
            KdfParams {
                m_cost_kib: KdfParams::MAX_M_COST_KIB + 1,
                ..floor
            },
            KdfParams {
                t_cost: KdfParams::MAX_T_COST + 1,
                ..floor
            },
            KdfParams {
                p_cost: KdfParams::MAX_P_COST + 1,
                ..floor
            },
        ] {
            assert!(matches!(
                big.validate_for_protect(),
                Err(StorageError::Container(_))
            ));
        }
        // An export at the floor round-trips through the public API.
        let blob = s.export_protected(None, PASS, floor).unwrap();
        let map = SecretStore::read_protected_export(&blob, PASS).unwrap();
        assert_eq!(&map["k"][..], b"v");
        let blob = protect_with_passphrase(b"payload", PASS, floor).unwrap();
        assert_eq!(
            &unprotect_with_passphrase(&blob, PASS).unwrap()[..],
            b"payload"
        );
        // A hostile header asking for more than 1 GiB or 8 lanes is refused
        // before any allocation.
        let mut hostile = blob.clone();
        hostile[5..9].copy_from_slice(&(2 * 1024 * 1024u32).to_be_bytes());
        assert!(matches!(
            unprotect_with_passphrase(&hostile, PASS),
            Err(StorageError::Container(_))
        ));
        let mut hostile = blob;
        hostile[13..17].copy_from_slice(&16u32.to_be_bytes());
        assert!(matches!(
            unprotect_with_passphrase(&hostile, PASS),
            Err(StorageError::Container(_))
        ));
    }

    #[test]
    fn cbor_decoding_rejects_malformed_maps() {
        let enc = |v: &Value| {
            let mut out = Vec::new();
            ciborium::into_writer(v, &mut out).unwrap();
            out
        };
        assert!(decode_map(&enc(&Value::Integer(1.into()))).is_err());
        assert!(
            decode_map(&enc(&Value::Map(vec![(
                Value::Integer(1.into()),
                Value::Bytes(vec![1])
            )])))
            .is_err()
        );
        assert!(
            decode_map(&enc(&Value::Map(vec![(
                Value::Text("a".into()),
                Value::Text("b".into())
            )])))
            .is_err()
        );
        assert!(decode_map(b"\xff\xff").is_err());
        // An export whose ids are invalid is rejected.
        let mut m = SecretMap::new();
        m.insert("BAD ID".into(), Zeroizing::new(vec![1]));
        let blob = protect_unchecked(&encode_map(&m).unwrap(), PASS, fast()).unwrap();
        assert!(matches!(
            SecretStore::read_protected_export(&blob, PASS),
            Err(StorageError::InvalidInput(_))
        ));
        let dir = tempfile::tempdir().unwrap();
        let mut s = SecretStore::create(dir.path().join("s"), &MasterKey::generate()).unwrap();
        assert!(s.import(m, true).is_err());
    }

    #[test]
    fn id_validation() {
        for ok in ["a", "pppoe-password", "guestd.mtls_key", "0"] {
            validate_id(ok).unwrap();
        }
        let long = "a".repeat(129);
        for bad in ["", "-a", ".a", "A", "a b", "a/b", long.as_str()] {
            assert!(validate_id(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn secret_wrapper_redacts() {
        let s = Secret::new(String::from("topsecret"));
        assert_eq!(format!("{s:?}"), "***");
        assert_eq!(format!("{s}"), "***");
        assert_eq!(s.expose(), "topsecret");
    }
}
