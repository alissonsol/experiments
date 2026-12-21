//! Requirements: AV-002, PRE-003, NET-009
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42196db5-9446-4a6d-bb25-1e79541c2a11
//!
//! The VM cannot use FreshClam until its WAN link comes up, but clamd
//! must pass verification before that happens. Stage signed databases in
//! the same guest-only repository as the packages. The guest checks both
//! the digest delivered via the console and the ClamAV vendor signature.

use super::{DesiredConfig, PKGCACHE_DIR, ProvisionError, Reporter};
use sha2::{Digest, Sha256};
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const SEED: &str = "/var/lib/vopnsense/clamav-seed";
const FILES: [&str; 3] = ["main.cvd", "daily.cvd", "bytecode.cvd"];
const MAX_CVD: u64 = 256 << 20;
type Digests = [[u8; 32]; 3];

pub(crate) async fn prepare(
    root: &Path,
    cfg: &DesiredConfig,
    report: &Reporter,
) -> Result<Option<Digests>, ProvisionError> {
    if cfg.av.approved_limits.is_none() {
        return Ok(None);
    }
    let root = root.to_owned();
    let hashes = tokio::task::spawn_blocking(move || stage(&root, Path::new(SEED), 0))
        .await
        .map_err(|e| ProvisionError::Antivirus(e.to_string()))?
        .map_err(|e| {
            ProvisionError::Antivirus(format!(
                "{e}. Run scripts/host/prepare-antivirus.sh before retrying"
            ))
        })?;
    if hashes.is_some() {
        report("three ClamAV databases staged for verification by the guest".into());
    } else {
        // An existing VM may already have fresh signatures of its own.
        report("no offline ClamAV databases staged. A guest without signatures needs scripts/host/prepare-antivirus.sh before activation".into());
    }
    Ok(hashes)
}

fn stage(root: &Path, source: &Path, owner: u32) -> Result<Option<Digests>, String> {
    let dir = match source.symlink_metadata() {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e.to_string()),
    };
    if !dir.is_dir() || dir.uid() != owner || dir.mode() & 0o022 != 0 {
        return Err("unsafe ClamAV seed directory".into());
    }
    let cache = root.join(PKGCACHE_DIR).join("clamav");
    fs::create_dir_all(&cache).map_err(|e| e.to_string())?;
    if !cache
        .symlink_metadata()
        .map_err(|e| e.to_string())?
        .is_dir()
    {
        return Err("unsafe ClamAV cache directory".into());
    }
    let mut hashes = [[0; 32]; 3];
    for (name, hash) in FILES.into_iter().zip(&mut hashes) {
        let path = source.join(name);
        let err = |e: std::io::Error| format!("{name}: {e}");
        let m = path.symlink_metadata().map_err(err)?;
        if !m.is_file()
            || m.uid() != owner
            || m.mode() & 0o022 != 0
            || !(513..=MAX_CVD).contains(&m.len())
        {
            return Err(format!("unsafe or invalid ClamAV database {name}"));
        }
        let data = fs::read(path).map_err(err)?;
        if !data.starts_with(b"ClamAV-VDB:") || data.len() as u64 != m.len() {
            return Err(format!("invalid ClamAV database header or size for {name}"));
        }
        *hash = Sha256::digest(&data).into();
        vop_storage::atomic::atomic_write(&cache.join(name), &data).map_err(|e| e.to_string())?;
    }
    Ok(Some(hashes))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::{PermissionsExt, symlink};

    #[test]
    fn publishes_only_expected_databases_in_console_order() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        let seed = root.join("seed");
        let owner = root.metadata().unwrap().uid();
        assert_eq!(stage(root, &seed, owner).unwrap(), None);
        fs::create_dir(&seed).unwrap();
        fs::set_permissions(&seed, fs::Permissions::from_mode(0o755)).unwrap();
        assert!(stage(root, &seed, owner).is_err());
        for name in FILES {
            let mut data = format!("ClamAV-VDB:{name}").into_bytes();
            data.resize(600, 0);
            fs::write(seed.join(name), data).unwrap();
            fs::set_permissions(seed.join(name), fs::Permissions::from_mode(0o644)).unwrap();
        }
        fs::write(seed.join("freshclam.dat"), "private").unwrap();
        let hashes = stage(root, &seed, owner).unwrap().unwrap();
        let cache = root.join(PKGCACHE_DIR).join("clamav");
        assert_eq!(cache.read_dir().unwrap().count(), 3);
        for (name, hash) in FILES.into_iter().zip(hashes) {
            let bytes = fs::read(seed.join(name)).unwrap();
            assert_eq!(fs::read(cache.join(name)).unwrap(), bytes);
            assert_eq!(hash, <[u8; 32]>::from(Sha256::digest(bytes)));
        }
        let path = seed.join("main.cvd");
        fs::write(&path, [0; 600]).unwrap();
        assert!(stage(root, &seed, owner).is_err());
        fs::remove_file(&path).unwrap();
        symlink(seed.join("daily.cvd"), &path).unwrap();
        assert!(stage(root, &seed, owner).is_err());
        fs::set_permissions(&seed, fs::Permissions::from_mode(0o775)).unwrap();
        assert!(stage(root, &seed, owner).is_err());
    }
}
