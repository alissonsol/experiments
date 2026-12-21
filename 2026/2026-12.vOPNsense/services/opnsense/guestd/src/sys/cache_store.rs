//! Requirements: CACHE-005, CACHE-008, MON-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42b6a359-ba11-49f5-a8b6-a430899814c3
//!
//! A short-lived child runs the storage probe as Squid. The agent can
//! write as root even when the proxy cannot. Keep every operation on the
//! cache volume in the timeout-bounded child.

use super::enroll_isolation::{drop_identity, unprivileged_user};
use crate::aclhelper::{ADMISSION_TABLE, AclSnapshot, SNAPSHOT_VERSION, snapshot_path};
use crate::cache_admission::admission_entries;
use crate::config::DEFAULT_CONFIG_PATH;
use anyhow::{Context, ensure};
use nix::fcntl::{OFlag, open, openat};
use nix::sys::stat::Mode;
use nix::sys::statvfs::fstatvfs;
use nix::unistd::{UnlinkatFlags, unlinkat};
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use uuid::Uuid;
use vop_cache::squid_cache_conf::{CACHE_DIR_PARENT, CACHE_MOUNT, validate_cache_dir_path};
use vop_contracts::guest::CacheAdmissionState;

/// Entry point for the hidden worker. It accepts only a generated cache
/// directory, never a probe filename or an arbitrary write destination.
pub fn check_as_squid(generation: &str, size_mib: u64) -> anyhow::Result<String> {
    drop_identity(unprivileged_user("squid")?)?;
    validate_cache_dir_path(generation)?;
    // Follow exactly the same snapshot lookup as the Squid ACL helper.
    let snapshot = snapshot_path(Path::new(DEFAULT_CONFIG_PATH)).map_err(anyhow::Error::msg)?;
    require_admission(&snapshot)?;
    let name = generation
        .strip_prefix(CACHE_DIR_PARENT)
        .ok_or_else(|| anyhow::anyhow!("invalid cache generation"))?;
    // Same optional second virtio disk as rc.d/vop_guestd. When it is
    // attached, a directory on the parent filesystem is not the store.
    let dedicated = Path::new("/dev/vtbd1").try_exists()?;
    check_store(Path::new(CACHE_MOUNT), name, size_mib, dedicated)
}

fn require_admission(path: &Path) -> anyhow::Result<()> {
    let file = File::open(path).context("admission snapshot unavailable to Squid")?;
    let snapshot: AclSnapshot =
        serde_json::from_reader(file.take(16 << 20)).context("invalid cache admission snapshot")?;
    let allow = admission_entries(CacheAdmissionState::Allow);
    anyhow::ensure!(
        snapshot.version == SNAPSHOT_VERSION
            && snapshot
                .tables
                .get(ADMISSION_TABLE)
                .is_some_and(|table| allow.iter().all(|ip| table.contains(ip))),
        "cache admission stopped or ACL snapshot incomplete"
    );
    Ok(())
}

fn check_store(
    root: &Path,
    generation: &str,
    size_mib: u64,
    dedicated: bool,
) -> anyhow::Result<String> {
    let flags = OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
    let mount = File::from(open(root, flags, Mode::empty()).context("cache mount unavailable")?);
    let dev = mount.metadata()?.dev();
    let mounted = dev
        != root
            .parent()
            .context("missing cache parent")?
            .metadata()?
            .dev();
    ensure!(!dedicated || mounted, "dedicated cache disk is not mounted");
    // Use an initialized aufs bucket on the same volume. Never create
    // missing directories, follow symlinks or open a Squid object's name.
    let mut dir = mount;
    for component in [generation, "00", "00"] {
        dir = File::from(
            openat(&dir, component, flags, Mode::empty()).context("cache bucket unavailable")?,
        );
        ensure!(
            dir.metadata()?.dev() == dev,
            "cache bucket on unexpected filesystem"
        );
    }
    let fs = fstatvfs(&dir)?;
    let bytes = fs.fragment_size();
    let total = fs.blocks().saturating_mul(bytes);
    let free = fs.blocks_available().saturating_mul(bytes);
    ensure!(
        size_mib > 0 && size_mib <= total >> 20,
        "configured cache exceeds backing filesystem"
    );
    ensure!(free >= 4096, "cache filesystem full");

    let name = format!(".vop-check-{}", Uuid::new_v4().simple());
    let mut file = File::from(
        openat(
            &dir,
            name.as_str(),
            OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_RDWR | OFlag::O_CLOEXEC | OFlag::O_NOFOLLOW,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )
        .context("cache write probe creation failed")?,
    );
    // The descriptor stays valid, even when the parent times out and
    // kills this worker mid-write the kernel will reclaim all space.
    unlinkat(&dir, name.as_str(), UnlinkatFlags::NoRemoveDir)?;
    let nonce = Uuid::new_v4();
    file.write_all(nonce.as_bytes())?;
    file.sync_all()?;
    file.rewind()?;
    let mut readback = [0; 16];
    file.read_exact(&mut readback)?;
    ensure!(&readback == nonce.as_bytes(), "cache readback mismatch");
    let volume = if mounted { "mounted" } else { "shared" };
    Ok(format!("{volume} filesystem, {} MiB available", free >> 20))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn requires_current_allow_snapshot_for_both_address_families() {
        let tmp = tempfile::tempdir().expect("temp");
        let path = tmp.path().join("tables.json");
        assert!(require_admission(&path).is_err());
        let mut snapshot = AclSnapshot::default();
        for (version, state, ok) in [
            (0, CacheAdmissionState::Allow, false),
            (SNAPSHOT_VERSION, CacheAdmissionState::Stop, false),
            (SNAPSHOT_VERSION, CacheAdmissionState::Allow, true),
        ] {
            snapshot.version = version;
            snapshot
                .tables
                .insert(ADMISSION_TABLE.to_owned(), admission_entries(state));
            fs::write(&path, serde_json::to_vec(&snapshot).expect("json")).expect("write");
            assert_eq!(require_admission(&path).is_ok(), ok);
        }
    }

    #[test]
    fn checks_initialized_store_without_modifying_entries_or_following_links() {
        let tmp = tempfile::tempdir().expect("temp");
        let mount = tmp.path().join("cache");
        let bucket = mount.join("g0/00/00");
        assert!(check_store(&mount, "g0", 1, false).is_err());
        fs::create_dir_all(&bucket).expect("bucket");
        let object = bucket.join("01234567");
        fs::write(&object, "original").expect("write");
        let detail = check_store(&mount, "g0", 1, false).expect("live store");
        assert!(detail.contains("shared"));
        assert!(check_store(&mount, "g0", 1, true).is_err());
        assert!(check_store(&mount, "g0", u64::MAX, false).is_err());
        assert!(check_store(&mount, "g0", 0, false).is_err());
        std::os::unix::fs::symlink(mount.join("g0"), mount.join("g1")).expect("link");
        assert!(check_store(&mount, "g1", 1, false).is_err());
        assert_eq!(fs::read_dir(bucket).expect("ls").count(), 1);
        assert_eq!(fs::read_to_string(object).expect("object"), "original");
    }
}
