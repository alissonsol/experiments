//! Requirements: PRE-001, QUAL-001, MON-001, DAT-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a69eb6-bbb7-430e-bb7f-b35fe3d669ba
//!
//! Storage inventory: `/proc/self/mountinfo` parsing, filesystem capacity
//! through the [`FsStats`] trait (real `statvfs(3)` in
//! [`crate::sys::StatvfsStats`]) and block devices from `/sys/block`.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::sync::Mutex;

use serde::{Deserialize, Serialize};
use vop_domain::Bytes;

use crate::source::{FileSource, read_number, read_trimmed, udev_property};

/// One line of `mountinfo` (proc(5)).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MountEntry {
    /// Mount ID.
    pub mount_id: u32,
    /// Parent mount ID.
    pub parent_id: u32,
    /// `major:minor` of the backing device.
    pub dev: String,
    /// Root of the mount within the filesystem.
    pub root: String,
    /// Mount point (octal escapes decoded).
    pub mount_point: String,
    /// Per-mount options.
    pub mount_options: Vec<String>,
    /// Filesystem type.
    pub fs_type: String,
    /// Mount source (device or remote).
    pub source: String,
    /// Per-superblock options.
    pub super_options: Vec<String>,
}

impl MountEntry {
    /// Mounted read-only.
    pub fn read_only(&self) -> bool {
        self.mount_options.iter().any(|o| o == "ro")
    }

    /// Value of a superblock option (`hidepid=2` → `Some("2")`).
    pub fn super_option(&self, key: &str) -> Option<&str> {
        self.super_options
            .iter()
            .find_map(|o| o.strip_prefix(key).and_then(|r| r.strip_prefix('=')))
    }
}

/// Error parsing mountinfo.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("malformed mountinfo line {line}: {text:?}")]
pub struct MountInfoError {
    /// 1-based line number.
    pub line: usize,
    /// Offending text.
    pub text: String,
}

/// Decodes the octal escapes (`\040` space, `\011` tab, `\012` newline,
/// `\134` backslash) the kernel uses in mountinfo.
pub fn decode_mount_escapes(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\\'
            && i + 3 < b.len()
            && b[i + 1..i + 4].iter().all(|c| (b'0'..=b'7').contains(c))
        {
            let v = (b[i + 1] - b'0') as u32 * 64
                + (b[i + 2] - b'0') as u32 * 8
                + (b[i + 3] - b'0') as u32;
            if let Ok(byte) = u8::try_from(v) {
                out.push(byte);
                i += 4;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Parses mountinfo text.
pub fn parse_mountinfo(text: &str) -> Result<Vec<MountEntry>, MountInfoError> {
    let mut out = Vec::new();
    for (n, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let err = || MountInfoError {
            line: n + 1,
            text: line.chars().take(120).collect(),
        };
        let (left, right) = line.split_once(" - ").ok_or_else(err)?;
        let l: Vec<&str> = left.split(' ').collect();
        let r: Vec<&str> = right.split(' ').collect();
        if l.len() < 6 || r.len() < 2 {
            return Err(err());
        }
        out.push(MountEntry {
            mount_id: l[0].parse().map_err(|_| err())?,
            parent_id: l[1].parse().map_err(|_| err())?,
            dev: l[2].to_owned(),
            root: decode_mount_escapes(l[3]),
            mount_point: decode_mount_escapes(l[4]),
            mount_options: l[5].split(',').map(str::to_owned).collect(),
            fs_type: r[0].to_owned(),
            source: decode_mount_escapes(r[1]),
            super_options: r
                .get(2)
                .map(|s| s.split(',').map(str::to_owned).collect())
                .unwrap_or_default(),
        });
    }
    Ok(out)
}

/// Pseudo and memory filesystems that carry no persistent storage.
const PSEUDO_FS: [&str; 26] = [
    "proc",
    "sysfs",
    "devtmpfs",
    "devpts",
    "tmpfs",
    "ramfs",
    "cgroup",
    "cgroup2",
    "securityfs",
    "pstore",
    "efivarfs",
    "bpf",
    "configfs",
    "debugfs",
    "tracefs",
    "fusectl",
    "hugetlbfs",
    "mqueue",
    "autofs",
    "squashfs",
    "binfmt_misc",
    "rpc_pipefs",
    "nsfs",
    "overlay",
    "rootfs",
    "selinuxfs",
];

/// True for filesystems that represent storage (not pseudo, not snap
/// squashfs images, not user FUSE helpers).
pub fn is_storage_fs(fs_type: &str) -> bool {
    !PSEUDO_FS.contains(&fs_type) && !fs_type.starts_with("fuse.") && fs_type != "fuse"
}

/// True for network filesystems.
pub fn is_network_fs(fs_type: &str) -> bool {
    matches!(
        fs_type,
        "nfs" | "nfs4" | "cifs" | "smb3" | "smbfs" | "ceph" | "9p" | "glusterfs" | "afs"
    )
}

/// Capacity of a mounted filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FsCapacity {
    /// Total size.
    pub total: Bytes,
    /// Free space (including root-reserved blocks).
    pub free: Bytes,
    /// Space available to unprivileged users.
    pub available: Bytes,
}

/// Filesystem capacity query (`statvfs`).
pub trait FsStats: Send + Sync {
    /// Capacity of the filesystem containing `path`.
    fn stat(&self, path: &str) -> io::Result<FsCapacity>;
}

/// In-memory [`FsStats`]; paths without an entry fail with `NotFound`.
#[derive(Debug, Default)]
pub struct FakeFsStats {
    map: Mutex<BTreeMap<String, FsCapacity>>,
}

impl FakeFsStats {
    /// Empty.
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds an entry (`total`, `available` in bytes; free = available).
    pub fn with(self, path: &str, total: u64, available: u64) -> Self {
        if let Ok(mut m) = self.map.lock() {
            m.insert(
                path.to_owned(),
                FsCapacity {
                    total: Bytes(total),
                    free: Bytes(available),
                    available: Bytes(available),
                },
            );
        }
        self
    }
}

impl FsStats for FakeFsStats {
    fn stat(&self, path: &str) -> io::Result<FsCapacity> {
        self.map
            .lock()
            .ok()
            .and_then(|m| m.get(path).copied())
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("{path}: no such filesystem"),
                )
            })
    }
}

/// One storage filesystem with its capacity.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Filesystem {
    /// Mount point.
    pub mount_point: String,
    /// Filesystem type.
    pub fs_type: String,
    /// Source device or remote.
    pub source: String,
    /// `major:minor`.
    pub dev: String,
    /// Mounted read-only.
    pub read_only: bool,
    /// Network filesystem.
    pub network: bool,
    /// Capacity, when `statvfs` succeeded.
    pub capacity: Option<FsCapacity>,
    /// `statvfs` error, if any.
    pub error: Option<String>,
}

/// Selects storage filesystems from mountinfo (deduplicating bind mounts of
/// the same device and root) and queries their capacity.
pub fn collect_filesystems(mounts: &[MountEntry], stats: &dyn FsStats) -> Vec<Filesystem> {
    let mut seen = BTreeSet::new();
    let mut out = Vec::new();
    for m in mounts.iter().filter(|m| is_storage_fs(&m.fs_type)) {
        if !seen.insert((m.dev.clone(), m.root.clone())) {
            continue;
        }
        let (capacity, error) = match stats.stat(&m.mount_point) {
            Ok(c) => (Some(c), None),
            Err(e) => (None, Some(e.to_string())),
        };
        out.push(Filesystem {
            mount_point: m.mount_point.clone(),
            fs_type: m.fs_type.clone(),
            source: m.source.clone(),
            dev: m.dev.clone(),
            read_only: m.read_only(),
            network: is_network_fs(&m.fs_type),
            capacity,
            error,
        });
    }
    out
}

/// The mount containing `path` (longest mount-point prefix; the last such
/// mount wins, as later mounts shadow earlier ones).
pub fn mount_for_path<'a>(mounts: &'a [MountEntry], path: &str) -> Option<&'a MountEntry> {
    let covers = |mp: &str| {
        mp == "/"
            || path == mp
            || path
                .strip_prefix(mp)
                .is_some_and(|rest| rest.starts_with('/'))
    };
    let mut best: Option<&MountEntry> = None;
    for m in mounts.iter().filter(|m| covers(&m.mount_point)) {
        if best.is_none_or(|b| m.mount_point.len() >= b.mount_point.len()) {
            best = Some(m);
        }
    }
    best
}

/// Block device class from its kernel name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BlockKind {
    /// NVMe namespace.
    Nvme,
    /// SCSI/SATA/USB disk (`sd*`).
    Scsi,
    /// virtio-blk (`vd*`).
    Virtio,
    /// SD/eMMC.
    Mmc,
    /// device-mapper (LVM, LUKS).
    DeviceMapper,
    /// Software RAID.
    Md,
    /// Anything else.
    Other,
}

impl BlockKind {
    /// Classifies a `/sys/block` name.
    pub fn from_name(name: &str) -> Self {
        if name.starts_with("nvme") {
            Self::Nvme
        } else if name.starts_with("sd") {
            Self::Scsi
        } else if name.starts_with("vd") {
            Self::Virtio
        } else if name.starts_with("mmcblk") {
            Self::Mmc
        } else if name.starts_with("dm-") {
            Self::DeviceMapper
        } else if name.starts_with("md") {
            Self::Md
        } else {
            Self::Other
        }
    }
}

/// A partition of a block device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Partition {
    /// Kernel name.
    pub name: String,
    /// Size.
    pub size: Bytes,
    /// Filesystem type from the udev database (`ID_FS_TYPE`: `vfat`,
    /// `ext4`, `ntfs`, `LVM2_member`, ...), best effort.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fs_type: Option<String>,
    /// GPT partition type GUID or MBR type (`ID_PART_ENTRY_TYPE`), best
    /// effort.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub part_type: Option<String>,
}

/// GPT type of a Microsoft basic data partition (NTFS, exFAT, FAT data).
pub const GPT_MICROSOFT_BASIC_DATA: &str = "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7";
/// GPT type of the Microsoft reserved partition.
pub const GPT_MICROSOFT_RESERVED: &str = "e3c9e316-0b5c-4db8-817d-f92df00215ae";
/// GPT type of the Windows recovery environment partition.
pub const GPT_WINDOWS_RECOVERY: &str = "de94bba4-06d1-4d40-a16a-bfd50179d6ac";

impl Partition {
    /// Evidence of a Windows installation on this partition, as a short
    /// label: an NTFS filesystem, the Windows recovery or Microsoft
    /// reserved partition type, or the Microsoft basic data type when the
    /// filesystem is unknown. A basic data partition with a known other
    /// filesystem is not evidence: exFAT/FAT data partitions and the
    /// ISO9660 partition of Ubuntu's own hybrid installer image use that
    /// type too.
    pub fn windows_evidence(&self) -> Option<&'static str> {
        let pt = self.part_type.as_deref().map(str::to_ascii_lowercase);
        match (self.fs_type.as_deref(), pt.as_deref()) {
            (Some("ntfs"), _) => Some("ntfs"),
            (_, Some(GPT_WINDOWS_RECOVERY)) => Some("windows_recovery"),
            (_, Some(GPT_MICROSOFT_RESERVED)) => Some("microsoft_reserved"),
            (None, Some(GPT_MICROSOFT_BASIC_DATA)) => Some("microsoft_basic_data"),
            _ => None,
        }
    }
}

/// Reads the udev record of a partition (`/run/udev/data/b<major:minor>`,
/// the number from `<dir>/dev`): filesystem type and partition type.
fn partition_types(files: &dyn FileSource, dir: &str) -> (Option<String>, Option<String>) {
    let Some(dev) = read_trimmed(files, &format!("{dir}/dev")) else {
        return (None, None);
    };
    match files.read_to_string(&format!("/run/udev/data/b{dev}")) {
        Ok(t) => (
            udev_property(&t, "ID_FS_TYPE"),
            udev_property(&t, "ID_PART_ENTRY_TYPE"),
        ),
        Err(_) => (None, None),
    }
}

/// A block device from `/sys/block`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockDevice {
    /// Kernel name (`nvme0n1`).
    pub name: String,
    /// Class.
    pub kind: BlockKind,
    /// Size.
    pub size: Bytes,
    /// Rotational media (`None` when unknown).
    pub rotational: Option<bool>,
    /// Removable media.
    pub removable: bool,
    /// Read-only.
    pub read_only: bool,
    /// Model string.
    pub model: Option<String>,
    /// device-mapper name (`dm/name`).
    pub dm_name: Option<String>,
    /// World-wide identifier (`wwid` or `device/wwid`: NVMe EUI/NGUID,
    /// SCSI/ATA NAA or T10 ID), stable across reboots.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub wwid: Option<String>,
    /// Serial number (`device/serial` or virtio `serial`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    /// Partitions.
    pub partitions: Vec<Partition>,
}

impl BlockDevice {
    /// Identifier that does not depend on kernel enumeration order:
    /// `wwid:<wwid>`, else `serial:<model>/<serial>`, else `dm:<name>` for
    /// device-mapper devices, else `name:<kernel name>` (unstable; used
    /// only when the hardware exposes no identifier).
    pub fn stable_id(&self) -> String {
        if let Some(w) = &self.wwid {
            format!("wwid:{w}")
        } else if let Some(sn) = &self.serial {
            format!("serial:{}/{sn}", self.model.as_deref().unwrap_or_default())
        } else if let Some(dm) = &self.dm_name {
            format!("dm:{dm}")
        } else {
            format!("name:{}", self.name)
        }
    }
}

/// Lists block devices from `/sys/block`. Loop, RAM and zram devices and
/// zero-sized devices (empty card readers or optical drives) are skipped.
pub fn collect_block_devices(files: &dyn FileSource) -> io::Result<Vec<BlockDevice>> {
    let mut out = Vec::new();
    for name in files.read_dir("/sys/block")? {
        if ["loop", "ram", "zram"].iter().any(|p| name.starts_with(p)) {
            continue;
        }
        let base = format!("/sys/block/{name}");
        let sectors: u64 = read_number(files, &format!("{base}/size")).unwrap_or(0);
        if sectors == 0 {
            continue;
        }
        let flag = |rel: &str| read_number::<u8>(files, &format!("{base}/{rel}")).map(|v| v != 0);
        let partitions = files
            .read_dir(&base)
            .unwrap_or_default()
            .into_iter()
            .filter(|p| {
                p.starts_with(name.as_str()) && files.exists(&format!("{base}/{p}/partition"))
            })
            .map(|p| {
                let (fs_type, part_type) = partition_types(files, &format!("{base}/{p}"));
                Partition {
                    size: Bytes(
                        read_number::<u64>(files, &format!("{base}/{p}/size"))
                            .unwrap_or(0)
                            .saturating_mul(512),
                    ),
                    name: p,
                    fs_type,
                    part_type,
                }
            })
            .collect();
        out.push(BlockDevice {
            kind: BlockKind::from_name(&name),
            size: Bytes(sectors.saturating_mul(512)),
            rotational: flag("queue/rotational"),
            removable: flag("removable").unwrap_or(false),
            read_only: flag("ro").unwrap_or(false),
            model: read_trimmed(files, &format!("{base}/device/model")),
            dm_name: read_trimmed(files, &format!("{base}/dm/name")),
            wwid: read_trimmed(files, &format!("{base}/wwid"))
                .or_else(|| read_trimmed(files, &format!("{base}/device/wwid"))),
            serial: read_trimmed(files, &format!("{base}/device/serial"))
                .or_else(|| read_trimmed(files, &format!("{base}/serial"))),
            partitions,
            name,
        });
    }
    Ok(out)
}

/// Storage inventory.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct StorageInfo {
    /// Block devices.
    pub block_devices: Vec<BlockDevice>,
    /// Storage filesystems.
    pub filesystems: Vec<Filesystem>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::source::FakeFiles;

    const MI: &str = include_str!("../tests/fixtures/mountinfo.desktop");

    #[test]
    fn parses_mountinfo_fixture() {
        let m = parse_mountinfo(MI).unwrap();
        assert_eq!(m.len(), 29);
        let root = m.iter().find(|e| e.mount_point == "/").unwrap();
        assert_eq!(
            (
                root.fs_type.as_str(),
                root.source.as_str(),
                root.dev.as_str()
            ),
            ("ext4", "/dev/nvme0n1p4", "259:4")
        );
        assert!(!root.read_only());
        let vm = m.iter().find(|e| e.fs_type == "xfs").unwrap();
        assert_eq!(vm.mount_point, "/srv/vm data");
        let proc_ = m.iter().find(|e| e.fs_type == "proc").unwrap();
        assert_eq!(proc_.super_option("hidepid"), None);
        let tmp = m.iter().find(|e| e.mount_point == "/tmp").unwrap();
        assert_eq!(tmp.super_option("size"), Some("14959892k"));
    }

    #[test]
    fn mountinfo_errors_and_escapes() {
        assert!(parse_mountinfo("1 2 3\n").is_err());
        assert!(parse_mountinfo("x 1 0:1 / / rw - ext4 /dev/a rw\n").is_err());
        assert!(parse_mountinfo("1 x 0:1 / / rw - ext4 /dev/a rw\n").is_err());
        assert!(parse_mountinfo("1 1 0:1 / / rw - ext4\n").is_err());
        let e = parse_mountinfo("\n1 1 0:1 / /a rw - ext4 /dev/a\n").unwrap();
        assert!(e[0].super_options.is_empty());
        assert_eq!(decode_mount_escapes(r"a\040b\011c\134d\0"), "a b\tc\\d\\0");
        assert_eq!(decode_mount_escapes(r"x\999"), r"x\999");
        assert_eq!(decode_mount_escapes(r"x\777"), r"x\777");
    }

    #[test]
    fn filesystems_with_capacity() {
        let m = parse_mountinfo(MI).unwrap();
        let stats = FakeFsStats::new()
            .with("/", 1_000_000_000_000, 400_000_000_000)
            .with("/boot/efi", 1_000_000_000, 900_000_000)
            .with("/srv/vm data", 2_000_000_000_000, 1_900_000_000_000);
        let fs = collect_filesystems(&m, &stats);
        let points: Vec<_> = fs.iter().map(|f| f.mount_point.as_str()).collect();
        // bind mount of a different root on the same device is kept;
        // pseudo, tmpfs, squashfs and fuse.portal are excluded.
        assert_eq!(
            points,
            vec![
                "/",
                "/boot/efi",
                "/srv/vm data",
                "/mnt/bind",
                "/mnt/nas",
                "/var/lib/backup"
            ]
        );
        assert_eq!(fs[0].capacity.unwrap().available, Bytes(400_000_000_000));
        assert!(fs[4].network && fs[4].capacity.is_none() && fs[4].error.is_some());
        assert!(fs[5].read_only);
        // duplicate bind mount of the same root is dropped
        let mut dup = m.clone();
        dup.push(MountEntry {
            mount_point: "/again".into(),
            ..m[1].clone()
        });
        assert_eq!(collect_filesystems(&dup, &stats).len(), 6);
    }

    #[test]
    fn mount_lookup() {
        let m = parse_mountinfo(MI).unwrap();
        assert_eq!(
            mount_for_path(&m, "/var/lib/vopnsense")
                .unwrap()
                .mount_point,
            "/"
        );
        assert_eq!(mount_for_path(&m, "/srv/vm data/x").unwrap().fs_type, "xfs");
        assert_eq!(
            mount_for_path(&m, "/srv/vm datax").unwrap().mount_point,
            "/"
        );
        assert_eq!(mount_for_path(&m, "/boot/efi").unwrap().fs_type, "vfat");
        assert!(mount_for_path(&[], "/x").is_none());
        assert!(is_network_fs("nfs4") && !is_network_fs("ext4"));
        assert!(!is_storage_fs("fuse") && is_storage_fs("zfs"));
    }

    #[test]
    fn block_devices() {
        let f = FakeFiles::new()
            .file("/sys/block/nvme0n1/size", "2000409264\n")
            .file("/sys/block/nvme0n1/queue/rotational", "0\n")
            .file("/sys/block/nvme0n1/removable", "0\n")
            .file("/sys/block/nvme0n1/ro", "0\n")
            .file(
                "/sys/block/nvme0n1/device/model",
                "KINGSTON OM8TAP41024K1-A00              \n",
            )
            .file("/sys/block/nvme0n1/wwid", "eui.0026b7683c5a1e25\n")
            .file("/sys/block/nvme0n1/device/serial", "50026B7683C5A1E2    \n")
            .file("/sys/block/sda/device/model", "ST4000VN006-3CW1\n")
            .file("/sys/block/sda/device/serial", "ZW62A1B3\n")
            .file("/sys/block/vda/size", "41943040\n")
            .file("/sys/block/vda/serial", "vop-data\n")
            .file("/sys/block/nvme0n1/nvme0n1p1/partition", "1\n")
            .file("/sys/block/nvme0n1/nvme0n1p1/size", "2201600\n")
            .file("/sys/block/nvme0n1/nvme0n1p1/dev", "259:1\n")
            .file(
                "/run/udev/data/b259:1",
                "E:ID_FS_TYPE=vfat\nE:ID_PART_ENTRY_TYPE=c12a7328-f81f-11d2-ba4b-00a0c93ec93b\n",
            )
            .file("/sys/block/nvme0n1/nvme0n1p4/partition", "4\n")
            .file("/sys/block/nvme0n1/nvme0n1p4/size", "1998204928\n")
            .file("/sys/block/nvme0n1/nvme0n1p4/dev", "259:4\n")
            .file(
                "/run/udev/data/b259:4",
                "E:ID_FS_TYPE=ntfs\nE:ID_PART_ENTRY_TYPE=EBD0A0A2-B9E5-4433-87C0-68B6B72699C7\n",
            )
            .dir("/sys/block/nvme0n1/holders")
            .file("/sys/block/sda/size", "7814037168\n")
            .file("/sys/block/sda/queue/rotational", "1\n")
            .file("/sys/block/sda/removable", "0\n")
            .file("/sys/block/sda/ro", "1\n")
            .file("/sys/block/dm-0/size", "1000\n")
            .file("/sys/block/dm-0/dm/name", "vg0-root\n")
            .file("/sys/block/loop0/size", "8\n")
            .file("/sys/block/sr0/size", "0\n")
            .file("/sys/block/zram0/size", "100\n");
        let d = collect_block_devices(&f).unwrap();
        let names: Vec<_> = d.iter().map(|b| b.name.as_str()).collect();
        assert_eq!(names, vec!["dm-0", "nvme0n1", "sda", "vda"]);
        let ids: Vec<_> = d.iter().map(BlockDevice::stable_id).collect();
        assert_eq!(
            ids,
            vec![
                "dm:vg0-root",
                "wwid:eui.0026b7683c5a1e25",
                "serial:ST4000VN006-3CW1/ZW62A1B3",
                "serial:/vop-data"
            ]
        );
        let bare = BlockDevice {
            wwid: None,
            serial: None,
            dm_name: None,
            ..d[1].clone()
        };
        assert_eq!(bare.stable_id(), "name:nvme0n1");
        let nvme = &d[1];
        assert_eq!(nvme.kind, BlockKind::Nvme);
        assert_eq!(nvme.size, Bytes(2_000_409_264 * 512));
        assert_eq!(nvme.rotational, Some(false));
        assert_eq!(nvme.model.as_deref(), Some("KINGSTON OM8TAP41024K1-A00"));
        assert_eq!(nvme.partitions.len(), 2);
        assert_eq!(
            nvme.partitions[0],
            Partition {
                name: "nvme0n1p1".into(),
                size: Bytes(2_201_600 * 512),
                fs_type: Some("vfat".into()),
                part_type: Some("c12a7328-f81f-11d2-ba4b-00a0c93ec93b".into()),
            }
        );
        assert_eq!(nvme.partitions[0].windows_evidence(), None);
        assert_eq!(nvme.partitions[1].windows_evidence(), Some("ntfs"));
        let p = |fs: Option<&str>, pt: &str| Partition {
            name: "x".into(),
            size: Bytes(0),
            fs_type: fs.map(str::to_owned),
            part_type: Some(pt.into()),
        };
        assert_eq!(
            p(None, GPT_WINDOWS_RECOVERY).windows_evidence(),
            Some("windows_recovery")
        );
        // basic data counts only with an unknown filesystem: FAT, exFAT
        // and the installer's ISO9660 partition use the type as well
        assert_eq!(
            p(None, GPT_MICROSOFT_BASIC_DATA).windows_evidence(),
            Some("microsoft_basic_data")
        );
        for fs in ["vfat", "exfat", "iso9660"] {
            assert_eq!(
                p(Some(fs), GPT_MICROSOFT_BASIC_DATA).windows_evidence(),
                None,
                "{fs}"
            );
        }
        assert_eq!(
            p(Some("ntfs"), GPT_MICROSOFT_BASIC_DATA).windows_evidence(),
            Some("ntfs")
        );
        assert_eq!(
            p(None, GPT_MICROSOFT_RESERVED).windows_evidence(),
            Some("microsoft_reserved")
        );
        // no dev number or no udev record: unknown types
        assert_eq!(d[0].partitions.len(), 0);
        assert_eq!(d[2].rotational, Some(true));
        assert!(d[2].read_only);
        assert_eq!(d[0].kind, BlockKind::DeviceMapper);
        assert_eq!(d[0].dm_name.as_deref(), Some("vg0-root"));
        assert_eq!(d[0].rotational, None);
        assert!(collect_block_devices(&FakeFiles::new()).is_err());
        for (n, k) in [
            ("vda", BlockKind::Virtio),
            ("mmcblk0", BlockKind::Mmc),
            ("md0", BlockKind::Md),
            ("xyz", BlockKind::Other),
        ] {
            assert_eq!(BlockKind::from_name(n), k);
        }
    }

    #[test]
    fn fake_stats_missing() {
        assert_eq!(
            FakeFsStats::new().stat("/").unwrap_err().kind(),
            io::ErrorKind::NotFound
        );
    }
}
