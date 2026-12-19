//! Requirements: VM-004, CACHE-005, IMG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42cfdfe5-3d41-4b90-a961-b1fbe092323a
//! Disk preparation plans (design 10.1, 18.1): the system disk is converted
//! from the verified OPNsense image to qcow2 and grown to the approved size;
//! the cache disk is a raw file preallocated with `fallocate`; cache growth
//! (operator-approved) extends the file, tells a running domain with
//! `virsh blockresize` and asks the guest to `growfs`.
//!
//! Plans are pure lists of fixed-argv commands; [`execute_plan`] runs them
//! through a [`CommandRunner`]. Disks are only ever created or grown, never
//! shrunk, overwritten or deleted: the system disk is converted into a
//! temporary `<target>.partial` in the same directory and published with a
//! hard link that fails if the target exists (FAIL-006: no loss of data).

use crate::command::{CommandOutput, CommandRunner, CommandSpec, validate_abs_path};
use crate::error::{VirtError, VirtResult};
use crate::virsh_cli::{LIBVIRT_URI, VIRSH};
use serde::Deserialize;
use std::path::Path;
use std::time::Duration;
use uuid::Uuid;
use vop_domain::units::Bytes;

/// `qemu-img` on Ubuntu 26.04 (`qemu-utils`).
pub const QEMU_IMG: &str = "/usr/bin/qemu-img";
/// `fallocate` (util-linux).
pub const FALLOCATE: &str = "/usr/bin/fallocate";
/// `ln` (coreutils): without `-f` it never replaces an existing file.
pub const LN: &str = "/usr/bin/ln";
/// `rm` (coreutils), only used on the temporary conversion file.
pub const RM: &str = "/usr/bin/rm";
/// Suffix of the temporary conversion target.
pub const PARTIAL_SUFFIX: &str = ".partial";
/// Disk sizes must be multiples of this.
pub const SIZE_ALIGN: u64 = Bytes::MIB;
/// Timeout for image conversion and preallocation.
pub const DISK_TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Source image format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImageFormat {
    /// Raw (`.img`, decompressed nano image).
    Raw,
    /// qcow2.
    Qcow2,
    /// VMDK.
    Vmdk,
}

impl ImageFormat {
    /// `qemu-img` format name.
    pub fn as_str(self) -> &'static str {
        match self {
            ImageFormat::Raw => "raw",
            ImageFormat::Qcow2 => "qcow2",
            ImageFormat::Vmdk => "vmdk",
        }
    }
}

/// One step of a disk plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiskStep {
    /// Run this command on the host.
    Command {
        /// What it does.
        purpose: String,
        /// The command.
        spec: CommandSpec,
    },
    /// Grow the filesystem in the guest (`growfs` through `vop-guestd`).
    GuestGrowFs {
        /// Guest device (`vtbd1`).
        device: String,
    },
}

/// Ordered disk operations.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DiskPlan {
    /// Steps.
    pub steps: Vec<DiskStep>,
}

impl DiskPlan {
    /// The host commands, in order.
    pub fn commands(&self) -> impl Iterator<Item = &CommandSpec> {
        self.steps.iter().filter_map(|s| match s {
            DiskStep::Command { spec, .. } => Some(spec),
            DiskStep::GuestGrowFs { .. } => None,
        })
    }
}

fn path_arg(field: &'static str, p: &Path) -> VirtResult<String> {
    let s = p
        .to_str()
        .ok_or_else(|| VirtError::invalid(field, "path is not UTF-8"))?;
    validate_abs_path(field, s)?;
    Ok(s.to_owned())
}

fn check_size(field: &'static str, size: Bytes) -> VirtResult<()> {
    if size.get() == 0 || !size.get().is_multiple_of(SIZE_ALIGN) {
        return Err(VirtError::invalid(
            field,
            format!("{} is not a positive multiple of 1 MiB", size.exact()),
        ));
    }
    Ok(())
}

/// Plans the system disk: `qemu-img convert` the verified image to
/// `<target>.partial`, `qemu-img resize` it to `size`, publish it with
/// `ln -T <partial> <target>` (fails if `target` exists, even if it appeared
/// after planning) and remove the temporary name.
///
/// `target_exists` (from the caller's check of `target`) makes the plan fail
/// up front: an installed system disk is never replaced by a plan. A stale
/// `.partial` from an interrupted run is overwritten. `source_virtual_size`
/// (from [`parse_image_info`]) skips the resize when equal and rejects a
/// shrink.
pub fn plan_system_disk(
    source: &Path,
    format: ImageFormat,
    source_virtual_size: Option<Bytes>,
    target: &Path,
    target_exists: bool,
    size: Bytes,
) -> VirtResult<DiskPlan> {
    let src = path_arg("source", source)?;
    let dst = path_arg("target", target)?;
    if src == dst {
        return Err(VirtError::invalid(
            "target",
            "must differ from the source image",
        ));
    }
    if target_exists {
        return Err(VirtError::invalid(
            "target",
            format!("{dst} already exists; the system disk is never overwritten"),
        ));
    }
    check_size("system_disk", size)?;
    let tmp = format!("{dst}{PARTIAL_SUFFIX}");
    validate_abs_path("target", &tmp)?;
    if tmp == src {
        return Err(VirtError::invalid(
            "target",
            "temporary path collides with the source image",
        ));
    }
    let mut steps = vec![DiskStep::Command {
        purpose: "convert the verified OPNsense image to a temporary qcow2 system disk".into(),
        spec: CommandSpec::new(
            QEMU_IMG,
            [
                "convert",
                "-f",
                format.as_str(),
                "-O",
                "qcow2",
                src.as_str(),
                tmp.as_str(),
            ],
        )
        .with_timeout(DISK_TIMEOUT),
    }];
    match source_virtual_size {
        Some(v) if v > size => {
            return Err(VirtError::invalid(
                "system_disk",
                format!(
                    "image virtual size {} exceeds the approved {}",
                    v.human(),
                    size.human()
                ),
            ));
        }
        Some(v) if v == size => {}
        _ => steps.push(DiskStep::Command {
            purpose: format!("grow the system disk to {}", size.human()),
            spec: CommandSpec::new(
                QEMU_IMG,
                [
                    "resize",
                    "-f",
                    "qcow2",
                    tmp.as_str(),
                    &size.get().to_string(),
                ],
            )
            .with_timeout(DISK_TIMEOUT),
        }),
    }
    steps.push(DiskStep::Command {
        purpose: "publish the system disk without replacing an existing file".into(),
        spec: CommandSpec::new(LN, ["-T", tmp.as_str(), dst.as_str()]),
    });
    steps.push(DiskStep::Command {
        purpose: "remove the temporary name".into(),
        spec: CommandSpec::new(RM, ["-f", tmp.as_str()]),
    });
    Ok(DiskPlan { steps })
}

/// Plans creation of the preallocated raw cache disk. `fallocate` leaves a
/// short file behind when the filesystem is full, so it works on
/// `<path>.partial`, which is published only once it has its full size.
pub fn plan_cache_disk_create(path: &Path, size: Bytes) -> VirtResult<DiskPlan> {
    let p = path_arg("cache_disk", path)?;
    check_size("cache_disk", size)?;
    let tmp = format!("{p}{PARTIAL_SUFFIX}");
    validate_abs_path("cache_disk", &tmp)?;
    Ok(DiskPlan {
        steps: vec![
            DiskStep::Command {
                purpose: "remove an incomplete cache disk".into(),
                spec: CommandSpec::new(RM, ["-f", tmp.as_str()]),
            },
            DiskStep::Command {
                purpose: format!("preallocate the {} cache disk", size.human()),
                spec: CommandSpec::new(FALLOCATE, ["-l", &size.get().to_string(), tmp.as_str()])
                    .with_timeout(DISK_TIMEOUT),
            },
            DiskStep::Command {
                purpose: "publish the cache disk without replacing an existing file".into(),
                spec: CommandSpec::new(LN, ["-T", tmp.as_str(), p.as_str()]),
            },
            DiskStep::Command {
                purpose: "remove the temporary name".into(),
                spec: CommandSpec::new(RM, ["-f", tmp.as_str()]),
            },
        ],
    })
}

/// Plans growth of the installed system disk of a stopped VM to `target`
/// (OPNsense grows its root filesystem when it boots). `None` when the disk
/// already has that size or more: disks are never shrunk.
pub fn plan_system_disk_growth(
    path: &Path,
    current: Bytes,
    target: Bytes,
) -> VirtResult<Option<DiskPlan>> {
    let p = path_arg("system_disk", path)?;
    check_size("system_disk", target)?;
    if target <= current {
        return Ok(None);
    }
    Ok(Some(DiskPlan {
        steps: vec![DiskStep::Command {
            purpose: format!("grow the system disk to {}", target.human()),
            spec: CommandSpec::new(
                QEMU_IMG,
                [
                    "resize",
                    "-f",
                    "qcow2",
                    p.as_str(),
                    &target.get().to_string(),
                ],
            )
            .with_timeout(DISK_TIMEOUT),
        }],
    }))
}

/// Plans an approved cache disk growth from `current` to `target`. With a
/// running domain, the new size is announced with `virsh blockresize` and
/// the guest grows its filesystem.
pub fn plan_cache_disk_growth(
    path: &Path,
    current: Bytes,
    target: Bytes,
    running_domain: Option<Uuid>,
) -> VirtResult<DiskPlan> {
    let p = path_arg("cache_disk", path)?;
    check_size("cache_disk", target)?;
    if target <= current {
        return Err(VirtError::invalid(
            "cache_disk",
            format!(
                "growth only: {} is not larger than {}",
                target.human(),
                current.human()
            ),
        ));
    }
    let mut steps = vec![DiskStep::Command {
        purpose: format!("extend the cache disk to {}", target.human()),
        spec: CommandSpec::new(FALLOCATE, ["-l", &target.get().to_string(), p.as_str()])
            .with_timeout(DISK_TIMEOUT),
    }];
    if let Some(uuid) = running_domain {
        steps.push(DiskStep::Command {
            purpose: "announce the new size to the running VM".into(),
            spec: CommandSpec::new(
                VIRSH,
                [
                    "-c".to_owned(),
                    LIBVIRT_URI.to_owned(),
                    "blockresize".to_owned(),
                    uuid.to_string(),
                    "vdb".to_owned(),
                    format!("{}B", target.get()),
                ],
            ),
        });
        steps.push(DiskStep::GuestGrowFs {
            device: "vtbd1".into(),
        });
    }
    Ok(DiskPlan { steps })
}

/// `qemu-img info --output=json --force-share <path>`.
pub fn image_info_command(path: &Path) -> VirtResult<CommandSpec> {
    let p = path_arg("image", path)?;
    Ok(CommandSpec::new(
        QEMU_IMG,
        ["info", "--output=json", "--force-share", p.as_str()],
    ))
}

/// Facts from `qemu-img info`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageInfo {
    /// Format.
    pub format: String,
    /// Virtual size.
    pub virtual_size: Bytes,
    /// Host allocation, if reported.
    pub actual_size: Option<Bytes>,
}

#[derive(Deserialize)]
struct RawInfo {
    format: String,
    #[serde(rename = "virtual-size")]
    virtual_size: u64,
    #[serde(rename = "actual-size")]
    actual_size: Option<u64>,
}

/// Parses `qemu-img info --output=json`.
pub fn parse_image_info(json: &str) -> VirtResult<ImageInfo> {
    let raw: RawInfo =
        serde_json::from_str(json).map_err(|e| VirtError::parse("qemu-img info", e.to_string()))?;
    Ok(ImageInfo {
        format: raw.format,
        virtual_size: Bytes::new(raw.virtual_size),
        actual_size: raw.actual_size.map(Bytes::new),
    })
}

/// Outcome of [`execute_plan`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanExecution {
    /// Outputs of the commands run.
    pub outputs: Vec<CommandOutput>,
    /// Guest steps left for the controller (`growfs`).
    pub guest_steps: Vec<DiskStep>,
}

/// Runs the host commands of `plan` in order and stops at the first failure.
pub async fn execute_plan(
    runner: &dyn CommandRunner,
    plan: &DiskPlan,
) -> VirtResult<PlanExecution> {
    let mut outputs = Vec::new();
    let mut guest_steps = Vec::new();
    for step in &plan.steps {
        match step {
            DiskStep::Command { purpose, spec } => {
                tracing::info!(command = %spec.display(), purpose, "disk step");
                let out = runner.run(spec).await?.into_result(&spec.program)?;
                outputs.push(out);
            }
            g @ DiskStep::GuestGrowFs { .. } => guest_steps.push(g.clone()),
        }
    }
    Ok(PlanExecution {
        outputs,
        guest_steps,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fake::ScriptedRunner;
    use std::path::PathBuf;

    const INFO: &str = include_str!("testdata/qemu_img_info.json");

    fn p(s: &str) -> PathBuf {
        PathBuf::from(s)
    }

    #[test]
    fn system_disk_plan() {
        let plan = plan_system_disk(
            &p("/r/images/OPNsense-26.7-nano-amd64.img"),
            ImageFormat::Raw,
            Some(Bytes::from_gib(3)),
            &p("/r/vm/system.qcow2"),
            false,
            Bytes::from_gib(40),
        )
        .expect("plan");
        let cmds: Vec<Vec<&str>> = plan.commands().map(CommandSpec::argv).collect();
        assert_eq!(
            cmds,
            vec![
                vec![
                    QEMU_IMG,
                    "convert",
                    "-f",
                    "raw",
                    "-O",
                    "qcow2",
                    "/r/images/OPNsense-26.7-nano-amd64.img",
                    "/r/vm/system.qcow2.partial"
                ],
                vec![
                    QEMU_IMG,
                    "resize",
                    "-f",
                    "qcow2",
                    "/r/vm/system.qcow2.partial",
                    "42949672960"
                ],
                vec![LN, "-T", "/r/vm/system.qcow2.partial", "/r/vm/system.qcow2"],
                vec![RM, "-f", "/r/vm/system.qcow2.partial"],
            ]
        );
        // Semantics: the target is only ever the destination of the
        // non-clobbering link, never written by qemu-img or removed.
        for c in &cmds {
            if c[0] == QEMU_IMG || c[0] == RM {
                assert!(!c.contains(&"/r/vm/system.qcow2"), "{c:?}");
            }
            assert!(!c.contains(&"-f") || c[0] != LN, "ln never forces");
        }
        let same = plan_system_disk(
            &p("/a.qcow2"),
            ImageFormat::Qcow2,
            Some(Bytes::from_gib(40)),
            &p("/b.qcow2"),
            false,
            Bytes::from_gib(40),
        )
        .expect("plan");
        assert_eq!(same.steps.len(), 3, "no resize needed");
        // An existing system disk is never overwritten.
        let err = plan_system_disk(
            &p("/a"),
            ImageFormat::Raw,
            None,
            &p("/r/vm/system.qcow2"),
            true,
            Bytes::from_gib(40),
        )
        .expect_err("exists");
        assert!(err.to_string().contains("never overwritten"));
        assert!(
            plan_system_disk(
                &p("/a"),
                ImageFormat::Vmdk,
                Some(Bytes::from_gib(50)),
                &p("/b"),
                false,
                Bytes::from_gib(40)
            )
            .is_err()
        );
        assert!(
            plan_system_disk(
                &p("/a"),
                ImageFormat::Raw,
                None,
                &p("/a"),
                false,
                Bytes::from_gib(40)
            )
            .is_err()
        );
        assert!(
            plan_system_disk(
                &p("/b.partial"),
                ImageFormat::Raw,
                None,
                &p("/b"),
                false,
                Bytes::from_gib(40)
            )
            .is_err()
        );
        assert!(
            plan_system_disk(
                &p("a"),
                ImageFormat::Raw,
                None,
                &p("/b"),
                false,
                Bytes::from_gib(40)
            )
            .is_err()
        );
        assert!(
            plan_system_disk(
                &p("/a"),
                ImageFormat::Raw,
                None,
                &p("/b"),
                false,
                Bytes::new(1000)
            )
            .is_err()
        );
        assert_eq!(
            plan_system_disk(
                &p("/a"),
                ImageFormat::Raw,
                None,
                &p("/b"),
                false,
                Bytes::from_gib(1)
            )
            .expect("p")
            .steps
            .len(),
            4
        );
    }

    #[test]
    fn cache_disk_plans() {
        let c =
            plan_cache_disk_create(&p("/r/cache/cache.raw"), Bytes::from_gib(100)).expect("plan");
        let argv: Vec<Vec<&str>> = c.commands().map(CommandSpec::argv).collect();
        assert_eq!(
            argv,
            vec![
                vec![RM, "-f", "/r/cache/cache.raw.partial"],
                vec![
                    FALLOCATE,
                    "-l",
                    "107374182400",
                    "/r/cache/cache.raw.partial"
                ],
                vec![LN, "-T", "/r/cache/cache.raw.partial", "/r/cache/cache.raw"],
                vec![RM, "-f", "/r/cache/cache.raw.partial"],
            ]
        );
        assert!(plan_cache_disk_create(&p("/r/c"), Bytes::ZERO).is_err());
        assert!(plan_cache_disk_create(&p("/r/../c"), Bytes::from_gib(1)).is_err());

        let u = Uuid::parse_str("6f1c2b8e-3d4a-4e5f-9a7b-1c2d3e4f5a6b").expect("u");
        let g = plan_cache_disk_growth(
            &p("/r/cache/cache.raw"),
            Bytes::from_gib(100),
            Bytes::from_gib(150),
            Some(u),
        )
        .expect("plan");
        assert_eq!(g.steps.len(), 3);
        let cmds: Vec<Vec<&str>> = g.commands().map(CommandSpec::argv).collect();
        assert_eq!(
            cmds[0],
            vec![FALLOCATE, "-l", "161061273600", "/r/cache/cache.raw"]
        );
        assert_eq!(
            cmds[1],
            vec![
                VIRSH,
                "-c",
                "qemu:///system",
                "blockresize",
                "6f1c2b8e-3d4a-4e5f-9a7b-1c2d3e4f5a6b",
                "vdb",
                "161061273600B"
            ]
        );
        assert_eq!(
            g.steps[2],
            DiskStep::GuestGrowFs {
                device: "vtbd1".into()
            }
        );
        let offline =
            plan_cache_disk_growth(&p("/r/c.raw"), Bytes::from_gib(1), Bytes::from_gib(2), None)
                .expect("plan");
        assert_eq!(offline.steps.len(), 1);
        assert!(
            plan_cache_disk_growth(&p("/r/c.raw"), Bytes::from_gib(2), Bytes::from_gib(2), None)
                .is_err()
        );
        assert!(
            plan_cache_disk_growth(&p("/r/c.raw"), Bytes::from_gib(3), Bytes::from_gib(2), None)
                .is_err()
        );
    }

    #[test]
    fn system_disk_growth() {
        let disk = p("/r/vm/system.qcow2");
        let (small, big) = (Bytes::from_gib(40), Bytes::from_gib(80));
        let plan = plan_system_disk_growth(&disk, small, big)
            .expect("plan")
            .expect("grows");
        assert_eq!(
            plan.commands().next().expect("cmd").argv(),
            vec![
                QEMU_IMG,
                "resize",
                "-f",
                "qcow2",
                "/r/vm/system.qcow2",
                "85899345920"
            ]
        );
        for (current, target) in [(big, big), (big, small)] {
            assert_eq!(
                plan_system_disk_growth(&disk, current, target).expect("plan"),
                None
            );
        }
        assert!(plan_system_disk_growth(&disk, small, Bytes::new(7)).is_err());
    }

    #[test]
    fn image_info() {
        let i = parse_image_info(INFO).expect("info");
        assert_eq!(i.format, "raw");
        assert_eq!(i.virtual_size, Bytes::new(3_221_225_472));
        assert_eq!(i.actual_size, Some(Bytes::new(1_610_612_736)));
        assert!(parse_image_info("{}").is_err());
        assert_eq!(
            image_info_command(&p("/r/i.img")).expect("cmd").argv(),
            vec![
                QEMU_IMG,
                "info",
                "--output=json",
                "--force-share",
                "/r/i.img"
            ]
        );
        assert!(image_info_command(&p("-x")).is_err());
        assert_eq!(ImageFormat::Qcow2.as_str(), "qcow2");
    }

    #[tokio::test]
    async fn execution_stops_at_first_failure() {
        let u = Uuid::new_v4();
        let plan = plan_cache_disk_growth(
            &p("/r/c.raw"),
            Bytes::from_gib(1),
            Bytes::from_gib(2),
            Some(u),
        )
        .expect("plan");
        let r = ScriptedRunner::new();
        let argv: Vec<Vec<String>> = plan
            .commands()
            .map(|c| c.argv().iter().map(|s| (*s).to_owned()).collect())
            .collect();
        let a0: Vec<&str> = argv[0].iter().map(String::as_str).collect();
        let a1: Vec<&str> = argv[1].iter().map(String::as_str).collect();
        r.expect(&a0, CommandOutput::ok(""))
            .expect(&a1, CommandOutput::ok("Block device 'vdb' is resized\n"));
        let ex = execute_plan(&r, &plan).await.expect("exec");
        assert_eq!(ex.outputs.len(), 2);
        assert_eq!(ex.guest_steps.len(), 1);

        let r = ScriptedRunner::new();
        r.expect(
            &a0,
            CommandOutput::failed("fallocate: No space left on device"),
        );
        assert!(matches!(
            execute_plan(&r, &plan).await,
            Err(VirtError::CommandFailed { .. })
        ));
        assert_eq!(r.seen().len(), 1);
    }
}
