//! Requirements: MON-001, PERF-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42c08ca5-f635-4821-acfe-190e208849b1
//!
//! Linux [`HostSource`]: reads `/proc/stat`, `/proc/meminfo`,
//! `/proc/uptime`, `/proc/pressure/memory`, `/sys/class/net/<iface>/...`,
//! `/sys/class/hwmon/<dev>/...` (0444 for temperatures, so no privilege and
//! no `lm-sensors`), `/sys/devices/system/cpu/cpufreq/policy<N>/...` and
//! filesystem capacity (`statvfs` through `vop-storage`). Read-only; no
//! commands are executed.

use std::io;
use std::path::{Path, PathBuf};
use vop_storage::fsprobe::FsProbe;
use vop_storage::sys::LinuxFsProbe;

use crate::metrics::HostSource;

/// Host data from the running Linux kernel.
#[derive(Debug, Clone)]
pub struct LinuxHostSource {
    proc_root: PathBuf,
    net_root: PathBuf,
    hwmon_root: PathBuf,
    cpufreq_root: PathBuf,
}

impl Default for LinuxHostSource {
    fn default() -> Self {
        Self::under(Path::new("/"))
    }
}

impl LinuxHostSource {
    /// Reads from the standard `/proc` and `/sys`.
    pub fn new() -> Self {
        Self::default()
    }

    /// Reads `<root>/proc` and `<root>/sys` instead (a copied tree).
    pub fn under(root: &Path) -> Self {
        LinuxHostSource {
            proc_root: root.join("proc"),
            net_root: root.join("sys/class/net"),
            hwmon_root: root.join("sys/class/hwmon"),
            cpufreq_root: root.join("sys/devices/system/cpu/cpufreq"),
        }
    }
}

/// Interface names and attribute paths are validated so a crafted name
/// cannot escape `/sys/class/net`.
fn valid_component(s: &str) -> bool {
    !s.is_empty() && s != "." && s != ".." && !s.contains('/') && !s.contains('\0')
}

fn valid_attr(attr: &str) -> bool {
    attr.split('/').all(valid_component) && attr.split('/').count() <= 2
}

fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, "invalid sysfs name")
}

/// Sorted entry names of `dir` that pass `keep`.
fn list(dir: &Path, keep: impl Fn(&str) -> bool) -> io::Result<Vec<String>> {
    let mut v: Vec<String> = std::fs::read_dir(dir)?
        .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
        .filter(|n| valid_component(n) && keep(n))
        .collect();
    v.sort();
    Ok(v)
}

impl HostSource for LinuxHostSource {
    fn proc_stat(&self) -> io::Result<String> {
        std::fs::read_to_string(self.proc_root.join("stat"))
    }

    fn meminfo(&self) -> io::Result<String> {
        std::fs::read_to_string(self.proc_root.join("meminfo"))
    }

    fn uptime(&self) -> io::Result<String> {
        std::fs::read_to_string(self.proc_root.join("uptime"))
    }

    fn net_ifaces(&self) -> io::Result<Vec<String>> {
        let mut v: Vec<String> = std::fs::read_dir(&self.net_root)?
            .filter_map(|e| e.ok().map(|e| e.file_name().to_string_lossy().into_owned()))
            .filter(|n| valid_component(n) && n != "lo")
            .collect();
        v.sort();
        Ok(v)
    }

    fn net_attr(&self, iface: &str, attr: &str) -> io::Result<String> {
        if !valid_component(iface) || !valid_attr(attr) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "invalid interface or attribute",
            ));
        }
        std::fs::read_to_string(self.net_root.join(iface).join(attr))
    }

    fn fs_usage(&self, path: &Path) -> io::Result<(u64, u64)> {
        let info = LinuxFsProbe.probe(path)?;
        Ok((info.total_bytes, info.available_bytes))
    }

    fn memory_pressure(&self) -> io::Result<String> {
        std::fs::read_to_string(self.proc_root.join("pressure/memory"))
    }

    fn hwmon_devices(&self) -> io::Result<Vec<String>> {
        list(&self.hwmon_root, |n| n.starts_with("hwmon"))
    }

    fn hwmon_files(&self, dev: &str) -> io::Result<Vec<String>> {
        if !valid_component(dev) {
            return Err(invalid());
        }
        list(&self.hwmon_root.join(dev), |_| true)
    }

    fn hwmon_attr(&self, dev: &str, file: &str) -> io::Result<String> {
        if !valid_component(dev) || !valid_component(file) {
            return Err(invalid());
        }
        std::fs::read_to_string(self.hwmon_root.join(dev).join(file))
    }

    fn cpufreq_policies(&self) -> io::Result<Vec<String>> {
        list(&self.cpufreq_root, |n| {
            n.strip_prefix("policy")
                .is_some_and(|i| !i.is_empty() && i.bytes().all(|b| b.is_ascii_digit()))
        })
    }

    fn cpufreq_attr(&self, policy: &str, attr: &str) -> io::Result<String> {
        if !valid_component(policy) || !valid_component(attr) {
            return Err(invalid());
        }
        std::fs::read_to_string(self.cpufreq_root.join(policy).join(attr))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_path_escapes() {
        assert!(valid_component("eth0"));
        assert!(!valid_component(".."));
        assert!(!valid_component("a/b"));
        assert!(valid_attr("statistics/rx_bytes"));
        assert!(!valid_attr("../x"));
        assert!(!valid_attr("a/b/c"));
        let h = LinuxHostSource::new();
        assert_eq!(
            h.net_attr("..", "speed").map_err(|e| e.kind()),
            Err(io::ErrorKind::InvalidInput)
        );
        for r in [
            h.hwmon_attr("..", "name"),
            h.hwmon_attr("hwmon0", "../name"),
            h.cpufreq_attr("policy0", "../../x"),
            h.cpufreq_attr("..", "scaling_cur_freq"),
        ] {
            assert_eq!(r.map_err(|e| e.kind()), Err(io::ErrorKind::InvalidInput));
        }
        assert_eq!(
            h.hwmon_files("a/b").map_err(|e| e.kind()),
            Err(io::ErrorKind::InvalidInput)
        );
    }

    fn write(root: &Path, rel: &str, text: &str) {
        let p = root.join(rel);
        std::fs::create_dir_all(p.parent().expect("parent")).expect("dir");
        std::fs::write(p, text).expect("write");
    }

    /// The adapter over a copy of the MS-A2's `/proc` and `/sys` files
    /// (the values of [`crate::metrics::tests::ms_a2`]): the sampler sees
    /// the same swap, pressure, k10temp and cpufreq figures as on the host.
    #[test]
    fn reads_a_copied_ms_a2_tree() {
        use crate::metrics::tests::ms_a2;
        use crate::metrics::{HOST_SAMPLE_INTERVAL, HostSampler};
        use vop_domain::UtcTimestamp;

        let tmp = tempfile::tempdir().expect("tmp");
        let root = tmp.path();
        write(root, "proc/meminfo", ms_a2::MEMINFO);
        write(root, "proc/pressure/memory", ms_a2::PRESSURE);
        for (dev, name, temps) in ms_a2::HWMON {
            write(
                root,
                &format!("sys/class/hwmon/{dev}/name"),
                &format!("{name}\n"),
            );
            for (n, label, milli) in *temps {
                write(root, &format!("sys/class/hwmon/{dev}/temp{n}_input"), milli);
                if let Some(l) = label {
                    write(root, &format!("sys/class/hwmon/{dev}/temp{n}_label"), l);
                }
            }
        }
        for (i, f) in ms_a2::CUR_FREQ_KHZ.iter().enumerate() {
            write(
                root,
                &format!("sys/devices/system/cpu/cpufreq/policy{i}/scaling_cur_freq"),
                &format!("{f}\n"),
            );
        }
        // Not policies: the global boost switch and a stray directory.
        write(root, "sys/devices/system/cpu/cpufreq/boost", "1\n");
        write(
            root,
            "sys/devices/system/cpu/cpufreq/policyx/scaling_cur_freq",
            "1\n",
        );
        write(root, "sys/class/hwmon/notes/name", "k10temp\n");

        let h = LinuxHostSource::under(root);
        assert_eq!(h.hwmon_devices().expect("hwmon").len(), 7);
        assert_eq!(h.cpufreq_policies().expect("policies").len(), 32);
        assert_eq!(
            h.hwmon_attr("hwmon2", "temp1_label").expect("label"),
            "Tctl"
        );
        let mut s = HostSampler::new(h, "ms-a2", vec![], HOST_SAMPLE_INTERVAL);
        let out = s.sample(UtcTimestamp(0));
        let v = |name: &str, sensor: Option<&str>| {
            out.iter()
                .find(|m| {
                    m.name == name
                        && sensor
                            .is_none_or(|x| m.labels.get("sensor").map(String::as_str) == Some(x))
                })
                .and_then(|m| m.value)
        };
        assert_eq!(v("host.swap.used", None), Some(1_560_342_528.0));
        assert_eq!(v("host.mem.pressure.some.avg60", None), Some(0.0));
        assert_eq!(v("host.cpu.temp", Some("k10temp/Tctl")), Some(41.625));
        assert_eq!(v("host.cpu.temp", Some("k10temp/Tccd2")), Some(32.875));
        assert_eq!(
            out.iter().filter(|m| m.name == "host.cpu.temp").count(),
            3,
            "the NVMe, NIC, DIMM, Wi-Fi and iGPU sensors are not CPU temperatures"
        );
        assert_eq!(v("host.cpu.freq.max", None), Some(4_051_806_000.0));

        // Nothing readable: unavailable, not errors.
        let empty = LinuxHostSource::under(&root.join("missing"));
        assert!(empty.memory_pressure().is_err());
        assert!(empty.hwmon_devices().is_err());
        let mut s = HostSampler::new(empty, "x", vec![], HOST_SAMPLE_INTERVAL);
        let out = s.sample(UtcTimestamp(0));
        assert!(
            out.iter()
                .filter(|m| m.name.starts_with("host.cpu.") || m.name.starts_with("host.swap."))
                .all(|m| m.value.is_none())
        );
    }
}
