//! Requirements: PRE-001, PRE-002, DEV-001, QUAL-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42fda7f7-3fae-4b0d-9d78-3fc639d337d0
//!
//! Ubuntu package inventory: `dpkg-query -W` output parsing,
//! `apt-cache policy` candidate parsing (local apt lists only, no network),
//! Debian version ordering (deb-version(7)) and the required package list
//! of design 9.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use vop_contracts::privileged::PREREQUISITE_PACKAGES;

/// `--showformat` passed to `dpkg-query -W` (dpkg expands `\t` and `\n`).
pub const DPKG_SHOWFORMAT: &str = "${Package}\\t${Version}\\t${db:Status-Abbrev}\\n";

/// A Debian version `[epoch:]upstream[-revision]` ordered as dpkg does.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct DebVersion {
    epoch: u32,
    upstream: String,
    revision: String,
}

/// Error parsing a Debian version.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid Debian version {0:?}")]
pub struct VersionError(pub String);

impl DebVersion {
    /// Parses a version string.
    pub fn parse(s: &str) -> Result<Self, VersionError> {
        let err = || VersionError(s.to_owned());
        let s = s.trim();
        if s.is_empty() || s.chars().any(char::is_whitespace) {
            return Err(err());
        }
        let (epoch, rest) = match s.split_once(':') {
            Some((e, r)) => (e.parse::<u32>().map_err(|_| err())?, r),
            None => (0, s),
        };
        let (upstream, revision) = match rest.rsplit_once('-') {
            Some((u, r)) => (u, r),
            None => (rest, ""),
        };
        if upstream.is_empty() || !upstream.as_bytes()[0].is_ascii_digit() {
            return Err(err());
        }
        let ok = |c: char| c.is_ascii_alphanumeric() || ".+~-:".contains(c);
        if !upstream.chars().all(ok)
            || !revision
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+.~".contains(c))
        {
            return Err(err());
        }
        Ok(Self {
            epoch,
            upstream: upstream.to_owned(),
            revision: revision.to_owned(),
        })
    }
}

impl fmt::Display for DebVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.epoch > 0 {
            write!(f, "{}:", self.epoch)?;
        }
        f.write_str(&self.upstream)?;
        if !self.revision.is_empty() {
            write!(f, "-{}", self.revision)?;
        }
        Ok(())
    }
}

impl From<DebVersion> for String {
    fn from(v: DebVersion) -> Self {
        v.to_string()
    }
}

impl TryFrom<String> for DebVersion {
    type Error = VersionError;
    fn try_from(s: String) -> Result<Self, Self::Error> {
        Self::parse(&s)
    }
}

fn char_order(c: Option<u8>) -> i32 {
    match c {
        None => 0,
        Some(b'~') => -1,
        Some(c) if c.is_ascii_digit() => 0,
        Some(c) if c.is_ascii_alphabetic() => i32::from(c),
        Some(c) => i32::from(c) + 256,
    }
}

/// dpkg's `verrevcmp`.
fn verrevcmp(a: &[u8], b: &[u8]) -> Ordering {
    let (mut i, mut j) = (0usize, 0usize);
    let digit = |s: &[u8], k: usize| s.get(k).is_some_and(u8::is_ascii_digit);
    while i < a.len() || j < b.len() {
        while (i < a.len() && !digit(a, i)) || (j < b.len() && !digit(b, j)) {
            let (ac, bc) = (char_order(a.get(i).copied()), char_order(b.get(j).copied()));
            if ac != bc {
                return ac.cmp(&bc);
            }
            i += 1;
            j += 1;
        }
        while a.get(i) == Some(&b'0') {
            i += 1;
        }
        while b.get(j) == Some(&b'0') {
            j += 1;
        }
        let mut first_diff = Ordering::Equal;
        while digit(a, i) && digit(b, j) {
            if first_diff == Ordering::Equal {
                first_diff = a[i].cmp(&b[j]);
            }
            i += 1;
            j += 1;
        }
        if digit(a, i) {
            return Ordering::Greater;
        }
        if digit(b, j) {
            return Ordering::Less;
        }
        if first_diff != Ordering::Equal {
            return first_diff;
        }
    }
    Ordering::Equal
}

impl Ord for DebVersion {
    fn cmp(&self, other: &Self) -> Ordering {
        self.epoch
            .cmp(&other.epoch)
            .then_with(|| verrevcmp(self.upstream.as_bytes(), other.upstream.as_bytes()))
            .then_with(|| verrevcmp(self.revision.as_bytes(), other.revision.as_bytes()))
    }
}

impl PartialOrd for DebVersion {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// Compares two version strings; unparsable versions compare as strings.
pub fn compare_versions(a: &str, b: &str) -> Ordering {
    match (DebVersion::parse(a), DebVersion::parse(b)) {
        (Ok(x), Ok(y)) => x.cmp(&y),
        _ => a.cmp(b),
    }
}

/// One package known to dpkg.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledPackage {
    /// Name (without architecture qualifier).
    pub name: String,
    /// Version.
    pub version: String,
    /// `db:Status-Abbrev` (e.g. `ii`, `rc`, `iF`); empty for the default
    /// two-column format.
    pub status: String,
}

impl InstalledPackage {
    /// Fully installed (`?i`) and not flagged reinst-required (`??R`).
    pub fn is_installed(&self) -> bool {
        self.status.is_empty()
            || (self.status.as_bytes().get(1) == Some(&b'i') && !self.reinst_required())
    }

    /// Present but not usable as installed: half-installed (`H`),
    /// unpacked (`U`), half-configured (`F`), triggers awaited (`W`) or
    /// pending (`t`), or any state with the reinst-required error flag
    /// (`R`, third status character, e.g. `iiR`).
    pub fn is_broken(&self) -> bool {
        self.reinst_required()
            || matches!(
                self.status.as_bytes().get(1),
                Some(b'U' | b'F' | b'H' | b'W' | b't')
            )
    }

    fn reinst_required(&self) -> bool {
        self.status.as_bytes().get(2) == Some(&b'R')
    }
}

/// Parses `dpkg-query -W` output, either `name\tversion` or with
/// [`DPKG_SHOWFORMAT`]. Architecture qualifiers are stripped; when a
/// package appears more than once (multi-arch), an installed entry wins.
pub fn parse_dpkg_query(text: &str) -> BTreeMap<String, InstalledPackage> {
    let mut out: BTreeMap<String, InstalledPackage> = BTreeMap::new();
    for line in text.lines() {
        let mut cols = line.split('\t');
        let (Some(name), Some(version)) = (cols.next(), cols.next()) else {
            continue;
        };
        let name = name.trim().split(':').next().unwrap_or_default().to_owned();
        if name.is_empty() {
            continue;
        }
        let pkg = InstalledPackage {
            version: version.trim().to_owned(),
            status: cols.next().map(|s| s.trim().to_owned()).unwrap_or_default(),
            name: name.clone(),
        };
        match out.get(&name) {
            Some(existing) if existing.is_installed() => {}
            _ => {
                out.insert(name, pkg);
            }
        }
    }
    out
}

/// `apt-cache policy` result for one package.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct AptPolicy {
    /// Installed version (`None` for `(none)`).
    pub installed: Option<String>,
    /// Candidate version (`None` for `(none)`: not available from any
    /// configured repository).
    pub candidate: Option<String>,
}

/// Parses `apt-cache policy <pkg>...` output. Packages apt does not know at
/// all are absent from the result.
pub fn parse_apt_policy(text: &str) -> BTreeMap<String, AptPolicy> {
    let mut out = BTreeMap::new();
    let mut current: Option<String> = None;
    for line in text.lines() {
        if !line.starts_with(' ') && line.ends_with(':') && !line.contains(' ') {
            let name = line
                .trim_end_matches(':')
                .split(':')
                .next()
                .unwrap_or_default()
                .to_owned();
            out.insert(name.clone(), AptPolicy::default());
            current = Some(name);
            continue;
        }
        let Some(name) = &current else { continue };
        let t = line.trim();
        let value = |v: &str| Some(v.trim().to_owned()).filter(|v| v != "(none)" && !v.is_empty());
        if let Some(entry) = out.get_mut(name) {
            if let Some(v) = t.strip_prefix("Installed:") {
                entry.installed = value(v);
            } else if let Some(v) = t.strip_prefix("Candidate:") {
                entry.candidate = value(v);
            }
        }
    }
    out
}

/// A package vOPNsense requires on the host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredPackage {
    /// Package name (always in [`PREREQUISITE_PACKAGES`]).
    pub name: String,
    /// A missing or unusable package blocks activation.
    pub blocking: bool,
    /// Minimum version, when one is required.
    pub min_version: Option<String>,
    /// Why it is needed.
    pub purpose: String,
}

/// Boot firmware the OPNsense VM is configured with; it decides whether the
/// UEFI firmware package (`ovmf`) is needed.
///
/// The OPNsense nano image is an MBR disk with a BSD label and no EFI system
/// partition, so it boots only with the q35 BIOS (SeaBIOS, shipped in
/// `qemu-system-x86`); `vop_virt::BootFirmware::Bios` is the default
/// (design 0.3 implementation note on 10.1). OVMF is needed only when UEFI
/// is configured for an image that has an EFI system partition.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GuestFirmware {
    /// Legacy BIOS (SeaBIOS); the default.
    #[default]
    Bios,
    /// UEFI OVMF with persistent NVRAM.
    Uefi,
}

/// The required package list of design 9 for the default BIOS boot. See
/// [`required_packages_for`].
pub fn required_packages() -> Vec<RequiredPackage> {
    required_packages_for(GuestFirmware::default())
}

/// The required package list of design 9 for a VM booting with `firmware`.
/// `bridge-utils` is optional and `libwebkit2gtk-4.1-0` only serves the
/// native GUI (the browser GUI stays available), so neither blocks
/// activation. `ovmf` is listed for every firmware (it stays offered as an
/// optional install) but blocks activation only for [`GuestFirmware::Uefi`].
pub fn required_packages_for(firmware: GuestFirmware) -> Vec<RequiredPackage> {
    let p = |name: &str, blocking: bool, purpose: &str| RequiredPackage {
        name: name.to_owned(),
        blocking,
        min_version: None,
        purpose: purpose.to_owned(),
    };
    vec![
        p(
            "qemu-system-x86",
            true,
            "KVM virtual machine monitor for the OPNsense VM",
        ),
        p(
            "qemu-utils",
            true,
            "qemu-img for the VM system and cache disks",
        ),
        p(
            "libvirt-daemon-system",
            true,
            "libvirt daemon managing the OPNsense VM",
        ),
        p(
            "libvirt-clients",
            true,
            "virsh client used by the controller",
        ),
        match firmware {
            GuestFirmware::Uefi => p("ovmf", true, "UEFI firmware for the VM (UEFI configured)"),
            GuestFirmware::Bios => p(
                "ovmf",
                false,
                "UEFI firmware, only for UEFI guest images (the nano image boots with BIOS)",
            ),
        },
        p(
            "nftables",
            true,
            "host bridge confinement, fail-closed guard and fail-open fallback",
        ),
        p("dnsmasq-base", true, "DHCP/DNS of the fail-open fallback"),
        p("ppp", true, "PPPoE WAN of the fail-open fallback"),
        p("systemd", true, "systemd-networkd host bridges"),
        p("iproute2", true, "interface and route inspection"),
        p("ethtool", true, "NIC link modes and offload settings"),
        p("bridge-utils", false, "optional bridge diagnostics (brctl)"),
        p("zstd", true, "image and backup compression"),
        p(
            "ca-certificates",
            true,
            "TLS trust for update and image downloads",
        ),
        p(
            "libwebkit2gtk-4.1-0",
            false,
            "native GUI runtime (the browser GUI does not need it)",
        ),
        p("polkitd", true, "operator authorization of the installer"),
        p(
            "pkexec",
            true,
            "runs the installer with administrator authentication (separate package on Ubuntu 24.04+)",
        ),
    ]
}

/// True when every name is allowed by the privileged helper allowlist.
pub fn all_in_allowlist(reqs: &[RequiredPackage]) -> bool {
    reqs.iter()
        .all(|r| PREREQUISITE_PACKAGES.contains(&r.name.as_str()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn v(s: &str) -> DebVersion {
        DebVersion::parse(s).unwrap()
    }

    #[test]
    fn version_ordering() {
        let ordered = [
            "0.9",
            "1.0~rc1",
            "1.0",
            "1.0-0ubuntu1",
            "1.0-1",
            "1.0-1ubuntu0.1",
            "1.0-1ubuntu1",
            "1.0a",
            "1.0+dfsg",
            "1.1",
            "1.10",
            "1:0.1",
        ];
        for w in ordered.windows(2) {
            assert!(v(w[0]) < v(w[1]), "{} < {}", w[0], w[1]);
        }
        assert_eq!(
            v("1:10.2.1+ds-1ubuntu3.4").cmp(&v("1:10.2.1+ds-1ubuntu3.2")),
            Ordering::Greater
        );
        assert_eq!(
            v("1.5.7+dfsg-3").cmp(&v("1.5.7+dfsg-3ubuntu0.1")),
            Ordering::Less
        );
        assert_eq!(v("1.01").cmp(&v("1.1")), Ordering::Equal);
        assert_eq!(v("1.0~~").cmp(&v("1.0~")), Ordering::Less);
        assert_eq!(
            v("9.5-1ubuntu2+0.0.0~ubuntu25").to_string(),
            "9.5-1ubuntu2+0.0.0~ubuntu25"
        );
        assert_eq!(v("1:6.19-1").to_string(), "1:6.19-1");
        assert_eq!(v("0:6.19").to_string(), "6.19");
        assert_eq!(compare_versions("2.0", "10.0"), Ordering::Less);
        assert_eq!(compare_versions("bad", "x"), Ordering::Less);
        for bad in ["", "a1", "1 2", "x:1", "1.0-a/b", "1.0_x", ":1"] {
            assert!(DebVersion::parse(bad).is_err(), "{bad:?}");
        }
        let json = serde_json::to_string(&v("1:2.3-4")).unwrap();
        assert_eq!(json, "\"1:2.3-4\"");
        assert_eq!(
            serde_json::from_str::<DebVersion>(&json).unwrap(),
            v("1:2.3-4")
        );
        assert!(serde_json::from_str::<DebVersion>("\"zz\"").is_err());
    }

    proptest! {
        #[test]
        fn ordering_is_antisymmetric(a in "[0-9][0-9a-z.+~]{0,8}(-[0-9a-z.+~]{1,6})?", b in "[0-9][0-9a-z.+~]{0,8}(-[0-9a-z.+~]{1,6})?") {
            let (x, y) = (v(&a), v(&b));
            prop_assert_eq!(x.cmp(&y), y.cmp(&x).reverse());
            prop_assert_eq!(x.cmp(&x), Ordering::Equal);
        }
    }

    #[test]
    fn dpkg_query_formats() {
        let m = parse_dpkg_query(include_str!("../tests/fixtures/dpkg-query.ready"));
        assert_eq!(m["ethtool"].version, "1:6.19-1");
        assert!(m["ethtool"].is_installed() && !m["ethtool"].is_broken());
        assert!(!m["grub-pc"].is_installed());
        let fresh = parse_dpkg_query(include_str!("../tests/fixtures/dpkg-query.fresh-server"));
        assert!(fresh["ppp"].is_broken() && !fresh["ppp"].is_installed());
        // half-installed (uppercase H) and reinst-required (`iiR`) are broken
        assert!(fresh["dnsmasq-base"].is_broken() && !fresh["dnsmasq-base"].is_installed());
        assert_eq!(fresh["libvirt-clients"].status, "iiR");
        assert!(fresh["libvirt-clients"].is_broken() && !fresh["libvirt-clients"].is_installed());
        assert!(fresh["libvirt-daemon-system"].is_broken());
        assert!(!fresh.contains_key("qemu-system-x86"));
        let plain = parse_dpkg_query("libc6:amd64\t2.43-2\nlibc6:i386\t2.43-2\njunk\n:x\t1\n");
        assert_eq!(plain.len(), 1);
        assert!(plain["libc6"].is_installed());
        // installed entry wins over a removed one
        let multi = parse_dpkg_query("a:i386\t1\trc \na:amd64\t2\tii \na:x32\t3\trc \n");
        assert_eq!(multi["a"].version, "2");
    }

    #[test]
    fn apt_policy() {
        let p = parse_apt_policy(include_str!(
            "../tests/fixtures/apt-cache-policy.fresh-server"
        ));
        assert_eq!(
            p["qemu-system-x86"],
            AptPolicy {
                installed: None,
                candidate: Some("1:10.2.1+ds-1ubuntu3.4".into())
            }
        );
        assert_eq!(p["zstd"].installed.as_deref(), Some("1.5.7+dfsg-3"));
        assert_eq!(p["libwebkit2gtk-4.1-0"], AptPolicy::default());
        assert_eq!(p.len(), 17);
        assert_eq!(p["pkexec"].installed, None);
        assert!(parse_apt_policy("N: Unable to locate package nosuch\n").is_empty());
        assert_eq!(
            parse_apt_policy("foo:amd64:\n  Candidate: 1\n")["foo"]
                .candidate
                .as_deref(),
            Some("1")
        );
    }

    #[test]
    fn required_list_matches_allowlist() {
        let r = required_packages();
        assert!(all_in_allowlist(&r));
        assert_eq!(r.len(), PREREQUISITE_PACKAGES.len());
        assert!(!all_in_allowlist(&[RequiredPackage {
            name: "nmap".into(),
            blocking: true,
            min_version: None,
            purpose: String::new()
        }]));
        let optional: Vec<_> = r
            .iter()
            .filter(|p| !p.blocking)
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(
            optional,
            vec!["ovmf", "bridge-utils", "libwebkit2gtk-4.1-0"]
        );
        assert_eq!(r, required_packages_for(GuestFirmware::Bios));
    }

    #[test]
    fn ovmf_blocks_only_with_uefi() {
        let blocking = |fw| {
            required_packages_for(fw)
                .into_iter()
                .find(|p| p.name == "ovmf")
                .map(|p| p.blocking)
        };
        assert_eq!(GuestFirmware::default(), GuestFirmware::Bios);
        assert_eq!(blocking(GuestFirmware::Bios), Some(false));
        assert_eq!(blocking(GuestFirmware::Uefi), Some(true));
        let uefi = required_packages_for(GuestFirmware::Uefi);
        assert!(all_in_allowlist(&uefi));
        let optional: Vec<_> = uefi
            .iter()
            .filter(|p| !p.blocking)
            .map(|p| p.name.as_str())
            .collect();
        assert_eq!(optional, vec!["bridge-utils", "libwebkit2gtk-4.1-0"]);
        assert_eq!(
            serde_json::to_string(&GuestFirmware::Uefi).unwrap(),
            "\"uefi\""
        );
    }
}
