//! Requirements: CERT-002, CERT-003, CERT-004, APP-003, DAT-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4299a8fd-fd59-435a-bd6f-795b8fe6dc5f
//!
//! Client enrollment package (design 16.2): `vOPNsense-enrollment-<gen>-<fp8>.zip`
//! with the CA certificate as PEM `.crt` and DER `.cer`, the PowerShell
//! utility (`Install-vOPNsenseCA.ps1`, `Remove-vOPNsenseCA.ps1`), the
//! rendered `INSTALL.md`, `fingerprint.txt`, the optional `proxy.txt` and
//! `SHA256SUMS` over all of them.
//!
//! Every file is checked with [`crate::content_check`] and the package is
//! refused if any file contains private key material (AT-34). The zip is
//! deterministic (fixed timestamps and order), so the same inputs always
//! give the same zip SHA-256, and the LAN enrollment page serves the
//! export byte for byte (16.2.1).
//!
//! The renderers are pure functions; the only I/O is
//! [`ClientScripts::from_dir`], which reads the two scripts from a
//! caller-supplied directory.

use crate::ca::{INSPECTION_CA_CN_PREFIX, validate_ca_certificate};
use crate::certinfo::CertInfo;
use crate::content_check::find_private_key_material;
use crate::error::CertError;
use crate::fingerprint::{Fingerprint, sha256_hex};
use crate::keys::cert_to_pem;
use serde::{Deserialize, Serialize};
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use vop_contracts::guest::EnrollPageFile;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, DateTime, ZipWriter};

/// File name of the install utility.
pub const INSTALL_SCRIPT: &str = "Install-vOPNsenseCA.ps1";
/// File name of the companion removal utility.
pub const REMOVE_SCRIPT: &str = "Remove-vOPNsenseCA.ps1";
/// Rendered instructions.
pub const INSTALL_MD: &str = "INSTALL.md";
/// Fingerprint file.
pub const FINGERPRINT_TXT: &str = "fingerprint.txt";
/// Optional explicit-proxy file.
pub const PROXY_TXT: &str = "proxy.txt";
/// Checksums file.
pub const SHA256SUMS: &str = "SHA256SUMS";
/// Default probe host (design 15.5).
pub const DEFAULT_PROBE_HOST: &str = "enroll-probe.vopnsense.internal";
/// Largest accepted script size.
pub const MAX_SCRIPT_BYTES: u64 = 2 * 1024 * 1024;

const INSTALL_TEMPLATE: &str = include_str!("templates/INSTALL.md.tmpl");

/// The two client scripts, read from a directory chosen by the caller
/// (normally the installed `scripts/client/`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientScripts {
    /// `Install-vOPNsenseCA.ps1` bytes.
    pub install: Vec<u8>,
    /// `Remove-vOPNsenseCA.ps1` bytes.
    pub remove: Vec<u8>,
}

impl ClientScripts {
    /// Reads both scripts from `dir`. Files larger than
    /// [`MAX_SCRIPT_BYTES`] or empty files are rejected.
    pub fn from_dir(dir: &Path) -> Result<Self, CertError> {
        let read = |name: &str| -> Result<Vec<u8>, CertError> {
            let path = dir.join(name);
            let io = |e: std::io::Error| CertError::Io {
                path: path.display().to_string(),
                reason: e.to_string(),
            };
            let meta = std::fs::metadata(&path).map_err(io)?;
            if !meta.is_file() || meta.len() == 0 || meta.len() > MAX_SCRIPT_BYTES {
                return Err(CertError::Package(format!(
                    "{name}: must be a regular file of 1 B to 2 MiB"
                )));
            }
            std::fs::read(&path).map_err(io)
        };
        Ok(ClientScripts {
            install: read(INSTALL_SCRIPT)?,
            remove: read(REMOVE_SCRIPT)?,
        })
    }
}

/// Explicit proxy connection information (optional, operator-approved).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyEndpoint {
    /// Host name or IP address.
    pub host: String,
    /// TCP port.
    pub port: u16,
}

impl ProxyEndpoint {
    fn validate(&self) -> Result<(), CertError> {
        if self.port == 0 {
            return Err(CertError::param("proxy.port", "must be 1-65535"));
        }
        if self.host.parse::<IpAddr>().is_err() && !valid_hostname(&self.host) {
            return Err(CertError::param(
                "proxy.host",
                "must be a host name or an IP address",
            ));
        }
        Ok(())
    }

    /// `host:port`, with brackets for IPv6.
    pub fn authority(&self) -> String {
        match self.host.parse::<IpAddr>() {
            Ok(IpAddr::V6(a)) => format!("[{a}]:{}", self.port),
            _ => format!("{}:{}", self.host, self.port),
        }
    }
}

fn valid_hostname(h: &str) -> bool {
    !h.is_empty()
        && h.len() <= 253
        && h.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && !l.starts_with('-')
                && !l.ends_with('-')
                && l.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

/// Public facts rendered into `INSTALL.md` and `fingerprint.txt`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageFacts {
    /// CA generation.
    pub generation: u32,
    /// Subject.
    pub subject: String,
    /// Serial (hex).
    pub serial_hex: String,
    /// Not before (RFC 3339 UTC).
    pub not_before: String,
    /// Not after (RFC 3339 UTC).
    pub not_after: String,
    /// Fingerprint.
    pub fingerprint: Fingerprint,
    /// Probe host name.
    pub probe_host: String,
}

impl PackageFacts {
    /// Facts of a parsed certificate.
    pub fn from_info(
        generation: u32,
        info: &CertInfo,
        probe_host: &str,
    ) -> Result<Self, CertError> {
        let fmt = |dt: OffsetDateTime| {
            dt.replace_nanosecond(0)
                .unwrap_or(dt)
                .format(&Rfc3339)
                .map_err(|e| CertError::Package(format!("date formatting: {e}")))
        };
        Ok(PackageFacts {
            generation,
            subject: info.subject.clone(),
            serial_hex: info.serial_hex.clone(),
            not_before: fmt(info.not_before_dt()?)?,
            not_after: fmt(info.not_after_dt()?)?,
            fingerprint: info
                .fingerprint()
                .ok_or_else(|| CertError::InvalidCertificate("bad fingerprint".into()))?,
            probe_host: probe_host.to_owned(),
        })
    }

    fn validate(&self) -> Result<(), CertError> {
        for (field, v) in [
            ("subject", &self.subject),
            ("serial", &self.serial_hex),
            ("probe_host", &self.probe_host),
        ] {
            if v.is_empty() || v.chars().any(|c| c.is_control() || c == '|') || v.contains("{{") {
                return Err(CertError::param(
                    field,
                    "empty or contains control characters, '|' or '{{'",
                ));
            }
        }
        if !valid_hostname(&self.probe_host) {
            return Err(CertError::param("probe_host", "must be a DNS name"));
        }
        Ok(())
    }

    /// `vOPNsense-CA-<gen>.crt`.
    pub fn crt_name(&self) -> String {
        format!("vOPNsense-CA-{}.crt", self.generation)
    }

    /// `vOPNsense-CA-<gen>.cer`.
    pub fn cer_name(&self) -> String {
        format!("vOPNsense-CA-{}.cer", self.generation)
    }

    /// `vOPNsense-enrollment-<gen>-<fp8>.zip`.
    pub fn zip_name(&self) -> String {
        format!(
            "vOPNsense-enrollment-{}-{}.zip",
            self.generation,
            self.fingerprint.short8()
        )
    }
}

fn render(template: &str, vars: &[(&str, &str)]) -> Result<String, CertError> {
    let mut out = template.to_owned();
    for (k, v) in vars {
        out = out.replace(&format!("{{{{{k}}}}}"), v);
    }
    if out.contains("{{") {
        return Err(CertError::Package("unresolved template placeholder".into()));
    }
    Ok(out)
}

/// Renders `INSTALL.md`.
pub fn render_install_md(
    facts: &PackageFacts,
    proxy: Option<&ProxyEndpoint>,
) -> Result<String, CertError> {
    facts.validate()?;
    let proxy_section = match proxy {
        Some(p) => {
            p.validate()?;
            format!(
                "\n## 4. Explicit proxy (optional)\n\nAfter enrollment, applications that support an explicit proxy may use\n`{}` (see `proxy.txt`). Transparent interception needs no client setting.\n",
                p.authority()
            )
        }
        None => String::new(),
    };
    let generation = facts.generation.to_string();
    let fp_grouped = facts.fingerprint.grouped();
    let fp_hex = facts.fingerprint.hex();
    let fp_phrase = facts.fingerprint.phrase();
    render(
        INSTALL_TEMPLATE,
        &[
            ("generation", &generation),
            ("subject", &facts.subject),
            ("serial", &facts.serial_hex),
            ("not_before", &facts.not_before),
            ("not_after", &facts.not_after),
            ("fp_grouped", &fp_grouped),
            ("fp_hex", &fp_hex),
            ("fp_phrase", &fp_phrase),
            ("probe_host", &facts.probe_host),
            ("crt_name", &facts.crt_name()),
            ("cer_name", &facts.cer_name()),
            ("zip_name", &facts.zip_name()),
            ("proxy_section", &proxy_section),
        ],
    )
}

/// Renders `fingerprint.txt`.
pub fn render_fingerprint_txt(facts: &PackageFacts) -> Result<String, CertError> {
    facts.validate()?;
    Ok(format!(
        "vOPNsense inspection CA, generation {gen}\n\
         Subject: {subject}\n\
         Serial: {serial}\n\
         Valid from (UTC): {nb}\n\
         Valid until (UTC): {na}\n\
         SHA-256: {grouped}\n\
         SHA-256 (hex): {hex}\n\
         Checksum phrase: {phrase}\n\
         \n\
         Compare these values with the vOPNsense administrator's screen before\n\
         installing. This file alone does not prove authenticity.\n",
        gen = facts.generation,
        subject = facts.subject,
        serial = facts.serial_hex,
        nb = facts.not_before,
        na = facts.not_after,
        grouped = facts.fingerprint.grouped(),
        hex = facts.fingerprint.hex(),
        phrase = facts.fingerprint.phrase(),
    ))
}

/// Renders `proxy.txt`.
pub fn render_proxy_txt(proxy: &ProxyEndpoint) -> Result<String, CertError> {
    proxy.validate()?;
    Ok(format!(
        "# vOPNsense explicit proxy (optional; transparent interception needs no setting)\nhost={}\nport={}\nproxy={}\n",
        proxy.host,
        proxy.port,
        proxy.authority()
    ))
}

/// Renders `SHA256SUMS` in `sha256sum` format (`<hex>  <name>`).
pub fn render_sha256sums(files: &[(String, Vec<u8>)]) -> String {
    files
        .iter()
        .map(|(n, c)| format!("{}  {n}\n", sha256_hex(c)))
        .collect()
}

/// One file of the package.
#[derive(Clone, PartialEq, Eq)]
pub struct PackageFile {
    /// Name inside the zip (no directories).
    pub name: String,
    /// Content.
    pub content: Vec<u8>,
    /// Lowercase hex SHA-256.
    pub sha256: String,
}

impl std::fmt::Debug for PackageFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PackageFile")
            .field("name", &self.name)
            .field("size", &self.content.len())
            .field("sha256", &self.sha256)
            .finish()
    }
}

/// Name, size and SHA-256 of one file, for display.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileDigest {
    /// File name.
    pub name: String,
    /// Size in bytes.
    pub size: u64,
    /// Lowercase hex SHA-256.
    pub sha256: String,
}

/// What both GUIs display for a package (CERT-002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSummary {
    /// Zip file name.
    pub file_name: String,
    /// SHA-256 of the whole zip.
    pub zip_sha256: String,
    /// SHA-256 of `Install-vOPNsenseCA.ps1`.
    pub install_script_sha256: String,
    /// CA fingerprint, grouped hex.
    pub fingerprint_grouped: String,
    /// CA fingerprint checksum phrase.
    pub fingerprint_phrase: String,
    /// Every file.
    pub files: Vec<FileDigest>,
}

/// A built enrollment package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollmentPackage {
    /// Facts rendered into the package.
    pub facts: PackageFacts,
    /// Zip file name.
    pub file_name: String,
    /// Zip bytes.
    pub zip: Vec<u8>,
    /// SHA-256 of the zip.
    pub zip_sha256: String,
    /// Files in zip order (`SHA256SUMS` last).
    pub files: Vec<PackageFile>,
}

impl EnrollmentPackage {
    /// A file by name.
    pub fn file(&self, name: &str) -> Option<&PackageFile> {
        self.files.iter().find(|f| f.name == name)
    }

    /// Display summary.
    pub fn summary(&self) -> PackageSummary {
        PackageSummary {
            file_name: self.file_name.clone(),
            zip_sha256: self.zip_sha256.clone(),
            install_script_sha256: self
                .file(INSTALL_SCRIPT)
                .map(|f| f.sha256.clone())
                .unwrap_or_default(),
            fingerprint_grouped: self.facts.fingerprint.grouped(),
            fingerprint_phrase: self.facts.fingerprint.phrase(),
            files: self
                .files
                .iter()
                .map(|f| FileDigest {
                    name: f.name.clone(),
                    size: f.content.len() as u64,
                    sha256: f.sha256.clone(),
                })
                .collect(),
        }
    }

    /// Files for the LAN enrollment page (`PUT /v1/enroll-page`): the zip
    /// plus every individual file.
    pub fn enroll_page_files(&self) -> Vec<EnrollPageFile> {
        std::iter::once(EnrollPageFile::from_bytes(&self.file_name, &self.zip))
            .chain(
                self.files
                    .iter()
                    .map(|f| EnrollPageFile::from_bytes(&f.name, &f.content)),
            )
            .collect()
    }
}

/// Inputs of [`build_package`].
#[derive(Debug, Clone)]
pub struct PackageRequest<'a> {
    /// CA generation; must equal the generation in the certificate subject
    /// (`CN=vOPNsense Inspection CA <gen> (...)`).
    pub generation: u32,
    /// DER CA certificate.
    pub cert_der: &'a [u8],
    /// Fingerprint recorded for the generation (must match).
    pub expected_fp: &'a str,
    /// Probe host (normally [`DEFAULT_PROBE_HOST`]).
    pub probe_host: &'a str,
    /// Optional explicit proxy.
    pub proxy: Option<&'a ProxyEndpoint>,
    /// Client scripts.
    pub scripts: &'a ClientScripts,
}

/// Refuses `content` if it holds private key material.
pub fn ensure_public(name: &str, content: &[u8]) -> Result<(), CertError> {
    match find_private_key_material(content) {
        Some(f) => Err(CertError::PrivateKeyMaterial {
            file: name.to_owned(),
            detail: f.describe(),
        }),
        None => Ok(()),
    }
}

/// Builds the enrollment package. The certificate must be a valid,
/// unexpired CA whose fingerprint equals `expected_fp`.
pub fn build_package(
    req: &PackageRequest<'_>,
    now: OffsetDateTime,
) -> Result<EnrollmentPackage, CertError> {
    let (info, _) = validate_ca_certificate(req.cert_der, req.expected_fp, now, 0)?;
    let expected_cn = format!("CN={INSPECTION_CA_CN_PREFIX} {} (", req.generation);
    if !info.subject.starts_with(&expected_cn) {
        return Err(CertError::Package(format!(
            "the certificate subject {:?} is not inspection CA generation {}",
            info.subject, req.generation
        )));
    }
    let facts = PackageFacts::from_info(req.generation, &info, req.probe_host)?;
    let mut files: Vec<(String, Vec<u8>)> = vec![
        (facts.crt_name(), cert_to_pem(req.cert_der).into_bytes()),
        (facts.cer_name(), req.cert_der.to_vec()),
        (INSTALL_SCRIPT.to_owned(), req.scripts.install.clone()),
        (REMOVE_SCRIPT.to_owned(), req.scripts.remove.clone()),
        (
            INSTALL_MD.to_owned(),
            render_install_md(&facts, req.proxy)?.into_bytes(),
        ),
        (
            FINGERPRINT_TXT.to_owned(),
            render_fingerprint_txt(&facts)?.into_bytes(),
        ),
    ];
    if let Some(p) = req.proxy {
        files.push((PROXY_TXT.to_owned(), render_proxy_txt(p)?.into_bytes()));
    }
    let sums = render_sha256sums(&files);
    files.push((SHA256SUMS.to_owned(), sums.into_bytes()));
    for (name, content) in &files {
        ensure_public(name, content)?;
    }
    let zip = write_zip(&files)?;
    let file_name = facts.zip_name();
    Ok(EnrollmentPackage {
        zip_sha256: sha256_hex(&zip),
        file_name,
        zip,
        files: files
            .into_iter()
            .map(|(name, content)| PackageFile {
                sha256: sha256_hex(&content),
                name,
                content,
            })
            .collect(),
        facts,
    })
}

fn write_zip(files: &[(String, Vec<u8>)]) -> Result<Vec<u8>, CertError> {
    let zerr = |e: zip::result::ZipError| CertError::Package(format!("zip: {e}"));
    let mut w = ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default()
        .compression_method(CompressionMethod::Deflated)
        .last_modified_time(DateTime::DEFAULT)
        .unix_permissions(0o644);
    for (name, content) in files {
        w.start_file(name.as_str(), opts).map_err(zerr)?;
        w.write_all(content)
            .map_err(|e| CertError::Package(format!("zip: {e}")))?;
    }
    Ok(w.finish().map_err(zerr)?.into_inner())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ca::{InspectionCaParams, generate_inspection_ca};
    use crate::keys::{key_to_pem, test_support::fixture_generator};
    use std::io::Read;
    use vop_domain::config::{CaAlgorithm, CaCfg};

    /// Compares with a checked-in golden file; `VOP_UPDATE_GOLDEN=1`
    /// rewrites it instead (review the diff before committing).
    fn check_golden(expected: &str, rel: &str, actual: &str) {
        if std::env::var_os("VOP_UPDATE_GOLDEN").is_some() {
            std::fs::write(Path::new(env!("CARGO_MANIFEST_DIR")).join(rel), actual)
                .expect("update golden");
        } else {
            assert_eq!(
                actual, expected,
                "golden {rel} differs (VOP_UPDATE_GOLDEN=1 to update)"
            );
        }
    }

    fn golden_facts() -> PackageFacts {
        PackageFacts {
            generation: 2,
            subject: "CN=vOPNsense Inspection CA 2 (a1b2c3), O=vOPNsense appliance 0f3c9a2e".into(),
            serial_hex: "5d2c7a0e9b41f3c8a6d1e0b2c4f6a8e0".into(),
            not_before: "2026-12-13T09:00:00Z".into(),
            not_after: "2031-12-12T10:00:00Z".into(),
            fingerprint: Fingerprint::of_der(b"golden"),
            probe_host: DEFAULT_PROBE_HOST.into(),
        }
    }

    fn proxy() -> ProxyEndpoint {
        ProxyEndpoint {
            host: "192.168.1.1".into(),
            port: 3128,
        }
    }

    #[test]
    fn golden_install_md() {
        let with = render_install_md(&golden_facts(), Some(&proxy())).expect("render");
        check_golden(
            include_str!("../tests/golden/INSTALL.md"),
            "tests/golden/INSTALL.md",
            &with,
        );
        let without = render_install_md(&golden_facts(), None).expect("render");
        check_golden(
            include_str!("../tests/golden/INSTALL.noproxy.md"),
            "tests/golden/INSTALL.noproxy.md",
            &without,
        );
        // semantic checks
        let f = golden_facts();
        for needle in [
            f.fingerprint.grouped(),
            f.fingerprint.hex(),
            f.fingerprint.phrase(),
            f.subject.clone(),
            "-ExpectedSha256".into(),
            "Get-FileHash -Algorithm SHA256 vOPNsense-enrollment-2-".into(),
            "Cert:\\LocalMachine\\Root".into(),
            "update-ca-certificates".into(),
            "add-trusted-cert".into(),
            DEFAULT_PROBE_HOST.into(),
        ] {
            assert!(with.contains(&needle), "missing {needle}");
        }
        assert!(with.contains("192.168.1.1:3128") && !without.contains("proxy.txt"));
        assert!(!with.contains("{{"));
    }

    #[test]
    fn golden_small_files() {
        let f = golden_facts();
        check_golden(
            include_str!("../tests/golden/fingerprint.txt"),
            "tests/golden/fingerprint.txt",
            &render_fingerprint_txt(&f).expect("fp"),
        );
        check_golden(
            include_str!("../tests/golden/proxy.txt"),
            "tests/golden/proxy.txt",
            &render_proxy_txt(&proxy()).expect("proxy"),
        );
        let sums = render_sha256sums(&[("a".into(), b"abc".to_vec()), ("b c".into(), Vec::new())]);
        check_golden(
            include_str!("../tests/golden/SHA256SUMS"),
            "tests/golden/SHA256SUMS",
            &sums,
        );
        let v6 = ProxyEndpoint {
            host: "fd00::1".into(),
            port: 3128,
        };
        assert_eq!(v6.authority(), "[fd00::1]:3128");
        assert_eq!(
            ProxyEndpoint {
                host: "proxy.lan".into(),
                port: 8080
            }
            .authority(),
            "proxy.lan:8080"
        );
    }

    #[test]
    fn renderer_input_validation() {
        let mut f = golden_facts();
        f.subject = "bad\nsubject".into();
        assert!(render_install_md(&f, None).is_err());
        assert!(render_fingerprint_txt(&f).is_err());
        let mut f = golden_facts();
        f.probe_host = "not a host".into();
        assert!(render_install_md(&f, None).is_err());
        let mut f = golden_facts();
        f.serial_hex = "{{x}}".into();
        assert!(render_install_md(&f, None).is_err());
        assert!(
            render_proxy_txt(&ProxyEndpoint {
                host: "x".into(),
                port: 0
            })
            .is_err()
        );
        assert!(
            render_proxy_txt(&ProxyEndpoint {
                host: "bad host".into(),
                port: 1
            })
            .is_err()
        );
        assert!(
            render_install_md(
                &golden_facts(),
                Some(&ProxyEndpoint {
                    host: "".into(),
                    port: 1
                })
            )
            .is_err()
        );
        assert!(render("{{unknown}}", &[]).is_err());
    }

    fn scripts() -> ClientScripts {
        ClientScripts {
            install:
                b"#!/usr/bin/env pwsh\n#Requires -Version 7.2\nparam([string]$ExpectedSha256)\n"
                    .to_vec(),
            remove: b"#!/usr/bin/env pwsh\nparam([string]$ExpectedSha256)\n".to_vec(),
        }
    }

    fn ca() -> crate::ca::InspectionCa {
        let p = InspectionCaParams::from_config(
            &CaCfg {
                algorithm: CaAlgorithm::Rsa3072,
                ..CaCfg::default()
            },
            2,
            "a1b2",
            "c3d4",
        );
        generate_inspection_ca(&p, &fixture_generator(), OffsetDateTime::now_utc()).expect("ca")
    }

    #[test]
    fn package_contents() {
        let ca = ca();
        let fp = ca.fingerprint().hex();
        let s = scripts();
        let p = proxy();
        let req = PackageRequest {
            generation: 2,
            cert_der: &ca.material.cert_der,
            expected_fp: &fp,
            probe_host: DEFAULT_PROBE_HOST,
            proxy: Some(&p),
            scripts: &s,
        };
        let now = OffsetDateTime::now_utc();
        let pkg = build_package(&req, now).expect("package");
        assert_eq!(
            pkg.file_name,
            format!("vOPNsense-enrollment-2-{}.zip", &fp[..8])
        );
        let names: Vec<&str> = pkg.files.iter().map(|f| f.name.as_str()).collect();
        assert_eq!(
            names,
            [
                "vOPNsense-CA-2.crt",
                "vOPNsense-CA-2.cer",
                INSTALL_SCRIPT,
                REMOVE_SCRIPT,
                INSTALL_MD,
                FINGERPRINT_TXT,
                PROXY_TXT,
                SHA256SUMS
            ]
        );
        // .cer is the DER, .crt the PEM of the same certificate
        assert_eq!(
            pkg.file("vOPNsense-CA-2.cer").expect("cer").content,
            ca.material.cert_der
        );
        let crt = &pkg.file("vOPNsense-CA-2.crt").expect("crt").content;
        assert_eq!(
            crate::keys::cert_der_from_bytes(crt).expect("pem"),
            ca.material.cert_der
        );
        // SHA256SUMS covers every other file, and matches
        let sums =
            String::from_utf8(pkg.file(SHA256SUMS).expect("sums").content.clone()).expect("utf8");
        assert_eq!(sums.lines().count(), 7);
        for f in pkg.files.iter().filter(|f| f.name != SHA256SUMS) {
            assert!(
                sums.contains(&format!("{}  {}\n", f.sha256, f.name)),
                "{}",
                f.name
            );
        }
        // zip round trip: same names and bytes, deterministic
        let mut z = zip::ZipArchive::new(std::io::Cursor::new(pkg.zip.clone())).expect("zip");
        assert_eq!(z.len(), pkg.files.len());
        for f in &pkg.files {
            let mut buf = Vec::new();
            z.by_name(&f.name)
                .expect("entry")
                .read_to_end(&mut buf)
                .expect("read");
            assert_eq!(buf, f.content);
        }
        assert_eq!(
            build_package(&req, now).expect("again").zip_sha256,
            pkg.zip_sha256
        );
        assert_eq!(pkg.zip_sha256, sha256_hex(&pkg.zip));
        // summary and enroll page files
        let s = pkg.summary();
        assert_eq!(s.install_script_sha256, sha256_hex(&scripts().install));
        assert_eq!(s.fingerprint_grouped, ca.fingerprint().grouped());
        assert_eq!(s.files.len(), 8);
        let page = pkg.enroll_page_files();
        assert_eq!(page.len(), 9);
        for f in &page {
            f.decode_checked()
                .expect("page file passes the guestd check");
        }
        assert!(format!("{:?}", pkg.files[0]).contains("size"));
        // without proxy
        let req2 = PackageRequest {
            proxy: None,
            ..req.clone()
        };
        let pkg2 = build_package(&req2, now).expect("package");
        assert!(pkg2.file(PROXY_TXT).is_none());
        assert_eq!(pkg2.files.len(), 7);
    }

    #[test]
    fn package_refusals() {
        let ca = ca();
        let fp = ca.fingerprint().hex();
        let now = OffsetDateTime::now_utc();
        let key_pem = key_to_pem(&ca.material.key);
        // private key pasted into a script
        let mut bad = scripts();
        bad.install.extend_from_slice(key_pem.expose().as_bytes());
        let req = PackageRequest {
            generation: 2,
            cert_der: &ca.material.cert_der,
            expected_fp: &fp,
            probe_host: DEFAULT_PROBE_HOST,
            proxy: None,
            scripts: &bad,
        };
        let err = build_package(&req, now).expect_err("refused");
        assert!(
            matches!(&err, CertError::PrivateKeyMaterial { file, .. } if file == INSTALL_SCRIPT)
        );
        // The error message never contains the key
        assert!(!err.to_string().contains("MII"));
        // DER key appended to the removal script
        let mut bad = scripts();
        bad.remove.extend_from_slice(ca.material.key.expose());
        let req = PackageRequest {
            scripts: &bad,
            ..req
        };
        assert!(
            matches!(build_package(&req, now), Err(CertError::PrivateKeyMaterial { file, .. }) if file == REMOVE_SCRIPT)
        );
        // the key itself given as the "certificate"
        let s = scripts();
        let req = PackageRequest {
            cert_der: ca.material.key.expose(),
            scripts: &s,
            ..req
        };
        assert!(build_package(&req, now).is_err());
        // wrong fingerprint
        let req = PackageRequest {
            cert_der: &ca.material.cert_der,
            expected_fp: &"00".repeat(32),
            ..req
        };
        assert!(matches!(
            build_package(&req, now),
            Err(CertError::Validation(_))
        ));
        // expired CA
        let req = PackageRequest {
            expected_fp: &fp,
            ..req
        };
        assert!(build_package(&req, now + time::Duration::days(4000)).is_err());
        assert!(ensure_public("x", b"fine").is_ok());
    }

    #[test]
    fn scripts_from_dir() {
        let dir = tempfile::tempdir().expect("tmp");
        assert!(matches!(
            ClientScripts::from_dir(dir.path()),
            Err(CertError::Io { .. })
        ));
        std::fs::write(dir.path().join(INSTALL_SCRIPT), b"install").expect("w");
        std::fs::write(dir.path().join(REMOVE_SCRIPT), b"").expect("w");
        assert!(matches!(
            ClientScripts::from_dir(dir.path()),
            Err(CertError::Package(_))
        ));
        std::fs::write(dir.path().join(REMOVE_SCRIPT), b"remove").expect("w");
        let s = ClientScripts::from_dir(dir.path()).expect("read");
        assert_eq!(
            (s.install.as_slice(), s.remove.as_slice()),
            (&b"install"[..], &b"remove"[..])
        );
    }

    fn real_scripts_dir() -> Option<std::path::PathBuf> {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts/client");
        // Absent only in sandboxed layouts (e.g. Bazel without the scripts as
        // data); when present, any read failure must fail the test.
        dir.exists().then_some(dir)
    }

    #[test]
    fn real_client_scripts_have_no_structural_key_material() {
        let Some(dir) = real_scripts_dir() else {
            return;
        };
        let s = ClientScripts::from_dir(&dir).expect("read the shipped client scripts");
        assert_eq!(
            crate::content_check::find_structural_key_material(&s.install),
            None
        );
        assert_eq!(
            crate::content_check::find_structural_key_material(&s.remove),
            None
        );
        ensure_public(REMOVE_SCRIPT, &s.remove).expect("remove script is public");
    }

    /// Full check: the shipped scripts in `scripts/client/` must pass
    /// `build_package` (and with it guestd's enroll-page check, which uses
    /// the same `PRIVATE_KEY_MARKERS`). Guards against a regression such as
    /// the literal `PRIVATE KEY-----` marker the install script once had.
    #[test]
    fn real_client_scripts_package_cleanly() {
        let Some(dir) = real_scripts_dir() else {
            return;
        };
        let s = ClientScripts::from_dir(&dir).expect("read the shipped client scripts");
        ensure_public(INSTALL_SCRIPT, &s.install).expect("install script is public");
        ensure_public(REMOVE_SCRIPT, &s.remove).expect("remove script is public");
        let ca = ca();
        let fp = ca.fingerprint().hex();
        let req = PackageRequest {
            generation: 2,
            cert_der: &ca.material.cert_der,
            expected_fp: &fp,
            probe_host: DEFAULT_PROBE_HOST,
            proxy: None,
            scripts: &s,
        };
        let pkg =
            build_package(&req, OffsetDateTime::now_utc()).expect("package with the real scripts");
        // Every package file also passes the guest contract's enrollment
        // page check (what guestd applies before publishing the files).
        for f in &pkg.files {
            let page = vop_contracts::guest::EnrollPageFile::from_bytes(&f.name, &f.content);
            assert_eq!(
                page.decode_checked().expect("guest enroll-page check"),
                f.content,
                "{}",
                f.name
            );
        }
        assert!(
            pkg.files
                .iter()
                .any(|f| f.name == INSTALL_SCRIPT && f.content == s.install)
        );
        for marker in vop_contracts::guest::PRIVATE_KEY_MARKERS {
            assert!(
                !String::from_utf8_lossy(&s.install).contains(marker),
                "install script spells {marker:?} literally"
            );
            assert!(
                !String::from_utf8_lossy(&s.remove).contains(marker),
                "remove script spells {marker:?} literally"
            );
        }
    }

    #[test]
    fn generation_must_match_the_certificate() {
        let ca = ca();
        let fp = ca.fingerprint().hex();
        let s = scripts();
        for generation in [1, 3, 20] {
            let req = PackageRequest {
                generation,
                cert_der: &ca.material.cert_der,
                expected_fp: &fp,
                probe_host: DEFAULT_PROBE_HOST,
                proxy: None,
                scripts: &s,
            };
            let err = build_package(&req, OffsetDateTime::now_utc()).expect_err("mismatch");
            assert!(
                matches!(&err, CertError::Package(m) if m.contains(&format!("generation {generation}"))),
                "{err}"
            );
        }
    }
}
