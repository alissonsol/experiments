//! Requirements: QUAL-001, FG-03, FG-04, AV-001, SEC-001, SEC-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4216a1c7-2761-4a6c-bad2-221c618c0844
//!
//! Optional real inspection content for the QA guest (QA harness only):
//! the ClamAV databases and the ET Open rule set that `qa-content.sh`
//! downloaded once into the host cache (`~/.cache/vopnsense-dev/
//! qa-content`, `manifest.txt`). The QA guest has no Internet, so this is
//! the only way freshclam's and OPNsense's rule download's content gets
//! there.
//!
//! The files are served read-only from the host's QA management address
//! (isolated `vop-qa-mgmt` network) on [`CONTENT_PORT`], and only the
//! files the manifest names. On the console the guest fetches each file,
//! checks its SHA-256 against the manifest, verifies every CVD's digital
//! signature with its own `sigtool --info` ("Verification OK"), and only
//! then installs the databases into `/var/db/clamav` (owner `clamav`) and
//! the rule files plus `version.txt` into [`IDS_OFFLINE_DIR`], guestd's
//! `[ids] offline_dir` (default; `vop-guestd` `ids_rules`): guestd copies
//! the rule files the IDS model enables into OPNsense's rule source
//! directory and installs them with `configctl ids reload` (after the
//! next `ids` action it runs, or within a minute from its background
//! task), and reads `version.txt` there. Files placed straight into
//! `/usr/local/etc/suricata/opnsense.rules` are deleted by OPNsense 26.7's
//! `installRules.py` on the next reload.

use anyhow::{Result, anyhow, bail};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// Port of the content server on the host management address.
pub const CONTENT_PORT: u16 = 47482;
/// Guest staging directory.
const STAGE: &str = "/tmp/vopqa-content";
/// guestd's offline IDS rule directory (`[ids] offline_dir` default):
/// flat `*.rules` files plus the ET Open `version.txt`.
pub const IDS_OFFLINE_DIR: &str = "/var/db/vopnsense/ids-rules";

/// Kind of a cached item.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// ClamAV `.cvd`.
    Clamav,
    /// ET Open `emerging.rules.tar.gz`.
    Ids,
}

impl Kind {
    fn dir(self) -> &'static str {
        match self {
            Kind::Clamav => "clamav",
            Kind::Ids => "ids",
        }
    }
}

/// One manifest line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Item {
    pub kind: Kind,
    pub file: String,
    pub sha256: String,
    pub size: u64,
}

fn safe_name(s: &str) -> bool {
    !s.is_empty()
        && !s.starts_with('.')
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Parses `manifest.txt` (`kind file sha256 size fetched note`).
pub fn parse_manifest(text: &str) -> Result<Vec<Item>> {
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 4 {
            bail!("manifest line {}: expected kind file sha256 size", i + 1);
        }
        let kind = match f[0] {
            "clamav" => Kind::Clamav,
            "ids" => Kind::Ids,
            k => bail!("manifest line {}: unknown kind {k}", i + 1),
        };
        if !safe_name(f[1]) {
            bail!("manifest line {}: unsafe file name", i + 1);
        }
        let ok_ext = match kind {
            Kind::Clamav => f[1].ends_with(".cvd"),
            Kind::Ids => f[1] == "emerging.rules.tar.gz",
        };
        if !ok_ext {
            bail!("manifest line {}: unexpected {} file {}", i + 1, f[0], f[1]);
        }
        if f[2].len() != 64 || !f[2].bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("manifest line {}: bad sha256", i + 1);
        }
        out.push(Item {
            kind,
            file: f[1].to_owned(),
            sha256: f[2].to_ascii_lowercase(),
            size: f[3]
                .parse()
                .map_err(|_| anyhow!("manifest line {}: bad size", i + 1))?,
        });
    }
    Ok(out)
}

/// The console commands that fetch, verify and install `items` from
/// `base` (`http://<host>:<port>`). Every line is a single short sh line
/// (the console's receive ring); the session's shell keeps the working
/// directory and `$vqa`. Each line prints its marker (the second element)
/// on success.
pub fn guest_commands(items: &[Item], base: &str) -> Vec<(String, String)> {
    // `$vqa` stays 1 only while every fetch and verification succeeded; the
    // install lines run only then (the console runs every line).
    let mut c = vec![(
        format!("rm -rf {STAGE} && mkdir -m 700 {STAGE} && cd {STAGE} && vqa=1 && echo VOP_OK"),
        "VOP_OK".to_owned(),
    )];
    for it in items {
        c.push((
            format!(
                "fetch -q -o {f} {base}/{d}/{f} && [ \"$(sha256 -q {f})\" = {sha} ] && echo VOP_SHA_OK || vqa=0",
                f = it.file,
                d = it.kind.dir(),
                sha = it.sha256
            ),
            "VOP_SHA_OK".to_owned(),
        ));
    }
    let cvds: Vec<&str> = items
        .iter()
        .filter(|i| i.kind == Kind::Clamav)
        .map(|i| i.file.as_str())
        .collect();
    for f in &cvds {
        c.push((
            format!(
                "sigtool --info {f} >{f}.info 2>&1; grep -E '^(Version|Build time|Verification)' {f}.info; grep -q 'Verification OK' {f}.info && echo VOP_SIG_OK || vqa=0"
            ),
            "VOP_SIG_OK".to_owned(),
        ));
    }
    if !cvds.is_empty() {
        c.push((
            format!(
                "[ \"$vqa\" = 1 ] && install -d -o clamav -g clamav -m 0755 /var/db/clamav && install -o clamav -g clamav -m 0644 {} /var/db/clamav/ && echo VOP_OK",
                cvds.join(" ")
            ),
            "VOP_OK".to_owned(),
        ));
    }
    if items.iter().any(|i| i.kind == Kind::Ids) {
        c.push((
            "[ \"$vqa\" = 1 ] && tar -xzf emerging.rules.tar.gz rules && ls rules/*.rules | wc -l && echo VOP_OK".to_owned(),
            "VOP_OK".to_owned(),
        ));
        c.push((
            format!("[ \"$vqa\" = 1 ] && d={IDS_OFFLINE_DIR} && install -d -m 0755 $d && install -m 0644 rules/*.rules $d/ && {{ [ ! -f rules/version.txt ] || install -m 0644 rules/version.txt $d/; }} && echo VOP_OK"),
            "VOP_OK".to_owned(),
        ));
    }
    c.push((
        format!("cd / && rm -rf {STAGE}; echo VOP_OK"),
        "VOP_OK".to_owned(),
    ));
    c
}

fn head(status: &str, len: u64) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/octet-stream\r\nContent-Length: {len}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes()
}

/// Serves the manifest's files (GET `/<kind>/<file>` only) from `root`
/// until the task is dropped.
pub async fn serve(listener: TcpListener, root: PathBuf, items: Vec<Item>) {
    loop {
        let Ok((mut s, peer)) = listener.accept().await else {
            return;
        };
        let root = root.clone();
        let items = items.clone();
        tokio::spawn(async move {
            let mut buf = vec![0u8; 4096];
            let mut n = 0;
            while n < buf.len() {
                match s.read(&mut buf[n..]).await {
                    Ok(0) | Err(_) => break,
                    Ok(k) => n += k,
                }
                if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&buf[..n]);
            let line = text.lines().next().unwrap_or_default().to_owned();
            let mut words = line.split_whitespace();
            let (method, path) = (words.next().unwrap_or(""), words.next().unwrap_or(""));
            let item = items
                .iter()
                .find(|i| path == format!("/{}/{}", i.kind.dir(), i.file));
            println!("[qa-content] {peer} {method} {path}");
            match (method, item) {
                ("GET", Some(i)) => {
                    let p = root.join(i.kind.dir()).join(&i.file);
                    match tokio::fs::File::open(&p).await {
                        Ok(mut f) => {
                            let _ = s.write_all(&head("200 OK", i.size)).await;
                            let _ = tokio::io::copy(&mut f, &mut s).await;
                        }
                        Err(_) => {
                            let _ = s.write_all(&head("404 Not Found", 0)).await;
                        }
                    }
                }
                _ => {
                    let _ = s.write_all(&head("404 Not Found", 0)).await;
                }
            }
            let _ = s.shutdown().await;
        });
    }
}

/// What [`install`] put on the guest.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Installed {
    pub clamav: bool,
    pub ids: bool,
}

/// Installs the cached content on the guest (see the module docs).
/// Errors when the manifest is unusable, a file differs from the cache
/// or a CVD signature does not verify on the guest; nothing is installed
/// after the first failing line.
pub async fn install(
    state: &Path,
    console: SocketAddr,
    host: IpAddr,
    dir: &Path,
) -> Result<Installed> {
    let items = parse_manifest(&std::fs::read_to_string(dir.join("manifest.txt"))?)?;
    if items.is_empty() {
        bail!("{}: the manifest lists no content", dir.display());
    }
    for i in &items {
        let p = dir.join(i.kind.dir()).join(&i.file);
        let len = std::fs::metadata(&p)?.len();
        if len != i.size {
            bail!(
                "{}: size {len} differs from the manifest (run qa-content.sh check)",
                p.display()
            );
        }
    }
    let listener = TcpListener::bind(SocketAddr::new(host, CONTENT_PORT)).await?;
    let server = tokio::spawn(serve(listener, dir.to_path_buf(), items.clone()));
    let base = format!("http://{}", SocketAddr::new(host, CONTENT_PORT));
    let lines = guest_commands(&items, &base);
    let commands: Vec<String> = lines.iter().map(|(c, _)| c.clone()).collect();
    let run = crate::console_run(
        state,
        console,
        &commands,
        Duration::from_secs(900),
        "qa-content-transcript.log",
    )
    .await;
    server.abort();
    let out = run?;
    for ((cmd, expect), r) in lines.iter().zip(out.iter()) {
        if r.status != 0 || !r.output.contains(expect.as_str()) {
            bail!(
                "QA content on the guest: `{cmd}` failed (status {}, expected {expect})",
                r.status
            );
        }
    }
    if out.len() < lines.len() {
        bail!(
            "QA content on the guest: only {} of {} steps ran",
            out.len(),
            lines.len()
        );
    }
    Ok(Installed {
        clamav: items.iter().any(|i| i.kind == Kind::Clamav),
        ids: items.iter().any(|i| i.kind == Kind::Ids),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHA: &str = "7832a4e7361dcba9045cb69ae16405bfc987c053896df68636097f95de329f0c";

    #[test]
    fn manifest() {
        let m = format!(
            "# header\nclamav main.cvd {SHA} 525 2026-12-15T06:23:17Z cvd-version=62\nids emerging.rules.tar.gz {SHA} 9 t n\n"
        );
        let items = parse_manifest(&m).expect("ok");
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].kind, Kind::Clamav);
        assert_eq!(items[1].size, 9);
        for bad in [
            format!("clamav ../main.cvd {SHA} 1"),
            format!("clamav main.cld {SHA} 1"),
            format!("ids other.tar.gz {SHA} 1"),
            format!("x main.cvd {SHA} 1"),
            "clamav main.cvd abc 1".to_owned(),
            format!("clamav main.cvd {SHA} x"),
            "clamav main.cvd".to_owned(),
        ] {
            assert!(parse_manifest(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn commands_fit_the_console_and_verify_before_installing() {
        let items = parse_manifest(&format!(
            "clamav main.cvd {SHA} 1\nclamav daily.cvd {SHA} 1\nclamav bytecode.cvd {SHA} 1\nids emerging.rules.tar.gz {SHA} 1\n"
        ))
        .expect("ok");
        let c = guest_commands(&items, "http://10.255.253.1:47482");
        assert!(
            c.iter()
                .all(|(l, _)| l.len() <= vop_opnsense::bootstrap::MAX_DIAGNOSTIC_COMMAND),
            "{c:?}"
        );
        let pos = |needle: &str| {
            c.iter()
                .position(|(l, _)| l.contains(needle))
                .expect(needle)
        };
        assert!(pos("sigtool --info main.cvd") < pos("/var/db/clamav/"));
        assert!(
            pos("fetch -q -o daily.cvd http://10.255.253.1:47482/clamav/daily.cvd")
                < pos("sigtool")
        );
        assert!(c[1].0.contains(SHA) && c[1].1 == "VOP_SHA_OK");
        assert!(c[pos("/var/db/clamav/")].0.starts_with("[ \"$vqa\" = 1 ]"));
        // The ET rules and version.txt go to guestd's offline directory,
        // never straight into OPNsense's installed set.
        let ids = pos("d=/var/db/vopnsense/ids-rules ");
        assert!(pos("tar -xzf") < ids);
        assert!(c[ids].0.starts_with("[ \"$vqa\" = 1 ]"));
        assert!(c[ids].0.contains("install -m 0644 rules/*.rules $d/"));
        assert!(c[ids].0.contains("install -m 0644 rules/version.txt $d/"));
        assert!(!c.iter().any(|(l, _)| l.contains("suricata")), "{c:?}");
        assert!(c.last().expect("l").0.contains("rm -rf /tmp/vopqa-content"));
        // ClamAV only: no IDS steps.
        let c = guest_commands(&items[..1], "http://h:1");
        assert!(!c.iter().any(|(l, _)| l.contains("tar ")));
    }

    #[tokio::test]
    async fn serves_only_manifest_files() {
        let dir = std::env::temp_dir().join(format!("vopqa-content-test-{}", std::process::id()));
        std::fs::create_dir_all(dir.join("clamav")).expect("mk");
        std::fs::write(dir.join("clamav/main.cvd"), b"cvd!").expect("w");
        std::fs::write(dir.join("secret"), b"no").expect("w");
        let items = vec![Item {
            kind: Kind::Clamav,
            file: "main.cvd".into(),
            sha256: SHA.into(),
            size: 4,
        }];
        let l = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let addr = l.local_addr().expect("addr");
        let srv = tokio::spawn(serve(l, dir.clone(), items));
        let get = |path: &'static str| async move {
            let mut s = tokio::net::TcpStream::connect(addr).await.expect("c");
            s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
                .await
                .expect("w");
            let mut out = String::new();
            s.read_to_string(&mut out).await.expect("r");
            out
        };
        let ok = get("/clamav/main.cvd").await;
        assert!(
            ok.starts_with("HTTP/1.1 200 OK") && ok.ends_with("cvd!"),
            "{ok}"
        );
        assert!(get("/secret").await.starts_with("HTTP/1.1 404"));
        assert!(get("/clamav/../secret").await.starts_with("HTTP/1.1 404"));
        srv.abort();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
