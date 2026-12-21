//! Requirements: PRX-003, CERT-002, CERT-004, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42a7f366-7619-431c-a79f-d6c955dc4725
//! Static setup guide and per-listener proxy configuration. The HTTP
//! client has no way to supply a gateway, a proxy or a probe address.

use super::{EnrollPageState, FileMeta, html_escape, human_size, render_index};
use std::net::{IpAddr, SocketAddr};
use vop_contracts::guest::EnrollPageSetup;
use vop_domain::validation::is_valid_hostname;

/// Resolve the exact active generation even when a newer package is staged.
/// Recheck values from persisted state before using them in links or commands.
struct Downloads<'a> {
    setup: &'a EnrollPageSetup,
    zip: &'a FileMeta,
    destination: String,
}

fn downloads(st: &EnrollPageState) -> Option<Downloads<'_>> {
    let setup = st.setup.as_ref()?;
    let generation = setup.active_generation;
    if generation == 0 || !is_valid_hostname(&setup.probe_host) {
        return None;
    }
    let cert = |extension: &str| {
        let name = format!("vOPNsense-CA-{generation}.{extension}");
        st.files.iter().find(|file| file.name == name)
    };
    cert("crt")?;
    let der = cert("cer")?;
    let prefix = format!("vOPNsense-enrollment-{generation}-");
    let zip = st.files.iter().find(|file| {
        file.name
            .strip_prefix(&prefix)
            .and_then(|tail| tail.strip_suffix(".zip"))
            .is_some_and(|id| id.len() == 8 && id.bytes().all(|b| b.is_ascii_hexdigit()))
    })?;
    // Match the Ubuntu filename used by the packaged utility. Never use
    // this filename to authenticate the certificate or show it as proof.
    let destination = if der.sha256.len() == 64 && der.sha256.bytes().all(|b| b.is_ascii_hexdigit())
    {
        format!("vopnsense-{}.crt", der.sha256[..16].to_ascii_lowercase())
    } else {
        format!("vopnsense-ca-{generation}.crt")
    };
    Some(Downloads {
        setup,
        zip,
        destination,
    })
}

pub(super) fn available(st: &EnrollPageState) -> bool {
    downloads(st).is_some()
}

pub(super) fn index(st: &EnrollPageState, listener: SocketAddr) -> String {
    let Some(dl) = downloads(st) else {
        return render_index(&st.files);
    };
    let optional = match dl.setup.explicit_port {
        Some(port) if port != 0 => format!(
            r#"<details>
<summary>Optional automatic proxy configuration (PAC)</summary>
<p>Only use this if your administrator requires an explicit proxy and your device is verified. Otherwise keep your current settings.</p>
<p>Confirm this address with the administrator before using it. The automatic configuration file is served over HTTP and controls where your browser sends traffic. Use it only on a trusted LAN.</p>
<pre>http://{listener}/enroll/proxy.pac</pre>
<p>Paste the address into your network’s <strong>Automatic proxy configuration URL</strong> field. Leave it off if the setup page is temporary. Remove the URL before leaving this network or if the page turns off.</p>
</details>"#
        ),
        _ => String::new(),
    };
    let files = st
        .files
        .iter()
        .map(|f| {
            let name = html_escape(&f.name);
            format!(
                r#"<li><a href="{name}" download>{name}</a> · {}</li>"#,
                human_size(f.size)
            )
        })
        .collect::<String>();
    include_str!("setup.html")
        .replace("@GEN@", &dl.setup.active_generation.to_string())
        .replace("@DEST@", &dl.destination)
        .replace("@PROBE@", &dl.setup.probe_host)
        .replace("@ZIP@", &dl.zip.name)
        .replace("@SIZE@", &human_size(dl.zip.size))
        .replace("@PAC@", &optional)
        .replace("@FILES@", &files)
}

/// Only literal local addresses and local names bypass the proxy. Do not
/// resolve public names here or fall back to direct if the proxy is down.
pub(super) fn pac(gateway: IpAddr, setup: &EnrollPageSetup) -> Option<String> {
    let port = setup.explicit_port.filter(|p| *p != 0)?;
    if !is_valid_hostname(&setup.probe_host) {
        return None;
    }
    Some(
        include_str!("proxy.pac")
            .replace("@GATEWAY@", &gateway.to_string())
            .replace(
                "@PROBE@",
                &setup.probe_host.trim_end_matches('.').to_ascii_lowercase(),
            )
            .replace("@PROXY@", &SocketAddr::new(gateway, port).to_string()),
    )
}
