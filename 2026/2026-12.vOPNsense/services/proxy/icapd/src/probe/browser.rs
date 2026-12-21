//! Requirements: CERT-004, PRX-007, PRX-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 428f1943-cc1d-458a-b6d1-967849ac3661
//!
//! The browser client runs on the HTTPS probe origin. The LAN download
//! page cannot read the result. Only the existing JSON endpoint can issue
//! a code, after it checks the client address and the arming again.

use super::{ProbeAnswer, ProbeInputs, ProbeReject, current_arm, reject};
use crate::icap::{HttpRequestHead, HttpResponseHead};
use rand::{TryRng, rngs::SysRng};
use std::net::IpAddr;
use vop_contracts::probe::{PROBE_KEY_MIN_LEN, normalize_fp};
use vop_domain::units::UtcTimestamp;

const HTML: &str = include_str!("verify.html");

fn ready(
    client: Option<IpAddr>,
    now: UtcTimestamp,
    inputs: &ProbeInputs<'_>,
) -> Result<String, ProbeReject> {
    current_arm(inputs.arms, client.ok_or(ProbeReject::NotArmed)?, now)?;
    if inputs.key.is_none_or(|key| key.len() < PROBE_KEY_MIN_LEN) {
        return Err(ProbeReject::Unavailable);
    }
    inputs
        .ca_fp
        .and_then(|fp| normalize_fp(fp).ok())
        .ok_or(ProbeReject::Unavailable)
}

pub(super) fn page(
    host: &str,
    req: &HttpRequestHead,
    client: Option<IpAddr>,
    now: UtcTimestamp,
    inputs: &ProbeInputs<'_>,
) -> ProbeAnswer {
    // Squid supplies the absolute URL of a bumped request in REQMOD.
    // A Host header alone is insufficient to establish HTTPS.
    if !req
        .target
        .eq_ignore_ascii_case(&format!("https://{host}/verify"))
        && !req
            .target
            .eq_ignore_ascii_case(&format!("https://{host}:443/verify"))
    {
        return reject(ProbeReject::BadRequest);
    }
    let (status, reason, message, fp) = match ready(client, now, inputs) {
        Ok(fp) => (200, "OK", "", fp),
        Err(e) => {
            let (status, reason, _) = e.status();
            let message = match e {
                ProbeReject::Expired => {
                    "The check expired. Ask the operator to arm the probe again, then reload this page."
                }
                ProbeReject::NotArmed => {
                    "Ask the operator to select Arm probe for this device under Proxy → Clients, then reload this page."
                }
                _ => "The appliance cannot run the check right now. Contact the operator.",
            };
            (status, reason, message, String::new())
        }
    };
    // Substitute only server-controlled messages and hex strings. Keep
    // this CSP nonce separate from both the arm nonce and client nonce.
    let mut nonce = [0; 16];
    if SysRng.try_fill_bytes(&mut nonce).is_err() {
        return reject(ProbeReject::Unavailable);
    }
    let nonce = hex::encode(nonce);
    let body = HTML
        .replace("{{nonce}}", &nonce)
        .replace("{{fingerprint}}", &fp)
        .replace("{{message}}", message)
        .into_bytes();
    let mut head = HttpResponseHead::new(status, reason);
    let headers = &mut head.headers;
    headers.push("Content-Type", "text/html; charset=utf-8");
    headers.push("Content-Length", body.len().to_string());
    headers.push("Cache-Control", "no-store");
    headers.push("Referrer-Policy", "no-referrer");
    headers.push("X-Content-Type-Options", "nosniff");
    headers.push("X-Frame-Options", "DENY");
    headers.push("Cross-Origin-Opener-Policy", "same-origin");
    headers.push("Cross-Origin-Resource-Policy", "same-origin");
    headers.push(
        "Content-Security-Policy",
        format!(
            "default-src 'none'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'; \
             connect-src 'self'; style-src 'nonce-{nonce}'; script-src 'nonce-{nonce}'"
        ),
    );
    ProbeAnswer::Browser { head, body }
}
