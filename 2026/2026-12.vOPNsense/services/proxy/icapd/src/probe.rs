//! Requirements: CERT-004, PRX-007, PRX-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42838b84-c2a8-425e-9f5a-d99e505bae16
//!
//! Enrollment trust probe responder (design 15.5, `vop-contracts::probe`):
//! on REQMOD of `GET https://<probe host>/probe?nonce=<client nonce>` icapd
//! answers the request itself. The client must be armed (its address in a
//! non-expired entry of the arm state file written by `vop-guestd`); the
//! response carries the [`ProbeResponse`] JSON and the `X-Vop-Probe` MAC
//! computed with [`probe_mac`], and an [`ProbeCompleted`] record is emitted.
//! Unarmed, expired or malformed probes get an error page and no MAC.
//! The separate HTTPS `/verify` page only starts a browser client. Opening
//! the page never completes a probe or adds the device to interception.
//! Requests for other hosts are not probes.

mod browser;

use std::net::IpAddr;

use vop_contracts::probe::{
    PROBE_HEADER, PROBE_PATH, ProbeCompleted, ProbeResponse, normalize_fp, probe_mac,
    validate_nonce, verification_code,
};
use vop_domain::units::UtcTimestamp;

use crate::icap::{HttpRequestHead, HttpResponseHead};

/// The arm state file written by `vop-guestd` (`POST /v1/probe/arm`) at
/// `vop_contracts::names::PROBE_ARM_STATE_PATH`: the shared contract type,
/// parsed leniently (missing `version`, `armed_at` and `ca_generation`
/// default; unknown fields are ignored). The MAC always binds the active
/// CA fingerprint file, whatever `ca_generation` an arm requested.
pub use vop_contracts::probe::{ArmEntry, ArmState};

/// Why a probe was refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeReject {
    /// The client is not armed.
    NotArmed,
    /// The arming expired.
    Expired,
    /// Wrong path, method or nonce.
    BadRequest,
    /// Key or fingerprint unavailable.
    Unavailable,
}

impl ProbeReject {
    /// HTTP status and machine reason.
    pub fn status(self) -> (u16, &'static str, &'static str) {
        match self {
            ProbeReject::NotArmed => (403, "Forbidden", "not_armed"),
            ProbeReject::Expired => (403, "Forbidden", "expired"),
            ProbeReject::BadRequest => (400, "Bad Request", "bad_request"),
            ProbeReject::Unavailable => (503, "Service Unavailable", "unavailable"),
        }
    }
}

/// Inputs available to the responder.
pub struct ProbeInputs<'a> {
    /// Arm state.
    pub arms: Option<&'a ArmState>,
    /// MAC key (exposed only here).
    pub key: Option<&'a [u8]>,
    /// Active CA fingerprint.
    pub ca_fp: Option<&'a str>,
}

/// Responder decision.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProbeAnswer {
    /// Not a probe request.
    NotProbe,
    /// Browser instructions with no verification code or stream record.
    Browser {
        /// HTTP head, including the per-response content security policy.
        head: HttpResponseHead,
        /// Self-contained HTML.
        body: Vec<u8>,
    },
    /// Successful probe.
    Answer {
        /// Response head (with `X-Vop-Probe`).
        head: HttpResponseHead,
        /// JSON body.
        body: Vec<u8>,
        /// Stream record to emit.
        completed: ProbeCompleted,
    },
    /// Refused probe.
    Reject {
        /// Response head.
        head: HttpResponseHead,
        /// JSON body.
        body: Vec<u8>,
        /// Reason.
        reason: ProbeReject,
    },
}

fn json_head(status: u16, reason: &str, len: usize) -> HttpResponseHead {
    let mut h = HttpResponseHead::new(status, reason);
    h.headers.push("Content-Type", "application/json");
    h.headers.push("Cache-Control", "no-store");
    h.headers.push("Content-Length", len.to_string());
    h
}

fn reject(r: ProbeReject) -> ProbeAnswer {
    let (status, phrase, why) = r.status();
    let body = format!("{{\"vop_probe\":0,\"error\":\"{why}\"}}").into_bytes();
    ProbeAnswer::Reject {
        head: json_head(status, phrase, body.len()),
        body,
        reason: r,
    }
}

/// True if `req` targets the probe host.
pub fn is_probe_host(req: &HttpRequestHead, probe_host: &str) -> bool {
    req.host()
        .is_some_and(|h| h.eq_ignore_ascii_case(probe_host))
}

fn current_arm(
    arms: Option<&ArmState>,
    client: IpAddr,
    now: UtcTimestamp,
) -> Result<&ArmEntry, ProbeReject> {
    let arm = arms
        .into_iter()
        .flat_map(|state| &state.arms)
        .filter(|e| e.client_addrs.contains(&client))
        .max_by_key(|e| e.expires_at)
        .ok_or(ProbeReject::NotArmed)?;
    if arm.expires_at <= now {
        return Err(ProbeReject::Expired);
    }
    Ok(arm)
}

/// Answers a probe request.
pub fn answer(
    probe_host: &str,
    req: &HttpRequestHead,
    client: Option<IpAddr>,
    now: UtcTimestamp,
    inputs: &ProbeInputs<'_>,
) -> ProbeAnswer {
    if !is_probe_host(req, probe_host) {
        return ProbeAnswer::NotProbe;
    }
    if req.method == "GET" && req.path_and_query() == "/verify" {
        return browser::page(probe_host, req, client, now, inputs);
    }
    if req.method != "GET" || req.path() != PROBE_PATH {
        return reject(ProbeReject::BadRequest);
    }
    let Some(client_nonce) = req
        .query_param("nonce")
        .filter(|n| validate_nonce(n).is_ok())
    else {
        return reject(ProbeReject::BadRequest);
    };
    let Some(client) = client else {
        return reject(ProbeReject::NotArmed);
    };
    let arm = match current_arm(inputs.arms, client, now) {
        Ok(arm) => arm,
        Err(reason) => return reject(reason),
    };
    let fp = inputs.ca_fp.and_then(|f| normalize_fp(f).ok());
    let (Some(fp), Some(key)) = (fp, inputs.key) else {
        return reject(ProbeReject::Unavailable);
    };
    let Ok(mac) = probe_mac(key, &arm.nonce, client, &fp, client_nonce) else {
        return reject(ProbeReject::Unavailable);
    };
    let resp = ProbeResponse {
        vop_probe: 1,
        nonce: client_nonce.to_owned(),
        ca_fp: fp.clone(),
        inspected: true,
        client,
    };
    let Ok(body) = serde_json::to_vec(&resp) else {
        return reject(ProbeReject::Unavailable);
    };
    let mut head = json_head(200, "OK", body.len());
    head.headers.push(PROBE_HEADER, hex::encode(mac));
    let completed = ProbeCompleted {
        ts: now,
        client_ip: client,
        client_nonce: client_nonce.to_owned(),
        arm_nonce: arm.nonce.clone(),
        ca_fp: fp,
        code: verification_code(&mac),
    };
    ProbeAnswer::Answer {
        head,
        body,
        completed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vop_domain::config::DEFAULT_PROBE_HOST;

    const ARM: &str = "0123456789abcdef0123456789abcdef";
    const CLI: &str = "fedcba9876543210fedcba9876543210";
    const KEY: [u8; 32] = [7u8; 32];

    fn fp() -> String {
        "ab".repeat(32)
    }

    fn arms(expires: i64) -> ArmState {
        ArmState {
            version: 1,
            arms: vec![ArmEntry {
                client_addrs: vec!["192.168.1.20".parse().unwrap()],
                nonce: ARM.into(),
                armed_at: UtcTimestamp::default(),
                expires_at: UtcTimestamp(expires),
                ca_generation: None,
            }],
        }
    }

    fn req(target: &str) -> HttpRequestHead {
        HttpRequestHead::parse(
            format!("GET {target} HTTP/1.1\r\nHost: {DEFAULT_PROBE_HOST}\r\n\r\n").as_bytes(),
        )
        .unwrap()
    }

    fn run(target: &str, client: &str, now: i64, a: &ArmState) -> ProbeAnswer {
        let f = fp();
        answer(
            DEFAULT_PROBE_HOST,
            &req(target),
            client.parse().ok(),
            UtcTimestamp(now),
            &ProbeInputs {
                arms: Some(a),
                key: Some(&KEY),
                ca_fp: Some(&f),
            },
        )
    }

    #[test]
    fn browser_has_no_result_until_the_separate_json_request() {
        let a = arms(10_000);
        let target = format!("https://{DEFAULT_PROBE_HOST}/verify");
        let render = || {
            let ProbeAnswer::Browser { head, body } = run(&target, "192.168.1.20", 5_000, &a)
            else {
                panic!("browser page")
            };
            assert_eq!(head.status, 200);
            assert_eq!(head.content_length(), Ok(Some(body.len() as u64)));
            let headers = head.headers;
            assert!(!headers.contains(PROBE_HEADER));
            assert!(!headers.contains("Access-Control-Allow-Origin"));
            assert_eq!(headers.get("Cache-Control"), Some("no-store"));
            assert_eq!(headers.get("Referrer-Policy"), Some("no-referrer"));
            assert_eq!(headers.get("X-Frame-Options"), Some("DENY"));
            let csp = headers.get("Content-Security-Policy").unwrap();
            for directive in [
                "default-src 'none'",
                "connect-src 'self'",
                "frame-ancestors 'none'",
            ] {
                assert!(csp.contains(directive));
            }
            let html = String::from_utf8(body).unwrap();
            let nonce = csp
                .split_once("script-src 'nonce-")
                .unwrap()
                .1
                .trim_end_matches('\'');
            assert_eq!(hex::decode(nonce).unwrap().len(), 16);
            assert!(html.contains(&format!(r#"<script nonce="{nonce}">"#)));
            assert!(html.contains(&format!(r#"<style nonce="{nonce}">"#)));
            assert!(html.contains(&fp()));
            assert!(!html.contains(ARM));
            assert!(!html.contains(&hex::encode(KEY)));
            assert!(!html.contains("{{"));
            nonce.to_owned()
        };
        assert_ne!(render(), render(), "separate per-response CSP nonces");
    }

    #[test]
    fn browser_is_scoped_to_https_probe_host_and_current_arm() {
        let a = arms(10_000);
        for target in [
            "/verify".into(),
            format!("http://{DEFAULT_PROBE_HOST}/verify"),
            format!("https://{DEFAULT_PROBE_HOST}:8443/verify"),
            format!("https://user@{DEFAULT_PROBE_HOST}/verify"),
            format!("https://{DEFAULT_PROBE_HOST}/verify?nonce={CLI}"),
        ] {
            assert!(matches!(
                run(&target, "192.168.1.20", 0, &a),
                ProbeAnswer::Reject {
                    reason: ProbeReject::BadRequest,
                    ..
                }
            ));
        }
        assert_eq!(
            run("https://elsewhere.example/verify", "192.168.1.20", 0, &a),
            ProbeAnswer::NotProbe
        );
        let target = format!("https://{DEFAULT_PROBE_HOST}:443/verify");
        for (client, now, hint) in [
            ("192.168.1.99", 0, "Arm probe"),
            ("192.168.1.20", 10_000, "expired"),
        ] {
            let ProbeAnswer::Browser { head, body } = run(&target, client, now, &a) else {
                panic!("expected browser error")
            };
            assert_eq!(head.status, 403);
            assert!(!head.headers.contains(PROBE_HEADER));
            let html = String::from_utf8(body).unwrap();
            assert!(html.contains(hint));
            assert!(html.contains(r#"data-fingerprint="""#));
            assert!(!html.contains(&fp()));
        }
    }

    #[test]
    fn happy_path_matches_contract_mac() {
        let a = arms(10_000);
        let ProbeAnswer::Answer {
            head,
            body,
            completed,
        } = run(
            &format!("https://{DEFAULT_PROBE_HOST}/probe?nonce={CLI}"),
            "192.168.1.20",
            5_000,
            &a,
        )
        else {
            panic!("expected answer")
        };
        let mac = probe_mac(&KEY, ARM, "192.168.1.20".parse().unwrap(), &fp(), CLI).unwrap();
        assert_eq!(
            head.headers.get(PROBE_HEADER),
            Some(hex::encode(mac).as_str())
        );
        let r: ProbeResponse = serde_json::from_slice(&body).unwrap();
        assert_eq!((r.vop_probe, r.nonce.as_str(), r.inspected), (1, CLI, true));
        assert_eq!(completed.code, verification_code(&mac));
        assert_eq!(completed.arm_nonce, ARM);
        assert_eq!(
            head.headers.get("Content-Length"),
            Some(body.len().to_string().as_str())
        );
    }

    #[test]
    fn refusals() {
        let a = arms(10_000);
        let reason = |ans: ProbeAnswer| match ans {
            ProbeAnswer::Reject { reason, head, .. } => {
                assert!(head.status >= 400);
                reason
            }
            other => panic!("expected reject, got {other:?}"),
        };
        let ok = format!("/probe?nonce={CLI}");
        assert_eq!(
            reason(run(&ok, "192.168.1.99", 5_000, &a)),
            ProbeReject::NotArmed
        );
        assert_eq!(
            reason(run(&ok, "192.168.1.20", 10_000, &a)),
            ProbeReject::Expired
        );
        assert_eq!(
            reason(run("/other", "192.168.1.20", 5_000, &a)),
            ProbeReject::BadRequest
        );
        assert_eq!(
            reason(run("/probe?nonce=XYZ", "192.168.1.20", 5_000, &a)),
            ProbeReject::BadRequest
        );
        assert_eq!(
            reason(run(&ok, "not-an-ip", 5_000, &a)),
            ProbeReject::NotArmed
        );
        let mut post = req(&ok);
        post.method = "POST".into();
        let f = fp();
        let inputs = ProbeInputs {
            arms: Some(&a),
            key: Some(&KEY),
            ca_fp: Some(&f),
        };
        assert_eq!(
            reason(answer(
                DEFAULT_PROBE_HOST,
                &post,
                Some("192.168.1.20".parse().unwrap()),
                UtcTimestamp(1),
                &inputs
            )),
            ProbeReject::BadRequest
        );
        let nokey = ProbeInputs {
            arms: Some(&a),
            key: None,
            ca_fp: Some(&f),
        };
        assert_eq!(
            reason(answer(
                DEFAULT_PROBE_HOST,
                &req(&ok),
                Some("192.168.1.20".parse().unwrap()),
                UtcTimestamp(1),
                &nokey
            )),
            ProbeReject::Unavailable
        );
        let shortkey = ProbeInputs {
            arms: Some(&a),
            key: Some(&[1u8; 4]),
            ca_fp: Some(&f),
        };
        assert_eq!(
            reason(answer(
                DEFAULT_PROBE_HOST,
                &req(&ok),
                Some("192.168.1.20".parse().unwrap()),
                UtcTimestamp(1),
                &shortkey
            )),
            ProbeReject::Unavailable
        );
        let noarms = ProbeInputs {
            arms: None,
            key: Some(&KEY),
            ca_fp: Some(&f),
        };
        assert_eq!(
            reason(answer(
                DEFAULT_PROBE_HOST,
                &req(&ok),
                Some("192.168.1.20".parse().unwrap()),
                UtcTimestamp(1),
                &noarms
            )),
            ProbeReject::NotArmed
        );
        for r in [
            ProbeReject::NotArmed,
            ProbeReject::Expired,
            ProbeReject::BadRequest,
            ProbeReject::Unavailable,
        ] {
            assert!(r.status().0 >= 400);
        }
    }

    #[test]
    fn wrong_host_is_not_a_probe_and_guestd_file_format() {
        let other = HttpRequestHead::parse(
            format!("GET /probe?nonce={CLI} HTTP/1.1\r\nHost: example.com\r\n\r\n").as_bytes(),
        )
        .unwrap();
        let a = arms(10_000);
        let inputs = ProbeInputs {
            arms: Some(&a),
            key: Some(&KEY),
            ca_fp: None,
        };
        assert_eq!(
            answer(
                DEFAULT_PROBE_HOST,
                &other,
                Some("192.168.1.20".parse().unwrap()),
                UtcTimestamp(1),
                &inputs
            ),
            ProbeAnswer::NotProbe
        );
        // No active fingerprint: unavailable, even with a CA generation set.
        let mut a2 = arms(10_000);
        a2.arms[0].ca_generation = Some(2);
        let probe = req(&format!("/probe?nonce={CLI}"));
        let r = answer(
            DEFAULT_PROBE_HOST,
            &probe,
            Some("192.168.1.20".parse().unwrap()),
            UtcTimestamp(1),
            &inputs,
        );
        assert!(matches!(
            r,
            ProbeAnswer::Reject {
                reason: ProbeReject::Unavailable,
                ..
            }
        ));
        let f = "CD".repeat(32);
        let inputs = ProbeInputs {
            arms: Some(&a2),
            key: Some(&KEY),
            ca_fp: Some(&f),
        };
        let ProbeAnswer::Answer { completed, .. } = answer(
            DEFAULT_PROBE_HOST,
            &probe,
            Some("192.168.1.20".parse().unwrap()),
            UtcTimestamp(1),
            &inputs,
        ) else {
            panic!("answer")
        };
        assert_eq!(
            completed.ca_fp,
            "cd".repeat(32),
            "the active fingerprint, normalized"
        );
        // Exactly what vop-guestd's ArmState serializes.
        let guestd = r#"{"version":1,"arms":[{"nonce":"n","client_addrs":["::1"],"armed_at":1,"expires_at":5,"ca_generation":null,"future":true}]}"#;
        let parsed: ArmState = serde_json::from_str(guestd).unwrap();
        assert_eq!(
            (
                parsed.version,
                parsed.arms[0].armed_at,
                parsed.arms[0].ca_generation
            ),
            (1, UtcTimestamp(1), None)
        );
        // Files of older writers without version, armed_at or ca_generation.
        let old: ArmState = serde_json::from_str(
            r#"{"arms":[{"nonce":"n","client_addrs":["::1"],"expires_at":5}]}"#,
        )
        .unwrap();
        assert_eq!(
            (old.version, old.arms[0].armed_at, old.arms[0].ca_generation),
            (0, UtcTimestamp::default(), None)
        );
    }
}
