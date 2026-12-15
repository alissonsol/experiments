//! Requirements: QUAL-002, QUAL-003, CACHE-001, AV-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42e64c25-472c-4f59-802a-57ffbab2370f
//!
//! Checks against the WAN-side `vop-origin` fixture server: health, object
//! integrity (body SHA-256 against `/hash`) and request-log evidence
//! (`/admin/stats` marks and `/admin/log` counts) used to prove cache hits
//! and misses from the origin side. The admin token is read from the
//! process environment variable named in the environment file and is never
//! written to evidence.

use crate::api_checks::{StepRun, TestCtx};
use crate::env::Origin;
use crate::model::OriginCheck;
use crate::results::StepOutcome;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::time::Duration;

/// Header carrying the origin admin token.
pub const ADMIN_TOKEN_HEADER: &str = "x-vop-admin-token";

/// Largest object the harness downloads directly.
pub const MAX_DIRECT_OBJECT: u64 = 256 * 1024 * 1024;

/// `/admin/stats` response.
#[derive(Debug, Clone, Deserialize)]
struct LogStats {
    last_id: u64,
}

/// One `/admin/log` record (only the fields the harness uses).
#[derive(Debug, Clone, Deserialize)]
struct LogEntry {
    path: String,
    bytes_sent: u64,
    outcome: String,
}

/// HTTP client for one origin.
#[derive(Debug, Clone)]
pub struct OriginClient {
    origin: Origin,
    http: reqwest::Client,
    token: Option<String>,
}

impl OriginClient {
    /// Builds a client; reads the admin token from the named variable.
    pub fn new(origin: &Origin, timeout: Duration) -> Result<Self, String> {
        let http = reqwest::Client::builder()
            .timeout(timeout)
            .no_proxy()
            .build()
            .map_err(|e| format!("cannot build HTTP client: {e}"))?;
        let token = origin
            .admin_token_env
            .as_deref()
            .and_then(|v| std::env::var(v).ok());
        Ok(OriginClient {
            origin: origin.clone(),
            http,
            token,
        })
    }

    fn url(base: &str, path: &str) -> String {
        format!("{}{path}", base.trim_end_matches('/'))
    }

    async fn get(&self, base: &str, path: &str, admin: bool) -> Result<(u16, Vec<u8>), String> {
        let url = Self::url(base, path);
        let mut req = self.http.get(&url);
        if admin && let Some(t) = &self.token {
            req = req.header(ADMIN_TOKEN_HEADER, t);
        }
        let resp = req.send().await.map_err(|e| format!("GET {url}: {e}"))?;
        let status = resp.status().as_u16();
        let body = resp
            .bytes()
            .await
            .map_err(|e| format!("GET {url}: body: {e}"))?;
        Ok((status, body.to_vec()))
    }

    async fn admin_json<T: for<'de> Deserialize<'de>>(
        &self,
        path: &str,
    ) -> Result<(T, Value), String> {
        let (status, body) = self.get(&self.origin.admin_url, path, true).await?;
        if status != 200 {
            return Err(format!(
                "GET {path} on the origin admin listener returned HTTP {status}"
            ));
        }
        let raw: Value =
            serde_json::from_slice(&body).map_err(|e| format!("{path}: invalid JSON: {e}"))?;
        let typed = serde_json::from_value(raw.clone())
            .map_err(|e| format!("{path}: unexpected shape: {e}"))?;
        Ok((typed, raw))
    }

    /// Executes one origin check.
    pub async fn run(&self, check: &OriginCheck, ctx: &mut TestCtx) -> StepRun {
        match self.run_inner(check, ctx).await {
            Ok(r) => r,
            Err(e) => StepRun {
                outcome: StepOutcome::blocked(format!(
                    "origin `{}` unavailable: {e}",
                    self.origin.name
                )),
                observed: e,
                raw: json!({ "origin": self.origin.name }),
                log: None,
            },
        }
    }

    async fn run_inner(&self, check: &OriginCheck, ctx: &mut TestCtx) -> Result<StepRun, String> {
        let name = &self.origin.name;
        Ok(match check {
            OriginCheck::Healthy => {
                let (public, _) = self.get(&self.origin.base_url, "/healthz", false).await?;
                let (admin, _) = self.get(&self.origin.admin_url, "/healthz", true).await?;
                let raw = json!({ "origin": name, "public_status": public, "admin_status": admin });
                if public == 200 && admin == 200 {
                    run(StepOutcome::Pass, "origin healthy on both listeners", raw)
                } else {
                    run(
                        StepOutcome::fail("origin health check failed"),
                        format!("public {public}, admin {admin}"),
                        raw,
                    )
                }
            }
            OriginCheck::ObjectIntegrity { size, seed } => {
                if *size > MAX_DIRECT_OBJECT {
                    return Err(format!(
                        "object of {size} bytes exceeds the direct-download limit"
                    ));
                }
                let (hs, hash_body) = self
                    .get(
                        &self.origin.base_url,
                        &format!("/hash/{size}/{seed}"),
                        false,
                    )
                    .await?;
                let expected = String::from_utf8_lossy(&hash_body)
                    .trim()
                    .to_ascii_lowercase();
                let (os, body) = self
                    .get(&self.origin.base_url, &format!("/obj/{size}/{seed}"), false)
                    .await?;
                let actual = hex::encode(Sha256::digest(&body));
                let raw = json!({
                    "origin": name, "hash_status": hs, "object_status": os,
                    "expected_sha256": expected, "actual_sha256": actual, "bytes": body.len(),
                });
                if hs != 200 || os != 200 {
                    return Err(format!(
                        "origin returned HTTP {hs}/{os} for object {size}/{seed}"
                    ));
                }
                if actual == expected && body.len() as u64 == *size {
                    run(
                        StepOutcome::Pass,
                        format!("{size}-byte object verified, SHA-256 {actual}"),
                        raw,
                    )
                } else {
                    let msg = format!(
                        "object {size}/{seed}: {} bytes, SHA-256 {actual}, expected {expected}",
                        body.len()
                    );
                    run(StepOutcome::fail(msg.clone()), msg, raw)
                }
            }
            OriginCheck::Mark { name: mark } => {
                let (stats, raw) = self.admin_json::<LogStats>("/admin/stats").await?;
                ctx.marks.insert((*mark).to_owned(), stats.last_id);
                run(
                    StepOutcome::Pass,
                    format!("mark `{mark}` at log id {}", stats.last_id),
                    raw,
                )
            }
            OriginCheck::BodyRequestsSince {
                mark,
                path_prefix,
                min,
                max,
            } => {
                let Some(since) = ctx.marks.get(*mark).copied() else {
                    let msg = format!("mark `{mark}` was not recorded earlier in this test");
                    return Ok(run(StepOutcome::blocked(msg.clone()), msg, Value::Null));
                };
                let path = format!(
                    "/admin/log?since={since}&path_prefix={}",
                    encode_query(path_prefix)
                );
                let (entries, raw) = self.admin_json::<Vec<LogEntry>>(&path).await?;
                let count = entries
                    .iter()
                    .filter(|e| {
                        e.path.starts_with(path_prefix)
                            && e.bytes_sent > 0
                            && e.outcome == "completed"
                    })
                    .count() as u64;
                let observed = format!(
                    "{count} completed body-carrying request(s) under {path_prefix} since `{mark}`"
                );
                let raw = json!({ "since": since, "count": count, "log": raw });
                if (*min..=*max).contains(&count) {
                    run(StepOutcome::Pass, observed, raw)
                } else {
                    run(
                        StepOutcome::fail(format!("{observed}; expected {min}..={max}")),
                        observed,
                        raw,
                    )
                }
            }
        })
    }
}

fn run(outcome: StepOutcome, observed: impl Into<String>, raw: Value) -> StepRun {
    StepRun {
        outcome,
        observed: observed.into(),
        raw,
        log: None,
    }
}

/// Percent-encodes a query value (unreserved characters and `/` kept).
pub fn encode_query(v: &str) -> String {
    let mut out = String::new();
    for b in v.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~' | b'/') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_encoding() {
        assert_eq!(encode_query("/obj/a b&c"), "/obj/a%20b%26c");
        assert_eq!(OriginClient::url("http://h/", "/x"), "http://h/x");
    }
}
