//! Requirements: CFG-002, DAT-003, LOG-002
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 4234cac6-2e32-4218-947b-aa95bcfde0a6
//!
//! Diagnostics bundles (design 22): a zip with versions, the inventory, the
//! state snapshot, guest versions, recent operations, diagnostic logs (the
//! journal of the vOPNsense units, the journal of `systemd-oomd`, the guest
//! bootstrap transcript and guest health, see [`host_logs`]), and
//! on request the privileged journal, the VM console tail and the applied
//! configuration (secret references only). Everything is redacted, then
//! the secret scanner runs over the zipped files with the values of the
//! secret store as known secrets; any finding blocks the bundle and only
//! the finding locations are reported. If the secret store exists but
//! cannot be opened, the bundle is still built with the pattern scanner
//! only, and the result, the operation message and the bundle itself say
//! that the known-value check was skipped. A clean bundle is written to
//! `<state>/diagnostics/` (mode 0600, the newest 5 are kept) and offered
//! through `GET /diagnostics/{id}` and `GET /diagnostics/{id}/download`.

use super::{DiagnosticsJob, diagnostics_dir, fn_step};
use crate::api::extract::{Json, Operator, Path};
use crate::app::{AppContext, AppState};
use crate::error::{ApiFailure, ApiResult, not_found};
use crate::ops::{OpSpec, StepError};
use axum::extract::State;
use axum::http::header;
use axum::response::{IntoResponse, Response};
use base64::Engine;
use vop_contracts::api::{DiagnosticsRequest, DiagnosticsResult};
use vop_contracts::errors::ApiErrorCode;
use vop_contracts::privileged::{PrivOp, PrivOutput, PrivRequest};
use vop_domain::ids::OperationId;
use vop_domain::operation::{OperationState, ResourceDomain};
use vop_domain::{Bytes, Secret};
use vop_maintenance::MaintenanceError;
use vop_maintenance::diagnostics::{BundleFile, DiagnosticsSources, build_bundle};
use vop_maintenance::sys::{CommandRunner, CommandSpec};

/// `journalctl` binary.
pub const JOURNALCTL: &str = "/usr/bin/journalctl";
/// Journal lines collected per bundle.
pub const JOURNAL_LINES: &str = "5000";
/// Largest log tail kept per file (bytes, the newest part is kept).
pub const MAX_LOG_BYTES: usize = 4 << 20;
/// Units whose journal goes into the bundle.
pub const JOURNAL_UNITS: [&str; 3] = [
    "vopnsensed.service",
    "vopnsense-privileged.service",
    "vopnsense-boot-guard.service",
];

/// Host units whose journal goes into the bundle as `host-journal.txt`,
/// with its own line budget so the controller's own messages cannot push
/// them out: `systemd-oomd` logs every cgroup it kills under memory
/// pressure or swap use (HW-06; the soak's evidence checkpoint keeps them).
pub const HOST_JOURNAL_UNITS: [&str; 1] = ["systemd-oomd.service"];
/// Journal lines of [`HOST_JOURNAL_UNITS`] collected per bundle.
pub const HOST_JOURNAL_LINES: &str = "1000";

/// Guest bootstrap transcript under the runtime root (written by the
/// lifecycle area's provisioning).
pub const BOOTSTRAP_TRANSCRIPT: &str = "guest/bootstrap-transcript.log";

/// Bundles kept on disk.
pub const KEEP_BUNDLES: usize = 5;
/// Operations included in the bundle.
pub const OPERATIONS_IN_BUNDLE: u32 = 200;

fn json_value<T: serde::Serialize>(v: &T) -> serde_json::Value {
    serde_json::to_value(v).unwrap_or(serde_json::Value::Null)
}

async fn privileged_journal(ctx: &AppContext, req: &DiagnosticsRequest) -> Option<String> {
    let op = PrivOp::ReadJournal {
        since: req.events_since,
    };
    match ctx.ports.privileged.call(PrivRequest::new(op, None)).await {
        Ok(PrivOutput::Journal { entries }) => Some(
            entries
                .iter()
                .map(|e| serde_json::to_string(e).unwrap_or_default())
                .collect::<Vec<_>>()
                .join("\n"),
        ),
        Ok(_) => Some("unexpected answer from the privileged helper".to_owned()),
        Err(e) => Some(format!("privileged journal unavailable: {e}")),
    }
}

fn journalctl(units: &[&str], lines: &str) -> CommandSpec {
    let mut args: Vec<&str> = Vec::new();
    for u in units {
        args.extend(["-u", u]);
    }
    args.extend(["-n", lines, "-o", "short-iso-precise", "--no-pager", "-q"]);
    CommandSpec::new(JOURNALCTL, &args, std::time::Duration::from_secs(30))
}

/// The fixed `journalctl` argv for the controller units.
pub fn journal_command() -> CommandSpec {
    journalctl(&JOURNAL_UNITS, JOURNAL_LINES)
}

/// The fixed `journalctl` argv for [`HOST_JOURNAL_UNITS`].
pub fn host_journal_command() -> CommandSpec {
    journalctl(&HOST_JOURNAL_UNITS, HOST_JOURNAL_LINES)
}

/// The output of a journal command, or a note saying why it is missing.
async fn journal_text(runner: &dyn CommandRunner, spec: &CommandSpec) -> String {
    match runner.run(spec).await {
        Ok(out) if out.success() => tail_bytes(&out.stdout).to_owned(),
        Ok(out) => format!(
            "journal unavailable (exit {:?}): {}\n",
            out.status,
            out.stderr.lines().last().unwrap_or_default()
        ),
        Err(e) => format!("journal unavailable: {e}\n"),
    }
}

/// The newest [`MAX_LOG_BYTES`] of `text` (cut at a line start).
pub fn tail_bytes(text: &str) -> &str {
    if text.len() <= MAX_LOG_BYTES {
        return text;
    }
    let mut cut = text.len() - MAX_LOG_BYTES;
    while !text.is_char_boundary(cut) {
        cut += 1;
    }
    let rest = &text[cut..];
    rest.find('\n').map_or(rest, |i| &rest[i + 1..])
}

/// Host-side logs for the bundle: the journal of the vOPNsense units and of
/// [`HOST_JOURNAL_UNITS`] (through `runner`, fixed argv) and the guest
/// bootstrap transcript under the runtime root. A source that cannot be
/// read becomes a short note in its file, so the bundle shows why it is
/// missing.
pub async fn host_logs(
    runner: &dyn CommandRunner,
    root: Option<&std::path::Path>,
) -> Vec<BundleFile> {
    let journal = journal_text(runner, &journal_command()).await;
    let mut files = vec![BundleFile {
        path: "journal.txt".to_owned(),
        content: journal.into_bytes(),
    }];
    if let Some(root) = root {
        let transcript = root.join(BOOTSTRAP_TRANSCRIPT);
        match std::fs::read(&transcript) {
            Ok(b) => files.push(BundleFile {
                path: "guest-bootstrap-transcript.log".to_owned(),
                content: tail_bytes(&String::from_utf8_lossy(&b)).as_bytes().to_vec(),
            }),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => files.push(BundleFile {
                path: "guest-bootstrap-transcript.log".to_owned(),
                content: format!("transcript unreadable: {e}\n").into_bytes(),
            }),
        }
    }
    files.push(BundleFile {
        path: "host-journal.txt".to_owned(),
        content: journal_text(runner, &host_journal_command())
            .await
            .into_bytes(),
    });
    files
}

/// Gathers the bundle sources.
pub async fn gather(ctx: &AppContext, req: &DiagnosticsRequest) -> DiagnosticsSources {
    let m = &ctx.areas.maintenance;
    let backend = m.backend();
    let data = m.persisted(ctx);
    let mut logs = backend.diagnostic_logs(ctx).await;
    if let Ok(ops) = ctx.ops.list(OPERATIONS_IN_BUNDLE) {
        logs.push(BundleFile {
            path: "operations.json".to_owned(),
            content: serde_json::to_vec_pretty(&ops).unwrap_or_default(),
        });
    }
    let guest_health = match backend.guest_versions(ctx).await {
        Ok(v) => Some(json_value(&v)),
        Err(e) => Some(serde_json::json!({"unavailable": e})),
    };
    let config_toml = if req.config {
        match ctx.config_txn.applied() {
            Ok(Some(_)) => ctx
                .config_txn
                .export(vop_contracts::api::ConfigFormat::Toml)
                .ok(),
            _ => None,
        }
    } else {
        None
    };
    DiagnosticsSources {
        versions: super::backups::component_versions(ctx),
        inventory: data.inventory,
        state: json_value(&ctx.state.snapshot()),
        guest_health,
        logs,
        privileged_journal: if req.privileged_journal {
            privileged_journal(ctx, req).await
        } else {
            None
        },
        console_tail: if req.console_tail {
            backend.console_tail(ctx).await
        } else {
            None
        },
        config_toml,
    }
}

/// Secret values that must never appear in a bundle: every value of the
/// secret store, and for values that are not UTF-8 their hex and base64
/// forms. `Err` when a store exists but cannot be opened.
pub fn known_secrets(ctx: &AppContext) -> Result<Vec<Secret<String>>, String> {
    let Some(store) = ctx.areas.maintenance.backend().secret_store(ctx)? else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for id in store.ids() {
        let Some(v) = store.get(&id) else { continue };
        match std::str::from_utf8(v) {
            Ok(s) => out.push(Secret::new(s.to_owned())),
            Err(_) => {
                out.push(Secret::new(hex::encode(v)));
                out.push(Secret::new(
                    base64::engine::general_purpose::STANDARD.encode(v),
                ));
            }
        }
    }
    Ok(out)
}

/// Text of the scan note when the known-value check was skipped.
pub fn skipped_note(reason: &str) -> String {
    format!("known_secret_scan: skipped ({reason}); only the pattern scanner ran")
}

fn blocked_message(e: &MaintenanceError) -> String {
    match e {
        MaintenanceError::DiagnosticsBlocked { count, findings } => format!(
            "the secret scanner blocked the bundle ({count} finding(s): {}); nothing was offered",
            findings
                .iter()
                .map(|f| format!("{}:{} {:?}", f.file, f.line, f.kind))
                .collect::<Vec<_>>()
                .join(", ")
        ),
        other => format!("diagnostics bundle failed: {other}"),
    }
}

/// Builds, scans and writes the bundle of operation `id`.
pub async fn run(
    ctx: &AppContext,
    req: &DiagnosticsRequest,
    id: OperationId,
) -> Result<DiagnosticsJob, String> {
    let mut sources = gather(ctx, req).await;
    let (known, scan_note) = match known_secrets(ctx) {
        Ok(k) => (k, None),
        Err(e) => {
            tracing::warn!(error = %e, "secret store unreadable; the diagnostics bundle is scanned by pattern only");
            let note = skipped_note(&e);
            sources.logs.push(BundleFile {
                path: "known-secret-scan.txt".to_owned(),
                content: format!("{note}\n").into_bytes(),
            });
            (Vec::new(), Some(note))
        }
    };
    let now = ctx.clock.now();
    let r = req.clone();
    let bytes = tokio::task::spawn_blocking(move || build_bundle(&r, &sources, now, &known))
        .await
        .map_err(|e| format!("diagnostics task failed: {e}"))?
        .map_err(|e| blocked_message(&e))?;
    let dir = diagnostics_dir(ctx);
    std::fs::create_dir_all(&dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let file_name = bundle_file_name(id);
    let path = dir.join(&file_name);
    vop_storage::atomic::atomic_write_mode(&path, &bytes, 0o600).map_err(|e| e.to_string())?;
    prune(ctx, &file_name);
    let result = DiagnosticsResult {
        operation_id: id,
        file_name,
        size: Bytes(bytes.len() as u64),
        sha256: vop_maintenance::backup::sha256_hex(&bytes),
        download: format!("/diagnostics/{id}/download"),
    };
    Ok(DiagnosticsJob {
        result,
        path,
        known_secret_scan: scan_note,
    })
}

/// File name of the bundle of operation `id`.
pub fn bundle_file_name(id: OperationId) -> String {
    format!("vopnsense-diagnostics-{id}.zip")
}

/// Keeps the newest [`KEEP_BUNDLES`] bundles (and always `keep`).
fn prune(ctx: &AppContext, keep: &str) {
    let dir = diagnostics_dir(ctx);
    let Ok(rd) = std::fs::read_dir(&dir) else {
        return;
    };
    let mut files: Vec<(std::time::SystemTime, std::path::PathBuf)> = rd
        .filter_map(Result::ok)
        .filter(|e| {
            e.file_name()
                .to_str()
                .is_some_and(|n| n.starts_with("vopnsense-diagnostics-") && n != keep)
        })
        .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
        .collect();
    files.sort_by_key(|f| std::cmp::Reverse(f.0));
    for (_, p) in files.into_iter().skip(KEEP_BUNDLES.saturating_sub(1)) {
        match std::fs::remove_file(&p) {
            Ok(()) => ctx
                .areas
                .maintenance
                .jobs()
                .diagnostics
                .retain(|_, j| j.path != p),
            Err(e) => {
                tracing::warn!(error = %e, path = %p.display(), "old diagnostics bundle not removed");
            }
        }
    }
}

/// `POST /diagnostics`.
pub async fn create(
    State(ctx): State<AppState>,
    op: Operator,
    Json(req): Json<DiagnosticsRequest>,
) -> ApiResult<Response> {
    let c = ctx.clone();
    let step = fn_step("Collect, redact and scan", move |cx| {
        let (c, req) = (c.clone(), req.clone());
        async move {
            let job = run(&c, &req, cx.operation_id)
                .await
                .map_err(StepError::new)?;
            match &job.known_secret_scan {
                Some(note) => cx.report(format!("bundle {} ({note})", job.path.display())),
                None => cx.report(format!("bundle {}", job.path.display())),
            }
            c.areas
                .maintenance
                .jobs()
                .diagnostics
                .insert(cx.operation_id, job);
            Ok(())
        }
    });
    let id = ctx.ops.submit(
        OpSpec::new("diagnostics.bundle", ResourceDomain::Independent)
            .step(step)
            .by(Some(op.actor), op.origin),
    )?;
    Ok(crate::api::accepted(id))
}

/// A bundle of a previous controller run, derived from its file.
fn job_from_disk(ctx: &AppContext, id: OperationId) -> Option<DiagnosticsJob> {
    let file_name = bundle_file_name(id);
    let path = diagnostics_dir(ctx).join(&file_name);
    let bytes = std::fs::read(&path).ok()?;
    Some(DiagnosticsJob {
        result: DiagnosticsResult {
            operation_id: id,
            file_name,
            size: Bytes(bytes.len() as u64),
            sha256: vop_maintenance::backup::sha256_hex(&bytes),
            download: format!("/diagnostics/{id}/download"),
        },
        path,
        known_secret_scan: None,
    })
}

fn job(ctx: &AppContext, id: uuid::Uuid) -> ApiResult<DiagnosticsJob> {
    let id = OperationId::from_uuid(id);
    if let Some(j) = ctx.areas.maintenance.jobs().diagnostics.get(&id) {
        return Ok(j.clone());
    }
    match ctx.ops.get(id)? {
        Some(op) if !op.state.is_terminal() => Err(ApiFailure::new(
            ApiErrorCode::InvalidState,
            "the diagnostics bundle is not ready yet",
        )),
        Some(op) if op.state != OperationState::Succeeded => Err(ApiFailure::new(
            ApiErrorCode::InvalidState,
            format!(
                "no bundle: {}",
                op.message
                    .unwrap_or_else(|| "the operation produced none".to_owned())
            ),
        )),
        _ => job_from_disk(ctx, id).ok_or_else(|| not_found(format!("diagnostics {id}"))),
    }
}

/// `GET /diagnostics/{id}` body: the contract result plus the bundle file
/// on the controller host (used by `vopnsensectl diagnostics --output`).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize)]
pub struct DiagnosticsItem {
    /// Contract fields.
    #[serde(flatten)]
    pub result: DiagnosticsResult,
    /// Bundle file on the controller host.
    pub path: String,
    /// `complete`, or why the known-secret scan was skipped.
    pub known_secret_scan: String,
}

/// `GET /diagnostics/{id}` (non-contract).
pub async fn get_result(
    State(ctx): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<axum::Json<DiagnosticsItem>> {
    let j = job(&ctx, id)?;
    Ok(axum::Json(DiagnosticsItem {
        result: j.result,
        path: j.path.display().to_string(),
        known_secret_scan: j.known_secret_scan.unwrap_or_else(|| "complete".to_owned()),
    }))
}

/// `GET /diagnostics/{id}/download` (non-contract).
pub async fn download(
    State(ctx): State<AppState>,
    Path(id): Path<uuid::Uuid>,
) -> ApiResult<Response> {
    let j = job(&ctx, id)?;
    let bytes = match tokio::fs::read(&j.path).await {
        Ok(b) => b,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            ctx.areas
                .maintenance
                .jobs()
                .diagnostics
                .remove(&OperationId::from_uuid(id));
            return Err(not_found(format!(
                "the bundle of diagnostics {id} was removed (only the newest {KEEP_BUNDLES} are kept)"
            )));
        }
        Err(e) => return Err(ApiFailure(crate::error::internal(e))),
    };
    Ok((
        [
            (header::CONTENT_TYPE, "application/zip".to_owned()),
            (
                header::CONTENT_DISPOSITION,
                format!("attachment; filename=\"{}\"", j.result.file_name),
            ),
        ],
        bytes,
    )
        .into_response())
}

#[cfg(test)]
mod tests;
