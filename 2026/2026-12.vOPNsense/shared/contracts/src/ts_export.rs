//! Requirements: GUI-001, GUI-002, APP-003
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 423339a5-d367-4796-ba3a-d928dad1164c
//!
//! TypeScript bindings for every API type (design 21.1): each type is
//! rendered with `ts-rs` (large integers as `number`, since every 64-bit
//! value on the wire is below 2^53) into `<Name>.ts`, and an `index.ts`
//! re-exports them all. `constants.ts` carries the shared value constants:
//! the typed-confirmation phrases ([`crate::confirm`]), the monitoring
//! metric names and label names ([`crate::metrics`]) and
//! `MIN_PASSPHRASE_LEN`. Files are
//! written atomically and only when their content changed; stale `.ts`
//! files of removed types are deleted.

use std::collections::BTreeSet;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use ts_rs::{Config, TS};

/// Errors while exporting bindings.
#[derive(Debug, thiserror::Error)]
pub enum ExportError {
    /// ts-rs failed to render a type.
    #[error("rendering {name} failed: {message}")]
    Render {
        /// Type name.
        name: String,
        /// ts-rs message.
        message: String,
    },
    /// File system error.
    #[error("writing {path}: {source}")]
    Io {
        /// Path.
        path: PathBuf,
        /// Cause.
        #[source]
        source: io::Error,
    },
}

/// Summary of an export run.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExportSummary {
    /// Every exported type name (sorted).
    pub types: Vec<String>,
    /// Files written because their content changed.
    pub written: Vec<String>,
    /// Stale files removed.
    pub removed: Vec<String>,
}

/// The ts-rs configuration used for all bindings.
pub fn config() -> Config {
    Config::new().with_large_int("number")
}

/// Rendered binding of one type: `(name, file content)`.
type Rendered = (String, String);

fn render<T: TS + 'static>(cfg: &Config) -> Result<Rendered, ExportError> {
    let name = T::ident(cfg);
    let content = T::export_to_string(cfg).map_err(|e| ExportError::Render {
        name: name.clone(),
        message: e.to_string(),
    })?;
    Ok((name, content))
}

macro_rules! render_all {
    ($cfg:expr, $($ty:ty),+ $(,)?) => {
        vec![$(render::<$ty>($cfg)?),+]
    };
}

/// Renders every exported type of `vop-domain` and `vop-contracts`.
pub fn render_bindings() -> Result<Vec<Rendered>, ExportError> {
    let cfg = config();
    let mut all = render_all!(
        &cfg,
        vop_domain::alarm::AlarmSeverity,
        vop_domain::alarm::Alarm,
        vop_domain::approval::ApprovalKind,
        vop_domain::approval::ApprovalDecision,
        vop_domain::approval::Approval,
        vop_domain::attention::AttentionKind,
        vop_domain::attention::Tone,
        vop_domain::attention::AttentionItem,
        vop_domain::cache::CacheEntryState,
        vop_domain::cache::Freshness,
        vop_domain::cache::CacheObject,
        vop_domain::cache::CacheSortKey,
        vop_domain::cache::QuarantineReason,
        vop_domain::cache::QuarantineState,
        vop_domain::cache::QuarantineItem,
        vop_domain::cache::CacheMetrics,
        vop_domain::cache::CacheMetricsReport,
        vop_domain::cache::CapacityInputs,
        vop_domain::cache::ReserveBasis,
        vop_domain::cache::BindingConstraint,
        vop_domain::cache::CapacityWarning,
        vop_domain::cache::CapacityReport,
        vop_domain::capability::CapabilityId,
        vop_domain::capability::CapStatus,
        vop_domain::capability::Capability,
        vop_domain::config::DesiredConfig,
        vop_domain::config::StorageCfg,
        vop_domain::config::StartupCfg,
        vop_domain::config::VmResources,
        vop_domain::config::InterfaceRoles,
        vop_domain::config::WanMode,
        vop_domain::config::Wan6,
        vop_domain::config::DhcpOption,
        vop_domain::config::WanCfg,
        vop_domain::config::LanCfg,
        vop_domain::config::Dhcp4Cfg,
        vop_domain::config::Reservation,
        vop_domain::config::StaticRoute,
        vop_domain::config::RaMode,
        vop_domain::config::V6Addressing,
        vop_domain::config::Dhcp6Range,
        vop_domain::config::V6NetCfg,
        vop_domain::config::NetCfg,
        vop_domain::config::VlanCfg,
        vop_domain::config::MgmtCfg,
        vop_domain::config::DnsMode,
        vop_domain::config::DnsCfg,
        vop_domain::config::PortForward,
        vop_domain::config::InterVlanException,
        vop_domain::config::FirewallCfg,
        vop_domain::config::IdsMode,
        vop_domain::config::RuleSource,
        vop_domain::config::IdsCfg,
        vop_domain::config::ProxyCfg,
        vop_domain::config::EnrollmentCfg,
        vop_domain::config::ExclusionCategory,
        vop_domain::config::ExclusionTarget,
        vop_domain::config::ExclusionEntry,
        vop_domain::config::ExclusionPolicy,
        vop_domain::config::AvLimits,
        vop_domain::config::AvCfg,
        vop_domain::config::CacheCfg,
        vop_domain::config::TelemetryCfg,
        vop_domain::config::UpdateCfg,
        vop_domain::config::FailOpenDisclosure,
        vop_domain::config::FailureCfg,
        vop_domain::config::CaAlgorithm,
        vop_domain::config::CaCfg,
        vop_domain::config::EnrollPageCfg,
        vop_domain::attention::SoundChoice,
        vop_domain::attention::UserAttentionPrefs,
        vop_domain::config::GuiCfg,
        vop_domain::enrollment::ClientStatus,
        vop_domain::enrollment::DirectReason,
        vop_domain::enrollment::FlowTreatment,
        vop_domain::enrollment::ClientKind,
        vop_domain::enrollment::ProbeResult,
        vop_domain::enrollment::Client,
        vop_domain::enrollment::ClientBinding,
        vop_domain::enrollment::AddressFamily,
        vop_domain::enrollment::AddressSource,
        vop_domain::enrollment::ClientAddress,
        vop_domain::enrollment::AddressObservation,
        vop_domain::enrollment::MembershipExclusion,
        vop_domain::enrollment::TableMembership,
        vop_domain::events::ProxyResult,
        vop_domain::events::ProxyTransaction,
        vop_domain::events::MetricUnit,
        vop_domain::events::MetricSample,
        vop_domain::events::ChangeKind,
        vop_domain::events::CacheObjectEvent,
        vop_domain::events::ClientEvent,
        vop_domain::events::ConfigChange,
        vop_domain::events::ConfigEvent,
        vop_domain::events::ResyncNotice,
        vop_domain::events::DomainEvent,
        vop_domain::events::EventKind,
        vop_domain::ids::EventId,
        vop_domain::ids::RevisionId,
        vop_domain::ids::Actor,
        vop_domain::network::MacAddr,
        vop_domain::network::NicKind,
        vop_domain::network::NicIdentity,
        vop_domain::network::Proto,
        vop_domain::network::PortRange,
        vop_domain::operation::ResourceDomain,
        vop_domain::operation::OperationState,
        vop_domain::operation::StepState,
        vop_domain::operation::Step,
        vop_domain::operation::RollbackOutcome,
        vop_domain::operation::OperationOutcome,
        vop_domain::operation::Operation,
        vop_domain::operation::OperationProgress,
        vop_domain::policy::FailurePolicy,
        vop_domain::policy::FailureClass,
        vop_domain::policy::FailureAction,
        vop_domain::policy::GuestService,
        vop_domain::policy::ObservedFailure,
        vop_domain::policy::Classification,
        vop_domain::policy::ExceptionScope,
        vop_domain::policy::ControlKind,
        vop_domain::policy::Exception,
        vop_domain::secret::SecretRef,
        vop_domain::security::Component,
        vop_domain::security::EventCategory,
        vop_domain::security::Severity,
        vop_domain::security::Action,
        vop_domain::security::RuleRef,
        vop_domain::security::VerdictVersions,
        vop_domain::security::InspectionOutcome,
        vop_domain::security::SecurityEvent,
        vop_domain::state::AppState,
        vop_domain::state::LifecyclePhase,
        vop_domain::state::ActivityKind,
        vop_domain::state::ActivityIndicator,
        vop_domain::state::Availability,
        vop_domain::state::StateSnapshot,
        vop_domain::state::ActiveFailure,
        vop_domain::state::StateInputs,
        vop_domain::state::DerivedState,
        vop_domain::units::Bytes,
        vop_domain::units::BitsPerSecond,
        vop_domain::units::UtcTimestamp,
        vop_domain::validation::IssueSeverity,
        vop_domain::validation::ValidationIssue,
        vop_domain::validation::ValidationContext,
        vop_domain::versions::QualificationStatus,
        vop_domain::versions::CheckStatus,
        vop_domain::versions::VersionInventoryEntry,
        vop_domain::versions::QualificationRecord,
        vop_domain::versions::AdvisorySource,
        vop_domain::versions::AdvisorySeverity,
        vop_domain::versions::Applicability,
        vop_domain::versions::RemediationStatus,
        vop_domain::versions::Advisory,
        crate::api::HttpMethod,
        crate::api::OperationAccepted,
        crate::api::Ack,
        crate::api::ValueFreshness,
        crate::api::LoginRequest,
        crate::api::SessionInfo,
        crate::api::EventsQuery,
        crate::api::SequencedEvent,
        crate::api::EventsPage,
        crate::api::CapabilityList,
        crate::api::AlarmList,
        crate::api::OperationList,
        crate::api::AttentionList,
        crate::api::AckAllResult,
        crate::api::ApprovalList,
        crate::api::ApprovalDecisionRequest,
        crate::api::ApprovalDecisionResponse,
        crate::api::NicInfo,
        crate::api::HostAdvisoryLevel,
        crate::api::HostAdvisory,
        crate::api::HostInventory,
        crate::api::PrerequisiteItem,
        crate::api::PrerequisiteReport,
        crate::api::RevisionStatus,
        crate::api::ConfigView,
        crate::api::RevisionSummary,
        crate::api::RevisionList,
        crate::api::CreateDraft,
        crate::api::PatchDraft,
        crate::api::DraftView,
        crate::api::ValidationReport,
        crate::api::ImpactKind,
        crate::api::PlanStep,
        crate::api::ConfigDiff,
        crate::api::Plan,
        crate::api::ApproveDraft,
        crate::api::ApplyDraft,
        crate::api::ImportConfig,
        crate::api::ConfigFormat,
        crate::api::ExportConfigQuery,
        crate::api::ProtectedExportRequest,
        crate::api::SetAttentionPreferences,
        crate::api::DiagnosticsRequest,
        crate::api::DiagnosticsResult,
        crate::api::StartupRequest,
        crate::api::SetupStep,
        crate::api::SetupStatus,
        crate::api::RuntimeRootRequest,
        crate::api::ActivateRequest,
        crate::api::VmState,
        crate::api::VmStatus,
        crate::api::VmActionRequest,
        crate::api::ConsoleTail,
        crate::api::ForeignVm,
        crate::api::ForeignVmReport,
        crate::api::InterfaceStatus,
        crate::api::InterfaceList,
        crate::api::MgmtProposal,
        crate::api::DeactivateRestoreRequest,
        crate::api::HostCapture,
        crate::api::HostCaptureList,
        crate::api::FailureStatus,
        crate::api::SetFailurePolicyRequest,
        crate::api::FailureEvent,
        crate::api::FailureEventList,
        crate::api::SortDir,
        crate::api::SecurityEventQuery,
        crate::api::SecurityEventPage,
        crate::api::CountRow,
        crate::api::TrafficCounters,
        crate::api::FilteringStats,
        crate::api::CoverageReport,
        crate::api::IdsRuleAction,
        crate::api::IdsRuleEntry,
        crate::api::IdsInventory,
        crate::api::IdsRuleDecision,
        crate::api::IdsRuleReview,
        crate::api::SetIdsMode,
        crate::api::ExceptionList,
        crate::api::CreateExceptionRequest,
        crate::api::ExceptionRemoved,
        crate::api::ClientView,
        crate::api::ClientList,
        crate::api::DhcpClient,
        crate::api::DhcpClientList,
        crate::api::DhcpClientKey,
        crate::api::AuthorizeDhcpClients,
        crate::api::AuthorizeClientRequest,
        crate::api::VerifyCodeRequest,
        crate::api::DeEnrollRequest,
        crate::api::ProbeArmed,
        crate::api::ProxyTransactionQuery,
        crate::api::ProxyTransactionPage,
        crate::api::ProxyMetrics,
        crate::api::ExclusionsView,
        crate::api::CaGenerationState,
        crate::api::CaGenerationView,
        crate::api::EnrollPageStatus,
        crate::api::SetEnrollPage,
        crate::api::CaStatus,
        crate::api::MarkCompromised,
        crate::api::CacheInventoryQuery,
        crate::api::CacheInventoryResponse,
        crate::api::PurgeCacheRequest,
        crate::api::QuarantineView,
        crate::api::AvLimitsQuery,
        crate::api::AvLimitsReport,
        crate::api::UpdateItem,
        crate::api::UpdatesReport,
        crate::api::UpdatesView,
        crate::api::ApplyUpdatesQuery,
        crate::api::ApplyUpdates,
        crate::api::VersionsReport,
        crate::api::RetainedImageRole,
        crate::api::RetainedImage,
        crate::api::ImageRetentionReport,
        crate::api::AdvisoryList,
        crate::api::BackupInfo,
        crate::api::BackupList,
        crate::api::CreateBackup,
        crate::api::RestoreBackup,
        crate::api::RestoreBackupQuery,
        crate::api::ExportFormat,
        crate::api::ExportDataset,
        crate::api::TelemetryExportRequest,
        crate::api::TelemetryExportStatus,
        crate::errors::ApiErrorCode,
        crate::errors::DiffEntry,
        crate::errors::ConflictBody,
        crate::errors::ConfirmationRequired,
        crate::errors::ErrorBody,
        crate::guest::GuestServiceName,
        crate::guest::ServiceHealth,
        crate::guest::IfaceCarrier,
        crate::guest::DiskUse,
        crate::guest::GuestHealth,
        crate::guest::StreamSource,
        crate::guest::StreamKind,
        crate::guest::StreamRecord,
        crate::guest::StreamPosition,
        crate::guest::Checkpoint,
        crate::guest::CacheInventoryPage,
        crate::guest::QuarantineList,
        crate::guest::LimitMismatch,
        crate::guest::EffectiveLimits,
        crate::guest::LimitProvenance,
        crate::guest::AvLimitsProvenance,
        crate::guest::PkgVulnerability,
        crate::guest::PkgAuditReport,
        crate::guest::Lease4,
        crate::guest::Lease6,
        crate::guest::StaticMap,
        crate::guest::Leases,
        crate::pfrules::RuleGroup,
        crate::pfrules::IpFamily,
        crate::pfrules::RuleProto,
        crate::pfrules::RuleAction,
        crate::pfrules::RuleEndpoint,
        crate::pfrules::PortSpec,
        crate::pfrules::FilterRule,
        crate::pfrules::RdrRule,
        crate::pfrules::OutboundNatRule,
        crate::pfrules::AliasKind,
        crate::pfrules::AliasSpec,
        crate::pfrules::RuleSet,
        crate::pfrules::RouteToRule,
        crate::probe::ProbeResponse,
        crate::probe::ProbeCompleted,
        crate::probe::ObjectVerdict,
        crate::probe::IcapdEvent,
        crate::privileged::AptMode,
        crate::privileged::ServiceAction,
        crate::privileged::ForeignVmKind,
        crate::privileged::ApprovalRequirement,
        crate::privileged::ApprovalToken,
        crate::privileged::ApprovalPurpose,
        crate::privileged::PrivErrorCode,
        crate::privileged::JournalOutcome,
        crate::privileged::JournalEntry,
        vop_domain::ids::ClientId,
        vop_domain::ids::OperationId,
        vop_domain::ids::ApprovalId,
        vop_domain::ids::AlarmId,
        vop_domain::ids::AttentionId,
        vop_domain::ids::ExceptionId,
        vop_domain::ids::QuarantineId
    );
    all.sort_by(|a, b| a.0.cmp(&b.0));
    Ok(all)
}

/// Writes `content` to `path` atomically unless it is already identical.
/// Returns whether the file was written.
fn write_if_changed(path: &Path, content: &str) -> Result<bool, ExportError> {
    let io_err = |source| ExportError::Io {
        path: path.to_path_buf(),
        source,
    };
    match fs::read_to_string(path) {
        Ok(existing) if existing == content => return Ok(false),
        Ok(_) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(io_err(e)),
    }
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("binding");
    let tmp = path.with_file_name(format!(".{file_name}.{}.tmp", std::process::id()));
    fs::write(&tmp, content).map_err(io_err)?;
    fs::rename(&tmp, path).map_err(io_err)?;
    Ok(true)
}

/// Header line of every generated file.
const GENERATED_HEADER: &str =
    "// This file was generated by vop-contracts (ts_export). Do not edit this file manually.\n";

/// Name of the generated constants module (without `.ts`).
pub const CONSTANTS_MODULE: &str = "constants";

/// Content of `index.ts` for the given type names (plus the constants).
pub fn index_ts(names: &[String]) -> String {
    let mut s = String::from(GENERATED_HEADER);
    for n in names {
        s.push_str(&format!("export type {{ {n} }} from \"./{n}\";\n"));
    }
    s.push_str(&format!("export * from \"./{CONSTANTS_MODULE}\";\n"));
    s
}

fn frozen_table(out: &mut String, doc: &str, name: &str, entries: &[(&str, &str)]) {
    out.push_str(&format!(
        "\n/** {doc} */\nexport const {name} = Object.freeze({{\n"
    ));
    for (k, v) in entries {
        // Keys are ASCII identifiers and values plain ASCII (checked by the
        // modules' tests); JSON string syntax is valid TypeScript.
        let v = serde_json::Value::String((*v).to_owned());
        out.push_str(&format!("  {k}: {v},\n"));
    }
    out.push_str("} as const);\n");
}

/// Content of `constants.ts`.
pub fn constants_ts() -> String {
    let mut s = String::from(GENERATED_HEADER);
    s.push_str(&format!(
        "\n/** Minimum passphrase length of protected exports and backups (vop_contracts::api::MIN_PASSPHRASE_LEN). */\nexport const MIN_PASSPHRASE_LEN = {};\n",
        crate::api::MIN_PASSPHRASE_LEN
    ));
    frozen_table(
        &mut s,
        "Typed confirmation phrases sent as `confirmation` (vop_contracts::confirm).",
        "CONFIRMATION_PHRASES",
        &crate::confirm::ALL,
    );
    frozen_table(
        &mut s,
        "Monitoring metric names (vop_contracts::metrics).",
        "METRIC_NAMES",
        &crate::metrics::ALL,
    );
    frozen_table(
        &mut s,
        "Monitoring metric label names (vop_contracts::metrics::LABELS); `host` is on every host sampler series.",
        "METRIC_LABELS",
        &crate::metrics::LABELS,
    );
    // Plain ASCII ids; JSON array syntax is valid TypeScript.
    let ids = serde_json::Value::from(
        crate::api::GUEST_INPUT_FIREWALL_IDS
            .iter()
            .map(|i| serde_json::Value::String((*i).to_owned()))
            .collect::<Vec<_>>(),
    );
    s.push_str(&format!(
        "\n/** Host firewall warnings about the guest's connections on vopmgmt0 (vop_contracts::api::GUEST_INPUT_FIREWALL_IDS). */\nexport const GUEST_INPUT_FIREWALL_IDS: readonly string[] = Object.freeze({ids});\n"
    ));
    s
}

/// Exports all bindings and `index.ts` into `dir`, removing stale `.ts`
/// files that are not generated anymore.
pub fn export_bindings(dir: &Path) -> Result<ExportSummary, ExportError> {
    fs::create_dir_all(dir).map_err(|source| ExportError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    let rendered = render_bindings()?;
    let mut summary = ExportSummary::default();
    let mut keep: BTreeSet<String> = BTreeSet::new();
    for (name, content) in &rendered {
        let file = format!("{name}.ts");
        if write_if_changed(&dir.join(&file), content)? {
            summary.written.push(file.clone());
        }
        keep.insert(file);
        summary.types.push(name.clone());
    }
    if write_if_changed(&dir.join("index.ts"), &index_ts(&summary.types))? {
        summary.written.push("index.ts".into());
    }
    keep.insert("index.ts".into());
    let constants = format!("{CONSTANTS_MODULE}.ts");
    if write_if_changed(&dir.join(&constants), &constants_ts())? {
        summary.written.push(constants.clone());
    }
    keep.insert(constants);
    let entries = fs::read_dir(dir).map_err(|source| ExportError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in entries.flatten() {
        let fname = entry.file_name().to_string_lossy().into_owned();
        if fname.ends_with(".ts") && !keep.contains(&fname) {
            fs::remove_file(entry.path()).map_err(|source| ExportError::Io {
                path: entry.path(),
                source,
            })?;
            summary.removed.push(fname);
        }
    }
    Ok(summary)
}

/// The repository's generated bindings directory
/// (`ui/shared/src/generated`), relative to this crate.
pub fn repository_bindings_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../ui/shared/src/generated")
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Number of exported types declared in the sources: every
    /// `#[ts(export` attribute, where the one inside the `uuid_id!` macro
    /// counts once per invocation.
    fn declared_type_count() -> usize {
        let sources = [
            include_str!("../../domain/src/alarm.rs"),
            include_str!("../../domain/src/approval.rs"),
            include_str!("../../domain/src/attention.rs"),
            include_str!("../../domain/src/cache.rs"),
            include_str!("../../domain/src/capability.rs"),
            include_str!("../../domain/src/config.rs"),
            include_str!("../../domain/src/enrollment.rs"),
            include_str!("../../domain/src/events.rs"),
            include_str!("../../domain/src/ids.rs"),
            include_str!("../../domain/src/network.rs"),
            include_str!("../../domain/src/operation.rs"),
            include_str!("../../domain/src/policy.rs"),
            include_str!("../../domain/src/secret.rs"),
            include_str!("../../domain/src/security.rs"),
            include_str!("../../domain/src/state.rs"),
            include_str!("../../domain/src/units.rs"),
            include_str!("../../domain/src/validation.rs"),
            include_str!("../../domain/src/versions.rs"),
            include_str!("../../domain/src/lib.rs"),
            include_str!("api.rs"),
            include_str!("errors.rs"),
            include_str!("guest.rs"),
            include_str!("privileged.rs"),
            include_str!("probe.rs"),
            include_str!("pfrules.rs"),
            include_str!("lib.rs"),
            include_str!("names.rs"),
        ];
        let marker = ["#[ts(", "export"].concat();
        let invocation = ["\nuuid_id!", "("].concat();
        let attrs: usize = sources
            .iter()
            .flat_map(|s| s.lines())
            .filter(|l| l.trim_start().starts_with(marker.as_str()))
            .count();
        let ids: usize = sources
            .iter()
            .map(|s| s.matches(invocation.as_str()).count())
            .sum();
        attrs - 1 + ids
    }

    #[test]
    fn every_declared_type_is_exported() {
        let rendered = render_bindings().expect("render");
        let names: BTreeSet<&str> = rendered.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names.len(), rendered.len(), "duplicate type names");
        assert_eq!(rendered.len(), declared_type_count());
        for (name, content) in &rendered {
            assert!(!content.contains("bigint"), "{name} uses bigint");
            assert!(content.contains(&format!("export type {name}")), "{name}");
        }
    }

    #[test]
    fn export_to_tempdir_is_idempotent_and_prunes() {
        let dir = tempfile::tempdir().expect("tempdir");
        std::fs::write(dir.path().join("Stale.ts"), "x").expect("stale");
        std::fs::write(dir.path().join("keep.txt"), "x").expect("other");
        let first = export_bindings(dir.path()).expect("export");
        assert_eq!(first.removed, vec!["Stale.ts".to_string()]);
        assert_eq!(first.written.len(), first.types.len() + 2);
        let constants =
            std::fs::read_to_string(dir.path().join("constants.ts")).expect("constants");
        assert!(
            constants.contains("export const MIN_PASSPHRASE_LEN = 12;"),
            "{constants}"
        );
        assert!(
            constants.contains("  restoreCaChange: \"RESTORE AND CHANGE CA IDENTITY\",\n"),
            "{constants}"
        );
        assert!(
            constants.contains("  hostCpu: \"host.cpu.util\",\n"),
            "{constants}"
        );
        assert!(
            constants.contains("export const METRIC_LABELS = Object.freeze({\n  host: \"host\",\n"),
            "{constants}"
        );
        assert_eq!(constants.matches("} as const);").count(), 3);
        assert!(
            constants.contains(
                "export const GUEST_INPUT_FIREWALL_IDS: readonly string[] = \
                 Object.freeze([\"firewall.ufw\",\"firewall.firewalld\",\"firewall.nftables\"]);\n"
            ),
            "{constants}"
        );
        assert!(dir.path().join("keep.txt").exists());
        let second = export_bindings(dir.path()).expect("export");
        assert!(second.written.is_empty() && second.removed.is_empty());
        let index = std::fs::read_to_string(dir.path().join("index.ts")).expect("index");
        for t in &first.types {
            assert!(index.contains(&format!("export type {{ {t} }} from \"./{t}\";")));
        }
        assert!(index.ends_with("export * from \"./constants\";\n"));
        std::fs::write(dir.path().join("Bytes.ts"), "changed").expect("w");
        let third = export_bindings(dir.path()).expect("export");
        assert_eq!(third.written, vec!["Bytes.ts".to_string()]);
    }

    #[test]
    fn export_errors_are_reported() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("file");
        std::fs::write(&file, "x").expect("w");
        let err = export_bindings(&file).expect_err("not a dir");
        assert!(matches!(err, ExportError::Io { .. }));
        assert!(err.to_string().contains("writing"));
        let e = ExportError::Render {
            name: "X".into(),
            message: "m".into(),
        };
        assert_eq!(e.to_string(), "rendering X failed: m");
    }

    #[test]
    fn export_typescript_bindings() {
        let dir = repository_bindings_dir();
        let summary = export_bindings(&dir).expect("export bindings");
        assert!(summary.types.len() > 250);
        for t in [
            "StateSnapshot",
            "DomainEvent",
            "ApiErrorCode",
            "ErrorBody",
            "OperationAccepted",
            "CacheInventoryPage",
            "AttentionItem",
        ] {
            assert!(dir.join(format!("{t}.ts")).is_file(), "{t}.ts missing");
        }
        let index = std::fs::read_to_string(dir.join("index.ts")).expect("index");
        assert_eq!(index.lines().count(), summary.types.len() + 2);
        assert!(dir.join("constants.ts").is_file());
    }
}
