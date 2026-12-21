//! Requirements: APP-003, APP-006, GUI-001, GUI-002, MON-001, CFG-001, CFG-002, FLT-001, FLT-002, PXY-001, PXY-002, PXY-003, UPD-001, UPD-002, LOG-002, LOG-004
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 426a8204-4f7b-42eb-a67c-c74361ffd685
//!
//! Administrative HTTP API under `/api/v1` (design 20): path constants
//! (axum `{param}` syntax), the endpoint table used by the router, the
//! OpenAPI drift test and the GUI parity test, and request/response DTOs.
//! Long-running endpoints answer `202` with [`OperationAccepted`].
//! Domain entities (`StateSnapshot`, `Operation`, `Client`, ...) are sent
//! as-is from `vop-domain`.

use crate::guest::AvLimitsProvenance;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;
use ts_rs::TS;
use vop_domain::alarm::Alarm;
use vop_domain::approval::{Approval, ApprovalDecision};
use vop_domain::attention::AttentionItem;
use vop_domain::attention::{SoundChoice, UserAttentionPrefs};
use vop_domain::cache::{
    CacheEntryState, CacheMetricsReport, CacheObject, CacheSortKey, CapacityReport, QuarantineItem,
};
use vop_domain::capability::Capability;
use vop_domain::config::{
    AvLimits, DesiredConfig, ExclusionPolicy, FailOpenDisclosure, IdsMode, InterfaceRoles, MgmtCfg,
};
use vop_domain::enrollment::{Client, ClientBinding, ClientKind};
use vop_domain::events::{DomainEvent, EventKind, ProxyResult, ProxyTransaction};
use vop_domain::ids::{ClientId, ExceptionId, OperationId, RevisionId};
use vop_domain::network::{MacAddr, NicIdentity};
use vop_domain::operation::Operation;
use vop_domain::policy::{ControlKind, Exception, ExceptionScope, FailureClass, FailurePolicy};
use vop_domain::secret::{SecretInput, SecretRef};
use vop_domain::security::{Action, Component, SecurityEvent, Severity};
use vop_domain::units::{BitsPerSecond, Bytes, UtcTimestamp};
use vop_domain::validation::ValidationIssue;
use vop_domain::versions::{Advisory, QualificationRecord, VersionInventoryEntry};

/// API prefix.
pub const API_PREFIX: &str = "/api/v1";
/// Unix socket of the controller (design 20.1).
pub const API_SOCKET: &str = "/run/vopnsense/api.sock";
/// Setup-mode abstract socket name.
pub const SETUP_ABSTRACT_SOCKET: &str = "@vopnsense-controller";
/// Session cookie.
pub const SESSION_COOKIE: &str = "vop_session";
/// CSRF header.
pub const CSRF_HEADER: &str = "X-Vop-CSRF";
/// One-time login token lifetime.
pub const LOGIN_TOKEN_TTL_MS: i64 = 60_000;
/// Session idle timeout (12 h).
pub const SESSION_IDLE_MS: i64 = 12 * 3_600_000;
/// Session absolute lifetime (7 d).
pub const SESSION_ABSOLUTE_MS: i64 = 7 * 86_400_000;
/// Group membership re-check interval.
pub const SESSION_RECHECK_MS: i64 = 60_000;
/// Admin group.
pub const ADMIN_GROUP: &str = "vopnsense-admin";
/// Maximum page size for list endpoints.
pub const MAX_PAGE_SIZE: u32 = 1000;
/// Default page size.
pub const DEFAULT_PAGE_SIZE: u32 = 100;

/// Path constants (relative to [`API_PREFIX`]).
pub mod paths {
    #![allow(missing_docs)]
    pub const SESSION_LOGIN: &str = "/session/login";
    pub const SESSION_LOGOUT: &str = "/session/logout";
    pub const SESSION: &str = "/session";
    pub const STATE: &str = "/state";
    pub const CAPABILITIES: &str = "/capabilities";
    pub const ALARMS: &str = "/alarms";
    pub const ALARM_ACK: &str = "/alarms/{id}/ack";
    pub const EVENTS_STREAM: &str = "/events/stream";
    pub const EVENTS: &str = "/events";
    pub const OPERATIONS: &str = "/operations";
    pub const OPERATION: &str = "/operations/{id}";
    pub const OPERATION_CANCEL: &str = "/operations/{id}/cancel";
    pub const ATTENTION: &str = "/attention";
    pub const ATTENTION_ACK: &str = "/attention/{id}/ack";
    pub const ATTENTION_ACK_ALL: &str = "/attention/ack-all";
    pub const ATTENTION_PREFERENCES: &str = "/attention/preferences";
    pub const APPROVALS: &str = "/approvals";
    pub const APPROVAL_APPROVE: &str = "/approvals/{id}/approve";
    pub const APPROVAL_DENY: &str = "/approvals/{id}/deny";
    pub const HOST_INVENTORY: &str = "/host/inventory";
    pub const HOST_REDISCOVER: &str = "/host/rediscover";
    pub const HOST_PREREQUISITES: &str = "/host/prerequisites";
    pub const HOST_PREREQUISITES_INSTALL: &str = "/host/prerequisites/install";
    pub const CONFIG: &str = "/config";
    pub const CONFIG_REVISIONS: &str = "/config/revisions";
    pub const CONFIG_DRAFTS: &str = "/config/drafts";
    pub const CONFIG_DRAFT: &str = "/config/drafts/{id}";
    pub const CONFIG_DRAFT_VALIDATE: &str = "/config/drafts/{id}/validate";
    pub const CONFIG_DRAFT_PLAN: &str = "/config/drafts/{id}/plan";
    pub const CONFIG_DRAFT_APPROVE: &str = "/config/drafts/{id}/approve";
    pub const CONFIG_DRAFT_APPLY: &str = "/config/drafts/{id}/apply";
    pub const CONFIG_DRAFT_DISCARD: &str = "/config/drafts/{id}/discard";
    pub const CONFIG_IMPORT: &str = "/config/import";
    pub const CONFIG_EXPORT: &str = "/config/export";
    /// One-time download of a protected export (`{id}` = the operation id
    /// of `POST /config/export`).
    pub const CONFIG_EXPORT_ITEM: &str = "/config/exports/{id}";
    pub const SETUP_STATUS: &str = "/setup/status";
    pub const SETUP_RUNTIME_ROOT: &str = "/setup/runtime-root";
    pub const SETUP_ACTIVATE: &str = "/setup/activate";
    pub const VM: &str = "/vm";
    pub const VM_START: &str = "/vm/start";
    pub const VM_STOP: &str = "/vm/stop";
    pub const VM_RESTART: &str = "/vm/restart";
    pub const VM_FORCE_STOP: &str = "/vm/force-stop";
    pub const VM_CONSOLE_TAIL: &str = "/vm/console-tail";
    pub const VM_FOREIGN: &str = "/vm/foreign";
    pub const NETWORK_INTERFACES: &str = "/network/interfaces";
    pub const NETWORK_MGMT_PROPOSAL: &str = "/network/mgmt-proposal";
    pub const NETWORK_DEACTIVATE_RESTORE: &str = "/network/deactivate-restore";
    pub const NETWORK_HOST_CAPTURES: &str = "/network/host-captures";
    pub const FAILURE: &str = "/failure";
    pub const FAILURE_POLICY: &str = "/failure/policy";
    pub const FAILURE_EVENTS: &str = "/failure/events";
    pub const FILTERING_EVENTS: &str = "/filtering/events";
    pub const FILTERING_STATS: &str = "/filtering/stats";
    pub const FILTERING_COVERAGE: &str = "/filtering/coverage";
    pub const IDS_INVENTORY: &str = "/ids/inventory";
    pub const IDS_RULES_REVIEW: &str = "/ids/rules/review";
    pub const IDS_MODE: &str = "/ids/mode";
    pub const EXCEPTIONS: &str = "/exceptions";
    pub const EXCEPTION: &str = "/exceptions/{id}";
    pub const CLIENTS: &str = "/clients";
    pub const CLIENTS_DHCP: &str = "/clients/dhcp";
    pub const CLIENT_PROBE_ARM: &str = "/clients/{id}/probe-arm";
    pub const CLIENT_VERIFY_CODE: &str = "/clients/{id}/verify-code";
    pub const CLIENT_DE_ENROLL: &str = "/clients/{id}/de-enroll";
    pub const CLIENT_DISABLE: &str = "/clients/{id}/disable";
    pub const CLIENT_ENABLE: &str = "/clients/{id}/enable";
    pub const PROXY_TRANSACTIONS: &str = "/proxy/transactions";
    pub const PROXY_METRICS: &str = "/proxy/metrics";
    pub const PROXY_EXCLUSIONS: &str = "/proxy/exclusions";
    pub const CA: &str = "/ca";
    pub const CA_PACKAGE: &str = "/ca/package";
    pub const CA_DOWNLOAD_PAGE: &str = "/ca/download-page";
    pub const CA_ROTATE: &str = "/ca/rotate";
    pub const CA_ROTATION_COMMIT: &str = "/ca/rotation/commit";
    pub const CA_ROTATION_ABORT: &str = "/ca/rotation/abort";
    pub const CA_COMPROMISED: &str = "/ca/compromised";
    pub const CACHE_INVENTORY: &str = "/cache/inventory";
    pub const CACHE_OBJECT: &str = "/cache/objects/{key}";
    pub const CACHE_PURGE: &str = "/cache/purge";
    pub const CACHE_CAPACITY: &str = "/cache/capacity";
    pub const CACHE_QUARANTINE: &str = "/cache/quarantine";
    pub const CACHE_QUARANTINE_REINSPECT: &str = "/cache/quarantine/{id}/reinspect";
    pub const AV_LIMITS: &str = "/av/limits";
    pub const AV_LIMITS_VERIFY: &str = "/av/limits/verify";
    pub const UPDATES: &str = "/updates";
    pub const UPDATES_CHECK: &str = "/updates/check";
    pub const UPDATES_APPLY: &str = "/updates/apply";
    pub const VERSIONS: &str = "/versions";
    pub const IMAGES: &str = "/images";
    pub const ADVISORIES: &str = "/advisories";
    pub const BACKUPS: &str = "/backups";
    pub const BACKUP_ITEM: &str = "/backups/{id}";
    pub const BACKUP_RESTORE: &str = "/backups/{id}/restore";
    pub const DIAGNOSTICS: &str = "/diagnostics";
    pub const TELEMETRY_EXPORT: &str = "/telemetry/export";
    pub const TELEMETRY_EXPORT_ITEM: &str = "/telemetry/exports/{id}";
    pub const STARTUP: &str = "/startup";
    pub const OPENAPI: &str = "/openapi.json";
}

/// HTTP method.
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    Hash,
    PartialOrd,
    Ord,
    Serialize,
    Deserialize,
    TS,
    utoipa::ToSchema,
)]
#[serde(rename_all = "UPPERCASE")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum HttpMethod {
    /// GET.
    Get,
    /// POST.
    Post,
    /// PUT.
    Put,
    /// PATCH.
    Patch,
    /// DELETE.
    Delete,
}

impl HttpMethod {
    /// Upper-case method name.
    pub fn as_str(self) -> &'static str {
        match self {
            HttpMethod::Get => "GET",
            HttpMethod::Post => "POST",
            HttpMethod::Put => "PUT",
            HttpMethod::Patch => "PATCH",
            HttpMethod::Delete => "DELETE",
        }
    }

    /// True for state-changing methods (CSRF header required).
    pub fn is_mutation(self) -> bool {
        self != HttpMethod::Get
    }
}

/// Request or response payload of an endpoint (schema names refer to
/// components of the OpenAPI document, see [`crate::openapi`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Payload {
    /// No body. As a response: [`OperationAccepted`] (`202`) for
    /// long-running endpoints, otherwise [`Ack`].
    None,
    /// JSON body of the named schema.
    Json(&'static str),
    /// Query string described by the named schema (form style, exploded).
    Query(&'static str),
    /// JSON body of the first schema plus optional query parameters
    /// described by the second (form style, exploded).
    JsonWithQuery(&'static str, &'static str),
    /// Binary download of the given media type.
    Binary(&'static str),
    /// Server-sent events (`text/event-stream`) carrying `DomainEvent`s.
    EventStream,
}

/// One API endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    /// Method.
    pub method: HttpMethod,
    /// Path relative to [`API_PREFIX`].
    pub path: &'static str,
    /// Answers `202` with [`OperationAccepted`].
    pub long_running: bool,
    /// Request body or query.
    pub request: Payload,
    /// Success response.
    pub response: Payload,
}

impl Endpoint {
    /// Full path including [`API_PREFIX`].
    pub fn full_path(&self) -> String {
        format!("{API_PREFIX}{}", self.path)
    }

    /// Matches a concrete request path (relative to the prefix) against the
    /// template; `{param}` segments match any non-empty segment.
    pub fn matches(&self, method: HttpMethod, path: &str) -> bool {
        if method != self.method {
            return false;
        }
        let t: Vec<&str> = self.path.split('/').collect();
        let p: Vec<&str> = path.split('/').collect();
        t.len() == p.len()
            && t.iter().zip(&p).all(|(a, b)| {
                if a.starts_with('{') && a.ends_with('}') {
                    !b.is_empty()
                } else {
                    a == b
                }
            })
    }
}

const fn ep(
    method: HttpMethod,
    path: &'static str,
    long_running: bool,
    request: Payload,
    response: Payload,
) -> Endpoint {
    Endpoint {
        method,
        path,
        long_running,
        request,
        response,
    }
}

use HttpMethod::{Delete, Get, Patch, Post, Put};

/// Every endpoint of the administrative API (design 20.2) with its
/// request and response payloads.
pub const ENDPOINTS: &[Endpoint] = &[
    ep(
        Post,
        paths::SESSION_LOGIN,
        false,
        Payload::Json("LoginRequest"),
        Payload::Json("SessionInfo"),
    ),
    ep(
        Post,
        paths::SESSION_LOGOUT,
        false,
        Payload::None,
        Payload::None,
    ),
    ep(
        Get,
        paths::SESSION,
        false,
        Payload::None,
        Payload::Json("SessionInfo"),
    ),
    ep(
        Get,
        paths::STATE,
        false,
        Payload::None,
        Payload::Json("StateSnapshot"),
    ),
    ep(
        Get,
        paths::CAPABILITIES,
        false,
        Payload::None,
        Payload::Json("CapabilityList"),
    ),
    ep(
        Get,
        paths::ALARMS,
        false,
        Payload::None,
        Payload::Json("AlarmList"),
    ),
    ep(Post, paths::ALARM_ACK, false, Payload::None, Payload::None),
    ep(
        Get,
        paths::EVENTS_STREAM,
        false,
        Payload::None,
        Payload::EventStream,
    ),
    ep(
        Get,
        paths::EVENTS,
        false,
        Payload::Query("EventsQuery"),
        Payload::Json("EventsPage"),
    ),
    ep(
        Get,
        paths::OPERATIONS,
        false,
        Payload::None,
        Payload::Json("OperationList"),
    ),
    ep(
        Get,
        paths::OPERATION,
        false,
        Payload::None,
        Payload::Json("Operation"),
    ),
    ep(
        Post,
        paths::OPERATION_CANCEL,
        false,
        Payload::None,
        Payload::None,
    ),
    ep(
        Get,
        paths::ATTENTION,
        false,
        Payload::None,
        Payload::Json("AttentionList"),
    ),
    ep(
        Post,
        paths::ATTENTION_ACK,
        false,
        Payload::None,
        Payload::None,
    ),
    ep(
        Post,
        paths::ATTENTION_ACK_ALL,
        false,
        Payload::None,
        Payload::Json("AckAllResult"),
    ),
    ep(
        Get,
        paths::ATTENTION_PREFERENCES,
        false,
        Payload::None,
        Payload::Json("UserAttentionPrefs"),
    ),
    ep(
        Put,
        paths::ATTENTION_PREFERENCES,
        false,
        Payload::Json("SetAttentionPreferences"),
        Payload::Json("UserAttentionPrefs"),
    ),
    ep(
        Get,
        paths::APPROVALS,
        false,
        Payload::None,
        Payload::Json("ApprovalList"),
    ),
    ep(
        Post,
        paths::APPROVAL_APPROVE,
        false,
        Payload::Json("ApprovalDecisionRequest"),
        Payload::Json("ApprovalDecisionResponse"),
    ),
    ep(
        Post,
        paths::APPROVAL_DENY,
        false,
        Payload::Json("ApprovalDecisionRequest"),
        Payload::Json("ApprovalDecisionResponse"),
    ),
    ep(
        Get,
        paths::HOST_INVENTORY,
        false,
        Payload::None,
        Payload::Json("HostInventory"),
    ),
    ep(
        Post,
        paths::HOST_REDISCOVER,
        true,
        Payload::None,
        Payload::None,
    ),
    ep(
        Get,
        paths::HOST_PREREQUISITES,
        false,
        Payload::None,
        Payload::Json("PrerequisiteReport"),
    ),
    ep(
        Post,
        paths::HOST_PREREQUISITES_INSTALL,
        true,
        Payload::None,
        Payload::None,
    ),
    ep(
        Get,
        paths::CONFIG,
        false,
        Payload::None,
        Payload::Json("ConfigView"),
    ),
    ep(
        Get,
        paths::CONFIG_REVISIONS,
        false,
        Payload::None,
        Payload::Json("RevisionList"),
    ),
    ep(
        Post,
        paths::CONFIG_DRAFTS,
        false,
        Payload::Json("CreateDraft"),
        Payload::Json("DraftView"),
    ),
    ep(
        Patch,
        paths::CONFIG_DRAFT,
        false,
        Payload::Json("PatchDraft"),
        Payload::Json("DraftView"),
    ),
    ep(
        Post,
        paths::CONFIG_DRAFT_VALIDATE,
        false,
        Payload::None,
        Payload::Json("ValidationReport"),
    ),
    ep(
        Post,
        paths::CONFIG_DRAFT_PLAN,
        false,
        Payload::None,
        Payload::Json("Plan"),
    ),
    ep(
        Post,
        paths::CONFIG_DRAFT_APPROVE,
        false,
        Payload::Json("ApproveDraft"),
        Payload::None,
    ),
    ep(
        Post,
        paths::CONFIG_DRAFT_APPLY,
        true,
        Payload::Json("ApplyDraft"),
        Payload::None,
    ),
    ep(
        Post,
        paths::CONFIG_DRAFT_DISCARD,
        false,
        Payload::None,
        Payload::None,
    ),
    ep(
        Post,
        paths::CONFIG_IMPORT,
        false,
        Payload::Json("ImportConfig"),
        Payload::Json("DraftView"),
    ),
    ep(
        Get,
        paths::CONFIG_EXPORT,
        false,
        Payload::Query("ExportConfigQuery"),
        Payload::Binary("application/octet-stream"),
    ),
    ep(
        Post,
        paths::CONFIG_EXPORT,
        true,
        Payload::Json("ProtectedExportRequest"),
        Payload::None,
    ),
    ep(
        Get,
        paths::CONFIG_EXPORT_ITEM,
        false,
        Payload::None,
        Payload::Binary("application/octet-stream"),
    ),
    ep(
        Get,
        paths::SETUP_STATUS,
        false,
        Payload::None,
        Payload::Json("SetupStatus"),
    ),
    ep(
        Post,
        paths::SETUP_RUNTIME_ROOT,
        true,
        Payload::Json("RuntimeRootRequest"),
        Payload::None,
    ),
    ep(
        Post,
        paths::SETUP_ACTIVATE,
        true,
        Payload::Json("ActivateRequest"),
        Payload::None,
    ),
    ep(
        Get,
        paths::VM,
        false,
        Payload::None,
        Payload::Json("VmStatus"),
    ),
    ep(
        Post,
        paths::VM_START,
        true,
        Payload::Json("VmActionRequest"),
        Payload::None,
    ),
    ep(
        Post,
        paths::VM_STOP,
        true,
        Payload::Json("VmActionRequest"),
        Payload::None,
    ),
    ep(
        Post,
        paths::VM_RESTART,
        true,
        Payload::Json("VmActionRequest"),
        Payload::None,
    ),
    ep(
        Post,
        paths::VM_FORCE_STOP,
        true,
        Payload::Json("VmActionRequest"),
        Payload::None,
    ),
    ep(
        Get,
        paths::VM_CONSOLE_TAIL,
        false,
        Payload::None,
        Payload::Json("ConsoleTail"),
    ),
    ep(
        Get,
        paths::VM_FOREIGN,
        false,
        Payload::None,
        Payload::Json("ForeignVmReport"),
    ),
    ep(
        Get,
        paths::NETWORK_INTERFACES,
        false,
        Payload::None,
        Payload::Json("InterfaceList"),
    ),
    ep(
        Get,
        paths::NETWORK_MGMT_PROPOSAL,
        false,
        Payload::None,
        Payload::Json("MgmtProposal"),
    ),
    ep(
        Post,
        paths::NETWORK_DEACTIVATE_RESTORE,
        true,
        Payload::Json("DeactivateRestoreRequest"),
        Payload::None,
    ),
    ep(
        Get,
        paths::NETWORK_HOST_CAPTURES,
        false,
        Payload::None,
        Payload::Json("HostCaptureList"),
    ),
    ep(
        Get,
        paths::FAILURE,
        false,
        Payload::None,
        Payload::Json("FailureStatus"),
    ),
    ep(
        Put,
        paths::FAILURE_POLICY,
        true,
        Payload::Json("SetFailurePolicyRequest"),
        Payload::None,
    ),
    ep(
        Get,
        paths::FAILURE_EVENTS,
        false,
        Payload::None,
        Payload::Json("FailureEventList"),
    ),
    ep(
        Get,
        paths::FILTERING_EVENTS,
        false,
        Payload::Query("SecurityEventQuery"),
        Payload::Json("SecurityEventPage"),
    ),
    ep(
        Get,
        paths::FILTERING_STATS,
        false,
        Payload::None,
        Payload::Json("FilteringStats"),
    ),
    ep(
        Get,
        paths::FILTERING_COVERAGE,
        false,
        Payload::None,
        Payload::Json("CoverageReport"),
    ),
    ep(
        Get,
        paths::IDS_INVENTORY,
        false,
        Payload::None,
        Payload::Json("IdsInventory"),
    ),
    ep(
        Post,
        paths::IDS_RULES_REVIEW,
        true,
        Payload::Json("IdsRuleReview"),
        Payload::None,
    ),
    ep(
        Put,
        paths::IDS_MODE,
        true,
        Payload::Json("SetIdsMode"),
        Payload::None,
    ),
    ep(
        Get,
        paths::EXCEPTIONS,
        false,
        Payload::None,
        Payload::Json("ExceptionList"),
    ),
    ep(
        Post,
        paths::EXCEPTIONS,
        true,
        Payload::Json("CreateExceptionRequest"),
        Payload::None,
    ),
    ep(Delete, paths::EXCEPTION, true, Payload::None, Payload::None),
    ep(
        Get,
        paths::CLIENTS,
        false,
        Payload::None,
        Payload::Json("ClientList"),
    ),
    ep(
        Post,
        paths::CLIENTS,
        true,
        Payload::Json("AuthorizeClientRequest"),
        Payload::None,
    ),
    ep(
        Get,
        paths::CLIENTS_DHCP,
        false,
        Payload::None,
        Payload::Json("DhcpClientList"),
    ),
    ep(
        Post,
        paths::CLIENTS_DHCP,
        true,
        Payload::Json("AuthorizeDhcpClients"),
        Payload::None,
    ),
    ep(
        Post,
        paths::CLIENT_PROBE_ARM,
        true,
        Payload::None,
        Payload::None,
    ),
    ep(
        Post,
        paths::CLIENT_VERIFY_CODE,
        false,
        Payload::Json("VerifyCodeRequest"),
        Payload::Json("ClientView"),
    ),
    ep(
        Post,
        paths::CLIENT_DE_ENROLL,
        true,
        Payload::Json("DeEnrollRequest"),
        Payload::None,
    ),
    ep(
        Post,
        paths::CLIENT_DISABLE,
        true,
        Payload::None,
        Payload::None,
    ),
    ep(
        Post,
        paths::CLIENT_ENABLE,
        true,
        Payload::None,
        Payload::None,
    ),
    ep(
        Get,
        paths::PROXY_TRANSACTIONS,
        false,
        Payload::Query("ProxyTransactionQuery"),
        Payload::Json("ProxyTransactionPage"),
    ),
    ep(
        Get,
        paths::PROXY_METRICS,
        false,
        Payload::None,
        Payload::Json("ProxyMetrics"),
    ),
    ep(
        Get,
        paths::PROXY_EXCLUSIONS,
        false,
        Payload::None,
        Payload::Json("ExclusionsView"),
    ),
    ep(
        Put,
        paths::PROXY_EXCLUSIONS,
        true,
        Payload::Json("ExclusionsView"),
        Payload::None,
    ),
    ep(
        Get,
        paths::CA,
        false,
        Payload::None,
        Payload::Json("CaStatus"),
    ),
    ep(
        Get,
        paths::CA_PACKAGE,
        false,
        Payload::None,
        Payload::Binary("application/zip"),
    ),
    ep(
        Get,
        paths::CA_DOWNLOAD_PAGE,
        false,
        Payload::None,
        Payload::Json("EnrollPageStatus"),
    ),
    ep(
        Put,
        paths::CA_DOWNLOAD_PAGE,
        true,
        Payload::Json("SetEnrollPage"),
        Payload::None,
    ),
    ep(Post, paths::CA_ROTATE, true, Payload::None, Payload::None),
    ep(
        Post,
        paths::CA_ROTATION_COMMIT,
        true,
        Payload::None,
        Payload::None,
    ),
    ep(
        Post,
        paths::CA_ROTATION_ABORT,
        true,
        Payload::None,
        Payload::None,
    ),
    ep(
        Post,
        paths::CA_COMPROMISED,
        true,
        Payload::Json("MarkCompromised"),
        Payload::None,
    ),
    ep(
        Get,
        paths::CACHE_INVENTORY,
        false,
        Payload::Query("CacheInventoryQuery"),
        Payload::Json("CacheInventoryResponse"),
    ),
    ep(
        Delete,
        paths::CACHE_OBJECT,
        true,
        Payload::None,
        Payload::None,
    ),
    ep(
        Post,
        paths::CACHE_PURGE,
        true,
        Payload::Json("PurgeCacheRequest"),
        Payload::None,
    ),
    ep(
        Get,
        paths::CACHE_CAPACITY,
        false,
        Payload::None,
        Payload::Json("CapacityReport"),
    ),
    ep(
        Get,
        paths::CACHE_QUARANTINE,
        false,
        Payload::None,
        Payload::Json("QuarantineView"),
    ),
    ep(
        Post,
        paths::CACHE_QUARANTINE_REINSPECT,
        true,
        Payload::None,
        Payload::None,
    ),
    ep(
        Get,
        paths::AV_LIMITS,
        false,
        Payload::Query("AvLimitsQuery"),
        Payload::Json("AvLimitsReport"),
    ),
    ep(
        Post,
        paths::AV_LIMITS_VERIFY,
        true,
        Payload::None,
        Payload::None,
    ),
    ep(
        Get,
        paths::UPDATES,
        false,
        Payload::None,
        Payload::Json("UpdatesView"),
    ),
    ep(
        Post,
        paths::UPDATES_CHECK,
        true,
        Payload::None,
        Payload::None,
    ),
    ep(
        Post,
        paths::UPDATES_APPLY,
        true,
        Payload::JsonWithQuery("ApplyUpdates", "ApplyUpdatesQuery"),
        Payload::None,
    ),
    ep(
        Get,
        paths::VERSIONS,
        false,
        Payload::None,
        Payload::Json("VersionsReport"),
    ),
    ep(
        Get,
        paths::IMAGES,
        false,
        Payload::None,
        Payload::Json("ImageRetentionReport"),
    ),
    ep(
        Get,
        paths::ADVISORIES,
        false,
        Payload::None,
        Payload::Json("AdvisoryList"),
    ),
    ep(
        Post,
        paths::BACKUPS,
        true,
        Payload::Json("CreateBackup"),
        Payload::None,
    ),
    ep(
        Get,
        paths::BACKUPS,
        false,
        Payload::None,
        Payload::Json("BackupList"),
    ),
    ep(
        Put,
        paths::BACKUP_ITEM,
        false,
        Payload::Binary("application/octet-stream"),
        Payload::Json("BackupInfo"),
    ),
    ep(
        Post,
        paths::BACKUP_RESTORE,
        true,
        Payload::JsonWithQuery("RestoreBackup", "RestoreBackupQuery"),
        Payload::None,
    ),
    ep(
        Post,
        paths::DIAGNOSTICS,
        true,
        Payload::Json("DiagnosticsRequest"),
        Payload::None,
    ),
    ep(
        Post,
        paths::TELEMETRY_EXPORT,
        true,
        Payload::Json("TelemetryExportRequest"),
        Payload::None,
    ),
    ep(
        Get,
        paths::TELEMETRY_EXPORT_ITEM,
        false,
        Payload::None,
        Payload::Json("TelemetryExportStatus"),
    ),
    ep(
        Put,
        paths::STARTUP,
        true,
        Payload::Json("StartupRequest"),
        Payload::None,
    ),
    ep(
        Get,
        paths::OPENAPI,
        false,
        Payload::None,
        Payload::Binary("application/json"),
    ),
];

/// Finds the endpoint for a request path (relative to [`API_PREFIX`]).
pub fn find_endpoint(method: HttpMethod, path: &str) -> Option<&'static Endpoint> {
    ENDPOINTS.iter().find(|e| e.matches(method, path))
}

// ---------------------------------------------------------------- common

/// `202 Accepted` body of every long-running endpoint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct OperationAccepted {
    /// Operation to follow via `GET /operations/{id}` or SSE.
    #[schema(value_type = String)]
    pub operation_id: OperationId,
}

/// Empty acknowledgement body.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema,
)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct Ack {
    /// Always `true`.
    pub ok: bool,
}

/// Values shown in the GUI carry their freshness (GUI-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum ValueFreshness {
    /// Within 2x the refresh interval.
    Fresh,
    /// Older.
    Stale,
    /// No value.
    Unavailable,
}

impl ValueFreshness {
    /// Classifies a value collected at `collected_at` with a refresh
    /// interval: stale after twice the interval.
    pub fn classify(
        collected_at: Option<UtcTimestamp>,
        now: UtcTimestamp,
        refresh_ms: i64,
    ) -> ValueFreshness {
        match collected_at {
            None => ValueFreshness::Unavailable,
            Some(t) if now.millis_since(t) > refresh_ms.saturating_mul(2) => ValueFreshness::Stale,
            Some(_) => ValueFreshness::Fresh,
        }
    }
}

/// Clamps a requested page size to `1..=MAX_PAGE_SIZE` (default when
/// absent).
pub fn page_size(requested: Option<u32>) -> u32 {
    requested
        .unwrap_or(DEFAULT_PAGE_SIZE)
        .clamp(1, MAX_PAGE_SIZE)
}

// --------------------------------------------------------------- session

/// `POST /session/login` body: the one-time token from `vopnsensectl login-url`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct LoginRequest {
    /// 256-bit token, hex (write-only: serialized as the real value so
    /// non-browser clients can send it, never printed).
    #[ts(type = "string")]
    #[schema(value_type = String)]
    pub ott: SecretInput<String>,
}

/// `GET /session` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct SessionInfo {
    /// User name.
    pub user: String,
    /// UID.
    pub uid: u32,
    /// CSRF token to echo in `X-Vop-CSRF`.
    pub csrf_token: String,
    /// Absolute expiry.
    #[schema(value_type = i64)]
    pub expires_at: UtcTimestamp,
    /// Expected admin certificate fingerprint (shown on the login page).
    pub admin_cert_fp_sha256: String,
}

// ---------------------------------------------------------------- events

/// `GET /events?since=&kind=` query.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct EventsQuery {
    /// Exclusive lower bound (event sequence number).
    #[ts(type = "number | null")]
    pub since: Option<u64>,
    /// Kinds filter (comma-separated in the query string).
    pub kind: Option<String>,
    /// Page size.
    pub limit: Option<u32>,
}

impl EventsQuery {
    /// Parsed kind filter; unknown names are ignored. Empty = all kinds.
    pub fn kinds(&self) -> Vec<EventKind> {
        self.kind
            .as_deref()
            .unwrap_or("")
            .split(',')
            .filter_map(|k| EventKind::from_sse_name(k.trim()))
            .collect()
    }
}

/// A stored event with its sequence number (SSE `id:`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct SequencedEvent {
    /// Monotonic sequence.
    #[ts(type = "number")]
    pub seq: u64,
    /// Time.
    #[schema(value_type = i64)]
    pub at: UtcTimestamp,
    /// Event.
    #[schema(value_type = Object)]
    pub event: DomainEvent,
}

/// `GET /events` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct EventsPage {
    /// Events in order.
    pub events: Vec<SequencedEvent>,
    /// Next `since`.
    #[ts(type = "number")]
    pub next_since: u64,
    /// More events exist.
    pub more: bool,
}

// ------------------------------------------------- state / ops / approvals

/// `GET /capabilities` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct CapabilityList {
    /// Capabilities.
    #[schema(value_type = Vec<Object>)]
    pub capabilities: Vec<Capability>,
}

/// `GET /alarms` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct AlarmList {
    /// Alarms (active first).
    #[schema(value_type = Vec<Object>)]
    pub alarms: Vec<Alarm>,
}

/// `GET /operations` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct OperationList {
    /// Operations (newest first).
    #[schema(value_type = Vec<Object>)]
    pub operations: Vec<Operation>,
}

/// `GET /attention` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct AttentionList {
    /// Unacknowledged items.
    #[schema(value_type = Vec<Object>)]
    pub items: Vec<AttentionItem>,
}

/// `POST /attention/ack-all` response.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct AckAllResult {
    /// Items acknowledged.
    pub acknowledged: u32,
}

/// `GET /approvals` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ApprovalList {
    /// Approvals (pending first).
    #[schema(value_type = Vec<Object>)]
    pub approvals: Vec<Approval>,
}

/// `POST /approvals/{id}/{approve|deny}` body.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ApprovalDecisionRequest {
    /// Typed confirmation for disruptive approvals.
    pub confirmation: Option<String>,
    /// Comment recorded in the audit log.
    pub comment: Option<String>,
}

/// Approval decision response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ApprovalDecisionResponse {
    /// Recorded decision.
    #[schema(value_type = String)]
    pub decision: ApprovalDecision,
    /// Operation started by the approval, if any.
    #[schema(value_type = Option<String>)]
    pub operation_id: Option<OperationId>,
}

// ------------------------------------------------------------- discovery

/// One host NIC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct NicInfo {
    /// Stable identity.
    #[schema(value_type = Object)]
    pub identity: NicIdentity,
    /// Driver.
    pub driver: String,
    /// Carrier.
    pub carrier: Option<bool>,
    /// Link speed (Mbit/s).
    pub speed_mbps: Option<u32>,
    /// Host addresses currently configured.
    pub addresses: Vec<String>,
    /// Has the default route.
    pub default_route: bool,
    /// NIC is in an IOMMU group usable for passthrough.
    pub iommu_group: Option<u32>,
    /// SR-IOV capable.
    pub sriov: bool,
    /// Role assigned in the applied configuration.
    pub role: Option<String>,
    /// Bridge, bond or VRF the NIC is enslaved to (`/sys/class/net/<nic>/master`).
    #[serde(default)]
    pub master: Option<String>,
    /// systemd-networkd `.network` file that configures the NIC, if any
    /// (`networkctl list`).
    #[serde(default)]
    pub networkd_file: Option<String>,
    /// NetworkManager device state (`connected`, `unmanaged`,
    /// `connected (externally)`, ...), if NetworkManager runs.
    #[serde(default)]
    pub nm_state: Option<String>,
    /// Active NetworkManager connection (profile) on the NIC, if any.
    #[serde(default)]
    pub nm_connection: Option<String>,
}

/// Weight of a [`HostAdvisory`]. Neither level blocks activation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum HostAdvisoryLevel {
    /// Recorded for the operator and qualification (QUAL-001); no action
    /// expected.
    Note,
    /// Can affect activation, qualification or operation; the operator
    /// should act or accept it.
    Warning,
}

/// A non-blocking finding about the host (host firewall, forwarding,
/// network management, administration path, NIC, power, boot, ...).
/// Advisories never block activation; blocking conditions stay in
/// [`PrerequisiteReport::conditions`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct HostAdvisory {
    /// Stable identifier (`firewall.ufw`, `network.dual_managed`,
    /// `service.networkd`, ...).
    pub id: String,
    /// Weight.
    pub level: HostAdvisoryLevel,
    /// Requirement IDs the finding relates to (`PRE-001, NET-009`).
    pub req: String,
    /// NIC, unit or libvirt network the finding is about.
    pub subject: Option<String>,
    /// What was found.
    pub message: String,
    /// What the operator can do (text only; never a privileged operation).
    pub remedy: Option<String>,
    /// Activation asks for an explicit acknowledgement (APPROVE) before it
    /// proceeds.
    #[serde(default)]
    pub ack_required: bool,
}

/// Ids of the host firewall warnings about the guest's connections to the
/// controller on `vopmgmt0`, the input path (HW-03). Such a firewall makes
/// the unattended bootstrap stall: the activation names the first one when
/// the bootstrap fails or `vop-guestd` does not answer, and the setup
/// wizard lists them before Activate (`GUEST_INPUT_FIREWALL_IDS` in
/// `ui/shared/src/generated/constants.ts`). `firewall.ufw_forward` and
/// `firewall.nftables_flush` concern other paths and are not among them.
pub const GUEST_INPUT_FIREWALL_IDS: [&str; 3] =
    ["firewall.ufw", "firewall.firewalld", "firewall.nftables"];

/// `GET /host/inventory` response.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct HostInventory {
    /// Collection time.
    #[schema(value_type = i64)]
    pub collected_at: UtcTimestamp,
    /// OS description (`Ubuntu 26.04 LTS`).
    pub os: String,
    /// Kernel.
    pub kernel: String,
    /// Logical CPUs.
    pub cpus: u32,
    /// Memory.
    #[schema(value_type = u64)]
    pub memory: Bytes,
    /// Hardware virtualization available (`/dev/kvm`).
    pub kvm: bool,
    /// IOMMU enabled.
    pub iommu: bool,
    /// NICs.
    pub nics: Vec<NicInfo>,
    /// Filesystem total under the runtime root candidate.
    #[schema(value_type = Option<u64>)]
    pub fs_total: Option<Bytes>,
    /// Filesystem free.
    #[schema(value_type = Option<u64>)]
    pub fs_free: Option<Bytes>,
    /// Non-blocking findings from the inventory (per-NIC facts such as
    /// fixed VLAN filtering; QUAL-001).
    #[serde(default)]
    pub advisories: Vec<HostAdvisory>,
    /// SHA-256 over the qualification profile (QUAL-001); empty when not
    /// computed.
    #[serde(default)]
    pub qualification_fingerprint: String,
    /// The qualification-relevant subset of the inventory as key/value
    /// items (`cpu.model`, `nic.<id>.driver`, ...), the input of the
    /// fingerprint.
    #[serde(default)]
    #[ts(type = "Record<string, string>")]
    #[schema(value_type = std::collections::HashMap<String, String>)]
    pub qualification_profile: BTreeMap<String, String>,
}

/// Status of one prerequisite package.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct PrerequisiteItem {
    /// Package.
    pub package: String,
    /// Installed version.
    pub installed: Option<String>,
    /// Candidate version.
    pub candidate: Option<String>,
    /// Requirement satisfied.
    pub satisfied: bool,
}

/// `GET /host/prerequisites` response.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct PrerequisiteReport {
    /// Packages.
    pub items: Vec<PrerequisiteItem>,
    /// Other unmet conditions (KVM, IOMMU, groups). Each one blocks
    /// activation.
    pub conditions: Vec<String>,
    /// Non-blocking findings (warnings and notes). They never affect
    /// [`PrerequisiteReport::satisfied`].
    #[serde(default)]
    pub advisories: Vec<HostAdvisory>,
    /// Parts of the evaluation that could not be completed (a command
    /// failed, a file was unreadable).
    #[serde(default)]
    pub notes: Vec<String>,
}

impl PrerequisiteReport {
    /// Packages that must be installed.
    pub fn missing(&self) -> Vec<&str> {
        self.items
            .iter()
            .filter(|i| !i.satisfied)
            .map(|i| i.package.as_str())
            .collect()
    }

    /// All packages satisfied and no unmet condition.
    pub fn satisfied(&self) -> bool {
        self.conditions.is_empty() && self.items.iter().all(|i| i.satisfied)
    }
}

// ---------------------------------------------------------------- config

/// Revision status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum RevisionStatus {
    /// Being edited.
    Draft,
    /// Validated.
    Validated,
    /// Plan computed.
    Planned,
    /// Approved.
    Approved,
    /// Being applied.
    Applying,
    /// Currently applied.
    Applied,
    /// Previously applied.
    Superseded,
    /// Apply failed.
    Failed,
    /// Rolled back.
    RolledBack,
    /// Discarded.
    Discarded,
}

/// `GET /config` response: the applied configuration (secrets as refs).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ConfigView {
    /// Applied revision, if any.
    #[schema(value_type = Option<u64>)]
    pub revision: Option<RevisionId>,
    /// Configuration.
    #[schema(value_type = Object)]
    pub config: DesiredConfig,
    /// Applied at.
    #[schema(value_type = Option<i64>)]
    pub applied_at: Option<UtcTimestamp>,
}

/// One revision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct RevisionSummary {
    /// Revision.
    #[schema(value_type = u64)]
    pub id: RevisionId,
    /// Status.
    pub status: RevisionStatus,
    /// Parent revision.
    #[schema(value_type = Option<u64>)]
    pub parent: Option<RevisionId>,
    /// Author.
    pub author: String,
    /// Created.
    #[schema(value_type = i64)]
    pub created_at: UtcTimestamp,
    /// Applied.
    #[schema(value_type = Option<i64>)]
    pub applied_at: Option<UtcTimestamp>,
    /// Summary text.
    pub summary: String,
}

/// `GET /config/revisions` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct RevisionList {
    /// Revisions (newest first).
    pub revisions: Vec<RevisionSummary>,
}

/// `POST /config/drafts` body.
#[derive(Debug, Clone, PartialEq, Default, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct CreateDraft {
    /// Base revision (`None` = applied revision or empty config).
    #[schema(value_type = Option<u64>)]
    pub base: Option<RevisionId>,
    /// Full configuration (`None` = copy of the base).
    #[schema(value_type = Option<Object>)]
    pub config: Option<DesiredConfig>,
    /// Secret values to store for the draft (e.g. the PPPoE password),
    /// keyed by the [`SecretRef`] the configuration uses. Write-only: the
    /// server encrypts them into `secrets.enc` and only the reference enters
    /// the configuration (DAT-003).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[ts(type = "Record<string, string>", optional)]
    #[schema(value_type = std::collections::HashMap<String, String>)]
    pub secrets: BTreeMap<SecretRef, SecretInput<String>>,
}

/// `PATCH /config/drafts/{id}` body: an RFC 7396 JSON merge patch against
/// the draft, guarded by the expected draft revision.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct PatchDraft {
    /// Expected current draft (optimistic concurrency).
    #[schema(value_type = u64)]
    pub expected: RevisionId,
    /// Merge patch.
    #[ts(type = "unknown")]
    #[schema(value_type = Object)]
    pub patch: serde_json::Value,
    /// Secret values to store or replace, keyed by reference (write-only,
    /// see [`CreateDraft::secrets`]).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    #[ts(type = "Record<string, string>", optional)]
    #[schema(value_type = std::collections::HashMap<String, String>)]
    pub secrets: BTreeMap<SecretRef, SecretInput<String>>,
}

/// Maximum length of one secret value supplied with a draft.
pub const MAX_SECRET_VALUE_LEN: usize = 4096;
/// Minimum passphrase length for protected exports and backups.
pub const MIN_PASSPHRASE_LEN: usize = 12;

/// Validates secret values supplied with a draft: well-formed references,
/// non-empty values of bounded length. Paths are `secrets.<ref>`.
pub fn validate_secret_inputs(
    secrets: &BTreeMap<SecretRef, SecretInput<String>>,
) -> Vec<ValidationIssue> {
    let mut out = Vec::new();
    for (r, value) in secrets {
        let path = format!("secrets.{}", r.as_str());
        let message = if !r.is_well_formed() {
            Some("secret references are 1–64 of a-z, 0-9, `.`, `_` or `-`")
        } else if value.expose().is_empty() {
            Some("the secret value is empty")
        } else if value.expose().len() > MAX_SECRET_VALUE_LEN {
            Some("the secret value is too long")
        } else {
            None
        };
        if let Some(m) = message {
            out.push(ValidationIssue {
                path,
                severity: vop_domain::validation::IssueSeverity::Error,
                message: m.to_owned(),
                req: "DAT-003".to_owned(),
            });
        }
    }
    out
}

/// True if a passphrase is long enough for Argon2id-protected material.
pub fn passphrase_acceptable(passphrase: &SecretInput<String>) -> bool {
    passphrase.expose().chars().count() >= MIN_PASSPHRASE_LEN
}

/// Applies an RFC 7396 JSON merge patch in place.
pub fn json_merge_patch(target: &mut serde_json::Value, patch: &serde_json::Value) {
    match patch {
        serde_json::Value::Object(p) => {
            if !target.is_object() {
                *target = serde_json::Value::Object(serde_json::Map::new());
            }
            if let serde_json::Value::Object(t) = target {
                for (k, v) in p {
                    if v.is_null() {
                        t.remove(k);
                    } else {
                        json_merge_patch(t.entry(k.clone()).or_insert(serde_json::Value::Null), v);
                    }
                }
            }
        }
        other => *target = other.clone(),
    }
}

/// Draft view (response of create/patch).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct DraftView {
    /// Draft revision.
    #[schema(value_type = u64)]
    pub id: RevisionId,
    /// Base revision.
    #[schema(value_type = Option<u64>)]
    pub base: Option<RevisionId>,
    /// Direct successor after an edit or interrupted activation. Absent after explicit discard.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    #[schema(value_type = Option<u64>)]
    pub replaced_by: Option<RevisionId>,
    /// Status.
    pub status: RevisionStatus,
    /// Configuration.
    #[schema(value_type = Object)]
    pub config: DesiredConfig,
    /// Latest validation issues.
    #[schema(value_type = Vec<Object>)]
    pub issues: Vec<ValidationIssue>,
}

/// `POST /config/drafts/{id}/validate` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ValidationReport {
    /// No error-severity issue.
    pub valid: bool,
    /// Issues.
    #[schema(value_type = Vec<Object>)]
    pub issues: Vec<ValidationIssue>,
}

impl ValidationReport {
    /// Builds a report from issues.
    pub fn from_issues(issues: Vec<ValidationIssue>) -> Self {
        ValidationReport {
            valid: !vop_domain::validation::has_errors(&issues),
            issues,
        }
    }
}

/// Impact class of a plan step (design 9.3).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, TS, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum ImpactKind {
    /// No traffic effect.
    None,
    /// Service reload; existing connections continue.
    Reload,
    /// Short interruption of some flows.
    BriefInterruption,
    /// Forwarding interruption (VM restart, NIC move).
    ForwardingInterruption,
    /// Host network change (management or host interface).
    HostNetwork,
}

/// A plan step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct PlanStep {
    /// Step name.
    pub name: String,
    /// Description.
    pub description: String,
    /// Impact.
    pub impact: ImpactKind,
    /// Expected interruption (ms).
    pub expected_interruption_ms: Option<u32>,
    /// Requires a privileged operation.
    pub privileged: bool,
}

/// One field-level difference between revisions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ConfigDiff {
    /// JSON path.
    pub path: String,
    /// Old value (JSON text).
    pub before: Option<String>,
    /// New value (JSON text).
    pub after: Option<String>,
}

/// `POST /config/drafts/{id}/plan` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct Plan {
    /// Draft.
    #[schema(value_type = u64)]
    pub draft: RevisionId,
    /// Base.
    #[schema(value_type = Option<u64>)]
    pub base: Option<RevisionId>,
    /// Differences.
    pub diff: Vec<ConfigDiff>,
    /// Steps in execution order.
    pub steps: Vec<PlanStep>,
    /// Plan hash bound into the approval.
    pub plan_hash: String,
    /// Approval required before apply.
    pub requires_approval: bool,
    /// Current host access warnings for this draft's exact WAN and LAN roles.
    /// Advisory only. Activation checks the live network again before changing it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub host_access: Option<Vec<HostAdvisory>>,
}

impl Plan {
    /// The worst impact of all steps.
    pub fn max_impact(&self) -> ImpactKind {
        self.steps
            .iter()
            .map(|s| s.impact)
            .max()
            .unwrap_or(ImpactKind::None)
    }

    /// Disruptive plans need typed confirmation.
    pub fn is_disruptive(&self) -> bool {
        self.max_impact() >= ImpactKind::ForwardingInterruption
    }
}

/// Computes field-level differences between two JSON values (objects are
/// descended, arrays and scalars compared whole).
pub fn diff_json(before: &serde_json::Value, after: &serde_json::Value) -> Vec<ConfigDiff> {
    fn walk(
        path: &str,
        a: Option<&serde_json::Value>,
        b: Option<&serde_json::Value>,
        out: &mut Vec<ConfigDiff>,
    ) {
        match (a, b) {
            (Some(serde_json::Value::Object(x)), Some(serde_json::Value::Object(y))) => {
                let keys: std::collections::BTreeSet<&String> = x.keys().chain(y.keys()).collect();
                for k in keys {
                    let p = if path.is_empty() {
                        k.clone()
                    } else {
                        format!("{path}.{k}")
                    };
                    walk(&p, x.get(k), y.get(k), out);
                }
            }
            (a, b) if a == b => {}
            (a, b) => out.push(ConfigDiff {
                path: path.to_owned(),
                before: a.map(|v| v.to_string()),
                after: b.map(|v| v.to_string()),
            }),
        }
    }
    let mut out = Vec::new();
    walk("", Some(before), Some(after), &mut out);
    out
}

/// `POST /config/drafts/{id}/approve` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ApproveDraft {
    /// Plan hash the operator saw.
    pub plan_hash: String,
    /// Typed confirmation for disruptive plans.
    pub confirmation: Option<String>,
}

/// `POST /config/drafts/{id}/apply` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ApplyDraft {
    /// Plan hash (must match the approved plan).
    pub plan_hash: String,
}

/// `POST /config/import` body.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ImportConfig {
    /// Configuration (TOML text or JSON).
    pub content: String,
    /// Format.
    pub format: ConfigFormat,
}

/// Configuration document format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum ConfigFormat {
    /// TOML.
    Toml,
    /// JSON.
    Json,
}

/// `GET /config/export` query: a secret-free export (secret references
/// are replaced by placeholders).
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema,
)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ExportConfigQuery {
    /// Format (default TOML).
    pub format: Option<ConfigFormat>,
}

/// `POST /config/export` body: a **protected export** including secret
/// values, encrypted with a key derived from `passphrase` (Argon2id,
/// design 5.3). Long-running: the operation raises an approval that the
/// operator must re-approve before the file is produced; the result is
/// downloaded from the operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ProtectedExportRequest {
    /// Format (default TOML).
    pub format: Option<ConfigFormat>,
    /// Passphrase (≥ [`MIN_PASSPHRASE_LEN`] characters, write-only).
    #[ts(type = "string")]
    #[schema(value_type = String)]
    pub passphrase: SecretInput<String>,
}

// ----------------------------------------------------------------- setup

/// Setup step.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, TS, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum SetupStep {
    /// Choose the runtime root.
    RuntimeRoot,
    /// Install prerequisites.
    Prerequisites,
    /// Configure the draft.
    Configure,
    /// Activate.
    Activate,
    /// Done.
    Complete,
}

/// `GET /setup/status` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct SetupStatus {
    /// Current step.
    pub step: SetupStep,
    /// Runtime root, once created.
    pub runtime_root: Option<String>,
    /// Prerequisites satisfied.
    pub prerequisites_ok: bool,
    /// Draft in progress.
    #[schema(value_type = Option<u64>)]
    pub draft: Option<RevisionId>,
    /// Activation operation in progress.
    #[schema(value_type = Option<String>)]
    pub activation: Option<OperationId>,
    /// The controller runs in setup mode (in the operator's session, before
    /// the system service is installed, design 4.3): its wizard only
    /// chooses the runtime root, checks the host operating system and
    /// installs the service; configuration happens after the handover.
    #[serde(default)]
    pub setup_mode: bool,
    /// The host operating-system gate (Ubuntu 26.04, x86_64; DEV-001)
    /// passed at the last prerequisite evaluation.
    #[serde(default)]
    pub os_supported: bool,
}

/// `POST /setup/runtime-root` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct RuntimeRootRequest {
    /// Absolute path.
    pub path: String,
}

/// `POST /setup/activate` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ActivateRequest {
    /// Validated draft.
    #[schema(value_type = u64)]
    pub draft: RevisionId,
    /// Plan hash.
    pub plan_hash: String,
    /// Typed confirmation.
    pub confirmation: String,
}

// -------------------------------------------------------------------- VM

/// VM state from libvirt.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum VmState {
    /// Not defined.
    Undefined,
    /// Shut off.
    ShutOff,
    /// Running.
    Running,
    /// Paused.
    Paused,
    /// Shutting down.
    ShuttingDown,
    /// Crashed.
    Crashed,
}

/// `GET /vm` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct VmStatus {
    /// State.
    pub state: VmState,
    /// Configured vCPUs.
    pub vcpus: u32,
    /// Configured memory.
    #[schema(value_type = u64)]
    pub memory: Bytes,
    /// Actual balloon memory.
    #[schema(value_type = Option<u64>)]
    pub memory_actual: Option<Bytes>,
    /// Guest agent reachable.
    pub guest_agent: bool,
    /// Uptime (s).
    #[ts(type = "number | null")]
    pub uptime_secs: Option<u64>,
    /// Autostart.
    pub autostart: bool,
}

/// `POST /vm/{start|stop|restart|force-stop}` body.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct VmActionRequest {
    /// Typed confirmation for disruptive actions.
    pub confirmation: Option<String>,
    /// On restart only, stage this release's guest agent, startup script
    /// and ICAP responder. Requires the UPDATE confirmation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub update_cache_agent: Option<bool>,
}

/// `GET /vm/console-tail` response (redacted).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ConsoleTail {
    /// Lines.
    pub lines: Vec<String>,
    /// Truncated at the start.
    pub truncated: bool,
}

/// A VM not managed by vOPNsense.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ForeignVm {
    /// Name.
    pub name: String,
    /// Hypervisor (libvirt, VirtualBox, VMware, ...).
    pub hypervisor: String,
    /// Running.
    pub running: bool,
    /// Uses hardware virtualization (conflicts with KVM).
    pub conflicts: bool,
}

/// `GET /vm/foreign` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ForeignVmReport {
    /// VMs.
    pub vms: Vec<ForeignVm>,
}

// --------------------------------------------------------------- network

/// Interface counters and status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct InterfaceStatus {
    /// Name (host NIC, guest vtnet or VLAN).
    pub name: String,
    /// Role (wan, lan, vlan20, mgmt, host).
    pub role: String,
    /// Link up.
    pub link: Option<bool>,
    /// Speed (Mbit/s).
    pub speed_mbps: Option<u32>,
    /// RX bytes.
    #[schema(value_type = Option<u64>)]
    pub rx_bytes: Option<Bytes>,
    /// TX bytes.
    #[schema(value_type = Option<u64>)]
    pub tx_bytes: Option<Bytes>,
    /// RX packets (MON-001).
    #[ts(type = "number | null")]
    pub rx_packets: Option<u64>,
    /// TX packets (MON-001).
    #[ts(type = "number | null")]
    pub tx_packets: Option<u64>,
    /// RX rate.
    #[schema(value_type = Option<u64>)]
    pub rx_rate: Option<BitsPerSecond>,
    /// TX rate.
    #[schema(value_type = Option<u64>)]
    pub tx_rate: Option<BitsPerSecond>,
    /// Errors.
    #[ts(type = "number | null")]
    pub errors: Option<u64>,
    /// Collected at.
    #[schema(value_type = i64)]
    pub collected_at: UtcTimestamp,
}

/// `GET /network/interfaces` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct InterfaceList {
    /// Interfaces.
    pub interfaces: Vec<InterfaceStatus>,
    /// Applied roles.
    #[schema(value_type = Option<Object>)]
    pub roles: Option<InterfaceRoles>,
}

/// `GET /network/mgmt-proposal` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct MgmtProposal {
    /// Proposed management subnet (no overlap with host routes).
    #[schema(value_type = Option<Object>)]
    pub proposal: Option<MgmtCfg>,
    /// Candidates rejected and why.
    pub rejected: Vec<String>,
}

/// `POST /network/deactivate-restore` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct DeactivateRestoreRequest {
    /// Capture to restore (`None` selects the original host network backup).
    pub capture_id: Option<String>,
    /// Typed confirmation.
    pub confirmation: String,
}

/// A captured host network state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct HostCapture {
    /// ID.
    pub id: String,
    /// Time.
    #[schema(value_type = i64)]
    pub captured_at: UtcTimestamp,
    /// Reason (pre-activation, pre-change).
    pub reason: String,
    /// Files captured.
    pub files: Vec<String>,
}

/// `GET /network/host-captures` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct HostCaptureList {
    /// Oldest first. The original backup stays first across later changes.
    pub captures: Vec<HostCapture>,
}

// --------------------------------------------------------------- failure

/// `GET /failure` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct FailureStatus {
    /// Configured policy.
    #[schema(value_type = String)]
    pub policy: FailurePolicy,
    /// Disclosures acknowledged for fail-open.
    #[schema(value_type = Vec<String>)]
    pub disclosures: Vec<FailOpenDisclosure>,
    /// Active failure, if any.
    pub active: Option<FailureEvent>,
}

/// `PUT /failure/policy` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct SetFailurePolicyRequest {
    /// New policy.
    #[schema(value_type = String)]
    pub policy: FailurePolicy,
    /// Disclosures acknowledged (all required for fail-open).
    #[schema(value_type = Vec<String>)]
    pub acknowledged: Vec<FailOpenDisclosure>,
}

impl SetFailurePolicyRequest {
    /// Fail-open requires every disclosure.
    pub fn is_complete(&self) -> bool {
        self.policy == FailurePolicy::FailClosed
            || FailOpenDisclosure::ALL
                .iter()
                .all(|d| self.acknowledged.contains(d))
    }
}

/// A failure-policy activation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct FailureEvent {
    /// Class.
    #[schema(value_type = String)]
    pub class: FailureClass,
    /// Policy applied.
    #[schema(value_type = String)]
    pub policy: FailurePolicy,
    /// Reason.
    pub reason: String,
    /// Started.
    #[schema(value_type = i64)]
    pub started_at: UtcTimestamp,
    /// Ended.
    #[schema(value_type = Option<i64>)]
    pub ended_at: Option<UtcTimestamp>,
    /// Protections absent while active.
    pub absent_protections: Vec<String>,
}

/// `GET /failure/events` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct FailureEventList {
    /// Events.
    pub events: Vec<FailureEvent>,
}

// ------------------------------------------------------------- filtering

/// Sort order.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema,
)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum SortDir {
    /// Ascending.
    Asc,
    /// Descending (default).
    #[default]
    Desc,
}

/// `GET /filtering/events` query (FLT-001).
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct SecurityEventQuery {
    /// From.
    #[schema(value_type = Option<i64>)]
    pub from: Option<UtcTimestamp>,
    /// To.
    #[schema(value_type = Option<i64>)]
    pub to: Option<UtcTimestamp>,
    /// Component.
    #[schema(value_type = Option<String>)]
    pub component: Option<Component>,
    /// Minimum severity.
    #[schema(value_type = Option<String>)]
    pub severity: Option<Severity>,
    /// Action.
    #[schema(value_type = Option<String>)]
    pub action: Option<Action>,
    /// Address (source or destination).
    #[schema(value_type = Option<String>)]
    pub addr: Option<IpAddr>,
    /// Free text.
    pub q: Option<String>,
    /// Sort direction by time.
    #[serde(default)]
    pub sort: SortDir,
    /// Cursor.
    pub cursor: Option<String>,
    /// Page size.
    pub limit: Option<u32>,
}

/// `GET /filtering/events` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct SecurityEventPage {
    /// Events.
    #[schema(value_type = Vec<Object>)]
    pub events: Vec<SecurityEvent>,
    /// Next cursor.
    pub next_cursor: Option<String>,
    /// Total matching (if counted).
    #[ts(type = "number | null")]
    pub total: Option<u64>,
}

/// A counter row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct CountRow {
    /// Key (rule, category, client).
    pub key: String,
    /// Count.
    #[ts(type = "number")]
    pub count: u64,
}

/// Traffic counters for one treatment.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct TrafficCounters {
    /// Bytes.
    #[schema(value_type = u64)]
    pub bytes: Bytes,
    /// Packets.
    #[ts(type = "number")]
    pub packets: u64,
    /// Flows.
    #[ts(type = "number")]
    pub flows: u64,
    /// Requests.
    #[ts(type = "number")]
    pub requests: u64,
}

/// `GET /filtering/stats` response (FLT-002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct FilteringStats {
    /// Window start.
    #[schema(value_type = i64)]
    pub from: UtcTimestamp,
    /// Window end.
    #[schema(value_type = i64)]
    pub to: UtcTimestamp,
    /// Enrolled (proxied) traffic.
    pub enrolled: TrafficCounters,
    /// Direct-routed traffic.
    pub direct: TrafficCounters,
    /// Excluded (tunnelled) traffic.
    pub excluded: TrafficCounters,
    /// Alerts.
    #[ts(type = "number")]
    pub alerts: u64,
    /// Blocks.
    #[ts(type = "number")]
    pub blocks: u64,
    /// Traffic passed uninspected by the failure policy (fail-open
    /// fallback or inspection-outage fail-open), counted separately
    /// (FLT-002).
    #[serde(default)]
    pub failure_fallback: TrafficCounters,
    /// Flows blocked by the failure policy (fail-closed tables).
    #[serde(default)]
    #[ts(type = "number")]
    pub failure_fallback_blocks: u64,
    /// Top rules.
    pub top_rules: Vec<CountRow>,
    /// Top categories.
    pub top_categories: Vec<CountRow>,
    /// Top clients.
    pub top_clients: Vec<CountRow>,
}

/// `GET /filtering/coverage` response (design 14.4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct CoverageReport {
    /// Scope statement.
    pub scope: Vec<String>,
    /// Known gaps.
    pub gaps: Vec<String>,
    /// Generated at.
    #[schema(value_type = i64)]
    pub generated_at: UtcTimestamp,
}

/// Decision for an IDS rule in review.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum IdsRuleAction {
    /// Alert only.
    Alert,
    /// Drop (IPS).
    Drop,
    /// Disabled.
    Disable,
}

/// A rule in the IDS inventory.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct IdsRuleEntry {
    /// SID.
    pub sid: u32,
    /// Revision.
    pub rev: u32,
    /// Ruleset.
    pub ruleset: String,
    /// Message.
    pub msg: String,
    /// Current action.
    pub action: IdsRuleAction,
    /// Awaiting review (new or changed).
    pub pending_review: bool,
}

/// `GET /ids/inventory` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct IdsInventory {
    /// Mode.
    #[schema(value_type = String)]
    pub mode: IdsMode,
    /// Rules version.
    pub version: String,
    /// Rules (paged by the GUI).
    pub rules: Vec<IdsRuleEntry>,
    /// Count of rules awaiting review.
    pub pending_review: u32,
}

/// One review decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct IdsRuleDecision {
    /// SID.
    pub sid: u32,
    /// Action.
    pub action: IdsRuleAction,
}

/// `POST /ids/rules/review` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct IdsRuleReview {
    /// Inventory version reviewed.
    pub version: String,
    /// Decisions.
    pub decisions: Vec<IdsRuleDecision>,
}

/// `PUT /ids/mode` body. A mode switch whose plan is disruptive is
/// refused with `409` carrying
/// [`crate::errors::ConfirmationRequired`] (the plan's steps, impact and
/// hash); nothing is changed and no draft is left behind. Resending with
/// the typed confirmation [`crate::confirm::APPLY`] and that `plan_hash`
/// approves exactly that plan; if the plan changed meanwhile, the request
/// is refused again with the new plan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct SetIdsMode {
    /// Mode.
    #[schema(value_type = String)]
    pub mode: IdsMode,
    /// Typed confirmation for a disruptive switch (optional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub confirmation: Option<String>,
    /// Hash of the disruptive plan being confirmed, as returned in
    /// [`crate::errors::ConfirmationRequired::plan_hash`] (required with
    /// `confirmation` for a disruptive switch).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub plan_hash: Option<String>,
}

/// `GET /exceptions` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ExceptionList {
    /// Exceptions.
    #[schema(value_type = Vec<Object>)]
    pub exceptions: Vec<Exception>,
}

/// `POST /exceptions` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct CreateExceptionRequest {
    /// Scope.
    #[schema(value_type = Object)]
    pub scope: ExceptionScope,
    /// Control.
    #[schema(value_type = String)]
    pub control: ControlKind,
    /// Value (domain, address, SID).
    pub value: String,
    /// Expiry.
    #[schema(value_type = Option<i64>)]
    pub expires_at: Option<UtcTimestamp>,
    /// Mandatory reason.
    pub reason: String,
}

impl CreateExceptionRequest {
    /// Reason and value must be non-empty.
    pub fn validate(&self) -> Result<(), String> {
        if self.reason.trim().is_empty() {
            return Err("reason is required".into());
        }
        if self.value.trim().is_empty() {
            return Err("value is required".into());
        }
        Ok(())
    }
}

/// `DELETE /exceptions/{id}` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ExceptionRemoved {
    /// Removed exception.
    #[schema(value_type = String)]
    pub id: ExceptionId,
}

// ------------------------------------------------------- clients / proxy

/// A client with its binding (`GET /clients`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ClientView {
    /// Client.
    #[schema(value_type = Object)]
    pub client: Client,
    /// Binding.
    #[schema(value_type = Option<Object>)]
    pub binding: Option<ClientBinding>,
    /// Current addresses.
    #[schema(value_type = Vec<String>)]
    pub addresses: Vec<IpAddr>,
}

/// `GET /clients` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ClientList {
    /// Clients.
    pub clients: Vec<ClientView>,
}

/// An active DHCPv4 lease on a protected network. Discovery by itself
/// does not create a client or grant permission to intercept traffic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct DhcpClient {
    /// Name of the LAN or VLAN in the applied configuration.
    pub network: String,
    /// Device MAC from the lease.
    #[schema(value_type = String)]
    pub mac: MacAddr,
    /// Leased IPv4 address.
    #[schema(value_type = String)]
    pub ip: std::net::Ipv4Addr,
    /// Optional device-supplied name for display.
    pub hostname: Option<String>,
    /// Lease expiry in UTC milliseconds.
    #[schema(value_type = i64)]
    pub expires_at: UtcTimestamp,
    /// Apply a matching DHCP reservation before authorizing this device.
    pub needs_reservation: bool,
    /// Reason this entry cannot be selected, if any.
    pub blocked_reason: Option<String>,
}

/// Current guest lease data returned by `GET /clients/dhcp`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct DhcpClientList {
    /// Guest collection time in UTC milliseconds.
    #[schema(value_type = i64)]
    pub collected_at: UtcTimestamp,
    /// Active devices and their authorization eligibility.
    pub clients: Vec<DhcpClient>,
}

/// All three values must still match the guest's live lease.
#[derive(
    Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, TS, utoipa::ToSchema,
)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct DhcpClientKey {
    /// Protected network name.
    pub network: String,
    /// Device MAC.
    #[schema(value_type = String)]
    pub mac: MacAddr,
    /// Observed lease address.
    #[schema(value_type = String)]
    pub ip: std::net::Ipv4Addr,
}

/// `POST /clients/dhcp` authorizes selected clients for the trust probe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct AuthorizeDhcpClients {
    /// Explicitly selected devices. Trust verification remains per device.
    pub clients: Vec<DhcpClientKey>,
}

/// `POST /clients` body: authorize a binding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct AuthorizeClientRequest {
    /// Display name.
    pub display_name: String,
    /// Kind.
    #[schema(value_type = String)]
    pub kind: ClientKind,
    /// MAC.
    #[schema(value_type = String)]
    pub mac: MacAddr,
    /// Network.
    pub network: String,
    /// IPv4 reservation.
    #[schema(value_type = Option<String>)]
    pub dhcp4_reservation: Option<std::net::Ipv4Addr>,
    /// DUID.
    pub duid: Option<String>,
    /// Enroll (proxy) rather than mark direct.
    pub enroll: bool,
}

/// `POST /clients/{id}/verify-code` body (out-of-band verification code
/// shown on the enrollment page).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct VerifyCodeRequest {
    /// Code.
    pub code: String,
}

/// `POST /clients/{id}/de-enroll` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct DeEnrollRequest {
    /// Reason.
    pub reason: String,
    /// Keep the binding as a direct client.
    pub keep_as_direct: bool,
}

/// `POST /clients/{id}/probe-arm` result.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ProbeArmed {
    /// Client.
    #[schema(value_type = String)]
    pub client_id: ClientId,
    /// Probe URL to open on the client.
    pub url: String,
    /// Expiry.
    #[schema(value_type = i64)]
    pub expires_at: UtcTimestamp,
}

/// `GET /proxy/transactions` query.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ProxyTransactionQuery {
    /// From.
    #[schema(value_type = Option<i64>)]
    pub from: Option<UtcTimestamp>,
    /// To.
    #[schema(value_type = Option<i64>)]
    pub to: Option<UtcTimestamp>,
    /// Result filter.
    #[schema(value_type = Option<String>)]
    pub result: Option<ProxyResult>,
    /// Client address.
    #[schema(value_type = Option<String>)]
    pub client: Option<IpAddr>,
    /// Host substring.
    pub host: Option<String>,
    /// Cursor.
    pub cursor: Option<String>,
    /// Page size.
    pub limit: Option<u32>,
}

/// `GET /proxy/transactions` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ProxyTransactionPage {
    /// Transactions.
    #[schema(value_type = Vec<Object>)]
    pub transactions: Vec<ProxyTransaction>,
    /// Next cursor.
    pub next_cursor: Option<String>,
}

/// `GET /proxy/metrics` response (PXY-003).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ProxyMetrics {
    /// Ratios with denominators.
    #[schema(value_type = Object)]
    pub cache: CacheMetricsReport,
    /// Capacity.
    #[schema(value_type = Object)]
    pub capacity: CapacityReport,
    /// Verified resident objects.
    #[ts(type = "number")]
    pub resident_objects: u64,
    /// Evictions in the window.
    #[ts(type = "number")]
    pub evictions: u64,
    /// Reclaimed bytes in the window.
    #[schema(value_type = u64)]
    pub reclaimed: Bytes,
    /// Direct traffic (separately labelled).
    pub direct: TrafficCounters,
    /// Tunnelled (excluded) traffic.
    pub tunnelled: TrafficCounters,
    /// Collected at.
    #[schema(value_type = i64)]
    pub collected_at: UtcTimestamp,
}

/// `GET/PUT /proxy/exclusions` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ExclusionsView {
    /// Policy.
    #[schema(value_type = Object)]
    pub policy: ExclusionPolicy,
}

// -------------------------------------------------------------------- CA

/// State of a CA generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum CaGenerationState {
    /// Signing.
    Active,
    /// Distributed, not yet signing (rotation).
    Next,
    /// Retired.
    Retired,
    /// Marked compromised.
    Compromised,
}

/// One CA generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct CaGenerationView {
    /// Generation.
    pub generation: u32,
    /// State.
    pub state: CaGenerationState,
    /// Subject.
    pub subject: String,
    /// Certificate serial number (lowercase hex, CERT-002).
    pub serial_hex: String,
    /// SHA-256 fingerprint.
    pub fp_sha256: String,
    /// Not before.
    #[schema(value_type = i64)]
    pub not_before: UtcTimestamp,
    /// Not after.
    #[schema(value_type = i64)]
    pub not_after: UtcTimestamp,
    /// Enrolled clients trusting this generation.
    pub clients: u32,
}

/// Enrollment page status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct EnrollPageStatus {
    /// Selected and within the configured time window.
    pub enabled: bool,
    /// The guest recently confirmed all expected setup page listeners.
    #[serde(default)]
    pub setup_ready: bool,
    /// Reason a requested page is unavailable, if known.
    #[serde(default)]
    pub setup_issue: Option<String>,
    /// PAC addresses for explicit proxy clients on confirmed networks.
    #[serde(default)]
    pub pac_urls: Vec<String>,
    /// Networks.
    pub networks: Vec<String>,
    /// Port.
    pub port: u16,
    /// URLs per network.
    pub urls: Vec<String>,
    /// Auto-disable time.
    #[schema(value_type = Option<i64>)]
    pub disable_at: Option<UtcTimestamp>,
    /// Downloads since enabled.
    pub downloads: u32,
}

/// `PUT /ca/download-page` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct SetEnrollPage {
    /// Serve.
    pub enabled: bool,
    /// Networks.
    pub networks: Vec<String>,
    /// Auto-disable after hours (1–168).
    pub auto_disable_hours: Option<u32>,
}

/// `GET /ca` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct CaStatus {
    /// SHA-256 of the active enrollment ZIP, for independent comparison.
    #[serde(default)]
    pub zip_sha256: Option<String>,
    /// SHA-256 of the active PowerShell installer.
    #[serde(default)]
    pub install_script_sha256: Option<String>,
    /// Generations.
    pub generations: Vec<CaGenerationView>,
    /// Rotation in progress.
    #[schema(value_type = Option<String>)]
    pub rotation: Option<OperationId>,
    /// Enrollment page.
    pub enroll_page: EnrollPageStatus,
}

impl CaStatus {
    /// The signing generation.
    pub fn active(&self) -> Option<&CaGenerationView> {
        self.generations
            .iter()
            .find(|g| g.state == CaGenerationState::Active)
    }
}

/// `POST /ca/compromised` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct MarkCompromised {
    /// Generation.
    pub generation: u32,
    /// Typed confirmation.
    pub confirmation: String,
}

// ----------------------------------------------------------------- cache

/// `GET /cache/inventory?q=&sort=&state=` query.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct CacheInventoryQuery {
    /// Text filter (name, host, URL).
    pub q: Option<String>,
    /// Sort key.
    #[schema(value_type = Option<String>)]
    pub sort: Option<CacheSortKey>,
    /// Direction.
    #[serde(default)]
    pub dir: SortDir,
    /// State filter.
    #[schema(value_type = Option<String>)]
    pub state: Option<CacheEntryState>,
    /// Cursor.
    pub cursor: Option<String>,
    /// Page size.
    pub limit: Option<u32>,
}

/// `GET /cache/inventory` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct CacheInventoryResponse {
    /// Objects.
    #[schema(value_type = Vec<Object>)]
    pub objects: Vec<CacheObject>,
    /// Next cursor.
    pub next_cursor: Option<String>,
    /// Last full reconciliation.
    #[schema(value_type = Option<i64>)]
    pub reconciled_at: Option<UtcTimestamp>,
    /// Residency uncertain (shows the uncertainty banner).
    pub uncertain: bool,
}

/// `POST /cache/purge` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct PurgeCacheRequest {
    /// Typed confirmation.
    pub confirmation: String,
}

/// `GET /cache/quarantine` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct QuarantineView {
    /// Items.
    #[schema(value_type = Vec<Object>)]
    pub items: Vec<QuarantineItem>,
    /// Used.
    #[schema(value_type = u64)]
    pub used: Bytes,
    /// Quota.
    #[schema(value_type = u64)]
    pub quota: Bytes,
}

// -------------------------------------------------------------------- AV

/// Optional preview selector for `GET /av/limits`. Omit both for live status.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
#[serde(deny_unknown_fields)]
pub struct AvLimitsQuery {
    /// Calculate a proposal for this exact draft.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    #[schema(value_type = Option<u64>)]
    pub draft: Option<RevisionId>,
    /// Before the first edit, use the wizard's `GET /config` values.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub setup: Option<bool>,
}

/// `GET /av/limits` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct AvLimitsReport {
    /// VM memory used for a proposal. Absent from live reports and older services.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    #[schema(value_type = Option<u64>)]
    pub proposal_memory: Option<Bytes>,
    /// Configured limits, or proposed values for a preview.
    #[schema(value_type = Object)]
    pub configured: AvLimits,
    /// Verified effective limits.
    #[schema(value_type = Option<Object>)]
    pub effective: Option<AvLimits>,
    /// Verification time.
    #[schema(value_type = Option<i64>)]
    pub verified_at: Option<UtcTimestamp>,
    /// Mismatches.
    pub mismatches: Vec<String>,
    /// Memory budget.
    #[schema(value_type = u64)]
    pub budget: Bytes,
    /// How each effective limit was established (`None` before the first
    /// probe).
    #[serde(default)]
    pub provenance: Option<AvLimitsProvenance>,
    /// Formats the scanner reports as supported (AV-002).
    #[serde(default)]
    pub supported_formats: Vec<String>,
}

// ----------------------------------------------------------- maintenance

/// One available update.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct UpdateItem {
    /// Item ID (component:name).
    pub id: String,
    /// Inventory entry.
    #[schema(value_type = Object)]
    pub entry: VersionInventoryEntry,
    /// Disruptive.
    pub disruptive: bool,
    /// Expected interruption (s).
    pub expected_interruption_secs: Option<u32>,
    /// Requires approval (UPD-002).
    pub requires_approval: bool,
}

/// `GET /updates` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct UpdatesReport {
    /// Last check.
    #[schema(value_type = Option<i64>)]
    pub checked_at: Option<UtcTimestamp>,
    /// Items.
    pub items: Vec<UpdateItem>,
}

/// `GET /updates` response: the persisted [`UpdatesReport`] plus the
/// items that update the virtualization stack (design 22).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct UpdatesView {
    /// Last check.
    #[schema(value_type = Option<i64>)]
    pub checked_at: Option<UtcTimestamp>,
    /// Items.
    pub items: Vec<UpdateItem>,
    /// Item IDs (a subset of `items`) that update the virtualization
    /// stack (QEMU, libvirt, OVMF); they take effect after the next VM
    /// restart.
    #[serde(default)]
    pub virtualization: Vec<String>,
}

impl UpdatesView {
    /// The view of `report` with the given virtualization item IDs.
    pub fn new(report: UpdatesReport, virtualization: Vec<String>) -> Self {
        Self {
            checked_at: report.checked_at,
            items: report.items,
            virtualization,
        }
    }
}

/// `POST /updates/apply` query.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema,
)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ApplyUpdatesQuery {
    /// Proceed with a guest firmware update when the guest `config.xml`
    /// cannot be exported, relying on the system-disk snapshot alone
    /// (default `false`: such an update stops before changing anything).
    #[serde(default)]
    pub snapshot_only: bool,
}

/// `POST /updates/apply` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ApplyUpdates {
    /// Item IDs.
    pub items: Vec<String>,
    /// Typed confirmation for disruptive items.
    pub confirmation: Option<String>,
}

/// `GET /versions` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct VersionsReport {
    /// Inventory.
    #[schema(value_type = Vec<Object>)]
    pub inventory: Vec<VersionInventoryEntry>,
    /// Qualification of the running combination.
    #[schema(value_type = Option<Object>)]
    pub qualification: Option<QualificationRecord>,
}

/// Why an OPNsense installer image is kept (IMG-002).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum RetainedImageRole {
    /// The latest successfully verified installer.
    LatestVerified,
    /// The previous verified image known to provision successfully.
    PreviousKnownGood,
    /// Kept because an active provisioning or recovery operation uses it.
    InUse,
    /// Stored and verified, not yet classified by a retention run.
    Stored,
}

/// A verified OPNsense image in `<root>/images/` (IMG-002).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct RetainedImage {
    /// File name in the image directory.
    pub file: String,
    /// OPNsense release version.
    pub version: String,
    /// Image kind (`nano`, `dvd`).
    pub kind: String,
    /// When the image was verified (checksum and signature).
    #[schema(value_type = i64)]
    pub verified_at: UtcTimestamp,
    /// A provisioning from this image succeeded (known good).
    pub provisioned_ok: bool,
    /// Why the image is kept.
    pub role: RetainedImageRole,
}

/// `GET /images` response: the image retention of IMG-002 (the latest
/// verified installer and one previous known-good image) with the
/// limitations of the last retention run.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct ImageRetentionReport {
    /// Whether a runtime root (and so an image directory) exists.
    pub available: bool,
    /// Verified images currently stored, latest first.
    pub images: Vec<RetainedImage>,
    /// File names released (deleted) by the last retention run.
    pub released: Vec<String>,
    /// Retention limitations to report (for example no previous
    /// known-good image, or storage safety releasing it).
    pub limitations: Vec<String>,
    /// When the last retention run was recorded (`None`: never).
    #[schema(value_type = Option<i64>)]
    pub recorded_at: Option<UtcTimestamp>,
}

/// `GET /advisories` response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct AdvisoryList {
    /// Advisories.
    #[schema(value_type = Vec<Object>)]
    pub advisories: Vec<Advisory>,
    /// Last fetch.
    #[schema(value_type = Option<i64>)]
    pub fetched_at: Option<UtcTimestamp>,
}

/// A backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct BackupInfo {
    /// ID.
    pub id: String,
    /// Created.
    #[schema(value_type = i64)]
    pub created_at: UtcTimestamp,
    /// Size.
    #[schema(value_type = u64)]
    pub size: Bytes,
    /// Revision captured.
    #[schema(value_type = Option<u64>)]
    pub revision: Option<RevisionId>,
    /// Contains secrets (encrypted).
    pub encrypted: bool,
    /// Reason (manual, pre-update, pre-restore, scheduled).
    pub reason: String,
    /// Operator note recorded in the backup.
    pub note: Option<String>,
    /// The backup file on the controller host.
    pub path: String,
    /// SHA-256 fingerprint (lower-case hex) of the inspection CA
    /// certificate the backup holds, if any.
    pub ca_fingerprint: Option<String>,
    /// The backup holds the inspection CA key (only passphrase-protected
    /// backups do).
    pub includes_ca_key: bool,
    /// The backup holds a CA with its key that differs from the active
    /// inspection CA: restoring it without `keep_ca` changes the CA
    /// identity and needs [`crate::confirm::RESTORE_CA_CHANGE`] (CERT-005).
    pub ca_change: bool,
    /// Why restoring this backup together with its CA (`ca_change`) is
    /// refused on this installation (the CA is marked compromised, or
    /// installing a CA identity is not supported); `None` when it is
    /// allowed or there is no CA change. A restore keeping the active CA
    /// remains possible.
    pub ca_restore_blocked: Option<String>,
}

/// `GET /backups` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct BackupList {
    /// Backups.
    pub backups: Vec<BackupInfo>,
}

/// `POST /backups` body.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct CreateBackup {
    /// Passphrase to include encrypted secrets (`None` = no secrets;
    /// write-only).
    #[ts(type = "string | null")]
    #[schema(value_type = Option<String>)]
    pub passphrase: Option<SecretInput<String>>,
    /// Note.
    pub note: Option<String>,
}

/// `POST /backups/{id}/restore` query.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema,
)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct RestoreBackupQuery {
    /// Restore while keeping the active inspection CA, even if the backup
    /// holds another CA with its key (no CA identity change; the typed
    /// confirmation is [`crate::confirm::RESTORE`]).
    #[serde(default)]
    pub keep_ca: bool,
}

/// `POST /backups/{id}/restore` body.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct RestoreBackup {
    /// Passphrase for encrypted secrets (write-only).
    #[ts(type = "string | null")]
    #[schema(value_type = Option<String>)]
    pub passphrase: Option<SecretInput<String>>,
    /// Typed confirmation.
    pub confirmation: String,
}

// ------------------------------------------------------------- telemetry

/// Export format.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum ExportFormat {
    /// CSV.
    Csv,
    /// JSON lines.
    Jsonl,
}

/// Exportable datasets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[serde(rename_all = "snake_case")]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub enum ExportDataset {
    /// Security events.
    SecurityEvents,
    /// Proxy transactions.
    ProxyTransactions,
    /// Cache inventory.
    CacheInventory,
    /// Metrics.
    Metrics,
    /// Audit log.
    Audit,
}

/// `POST /telemetry/export` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct TelemetryExportRequest {
    /// Dataset.
    pub dataset: ExportDataset,
    /// Format.
    pub format: ExportFormat,
    /// From.
    #[schema(value_type = Option<i64>)]
    pub from: Option<UtcTimestamp>,
    /// To.
    #[schema(value_type = Option<i64>)]
    pub to: Option<UtcTimestamp>,
    /// Metrics dataset only: export just these metric names (for example
    /// the host resource series vop-qual records for FG-07 and the soak).
    /// Absent or empty: every metric.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[ts(optional)]
    pub metrics: Option<Vec<String>>,
}

/// `GET /telemetry/exports/{id}` response.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct TelemetryExportStatus {
    /// Export operation.
    #[schema(value_type = String)]
    pub operation_id: OperationId,
    /// Ready.
    pub ready: bool,
    /// Size.
    #[schema(value_type = Option<u64>)]
    pub size: Option<Bytes>,
    /// Rows.
    #[ts(type = "number | null")]
    pub rows: Option<u64>,
    /// Download path.
    pub download: Option<String>,
}

// ------------------------------------------------------- attention prefs

/// `PUT /attention/preferences` body: the caller's own preferences (the
/// UID comes from the session). `GET /attention/preferences` answers
/// [`UserAttentionPrefs`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct SetAttentionPreferences {
    /// Sound.
    #[schema(value_type = String)]
    pub sound: SoundChoice,
    /// Volume, 0–100.
    pub volume_pct: u8,
    /// Repeat interval, 5–60 s.
    pub repeat_interval_secs: u32,
    /// Mute non-critical repetition until (clamped to 1 h ahead; `None`
    /// unmutes).
    #[schema(value_type = Option<i64>)]
    pub muted_until: Option<UtcTimestamp>,
}

impl SetAttentionPreferences {
    /// The stored preferences for `uid` at `now` (mute clamped to 1 h).
    pub fn into_prefs(self, uid: u32, now: UtcTimestamp) -> UserAttentionPrefs {
        UserAttentionPrefs {
            uid,
            sound: self.sound,
            volume_pct: self.volume_pct,
            repeat_interval_secs: self.repeat_interval_secs,
            muted_until: self
                .muted_until
                .map(|m| vop_domain::attention::clamp_mute(m, now)),
        }
    }
}

// ----------------------------------------------------------- diagnostics

/// `POST /diagnostics` body: what to collect into a secret-free bundle.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct DiagnosticsRequest {
    /// Include the redacted VM console tail.
    #[serde(default)]
    pub console_tail: bool,
    /// Include the privileged journal.
    #[serde(default)]
    pub privileged_journal: bool,
    /// Include the applied configuration (secret references only).
    #[serde(default)]
    pub config: bool,
    /// Include recent events since this time.
    #[schema(value_type = Option<i64>)]
    pub events_since: Option<UtcTimestamp>,
    /// Operator note.
    pub note: Option<String>,
}

/// Result of the diagnostics operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct DiagnosticsResult {
    /// The diagnostics operation.
    #[schema(value_type = String)]
    pub operation_id: OperationId,
    /// Bundle file name.
    pub file_name: String,
    /// Bundle size.
    #[schema(value_type = u64)]
    pub size: Bytes,
    /// Hex SHA-256 of the bundle.
    pub sha256: String,
    /// Download path (relative to the API prefix).
    pub download: String,
}

// --------------------------------------------------------------- startup

/// `PUT /startup` body.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, TS, utoipa::ToSchema)]
#[ts(export, export_to = vop_domain::TS_EXPORT_DIR)]
pub struct StartupRequest {
    /// Start `vopnsensed` (and the VM) at boot.
    pub autostart: bool,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::json_round_trip;
    use std::collections::BTreeSet;
    use vop_domain::config::FailOpenDisclosure;
    use vop_domain::validation::IssueSeverity;

    #[test]
    fn endpoints_unique_and_well_formed() {
        let mut seen = BTreeSet::new();
        for e in ENDPOINTS {
            assert!(
                seen.insert((e.method, e.path)),
                "duplicate {:?} {}",
                e.method,
                e.path
            );
            assert!(
                e.path.starts_with('/') && !e.path.ends_with('/'),
                "{}",
                e.path
            );
            assert!(!e.path.contains(':'), "axum syntax uses braces: {}", e.path);
            assert!(e.full_path().starts_with("/api/v1/"));
            if e.method == Get {
                assert!(!e.long_running, "GET {} cannot be long-running", e.path);
            }
        }
        assert_eq!(ENDPOINTS.len(), seen.len());
    }

    #[test]
    fn design_endpoints_present() {
        for (m, p) in [
            (Post, "/attention/abc/ack"),
            (Post, "/attention/ack-all"),
            (Put, "/attention/preferences"),
            (Get, "/attention"),
            (Get, "/ca/download-page"),
            (Put, "/ca/download-page"),
            (Post, "/config/drafts/r5/apply"),
            (Patch, "/config/drafts/r5"),
            (Delete, "/cache/objects/abcd"),
            (Delete, "/exceptions/x"),
            (Post, "/clients/c1/probe-arm"),
            (Post, "/vm/force-stop"),
            (Get, "/telemetry/exports/x"),
            (Get, "/config/exports/0b6f2c1e-0000-4000-8000-000000000001"),
            (Put, "/startup"),
            (Get, "/events/stream"),
        ] {
            assert!(find_endpoint(m, p).is_some(), "{m:?} {p}");
        }
        assert!(find_endpoint(Get, "/attention/x/ack").is_none());
        assert!(find_endpoint(Post, "/attention//ack").is_none());
        assert!(find_endpoint(Get, "/nope").is_none());
        let item = find_endpoint(Get, "/config/exports/x").expect("protected export download");
        assert_eq!(item.response, Payload::Binary("application/octet-stream"));
        assert!(!item.long_running);
        let apply = find_endpoint(Post, "/config/drafts/1/apply").expect("apply");
        assert!(apply.long_running);
        assert!(!find_endpoint(Get, "/state").expect("state").long_running);
    }

    #[test]
    fn methods() {
        for m in [Get, Post, Put, Patch, Delete] {
            let json = serde_json::to_string(&m).expect("s");
            assert_eq!(json, format!("\"{}\"", m.as_str()));
            assert_eq!(m.is_mutation(), m != Get);
        }
    }

    #[test]
    fn freshness_and_paging() {
        let now = UtcTimestamp(10_000);
        assert_eq!(
            ValueFreshness::classify(None, now, 2000),
            ValueFreshness::Unavailable
        );
        assert_eq!(
            ValueFreshness::classify(Some(UtcTimestamp(6000)), now, 2000),
            ValueFreshness::Fresh
        );
        assert_eq!(
            ValueFreshness::classify(Some(UtcTimestamp(5999)), now, 2000),
            ValueFreshness::Stale
        );
        assert_eq!(page_size(None), DEFAULT_PAGE_SIZE);
        assert_eq!(page_size(Some(0)), 1);
        assert_eq!(page_size(Some(5000)), MAX_PAGE_SIZE);
        assert_eq!(page_size(Some(7)), 7);
    }

    #[test]
    fn events_query_kinds() {
        let q = EventsQuery {
            since: Some(5),
            kind: Some("alarm, metric,bogus".into()),
            limit: None,
        };
        assert_eq!(q.kinds(), vec![EventKind::Alarm, EventKind::Metric]);
        assert!(EventsQuery::default().kinds().is_empty());
        json_round_trip(&q);
    }

    #[test]
    fn merge_patch_rfc7396() {
        let mut t = serde_json::json!({"a": "b", "c": {"d": "e", "f": "g"}});
        json_merge_patch(&mut t, &serde_json::json!({"a": "z", "c": {"f": null}}));
        assert_eq!(t, serde_json::json!({"a": "z", "c": {"d": "e"}}));
        let mut t = serde_json::json!([1]);
        json_merge_patch(&mut t, &serde_json::json!({"x": {"y": 1}}));
        assert_eq!(t, serde_json::json!({"x": {"y": 1}}));
        let mut t = serde_json::json!({"a": 1});
        json_merge_patch(&mut t, &serde_json::json!([2]));
        assert_eq!(t, serde_json::json!([2]));
    }

    #[test]
    fn patch_applies_to_config() {
        let base = DesiredConfig::default();
        let mut v = serde_json::to_value(&base).expect("v");
        json_merge_patch(&mut v, &serde_json::json!({"proxy": {"block_quic": false}}));
        let patched: DesiredConfig = serde_json::from_value(v.clone()).expect("cfg");
        assert!(!patched.proxy.block_quic);
        let d = diff_json(&serde_json::to_value(&base).expect("v"), &v);
        assert_eq!(d.len(), 1);
        assert_eq!(d[0].path, "proxy.block_quic");
        assert_eq!(d[0].before.as_deref(), Some("true"));
        assert_eq!(d[0].after.as_deref(), Some("false"));
        let added = diff_json(&serde_json::json!({}), &serde_json::json!({"x": 1}));
        assert_eq!(added[0].before, None);
        assert!(diff_json(&v, &v).is_empty());
    }

    #[test]
    fn plan_impact() {
        let step = |impact| PlanStep {
            name: "s".into(),
            description: "d".into(),
            impact,
            expected_interruption_ms: None,
            privileged: false,
        };
        let mut p = Plan {
            draft: RevisionId(2),
            base: Some(RevisionId(1)),
            diff: vec![],
            steps: vec![],
            plan_hash: "h".into(),
            requires_approval: true,
            host_access: None,
        };
        assert_eq!(p.max_impact(), ImpactKind::None);
        p.steps = vec![
            step(ImpactKind::Reload),
            step(ImpactKind::BriefInterruption),
        ];
        assert!(!p.is_disruptive());
        p.steps.push(step(ImpactKind::ForwardingInterruption));
        assert!(p.is_disruptive());
        json_round_trip(&p);
    }

    #[test]
    fn validation_report() {
        let warn = ValidationIssue {
            path: "a".into(),
            severity: IssueSeverity::Warning,
            message: "m".into(),
            req: "R".into(),
        };
        assert!(ValidationReport::from_issues(vec![warn.clone()]).valid);
        let err = ValidationIssue {
            severity: IssueSeverity::Error,
            ..warn
        };
        let r = ValidationReport::from_issues(vec![err]);
        assert!(!r.valid);
        json_round_trip(&r);
        let cfg = DesiredConfig::default();
        assert!(!ValidationReport::from_issues(cfg.validate()).valid);
    }

    #[test]
    fn failure_policy_request() {
        let mut r = SetFailurePolicyRequest {
            policy: FailurePolicy::FailOpen,
            acknowledged: vec![],
        };
        assert!(!r.is_complete());
        r.acknowledged = FailOpenDisclosure::ALL.to_vec();
        assert!(r.is_complete());
        assert!(
            SetFailurePolicyRequest {
                policy: FailurePolicy::FailClosed,
                acknowledged: vec![]
            }
            .is_complete()
        );
        json_round_trip(&r);
    }

    #[test]
    fn exception_request() {
        let mut r = CreateExceptionRequest {
            scope: ExceptionScope::Domain {
                name: "example.org".into(),
            },
            control: ControlKind::IdsRule,
            value: "2000001".into(),
            expires_at: None,
            reason: "false positive".into(),
        };
        r.validate().expect("ok");
        json_round_trip(&r);
        r.reason = " ".into();
        assert!(r.validate().is_err());
        r.reason = "x".into();
        r.value = String::new();
        assert!(r.validate().is_err());
    }

    #[test]
    fn prerequisites() {
        let r = PrerequisiteReport {
            items: vec![
                PrerequisiteItem {
                    package: "qemu-system-x86".into(),
                    installed: Some("1".into()),
                    candidate: None,
                    satisfied: true,
                },
                PrerequisiteItem {
                    package: "libvirt-daemon-system".into(),
                    installed: None,
                    candidate: Some("2".into()),
                    satisfied: false,
                },
            ],
            conditions: vec![],
            advisories: vec![],
            notes: vec![],
        };
        assert_eq!(r.missing(), vec!["libvirt-daemon-system"]);
        assert!(!r.satisfied());
        json_round_trip(&r);
    }

    #[test]
    fn advisories_and_notes_never_block() {
        let r = PrerequisiteReport {
            advisories: vec![HostAdvisory {
                id: "firewall.ufw".into(),
                level: HostAdvisoryLevel::Warning,
                req: "PRE-001".into(),
                subject: Some("ufw.service".into()),
                message: "ufw drops input".into(),
                remedy: Some("allow the bridge".into()),
                ack_required: true,
            }],
            notes: vec!["live ruleset not readable".into()],
            ..Default::default()
        };
        assert!(r.satisfied());
        assert!(r.missing().is_empty());
        json_round_trip(&r);
        let v = serde_json::to_value(&r).expect("json");
        assert_eq!(v["advisories"][0]["level"], "warning");
        // Reports written before the fields existed still parse.
        let old: PrerequisiteReport =
            serde_json::from_str(r#"{"items":[],"conditions":["x"]}"#).expect("old report");
        assert!(old.advisories.is_empty() && old.notes.is_empty() && !old.satisfied());
        let a: HostAdvisory = serde_json::from_str(
            r#"{"id":"a","level":"note","req":"PRE-001","subject":null,"message":"m","remedy":null}"#,
        )
        .expect("advisory without ack_required");
        assert!(!a.ack_required);
    }

    #[test]
    fn ca_status() {
        let g = |generation, state| CaGenerationView {
            generation,
            state,
            subject: "CN=vOPNsense".into(),
            serial_hex: "01".into(),
            fp_sha256: "ab".into(),
            not_before: UtcTimestamp(0),
            not_after: UtcTimestamp(1),
            clients: 0,
        };
        let s = CaStatus {
            zip_sha256: None,
            install_script_sha256: None,
            generations: vec![
                g(1, CaGenerationState::Retired),
                g(2, CaGenerationState::Active),
                g(3, CaGenerationState::Next),
            ],
            rotation: None,
            enroll_page: EnrollPageStatus {
                setup_ready: false,
                setup_issue: None,
                pac_urls: vec![],
                enabled: false,
                networks: vec![],
                port: 8089,
                urls: vec![],
                disable_at: None,
                downloads: 0,
            },
        };
        assert_eq!(s.active().map(|g| g.generation), Some(2));
        assert_eq!(s.active().map(|g| g.serial_hex.as_str()), Some("01"));
        json_round_trip(&s);
    }

    #[test]
    fn interface_status_carries_packet_counters() {
        let i = InterfaceStatus {
            name: "enp1s0".into(),
            role: "wan".into(),
            link: Some(true),
            speed_mbps: Some(1000),
            rx_bytes: Some(Bytes(10)),
            tx_bytes: Some(Bytes(20)),
            rx_packets: Some(3),
            tx_packets: Some(4),
            rx_rate: None,
            tx_rate: None,
            errors: Some(0),
            collected_at: UtcTimestamp(1),
        };
        let v = serde_json::to_value(&i).expect("v");
        assert_eq!(v["rx_packets"], 3);
        assert_eq!(v["tx_packets"], 4);
        json_round_trip(&InterfaceList {
            interfaces: vec![i],
            roles: None,
        });
    }

    #[test]
    fn write_only_secrets_survive_client_to_server() {
        // A Rust client (vopnsensectl, Tauri bridge) serializes the request;
        // the server deserializes it and must see the real value.
        let sent = CreateBackup {
            passphrase: Some(SecretInput::new("correct horse battery".into())),
            note: Some("n".into()),
        };
        let wire = serde_json::to_string(&sent).expect("s");
        let got: CreateBackup = serde_json::from_str(&wire).expect("d");
        assert_eq!(
            got.passphrase.as_ref().map(|s| s.expose().as_str()),
            Some("correct horse battery")
        );
        assert!(!format!("{sent:?}").contains("horse"), "never printed");
        let login = LoginRequest {
            ott: SecretInput::new("ab".repeat(32)),
        };
        let got: LoginRequest =
            serde_json::from_str(&serde_json::to_string(&login).expect("s")).expect("d");
        assert_eq!(got.ott.expose(), &"ab".repeat(32));
        let restore = RestoreBackup {
            passphrase: Some(SecretInput::new("pw".into())),
            confirmation: "RESTORE".into(),
        };
        json_round_trip(&restore);
        let r: RestoreBackup =
            serde_json::from_str(r#"{"passphrase":null,"confirmation":"RESTORE"}"#).expect("d");
        assert!(r.passphrase.is_none());
        let export = ProtectedExportRequest {
            format: None,
            passphrase: SecretInput::new("x".repeat(MIN_PASSPHRASE_LEN)),
        };
        json_round_trip(&export);
        assert!(passphrase_acceptable(&export.passphrase));
        assert!(!passphrase_acceptable(&SecretInput::new("short".into())));
    }

    #[test]
    fn draft_secrets_supply_pppoe_password() {
        use vop_domain::config::WanMode;
        let mut cfg = DesiredConfig::default();
        cfg.wan.mode4 = WanMode::Pppoe {
            user: "u".into(),
            secret: SecretRef::new("pppoe-wan"),
            service: None,
        };
        let mut secrets = BTreeMap::new();
        secrets.insert(
            SecretRef::new("pppoe-wan"),
            SecretInput::new("isp-password".to_owned()),
        );
        let draft = CreateDraft {
            base: None,
            config: Some(cfg),
            secrets,
        };
        let wire = serde_json::to_value(&draft).expect("s");
        assert_eq!(wire["secrets"]["pppoe-wan"], "isp-password");
        let got: CreateDraft = serde_json::from_value(wire).expect("d");
        assert_eq!(got, draft);
        assert!(validate_secret_inputs(&got.secrets).is_empty());
        // Without secrets the field is omitted and defaults to empty.
        let empty = serde_json::to_value(CreateDraft::default()).expect("s");
        assert!(empty.get("secrets").is_none());
        let p: PatchDraft = serde_json::from_str(r#"{"expected":2,"patch":{}}"#).expect("d");
        assert!(p.secrets.is_empty());
        let mut bad = BTreeMap::new();
        bad.insert(SecretRef::new("Bad Ref"), SecretInput::new("x".to_owned()));
        bad.insert(SecretRef::new("empty"), SecretInput::new(String::new()));
        bad.insert(
            SecretRef::new("long"),
            SecretInput::new("x".repeat(MAX_SECRET_VALUE_LEN + 1)),
        );
        let issues = validate_secret_inputs(&bad);
        assert_eq!(issues.len(), 3);
        assert!(
            issues
                .iter()
                .all(|i| i.req == "DAT-003" && i.path.starts_with("secrets."))
        );
    }

    #[test]
    fn attention_preferences_diagnostics_startup() {
        let now = UtcTimestamp(1_000);
        let req = SetAttentionPreferences {
            sound: SoundChoice::Bell,
            volume_pct: 50,
            repeat_interval_secs: 20,
            muted_until: Some(UtcTimestamp(99_999_999)),
        };
        json_round_trip(&req);
        let p = req.clone().into_prefs(1000, now);
        assert_eq!(p.uid, 1000);
        assert_eq!(
            p.muted_until,
            Some(now.plus_millis(vop_domain::attention::MAX_MUTE_MS))
        );
        assert!(p.validate().is_empty());
        let unmuted = SetAttentionPreferences {
            muted_until: None,
            ..req
        }
        .into_prefs(7, now);
        assert_eq!(unmuted.muted_until, None);
        assert!(find_endpoint(Get, paths::ATTENTION_PREFERENCES).is_some());
        let d: DiagnosticsRequest = serde_json::from_str("{}").expect("d");
        assert_eq!(d, DiagnosticsRequest::default());
        json_round_trip(&DiagnosticsResult {
            operation_id: OperationId::new(),
            file_name: "d.tar.zst".into(),
            size: Bytes(5),
            sha256: "0".repeat(64),
            download: "/x".into(),
        });
        json_round_trip(&StartupRequest { autostart: false });
    }

    #[test]
    fn query_defaults() {
        let q: SecurityEventQuery = serde_json::from_str("{}").expect("d");
        assert_eq!(q.sort, SortDir::Desc);
        let c: CacheInventoryQuery = serde_json::from_str(r#"{"state":"reusable"}"#).expect("d");
        assert_eq!(c.state, Some(CacheEntryState::Reusable));
        let e: ExportConfigQuery = serde_json::from_str("{}").expect("d");
        assert_eq!(e.format, None);
        json_round_trip(&ProxyTransactionQuery::default());
        json_round_trip(&q);
        json_round_trip(&c);
    }

    #[test]
    fn maintenance_query_extensions_default_to_off() {
        let r: RestoreBackupQuery = serde_json::from_str("{}").expect("d");
        assert!(!r.keep_ca);
        let r: RestoreBackupQuery = serde_json::from_str(r#"{"keep_ca":true}"#).expect("d");
        assert!(r.keep_ca);
        let a: ApplyUpdatesQuery = serde_json::from_str("{}").expect("d");
        assert_eq!(a, ApplyUpdatesQuery::default());
        json_round_trip(&ApplyUpdatesQuery {
            snapshot_only: true,
        });
        json_round_trip(&r);
        let e = find_endpoint(HttpMethod::Post, "/backups/b1/restore").expect("ep");
        assert_eq!(
            e.request,
            Payload::JsonWithQuery("RestoreBackup", "RestoreBackupQuery")
        );
        let e = find_endpoint(HttpMethod::Post, paths::UPDATES_APPLY).expect("ep");
        assert_eq!(
            e.request,
            Payload::JsonWithQuery("ApplyUpdates", "ApplyUpdatesQuery")
        );
    }

    #[test]
    fn updates_view_carries_the_report_and_virtualization_items() {
        let report = UpdatesReport {
            checked_at: Some(UtcTimestamp(5)),
            items: Vec::new(),
        };
        let v = UpdatesView::new(report.clone(), vec!["ubuntu:qemu-system-x86".into()]);
        assert_eq!(v.checked_at, report.checked_at);
        json_round_trip(&v);
        // An older report without the field still parses.
        let old: UpdatesView =
            serde_json::from_str(r#"{"checked_at":null,"items":[]}"#).expect("d");
        assert!(old.virtualization.is_empty());
        let e = find_endpoint(HttpMethod::Get, paths::UPDATES).expect("ep");
        assert_eq!(e.response, Payload::Json("UpdatesView"));
    }

    #[test]
    fn misc_round_trips() {
        json_round_trip(&OperationAccepted {
            operation_id: OperationId::new(),
        });
        json_round_trip(&Ack { ok: true });
        json_round_trip(&AckAllResult { acknowledged: 3 });
        json_round_trip(&ApprovalDecisionRequest::default());
        json_round_trip(&ApprovalDecisionResponse {
            decision: ApprovalDecision::Approved,
            operation_id: None,
        });
        json_round_trip(&SetupStatus {
            step: SetupStep::Configure,
            runtime_root: Some("/srv/vopnsense".into()),
            prerequisites_ok: true,
            draft: Some(RevisionId(1)),
            activation: None,
            setup_mode: true,
            os_supported: true,
        });
        // older controllers omit the setup-mode fields
        let old: SetupStatus = serde_json::from_str(
            r#"{"step":"configure","runtime_root":null,"prerequisites_ok":false,"draft":null,"activation":null}"#,
        )
        .expect("old status");
        assert!(!old.setup_mode && !old.os_supported);
        json_round_trip(&VmStatus {
            state: VmState::Running,
            vcpus: 4,
            memory: Bytes::from_gib(8),
            memory_actual: None,
            guest_agent: true,
            uptime_secs: Some(5),
            autostart: true,
        });
        json_round_trip(&ConfigView {
            revision: Some(RevisionId(3)),
            config: DesiredConfig::default(),
            applied_at: None,
        });
        json_round_trip(&CreateDraft::default());
        json_round_trip(&PatchDraft {
            expected: RevisionId(2),
            patch: serde_json::json!({"a": 1}),
            secrets: BTreeMap::new(),
        });
        json_round_trip(&ImportConfig {
            content: "x".into(),
            format: ConfigFormat::Toml,
        });
        json_round_trip(&FilteringStats {
            from: UtcTimestamp(0),
            to: UtcTimestamp(1),
            enrolled: TrafficCounters::default(),
            direct: TrafficCounters::default(),
            excluded: TrafficCounters::default(),
            alerts: 1,
            blocks: 2,
            failure_fallback: TrafficCounters {
                bytes: Bytes(10),
                packets: 1,
                flows: 1,
                requests: 0,
            },
            failure_fallback_blocks: 4,
            top_rules: vec![CountRow {
                key: "sid:1".into(),
                count: 3,
            }],
            top_categories: vec![],
            top_clients: vec![],
        });
        let old: FilteringStats = serde_json::from_value(serde_json::json!({
            "from": 0, "to": 1,
            "enrolled": TrafficCounters::default(), "direct": TrafficCounters::default(), "excluded": TrafficCounters::default(),
            "alerts": 0, "blocks": 0, "top_rules": [], "top_categories": [], "top_clients": []
        }))
        .expect("older body");
        assert_eq!(
            (old.failure_fallback, old.failure_fallback_blocks),
            (TrafficCounters::default(), 0)
        );
        let report = AvLimitsReport {
            proposal_memory: None,
            configured: vop_domain::config::AvLimits::proposal(Bytes::from_mib(64)),
            effective: None,
            verified_at: None,
            mismatches: vec![],
            budget: Bytes::from_mib(64),
            provenance: Some(AvLimitsProvenance::uniform(
                crate::guest::LimitProvenance::Configured,
            )),
            supported_formats: vec!["zip".into()],
        };
        json_round_trip(&report);
        let mut v = serde_json::to_value(&report).expect("v");
        let obj = v.as_object_mut().expect("o");
        obj.remove("provenance");
        obj.remove("supported_formats");
        let old: AvLimitsReport = serde_json::from_value(v).expect("older report");
        assert!(old.provenance.is_none() && old.supported_formats.is_empty());
        json_round_trip(&TelemetryExportRequest {
            dataset: ExportDataset::SecurityEvents,
            format: ExportFormat::Csv,
            from: None,
            to: None,
            metrics: None,
        });
        json_round_trip(&TelemetryExportRequest {
            dataset: ExportDataset::Metrics,
            format: ExportFormat::Jsonl,
            from: Some(UtcTimestamp(1)),
            to: Some(UtcTimestamp(2)),
            metrics: Some(vec![crate::metrics::HOST_CPU_TEMP.into()]),
        });
        // Requests without `metrics` (older clients) still parse.
        let old: TelemetryExportRequest =
            serde_json::from_str(r#"{"dataset":"metrics","format":"csv","from":null,"to":null}"#)
                .expect("older request");
        assert_eq!(old.metrics, None);
        json_round_trip(&IdsRuleReview {
            version: "v".into(),
            decisions: vec![IdsRuleDecision {
                sid: 1,
                action: IdsRuleAction::Drop,
            }],
        });
        json_round_trip(&MgmtProposal {
            proposal: Some(MgmtCfg::default()),
            rejected: vec!["10.255.253.0/30 overlaps".into()],
        });
    }
}
