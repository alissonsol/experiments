//! Requirements: APP-003, GUI-001, CFG-001
// COPYRIGHT (c) 2026 by Alisson Sol et al.
// GUID 42462dd8-ecb3-4e29-a783-00f163cea2d5
//!
//! OpenAPI 3.1 document of the administrative API (design 20.2), generated
//! with `utoipa` from the endpoint table ([`crate::api::ENDPOINTS`]) and the
//! `ToSchema` derives of the contract DTOs. The controller serves it at
//! `/api/v1/openapi.json` (authenticated); the document is committed as
//! `shared/contracts/src/openapi.json` (compiled in as
//! [`COMMITTED_OPENAPI_JSON`], so Bazel and Cargo see the same file) and a
//! contract test fails on drift.
//!
//! Domain entities from `vop-domain` (which has no `utoipa` dependency)
//! appear as opaque objects whose description names the generated
//! TypeScript binding that defines them precisely.

use crate::api::{self, API_PREFIX, ENDPOINTS, Endpoint, HttpMethod, Payload, SESSION_COOKIE};
use crate::errors;
use std::path::{Path, PathBuf};
use utoipa::ToSchema;
use utoipa::openapi::path::{
    OperationBuilder, ParameterBuilder, ParameterIn, ParameterStyle, PathItemBuilder,
};
use utoipa::openapi::request_body::RequestBodyBuilder;
use utoipa::openapi::schema::{ObjectBuilder, Schema, Type};
use utoipa::openapi::security::{ApiKey, ApiKeyValue, SecurityRequirement, SecurityScheme};
use utoipa::openapi::{
    ComponentsBuilder, ContentBuilder, InfoBuilder, OpenApi, OpenApiBuilder, PathsBuilder, Ref,
    RefOr, Required, ResponseBuilder, ResponsesBuilder,
};

/// Name of the session security scheme.
pub const SESSION_SCHEME: &str = "vop_session";

/// `vop-domain` types used directly as endpoint payloads. They are
/// described as opaque objects pointing at their TypeScript bindings.
pub const DOMAIN_PAYLOADS: [&str; 4] = [
    "StateSnapshot",
    "Operation",
    "UserAttentionPrefs",
    "CapacityReport",
];

type Schemas = Vec<(String, RefOr<Schema>)>;

fn push<T: ToSchema>(out: &mut Schemas) {
    out.push((T::name().into_owned(), T::schema()));
    T::schemas(out);
}

macro_rules! push_all {
    ($out:expr, $($ty:ty),+ $(,)?) => {
        $(push::<$ty>($out);)+
    };
}

/// Every component schema of the contract DTOs (and their dependencies).
fn contract_schemas() -> Schemas {
    use api::*;
    let mut out = Schemas::new();
    push_all!(
        &mut out,
        HttpMethod,
        OperationAccepted,
        Ack,
        ValueFreshness,
        LoginRequest,
        SessionInfo,
        EventsQuery,
        SequencedEvent,
        EventsPage,
        CapabilityList,
        AlarmList,
        OperationList,
        AttentionList,
        AckAllResult,
        ApprovalList,
        ApprovalDecisionRequest,
        ApprovalDecisionResponse,
        NicInfo,
        HostAdvisoryLevel,
        HostAdvisory,
        HostInventory,
        PrerequisiteItem,
        PrerequisiteReport,
        RevisionStatus,
        ConfigView,
        RevisionSummary,
        RevisionList,
        CreateDraft,
        PatchDraft,
        DraftView,
        ValidationReport,
        ImpactKind,
        PlanStep,
        ConfigDiff,
        Plan,
        ApproveDraft,
        ApplyDraft,
        ImportConfig,
        ConfigFormat,
        ExportConfigQuery,
        ProtectedExportRequest,
        SetupStep,
        SetupStatus,
        RuntimeRootRequest,
        ActivateRequest,
        VmState,
        VmStatus,
        VmActionRequest,
        ConsoleTail,
        ForeignVm,
        ForeignVmReport,
        InterfaceStatus,
        InterfaceList,
        MgmtProposal,
        DeactivateRestoreRequest,
        HostCapture,
        HostCaptureList,
        FailureStatus,
        SetFailurePolicyRequest,
        FailureEvent,
        FailureEventList,
        SortDir,
        SecurityEventQuery,
        SecurityEventPage,
        CountRow,
        TrafficCounters,
        FilteringStats,
        CoverageReport,
        IdsRuleAction,
        IdsRuleEntry,
        IdsInventory,
        IdsRuleDecision,
        IdsRuleReview,
        SetIdsMode,
        ExceptionList,
        CreateExceptionRequest,
        ExceptionRemoved,
        ClientView,
        ClientList,
        DhcpClient,
        DhcpClientList,
        DhcpClientKey,
        AuthorizeDhcpClients,
        AuthorizeClientRequest,
        VerifyCodeRequest,
        DeEnrollRequest,
        ProbeArmed,
        ProxyTransactionQuery,
        ProxyTransactionPage,
        ProxyMetrics,
        ExclusionsView,
        CaGenerationState,
        CaGenerationView,
        EnrollPageStatus,
        SetEnrollPage,
        CaStatus,
        MarkCompromised,
        CacheInventoryQuery,
        CacheInventoryResponse,
        PurgeCacheRequest,
        QuarantineView,
        AvLimitsQuery,
        AvLimitsReport,
        UpdateItem,
        UpdatesReport,
        UpdatesView,
        ApplyUpdatesQuery,
        ApplyUpdates,
        VersionsReport,
        ImageRetentionReport,
        AdvisoryList,
        BackupInfo,
        BackupList,
        CreateBackup,
        RestoreBackupQuery,
        RestoreBackup,
        ExportFormat,
        ExportDataset,
        TelemetryExportRequest,
        TelemetryExportStatus,
        SetAttentionPreferences,
        DiagnosticsRequest,
        DiagnosticsResult,
        StartupRequest,
        errors::ApiErrorCode,
        errors::DiffEntry,
        errors::ConflictBody,
        errors::ConfirmationRequired,
        errors::ErrorBody,
    );
    for name in DOMAIN_PAYLOADS {
        let schema = ObjectBuilder::new().schema_type(Type::Object).description(Some(format!(
            "vop-domain type `{name}`; defined by the generated TypeScript binding ui/shared/src/generated/{name}.ts"
        )));
        out.push((name.to_owned(), RefOr::T(Schema::Object(schema.build()))));
    }
    out
}

fn method(m: HttpMethod) -> utoipa::openapi::HttpMethod {
    use utoipa::openapi::HttpMethod as H;
    match m {
        HttpMethod::Get => H::Get,
        HttpMethod::Post => H::Post,
        HttpMethod::Put => H::Put,
        HttpMethod::Patch => H::Patch,
        HttpMethod::Delete => H::Delete,
    }
}

/// Stable operation id, e.g. `post_config_drafts_id_apply`.
pub fn operation_id(e: &Endpoint) -> String {
    let mut id = e.method.as_str().to_ascii_lowercase();
    for seg in e.path.split('/').filter(|s| !s.is_empty()) {
        id.push('_');
        id.extend(seg.chars().filter(|c| !matches!(c, '{' | '}')).map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        }));
    }
    id
}

fn json_content(schema: &str) -> utoipa::openapi::Content {
    ContentBuilder::new()
        .schema(Some(Ref::from_schema_name(schema)))
        .build()
}

/// The optional, exploded form-style query parameter described by schema
/// `name`.
fn query_parameter(name: &str) -> ParameterBuilder {
    ParameterBuilder::new()
        .name("query")
        .parameter_in(ParameterIn::Query)
        .required(Required::False)
        .style(Some(ParameterStyle::Form))
        .explode(Some(true))
        .schema(Some(Ref::from_schema_name(name)))
}

fn operation(e: &Endpoint) -> utoipa::openapi::path::Operation {
    let tag = e
        .path
        .split('/')
        .find(|s| !s.is_empty())
        .unwrap_or("api")
        .to_owned();
    let mut op = OperationBuilder::new()
        .operation_id(Some(operation_id(e)))
        .tag(tag);
    for seg in e.path.split('/') {
        if let Some(name) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            op = op.parameter(
                ParameterBuilder::new()
                    .name(name)
                    .parameter_in(ParameterIn::Path)
                    .required(Required::True)
                    .schema(Some(ObjectBuilder::new().schema_type(Type::String))),
            );
        }
    }
    match e.request {
        Payload::Json(name) => {
            op = op.request_body(Some(
                RequestBodyBuilder::new()
                    .required(Some(Required::True))
                    .content("application/json", json_content(name))
                    .build(),
            ));
        }
        Payload::Query(name) => {
            op = op.parameter(query_parameter(name));
        }
        Payload::JsonWithQuery(body, query) => {
            op = op
                .request_body(Some(
                    RequestBodyBuilder::new()
                        .required(Some(Required::True))
                        .content("application/json", json_content(body))
                        .build(),
                ))
                .parameter(query_parameter(query));
        }
        Payload::Binary(mime) => {
            op = op.request_body(Some(
                RequestBodyBuilder::new()
                    .required(Some(Required::True))
                    .content(mime, ContentBuilder::new().build())
                    .build(),
            ));
        }
        Payload::None | Payload::EventStream => {}
    }
    let (status, response) = match (e.response, e.long_running) {
        (Payload::None, true) => (
            "202",
            ResponseBuilder::new()
                .description("Accepted: long-running operation started")
                .content("application/json", json_content("OperationAccepted")),
        ),
        (Payload::None, false) => (
            "200",
            ResponseBuilder::new()
                .description("Done")
                .content("application/json", json_content("Ack")),
        ),
        (Payload::Json(name) | Payload::Query(name) | Payload::JsonWithQuery(name, _), _) => (
            "200",
            ResponseBuilder::new()
                .description("OK")
                .content("application/json", json_content(name)),
        ),
        (Payload::Binary(mime), _) => (
            "200",
            ResponseBuilder::new()
                .description("Download")
                .content(mime, ContentBuilder::new().build()),
        ),
        (Payload::EventStream, _) => (
            "200",
            ResponseBuilder::new()
                .description("Server-sent events; each `data:` line is a JSON DomainEvent")
                .content("text/event-stream", ContentBuilder::new().build()),
        ),
    };
    let responses = ResponsesBuilder::new()
        .response(status, response.build())
        .response(
            "default",
            ResponseBuilder::new()
                .description("Error")
                .content("application/json", json_content("ErrorBody"))
                .build(),
        )
        .build();
    op = op.responses(responses);
    if e.path == api::paths::SESSION_LOGIN {
        // The one-time token authenticates the login itself.
        op = op.securities(Some([SecurityRequirement::default()]));
    }
    op.build()
}

/// Builds the OpenAPI document for every endpoint in [`ENDPOINTS`].
pub fn openapi() -> OpenApi {
    let mut paths = PathsBuilder::new();
    let mut grouped: std::collections::BTreeMap<String, Vec<&Endpoint>> =
        std::collections::BTreeMap::new();
    for e in ENDPOINTS {
        grouped
            .entry(format!("{API_PREFIX}{}", e.path))
            .or_default()
            .push(e);
    }
    for (path, eps) in grouped {
        let mut item = PathItemBuilder::new();
        for e in eps {
            item = item.operation(method(e.method), operation(e));
        }
        paths = paths.path(path, item.build());
    }
    let components = ComponentsBuilder::new()
        .schemas_from_iter(contract_schemas())
        .security_scheme(
            SESSION_SCHEME,
            SecurityScheme::ApiKey(ApiKey::Cookie(ApiKeyValue::new(SESSION_COOKIE))),
        )
        .build();
    OpenApiBuilder::new()
        .info(
            InfoBuilder::new()
                .title("vOPNsense administrative API")
                .version(crate::CONTRACT_VERSION.to_string())
                .description(Some(
                    "Loopback HTTPS and Unix-socket API of vopnsensed (design 20). Mutations require the \
                     X-Vop-CSRF header; long-running operations answer 202 with an operation id.",
                )),
        )
        .paths(paths.build())
        .components(Some(components))
        .security(Some([SecurityRequirement::new(SESSION_SCHEME, Vec::<String>::new())]))
        .build()
}

/// The document as pretty JSON with a trailing newline (the committed
/// form).
pub fn openapi_json() -> Result<String, serde_json::Error> {
    openapi().to_pretty_json().map(|mut s| {
        s.push('\n');
        s
    })
}

/// The committed document, as compiled into the crate.
pub const COMMITTED_OPENAPI_JSON: &str = include_str!("openapi.json");

/// Location of the committed document in the source tree.
pub fn committed_document_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("src/openapi.json")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    fn collect_refs(v: &serde_json::Value, out: &mut BTreeSet<String>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, x) in m {
                    if k == "$ref"
                        && let Some(r) = x.as_str()
                    {
                        out.insert(r.to_owned());
                    }
                    collect_refs(x, out);
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|x| collect_refs(x, out)),
            _ => {}
        }
    }

    #[test]
    fn every_endpoint_is_documented_and_every_ref_resolves() {
        let doc: serde_json::Value =
            serde_json::from_str(&openapi_json().expect("json")).expect("parse");
        let schemas = doc["components"]["schemas"].as_object().expect("schemas");
        let mut ids = BTreeSet::new();
        for e in ENDPOINTS {
            let m = e.method.as_str().to_ascii_lowercase();
            let op = &doc["paths"][e.full_path()][&m];
            assert!(op.is_object(), "{m} {} missing", e.path);
            assert!(
                ids.insert(op["operationId"].as_str().expect("id").to_owned()),
                "duplicate operation id"
            );
            let ok = if e.long_running { "202" } else { "200" };
            assert!(op["responses"][ok].is_object(), "{m} {} lacks {ok}", e.path);
            assert!(op["responses"]["default"].is_object());
            for p in [e.request, e.response] {
                match p {
                    Payload::Json(n) | Payload::Query(n) => {
                        assert!(schemas.contains_key(n), "{n} is not a component");
                    }
                    Payload::JsonWithQuery(b, q) => {
                        assert!(schemas.contains_key(b), "{b} is not a component");
                        assert!(schemas.contains_key(q), "{q} is not a component");
                    }
                    Payload::None | Payload::Binary(_) | Payload::EventStream => {}
                }
            }
            let path_params = e.path.matches('{').count();
            let declared = op["parameters"]
                .as_array()
                .map_or(0, |a| a.iter().filter(|p| p["in"] == "path").count());
            assert_eq!(declared, path_params, "{}", e.path);
        }
        let mut refs = BTreeSet::new();
        collect_refs(&doc, &mut refs);
        for r in refs {
            let name = r.strip_prefix("#/components/schemas/").expect("schema ref");
            assert!(schemas.contains_key(name), "dangling {r}");
        }
        assert_eq!(
            doc["paths"]["/api/v1/session/login"]["post"]["security"],
            serde_json::json!([{}])
        );
        assert!(doc["components"]["securitySchemes"][SESSION_SCHEME].is_object());
        assert_eq!(
            doc["paths"]["/api/v1/events/stream"]["get"]["responses"]["200"]["content"]["text/event-stream"],
            serde_json::json!({})
        );
        assert!(doc["paths"]["/api/v1/ca/package"]["get"]["responses"]["200"]["content"]["application/zip"].is_object());
        let q = &doc["paths"]["/api/v1/cache/inventory"]["get"]["parameters"][0];
        assert_eq!(q["in"], "query");
        assert_eq!(q["style"], "form");
        assert_eq!(
            q["schema"]["$ref"],
            "#/components/schemas/CacheInventoryQuery"
        );
        let restore = &doc["paths"]["/api/v1/backups/{id}/restore"]["post"];
        assert_eq!(
            restore["requestBody"]["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/RestoreBackup"
        );
        let q = restore["parameters"]
            .as_array()
            .expect("parameters")
            .iter()
            .find(|p| p["in"] == "query")
            .expect("query parameter");
        assert_eq!(
            q["schema"]["$ref"],
            "#/components/schemas/RestoreBackupQuery"
        );
        assert_eq!(
            doc["paths"]["/api/v1/updates"]["get"]["responses"]["200"]["content"]["application/json"]
                ["schema"]["$ref"],
            "#/components/schemas/UpdatesView"
        );
        let accepted =
            &doc["paths"]["/api/v1/config/drafts/{id}/apply"]["post"]["responses"]["202"];
        assert_eq!(
            accepted["content"]["application/json"]["schema"]["$ref"],
            "#/components/schemas/OperationAccepted"
        );
        assert_eq!(
            doc["paths"]["/api/v1/session/logout"]["post"]["responses"]["200"]["content"]["application/json"]
                ["schema"]["$ref"],
            "#/components/schemas/Ack"
        );
        for name in DOMAIN_PAYLOADS {
            assert!(
                schemas[name]["description"]
                    .as_str()
                    .expect("d")
                    .contains(&format!("{name}.ts"))
            );
        }
    }

    #[test]
    fn operation_ids_are_stable() {
        let e = crate::api::find_endpoint(HttpMethod::Post, "/config/drafts/7/apply").expect("ep");
        assert_eq!(operation_id(e), "post_config_drafts_id_apply");
        let e = crate::api::find_endpoint(HttpMethod::Post, "/vm/force-stop").expect("ep");
        assert_eq!(operation_id(e), "post_vm_force_stop");
    }

    /// Contract drift test (design 20.2). Regenerate the committed file
    /// with `VOP_UPDATE_OPENAPI=1 cargo test -p vop-contracts openapi`.
    #[test]
    fn committed_openapi_document_matches() {
        let generated = openapi_json().expect("json");
        let path = committed_document_path();
        if std::env::var_os("VOP_UPDATE_OPENAPI").is_some() {
            std::fs::write(&path, &generated).expect("write openapi.json");
            return; // the compiled-in copy is refreshed on the next build
        }
        assert!(
            COMMITTED_OPENAPI_JSON == generated,
            "{} is out of date; regenerate with VOP_UPDATE_OPENAPI=1 cargo test -p vop-contracts openapi",
            path.display()
        );
        // docs/api/openapi.json (design 20.2) must match too once present.
        let docs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/api/openapi.json");
        if let Ok(text) = std::fs::read_to_string(&docs) {
            assert!(text == generated, "{} is out of date", docs.display());
        }
    }
}
