use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct ProxyConfig {
    #[serde(default = "default_version")]
    pub version: String,
    #[serde(default)]
    pub server: ServerConfig,
    #[serde(default)]
    pub upstream: UpstreamConfig,
    pub sentinel: SentinelConfig,
    #[serde(default)]
    pub jwt_verifiers: HashMap<String, JwtVerifierConfig>,
    #[serde(default)]
    pub defaults: DefaultsConfig,
    #[serde(default)]
    pub routes: Vec<RouteConfig>,
    #[serde(default)]
    pub telemetry: TelemetryConfig,
}

fn default_version() -> String {
    "1".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct ServerConfig {
    #[serde(default = "default_listen_addr")]
    pub listen_addr: String,
    #[serde(default = "default_admin_listen_addr")]
    pub admin_listen_addr: String,
    #[serde(default = "default_max_body_bytes")]
    pub max_body_bytes: usize,
    #[serde(default = "default_request_timeout_ms")]
    pub request_timeout_ms: u64,
    /// Only trust X-Forwarded-For for client_ip when running behind a trusted Ingress/LB.
    #[serde(default)]
    pub trust_forwarded_headers: bool,
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen_addr: default_listen_addr(),
            admin_listen_addr: default_admin_listen_addr(),
            max_body_bytes: default_max_body_bytes(),
            request_timeout_ms: default_request_timeout_ms(),
            trust_forwarded_headers: false,
        }
    }
}

fn default_listen_addr() -> String {
    "0.0.0.0:8000".to_string()
}
fn default_admin_listen_addr() -> String {
    "127.0.0.1:9090".to_string()
}
fn default_max_body_bytes() -> usize {
    1_048_576 // 1 MiB
}
fn default_request_timeout_ms() -> u64 {
    30_000
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct UpstreamConfig {
    /// Full upstream URL (e.g. "http://my-api:8080" for Docker Compose).
    /// Optional in Kubernetes sidecar Pods; if omitted, defaults to `http://127.0.0.1:<port>`.
    #[serde(default)]
    pub url: Option<String>,
    /// Shorthand local loopback port for Kubernetes sidecar Pods (default: 8080).
    #[serde(default)]
    pub port: Option<u16>,
    #[serde(default = "default_connect_timeout_ms")]
    pub connect_timeout_ms: u64,
    #[serde(default = "default_strip_headers")]
    pub strip_client_headers: Vec<String>,
    #[serde(default)]
    pub inject_headers: InjectHeadersConfig,
}

impl Default for UpstreamConfig {
    fn default() -> Self {
        Self {
            url: None,
            port: None,
            connect_timeout_ms: default_connect_timeout_ms(),
            strip_client_headers: default_strip_headers(),
            inject_headers: InjectHeadersConfig::default(),
        }
    }
}

impl UpstreamConfig {
    /// Resolve the effective upstream base URL:
    /// 1. explicit `upstream.url`
    /// 2. explicit `upstream.port` -> `http://127.0.0.1:<port>`
    /// 3. `UPSTREAM_URL` env var
    /// 4. `UPSTREAM_PORT` env var -> `http://127.0.0.1:<port>`
    /// 5. default `http://127.0.0.1:8080`
    pub fn resolved_url(&self) -> String {
        if let Some(u) = self.url.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
            return u.to_string();
        }
        if let Some(p) = self.port {
            return format!("http://127.0.0.1:{p}");
        }
        if let Ok(u) = std::env::var("UPSTREAM_URL") {
            let trimmed = u.trim();
            if !trimmed.is_empty() {
                return trimmed.to_string();
            }
        }
        if let Ok(p) = std::env::var("UPSTREAM_PORT") {
            if let Ok(port_num) = p.trim().parse::<u16>() {
                return format!("http://127.0.0.1:{port_num}");
            }
        }
        "http://127.0.0.1:8080".to_string()
    }
}

fn default_connect_timeout_ms() -> u64 {
    2_000
}
fn default_strip_headers() -> Vec<String> {
    vec!["X-Sentinel-*".to_string()]
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
pub struct InjectHeadersConfig {
    pub decision: Option<String>,
    pub policy_version: Option<String>,
    pub principal_id: Option<String>,
    pub tenant_id: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema, Default)]
#[serde(rename_all = "lowercase")]
pub enum PdpTransport {
    #[default]
    Grpc,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema, Default)]
#[serde(rename_all = "lowercase")]
pub enum OnPdpError {
    #[default]
    Deny,
    Allow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema, Default)]
#[serde(rename_all = "lowercase")]
pub enum EnforcementMode {
    #[default]
    Enforce,
    Shadow,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema, Default)]
#[serde(rename_all = "lowercase")]
pub enum SentinelMode {
    #[default]
    Remote,
    Embedded,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct EmbeddedCedarConfig {
    /// Sentinel Control Plane base URL for syncing active Cedar policies, entities, and role grants.
    /// Defaults to `sentinel.endpoint` if omitted.
    #[serde(default)]
    pub control_plane_url: Option<String>,
    /// Policy profile ID to sync (default: "default").
    #[serde(default = "default_policy_id")]
    pub policy_id: String,
    /// Background sync interval in seconds (default: 15).
    #[serde(default = "default_sync_interval_seconds")]
    pub sync_interval_seconds: u64,
    /// Optional local Cedar policy text (for offline/unit testing without a control plane).
    #[serde(default)]
    pub static_policies: Option<String>,
    /// Optional Cedar namespace when using static_policies (default: "").
    #[serde(default)]
    pub static_namespace: Option<String>,
    /// Optional static entities JSON array when using static_policies.
    #[serde(default)]
    pub static_entities_json: Option<String>,
}

impl Default for EmbeddedCedarConfig {
    fn default() -> Self {
        Self {
            control_plane_url: None,
            policy_id: default_policy_id(),
            sync_interval_seconds: default_sync_interval_seconds(),
            static_policies: None,
            static_namespace: None,
            static_entities_json: None,
        }
    }
}

fn default_policy_id() -> String {
    "default".to_string()
}
fn default_sync_interval_seconds() -> u64 {
    15
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct SentinelConfig {
    #[serde(default)]
    pub mode: SentinelMode,
    #[serde(default)]
    pub transport: PdpTransport,
    pub endpoint: String,
    #[serde(default)]
    pub app_id: Option<String>,
    #[serde(default)]
    pub api_key: Option<String>,
    #[serde(default = "default_pdp_timeout_ms")]
    pub timeout_ms: u64,
    #[serde(default)]
    pub on_pdp_error: OnPdpError,
    #[serde(default)]
    pub enforcement_mode: EnforcementMode,
    #[serde(default)]
    pub cache: CacheConfig,
    #[serde(default)]
    pub embedded: EmbeddedCedarConfig,
}

fn default_pdp_timeout_ms() -> u64 {
    500
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct CacheConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_cache_ttl")]
    pub ttl_seconds: u64,
    #[serde(default = "default_cache_max_entries")]
    pub max_entries: u64,
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            ttl_seconds: default_cache_ttl(),
            max_entries: default_cache_max_entries(),
        }
    }
}

fn default_cache_ttl() -> u64 {
    5
}
fn default_cache_max_entries() -> u64 {
    10_000
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct JwtVerifierConfig {
    pub issuer: Option<String>,
    pub audience: Option<String>,
    pub jwks_uri: Option<String>,
    #[serde(default = "default_true")]
    pub verify_signature: bool,
    /// Allow plain http:// jwks_uri (ONLY for local development; production requires https://).
    #[serde(default)]
    pub allow_insecure_http: bool,
    #[serde(default = "default_jwks_refresh_seconds")]
    pub jwks_refresh_seconds: u64,
    #[serde(default)]
    pub source: JwtTokenSource,
}

fn default_true() -> bool {
    true
}
fn default_jwks_refresh_seconds() -> u64 {
    300
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct JwtTokenSource {
    #[serde(default = "default_auth_header")]
    pub header: Option<String>,
    #[serde(default)]
    pub cookie: Option<String>,
    #[serde(default = "default_bearer_prefix")]
    pub strip_prefix: Option<String>,
}

impl Default for JwtTokenSource {
    fn default() -> Self {
        Self {
            header: default_auth_header(),
            cookie: None,
            strip_prefix: default_bearer_prefix(),
        }
    }
}

fn default_auth_header() -> Option<String> {
    Some("Authorization".to_string())
}
fn default_bearer_prefix() -> Option<String> {
    Some("Bearer ".to_string())
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
pub struct DefaultsConfig {
    pub app_id: Option<ExtractorSpec>,
    pub tenant_id: Option<ExtractorSpec>,
    pub principal: Option<PrincipalSpec>,
    #[serde(default)]
    pub context: HashMap<String, ExtractorSpec>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
pub struct PrincipalSpec {
    #[serde(rename = "type")]
    pub entity_type: Option<ExtractorSpec>,
    pub id: Option<ExtractorSpec>,
    pub roles: Option<ExtractorSpec>,
    #[serde(default)]
    pub attributes: HashMap<String, ExtractorSpec>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
pub struct ResourceSpec {
    #[serde(rename = "type")]
    pub entity_type: Option<ExtractorSpec>,
    pub id: Option<ExtractorSpec>,
    #[serde(default)]
    pub parents: Vec<ParentEntitySpec>,
    #[serde(default)]
    pub attributes: HashMap<String, ExtractorSpec>,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct ParentEntitySpec {
    #[serde(rename = "type")]
    pub entity_type: ExtractorSpec,
    pub id: ExtractorSpec,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema, Default)]
#[serde(rename_all = "lowercase")]
pub enum RouteAuthzMode {
    #[default]
    Enforce,
    Shadow,
    Bypass,
    Deny,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema, Default)]
#[serde(rename_all = "lowercase")]
pub enum BatchRequire {
    #[default]
    All,
    Any,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct BatchSpec {
    pub items_from: ExtractorSpec,
    #[serde(default)]
    pub require: BatchRequire,
    pub action: ExtractorSpec,
    pub resource_type: ExtractorSpec,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct GraphqlRouteSpec {
    /// Action template per GraphQL root field. Supports `${operation_type}`, `${root_field}`, `${operation_name}`.
    /// Default: `"${operation_type}:${root_field}"` (e.g. `"mutation:approveInvoice"`).
    #[serde(default = "default_graphql_action_template")]
    pub action_template: String,
    /// Cedar resource type for each GraphQL root selection (default: literal `"GraphQLOperation"`).
    #[serde(default = "default_graphql_resource_type")]
    pub resource_type: ExtractorSpec,
    /// Optional GraphQL variable name to extract as the Cedar resource ID (e.g. `"id"`).
    #[serde(default)]
    pub resource_id_variable: Option<String>,
    /// Fallback resource ID template when `resource_id_variable` is omitted or absent.
    /// Supports `${root_field}`, `${operation_type}`, `${operation_name}`. Default: `"${root_field}"`.
    #[serde(default = "default_graphql_resource_id_fallback")]
    pub resource_id_fallback: String,
    /// Block `__schema` and `__type` introspection queries (default: `true`).
    #[serde(default = "default_true")]
    pub block_introspection: bool,
    /// Maximum allowed GraphQL selection depth (`0` = unlimited, default: `15`).
    #[serde(default = "default_graphql_max_depth")]
    pub max_depth: usize,
    /// Whether all root fields in a single GraphQL request must be allowed (default: `all`).
    #[serde(default)]
    pub require: BatchRequire,
}

fn default_graphql_action_template() -> String {
    "${operation_type}:${root_field}".to_string()
}

fn default_graphql_resource_type() -> ExtractorSpec {
    ExtractorSpec::Single(ExtractorSource::Literal {
        literal: "GraphQLOperation".to_string(),
    })
}

fn default_graphql_resource_id_fallback() -> String {
    "${root_field}".to_string()
}

fn default_graphql_max_depth() -> usize {
    15
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct RouteConfig {
    pub name: String,
    #[serde(default)]
    pub methods: Vec<String>,
    pub path: Option<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub authz: RouteAuthzMode,
    pub app_id: Option<ExtractorSpec>,
    pub tenant_id: Option<ExtractorSpec>,
    pub principal: Option<PrincipalSpec>,
    pub action: Option<ExtractorSpec>,
    pub resource: Option<ResourceSpec>,
    pub batch: Option<BatchSpec>,
    #[serde(default)]
    pub graphql: Option<GraphqlRouteSpec>,
    #[serde(default)]
    pub context: HashMap<String, ExtractorSpec>,
}

impl RouteConfig {
    pub fn all_paths(&self) -> Vec<String> {
        let mut out = Vec::new();
        if let Some(p) = &self.path {
            out.push(p.clone());
        }
        out.extend(self.paths.iter().cloned());
        out
    }
}

/// An extractor specification can be written as a shorthand single source
/// (e.g. `{ path_param: "asset_id" }`) OR as a full spec with fallback `sources`,
/// `transforms`, `required`, and `on_missing_status`.
#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum ExtractorSpec {
    Full(FullExtractorSpec),
    Single(ExtractorSource),
}

impl ExtractorSpec {
    pub fn sources(&self) -> &[ExtractorSource] {
        match self {
            ExtractorSpec::Full(f) => &f.sources,
            ExtractorSpec::Single(s) => std::slice::from_ref(s),
        }
    }

    pub fn transforms(&self) -> &[Transform] {
        match self {
            ExtractorSpec::Full(f) => &f.transforms,
            ExtractorSpec::Single(_) => &[],
        }
    }

    pub fn is_required(&self, default_required: bool) -> bool {
        match self {
            ExtractorSpec::Full(f) => f.required.unwrap_or(default_required),
            ExtractorSpec::Single(_) => default_required,
        }
    }

    pub fn on_missing_status(&self) -> Option<u16> {
        match self {
            ExtractorSpec::Full(f) => f.on_missing_status,
            ExtractorSpec::Single(_) => None,
        }
    }

    pub fn requires_body(&self) -> bool {
        self.sources().iter().any(|s| s.requires_body())
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct FullExtractorSpec {
    pub sources: Vec<ExtractorSource>,
    #[serde(default)]
    pub transforms: Vec<Transform>,
    pub required: Option<bool>,
    pub on_missing_status: Option<u16>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum RequestMetaField {
    ClientIp,
    Method,
    Path,
    Host,
    UserAgent,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum ExtractorSource {
    Literal {
        literal: String,
    },
    Env {
        env: String,
    },
    PathParam {
        path_param: String,
    },
    Query {
        query: String,
    },
    Header {
        header: String,
    },
    Cookie {
        cookie: String,
    },
    JwtClaim {
        jwt_claim: String,
        verifier: String,
    },
    BodyJson {
        body_json: String,
    },
    BodyForm {
        body_form: String,
    },
    MethodMap {
        method_map: HashMap<String, String>,
    },
    RequestMeta {
        request_meta: RequestMetaField,
    },
    Template {
        template: String,
        vars: HashMap<String, ExtractorSpec>,
    },
}

impl ExtractorSource {
    pub fn requires_body(&self) -> bool {
        match self {
            ExtractorSource::BodyJson { .. } | ExtractorSource::BodyForm { .. } => true,
            ExtractorSource::Template { vars, .. } => vars.values().any(|v| v.requires_body()),
            _ => false,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
#[serde(untagged)]
pub enum Transform {
    Simple(SimpleTransform),
    StripPrefix { strip_prefix: String },
    StripSuffix { strip_suffix: String },
    RegexExtract { regex_extract: RegexExtractConfig },
    Split { split: String },
    Default { default: String },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum SimpleTransform {
    Trim,
    Lowercase,
    Uppercase,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct RegexExtractConfig {
    pub pattern: String,
    #[serde(default = "default_regex_group")]
    pub group: usize,
}

fn default_regex_group() -> usize {
    1
}

#[derive(Debug, Clone, Default, Deserialize, Serialize, JsonSchema)]
pub struct TelemetryConfig {
    #[serde(default)]
    pub otel: OtelConfig,
    #[serde(default)]
    pub prometheus: PrometheusConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct OtelConfig {
    #[serde(default)]
    pub enabled: bool,
    #[serde(default = "default_otel_service_name")]
    pub service_name: String,
    pub otlp_endpoint: Option<String>,
}

impl Default for OtelConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            service_name: default_otel_service_name(),
            otlp_endpoint: None,
        }
    }
}

fn default_otel_service_name() -> String {
    "sentinel-proxy".to_string()
}

#[derive(Debug, Clone, Deserialize, Serialize, JsonSchema)]
pub struct PrometheusConfig {
    #[serde(default = "default_true")]
    pub enabled: bool,
}

impl Default for PrometheusConfig {
    fn default() -> Self {
        Self { enabled: true }
    }
}
