use reqwest::header::{HeaderMap, HeaderName, HeaderValue, AUTHORIZATION, CONTENT_TYPE};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};
use thiserror::Error;
use tonic::metadata::{MetadataKey, MetadataValue};
use tonic::transport::Channel;
use tonic::Request;
use tracing::{error, info, info_span, trace, warn};

pub mod delegation;
pub use delegation::{DelegationChain, DelegationError, DELEGATION_HEADER};

#[allow(clippy::all, dead_code)]
pub mod pb {
    tonic::include_proto!("platform.authz.v1");
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Http,
    Grpc,
}

#[derive(Debug, Clone)]
pub struct SentinelRequestContext<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub body: Option<&'a str>,
    pub transport: Transport,
}

pub type AuthHeadersProvider =
    Arc<dyn Fn(&SentinelRequestContext<'_>) -> HashMap<String, String> + Send + Sync>;

#[derive(Clone)]
pub struct SentinelClientOptions {
    pub endpoint: String,
    pub grpc_endpoint: Option<String>,
    pub transport: Transport,
    pub default_app_id: Option<String>,
    pub api_key: Option<String>,
    pub auth_headers_provider: Option<AuthHeadersProvider>,
    pub bearer_token: Option<String>,
    pub platform_admin_key: Option<String>,
    pub oauth_client_id: Option<String>,
    pub timeout: Duration,
    /// Opt-in OpenTelemetry span emission via `tracing` (`sentinel.sdk.*` spans exported when
    /// the wrapper application installs `tracing-opentelemetry`). Default: `false`.
    pub enable_opentelemetry: bool,
    /// Threshold above which completed Sentinel requests emit a `WARN` log (default: 250ms).
    pub slow_request_threshold: Duration,
}

impl Default for SentinelClientOptions {
    fn default() -> Self {
        Self {
            endpoint: "http://localhost:8080".to_string(),
            grpc_endpoint: None,
            transport: Transport::Http,
            default_app_id: None,
            api_key: None,
            auth_headers_provider: None,
            bearer_token: None,
            platform_admin_key: None,
            oauth_client_id: None,
            timeout: Duration::from_secs(5),
            enable_opentelemetry: false,
            slow_request_threshold: Duration::from_millis(250),
        }
    }
}

#[derive(Debug, Error)]
pub enum SentinelError {
    #[error("validation error (422): {0}")]
    Validation(String),
    #[error("unauthorized (401): {0}")]
    Unauthorized(String),
    #[error("forbidden (403): {0}")]
    Forbidden(String),
    #[error("not found (404): {0}")]
    NotFound(String),
    #[error("transport error: {0}")]
    Transport(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EntityRef {
    #[serde(rename = "type")]
    pub entity_type: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PrincipalInput {
    #[serde(rename = "type")]
    pub entity_type: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub roles: Option<Vec<String>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceInput {
    #[serde(rename = "type")]
    pub entity_type: String,
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parents: Option<Vec<EntityRef>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub attributes: Option<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanRequest {
    pub principal: PrincipalInput,
    pub action: String,
    pub resource: ResourceInput,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub context: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct CanResponse {
    pub allowed: bool,
    pub decision: String,
    pub policy_version: i64,
    #[serde(default)]
    pub determining_policies: Vec<String>,
    #[serde(default)]
    pub errors: Vec<String>,
    #[serde(default)]
    pub evaluation_duration_ms: f64,
    #[serde(default)]
    pub policy_id: Option<String>,
}

#[derive(Clone)]
pub struct SentinelClient {
    options: SentinelClientOptions,
    http: reqwest::Client,
}

impl SentinelClient {
    pub fn new(options: SentinelClientOptions) -> Result<Self, SentinelError> {
        let http = reqwest::Client::builder()
            .timeout(options.timeout)
            .build()
            .map_err(|e| SentinelError::Transport(e.to_string()))?;
        info!(
            transport = ?options.transport,
            endpoint = %options.grpc_endpoint.as_deref().unwrap_or(&options.endpoint),
            default_app_id = %options.default_app_id.as_deref().unwrap_or("(none)"),
            timeout_ms = options.timeout.as_millis() as u64,
            otel_enabled = options.enable_opentelemetry,
            "Sentinel SDK initialized"
        );
        Ok(Self { options, http })
    }

    pub fn authz(&self) -> AuthzClient<'_> { AuthzClient { client: self } }
    pub fn policies(&self) -> PoliciesClient<'_> { PoliciesClient { client: self } }
    pub fn tenants(&self) -> TenantsClient<'_> { TenantsClient { client: self } }
    pub fn entities(&self) -> EntitiesClient<'_> { EntitiesClient { client: self } }
    pub fn roles(&self) -> RolesClient<'_> { RolesClient { client: self } }
    pub fn audit(&self) -> AuditClient<'_> { AuditClient { client: self } }
    pub fn api_keys(&self) -> ApiKeysClient<'_> { ApiKeysClient { client: self } }
    pub fn admin(&self) -> AdminClient<'_> { AdminClient { client: self } }
    pub fn playground(&self) -> PlaygroundClient<'_> { PlaygroundClient { client: self } }

    fn resolve_app<'a>(&'a self, app_id: Option<&'a str>) -> Result<&'a str, SentinelError> {
        app_id
            .or(self.options.default_app_id.as_deref())
            .ok_or_else(|| SentinelError::Validation("app_id or default_app_id is required".into()))
    }

    fn http_headers(&self, method: &str, path: &str, body: Option<&str>) -> Result<HeaderMap, SentinelError> {
        let mut h = HeaderMap::new();
        h.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        if let Some(ref key) = self.options.api_key {
            h.insert("X-Api-Key", HeaderValue::from_str(key).map_err(|e| SentinelError::Validation(e.to_string()))?);
        }
        if let Some(ref token) = self.options.bearer_token {
            h.insert(AUTHORIZATION, HeaderValue::from_str(&format!("Bearer {token}")).map_err(|e| SentinelError::Validation(e.to_string()))?);
        }
        if let Some(ref admin) = self.options.platform_admin_key {
            h.insert("X-Platform-Admin-Key", HeaderValue::from_str(admin).map_err(|e| SentinelError::Validation(e.to_string()))?);
        }
        if let Some(ref cid) = self.options.oauth_client_id {
            h.insert("X-OAuth-Client-Id", HeaderValue::from_str(cid).map_err(|e| SentinelError::Validation(e.to_string()))?);
        }
        if let Some(ref provider) = self.options.auth_headers_provider {
            let ctx = SentinelRequestContext { method, path, body, transport: Transport::Http };
            for (k, v) in provider(&ctx) {
                let name = HeaderName::from_bytes(k.as_bytes()).map_err(|e| SentinelError::Validation(e.to_string()))?;
                let val = HeaderValue::from_str(&v).map_err(|e| SentinelError::Validation(e.to_string()))?;
                h.insert(name, val);
            }
        }
        Ok(h)
    }

    async fn http_json<T: for<'de> Deserialize<'de>>(
        &self,
        method: reqwest::Method,
        path: &str,
        body: Option<&Value>,
    ) -> Result<T, SentinelError> {
        let _span = if self.options.enable_opentelemetry {
            Some(info_span!(
                "sentinel.sdk.http",
                sentinel.transport = "http",
                sentinel.operation = %method,
                sentinel.target = %path,
            ))
        } else {
            None
        };
        let _entered = _span.as_ref().map(|s| s.enter());
        let start = Instant::now();
        trace!(transport = "http", method = %method, path = %path, "Sentinel SDK -> outgoing HTTP request");

        let url = format!("{}{}", self.options.endpoint.trim_end_matches('/'), path);
        let serialized = body.map(|b| b.to_string());
        let mut req = self.http.request(method.clone(), url).headers(self.http_headers(method.as_str(), path, serialized.as_deref())?);
        if let Some(b) = serialized {
            req = req.body(b);
        }
        let resp = match req.send().await {
            Ok(r) => r,
            Err(e) => {
                error!(transport = "http", method = %method, path = %path, duration_ms = start.elapsed().as_secs_f64() * 1000.0, error = %e, "Sentinel SDK HTTP transport failure");
                return Err(SentinelError::Transport(e.to_string()));
            }
        };
        let status = resp.status();
        let text = resp.text().await.map_err(|e| SentinelError::Transport(e.to_string()))?;
        let duration_ms = start.elapsed().as_secs_f64() * 1000.0;
        if !status.is_success() {
            let code = status.as_u16();
            if (400..500).contains(&code) {
                warn!(transport = "http", method = %method, path = %path, status_code = code, duration_ms, detail = %text, "Sentinel SDK HTTP request rejected");
            } else {
                error!(transport = "http", method = %method, path = %path, status_code = code, duration_ms, detail = %text, "Sentinel SDK HTTP server error");
            }
            return Err(match code {
                401 => SentinelError::Unauthorized(text),
                403 => SentinelError::Forbidden(text),
                404 => SentinelError::NotFound(text),
                400 | 422 => SentinelError::Validation(text),
                c => SentinelError::Transport(format!("HTTP {c}: {text}")),
            });
        }
        if start.elapsed() >= self.options.slow_request_threshold {
            warn!(transport = "http", method = %method, path = %path, duration_ms, threshold_ms = self.options.slow_request_threshold.as_millis() as u64, "Sentinel SDK slow HTTP request");
        } else {
            trace!(transport = "http", method = %method, path = %path, status = "OK", duration_ms, "Sentinel SDK <- HTTP response");
        }
        serde_json::from_str(&text).map_err(|e| {
            error!(transport = "http", method = %method, path = %path, error = %e, "Sentinel SDK JSON deserialization failure");
            SentinelError::Transport(e.to_string())
        })
    }

    async fn grpc_channel(&self) -> Result<Channel, SentinelError> {
        let ep = self.options.grpc_endpoint.as_deref().unwrap_or(&self.options.endpoint);
        Channel::from_shared(ep.to_string())
            .map_err(|e| SentinelError::Transport(e.to_string()))?
            .timeout(self.options.timeout)
            .connect()
            .await
            .map_err(|e| SentinelError::Transport(e.to_string()))
    }

    fn grpc_req<T>(&self, msg: T) -> Result<Request<T>, SentinelError> {
        let mut req = Request::new(msg);
        if let Some(ref key) = self.options.api_key {
            req.metadata_mut().insert("x-api-key", MetadataValue::try_from(key.as_str()).map_err(|e| SentinelError::Validation(e.to_string()))?);
        }
        if let Some(ref token) = self.options.bearer_token {
            req.metadata_mut().insert("authorization", MetadataValue::try_from(format!("Bearer {token}")).map_err(|e| SentinelError::Validation(e.to_string()))?);
        }
        if let Some(ref admin) = self.options.platform_admin_key {
            req.metadata_mut().insert("x-platform-admin-key", MetadataValue::try_from(admin.as_str()).map_err(|e| SentinelError::Validation(e.to_string()))?);
        }
        if let Some(ref provider) = self.options.auth_headers_provider {
            let ctx = SentinelRequestContext { method: "GRPC", path: "platform.authz.v1", body: None, transport: Transport::Grpc };
            for (k, v) in provider(&ctx) {
                let key = MetadataKey::from_bytes(k.to_lowercase().as_bytes()).map_err(|e| SentinelError::Validation(e.to_string()))?;
                let val = MetadataValue::try_from(v.as_str()).map_err(|e| SentinelError::Validation(e.to_string()))?;
                req.metadata_mut().insert(key, val);
            }
        }
        Ok(req)
    }

    fn map_grpc_err(status: tonic::Status) -> SentinelError {
        match status.code() {
            tonic::Code::Unauthenticated => {
                warn!(transport = "grpc", code = ?status.code(), detail = %status.message(), "Sentinel SDK gRPC unauthorized");
                SentinelError::Unauthorized(status.message().to_string())
            }
            tonic::Code::PermissionDenied => {
                warn!(transport = "grpc", code = ?status.code(), detail = %status.message(), "Sentinel SDK gRPC forbidden");
                SentinelError::Forbidden(status.message().to_string())
            }
            tonic::Code::NotFound => {
                warn!(transport = "grpc", code = ?status.code(), detail = %status.message(), "Sentinel SDK gRPC not found");
                SentinelError::NotFound(status.message().to_string())
            }
            tonic::Code::InvalidArgument => {
                warn!(transport = "grpc", code = ?status.code(), detail = %status.message(), "Sentinel SDK gRPC invalid argument");
                SentinelError::Validation(status.message().to_string())
            }
            _ => {
                error!(transport = "grpc", code = ?status.code(), detail = %status.message(), "Sentinel SDK gRPC transport failure");
                SentinelError::Transport(status.to_string())
            }
        }
    }
}

pub struct AuthzClient<'a> { client: &'a SentinelClient }
impl<'a> AuthzClient<'a> {
    pub async fn can(&self, req: &CanRequest, app_id: Option<&str>) -> Result<CanResponse, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        if self.client.options.transport == Transport::Grpc {
            let ch = self.client.grpc_channel().await?;
            let mut stub = pb::authz_data_plane_client::AuthzDataPlaneClient::new(ch);
            let rpc = self.client.grpc_req(pb::DataPlaneCanRequest {
                app_id: app.to_string(),
                principal: Some(pb::PrincipalInput {
                    r#type: req.principal.entity_type.clone(),
                    id: req.principal.id.clone(),
                    roles: req.principal.roles.clone().unwrap_or_default(),
                    attributes_json: req.principal.attributes.as_ref().map(|v| v.to_string()).unwrap_or_default(),
                }),
                action: req.action.clone(),
                resource: Some(pb::ResourceInput {
                    r#type: req.resource.entity_type.clone(),
                    id: req.resource.id.clone(),
                    parents: req.resource.parents.clone().unwrap_or_default().into_iter().map(|p| pb::GrpcEntityRef { r#type: p.entity_type, id: p.id }).collect(),
                    attributes_json: req.resource.attributes.as_ref().map(|v| v.to_string()).unwrap_or_default(),
                }),
                context_json: req.context.as_ref().map(|v| v.to_string()).unwrap_or_default(),
                additional_entities_json: String::new(),
                tenant_id: req.tenant_id.clone().unwrap_or_default(),
            })?;
            let r = stub.check_can(rpc).await.map_err(SentinelClient::map_grpc_err)?.into_inner();
            return Ok(CanResponse {
                allowed: r.allowed,
                decision: r.decision,
                policy_version: r.policy_version,
                determining_policies: r.determining_policies,
                errors: r.errors,
                evaluation_duration_ms: r.evaluation_duration_ms,
                policy_id: Some(r.policy_id),
            });
        }
        let body = serde_json::to_value(req).map_err(|e| SentinelError::Validation(e.to_string()))?;
        self.client.http_json(reqwest::Method::POST, &format!("/api/v1/apps/{app}/authorize/can"), Some(&body)).await
    }

    pub async fn can_batch(&self, req: &Value, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::POST, &format!("/api/v1/apps/{app}/authorize/can-batch"), Some(req)).await
    }

    pub async fn permissions(&self, req: &Value, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::POST, &format!("/api/v1/apps/{app}/authorize/permissions"), Some(req)).await
    }

    pub async fn explain(&self, req: &Value, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::POST, &format!("/api/v1/apps/{app}/authorize/explain"), Some(req)).await
    }
}

pub struct PoliciesClient<'a> { client: &'a SentinelClient }
impl<'a> PoliciesClient<'a> {
    pub async fn list(&self, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::GET, &format!("/api/v1/apps/{app}/policies"), None).await
    }
    pub async fn create(&self, req: &Value, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::POST, &format!("/api/v1/apps/{app}/policies"), Some(req)).await
    }
    pub async fn publish_bundle(&self, req: &Value, policy_id: &str, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::POST, &format!("/api/v1/apps/{app}/policies/{policy_id}/bundles"), Some(req)).await
    }
    pub async fn activate_version(&self, version: i64, reason: &str, policy_id: &str, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        let body = serde_json::json!({ "reason": reason });
        self.client.http_json(reqwest::Method::POST, &format!("/api/v1/apps/{app}/policies/{policy_id}/versions/{version}/activate"), Some(&body)).await
    }
}

pub struct TenantsClient<'a> { client: &'a SentinelClient }
impl<'a> TenantsClient<'a> {
    pub async fn list(&self, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::GET, &format!("/api/v1/apps/{app}/tenants"), None).await
    }
    pub async fn register(&self, req: &Value, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::POST, &format!("/api/v1/apps/{app}/tenants"), Some(req)).await
    }
    pub async fn assign_policy(&self, tenant_id: &str, req: &Value, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::PUT, &format!("/api/v1/apps/{app}/tenants/{tenant_id}/policy"), Some(req)).await
    }
}

pub struct EntitiesClient<'a> { client: &'a SentinelClient }
impl<'a> EntitiesClient<'a> {
    pub async fn sync(&self, req: &Value, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::PUT, &format!("/api/v1/apps/{app}/entities"), Some(req)).await
    }
    pub async fn list(&self, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::GET, &format!("/api/v1/apps/{app}/entities"), None).await
    }
}

pub struct RolesClient<'a> { client: &'a SentinelClient }
impl<'a> RolesClient<'a> {
    pub async fn list_grants(&self, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::GET, &format!("/api/v1/apps/{app}/role-grants"), None).await
    }
    pub async fn grant_temporary(&self, principal_type: &str, principal_id: &str, req: &Value, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::POST, &format!("/api/v1/apps/{app}/principals/{principal_type}/{principal_id}/temporary-roles"), Some(req)).await
    }
}

pub struct AuditClient<'a> { client: &'a SentinelClient }
impl<'a> AuditClient<'a> {
    pub async fn query_app(&self, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::GET, &format!("/api/v1/apps/{app}/audit-trail"), None).await
    }
}

pub struct ApiKeysClient<'a> { client: &'a SentinelClient }
impl<'a> ApiKeysClient<'a> {
    pub async fn list(&self, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::GET, &format!("/api/v1/apps/{app}/api-keys"), None).await
    }
    pub async fn create(&self, req: &Value, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::POST, &format!("/api/v1/apps/{app}/api-keys"), Some(req)).await
    }
    pub async fn register_external(&self, req: &Value, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        self.client.http_json(reqwest::Method::POST, &format!("/api/v1/apps/{app}/api-keys/external"), Some(req)).await
    }
    pub async fn update_policy(&self, key_id: &str, policy: &Value, app_id: Option<&str>) -> Result<Value, SentinelError> {
        let app = self.client.resolve_app(app_id)?;
        let body = serde_json::json!({ "policy": policy });
        self.client.http_json(reqwest::Method::PUT, &format!("/api/v1/apps/{app}/api-keys/{key_id}/policy"), Some(&body)).await
    }
}

pub struct AdminClient<'a> { client: &'a SentinelClient }
impl<'a> AdminClient<'a> {
    pub async fn list_apps(&self) -> Result<Value, SentinelError> {
        self.client.http_json(reqwest::Method::GET, "/api/v1/admin/apps", None).await
    }
    pub async fn get_system_health(&self) -> Result<Value, SentinelError> {
        self.client.http_json(reqwest::Method::GET, "/api/v1/admin/health/components", None).await
    }
}

pub struct PlaygroundClient<'a> { client: &'a SentinelClient }
impl<'a> PlaygroundClient<'a> {
    pub async fn evaluate(&self, req: &Value) -> Result<Value, SentinelError> {
        self.client.http_json(reqwest::Method::POST, "/api/v1/playground/evaluate", Some(req)).await
    }
    pub async fn generate(&self, req: &Value) -> Result<Value, SentinelError> {
        self.client.http_json(reqwest::Method::POST, "/api/v1/playground/generate", Some(req)).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_initializes_with_http_and_grpc_options() {
        let http_client = SentinelClient::new(SentinelClientOptions {
            endpoint: "http://127.0.0.1:8080".into(),
            transport: Transport::Http,
            default_app_id: Some("app_demo".into()),
            api_key: Some("snt_live_rust_key".into()),
            ..Default::default()
        })
        .expect("http client");
        assert_eq!(http_client.resolve_app(None).unwrap(), "app_demo");

        let grpc_client = SentinelClient::new(SentinelClientOptions {
            endpoint: "http://127.0.0.1:8081".into(),
            transport: Transport::Grpc,
            default_app_id: Some("app_demo".into()),
            api_key: Some("snt_live_rust_key".into()),
            ..Default::default()
        })
        .expect("grpc client");
        assert_eq!(grpc_client.resolve_app(Some("app_other")).unwrap(), "app_other");
    }
}
