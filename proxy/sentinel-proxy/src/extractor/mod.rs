pub mod jwt;

use crate::config::is_valid_app_id;
use crate::config::model::*;
use jwt::{resolve_claim_path, JwtVerifierRegistry};
use regex::Regex;
use serde::Serialize;
use serde_json::{Map, Value};
use serde_json_path::JsonPath;
use std::collections::HashMap;
use std::sync::Arc;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ExtractionError {
    #[error("Missing required field '{field}'")]
    MissingRequired { field: String, status_code: u16 },
    #[error("JWT verification failed for verifier '{verifier}': {reason}")]
    JwtError { verifier: String, reason: String },
    #[error("Invalid request body: {0}")]
    InvalidBody(String),
    #[error("Invalid extracted value for '{field}': {reason}")]
    InvalidValue { field: String, reason: String },
}

impl ExtractionError {
    pub fn status_code(&self) -> u16 {
        match self {
            ExtractionError::MissingRequired { status_code, .. } => *status_code,
            ExtractionError::JwtError { .. } => 401,
            ExtractionError::InvalidBody(_) | ExtractionError::InvalidValue { .. } => 400,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct EntityRefInput {
    #[serde(rename = "type")]
    pub entity_type: String,
    pub id: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct PrincipalCheckInput {
    #[serde(rename = "type")]
    pub entity_type: String,
    pub id: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub roles: Vec<String>,
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub attributes: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct ResourceCheckInput {
    #[serde(rename = "type")]
    pub entity_type: String,
    pub id: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub parents: Vec<EntityRefInput>,
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub attributes: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckCanInput {
    pub app_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub principal: PrincipalCheckInput,
    pub action: String,
    pub resource: ResourceCheckInput,
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub context: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckCanBatchItem {
    pub correlation_id: String,
    pub action: String,
    pub resource: ResourceCheckInput,
}

#[derive(Debug, Clone, Serialize)]
pub struct CheckCanBatchInput {
    pub app_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant_id: Option<String>,
    pub principal: PrincipalCheckInput,
    pub items: Vec<CheckCanBatchItem>,
    pub require: BatchRequire,
    #[serde(skip_serializing_if = "Map::is_empty")]
    pub context: Map<String, Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "plan", rename_all = "snake_case")]
pub enum AuthzPlan {
    Bypass,
    Deny { reason: String },
    Single(CheckCanInput),
    Batch(CheckCanBatchInput),
}

/// Normalized incoming HTTP request view passed to the extractor engine.
pub struct IncomingRequestContext {
    pub method: String,
    pub path: String,
    pub host: Option<String>,
    pub client_ip: String,
    pub path_params: HashMap<String, String>,
    pub query_params: HashMap<String, String>,
    pub headers: HashMap<String, String>, // lowercased header names
    pub cookies: HashMap<String, String>,
    pub body_bytes: Option<Vec<u8>>,
    parsed_json: Option<Value>,
    parsed_form: Option<HashMap<String, String>>,
    jwt_cache: HashMap<String, Result<Option<Value>, String>>,
}

impl IncomingRequestContext {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        method: String,
        path: String,
        query: Option<&str>,
        host: Option<String>,
        client_ip: String,
        path_params: HashMap<String, String>,
        headers: HashMap<String, String>,
        body_bytes: Option<Vec<u8>>,
    ) -> Self {
        let mut query_params = HashMap::new();
        if let Some(q) = query {
            for (k, v) in form_urlencoded::parse(q.as_bytes()) {
                query_params.insert(k.into_owned(), v.into_owned());
            }
        }

        let mut cookies = HashMap::new();
        if let Some(cookie_hdr) = headers.get("cookie") {
            for part in cookie_hdr.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    cookies.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
        }

        Self {
            method: method.to_ascii_uppercase(),
            path,
            host,
            client_ip,
            path_params,
            query_params,
            headers,
            cookies,
            body_bytes,
            parsed_json: None,
            parsed_form: None,
            jwt_cache: HashMap::new(),
        }
    }

    fn json_body(&mut self) -> Result<Option<&Value>, ExtractionError> {
        if self.parsed_json.is_none() {
            if let Some(bytes) = &self.body_bytes {
                if bytes.is_empty() {
                    return Ok(None);
                }
                let val: Value = serde_json::from_slice(bytes)
                    .map_err(|e| ExtractionError::InvalidBody(format!("JSON parse error: {e}")))?;
                self.parsed_json = Some(val);
            }
        }
        Ok(self.parsed_json.as_ref())
    }

    fn form_body(&mut self) -> Option<&HashMap<String, String>> {
        if self.parsed_form.is_none() {
            if let Some(bytes) = &self.body_bytes {
                let mut map = HashMap::new();
                for (k, v) in form_urlencoded::parse(bytes) {
                    map.insert(k.into_owned(), v.into_owned());
                }
                self.parsed_form = Some(map);
            }
        }
        self.parsed_form.as_ref()
    }
}

pub struct ExtractionEngine {
    jwt_registry: Arc<JwtVerifierRegistry>,
    compiled_regexes: HashMap<String, Regex>,
    compiled_jsonpaths: HashMap<String, JsonPath>,
}

impl ExtractionEngine {
    pub fn new(jwt_registry: Arc<JwtVerifierRegistry>) -> Self {
        Self {
            jwt_registry,
            compiled_regexes: HashMap::new(),
            compiled_jsonpaths: HashMap::new(),
        }
    }

    /// Build an ExtractionEngine with all regex_extract and body_json JSONPath expressions
    /// pre-compiled once at startup (eliminating per-request compilation overhead).
    pub fn from_config(cfg: &ProxyConfig, jwt_registry: Arc<JwtVerifierRegistry>) -> Self {
        let mut engine = Self::new(jwt_registry);
        engine.precompile_config(cfg);
        engine
    }

    fn precompile_config(&mut self, cfg: &ProxyConfig) {
        if let Some(s) = &cfg.defaults.app_id {
            self.precompile_spec(s);
        }
        if let Some(s) = &cfg.defaults.tenant_id {
            self.precompile_spec(s);
        }
        if let Some(p) = &cfg.defaults.principal {
            self.precompile_principal(p);
        }
        for s in cfg.defaults.context.values() {
            self.precompile_spec(s);
        }
        for route in &cfg.routes {
            if let Some(s) = &route.app_id {
                self.precompile_spec(s);
            }
            if let Some(s) = &route.tenant_id {
                self.precompile_spec(s);
            }
            if let Some(p) = &route.principal {
                self.precompile_principal(p);
            }
            if let Some(s) = &route.action {
                self.precompile_spec(s);
            }
            if let Some(r) = &route.resource {
                if let Some(s) = &r.entity_type {
                    self.precompile_spec(s);
                }
                if let Some(s) = &r.id {
                    self.precompile_spec(s);
                }
                for parent in &r.parents {
                    self.precompile_spec(&parent.entity_type);
                    self.precompile_spec(&parent.id);
                }
                for s in r.attributes.values() {
                    self.precompile_spec(s);
                }
            }
            if let Some(b) = &route.batch {
                self.precompile_spec(&b.items_from);
                self.precompile_spec(&b.action);
                self.precompile_spec(&b.resource_type);
            }
            if let Some(gql) = &route.graphql {
                self.precompile_spec(&gql.resource_type);
            }
            for s in route.context.values() {
                self.precompile_spec(s);
            }
        }
    }

    fn precompile_principal(&mut self, p: &PrincipalSpec) {
        if let Some(s) = &p.entity_type {
            self.precompile_spec(s);
        }
        if let Some(s) = &p.id {
            self.precompile_spec(s);
        }
        if let Some(s) = &p.roles {
            self.precompile_spec(s);
        }
        for s in p.attributes.values() {
            self.precompile_spec(s);
        }
    }

    fn precompile_spec(&mut self, spec: &ExtractorSpec) {
        for src in spec.sources() {
            match src {
                ExtractorSource::BodyJson { body_json } if !body_json.starts_with('/') => {
                    if !self.compiled_jsonpaths.contains_key(body_json) {
                        if let Ok(jp) = JsonPath::parse(body_json) {
                            self.compiled_jsonpaths.insert(body_json.clone(), jp);
                        }
                    }
                }
                ExtractorSource::Template { vars, .. } => {
                    for s in vars.values() {
                        self.precompile_spec(s);
                    }
                }
                _ => {}
            }
        }
        for t in spec.transforms() {
            if let Transform::RegexExtract { regex_extract } = t {
                if !self.compiled_regexes.contains_key(&regex_extract.pattern) {
                    if let Ok(re) = Regex::new(&regex_extract.pattern) {
                        self.compiled_regexes
                            .insert(regex_extract.pattern.clone(), re);
                    }
                }
            }
        }
    }

    pub async fn build_plan(
        &self,
        cfg: &ProxyConfig,
        route: &RouteConfig,
        req: &mut IncomingRequestContext,
    ) -> Result<AuthzPlan, ExtractionError> {
        match route.authz {
            RouteAuthzMode::Bypass => return Ok(AuthzPlan::Bypass),
            RouteAuthzMode::Deny => {
                return Ok(AuthzPlan::Deny {
                    reason: format!("Route '{}' is configured to deny", route.name),
                })
            }
            RouteAuthzMode::Enforce | RouteAuthzMode::Shadow => {}
        }

        // 1. app_id
        let app_id = if let Some(spec) = route.app_id.as_ref().or(cfg.defaults.app_id.as_ref()) {
            self.extract_string(req, "app_id", spec, true, 403)
                .await?
                .unwrap_or_default()
        } else {
            cfg.sentinel.app_id.clone().unwrap_or_default()
        };
        if app_id.is_empty() {
            return Err(ExtractionError::MissingRequired {
                field: "app_id".to_string(),
                status_code: 403,
            });
        }
        if !is_valid_app_id(&app_id) {
            return Err(ExtractionError::InvalidValue {
                field: "app_id".to_string(),
                reason: "contains disallowed characters".to_string(),
            });
        }

        // 2. tenant_id (optional)
        let tenant_id = if let Some(spec) =
            route.tenant_id.as_ref().or(cfg.defaults.tenant_id.as_ref())
        {
            self.extract_string(req, "tenant_id", spec, false, 403)
                .await?
        } else {
            None
        };

        // 3. principal (merge route overrides over defaults)
        let default_p = cfg.defaults.principal.as_ref();
        let route_p = route.principal.as_ref();

        let p_type_spec = route_p
            .and_then(|p| p.entity_type.as_ref())
            .or_else(|| default_p.and_then(|p| p.entity_type.as_ref()))
            .ok_or_else(|| ExtractionError::MissingRequired {
                field: "principal.type".to_string(),
                status_code: 401,
            })?;
        let principal_type = self
            .extract_string(req, "principal.type", p_type_spec, true, 401)
            .await?
            .unwrap_or_default();

        let p_id_spec = route_p
            .and_then(|p| p.id.as_ref())
            .or_else(|| default_p.and_then(|p| p.id.as_ref()))
            .ok_or_else(|| ExtractionError::MissingRequired {
                field: "principal.id".to_string(),
                status_code: 401,
            })?;
        let principal_id = self
            .extract_string(req, "principal.id", p_id_spec, true, 401)
            .await?
            .unwrap_or_default();

        let p_roles_spec = route_p
            .and_then(|p| p.roles.as_ref())
            .or_else(|| default_p.and_then(|p| p.roles.as_ref()));
        let roles = if let Some(spec) = p_roles_spec {
            self.extract_string_list(req, "principal.roles", spec, false, 401)
                .await?
        } else {
            Vec::new()
        };

        let mut principal_attrs = Map::new();
        if let Some(dp) = default_p {
            for (k, spec) in &dp.attributes {
                if let Some(v) = self
                    .extract_json_value(req, &format!("principal.attributes.{k}"), spec, false, 401)
                    .await?
                {
                    principal_attrs.insert(k.clone(), v);
                }
            }
        }
        if let Some(rp) = route_p {
            for (k, spec) in &rp.attributes {
                if let Some(v) = self
                    .extract_json_value(req, &format!("principal.attributes.{k}"), spec, false, 401)
                    .await?
                {
                    principal_attrs.insert(k.clone(), v);
                }
            }
        }

        let principal = PrincipalCheckInput {
            entity_type: principal_type,
            id: principal_id,
            roles,
            attributes: principal_attrs,
        };

        // 4. context (merge defaults + route)
        let mut context = Map::new();
        for (k, spec) in &cfg.defaults.context {
            if let Some(v) = self
                .extract_json_value(req, &format!("context.{k}"), spec, false, 403)
                .await?
            {
                context.insert(k.clone(), v);
            }
        }
        for (k, spec) in &route.context {
            if let Some(v) = self
                .extract_json_value(req, &format!("context.{k}"), spec, false, 403)
                .await?
            {
                context.insert(k.clone(), v);
            }
        }

        // 5. GraphQL route (AST-parsed root fields -> CheckCanBatch with alias/fragment/introspection protection)
        if let Some(gql) = &route.graphql {
            let body_json = req
                .json_body()?
                .ok_or_else(|| ExtractionError::InvalidBody("Empty GraphQL request body".to_string()))?;
            let parsed = crate::graphql::parse_graphql_json(body_json, gql.max_depth)
                .map_err(|e| ExtractionError::InvalidBody(e.to_string()))?;

            if gql.block_introspection && parsed.has_introspection {
                return Ok(AuthzPlan::Deny {
                    reason: "GraphQL introspection (__schema / __type) is disabled by route policy".to_string(),
                });
            }

            let res_type = self
                .extract_string(req, "graphql.resource_type", &gql.resource_type, true, 403)
                .await?
                .unwrap_or_else(|| "GraphQLOperation".to_string());

            context.insert(
                "graphql_operation_type".to_string(),
                Value::String(parsed.operation_type.clone()),
            );
            if let Some(ref op_name) = parsed.operation_name {
                context.insert(
                    "graphql_operation_name".to_string(),
                    Value::String(op_name.clone()),
                );
            }

            let var_id = gql
                .resource_id_variable
                .as_deref()
                .and_then(|var_name| parsed.variables.get(var_name))
                .and_then(|v| match v {
                    Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
                    Value::Number(n) => Some(n.to_string()),
                    _ => None,
                });

            let op_name_str = parsed.operation_name.as_deref().unwrap_or("");
            let items: Vec<CheckCanBatchItem> = parsed
                .root_fields
                .iter()
                .enumerate()
                .map(|(i, field)| {
                    let action = gql
                        .action_template
                        .replace("${operation_type}", &parsed.operation_type)
                        .replace("${root_field}", field)
                        .replace("${operation_name}", op_name_str);
                    let res_id = var_id.clone().unwrap_or_else(|| {
                        gql.resource_id_fallback
                            .replace("${root_field}", field)
                            .replace("${operation_type}", &parsed.operation_type)
                            .replace("${operation_name}", op_name_str)
                    });
                    CheckCanBatchItem {
                        correlation_id: format!("gql-{i}-{field}"),
                        action,
                        resource: ResourceCheckInput {
                            entity_type: res_type.clone(),
                            id: res_id,
                            parents: Vec::new(),
                            attributes: Map::new(),
                        },
                    }
                })
                .collect();

            if items.len() == 1 {
                let single = items.into_iter().next().unwrap();
                return Ok(AuthzPlan::Single(CheckCanInput {
                    app_id,
                    tenant_id,
                    principal,
                    action: single.action,
                    resource: single.resource,
                    context,
                }));
            }

            return Ok(AuthzPlan::Batch(CheckCanBatchInput {
                app_id,
                tenant_id,
                principal,
                items,
                require: gql.require,
                context,
            }));
        }

        // 6. Batch route vs Single route
        if let Some(batch) = &route.batch {
            let item_ids = self
                .extract_string_list(req, "batch.items_from", &batch.items_from, true, 403)
                .await?;
            if item_ids.is_empty() {
                return Err(ExtractionError::MissingRequired {
                    field: "batch.items_from".to_string(),
                    status_code: 403,
                });
            }
            let action = self
                .extract_string(req, "batch.action", &batch.action, true, 403)
                .await?
                .unwrap_or_default();
            let res_type = self
                .extract_string(req, "batch.resource_type", &batch.resource_type, true, 403)
                .await?
                .unwrap_or_default();

            let items = item_ids
                .into_iter()
                .enumerate()
                .map(|(i, id)| CheckCanBatchItem {
                    correlation_id: format!("item-{i}"),
                    action: action.clone(),
                    resource: ResourceCheckInput {
                        entity_type: res_type.clone(),
                        id,
                        parents: Vec::new(),
                        attributes: Map::new(),
                    },
                })
                .collect();

            return Ok(AuthzPlan::Batch(CheckCanBatchInput {
                app_id,
                tenant_id,
                principal,
                items,
                require: batch.require,
                context,
            }));
        }

        // Single CheckCan
        let action_spec = route
            .action
            .as_ref()
            .ok_or_else(|| ExtractionError::MissingRequired {
                field: "action".to_string(),
                status_code: 403,
            })?;
        let action = self
            .extract_string(req, "action", action_spec, true, 403)
            .await?
            .unwrap_or_default();

        let res_spec = route
            .resource
            .as_ref()
            .ok_or_else(|| ExtractionError::MissingRequired {
                field: "resource".to_string(),
                status_code: 403,
            })?;
        let res_type_spec =
            res_spec
                .entity_type
                .as_ref()
                .ok_or_else(|| ExtractionError::MissingRequired {
                    field: "resource.type".to_string(),
                    status_code: 403,
                })?;
        let res_id_spec =
            res_spec
                .id
                .as_ref()
                .ok_or_else(|| ExtractionError::MissingRequired {
                    field: "resource.id".to_string(),
                    status_code: 403,
                })?;

        let resource_type = self
            .extract_string(req, "resource.type", res_type_spec, true, 403)
            .await?
            .unwrap_or_default();
        let resource_id = self
            .extract_string(req, "resource.id", res_id_spec, true, 403)
            .await?
            .unwrap_or_default();

        let mut parents = Vec::new();
        for (idx, p) in res_spec.parents.iter().enumerate() {
            let pt = self
                .extract_string(
                    req,
                    &format!("resource.parents[{idx}].type"),
                    &p.entity_type,
                    false,
                    403,
                )
                .await?;
            let pid = self
                .extract_string(
                    req,
                    &format!("resource.parents[{idx}].id"),
                    &p.id,
                    false,
                    403,
                )
                .await?;
            if let (Some(t), Some(id)) = (pt, pid) {
                parents.push(EntityRefInput { entity_type: t, id });
            }
        }

        let mut res_attrs = Map::new();
        for (k, spec) in &res_spec.attributes {
            if let Some(v) = self
                .extract_json_value(req, &format!("resource.attributes.{k}"), spec, false, 403)
                .await?
            {
                res_attrs.insert(k.clone(), v);
            }
        }

        Ok(AuthzPlan::Single(CheckCanInput {
            app_id,
            tenant_id,
            principal,
            action,
            resource: ResourceCheckInput {
                entity_type: resource_type,
                id: resource_id,
                parents,
                attributes: res_attrs,
            },
            context,
        }))
    }

    async fn extract_raw_value(
        &self,
        req: &mut IncomingRequestContext,
        spec: &ExtractorSpec,
    ) -> Result<Option<Value>, ExtractionError> {
        for src in spec.sources() {
            if let Some(val) = self.eval_source(req, src).await? {
                if !is_empty_value(&val) {
                    return Ok(Some(val));
                }
            }
        }
        Ok(None)
    }

    async fn eval_source(
        &self,
        req: &mut IncomingRequestContext,
        src: &ExtractorSource,
    ) -> Result<Option<Value>, ExtractionError> {
        match src {
            ExtractorSource::Literal { literal } => Ok(Some(Value::String(literal.clone()))),
            ExtractorSource::Env { env } => Ok(std::env::var(env)
                .ok()
                .filter(|v| !v.is_empty())
                .map(Value::String)),
            ExtractorSource::PathParam { path_param } => Ok(req
                .path_params
                .get(path_param)
                .cloned()
                .map(Value::String)),
            ExtractorSource::Query { query } => Ok(req
                .query_params
                .get(query)
                .cloned()
                .map(Value::String)),
            ExtractorSource::Header { header } => Ok(req
                .headers
                .get(&header.to_ascii_lowercase())
                .cloned()
                .map(Value::String)),
            ExtractorSource::Cookie { cookie } => {
                Ok(req.cookies.get(cookie).cloned().map(Value::String))
            }
            ExtractorSource::JwtClaim {
                jwt_claim,
                verifier,
            } => {
                let claims_opt = self.get_verified_jwt_claims(req, verifier).await?;
                Ok(claims_opt.and_then(|claims| resolve_claim_path(&claims, jwt_claim).cloned()))
            }
            ExtractorSource::BodyJson { body_json } => {
                let Some(json) = req.json_body()? else {
                    return Ok(None);
                };
                if body_json.starts_with('/') {
                    Ok(json.pointer(body_json).cloned())
                } else if let Some(jp) = self.compiled_jsonpaths.get(body_json) {
                    let nodes: Vec<&Value> = jp.query(json).all();
                    match nodes.len() {
                        0 => Ok(None),
                        1 => Ok(Some(nodes[0].clone())),
                        _ => Ok(Some(Value::Array(
                            nodes.into_iter().cloned().collect(),
                        ))),
                    }
                } else {
                    let jp = JsonPath::parse(body_json).map_err(|e| {
                        ExtractionError::InvalidBody(format!("Invalid JSONPath '{body_json}': {e}"))
                    })?;
                    let nodes: Vec<&Value> = jp.query(json).all();
                    match nodes.len() {
                        0 => Ok(None),
                        1 => Ok(Some(nodes[0].clone())),
                        _ => Ok(Some(Value::Array(
                            nodes.into_iter().cloned().collect(),
                        ))),
                    }
                }
            }
            ExtractorSource::BodyForm { body_form } => Ok(req
                .form_body()
                .and_then(|m| m.get(body_form).cloned())
                .map(Value::String)),
            ExtractorSource::MethodMap { method_map } => {
                let val = method_map
                    .get(&req.method)
                    .or_else(|| method_map.get(&req.method.to_ascii_lowercase()))
                    .or_else(|| method_map.get("*"))
                    .cloned();
                Ok(val.map(Value::String))
            }
            ExtractorSource::RequestMeta { request_meta } => {
                let val = match request_meta {
                    RequestMetaField::ClientIp => Some(req.client_ip.clone()),
                    RequestMetaField::Method => Some(req.method.clone()),
                    RequestMetaField::Path => Some(req.path.clone()),
                    RequestMetaField::Host => req.host.clone(),
                    RequestMetaField::UserAgent => req.headers.get("user-agent").cloned(),
                };
                Ok(val.map(Value::String))
            }
            ExtractorSource::Template { template, vars } => {
                let mut rendered = template.clone();
                for (k, var_spec) in vars {
                    let Some(val) = Box::pin(self.extract_string(req, k, var_spec, false, 403))
                        .await?
                    else {
                        return Ok(None);
                    };
                    rendered = rendered
                        .replace(&format!("${{{k}}}"), &val)
                        .replace(&format!("{{{{{k}}}}}"), &val);
                }
                Ok(Some(Value::String(rendered)))
            }
        }
    }

    async fn get_verified_jwt_claims(
        &self,
        req: &mut IncomingRequestContext,
        verifier_name: &str,
    ) -> Result<Option<Value>, ExtractionError> {
        if let Some(cached) = req.jwt_cache.get(verifier_name) {
            return match cached {
                Ok(v) => Ok(v.clone()),
                Err(msg) => Err(ExtractionError::JwtError {
                    verifier: verifier_name.to_string(),
                    reason: msg.clone(),
                }),
            };
        }

        let Some(verifier) = self.jwt_registry.get(verifier_name) else {
            return Err(ExtractionError::JwtError {
                verifier: verifier_name.to_string(),
                reason: "unknown verifier".to_string(),
            });
        };

        let Some(raw_token) = verifier.extract_raw_token(&req.headers, &req.cookies) else {
            req.jwt_cache.insert(verifier_name.to_string(), Ok(None));
            return Ok(None);
        };

        let verify_span = tracing::info_span!(
            "sentinel.proxy.jwt_verify",
            "sentinel.jwt.verifier" = %verifier_name,
            "sentinel.jwt.verify_signature" = verifier.config.verify_signature,
        );
        let verify_res = tracing::Instrument::instrument(
            verifier.verify_and_decode(&raw_token),
            verify_span,
        )
        .await;

        match verify_res {
            Ok(claims) => {
                req.jwt_cache
                    .insert(verifier_name.to_string(), Ok(Some(claims.clone())));
                Ok(Some(claims))
            }
            Err(e) => {
                let msg = e.to_string();
                req.jwt_cache
                    .insert(verifier_name.to_string(), Err(msg.clone()));
                Err(ExtractionError::JwtError {
                    verifier: verifier_name.to_string(),
                    reason: msg,
                })
            }
        }
    }

    async fn extract_json_value(
        &self,
        req: &mut IncomingRequestContext,
        field: &str,
        spec: &ExtractorSpec,
        default_required: bool,
        default_status: u16,
    ) -> Result<Option<Value>, ExtractionError> {
        let raw = self.extract_raw_value(req, spec).await?;
        let transformed = apply_transforms(raw, spec.transforms(), &self.compiled_regexes);
        if transformed.as_ref().is_none_or(is_empty_value) {
            if spec.is_required(default_required) {
                return Err(ExtractionError::MissingRequired {
                    field: field.to_string(),
                    status_code: spec.on_missing_status().unwrap_or(default_status),
                });
            }
            return Ok(None);
        }
        Ok(transformed)
    }

    async fn extract_string(
        &self,
        req: &mut IncomingRequestContext,
        field: &str,
        spec: &ExtractorSpec,
        default_required: bool,
        default_status: u16,
    ) -> Result<Option<String>, ExtractionError> {
        let val = self
            .extract_json_value(req, field, spec, default_required, default_status)
            .await?;
        let out = val.and_then(value_to_string);
        if out.as_deref().is_none_or(|s| s.is_empty()) && spec.is_required(default_required) {
            return Err(ExtractionError::MissingRequired {
                field: field.to_string(),
                status_code: spec.on_missing_status().unwrap_or(default_status),
            });
        }
        Ok(out)
    }

    async fn extract_string_list(
        &self,
        req: &mut IncomingRequestContext,
        field: &str,
        spec: &ExtractorSpec,
        default_required: bool,
        default_status: u16,
    ) -> Result<Vec<String>, ExtractionError> {
        let val = self
            .extract_json_value(req, field, spec, default_required, default_status)
            .await?;
        let list = match val {
            None => Vec::new(),
            Some(Value::Array(arr)) => arr
                .into_iter()
                .filter_map(value_to_string)
                .filter(|s| !s.is_empty())
                .collect(),
            Some(other) => value_to_string(other)
                .filter(|s| !s.is_empty())
                .into_iter()
                .collect(),
        };
        if list.is_empty() && spec.is_required(default_required) {
            return Err(ExtractionError::MissingRequired {
                field: field.to_string(),
                status_code: spec.on_missing_status().unwrap_or(default_status),
            });
        }
        Ok(list)
    }
}

fn apply_transforms(
    mut val: Option<Value>,
    transforms: &[Transform],
    compiled_regexes: &HashMap<String, Regex>,
) -> Option<Value> {
    for t in transforms {
        match t {
            Transform::Default { default } => {
                if val.as_ref().is_none_or(is_empty_value) {
                    val = Some(Value::String(default.clone()));
                }
            }
            Transform::Simple(SimpleTransform::Trim) => {
                val = val.map(|v| map_strings(v, |s| s.trim().to_string()));
            }
            Transform::Simple(SimpleTransform::Lowercase) => {
                val = val.map(|v| map_strings(v, |s| s.to_ascii_lowercase()));
            }
            Transform::Simple(SimpleTransform::Uppercase) => {
                val = val.map(|v| map_strings(v, |s| s.to_ascii_uppercase()));
            }
            Transform::StripPrefix { strip_prefix } => {
                val = val.map(|v| {
                    map_strings(v, |s| {
                        s.strip_prefix(strip_prefix.as_str())
                            .unwrap_or(&s)
                            .to_string()
                    })
                });
            }
            Transform::StripSuffix { strip_suffix } => {
                val = val.map(|v| {
                    map_strings(v, |s| {
                        s.strip_suffix(strip_suffix.as_str())
                            .unwrap_or(&s)
                            .to_string()
                    })
                });
            }
            Transform::RegexExtract { regex_extract } => {
                let compiled_opt = compiled_regexes
                    .get(&regex_extract.pattern)
                    .cloned()
                    .or_else(|| Regex::new(&regex_extract.pattern).ok());
                if let Some(re) = compiled_opt {
                    let group = regex_extract.group;
                    val = val.and_then(|v| {
                        let s = value_to_string(v)?;
                        let caps = re.captures(&s)?;
                        caps.get(group).map(|m| Value::String(m.as_str().to_string()))
                    });
                }
            }
            Transform::Split { split } => {
                val = val.map(|v| match v {
                    Value::String(s) => Value::Array(
                        s.split(split.as_str())
                            .map(|p| Value::String(p.to_string()))
                            .collect(),
                    ),
                    other => other,
                });
            }
        }
    }
    val
}

fn map_strings<F: Fn(String) -> String>(v: Value, f: F) -> Value {
    match v {
        Value::String(s) => Value::String(f(s)),
        Value::Array(arr) => Value::Array(
            arr.into_iter()
                .map(|item| match item {
                    Value::String(s) => Value::String(f(s)),
                    other => other,
                })
                .collect(),
        ),
        other => other,
    }
}

fn value_to_string(v: Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

fn is_empty_value(v: &Value) -> bool {
    match v {
        Value::Null => true,
        Value::String(s) => s.is_empty(),
        Value::Array(a) => a.is_empty(),
        _ => false,
    }
}
