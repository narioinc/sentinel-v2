pub mod model;
pub mod reload;

use anyhow::{bail, Context, Result};
use model::*;
use regex::Regex;
use serde_json_path::JsonPath;
use std::collections::HashSet;
use std::path::Path;
use url::Url;

/// Load, interpolate environment variables, parse, and validate a YAML configuration file.
pub fn load_config(path: &Path) -> Result<ProxyConfig> {
    let raw = std::fs::read_to_string(path)
        .with_context(|| format!("Failed to read config file: {}", path.display()))?;
    parse_config_str(&raw)
}

/// Parse and validate YAML config from a string, expanding `${VAR}` and `${VAR:-default}`.
pub fn parse_config_str(raw: &str) -> Result<ProxyConfig> {
    let expanded = expand_env_vars(raw);
    let cfg: ProxyConfig =
        serde_yaml_ng::from_str(&expanded).context("Failed to parse YAML configuration")?;
    validate_config(&cfg)?;
    Ok(cfg)
}

/// Expand `${ENV_VAR}` and `${ENV_VAR:-default}` references (uppercase env var names)
/// using process environment variables, leaving lowercase template placeholders like `${tenant}` intact.
pub fn expand_env_vars(input: &str) -> String {
    let re = Regex::new(r"\$\{([A-Z][A-Z0-9_]*)(?::-([^}]*))?\}").expect("valid env regex");
    re.replace_all(input, |caps: &regex::Captures| {
        let var_name = &caps[1];
        match std::env::var(var_name) {
            Ok(val) if !val.is_empty() => val,
            _ => caps.get(2).map(|m| m.as_str().to_string()).unwrap_or_default(),
        }
    })
    .into_owned()
}

/// Perform deep static validation of the parsed ProxyConfig.
pub fn validate_config(cfg: &ProxyConfig) -> Result<()> {
    if cfg.version != "1" {
        bail!("Unsupported config version '{}'; expected '1'", cfg.version);
    }

    let resolved_upstream = cfg.upstream.resolved_url();
    Url::parse(&resolved_upstream)
        .with_context(|| format!("Invalid upstream URL '{resolved_upstream}'"))?;

    Url::parse(&cfg.sentinel.endpoint)
        .with_context(|| format!("Invalid sentinel.endpoint '{}'", cfg.sentinel.endpoint))?;

    if let Some(app_id) = cfg.sentinel.app_id.as_deref().filter(|s| !s.is_empty()) {
        if !is_valid_app_id(app_id) {
            bail!("sentinel.app_id '{app_id}' contains invalid characters (allowed: A-Z, a-z, 0-9, '.', '_', '-')");
        }
    }

    if cfg.routes.is_empty() {
        bail!("At least one route must be configured under 'routes'");
    }

    // Validate JWT verifiers
    for (name, verifier) in &cfg.jwt_verifiers {
        if verifier.verify_signature && verifier.jwks_uri.as_deref().unwrap_or("").is_empty() {
            bail!(
                "jwt_verifiers.{name}: 'jwks_uri' is required when verify_signature is true"
            );
        }
        if let Some(uri) = &verifier.jwks_uri {
            let parsed = Url::parse(uri)
                .with_context(|| format!("jwt_verifiers.{name}: invalid jwks_uri '{uri}'"))?;
            if parsed.scheme() != "https" && !(verifier.allow_insecure_http && parsed.scheme() == "http") {
                bail!(
                    "jwt_verifiers.{name}: jwks_uri '{uri}' must use https:// (set allow_insecure_http: true only for local dev)"
                );
            }
        }
        if verifier.source.header.is_none() && verifier.source.cookie.is_none() {
            bail!("jwt_verifiers.{name}: must specify either source.header or source.cookie");
        }
    }

    // Validate default extractors
    if let Some(app_id) = &cfg.defaults.app_id {
        validate_extractor(cfg, "defaults.app_id", app_id)?;
    }
    if let Some(tenant_id) = &cfg.defaults.tenant_id {
        validate_extractor(cfg, "defaults.tenant_id", tenant_id)?;
    }
    if let Some(principal) = &cfg.defaults.principal {
        validate_principal_spec(cfg, "defaults.principal", principal)?;
    }
    for (k, v) in &cfg.defaults.context {
        validate_extractor(cfg, &format!("defaults.context.{k}"), v)?;
    }

    let mut seen_names = HashSet::new();

    for (idx, route) in cfg.routes.iter().enumerate() {
        if route.name.trim().is_empty() {
            bail!("routes[{idx}]: 'name' cannot be empty");
        }
        if !seen_names.insert(route.name.clone()) {
            bail!("Duplicate route name '{}'", route.name);
        }

        let paths = route.all_paths();
        if paths.is_empty() {
            bail!("route '{}': must specify 'path' or 'paths'", route.name);
        }
        for p in &paths {
            if !p.starts_with('/') {
                bail!("route '{}': path '{}' must start with '/'", route.name, p);
            }
        }

        if matches!(route.authz, RouteAuthzMode::Bypass | RouteAuthzMode::Deny) {
            continue;
        }

        // Validate extractors on protected routes
        let prefix = format!("route '{}'", route.name);

        if let Some(app_id) = &route.app_id {
            validate_extractor(cfg, &format!("{prefix}.app_id"), app_id)?;
        }
        if let Some(tenant_id) = &route.tenant_id {
            validate_extractor(cfg, &format!("{prefix}.tenant_id"), tenant_id)?;
        }
        if let Some(principal) = &route.principal {
            validate_principal_spec(cfg, &format!("{prefix}.principal"), principal)?;
        }
        if let Some(action) = &route.action {
            validate_extractor(cfg, &format!("{prefix}.action"), action)?;
        }
        if let Some(resource) = &route.resource {
            if let Some(t) = &resource.entity_type {
                validate_extractor(cfg, &format!("{prefix}.resource.type"), t)?;
            }
            if let Some(id) = &resource.id {
                validate_extractor(cfg, &format!("{prefix}.resource.id"), id)?;
            }
            for (pidx, parent) in resource.parents.iter().enumerate() {
                validate_extractor(
                    cfg,
                    &format!("{prefix}.resource.parents[{pidx}].type"),
                    &parent.entity_type,
                )?;
                validate_extractor(
                    cfg,
                    &format!("{prefix}.resource.parents[{pidx}].id"),
                    &parent.id,
                )?;
            }
            for (k, v) in &resource.attributes {
                validate_extractor(cfg, &format!("{prefix}.resource.attributes.{k}"), v)?;
            }
        }
        if let Some(batch) = &route.batch {
            validate_extractor(cfg, &format!("{prefix}.batch.items_from"), &batch.items_from)?;
            validate_extractor(cfg, &format!("{prefix}.batch.action"), &batch.action)?;
            validate_extractor(
                cfg,
                &format!("{prefix}.batch.resource_type"),
                &batch.resource_type,
            )?;
        }
        if let Some(gql) = &route.graphql {
            validate_extractor(
                cfg,
                &format!("{prefix}.graphql.resource_type"),
                &gql.resource_type,
            )?;
            if gql.action_template.trim().is_empty() {
                bail!("{prefix}.graphql.action_template must not be empty");
            }
        }
        for (k, v) in &route.context {
            validate_extractor(cfg, &format!("{prefix}.context.{k}"), v)?;
        }

        // Ensure resolvable required Sentinel fields (either on route or in defaults)
        let has_app_id = route.app_id.is_some()
            || cfg.defaults.app_id.is_some()
            || cfg.sentinel.app_id.as_deref().is_some_and(|s| !s.is_empty());
        if !has_app_id {
            bail!("{prefix}: no app_id configured on route, defaults, or sentinel.app_id");
        }

        let has_principal_type = route
            .principal
            .as_ref()
            .and_then(|p| p.entity_type.as_ref())
            .is_some()
            || cfg
                .defaults
                .principal
                .as_ref()
                .and_then(|p| p.entity_type.as_ref())
                .is_some();
        let has_principal_id = route
            .principal
            .as_ref()
            .and_then(|p| p.id.as_ref())
            .is_some()
            || cfg
                .defaults
                .principal
                .as_ref()
                .and_then(|p| p.id.as_ref())
                .is_some();
        if !has_principal_type || !has_principal_id {
            bail!("{prefix}: protected route must resolve both principal.type and principal.id (via route or defaults)");
        }

        if route.batch.is_none() && route.graphql.is_none() {
            if route.action.is_none() {
                bail!("{prefix}: protected route must specify 'action' (or 'batch' / 'graphql')");
            }
            let has_res_type = route
                .resource
                .as_ref()
                .and_then(|r| r.entity_type.as_ref())
                .is_some();
            let has_res_id = route
                .resource
                .as_ref()
                .and_then(|r| r.id.as_ref())
                .is_some();
            if !has_res_type || !has_res_id {
                bail!("{prefix}: protected route must specify resource.type and resource.id");
            }
        }
    }

    Ok(())
}

fn validate_principal_spec(cfg: &ProxyConfig, path: &str, p: &PrincipalSpec) -> Result<()> {
    if let Some(t) = &p.entity_type {
        validate_extractor(cfg, &format!("{path}.type"), t)?;
    }
    if let Some(id) = &p.id {
        validate_extractor(cfg, &format!("{path}.id"), id)?;
    }
    if let Some(roles) = &p.roles {
        validate_extractor(cfg, &format!("{path}.roles"), roles)?;
    }
    for (k, v) in &p.attributes {
        validate_extractor(cfg, &format!("{path}.attributes.{k}"), v)?;
    }
    Ok(())
}

fn validate_extractor(cfg: &ProxyConfig, path: &str, spec: &ExtractorSpec) -> Result<()> {
    if spec.sources().is_empty() {
        bail!("{path}: extractor must define at least one source");
    }
    for src in spec.sources() {
        match src {
            ExtractorSource::Env { env } => {
                if env.trim().is_empty() {
                    bail!("{path}: env source variable name cannot be empty");
                }
            }
            ExtractorSource::JwtClaim { verifier, .. } => {
                if !cfg.jwt_verifiers.contains_key(verifier) {
                    bail!("{path}: references unknown jwt_verifier '{verifier}'");
                }
            }
            ExtractorSource::BodyJson { body_json } => {
                if !body_json.starts_with('/') {
                    JsonPath::parse(body_json).with_context(|| {
                        format!("{path}: invalid JSONPath expression '{body_json}'")
                    })?;
                }
            }
            ExtractorSource::Template { vars, .. } => {
                for (k, v) in vars {
                    validate_extractor(cfg, &format!("{path}.vars.{k}"), v)?;
                }
            }
            _ => {}
        }
    }
    for t in spec.transforms() {
        if let Transform::RegexExtract { regex_extract } = t {
            Regex::new(&regex_extract.pattern).with_context(|| {
                format!(
                    "{path}: invalid regex_extract pattern '{}'",
                    regex_extract.pattern
                )
            })?;
        }
    }
    Ok(())
}

/// Strictly validate Sentinel app_id to prevent URL path traversal in HTTP PDP calls.
pub fn is_valid_app_id(app_id: &str) -> bool {
    !app_id.is_empty()
        && app_id != "."
        && app_id != ".."
        && app_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Returns true if any extractor active for this route reads from the HTTP request body.
pub fn route_requires_body(cfg: &ProxyConfig, route: &RouteConfig) -> bool {
    if matches!(route.authz, RouteAuthzMode::Bypass | RouteAuthzMode::Deny) {
        return false;
    }

    let check_opt = |e: &Option<ExtractorSpec>| e.as_ref().is_some_and(|s| s.requires_body());
    let check_principal = |p: &Option<PrincipalSpec>| {
        p.as_ref().is_some_and(|pr| {
            check_opt(&pr.entity_type)
                || check_opt(&pr.id)
                || check_opt(&pr.roles)
                || pr.attributes.values().any(|v| v.requires_body())
        })
    };

    if check_opt(&route.app_id)
        || check_opt(&cfg.defaults.app_id)
        || check_opt(&route.tenant_id)
        || check_opt(&cfg.defaults.tenant_id)
        || check_principal(&route.principal)
        || check_principal(&cfg.defaults.principal)
        || check_opt(&route.action)
        || route.context.values().any(|v| v.requires_body())
        || cfg.defaults.context.values().any(|v| v.requires_body())
    {
        return true;
    }

    if let Some(res) = &route.resource {
        if check_opt(&res.entity_type)
            || check_opt(&res.id)
            || res
                .parents
                .iter()
                .any(|p| p.entity_type.requires_body() || p.id.requires_body())
            || res.attributes.values().any(|v| v.requires_body())
        {
            return true;
        }
    }

    if route.graphql.is_some() {
        return true;
    }

    if let Some(batch) = &route.batch {
        if batch.items_from.requires_body()
            || batch.action.requires_body()
            || batch.resource_type.requires_body()
        {
            return true;
        }
    }

    false
}
