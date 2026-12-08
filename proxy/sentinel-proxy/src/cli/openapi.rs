use crate::config::model::*;
use crate::config::validate_config;
use crate::routing::RouteMatcher;
use anyhow::{bail, Context, Result};
use serde_json::Value;
use std::collections::HashMap;
use std::path::Path;

pub struct InitOptions {
    pub from_openapi: String,
    pub app_id: String,
    pub upstream_port: u16,
    pub output: Option<std::path::PathBuf>,
}

/// Generate a valid, fail-closed `sentinel-proxy.yaml` from an OpenAPI 3.0/3.1 JSON or YAML spec
/// (local file path or http(s):// URL).
pub async fn run_init_from_openapi(opts: InitOptions) -> Result<String> {
    let raw = if opts.from_openapi.starts_with("http://") || opts.from_openapi.starts_with("https://")
    {
        let resp = reqwest::get(&opts.from_openapi)
            .await
            .with_context(|| format!("Failed to fetch OpenAPI spec from {}", opts.from_openapi))?;
        if !resp.status().is_success() {
            bail!(
                "OpenAPI URL {} returned HTTP {}",
                opts.from_openapi,
                resp.status()
            );
        }
        resp.text().await?
    } else {
        std::fs::read_to_string(Path::new(&opts.from_openapi)).with_context(|| {
            format!("Failed to read OpenAPI spec file '{}'", opts.from_openapi)
        })?
    };

    let spec: Value = serde_json::from_str(&raw)
        .or_else(|_| serde_yaml_ng::from_str(&raw))
        .context("Failed to parse OpenAPI spec as JSON or YAML")?;

    let paths_obj = spec
        .get("paths")
        .and_then(|v| v.as_object())
        .context("OpenAPI spec is missing a top-level 'paths' object")?;

    // Detect security schemes (Bearer JWT vs Header/Cookie API key)
    let mut jwt_verifiers = HashMap::new();
    let mut principal_sources = Vec::new();

    if let Some(schemes) = spec
        .pointer("/components/securitySchemes")
        .and_then(|v| v.as_object())
    {
        for (_name, scheme) in schemes {
            let stype = scheme.get("type").and_then(|v| v.as_str()).unwrap_or("");
            let http_scheme = scheme.get("scheme").and_then(|v| v.as_str()).unwrap_or("");
            if stype == "http" && http_scheme.eq_ignore_ascii_case("bearer") {
                if !jwt_verifiers.contains_key("oidc_jwt") {
                    jwt_verifiers.insert(
                        "oidc_jwt".to_string(),
                        JwtVerifierConfig {
                            issuer: Some("https://idp.example.com".to_string()),
                            audience: Some(opts.app_id.clone()),
                            jwks_uri: Some("https://idp.example.com/.well-known/jwks.json".to_string()),
                            verify_signature: true,
                            allow_insecure_http: false,
                            jwks_refresh_seconds: 300,
                            source: JwtTokenSource::default(),
                        },
                    );
                    principal_sources.push(ExtractorSource::JwtClaim {
                        jwt_claim: "sub".to_string(),
                        verifier: "oidc_jwt".to_string(),
                    });
                }
            } else if stype == "apiKey" {
                let loc = scheme.get("in").and_then(|v| v.as_str()).unwrap_or("");
                let key_name = scheme.get("name").and_then(|v| v.as_str()).unwrap_or("");
                if loc == "header" && !key_name.is_empty() {
                    principal_sources.push(ExtractorSource::Header {
                        header: key_name.to_string(),
                    });
                } else if loc == "cookie" && !key_name.is_empty() {
                    principal_sources.push(ExtractorSource::Cookie {
                        cookie: key_name.to_string(),
                    });
                }
            }
        }
    }

    // Always include X-User-Id fallback so local testing works out of the box
    if !principal_sources
        .iter()
        .any(|s| matches!(s, ExtractorSource::Header { header } if header.eq_ignore_ascii_case("X-User-Id")))
    {
        principal_sources.push(ExtractorSource::Header {
            header: "X-User-Id".to_string(),
        });
    }

    let mut routes = Vec::new();
    let mut bypass_paths = vec!["/healthz".to_string(), "/readyz".to_string()];
    let mut used_names = std::collections::HashSet::new();
    used_names.insert("health_and_public".to_string());

    let mut sorted_paths: Vec<(&String, &Value)> = paths_obj.iter().collect();
    // Put static paths before parameterized paths for predictable declaration order
    sorted_paths.sort_by_key(|(p, _)| (p.contains('{'), (*p).clone()));

    for (raw_path, path_item) in sorted_paths {
        let Some(ops) = path_item.as_object() else {
            continue;
        };

        let lower = raw_path.to_ascii_lowercase();
        if lower.contains("health")
            || lower.contains("ready")
            || lower.contains("metrics")
            || lower.contains("swagger")
            || lower.contains("openapi")
        {
            if !bypass_paths.contains(raw_path) {
                bypass_paths.push(raw_path.clone());
            }
            continue;
        }

        let mut methods = Vec::new();
        let mut method_map = HashMap::new();
        for m in ["get", "post", "put", "patch", "delete"] {
            if ops.contains_key(m) {
                let upper = m.to_ascii_uppercase();
                let action = match upper.as_str() {
                    "GET" => "View",
                    "POST" => "Create",
                    "PUT" | "PATCH" => "Update",
                    "DELETE" => "Delete",
                    _ => "Access",
                };
                methods.push(upper.clone());
                method_map.insert(upper, action.to_string());
            }
        }

        if methods.is_empty() {
            continue;
        }

        let route_name = unique_route_name(raw_path, &mut used_names);
        let (res_type, res_id_spec) = infer_resource_from_path(raw_path);

        let action_spec = if method_map.len() == 1 {
            let only_action = method_map.values().next().cloned().unwrap();
            ExtractorSpec::Single(ExtractorSource::Literal {
                literal: only_action,
            })
        } else {
            ExtractorSpec::Single(ExtractorSource::MethodMap { method_map })
        };

        routes.push(RouteConfig {
            name: route_name,
            methods,
            path: Some(raw_path.clone()),
            paths: Vec::new(),
            authz: RouteAuthzMode::Enforce,
            app_id: None,
            tenant_id: None,
            principal: None,
            action: Some(action_spec),
            resource: Some(ResourceSpec {
                entity_type: Some(ExtractorSpec::Single(ExtractorSource::Literal {
                    literal: res_type,
                })),
                id: Some(res_id_spec),
                parents: Vec::new(),
                attributes: HashMap::new(),
            }),
            batch: None,
            graphql: None,
            context: HashMap::new(),
        });
    }

    // Prepend bypass route and append fail-closed catch-all
    routes.insert(
        0,
        RouteConfig {
            name: "health_and_public".to_string(),
            methods: vec!["GET".to_string()],
            path: None,
            paths: bypass_paths,
            authz: RouteAuthzMode::Bypass,
            app_id: None,
            tenant_id: None,
            principal: None,
            action: None,
            resource: None,
            batch: None,
            graphql: None,
            context: HashMap::new(),
        },
    );

    routes.push(RouteConfig {
        name: "fallback_deny".to_string(),
        methods: Vec::new(),
        path: None,
        paths: vec!["/*".to_string()],
        authz: RouteAuthzMode::Deny,
        app_id: None,
        tenant_id: None,
        principal: None,
        action: None,
        resource: None,
        batch: None,
        graphql: None,
        context: HashMap::new(),
    });

    let cfg = ProxyConfig {
        version: "1".to_string(),
        server: ServerConfig::default(),
        upstream: UpstreamConfig {
            port: Some(opts.upstream_port),
            inject_headers: InjectHeadersConfig {
                decision: Some("X-Sentinel-Decision".to_string()),
                policy_version: Some("X-Sentinel-Policy-Version".to_string()),
                principal_id: Some("X-Sentinel-Principal-Id".to_string()),
                tenant_id: None,
            },
            ..UpstreamConfig::default()
        },
        sentinel: SentinelConfig {
            mode: SentinelMode::Remote,
            transport: PdpTransport::Grpc,
            endpoint: "http://sentinel-pdp-grpc-headless:8081".to_string(),
            app_id: Some(opts.app_id),
            api_key: Some("${SENTINEL_API_KEY}".to_string()),
            timeout_ms: 500,
            on_pdp_error: OnPdpError::Deny,
            enforcement_mode: EnforcementMode::Enforce,
            cache: CacheConfig::default(),
            embedded: EmbeddedCedarConfig::default(),
        },
        jwt_verifiers,
        defaults: DefaultsConfig {
            app_id: None,
            tenant_id: Some(ExtractorSpec::Full(FullExtractorSpec {
                sources: vec![
                    ExtractorSource::Header {
                        header: "X-Tenant-Id".to_string(),
                    },
                    ExtractorSource::Query {
                        query: "tenant".to_string(),
                    },
                ],
                transforms: vec![Transform::Simple(SimpleTransform::Trim)],
                required: Some(false),
                on_missing_status: None,
            })),
            principal: Some(PrincipalSpec {
                entity_type: Some(ExtractorSpec::Single(ExtractorSource::Literal {
                    literal: "User".to_string(),
                })),
                id: Some(ExtractorSpec::Full(FullExtractorSpec {
                    sources: principal_sources,
                    transforms: vec![Transform::Simple(SimpleTransform::Trim)],
                    required: Some(true),
                    on_missing_status: Some(401),
                })),
                roles: Some(ExtractorSpec::Full(FullExtractorSpec {
                    sources: vec![ExtractorSource::Header {
                        header: "X-User-Roles".to_string(),
                    }],
                    transforms: vec![
                        Transform::Split {
                            split: ",".to_string(),
                        },
                        Transform::Simple(SimpleTransform::Trim),
                    ],
                    required: Some(false),
                    on_missing_status: None,
                })),
                attributes: HashMap::new(),
            }),
            context: HashMap::new(),
        },
        routes,
        telemetry: TelemetryConfig::default(),
    };

    // Self-validate before emitting!
    validate_config(&cfg).context("Generated config failed self-validation")?;
    RouteMatcher::compile(&cfg.routes).context("Generated routes failed matcher compilation")?;

    let yaml = format!(
        "# Generated by `sentinel-proxy init --from-openapi {}`\n# Review resource types, Cedar action names, and JWT verifier settings before production use.\n{}",
        opts.from_openapi,
        serde_yaml_ng::to_string(&cfg)?
    );

    if let Some(out_path) = opts.output {
        std::fs::write(&out_path, &yaml)
            .with_context(|| format!("Failed to write {}", out_path.display()))?;
        println!(
            "Generated valid sentinel-proxy config at {} ({} routes)",
            out_path.display(),
            cfg.routes.len()
        );
    }

    Ok(yaml)
}

fn infer_resource_from_path(path: &str) -> (String, ExtractorSpec) {
    let segments: Vec<&str> = path.split('/').filter(|s| !s.is_empty()).collect();
    let mut last_noun = "Resource".to_string();
    let mut last_param: Option<String> = None;

    for seg in &segments {
        if let Some(param) = seg.strip_prefix('{').and_then(|s| s.strip_suffix('}')) {
            last_param = Some(param.to_string());
        } else if !matches!(seg.to_ascii_lowercase().as_str(), "api" | "v1" | "v2" | "v3") {
            last_noun = singularize_pascal(seg);
        }
    }

    let id_spec = if let Some(param) = last_param {
        ExtractorSpec::Single(ExtractorSource::PathParam { path_param: param })
    } else {
        ExtractorSpec::Single(ExtractorSource::Literal {
            literal: last_noun.to_ascii_lowercase(),
        })
    };

    (last_noun, id_spec)
}

fn singularize_pascal(seg: &str) -> String {
    let trimmed = seg.strip_suffix('s').filter(|s| s.len() > 2).unwrap_or(seg);
    let mut out = String::new();
    for part in trimmed.split(['-', '_']) {
        let mut chars = part.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.push_str(&chars.as_str().to_ascii_lowercase());
        }
    }
    if out.is_empty() {
        "Resource".to_string()
    } else {
        out
    }
}

fn unique_route_name(path: &str, used: &mut std::collections::HashSet<String>) -> String {
    let base: String = path
        .trim_matches('/')
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_lowercase()
            } else {
                '_'
            }
        })
        .collect::<String>()
        .split('_')
        .filter(|s| !s.is_empty())
        .collect::<Vec<_>>()
        .join("_");
    let base = if base.is_empty() {
        "root".to_string()
    } else {
        base
    };
    let mut candidate = base.clone();
    let mut n = 2usize;
    while !used.insert(candidate.clone()) {
        candidate = format!("{base}_{n}");
        n += 1;
    }
    candidate
}
