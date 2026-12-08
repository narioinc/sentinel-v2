use crate::config::model::RouteConfig;
use anyhow::{Context, Result};
use std::collections::HashMap;

/// Compiled route matcher that preserves YAML declaration order while supporting
/// fast path-parameter capture (`/api/v1/assets/{asset_id}`) and prefix wildcards (`/public/*`).
#[derive(Debug, Clone)]
pub struct RouteMatcher {
    entries: Vec<CompiledRouteEntry>,
}

#[derive(Debug, Clone)]
struct CompiledRouteEntry {
    route_index: usize,
    methods: Vec<String>,
    patterns: Vec<CompiledPattern>,
}

#[derive(Debug, Clone)]
struct CompiledPattern {
    router: matchit::Router<()>,
    /// If the user wrote `/public/*`, also match exact `/public` if needed or matchit `{*rest}`
    exact_catchall_root: Option<String>,
}

#[derive(Debug, Clone)]
pub struct RouteMatch {
    pub route_index: usize,
    pub path_params: HashMap<String, String>,
}

impl RouteMatcher {
    pub fn compile(routes: &[RouteConfig]) -> Result<Self> {
        let mut entries = Vec::with_capacity(routes.len());
        for (idx, route) in routes.iter().enumerate() {
            let methods: Vec<String> = route
                .methods
                .iter()
                .map(|m| m.trim().to_ascii_uppercase())
                .collect();

            let mut patterns = Vec::new();
            for raw_path in route.all_paths() {
                let (matchit_path, catchall_root) = normalize_pattern(&raw_path);
                let mut router = matchit::Router::new();
                router.insert(&matchit_path, ()).with_context(|| {
                    format!(
                        "route '{}': invalid path pattern '{}' (normalized '{}')",
                        route.name, raw_path, matchit_path
                    )
                })?;
                patterns.push(CompiledPattern {
                    router,
                    exact_catchall_root: catchall_root,
                });
            }

            entries.push(CompiledRouteEntry {
                route_index: idx,
                methods,
                patterns,
            });
        }

        Ok(Self { entries })
    }

    pub fn match_request(&self, method: &str, path: &str) -> Option<RouteMatch> {
        let upper_method = method.to_ascii_uppercase();
        for entry in &self.entries {
            if !entry.methods.is_empty() && !entry.methods.iter().any(|m| m == &upper_method) {
                continue;
            }
            for pat in &entry.patterns {
                if let Ok(matched) = pat.router.at(path) {
                    let mut params = HashMap::new();
                    for (k, v) in matched.params.iter() {
                        params.insert(k.to_string(), v.to_string());
                    }
                    return Some(RouteMatch {
                        route_index: entry.route_index,
                        path_params: params,
                    });
                }
                if let Some(root) = &pat.exact_catchall_root {
                    if path == root || (root == "/" && path == "/") {
                        return Some(RouteMatch {
                            route_index: entry.route_index,
                            path_params: HashMap::new(),
                        });
                    }
                }
            }
        }
        None
    }
}

/// Convert friendly wildcard syntax like `/*` or `/public/*` to matchit 0.8 `{*rest}` syntax.
fn normalize_pattern(raw: &str) -> (String, Option<String>) {
    if raw == "/*" {
        return ("/{*rest}".to_string(), Some("/".to_string()));
    }
    if let Some(prefix) = raw.strip_suffix("/*") {
        let root = if prefix.is_empty() {
            "/".to_string()
        } else {
            prefix.to_string()
        };
        return (format!("{prefix}/{{*rest}}"), Some(root));
    }
    (raw.to_string(), None)
}
