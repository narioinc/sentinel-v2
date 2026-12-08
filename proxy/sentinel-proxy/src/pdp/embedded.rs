use crate::config::model::{BatchRequire, SentinelConfig};
use crate::extractor::{CheckCanBatchInput, CheckCanInput, PrincipalCheckInput, ResourceCheckInput};
use crate::pdp::{PdpClient, PdpDecision};
use anyhow::{anyhow, Context, Result};
use arc_swap::ArcSwap;
use async_trait::async_trait;
use cedar_policy::{Authorizer, Context as CedarContext, Decision, Entities, EntityUid, PolicySet, Request, Schema};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::{HashMap, HashSet};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{info, warn};

#[derive(Clone)]
struct EmbeddedSnapshot {
    namespace: String,
    policy_id: String,
    policy_version: i64,
    policy_set: PolicySet,
    schema: Option<Schema>,
    /// Map of (entity_type_bare, attr_name) -> target_entity_type_qualified parsed from Cedar schema
    entity_ref_attrs: HashMap<(String, String), String>,
    /// Base PIP entities synced from Sentinel Control Plane
    base_entities: Vec<SyncedEntity>,
    /// Synced role grants: (principal_type_bare, principal_id) -> Vec<role_name>
    role_grants: HashMap<(String, String), Vec<String>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncedEntity {
    entity_type: String,
    entity_id: String,
    #[serde(default)]
    parents: Option<Vec<SyncedParent>>,
    #[serde(default)]
    attributes: Option<Map<String, Value>>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
struct SyncedParent {
    #[serde(alias = "entityType", alias = "type")]
    entity_type: String,
    #[serde(alias = "entityId", alias = "id")]
    entity_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicySummaryDto {
    policy_id: String,
    active_version: Option<i64>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct PolicyVersionDto {
    namespace: String,
    version: i64,
    schema: Option<String>,
    policies: String,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct RoleGrantDto {
    principal_type: String,
    principal_id: String,
    role_name: String,
    #[serde(default)]
    is_active: Option<bool>,
}

pub struct EmbeddedCedarPdpClient {
    snapshot: Arc<ArcSwap<Option<EmbeddedSnapshot>>>,
}

impl EmbeddedCedarPdpClient {
    pub async fn new(cfg: &SentinelConfig) -> Result<Self> {
        let snapshot = Arc::new(ArcSwap::from_pointee(None));

        // Offline / static policy mode (useful for unit tests & air-gapped bundles)
        if let Some(static_policies) = &cfg.embedded.static_policies {
            let policy_set = PolicySet::from_str(static_policies)
                .map_err(|e| anyhow!("Failed to parse embedded static_policies: {e}"))?;
            let namespace = cfg.embedded.static_namespace.clone().unwrap_or_default();
            let base_entities: Vec<SyncedEntity> =
                if let Some(raw) = &cfg.embedded.static_entities_json {
                    serde_json::from_str(raw).context("Invalid static_entities_json")?
                } else {
                    Vec::new()
                };
            snapshot.store(Arc::new(Some(EmbeddedSnapshot {
                namespace,
                policy_id: cfg.embedded.policy_id.clone(),
                policy_version: 1,
                policy_set,
                schema: None,
                entity_ref_attrs: HashMap::new(),
                base_entities,
                role_grants: HashMap::new(),
            })));
            return Ok(Self { snapshot });
        }

        let control_url = cfg
            .embedded
            .control_plane_url
            .clone()
            .filter(|s| !s.trim().is_empty())
            .unwrap_or_else(|| cfg.endpoint.clone())
            .trim_end_matches('/')
            .to_string();

        let app_id = cfg
            .app_id
            .clone()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| anyhow!("sentinel.app_id is required when sentinel.mode == embedded"))?;

        let api_key = cfg.api_key.clone().filter(|s| !s.is_empty());
        let policy_id = cfg.embedded.policy_id.clone();
        let sync_interval = Duration::from_secs(cfg.embedded.sync_interval_seconds.max(2));

        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .context("Failed to create HTTP client for embedded Cedar sync")?;

        // Initial synchronous fetch so the sidecar is immediately ready to authorize locally
        let initial = fetch_snapshot(&http, &control_url, &app_id, &policy_id, api_key.as_deref())
            .await
            .context("Initial embedded Cedar policy sync from Sentinel Control Plane failed")?;

        info!(
            app_id = %app_id,
            policy_id = %initial.policy_id,
            policy_version = initial.policy_version,
            entities = initial.base_entities.len(),
            "Embedded Cedar Edge Mode initialized (local in-process evaluation active)"
        );
        snapshot.store(Arc::new(Some(initial)));

        // Background periodic sync — if Sentinel Control Plane is unreachable, keep serving last good snapshot!
        let snap_bg = snapshot.clone();
        tokio::spawn(async move {
            let mut ticker = tokio::time::interval(sync_interval);
            ticker.tick().await; // skip immediate first tick
            loop {
                ticker.tick().await;
                match fetch_snapshot(&http, &control_url, &app_id, &policy_id, api_key.as_deref())
                    .await
                {
                    Ok(fresh) => {
                        let prev_ver = snap_bg
                            .load()
                            .as_ref()
                            .as_ref()
                            .map(|s| s.policy_version)
                            .unwrap_or(-1);
                        if fresh.policy_version != prev_ver {
                            info!(
                                app_id = %app_id,
                                old_version = prev_ver,
                                new_version = fresh.policy_version,
                                "Embedded Cedar synced updated policy bundle"
                            );
                        }
                        snap_bg.store(Arc::new(Some(fresh)));
                    }
                    Err(e) => {
                        warn!(
                            app_id = %app_id,
                            error = %e,
                            "Embedded Cedar background sync failed; continuing with last good local snapshot"
                        );
                    }
                }
            }
        });

        Ok(Self { snapshot })
    }

    fn evaluate_single(
        &self,
        snap: &EmbeddedSnapshot,
        principal: &PrincipalCheckInput,
        action: &str,
        resource: &ResourceCheckInput,
        context_map: &Map<String, Value>,
    ) -> Result<PdpDecision> {
        let t0 = Instant::now();

        let principal_uid = qualify_uid(&snap.namespace, &principal.entity_type, &principal.id)?;
        let action_uid = qualify_uid(&snap.namespace, "Action", action)?;
        let resource_uid = qualify_uid(&snap.namespace, &resource.entity_type, &resource.id)?;

        let cedar_ctx = if context_map.is_empty() {
            CedarContext::empty()
        } else {
            CedarContext::from_json_value(Value::Object(context_map.clone()), None)
                .map_err(|e| anyhow!("Invalid Cedar context JSON: {e}"))?
        };

        let entities = build_entities(snap, principal, resource)?;
        let req = Request::new(
            principal_uid,
            action_uid,
            resource_uid,
            cedar_ctx,
            snap.schema.as_ref(),
        )
        .map_err(|e| anyhow!("Cedar request construction/validation failed: {e}"))?;

        let authorizer = Authorizer::new();
        let resp = authorizer.is_authorized(&req, &snap.policy_set, &entities);
        let allowed = resp.decision() == Decision::Allow;
        let determining_policies = resp
            .diagnostics()
            .reason()
            .map(|id| id.to_string())
            .collect();

        Ok(PdpDecision {
            allowed,
            policy_version: snap.policy_version,
            policy_id: snap.policy_id.clone(),
            determining_policies,
            evaluation_duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
            cached: false,
        })
    }
}

#[async_trait]
impl PdpClient for EmbeddedCedarPdpClient {
    async fn check_can(
        &self,
        input: &CheckCanInput,
        _traceparent: Option<&str>,
    ) -> Result<PdpDecision> {
        let guard = self.snapshot.load();
        let snap = guard
            .as_ref()
            .as_ref()
            .ok_or_else(|| anyhow!("Embedded Cedar snapshot not loaded"))?;
        self.evaluate_single(snap, &input.principal, &input.action, &input.resource, &input.context)
    }

    async fn check_can_batch(
        &self,
        input: &CheckCanBatchInput,
        _traceparent: Option<&str>,
    ) -> Result<PdpDecision> {
        let guard = self.snapshot.load();
        let snap = guard
            .as_ref()
            .as_ref()
            .ok_or_else(|| anyhow!("Embedded Cedar snapshot not loaded"))?;

        let t0 = Instant::now();
        let mut results = Vec::with_capacity(input.items.len());
        let mut policies = Vec::new();
        for item in &input.items {
            let dec = self.evaluate_single(
                snap,
                &input.principal,
                &item.action,
                &item.resource,
                &input.context,
            )?;
            results.push(dec.allowed);
            policies.extend(dec.determining_policies);
        }

        let allowed = match input.require {
            BatchRequire::All => !results.is_empty() && results.iter().all(|&a| a),
            BatchRequire::Any => results.iter().any(|&a| a),
        };

        Ok(PdpDecision {
            allowed,
            policy_version: snap.policy_version,
            policy_id: snap.policy_id.clone(),
            determining_policies: policies,
            evaluation_duration_ms: t0.elapsed().as_secs_f64() * 1000.0,
            cached: false,
        })
    }
}

async fn fetch_snapshot(
    http: &reqwest::Client,
    base_url: &str,
    app_id: &str,
    policy_id: &str,
    api_key: Option<&str>,
) -> Result<EmbeddedSnapshot> {
    let apply_auth = |mut rb: reqwest::RequestBuilder| {
        if let Some(k) = api_key {
            if k.starts_with("snt_") {
                rb = rb.header("X-API-Key", k);
            } else {
                rb = rb.header("X-Platform-Admin-Key", k);
            }
        }
        rb
    };

    // 1. Discover active version for policy_id
    let policies: Vec<PolicySummaryDto> = apply_auth(
        http.get(format!("{base_url}/api/v1/apps/{app_id}/policies")),
    )
    .send()
    .await?
    .error_for_status()?
    .json()
    .await?;

    let active_ver = policies
        .iter()
        .find(|p| p.policy_id == policy_id)
        .and_then(|p| p.active_version)
        .ok_or_else(|| anyhow!("No active version found for policy '{policy_id}' in '{app_id}'"))?;

    // 2. Fetch policy version text + schema
    let pv: PolicyVersionDto = apply_auth(http.get(format!(
        "{base_url}/api/v1/apps/{app_id}/policies/{policy_id}/versions/{active_ver}"
    )))
    .send()
    .await?
    .error_for_status()?
    .json()
    .await?;

    let policy_set = PolicySet::from_str(&pv.policies)
        .map_err(|e| anyhow!("Failed to compile Cedar policies v{}: {e}", pv.version))?;

    let entity_ref_attrs = pv
        .schema
        .as_deref()
        .map(|s| extract_entity_ref_attrs(s, &pv.namespace))
        .unwrap_or_default();

    let schema = pv
        .schema
        .as_deref()
        .filter(|s| !s.trim().is_empty())
        .and_then(|s| Schema::from_cedarschema_str(s).ok().map(|(sc, _)| sc));

    // 3. Fetch PIP entities (best-effort if key only has policy read)
    let base_entities: Vec<SyncedEntity> = match apply_auth(
        http.get(format!("{base_url}/api/v1/apps/{app_id}/entities")),
    )
    .send()
    .await
    {
        Ok(resp) if resp.status().is_success() => resp.json().await.unwrap_or_default(),
        _ => Vec::new(),
    };

    // 4. Fetch active role grants (best-effort)
    let mut role_grants: HashMap<(String, String), Vec<String>> = HashMap::new();
    if let Ok(resp) = apply_auth(
        http.get(format!("{base_url}/api/v1/apps/{app_id}/role-grants")),
    )
    .send()
    .await
    {
        if resp.status().is_success() {
            if let Ok(grants) = resp.json::<Vec<RoleGrantDto>>().await {
                for g in grants {
                    if g.is_active.unwrap_or(true) {
                        role_grants
                            .entry((g.principal_type, g.principal_id))
                            .or_default()
                            .push(g.role_name);
                    }
                }
            }
        }
    }

    Ok(EmbeddedSnapshot {
        namespace: pv.namespace,
        policy_id: policy_id.to_string(),
        policy_version: pv.version,
        policy_set,
        schema,
        entity_ref_attrs,
        base_entities,
        role_grants,
    })
}

fn qualify_type(ns: &str, raw_type: &str) -> String {
    if ns.is_empty() || raw_type.contains("::") {
        raw_type.to_string()
    } else {
        format!("{ns}::{raw_type}")
    }
}

fn qualify_uid(ns: &str, raw_type: &str, id: &str) -> Result<EntityUid> {
    let qtype = qualify_type(ns, raw_type);
    let escaped = id.replace('\\', "\\\\").replace('"', "\\\"");
    EntityUid::from_str(&format!("{qtype}::\"{escaped}\""))
        .map_err(|e| anyhow!("Invalid Cedar EntityUid {qtype}::\"{id}\": {e}"))
}

fn build_entities(
    snap: &EmbeddedSnapshot,
    principal: &PrincipalCheckInput,
    resource: &ResourceCheckInput,
) -> Result<Entities> {
    let mut by_key: HashMap<(String, String), Value> = HashMap::new();
    let mut roles_needed: HashSet<String> = HashSet::new();

    // 1. Seed base PIP entities
    for ent in &snap.base_entities {
        let qtype = qualify_type(&snap.namespace, &ent.entity_type);
        let parents: Vec<Value> = ent
            .parents
            .as_deref()
            .unwrap_or(&[])
            .iter()
            .map(|p| {
                json!({
                    "type": qualify_type(&snap.namespace, &p.entity_type),
                    "id": p.entity_id
                })
            })
            .collect();
        let attrs = convert_attrs(
            snap,
            &ent.entity_type,
            ent.attributes.as_ref(),
        );
        by_key.insert(
            (qtype.clone(), ent.entity_id.clone()),
            json!({
                "uid": { "type": qtype, "id": ent.entity_id },
                "attrs": attrs,
                "parents": parents,
            }),
        );
    }

    // 2. Principal entity (merging synced PIP roles + transient request roles & attrs)
    let p_qtype = qualify_type(&snap.namespace, &principal.entity_type);
    let mut p_parents: Vec<Value> = Vec::new();
    let mut all_roles: HashSet<String> = principal.roles.iter().cloned().collect();
    if let Some(synced) = snap
        .role_grants
        .get(&(principal.entity_type.clone(), principal.id.clone()))
    {
        for r in synced {
            all_roles.insert(r.clone());
        }
    }
    let role_qtype = qualify_type(&snap.namespace, "Role");
    for role in &all_roles {
        roles_needed.insert(role.clone());
        p_parents.push(json!({ "type": role_qtype, "id": role }));
    }
    let p_attrs = convert_attrs(snap, &principal.entity_type, Some(&principal.attributes));
    by_key.insert(
        (p_qtype.clone(), principal.id.clone()),
        json!({
            "uid": { "type": p_qtype, "id": principal.id },
            "attrs": p_attrs,
            "parents": p_parents,
        }),
    );

    // Ensure every referenced Role entity exists in the store
    for role in roles_needed {
        by_key
            .entry((role_qtype.clone(), role.clone()))
            .or_insert_with(|| {
                json!({
                    "uid": { "type": role_qtype, "id": role },
                    "attrs": {},
                    "parents": [],
                })
            });
    }

    // 3. Resource entity (merge request transient attrs/parents on top of synced PIP entity!)
    let r_qtype = qualify_type(&snap.namespace, &resource.entity_type);
    let key = (r_qtype.clone(), resource.id.clone());
    let mut merged_attrs = by_key
        .get(&key)
        .and_then(|v| v.get("attrs"))
        .and_then(|v| v.as_object())
        .cloned()
        .unwrap_or_default();
    let req_r_attrs = convert_attrs(snap, &resource.entity_type, Some(&resource.attributes));
    for (k, v) in req_r_attrs {
        merged_attrs.insert(k, v);
    }

    let mut merged_parents = by_key
        .get(&key)
        .and_then(|v| v.get("parents"))
        .and_then(|v| v.as_array())
        .cloned()
        .unwrap_or_default();
    for p in &resource.parents {
        let pt = qualify_type(&snap.namespace, &p.entity_type);
        merged_parents.push(json!({ "type": pt, "id": p.id }));
        by_key.entry((pt.clone(), p.id.clone())).or_insert_with(|| {
            json!({
                "uid": { "type": pt, "id": p.id },
                "attrs": {},
                "parents": [],
            })
        });
    }

    by_key.insert(
        key,
        json!({
            "uid": { "type": r_qtype, "id": resource.id },
            "attrs": merged_attrs,
            "parents": merged_parents,
        }),
    );

    let list: Vec<Value> = by_key.into_values().collect();
    Entities::from_json_value(Value::Array(list), snap.schema.as_ref())
        .map_err(|e| anyhow!("Failed to construct Cedar Entities store: {e}"))
}

fn convert_attrs(
    snap: &EmbeddedSnapshot,
    entity_type_bare: &str,
    attrs_opt: Option<&Map<String, Value>>,
) -> Map<String, Value> {
    let mut out = Map::new();
    let Some(attrs) = attrs_opt else {
        return out;
    };
    let bare = entity_type_bare
        .rsplit("::")
        .next()
        .unwrap_or(entity_type_bare);
    for (k, v) in attrs {
        if let (Some(target_qtype), Some(str_id)) =
            (snap.entity_ref_attrs.get(&(bare.to_string(), k.clone())), v.as_str())
        {
            out.insert(
                k.clone(),
                json!({ "__entity": { "type": target_qtype, "id": str_id } }),
            );
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

/// Lightweight parser for Cedar schema entity-reference attributes (e.g. `entity Asset { owner: User, ... }`)
/// so plain string PIP attributes like `"owner": "alice"` are wrapped as Cedar EntityRefs.
fn extract_entity_ref_attrs(schema_text: &str, namespace: &str) -> HashMap<(String, String), String> {
    let mut map = HashMap::new();
    let entity_re = regex::Regex::new(r"entity\s+([A-Za-z0-9_]+)[^{;]*\{([^}]*)\}").unwrap();
    let attr_re = regex::Regex::new(r"([A-Za-z0-9_]+)\s*\??:\s*([A-Za-z0-9_:]+)").unwrap();

    for caps in entity_re.captures_iter(schema_text) {
        let entity_name = caps[1].to_string();
        let body = &caps[2];
        for ac in attr_re.captures_iter(body) {
            let attr_name = ac[1].to_string();
            let attr_type = &ac[2];
            if !matches!(attr_type, "String" | "Long" | "Bool" | "Set" | "Record" | "ipaddr" | "decimal") {
                map.insert(
                    (entity_name.clone(), attr_name),
                    qualify_type(namespace, attr_type),
                );
            }
        }
    }
    map
}
