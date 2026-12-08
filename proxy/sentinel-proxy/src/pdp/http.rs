use crate::config::is_valid_app_id;
use crate::config::model::{BatchRequire, SentinelConfig};
use crate::extractor::{CheckCanBatchInput, CheckCanInput};
use crate::pdp::{PdpClient, PdpDecision};
use anyhow::{anyhow, Context, Result};
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::time::Duration;

pub struct HttpPdpClient {
    http: reqwest::Client,
    base_url: String,
    api_key: Option<String>,
}

impl HttpPdpClient {
    pub fn new(cfg: &SentinelConfig) -> Result<Self> {
        let http = reqwest::Client::builder()
            .timeout(Duration::from_millis(cfg.timeout_ms))
            .pool_max_idle_per_host(32)
            .build()
            .context("Failed to create HTTP PDP client")?;

        Ok(Self {
            http,
            base_url: cfg.endpoint.trim_end_matches('/').to_string(),
            api_key: cfg.api_key.clone().filter(|s| !s.is_empty()),
        })
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpPrincipal<'a> {
    #[serde(rename = "type")]
    entity_type: &'a str,
    id: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    roles: &'a Vec<String>,
    #[serde(skip_serializing_if = "Map::is_empty")]
    attributes: &'a Map<String, Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpEntityRef<'a> {
    #[serde(rename = "type")]
    entity_type: &'a str,
    id: &'a str,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpResource<'a> {
    #[serde(rename = "type")]
    entity_type: &'a str,
    id: &'a str,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    parents: Vec<HttpEntityRef<'a>>,
    #[serde(skip_serializing_if = "Map::is_empty")]
    attributes: &'a Map<String, Value>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpCanRequest<'a> {
    principal: HttpPrincipal<'a>,
    action: &'a str,
    resource: HttpResource<'a>,
    #[serde(skip_serializing_if = "Map::is_empty")]
    context: &'a Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant_id: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HttpCanResponse {
    allowed: bool,
    #[serde(default)]
    policy_version: i64,
    #[serde(default)]
    determining_policies: Vec<String>,
    #[serde(default)]
    evaluation_duration_ms: f64,
    #[serde(default)]
    policy_id: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpCanBatchItem<'a> {
    correlation_id: &'a str,
    action: &'a str,
    resource: HttpResource<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct HttpCanBatchRequest<'a> {
    principal: HttpPrincipal<'a>,
    items: Vec<HttpCanBatchItem<'a>>,
    #[serde(skip_serializing_if = "Map::is_empty")]
    context: &'a Map<String, Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tenant_id: Option<&'a str>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HttpCanBatchItemResult {
    allowed: bool,
    #[serde(default)]
    determining_policies: Vec<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct HttpCanBatchResponse {
    #[serde(default)]
    policy_version: i64,
    #[serde(default)]
    results: Vec<HttpCanBatchItemResult>,
    #[serde(default)]
    evaluation_duration_ms: f64,
    #[serde(default)]
    policy_id: String,
}

#[async_trait]
impl PdpClient for HttpPdpClient {
    async fn check_can(
        &self,
        input: &CheckCanInput,
        traceparent: Option<&str>,
    ) -> Result<PdpDecision> {
        if !is_valid_app_id(&input.app_id) {
            return Err(anyhow!("Invalid app_id '{}' rejected", input.app_id));
        }
        let url = format!("{}/api/v1/apps/{}/authorize/can", self.base_url, input.app_id);

        let body = HttpCanRequest {
            principal: HttpPrincipal {
                entity_type: &input.principal.entity_type,
                id: &input.principal.id,
                roles: &input.principal.roles,
                attributes: &input.principal.attributes,
            },
            action: &input.action,
            resource: HttpResource {
                entity_type: &input.resource.entity_type,
                id: &input.resource.id,
                parents: input
                    .resource
                    .parents
                    .iter()
                    .map(|p| HttpEntityRef {
                        entity_type: &p.entity_type,
                        id: &p.id,
                    })
                    .collect(),
                attributes: &input.resource.attributes,
            },
            context: &input.context,
            tenant_id: input.tenant_id.as_deref(),
        };

        let mut req = self.http.post(&url).json(&body);
        if let Some(key) = &self.api_key {
            req = req.header("X-API-Key", key);
        }
        if let Some(tp) = traceparent {
            req = req.header("traceparent", tp);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("HTTP PDP request to {url} failed"))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("HTTP PDP returned {status}: {err_body}"));
        }

        let parsed: HttpCanResponse = resp.json().await.context("Failed to parse HTTP PDP JSON")?;
        Ok(PdpDecision {
            allowed: parsed.allowed,
            policy_version: parsed.policy_version,
            policy_id: if parsed.policy_id.is_empty() {
                "default".to_string()
            } else {
                parsed.policy_id
            },
            determining_policies: parsed.determining_policies,
            evaluation_duration_ms: parsed.evaluation_duration_ms,
            cached: false,
        })
    }

    async fn check_can_batch(
        &self,
        input: &CheckCanBatchInput,
        traceparent: Option<&str>,
    ) -> Result<PdpDecision> {
        if !is_valid_app_id(&input.app_id) {
            return Err(anyhow!("Invalid app_id '{}' rejected", input.app_id));
        }
        let url = format!(
            "{}/api/v1/apps/{}/authorize/can-batch",
            self.base_url, input.app_id
        );

        let body = HttpCanBatchRequest {
            principal: HttpPrincipal {
                entity_type: &input.principal.entity_type,
                id: &input.principal.id,
                roles: &input.principal.roles,
                attributes: &input.principal.attributes,
            },
            items: input
                .items
                .iter()
                .map(|i| HttpCanBatchItem {
                    correlation_id: &i.correlation_id,
                    action: &i.action,
                    resource: HttpResource {
                        entity_type: &i.resource.entity_type,
                        id: &i.resource.id,
                        parents: Vec::new(),
                        attributes: &i.resource.attributes,
                    },
                })
                .collect(),
            context: &input.context,
            tenant_id: input.tenant_id.as_deref(),
        };

        let mut req = self.http.post(&url).json(&body);
        if let Some(key) = &self.api_key {
            req = req.header("X-API-Key", key);
        }
        if let Some(tp) = traceparent {
            req = req.header("traceparent", tp);
        }

        let resp = req
            .send()
            .await
            .with_context(|| format!("HTTP PDP batch request to {url} failed"))?;

        if !resp.status().is_success() {
            let status = resp.status();
            let err_body = resp.text().await.unwrap_or_default();
            return Err(anyhow!("HTTP PDP batch returned {status}: {err_body}"));
        }

        let parsed: HttpCanBatchResponse = resp
            .json()
            .await
            .context("Failed to parse HTTP PDP batch JSON")?;

        let allowed = match input.require {
            BatchRequire::All => {
                !parsed.results.is_empty() && parsed.results.iter().all(|r| r.allowed)
            }
            BatchRequire::Any => parsed.results.iter().any(|r| r.allowed),
        };

        let determining_policies = parsed
            .results
            .into_iter()
            .flat_map(|r| r.determining_policies)
            .collect();

        Ok(PdpDecision {
            allowed,
            policy_version: parsed.policy_version,
            policy_id: if parsed.policy_id.is_empty() {
                "default".to_string()
            } else {
                parsed.policy_id
            },
            determining_policies,
            evaluation_duration_ms: parsed.evaluation_duration_ms,
            cached: false,
        })
    }
}
