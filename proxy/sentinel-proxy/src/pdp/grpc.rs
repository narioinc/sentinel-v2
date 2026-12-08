use crate::config::model::{BatchRequire, SentinelConfig};
use crate::extractor::{CheckCanBatchInput, CheckCanInput};
use crate::pdp::proto::authz_data_plane_client::AuthzDataPlaneClient;
use crate::pdp::proto::{
    DataPlaneCanBatchItem, DataPlaneCanBatchRequest, DataPlaneCanRequest, GrpcEntityRef,
    PrincipalInput, ResourceInput,
};
use crate::pdp::{PdpClient, PdpDecision};
use anyhow::{Context, Result};
use async_trait::async_trait;
use std::time::Duration;
use tonic::metadata::MetadataValue;
use tonic::transport::{Channel, Endpoint};
use tonic::Request;

pub struct GrpcPdpClient {
    channel: Channel,
    api_key: Option<String>,
    timeout: Duration,
}

impl GrpcPdpClient {
    pub async fn connect(cfg: &SentinelConfig) -> Result<Self> {
        let timeout = Duration::from_millis(cfg.timeout_ms);
        let endpoint = Endpoint::from_shared(cfg.endpoint.clone())
            .with_context(|| format!("Invalid gRPC endpoint '{}'", cfg.endpoint))?
            .connect_timeout(timeout)
            .timeout(timeout)
            .tcp_nodelay(true)
            .http2_keep_alive_interval(Duration::from_secs(30))
            .keep_alive_while_idle(true);

        // connect_lazy allows the sidecar to boot cleanly even if Sentinel PDP starts slightly after.
        let channel = endpoint.connect_lazy();

        Ok(Self {
            channel,
            api_key: cfg.api_key.clone().filter(|s| !s.is_empty()),
            timeout,
        })
    }

    fn decorate_request<T>(&self, mut req: Request<T>, traceparent: Option<&str>) -> Request<T> {
        req.set_timeout(self.timeout);
        if let Some(key) = &self.api_key {
            if let Ok(val) = MetadataValue::try_from(key.as_str()) {
                req.metadata_mut().insert("x-api-key", val);
            }
        }
        if let Some(tp) = traceparent {
            if let Ok(val) = MetadataValue::try_from(tp) {
                req.metadata_mut().insert("traceparent", val);
            }
        }
        req
    }
}

#[async_trait]
impl PdpClient for GrpcPdpClient {
    async fn check_can(
        &self,
        input: &CheckCanInput,
        traceparent: Option<&str>,
    ) -> Result<PdpDecision> {
        let mut client = AuthzDataPlaneClient::new(self.channel.clone());

        let proto_req = DataPlaneCanRequest {
            app_id: input.app_id.clone(),
            principal: Some(PrincipalInput {
                r#type: input.principal.entity_type.clone(),
                id: input.principal.id.clone(),
                roles: input.principal.roles.clone(),
                attributes_json: if input.principal.attributes.is_empty() {
                    String::new()
                } else {
                    serde_json::to_string(&input.principal.attributes)?
                },
            }),
            action: input.action.clone(),
            resource: Some(ResourceInput {
                r#type: input.resource.entity_type.clone(),
                id: input.resource.id.clone(),
                parents: input
                    .resource
                    .parents
                    .iter()
                    .map(|p| GrpcEntityRef {
                        r#type: p.entity_type.clone(),
                        id: p.id.clone(),
                    })
                    .collect(),
                attributes_json: if input.resource.attributes.is_empty() {
                    String::new()
                } else {
                    serde_json::to_string(&input.resource.attributes)?
                },
            }),
            context_json: if input.context.is_empty() {
                String::new()
            } else {
                serde_json::to_string(&input.context)?
            },
            additional_entities_json: String::new(),
            tenant_id: input.tenant_id.clone().unwrap_or_default(),
        };

        let resp = client
            .check_can(self.decorate_request(Request::new(proto_req), traceparent))
            .await
            .context("Sentinel gRPC CheckCan failed")?
            .into_inner();

        Ok(PdpDecision {
            allowed: resp.allowed,
            policy_version: resp.policy_version,
            policy_id: if resp.policy_id.is_empty() {
                "default".to_string()
            } else {
                resp.policy_id
            },
            determining_policies: resp.determining_policies,
            evaluation_duration_ms: resp.evaluation_duration_ms,
            cached: false,
        })
    }

    async fn check_can_batch(
        &self,
        input: &CheckCanBatchInput,
        traceparent: Option<&str>,
    ) -> Result<PdpDecision> {
        let mut client = AuthzDataPlaneClient::new(self.channel.clone());

        let proto_req = DataPlaneCanBatchRequest {
            app_id: input.app_id.clone(),
            principal: Some(PrincipalInput {
                r#type: input.principal.entity_type.clone(),
                id: input.principal.id.clone(),
                roles: input.principal.roles.clone(),
                attributes_json: if input.principal.attributes.is_empty() {
                    String::new()
                } else {
                    serde_json::to_string(&input.principal.attributes)?
                },
            }),
            items: input
                .items
                .iter()
                .map(|item| DataPlaneCanBatchItem {
                    correlation_id: item.correlation_id.clone(),
                    action: item.action.clone(),
                    resource: Some(ResourceInput {
                        r#type: item.resource.entity_type.clone(),
                        id: item.resource.id.clone(),
                        parents: Vec::new(),
                        attributes_json: String::new(),
                    }),
                })
                .collect(),
            context_json: if input.context.is_empty() {
                String::new()
            } else {
                serde_json::to_string(&input.context)?
            },
            additional_entities_json: String::new(),
            tenant_id: input.tenant_id.clone().unwrap_or_default(),
        };

        let resp = client
            .check_can_batch(self.decorate_request(Request::new(proto_req), traceparent))
            .await
            .context("Sentinel gRPC CheckCanBatch failed")?
            .into_inner();

        let allowed = match input.require {
            BatchRequire::All => !resp.results.is_empty() && resp.results.iter().all(|r| r.allowed),
            BatchRequire::Any => resp.results.iter().any(|r| r.allowed),
        };

        let determining_policies = resp
            .results
            .into_iter()
            .flat_map(|r| r.determining_policies)
            .collect();

        Ok(PdpDecision {
            allowed,
            policy_version: resp.policy_version,
            policy_id: if resp.policy_id.is_empty() {
                "default".to_string()
            } else {
                resp.policy_id
            },
            determining_policies,
            evaluation_duration_ms: resp.evaluation_duration_ms,
            cached: false,
        })
    }
}
