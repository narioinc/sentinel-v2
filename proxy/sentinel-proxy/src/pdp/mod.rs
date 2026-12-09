pub mod embedded;
pub mod grpc;
pub mod http;

#[allow(clippy::all, dead_code)]
pub mod proto {
    tonic::include_proto!("platform.authz.v1");
}

use crate::config::model::{PdpTransport, SentinelConfig, SentinelMode};
use crate::extractor::{CheckCanBatchInput, CheckCanInput};
use crate::telemetry::ProxyMetrics;
use anyhow::Result;
use async_trait::async_trait;
use moka::future::Cache;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use std::time::Duration;

#[derive(Debug, Clone)]
pub struct PdpDecision {
    pub allowed: bool,
    pub policy_version: i64,
    pub policy_id: String,
    pub determining_policies: Vec<String>,
    pub evaluation_duration_ms: f64,
    pub cached: bool,
}

#[async_trait]
pub trait PdpClient: Send + Sync {
    async fn check_can(
        &self,
        input: &CheckCanInput,
        traceparent: Option<&str>,
    ) -> Result<PdpDecision>;

    async fn check_can_batch(
        &self,
        input: &CheckCanBatchInput,
        traceparent: Option<&str>,
    ) -> Result<PdpDecision>;
}

pub struct CachingPdpClient {
    inner: Arc<dyn PdpClient>,
    cache: Option<Cache<String, PdpDecision>>,
    metrics: Arc<ProxyMetrics>,
}

impl CachingPdpClient {
    pub fn new(
        inner: Arc<dyn PdpClient>,
        cfg: &SentinelConfig,
        metrics: Arc<ProxyMetrics>,
    ) -> Self {
        let cache = if cfg.cache.enabled {
            Some(
                Cache::builder()
                    .max_capacity(cfg.cache.max_entries)
                    .time_to_live(Duration::from_secs(cfg.cache.ttl_seconds))
                    .build(),
            )
        } else {
            None
        };
        Self {
            inner,
            cache,
            metrics,
        }
    }

    fn cache_key<T: serde::Serialize>(prefix: &str, input: &T) -> String {
        let json = serde_json::to_vec(input).unwrap_or_default();
        let mut hasher = Sha256::new();
        hasher.update(prefix.as_bytes());
        hasher.update(&json);
        hex::encode(hasher.finalize())
    }
}

#[async_trait]
impl PdpClient for CachingPdpClient {
    async fn check_can(
        &self,
        input: &CheckCanInput,
        traceparent: Option<&str>,
    ) -> Result<PdpDecision> {
        if let Some(cache) = &self.cache {
            let key = Self::cache_key("can:", input);
            if let Some(mut hit) = cache.get(&key).await {
                hit.cached = true;
                self.metrics.inc_cache_hit();
                return Ok(hit);
            }
            self.metrics.inc_cache_miss();
            let decision = self.inner.check_can(input, traceparent).await?;
            cache.insert(key, decision.clone()).await;
            return Ok(decision);
        }
        self.inner.check_can(input, traceparent).await
    }

    async fn check_can_batch(
        &self,
        input: &CheckCanBatchInput,
        traceparent: Option<&str>,
    ) -> Result<PdpDecision> {
        if let Some(cache) = &self.cache {
            let key = Self::cache_key("batch:", input);
            if let Some(mut hit) = cache.get(&key).await {
                hit.cached = true;
                self.metrics.inc_cache_hit();
                return Ok(hit);
            }
            self.metrics.inc_cache_miss();
            let decision = self.inner.check_can_batch(input, traceparent).await?;
            cache.insert(key, decision.clone()).await;
            return Ok(decision);
        }
        self.inner.check_can_batch(input, traceparent).await
    }
}

pub async fn build_pdp_client(
    cfg: &SentinelConfig,
    metrics: Arc<ProxyMetrics>,
) -> Result<Arc<dyn PdpClient>> {
    let raw: Arc<dyn PdpClient> = match cfg.mode {
        SentinelMode::Embedded => Arc::new(embedded::EmbeddedCedarPdpClient::new(cfg).await?),
        SentinelMode::Remote => match cfg.transport {
            PdpTransport::Grpc => Arc::new(grpc::GrpcPdpClient::connect(cfg).await?),
            PdpTransport::Http => Arc::new(http::HttpPdpClient::new(cfg)?),
        },
    };
    Ok(Arc::new(CachingPdpClient::new(raw, cfg, metrics)))
}
