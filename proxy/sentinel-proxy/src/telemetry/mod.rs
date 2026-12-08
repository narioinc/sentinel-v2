use crate::config::model::OtelConfig;
use anyhow::{Context, Result};
use http::HeaderMap;
use opentelemetry::propagation::{Extractor, Injector};
use opentelemetry::trace::TracerProvider as _;
use opentelemetry::{global, KeyValue};
use opentelemetry_otlp::WithExportConfig;
use opentelemetry_sdk::propagation::TraceContextPropagator;
use opentelemetry_sdk::trace::TracerProvider;
use opentelemetry_sdk::{runtime, Resource};
use rand::RngCore;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use tracing_opentelemetry::OpenTelemetrySpanExt;
use tracing_subscriber::layer::SubscriberExt;
use tracing_subscriber::util::SubscriberInitExt;
use tracing_subscriber::EnvFilter;

/// Drop guard that flushes pending OTLP spans on graceful shutdown.
pub struct TelemetryGuard {
    provider: Option<TracerProvider>,
}

impl Drop for TelemetryGuard {
    fn drop(&mut self) {
        if let Some(provider) = self.provider.take() {
            let _ = provider.shutdown();
        }
    }
}

/// Initialize structured tracing and opt-in OpenTelemetry OTLP gRPC span export.
/// When `otel.enabled == false` (the default), zero OTel exporter overhead is incurred.
pub fn init_telemetry(otel: Option<&OtelConfig>) -> Result<TelemetryGuard> {
    global::set_text_map_propagator(TraceContextPropagator::new());

    let env_filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    let fmt_layer = tracing_subscriber::fmt::layer();

    if let Some(cfg) = otel {
        if cfg.enabled {
            let endpoint = cfg
                .otlp_endpoint
                .as_deref()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or("http://127.0.0.1:4317");

            let exporter = opentelemetry_otlp::SpanExporter::builder()
                .with_tonic()
                .with_endpoint(endpoint)
                .build()
                .with_context(|| {
                    format!("Failed to build OTLP gRPC span exporter for '{endpoint}'")
                })?;

            let resource = Resource::new(vec![
                KeyValue::new("service.name", cfg.service_name.clone()),
                KeyValue::new("service.version", env!("CARGO_PKG_VERSION")),
            ]);

            let provider = TracerProvider::builder()
                .with_batch_exporter(exporter, runtime::Tokio)
                .with_resource(resource)
                .build();

            let tracer = provider.tracer(cfg.service_name.clone());
            global::set_tracer_provider(provider.clone());

            let otel_layer = tracing_opentelemetry::layer().with_tracer(tracer);
            let _ = tracing_subscriber::registry()
                .with(env_filter)
                .with(fmt_layer)
                .with(otel_layer)
                .try_init();

            tracing::info!(
                service_name = %cfg.service_name,
                otlp_endpoint = %endpoint,
                "OpenTelemetry OTLP tracing enabled"
            );

            return Ok(TelemetryGuard {
                provider: Some(provider),
            });
        }
    }

    let _ = tracing_subscriber::registry()
        .with(env_filter)
        .with(fmt_layer)
        .try_init();

    Ok(TelemetryGuard { provider: None })
}

struct HeaderMapExtractor<'a>(&'a HeaderMap);

impl<'a> Extractor for HeaderMapExtractor<'a> {
    fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).and_then(|v| v.to_str().ok())
    }

    fn keys(&self) -> Vec<&str> {
        self.0.keys().map(|k| k.as_str()).collect()
    }
}

struct MapInjector<'a>(&'a mut HashMap<String, String>);

impl<'a> Injector for MapInjector<'a> {
    fn set(&mut self, key: &str, value: String) {
        self.0.insert(key.to_ascii_lowercase(), value);
    }
}

/// Extract incoming W3C `traceparent`/`tracestate` into an OpenTelemetry Context
/// so `sentinel.proxy.request` joins any upstream distributed trace.
pub fn extract_parent_context(headers: &HeaderMap) -> opentelemetry::Context {
    global::get_text_map_propagator(|prop| prop.extract(&HeaderMapExtractor(headers)))
}

/// Return the W3C `traceparent` for the currently active `tracing::Span` if OpenTelemetry
/// is enabled, otherwise fall back to `fallback` (generated/preserved W3C traceparent).
pub fn current_span_traceparent(fallback: &str) -> String {
    let cx = tracing::Span::current().context();
    let mut carrier = HashMap::new();
    global::get_text_map_propagator(|prop| prop.inject_context(&cx, &mut MapInjector(&mut carrier)));
    carrier
        .remove("traceparent")
        .filter(|tp| tp.len() >= 55 && !tp.starts_with("00-00000000000000000000000000000000-"))
        .unwrap_or_else(|| fallback.to_string())
}

#[derive(Default)]
pub struct ProxyMetrics {
    pub requests_total: AtomicU64,
    pub requests_allowed: AtomicU64,
    pub requests_denied: AtomicU64,
    pub requests_bypassed: AtomicU64,
    pub requests_shadow_denied: AtomicU64,
    pub extraction_errors: AtomicU64,
    pub pdp_errors: AtomicU64,
    pub upstream_errors: AtomicU64,
    pub cache_hits: AtomicU64,
    pub cache_misses: AtomicU64,
    pub pdp_duration_us_sum: AtomicU64,
    pub pdp_duration_count: AtomicU64,
    pub config_reloads_ok: AtomicU64,
    pub config_reloads_err: AtomicU64,
}

impl ProxyMetrics {
    pub fn inc_total(&self) {
        self.requests_total.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_allowed(&self) {
        self.requests_allowed.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_denied(&self) {
        self.requests_denied.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_bypassed(&self) {
        self.requests_bypassed.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_shadow_denied(&self) {
        self.requests_shadow_denied.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_extraction_error(&self) {
        self.extraction_errors.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_pdp_error(&self) {
        self.pdp_errors.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_upstream_error(&self) {
        self.upstream_errors.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_cache_hit(&self) {
        self.cache_hits.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_cache_miss(&self) {
        self.cache_misses.fetch_add(1, Ordering::Relaxed);
    }
    pub fn observe_pdp_duration_us(&self, us: u64) {
        self.pdp_duration_us_sum.fetch_add(us, Ordering::Relaxed);
        self.pdp_duration_count.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_reload_ok(&self) {
        self.config_reloads_ok.fetch_add(1, Ordering::Relaxed);
    }
    pub fn inc_reload_error(&self) {
        self.config_reloads_err.fetch_add(1, Ordering::Relaxed);
    }

    pub fn render_prometheus(&self) -> String {
        let total = self.requests_total.load(Ordering::Relaxed);
        let allowed = self.requests_allowed.load(Ordering::Relaxed);
        let denied = self.requests_denied.load(Ordering::Relaxed);
        let bypassed = self.requests_bypassed.load(Ordering::Relaxed);
        let shadow_denied = self.requests_shadow_denied.load(Ordering::Relaxed);
        let extraction_err = self.extraction_errors.load(Ordering::Relaxed);
        let pdp_err = self.pdp_errors.load(Ordering::Relaxed);
        let upstream_err = self.upstream_errors.load(Ordering::Relaxed);
        let cache_hits = self.cache_hits.load(Ordering::Relaxed);
        let cache_misses = self.cache_misses.load(Ordering::Relaxed);
        let pdp_sum_sec = self.pdp_duration_us_sum.load(Ordering::Relaxed) as f64 / 1_000_000.0;
        let pdp_count = self.pdp_duration_count.load(Ordering::Relaxed);
        let reloads_ok = self.config_reloads_ok.load(Ordering::Relaxed);
        let reloads_err = self.config_reloads_err.load(Ordering::Relaxed);

        format!(
            "# HELP sentinel_proxy_requests_total Total HTTP requests processed by sentinel-proxy\n\
             # TYPE sentinel_proxy_requests_total counter\n\
             sentinel_proxy_requests_total {total}\n\
             # HELP sentinel_proxy_decisions_total Authorization outcomes\n\
             # TYPE sentinel_proxy_decisions_total counter\n\
             sentinel_proxy_decisions_total{{decision=\"allow\"}} {allowed}\n\
             sentinel_proxy_decisions_total{{decision=\"deny\"}} {denied}\n\
             sentinel_proxy_decisions_total{{decision=\"bypass\"}} {bypassed}\n\
             sentinel_proxy_decisions_total{{decision=\"shadow_deny\"}} {shadow_denied}\n\
             # HELP sentinel_proxy_errors_total Proxy error counts by stage\n\
             # TYPE sentinel_proxy_errors_total counter\n\
             sentinel_proxy_errors_total{{stage=\"extraction\"}} {extraction_err}\n\
             sentinel_proxy_errors_total{{stage=\"pdp\"}} {pdp_err}\n\
             sentinel_proxy_errors_total{{stage=\"upstream\"}} {upstream_err}\n\
             # HELP sentinel_proxy_cache_total Optional decision cache hit/miss counts\n\
             # TYPE sentinel_proxy_cache_total counter\n\
             sentinel_proxy_cache_total{{result=\"hit\"}} {cache_hits}\n\
             sentinel_proxy_cache_total{{result=\"miss\"}} {cache_misses}\n\
             # HELP sentinel_proxy_pdp_duration_seconds_sum Total seconds spent calling Sentinel PDP\n\
             # TYPE sentinel_proxy_pdp_duration_seconds_sum counter\n\
             sentinel_proxy_pdp_duration_seconds_sum {pdp_sum_sec:.6}\n\
             # HELP sentinel_proxy_pdp_duration_seconds_count Total Sentinel PDP calls\n\
             # TYPE sentinel_proxy_pdp_duration_seconds_count counter\n\
             sentinel_proxy_pdp_duration_seconds_count {pdp_count}\n\
             # HELP sentinel_proxy_config_reloads_total Hot-reload attempts by outcome\n\
             # TYPE sentinel_proxy_config_reloads_total counter\n\
             sentinel_proxy_config_reloads_total{{result=\"ok\"}} {reloads_ok}\n\
             sentinel_proxy_config_reloads_total{{result=\"error\"}} {reloads_err}\n"
        )
    }
}

/// Preserve incoming W3C `traceparent` or generate a fresh one (`00-<trace_id>-<span_id>-01`)
/// so Jaeger correlates sentinel-proxy -> sentinel-pdp-api -> upstream-app.
pub fn ensure_traceparent(existing: Option<&str>) -> String {
    if let Some(tp) = existing {
        let trimmed = tp.trim();
        if trimmed.len() >= 55 && trimmed.starts_with("00-") {
            return trimmed.to_string();
        }
    }
    let mut trace_id = [0u8; 16];
    let mut span_id = [0u8; 8];
    let mut rng = rand::thread_rng();
    rng.fill_bytes(&mut trace_id);
    rng.fill_bytes(&mut span_id);
    format!("00-{}-{}-01", hex::encode(trace_id), hex::encode(span_id))
}
