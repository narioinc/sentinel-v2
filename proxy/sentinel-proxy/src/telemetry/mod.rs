use rand::RngCore;
use std::sync::atomic::{AtomicU64, Ordering};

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
             sentinel_proxy_pdp_duration_seconds_count {pdp_count}\n"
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
