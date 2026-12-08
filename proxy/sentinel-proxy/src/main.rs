use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use schemars::schema_for;
use sentinel_proxy::config::load_config;
use sentinel_proxy::config::model::ProxyConfig;
use sentinel_proxy::extractor::jwt::JwtVerifierRegistry;
use sentinel_proxy::extractor::{ExtractionEngine, IncomingRequestContext};
use sentinel_proxy::pdp::build_pdp_client;
use sentinel_proxy::proxy::{run_admin_server, run_proxy_server, ProxyState};
use sentinel_proxy::routing::RouteMatcher;
use sentinel_proxy::telemetry::{init_telemetry, ProxyMetrics};
use std::collections::HashMap;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;

#[derive(Parser)]
#[command(
    name = "sentinel-proxy",
    version,
    about = "Optional YAML-driven Rust sidecar PEP proxy for Sentinel RBAC v3"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the sidecar reverse proxy
    Serve {
        /// Path to the YAML configuration file
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Validate a YAML configuration file and exit
    Validate {
        /// Path to the YAML configuration file
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Dry-run route matching & YAML extraction against a simulated HTTP request
    Test {
        /// Path to the YAML configuration file
        #[arg(short, long)]
        config: PathBuf,
        /// HTTP method (e.g. GET, POST, DELETE)
        #[arg(short = 'X', long, default_value = "GET")]
        method: String,
        /// Request path + optional query string (e.g. /api/v1/assets/42?tenant=acme)
        #[arg(short, long)]
        path: String,
        /// HTTP headers in 'Key: Value' format (repeatable)
        #[arg(short = 'H', long = "header")]
        headers: Vec<String>,
        /// Optional raw request body string
        #[arg(short = 'd', long)]
        body: Option<String>,
        /// Simulated client IP address
        #[arg(long, default_value = "127.0.0.1")]
        client_ip: String,
    },
    /// Print the JSON Schema for sentinel-proxy YAML configuration (for IDE autocomplete)
    Schema,
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Schema => {
            let _guard = init_telemetry(None)?;
            let schema = schema_for!(ProxyConfig);
            println!("{}", serde_json::to_string_pretty(&schema)?);
            Ok(())
        }
        Commands::Validate { config } => {
            let _guard = init_telemetry(None)?;
            let cfg = load_config(&config)?;
            RouteMatcher::compile(&cfg.routes)?;
            println!(
                "Configuration '{}' is valid ({} routes, transport={:?}, upstream={})",
                config.display(),
                cfg.routes.len(),
                cfg.sentinel.transport,
                cfg.upstream.resolved_url()
            );
            Ok(())
        }
        Commands::Test {
            config,
            method,
            path,
            headers,
            body,
            client_ip,
        } => {
            let _guard = init_telemetry(None)?;
            let cfg = load_config(&config)?;
            let router = RouteMatcher::compile(&cfg.routes)?;
            let jwt_registry = Arc::new(JwtVerifierRegistry::new(&cfg.jwt_verifiers)?);
            let extractor = ExtractionEngine::from_config(&cfg, jwt_registry);

            let (pure_path, query) = match path.split_once('?') {
                Some((p, q)) => (p.to_string(), Some(q)),
                None => (path.clone(), None),
            };

            let Some(matched) = router.match_request(&method, &pure_path) else {
                bail!("No route matched {} {}", method, pure_path);
            };
            let route = &cfg.routes[matched.route_index];

            let mut hdr_map = HashMap::new();
            for h in headers {
                if let Some((k, v)) = h.split_once(':') {
                    hdr_map.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                }
            }

            let mut req_ctx = IncomingRequestContext::new(
                method,
                pure_path,
                query,
                hdr_map.get("host").cloned(),
                client_ip,
                matched.path_params,
                hdr_map,
                body.map(|b| b.into_bytes()),
            );

            let plan = extractor.build_plan(&cfg, route, &mut req_ctx).await?;
            let output = serde_json::json!({
                "matched_route": route.name,
                "authz_mode": route.authz,
                "plan": plan,
            });
            println!("{}", serde_json::to_string_pretty(&output)?);
            Ok(())
        }
        Commands::Serve { config } => {
            let cfg = load_config(&config)?;
            let _telemetry_guard = init_telemetry(Some(&cfg.telemetry.otel))?;
            let metrics = Arc::new(ProxyMetrics::default());
            let pdp = build_pdp_client(&cfg.sentinel, metrics.clone()).await?;
            let listen_addr = cfg.server.listen_addr.clone();
            let admin_addr = cfg.server.admin_listen_addr.clone();
            let prom_enabled = cfg.telemetry.prometheus.enabled;

            let state = Arc::new(ProxyState::new(cfg, pdp, metrics.clone())?);

            let proxy_listener = TcpListener::bind(&listen_addr)
                .await
                .with_context(|| format!("Failed to bind proxy listener on {listen_addr}"))?;
            let admin_listener = TcpListener::bind(&admin_addr)
                .await
                .with_context(|| format!("Failed to bind admin listener on {admin_addr}"))?;

            tokio::select! {
                res = run_proxy_server(state, proxy_listener) => res,
                res = run_admin_server(metrics, prom_enabled, admin_listener) => res,
            }
        }
    }
}
