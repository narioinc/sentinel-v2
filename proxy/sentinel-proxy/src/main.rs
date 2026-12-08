use anyhow::{bail, Context, Result};
use arc_swap::ArcSwap;
use clap::{Parser, Subcommand};
use schemars::schema_for;
use sentinel_proxy::cli::openapi::{run_init_from_openapi, InitOptions};
use sentinel_proxy::cli::{run_doctor, run_test_suite};
use sentinel_proxy::config::load_config;
use sentinel_proxy::config::model::ProxyConfig;
use sentinel_proxy::config::reload::spawn_hot_reloader;
use sentinel_proxy::extractor::jwt::JwtVerifierRegistry;
use sentinel_proxy::extractor::{ExtractionEngine, IncomingRequestContext};
use sentinel_proxy::pdp::build_pdp_client;
use sentinel_proxy::proxy::{run_admin_server, run_proxy_server_hot, ProxyState};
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
    about = "Optional YAML-driven Rust sidecar PEP proxy for Sentinel Access Control (v2)"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Start the sidecar reverse proxy (with SIGHUP & ConfigMap file hot-reload)
    Serve {
        /// Path to the YAML configuration file
        #[arg(short, long)]
        config: PathBuf,
        /// Disable automatic file-watcher / SIGHUP hot-reload
        #[arg(long)]
        no_hot_reload: bool,
    },
    /// Validate a YAML configuration file and exit
    Validate {
        /// Path to the YAML configuration file
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Run pre-flight connectivity diagnostics (config, upstream, PDP, JWKS, OTLP)
    Doctor {
        /// Path to the YAML configuration file
        #[arg(short, long)]
        config: PathBuf,
    },
    /// Run a declarative YAML assertion test suite against the proxy config (CI-ready)
    TestSuite {
        /// Path to the YAML configuration file
        #[arg(short, long)]
        config: PathBuf,
        /// Path to the YAML test suite file
        #[arg(short = 't', long)]
        suite: PathBuf,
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
    /// Generate a starter sentinel-proxy.yaml from an OpenAPI 3.0/3.1 JSON or YAML spec
    Init {
        /// Path or http(s):// URL to an OpenAPI 3.0/3.1 spec (JSON or YAML)
        #[arg(long)]
        from_openapi: String,
        /// Target Sentinel application ID
        #[arg(long, default_value = "app_my_service")]
        app_id: String,
        /// Local upstream port for Kubernetes sidecar mode
        #[arg(long, default_value_t = 8080)]
        upstream_port: u16,
        /// Output file path (prints to stdout if omitted)
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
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
        Commands::Init {
            from_openapi,
            app_id,
            upstream_port,
            output,
        } => {
            let _guard = init_telemetry(None)?;
            let print_stdout = output.is_none();
            let yaml = run_init_from_openapi(InitOptions {
                from_openapi,
                app_id,
                upstream_port,
                output,
            })
            .await?;
            if print_stdout {
                println!("{yaml}");
            }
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
        Commands::Doctor { config } => {
            let _guard = init_telemetry(None)?;
            run_doctor(&config).await
        }
        Commands::TestSuite { config, suite } => {
            let _guard = init_telemetry(None)?;
            run_test_suite(&config, &suite).await?;
            Ok(())
        }
        Commands::Serve {
            config,
            no_hot_reload,
        } => {
            let cfg = load_config(&config)?;
            let _telemetry_guard = init_telemetry(Some(&cfg.telemetry.otel))?;
            let metrics = Arc::new(ProxyMetrics::default());
            let pdp = build_pdp_client(&cfg.sentinel, metrics.clone()).await?;
            let listen_addr = cfg.server.listen_addr.clone();
            let admin_addr = cfg.server.admin_listen_addr.clone();
            let prom_enabled = cfg.telemetry.prometheus.enabled;

            let state = Arc::new(ProxyState::new(cfg, pdp, metrics.clone())?);
            let state_holder = Arc::new(ArcSwap::from(state));

            if !no_hot_reload {
                spawn_hot_reloader(config, state_holder.clone(), metrics.clone());
            }

            let proxy_listener = TcpListener::bind(&listen_addr)
                .await
                .with_context(|| format!("Failed to bind proxy listener on {listen_addr}"))?;
            let admin_listener = TcpListener::bind(&admin_addr)
                .await
                .with_context(|| format!("Failed to bind admin listener on {admin_addr}"))?;

            tokio::select! {
                res = run_proxy_server_hot(state_holder, proxy_listener) => res,
                res = run_admin_server(metrics, prom_enabled, admin_listener) => res,
            }
        }
    }
}
