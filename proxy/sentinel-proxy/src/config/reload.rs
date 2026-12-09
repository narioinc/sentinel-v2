use crate::config::load_config;
use crate::pdp::build_pdp_client;
use crate::proxy::ProxyState;
use crate::telemetry::ProxyMetrics;
use arc_swap::ArcSwap;
use notify::{EventKind, RecursiveMode, Watcher};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{error, info, warn};

/// Attempt a single atomic reload of `config_path` into `state_holder`.
/// If loading or validation fails, the existing `ProxyState` remains active untouched.
pub async fn reload_once(
    config_path: &Path,
    state_holder: &Arc<ArcSwap<ProxyState>>,
    metrics: &Arc<ProxyMetrics>,
) -> bool {
    match load_config(config_path) {
        Ok(new_cfg) => match build_pdp_client(&new_cfg.sentinel, metrics.clone()).await {
            Ok(new_pdp) => match ProxyState::new(new_cfg, new_pdp, metrics.clone()) {
                Ok(new_state) => {
                    let route_count = new_state.config.routes.len();
                    state_holder.store(Arc::new(new_state));
                    metrics.inc_reload_ok();
                    info!(
                        path = %config_path.display(),
                        routes = route_count,
                        "Hot-reloaded sentinel-proxy configuration atomically"
                    );
                    true
                }
                Err(e) => {
                    metrics.inc_reload_error();
                    error!(path = %config_path.display(), error = %e, "Hot-reload rejected (state build failed); keeping previous active config");
                    false
                }
            },
            Err(e) => {
                metrics.inc_reload_error();
                error!(path = %config_path.display(), error = %e, "Hot-reload rejected (PDP client init failed); keeping previous active config");
                false
            }
        },
        Err(e) => {
            metrics.inc_reload_error();
            error!(path = %config_path.display(), error = %e, "Hot-reload rejected (invalid YAML); keeping previous active config");
            false
        }
    }
}

/// Spawn background hot-reload task watching the config file's parent directory
/// (Kubernetes ConfigMap symlink-safe!) AND Unix SIGHUP.
pub fn spawn_hot_reloader(
    config_path: PathBuf,
    state_holder: Arc<ArcSwap<ProxyState>>,
    metrics: Arc<ProxyMetrics>,
) {
    let (tx, mut rx) = mpsc::channel::<&'static str>(16);

    // 1. File watcher on parent directory (handles Kubernetes ConfigMap atomic ..data symlink swaps)
    let watch_dir = config_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .map(|p| p.to_path_buf())
        .unwrap_or_else(|| PathBuf::from("."));

    let tx_fs = tx.clone();
    let mut watcher_opt = match notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
        if let Ok(event) = res {
            if matches!(
                event.kind,
                EventKind::Modify(_) | EventKind::Create(_) | EventKind::Remove(_)
            ) {
                let _ = tx_fs.try_send("file_change");
            }
        }
    }) {
        Ok(mut w) => {
            if let Err(e) = w.watch(&watch_dir, RecursiveMode::NonRecursive) {
                warn!(dir = %watch_dir.display(), error = %e, "Failed to watch config directory for hot-reload");
                None
            } else {
                info!(dir = %watch_dir.display(), "Watching config directory for hot-reload");
                Some(w)
            }
        }
        Err(e) => {
            warn!(error = %e, "Failed to initialize file watcher for hot-reload");
            None
        }
    };

    // 2. Unix SIGHUP handler
    #[cfg(unix)]
    {
        let tx_sig = tx.clone();
        tokio::spawn(async move {
            use tokio::signal::unix::{signal, SignalKind};
            if let Ok(mut sighup) = signal(SignalKind::hangup()) {
                while sighup.recv().await.is_some() {
                    let _ = tx_sig.try_send("sighup");
                }
            }
        });
    }

    // 3. Debounced reload consumer (keeps watcher alive for process lifetime)
    tokio::spawn(async move {
        let _keep_watcher_alive = watcher_opt.take();
        while let Some(trigger) = rx.recv().await {
            // Debounce rapid consecutive filesystem events
            tokio::time::sleep(Duration::from_millis(150)).await;
            while rx.try_recv().is_ok() {}
            info!(trigger, path = %config_path.display(), "Config reload triggered");
            reload_once(&config_path, &state_holder, &metrics).await;
        }
    });
}
