//! MCP Gateway — Rust/Axum entry point.
//!
//! Loads the authenticated config bundle from a watched file, starts the
//! catalog worker and health checker, and serves the Streamable HTTP MCP
//! endpoint. Security configuration is compiled before commit; malformed
//! reloads retain the last known-good configuration.

use std::sync::Arc;
use std::time::SystemTime;

use axum::serve::ListenerExt;
use parking_lot::RwLock;
use tracing_subscriber::EnvFilter;

use corex_core::config::{parse_config_bundle, ConfigBundle};
use corex_policy::auth::{AuthCache, BruteForceState, JwksCache};
use corex_policy::ratelimit::{RateLimitConfig, RateLimiter};
use corex_policy::sessions::SessionStore;
use corex_proxy::{CatalogStore, CircuitBreaker, HealthChecker, ProcessManager, UpstreamClient};
use corex_scan::dlp::{self, CompiledDlpRule};
use corex_scan::guardrails::{self, CompiledGuardrailRule};

mod alerting;
mod discovery;
mod events;
mod governance;
mod metrics;
mod protocol;
mod reload;
mod server;
mod skills;
mod trusted_proxy;

use crate::protocol::GatewayState;
use crate::server::build_router;

struct CompiledSecurity {
    policy_engine: corex_policy::policy::PolicyEngine,
    dlp_rules: Arc<Vec<CompiledDlpRule>>,
    guardrail_rules: Arc<Vec<CompiledGuardrailRule>>,
}

/// Compile all security-relevant configuration before any of it is committed.
/// Invalid rules make the whole bundle unusable rather than partially
/// disabling enforcement.
fn compile_security(config: &ConfigBundle) -> Result<CompiledSecurity, String> {
    let policy_engine = corex_policy::policy::PolicyEngine::load_with_governance(
        &config.policies,
        &config.security_lists,
        &config.governance,
    )?;
    let dlp_rules = Arc::new(dlp::compile_rules(&config.dlp_rules)?);
    let guardrail_rules = Arc::new(guardrails::compile_rules(&config.guardrails)?);

    // Compile skills in a throwaway registry first. The actual shared registry
    // is only updated after every security engine has compiled successfully.
    let probe = skills::SkillsRegistry::new();
    probe.load(&config.skills)?;

    Ok(CompiledSecurity {
        policy_engine,
        dlp_rules,
        guardrail_rules,
    })
}

/// The hash of the file (empty if it cannot be read), and what is in it.
/// Reads it once, so that both are about the same content.
fn load_validated_config(
    path: &str,
    secrets_key: &str,
) -> (String, Result<(ConfigBundle, CompiledSecurity), String>) {
    let raw = match std::fs::read(path) {
        Ok(raw) => raw,
        Err(e) => return (String::new(), Err(format!("read config {path}: {e}"))),
    };
    let loaded = parse_config_bundle(&raw, Some(secrets_key), Some(secrets_key))
        .map_err(|e| e.message)
        .and_then(|config| {
            let security = compile_security(&config)?;
            Ok((config, security))
        });
    (reload::sha256(&raw), loaded)
}

fn empty_security() -> CompiledSecurity {
    CompiledSecurity {
        policy_engine: Default::default(),
        dlp_rules: Arc::new(Vec::new()),
        guardrail_rules: Arc::new(Vec::new()),
    }
}

#[tokio::main]
async fn main() {
    // Initialize tracing.
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::from_default_env())
        .init();

    tracing::info!("MCP Gateway (Rust) starting");

    // Load config bundle from watched file. An empty key is explicit plaintext
    // development mode; a non-empty key requires the AES-GCM envelope and HMAC.
    let config_path =
        std::env::var("MCP_CONFIG_PATH").unwrap_or_else(|_| "data/mcp/config.bundle.json".into());
    let secrets_key = std::env::var("MCP_SECRETS_KEY").expect("MCP_SECRETS_KEY required");

    let reloads = reload::Reloads::default();
    let skills = skills::SkillsRegistry::new();
    let modified = modified_at(&config_path);
    let (sha256, loaded) = load_validated_config(&config_path, &secrets_key);
    let loaded = loaded.and_then(|loaded| {
        skills.load(&loaded.0.skills)?;
        Ok(loaded)
    });
    let (initial_config, initial_security) = match loaded {
        Ok((config, security)) => {
            reloads.accepted(sha256);
            tracing::info!(
                "Loaded authenticated config bundle: {} servers, {} identities",
                config.servers.len(),
                config.identities.len()
            );
            (Some(Arc::new(config)), security)
        }
        Err(e) => {
            // Without a file the control plane has not written one yet.
            let e = match std::path::Path::new(&config_path).exists() {
                true => reloads.refused(sha256, &e),
                false => e,
            };
            tracing::error!(
                "No valid config bundle available at startup: {e}; gateway starts explicitly unconfigured"
            );
            (None, empty_security())
        }
    };
    let config_arc = Arc::new(RwLock::new(initial_config));

    // Valkey is optional: without an answer, each feature has its own fallback.
    let valkey = corex_policy::valkey::ValkeyClient::from_env();

    let ssrf = corex_core::ssrf::SsrfPolicy::from_env();
    let breaker = CircuitBreaker::new();
    let upstream = UpstreamClient::new(breaker, ssrf.clone());
    // One process manager is shared by traffic, catalog refresh, health checks,
    // and shutdown. Separate managers would probe/restart different children.
    let stdio = ProcessManager::new();

    let catalog_store = Arc::new(CatalogStore::new(valkey.clone()));
    let sessions = SessionStore::new(valkey.clone());
    let rate_limiter = RateLimiter::new(valkey.clone(), RateLimitConfig::default());
    let metrics_registry = metrics::Metrics::new();
    let alerter = alerting::Alerter::new();

    let state = GatewayState {
        config: config_arc,
        reloads,
        policy_engine: Arc::new(RwLock::new(initial_security.policy_engine)),
        dlp_rules: Arc::new(RwLock::new(initial_security.dlp_rules)),
        guardrail_rules: Arc::new(RwLock::new(initial_security.guardrail_rules)),
        skills,
        upstream: upstream.clone(),
        upstream_init_locks: Arc::new(parking_lot::Mutex::new(std::collections::HashMap::new())),
        stdio: stdio.clone(),
        catalog_store: catalog_store.clone(),
        sessions,
        rate_limiter,
        proxies: trusted_proxy::TrustedProxies::from_env(),
        brute: Arc::new(BruteForceState::new()),
        jwks: Arc::new(JwksCache::new()),
        auth_cache: {
            let (hits, misses) = metrics_registry.auth_cache_counters();
            AuthCache::with_counters(hits, misses)
        },
        events: events::EventLogger::with_drop_counter(metrics_registry.events_dropped_counter())
            .with_alerter(alerter.clone()),
        alerter,
        metrics: metrics_registry,
        wba: Arc::new(corex_identity::wba::WbaVerifier::from_env()),
        valkey: valkey.clone(),
    };
    if let Some(c) = state.config() {
        state.wba.warm(&c.identities);
        state.alerter.configure(&c.alerts);
    }

    state.proxies.watch();

    let shutdown = Arc::new(tokio::sync::Notify::new());

    // Start catalog worker. The worker re-reads the hot-reloaded config each
    // cycle so servers added or enabled after startup are picked up.
    let catalog_refresh = state
        .config()
        .map(|c| c.catalog_refresh_seconds.max(30) as u64)
        .unwrap_or(30);
    let catalog_worker = Arc::new(corex_proxy::CatalogWorker::new(
        catalog_store.clone(),
        upstream.clone(),
        stdio.clone(),
        catalog_refresh,
    ));
    let catalog_config = state.config.clone();
    let catalog_worker_task = {
        let worker = catalog_worker.clone();
        tokio::spawn(async move { worker.run(catalog_config).await })
    };

    // Start health checker — also reads the live config each cycle.
    let health_interval = std::env::var("MCP_HEALTH_CHECK_INTERVAL")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(30);
    let health_valkey = valkey;
    let health_config = state.config.clone();
    let health_worker = Arc::new(HealthChecker::new(
        health_valkey,
        upstream.clone(),
        stdio.clone(),
        health_interval,
    ));
    let health_worker_task = {
        let worker = health_worker.clone();
        tokio::spawn(async move { worker.run(health_config).await })
    };

    // Start config file watcher.
    let watch_state = state.clone();
    let watch_shutdown = shutdown.clone();
    let config_path_clone = config_path.clone();
    let secrets_key_clone = secrets_key.clone();
    let config_watch_task = tokio::spawn(async move {
        watch_config(
            config_path_clone,
            secrets_key_clone,
            watch_state,
            watch_shutdown,
            modified,
        )
        .await;
    });

    // Build router and serve.
    let bind_addr = std::env::var("MCP_GATEWAY_BIND").unwrap_or_else(|_| "0.0.0.0:8080".into());
    let router = build_router(state);
    // axum 0.8 removed Serve::tcp_nodelay; set TCP_NODELAY on each accepted
    // connection via ListenerExt so Nagle's algorithm stays off.
    let listener = tokio::net::TcpListener::bind(&bind_addr)
        .await
        .expect("failed to bind")
        .tap_io(|tcp_stream| {
            if let Err(err) = tcp_stream.set_nodelay(true) {
                tracing::warn!("failed to set TCP_NODELAY on incoming connection: {err}");
            }
        });
    tracing::info!("MCP Gateway listening on {bind_addr}");

    let signal_shutdown = shutdown.clone();
    let serve_result = axum::serve(
        listener,
        router.into_make_service_with_connect_info::<std::net::SocketAddr>(),
    )
    .with_graceful_shutdown(async move {
        wait_for_shutdown_signal().await;
        signal_shutdown.notify_waiters();
    })
    .await;

    if let Err(e) = serve_result {
        tracing::error!("server error: {e}");
    }

    tracing::info!("Shutdown requested; stopping background workers and stdio children");
    catalog_worker.stop();
    health_worker.stop();
    stdio.shutdown_all().await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), catalog_worker_task).await;
    let _ = tokio::time::timeout(std::time::Duration::from_secs(3), health_worker_task).await;
    config_watch_task.abort();
}

async fn wait_for_shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()) {
            Ok(mut signal) => {
                let _ = signal.recv().await;
            }
            Err(_) => std::future::pending::<()>().await,
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}

/// Watch the config file for changes and atomically hot-reload validated
/// configuration. Any read/decrypt/signature/parse/compile failure keeps the
/// last known-good bundle and engines active.
///
/// `last_modified` is from before the file was read at startup: it may have
/// changed since, for example while the gateway connected to Valkey.
async fn watch_config(
    path: String,
    secrets_key: String,
    state: GatewayState,
    shutdown: Arc<tokio::sync::Notify>,
    mut last_modified: Option<SystemTime>,
) {
    loop {
        tokio::select! {
            _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
            _ = shutdown.notified() => break,
        }
        let modified = modified_at(&path);
        if modified.is_none() || modified == last_modified {
            continue;
        }
        last_modified = modified;
        tracing::info!("Config file changed, reloading: {path}");
        reload_config(&path, &secrets_key, &state).await;
    }
}

fn modified_at(path: &str) -> Option<SystemTime> {
    std::fs::metadata(path).and_then(|m| m.modified()).ok()
}

/// Take over the bundle at `path`, or keep the running one and note why.
async fn reload_config(path: &str, secrets_key: &str, state: &GatewayState) {
    let (sha256, loaded) = load_validated_config(path, secrets_key);
    let (config, security) = match loaded {
        Ok(validated) => validated,
        Err(e) => {
            let e = state.reloads.refused(sha256, &e);
            tracing::error!("Config reload rejected; keeping last known-good config: {e}");
            return;
        }
    };

    // All compilation succeeded. Commit engines first and the config last;
    // request handlers always read coherent snapshots of each individual
    // cell, and a newly visible config never references invalid engines.
    if let Err(e) = state.skills.load(&config.skills) {
        let e = state.reloads.refused(sha256, &e);
        tracing::error!("Validated skills unexpectedly failed during reload: {e}");
        return;
    }
    *state.policy_engine.write() = security.policy_engine;
    *state.dlp_rules.write() = security.dlp_rules;
    *state.guardrail_rules.write() = security.guardrail_rules;
    // Drop memoized verifies so a disabled identity or rotated PAT hash
    // cannot keep authenticating.
    state.auth_cache.clear();
    state.upstream.clear_clients();
    let config = Arc::new(config);
    *state.config.write() = Some(config.clone());
    state.alerter.configure(&config.alerts);
    state.reloads.accepted(sha256);
    state.wba.warm(&config.identities);
    state.stdio.reconcile(&config.servers).await;
    tracing::info!(governance = %config.governance.version, "Config hot-reload committed");
}
