//! Axum server setup — routes, security headers, CORS, startup/shutdown.

use axum::extract::State;
use axum::http::StatusCode;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::Router;
use sha2::{Digest, Sha256};

use crate::protocol::{handle_delete, handle_get, handle_options, handle_post, GatewayState};

/// Build the Axum router with all MCP gateway routes.
pub fn build_router(state: GatewayState) -> Router {
    Router::new()
        .route(
            "/mcp",
            post(handle_post)
                .get(handle_get)
                .delete(handle_delete)
                .options(handle_options),
        )
        .route("/healthz", get(handle_healthz))
        .route("/metrics", get(handle_metrics))
        .route("/metrics_text", get(handle_metrics))
        .route("/status", get(handle_status))
        .route(
            "/.well-known/oauth-protected-resource",
            get(handle_oauth_protected_resource),
        )
        .layer(axum::middleware::from_fn_with_state(
            state.clone(),
            cors_headers,
        ))
        .layer(axum::middleware::from_fn(security_headers))
        .with_state(state)
}

/// CORS response middleware. Preflight is handled by OPTIONS /mcp; this
/// layer applies the same configured origin validation to actual responses.
/// Invalid browser origins receive no CORS allow headers (and /mcp itself
/// rejects them with 403).
async fn cors_headers(
    State(state): State<GatewayState>,
    request: axum::extract::Request,
    next: Next,
) -> Response {
    let origin = request
        .headers()
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(|s| s.to_string());
    let allowed = match (origin.as_deref(), state.config().as_deref()) {
        (Some(origin), Some(config)) if !origin.is_empty() => {
            config.allowed_origins.iter().any(|o| o == origin)
        }
        _ => false,
    };
    let mut response = next.run(request).await;
    if allowed {
        let origin = origin.expect("checked above");
        if let Ok(value) = origin.parse() {
            response
                .headers_mut()
                .insert("access-control-allow-origin", value);
        }
        response
            .headers_mut()
            .insert("vary", "Origin".parse().expect("static header"));
        response.headers_mut().insert(
            "access-control-expose-headers",
            "Mcp-Session-Id, Mcp-Protocol-Version"
                .parse()
                .expect("static header"),
        );
    }
    response
}

/// Security headers middleware.
async fn security_headers(request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert("x-content-type-options", "nosniff".parse().unwrap());
    headers.insert("x-frame-options", "DENY".parse().unwrap());
    headers.insert("cache-control", "no-store".parse().unwrap());
    headers.insert("x-xss-protection", "1; mode=block".parse().unwrap());
    headers.insert("referrer-policy", "no-referrer".parse().unwrap());
    response
}

async fn handle_healthz(State(state): State<GatewayState>) -> Response {
    let configured = state
        .config()
        .map(|c| c.servers.iter().any(|s| s.enabled))
        .unwrap_or(false);
    let status = if configured {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (
        status,
        axum::Json(serde_json::json!({
            "status": if configured { "ok" } else { "unconfigured" },
            "configured": configured,
        })),
    )
        .into_response()
}

fn admin_authorized(headers: &axum::http::HeaderMap) -> bool {
    let Ok(token) = std::env::var("MCP_ADMIN_TOKEN") else {
        return false;
    };
    if token.is_empty() {
        return false;
    }
    let expected = format!("Bearer {token}");
    headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .map(|v| {
            // Hash both sides first so length and content do not affect the
            // comparison shape. Network noise already masks most timing, but
            // admin tokens are high-value static secrets.
            let actual_hash = Sha256::digest(v.as_bytes());
            let expected_hash = Sha256::digest(expected.as_bytes());
            actual_hash
                .iter()
                .zip(expected_hash.iter())
                .fold(0u8, |acc, (a, b)| acc | (a ^ b))
                == 0
        })
        .unwrap_or(false)
}

fn admin_forbidden() -> Response {
    (
        StatusCode::FORBIDDEN,
        axum::Json(serde_json::json!({"error": "admin authentication required"})),
    )
        .into_response()
}

async fn handle_metrics(
    State(state): State<GatewayState>,
    headers: axum::http::HeaderMap,
) -> Response {
    if !admin_authorized(&headers) {
        return admin_forbidden();
    }
    let body = state.metrics.render();
    ([("content-type", "text/plain; version=0.0.4")], body).into_response()
}

async fn handle_oauth_protected_resource(headers: axum::http::HeaderMap) -> impl IntoResponse {
    let host = headers
        .get("host")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let scheme = headers
        .get("x-forwarded-proto")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("https");
    let base_url = format!("{scheme}://{host}");
    axum::Json(serde_json::json!({
        "resource": format!("{base_url}/mcp"),
        "authorization_servers": [],
        "bearer_methods_supported": ["header"],
        "scopes_supported": [],
    }))
}

/// JSON status endpoint — returns metrics snapshot, active sessions, circuit
/// breaker state, catalog freshness, alert state, and the outcome of the last
/// config reload for UI consumption.
async fn handle_status(
    State(state): State<GatewayState>,
    headers: axum::http::HeaderMap,
) -> Response {
    if !admin_authorized(&headers) {
        return admin_forbidden();
    }
    let metrics = state.metrics.snapshot();
    let active_sessions = state.sessions.active_count().await;
    let open_circuits = state.upstream.breaker().open_circuits();
    let catalog_freshness = state.catalog_store.freshness();
    let alerts = state.alerter.snapshot();
    let configured = state
        .config()
        .map(|c| c.servers.iter().any(|s| s.enabled))
        .unwrap_or(false);

    let circuits: Vec<serde_json::Value> = open_circuits
        .into_iter()
        .map(|(id, failures, open_until)| {
            serde_json::json!({
                "server_id": id,
                "failures": failures,
                "open_until": open_until,
            })
        })
        .collect();

    let catalogs: Vec<serde_json::Value> = catalog_freshness
        .into_iter()
        .map(|(id, fetched_at, tools, resources, prompts)| {
            serde_json::json!({
                "server_id": id,
                "fetched_at": fetched_at,
                "tools": tools,
                "resources": resources,
                "prompts": prompts,
            })
        })
        .collect();

    let alerts_json: Vec<serde_json::Value> = alerts
        .into_iter()
        .map(|a| serde_json::to_value(a).unwrap_or_default())
        .collect();

    axum::Json(serde_json::json!({
        "status": "ok",
        "configured": configured,
        "reloads": state.reloads.snapshot(),
        "metrics": metrics,
        "active_sessions": active_sessions,
        "open_circuits": circuits,
        "catalog_freshness": catalogs,
        "alerts": alerts_json,
    }))
    .into_response()
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;
    use tower::ServiceExt;

    static ADMIN_ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn healthz_is_503_when_unconfigured() {
        let app = build_router(crate::protocol::test_gateway_state());
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/healthz")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    /// The status of an `initialize` with this token, sent through `peer`.
    async fn initialize(app: &Router, peer: &str, xff: &str, token: &str) -> StatusCode {
        let body =
            serde_json::json!({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}});
        let peer = std::net::SocketAddr::new(peer.parse().unwrap(), 4444);
        let request = Request::post("/mcp")
            .header("content-type", "application/json")
            .header("authorization", format!("Bearer {token}"))
            .header("x-forwarded-for", xff)
            .extension(axum::extract::ConnectInfo(peer))
            .body(Body::from(body.to_string()))
            .unwrap();
        app.clone().oneshot(request).await.unwrap().status()
    }

    #[tokio::test]
    async fn a_client_behind_angie_locks_out_only_itself() {
        const ANGIE: &str = "172.20.0.8";
        let (proxies, dns, _) = crate::trusted_proxy::tests::proxies("angie", 0);
        dns.write()
            .insert("angie".into(), vec![ANGIE.parse().unwrap()]);
        let state = GatewayState {
            proxies,
            ..crate::protocol::test_gateway_state()
        };
        let config: corex_core::config::ConfigBundle = serde_json::from_value(serde_json::json!({
            "teams": [{"id": 1, "name": "Eng", "slug": "eng"}],
            "identities": [{
                "id": 1, "team_id": 1, "name": "b", "subject": "b", "kind": "pat", "enabled": true,
                "pat_prefix": "mcp_b", "pat_hash": bcrypt::hash("mcp_b.right", 4).unwrap(),
            }],
        }))
        .unwrap();
        *state.config.write() = Some(std::sync::Arc::new(config));
        let brute = state.brute.clone();
        let app = build_router(state);

        for _ in 0..12 {
            let status = initialize(&app, ANGIE, "203.0.113.1", "mcp_x.wrong").await;
            assert_eq!(status, StatusCode::UNAUTHORIZED);
        }
        assert!(brute.check("203.0.113.1").is_some());
        assert!(brute.check(ANGIE).is_none());
        for client in ["203.0.113.2", "203.0.113.1"] {
            let status = initialize(&app, ANGIE, client, "mcp_b.right").await;
            assert_eq!(status, StatusCode::OK, "{client}");
        }

        // On the published port, the header changes nothing: a stranger can
        // neither blame somebody else nor start again as another address.
        for i in 0..12 {
            let forged = format!("203.0.113.{}", 100 + i);
            initialize(&app, "198.51.100.7", &forged, "mcp_x.wrong").await;
            assert!(brute.check(&forged).is_none());
        }
        assert!(brute.check("198.51.100.7").is_some());
    }

    #[tokio::test]
    async fn status_and_metrics_require_admin_bearer() {
        let _guard = ADMIN_ENV_LOCK.lock().await;
        std::env::set_var("MCP_ADMIN_TOKEN", "test-admin-token");
        let state = crate::protocol::test_gateway_state();
        state.reloads.accepted("a1".into());
        state.reloads.refused("b2".into(), "why");
        let app = build_router(state);

        let unauth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(unauth.status(), StatusCode::FORBIDDEN);

        let auth = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri("/status")
                    .header("authorization", "Bearer test-admin-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(auth.status(), StatusCode::OK);
        let body = axum::body::to_bytes(auth.into_body(), usize::MAX)
            .await
            .unwrap();
        let reloads = &serde_json::from_slice::<serde_json::Value>(&body).unwrap()["reloads"];
        assert_eq!(reloads["running_sha256"], "a1");
        assert_eq!(reloads["pending_bad_sha256"], "b2");
        assert_eq!(reloads["last_error"], "why");

        let metrics = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .header("authorization", "Bearer test-admin-token")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(metrics.status(), StatusCode::OK);
        std::env::remove_var("MCP_ADMIN_TOKEN");
    }

    #[tokio::test]
    async fn metrics_fail_closed_without_admin_token() {
        let _guard = ADMIN_ENV_LOCK.lock().await;
        std::env::remove_var("MCP_ADMIN_TOKEN");
        let app = build_router(crate::protocol::test_gateway_state());
        let response = app
            .oneshot(
                Request::builder()
                    .uri("/metrics")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::FORBIDDEN);
    }
}
