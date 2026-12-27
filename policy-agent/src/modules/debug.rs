//! Debug/state API — the HTTP surface the control plane's Zones viewer
//! (and ops tooling) uses to inspect agent-side state that the Angie
//! ``api`` tree can't see: ban tables, sliding-window rate keys,
//! beacon-trust set, active-check state, loaded-bundle info.
//!
//! Stdlib-tokio HTTP/1.1 — no web framework for a JSON state dump.
//! Bind via ``POLICY_AGENT_DEBUG_LISTEN`` (default
//! ``tcp:127.0.0.1:9200``); ``unix:`` paths also accepted.
//!
//!   GET  /debug/stats          counters + bundle version
//!   GET  /debug/bans           live bans (ips/ja4s/string keys, TTL)
//!   GET  /debug/ratelimits     per-(ns,rule,key) window counts
//!   GET  /debug/page_protect   trusted IPs + live cxid count
//!   GET  /debug/health         active-check state per server
//!   GET  /debug/bundle         loaded bundle version + section sizes
//!   GET  /debug/xdp            XDP mirror + sidecar status (maps, modes, drops)
//!   POST /debug/clear          {"table":"bans"|"ratelimits"|"trusted"}

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, UnixListener};
use tracing::{info, warn};

use crate::agent::PolicyAgent;
use crate::modules::ratelimit::Ns;
use crate::modules::transforms::Transforms;

pub async fn serve(agent: Arc<PolicyAgent>, listen: &str) -> anyhow::Result<()> {
    if let Some(path) = listen.strip_prefix("unix:") {
        let _ = std::fs::remove_file(path);
        let l = UnixListener::bind(path)?;
        info!("debug API on unix:{path}");
        loop {
            match l.accept().await {
                Ok((mut s, _)) => {
                    let a = Arc::clone(&agent);
                    tokio::spawn(async move {
                        let _ = handle(&mut s, a).await;
                    });
                }
                Err(e) => warn!("debug accept: {e}"),
            }
        }
    } else {
        let addr = listen.strip_prefix("tcp:").unwrap_or(listen);
        let l = TcpListener::bind(addr).await?;
        info!("debug API on {addr}");
        loop {
            match l.accept().await {
                Ok((mut s, _)) => {
                    let a = Arc::clone(&agent);
                    tokio::spawn(async move {
                        let _ = handle(&mut s, a).await;
                    });
                }
                Err(e) => warn!("debug accept: {e}"),
            }
        }
    }
}

async fn handle<S>(s: &mut S, a: Arc<PolicyAgent>) -> std::io::Result<()>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let io_timeout = Duration::from_secs(5);
    let (method, path, headers, body) = tokio::time::timeout(io_timeout, read_request(s))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))??;
    // The tables can be large: they are read and written out on a thread that
    // serves no traffic.
    let main = tokio::runtime::Handle::current();
    let (code, payload) = tokio::task::spawn_blocking(move || {
        let (code, payload) = main.block_on(route(&a, &method, &path, &body, &headers));
        (code, payload.to_string())
    })
    .await?;
    let status = match code {
        200 => "200 OK",
        400 => "400 Bad Request",
        401 => "401 Unauthorized",
        404 => "404 Not Found",
        _ => "500 Internal Server Error",
    };
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
        payload.len()
    );
    tokio::time::timeout(io_timeout, s.write_all(resp.as_bytes()))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "write timeout"))?
}

/// Minimal request read — request line + headers, then Content-Length
/// body. Requests here are small JSON; 64KiB cap is generous.
/// Header names are lowercased for case-insensitive lookup.
async fn read_request<S>(
    s: &mut S,
) -> std::io::Result<(String, String, Vec<(String, String)>, Vec<u8>)>
where
    S: AsyncRead + Unpin,
{
    let mut buf = Vec::with_capacity(4096);
    let mut chunk = [0u8; 4096];
    let head_end;
    loop {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::UnexpectedEof,
                "eof",
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(p) = find_head_end(&buf) {
            head_end = p;
            break;
        }
        if buf.len() > 64 * 1024 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "head too large",
            ));
        }
    }
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut it = request_line.split_whitespace();
    let method = it.next().unwrap_or("").to_string();
    let path = it.next().unwrap_or("/").to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| {
            let (k, v) = l.split_once(':')?;
            Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
        })
        .collect();
    let clen = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length").then_some(v)
        })
        .and_then(|v| v.trim().parse::<usize>().ok())
        .unwrap_or(0)
        .min(64 * 1024);
    let mut body = buf[head_end..].to_vec();
    while body.len() < clen {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(clen);
    Ok((method, path, headers, body))
}

fn header_value<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

/// Constant-time token comparison — the debug token is a bearer secret,
/// so byte equality must not short-circuit on length-matched prefixes.
fn token_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    a.iter().zip(b.iter()).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Extract the presented credential: `Authorization: Bearer <token>` or
/// the `x-corex-debug-token` header used by simple tooling.
fn presented_token(headers: &[(String, String)]) -> Option<&str> {
    if let Some(auth) = header_value(headers, "authorization") {
        if let Some(token) = auth
            .strip_prefix("Bearer ")
            .or_else(|| auth.strip_prefix("bearer "))
        {
            return Some(token.trim());
        }
    }
    header_value(headers, "x-corex-debug-token")
}

fn debug_authorized(a: &PolicyAgent, headers: &[(String, String)]) -> bool {
    let required = &a.snapshot().raw.debug_api.token;
    // Fail closed: an empty token means the control plane has not
    // provisioned auth yet (or the env/DB token is missing). The debug
    // API mutates bans/trust cluster-wide in HA mode and must never be
    // reachable without a shared secret — even on the compose network.
    if required.is_empty() {
        return false;
    }
    presented_token(headers).is_some_and(|t| token_eq(t, required))
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

async fn route(
    a: &PolicyAgent,
    method: &str,
    path: &str,
    body: &[u8],
    headers: &[(String, String)],
) -> (u16, Value) {
    let (path, query) = path.split_once('?').unwrap_or((path, ""));
    // Every debug endpoint exposes or mutates enforcement state — and in
    // HA shared-state mode mutations replicate cluster-wide — so the
    // bearer token gates reads as well as writes.
    if !debug_authorized(a, headers) {
        return (401, json!({"status": "error", "message": "unauthorized"}));
    }
    match (method, path) {
        ("GET", "/debug/stats") => {
            let rt = a.snapshot();
            let (ips, ja4s, keys) = a.bans.snapshot();
            let b = &rt.raw;
            let health = a.health.snapshot();
            let health_up = health.values().filter(|v| v.up).count();
            let health_down = health.len().saturating_sub(health_up);
            (
                200,
                json!({
                    "agent": "corex-plat-policy",
                    "agent_id": "corex-plat-policy/0.1",
                    "bundle_version": b.version,
                    // Process-local boot id so the control plane can detect
                    // agent restarts and re-seed beacon trust.
                    "boot_id": a.boot_id(),
                    "uptime_secs": a.uptime_secs(),
                    "control_pushers": a.control_pushers(),
                    "bans": {"ips": ips, "ja4s": ja4s, "keys": keys},
                    "rate_limit_keys": a.limits.tracked_keys(),
                    "shared_state": rt.shared.as_ref().map(|s| s.stats_json()),
                    "xnap": a.xnap_stats_json(),
                    "events": a.events.stats_json(),
                    "logins": a.login_stats_json(),
                    "objects": a.tally_stats_json(),
                    "shown": a.shown_stats_json(),
                    "reloads": a.reload_stats_json(),
                    "response_taps": a.tap_stats_json(),
                    "bundle": {
                        "version": b.version,
                        "security_rules": b.security_rules.len(),
                        "rate_limits": b.rate_limits.len(),
                        "waf_profiles": b.waf_profiles.len(),
                        "lists": b.lists.len(),
                        "health_checks": b.health_checks.len(),
                        "csp_policies": b.page_protect.policies.len(),
                    },
                    "health_checks": {
                        "total": health.len(),
                        "up": health_up,
                        "down": health_down,
                    },
                }),
            )
        }
        ("GET", "/debug/bans") => {
            let (ips, ja4s) = a.bans.active_entries();
            let edge = a.bans.active_edge_ips();
            // Everything the XDP guard holds for source addresses, so the
            // Zones viewer can mark mirrored rows (and show edge-only ones).
            // It holds an IPv6 address as its /64.
            let banned: std::collections::HashSet<_> =
                ips.iter().map(|(ip, _)| corex_xdp::ban_addr(*ip)).collect();
            let xdp_ips: std::collections::BTreeSet<String> = edge
                .iter()
                .map(|(ip, _)| ip)
                .chain(ips.iter().map(|(ip, _)| ip))
                .filter(|ip| a.xdp.is_mirrored_ip(ip))
                .map(|ip| ip.to_string())
                .collect();
            let edge_only: Vec<Value> = edge
                .iter()
                .filter(|(ip, _)| !banned.contains(ip))
                .map(|(ip, t)| json!([ip.to_string(), t.as_secs()]))
                .collect();
            (
                200,
                json!({
                    "ips": ips.iter().map(|(ip, t)| json!([ip.to_string(), t])).collect::<Vec<_>>(),
                    "ja4s": ja4s,
                    "ja4ts": a.bans.active_ja4ts(),
                    "edge_ips": edge_only,
                    "xdp_ips": xdp_ips,
                    "keys": a.bans.key_entries(),
                }),
            )
        }
        ("GET", "/debug/xdp") => (200, a.xdp.status_json()),
        ("GET", "/debug/discovery") => (200, a.discovery_core.stats_json()),
        ("GET", "/debug/jwks") => (200, json!({"urls": a.jwks.status()})),
        ("GET", "/debug/crowdsec") => {
            let search = crate::modules::crowdsec::Search::from_query(query);
            (200, a.crowdsec.status_json(&search))
        }
        ("GET", "/debug/ratelimits") => {
            let entries: Vec<Value> = a
                .limits
                .entries()
                .into_iter()
                .map(|(ns, rule, key, count, age)| {
                    json!({
                        "ns": ns_str(ns),
                        "rule": rule,
                        "key": key,
                        "count": count,
                        "newest_age_secs": age,
                    })
                })
                .collect();
            let shared_entries = match &a.snapshot().shared {
                Some(shared) => shared.rate_entries().await,
                None => Vec::new(),
            };
            (
                200,
                json!({"entries": entries, "shared_entries": shared_entries}),
            )
        }
        ("GET", "/debug/page_protect") => {
            let rt = a.snapshot();
            let (trusted, cxids) = rt.page_protect.snapshot();
            (
                200,
                json!({
                    "enabled": rt.page_protect.enabled(),
                    // [ip, remaining_ttl, granted_age_secs]
                    "trusted_ips": trusted.iter()
                        .map(|(ip, t, age)| json!([ip.to_string(), t, age])).collect::<Vec<_>>(),
                    "live_cxids": cxids,
                    "shared_events": rt.page_protect.shared_events_json(),
                    "shared_state": rt.shared.as_ref().map(|s| s.stats_json()),
                }),
            )
        }
        ("POST", "/debug/page_protect/seed") => {
            if body.is_empty() {
                return (
                    400,
                    json!({"status": "error", "message": "empty body"}),
                );
            }
            let j: Value = match serde_json::from_slice(body) {
                Ok(v) => v,
                Err(_) => {
                    return (
                        400,
                        json!({"status": "error", "message": "invalid json (body may be truncated)"}),
                    );
                }
            };
            let rt = a.snapshot();
            let default_ttl = Duration::from_secs(rt.raw.page_protect.beacon.trust_ttl_secs.max(1));
            // Prefer `entries: [[ip, remaining_ttl], ...]` or
            // `[[ip, remaining_ttl, granted_age_secs], ...]` so re-seeds
            // preserve remaining TTL and absolute max age. Legacy
            // `ips: [str]` still works.
            let mut entries: Vec<(IpAddr, Duration, Option<Duration>)> = Vec::new();
            let mut dropped = 0usize;
            if let Some(arr) = j.get("entries").and_then(Value::as_array) {
                for item in arr {
                    let pair = item.as_array();
                    let (ip_s, ttl_v, age_v) = match pair {
                        Some(p) if p.len() >= 3 => (
                            p[0].as_str(),
                            p[1].as_u64().or_else(|| p[1].as_i64().map(|n| n as u64)),
                            p[2].as_u64().or_else(|| p[2].as_i64().map(|n| n as u64)),
                        ),
                        Some(p) if p.len() >= 2 => (
                            p[0].as_str(),
                            p[1].as_u64().or_else(|| p[1].as_i64().map(|n| n as u64)),
                            None,
                        ),
                        _ => (None, None, None),
                    };
                    match (ip_s.and_then(|s| s.parse::<IpAddr>().ok()), ttl_v) {
                        (Some(ip), Some(ttl)) => {
                            let age = age_v.map(Duration::from_secs);
                            entries.push((
                                ip,
                                Duration::from_secs(ttl.max(1).min(default_ttl.as_secs())),
                                age,
                            ));
                        }
                        _ => dropped += 1,
                    }
                }
            } else if let Some(arr) = j.get("ips").and_then(Value::as_array) {
                for item in arr {
                    match item.as_str().and_then(|s| s.parse::<IpAddr>().ok()) {
                        Some(ip) => entries.push((ip, default_ttl, None)),
                        None => dropped += 1,
                    }
                }
            }
            // Bound seed size so a buggy persist loop cannot grow the
            // trusted map without limit.
            const MAX_SEED: usize = 50_000;
            if entries.len() > MAX_SEED {
                dropped += entries.len() - MAX_SEED;
                entries.truncate(MAX_SEED);
            }
            let n = rt.page_protect.seed_trusted_entries(&entries);
            if let Some(shared) = &rt.shared {
                for (ip, ttl, _) in &entries {
                    shared.publish_trust_ip(*ip, *ttl).await;
                }
            }
            (200, json!({"status": "ok", "seeded": n, "dropped": dropped}))
        }
        ("GET", "/debug/state") => {
            let rt = a.snapshot();
            (
                200,
                rt.shared
                    .as_ref()
                    .map(|s| s.stats_json())
                    .unwrap_or_else(|| json!({"enabled": false})),
            )
        }
        ("GET", "/debug/health") => {
            let snap = a.health.snapshot();
            let map: serde_json::Map<String, Value> = snap
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        json!({
                            "up": v.up,
                            "consec_fail": v.consec_fail,
                            "consec_pass": v.consec_pass,
                            "last_change": v.last_change,
                            "last_error": v.last_error,
                        }),
                    )
                })
                .collect();
            (200, Value::Object(map))
        }
        ("GET", "/debug/bundle") => {
            let rt = a.snapshot();
            let b = &rt.raw;
            (
                200,
                json!({
                    "version": b.version,
                    "security_rules": b.security_rules.len(),
                    "rate_limits": b.rate_limits.len(),
                    "waf_profiles": b.waf_profiles.len(),
                    "lists": b.lists.len(),
                    "health_checks": b.health_checks.len(),
                    "csp_policies": b.page_protect.policies.len(),
                }),
            )
        }
        ("POST", "/debug/clear") => {
            let j: Value = serde_json::from_slice(body).unwrap_or_default();
            let rt = a.snapshot();
            match j.get("table").and_then(Value::as_str) {
                Some("bans") => {
                    a.bans.clear_all();
                    let central_ok = match &rt.shared {
                        Some(shared) => shared.clear_bans().await,
                        None => true,
                    };
                    if central_ok {
                        (200, json!({"status": "ok", "cleared": "bans"}))
                    } else {
                        (
                            503,
                            json!({"status": "error", "message": "local bans cleared; shared state unavailable"}),
                        )
                    }
                }
                Some("ratelimits") => {
                    a.limits.clear_all();
                    let central_ok = match &rt.shared {
                        Some(shared) => shared.clear_ratelimits().await,
                        None => true,
                    };
                    if central_ok {
                        (200, json!({"status": "ok", "cleared": "ratelimits"}))
                    } else {
                        (
                            503,
                            json!({"status": "error", "message": "local rate limits cleared; shared state unavailable"}),
                        )
                    }
                }
                Some("trusted") | Some("beacon_trust") => {
                    rt.page_protect.clear_trusted();
                    let central_ok = match &rt.shared {
                        Some(shared) => shared.clear_trusted().await,
                        None => true,
                    };
                    if central_ok {
                        (200, json!({"status": "ok", "cleared": "trusted"}))
                    } else {
                        (
                            503,
                            json!({"status": "error", "message": "local trusted IPs cleared; shared state unavailable"}),
                        )
                    }
                }
                _ => (
                    400,
                    json!({
                        "status": "error",
                        "message": "table must be bans|ratelimits|trusted",
                    }),
                ),
            }
        }
        // What a rule that is still being written would do.
        ("POST", "/debug/transforms/preview") => {
            #[derive(serde::Deserialize)]
            struct Sample {
                rule: crate::config::TransformCfg,
                content_type: String,
                text: String,
            }
            let sample: Sample = match serde_json::from_slice(body) {
                Ok(sample) => sample,
                Err(e) => return (400, json!({"status": "error", "message": e.to_string()})),
            };
            match Transforms::preview(sample.rule, &sample.content_type, sample.text.as_bytes()).await {
                Ok(text) => (200, json!({"status": "ok", "text": String::from_utf8_lossy(&text)})),
                Err(e) => (200, json!({"status": "ok", "problem": e})),
            }
        }
        ("GET", "/health") | ("GET", "/healthz") => (200, json!({"status": "ok"})),
        _ => (404, json!({"status": "error", "message": "not found"})),
    }
}

fn ns_str(ns: Ns) -> &'static str {
    match ns {
        Ns::Req => "req",
        Ns::WafEvents => "waf",
        Ns::RespCode => "resp_code",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> Vec<(String, String)> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn token_eq_is_exact() {
        assert!(token_eq("secret", "secret"));
        assert!(!token_eq("secret", "secreu"));
        assert!(!token_eq("secret", "secre"));
        assert!(!token_eq("secret", "secret\0"));
        assert!(!token_eq("", "x"));
    }

    #[test]
    fn presented_token_bearer_and_header_forms() {
        let h = headers(&[("authorization", "Bearer abc123")]);
        assert_eq!(presented_token(&h), Some("abc123"));
        let h = headers(&[("authorization", "bearer abc123")]);
        assert_eq!(presented_token(&h), Some("abc123"));
        let h = headers(&[("x-corex-debug-token", "tok")]);
        assert_eq!(presented_token(&h), Some("tok"));
        let h = headers(&[("authorization", "Basic abc123")]);
        assert_eq!(presented_token(&h), None);
        let h = headers(&[]);
        assert_eq!(presented_token(&h), None);
    }

    #[tokio::test]
    async fn answers_do_not_take_a_traffic_thread() {
        let mut bundle = crate::config::PolicyBundle::default();
        bundle.debug_api.token = "tok".into();
        let agent = Arc::new(PolicyAgent::new(bundle, None).expect("agent builds"));
        let ask = |token: &str| {
            let request = format!("GET /debug/ratelimits HTTP/1.1\r\nx-corex-debug-token: {token}\r\n\r\n");
            let agent = agent.clone();
            async move {
                let (mut us, mut them) = tokio::io::duplex(64 * 1024);
                us.write_all(request.as_bytes()).await.unwrap();
                handle(&mut them, agent).await.unwrap();
                drop(them);
                let mut answer = String::new();
                us.read_to_string(&mut answer).await.unwrap();
                answer
            }
        };
        let answer = ask("tok").await;
        assert!(answer.starts_with("HTTP/1.1 200 OK\r\n"), "{answer}");
        assert!(answer.ends_with(r#"{"entries":[],"shared_entries":[]}"#), "{answer}");
        assert!(ask("wrong").await.starts_with("HTTP/1.1 401 "));
    }

    #[test]
    fn header_lookup_is_case_insensitive_through_lowercase_storage() {
        // read_request lowercases header names at parse time.
        let h = headers(&[("authorization", "Bearer x")]);
        assert_eq!(header_value(&h, "authorization"), Some("Bearer x"));
        assert_eq!(header_value(&h, "content-length"), None);
    }
}
