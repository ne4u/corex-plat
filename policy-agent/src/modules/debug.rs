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
    let (method, path, body) = tokio::time::timeout(io_timeout, read_request(s))
        .await
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::TimedOut, "read timeout"))??;
    let (code, payload) = route(&a, &method, &path, &body).await;
    let payload = payload.to_string();
    let status = match code {
        200 => "200 OK",
        400 => "400 Bad Request",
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
async fn read_request<S>(s: &mut S) -> std::io::Result<(String, String, Vec<u8>)>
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
    let mut it = head.split_whitespace();
    let method = it.next().unwrap_or("").to_string();
    let path = it.next().unwrap_or("/").to_string();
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
    Ok((method, path, body))
}

fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|p| p + 4)
}

async fn route(a: &PolicyAgent, method: &str, path: &str, body: &[u8]) -> (u16, Value) {
    let path = path.split('?').next().unwrap_or(path);
    match (method, path) {
        ("GET", "/debug/stats") => {
            let rt = a.snapshot();
            let (ips, ja4s, keys) = a.bans.snapshot();
            (
                200,
                json!({
                    "bundle_version": rt.raw.version,
                    "bans": {"ips": ips, "ja4s": ja4s, "keys": keys},
                    "rate_limit_keys": a.limits.tracked_keys(),
                    "shared_state": rt.shared.as_ref().map(|s| s.stats_json()),
                    "agent": "corex-plat-policy",
                }),
            )
        }
        ("GET", "/debug/bans") => {
            let (ips, ja4s) = a.bans.active_entries();
            (
                200,
                json!({
                    "ips": ips.iter().map(|(ip, t)| json!([ip.to_string(), t])).collect::<Vec<_>>(),
                    "ja4s": ja4s,
                    "keys": a.bans.key_entries(),
                }),
            )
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
                    "trusted_ips": trusted.iter()
                        .map(|(ip, t)| json!([ip.to_string(), t])).collect::<Vec<_>>(),
                    "live_cxids": cxids,
                    "shared_state": rt.shared.as_ref().map(|s| s.stats_json()),
                }),
            )
        }
        ("POST", "/debug/page_protect/seed") => {
            let j: Value = serde_json::from_slice(body).unwrap_or_default();
            let rt = a.snapshot();
            let ips: Vec<IpAddr> = j
                .get("ips")
                .and_then(Value::as_array)
                .map(|a| {
                    a.iter()
                        .filter_map(Value::as_str)
                        .filter_map(|s| s.parse().ok())
                        .collect()
                })
                .unwrap_or_default();
            let n = rt.page_protect.seed_trusted(&ips);
            if let Some(shared) = &rt.shared {
                let ttl = Duration::from_secs(rt.raw.page_protect.beacon.trust_ttl_secs.max(1));
                for ip in &ips {
                    shared.publish_trust_ip(*ip, ttl).await;
                }
            }
            (200, json!({"status": "ok", "seeded": n}))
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
