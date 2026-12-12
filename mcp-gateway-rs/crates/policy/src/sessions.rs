//! Session manager — Valkey-backed, `mcp:gw:` prefixed.
//!
//! Mirrors `mcp-gateway/sessions.py`:
//! - Key: `mcp:gw:sess:<id>`
//! - Value: JSON `{identity_id, team_id, created_at, upstreams: {server_id: sid}}`
//! - TTL: 1 hour sliding (refreshed on each request)

use crate::revocation::revocation_fail_closed;
use crate::valkey::{RevocationContext, ValkeyClient};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::sync::Arc;

pub const SESSION_TTL: u64 = 3600;

fn default_protocol_version() -> String {
    "2025-03-26".into()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionData {
    pub identity_id: i64,
    pub team_id: i64,
    pub created_at: f64,
    #[serde(default = "default_protocol_version")]
    pub protocol_version: String,
    #[serde(default)]
    pub upstreams: std::collections::BTreeMap<String, String>,
}

/// Result of the one-round-trip session + revocation + rate-limit batch.
pub struct SessionCheck {
    pub data: Option<SessionData>,
    /// Identity- or jti-level revocation hit.
    pub revoked: bool,
    /// Post-increment per-tool rate-limit count (None when no limit applies
    /// or Valkey is unavailable — the caller treats that as fail-open).
    pub rl_count: Option<i64>,
}

#[derive(Clone)]
pub struct SessionStore {
    client: Option<ValkeyClient>,
    memory: Arc<parking_lot::Mutex<HashMap<String, SessionData>>>,
    max_sessions_per_identity: usize,
    active_count_cache: Arc<parking_lot::Mutex<(f64, usize)>>,
}

impl SessionStore {
    pub fn new(client: Option<ValkeyClient>) -> Self {
        let max_sessions_per_identity = std::env::var("MCP_MAX_SESSIONS_PER_IDENTITY")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(100);
        Self {
            client,
            memory: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            max_sessions_per_identity,
            active_count_cache: Arc::new(parking_lot::Mutex::new((0.0, 0))),
        }
    }

    fn memory_get(&self, session_id: &str) -> Option<SessionData> {
        let mut memory = self.memory.lock();
        let expired = memory
            .get(session_id)
            .map(|d| now_secs() - d.created_at > SESSION_TTL as f64)
            .unwrap_or(false);
        if expired {
            memory.remove(session_id);
            return None;
        }
        memory.get(session_id).cloned()
    }

    fn memory_store(&self, session_id: &str, data: &SessionData) {
        let mut memory = self.memory.lock();
        memory.insert(session_id.to_string(), data.clone());
        // Enforce the same per-identity cap in fallback mode. Entries are
        // small, but random session creation must not grow memory without bound.
        if self.max_sessions_per_identity > 0 {
            let mut per_identity: Vec<(String, f64)> = memory
                .iter()
                .filter(|(_, d)| d.identity_id == data.identity_id)
                .map(|(id, d)| (id.clone(), d.created_at))
                .collect();
            per_identity.sort_by(|a, b| a.1.partial_cmp(&b.1).unwrap_or(std::cmp::Ordering::Equal));
            let excess = per_identity
                .len()
                .saturating_sub(self.max_sessions_per_identity);
            for (id, _) in per_identity.into_iter().take(excess) {
                memory.remove(&id);
            }
        }
        // Opportunistically prune expired fallback sessions.
        let now = now_secs();
        memory.retain(|_, d| now - d.created_at <= SESSION_TTL as f64);
    }

    /// Create a new session, store in Valkey when available, and return the
    /// session ID. If the Valkey write errors, the session is kept in the
    /// local TTL-enforced fallback so one gateway instance remains usable
    /// during an outage.
    pub async fn create(&self, identity_id: i64, team_id: i64, protocol_version: &str) -> String {
        let session_id = generate_session_id();
        let data = SessionData {
            identity_id,
            team_id,
            created_at: now_secs(),
            protocol_version: protocol_version.to_string(),
            upstreams: Default::default(),
        };
        let payload = serde_json::to_string(&data).unwrap_or_else(|_| "{}".into());
        if let Some(c) = &self.client {
            match c
                .setex(&format!("sess:{session_id}"), SESSION_TTL, &payload)
                .await
            {
                Ok(_) => {
                    self.index_session_valkey(c, identity_id, &session_id).await;
                }
                Err(e) => ValkeyClient::log_failure("session_create", &e),
            }
        }
        // Mirror the session locally. It is only read when Valkey operations
        // error, never in preference to an authoritative Valkey negative.
        self.memory_store(&session_id, &data);
        session_id
    }

    async fn index_session_valkey(&self, c: &ValkeyClient, identity_id: i64, session_id: &str) {
        if self.max_sessions_per_identity == 0 {
            return;
        }
        // Sorted-set index for inexpensive active-session counts and caps.
        // The cleanup operations are best-effort; session security never
        // depends on the index existing.
        let index_key = format!("sess_by_identity:{identity_id}");
        let now_ms = (now_secs() * 1000.0) as i64;
        let cutoff = now_ms - (SESSION_TTL as i64 * 1000);
        let mut pipe = redis::pipe();
        pipe.cmd("ZREMRANGEBYSCORE")
            .arg(ValkeyClient::key(&index_key))
            .arg("-inf")
            .arg(cutoff)
            .ignore();
        pipe.cmd("ZADD")
            .arg(ValkeyClient::key(&index_key))
            .arg(now_ms)
            .arg(session_id)
            .ignore();
        pipe.cmd("EXPIRE")
            .arg(ValkeyClient::key(&index_key))
            .arg(SESSION_TTL as i64)
            .arg("NX")
            .ignore();
        pipe.cmd("ZCARD").arg(ValkeyClient::key(&index_key));
        // Pipeline execution is deliberately indirect through a raw helper on
        // ValkeyClient to keep connection details encapsulated.
        if let Ok(count) = c.pipeline_zcard(pipe).await {
            if count > self.max_sessions_per_identity as i64 {
                let excess = count - self.max_sessions_per_identity as i64;
                let _ = c.evict_oldest_sessions(&index_key, excess).await;
            }
        }
    }

    /// Retrieve session data. A Valkey `nil` is authoritative and returns
    /// None; the in-memory fallback is consulted only when the Valkey operation
    /// itself errors (or no Valkey client exists).
    pub async fn get(&self, session_id: &str) -> Option<SessionData> {
        if session_id.is_empty() {
            return None;
        }
        let Some(c) = &self.client else {
            return self.memory_get(session_id);
        };
        match c.get(&format!("sess:{session_id}")).await {
            Ok(Some(raw)) => serde_json::from_str(&raw).ok(),
            Ok(None) => None,
            Err(e) => {
                ValkeyClient::log_failure("session_get", &e);
                self.memory_get(session_id)
            }
        }
    }

    /// Fetch + touch the session, check identity/jti revocation, and
    /// optionally increment a per-tool rate-limit counter — all in a single
    /// Valkey round trip.
    ///
    /// `session_id` may be None/empty (e.g. `initialize`), in which case only
    /// the revocation reads are piped. Identity revocation is a timestamp
    /// cutoff compared with `token_iat` (or the PAT prefix generation). Legacy
    /// numeric markers keep no-`iat` credentials revoked while the marker exists.
    /// `rl` is `(key_suffix, window_seconds)` — e.g.
    /// `("123:my-tool", 60)`.
    ///
    /// Failure semantics: revocation fails open unless `MCP_REVOCATION_FAIL_CLOSED`
    /// is enabled; a missing/unparseable session
    /// yields `data: None`, and a Valkey outage falls back to the bounded local
    /// mirror only when the Valkey operation itself errors. An authoritative
    /// Valkey miss is never overridden by the mirror.
    pub async fn fetch_bundle(
        &self,
        session_id: Option<&str>,
        identity_id: i64,
        jti: Option<&str>,
        token_iat: Option<i64>,
        pat_prefix: Option<&str>,
        rl: Option<(&str, u64)>,
    ) -> SessionCheck {
        let Some(c) = &self.client else {
            let data = session_id.and_then(|sid| self.memory_get(sid));
            if let (Some(sid), Some(mut data)) = (session_id, data) {
                // Mirror Valkey's sliding TTL without reviving expired entries:
                // memory_get has already removed those.
                data.created_at = now_secs();
                self.memory_store(sid, &data);
                return SessionCheck {
                    data: Some(data),
                    revoked: revocation_fail_closed(),
                    rl_count: None,
                };
            }
            return SessionCheck {
                data: None,
                revoked: revocation_fail_closed(),
                rl_count: None,
            };
        };
        let session_id = session_id.filter(|s| !s.is_empty());
        match c
            .session_bundle(
                session_id,
                SESSION_TTL,
                RevocationContext {
                    identity_id,
                    jti,
                    token_iat,
                    pat_prefix,
                },
                rl,
            )
            .await
        {
            Ok(b) => SessionCheck {
                data: b.session_json.and_then(|s| serde_json::from_str(&s).ok()),
                revoked: b.identity_revoked || b.jti_revoked,
                rl_count: b.rl_count,
            },
            Err(e) => {
                ValkeyClient::log_failure("session_bundle", &e);
                // Best-effort fallback: try a plain GET so a transient pipe
                // error does not strand a healthy session.
                let data = match session_id {
                    Some(sid) => self.get(sid).await,
                    None => None,
                };
                SessionCheck {
                    data,
                    revoked: revocation_fail_closed(),
                    rl_count: None,
                }
            }
        }
    }

    /// Slide the TTL forward in Valkey and the local fallback.
    pub async fn refresh(&self, session_id: &str) {
        if let Some(c) = &self.client {
            let _ = c.expire(&format!("sess:{session_id}"), SESSION_TTL).await;
        }
        let mut memory = self.memory.lock();
        if let Some(data) = memory.get_mut(session_id) {
            if now_secs() - data.created_at <= SESSION_TTL as f64 {
                data.created_at = now_secs();
            }
        }
    }

    /// Delete a session from Valkey and the local fallback.
    pub async fn delete(&self, session_id: &str) {
        if let Some(c) = &self.client {
            let _ = c.del(&format!("sess:{session_id}")).await;
        }
        self.memory.lock().remove(session_id);
    }

    /// Store the upstream MCP session ID for a given server atomically. The
    /// Lua update avoids the former GET/SETEX lost-update race between
    /// concurrent first calls to different upstreams.
    pub async fn set_upstream_session(&self, session_id: &str, server_id: i64, upstream_sid: &str) {
        if let Some(c) = &self.client {
            match c
                .set_upstream_session_atomic(
                    &format!("sess:{session_id}"),
                    server_id,
                    upstream_sid,
                    SESSION_TTL,
                )
                .await
            {
                Ok(true) => {
                    let mut memory = self.memory.lock();
                    if let Some(data) = memory.get_mut(session_id) {
                        data.upstreams
                            .insert(server_id.to_string(), upstream_sid.to_string());
                    }
                    return;
                }
                Ok(false) => {}
                Err(e) => ValkeyClient::log_failure("set_upstream_session", &e),
            }
        }
        // Fallback/error path: update only the local copy. Do not resurrect a
        // session that Valkey authoritatively reports as absent.
        let mut memory = self.memory.lock();
        if let Some(data) = memory.get_mut(session_id) {
            if now_secs() - data.created_at <= SESSION_TTL as f64 {
                data.upstreams
                    .insert(server_id.to_string(), upstream_sid.to_string());
            }
        }
    }

    /// Count active sessions for one identity using the sorted-set index when
    /// available. This is used by /status instead of unbounded SCAN where possible.
    pub async fn active_count_for_identity(&self, identity_id: i64) -> Option<usize> {
        let c = self.client.as_ref()?;
        c.zcard(&format!("sess_by_identity:{identity_id}"))
            .await
            .ok()
            .map(|n| n as usize)
    }

    /// Get the stored upstream session ID for a server.
    pub async fn get_upstream_session(&self, session_id: &str, server_id: i64) -> Option<String> {
        self.get(session_id)
            .await
            .and_then(|d| d.upstreams.get(&server_id.to_string()).cloned())
    }

    /// Check if a session exists and is valid.
    pub async fn validate(&self, session_id: &str) -> bool {
        self.get(session_id).await.is_some()
    }

    /// Count active sessions. With Valkey this is best-effort across the
    /// cluster; without Valkey it reflects the local fallback store.
    pub async fn active_count(&self) -> usize {
        let Some(c) = &self.client else {
            let now = now_secs();
            let mut fallback = self.memory.lock();
            fallback.retain(|_, data| now - data.created_at < SESSION_TTL as f64);
            return fallback.len();
        };
        // /status should not launch up to 100 SCAN batches on every scrape.
        // A five-second snapshot is sufficiently fresh for observability and
        // bounds Valkey work under admin polling.
        let now = now_secs();
        {
            let cache = self.active_count_cache.lock();
            if now - cache.0 < 5.0 {
                return cache.1;
            }
        }
        let count = c.scan_count("sess:*", 100).await.unwrap_or(0);
        *self.active_count_cache.lock() = (now, count);
        count
    }
}

fn generate_session_id() -> String {
    // 32 bytes of randomness, URL-safe base64 (no padding) ≈ 43 chars.
    use base64::Engine;
    let mut bytes = [0u8; 32];
    use rand::RngCore;
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn now_secs() -> f64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs_f64())
        .unwrap_or(0.0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn no_valkey_uses_bounded_memory_fallback() {
        let store = SessionStore::new(None);
        let id = store.create(1, 1, "2025-03-26").await;
        assert!(!id.is_empty());
        let session = store.get(&id).await.expect("memory fallback session");
        assert_eq!(session.identity_id, 1);
        assert!(store.validate(&id).await);
        assert_eq!(store.active_count().await, 1);
        store.delete(&id).await;
        assert!(store.get(&id).await.is_none());
    }

    #[test]
    fn session_data_serializes() {
        let d = SessionData {
            identity_id: 1,
            team_id: 2,
            created_at: 1000.0,
            protocol_version: "2025-03-26".into(),
            upstreams: Default::default(),
        };
        let s = serde_json::to_string(&d).unwrap();
        assert!(s.contains("\"identity_id\":1"));
        let back: SessionData = serde_json::from_str(&s).unwrap();
        assert_eq!(back.identity_id, 1);
    }

    #[test]
    fn session_id_is_url_safe() {
        let id = generate_session_id();
        assert!(id.len() >= 40);
        assert!(id
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_'));
    }

    #[test]
    fn json_helper() {
        // Sanity: serde_json round-trips session data.
        let d = SessionData {
            identity_id: 1,
            team_id: 2,
            created_at: 1.0,
            protocol_version: "2025-03-26".into(),
            upstreams: Default::default(),
        };
        let s = serde_json::to_string(&d).unwrap();
        assert!(serde_json::from_str::<SessionData>(&s).is_ok());
    }
}
