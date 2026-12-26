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
use std::time::Duration;

pub const SESSION_TTL: u64 = 3600;
/// How long `/status` waits for a new count of the active sessions.
const ACTIVE_COUNT_WAIT: Duration = Duration::from_millis(500);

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
    /// When sessions were last counted, and how many there were.
    active_count_cache: Arc<parking_lot::Mutex<(f64, usize)>>,
    /// Held while sessions are counted, so that only one count runs.
    counting: Arc<tokio::sync::Mutex<()>>,
    index_touches: Arc<parking_lot::Mutex<HashMap<String, f64>>>,
    /// Web Bot Auth nonces seen without Valkey (single-replica dev setups),
    /// mapped to when they may be forgotten.
    nonces: Arc<parking_lot::Mutex<HashMap<String, f64>>>,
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
            counting: Arc::new(tokio::sync::Mutex::new(())),
            index_touches: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            nonces: Arc::new(parking_lot::Mutex::new(HashMap::new())),
        }
    }

    /// The shared Valkey client, when configured.
    pub fn valkey(&self) -> Option<&ValkeyClient> {
        self.client.as_ref()
    }

    /// True when a Web Bot Auth nonce was not seen in the replay window.
    /// Valkey errors count as a replay (fail closed).
    pub async fn wba_nonce_fresh(&self, thumbprint: &str, nonce: &str, ttl: u64) -> bool {
        if let Some(c) = &self.client {
            let mut conn = c.connection();
            return corex_identity::wba::nonce_fresh(&mut conn, thumbprint, nonce, ttl)
                .await
                .unwrap_or_else(|e| {
                    tracing::warn!("wba nonce check failed: {e}");
                    false
                });
        }
        let key = corex_identity::wba::nonce_key(thumbprint, nonce);
        let now = now_secs();
        let mut seen = self.nonces.lock();
        if seen.len() > 100_000 {
            seen.retain(|_, until| *until > now);
        }
        match seen.get(&key) {
            Some(until) if *until > now => false,
            _ => {
                seen.insert(key, now + ttl as f64);
                true
            }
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

    fn should_touch_session_index(&self, session_id: &str) -> bool {
        if self.max_sessions_per_identity == 0 {
            return false;
        }
        let now = now_secs();
        let mut touches = self.index_touches.lock();
        if now - touches.get(session_id).copied().unwrap_or(0.0) < 60.0 {
            return false;
        }
        // The map is bounded in practice by the per-identity cap, but prune
        // stale deleted session ids if cap enforcement is disabled/reconfigured.
        if touches.len() > 10_000 {
            touches.retain(|_, ts| now - *ts <= SESSION_TTL as f64);
        }
        touches.insert(session_id.to_string(), now);
        true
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
        // Insertion, stale-member pruning, counting, and eviction are one Lua
        // transaction so a deleted session cannot inflate the count and cause a
        // live session to be evicted. The operation is best-effort; session
        // security never depends on the index existing.
        if let Err(e) = c
            .index_session_and_cap(
                identity_id,
                session_id,
                SESSION_TTL,
                self.max_sessions_per_identity,
            )
            .await
        {
            ValkeyClient::log_failure("index_session_and_cap", &e);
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
    #[allow(clippy::too_many_arguments)]
    pub async fn fetch_bundle(
        &self,
        session_id: Option<&str>,
        identity_id: i64,
        jti: Option<&str>,
        token_iat: Option<i64>,
        pat_prefix: Option<&str>,
        chain_ids: &[i64],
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
                    chain_ids,
                },
                rl,
            )
            .await
        {
            Ok(b) => {
                let data: Option<SessionData> =
                    b.session_json.and_then(|s| serde_json::from_str(&s).ok());
                if let (Some(sid), Some(session)) = (session_id, data.as_ref()) {
                    // `session_bundle` renews the authoritative session TTL, so
                    // keep the cap index on the same sliding lifetime. Use the
                    // identity embedded in the session rather than the caller's
                    // claimed identity; mismatched sessions are rejected later
                    // and must not create entries in a victim identity's index.
                    if self.should_touch_session_index(sid) {
                        let client = c.clone();
                        let sid = sid.to_string();
                        let identity_id = session.identity_id;
                        tokio::spawn(async move {
                            if let Err(e) = client
                                .touch_session_index(identity_id, &sid, SESSION_TTL)
                                .await
                            {
                                ValkeyClient::log_failure("touch_session_index", &e);
                            }
                        });
                    }
                }
                SessionCheck {
                    data,
                    revoked: b.identity_revoked || b.jti_revoked,
                    rl_count: b.rl_count,
                }
            }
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
            let identity_id = match c.get(&format!("sess:{session_id}")).await {
                Ok(Some(raw)) => serde_json::from_str::<SessionData>(&raw)
                    .ok()
                    .map(|data| data.identity_id),
                _ => None,
            };
            let _ = c.expire(&format!("sess:{session_id}"), SESSION_TTL).await;
            if let Some(identity_id) = identity_id {
                if self.should_touch_session_index(session_id) {
                    if let Err(e) = c
                        .touch_session_index(identity_id, session_id, SESSION_TTL)
                        .await
                    {
                        ValkeyClient::log_failure("touch_session_index", &e);
                    }
                }
            }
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
            // Read once so the per-identity cap index can be kept in sync with
            // authoritative deletion. If the read fails, still delete the
            // session; cap pruning in the eviction Lua removes any stale member.
            let identity_id = match c.get(&format!("sess:{session_id}")).await {
                Ok(Some(raw)) => serde_json::from_str::<SessionData>(&raw)
                    .ok()
                    .map(|data| data.identity_id),
                _ => None,
            };
            let result = match identity_id {
                Some(iid) => c.delete_session_with_index(session_id, iid).await,
                None => c.del(&format!("sess:{session_id}")).await,
            };
            if let Err(e) = result {
                ValkeyClient::log_failure("session_delete", &e);
            }
        }
        self.memory.lock().remove(session_id);
        self.index_touches.lock().remove(session_id);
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
        c.count_live_indexed_sessions(identity_id)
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
        // In its own task: a slow Valkey must not hold /status up, and a caller
        // that gives up must not stop the count. Until it is done, the last
        // count is the answer.
        if let Ok(counting) = self.counting.clone().try_lock_owned() {
            let (client, cache) = (c.clone(), self.active_count_cache.clone());
            let count = tokio::spawn(async move {
                let _counting = counting;
                let count = client.scan_count("sess:*", 100).await.unwrap_or(0);
                *cache.lock() = (now_secs(), count);
            });
            let _ = tokio::time::timeout(ACTIVE_COUNT_WAIT, count).await;
        }
        self.active_count_cache.lock().1
    }
}

fn generate_session_id() -> String {
    // 32 bytes of randomness, URL-safe base64 (no padding) ≈ 43 chars.
    use base64::Engine;
    let mut bytes = [0u8; 32];
    use rand::TryRng;
    rand::rngs::SysRng
        .try_fill_bytes(&mut bytes)
        .expect("system RNG failed");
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
