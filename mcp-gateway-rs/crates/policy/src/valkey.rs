//! Shared Valkey (Redis-compatible) async client for the Rust gateway.
//!
//! All keys are isolated under the `mcp:gw:` prefix so the Rust gateway does
//! not collide with the Python gateway's `mcp:` keys during parallel validation.

use crate::valkey_connection::{ValkeyConfig, ValkeyConnection};
use redis::AsyncCommands;
use tracing::warn;

/// Key prefix for all Rust-gateway Valkey state.
pub const GW_PREFIX: &str = "mcp:gw:";

/// A Valkey client wrapper. Cloning is cheap (shares a multiplexed connection).
#[derive(Clone)]
pub struct ValkeyClient {
    conn: ValkeyConnection,
}

/// Credential identity inputs used for the pipelined revocation check.
#[derive(Clone, Copy)]
pub struct RevocationContext<'a> {
    pub identity_id: i64,
    pub jti: Option<&'a str>,
    pub token_iat: Option<i64>,
    pub pat_prefix: Option<&'a str>,
    /// Other identities in a delegation chain; each one's revocation marker
    /// also rejects the token (judged by `iat`, not the PAT prefix).
    pub chain_ids: &'a [i64],
}

/// Results of [`ValkeyClient::session_bundle`].
pub struct SessionBundle {
    pub session_json: Option<String>,
    pub identity_revoked: bool,
    pub jti_revoked: bool,
    /// Post-increment per-tool rate-limit count (when a limit was configured).
    pub rl_count: Option<i64>,
}

/// Shared with the policy agent (`corex_identity::revocation`).
fn identity_revoked_by_marker(
    marker: &str,
    token_iat: Option<i64>,
    pat_prefix: Option<&str>,
) -> bool {
    corex_identity::revocation::marker_revokes(marker, token_iat, pat_prefix)
}

impl ValkeyClient {
    /// Client for the server named in the environment, see
    /// [`ValkeyConfig::from_env`]. None when `VALKEY_HOST` is set to nothing.
    ///
    /// It does not wait for the server: it connects on first use, and again
    /// whenever the connection is lost, so Valkey may start after the gateway.
    pub fn from_env() -> Option<Self> {
        let conn = ValkeyConnection::new(ValkeyConfig::from_env()?);
        Some(Self { conn })
    }

    /// A handle on the shared multiplexed connection.
    pub fn connection(&self) -> ValkeyConnection {
        self.conn.clone()
    }

    /// Build a gateway-scoped key: `mcp:gw:{rest}`.
    pub fn key(rest: &str) -> String {
        format!("{GW_PREFIX}{rest}")
    }

    pub async fn setex(
        &self,
        key: &str,
        ttl_seconds: u64,
        value: &str,
    ) -> Result<(), redis::RedisError> {
        let mut conn = self.connection();
        conn.set_ex::<_, _, ()>(Self::key(key), value, ttl_seconds)
            .await
    }

    pub async fn set(&self, key: &str, value: &str) -> Result<(), redis::RedisError> {
        let mut conn = self.connection();
        conn.set::<_, _, ()>(Self::key(key), value).await
    }

    pub async fn get(&self, key: &str) -> Result<Option<String>, redis::RedisError> {
        let mut conn = self.connection();
        conn.get::<_, Option<String>>(Self::key(key)).await
    }

    pub async fn exists(&self, key: &str) -> Result<bool, redis::RedisError> {
        let mut conn = self.connection();
        let n: i64 = conn.exists(Self::key(key)).await?;
        Ok(n > 0)
    }

    pub async fn expire(&self, key: &str, ttl_seconds: u64) -> Result<(), redis::RedisError> {
        let mut conn = self.connection();
        let _: () = conn.expire(Self::key(key), ttl_seconds as i64).await?;
        Ok(())
    }

    pub async fn del(&self, key: &str) -> Result<(), redis::RedisError> {
        let mut conn = self.connection();
        let _: () = conn.del(Self::key(key)).await?;
        Ok(())
    }

    pub async fn incr(&self, key: &str) -> Result<i64, redis::RedisError> {
        let mut conn = self.connection();
        conn.incr(Self::key(key), 1).await
    }

    pub async fn decr(&self, key: &str) -> Result<i64, redis::RedisError> {
        let mut conn = self.connection();
        conn.decr(Self::key(key), 1).await
    }

    /// INCR a counter and set its TTL only if none exists (`EXPIRE … NX`),
    /// in a single round trip. Returns the post-increment count.
    pub async fn incr_expire_nx(
        &self,
        key: &str,
        ttl_seconds: u64,
    ) -> Result<i64, redis::RedisError> {
        let gkey = Self::key(key);
        let mut conn = self.connection();
        let mut pipe = redis::pipe();
        pipe.cmd("INCR").arg(&gkey);
        pipe.cmd("EXPIRE")
            .arg(&gkey)
            .arg(ttl_seconds as i64)
            .arg("NX")
            .ignore();
        let (count,): (i64,) = pipe.query_async(&mut conn).await?;
        Ok(count)
    }

    /// Fixed-window rate-limit check: one `INCR` + `EXPIRE … NX` round trip.
    /// Returns (allowed, remaining).
    ///
    /// This replaces the former ZSET sliding window — a sorted-set member per
    /// request cannot sustain high quotas, and the three round trips were the
    /// dominant per-request cost. The trade-off is standard fixed-window
    /// semantics: up to ~2x `max_count` can pass across a window boundary.
    pub async fn fixed_window(
        &self,
        key: &str,
        max_count: i64,
        window_seconds: u64,
    ) -> Result<(bool, i64), redis::RedisError> {
        let count = self.incr_expire_nx(key, window_seconds).await?;
        if count > max_count {
            return Ok((false, 0));
        }
        Ok((true, max_count - count))
    }

    /// One round trip for the whole per-request Valkey batch:
    /// `GET` + `EXPIRE` the session (when a session id is present), read the
    /// identity revocation timestamp (and `EXISTS` the jti key for JWTs), and
    /// optionally `INCR` the per-tool rate-limit counter with a fresh window.
    ///
    /// Ignored commands contribute no entries to the result vector, so result
    /// indices are tracked in command order below.
    pub async fn session_bundle(
        &self,
        session_id: Option<&str>,
        session_ttl_seconds: u64,
        revocation: RevocationContext<'_>,
        rl: Option<(&str, u64)>,
    ) -> Result<SessionBundle, redis::RedisError> {
        let mut pipe = redis::pipe();
        let mut next = 0usize;

        let sess_idx = session_id.map(|sid| {
            let k = Self::key(&format!("sess:{sid}"));
            pipe.cmd("GET").arg(&k);
            pipe.cmd("EXPIRE")
                .arg(&k)
                .arg(session_ttl_seconds as i64)
                .ignore();
            let i = next;
            next += 1;
            i
        });

        // GET (rather than EXISTS) the structured revocation markers so JWTs
        // issued after the cutoff and PATs rotated to a new random prefix can
        // be accepted when the identity is re-enabled. Legacy numeric markers
        // retain the conservative no-iat behavior. Both the shared governance
        // namespace and the gateway's own are read during migration.
        let mut rev_ids: Vec<i64> = vec![revocation.identity_id];
        for id in revocation.chain_ids {
            if !rev_ids.contains(id) {
                rev_ids.push(*id);
            }
        }
        let mut rev_keys: Vec<String> = Vec::with_capacity(rev_ids.len() * 2);
        for id in &rev_ids {
            rev_keys.push(Self::key(&format!("rev:identity:{id}")));
            rev_keys.push(corex_identity::revocation::identity_key(*id));
        }
        pipe.cmd("MGET").arg(&rev_keys);
        let rev_idx = next;
        next += 1;

        let jti_idx = revocation.jti.map(|j| {
            pipe.cmd("EXISTS")
                .arg(Self::key(&format!("rev:jti:{j}")))
                .arg(corex_identity::revocation::jti_key(j));
            let i = next;
            next += 1;
            i
        });

        let rl_idx = rl.map(|(key, window)| {
            let k = Self::key(&format!("rl:{key}"));
            pipe.cmd("INCR").arg(&k);
            pipe.cmd("EXPIRE")
                .arg(&k)
                .arg(window as i64)
                .arg("NX")
                .ignore();
            let i = next;
            next += 1;
            i
        });

        let mut conn = self.connection();
        let results: Vec<redis::Value> = pipe.query_async(&mut conn).await?;
        let get_i64 = |i: usize| -> i64 { redis::from_redis_value_ref(&results[i]).unwrap_or(0) };

        let markers: Vec<Option<String>> =
            redis::from_redis_value_ref(&results[rev_idx]).unwrap_or_default();
        let identity_revoked = markers.iter().enumerate().any(|(i, m)| {
            m.as_deref().is_some_and(|marker| {
                // Only the acting identity's own credential carries a PAT prefix.
                let prefix = if i < 2 { revocation.pat_prefix } else { None };
                identity_revoked_by_marker(marker, revocation.token_iat, prefix)
            })
        });

        Ok(SessionBundle {
            session_json: sess_idx
                .and_then(|i| redis::from_redis_value_ref(&results[i]).unwrap_or(None)),
            identity_revoked,
            jti_revoked: jti_idx.map(|i| get_i64(i) > 0).unwrap_or(false),
            rl_count: rl_idx.map(get_i64),
        })
    }

    /// Atomically add/update one upstream session id inside the session JSON
    /// and refresh its TTL. Returns false when the session no longer exists.
    pub async fn set_upstream_session_atomic(
        &self,
        session_key: &str,
        server_id: i64,
        upstream_sid: &str,
        ttl_seconds: u64,
    ) -> Result<bool, redis::RedisError> {
        const LUA: &str = r#"
local raw = redis.call('GET', KEYS[1])
if not raw then
  return 0
end
local data = cjson.decode(raw)
if type(data) ~= 'table' then
  return 0
end
local upstreams = data['upstreams']
if type(upstreams) ~= 'table' then
  upstreams = {}
end
upstreams[ARGV[1]] = ARGV[2]
data['upstreams'] = upstreams
redis.call('SETEX', KEYS[1], tonumber(ARGV[3]), cjson.encode(data))
return 1
"#;
        let mut conn = self.connection();
        let result: i64 = redis::Script::new(LUA)
            .key(Self::key(session_key))
            .arg(server_id.to_string())
            .arg(upstream_sid)
            .arg(ttl_seconds)
            .invoke_async(&mut conn)
            .await?;
        Ok(result == 1)
    }

    /// Insert/refresh a session in its identity index, prune stale members,
    /// and enforce the per-identity cap atomically.
    ///
    /// Doing the count and eviction in one Lua script is important: a plain
    /// ZCARD includes members whose authoritative session key was deleted or
    /// expired, while naive eviction can then delete live sessions merely
    /// because stale members inflated the count.
    pub async fn index_session_and_cap(
        &self,
        identity_id: i64,
        session_id: &str,
        ttl_seconds: u64,
        max_sessions: usize,
    ) -> Result<(), redis::RedisError> {
        const LUA: &str = r#"
local index = KEYS[1]
local sid = ARGV[1]
local now_ms = tonumber(ARGV[2])
local ttl_seconds = tonumber(ARGV[3])
local max_sessions = tonumber(ARGV[4])
local session_prefix = ARGV[5]

redis.call('ZREMRANGEBYSCORE', index, '-inf', now_ms - (ttl_seconds * 1000))
redis.call('ZADD', index, now_ms, sid)
redis.call('EXPIRE', index, ttl_seconds)

local members = redis.call('ZRANGE', index, 0, -1)
local live = {}
for _, member in ipairs(members) do
  if redis.call('EXISTS', session_prefix .. member) == 1 then
    table.insert(live, member)
  else
    redis.call('ZREM', index, member)
  end
end

local excess = #live - max_sessions
if excess <= 0 then
  return 0
end
for i = 1, excess do
  local victim = live[i]
  redis.call('ZREM', index, victim)
  redis.call('DEL', session_prefix .. victim)
end
return excess
"#;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let mut conn = self.connection();
        let _: i64 = redis::Script::new(LUA)
            .key(Self::key(&format!("sess_by_identity:{identity_id}")))
            .arg(session_id)
            .arg(now_ms)
            .arg(ttl_seconds)
            .arg(max_sessions as i64)
            .arg(Self::key("sess:"))
            .invoke_async(&mut conn)
            .await?;
        Ok(())
    }

    /// Count live sessions in an identity index while pruning stale members.
    pub async fn count_live_indexed_sessions(
        &self,
        identity_id: i64,
    ) -> Result<i64, redis::RedisError> {
        const LUA: &str = r#"
local index = KEYS[1]
local session_prefix = ARGV[1]
local members = redis.call('ZRANGE', index, 0, -1)
local live = 0
for _, member in ipairs(members) do
  if redis.call('EXISTS', session_prefix .. member) == 1 then
    live = live + 1
  else
    redis.call('ZREM', index, member)
  end
end
return live
"#;
        let mut conn = self.connection();
        redis::Script::new(LUA)
            .key(Self::key(&format!("sess_by_identity:{identity_id}")))
            .arg(Self::key("sess:"))
            .invoke_async(&mut conn)
            .await
    }

    /// Return ZCARD for a gateway-relative key.
    pub async fn zcard(&self, key: &str) -> Result<i64, redis::RedisError> {
        let mut conn = self.connection();
        redis::cmd("ZCARD")
            .arg(Self::key(key))
            .query_async(&mut conn)
            .await
    }

    /// Refresh one session's position and TTL in the per-identity index.
    /// Scores represent last activity rather than original creation so an
    /// actively renewed session continues to count toward its identity cap.
    pub async fn touch_session_index(
        &self,
        identity_id: i64,
        session_id: &str,
        ttl_seconds: u64,
    ) -> Result<(), redis::RedisError> {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let key = Self::key(&format!("sess_by_identity:{identity_id}"));
        let mut pipe = redis::pipe();
        pipe.cmd("ZADD")
            .arg(&key)
            .arg(now_ms)
            .arg(session_id)
            .ignore();
        pipe.cmd("EXPIRE")
            .arg(&key)
            .arg(ttl_seconds as i64)
            .ignore();
        let mut conn = self.connection();
        pipe.query_async(&mut conn).await
    }

    /// Delete a session and remove it from its identity cap index atomically
    /// enough for cap accounting (one pipeline, no read/write race in this client).
    pub async fn delete_session_with_index(
        &self,
        session_id: &str,
        identity_id: i64,
    ) -> Result<(), redis::RedisError> {
        let mut pipe = redis::pipe();
        pipe.cmd("DEL")
            .arg(Self::key(&format!("sess:{session_id}")))
            .ignore();
        pipe.cmd("ZREM")
            .arg(Self::key(&format!("sess_by_identity:{identity_id}")))
            .arg(session_id)
            .ignore();
        let mut conn = self.connection();
        pipe.query_async(&mut conn).await
    }

    /// Log a best-effort failure (used by callers that degrade gracefully).
    pub fn log_failure(context: &str, e: &redis::RedisError) {
        warn!("Valkey {context} failed: {e}");
    }

    /// Count keys matching a glob pattern (relative to the gateway prefix).
    /// Uses SCAN with a bounded number of iterations to avoid blocking.
    pub async fn scan_count(
        &self,
        pattern: &str,
        max_batches: usize,
    ) -> Result<usize, redis::RedisError> {
        let mut conn = self.connection();
        let full_pattern = Self::key(pattern);
        let mut cursor: u64 = 0;
        let mut count = 0usize;
        for _ in 0..max_batches {
            let (next_cursor, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&full_pattern)
                .arg("COUNT")
                .arg(200)
                .query_async(&mut conn)
                .await?;
            count += keys.len();
            cursor = next_cursor;
            if cursor == 0 {
                break;
            }
        }
        Ok(count)
    }

    /// Return all keys matching a glob pattern (relative to the gateway prefix),
    /// bounded by `max_batches` SCAN iterations.
    pub async fn scan_keys(
        &self,
        pattern: &str,
        max_batches: usize,
    ) -> Result<Vec<String>, redis::RedisError> {
        let mut conn = self.connection();
        let full_pattern = Self::key(pattern);
        let mut cursor: u64 = 0;
        let mut all: Vec<String> = Vec::new();
        for _ in 0..max_batches {
            let (next_cursor, keys): (u64, Vec<String>) = redis::cmd("SCAN")
                .arg(cursor)
                .arg("MATCH")
                .arg(&full_pattern)
                .arg("COUNT")
                .arg(200)
                .query_async(&mut conn)
                .await?;
            all.extend(keys);
            cursor = next_cursor;
            if cursor == 0 {
                break;
            }
        }
        Ok(all)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sessions::SessionStore;
    use std::collections::HashMap;
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Minimal RESP server: parses command arrays, answers from an in-memory
    /// store, and records every command so tests can assert the pipeline
    /// contents and order.
    type FakeZsets = Arc<parking_lot::Mutex<HashMap<String, Vec<(i64, String)>>>>;
    type FakeStrings = Arc<parking_lot::Mutex<HashMap<String, String>>>;

    struct Fake {
        store: FakeStrings,
        zsets: FakeZsets,
        scripts_loaded: Arc<parking_lot::Mutex<bool>>,
        log: Arc<parking_lot::Mutex<Vec<Vec<String>>>>,
        /// How long every answer takes.
        delay: Arc<parking_lot::Mutex<Duration>>,
    }

    async fn spawn_fake() -> (ValkeyClient, Fake) {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let fake = Fake {
            store: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            zsets: Arc::new(parking_lot::Mutex::new(HashMap::new())),
            scripts_loaded: Arc::new(parking_lot::Mutex::new(false)),
            log: Arc::new(parking_lot::Mutex::new(Vec::new())),
            delay: Arc::default(),
        };
        let store = fake.store.clone();
        let zsets = fake.zsets.clone();
        let scripts_loaded = fake.scripts_loaded.clone();
        let log = fake.log.clone();
        let delay = fake.delay.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    return;
                };
                let store = store.clone();
                let zsets = zsets.clone();
                let scripts_loaded = scripts_loaded.clone();
                let log = log.clone();
                let delay = delay.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut tmp = [0u8; 16384];
                    loop {
                        let n = match socket.read(&mut tmp).await {
                            Ok(0) | Err(_) => return,
                            Ok(n) => n,
                        };
                        buf.extend_from_slice(&tmp[..n]);
                        while let Some((cmd, used)) = parse_command(&buf) {
                            buf.drain(..used);
                            log.lock().push(cmd.clone());
                            let resp = respond(&cmd, &store, &zsets, &scripts_loaded);
                            let wait = *delay.lock();
                            tokio::time::sleep(wait).await;
                            if socket.write_all(&resp).await.is_err() {
                                return;
                            }
                        }
                    }
                });
            }
        });
        let conn = ValkeyConnection::new(ValkeyConfig::direct("127.0.0.1", port));
        (ValkeyClient { conn }, fake)
    }

    /// Parse one RESP array of bulk strings. Returns (args, bytes consumed).
    fn parse_command(buf: &[u8]) -> Option<(Vec<String>, usize)> {
        if buf.first() != Some(&b'*') {
            return None;
        }
        let (n, mut pos) = read_line_int(buf, 1)?;
        let mut args = Vec::with_capacity(n as usize);
        for _ in 0..n {
            if buf.get(pos) != Some(&b'$') {
                return None;
            }
            let (len, after) = read_line_int(buf, pos + 1)?;
            pos = after;
            let end = pos + len as usize + 2;
            if buf.len() < end {
                return None;
            }
            args.push(String::from_utf8_lossy(&buf[pos..pos + len as usize]).to_string());
            pos = end;
        }
        Some((args, pos))
    }

    /// Read `*\r\n`-style integer terminated by CRLF at `pos`. Returns (value, pos after CRLF).
    fn read_line_int(buf: &[u8], pos: usize) -> Option<(i64, usize)> {
        let end = buf[pos..].windows(2).position(|w| w == b"\r\n")? + pos;
        let v = std::str::from_utf8(&buf[pos..end]).ok()?.parse().ok()?;
        Some((v, end + 2))
    }

    fn resp_bulk_array(items: &[String]) -> Vec<u8> {
        let mut out = format!("*{}\r\n", items.len()).into_bytes();
        for item in items {
            out.extend_from_slice(format!("${}\r\n", item.len()).as_bytes());
            out.extend_from_slice(item.as_bytes());
            out.extend_from_slice(b"\r\n");
        }
        out
    }

    fn zadd(zsets: &mut HashMap<String, Vec<(i64, String)>>, key: &str, score: i64, member: &str) {
        let entries = zsets.entry(key.to_string()).or_default();
        entries.retain(|(_, existing)| existing != member);
        entries.push((score, member.to_string()));
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    }

    /// Execute the session-cap script semantics against the fake store. The
    /// first EVALSHA intentionally returns NOSCRIPT so tests also exercise the
    /// redis crate's SCRIPT LOAD retry path. SCRIPT LOAD returns the script
    /// SHA1, matching Redis and the redis client assertion.
    fn eval_session_cap(
        cmd: &[String],
        store: &parking_lot::Mutex<HashMap<String, String>>,
        zsets: &parking_lot::Mutex<HashMap<String, Vec<(i64, String)>>>,
    ) -> Vec<u8> {
        let index = cmd.get(3).map(String::as_str).unwrap_or("");
        let sid = cmd.get(4).map(String::as_str).unwrap_or("");
        let now_ms: i64 = cmd.get(5).and_then(|v| v.parse().ok()).unwrap_or(0);
        let ttl_ms: i64 = cmd.get(6).and_then(|v| v.parse().ok()).unwrap_or(0) * 1000;
        let max_sessions: usize = cmd.get(7).and_then(|v| v.parse().ok()).unwrap_or(0);
        let prefix = cmd.get(8).map(String::as_str).unwrap_or("");

        let mut zmap = zsets.lock();
        let entries = zmap.entry(index.to_string()).or_default();
        entries.retain(|(score, _)| *score > now_ms - ttl_ms);
        zadd(&mut zmap, index, now_ms, sid);
        let members = zmap.get(index).cloned().unwrap_or_default();
        let mut live = Vec::new();
        {
            let store = store.lock();
            for (_, member) in members {
                if store.contains_key(&format!("{prefix}{member}")) {
                    live.push(member);
                }
            }
        }
        let entries = zmap.entry(index.to_string()).or_default();
        let live_set: std::collections::HashSet<&String> = live.iter().collect();
        entries.retain(|(_, member)| live_set.contains(member));
        let excess = live.len().saturating_sub(max_sessions);
        if excess > 0 {
            let victims: Vec<String> = live.iter().take(excess).cloned().collect();
            let entries = zmap.entry(index.to_string()).or_default();
            entries.retain(|(_, member)| !victims.contains(member));
            let mut store = store.lock();
            for victim in victims {
                store.remove(&format!("{prefix}{victim}"));
            }
        }
        format!(":{excess}\r\n").into_bytes()
    }

    fn respond(
        cmd: &[String],
        store: &parking_lot::Mutex<HashMap<String, String>>,
        zsets: &parking_lot::Mutex<HashMap<String, Vec<(i64, String)>>>,
        scripts_loaded: &parking_lot::Mutex<bool>,
    ) -> Vec<u8> {
        let name = cmd.first().map(|s| s.to_uppercase()).unwrap_or_default();
        let arg = |i: usize| cmd.get(i).map(|s| s.as_str()).unwrap_or("");
        match name.as_str() {
            "GET" => match store.lock().get(arg(1)) {
                Some(v) => format!("${}\r\n{}\r\n", v.len(), v).into_bytes(),
                None => b"$-1\r\n".to_vec(),
            },
            "SET" | "SETEX" => {
                let (k, v) = if name == "SET" {
                    (arg(1), arg(2))
                } else {
                    (arg(1), arg(3))
                };
                store.lock().insert(k.to_string(), v.to_string());
                b"+OK\r\n".to_vec()
            }
            "SCRIPT" => {
                if arg(1).eq_ignore_ascii_case("LOAD") {
                    *scripts_loaded.lock() = true;
                    // redis 1.x debug-asserts that SCRIPT LOAD returns the
                    // script's SHA1, matching a real Valkey/Redis server.
                    let hash = redis::Script::new(arg(2)).get_hash().to_string();
                    return format!("${}\r\n{}\r\n", hash.len(), hash).into_bytes();
                }
                b"+OK\r\n".to_vec()
            }
            "EVALSHA" => {
                if !*scripts_loaded.lock() {
                    return b"-NOSCRIPT No matching script\r\n".to_vec();
                }
                if arg(3).contains("sess_by_identity") && cmd.len() >= 9 {
                    eval_session_cap(cmd, store, zsets)
                } else if arg(3).contains("sess_by_identity") {
                    let prefix = arg(4);
                    let members = zsets.lock().get(arg(3)).cloned().unwrap_or_default();
                    let store = store.lock();
                    let live = members
                        .iter()
                        .filter(|(_, member)| store.contains_key(&format!("{prefix}{member}")))
                        .count();
                    format!(":{live}\r\n").into_bytes()
                } else {
                    b":0\r\n".to_vec()
                }
            }
            "ZADD" => {
                let score: i64 = arg(2).parse().unwrap_or(0);
                zadd(&mut zsets.lock(), arg(1), score, arg(3));
                b":1\r\n".to_vec()
            }
            "ZREM" => {
                let mut zmap = zsets.lock();
                let entries = zmap.entry(arg(1).to_string()).or_default();
                let before = entries.len();
                let members: Vec<&str> = cmd.iter().skip(2).map(String::as_str).collect();
                entries.retain(|(_, member)| !members.contains(&member.as_str()));
                format!(":{}\r\n", before - entries.len()).into_bytes()
            }
            "ZRANGE" => {
                let zmap = zsets.lock();
                let entries = zmap.get(arg(1)).cloned().unwrap_or_default();
                let start: i64 = arg(2).parse().unwrap_or(0);
                let stop: i64 = arg(3).parse().unwrap_or(-1);
                let len = entries.len() as i64;
                let start = if start < 0 {
                    (len + start).max(0)
                } else {
                    start.min(len)
                };
                let stop = if stop < 0 {
                    len + stop
                } else {
                    stop.min(len - 1)
                };
                let items: Vec<String> = if stop >= start {
                    entries[start as usize..=stop as usize]
                        .iter()
                        .map(|(_, member)| member.clone())
                        .collect()
                } else {
                    Vec::new()
                };
                resp_bulk_array(&items)
            }
            "ZCARD" => {
                let n = zsets.lock().get(arg(1)).map(|v| v.len()).unwrap_or(0);
                format!(":{n}\r\n").into_bytes()
            }
            "EXISTS" => {
                let m = store.lock();
                let n = cmd.iter().skip(1).filter(|k| m.contains_key(*k)).count();
                format!(":{n}\r\n").into_bytes()
            }
            "MGET" => {
                let m = store.lock();
                let mut out = format!("*{}\r\n", cmd.len() - 1).into_bytes();
                for k in cmd.iter().skip(1) {
                    match m.get(k) {
                        Some(v) => out.extend(format!("${}\r\n{}\r\n", v.len(), v).into_bytes()),
                        None => out.extend(b"$-1\r\n"),
                    }
                }
                out
            }
            "INCR" | "DECR" => {
                let mut m = store.lock();
                let cur: i64 = m.get(arg(1)).and_then(|s| s.parse().ok()).unwrap_or(0);
                let next = if name == "INCR" { cur + 1 } else { cur - 1 };
                m.insert(arg(1).to_string(), next.to_string());
                format!(":{next}\r\n").into_bytes()
            }
            // One batch with every match of a `prefix*` pattern.
            "SCAN" => {
                let prefix = arg(3).trim_end_matches('*');
                let keys: Vec<String> = store
                    .lock()
                    .keys()
                    .filter(|k| k.starts_with(prefix))
                    .cloned()
                    .collect();
                [b"*2\r\n$1\r\n0\r\n".to_vec(), resp_bulk_array(&keys)].concat()
            }
            "EXPIRE" => b":1\r\n".to_vec(),
            "DEL" => {
                let n = if store.lock().remove(arg(1)).is_some() {
                    1
                } else {
                    0
                };
                format!(":{n}\r\n").into_bytes()
            }
            _ => b"+OK\r\n".to_vec(),
        }
    }

    fn seed(fake: &Fake, key: &str, value: &str) {
        fake.store
            .lock()
            .insert(ValkeyClient::key(key), value.to_string());
    }

    fn seed_z(fake: &Fake, key: &str, score: i64, member: &str) {
        zadd(
            &mut fake.zsets.lock(),
            &ValkeyClient::key(key),
            score,
            member,
        );
    }

    /// `/status` asks for the count: were it to wait, the gateway would look
    /// down whenever Valkey is slow.
    #[tokio::test]
    async fn a_slow_valkey_does_not_hold_up_the_session_count() {
        let (client, fake) = spawn_fake().await;
        seed(&fake, "sess:a", "{}");
        seed(&fake, "sess:b", "{}");
        client.fixed_window("connect", 1, 60).await.unwrap();
        *fake.delay.lock() = Duration::from_millis(1500);
        let store = SessionStore::new(Some(client));

        let first = tokio::time::timeout(Duration::from_secs(1), store.active_count()).await;
        assert_eq!(first, Ok(0), "nothing was counted yet");

        // The count went on without its caller.
        let counted = async {
            while store.active_count().await != 2 {
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        };
        tokio::time::timeout(Duration::from_secs(5), counted)
            .await
            .expect("the count finishes");
        let scans = fake.log.lock().iter().filter(|c| c[0] == "SCAN").count();
        assert_eq!(scans, 1, "only one count runs at a time");
    }

    #[tokio::test]
    async fn fixed_window_allows_then_denies() {
        let (client, _fake) = spawn_fake().await;
        assert_eq!(client.fixed_window("k", 3, 60).await.unwrap(), (true, 2));
        assert_eq!(client.fixed_window("k", 3, 60).await.unwrap(), (true, 1));
        assert_eq!(client.fixed_window("k", 3, 60).await.unwrap(), (true, 0));
        assert_eq!(client.fixed_window("k", 3, 60).await.unwrap(), (false, 0));
    }

    #[tokio::test]
    async fn fixed_window_sends_expire_nx() {
        let (client, fake) = spawn_fake().await;
        client.fixed_window("k2", 10, 60).await.unwrap();
        let log = fake.log.lock().clone();
        let expire = log
            .iter()
            .find(|c| c.first().map(|s| s.as_str()) == Some("EXPIRE"))
            .expect("EXPIRE must be pipelined");
        assert_eq!(
            expire.last().map(|s| s.as_str()),
            Some("NX"),
            "window TTL must only be set when absent"
        );
    }

    #[tokio::test]
    async fn session_bundle_returns_all_parts() {
        let (client, fake) = spawn_fake().await;
        seed(
            &fake,
            "sess:s1",
            r#"{"identity_id":9,"team_id":2,"created_at":1.0}"#,
        );
        seed(&fake, "rev:identity:9", "100");

        let b = client
            .session_bundle(
                Some("s1"),
                3600,
                RevocationContext {
                    identity_id: 9,
                    jti: Some("j1"),
                    token_iat: Some(50),
                    pat_prefix: None,
                    chain_ids: &[],
                },
                Some(("9:tool", 60)),
            )
            .await
            .unwrap();
        assert!(b.session_json.unwrap().contains("\"identity_id\":9"));
        assert!(b.identity_revoked);
        assert!(!b.jti_revoked);
        assert_eq!(b.rl_count, Some(1));

        let b2 = client
            .session_bundle(
                Some("s1"),
                3600,
                RevocationContext {
                    identity_id: 9,
                    jti: Some("j1"),
                    token_iat: Some(50),
                    pat_prefix: None,
                    chain_ids: &[],
                },
                Some(("9:tool", 60)),
            )
            .await
            .unwrap();
        assert_eq!(b2.rl_count, Some(2), "INCR must accumulate across calls");

        // A JWT issued after the revocation cutoff is accepted again; a token
        // without iat (PAT-style) remains revoked while the marker exists.
        let newer = client
            .session_bundle(
                None,
                3600,
                RevocationContext {
                    identity_id: 9,
                    jti: Some("j2"),
                    token_iat: Some(150),
                    pat_prefix: None,
                    chain_ids: &[],
                },
                None,
            )
            .await
            .unwrap();
        assert!(!newer.identity_revoked);
        let no_iat = client
            .session_bundle(
                None,
                3600,
                RevocationContext {
                    identity_id: 9,
                    jti: None,
                    token_iat: None,
                    pat_prefix: None,
                    chain_ids: &[],
                },
                None,
            )
            .await
            .unwrap();
        assert!(no_iat.identity_revoked);

        // Command order in the initial pipeline: GET, EXPIRE, MGET, EXISTS, INCR, EXPIRE.
        let cmds: Vec<String> = fake
            .log
            .lock()
            .iter()
            .map(|c| c[0].clone())
            .filter(|c| c != "CLIENT")
            .take(6)
            .collect();
        assert_eq!(
            cmds,
            vec!["GET", "EXPIRE", "MGET", "EXISTS", "INCR", "EXPIRE"]
        );
    }

    #[tokio::test]
    async fn structured_revocation_marker_allows_rotated_pat_only() {
        let (client, fake) = spawn_fake().await;
        seed(
            &fake,
            "rev:identity:9",
            r#"{"ts":100.0,"pat_prefix":"mcp_old"}"#,
        );

        let old_pat = client
            .session_bundle(
                None,
                3600,
                RevocationContext {
                    identity_id: 9,
                    jti: None,
                    token_iat: None,
                    pat_prefix: Some("mcp_old"),
                    chain_ids: &[],
                },
                None,
            )
            .await
            .unwrap();
        assert!(old_pat.identity_revoked);

        let rotated_pat = client
            .session_bundle(
                None,
                3600,
                RevocationContext {
                    identity_id: 9,
                    jti: None,
                    token_iat: None,
                    pat_prefix: Some("mcp_new"),
                    chain_ids: &[],
                },
                None,
            )
            .await
            .unwrap();
        assert!(!rotated_pat.identity_revoked);

        let old_jwt = client
            .session_bundle(
                None,
                3600,
                RevocationContext {
                    identity_id: 9,
                    jti: None,
                    token_iat: Some(50),
                    pat_prefix: None,
                    chain_ids: &[],
                },
                None,
            )
            .await
            .unwrap();
        assert!(old_jwt.identity_revoked);
        let new_jwt = client
            .session_bundle(
                None,
                3600,
                RevocationContext {
                    identity_id: 9,
                    jti: None,
                    token_iat: Some(150),
                    pat_prefix: None,
                    chain_ids: &[],
                },
                None,
            )
            .await
            .unwrap();
        assert!(!new_jwt.identity_revoked);
    }

    #[tokio::test]
    async fn session_bundle_without_session_only_checks_revocation() {
        let (client, fake) = spawn_fake().await;
        let b = client
            .session_bundle(
                None,
                3600,
                RevocationContext {
                    identity_id: 7,
                    jti: None,
                    token_iat: None,
                    pat_prefix: None,
                    chain_ids: &[],
                },
                None,
            )
            .await
            .unwrap();
        assert!(b.session_json.is_none());
        assert!(!b.identity_revoked);
        let cmds: Vec<String> = fake
            .log
            .lock()
            .iter()
            .map(|c| c[0].clone())
            .filter(|c| c != "CLIENT")
            .collect();
        assert_eq!(cmds, vec!["MGET"]);
    }

    #[tokio::test]
    async fn governance_namespace_and_chain_members_revoke() {
        let (client, fake) = spawn_fake().await;
        fake.store.lock().insert(
            corex_identity::revocation::identity_key(4),
            r#"{"ts":100.0,"pat_prefix":null}"#.into(),
        );
        let ctx = |chain: &'static [i64]| RevocationContext {
            identity_id: 9,
            jti: Some("j9"),
            token_iat: Some(50),
            pat_prefix: None,
            chain_ids: chain,
        };
        let clean = client
            .session_bundle(None, 3600, ctx(&[]), None)
            .await
            .unwrap();
        assert!(!clean.identity_revoked);
        let delegated = client
            .session_bundle(None, 3600, ctx(&[4]), None)
            .await
            .unwrap();
        assert!(
            delegated.identity_revoked,
            "a revoked delegator revokes the chain"
        );

        fake.store
            .lock()
            .insert(corex_identity::revocation::jti_key("j9"), "1".into());
        let jti = client
            .session_bundle(None, 3600, ctx(&[]), None)
            .await
            .unwrap();
        assert!(jti.jti_revoked);
    }

    #[tokio::test]
    async fn session_cap_prunes_deleted_members_before_evicting_live_sessions() {
        let (client, fake) = spawn_fake().await;
        seed(&fake, "sess:live_a", r#"{"identity_id":9,"team_id":1}"#);
        seed(&fake, "sess:stale_b", r#"{"identity_id":9,"team_id":1}"#);
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        seed_z(&fake, "sess_by_identity:9", now_ms - 2_000, "live_a");
        seed_z(&fake, "sess_by_identity:9", now_ms - 1_000, "stale_b");
        // Simulate the authoritative session being deleted before older builds
        // learned to remove its cap-index member.
        fake.store.lock().remove(&ValkeyClient::key("sess:stale_b"));
        // Production creates the authoritative session key before indexing it.
        seed(&fake, "sess:new_c", r#"{"identity_id":9,"team_id":1}"#);

        client
            .index_session_and_cap(9, "new_c", 3600, 2)
            .await
            .unwrap();

        let store = fake.store.lock();
        assert!(store.contains_key(&ValkeyClient::key("sess:live_a")));
        assert!(!store.contains_key(&ValkeyClient::key("sess:stale_b")));
        drop(store);
        let members = fake
            .zsets
            .lock()
            .get(&ValkeyClient::key("sess_by_identity:9"))
            .cloned()
            .unwrap_or_default();
        let ids: Vec<&str> = members.iter().map(|(_, member)| member.as_str()).collect();
        assert_eq!(ids, vec!["live_a", "new_c"]);
    }

    #[tokio::test]
    async fn fetch_bundle_parses_session_and_flags() {
        let (client, fake) = spawn_fake().await;
        seed(
            &fake,
            "sess:ok",
            r#"{"identity_id":1,"team_id":2,"created_at":1.0}"#,
        );
        let store = SessionStore::new(Some(client));
        let check = store
            .fetch_bundle(Some("ok"), 1, None, None, None, &[], Some(("1:t", 60)))
            .await;
        assert_eq!(check.data.unwrap().identity_id, 1);
        assert!(!check.revoked);
        assert_eq!(check.rl_count, Some(1));
    }

    #[tokio::test]
    async fn fetch_bundle_missing_session_returns_none() {
        let (client, _fake) = spawn_fake().await;
        let store = SessionStore::new(Some(client));
        let check = store
            .fetch_bundle(Some("nope"), 1, None, None, None, &[], None)
            .await;
        assert!(check.data.is_none());
        assert!(!check.revoked);
    }
}
