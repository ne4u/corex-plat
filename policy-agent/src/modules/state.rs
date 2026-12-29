//! Shared policy-state access for HA multi-agent deployments.
//!
//! The request path remains local-first: bans and Page-Protect trust are
//! replicated into the existing in-memory tables, while strict rate-limit
//! counters use atomic Valkey Lua scripts. This module owns all direct
//! Valkey/Sentinel interaction so feature modules never open ad-hoc
//! connections.

use std::collections::hash_map::RandomState;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use arc_swap::ArcSwapOption;
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use redis::aio::MultiplexedConnection;
use redis::sentinel::{SentinelClient, SentinelClientBuilder, SentinelServerType};
use redis::{
    AsyncConnectionConfig, Client, ConnectionAddr, IntoConnectionInfo, ProtocolVersion, PushKind,
    RedisConnectionInfo, RedisResult, Value,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::{watch, Mutex as AsyncMutex, Notify, OwnedMutexGuard, Semaphore};
use tracing::{debug, info, warn};

use crate::config::{DirectStateStoreCfg, RateAlgorithm, StateStoreCfg};
use crate::modules::bans::BanTables;
use crate::modules::logins::READ_BUDGET;
use crate::modules::page_protect::PageProtectState;
use crate::modules::ratelimit::{ceil_secs, Ns, RateDecision};
use crate::modules::rid::Recent;

pub const STATE_CHANNEL: &str = "cx:state:v1:events";
const PREFIX: &str = "cx:state:v1";
const CIRCUIT_OPEN_MS: u64 = 500;
const HYDRATE_BATCH: isize = 500;
const TRUST_MISS_CACHE_MAX: usize = 200_000;
const TRIPS_MAX: usize = 100_000;
/// Records or changes handled in one round trip.
const BATCH: usize = HYDRATE_BATCH as usize;
/// Parts of the rate index pruned per interval.
const PRUNE_BATCHES: usize = 20;
/// Calls to Valkey under way that do not hold up a request.
const LATER_MAX: usize = 1024;
/// How long a request waits for a strict rate limit. The engine gives up on
/// the verdict after 50 ms; this leaves time to go by the local counter.
const DECISION_BUDGET: Duration = Duration::from_millis(25);
const PENDING_WRITE_MAX: usize = 10_000;

fn sha256_hex(input: &str) -> String {
    let digest = Sha256::digest(input.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn ns_str(ns: Ns) -> &'static str {
    match ns {
        Ns::Req => "req",
        Ns::WafEvents => "waf",
        Ns::RespCode => "resp_code",
    }
}

pub(crate) fn hash_parts(parts: &[&str]) -> String {
    // Length-prefix each component. Plain delimiter concatenation is
    // ambiguous when rule names or client-controlled keys themselves
    // contain the delimiter, which could otherwise merge distinct counters.
    let mut input = String::new();
    for part in parts {
        input.push_str(&part.len().to_string());
        input.push(':');
        input.push_str(part);
        input.push('|');
    }
    sha256_hex(&input)
}

fn algorithm_str(algorithm: crate::config::RateAlgorithm) -> &'static str {
    match algorithm {
        crate::config::RateAlgorithm::Sliding => "sliding",
        crate::config::RateAlgorithm::Gcra => "gcra",
    }
}

fn rate_hash(ns: Ns, rule: &str, key: &str, algorithm: crate::config::RateAlgorithm) -> String {
    // The algorithm is part of the counter identity: sliding state is a
    // sorted set while GCRA state is a string, so sharing one Valkey key
    // across an algorithm change would produce type errors that open the
    // shared-client circuit. Distinct representations therefore always
    // use distinct keys, and switching algorithms starts a fresh counter.
    hash_parts(&[ns_str(ns), rule, key, algorithm_str(algorithm)])
}

fn rate_state_key(
    ns: Ns,
    rule: &str,
    key: &str,
    algorithm: crate::config::RateAlgorithm,
) -> (String, String) {
    let hash = rate_hash(ns, rule, key, algorithm);
    (format!("{PREFIX}:rl:{hash}"), hash)
}

fn rate_meta_key(hash: &str) -> String {
    // Metadata deliberately carries the hash, not the raw rate key: keys
    // can be user IDs, API keys or header values and must not be written
    // to the replicated store in plaintext merely for debug display.
    format!("{PREFIX}:rlmeta:{hash}")
}

/// A counter over its limit. The limit is part of it, so that a changed rule
/// does not go by what its former limit was.
fn trip_id(hash: &str, window_secs: u64, events: u64, limit: u64) -> String {
    format!("{hash}:{window_secs}:{events}:{limit}")
}

fn rate_index_key() -> String {
    format!("{PREFIX}:idx:rl")
}

fn record_key(kind: &str, hash: &str) -> String {
    format!("{PREFIX}:{kind}:{hash}")
}

fn record_index_key(kind: &str) -> String {
    format!("{PREFIX}:idx:{kind}")
}

fn kind_hash(kind: &str, value: &str) -> String {
    hash_parts(&[kind, value])
}

/// Tells the other agents to read a record.
fn upsert_event(kind: &str, hash: &str) -> String {
    json!({"op":"upsert","kind":kind,"hash":hash}).to_string()
}

fn value_string(v: &Value) -> Option<String> {
    match v {
        Value::BulkString(b) => Some(String::from_utf8_lossy(b).into_owned()),
        Value::SimpleString(s) | Value::VerbatimString { text: s, .. } => Some(s.clone()),
        Value::Okay => Some("OK".into()),
        Value::Int(i) => Some(i.to_string()),
        _ => None,
    }
}

fn direct_client(cfg: &DirectStateStoreCfg) -> RedisResult<Client> {
    let mut redis = RedisConnectionInfo::default()
        .set_db(cfg.db)
        .set_protocol(ProtocolVersion::RESP3);
    if let Some(username) = cfg.username.as_deref().filter(|u| !u.is_empty()) {
        redis = redis.set_username(username);
    }
    if let Some(password) = cfg.password.as_deref().filter(|p| !p.is_empty()) {
        redis = redis.set_password(password);
    }
    let info = ConnectionAddr::Tcp(cfg.host.clone(), cfg.port)
        .into_connection_info()?
        .set_redis_settings(redis);
    Client::open(info)
}

fn parse_host_port(raw: &str, default_port: u16) -> (String, u16) {
    let s = raw.trim();
    // Bracketed IPv6 literals may carry a port after the closing bracket.
    if let Some(rest) = s.strip_prefix('[') {
        if let Some(end) = rest.find(']') {
            let host = &rest[..end];
            let tail = &rest[end + 1..];
            if let Some(port_raw) = tail.strip_prefix(':') {
                if let Ok(port) = port_raw.parse::<u16>() {
                    return (host.to_string(), port);
                }
            }
            return (host.to_string(), default_port);
        }
    }
    // Only split host:port when there is exactly one colon. Bare IPv6
    // literals contain several colons and use the default port.
    if s.matches(':').count() == 1 {
        if let Some((host, port)) = s.split_once(':') {
            if let Ok(port) = port.parse::<u16>() {
                if !host.is_empty() {
                    return (host.to_string(), port);
                }
            }
        }
    }
    (s.trim_matches(['[', ']']).to_string(), default_port)
}

fn direct_from_legacy_url(raw: &str) -> Option<DirectStateStoreCfg> {
    let mut s = raw.trim();
    if s.is_empty() {
        return None;
    }
    let mut recognized_scheme = !s.contains("://");
    for prefix in ["valkey://", "redis://"] {
        if let Some(rest) = s.strip_prefix(prefix) {
            s = rest;
            recognized_scheme = true;
            break;
        }
    }
    // TLS schemes (rediss/valkeys) are intentionally not silently downgraded
    // to plaintext; this client is compiled without TLS support.
    if !recognized_scheme {
        return None;
    }
    let mut password = None;
    let mut username = None;
    if let Some((auth, rest)) = s.rsplit_once('@') {
        // Standard URLs use :password@ or user:password@. Very early
        // bundles used password@host without the leading colon, so keep
        // that form as a password-only fallback.
        if let Some((user, pw)) = auth.split_once(':') {
            if !user.is_empty() {
                username = Some(percent_decode(user));
            }
            if !pw.is_empty() {
                password = Some(percent_decode(pw));
            }
        } else if !auth.is_empty() {
            password = Some(percent_decode(auth));
        }
        s = rest;
    }
    let mut db = 0;
    if let Some((host, db_raw)) = s.split_once('/') {
        s = host;
        db = db_raw
            .split('/')
            .next()
            .and_then(|d| d.parse().ok())
            .unwrap_or(0);
    }
    let (host, port) = parse_host_port(s, 6379);
    if host.is_empty() {
        return None;
    }
    Some(DirectStateStoreCfg {
        host,
        port,
        db,
        password,
        username,
    })
}

fn percent_decode(s: &str) -> String {
    if !s.contains('%') {
        return s.to_string();
    }
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = |b: u8| -> Option<u8> {
                match b {
                    b'0'..=b'9' => Some(b - b'0'),
                    b'a'..=b'f' => Some(b - b'a' + 10),
                    b'A'..=b'F' => Some(b - b'A' + 10),
                    _ => None,
                }
            };
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

enum Topology {
    Direct(Client),
    Sentinel(AsyncMutex<SentinelClient>),
}

/// Production Valkey client with persistent multiplexed connections,
/// command timeouts, a small circuit breaker and Sentinel rediscovery.
/// It is used both by shared policy state and by the existing low-volume
/// CAPTCHA/response-transform features.
pub struct ValkeyClient {
    topology: Topology,
    conn: ArcSwapOption<MultiplexedConnection>,
    /// Held by whoever opens the connection, for as long as that takes.
    connect_lock: Arc<AsyncMutex<()>>,
    connect_timeout: Duration,
    command_timeout: Duration,
    epoch: Instant,
    /// Milliseconds after `epoch` until which nothing is sent.
    circuit_open_until: AtomicU64,
    connected: AtomicBool,
    pub(crate) strict_ops: AtomicU64,
    pub(crate) fallback_ops: AtomicU64,
    pub(crate) replication_failures: AtomicU64,
    last_error: Mutex<Option<String>>,
    /// A ping is finding out whether the server is slow or gone.
    probing: AtomicBool,
}

impl ValkeyClient {
    pub fn from_state_cfg(cfg: &StateStoreCfg) -> Option<Arc<Self>> {
        let connect_timeout = Duration::from_millis(cfg.connect_timeout_ms.max(25));
        let command_timeout = Duration::from_millis(cfg.command_timeout_ms.max(25));
        if cfg.mode == "sentinel" {
            let sc = cfg.sentinel.as_ref()?;
            let nodes: Vec<ConnectionAddr> = sc
                .nodes
                .iter()
                .map(|n| {
                    let (host, port) = parse_host_port(n, 26379);
                    ConnectionAddr::Tcp(host, port)
                })
                .collect();
            if nodes.is_empty() {
                return None;
            }
            let mut builder = SentinelClientBuilder::new(
                nodes,
                if sc.master_name.is_empty() {
                    "mymaster"
                } else {
                    &sc.master_name
                },
                SentinelServerType::Master,
            )
            .ok()?
            .set_client_to_redis_db(sc.db)
            .set_client_to_redis_protocol(ProtocolVersion::RESP3);
            if let Some(username) = sc.username.as_deref().filter(|u| !u.is_empty()) {
                builder = builder.set_client_to_redis_username(username);
            }
            if let Some(password) = sc.password.as_deref().filter(|p| !p.is_empty()) {
                builder = builder.set_client_to_redis_password(password);
            }
            if let Some(password) = sc.sentinel_password.as_deref().filter(|p| !p.is_empty()) {
                builder = builder.set_client_to_sentinel_password(password);
            }
            let sentinel = builder.build().ok()?;
            return Some(Arc::new(Self::new(
                Topology::Sentinel(AsyncMutex::new(sentinel)),
                connect_timeout,
                command_timeout,
            )));
        }
        if cfg.direct.host.is_empty() {
            return None;
        }
        let client = direct_client(&cfg.direct).ok()?;
        Some(Arc::new(Self::new(
            Topology::Direct(client),
            connect_timeout,
            command_timeout,
        )))
    }

    /// Build a client for independent low-volume features from the emitted
    /// topology. Unlike shared policy state, this intentionally ignores
    /// `enabled`/`mode`: Sentinel discovery is useful for CAPTCHA and
    /// transforms even when policy counters remain memory-only.
    pub fn feature_client_from_state_cfg(cfg: &StateStoreCfg) -> Option<Arc<Self>> {
        let mut topology = cfg.clone();
        topology.mode = if topology
            .sentinel
            .as_ref()
            .is_some_and(|s| !s.nodes.is_empty())
        {
            "sentinel".into()
        } else {
            "direct".into()
        };
        Self::from_state_cfg(&topology)
    }

    /// Low-volume legacy features still receive a valkey_url in old
    /// bundles. Parse that direct URL; HA bundles should prefer the
    /// structured state_store config because it carries Sentinel settings.
    pub fn from_legacy_url(raw: &str) -> Option<Arc<Self>> {
        let direct = direct_from_legacy_url(raw)?;
        let client = direct_client(&direct).ok()?;
        Some(Arc::new(Self::new(
            Topology::Direct(client),
            Duration::from_millis(200),
            Duration::from_millis(500),
        )))
    }

    fn new(topology: Topology, connect_timeout: Duration, command_timeout: Duration) -> Self {
        Self {
            topology,
            conn: ArcSwapOption::empty(),
            connect_lock: Arc::default(),
            connect_timeout,
            command_timeout,
            epoch: Instant::now(),
            circuit_open_until: AtomicU64::new(0),
            connected: AtomicBool::new(false),
            strict_ops: AtomicU64::new(0),
            fallback_ops: AtomicU64::new(0),
            replication_failures: AtomicU64::new(0),
            last_error: Mutex::new(None),
            probing: AtomicBool::new(false),
        }
    }

    pub fn configured(&self) -> bool {
        true
    }

    pub fn circuit_open(&self) -> bool {
        let until = self.circuit_open_until.load(Ordering::Relaxed);
        until != 0 && self.now_ms() < until
    }

    fn now_ms(&self) -> u64 {
        self.epoch.elapsed().as_millis() as u64
    }

    async fn resolve_client(&self) -> RedisResult<Client> {
        match &self.topology {
            Topology::Direct(c) => Ok(c.clone()),
            Topology::Sentinel(s) => s.lock().await.async_get_client().await,
        }
    }

    fn open_connection(&self) -> Option<MultiplexedConnection> {
        self.conn.load().as_deref().cloned()
    }

    /// Open the connection, unless another caller has while this one waited
    /// for the lock, or has just found that it cannot be opened.
    async fn open(&self, _alone: OwnedMutexGuard<()>) -> Option<MultiplexedConnection> {
        if let Some(conn) = self.open_connection() {
            return Some(conn);
        }
        if self.circuit_open() {
            return None;
        }
        match self.dial().await {
            Ok(conn) => {
                self.conn.store(Some(Arc::new(conn.clone())));
                self.mark_success();
                Some(conn)
            }
            Err(e) => {
                self.mark_failure(e);
                None
            }
        }
    }

    async fn dial(&self) -> RedisResult<MultiplexedConnection> {
        // Sentinel master discovery itself performs network IO. Bound it
        // by the same connect timeout so a Sentinel partition cannot turn
        // every strict request into an unbounded wait.
        let client = match tokio::time::timeout(self.connect_timeout, self.resolve_client()).await {
            Ok(client) => client?,
            Err(_) => {
                return Err((redis::ErrorKind::Io, "timed out resolving valkey topology").into());
            }
        };
        let cfg = AsyncConnectionConfig::new()
            .set_connection_timeout(Some(self.connect_timeout))
            .set_response_timeout(Some(self.command_timeout));
        client.get_multiplexed_async_connection_with_config(&cfg).await
    }

    fn reset_connection(&self) {
        self.conn.store(None);
    }

    fn mark_success(&self) {
        // Every command ends here, and seldom changes anything.
        if !self.connected.load(Ordering::Relaxed) {
            self.connected.store(true, Ordering::Relaxed);
        }
        if self.circuit_open_until.load(Ordering::Relaxed) != 0 {
            self.circuit_open_until.store(0, Ordering::Relaxed);
        }
    }

    fn record_error(&self, err: impl std::fmt::Display) {
        let msg = err.to_string();
        *self.last_error.lock().unwrap() = Some(if msg.len() > 160 {
            msg[..160].to_string()
        } else {
            msg
        });
    }

    fn mark_failure(&self, err: impl std::fmt::Display) {
        self.connected.store(false, Ordering::Relaxed);
        self.replication_failures.fetch_add(1, Ordering::Relaxed);
        self.circuit_open_until
            .store(self.now_ms() + CIRCUIT_OPEN_MS, Ordering::Relaxed);
        self.record_error(err);
    }

    pub fn mark_fallback(&self) {
        self.fallback_ops.fetch_add(1, Ordering::Relaxed);
    }

    /// A live connection for callers that drive their own scripts (the
    /// shared governance helpers take any `ConnectionLike`). Responses
    /// are bounded by the configured command timeout.
    pub async fn connection(&self) -> Option<MultiplexedConnection> {
        if self.circuit_open() {
            return None;
        }
        if let Some(conn) = self.open_connection() {
            return Some(conn);
        }
        // Boxed: requests that find it open should not carry the state of
        // opening one.
        let open = async { self.open(self.connect_lock.clone().lock_owned().await).await };
        Box::pin(open).await
    }

    /// The open connection, or None at once. For callers with a few
    /// milliseconds to spare: they must not wait for a connect, so a missing
    /// connection is opened in the background for the next one.
    pub fn ready(self: &Arc<Self>) -> Option<MultiplexedConnection> {
        if self.circuit_open() {
            return None;
        }
        let open = self.open_connection();
        if open.is_none() {
            if let Ok(alone) = self.connect_lock.clone().try_lock_owned() {
                let client = self.clone();
                tokio::spawn(async move { client.open(alone).await.is_some() });
            }
        }
        open
    }

    /// Wait for the first connection. It is opened even if the caller gives
    /// up waiting. Once an attempt has failed nobody waits any more, and
    /// [`ready`](Self::ready) goes on trying.
    async fn opened(self: &Arc<Self>) {
        let away = self.circuit_open_until.load(Ordering::Relaxed) != 0;
        if self.conn.load().is_none() && !away {
            self.ready();
            // Free again once it is open, or cannot be opened.
            drop(self.connect_lock.lock().await);
        }
    }

    /// Record the outcome of a call made on a [`connection`](Self::connection).
    pub async fn note<T>(&self, r: redis::RedisResult<T>) -> Option<T> {
        match r {
            Ok(v) => {
                self.mark_success();
                Some(v)
            }
            Err(e) => {
                self.mark_failure(&e);
                self.reset_connection();
                None
            }
        }
    }

    pub async fn command<T>(&self, cmd: &redis::Cmd) -> Option<T>
    where
        T: redis::FromRedisValue,
    {
        let mut pipe = redis::Pipeline::new();
        pipe.add_command(cmd.clone());
        let (reply,) = self.pipeline(&pipe).await?;
        Some(reply)
    }

    /// Several commands in one round trip.
    pub async fn pipeline<T>(&self, cmds: &redis::Pipeline) -> Option<T>
    where
        T: redis::FromRedisValue,
    {
        let mut conn = self.connection().await?;
        let out = match tokio::time::timeout(self.command_timeout, cmds.query_async::<T>(&mut conn))
            .await
        {
            Ok(Ok(v)) => {
                self.mark_success();
                Some(v)
            }
            Ok(Err(e)) => {
                self.mark_failure(&e);
                self.reset_connection();
                None
            }
            Err(e) => {
                self.mark_failure(e);
                self.reset_connection();
                None
            }
        };
        out
    }

    pub async fn get(&self, key: &str) -> Option<String> {
        self.command::<Option<String>>(redis::cmd("GET").arg(key))
            .await
            .flatten()
    }

    pub async fn set_ex(&self, key: &str, val: &str, ttl: u64) -> bool {
        let mut cmd = redis::cmd("SET");
        cmd.arg(key).arg(val).arg("EX").arg(ttl.max(1));
        matches!(
            self.command::<Value>(&cmd).await,
            Some(Value::Okay | Value::SimpleString(_))
        )
    }

    pub async fn set_ex_nx(&self, key: &str, val: &str, ttl: u64) -> bool {
        let mut cmd = redis::cmd("SET");
        cmd.arg(key).arg(val).arg("EX").arg(ttl.max(1)).arg("NX");
        matches!(
            self.command::<Value>(&cmd).await,
            Some(Value::Okay | Value::SimpleString(_))
        )
    }

    pub async fn pset(&self, key: &str, val: &str, ttl_ms: u64) -> bool {
        let mut cmd = redis::cmd("SET");
        cmd.arg(key).arg(val).arg("PX").arg(ttl_ms.max(1));
        matches!(
            self.command::<Value>(&cmd).await,
            Some(Value::Okay | Value::SimpleString(_))
        )
    }

    pub async fn del(&self, key: &str) -> bool {
        self.command::<i64>(redis::cmd("DEL").arg(key))
            .await
            .unwrap_or(0)
            > 0
    }

    pub async fn invoke_script<T>(
        &self,
        script: &redis::Script,
        keys: &[String],
        args: &[String],
    ) -> Option<T>
    where
        T: redis::FromRedisValue,
    {
        let mut conn = self.connection().await?;
        let mut invoke = script.prepare_invoke();
        for k in keys {
            invoke.key(k);
        }
        for a in args {
            invoke.arg(a);
        }
        match tokio::time::timeout(self.command_timeout, invoke.invoke_async::<T>(&mut conn)).await
        {
            Ok(Ok(v)) => {
                self.mark_success();
                Some(v)
            }
            Ok(Err(e)) => {
                self.mark_failure(&e);
                self.reset_connection();
                None
            }
            Err(e) => {
                self.mark_failure(e);
                self.reset_connection();
                None
            }
        }
    }

    /// Run a script for a request that has only `budget` to spare. None when
    /// there is no answer by then; the caller goes by what it knows itself.
    pub async fn ask<T>(
        self: &Arc<Self>,
        budget: Duration,
        script: &redis::Script,
        keys: &[String],
        args: &[String],
    ) -> Option<T>
    where
        T: redis::FromRedisValue,
    {
        let answer = async {
            let mut conn = self.ready()?;
            let mut call = script.prepare_invoke();
            call.key(keys).arg(args);
            match tokio::time::timeout(budget, call.invoke_async(&mut conn)).await {
                Ok(reply) => self.note(reply).await,
                Err(_) => {
                    self.probe();
                    None
                }
            }
        }
        .await;
        if answer.is_none() {
            self.mark_fallback();
        }
        answer
    }

    /// Too slow for a request is not yet broken, so the breaker and the
    /// connection other features share are left alone. One ping with the
    /// client's own, longer timeout finds out which it is.
    fn probe(self: &Arc<Self>) {
        if self.probing.swap(true, Ordering::Relaxed) {
            return;
        }
        let client = self.clone();
        tokio::spawn(async move {
            client.command::<String>(&redis::cmd("PING")).await;
            client.probing.store(false, Ordering::Relaxed);
        });
    }

    /// Like [`invoke_script`](Self::invoke_script) but with binary-safe
    /// ARGV and no KEYS (uploaded asset bodies need not be UTF-8).
    pub async fn invoke_script_bin<T>(&self, script: &redis::Script, args: &[&[u8]]) -> Option<T>
    where
        T: redis::FromRedisValue,
    {
        let mut conn = self.connection().await?;
        let mut invoke = script.prepare_invoke();
        for a in args {
            invoke.arg(*a);
        }
        match tokio::time::timeout(self.command_timeout, invoke.invoke_async::<T>(&mut conn)).await
        {
            Ok(Ok(v)) => {
                self.mark_success();
                Some(v)
            }
            Ok(Err(e)) => {
                self.mark_failure(&e);
                self.reset_connection();
                None
            }
            Err(e) => {
                self.mark_failure(e);
                self.reset_connection();
                None
            }
        }
    }
}

/// Runtime mutation replicated through Valkey. The state task applies it
/// to local memory and then invokes the CONTROL hook for engine fanout.
#[derive(Debug, Clone)]
pub enum StateEvent {
    BanIp {
        ip: IpAddr,
        ttl_secs: u64,
    },
    BanJa4 {
        fingerprint: String,
        ttl_secs: u64,
    },
    /// TCP-SYN fingerprint (JA4T) ban — mirrored into the XDP guard maps.
    BanJa4t {
        fingerprint: String,
        ttl_secs: u64,
    },
    BanKey {
        key: String,
        ttl_secs: u64,
    },
    TrustIp {
        ip: IpAddr,
        ttl_secs: u64,
    },
    /// A counter of events went over its limit, for this long.
    Trip {
        id: String,
        ttl: Duration,
    },
    ClearBans,
    ClearRateLimits,
    ClearTrusted,
}

impl StateEvent {
    /// What a stored record says. None for one that cannot be read.
    fn from_record(kind: &str, value: String, ttl: Duration) -> Option<Self> {
        let ttl_secs = ttl.as_secs().max(1);
        Some(match kind {
            "ban:ip" => Self::BanIp { ip: value.parse().ok()?, ttl_secs },
            "ban:ja4" => Self::BanJa4 { fingerprint: value, ttl_secs },
            "ban:ja4t" => Self::BanJa4t { fingerprint: value, ttl_secs },
            "ban:key" => Self::BanKey { key: value, ttl_secs },
            "trust:ip" => Self::TrustIp { ip: value.parse().ok()?, ttl_secs },
            "trip" => Self::Trip { id: value, ttl },
            _ => return None,
        })
    }
}

pub type StateControlHook = Arc<dyn Fn(&StateEvent) + Send + Sync>;

/// Result of consuming a central one-time cxid. `Invalid` is an
/// authoritative negative answer and must not fall back to local state;
/// only `Unavailable` uses the outage path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CxidConsume {
    Valid(IpAddr),
    /// The central tombstone proves this cxid was already consumed (or
    /// its stored value was malformed). Do not fall back to local copies.
    Invalid,
    /// No central record or tombstone exists. This can happen before the
    /// asynchronous central write lands, so same-agent local state may
    /// still be authoritative.
    Missing,
    Unavailable,
}

#[derive(Default)]
pub struct SharedStateStats {
    pub hydration_events: AtomicU64,
    pub pubsub_events: AtomicU64,
    pub pubsub_reconnects: AtomicU64,
}

struct PendingWrite {
    kind: String,
    value: String,
    expires_at: Instant,
}

struct SharedStateInner {
    client: Arc<ValkeyClient>,
    bans: Arc<BanTables>,
    page_protect: Arc<PageProtectState>,
    control_hook: StateControlHook,
    reconcile_interval: Duration,
    stats: SharedStateStats,
    /// Last engine-fanout deadline per ip/ja4 ban. Hydration reapplies
    /// central records regularly; this prevents a CONTROL push storm while
    /// still repushing when a ban is genuinely extended.
    control_sent: DashMap<String, Instant>,
    /// Since when no change published by other agents can have been missed.
    changes_since: Mutex<Option<Instant>>,
    /// The local trust table has all there is in Valkey.
    trust_complete: AtomicBool,
    /// So does `trips`.
    trips_complete: AtomicBool,
    /// Changes come in faster than they are applied.
    behind: AtomicBool,
    /// Counters of events that are over their limit, and until when. They
    /// are few and change seldom, so a request need not ask Valkey.
    trips: DashMap<String, Instant>,
    /// Milliseconds after `epoch` when the last of them ends.
    trips_end: AtomicU64,
    epoch: Instant,
    /// Short-lived negative cache for the lookups made until then: the
    /// address is not trusted, as of now and until that time.
    trust_misses: Recent<IpAddr, Instant, RandomState>,
    /// Lookups under way, shared by all requests of an address.
    trust_asks: DashMap<IpAddr, watch::Receiver<Option<bool>>>,
    later: Arc<Semaphore>,
    /// Best-effort local outbox for ban/trust writes attempted during a
    /// Valkey outage. Entries expire at the original record deadline;
    /// successful central writes remove them. Bounded so a ban flood plus
    /// an outage cannot grow memory without limit.
    pending_writes: DashMap<String, PendingWrite>,
    /// Shutdown state is deliberately outside the Arc cycle: background
    /// tasks clone these small Arcs plus a Weak<SharedStateInner>. They
    /// never keep the whole state object alive across bundle reloads.
    shutdown: Arc<AtomicBool>,
    shutdown_notify: Arc<Notify>,
    tasks: Mutex<Vec<tokio::task::JoinHandle<()>>>,
}

impl Drop for SharedStateInner {
    fn drop(&mut self) {
        self.shutdown.store(true, Ordering::Relaxed);
        self.shutdown_notify.notify_waiters();
        for h in self.tasks.lock().unwrap().iter() {
            h.abort();
        }
    }
}

/// HA shared-state facade. Cloning is cheap; the object owns one Valkey
/// client and background hydration/pubsub tasks.
#[derive(Clone)]
pub struct SharedState {
    inner: Arc<SharedStateInner>,
}

impl SharedState {
    pub fn start(
        cfg: &StateStoreCfg,
        bans: Arc<BanTables>,
        page_protect: Arc<PageProtectState>,
        control_hook: StateControlHook,
    ) -> Option<Self> {
        if !cfg.enabled || cfg.mode == "disabled" {
            return None;
        }
        let Some(client) = ValkeyClient::from_state_cfg(cfg) else {
            warn!("shared policy state requested but valkey configuration is invalid; using memory-only fallback");
            return None;
        };
        let state = Self {
            inner: Arc::new(SharedStateInner {
                client,
                bans,
                page_protect,
                control_hook,
                reconcile_interval: Duration::from_secs(cfg.reconcile_interval_secs.max(1)),
                stats: SharedStateStats::default(),
                control_sent: DashMap::new(),
                changes_since: Mutex::new(None),
                trust_complete: AtomicBool::new(false),
                trips_complete: AtomicBool::new(false),
                behind: AtomicBool::new(false),
                trips: DashMap::new(),
                trips_end: AtomicU64::new(0),
                epoch: Instant::now(),
                trust_misses: Recent::new(TRUST_MISS_CACHE_MAX),
                trust_asks: DashMap::new(),
                later: Arc::new(Semaphore::new(LATER_MAX)),
                pending_writes: DashMap::new(),
                shutdown: Arc::new(AtomicBool::new(false)),
                shutdown_notify: Arc::new(Notify::new()),
                tasks: Mutex::new(Vec::new()),
            }),
        };
        let reconcile = {
            let weak = Arc::downgrade(&state.inner);
            let shutdown = state.inner.shutdown.clone();
            let notify = state.inner.shutdown_notify.clone();
            tokio::spawn(async move { Self::reconcile_task(weak, shutdown, notify).await })
        };
        let pubsub = {
            let weak = Arc::downgrade(&state.inner);
            let shutdown = state.inner.shutdown.clone();
            let notify = state.inner.shutdown_notify.clone();
            tokio::spawn(async move { Self::pubsub_task(weak, shutdown, notify).await })
        };
        state.inner.tasks.lock().unwrap().push(reconcile);
        state.inner.tasks.lock().unwrap().push(pubsub);
        info!("shared policy state enabled ({} mode)", cfg.mode);
        Some(state)
    }

    pub fn client(&self) -> Arc<ValkeyClient> {
        self.inner.client.clone()
    }

    pub fn healthy(&self) -> bool {
        self.inner.client.connected.load(Ordering::Relaxed) && !self.inner.client.circuit_open()
    }

    pub fn mark_fallback(&self) {
        self.inner.client.mark_fallback();
    }

    pub fn stats_json(&self) -> serde_json::Value {
        let c = &self.inner.client;
        json!({
            "enabled": true,
            "connected": c.connected.load(Ordering::Relaxed),
            "degraded": c.circuit_open(),
            "strict_ops": c.strict_ops.load(Ordering::Relaxed),
            "fallback_ops": c.fallback_ops.load(Ordering::Relaxed),
            "replication_failures": c.replication_failures.load(Ordering::Relaxed),
            "hydration_events": self.inner.stats.hydration_events.load(Ordering::Relaxed),
            "pubsub_events": self.inner.stats.pubsub_events.load(Ordering::Relaxed),
            "pubsub_reconnects": self.inner.stats.pubsub_reconnects.load(Ordering::Relaxed),
            "trust_complete": self.has_all(&self.inner.trust_complete),
            "trips_complete": self.has_all(&self.inner.trips_complete),
            "tripped_counters": self.inner.trips.len(),
            "pending_replication_writes": self.inner.pending_writes.len(),
            "last_error": c.last_error.lock().unwrap().clone(),
        })
    }

    fn cache_trust_miss(&self, ip: IpAddr) {
        self.inner.trust_misses.insert(
            ip,
            Instant::now() + self.inner.reconcile_interval.max(Duration::from_secs(1)),
        );
    }

    /// Whether what a local table does not have is not in Valkey either, so
    /// that there is no need to ask.
    fn has_all(&self, complete: &AtomicBool) -> bool {
        complete.load(Ordering::Relaxed) && !self.inner.behind.load(Ordering::Relaxed)
    }

    /// Changes may have been missed up to now, or `until` a new subscription
    /// takes the place of `None`. Reading all records makes up for them.
    fn missed_changes(&self, until: Option<Instant>) {
        let mut since = self.inner.changes_since.lock().unwrap();
        *since = until;
        self.inner.trust_complete.store(false, Ordering::Relaxed);
        self.inner.trips_complete.store(false, Ordering::Relaxed);
    }

    /// All records of a kind were read, starting at `began`, and had room.
    fn read_all(&self, kind: &str, began: Instant) {
        let (complete, full) = match kind {
            "trust:ip" => (&self.inner.trust_complete, self.inner.page_protect.is_full()),
            "trip" => (&self.inner.trips_complete, self.inner.trips.len() >= TRIPS_MAX),
            _ => return,
        };
        let since = self.inner.changes_since.lock().unwrap();
        complete.store(!full && since.is_some_and(|since| since <= began), Ordering::Relaxed);
    }

    fn add_trip(&self, id: String, ttl: Duration) {
        let inner = &self.inner;
        if inner.trips.len() >= TRIPS_MAX && !inner.trips.contains_key(&id) {
            inner.trips_complete.store(false, Ordering::Relaxed);
            return;
        }
        let until = Instant::now() + ttl;
        inner.trips.insert(id, until);
        let end = until.duration_since(inner.epoch).as_millis() as u64 + 1;
        inner.trips_end.fetch_max(end, Ordering::Relaxed);
    }

    /// For how much longer a counter is over its limit, as far as is known.
    fn trip(&self, id: impl FnOnce() -> String) -> Option<Duration> {
        let inner = &self.inner;
        // Mostly there are none at all.
        let end = inner.trips_end.load(Ordering::Relaxed);
        if end == 0 || inner.epoch.elapsed().as_millis() as u64 > end {
            return None;
        }
        let until = *inner.trips.get(&id())?;
        until.checked_duration_since(Instant::now())
    }

    fn apply(&self, event: StateEvent) {
        match &event {
            StateEvent::BanIp { ip, ttl_secs } => {
                self.inner.bans.ban_ip(*ip, Duration::from_secs(*ttl_secs));
            }
            StateEvent::BanJa4 {
                fingerprint,
                ttl_secs,
            } => {
                self.inner
                    .bans
                    .ban_ja4(fingerprint.clone(), Duration::from_secs(*ttl_secs));
            }
            StateEvent::BanJa4t {
                fingerprint,
                ttl_secs,
            } => {
                self.inner
                    .bans
                    .ban_ja4t(fingerprint.clone(), Duration::from_secs(*ttl_secs));
            }
            StateEvent::BanKey { key, ttl_secs } => {
                self.inner
                    .bans
                    .ban_key(key.clone(), Duration::from_secs(*ttl_secs));
            }
            StateEvent::TrustIp { ip, ttl_secs } => {
                let state = &self.inner.page_protect;
                state.insert_trusted_with_ttl(*ip, Duration::from_secs(*ttl_secs));
                self.inner.trust_misses.remove(*ip);
                if state.is_full() {
                    self.inner.trust_complete.store(false, Ordering::Relaxed);
                }
            }
            StateEvent::ClearBans => {
                self.inner.bans.clear_all();
                // Do not resurrect pre-clear writes retained in this
                // agent's outage outbox. A disconnected agent can still
                // retry an older write after a clear it never observed;
                // that residual race is bounded by the original TTL.
                self.drop_pending_kind("ban:ip");
                self.drop_pending_kind("ban:ja4");
                self.drop_pending_kind("ban:ja4t");
                self.drop_pending_kind("ban:key");
            }
            StateEvent::Trip { id, ttl } => self.add_trip(id.clone(), *ttl),
            StateEvent::ClearRateLimits => self.inner.trips.clear(),
            StateEvent::ClearTrusted => {
                self.inner.page_protect.clear_trusted();
                self.drop_pending_kind("trust:ip");
            }
        }
        if self.should_push_control(&event) {
            (self.inner.control_hook)(&event);
        }
    }

    fn should_push_control(&self, event: &StateEvent) -> bool {
        let (key, ttl_secs) = match event {
            StateEvent::BanIp { ip, ttl_secs } => (format!("ip:{ip}"), *ttl_secs),
            StateEvent::BanJa4 {
                fingerprint,
                ttl_secs,
            } => (format!("ja4:{fingerprint}"), *ttl_secs),
            _ => return true,
        };
        let now = Instant::now();
        let deadline = now + Duration::from_secs(ttl_secs);
        // Copied: `insert` would wait for the lock that `get` still holds.
        let sent = self.inner.control_sent.get(&key).map(|until| *until);
        if sent.is_some_and(|old| old > now && deadline <= old + Duration::from_secs(1)) {
            return false;
        }
        self.inner.control_sent.insert(key, deadline);
        true
    }

    async fn write_record(&self, kind: &str, value: &str, ttl: Duration) -> bool {
        static SCRIPT: OnceLock<redis::Script> = OnceLock::new();
        let script = SCRIPT.get_or_init(|| {
            redis::Script::new(
                r#"
                redis.call('SET', KEYS[1], ARGV[1], 'PX', tonumber(ARGV[2]))
                redis.call('ZADD', KEYS[2], tonumber(ARGV[3]), ARGV[4])
                redis.call('PUBLISH', KEYS[3], ARGV[5])
                return 1
            "#,
            )
        });
        let hash = kind_hash(kind, value);
        let key = record_key(kind, &hash);
        let idx = record_index_key(kind);
        let ttl_ms = ttl.as_millis().max(1) as u64;
        let expires = now_ms() + ttl_ms;
        let event = upsert_event(kind, &hash);
        self.inner
            .client
            .invoke_script::<i64>(
                script,
                &[key, idx, STATE_CHANNEL.to_string()],
                &[
                    value.to_string(),
                    ttl_ms.to_string(),
                    expires.to_string(),
                    hash,
                    event,
                ],
            )
            .await
            .is_some()
    }

    fn queue_pending_write(&self, kind: &str, value: &str, ttl: Duration) {
        if self.inner.pending_writes.len() >= PENDING_WRITE_MAX {
            self.inner
                .client
                .replication_failures
                .fetch_add(1, Ordering::Relaxed);
            return;
        }
        let id = format!("{kind}|{value}");
        self.inner.pending_writes.insert(
            id,
            PendingWrite {
                kind: kind.to_string(),
                value: value.to_string(),
                expires_at: Instant::now() + ttl,
            },
        );
    }

    /// Write a replication record and retain a bounded local outbox entry
    /// when the central write fails. The reconcile task retries with the
    /// original record's remaining TTL rather than extending its lifetime.
    async fn write_record_with_retry(&self, kind: &str, value: &str, ttl: Duration) -> bool {
        self.queue_pending_write(kind, value, ttl);
        let ok = self.write_record(kind, value, ttl).await;
        if ok {
            self.inner.pending_writes.remove(&format!("{kind}|{value}"));
        }
        ok
    }

    async fn retry_pending_writes(&self) {
        let now = Instant::now();
        let pending: Vec<(String, String, String, Duration)> = self
            .inner
            .pending_writes
            .iter()
            .filter_map(|e| {
                let remaining = e.value().expires_at.checked_duration_since(now)?;
                Some((
                    e.key().clone(),
                    e.value().kind.clone(),
                    e.value().value.clone(),
                    remaining,
                ))
            })
            .collect();
        for (id, kind, value, remaining) in pending {
            if self.write_record(&kind, &value, remaining).await {
                self.inner.pending_writes.remove(&id);
            } else {
                // A transport/circuit failure applies to every entry. Avoid
                // scanning a large outbox on every reconciliation interval.
                break;
            }
        }
        self.inner
            .pending_writes
            .retain(|_, w| w.expires_at > Instant::now());
    }

    fn drop_pending_kind(&self, kind: &str) {
        let prefix = format!("{kind}|");
        self.inner
            .pending_writes
            .retain(|id, _| !id.starts_with(&prefix));
    }

    pub async fn publish_ban_ip(&self, ip: IpAddr, ttl: Duration) -> bool {
        // The enforcing agent pushes CONTROL synchronously outside this
        // replication path. Remember that push so the pubsub echo of our
        // own write does not produce a duplicate engine CONTROL op.
        self.inner
            .control_sent
            .insert(format!("ip:{ip}"), Instant::now() + ttl);
        self.write_record_with_retry("ban:ip", &ip.to_string(), ttl)
            .await
    }

    pub async fn publish_ban_ja4(&self, fingerprint: &str, ttl: Duration) -> bool {
        self.inner
            .control_sent
            .insert(format!("ja4:{fingerprint}"), Instant::now() + ttl);
        self.write_record_with_retry("ban:ja4", fingerprint, ttl)
            .await
    }

    pub async fn publish_ban_ja4t(&self, fingerprint: &str, ttl: Duration) -> bool {
        self.write_record_with_retry("ban:ja4t", fingerprint, ttl)
            .await
    }

    pub async fn publish_ban_key(&self, key: &str, ttl: Duration) -> bool {
        self.write_record_with_retry("ban:key", key, ttl).await
    }

    pub async fn publish_trust_ip(&self, ip: IpAddr, ttl: Duration) -> bool {
        self.write_record_with_retry("trust:ip", &ip.to_string(), ttl)
            .await
    }

    pub async fn clear_bans(&self) -> bool {
        let mut ok = true;
        for kind in ["ban:ip", "ban:ja4", "ban:ja4t", "ban:key"] {
            ok &= self.clear_kind(kind).await;
        }
        if ok {
            self.publish_clear("bans").await;
        }
        ok
    }

    pub async fn clear_trusted(&self) -> bool {
        let ok = self.clear_kind("trust:ip").await;
        if ok {
            self.publish_clear("trusted").await;
        }
        ok
    }

    pub async fn clear_ratelimits(&self) -> bool {
        static SCRIPT: OnceLock<redis::Script> = OnceLock::new();
        let script = SCRIPT.get_or_init(|| {
            redis::Script::new(
                r#"
                local members = redis.call('ZRANGE', KEYS[1], 0, -1)
                for _, h in ipairs(members) do
                    redis.call('DEL', ARGV[1] .. h)
                    redis.call('DEL', ARGV[2] .. h)
                end
                redis.call('DEL', KEYS[1])
                return #members
            "#,
            )
        });
        // One script makes the clear linearizable: writers before the clear
        // are removed with the index, while writers after it recreate their
        // index entry normally.
        let ok = self
            .inner
            .client
            .invoke_script::<i64>(
                script,
                &[rate_index_key()],
                &[format!("{PREFIX}:rl:"), format!("{PREFIX}:rlmeta:")],
            )
            .await
            .is_some()
            && self.clear_kind("trip").await;
        if ok {
            self.publish_clear("ratelimits").await;
        }
        ok
    }

    async fn clear_kind(&self, kind: &str) -> bool {
        static SCRIPT: OnceLock<redis::Script> = OnceLock::new();
        let script = SCRIPT.get_or_init(|| {
            redis::Script::new(
                r#"
                local members = redis.call('ZRANGE', KEYS[1], 0, -1)
                for _, h in ipairs(members) do
                    redis.call('DEL', ARGV[1] .. h)
                end
                redis.call('DEL', KEYS[1])
                return #members
            "#,
            )
        });
        self.drop_pending_kind(kind);
        let idx = record_index_key(kind);
        self.inner
            .client
            .invoke_script::<i64>(script, &[idx], &[format!("{PREFIX}:{kind}:")])
            .await
            .is_some()
    }

    async fn publish_clear(&self, table: &str) {
        let event = json!({"op":"clear","table":table}).to_string();
        let mut publish = redis::cmd("PUBLISH");
        publish.arg(STATE_CHANNEL).arg(event);
        let _ = self.inner.client.command::<i64>(&publish).await;
    }

    /// Read and apply the records with these kinds and hashes, but for those
    /// that expired. None when Valkey does not answer.
    async fn apply_records<K: AsRef<str>>(&self, records: &[(K, String)]) -> Option<usize> {
        if records.is_empty() {
            return Some(0);
        }
        let mut pipe = redis::Pipeline::new();
        for (kind, hash) in records {
            let key = record_key(kind.as_ref(), hash);
            pipe.cmd("GET").arg(&key).cmd("PTTL").arg(&key);
        }
        let replies: Vec<Value> = self.inner.client.pipeline(&pipe).await?;
        let mut applied = 0;
        for ((kind, _), reply) in records.iter().zip(replies.as_chunks::<2>().0) {
            let (Some(value), Value::Int(ttl_ms @ 1..)) = (value_string(&reply[0]), &reply[1]) else {
                continue;
            };
            let ttl = Duration::from_millis(*ttl_ms as u64);
            if let Some(event) = StateEvent::from_record(kind.as_ref(), value, ttl) {
                self.apply(event);
                applied += 1;
            }
        }
        Some(applied)
    }

    /// Returns how many records it applied; None when Valkey did not answer,
    /// so there may be more.
    async fn hydrate_kind(&self, kind: &str) -> Option<usize> {
        let idx = record_index_key(kind);
        let now = now_ms();
        let mut rem = redis::cmd("ZREMRANGEBYSCORE");
        rem.arg(&idx).arg("-inf").arg(now);
        let _ = self.inner.client.command::<i64>(&rem).await;
        let mut applied = 0;
        let mut offset = 0isize;
        // The index is ordered by expiry. Read the latest first: then what
        // expires or is added meanwhile moves no record to a page that was
        // read already. Iterate over all pages, so a large ban/trust set
        // cannot starve the entries after HYDRATE_BATCH.
        loop {
            let mut page = redis::cmd("ZREVRANGE");
            page.arg(&idx).arg(offset).arg(offset + HYDRATE_BATCH - 1);
            let hashes: Vec<String> = self.inner.client.command(&page).await?;
            let records: Vec<_> = hashes.into_iter().map(|hash| (kind, hash)).collect();
            applied += self.apply_records(&records).await?;
            if records.len() < BATCH {
                return Some(applied);
            }
            offset += HYDRATE_BATCH;
        }
    }

    /// Read all records. False when Valkey did not answer.
    async fn hydrate_once(&self) -> bool {
        let mut total = 0;
        let mut ok = true;
        for kind in ["ban:ip", "ban:ja4", "ban:ja4t", "ban:key", "trust:ip", "trip"] {
            let began = Instant::now();
            match self.hydrate_kind(kind).await {
                Some(applied) => {
                    self.read_all(kind, began);
                    total += applied;
                }
                None => ok = false,
            }
        }
        if total > 0 {
            self.inner
                .stats
                .hydration_events
                .fetch_add(total as u64, Ordering::Relaxed);
            debug!("shared state hydration applied {total} records");
        }
        ok
    }

    /// Whether to read all records again. Changes come in as they are made,
    /// so that is for those that were missed. A large number of records
    /// takes time that Valkey needs for requests: read them less often then.
    fn read_due(&self, last: Option<(Instant, Duration)>) -> bool {
        let Some((began, took)) = last else {
            return true;
        };
        let since = *self.inner.changes_since.lock().unwrap();
        let missed = since.is_none_or(|since| since > began);
        began.elapsed() >= took * if missed { 5 } else { 50 }
    }

    async fn reconcile_task(
        weak: Weak<SharedStateInner>,
        shutdown: Arc<AtomicBool>,
        notify: Arc<Notify>,
    ) {
        let mut last_read = None;
        let mut pruned = 0;
        while !shutdown.load(Ordering::Relaxed) {
            let Some(inner) = weak.upgrade() else { break };
            let state = Self { inner };
            state.retry_pending_writes().await;
            let now = Instant::now();
            state.inner.trust_misses.sweep(Duration::from_secs(60));
            state.inner.control_sent.retain(|_, until| *until > now);
            state.inner.trips.retain(|_, until| *until > now);
            if state.read_due(last_read) {
                let began = Instant::now();
                last_read = state.hydrate_once().await.then(|| (began, began.elapsed()));
            }
            pruned = state.prune_rate_counters(pruned).await;
            let interval = state.inner.reconcile_interval;
            drop(state);
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = notify.notified() => {}
            }
        }
    }

    /// Apply what agents published, in that order.
    async fn handle_pubsub_pushes(&self, pushes: Vec<redis::PushInfo>) {
        let mut upserts = Vec::new();
        for push in pushes {
            if push.kind != PushKind::Message || push.data.len() < 2 {
                continue;
            }
            let Some(j) = value_string(&push.data[1])
                .and_then(|payload| serde_json::from_str::<serde_json::Value>(&payload).ok())
            else {
                continue;
            };
            self.inner
                .stats
                .pubsub_events
                .fetch_add(1, Ordering::Relaxed);
            let field = |name: &str| j.get(name).and_then(|v| v.as_str()).unwrap_or("");
            let clear = match (field("op"), field("table")) {
                ("upsert", _) => {
                    upserts.push((field("kind").to_string(), field("hash").to_string()));
                    continue;
                }
                ("clear", "bans") => StateEvent::ClearBans,
                ("clear", "ratelimits") => StateEvent::ClearRateLimits,
                ("clear", "trusted") => StateEvent::ClearTrusted,
                _ => continue,
            };
            self.apply_changes(&std::mem::take(&mut upserts)).await;
            self.apply(clear);
        }
        self.apply_changes(&upserts).await;
    }

    async fn apply_changes(&self, records: &[(String, String)]) {
        if self.apply_records(records).await.is_none() {
            self.missed_changes(Some(Instant::now()));
        }
    }

    async fn pubsub_task(
        weak: Weak<SharedStateInner>,
        shutdown: Arc<AtomicBool>,
        notify: Arc<Notify>,
    ) {
        while !shutdown.load(Ordering::Relaxed) {
            let Some(inner) = weak.upgrade() else { break };
            let state = Self { inner };
            let resolved = tokio::time::timeout(
                state.inner.client.connect_timeout,
                state.inner.client.resolve_client(),
            )
            .await;
            let client = match resolved {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    state.inner.client.record_error(e);
                    state
                        .inner
                        .stats
                        .pubsub_reconnects
                        .fetch_add(1, Ordering::Relaxed);
                    drop(state);
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                        _ = notify.notified() => {}
                    }
                    continue;
                }
                Err(e) => {
                    state.inner.client.record_error(e);
                    state
                        .inner
                        .stats
                        .pubsub_reconnects
                        .fetch_add(1, Ordering::Relaxed);
                    drop(state);
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                        _ = notify.notified() => {}
                    }
                    continue;
                }
            };
            let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
            let cfg = AsyncConnectionConfig::new()
                .set_connection_timeout(Some(state.inner.client.connect_timeout))
                .set_response_timeout(None)
                .set_push_sender(tx);
            let mut conn = match client
                .get_multiplexed_async_connection_with_config(&cfg)
                .await
            {
                Ok(c) => c,
                Err(e) => {
                    state.inner.client.record_error(e);
                    state
                        .inner
                        .stats
                        .pubsub_reconnects
                        .fetch_add(1, Ordering::Relaxed);
                    drop(state);
                    tokio::select! {
                        _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                        _ = notify.notified() => {}
                    }
                    continue;
                }
            };
            let subscribed = tokio::time::timeout(
                state.inner.client.command_timeout,
                conn.subscribe(STATE_CHANNEL),
            )
            .await;
            if !matches!(subscribed, Ok(Ok(()))) {
                match subscribed {
                    Ok(Err(e)) => state.inner.client.record_error(e),
                    Err(e) => state.inner.client.record_error(e),
                    Ok(Ok(())) => unreachable!(),
                }
                state
                    .inner
                    .stats
                    .pubsub_reconnects
                    .fetch_add(1, Ordering::Relaxed);
                drop(state);
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(500)) => {}
                    _ = notify.notified() => {}
                }
                continue;
            }
            state.inner.client.mark_success();
            state.missed_changes(Some(Instant::now()));
            state.inner.behind.store(false, Ordering::Relaxed);
            // Do not hold the strong SharedState across the message wait:
            // that would keep the old reload generation alive forever.
            drop(state);
            let mut disconnected = false;
            while !shutdown.load(Ordering::Relaxed) {
                let push = match tokio::time::timeout(Duration::from_millis(500), rx.recv()).await {
                    Ok(Some(push)) => push,
                    Ok(None) => {
                        disconnected = true;
                        break;
                    }
                    Err(_) => continue,
                };
                let Some(inner) = weak.upgrade() else {
                    disconnected = true;
                    break;
                };
                // Whatever came in meanwhile goes in one round trip.
                let mut pushes = vec![push];
                while pushes.len() < BATCH {
                    match rx.try_recv() {
                        Ok(push) => pushes.push(push),
                        Err(_) => break,
                    }
                }
                disconnected = pushes.iter().any(|p| p.kind == PushKind::Disconnection);
                inner.behind.store(!rx.is_empty(), Ordering::Relaxed);
                Self { inner }.handle_pubsub_pushes(pushes).await;
                if disconnected {
                    break;
                }
            }
            drop(conn);
            if weak.upgrade().is_none() {
                break;
            }
            if disconnected {
                if let Some(inner) = weak.upgrade() {
                    inner
                        .stats
                        .pubsub_reconnects
                        .fetch_add(1, Ordering::Relaxed);
                    Self { inner }.missed_changes(None);
                }
            }
            tokio::select! {
                _ = tokio::time::sleep(Duration::from_millis(250)) => {}
                _ = notify.notified() => {}
            }
        }
    }

    /// Central rate-counter metadata for the debug API. Sliding entries
    /// include a live count; GCRA stores only one timestamp internally,
    /// so no exact event count exists to report.
    pub async fn rate_entries(&self) -> Vec<serde_json::Value> {
        let idx = rate_index_key();
        let members: Vec<String> = self
            .inner
            .client
            .command::<Vec<String>>(redis::cmd("ZRANGE").arg(&idx).arg(0).arg(-1))
            .await
            .unwrap_or_default();
        let mut out = Vec::new();
        for hash in members {
            let meta_key = rate_meta_key(&hash);
            let Some(meta) = self.inner.client.get(&meta_key).await else {
                continue;
            };
            let Ok(mut j) = serde_json::from_str::<serde_json::Value>(&meta) else {
                continue;
            };
            let state_key = format!("{PREFIX}:rl:{hash}");
            let count = if j.get("algorithm").and_then(|v| v.as_str()) == Some("sliding") {
                self.inner
                    .client
                    .command::<i64>(redis::cmd("ZCARD").arg(&state_key))
                    .await
                    .map(|n| json!(n.max(0)))
                    .unwrap_or(serde_json::Value::Null)
            } else {
                serde_json::Value::Null
            };
            j.as_object_mut().map(|o| o.insert("count".into(), count));
            j.as_object_mut()
                .map(|o| o.insert("shared".into(), json!(true)));
            out.push(j);
        }
        out
    }

    fn known_untrusted(&self, ip: IpAddr) -> bool {
        let until = self.inner.trust_misses.get(ip);
        until.is_some_and(|until| until > Instant::now())
    }

    /// Whether another agent trusts an address that the local table does not
    /// have. That table is complete but for the first moments, or while
    /// Valkey cannot be reached. Then the request waits a few milliseconds
    /// for an answer; one that comes later is there for the next request.
    pub async fn trusted_elsewhere(&self, ip: IpAddr) -> bool {
        let inner = &self.inner;
        if self.has_all(&inner.trust_complete)
            || self.known_untrusted(ip)
            || inner.client.circuit_open()
        {
            return false;
        }
        let mut answer = match inner.trust_asks.entry(ip) {
            Entry::Occupied(ask) => ask.get().clone(),
            Entry::Vacant(ask) => {
                let Ok(slot) = Arc::clone(&inner.later).try_acquire_owned() else {
                    self.mark_fallback();
                    return false;
                };
                let (tx, rx) = watch::channel(None);
                ask.insert(rx.clone());
                let state = self.clone();
                tokio::spawn(async move {
                    let found = state.lookup_trust_ip(ip).await.is_some();
                    state.inner.trust_asks.remove(&ip);
                    tx.send_replace(Some(found));
                    drop(slot);
                });
                rx
            }
        };
        let answer = tokio::time::timeout(READ_BUDGET, answer.wait_for(Option::is_some)).await;
        matches!(answer, Ok(Ok(found)) if *found == Some(true))
    }

    /// Direct trust lookup by source IP. This is only a cold-cache miss
    /// path; ordinary requests hit the local replicated table.
    pub async fn lookup_trust_ip(&self, ip: IpAddr) -> Option<Duration> {
        if self.known_untrusted(ip) {
            return None;
        }
        let value = ip.to_string();
        let hash = kind_hash("trust:ip", &value);
        let key = record_key("trust:ip", &hash);
        // Cold trust lookups are request-path reads. Keep the existence
        // check and remaining-TTL read to one round trip; positive results
        // are then held in memory and negatives briefly cached.
        static SCRIPT: OnceLock<redis::Script> = OnceLock::new();
        let script = SCRIPT.get_or_init(|| {
            redis::Script::new(
                r#"
                local v = redis.call('GET', KEYS[1])
                if not v then return {'', 0} end
                return {v, redis.call('PTTL', KEYS[1])}
            "#,
            )
        });
        let Some((stored, ttl_ms)) = self
            .inner
            .client
            .invoke_script::<(String, i64)>(script, std::slice::from_ref(&key), &[])
            .await
        else {
            return None; // transport failure — do not negative-cache
        };
        if stored.is_empty() || stored != value || ttl_ms <= 0 {
            self.cache_trust_miss(ip);
            return None;
        }
        let ttl = Duration::from_millis(ttl_ms as u64);
        self.apply(StateEvent::TrustIp {
            ip,
            ttl_secs: ttl.as_secs().max(1),
        });
        Some(ttl)
    }

    pub async fn store_cxid(&self, cxid: &str, ip: IpAddr, ttl: Duration) -> bool {
        let key = format!("{PREFIX}:cxid:{cxid}");
        self.inner
            .client
            .pset(&key, &ip.to_string(), ttl.as_millis().max(1) as u64)
            .await
    }

    pub async fn consume_cxid(&self, cxid: &str) -> CxidConsume {
        static SCRIPT: OnceLock<redis::Script> = OnceLock::new();
        let script = SCRIPT.get_or_init(|| {
            redis::Script::new(
                r#"
                local v = redis.call('GET', KEYS[1])
                if v then
                    local ttl = redis.call('PTTL', KEYS[1])
                    if ttl < 1 then ttl = 1 end
                    redis.call('DEL', KEYS[1])
                    redis.call('SET', KEYS[2], '1', 'PX', ttl)
                    return 'valid:' .. v
                end
                if redis.call('GET', KEYS[2]) then
                    return 'consumed:'
                end
                return 'missing:'
            "#,
            )
        });
        let key = format!("{PREFIX}:cxid:{cxid}");
        let used_key = format!("{key}:used");
        match self
            .inner
            .client
            .invoke_script::<String>(script, &[key, used_key], &[])
            .await
        {
            Some(v) if v.starts_with("valid:") => v[6..]
                .parse()
                .map(CxidConsume::Valid)
                .unwrap_or(CxidConsume::Invalid),
            Some(v) if v == "consumed:" => CxidConsume::Invalid,
            Some(v) if v == "missing:" => CxidConsume::Missing,
            Some(_) => CxidConsume::Invalid,
            None => CxidConsume::Unavailable,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn rate_check(
        &self,
        ns: Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
        algorithm: crate::config::RateAlgorithm,
    ) -> Option<RateDecision> {
        let ask = self.run_rate("check", ns, rule, key, window_secs, events, limit, algorithm);
        let left = Box::pin(ask).await?;
        Some(match left {
            Some(left) => RateDecision::Trip { retry_after_secs: ceil_secs(left).max(1) },
            None => RateDecision::Pass,
        })
    }

    /// Counters expire by TTL, but their index and the events that left the
    /// window of a live one do not. Goes through a part of the index per
    /// call, from `offset` on, and returns where to go on.
    async fn prune_rate_counters(&self, mut offset: isize) -> isize {
        let idx = rate_index_key();
        let now = now_ms();
        let mut sweep = redis::cmd("ZREMRANGEBYSCORE");
        sweep.arg(&idx).arg("-inf").arg(now);
        let _ = self.inner.client.command::<i64>(&sweep).await;
        for _ in 0..PRUNE_BATCHES {
            let mut page = redis::cmd("ZRANGE");
            page.arg(&idx).arg(offset).arg(offset + HYDRATE_BATCH - 1);
            let page: Vec<String> = self.inner.client.command(&page).await.unwrap_or_default();
            if page.is_empty() {
                return 0;
            }
            let mut metas = redis::Pipeline::new();
            for hash in &page {
                metas.cmd("GET").arg(rate_meta_key(hash));
            }
            let Some(metas) = self.inner.client.pipeline::<Vec<Option<String>>>(&metas).await else {
                return offset;
            };
            let mut prune = redis::Pipeline::new();
            for (hash, meta) in page.iter().zip(metas) {
                let Some(meta) = meta.and_then(|m| serde_json::from_str::<serde_json::Value>(&m).ok())
                else {
                    continue;
                };
                if meta["algorithm"] != "sliding" {
                    continue;
                }
                let cutoff = now.saturating_sub(meta["window_ms"].as_u64().unwrap_or(60_000));
                prune
                    .cmd("ZREMRANGEBYSCORE")
                    .arg(format!("{PREFIX}:rl:{hash}"))
                    .arg("-inf")
                    .arg(format!("({cutoff}"));
            }
            if !prune.is_empty() {
                let _ = self.inner.client.pipeline::<Vec<i64>>(&prune).await;
            }
            if page.len() < BATCH {
                return 0;
            }
            offset += HYDRATE_BATCH;
        }
        offset
    }

    /// Count an event centrally that no request waits for. The caller has
    /// counted it locally.
    #[allow(clippy::too_many_arguments)]
    pub fn rate_hit_later(
        &self,
        ns: Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
        algorithm: crate::config::RateAlgorithm,
    ) {
        let Ok(slot) = Arc::clone(&self.inner.later).try_acquire_owned() else {
            // More events than Valkey can take.
            return self.mark_fallback();
        };
        let (state, rule, key) = (self.clone(), rule.to_string(), key.to_string());
        tokio::spawn(async move {
            let hit = state.rate_hit(ns, &rule, &key, window_secs, events, limit, algorithm);
            if hit.await.is_none() {
                state.mark_fallback();
            }
            drop(slot);
        });
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn rate_hit(
        &self,
        ns: Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
        algorithm: crate::config::RateAlgorithm,
    ) -> Option<()> {
        let left = self.run_rate("hit", ns, rule, key, window_secs, events, limit, algorithm).await?;
        if let Some(left) = left {
            let hash = rate_hash(ns, rule, key, algorithm);
            self.add_trip(trip_id(&hash, window_secs, events, limit), left);
        }
        Some(())
    }

    /// For how many seconds more a counter of events is over its limit. Goes
    /// by the local copy of such counters, and asks Valkey only while that
    /// may lack some.
    #[allow(clippy::too_many_arguments)]
    pub async fn rate_is_tripped(
        &self,
        ns: Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
        algorithm: crate::config::RateAlgorithm,
    ) -> Option<Option<u64>> {
        let trip = self.rate_trip(ns, rule, key, window_secs, events, limit, algorithm);
        if trip.is_some() || self.has_all(&self.inner.trips_complete) {
            return Some(trip);
        }
        let ask = self.run_rate("peek", ns, rule, key, window_secs, events, limit, algorithm);
        let left = Box::pin(ask).await?;
        Some(left.map(|left| ceil_secs(left).max(1)))
    }

    /// As [`rate_is_tripped`](Self::rate_is_tripped), but only by the local
    /// copy, so it may not know yet.
    #[allow(clippy::too_many_arguments)]
    pub fn rate_trip(
        &self,
        ns: Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
        algorithm: crate::config::RateAlgorithm,
    ) -> Option<u64> {
        let trip = self.trip(|| {
            let hash = rate_hash(ns, rule, key, algorithm);
            trip_id(&hash, window_secs, events, limit)
        });
        trip.map(|left| ceil_secs(left).max(1))
    }

    /// For how much longer the counter is over its limit, if it is. Mode
    /// `check` counts a request that passes, `hit` counts an event that no
    /// request waits for, `peek` only looks.
    #[allow(clippy::too_many_arguments)]
    async fn run_rate(
        &self,
        mode: &str,
        ns: Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
        algorithm: RateAlgorithm,
    ) -> Option<Option<Duration>> {
        static SLIDING: OnceLock<redis::Script> = OnceLock::new();
        static GCRA: OnceLock<redis::Script> = OnceLock::new();
        let script = match algorithm {
            RateAlgorithm::Sliding => &SLIDING,
            RateAlgorithm::Gcra => &GCRA,
        }
        .get_or_init(|| {
            redis::Script::new(&match algorithm {
                RateAlgorithm::Sliding => [RATE_LUA, SLIDING_RATE_LUA].concat(),
                RateAlgorithm::Gcra => [RATE_LUA, GCRA_RATE_LUA].concat(),
            })
        });
        let (state_key, hash) = rate_state_key(ns, rule, key, algorithm);
        let window_ms = window_secs.max(1) * 1000;
        let mut metadata = json!({
            "ns": ns_str(ns), "rule": rule, "key_hash": hash, "algorithm": algorithm_str(algorithm),
        });
        if algorithm == RateAlgorithm::Sliding {
            metadata["window_ms"] = json!(window_ms);
        }
        let mut keys = vec![state_key, rate_meta_key(&hash), rate_index_key()];
        let mut args = vec![
            mode.to_string(),
            window_ms.to_string(),
            events.to_string(),
            limit.to_string(),
            metadata.to_string(),
            hash,
            event_id(),
        ];
        let client = &self.inner.client;
        client.strict_ops.fetch_add(1, Ordering::Relaxed);
        let reply: Vec<i64> = if mode == "hit" {
            let id = trip_id(&args[5], window_secs, events, limit);
            let trip = kind_hash("trip", &id);
            keys.extend([record_key("trip", &trip), record_index_key("trip"), STATE_CHANNEL.into()]);
            let event = upsert_event("trip", &trip);
            args.extend([id, trip, event]);
            client.invoke_script(script, &keys, &args).await?
        } else {
            let began = Instant::now();
            let _ = tokio::time::timeout(DECISION_BUDGET, client.opened()).await;
            let left = DECISION_BUDGET.saturating_sub(began.elapsed());
            client.ask(left, script, &keys, &args).await?
        };
        match reply[..] {
            [0, _] => Some(None),
            [_, left_ms] => Some(Some(Duration::from_millis(left_ms.max(1) as u64))),
            _ => None,
        }
    }
}

/// Tells the events of all agents apart.
fn event_id() -> String {
    use std::sync::atomic::AtomicU64;
    static CTR: AtomicU64 = AtomicU64::new(0);
    static INSTANCE: OnceLock<u64> = OnceLock::new();
    let instance = INSTANCE.get_or_init(rand::random::<u64>);
    let n = CTR.fetch_add(1, Ordering::Relaxed);
    format!("{instance:x}:{n:x}")
}

/// What both algorithms start with. A script returns `{1, ms}` when the
/// counter is over its limit, for that long, else `{0, 0}`.
const RATE_LUA: &str = r#"
local state, meta, idx = KEYS[1], KEYS[2], KEYS[3]
local mode = ARGV[1]
local window = tonumber(ARGV[2])
local events = tonumber(ARGV[3])
local limit = tonumber(ARGV[4])
local metadata, hash, member = ARGV[5], ARGV[6], ARGV[7]
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)

local function created(ttl)
    redis.call('SET', meta, metadata, 'PX', ttl)
    redis.call('ZADD', idx, now + ttl, hash)
end

local function over_until(till)
    local left = math.ceil(till - now)
    if left < 1 then return {0, 0} end
    if mode == 'hit' then
        -- Requests go by each agent's copy of these records.
        redis.call('SET', KEYS[4], ARGV[8], 'PX', left)
        redis.call('ZADD', KEYS[5], now + left, ARGV[9])
        redis.call('PUBLISH', KEYS[6], ARGV[10])
    end
    return {1, left}
end
"#;

const SLIDING_RATE_LUA: &str = r#"
local cutoff = now - window
-- Prune out-of-window hits on every check so enforcement never depends on
-- the background index reconcile (which can drop live counters from the index).
redis.call('ZREMRANGEBYSCORE', state, '-inf', '(' .. tostring(cutoff))
local count = redis.call('ZCARD', state)
if mode ~= 'peek' then
    local new = count == 0
    if count > limit then
        redis.call('ZPOPMIN', state)
        count = count - 1
    end
    redis.call('ZADD', state, now, member)
    count = count + 1
    redis.call('PEXPIRE', state, window + 1000)
    -- Metadata/index only on key create.
    if new then created(window + 10000) end
end
if count <= limit then return {0, 0} end
-- Over the limit until enough of the oldest events have left the window.
local last = count - limit - 1
local event = redis.call('ZRANGE', state, last, last, 'WITHSCORES')
return over_until(tonumber(event[2]) + window)
"#;

const GCRA_RATE_LUA: &str = r#"
local interval = window / math.max(events, 1)
local burst_ms = math.max(0, limit - 1) * interval
local ttl = math.max(1000, math.ceil(window + burst_ms + 1000))
local raw_tat = redis.call('GET', state)
if events <= 0 or limit <= 0 then
    if mode ~= 'peek' then
        redis.call('SET', state, now + window, 'PX', ttl)
        if not raw_tat then created(ttl + 9000) end
    end
    return {1, window}
end
local tat = tonumber(raw_tat or now)
if mode == 'hit' then
    -- Hit-fed counters evaluate on a later peek. Store the virtual
    -- timestamp of the latest event rather than the next theoretical
    -- arrival. The prior event has fully recovered only when
    -- raw + interval is in the past.
    if raw_tat and tat + interval >= now then
        tat = tat + interval
    else
        tat = now
    end
    tat = math.min(tat, now + burst_ms + interval)
elseif tat > now + burst_ms or mode == 'peek' then
    return over_until(tat - burst_ms)
else
    tat = math.max(tat, now) + interval
end
redis.call('SET', state, tat, 'PX', ttl)
if not raw_tat then created(ttl + 9000) end
if mode == 'hit' then return over_until(tat - burst_ms) end
return {0, 0}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_url_parse_ipv6_host_port() {
        let d = direct_from_legacy_url("valkey://[2001:db8::10]:6380/3").unwrap();
        assert_eq!(d.host, "2001:db8::10");
        assert_eq!(d.port, 6380);
        assert_eq!(d.db, 3);
    }

    #[test]
    fn legacy_url_parse_password_forms() {
        let d = direct_from_legacy_url("valkey://p%3Aw%40rd@127.0.0.1:6379/2").unwrap();
        assert_eq!(d.host, "127.0.0.1");
        assert_eq!(d.port, 6379);
        assert_eq!(d.db, 2);
        assert_eq!(d.password.as_deref(), Some("p:w@rd"));

        let d = direct_from_legacy_url("redis://:onlypass@valkey:6379").unwrap();
        assert_eq!(d.password.as_deref(), Some("onlypass"));
        assert_eq!(d.username, None);

        let d = direct_from_legacy_url("redis://acluser:onlypass@valkey:6379").unwrap();
        assert_eq!(d.username.as_deref(), Some("acluser"));
        assert_eq!(d.password.as_deref(), Some("onlypass"));
    }

    #[test]
    fn hashes_are_fixed_length() {
        use crate::config::RateAlgorithm;
        assert_eq!(
            rate_hash(Ns::Req, "rule", "key", RateAlgorithm::Sliding).len(),
            64
        );
        assert_eq!(kind_hash("ban:key", "secret").len(), 64);
    }

    #[test]
    fn hash_components_are_unambiguous() {
        use crate::config::RateAlgorithm;
        assert_ne!(
            rate_hash(Ns::Req, "a|b", "c", RateAlgorithm::Sliding),
            rate_hash(Ns::Req, "a", "b|c", RateAlgorithm::Sliding),
            "delimiter-bearing rule/key pairs must not merge counters"
        );
        assert_ne!(
            rate_hash(Ns::Req, "rule", "key", RateAlgorithm::Sliding),
            rate_hash(Ns::Req, "rule", "key", RateAlgorithm::Gcra),
            "sliding and gcra representations must use distinct keys"
        );
        assert_ne!(
            kind_hash("ban|key", "x"),
            kind_hash("ban", "key|x"),
            "kind/value hashes must use an unambiguous encoding"
        );
    }

    #[test]
    fn host_port_parse_ipv6_forms() {
        assert_eq!(parse_host_port("[::1]:6380", 6379), ("::1".into(), 6380));
        assert_eq!(parse_host_port("::1", 6379), ("::1".into(), 6379));
        assert_eq!(
            parse_host_port("valkey:6380", 6379),
            ("valkey".into(), 6380)
        );
    }
    #[tokio::test]
    async fn cloned_shared_state_stops_only_after_last_drop() {
        let cfg = StateStoreCfg {
            enabled: true,
            mode: "direct".into(),
            direct: DirectStateStoreCfg {
                host: "127.0.0.1".into(),
                port: 1,
                db: 0,
                password: None,
                username: None,
            },
            sentinel: None,
            connect_timeout_ms: 20,
            command_timeout_ms: 20,
            reconcile_interval_secs: 60,
        };
        let state = SharedState::start(
            &cfg,
            Arc::new(BanTables::default()),
            Arc::new(PageProtectState::default()),
            Arc::new(|_| {}),
        )
        .expect("shared state");
        let shutdown = state.inner.shutdown.clone();
        let reused = state.clone();
        drop(state);
        assert!(
            !shutdown.load(Ordering::Relaxed),
            "dropping one clone must not stop a reused SharedState"
        );
        drop(reused);
        assert!(
            shutdown.load(Ordering::Relaxed),
            "dropping the final clone must stop generation tasks"
        );
    }

    #[tokio::test]
    async fn valkey_sentinel_smoke_when_configured() {
        // Opt-in Sentinel smoke test. The monitored master must announce an
        // address reachable both inside Docker and from this host.
        let Ok(addr) = std::env::var("POLICY_AGENT_TEST_SENTINEL") else {
            return;
        };
        let (host, port) = parse_host_port(&addr, 26379);
        let master_name = std::env::var("POLICY_AGENT_TEST_SENTINEL_MASTER")
            .unwrap_or_else(|_| "mymaster".into());
        let cfg = StateStoreCfg {
            enabled: true,
            mode: "sentinel".into(),
            direct: DirectStateStoreCfg::default(),
            sentinel: Some(crate::config::SentinelStateStoreCfg {
                master_name,
                nodes: vec![format!("{host}:{port}")],
                db: 0,
                password: None,
                username: None,
                sentinel_password: None,
            }),
            connect_timeout_ms: 500,
            command_timeout_ms: 500,
            reconcile_interval_secs: 60,
        };
        let state = SharedState::start(
            &cfg,
            Arc::new(BanTables::default()),
            Arc::new(PageProtectState::default()),
            Arc::new(|_| {}),
        )
        .expect("sentinel shared state");
        let suffix = format!("{:x}", rand::random::<u64>());
        let key = format!("sentinel-smoke-{suffix}");
        assert!(state.client().pset(&key, "1", 5_000).await);
        assert_eq!(state.client().get(&key).await.as_deref(), Some("1"));
    }

    /// Some of these tests clear tables for all agents: one at a time.
    static SERVER: AsyncMutex<()> = AsyncMutex::const_new(());

    /// Opt-in: `POLICY_AGENT_TEST_VALKEY=host:port` of a disposable server.
    /// Each call is another agent.
    fn test_agent() -> Option<(SharedState, Arc<PageProtectState>, Arc<BanTables>)> {
        let addr = std::env::var("POLICY_AGENT_TEST_VALKEY").ok()?;
        let (host, port) = parse_host_port(&addr, 6379);
        let cfg = StateStoreCfg {
            enabled: true,
            mode: "direct".into(),
            direct: DirectStateStoreCfg { host, port, db: 0, password: None, username: None },
            sentinel: None,
            connect_timeout_ms: 200,
            command_timeout_ms: 500,
            reconcile_interval_secs: 1,
        };
        let (bans, pp) = (Arc::new(BanTables::default()), Arc::new(PageProtectState::default()));
        let state = SharedState::start(&cfg, bans.clone(), pp.clone(), Arc::new(|_| {}))?;
        Some((state, pp, bans))
    }

    async fn eventually(what: &str, mut met: impl FnMut() -> bool) {
        for _ in 0..300 {
            if met() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        panic!("not in 3 s: {what}");
    }

    fn complete(state: &SharedState) -> bool {
        state.has_all(&state.inner.trust_complete) && state.has_all(&state.inner.trips_complete)
    }

    #[tokio::test]
    async fn requests_need_not_ask_for_what_agents_are_told() {
        let _alone = SERVER.lock().await;
        let (Some((a, _, _)), Some((b, trusted_by_b, _))) = (test_agent(), test_agent()) else {
            return;
        };
        eventually("both know everything", || complete(&a) && complete(&b)).await;
        let rule = format!("trip-{:x}", rand::random::<u64>());
        let asked = || b.inner.client.strict_ops.load(Ordering::Relaxed);

        for algorithm in [RateAlgorithm::Sliding, RateAlgorithm::Gcra] {
            let before = asked();
            let tripped = || b.rate_is_tripped(Ns::RespCode, &rule, "k", 60, 2, 2, algorithm);
            assert_eq!(tripped().await, Some(None));
            for _ in 0..2 {
                a.rate_hit(Ns::RespCode, &rule, "k", 60, 2, 2, algorithm).await.unwrap();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert_eq!(tripped().await, Some(None), "{algorithm:?} is at its limit only");
            a.rate_hit(Ns::RespCode, &rule, "k", 60, 2, 2, algorithm).await.unwrap();
            // The agent that counted knows at once, the other very soon.
            let here = a.rate_is_tripped(Ns::RespCode, &rule, "k", 60, 2, 2, algorithm).await;
            assert!(matches!(here, Some(Some(1..=60))), "{algorithm:?}: {here:?}");
            let id = trip_id(&rate_hash(Ns::RespCode, &rule, "k", algorithm), 60, 2, 2);
            eventually("b is told", || b.trip(|| id.clone()).is_some()).await;
            assert_eq!(tripped().await, here);
            // Not another key, nor the same counter under another limit.
            assert_eq!(b.rate_is_tripped(Ns::RespCode, &rule, "x", 60, 2, 2, algorithm).await, Some(None));
            assert_eq!(b.rate_is_tripped(Ns::RespCode, &rule, "k", 60, 9, 9, algorithm).await, Some(None));
            assert_eq!(asked(), before, "{algorithm:?} asked Valkey");
        }

        let ip = IpAddr::from(rand::random::<[u8; 16]>());
        assert!(!b.trusted_elsewhere(ip).await);
        assert!(a.publish_trust_ip(ip, Duration::from_secs(30)).await);
        eventually("b trusts it", || trusted_by_b.trusts(ip)).await;

        // An agent that starts later reads all that, and so does one that
        // may have missed something.
        let (c, trusted_by_c, _) = test_agent().unwrap();
        let id = trip_id(&rate_hash(Ns::RespCode, &rule, "k", RateAlgorithm::Gcra), 60, 2, 2);
        eventually("c knows everything", || complete(&c)).await;
        assert!(c.trip(|| id.clone()).is_some() && trusted_by_c.trusts(ip));
        c.inner.trips.clear();
        c.missed_changes(Some(Instant::now()));
        assert!(!complete(&c));
        // Until then it asks.
        let asked = c.rate_is_tripped(Ns::RespCode, &rule, "k", 60, 2, 2, RateAlgorithm::Gcra).await;
        assert!(matches!(asked, Some(Some(1..=60))), "{asked:?}");
        eventually("c has read it again", || complete(&c) && c.trip(|| id.clone()).is_some()).await;
    }

    #[tokio::test]
    async fn a_trip_ends_when_the_window_has_room() {
        let _alone = SERVER.lock().await;
        let Some((a, _, _)) = test_agent() else { return };
        eventually("complete", || complete(&a)).await;
        let rule = format!("trip-end-{:x}", rand::random::<u64>());
        for algorithm in [RateAlgorithm::Sliding, RateAlgorithm::Gcra] {
            let now = || a.rate_is_tripped(Ns::WafEvents, &rule, "k", 1, 1, 1, algorithm);
            a.rate_hit(Ns::WafEvents, &rule, "k", 1, 1, 1, algorithm).await.unwrap();
            tokio::time::sleep(Duration::from_millis(300)).await;
            a.rate_hit(Ns::WafEvents, &rule, "k", 1, 1, 1, algorithm).await.unwrap();
            assert_eq!(now().await, Some(Some(1)), "{algorithm:?}");
            tokio::time::sleep(Duration::from_millis(900)).await;
            assert_eq!(now().await, Some(None), "{algorithm:?}: the first event is over a second old");
            // Valkey says the same as the copy.
            let left = a.run_rate("peek", Ns::WafEvents, &rule, "k", 1, 1, 1, algorithm).await;
            assert_eq!(left, Some(None), "{algorithm:?}");
        }
    }

    #[tokio::test]
    async fn requests_for_an_address_share_one_lookup() {
        let _alone = SERVER.lock().await;
        let Some((a, trusted, _)) = test_agent() else { return };
        eventually("complete", || complete(&a)).await;
        let (known, unknown) = (IpAddr::from(rand::random::<[u8; 16]>()), IpAddr::from(rand::random::<[u8; 16]>()));
        assert!(a.write_record("trust:ip", &known.to_string(), Duration::from_secs(30)).await);
        a.missed_changes(None);
        trusted.clear_trusted();
        let asks = (0..50).map(|_| {
            let a = a.clone();
            tokio::spawn(async move { (a.trusted_elsewhere(known).await, a.trusted_elsewhere(unknown).await) })
        });
        for ask in asks.collect::<Vec<_>>() {
            assert_eq!(ask.await.unwrap(), (true, false));
        }
        assert!(a.inner.trust_asks.is_empty() && a.known_untrusted(unknown));
    }

    #[tokio::test]
    async fn all_pages_are_read_and_a_flood_of_changes_is_applied() {
        let _alone = SERVER.lock().await;
        let (Some((a, _, _)), Some((_b, _, banned_by_b))) = (test_agent(), test_agent()) else { return };
        let run = format!("{:x}", rand::random::<u64>());
        let keys: Vec<String> = (0..1_700).map(|n| format!("flood:{run}:{n}")).collect();
        for part in keys.chunks(100) {
            let writes = part.iter().map(|key| {
                let (a, key) = (a.clone(), key.clone());
                tokio::spawn(async move { a.publish_ban_key(&key, Duration::from_secs(30)).await })
            });
            for write in writes.collect::<Vec<_>>() {
                assert!(write.await.unwrap());
            }
        }
        eventually("b has all bans", || keys.iter().all(|k| banned_by_b.is_banned_key(k))).await;
        // More than three pages, for an agent that heard of none.
        let (_c, _, banned_by_c) = test_agent().unwrap();
        eventually("c has read all bans", || keys.iter().all(|k| banned_by_c.is_banned_key(k))).await;
        assert!(a.clear_bans().await);
        eventually("b dropped them", || !keys.iter().any(|k| banned_by_b.is_banned_key(k))).await;
    }

    #[tokio::test]
    async fn a_longer_ban_is_pushed_to_the_engine_again() {
        let mut cfg = StateStoreCfg { enabled: true, mode: "direct".into(), ..Default::default() };
        (cfg.direct.host, cfg.direct.port) = ("127.0.0.1".into(), 1);
        let pushed = Arc::new(AtomicU64::new(0));
        let count = pushed.clone();
        let hook = Arc::new(move |_: &StateEvent| _ = count.fetch_add(1, Ordering::Relaxed));
        let state = SharedState::start(&cfg, Default::default(), Default::default(), hook).unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        // On its own thread: this used to wait for a lock that it held itself.
        std::thread::spawn(move || {
            let ip = IpAddr::from([192, 0, 2, 1]);
            for ttl_secs in [60, 60, 600] {
                state.apply(StateEvent::BanIp { ip, ttl_secs });
                state.apply(StateEvent::BanJa4 { fingerprint: "fp".into(), ttl_secs });
            }
            done.send(()).unwrap();
        });
        finished.recv_timeout(Duration::from_secs(5)).expect("applying a longer ban hangs");
        assert_eq!(pushed.load(Ordering::Relaxed), 4);
    }

    #[tokio::test]
    async fn more_untrusted_addresses_than_are_remembered_do_not_hang() {
        let mut cfg = StateStoreCfg { enabled: true, mode: "direct".into(), ..Default::default() };
        (cfg.direct.host, cfg.direct.port) = ("127.0.0.1".into(), 1);
        let state = SharedState::start(&cfg, Default::default(), Default::default(), Arc::new(|_| {})).unwrap();
        let (done, finished) = std::sync::mpsc::channel();
        // On its own thread: this used to wait for a lock that it held itself.
        std::thread::spawn(move || {
            for n in 0..TRUST_MISS_CACHE_MAX as u32 + 100 {
                state.cache_trust_miss(IpAddr::from(n.to_be_bytes()));
            }
            done.send(()).unwrap();
        });
        finished.recv_timeout(Duration::from_secs(20)).expect("a full table hangs");
    }

    /// A server that completes the handshake of a connection after the given
    /// time, or never, and answers nothing else. Counts its connections.
    async fn mute_server(handshake: Option<Duration>, timeout_ms: u64) -> (StateStoreCfg, Arc<AtomicU64>) {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = StateStoreCfg { enabled: true, mode: "direct".into(), ..Default::default() };
        (cfg.direct.host, cfg.direct.port) = ("127.0.0.1".into(), listener.local_addr().unwrap().port());
        (cfg.connect_timeout_ms, cfg.command_timeout_ms) = (timeout_ms, timeout_ms);
        cfg.reconcile_interval_secs = 60;
        let calls = Arc::new(AtomicU64::new(0));
        let count = calls.clone();
        tokio::spawn(async move {
            while let Ok((mut conn, _)) = listener.accept().await {
                count.fetch_add(1, Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0; 4096];
                    if let Some(delay) = handshake {
                        let n = conn.read(&mut buf).await.unwrap_or(0);
                        tokio::time::sleep(delay).await;
                        let commands = buf[..n].split(|b| *b == b'\n').filter(|line| line.starts_with(b"*"));
                        let _ = conn.write_all("+OK\r\n".repeat(commands.count()).as_bytes()).await;
                    }
                    while conn.read(&mut buf).await.is_ok_and(|n| n > 0) {}
                });
            }
        });
        (cfg, calls)
    }

    #[tokio::test]
    async fn one_attempt_at_a_time_reaches_for_a_valkey_that_is_away() {
        let (cfg, calls) = mute_server(None, 100).await;
        let client = ValkeyClient::from_state_cfg(&cfg).unwrap();
        let waiting: Vec<_> = (0..200)
            .map(|_| {
                let client = client.clone();
                tokio::spawn(async move { tokio::time::timeout(DECISION_BUDGET, client.opened()).await })
            })
            .collect();
        for wait in waiting {
            assert!(wait.await.unwrap().is_err(), "gives up");
        }
        // Their attempt goes on and fails, and none of them left another.
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(client.circuit_open());
        assert_eq!(calls.load(Ordering::Relaxed), 1);
        // From then on nobody waits, also not for the next attempt.
        tokio::time::sleep(Duration::from_millis(CIRCUIT_OPEN_MS)).await;
        assert!(!client.circuit_open());
        let began = Instant::now();
        client.opened().await;
        assert!(client.ready().is_none());
        assert!(began.elapsed() < Duration::from_millis(100), "{:?}", began.elapsed());
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    #[tokio::test]
    async fn opening_the_connection_takes_from_the_same_budget() {
        // On a busy machine it may not be open in time at first.
        let mut took = Vec::new();
        for _ in 0..20 {
            let (cfg, _) = mute_server(Some(DECISION_BUDGET * 3 / 5), 400).await;
            let state = SharedState::start(&cfg, Default::default(), Default::default(), Arc::new(|_| {})).unwrap();
            let began = Instant::now();
            let check = state.rate_check(Ns::Req, "r", "k", 60, 1, 1, RateAlgorithm::Sliding).await;
            took.push((began.elapsed(), state.inner.client.conn.load().is_some()));
            assert!(check.is_none());
            // A budget of its own for the question makes it 8/5.
            if took.last().is_some_and(|(took, opened)| *opened && *took < DECISION_BUDGET * 7 / 5) {
                return;
            }
        }
        panic!("{took:?}");
    }

    #[tokio::test]
    async fn a_dead_valkey_does_not_hold_up_requests() {
        let (cfg, _) = mute_server(None, 400).await;
        let state = SharedState::start(&cfg, Default::default(), Default::default(), Arc::new(|_| {})).unwrap();
        let ip = IpAddr::from([192, 0, 2, 1]);
        let began = Instant::now();
        let check = state.rate_check(Ns::Req, "r", "k", 60, 1, 1, RateAlgorithm::Sliding).await;
        assert!(check.is_none(), "the caller goes by its own counter");
        let peek = state.rate_is_tripped(Ns::RespCode, "r", "k", 60, 1, 1, RateAlgorithm::Sliding).await;
        assert!(peek.is_none());
        assert!(!state.trusted_elsewhere(ip).await);
        state.rate_hit_later(Ns::RespCode, "r", "k", 60, 1, 1, RateAlgorithm::Sliding);
        let took = began.elapsed();
        assert!(took < Duration::from_millis(250), "{took:?}");
        assert!(state.stats_json()["fallback_ops"].as_u64().unwrap() >= 2);
    }

    #[tokio::test]
    async fn valkey_direct_smoke_when_configured() {
        let _alone = SERVER.lock().await;
        // Opt-in integration smoke test: set POLICY_AGENT_TEST_VALKEY to
        // host:port (for example a disposable docker container). The test
        // uses random rule/key names and never flushes the database.
        let Ok(addr) = std::env::var("POLICY_AGENT_TEST_VALKEY") else {
            return;
        };
        let (host, port) = parse_host_port(&addr, 6379);
        let cfg = StateStoreCfg {
            enabled: true,
            mode: "direct".into(),
            direct: DirectStateStoreCfg {
                host,
                port,
                db: 0,
                password: None,
                username: None,
            },
            sentinel: None,
            connect_timeout_ms: 200,
            command_timeout_ms: 500,
            reconcile_interval_secs: 60,
        };
        let bans = Arc::new(BanTables::default());
        let pp = Arc::new(PageProtectState::default());
        let state =
            SharedState::start(&cfg, bans.clone(), pp, Arc::new(|_| {})).expect("shared state");
        // A second independent SharedState approximates another policy-agent
        // replica: separate local memory, shared Valkey topology.
        let bans2 = Arc::new(BanTables::default());
        let pp2 = Arc::new(PageProtectState::default());
        let state2 = SharedState::start(&cfg, bans2.clone(), pp2, Arc::new(|_| {}))
            .expect("second shared state");

        let suffix = format!("{:x}", rand::random::<u64>());
        let rule = format!("state-test-{suffix}");
        let key = format!("key-{suffix}");
        let first = state
            .rate_check(
                Ns::Req,
                &rule,
                &key,
                60,
                1,
                1,
                crate::config::RateAlgorithm::Sliding,
            )
            .await
            .expect("sliding first response");
        assert!(matches!(first, RateDecision::Pass));
        let second = state2
            .rate_check(
                Ns::Req,
                &rule,
                &key,
                60,
                1,
                1,
                crate::config::RateAlgorithm::Sliding,
            )
            .await
            .expect("cross-agent sliding second response");
        assert!(matches!(second, RateDecision::Trip { .. }));

        let grule = format!("state-test-gcra-{suffix}");
        let first = state
            .rate_check(
                Ns::Req,
                &grule,
                &key,
                60,
                1,
                1,
                crate::config::RateAlgorithm::Gcra,
            )
            .await
            .expect("gcra first response");
        assert!(matches!(first, RateDecision::Pass));
        let second = state2
            .rate_check(
                Ns::Req,
                &grule,
                &key,
                60,
                1,
                1,
                crate::config::RateAlgorithm::Gcra,
            )
            .await
            .expect("cross-agent gcra second response");
        assert!(matches!(second, RateDecision::Trip { .. }));

        // Algorithm switching on an active rule must not collide on the
        // stored representation: sliding state is a sorted set while GCRA
        // state is a string. Distinct representations use distinct keys,
        // so a switch starts a fresh counter instead of producing Valkey
        // type errors that open the shared-client circuit breaker.
        let after_switch = state
            .rate_check(
                Ns::Req,
                &rule,
                &key,
                60,
                1,
                1,
                crate::config::RateAlgorithm::Gcra,
            )
            .await
            .expect("gcra check on a rule with live sliding state must not error");
        assert!(matches!(after_switch, RateDecision::Pass));
        let after_switch_back = state2
            .rate_check(
                Ns::Req,
                &grule,
                &key,
                60,
                1,
                1,
                crate::config::RateAlgorithm::Sliding,
            )
            .await
            .expect("sliding check on a rule with live gcra state must not error");
        assert!(matches!(after_switch_back, RateDecision::Pass));

        let cxid = format!("cxid-{suffix}");
        let ip: IpAddr = "192.0.2.44".parse().unwrap();
        assert!(state.store_cxid(&cxid, ip, Duration::from_secs(30)).await);
        assert_eq!(state.consume_cxid(&cxid).await, CxidConsume::Valid(ip));
        assert_eq!(state2.consume_cxid(&cxid).await, CxidConsume::Invalid);

        // Hit-fed counters (WAF events/response codes) must preserve the
        // exact counter threshold: one event with limit=1 is not yet over,
        // while the second event is. This covers both shared algorithms.
        for (algorithm, prefix) in [
            (crate::config::RateAlgorithm::Sliding, "hit-sliding"),
            (crate::config::RateAlgorithm::Gcra, "hit-gcra"),
        ] {
            let hitrule = format!("state-test-{prefix}-{suffix}");
            state
                .rate_hit(Ns::WafEvents, &hitrule, &key, 60, 1, 1, algorithm)
                .await
                .expect("first hit response");
            assert_eq!(
                state
                    .rate_is_tripped(Ns::WafEvents, &hitrule, &key, 60, 1, 1, algorithm)
                    .await,
                Some(None),
                "{algorithm:?} first hit must not exceed limit"
            );
            state
                .rate_hit(Ns::WafEvents, &hitrule, &key, 60, 1, 1, algorithm)
                .await
                .expect("second hit response");
            assert!(
                matches!(
                    state
                        .rate_is_tripped(Ns::WafEvents, &hitrule, &key, 60, 1, 1, algorithm)
                        .await,
                    Some(Some(_))
                ),
                "{algorithm:?} second hit must exceed limit"
            );
        }

        // GCRA hit counters should admit exactly the configured burst:
        // hits 1..=capacity do not trip, while capacity+1 does.
        let burst_rule = format!("state-test-hit-gcra-burst-{suffix}");
        for _ in 0..5 {
            state
                .rate_hit(
                    Ns::WafEvents,
                    &burst_rule,
                    &key,
                    1,
                    5,
                    5,
                    crate::config::RateAlgorithm::Gcra,
                )
                .await
                .expect("burst hit");
        }
        assert_eq!(
            state
                .rate_is_tripped(
                    Ns::WafEvents,
                    &burst_rule,
                    &key,
                    1,
                    5,
                    5,
                    crate::config::RateAlgorithm::Gcra,
                )
                .await,
            Some(None),
            "fifth hit at capacity must not trip"
        );
        state
            .rate_hit(
                Ns::WafEvents,
                &burst_rule,
                &key,
                1,
                5,
                5,
                crate::config::RateAlgorithm::Gcra,
            )
            .await
            .expect("sixth burst hit");
        assert!(
            matches!(
                state
                    .rate_is_tripped(
                        Ns::WafEvents,
                        &burst_rule,
                        &key,
                        1,
                        5,
                        5,
                        crate::config::RateAlgorithm::Gcra,
                    )
                    .await,
                Some(Some(_))
            ),
            "sixth hit over capacity must trip"
        );

        // A hit older than one GCRA recovery interval must not resurrect
        // phantom debt when the next hit arrives. Exact sliding windows
        // retain the event for the whole window; GCRA intentionally uses
        // leaky-bucket-style recovery instead.
        let stale_rule = format!("state-test-hit-gcra-stale-{suffix}");
        state
            .rate_hit(
                Ns::WafEvents,
                &stale_rule,
                &key,
                1,
                1,
                1,
                crate::config::RateAlgorithm::Gcra,
            )
            .await
            .expect("stale first hit");
        tokio::time::sleep(Duration::from_millis(1300)).await;
        state
            .rate_hit(
                Ns::WafEvents,
                &stale_rule,
                &key,
                1,
                1,
                1,
                crate::config::RateAlgorithm::Gcra,
            )
            .await
            .expect("stale second hit");
        assert_eq!(
            state
                .rate_is_tripped(
                    Ns::WafEvents,
                    &stale_rule,
                    &key,
                    1,
                    1,
                    1,
                    crate::config::RateAlgorithm::Gcra,
                )
                .await,
            Some(None),
            "recovered GCRA hit state must not count as phantom debt"
        );

        assert!(state.publish_trust_ip(ip, Duration::from_secs(30)).await);
        assert!(state2.lookup_trust_ip(ip).await.is_some());

        // Pub/sub replication is asynchronous; give the subscriber task a
        // brief bounded window to apply the upsert into local memory.
        tokio::time::sleep(Duration::from_millis(300)).await;
        let ban_key = format!("rlb:test:{suffix}");
        assert!(
            state
                .publish_ban_key(&ban_key, Duration::from_secs(30))
                .await
        );
        let mut replicated = false;
        for _ in 0..10 {
            if bans2.is_banned_key(&ban_key) {
                replicated = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            replicated,
            "ban key did not replicate to the second agent through pubsub"
        );

        // Clear operations are atomic Lua scripts over the index. Exercise
        // both the rate-counter two-key variant and record-index variant
        // against real Valkey rather than only compiling them.
        assert!(!state.rate_entries().await.is_empty());
        assert!(state.clear_ratelimits().await);
        assert!(state.rate_entries().await.is_empty());
        assert!(state.clear_bans().await);
        let hash = kind_hash("ban:key", &ban_key);
        assert_eq!(
            state.client().get(&record_key("ban:key", &hash)).await,
            None
        );
    }
}
