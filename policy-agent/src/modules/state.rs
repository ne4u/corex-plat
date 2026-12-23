//! Shared policy-state access for HA multi-agent deployments.
//!
//! The request path remains local-first: bans and Page-Protect trust are
//! replicated into the existing in-memory tables, while strict rate-limit
//! counters use atomic Valkey Lua scripts. This module owns all direct
//! Valkey/Sentinel interaction so feature modules never open ad-hoc
//! connections.

use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dashmap::DashMap;
use redis::aio::MultiplexedConnection;
use redis::sentinel::{SentinelClient, SentinelClientBuilder, SentinelServerType};
use redis::{
    AsyncConnectionConfig, Client, ConnectionAddr, IntoConnectionInfo, ProtocolVersion, PushKind,
    RedisConnectionInfo, RedisResult, Value,
};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::sync::{Mutex as AsyncMutex, Notify, RwLock as AsyncRwLock};
use tracing::{debug, info, warn};

use crate::config::{DirectStateStoreCfg, StateStoreCfg};
use crate::modules::bans::BanTables;
use crate::modules::page_protect::PageProtectState;
use crate::modules::ratelimit::{Ns, RateDecision};

pub const STATE_CHANNEL: &str = "cx:state:v1:events";
const PREFIX: &str = "cx:state:v1";
const CIRCUIT_OPEN_MS: u64 = 500;
const HYDRATE_BATCH: isize = 500;
const TRUST_MISS_CACHE_MAX: usize = 10_000;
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
    conn: AsyncRwLock<Option<MultiplexedConnection>>,
    connect_lock: AsyncMutex<()>,
    connect_timeout: Duration,
    command_timeout: Duration,
    circuit_open_until: Mutex<Option<Instant>>,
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
            conn: AsyncRwLock::new(None),
            connect_lock: AsyncMutex::new(()),
            connect_timeout,
            command_timeout,
            circuit_open_until: Mutex::new(None),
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
        self.circuit_open_until
            .lock()
            .unwrap()
            .is_some_and(|until| until > Instant::now())
    }

    async fn resolve_client(&self) -> RedisResult<Client> {
        match &self.topology {
            Topology::Direct(c) => Ok(c.clone()),
            Topology::Sentinel(s) => s.lock().await.async_get_client().await,
        }
    }

    async fn connect(&self) -> RedisResult<MultiplexedConnection> {
        if let Some(conn) = self.conn.read().await.clone() {
            return Ok(conn);
        }
        let _guard = self.connect_lock.lock().await;
        if let Some(conn) = self.conn.read().await.clone() {
            return Ok(conn);
        }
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
        let conn = client
            .get_multiplexed_async_connection_with_config(&cfg)
            .await?;
        *self.conn.write().await = Some(conn.clone());
        self.mark_success();
        Ok(conn)
    }

    async fn reset_connection(&self) {
        *self.conn.write().await = None;
    }

    fn mark_success(&self) {
        self.connected.store(true, Ordering::Relaxed);
        *self.circuit_open_until.lock().unwrap() = None;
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
        *self.circuit_open_until.lock().unwrap() =
            Some(Instant::now() + Duration::from_millis(CIRCUIT_OPEN_MS));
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
        match self.connect().await {
            Ok(c) => Some(c),
            Err(e) => {
                self.mark_failure(e);
                None
            }
        }
    }

    /// The open connection, or None at once. For callers with a few
    /// milliseconds to spare: they must not wait for a connect, so a missing
    /// connection is opened in the background for the next one.
    pub async fn ready(self: &Arc<Self>) -> Option<MultiplexedConnection> {
        if self.circuit_open() {
            return None;
        }
        let open = self.conn.read().await.clone();
        if open.is_none() && self.connect_lock.try_lock().is_ok() {
            let client = self.clone();
            tokio::spawn(async move { client.connection().await.is_some() });
        }
        open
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
                self.reset_connection().await;
                None
            }
        }
    }

    pub async fn command<T>(&self, cmd: &redis::Cmd) -> Option<T>
    where
        T: redis::FromRedisValue,
    {
        if self.circuit_open() {
            return None;
        }
        let mut conn = match self.connect().await {
            Ok(c) => c,
            Err(e) => {
                self.mark_failure(e);
                return None;
            }
        };
        let out = match tokio::time::timeout(self.command_timeout, cmd.query_async::<T>(&mut conn))
            .await
        {
            Ok(Ok(v)) => {
                self.mark_success();
                Some(v)
            }
            Ok(Err(e)) => {
                self.mark_failure(&e);
                self.reset_connection().await;
                None
            }
            Err(e) => {
                self.mark_failure(e);
                self.reset_connection().await;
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
        if self.circuit_open() {
            return None;
        }
        let mut conn = match self.connect().await {
            Ok(c) => c,
            Err(e) => {
                self.mark_failure(e);
                return None;
            }
        };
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
                self.reset_connection().await;
                None
            }
            Err(e) => {
                self.mark_failure(e);
                self.reset_connection().await;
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
            let mut conn = self.ready().await?;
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
        if self.circuit_open() {
            return None;
        }
        let mut conn = match self.connect().await {
            Ok(c) => c,
            Err(e) => {
                self.mark_failure(e);
                return None;
            }
        };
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
                self.reset_connection().await;
                None
            }
            Err(e) => {
                self.mark_failure(e);
                self.reset_connection().await;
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
    ClearBans,
    ClearRateLimits,
    ClearTrusted,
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
    /// Short-lived negative cache for cold trust lookups. Positive trust
    /// replication still arrives through pubsub/hydration; this only
    /// prevents every untrusted request on a cold agent from becoming a
    /// Valkey round trip.
    trust_misses: DashMap<IpAddr, Instant>,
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
                trust_misses: DashMap::new(),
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
            "pending_replication_writes": self.inner.pending_writes.len(),
            "last_error": c.last_error.lock().unwrap().clone(),
        })
    }

    fn cache_trust_miss(&self, ip: IpAddr) {
        // Bound memory under scan load: CLOCK-style eviction of one slot
        // instead of wiping the whole negative cache at the cap.
        if self.inner.trust_misses.len() >= TRUST_MISS_CACHE_MAX {
            // A statement of its own, so that the iterator is gone by the removal.
            let evict = self.inner.trust_misses.iter().next().map(|e| *e.key());
            if let Some(evict) = evict {
                self.inner.trust_misses.remove(&evict);
            }
        }
        self.inner.trust_misses.insert(
            ip,
            Instant::now() + self.inner.reconcile_interval.max(Duration::from_secs(1)),
        );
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
                self.inner.trust_misses.remove(ip);
                self.inner
                    .page_protect
                    .insert_trusted_with_ttl(*ip, Duration::from_secs(*ttl_secs));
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
            StateEvent::ClearRateLimits => {}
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
        let deadline = Instant::now() + Duration::from_secs(ttl_secs);
        // Copied: the entry must be let go before the insert.
        let sent = self.inner.control_sent.get(&key).map(|old| *old);
        match sent {
            Some(old) if old > Instant::now() && deadline <= old + Duration::from_secs(1) => {
                false
            }
            _ => {
                self.inner.control_sent.insert(key, deadline);
                true
            }
        }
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
        let event = json!({"op":"upsert","kind":kind,"hash":hash}).to_string();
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
            .is_some();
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

    async fn event_from_record(&self, kind: &str, hash: &str) -> Option<StateEvent> {
        let key = record_key(kind, hash);
        let value = self.inner.client.get(&key).await?;
        let mut pttl = redis::cmd("PTTL");
        pttl.arg(&key);
        let ttl_ms = self.inner.client.command::<i64>(&pttl).await?;
        if ttl_ms <= 0 {
            return None;
        }
        let ttl_secs = ((ttl_ms as u64) / 1000).max(1);
        match kind {
            "ban:ip" => value
                .parse()
                .ok()
                .map(|ip| StateEvent::BanIp { ip, ttl_secs }),
            "ban:ja4" => Some(StateEvent::BanJa4 {
                fingerprint: value,
                ttl_secs,
            }),
            "ban:ja4t" => Some(StateEvent::BanJa4t {
                fingerprint: value,
                ttl_secs,
            }),
            "ban:key" => Some(StateEvent::BanKey {
                key: value,
                ttl_secs,
            }),
            "trust:ip" => value
                .parse()
                .ok()
                .map(|ip| StateEvent::TrustIp { ip, ttl_secs }),
            _ => None,
        }
    }

    async fn hydrate_kind(&self, kind: &str) -> usize {
        let idx = record_index_key(kind);
        let now = now_ms();
        let mut rem = redis::cmd("ZREMRANGEBYSCORE");
        rem.arg(&idx).arg("-inf").arg(now);
        let _ = self.inner.client.command::<i64>(&rem).await;
        let mut applied = 0;
        let mut offset = 0isize;
        // The index remains ordered by expiry. Iterate by offset rather
        // than only the first page so a large ban/trust set cannot starve
        // entries after HYDRATE_BATCH.
        loop {
            let members: Vec<String> = self
                .inner
                .client
                .command::<Vec<String>>(
                    redis::cmd("ZRANGE")
                        .arg(&idx)
                        .arg(offset)
                        .arg(offset + HYDRATE_BATCH - 1),
                )
                .await
                .unwrap_or_default();
            if members.is_empty() {
                break;
            }
            let len = members.len();
            for hash in members {
                if let Some(event) = self.event_from_record(kind, &hash).await {
                    self.apply(event);
                    applied += 1;
                }
            }
            if len < HYDRATE_BATCH as usize {
                break;
            }
            offset += HYDRATE_BATCH;
        }
        applied
    }

    async fn hydrate_once(&self) {
        self.retry_pending_writes().await;
        // Rate state/meta keys expire by TTL, but their global index
        // entries need an explicit sweep even when no rate operation
        // happens to touch the index again.
        let mut sweep = redis::cmd("ZREMRANGEBYSCORE");
        sweep.arg(rate_index_key()).arg("-inf").arg(now_ms());
        let _ = self.inner.client.command::<i64>(&sweep).await;
        self.prune_sliding_rate_windows().await;
        let now = Instant::now();
        self.inner.trust_misses.retain(|_, until| *until > now);
        self.inner.control_sent.retain(|_, until| *until > now);
        let mut total = 0;
        for kind in ["ban:ip", "ban:ja4", "ban:ja4t", "ban:key", "trust:ip"] {
            total += self.hydrate_kind(kind).await;
        }
        if total > 0 {
            self.inner
                .stats
                .hydration_events
                .fetch_add(total as u64, Ordering::Relaxed);
            debug!("shared state hydration applied {total} records");
        }
    }

    async fn reconcile_task(
        weak: Weak<SharedStateInner>,
        shutdown: Arc<AtomicBool>,
        notify: Arc<Notify>,
    ) {
        while !shutdown.load(Ordering::Relaxed) {
            let Some(inner) = weak.upgrade() else { break };
            let state = Self { inner };
            state.hydrate_once().await;
            let interval = state.inner.reconcile_interval;
            drop(state);
            tokio::select! {
                _ = tokio::time::sleep(interval) => {}
                _ = notify.notified() => {}
            }
        }
    }

    async fn handle_pubsub_push(&self, push: redis::PushInfo) {
        if push.kind != PushKind::Message || push.data.len() < 2 {
            return;
        }
        let Some(payload) = value_string(&push.data[1]) else {
            return;
        };
        let Ok(j) = serde_json::from_str::<serde_json::Value>(&payload) else {
            return;
        };
        self.inner
            .stats
            .pubsub_events
            .fetch_add(1, Ordering::Relaxed);
        match j.get("op").and_then(|v| v.as_str()) {
            Some("upsert") => {
                let kind = j.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                let hash = j.get("hash").and_then(|v| v.as_str()).unwrap_or("");
                if let Some(event) = self.event_from_record(kind, hash).await {
                    self.apply(event);
                }
            }
            Some("clear") => match j.get("table").and_then(|v| v.as_str()) {
                Some("bans") => self.apply(StateEvent::ClearBans),
                Some("ratelimits") => self.apply(StateEvent::ClearRateLimits),
                Some("trusted") => self.apply(StateEvent::ClearTrusted),
                _ => {}
            },
            _ => {}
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
                if push.kind == PushKind::Disconnection {
                    disconnected = true;
                    break;
                }
                let Some(inner) = weak.upgrade() else {
                    disconnected = true;
                    break;
                };
                Self { inner }.handle_pubsub_push(push).await;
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

    /// Direct trust lookup by source IP. This is only a cold-cache miss
    /// path; ordinary requests hit the local replicated table.
    pub async fn lookup_trust_ip(&self, ip: IpAddr) -> Option<Duration> {
        if self
            .inner
            .trust_misses
            .get(&ip)
            .is_some_and(|until| *until > Instant::now())
        {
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
        self.inner.client.strict_ops.fetch_add(1, Ordering::Relaxed);
        let out = match algorithm {
            crate::config::RateAlgorithm::Sliding => {
                self.sliding_rate("check", ns, rule, key, window_secs, limit)
                    .await
            }
            crate::config::RateAlgorithm::Gcra => {
                self.gcra_rate("check", ns, rule, key, window_secs, events, limit)
                    .await
            }
        }?;
        shared_decision(out)
    }

    async fn prune_sliding_rate_windows(&self) {
        let idx = rate_index_key();
        let members: Vec<String> = self
            .inner
            .client
            .command::<Vec<String>>(redis::cmd("ZRANGE").arg(&idx).arg(0).arg(-1))
            .await
            .unwrap_or_default();
        if members.is_empty() {
            return;
        }
        let now = now_ms();
        for hash in members {
            let meta_key = rate_meta_key(&hash);
            let Some(meta) = self.inner.client.get(&meta_key).await else {
                continue;
            };
            let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&meta) else {
                continue;
            };
            if parsed.get("algorithm").and_then(|v| v.as_str()) != Some("sliding") {
                continue;
            }
            let window_ms = parsed
                .get("window_ms")
                .and_then(|v| v.as_u64())
                .unwrap_or(60_000);
            let state_key = format!("{PREFIX}:rl:{hash}");
            let cutoff = now.saturating_sub(window_ms);
            let mut prune = redis::cmd("ZREMRANGEBYSCORE");
            prune.arg(&state_key).arg("-inf").arg(format!("({cutoff}"));
            let _ = self.inner.client.command::<i64>(&prune).await;
        }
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
        self.inner.client.strict_ops.fetch_add(1, Ordering::Relaxed);
        let out = match algorithm {
            crate::config::RateAlgorithm::Sliding => {
                self.sliding_rate("hit", ns, rule, key, window_secs, limit)
                    .await
            }
            crate::config::RateAlgorithm::Gcra => {
                self.gcra_rate("hit", ns, rule, key, window_secs, events, limit)
                    .await
            }
        }?;
        out.map(|_| ())
    }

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
        self.inner.client.strict_ops.fetch_add(1, Ordering::Relaxed);
        let out = match algorithm {
            crate::config::RateAlgorithm::Sliding => {
                self.sliding_rate("peek", ns, rule, key, window_secs, limit)
                    .await
            }
            crate::config::RateAlgorithm::Gcra => {
                self.gcra_rate("peek", ns, rule, key, window_secs, events, limit)
                    .await
            }
        }?;
        out.map(|(tripped, retry, _)| (tripped != 0).then_some(retry.max(1)))
    }

    async fn sliding_rate(
        &self,
        mode: &str,
        ns: Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        limit: u64,
    ) -> Option<Option<(i64, u64, u64)>> {
        static SCRIPT: OnceLock<redis::Script> = OnceLock::new();
        let script = SCRIPT.get_or_init(|| redis::Script::new(SLIDING_RATE_LUA));
        let (state_key, hash) =
            rate_state_key(ns, rule, key, crate::config::RateAlgorithm::Sliding);
        let meta = rate_meta_key(&hash);
        let idx = rate_index_key();
        let member = format!("{}:{}:{}", now_ms(), cxid_suffix(), hash_prefix(&hash));
        let metadata = json!({
            "ns": ns_str(ns), "rule": rule, "key_hash": hash, "algorithm": "sliding",
            "window_ms": window_secs.max(1) * 1000,
        })
        .to_string();
        let args = vec![
            mode.to_string(),
            (window_secs.max(1) * 1000).to_string(),
            limit.to_string(),
            member,
            metadata,
            hash,
        ];
        self.inner
            .client
            .invoke_script::<Vec<i64>>(script, &[state_key, meta, idx], &args)
            .await
            .map(|v| parse_rate_result(&v))
    }

    #[allow(clippy::too_many_arguments)]
    async fn gcra_rate(
        &self,
        mode: &str,
        ns: Ns,
        rule: &str,
        key: &str,
        window_secs: u64,
        events: u64,
        limit: u64,
    ) -> Option<Option<(i64, u64, u64)>> {
        static SCRIPT: OnceLock<redis::Script> = OnceLock::new();
        let script = SCRIPT.get_or_init(|| redis::Script::new(GCRA_RATE_LUA));
        let (state_key, hash) = rate_state_key(ns, rule, key, crate::config::RateAlgorithm::Gcra);
        let meta = rate_meta_key(&hash);
        let idx = rate_index_key();
        let metadata = json!({
            "ns": ns_str(ns), "rule": rule, "key_hash": hash, "algorithm": "gcra",
        })
        .to_string();
        let args = vec![
            mode.to_string(),
            (window_secs.max(1) * 1000).to_string(),
            events.to_string(),
            limit.to_string(),
            metadata,
            hash,
        ];
        self.inner
            .client
            .invoke_script::<Vec<i64>>(script, &[state_key, meta, idx], &args)
            .await
            .map(|v| parse_rate_result(&v))
    }
}

fn hash_prefix(hash: &str) -> &str {
    hash.get(..8).unwrap_or(hash)
}

fn cxid_suffix() -> String {
    use std::sync::atomic::AtomicU64;
    static CTR: AtomicU64 = AtomicU64::new(0);
    static INSTANCE: OnceLock<u64> = OnceLock::new();
    let instance = INSTANCE.get_or_init(rand::random::<u64>);
    let n = CTR.fetch_add(1, Ordering::Relaxed);
    format!("{instance:x}:{n:x}")
}

fn parse_rate_result(v: &[i64]) -> Option<(i64, u64, u64)> {
    if v.len() < 3 {
        return None;
    }
    Some((v[0], v[1].max(0) as u64, v[2].max(0) as u64))
}

fn shared_decision(out: Option<(i64, u64, u64)>) -> Option<RateDecision> {
    let (tripped, retry, _) = out?;
    if tripped != 0 {
        Some(RateDecision::Trip {
            retry_after_secs: retry.max(1),
        })
    } else {
        Some(RateDecision::Pass)
    }
}

const SLIDING_RATE_LUA: &str = r#"
local state = KEYS[1]
local meta = KEYS[2]
local idx = KEYS[3]
local mode = ARGV[1]
local window = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local metadata = ARGV[5]
local hash = ARGV[6]
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local cutoff = now - window
-- Prune out-of-window hits on every check so enforcement never depends on
-- the background index reconcile (which can drop live counters from the index).
redis.call('ZREMRANGEBYSCORE', state, '-inf', '(' .. tostring(cutoff))
local new_key = 0
if mode ~= 'peek' then
    if redis.call('EXISTS', state) == 0 then
        new_key = 1
    end
    local before = redis.call('ZCARD', state)
    if before > limit then
        local old = redis.call('ZRANGE', state, 0, 0)
        if old[1] then redis.call('ZREM', state, old[1]) end
    end
    redis.call('ZADD', state, now, member)
end
local count = redis.call('ZCARD', state)
if mode ~= 'peek' then
    redis.call('PEXPIRE', state, window + 1000)
    -- Metadata/index only on key create; reconcile refreshes index TTL.
    if new_key == 1 then
        redis.call('SET', meta, metadata, 'PX', window + 10000)
        redis.call('ZADD', idx, now + window + 10000, hash)
    end
end
if count > limit then
    local old = redis.call('ZRANGE', state, 0, 0)
    local retry = 1
    if old[1] then
        local score = tonumber(redis.call('ZSCORE', state, old[1]) or now)
        retry = math.max(1, math.ceil((window - (now - score)) / 1000))
    end
    return {1, retry, count}
end
return {0, 0, count}
"#;

const GCRA_RATE_LUA: &str = r#"
local state = KEYS[1]
local meta = KEYS[2]
local idx = KEYS[3]
local mode = ARGV[1]
local window = tonumber(ARGV[2])
local events = tonumber(ARGV[3])
local capacity = tonumber(ARGV[4])
local metadata = ARGV[5]
local hash = ARGV[6]
local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)
local interval = window / math.max(events, 1)
local burst_ms = math.max(0, capacity - 1) * interval
local ttl = math.max(1000, math.ceil(window + burst_ms + 1000))
local new_key = 0
if mode ~= 'peek' and redis.call('EXISTS', state) == 0 then
    new_key = 1
end
if events <= 0 or capacity <= 0 then
    if mode ~= 'peek' then
        redis.call('SET', state, now + window, 'PX', ttl)
        if new_key == 1 then
            redis.call('SET', meta, metadata, 'PX', ttl + 9000)
            redis.call('ZADD', idx, now + ttl + 9000, hash)
        end
    end
    return {1, math.max(1, math.ceil(window / 1000)), 0}
end
local raw_tat = redis.call('GET', state)
local tat = tonumber(raw_tat or now)
if tat < now then tat = now end
if mode == 'hit' then
    -- Hit-fed counters evaluate on a later peek. Store the virtual
    -- timestamp of the latest event rather than the next theoretical
    -- arrival. The prior event has fully recovered only when
    -- raw + interval is in the past.
    if raw_tat and tonumber(raw_tat) + interval >= now then
        tat = tonumber(raw_tat) + interval
    else
        tat = now
    end
    local max_tat = now + burst_ms + interval
    if tat > max_tat then tat = max_tat end
    redis.call('SET', state, tat, 'PX', ttl)
    if new_key == 1 then
        redis.call('SET', meta, metadata, 'PX', ttl + 9000)
        redis.call('ZADD', idx, now + ttl + 9000, hash)
    end
    return {0, 0, 0}
end
local boundary = now + burst_ms
local tripped = tat > boundary and 1 or 0
local retry = 0
if tripped == 1 then
    retry = math.max(1, math.ceil((tat - boundary) / 1000))
elseif mode == 'check' then
    tat = tat + interval
    redis.call('SET', state, tat, 'PX', ttl)
end
if mode == 'check' and new_key == 1 then
    redis.call('SET', meta, metadata, 'PX', ttl + 9000)
    redis.call('ZADD', idx, now + ttl + 9000, hash)
end
return {tripped, retry, 0}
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

    #[tokio::test]
    async fn valkey_direct_smoke_when_configured() {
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
