//! The gateway's connection to Valkey: directly, or to the primary that
//! Sentinel names. A lost connection is opened again on the next command, so
//! the gateway follows a failover without a restart.

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use redis::aio::{ConnectionLike, MultiplexedConnection};
use redis::sentinel::{SentinelClient, SentinelClientBuilder, SentinelServerType};
use redis::{
    AsyncConnectionConfig, Client, Cmd, ConnectionAddr, ErrorKind, IntoConnectionInfo, Pipeline,
    RedisConnectionInfo, RedisError, RedisFuture, RedisResult, ServerErrorKind, Value,
};

const COMMAND_TIMEOUT: Duration = Duration::from_secs(2);
/// How long one command waits for a connection. Opening it goes on after that.
const CONNECT_WAIT: Duration = Duration::from_secs(2);
/// Limit for asking every Sentinel and connecting to the primary.
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
/// After a failed attempt, commands fail at once for this long.
const RETRY_AFTER: Duration = Duration::from_millis(500);

#[derive(Clone, Debug, PartialEq)]
pub struct SentinelConfig {
    pub hosts: Vec<(String, u16)>,
    pub service: String,
    pub password: Option<String>,
}

#[derive(Clone, PartialEq)]
pub struct ValkeyConfig {
    pub host: String,
    pub port: u16,
    pub db: i64,
    pub username: Option<String>,
    pub password: Option<String>,
    pub sentinel: Option<SentinelConfig>,
}

impl ValkeyConfig {
    pub fn direct(host: &str, port: u16) -> Self {
        Self {
            host: host.into(),
            port,
            db: 0,
            username: None,
            password: None,
            sentinel: None,
        }
    }

    /// Reads the same settings as the API: `VALKEY_URL`, or else
    /// `VALKEY_HOST`, `VALKEY_PORT`, `VALKEY_DB` and `VALKEY_PASSWORD`. With
    /// `VALKEY_SENTINEL_ENABLED`, the address comes from Sentinel instead.
    pub fn from_env() -> Option<Self> {
        Self::from_vars(|name| std::env::var(name).ok())
    }

    fn from_vars(var: impl Fn(&str) -> Option<String>) -> Option<Self> {
        let text = |name: &str| {
            var(name)
                .map(|v| v.trim().to_string())
                .filter(|v| !v.is_empty())
        };
        let sentinel = sentinel_from_vars(&text);
        let mut config = Self {
            host: var("VALKEY_HOST").unwrap_or_else(|| "valkey".into()),
            port: text("VALKEY_PORT")
                .and_then(|p| p.parse().ok())
                .unwrap_or(6379),
            db: text("VALKEY_DB").and_then(|d| d.parse().ok()).unwrap_or(0),
            username: None,
            password: var("VALKEY_PASSWORD").filter(|p| !p.is_empty()),
            sentinel,
        };
        if let Some(url) = text("VALKEY_URL") {
            match url.as_str().into_connection_info() {
                Ok(info) => {
                    if let ConnectionAddr::Tcp(host, port) = info.addr() {
                        config.host = host.clone();
                        config.port = *port;
                        let settings = info.redis_settings();
                        config.db = settings.db();
                        config.username = settings.username().map(Into::into);
                        if let Some(password) = settings.password() {
                            config.password = Some(password.into());
                        }
                    } else {
                        tracing::error!(
                            "VALKEY_URL is not a valkey:// or redis:// address; using VALKEY_HOST"
                        );
                    }
                }
                // The error may quote the URL, which can hold a password.
                Err(_) => tracing::error!("VALKEY_URL is not valid; using VALKEY_HOST"),
            }
        }
        if config.host.trim().is_empty() && config.sentinel.is_none() {
            return None;
        }
        Some(config)
    }

    fn settings(&self) -> RedisConnectionInfo {
        let mut settings = RedisConnectionInfo::default().set_db(self.db);
        if let Some(username) = &self.username {
            settings = settings.set_username(username);
        }
        if let Some(password) = &self.password {
            settings = settings.set_password(password);
        }
        settings
    }
}

fn sentinel_from_vars(text: &impl Fn(&str) -> Option<String>) -> Option<SentinelConfig> {
    let enabled = text("VALKEY_SENTINEL_ENABLED")?.to_ascii_lowercase();
    if !matches!(enabled.as_str(), "1" | "true" | "yes" | "on") {
        return None;
    }
    let hosts: Vec<(String, u16)> = text("VALKEY_SENTINEL_HOSTS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|entry| !entry.is_empty())
        .map(|entry| match entry.rsplit_once(':') {
            Some((host, port)) => (host.to_string(), port.parse().unwrap_or(26379)),
            None => (entry.to_string(), 26379),
        })
        .collect();
    if hosts.is_empty() {
        tracing::error!(
            "VALKEY_SENTINEL_ENABLED is set without VALKEY_SENTINEL_HOSTS; connecting directly"
        );
        return None;
    }
    Some(SentinelConfig {
        hosts,
        service: text("VALKEY_SENTINEL_SERVICE").unwrap_or_else(|| "mymaster".into()),
        password: text("VALKEY_SENTINEL_PASSWORD"),
    })
}

enum Source {
    Direct(Client),
    Sentinel(Box<tokio::sync::Mutex<SentinelClient>>),
}

impl Source {
    fn new(config: &ValkeyConfig) -> RedisResult<Self> {
        let Some(sentinel) = &config.sentinel else {
            let addr = ConnectionAddr::Tcp(config.host.clone(), config.port);
            let info = addr
                .into_connection_info()?
                .set_redis_settings(config.settings());
            return Ok(Self::Direct(Client::open(info)?));
        };
        let nodes = sentinel
            .hosts
            .iter()
            .map(|(host, port)| ConnectionAddr::Tcp(host.clone(), *port));
        let mut builder =
            SentinelClientBuilder::new(nodes, &sentinel.service, SentinelServerType::Master)?
                .set_client_to_redis_db(config.db);
        if let Some(username) = &config.username {
            builder = builder.set_client_to_redis_username(username);
        }
        if let Some(password) = &config.password {
            builder = builder.set_client_to_redis_password(password);
        }
        if let Some(password) = &sentinel.password {
            builder = builder.set_client_to_sentinel_password(password);
        }
        let client = builder.build()?;
        Ok(Self::Sentinel(Box::new(tokio::sync::Mutex::new(client))))
    }

    async fn open(&self) -> RedisResult<MultiplexedConnection> {
        let config = AsyncConnectionConfig::new()
            .set_connection_timeout(Some(COMMAND_TIMEOUT))
            .set_response_timeout(Some(COMMAND_TIMEOUT));
        let client = match self {
            Self::Direct(client) => client.clone(),
            Self::Sentinel(sentinel) => sentinel.lock().await.async_get_client().await?,
        };
        client
            .get_multiplexed_async_connection_with_config(&config)
            .await
    }
}

struct Live {
    id: u64,
    conn: MultiplexedConnection,
}

struct Shared {
    source: RedisResult<Source>,
    db: i64,
    live: parking_lot::RwLock<Option<Live>>,
    next_id: AtomicU64,
    /// Held while a connection is opened, so that only one is.
    opening: tokio::sync::Mutex<()>,
    failed_at: parking_lot::Mutex<Option<Instant>>,
}

/// A handle on the shared connection. Cloning is cheap.
#[derive(Clone)]
pub struct ValkeyConnection {
    shared: Arc<Shared>,
}

fn unavailable(detail: &'static str) -> RedisError {
    RedisError::from((ErrorKind::Io, detail))
}

impl ValkeyConnection {
    pub fn new(config: ValkeyConfig) -> Self {
        let source = Source::new(&config);
        if let Err(e) = &source {
            tracing::error!("Valkey settings are not usable: {e}");
        }
        Self {
            shared: Arc::new(Shared {
                source,
                db: config.db,
                live: parking_lot::RwLock::new(None),
                next_id: AtomicU64::new(0),
                opening: tokio::sync::Mutex::new(()),
                failed_at: parking_lot::Mutex::new(None),
            }),
        }
    }

    fn current(&self) -> Option<(u64, MultiplexedConnection)> {
        let live = self.shared.live.read();
        live.as_ref().map(|l| (l.id, l.conn.clone()))
    }

    fn failed_recently(&self) -> bool {
        let failed_at = *self.shared.failed_at.lock();
        failed_at.is_some_and(|at| at.elapsed() < RETRY_AFTER)
    }

    async fn get(&self) -> RedisResult<(u64, MultiplexedConnection)> {
        if let Some(live) = self.current() {
            return Ok(live);
        }
        if self.failed_recently() {
            return Err(unavailable("Valkey is not reachable"));
        }
        // In its own task: a caller that gives up must not stop it.
        let this = self.clone();
        let opening = tokio::spawn(async move { this.open().await });
        match tokio::time::timeout(CONNECT_WAIT, opening).await {
            Ok(Ok(result)) => result,
            _ => Err(unavailable("Timed out connecting to Valkey")),
        }
    }

    async fn open(&self) -> RedisResult<(u64, MultiplexedConnection)> {
        let _opening = self.shared.opening.lock().await;
        // Another command may have been first.
        if let Some(live) = self.current() {
            return Ok(live);
        }
        if self.failed_recently() {
            return Err(unavailable("Valkey is not reachable"));
        }
        let source = self
            .shared
            .source
            .as_ref()
            .map_err(|_| unavailable("Valkey settings are not usable"))?;
        let opened = tokio::time::timeout(OPEN_TIMEOUT, source.open())
            .await
            .unwrap_or_else(|_| Err(unavailable("Timed out connecting to Valkey")));
        match opened {
            Ok(conn) => {
                *self.shared.failed_at.lock() = None;
                let id = self.shared.next_id.fetch_add(1, Ordering::Relaxed);
                *self.shared.live.write() = Some(Live {
                    id,
                    conn: conn.clone(),
                });
                tracing::info!("Connected to Valkey");
                Ok((id, conn))
            }
            Err(e) => {
                *self.shared.failed_at.lock() = Some(Instant::now());
                Err(e)
            }
        }
    }

    /// Whether the next command needs a new connection after `error`.
    fn is_lost(&self, error: &RedisError) -> bool {
        error.is_io_error()
            || error.is_timeout()
            || error.is_unrecoverable_error()
            || self.wrong_server(error.kind())
    }

    /// Answers of a server that is no longer the primary. A transaction
    /// reports the refused write only as an aborted EXEC.
    fn wrong_server(&self, kind: ErrorKind) -> bool {
        matches!(self.shared.source, Ok(Source::Sentinel(_)))
            && matches!(
                kind,
                ErrorKind::Server(
                    ServerErrorKind::ReadOnly
                        | ServerErrorKind::MasterDown
                        | ServerErrorKind::ExecAbort
                )
            )
    }

    /// Forget connection `id`, unless it was already replaced.
    fn drop_connection(&self, id: u64) {
        let mut live = self.shared.live.write();
        if live.as_ref().is_some_and(|l| l.id == id) {
            *live = None;
        }
    }
}

impl ConnectionLike for ValkeyConnection {
    fn req_packed_command<'a>(&'a mut self, cmd: &'a Cmd) -> RedisFuture<'a, Value> {
        Box::pin(async move {
            let (id, mut conn) = self.get().await?;
            let result = conn.req_packed_command(cmd).await;
            let lost = match &result {
                Err(e) => self.is_lost(e),
                Ok(Value::ServerError(e)) => self.is_lost(&e.clone().into()),
                Ok(_) => false,
            };
            if lost {
                self.drop_connection(id);
            }
            result
        })
    }

    fn req_packed_commands<'a>(
        &'a mut self,
        pipeline: &'a Pipeline,
        offset: usize,
        count: usize,
    ) -> RedisFuture<'a, Vec<Value>> {
        Box::pin(async move {
            let (id, mut conn) = self.get().await?;
            let result = conn.req_packed_commands(pipeline, offset, count).await;
            let lost = match &result {
                Err(e) => self.is_lost(e),
                Ok(values) => values.iter().any(|value| match value {
                    Value::ServerError(e) => self.is_lost(&e.clone().into()),
                    _ => false,
                }),
            };
            if lost {
                self.drop_connection(id);
            }
            result
        })
    }

    fn get_db(&self) -> i64 {
        self.shared.db
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    fn config(vars: &[(&str, &str)]) -> Option<ValkeyConfig> {
        let vars: HashMap<_, _> = vars.iter().copied().collect();
        ValkeyConfig::from_vars(|name| vars.get(name).map(|v| v.to_string()))
    }

    #[test]
    fn host_and_password_are_taken_as_they_are() {
        let c = config(&[("VALKEY_HOST", "db"), ("VALKEY_PASSWORD", "p@s/s%20:#")]).unwrap();
        assert_eq!((c.host.as_str(), c.port, c.db), ("db", 6379, 0));
        assert_eq!(c.password.as_deref(), Some("p@s/s%20:#"));
        assert!(Source::new(&c).is_ok());
        assert_eq!(config(&[]).unwrap().host, "valkey");
        assert!(config(&[("VALKEY_HOST", "")]).is_none());
    }

    #[test]
    fn a_url_wins_and_is_decoded() {
        let c = config(&[
            ("VALKEY_HOST", "valkey"),
            ("VALKEY_URL", "valkey://:p%40s%2Fs@other:6380/3"),
        ])
        .unwrap();
        assert_eq!((c.host.as_str(), c.port, c.db), ("other", 6380, 3));
        assert_eq!(c.password.as_deref(), Some("p@s/s"));

        for bad in ["", "http://x", "valkey://x:port"] {
            let c = config(&[("VALKEY_HOST", "db"), ("VALKEY_URL", bad)]).unwrap();
            assert_eq!(c.host, "db", "{bad}");
        }
    }

    #[test]
    fn sentinel_needs_the_switch_and_hosts() {
        let hosts = ("VALKEY_SENTINEL_HOSTS", "a:1, b");
        assert!(config(&[hosts]).unwrap().sentinel.is_none());
        assert!(config(&[("VALKEY_SENTINEL_ENABLED", "true")])
            .unwrap()
            .sentinel
            .is_none());
        let s = config(&[("VALKEY_SENTINEL_ENABLED", "true"), hosts])
            .unwrap()
            .sentinel
            .unwrap();
        assert_eq!(s.hosts, [("a".to_string(), 1), ("b".to_string(), 26379)]);
        assert_eq!(s.service, "mymaster");
    }

    /// Answers every command with `reply`, except the ones a client sends
    /// while it connects.
    fn serve(listener: TcpListener, reply: &'static str) -> tokio::task::JoinHandle<()> {
        tokio::spawn(async move {
            let mut clients = tokio::task::JoinSet::new();
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                clients.spawn(async move {
                    let mut buf = [0u8; 4096];
                    while let Ok(n @ 1..) = socket.read(&mut buf).await {
                        let text = String::from_utf8_lossy(&buf[..n]).to_uppercase();
                        let setup = text.matches("SETINFO").count();
                        let mut out = "+OK\r\n".repeat(setup);
                        if text.contains("GET") {
                            out.push_str(reply);
                        }
                        if socket.write_all(out.as_bytes()).await.is_err() {
                            return;
                        }
                    }
                });
            }
        })
    }

    async fn get(conn: &ValkeyConnection) -> RedisResult<String> {
        redis::cmd("GET")
            .arg("k")
            .query_async(&mut conn.clone())
            .await
    }

    #[tokio::test]
    async fn connects_once_the_server_is_there_and_again_after_a_restart() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let conn = ValkeyConnection::new(ValkeyConfig::direct("127.0.0.1", port));
        assert!(get(&conn).await.is_err());

        for reply in ["+one\r\n", "+two\r\n"] {
            let listener = TcpListener::bind(("127.0.0.1", port)).await.unwrap();
            let server = serve(listener, reply);
            tokio::time::sleep(RETRY_AFTER).await;
            assert_eq!(get(&conn).await.unwrap(), reply[1..].trim());
            server.abort();
            let _ = server.await;
            tokio::time::sleep(Duration::from_millis(50)).await;
            assert!(get(&conn).await.is_err());
        }
    }

    #[tokio::test]
    async fn commands_fail_at_once_after_a_failed_attempt() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        drop(listener);
        let conn = ValkeyConnection::new(ValkeyConfig::direct("127.0.0.1", port));
        assert!(get(&conn).await.is_err());
        let start = Instant::now();
        for _ in 0..100 {
            assert!(get(&conn).await.is_err());
        }
        assert!(start.elapsed() < Duration::from_millis(200));
    }
}
