//! stdio process manager — tokio subprocess MCP servers.
//!
//! Security properties:
//! - executable basename allowlist with no Docker in the default set;
//! - no unsafe wildcard unless explicitly enabled;
//! - direct interpreter execution flags (`python -c`, `node -e`, npx `--call`)
//!   are rejected;
//! - children start with `env_clear()` and receive only a minimal runtime
//!   environment plus explicit per-server `env_vars` — gateway secrets and
//!   parent variables such as `LD_PRELOAD`/`NODE_OPTIONS` are never inherited;
//! - stderr is drained continuously and stdout lines are bounded;
//! - stdin writes are serialized with a small mutex, while response waiting is
//!   concurrent through a pending-request map.

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicI64, Ordering};
use std::sync::Arc;

use parking_lot::Mutex as SyncMutex;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::process::{Child, ChildStdin, Command};
use tokio::sync::Mutex;

use corex_core::config::ServerConfig;

use crate::upstream::{error_body, Catalog, PROTOCOL_VERSION};

const STDIO_TIMEOUT: u64 = 30;
const MAX_STDIO_LINE_BYTES: usize = 1024 * 1024;
const MAX_STDERR_LINE_BYTES: usize = 16 * 1024;

/// Check if a stdio server command is permitted (basename allowlist).
pub fn is_command_allowed(command: &str) -> bool {
    if !command_location_allowed(command) {
        return false;
    }
    let env = std::env::var("MCP_STDIO_ALLOWED_COMMANDS")
        .unwrap_or_else(|_| "npx,uvx,node,python,python3,uv".into());
    if env.trim() == "*" {
        // Wildcard mode is unsafe and must be explicitly acknowledged with a
        // second variable. Merely copying a legacy '*' config is not enough.
        return std::env::var("MCP_STDIO_ALLOW_UNSAFE_WILDCARD")
            .map(|v| matches!(v.to_ascii_lowercase().as_str(), "true" | "1" | "yes"))
            .unwrap_or(false);
    }
    let allowed: std::collections::HashSet<&str> = env
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    let basename = command_basename(command);
    allowed.contains(basename)
}

/// Resolve a command through the trusted executable directories instead of
/// the gateway's ambient PATH. This prevents a writable PATH entry from
/// supplying `python`/`node` while still allowing deployments to configure
/// additional trusted runtime locations.
fn resolve_trusted_command(command: &str) -> Option<std::path::PathBuf> {
    if command.contains('/') || command.contains('\\') {
        return std::fs::canonicalize(command).ok();
    }
    let trusted = std::env::var("MCP_STDIO_TRUSTED_COMMAND_DIRS")
        .unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    for dir in trusted.split(':').map(str::trim).filter(|d| !d.is_empty()) {
        let candidate = std::path::Path::new(dir).join(command);
        let Ok(canonical) = std::fs::canonicalize(&candidate) else {
            continue;
        };
        if !canonical.is_file() {
            continue;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if canonical
                .metadata()
                .map(|m| m.permissions().mode() & 0o111 == 0)
                .unwrap_or(true)
            {
                continue;
            }
        }
        return Some(canonical);
    }
    None
}

/// Restrict explicit command paths to trusted system executable directories.
/// Basename matching alone would otherwise accept a writable path such as
/// `/tmp/python`. Bare command names are resolved by the parent process PATH;
/// deployments with runtimes elsewhere can extend the trusted directory list
/// with MCP_STDIO_TRUSTED_COMMAND_DIRS.
fn command_location_allowed(command: &str) -> bool {
    if !command.contains('/') && !command.contains('\\') {
        return true;
    }
    let path = std::path::Path::new(command);
    if !path.is_absolute() {
        return false;
    }
    let Ok(canonical_command) = std::fs::canonicalize(path) else {
        return false;
    };
    let trusted = std::env::var("MCP_STDIO_TRUSTED_COMMAND_DIRS")
        .unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into());
    trusted.split(':').any(|dir| {
        let dir = dir.trim();
        !dir.is_empty()
            && std::fs::canonicalize(dir)
                .map(|canonical_dir| canonical_command.starts_with(canonical_dir))
                .unwrap_or(false)
    })
}

fn command_basename(command: &str) -> &str {
    std::path::Path::new(command)
        .file_name()
        .and_then(|f| f.to_str())
        .unwrap_or(command)
}

/// Reject arguments that turn an allowed package-runner/interpreter into
/// direct arbitrary code execution. Normal module/package execution remains
/// allowed (`python -m`, `node server.js`, `npx package`).
fn args_allowed(command: &str, args: &[String]) -> bool {
    let basename = command_basename(command);
    let direct_flags: &[&str] = match basename {
        "python" | "python3" => &["-c"],
        "node" => &["-e", "--eval", "-p", "--print"],
        "npx" => &["--call"],
        _ => &[],
    };
    !args.iter().any(|arg| {
        direct_flags.iter().any(|flag| {
            arg == flag || (flag.starts_with("--") && arg.starts_with(&format!("{flag}=")))
        })
    })
}

/// Removes a pending response waiter on every future exit path, including
/// caller cancellation. Without this guard a disconnected client could leak
/// one pending-map entry per abandoned stdio request.
struct PendingGuard {
    pending: Arc<SyncMutex<HashMap<i64, tokio::sync::oneshot::Sender<Value>>>>,
    id: i64,
}

impl Drop for PendingGuard {
    fn drop(&mut self) {
        self.pending.lock().remove(&self.id);
    }
}

struct StdioProcess {
    server_id: i64,
    command: String,
    args: Vec<String>,
    env_vars: Value,
    child: Mutex<Child>,
    stdin: Mutex<ChildStdin>,
    next_id: AtomicI64,
    pending: Arc<SyncMutex<HashMap<i64, tokio::sync::oneshot::Sender<Value>>>>,
    initialized: Arc<AtomicBool>,
    init_lock: Mutex<()>,
}

impl StdioProcess {
    async fn start(server: &ServerConfig) -> Option<Arc<Self>> {
        let command = server.command.as_deref()?;
        if !is_command_allowed(command) {
            tracing::error!(
                "stdio server {}: command {command:?} not in MCP_STDIO_ALLOWED_COMMANDS",
                server.id
            );
            return None;
        }
        if !args_allowed(command, &server.args) {
            tracing::error!(
                "stdio server {}: rejected direct interpreter execution arguments for {command:?}",
                server.id
            );
            return None;
        }

        let Some(executable) = resolve_trusted_command(command) else {
            tracing::error!(
                "stdio server {}: command {command:?} not found in trusted runtime directories",
                server.id
            );
            return None;
        };
        let mut cmd = Command::new(executable);
        cmd.args(&server.args);
        // Never inherit the gateway environment. Provide only the minimal
        // runtime variables commonly needed to execute loaders/interpreters,
        // then merge administrator-configured per-server variables.
        cmd.env_clear();
        cmd.env(
            "PATH",
            std::env::var("MCP_STDIO_SAFE_PATH")
                .unwrap_or_else(|_| "/usr/local/bin:/usr/bin:/bin".into()),
        );
        cmd.env(
            "HOME",
            std::env::var("MCP_STDIO_HOME").unwrap_or_else(|_| "/tmp".into()),
        );
        cmd.env("LANG", "C.UTF-8");
        for (k, v) in server.env_vars.as_object().into_iter().flatten() {
            // Marketplace or administrator-provided server settings may carry
            // credentials, but loader/interpreter injection variables would
            // recreate the env-inheritance RCE surface. The minimal runtime
            // variables above are fixed as well.
            const BLOCKED_ENV_VARS: &[&str] = &[
                "PATH",
                "HOME",
                "LANG",
                "LD_PRELOAD",
                "LD_LIBRARY_PATH",
                "DYLD_INSERT_LIBRARIES",
                "DYLD_LIBRARY_PATH",
                "NODE_OPTIONS",
                "PYTHONINSPECT",
                "PYTHONSTARTUP",
                "BASH_ENV",
                "ENV",
            ];
            if BLOCKED_ENV_VARS.contains(&k.as_str()) {
                tracing::warn!(
                    "stdio server {}: ignoring unsafe environment override {k}",
                    server.id
                );
                continue;
            }
            if let Some(vs) = v.as_str() {
                cmd.env(k, vs);
            }
        }
        cmd.stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => {
                tracing::error!(
                    "Failed to start stdio process for server {}: {e}",
                    server.id
                );
                return None;
            }
        };
        let stdout = child.stdout.take()?;
        let stderr = child.stderr.take();
        let stdin = child.stdin.take()?;

        let pending = Arc::new(SyncMutex::new(HashMap::<
            i64,
            tokio::sync::oneshot::Sender<Value>,
        >::new()));
        let initialized = Arc::new(AtomicBool::new(false));
        let server_id = server.id;

        // stdout reader: bounded newline framing and strict response
        // correlation. Server-initiated requests/notifications are ignored
        // unless their id is present in the pending map.
        {
            let pending = pending.clone();
            let initialized = initialized.clone();
            tokio::spawn(async move {
                read_stdout_lines(stdout, server_id, pending.clone()).await;
                initialized.store(false, Ordering::SeqCst);
                // Wake pending callers promptly instead of leaving them to the
                // 30-second timeout after process exit.
                let senders: Vec<_> = pending.lock().drain().map(|(_, tx)| tx).collect();
                for tx in senders {
                    let _ = tx.send(error_body(-32000, "stdio process exited"));
                }
                tracing::warn!("stdio process for server {server_id} exited");
            });
        }

        // stderr reader: drain continuously so chatty children cannot block on
        // a full pipe. Lines are bounded and truncated before logging.
        if let Some(stderr) = stderr {
            tokio::spawn(async move {
                read_stderr_lines(stderr, server_id).await;
            });
        }

        tracing::info!("Started stdio process for server {server_id}: {command}");
        Some(Arc::new(Self {
            server_id,
            command: command.to_string(),
            args: server.args.clone(),
            env_vars: server.env_vars.clone(),
            child: Mutex::new(child),
            stdin: Mutex::new(stdin),
            next_id: AtomicI64::new(1),
            pending,
            initialized,
            init_lock: Mutex::new(()),
        }))
    }

    fn config_matches(&self, server: &ServerConfig) -> bool {
        self.command == server.command.as_deref().unwrap_or("")
            && self.args == server.args
            && self.env_vars == server.env_vars
    }

    async fn is_running(&self) -> bool {
        self.child
            .lock()
            .await
            .try_wait()
            .map(|r| r.is_none())
            .unwrap_or(false)
    }

    async fn send_request(&self, message: &Value) -> Value {
        self.send_request_inner(message).await
    }

    async fn send_request_inner(&self, message: &Value) -> Value {
        let original_id = message.get("id").cloned();
        let internal_id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut msg = message.clone();
        msg["id"] = Value::from(internal_id);
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.pending.lock().insert(internal_id, tx);
        let _pending_guard = PendingGuard {
            pending: self.pending.clone(),
            id: internal_id,
        };
        let serialized = match serde_json::to_string(&msg) {
            Ok(s) => s + "\n",
            Err(e) => {
                self.pending.lock().remove(&internal_id);
                return error_body(-32000, &format!("Failed to serialize: {e}"));
            }
        };
        {
            // Only the stdin write is serialized; the potentially 30-second
            // response wait happens outside this mutex so independent requests
            // can proceed concurrently.
            let mut stdin = self.stdin.lock().await;
            if stdin.write_all(serialized.as_bytes()).await.is_err() {
                self.pending.lock().remove(&internal_id);
                return error_body(-32000, "Failed to write to stdin");
            }
            let _ = stdin.flush().await;
        }
        match tokio::time::timeout(std::time::Duration::from_secs(STDIO_TIMEOUT), rx).await {
            Ok(Ok(mut resp)) => {
                if let Some(oid) = original_id {
                    resp["id"] = oid;
                }
                resp
            }
            _ => {
                self.pending.lock().remove(&internal_id);
                let id = original_id.unwrap_or(Value::Null);
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "error": {"code": -32000, "message": "stdio request timeout"}
                })
            }
        }
    }

    async fn send_notification(&self, message: &Value) -> u16 {
        let serialized = match serde_json::to_string(message) {
            Ok(s) => s + "\n",
            Err(_) => return 502,
        };
        let mut stdin = self.stdin.lock().await;
        if stdin.write_all(serialized.as_bytes()).await.is_err() {
            return 502;
        }
        let _ = stdin.flush().await;
        200
    }

    async fn initialize(&self) -> Option<String> {
        if self.initialized.load(Ordering::SeqCst) {
            return Some(format!("stdio:{}", self.server_id));
        }
        // Traffic and catalog refresh share the same child. Serialize only the
        // handshake so a server that permits one initialize per connection does
        // not receive duplicate handshakes from overlapping callers. Ordinary
        // post-initialization requests remain concurrent.
        let _init_guard = self.init_lock.lock().await;
        if self.initialized.load(Ordering::SeqCst) {
            return Some(format!("stdio:{}", self.server_id));
        }
        let resp = self
            .send_request_inner(&serde_json::json!({
                "jsonrpc": "2.0",
                "method": "initialize",
                "params": {
                    "protocolVersion": PROTOCOL_VERSION,
                    "capabilities": {},
                    "clientInfo": {"name": "mcp-gateway", "version": corex_core::mcp_types::GATEWAY_VERSION},
                }
            }))
            .await;
        if resp.get("error").is_some() {
            tracing::error!(
                "stdio initialize failed for server {}: {}",
                self.server_id,
                resp["error"]
            );
            return None;
        }
        let _ = self
            .send_notification(&serde_json::json!({
                "jsonrpc": "2.0",
                "method": "notifications/initialized",
            }))
            .await;
        self.initialized.store(true, Ordering::SeqCst);
        Some(format!("stdio:{}", self.server_id))
    }

    async fn fetch_catalog(&self) -> Option<Catalog> {
        let mut tools = Vec::new();
        let mut resources = Vec::new();
        let mut prompts = Vec::new();
        for (method, key, dest) in [
            ("tools/list", "tools", &mut tools),
            ("resources/list", "resources", &mut resources),
            ("prompts/list", "prompts", &mut prompts),
        ] {
            let resp = self
                .send_request(&serde_json::json!({
                    "jsonrpc": "2.0",
                    "method": method,
                    "params": {},
                }))
                .await;
            if let Some(arr) = resp
                .get("result")
                .and_then(|r| r.get(key))
                .and_then(|v| v.as_array())
            {
                dest.extend(arr.iter().cloned());
            }
        }
        Some(Catalog {
            tools,
            resources,
            prompts,
            fetched_at: now_secs(),
        })
    }

    async fn stop(&self) {
        let mut child = self.child.lock().await;
        // tokio's portable child API does not expose SIGTERM separately;
        // start_kill + wait is the graceful shutdown primitive available here.
        let _ = child.start_kill();
        let _ = tokio::time::timeout(std::time::Duration::from_secs(5), child.wait()).await;
        self.pending.lock().clear();
        self.initialized.store(false, Ordering::SeqCst);
    }
}

async fn read_stdout_lines(
    mut stdout: tokio::process::ChildStdout,
    server_id: i64,
    pending: Arc<SyncMutex<HashMap<i64, tokio::sync::oneshot::Sender<Value>>>>,
) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 8192];
    let mut discarding = false;
    loop {
        let n = match stdout.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            if discarding {
                discarding = false;
                continue;
            }
            if line.len() > MAX_STDIO_LINE_BYTES {
                tracing::warn!("stdio server {server_id}: oversized stdout line discarded");
                continue;
            }
            let trimmed = trim_ascii(&line);
            if trimmed.is_empty() {
                continue;
            }
            let msg = match serde_json::from_slice::<Value>(trimmed) {
                Ok(m) => m,
                Err(_) => continue,
            };
            if let Some(id) = msg.get("id").and_then(|v| v.as_i64()) {
                if let Some(tx) = pending.lock().remove(&id) {
                    let _ = tx.send(msg);
                }
            }
        }
        if buf.len() > MAX_STDIO_LINE_BYTES {
            tracing::warn!(
                "stdio server {server_id}: stdout line exceeded {MAX_STDIO_LINE_BYTES} bytes"
            );
            buf.clear();
            discarding = true;
        }
    }
}

async fn read_stderr_lines(mut stderr: tokio::process::ChildStderr, server_id: i64) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = match stderr.read(&mut chunk).await {
            Ok(0) | Err(_) => break,
            Ok(n) => n,
        };
        buf.extend_from_slice(&chunk[..n]);
        while let Some(pos) = buf.iter().position(|b| *b == b'\n') {
            let line: Vec<u8> = buf.drain(..=pos).collect();
            let text = stderr_line_text(&line);
            if !text.is_empty() {
                tracing::warn!("stdio server {server_id} stderr: {text}");
            }
        }
        if buf.len() > MAX_STDERR_LINE_BYTES {
            buf.clear();
        }
    }
}

fn stderr_line_text(line: &[u8]) -> String {
    let mut text = String::from_utf8_lossy(trim_ascii(line)).into_owned();
    if text.len() > 512 {
        let mut end = 512;
        while !text.is_char_boundary(end) {
            end -= 1;
        }
        text.truncate(end);
        text.push('…');
    }
    text
}

fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while matches!(bytes.first(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        bytes = &bytes[1..];
    }
    while matches!(bytes.last(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

/// Singleton managing all stdio MCP server processes.
#[derive(Default, Clone)]
pub struct ProcessManager {
    processes: Arc<SyncMutex<HashMap<i64, Arc<StdioProcess>>>>,
}

impl ProcessManager {
    pub fn new() -> Self {
        Self::default()
    }

    async fn get_process(&self, server: &ServerConfig) -> Option<Arc<StdioProcess>> {
        if server.transport_type != "stdio" {
            return None;
        }
        let sid = server.id;
        let existing = self.processes.lock().get(&sid).cloned();
        if let Some(p) = existing {
            if p.is_running().await && p.config_matches(server) {
                return Some(p);
            }
            self.processes.lock().remove(&sid);
            // A hot-reloaded command/argument/environment change must not keep
            // using the old child. Stop it before creating the replacement.
            p.stop().await;
        }
        // Create new. Concurrent creation is uncommon and harmless; the last
        // inserted process wins and unreferenced children die on drop.
        let proc = StdioProcess::start(server).await?;
        self.processes.lock().insert(sid, proc.clone());
        Some(proc)
    }

    /// Send a JSON-RPC request to a stdio server. Restarted processes are
    /// initialized before traffic rather than relying on a stale session marker.
    pub async fn send_request(&self, server: &ServerConfig, message: &Value) -> (u16, Value) {
        let proc = match self.get_process(server).await {
            Some(p) => p,
            None => return (502, error_body(-32000, "No stdio process available")),
        };
        if proc.initialize().await.is_none() {
            return (502, error_body(-32000, "stdio initialization failed"));
        }
        let resp = proc.send_request(message).await;
        (200, resp)
    }

    /// Send a notification to a stdio server. Returns status code.
    pub async fn send_notification(&self, server: &ServerConfig, message: &Value) -> u16 {
        let proc = match self.get_process(server).await {
            Some(p) => p,
            None => return 502,
        };
        if proc.initialize().await.is_none() {
            return 502;
        }
        proc.send_notification(message).await
    }

    /// Initialize a stdio upstream session.
    pub async fn initialize_upstream(&self, server: &ServerConfig) -> Option<String> {
        let proc = self.get_process(server).await?;
        proc.initialize().await
    }

    /// Fetch catalog from a stdio server.
    pub async fn fetch_catalog(&self, server: &ServerConfig) -> Option<Catalog> {
        let proc = self.get_process(server).await?;
        proc.initialize().await?;
        proc.fetch_catalog().await
    }

    /// Check if a server's process is alive.
    pub async fn is_healthy(&self, server_id: i64) -> bool {
        let existing = self.processes.lock().get(&server_id).cloned();
        match existing {
            Some(p) => p.is_running().await,
            None => false,
        }
    }

    /// Stop processes for servers that were removed, disabled, or whose
    /// stdio configuration changed in a hot-reloaded bundle. Servers not yet
    /// started remain lazy and are not spawned here.
    pub async fn reconcile(&self, servers: &[ServerConfig]) {
        let desired: HashMap<i64, &ServerConfig> = servers
            .iter()
            .filter(|s| s.enabled && s.transport_type == "stdio")
            .map(|s| (s.id, s))
            .collect();
        let stale: Vec<Arc<StdioProcess>> = {
            let mut processes = self.processes.lock();
            let stale_ids: Vec<i64> = processes
                .iter()
                .filter_map(|(sid, proc)| match desired.get(sid) {
                    Some(server) if proc.config_matches(server) => None,
                    _ => Some(*sid),
                })
                .collect();
            stale_ids
                .into_iter()
                .filter_map(|sid| processes.remove(&sid))
                .collect()
        };
        for proc in stale {
            tracing::info!(
                "Stopping stale stdio process for server {} after config reload",
                proc.server_id
            );
            proc.stop().await;
        }
    }

    /// Stop all processes on shutdown.
    pub async fn shutdown_all(&self) {
        let procs: Vec<Arc<StdioProcess>> = {
            let mut map = self.processes.lock();
            map.drain().map(|(_, v)| v).collect()
        };
        for p in procs {
            p.stop().await;
        }
        tracing::info!("All stdio processes stopped");
    }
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

    static ENV_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    #[tokio::test]
    async fn command_allowlist_basenames() {
        let _guard = ENV_LOCK.lock().await;
        std::env::remove_var("MCP_STDIO_ALLOWED_COMMANDS");
        assert!(is_command_allowed("npx"));
        assert!(is_command_allowed("/usr/bin/python3"));
        assert!(is_command_allowed("python3"));
        assert!(!is_command_allowed("rm"));
        assert!(
            !is_command_allowed("docker"),
            "docker is not in the default allowlist"
        );
    }

    #[tokio::test]
    async fn wildcard_requires_explicit_acknowledgement() {
        let _guard = ENV_LOCK.lock().await;
        std::env::set_var("MCP_STDIO_ALLOWED_COMMANDS", "*");
        std::env::remove_var("MCP_STDIO_ALLOW_UNSAFE_WILDCARD");
        assert!(!is_command_allowed("anything"));
        std::env::set_var("MCP_STDIO_ALLOW_UNSAFE_WILDCARD", "true");
        assert!(is_command_allowed("anything"));
        std::env::remove_var("MCP_STDIO_ALLOWED_COMMANDS");
        std::env::remove_var("MCP_STDIO_ALLOW_UNSAFE_WILDCARD");
    }

    #[test]
    fn direct_interpreter_execution_rejected() {
        assert!(!args_allowed("python", &["-c".into(), "print(1)".into()]));
        assert!(!args_allowed(
            "node",
            &["-e".into(), "console.log(1)".into()]
        ));
        assert!(!args_allowed("npx", &["--call".into(), "evil".into()]));
        assert!(!args_allowed("npx", &["--call=evil".into()]));
        assert!(!args_allowed("node", &["--eval=console.log(1)".into()]));
        assert!(args_allowed("python", &["-m".into(), "server".into()]));
        assert!(args_allowed("node", &["server.js".into()]));
    }
    fn python3_path() -> Option<&'static str> {
        [
            "/usr/bin/python3",
            "/usr/local/bin/python3",
            "/opt/homebrew/bin/python3",
        ]
        .into_iter()
        .find(|path| std::path::Path::new(path).exists())
    }

    fn write_stdio_fixture(mode: &str) -> Option<(std::path::PathBuf, ServerConfig)> {
        let python = python3_path()?;
        let dir =
            std::env::temp_dir().join(format!("mcp-stdio-test-{}-{mode}", std::process::id()));
        std::fs::create_dir_all(&dir).ok()?;
        let script = dir.join("fixture.py");
        std::fs::write(&script, r#"
import json, os, sys, threading, time

mode = os.environ.get("FIXTURE_MODE", "normal")
write_lock = threading.Lock()

def write_json(obj):
    with write_lock:
        sys.stdout.write(json.dumps(obj) + "\n")
        sys.stdout.flush()

def handle(msg):
    method = msg.get("method")
    if method == "initialize":
        if mode == "single_init":
            time.sleep(0.2)
            with write_lock:
                count = getattr(handle, "init_count", 0) + 1
                handle.init_count = count
            if count > 1:
                write_json({"jsonrpc":"2.0","id":msg["id"],"error":{"code":-32600,"message":"duplicate initialize"}})
                return
        out = {"jsonrpc":"2.0","id":msg["id"],"result":{"protocolVersion":"2025-11-25","capabilities":{},"serverInfo":{"name":"fixture","version":"1"}}}
    elif method == "slow":
        time.sleep(0.25)
        out = {"jsonrpc":"2.0","id":msg["id"],"result":{"done":True}}
    elif method == "env":
        out = {"jsonrpc":"2.0","id":msg["id"],"result":{
            "has_secrets": "MCP_SECRETS_KEY" in os.environ,
            "has_valkey": "VALKEY_PASSWORD" in os.environ,
            "has_ldpreload": "LD_PRELOAD" in os.environ,
            "has_nodeopts": "NODE_OPTIONS" in os.environ,
            "fixture": os.environ.get("FIXTURE_MODE"),
        }}
    elif method == "oversized":
        with write_lock:
            sys.stdout.write("x" * (1024 * 1024 + 10) + "\n")
            sys.stdout.flush()
        return
    elif method == "noisy_stderr":
        # Far larger than a typical OS pipe buffer. If the parent stops
        # draining stderr, this write blocks before the JSON response.
        sys.stderr.write("noise\n" * 40000)
        sys.stderr.flush()
        out = {"jsonrpc":"2.0","id":msg["id"],"result":{"done":True}}
    else:
        out = {"jsonrpc":"2.0","id":msg["id"],"result":{}}
    write_json(out)

for line in sys.stdin:
    try:
        msg = json.loads(line)
    except Exception:
        continue
    if "id" not in msg:
        continue
    threading.Thread(target=handle, args=(msg,), daemon=True).start()
"#).ok()?;
        let server = ServerConfig {
            id: 9001,
            team_id: 1,
            name: "fixture".into(),
            namespace: "fixture".into(),
            transport_type: "stdio".into(),
            command: Some(python.into()),
            args: vec![script.to_string_lossy().into_owned()],
            env_vars: serde_json::json!({"FIXTURE_MODE": mode}),
            ..Default::default()
        };
        Some((dir, server))
    }

    #[test]
    fn stdio_command_paths_must_be_in_trusted_directories() {
        assert!(!is_command_allowed("bin/python"));
        assert!(!is_command_allowed("/tmp/definitely-not-a-real-python"));
        // Bare names remain governed by the basename allowlist and PATH.
        assert!(is_command_allowed("python3"));
    }

    #[tokio::test]
    async fn stdio_env_isolated_and_requests_are_concurrent() {
        let _guard = ENV_LOCK.lock().await;
        std::env::set_var("MCP_SECRETS_KEY", "parent-secret");
        std::env::set_var("VALKEY_PASSWORD", "parent-valkey");
        std::env::set_var("LD_PRELOAD", "/tmp/parent.so");
        std::env::set_var("NODE_OPTIONS", "--require /tmp/parent.js");
        let Some((dir, server)) = write_stdio_fixture("isolated") else {
            eprintln!("python3 unavailable; skipping stdio integration test");
            return;
        };
        let manager = ProcessManager::new();

        let (_, env_resp) = manager
            .send_request(
                &server,
                &serde_json::json!({"jsonrpc":"2.0","id":10,"method":"env","params":{}}),
            )
            .await;
        let result = &env_resp["result"];
        assert_eq!(result["fixture"], "isolated");
        assert_eq!(result["has_secrets"], false);
        assert_eq!(result["has_valkey"], false);
        assert_eq!(result["has_ldpreload"], false);
        assert_eq!(result["has_nodeopts"], false);

        // Two 250ms requests complete well below the old fully serialized
        // ~500ms floor; stdin writes are serialized but response waits overlap.
        let start = std::time::Instant::now();
        let slow_a = serde_json::json!({"jsonrpc":"2.0","id":11,"method":"slow","params":{}});
        let slow_b = serde_json::json!({"jsonrpc":"2.0","id":12,"method":"slow","params":{}});
        let (a, b) = tokio::join!(
            manager.send_request(&server, &slow_a),
            manager.send_request(&server, &slow_b),
        );
        let elapsed = start.elapsed();
        assert_eq!(a.1["id"], 11);
        assert_eq!(b.1["id"], 12);
        assert!(
            elapsed < std::time::Duration::from_millis(480),
            "requests serialized: {elapsed:?}"
        );

        manager.shutdown_all().await;
        let _ = std::fs::remove_dir_all(dir);
        std::env::remove_var("MCP_SECRETS_KEY");
        std::env::remove_var("VALKEY_PASSWORD");
        std::env::remove_var("LD_PRELOAD");
        std::env::remove_var("NODE_OPTIONS");
    }

    #[tokio::test]
    async fn stdio_chatty_stderr_is_drained_without_blocking_response() {
        let Some((dir, server)) = write_stdio_fixture("stderr") else {
            eprintln!("python3 unavailable; skipping stdio integration test");
            return;
        };
        let manager = ProcessManager::new();
        let req = serde_json::json!({"jsonrpc":"2.0","id":30,"method":"noisy_stderr","params":{}});
        let (_, resp) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            manager.send_request(&server, &req),
        )
        .await
        .expect("chatty stderr must not deadlock the child");
        assert_eq!(resp["id"], 30);
        assert_eq!(resp["result"]["done"], true);
        manager.shutdown_all().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn stderr_truncation_respects_utf8_boundaries() {
        let mut line = vec![b'a'; 511];
        line.extend_from_slice("é".as_bytes());
        line.push(b'\n');
        let text = stderr_line_text(&line);
        assert!(text.ends_with('…'));
        assert!(text.is_char_boundary(text.len() - '…'.len_utf8()));
    }

    #[tokio::test]
    async fn overlapping_stdio_callers_send_one_initialize() {
        let Some((dir, server)) = write_stdio_fixture("single_init") else {
            eprintln!("python3 unavailable; skipping stdio integration test");
            return;
        };
        let manager = ProcessManager::new();
        let req_a = serde_json::json!({"jsonrpc":"2.0","id":41,"method":"one","params":{}});
        let req_b = serde_json::json!({"jsonrpc":"2.0","id":42,"method":"two","params":{}});
        let ((status_a, resp_a), (status_b, resp_b)) = tokio::join!(
            manager.send_request(&server, &req_a),
            manager.send_request(&server, &req_b),
        );
        assert_eq!((status_a, status_b), (200, 200));
        assert_eq!(resp_a["id"], 41);
        assert_eq!(resp_b["id"], 42);
        assert!(
            resp_a.get("error").is_none(),
            "duplicate initialize: {resp_a}"
        );
        assert!(
            resp_b.get("error").is_none(),
            "duplicate initialize: {resp_b}"
        );
        manager.shutdown_all().await;
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn stdio_oversized_stdout_does_not_corrupt_correlation() {
        let Some((dir, server)) = write_stdio_fixture("oversized") else {
            eprintln!("python3 unavailable; skipping stdio integration test");
            return;
        };
        let manager = ProcessManager::new();
        // Prime initialization, then send an oversized response followed by a
        // valid one. The oversized line is discarded and cannot be mistaken
        // for the valid request's response.
        let oversized_req =
            serde_json::json!({"jsonrpc":"2.0","id":20,"method":"oversized","params":{}});
        let valid_req = serde_json::json!({"jsonrpc":"2.0","id":21,"method":"other","params":{}});
        let oversized = manager.send_request(&server, &oversized_req);
        let valid = manager.send_request(&server, &valid_req);
        // The oversized request is expected to time out internally after 30s;
        // do not make the test wait for that. Cancelling the future drops its
        // oneshot receiver while the valid correlated response must still win.
        let (oversized_outcome, (_, valid_resp)) = tokio::join!(
            tokio::time::timeout(std::time::Duration::from_millis(300), oversized),
            valid
        );
        assert!(oversized_outcome.is_err());
        assert_eq!(valid_resp["id"], 21);
        assert!(valid_resp.get("result").is_some());
        manager.shutdown_all().await;
        let _ = std::fs::remove_dir_all(dir);
    }
}
