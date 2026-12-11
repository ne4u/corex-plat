//! Minimal async RESP (Valkey/Redis) client — connect-per-command,
//! the same shape the HAProxy Lua used (short timeout, AUTH optional).
//! Shared by captcha ctx and resp-transform tokenize/detokenize.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::debug;

#[derive(Debug, Clone, Default)]
pub struct Valkey {
    addr: String,
    password: Option<String>,
    db: i64,
}

impl Valkey {
    /// Parse `[valkey|redis]://[password@]host:port[/db]` — the bundle
    /// builder composes it from VALKEY_* settings.
    pub fn parse(raw: &str) -> Self {
        let mut addr = String::new();
        let mut password = None;
        let mut db = 0i64;
        let mut s = raw;
        if let Some(rest) = s.strip_prefix("valkey://") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix("redis://") {
            s = rest;
        }
        if let Some((auth, rest)) = s.split_once('@') {
            password = Some(auth.trim_start_matches(':').to_string());
            s = rest;
        }
        if let Some((host, dbs)) = s.split_once('/') {
            s = host;
            db = dbs.parse().unwrap_or(0);
        }
        addr = s.to_string();
        Self { addr, password, db }
    }

    /// False when no Valkey is configured — callers degrade per
    /// feature (challenge redirects still fire; tokenize falls back
    /// to AES-GCM encrypt when a fallback key exists).
    pub fn configured(&self) -> bool {
        !self.addr.is_empty()
    }

    pub async fn get(&self, key: &str) -> Option<String> {
        self.command(&["GET", key]).await
    }

    /// SET key val EX ttl — true on +OK.
    pub async fn set_ex(&self, key: &str, val: &str, ttl: u64) -> bool {
        matches!(
            self.command(&["SET", key, val, "EX", &ttl.to_string()])
                .await
                .as_deref(),
            Some("OK")
        )
    }

    /// One RESP command over a fresh connection (the Lua did the same —
    /// these ops are rare: cookie checks, challenge issue, token stores).
    pub async fn command(&self, args: &[&str]) -> Option<String> {
        let timeout = Duration::from_secs(1);
        let mut sock = tokio::time::timeout(timeout, TcpStream::connect(&self.addr))
            .await
            .ok()?
            .ok()?;
        sock.set_nodelay(true).ok();
        if let Some(pw) = &self.password {
            if !pw.is_empty() {
                sock.write_all(&resp_encode(&["AUTH", pw])).await.ok()?;
                let r = resp_read(&mut sock, timeout).await?;
                if !r.starts_with('+') {
                    return None;
                }
            }
        }
        if self.db > 0 {
            sock.write_all(&resp_encode(&["SELECT", &self.db.to_string()]))
                .await
                .ok()?;
            resp_read(&mut sock, timeout).await?;
        }
        sock.write_all(&resp_encode(args)).await.ok()?;
        let line = resp_read(&mut sock, timeout).await?;
        match line.as_bytes().first() {
            Some(b'+') => Some(line[1..].to_string()),
            Some(b'-') => {
                debug!("valkey error: {}", &line[1..]);
                None
            }
            Some(b':') => Some(line[1..].to_string()),
            Some(b'$') => {
                let len: i64 = line[1..].trim().parse().ok()?;
                if len < 0 {
                    return None;
                }
                let mut buf = vec![0u8; len as usize + 2];
                tokio::time::timeout(timeout, sock.read_exact(&mut buf))
                    .await
                    .ok()?
                    .ok()?;
                buf.truncate(len as usize);
                Some(String::from_utf8_lossy(&buf).to_string())
            }
            _ => None,
        }
    }
}

fn resp_encode(args: &[&str]) -> Vec<u8> {
    let mut out = format!("*{}\r\n", args.len()).into_bytes();
    for a in args {
        out.extend_from_slice(format!("${}\r\n{}\r\n", a.len(), a).as_bytes());
    }
    out
}

/// Read one RESP line (up to CRLF) with a timeout.
async fn resp_read(sock: &mut TcpStream, timeout: Duration) -> Option<String> {
    let mut line = Vec::with_capacity(64);
    let mut byte = [0u8; 1];
    loop {
        tokio::time::timeout(timeout, sock.read_exact(&mut byte))
            .await
            .ok()?
            .ok()?;
        if byte[0] == b'\n' {
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            return Some(String::from_utf8_lossy(&line).to_string());
        }
        line.push(byte[0]);
        if line.len() > 1 << 20 {
            return None;
        }
    }
}
