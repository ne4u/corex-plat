//! Minimal async RESP (Valkey/Redis) client — connect-per-command,
//! the same shape the HAProxy Lua used (short timeout, AUTH optional).
//! Shared by captcha ctx and resp-transform tokenize/detokenize.

use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tracing::debug;

const MAX_LINE_LEN: usize = 1 << 20;
const MAX_BULK_LEN: usize = 4 << 20;

#[derive(Debug, Clone, Default)]
pub struct Valkey {
    addr: String,
    username: Option<String>,
    password: Option<String>,
    db: i64,
}

impl Valkey {
    /// Parse `[valkey|redis]://[[user]:password@]host:port[/db]` — the bundle
    /// builder composes it from VALKEY_* settings.
    pub fn parse(raw: &str) -> Self {
        let mut username = None;
        let mut password = None;
        let mut db = 0i64;
        let mut s = raw;
        if let Some(rest) = s.strip_prefix("valkey://") {
            s = rest;
        } else if let Some(rest) = s.strip_prefix("redis://") {
            s = rest;
        }
        // Use rsplit_once so passwords containing '@' parse correctly.
        if let Some((auth, rest)) = s.rsplit_once('@') {
            match auth.split_once(':') {
                Some(("", pw)) => password = Some(pw.to_string()),
                Some((u, pw)) => {
                    username = Some(u.to_string());
                    password = Some(pw.to_string());
                }
                None => password = Some(auth.to_string()),
            }
            s = rest;
        }
        if let Some((host, dbs)) = s.split_once('/') {
            s = host;
            db = dbs.parse().unwrap_or(0);
        }
        Self {
            addr: s.to_string(),
            username,
            password,
            db,
        }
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
        let sock = tokio::time::timeout(timeout, TcpStream::connect(&self.addr))
            .await
            .ok()?
            .ok()?;
        sock.set_nodelay(true).ok();
        let mut sock = BufReader::new(sock);
        if let Some(pw) = &self.password {
            if !pw.is_empty() {
                let auth_frame = match &self.username {
                    Some(u) if !u.is_empty() => resp_encode(&["AUTH", u, pw]),
                    _ => resp_encode(&["AUTH", pw]),
                };
                sock.get_mut().write_all(&auth_frame).await.ok()?;
                let r = resp_read(&mut sock, timeout).await?;
                if !r.starts_with('+') {
                    return None;
                }
            }
        }
        if self.db > 0 {
            sock.get_mut()
                .write_all(&resp_encode(&["SELECT", &self.db.to_string()]))
                .await
                .ok()?;
            resp_read(&mut sock, timeout).await?;
        }
        sock.get_mut().write_all(&resp_encode(args)).await.ok()?;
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
                if len < 0 || (len as usize) > MAX_BULK_LEN {
                    return None;
                }
                let n = len as usize;
                let mut buf = vec![0u8; n + 2];
                tokio::time::timeout(timeout, sock.read_exact(&mut buf))
                    .await
                    .ok()?
                    .ok()?;
                buf.truncate(n);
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

/// Read one RESP line (up to CRLF) with a timeout using buffered reads.
async fn resp_read(sock: &mut BufReader<TcpStream>, timeout: Duration) -> Option<String> {
    let mut line = Vec::with_capacity(64);
    let n = tokio::time::timeout(timeout, sock.take(MAX_LINE_LEN as u64).read_until(b'\n', &mut line))
        .await
        .ok()?
        .ok()?;
    if n == 0 || !line.ends_with(b"\n") {
        return None;
    }
    line.pop(); // '\n'
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    Some(String::from_utf8_lossy(&line).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_handles_acl_user_and_at_in_password() {
        let v = Valkey::parse("valkey://alice:p@ss@127.0.0.1:6379/2");
        assert_eq!(v.addr, "127.0.0.1:6379");
        assert_eq!(v.username.as_deref(), Some("alice"));
        assert_eq!(v.password.as_deref(), Some("p@ss"));
        assert_eq!(v.db, 2);

        let v2 = Valkey::parse("redis://:onlypass@127.0.0.1:6379");
        assert_eq!(v2.username, None);
        assert_eq!(v2.password.as_deref(), Some("onlypass"));
    }
}
