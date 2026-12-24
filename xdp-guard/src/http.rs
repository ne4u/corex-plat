//! Minimal dependency-free HTTP/1.0 server for `/healthz`, `/metrics` and
//! `/status`. GET only, one short-lived thread per connection, hard read
//! timeout and request-size cap: it listens on loopback by default.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

pub struct Response {
    pub code: u16,
    pub content_type: &'static str,
    pub body: String,
}

pub type Handler = Arc<dyn Fn(&str) -> Response + Send + Sync>;

const MAX_CONNS: usize = 16;

pub fn route_line(req: &[u8]) -> Option<(&str, &str)> {
    let text = std::str::from_utf8(req).ok()?;
    let line = text.lines().next()?;
    let mut it = line.split_whitespace();
    Some((it.next()?, it.next()?))
}

pub fn format_response(r: &Response) -> String {
    let reason = match r.code {
        200 => "OK",
        404 => "Not Found",
        405 => "Method Not Allowed",
        503 => "Service Unavailable",
        _ => "Error",
    };
    format!(
        "HTTP/1.0 {} {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n{}",
        r.code,
        reason,
        r.content_type,
        r.body.len(),
        r.body
    )
}

pub fn dispatch(req: &[u8], handler: &Handler) -> Response {
    match route_line(req) {
        Some(("GET", path)) => handler(path.split('?').next().unwrap_or(path)),
        Some(_) => Response {
            code: 405,
            content_type: "text/plain",
            body: "method not allowed\n".into(),
        },
        None => Response {
            code: 404,
            content_type: "text/plain",
            body: "bad request\n".into(),
        },
    }
}

fn handle(mut s: TcpStream, handler: &Handler) {
    let _ = s.set_read_timeout(Some(Duration::from_secs(2)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(2)));
    let mut buf = [0u8; 2048];
    let mut n = 0;
    while n < buf.len() {
        match s.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => {
                n += k;
                if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") || buf[..n].contains(&b'\n') {
                    break;
                }
            }
            Err(_) => return,
        }
    }
    let resp = dispatch(&buf[..n], handler);
    let _ = s.write_all(format_response(&resp).as_bytes());
}

/// Bind and serve forever on a background thread; returns the bound address.
pub fn spawn(addr: SocketAddr, handler: Handler) -> std::io::Result<SocketAddr> {
    let listener = TcpListener::bind(addr)?;
    let bound = listener.local_addr()?;
    let active = Arc::new(AtomicUsize::new(0));
    std::thread::Builder::new()
        .name("http".into())
        .spawn(move || {
            for conn in listener.incoming().flatten() {
                if active.load(Ordering::Relaxed) >= MAX_CONNS {
                    continue; // shed load instead of piling up threads
                }
                active.fetch_add(1, Ordering::Relaxed);
                let (h, a) = (handler.clone(), active.clone());
                std::thread::spawn(move || {
                    handle(conn, &h);
                    a.fetch_sub(1, Ordering::Relaxed);
                });
            }
        })?;
    Ok(bound)
}

/// `xdp-guard healthcheck`: ask the process serving on `addr` for `/healthz`.
pub fn check_health(mut addr: SocketAddr) -> std::io::Result<()> {
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr {
            SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    let timeout = Duration::from_secs(3);
    let mut s = TcpStream::connect_timeout(&addr, timeout)?;
    s.set_read_timeout(Some(timeout))?;
    s.write_all(b"GET /healthz HTTP/1.0\r\n\r\n")?;
    let mut answer = String::new();
    s.read_to_string(&mut answer)?;
    if answer.starts_with("HTTP/1.0 200 ") {
        return Ok(());
    }
    let body = answer.lines().last().unwrap_or("no answer");
    Err(std::io::Error::other(format!("unhealthy: {body}")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handler() -> Handler {
        Arc::new(|p| match p {
            "/healthz" => Response {
                code: 200,
                content_type: "text/plain",
                body: "ok\n".into(),
            },
            _ => Response {
                code: 404,
                content_type: "text/plain",
                body: "nope\n".into(),
            },
        })
    }

    #[test]
    fn routes_get_only_and_strips_query() {
        let h = handler();
        assert_eq!(dispatch(b"GET /healthz?x=1 HTTP/1.1\r\n\r\n", &h).code, 200);
        assert_eq!(dispatch(b"GET /other HTTP/1.1\r\n\r\n", &h).code, 404);
        assert_eq!(dispatch(b"POST /healthz HTTP/1.1\r\n\r\n", &h).code, 405);
        assert_eq!(dispatch(b"\xff\xfe", &h).code, 404);
    }

    #[test]
    fn response_has_correct_length() {
        let r = Response {
            code: 200,
            content_type: "text/plain",
            body: "héllo".into(),
        };
        let s = format_response(&r);
        assert!(s.starts_with("HTTP/1.0 200 OK\r\n"));
        assert!(
            s.contains("Content-Length: 6\r\n"),
            "byte length, not chars"
        );
    }

    #[test]
    fn health_check_follows_the_answer() {
        let mut any = spawn("0.0.0.0:0".parse().unwrap(), handler()).unwrap();
        check_health(any).unwrap();
        any.set_ip(Ipv4Addr::LOCALHOST.into());
        check_health(any).unwrap();

        let down: Handler = Arc::new(|_| Response {
            code: 503,
            content_type: "text/plain",
            body: "no interface attached\n".into(),
        });
        let addr = spawn("127.0.0.1:0".parse().unwrap(), down).unwrap();
        let e = check_health(addr).unwrap_err().to_string();
        assert_eq!(e, "unhealthy: no interface attached");

        // Nothing serves there.
        let free = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = free.local_addr().unwrap();
        drop(free);
        assert!(check_health(addr).is_err());
    }

    #[test]
    fn serves_over_a_real_socket() {
        let addr = spawn("127.0.0.1:0".parse().unwrap(), handler()).unwrap();
        let mut c = TcpStream::connect(addr).unwrap();
        c.write_all(b"GET /healthz HTTP/1.0\r\n\r\n").unwrap();
        let mut out = String::new();
        c.read_to_string(&mut out).unwrap();
        assert!(out.starts_with("HTTP/1.0 200 OK") && out.ends_with("ok\n"));
    }
}
