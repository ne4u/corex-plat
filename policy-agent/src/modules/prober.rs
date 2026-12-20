//! Active health checks — `option httpchk`/`http-check expect` +
//! `check inter/rise/fall` parity, run out-of-band by the agent.
//!
//! Angie OSS has no active checking (`max_fails`/`fail_timeout` cover
//! the passive side — emitted in upstream{}). The prober dials each
//! target on its interval, evaluates the response, and tracks the
//! consecutive-fail/pass counters exactly like HAProxy's check FSM
//! (down after `fall` failures, up after `rise` successes).
//!
//! State lives in `HealthRegistry` (agent-owned, survives bundle
//! reloads so a reload never flaps remaining servers "up"). Entries for
//! servers that left the bundle are dropped on reload. Transitions are
//! logged; the managed regen+reload hand-off (`server X down`) happens
//! when the receiver API lands — `HealthRegistry::snapshot` is the
//! payload.
//!
//! check-ssl → TLS probe via rustls with verification disabled —
//! HAProxy's `check-ssl` without `verify required` does the same.

use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use dashmap::DashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::config::HealthCheckCfg;

#[derive(Debug, Clone)]
pub struct ServerHealth {
    pub up: bool,
    pub consec_fail: u32,
    pub consec_pass: u32,
    pub last_change: u64, // epoch secs
    pub last_error: String,
}

impl Default for ServerHealth {
    /// Servers start UP (HAProxy marks them down only after `fall`
    /// consecutive failures — never assumes down at boot).
    fn default() -> Self {
        Self { up: true, consec_fail: 0, consec_pass: 0, last_change: 0, last_error: String::new() }
    }
}

#[derive(Default)]
pub struct HealthRegistry {
    states: DashMap<String, ServerHealth>, // "backend/server_name"
}

impl HealthRegistry {
    pub fn snapshot(&self) -> HashMap<String, ServerHealth> {
        self.states.iter().map(|e| (e.key().clone(), e.value().clone())).collect()
    }

    pub fn is_up(&self, backend: &str, server: &str) -> bool {
        self.states
            .get(&format!("{backend}/{server}"))
            .map(|s| s.up)
            .unwrap_or(true)
    }

    /// Drop state for servers that are no longer in the active bundle.
    /// Remaining servers keep their up/down counters across reloads.
    pub fn retain_servers(&self, cfgs: &[HealthCheckCfg]) {
        let keep: HashSet<String> = cfgs
            .iter()
            .map(|cfg| format!("{}/{}", cfg.backend, cfg.server_name))
            .collect();
        self.states.retain(|key, _| keep.contains(key));
    }

    /// Insert a default UP entry if this check is new. Existing counters stay.
    pub fn seed(&self, key: &str) {
        self.states.entry(key.to_string()).or_default();
    }

    /// Update an existing check. Removed keys stay gone so a late probe
    /// cannot recreate a server dropped by `retain_servers`.
    pub fn update_if_present<F>(&self, key: &str, update: F) -> bool
    where
        F: FnOnce(&mut ServerHealth),
    {
        if let Some(mut entry) = self.states.get_mut(key) {
            update(entry.value_mut());
            true
        } else {
            false
        }
    }
}

/// Spawn one probe task per cfg; the caller aborts the returned handles
/// on reload (dropped JoinHandles would detach, not cancel).
pub fn spawn(cfgs: &[HealthCheckCfg], registry: Arc<HealthRegistry>) -> Vec<JoinHandle<()>> {
    cfgs.iter()
        .map(|cfg| {
            let cfg = cfg.clone();
            let registry = registry.clone();
            registry.seed(&format!("{}/{}", cfg.backend, cfg.server_name));
            tokio::spawn(async move { probe_loop(cfg, registry).await })
        })
        .collect()
}

async fn probe_loop(cfg: HealthCheckCfg, registry: Arc<HealthRegistry>) {
    let key = format!("{}/{}", cfg.backend, cfg.server_name);
    let mut interval = tokio::time::interval(Duration::from_secs(cfg.interval_secs.max(1)));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let result = probe_once(&cfg).await;
        let rise = cfg.rise;
        let fall = cfg.fall;
        let updated = registry.update_if_present(&key, |h| match result {
            Ok(()) => {
                h.consec_fail = 0;
                h.consec_pass += 1;
                h.last_error.clear();
                if !h.up && h.consec_pass >= rise {
                    h.up = true;
                    h.last_change = now();
                    info!("prober: {key} UP after {} passes", h.consec_pass);
                }
            }
            Err(e) => {
                h.consec_pass = 0;
                h.consec_fail += 1;
                h.last_error = e;
                if h.up && h.consec_fail >= fall {
                    h.up = false;
                    h.last_change = now();
                    warn!("prober: {key} DOWN after {} fails ({})", h.consec_fail, h.last_error);
                }
            }
        });
        if !updated {
            return;
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// One check round-trip: TCP (→TLS when check_ssl) → HTTP request →
/// status-line + body evaluation against expect_status/expect_body.
async fn probe_once(cfg: &HealthCheckCfg) -> Result<(), String> {
    let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
    let addr = format!("{}:{}", cfg.address, cfg.port);
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| format!("connect: {e}"))?;
    tcp.set_nodelay(true).ok();

    let host = cfg.sni.clone().unwrap_or_else(|| cfg.address.clone());
    let request = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: corex-prober/1.0\r\nConnection: close\r\n\r\n",
        cfg.method, cfg.url, host
    );

    // Read status line + body over whichever stream we built.
    let mut raw: Vec<u8> = Vec::new();
    if cfg.ssl {
        let mut tls = tokio::time::timeout(timeout, tls_connect(tcp, &host))
            .await
            .map_err(|_| "tls handshake timeout".to_string())??;
        tokio::time::timeout(timeout, tls.write_all(request.as_bytes()))
            .await
            .map_err(|_| "write timeout")?
            .map_err(|e| format!("write: {e}"))?;
        let mut buf = [0u8; 16384];
        loop {
            match tokio::time::timeout(timeout, tls.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    raw.extend_from_slice(&buf[..n]);
                    if raw.len() > 1 << 20 {
                        break;
                    }
                }
                Ok(Err(e)) => return Err(format!("read: {e}")),
                Err(_) => break, // read timeout — evaluate what we have
            }
        }
    } else {
        let mut tcp = tcp;
        tokio::time::timeout(timeout, tcp.write_all(request.as_bytes()))
            .await
            .map_err(|_| "write timeout")?
            .map_err(|e| format!("write: {e}"))?;
        let mut buf = [0u8; 16384];
        loop {
            match tokio::time::timeout(timeout, tcp.read(&mut buf)).await {
                Ok(Ok(0)) => break,
                Ok(Ok(n)) => {
                    raw.extend_from_slice(&buf[..n]);
                    if raw.len() > 1 << 20 {
                        break;
                    }
                }
                Ok(Err(e)) => return Err(format!("read: {e}")),
                Err(_) => break,
            }
        }
    }

    evaluate(cfg, &raw)
}

/// `http-check expect` — status int/range match, or `expect string`
/// against the response body (headers included in the search space
/// like HAProxy's unfiltered match).
fn evaluate(cfg: &HealthCheckCfg, raw: &[u8]) -> Result<(), String> {
    let text = String::from_utf8_lossy(raw);
    let status_line = text.lines().next().unwrap_or("");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);

    if let Some(want) = &cfg.expect_body {
        if text.contains(want.as_str()) {
            return Ok(());
        }
        return Err(format!("expect string '{}' not found (status {})", want, status));
    }
    if status == 0 {
        return Err("no http response".into());
    }
    // expect_status: "200" | "200-299" | "" (any = connection success)
    let spec = cfg.expect_status.trim();
    if spec.is_empty() {
        return Ok(());
    }
    let (negate, range_spec) = match spec.strip_prefix('!') {
        Some(rest) => (true, rest.trim()),
        None => (false, spec),
    };
    let (lo, hi) = match range_spec.split_once('-') {
        Some((a, b)) => (
            a.trim().parse::<u16>().unwrap_or(0),
            b.trim().parse::<u16>().unwrap_or(599),
        ),
        None => {
            let v = range_spec.parse::<u16>().unwrap_or(0);
            (v, v)
        }
    };
    let inside = status >= lo && status <= hi;
    if inside != negate {
        Ok(())
    } else {
        Err(format!("unexpected status {} (want {}{}{})", status,
                    if negate { "!" } else { "" }, lo,
                    if hi != lo { format!("-{hi}") } else { String::new() }))
    }
}

/// TLS wrap for check-ssl — no certificate verification (HAProxy
/// `check-ssl` semantics; `sni` follows check_sni → server host).
async fn tls_connect(
    tcp: TcpStream,
    host: &str,
) -> Result<tokio_rustls::client::TlsStream<TcpStream>, String> {
    use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
    use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
    use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};

    #[derive(Debug)]
    struct NoVerify;
    impl ServerCertVerifier for NoVerify {
        fn verify_server_cert(
            &self,
            _e: &CertificateDer<'_>,
            _i: &[CertificateDer<'_>],
            _s: &ServerName<'_>,
            _o: &[u8],
            _n: UnixTime,
        ) -> Result<ServerCertVerified, rustls::Error> {
            Ok(ServerCertVerified::assertion())
        }
        fn verify_tls12_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn verify_tls13_signature(
            &self,
            _m: &[u8],
            _c: &CertificateDer<'_>,
            _d: &DigitallySignedStruct,
        ) -> Result<HandshakeSignatureValid, rustls::Error> {
            Ok(HandshakeSignatureValid::assertion())
        }
        fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
            vec![
                SignatureScheme::RSA_PKCS1_SHA256,
                SignatureScheme::RSA_PKCS1_SHA384,
                SignatureScheme::RSA_PKCS1_SHA512,
                SignatureScheme::ECDSA_NISTP256_SHA256,
                SignatureScheme::ECDSA_NISTP384_SHA384,
                SignatureScheme::ECDSA_NISTP521_SHA512,
                SignatureScheme::RSA_PSS_SHA256,
                SignatureScheme::RSA_PSS_SHA384,
                SignatureScheme::RSA_PSS_SHA512,
                SignatureScheme::ED25519,
            ]
        }
    }

    let config = ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls config: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoVerify))
        .with_no_client_auth();
    let connector = tokio_rustls::TlsConnector::from(Arc::new(config));
    let name = ServerName::try_from(host.to_string())
        .map_err(|_| format!("invalid SNI '{host}'"))?;
    connector
        .connect(name, tcp)
        .await
        .map_err(|e| format!("tls handshake: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(status: &str, body: Option<&str>) -> HealthCheckCfg {
        HealthCheckCfg {
            expect_status: status.into(),
            expect_body: body.map(String::from),
            ..Default::default()
        }
    }

    #[test]
    fn expect_status_variants() {
        let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
        assert!(evaluate(&cfg("200", None), ok).is_ok());
        assert!(evaluate(&cfg("200-299", None), ok).is_ok());
        assert!(evaluate(&cfg("404", None), ok).is_err());
        assert!(evaluate(&cfg("!503", None), ok).is_ok());
        let err = b"HTTP/1.1 503 Service Unavailable\r\n\r\n";
        assert!(evaluate(&cfg("!503", None), err).is_err());
        assert!(evaluate(&cfg("500-599", None), err).is_ok());
    }

    #[test]
    fn expect_body() {
        let raw = b"HTTP/1.1 200 OK\r\n\r\npong healthy";
        assert!(evaluate(&cfg("500", Some("pong")), raw).is_ok());
        assert!(evaluate(&cfg("200", Some("missing")), raw).is_err());
    }

    #[test]
    fn fsm_transitions() {
        // fall=2 rise=2 semantics
        let reg = HealthRegistry::default();
        let mut h = ServerHealth::default();
        assert!(h.up);
        // two fails → down
        for _ in 0..2 {
            h.consec_fail += 1;
            if h.up && h.consec_fail >= 2 { h.up = false; }
        }
        assert!(!h.up);
        reg.states.insert("b/s".into(), h);
        assert!(!reg.is_up("b", "s"));
    }

    #[test]
    fn retain_servers_drops_removed_checks() {
        let reg = HealthRegistry::default();
        reg.states.insert("corex/old".into(), ServerHealth::default());
        reg.states.insert("corex/keep".into(), ServerHealth::default());
        let keep = HealthCheckCfg {
            backend: "corex".into(),
            server_name: "keep".into(),
            ..Default::default()
        };
        reg.retain_servers(&[keep]);
        assert!(reg.states.contains_key("corex/keep"));
        assert!(!reg.states.contains_key("corex/old"));
        assert_eq!(reg.snapshot().len(), 1);
    }

    #[test]
    fn late_update_cannot_restore_removed_check() {
        let reg = HealthRegistry::default();
        reg.seed("corex/old");
        reg.retain_servers(&[]);
        assert!(!reg.update_if_present("corex/old", |health| {
            health.up = false;
        }));
        assert!(!reg.states.contains_key("corex/old"));
        assert!(reg.snapshot().is_empty());
    }

    #[test]
    fn negated_status_range() {
        assert!(evaluate(&cfg("!500-599", None), b"HTTP/1.1 200 OK\r\n\r\n").is_ok());
        assert!(evaluate(&cfg("!500-599", None), b"HTTP/1.1 404 Not Found\r\n\r\n").is_ok());
        assert!(evaluate(&cfg("!500-599", None), b"HTTP/1.1 503 Unavailable\r\n\r\n").is_err());
        assert!(evaluate(&cfg("!500-599", None), b"").is_err());
    }
}
