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
//! servers that left the bundle are dropped on reload. For HTTP upstreams
//! listed in `upstream_control`, transitions push live `peer-down` / `peer-up`
//! CONTROL ops to Angie without a config reload (replayed on worker
//! reconnect and refreshed before TTL expiry).
//!
//! check-ssl → TLS probe via rustls with verification disabled —
//! HAProxy's `check-ssl` without `verify required` does the same.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use dashmap::DashMap;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use xngin_rs::server::ControlSender;

use crate::config::{HealthCheckCfg, PolicyBundle};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerTarget {
    pub upstream: String,
    pub server: String,
    pub ttl: u32,
}

impl PeerTarget {
    pub fn from_cfg(cfg: &HealthCheckCfg) -> Option<Self> {
        cfg.peer_target()
            .map(|(upstream, server, ttl)| Self { upstream, server, ttl })
    }
}

#[derive(Debug, Clone)]
pub struct ServerHealth {
    pub up: bool,
    pub consec_fail: u32,
    pub consec_pass: u32,
    pub last_change: u64, // epoch secs
    pub last_error: String,
    pub peer_target: Option<PeerTarget>,
}

impl Default for ServerHealth {
    /// Servers start UP (HAProxy marks them down only after `fall`
    /// consecutive failures — never assumes down at boot).
    fn default() -> Self {
        Self {
            up: true,
            consec_fail: 0,
            consec_pass: 0,
            last_change: 0,
            last_error: String::new(),
            peer_target: None,
        }
    }
}

#[derive(Default)]
pub struct HealthRegistry {
    states: DashMap<String, ServerHealth>, // "backend/server_name"
    /// Held across a health transition and the peer op it pushes, and
    /// across every replay of DOWN marks: a replay taken from an older
    /// state can then never reach a conn after a newer transition's op.
    peer_lock: Mutex<()>,
    /// Bumped when the probe set is replaced. A task of an older set
    /// stops at its next transition, even one `abort` came too late for.
    generation: AtomicU64,
    handles: Mutex<Vec<JoinHandle<()>>>,
}

impl HealthRegistry {
    fn peer_guard(&self) -> MutexGuard<'_, ()> {
        self.peer_lock.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn snapshot(&self) -> HashMap<String, ServerHealth> {
        self.states.iter().map(|e| (e.key().clone(), e.value().clone())).collect()
    }

    pub fn is_up(&self, backend: &str, server: &str) -> bool {
        self.states
            .get(&format!("{backend}/{server}"))
            .map(|s| s.up)
            .unwrap_or(true)
    }

    /// Active down targets for `peer-down` replay on reconnect / sweep / reload.
    pub fn active_down_peers(&self) -> Vec<PeerTarget> {
        self.states
            .iter()
            .filter(|e| !e.value().up)
            .filter_map(|e| e.value().peer_target.clone())
            .collect()
    }

    /// Drop state for servers that are no longer in the active bundle,
    /// returning the `PeerTarget`s of any removed servers that were DOWN so
    /// the caller can lift their runtime marks when the upstream remains.
    /// Remaining servers keep their up/down counters across reloads.
    pub fn retain_servers(&self, cfgs: &[HealthCheckCfg]) -> Vec<PeerTarget> {
        let keep: HashSet<String> = cfgs
            .iter()
            .map(|cfg| format!("{}/{}", cfg.backend, cfg.server_name))
            .collect();
        let mut lifted = Vec::new();
        self.states.retain(|key, health| {
            if keep.contains(key) {
                true
            } else {
                if !health.up {
                    if let Some(target) = health.peer_target.clone() {
                        lifted.push(target);
                    }
                }
                false
            }
        });
        lifted
    }

    /// Insert a default UP entry if this check is new; otherwise keep counters
    /// and update `peer_target`, returning any displaced target of a DOWN entry.
    pub fn seed_check(&self, cfg: &HealthCheckCfg) -> Option<PeerTarget> {
        let key = format!("{}/{}", cfg.backend, cfg.server_name);
        let target = PeerTarget::from_cfg(cfg);
        match self.states.entry(key) {
            dashmap::mapref::entry::Entry::Occupied(mut e) => {
                let h = e.get_mut();
                let displaced = if !h.up && h.peer_target != target {
                    h.peer_target.clone()
                } else {
                    None
                };
                h.peer_target = target;
                displaced
            }
            dashmap::mapref::entry::Entry::Vacant(v) => {
                v.insert(ServerHealth {
                    peer_target: target,
                    ..ServerHealth::default()
                });
                None
            }
        }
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

enum PeerControlOp {
    Down(PeerTarget),
    Up(PeerTarget),
}

pub fn push_peer_down(pushers: &Mutex<Vec<ControlSender>>, target: &PeerTarget) {
    pushers
        .lock()
        .unwrap()
        .retain(|s| s.peer_down(&target.upstream, &target.server, target.ttl));
}

pub fn push_peer_up(pushers: &Mutex<Vec<ControlSender>>, target: &PeerTarget) {
    pushers
        .lock()
        .unwrap()
        .retain(|s| s.peer_up(&target.upstream, &target.server));
}

/// Replace the running probe set with the checks of `current()`, read
/// under the peer lock so concurrent reloads converge on the bundle that
/// is live last. Old tasks are aborted and fenced by the generation bump;
/// DOWN marks of removed or retargeted checks are lifted, and the
/// remaining DOWN marks are re-sent.
pub fn restart(
    registry: &Arc<HealthRegistry>,
    pushers: &Arc<Mutex<Vec<ControlSender>>>,
    current: impl FnOnce() -> Arc<PolicyBundle>,
) {
    let _g = registry.peer_guard();
    let bundle = current();
    let gen = registry.generation.fetch_add(1, Ordering::Relaxed) + 1;
    let mut handles = registry.handles.lock().unwrap_or_else(|e| e.into_inner());
    for h in handles.drain(..) {
        h.abort(); // JoinHandle drop detaches — explicit abort required
    }
    let mut lifted = registry.retain_servers(&bundle.health_checks);
    for cfg in &bundle.health_checks {
        lifted.extend(registry.seed_check(cfg));
        let (cfg, registry, pushers) = (cfg.clone(), registry.clone(), pushers.clone());
        handles.push(tokio::spawn(probe_loop(cfg, registry, pushers, gen)));
    }
    let allowed: HashSet<&str> = bundle
        .peer_control_upstreams
        .iter()
        .map(String::as_str)
        .collect();
    for target in lifted.iter().filter(|t| allowed.contains(t.upstream.as_str())) {
        push_peer_up(pushers, target);
    }
    for target in registry.active_down_peers() {
        push_peer_down(pushers, &target);
    }
}

/// Re-send every DOWN mark to all conns, extending it before its TTL.
pub fn refresh_down(registry: &HealthRegistry, pushers: &Mutex<Vec<ControlSender>>) {
    let _g = registry.peer_guard();
    for target in registry.active_down_peers() {
        push_peer_down(pushers, &target);
    }
}

/// Replay the DOWN marks to a new engine conn, then register it, both
/// under the peer lock: every later transition then reaches this conn
/// after the replay.
pub fn register_sender(
    registry: &HealthRegistry,
    pushers: &Mutex<Vec<ControlSender>>,
    ctl: &ControlSender,
) {
    let _g = registry.peer_guard();
    for target in registry.active_down_peers() {
        ctl.peer_down(&target.upstream, &target.server, target.ttl);
    }
    let mut pushers = pushers.lock().unwrap();
    pushers.retain(|p| !p.is_closed());
    pushers.push(ctl.clone());
}

async fn probe_loop(
    cfg: HealthCheckCfg,
    registry: Arc<HealthRegistry>,
    pushers: Arc<Mutex<Vec<ControlSender>>>,
    gen: u64,
) {
    let key = format!("{}/{}", cfg.backend, cfg.server_name);
    let mut interval = tokio::time::interval(Duration::from_secs(cfg.interval_secs.max(1)));
    interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        interval.tick().await;
        let result = probe_once(&cfg).await;
        if !apply_result(&cfg, &key, result, &registry, &pushers, gen) {
            return;
        }
    }
}

/// Record one probe result and push the peer op it calls for, under the
/// peer lock. False when this task's probe set was replaced or its check
/// removed.
fn apply_result(
    cfg: &HealthCheckCfg,
    key: &str,
    result: Result<(), String>,
    registry: &HealthRegistry,
    pushers: &Mutex<Vec<ControlSender>>,
    gen: u64,
) -> bool {
    let _g = registry.peer_guard();
    if registry.generation.load(Ordering::Relaxed) != gen {
        return false;
    }
    let mut peer_op: Option<PeerControlOp> = None;
    let updated = registry.update_if_present(key, |h| match result {
        Ok(()) => {
            h.consec_fail = 0;
            h.consec_pass += 1;
            h.last_error.clear();
            if !h.up && h.consec_pass >= cfg.rise {
                h.up = true;
                h.last_change = now();
                info!("prober: {key} UP after {} passes", h.consec_pass);
                if let Some(target) = h.peer_target.clone() {
                    peer_op = Some(PeerControlOp::Up(target));
                }
            }
        }
        Err(e) => {
            h.consec_pass = 0;
            h.consec_fail += 1;
            h.last_error = e;
            if h.up && h.consec_fail >= cfg.fall {
                h.up = false;
                h.last_change = now();
                warn!("prober: {key} DOWN after {} fails ({})", h.consec_fail, h.last_error);
                if let Some(target) = h.peer_target.clone() {
                    peer_op = Some(PeerControlOp::Down(target));
                }
            } else if !h.up {
                // Refresh the mark before TTL expiry and restore `down` if
                // nginx's `resolve` re-created the peer since the last tick.
                if let Some(target) = h.peer_target.clone() {
                    peer_op = Some(PeerControlOp::Down(target));
                }
            }
        }
    });
    if !updated {
        return false;
    }
    match peer_op {
        Some(PeerControlOp::Down(target)) => push_peer_down(pushers, &target),
        Some(PeerControlOp::Up(target)) => push_peer_up(pushers, &target),
        None => {}
    }
    true
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// The server's name for TLS and for the `Host` header. An IPv6 address, saved
/// with or without brackets, has them only in the header. There it needs them:
/// Angie answers 400 otherwise, and the check would take a healthy server out.
fn host_names(cfg: &HealthCheckCfg) -> (&str, String) {
    let host = cfg.sni.as_deref().unwrap_or(&cfg.address);
    let name = host.trim_start_matches('[').trim_end_matches(']');
    if name.parse::<std::net::Ipv6Addr>().is_ok() {
        (name, format!("[{name}]"))
    } else {
        (host, host.to_string())
    }
}

/// One check round-trip: TCP (→TLS when check_ssl) → HTTP request →
/// status-line + body evaluation against expect_status/expect_body.
/// `connect_only` stops before the request.
async fn probe_once(cfg: &HealthCheckCfg) -> Result<(), String> {
    let timeout = Duration::from_secs(cfg.timeout_secs.max(1));
    let addr = format!("{}:{}", cfg.address, cfg.port);
    let tcp = tokio::time::timeout(timeout, TcpStream::connect(&addr))
        .await
        .map_err(|_| "connect timeout".to_string())?
        .map_err(|e| format!("connect: {e}"))?;
    tcp.set_nodelay(true).ok();

    let (tls_name, host) = host_names(cfg);
    if cfg.connect_only {
        if cfg.ssl {
            tokio::time::timeout(timeout, tls_connect(tcp, tls_name))
                .await
                .map_err(|_| "tls handshake timeout".to_string())??;
        }
        return Ok(());
    }
    let request = format!(
        "{} {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: corex-prober/1.0\r\nConnection: close\r\n\r\n",
        cfg.method, cfg.url, host
    );

    // Read status line + body over whichever stream we built.
    let mut raw: Vec<u8> = Vec::new();
    if cfg.ssl {
        let mut tls = tokio::time::timeout(timeout, tls_connect(tcp, tls_name))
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

    #[test]
    fn host_names_put_ipv6_addresses_in_brackets_only_in_the_header() {
        for (address, sni, tls_name, header) in [
            ("2001:db8::1", None, "2001:db8::1", "[2001:db8::1]"),
            ("[2001:db8::1]", None, "2001:db8::1", "[2001:db8::1]"),
            ("2001:db8::1", Some("app.test"), "app.test", "app.test"),
            ("10.0.0.5", None, "10.0.0.5", "10.0.0.5"),
            ("app.internal", None, "app.internal", "app.internal"),
        ] {
            let c = HealthCheckCfg {
                address: address.into(),
                sni: sni.map(str::to_string),
                ..Default::default()
            };
            assert_eq!(host_names(&c), (tls_name, header.to_string()), "{address}");
        }
    }

    #[tokio::test]
    async fn probe_reaches_an_ipv6_server() {
        let Ok(origin) = tokio::net::TcpListener::bind("[::1]:0").await else {
            return; // this machine has no IPv6
        };
        let port = origin.local_addr().unwrap().port();
        let origin_task = tokio::spawn(async move {
            loop {
                let (mut s, _) = origin.accept().await.unwrap();
                let mut buf = [0u8; 512];
                let n = s.read(&mut buf).await.unwrap();
                let good = String::from_utf8_lossy(&buf[..n]).contains("\r\nHost: [::1]\r\n");
                let code = if good { 200 } else { 400 };
                let resp = format!("HTTP/1.1 {code} Test\r\nContent-Length: 0\r\n\r\n");
                s.write_all(resp.as_bytes()).await.unwrap();
            }
        });
        for address in ["::1", "[::1]"] {
            let c = HealthCheckCfg {
                address: address.into(),
                port,
                timeout_secs: 2,
                ..cfg("200", None)
            };
            assert_eq!(probe_once(&c).await, Ok(()), "{address}");
        }
        origin_task.abort();
    }

    #[tokio::test]
    async fn a_server_that_does_not_speak_http_only_has_to_accept_a_connection() {
        let origin = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = origin.local_addr().unwrap().port();
        let origin_task = tokio::spawn(async move {
            loop {
                drop(origin.accept().await.unwrap());
            }
        });
        let c = HealthCheckCfg {
            address: "127.0.0.1".into(),
            port,
            timeout_secs: 2,
            ..cfg("200", None)
        };
        let connects = HealthCheckCfg { connect_only: true, ..c.clone() };
        assert!(probe_once(&c).await.is_err());
        assert_eq!(probe_once(&connects).await, Ok(()));
        // The TLS handshake still belongs to the check.
        let tls = HealthCheckCfg { ssl: true, ..connects.clone() };
        assert!(probe_once(&tls).await.is_err());
        origin_task.abort();
        let _ = origin_task.await;
        assert!(probe_once(&connects).await.is_err());
    }

    #[test]
    fn peer_target_uses_explicit_peer_and_clamps_ttl() {
        let mut c = HealthCheckCfg {
            backend: "corex-app".into(),
            server_name: "s1".into(),
            upstream: Some("corex_app".into()),
            peer: Some("10.0.0.5:8080".into()),
            address: "10.0.0.5".into(),
            port: 8081, // check_port differs from upstream server port
            interval_secs: 2,
            timeout_secs: 2,
            ..Default::default()
        };
        assert_eq!(
            c.peer_target(),
            Some(("corex_app".into(), "10.0.0.5:8080".into(), 60))
        );

        c.interval_secs = 30;
        c.timeout_secs = 5;
        assert_eq!(
            c.peer_target(),
            Some(("corex_app".into(), "10.0.0.5:8080".into(), 105))
        );

        // TCP stream backends leave upstream None and do not emit peer ops.
        c.upstream = None;
        assert_eq!(c.peer_target(), None);
    }

    #[test]
    fn retain_servers_returns_down_peer_targets_only() {
        let reg = HealthRegistry::default();
        let down_cfg = HealthCheckCfg {
            backend: "corex".into(),
            server_name: "down_srv".into(),
            upstream: Some("corex".into()),
            peer: Some("10.0.0.5:8080".into()),
            ..Default::default()
        };
        let up_cfg = HealthCheckCfg {
            backend: "corex".into(),
            server_name: "up_srv".into(),
            upstream: Some("corex".into()),
            peer: Some("10.0.0.6:8080".into()),
            ..Default::default()
        };
        reg.seed_check(&down_cfg);
        reg.seed_check(&up_cfg);
        reg.update_if_present("corex/down_srv", |h| h.up = false);

        assert_eq!(
            reg.active_down_peers(),
            vec![PeerTarget {
                upstream: "corex".into(),
                server: "10.0.0.5:8080".into(),
                ttl: 60,
            }]
        );

        let lifted = reg.retain_servers(&[]);
        assert_eq!(
            lifted,
            vec![PeerTarget {
                upstream: "corex".into(),
                server: "10.0.0.5:8080".into(),
                ttl: 60,
            }]
        );
    }

    #[test]
    fn replaced_probe_set_cannot_mark_down() {
        let reg = HealthRegistry::default();
        let pushers = Mutex::new(Vec::new());
        let c = HealthCheckCfg {
            backend: "corex".into(),
            server_name: "s1".into(),
            upstream: Some("corex".into()),
            peer: Some("10.0.0.5:8080".into()),
            fall: 1,
            ..Default::default()
        };
        reg.seed_check(&c);
        reg.generation.store(2, Ordering::Relaxed);

        assert!(!apply_result(&c, "corex/s1", Err("boom".into()), &reg, &pushers, 1));
        assert!(reg.is_up("corex", "s1"));
        assert!(reg.active_down_peers().is_empty());

        assert!(apply_result(&c, "corex/s1", Err("boom".into()), &reg, &pushers, 2));
        assert!(!reg.is_up("corex", "s1"));
    }

    #[tokio::test]
    async fn prober_pushes_peer_down_up_and_replays_on_worker_reconnect() {
        use std::sync::atomic::{AtomicU16, Ordering};
        use tokio::net::TcpListener;
        use xngin_rs::proto::{
            enc_kv, feed_max, Frame, Reader, Value, CAP_PUSH, FT_AGENT_HELLO, FT_CONTROL,
            FT_ENGINE_HELLO, VERSION,
        };
        use xngin_rs::{AgentHandler, Request, Server, Verdict};

        use crate::agent::PolicyAgent;
        use crate::config::PolicyBundle;

        let status_code = Arc::new(AtomicU16::new(503));
        let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let probe_port = origin.local_addr().unwrap().port();
        let status_for_srv = status_code.clone();
        let origin_task = tokio::spawn(async move {
            loop {
                let Ok((mut s, _)) = origin.accept().await else { break };
                let code = status_for_srv.load(Ordering::Relaxed);
                tokio::spawn(async move {
                    let mut buf = [0u8; 512];
                    let _ = s.read(&mut buf).await;
                    let resp = format!("HTTP/1.1 {code} Test\r\nContent-Length: 0\r\n\r\n");
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let mut bundle = PolicyBundle::default();
        bundle.peer_control_upstreams = vec!["corex_web".into()];
        bundle.health_checks = vec![HealthCheckCfg {
            backend: "corex-web".into(),
            server_name: "origin1".into(),
            upstream: Some("corex_web".into()),
            peer: Some("10.0.0.9:8080".into()),
            address: "127.0.0.1".into(),
            port: probe_port,
            interval_secs: 1,
            timeout_secs: 1,
            fall: 1,
            rise: 1,
            ..Default::default()
        }];
        let agent = Arc::new(PolicyAgent::new(bundle, None).unwrap());

        struct Fwd(Arc<PolicyAgent>);
        #[async_trait::async_trait]
        impl AgentHandler for Fwd {
            fn on_connect(&self, ctl: &ControlSender) {
                self.0.on_connect(ctl);
            }
            async fn handle(&self, req: &Request) -> Verdict {
                self.0.handle(req).await
            }
        }

        let xnap_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let xnap_addr = xnap_listener.local_addr().unwrap();
        drop(xnap_listener);
        let srv = Server::new(Fwd(agent.clone()));
        let srv_task = tokio::spawn(async move {
            let _ = srv.listen(&format!("tcp:{xnap_addr}")).await;
        });
        tokio::time::sleep(Duration::from_millis(30)).await;

        async fn connect_worker(addr: std::net::SocketAddr) -> TcpStream {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let mut hello = Vec::new();
            enc_kv(&mut hello, "version", &Value::Uint(VERSION as u64));
            enc_kv(&mut hello, "capabilities", &Value::Uint(CAP_PUSH as u64));
            let wire = Frame::new(FT_ENGINE_HELLO, 0, 0, 0, hello).marshal();
            s.write_all(&wire).await.unwrap();
            s
        }

        async fn read_next_control(
            s: &mut TcpStream,
            buf: &mut Vec<u8>,
            queued: &mut std::collections::VecDeque<Frame>,
        ) -> xngin_rs::Map<Value> {
            loop {
                while let Some(f) = queued.pop_front() {
                    if f.typ == FT_AGENT_HELLO {
                        continue;
                    }
                    assert_eq!(f.typ, FT_CONTROL);
                    return Reader::new(&f.payload).kv_list().unwrap().into_iter().collect();
                }
                let mut tmp = [0u8; 1024];
                let n = tokio::time::timeout(Duration::from_secs(3), s.read(&mut tmp))
                    .await
                    .expect("timed out waiting for CONTROL frame")
                    .unwrap();
                assert!(n > 0, "worker conn closed unexpectedly");
                buf.extend_from_slice(&tmp[..n]);
                queued.extend(feed_max(buf, 65536).unwrap());
            }
        }

        let mut worker1 = connect_worker(xnap_addr).await;
        let mut buf1 = Vec::new();
        let mut q1 = std::collections::VecDeque::new();

        // 1. Failing origin triggers immediate `peer-down` push (no reload).
        let kv = read_next_control(&mut worker1, &mut buf1, &mut q1).await;
        assert_eq!(kv.get("op"), Some(&Value::Str("peer-down".into())));
        assert_eq!(kv.get("upstream"), Some(&Value::Str("corex_web".into())));
        assert_eq!(kv.get("server"), Some(&Value::Str("10.0.0.9:8080".into())));
        assert_eq!(kv.get("ttl"), Some(&Value::Uint(60)));

        // 2. A reloaded Angie worker connecting later immediately gets `peer-down` replayed.
        let mut worker2 = connect_worker(xnap_addr).await;
        let mut buf2 = Vec::new();
        let mut q2 = std::collections::VecDeque::new();
        let replay = read_next_control(&mut worker2, &mut buf2, &mut q2).await;
        assert_eq!(replay.get("op"), Some(&Value::Str("peer-down".into())));
        assert_eq!(replay.get("upstream"), Some(&Value::Str("corex_web".into())));
        assert_eq!(replay.get("server"), Some(&Value::Str("10.0.0.9:8080".into())));

        // 3. Recovering origin triggers `peer-up` push.
        status_code.store(200, Ordering::Relaxed);
        loop {
            let next = read_next_control(&mut worker1, &mut buf1, &mut q1).await;
            if next.get("op") == Some(&Value::Str("peer-up".into())) {
                assert_eq!(next.get("upstream"), Some(&Value::Str("corex_web".into())));
                assert_eq!(next.get("server"), Some(&Value::Str("10.0.0.9:8080".into())));
                break;
            }
        }

        srv_task.abort();
        origin_task.abort();
    }
}
