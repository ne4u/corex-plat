//! policy_bench — throughput/latency harness for the policy agent.
//!
//! Two modes:
//!
//!   local — build a PolicyAgent in-process from a bundle and time the
//!           decide pipeline (early_verdict + handle). No socket, no
//!           engine: the number you get is pure agent work, so this is
//!           the mode for profiling and A/B-ing pipeline changes.
//!
//!   wire  — speak XNAP to a live agent socket like an engine worker
//!           would: multiplexed NOTIFY streams, pipelined sids, per-sid
//!           latency. The number includes decode/socket/encode, so it
//!           answers "what can the deployed agent sustain".
//!
//! Examples:
//!
//!   cargo run --release --bin policy_bench -- \
//!       local --config ../data/angie/policy-agent.json --scenario mixed
//!
//!   cargo run --release --bin policy_bench -- \
//!       wire --addr unix:/run/xngin/policy.sock --conns 16 --inflight 64
//!
//! Scenarios: allow (GET, full allow path) · post (JSON body) ·
//! sqli (query attack — WAF deny under CRS) · response (http-response
//! stream) · banned-ip (ban-table deny; local mode only — wire mode has
//! no ban-injection path) · mixed (70% allow / 20% post / 10% sqli).
//!
//! Requests rotate over a --pool of source IPs so rate-limit keys and
//! ban tables see a realistic spread instead of one hot key.

use std::collections::{BTreeMap, HashMap};
use std::net::Ipv4Addr;
use std::process::exit;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UnixStream};

use policy_agent::agent::PolicyAgent;
use policy_agent::config::PolicyBundle;
use xngin_rs::proto::*;
use xngin_rs::{AgentHandler, Request, Value};

/// Dedicated client for the banned-ip scenario (local mode pre-bans it).
const BANNED_IP: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 66);

/// The most a frame's type/flags/sid/fid add to its payload in
/// `frame-len`, which max-frame-size bounds.
const FRAME_OVERHEAD: usize = 1 + 4 + 10 + 10;

fn usage() -> ! {
    eprintln!(
        "usage:\n\
         \x20 policy_bench local [--config PATH] [--events PATH] [common opts]\n\
         \x20 policy_bench wire --addr unix:/path|tcp:host:port [common opts]\n\
         \n\
         common opts:\n\
         \x20 --scenario NAME   allow|post|sqli|response|banned-ip|mixed\n\
         \x20                   (repeatable; default: allow)\n\
         \x20 --secs N          measurement duration (default 5)\n\
         \x20 --warmup N        unmeasured warmup (default 1)\n\
         \x20 --pool N          rotating src-ip count (default 256)\n\
         \x20 --pool-octet N    first src-ip octet (default 10; use a public\n\
         \x20                   octet like 8 so geoip lookups hit)\n\
         \x20 --body N          body bytes for post/response (default 512)\n\
         \x20 --var K=V         extra NOTIFY `vars` KVL entry (repeatable,\n\
         \x20                   e.g. --var waf_profile=default)\n\
         \n\
         local opts:\n\
         \x20 --config PATH     policy bundle (absent = empty bundle)\n\
         \x20 --events PATH     also write the event log (default: off)\n\
         \x20 --tasks N         worker tasks (default: cpu count)\n\
         \n\
         wire opts:\n\
         \x20 --addr ADDR       agent socket (required)\n\
         \x20 --conns N         parallel conns (default 8)\n\
         \x20 --inflight N      outstanding streams per conn (default 64)"
    );
    exit(2);
}

// ---------- args ----------

struct Args {
    local: bool,
    addr: String,
    config: Option<String>,
    events: Option<String>,
    scenarios: Vec<String>,
    tasks: usize,
    conns: usize,
    inflight: usize,
    secs: f64,
    warmup: f64,
    pool: usize,
    pool_octet: u8,
    body: usize,
    vars: Vec<(String, String)>,
}

fn parse_args() -> Args {
    let argv: Vec<String> = std::env::args().collect();
    if argv.len() < 2 {
        usage();
    }
    let mut a = Args {
        local: match argv[1].as_str() {
            "local" => true,
            "wire" => false,
            _ => usage(),
        },
        addr: String::new(),
        config: None,
        events: None,
        scenarios: Vec::new(),
        tasks: std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4),
        conns: 8,
        inflight: 64,
        secs: 5.0,
        warmup: 1.0,
        pool: 256,
        pool_octet: 10,
        body: 512,
        vars: Vec::new(),
    };
    let mut i = 2;
    while i < argv.len() {
        let next = |i: &mut usize| -> String {
            *i += 1;
            argv.get(*i).unwrap_or_else(|| usage()).clone()
        };
        match argv[i].as_str() {
            "--addr" => a.addr = next(&mut i),
            "--config" => a.config = Some(next(&mut i)),
            "--events" => a.events = Some(next(&mut i)),
            "--scenario" => a.scenarios.push(next(&mut i)),
            "--tasks" => a.tasks = next(&mut i).parse().unwrap_or_else(|_| usage()),
            "--conns" => a.conns = next(&mut i).parse().unwrap_or_else(|_| usage()),
            "--inflight" => a.inflight = next(&mut i).parse().unwrap_or_else(|_| usage()),
            "--secs" => a.secs = next(&mut i).parse().unwrap_or_else(|_| usage()),
            "--warmup" => a.warmup = next(&mut i).parse().unwrap_or_else(|_| usage()),
            "--pool" => a.pool = next(&mut i).parse().unwrap_or_else(|_| usage()),
            "--pool-octet" => a.pool_octet = next(&mut i).parse().unwrap_or_else(|_| usage()),
            "--body" => a.body = next(&mut i).parse().unwrap_or_else(|_| usage()),
            "--var" => {
                let kv = next(&mut i);
                let (k, v) = kv.split_once('=').unwrap_or_else(|| usage());
                a.vars.push((k.to_string(), v.to_string()));
            }
            _ => usage(),
        }
        i += 1;
    }
    if a.scenarios.is_empty() {
        a.scenarios.push("allow".into());
    }
    if !a.local && a.addr.is_empty() {
        usage();
    }
    a
}

// ---------- fixtures ----------

/// One synthetic request shape — shared between the in-process
/// (`make_request`) and wire (`encode_notify`) representations so both
/// modes drive the same traffic.
struct Fixture {
    name: &'static str,
    msg: &'static str,
    method: &'static str,
    uri: String,
    /// request headers (request stream) / response headers (response
    /// stream — request headers then ride the `req-headers` KVL).
    headers: Vec<(String, String)>,
    body: Arc<Vec<u8>>,
    resp_status: Option<u32>,
    /// Always use BANNED_IP instead of the rotating pool (local mode
    /// pre-bans it at setup).
    banned_src: bool,
}

fn browser_headers() -> Vec<(String, String)> {
    [
        ("host", "bench.local"),
        ("user-agent", "Mozilla/5.0 (X11; Linux x86_64) Firefox/133.0"),
        ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
        ("accept-language", "en-US,en;q=0.5"),
        ("accept-encoding", "gzip, deflate, br"),
        ("cookie", "session=0123456789abcdef0123456789abcdef; theme=dark"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

fn json_body(n: usize) -> Vec<u8> {
    b"{\"item\":\"widget\",\"qty\":3,\"note\":\"blue\"}"
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

fn fixture(name: &str, body_len: usize) -> Fixture {
    match name {
        "allow" => Fixture {
            name: "allow",
            msg: "http-request",
            method: "GET",
            uri: "/static/app.js?ver=1.2.3".into(),
            headers: browser_headers(),
            body: Vec::new().into(),
            resp_status: None,
            banned_src: false,
        },
        "post" => {
            let mut headers = browser_headers();
            headers.push(("content-type".into(), "application/json".into()));
            headers.push(("content-length".into(), body_len.to_string()));
            Fixture {
                name: "post",
                msg: "http-request",
                method: "POST",
                uri: "/api/v1/orders?cart=42".into(),
                headers,
                body: json_body(body_len).into(),
                resp_status: None,
                banned_src: false,
            }
        }
        "sqli" => Fixture {
            name: "sqli",
            msg: "http-request",
            method: "GET",
            uri: "/search?q=1%27%20OR%20%271%27%3D%271".into(),
            headers: browser_headers(),
            body: Vec::new().into(),
            resp_status: None,
            banned_src: false,
        },
        "response" => Fixture {
            name: "response",
            msg: "http-response",
            method: "GET",
            uri: "/index.html".into(),
            // content-type and content-length: see field_kvs
            headers: vec![("server".into(), "bench-upstream".into())],
            body: b"<html><body>ok</body></html>"
                .iter()
                .copied()
                .cycle()
                .take(body_len)
                .collect::<Vec<u8>>()
                .into(),
            resp_status: Some(200),
            banned_src: false,
        },
        "banned-ip" => Fixture {
            name: "banned-ip",
            msg: "http-request",
            method: "GET",
            uri: "/static/app.js?ver=1.2.3".into(),
            headers: browser_headers(),
            body: Vec::new().into(),
            resp_status: None,
            banned_src: true,
        },
        other => {
            eprintln!("unknown scenario '{other}'");
            usage();
        }
    }
}

/// `--scenario` list → per-request rotation. `mixed` expands to a
/// deterministic 7:2:1 schedule; anything else stays a single-entry
/// rotation.
fn expand_scenarios(names: &[String], body_len: usize, local: bool) -> Vec<Fixture> {
    let mut out = Vec::new();
    for n in names {
        if n == "mixed" {
            for f in [
                "allow", "allow", "allow", "allow", "allow", "allow", "allow",
                "post", "post", "sqli",
            ] {
                out.push(fixture(f, body_len));
            }
        } else {
            if !local && n == "banned-ip" {
                eprintln!("scenario 'banned-ip' needs local mode (no wire-side ban injection)");
                usage();
            }
            out.push(fixture(n, body_len));
        }
    }
    out
}

fn pool_ip(i: usize, octet: u8) -> Ipv4Addr {
    Ipv4Addr::new(octet, (i >> 16) as u8, (i >> 8) as u8, i as u8)
}

/// The `vars` KVL an engine fills from xngin_var — listener/backend
/// routing context plus user `--var` extras (waf_profile, api_armor…).
fn vars_kvl(extra: &[(String, String)]) -> Vec<(String, Value)> {
    let mut v: Vec<(String, Value)> = [
        ("listener_id", "1"),
        ("listener_name", "bench"),
        ("backend_id", "1"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), Value::Str(v.to_string())))
    .collect();
    for (k, val) in extra {
        v.push((k.clone(), Value::Str(val.clone())));
    }
    v
}

/// Fields every fixture carries — mirrored in encode_notify for the
/// wire form.
fn field_kvs(fx: &Fixture, ip: Ipv4Addr, seq: u64, extra: &[(String, String)]) -> Vec<(String, Value)> {
    let mut kvs = vec![
        ("src-ip".into(), Value::Ipv4(ip)),
        ("src-port".into(), Value::Uint(40_000 + seq % 20_000)),
        ("dst-ip".into(), Value::Ipv4(Ipv4Addr::new(192, 0, 2, 1))),
        ("dst-port".into(), Value::Uint(443)),
        ("uri".into(), Value::Str(fx.uri.clone())),
        ("method".into(), Value::Str(fx.method.into())),
        ("host".into(), Value::Str("bench.local".into())),
        ("http-version".into(), Value::Str("1.1".into())),
        ("ja4".into(), Value::Str("t13d1516h2_8af36bd11f42_ab1cd2ef3".into())),
        ("request-id".into(), Value::Str(format!("{seq:016x}"))),
        ("vars".into(), Value::Kvl(vars_kvl(extra))),
    ];
    if let Some(status) = fx.resp_status {
        kvs.push(("status".into(), Value::Str(status.to_string())));
        // request headers the engine replays on response streams
        let req_headers: Vec<(String, Value)> = browser_headers()
            .into_iter()
            .map(|(k, v)| (k, Value::Str(v)))
            .collect();
        kvs.push(("req-headers".into(), Value::Kvl(req_headers)));
        // own fields on the wire, never in the response `headers`
        kvs.push(("content-type".into(), Value::Str("text/html; charset=utf-8".into())));
        kvs.push(("content-length".into(), Value::Uint(fx.body.len() as u64)));
    }
    kvs
}

/// In-process Request — same shape build_request() produces on the
/// socket path (`headers` KVL → req.headers, everything else fields).
fn make_request(fx: &Fixture, ip: Ipv4Addr, seq: u64, extra: &[(String, String)]) -> Request {
    let mut req = Request {
        msg: fx.msg.into(),
        ..Default::default()
    };
    for (k, v) in field_kvs(fx, ip, seq, extra) {
        req.fields.insert(k, v);
    }
    for (k, v) in &fx.headers {
        req.headers.entry(k.clone()).or_default().push(v.clone());
    }
    req.body = (*fx.body).clone();
    req
}

/// NOTIFY payload (msg name + kvs) for the wire form.
fn encode_notify(fx: &Fixture, ip: Ipv4Addr, seq: u64, extra: &[(String, String)]) -> Vec<u8> {
    let mut p = Vec::with_capacity(512);
    enc_varint(&mut p, fx.msg.len() as u64);
    p.extend_from_slice(fx.msg.as_bytes());
    for (k, v) in field_kvs(fx, ip, seq, extra) {
        enc_kv(&mut p, &k, &v);
    }
    let headers: Vec<(String, Value)> = fx
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), Value::Str(v.clone())))
        .collect();
    enc_kv(&mut p, "headers", &Value::Kvl(headers));
    p
}

// ---------- stats ----------

#[derive(Default)]
struct Stats {
    n: u64,
    lat_ns: Vec<u64>,
    by_scenario: BTreeMap<&'static str, Vec<u64>>,
    actions: HashMap<String, u64>,
}

impl Stats {
    fn record(&mut self, scenario: &'static str, action: &str, ns: u64) {
        self.n += 1;
        self.lat_ns.push(ns);
        self.by_scenario.entry(scenario).or_default().push(ns);
        *self.actions.entry(action.to_string()).or_default() += 1;
    }

    fn merge(&mut self, other: Stats) {
        self.n += other.n;
        self.lat_ns.extend(other.lat_ns);
        for (k, v) in other.by_scenario {
            self.by_scenario.entry(k).or_default().extend(v);
        }
        for (k, v) in other.actions {
            *self.actions.entry(k).or_default() += v;
        }
    }
}

fn pct(sorted: &[u64], p: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * p).round() as usize;
    sorted[idx.min(sorted.len() - 1)] as f64 / 1_000.0 // ns → µs
}

fn print_lat(label: &str, sorted: &[u64], elapsed: f64) {
    let n = sorted.len();
    println!(
        "  {label:<12} n={n}  rps={:.0}  min={:.1} p50={:.1} p90={:.1} p99={:.1} p999={:.1} max={:.1} (µs)",
        n as f64 / elapsed,
        sorted.first().copied().unwrap_or(0) as f64 / 1_000.0,
        pct(sorted, 0.50),
        pct(sorted, 0.90),
        pct(sorted, 0.99),
        pct(sorted, 0.999),
        sorted.last().copied().unwrap_or(0) as f64 / 1_000.0,
    );
}

fn report(s: &mut Stats, elapsed: f64) {
    s.lat_ns.sort_unstable();
    println!();
    println!("{} verdicts in {elapsed:.2}s = {:.0} rps", s.n, s.n as f64 / elapsed);
    let mut acts: Vec<_> = s.actions.iter().collect();
    acts.sort_by(|a, b| a.0.cmp(b.0));
    let acts: Vec<String> = acts.iter().map(|(k, v)| format!("{k}={v}")).collect();
    println!("actions: {}", acts.join("  "));
    print_lat("all", &s.lat_ns, elapsed);
    if s.by_scenario.len() > 1 {
        for (name, lat) in &mut s.by_scenario {
            lat.sort_unstable();
            print_lat(name, lat, elapsed);
        }
    }
}

// ---------- local mode ----------

async fn run_local(a: &Args) -> anyhow::Result<()> {
    let bundle = match &a.config {
        Some(p) => PolicyBundle::load(std::path::Path::new(p))?,
        None => {
            eprintln!("no --config: running an empty bundle (most stages no-op)");
            PolicyBundle::default()
        }
    };
    println!(
        "bundle v{}: rules={} rate_limits={} waf_profiles={} lists={} health_checks={}",
        bundle.version,
        bundle.security_rules.len(),
        bundle.rate_limits.len(),
        bundle.waf_profiles.len(),
        bundle.lists.len(),
        bundle.health_checks.len(),
    );
    let agent = Arc::new(PolicyAgent::new(bundle, a.events.as_deref())?);
    let fixtures = expand_scenarios(&a.scenarios, a.body, true);
    if fixtures.iter().any(|f| f.banned_src) {
        agent.ban_ip(BANNED_IP.into(), Duration::from_secs(3600));
    }
    let fixtures = Arc::new(fixtures);
    let vars = Arc::new(a.vars.clone());
    let warm = Duration::from_secs_f64(a.warmup);
    let dur = Duration::from_secs_f64(a.secs);
    let nsched = fixtures.len();

    let mut tasks = Vec::new();
    for _ in 0..a.tasks {
        let agent = Arc::clone(&agent);
        let fixtures = Arc::clone(&fixtures);
        let vars = Arc::clone(&vars);
        // ring = pool × scenarios prebuilt requests per task — bounded
        // so a giant --pool can't turn the cache into an OOM.
        let pool = a.pool.clamp(1, 4096);
        let octet = a.pool_octet;
        tasks.push(tokio::spawn(async move {
            // A ring of prebuilt requests: request construction stays
            // off the measured path, ips still rotate over the pool.
            let ring_len = pool * nsched;
            let ring: Vec<(&'static str, Request)> = (0..ring_len)
                .map(|i| {
                    let fx = &fixtures[i % nsched];
                    let ip = if fx.banned_src { BANNED_IP } else { pool_ip(i % pool, octet) };
                    (fx.name, make_request(fx, ip, i as u64, &vars))
                })
                .collect();
            // warmup — same work, no samples kept
            let until = Instant::now() + warm;
            let mut i = 0usize;
            while Instant::now() < until {
                let req = &ring[i % ring_len].1;
                let _ = match agent.early_verdict(req).await {
                    Some(v) => v,
                    None => agent.handle(req).await,
                };
                i += 1;
            }
            // measured
            let mut st = Stats::default();
            let until = Instant::now() + dur;
            while Instant::now() < until {
                let (name, req) = &ring[i % ring_len];
                let t0 = Instant::now();
                let v = match agent.early_verdict(req).await {
                    Some(v) => v,
                    None => agent.handle(req).await,
                };
                st.record(name, &v.action, t0.elapsed().as_nanos() as u64);
                i += 1;
            }
            st
        }));
    }
    let t0 = Instant::now();
    let mut total = Stats::default();
    for t in tasks {
        total.merge(t.await?);
    }
    let el = t0.elapsed().as_secs_f64();
    println!("local: tasks={} pool={} body={}B", a.tasks, a.pool, a.body);
    report(&mut total, el);
    Ok(())
}

// ---------- wire mode ----------

/// [`Frame::marshal`] from a borrowed payload — the NOTIFY/BODY bytes
/// are pre-encoded per fixture, only headers get rewritten per stream.
fn push_frame(out: &mut Vec<u8>, typ: u8, flags: u32, sid: u64, fid: u64, payload: &[u8]) {
    let vlen = |v: u64| (u64::BITS - v.leading_zeros()).max(1).div_ceil(7) as usize;
    enc_varint(out, (1 + 4 + vlen(sid) + vlen(fid) + payload.len()) as u64);
    out.push(typ);
    out.extend_from_slice(&flags.to_be_bytes());
    enc_varint(out, sid);
    enc_varint(out, fid);
    out.extend_from_slice(payload);
}

/// ENGINE_HELLO → AGENT_HELLO; returns the conn's negotiated
/// max-frame-size.
async fn handshake<W: AsyncWriteExt + Unpin, R: AsyncReadExt + Unpin>(
    wr: &mut W,
    rd: &mut R,
    buf: &mut Vec<u8>,
) -> u32 {
    let mut p = Vec::new();
    enc_kv(&mut p, "version", &Value::Uint(VERSION as u64));
    enc_kv(&mut p, "max-frame-size", &Value::Uint(DEFAULT_MAX_FRAME as u64));
    wr.write_all(&Frame::new(FT_ENGINE_HELLO, 0, 0, 0, p).marshal())
        .await
        .unwrap();
    let mut tmp = [0u8; 4096];
    loop {
        let n = rd.read(&mut tmp).await.unwrap();
        assert!(n > 0, "agent closed the conn before AGENT_HELLO");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(f) = feed(buf).unwrap().into_iter().find(|f| f.typ == FT_AGENT_HELLO) {
            let agent = f.kvs().unwrap().into_iter().find_map(|(k, v)| match v {
                Value::Uint(n) if k == "max-frame-size" => Some(n),
                _ => None,
            });
            return agent.map_or(DEFAULT_MAX_FRAME, |x| x.min(DEFAULT_MAX_FRAME as u64) as u32);
        }
    }
}

/// One scenario's wire form: a NOTIFY payload per pool ip plus the
/// optional body, pre-chunked within the negotiated max-frame-size.
struct Prepared {
    name: &'static str,
    payloads: Vec<Vec<u8>>,
    body: Arc<Vec<u8>>,
    chunk: usize,
}

impl Prepared {
    /// Append this scenario's frames for `sid` to `out`; `seq` selects
    /// the src-ip variant.
    fn push(&self, out: &mut Vec<u8>, sid: u64, seq: u64) {
        let payload = &self.payloads[seq as usize % self.payloads.len()];
        let flags = if self.body.is_empty() { FL_FIN } else { FL_NOTIFY_HAS_BODY };
        push_frame(out, FT_NOTIFY, flags, sid, 0, payload);
        if !self.body.is_empty() {
            let n = self.body.len().div_ceil(self.chunk);
            for (i, part) in self.body.chunks(self.chunk).enumerate() {
                let fl = if i + 1 == n { FL_BODY_LAST | FL_FIN } else { 0 };
                push_frame(out, FT_BODY, fl, sid, i as u64 + 1, part);
            }
        }
    }
}

/// First KV of a verdict payload is `action` (Verdict::marshal order).
fn action_of(f: &Frame) -> String {
    match Reader::new(&f.payload).kv() {
        Ok((k, Value::Str(s))) if k == "action" => s,
        _ => "?".into(),
    }
}

/// One conn: the writer keeps `inflight` streams outstanding (woken by
/// the reader on verdicts); the reader times each sid send→verdict.
async fn run_conn<WH, RH>(
    mut wr: WH,
    mut rd: RH,
    inflight: usize,
    stop: Duration,
    scenarios: Arc<Vec<Prepared>>,
    schedule: Arc<Vec<usize>>,
    results: Arc<Mutex<Stats>>,
) where
    WH: AsyncWriteExt + Unpin + Send + 'static,
    RH: AsyncReadExt + Unpin + Send + 'static,
{
    let mut buf = Vec::new();
    let max_frame = handshake(&mut wr, &mut rd, &mut buf).await;
    let chunk = (max_frame as usize).saturating_sub(FRAME_OVERHEAD);
    // chunk was used at Prepared build time with the negotiated size —
    // rebuild if the conn's cap is smaller.
    let scenarios = if scenarios.iter().any(|s| s.chunk != chunk) {
        // same payloads; only the body chunking changes
        let v: Vec<Prepared> = scenarios
            .iter()
            .map(|s| Prepared {
                name: s.name,
                payloads: s.payloads.clone(),
                body: s.body.clone(),
                chunk,
            })
            .collect();
        Arc::new(v)
    } else {
        scenarios
    };

    let outstanding = Arc::new(AtomicU64::new(0));
    let wake = Arc::new(tokio::sync::Notify::new());
    let pending: Arc<Mutex<HashMap<u64, (Instant, usize)>>> =
        Arc::new(Mutex::new(HashMap::new()));
    // The reader exits once the writer is done AND every sent sid got
    // its verdict — a conn never closes on its own, so this drains the
    // run instead of sitting on the backstop timeout.
    let writer_done = Arc::new(AtomicU64::new(0));

    let wtask = {
        let outstanding = outstanding.clone();
        let wake = wake.clone();
        let pending = pending.clone();
        let writer_done = writer_done.clone();
        let scenarios = scenarios.clone();
        let schedule = schedule.clone();
        tokio::spawn(async move {
            let mut sid = 1u64;
            let mut seq = 0u64;
            let mut batch = Vec::new();
            let deadline = Instant::now() + stop;
            loop {
                let need = inflight as u64 - outstanding.load(Ordering::Relaxed);
                if need == 0 {
                    tokio::select! {
                        _ = wake.notified() => {}
                        _ = tokio::time::sleep_until(deadline.into()) => break,
                    }
                    continue;
                }
                if Instant::now() >= deadline {
                    break;
                }
                let sent = Instant::now();
                {
                    let mut p = pending.lock().unwrap();
                    for _ in 0..need {
                        let scen = schedule[seq as usize % schedule.len()];
                        scenarios[scen].push(&mut batch, sid, seq);
                        p.insert(sid, (sent, scen));
                        sid += 2;
                        seq += 1;
                    }
                }
                outstanding.fetch_add(need, Ordering::Relaxed);
                if wr.write_all(&batch).await.is_err() {
                    break;
                }
                batch.clear();
            }
            writer_done.store(1, Ordering::Release);
        })
    };

    let mut tmp = [0u8; 64 * 1024];
    let reader = async {
        loop {
            if writer_done.load(Ordering::Acquire) == 1
                && pending.lock().unwrap().is_empty()
            {
                break;
            }
            match tokio::time::timeout(Duration::from_millis(200), rd.read(&mut tmp)).await {
                Err(_) => continue, // poll the done/drained condition
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(n)) => {
                    buf.extend_from_slice(&tmp[..n]);
                    let fs = match feed(&mut buf) {
                        Ok(f) => f,
                        Err(_) => break,
                    };
                    let mut st = results.lock().unwrap();
                    for f in fs {
                        if f.typ != FT_VERDICT {
                            continue;
                        }
                        outstanding.fetch_sub(1, Ordering::Relaxed);
                        wake.notify_one();
                        if let Some((sent, scen)) =
                            pending.lock().unwrap().remove(&f.sid)
                        {
                            st.record(
                                scenarios[scen].name,
                                &action_of(&f),
                                sent.elapsed().as_nanos() as u64,
                            );
                        }
                    }
                }
            }
        }
    };
    let _ = tokio::time::timeout(stop + Duration::from_secs(5), reader).await;
    wtask.abort();
}

async fn run_wire(a: &Args) -> anyhow::Result<()> {
    let fixtures = expand_scenarios(&a.scenarios, a.body, false);
    let pool = a.pool.clamp(1, 1024);
    // Payloads are encoded once per pool ip; BODY chunking is finalized
    // per conn at handshake time (Prepared::push uses s.chunk).
    let chunk = DEFAULT_MAX_FRAME as usize - FRAME_OVERHEAD;
    let scenarios: Vec<Prepared> = fixtures
        .iter()
        .map(|fx| Prepared {
            name: fx.name,
            payloads: (0..pool)
                .map(|i| encode_notify(fx, pool_ip(i, a.pool_octet), i as u64, &a.vars))
                .collect(),
            body: fx.body.clone(),
            chunk,
        })
        .collect();
    let schedule: Vec<usize> = (0..scenarios.len()).collect();
    let scenarios = Arc::new(scenarios);
    let schedule = Arc::new(schedule);
    let results = Arc::new(Mutex::new(Stats::default()));
    let stop = Duration::from_secs_f64(a.warmup + a.secs);

    // Warmup shares the run — its samples are dropped by splitting
    // results at the boundary.
    let mut tasks = Vec::new();
    for _ in 0..a.conns {
        let addr = a.addr.clone();
        let scenarios = scenarios.clone();
        let schedule = schedule.clone();
        let results = results.clone();
        let inflight = a.inflight;
        tasks.push(tokio::spawn(async move {
            if let Some(host) = addr.strip_prefix("tcp:") {
                let s = TcpStream::connect(host).await.unwrap();
                let _ = s.set_nodelay(true);
                let (rd, wr) = tokio::io::split(s);
                run_conn(wr, rd, inflight, stop, scenarios, schedule, results).await;
            } else {
                let path = addr.strip_prefix("unix:").unwrap();
                let s = UnixStream::connect(path).await.unwrap();
                let (rd, wr) = tokio::io::split(s);
                run_conn(wr, rd, inflight, stop, scenarios, schedule, results).await;
            }
        }));
    }
    // drop warmup samples at the boundary, then let the run finish
    tokio::time::sleep(Duration::from_secs_f64(a.warmup)).await;
    let t0 = Instant::now();
    *results.lock().unwrap() = Stats::default();
    for t in tasks {
        let _ = t.await;
    }
    let el = t0.elapsed().as_secs_f64();
    let mut s = std::mem::take(&mut *results.lock().unwrap());
    println!(
        "wire: {} conns inflight={} pool={} body={}B -> {}",
        a.conns, a.inflight, pool, a.body, a.addr
    );
    report(&mut s, el);
    Ok(())
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> anyhow::Result<()> {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "warn".into()),
        )
        .try_init();
    let a = parse_args();
    if a.local {
        run_local(&a).await
    } else {
        run_wire(&a).await
    }
}
