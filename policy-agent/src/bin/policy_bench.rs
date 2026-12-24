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
//! Scenarios: allow (GET, full allow path) · browser (the same with the
//! headers and TLS/HTTP2 fields of a real browser) · post (JSON body) ·
//! sqli (query attack — WAF deny under CRS) · response (http-response
//! stream) · banned-ip (ban-table deny; local mode only — wire mode has
//! no ban-injection path) · mixed (70% allow / 20% post / 10% sqli).
//!
//! Requests rotate over a --pool of source IPs so rate-limit keys and
//! ban tables see a realistic spread instead of one hot key. Every request
//! has a request-id of its own, as behind an engine: tables keyed by it
//! would look free with repeated ones. --follow adds the response stream
//! that an engine opens for an allowed request, with the same request-id.
//! `--var proxy=angie-1 --var unique_id=` sends what the generated config
//! does; in local mode the response then has the ID of the verdict.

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
use xngin_rs::{AgentHandler, Request, Text, Value, Verdict};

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
         \x20 --scenario NAME   allow|browser|post|sqli|response|banned-ip|mixed\n\
         \x20                   (repeatable; default: allow)\n\
         \x20 --secs N          measurement duration (default 5)\n\
         \x20 --warmup N        unmeasured warmup (default 1)\n\
         \x20 --pool N          rotating src-ip count (default 256)\n\
         \x20 --pool-octet N    first src-ip octet (default 10; use a public\n\
         \x20                   octet like 8 so geoip lookups hit)\n\
         \x20 --body N          body bytes for post/response (default 512)\n\
         \x20 --follow KIND     after each allow, the response stream of that\n\
         \x20                   request: tap (async) | held\n\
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
    follow: Option<&'static str>,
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
        follow: None,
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
            "--follow" => {
                a.follow = match next(&mut i).as_str() {
                    "tap" => Some("tap"),
                    "held" => Some("held"),
                    _ => usage(),
                }
            }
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
    /// what the engine adds for a TLS/HTTP2 client
    fields: &'static [(&'static str, &'static str)],
    body: Arc<Vec<u8>>,
    resp_status: Option<u32>,
    /// A response tap: the client does not wait for it.
    tap: bool,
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

/// What Chrome sends for a page.
fn chrome_headers() -> Vec<(String, String)> {
    [
        ("host", "bench.local"),
        ("sec-ch-ua", "\"Google Chrome\";v=\"131\", \"Chromium\";v=\"131\", \"Not_A Brand\";v=\"24\""),
        ("sec-ch-ua-mobile", "?0"),
        ("sec-ch-ua-platform", "\"macOS\""),
        ("upgrade-insecure-requests", "1"),
        (
            "user-agent",
            "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36",
        ),
        (
            "accept",
            "text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8",
        ),
        ("sec-fetch-site", "same-origin"),
        ("sec-fetch-mode", "navigate"),
        ("sec-fetch-user", "?1"),
        ("sec-fetch-dest", "document"),
        ("referer", "https://bench.local/catalog?page=3"),
        ("accept-encoding", "gzip, deflate, br, zstd"),
        ("accept-language", "en-US,en;q=0.9"),
        ("cookie", "session=0123456789abcdef0123456789abcdef; theme=dark; _ga=GA1.1.1234567890.1700000000"),
        ("priority", "u=0, i"),
    ]
    .iter()
    .map(|(k, v)| (k.to_string(), v.to_string()))
    .collect()
}

const CHROME_FIELDS: &[(&str, &str)] = &[
    ("scheme", "https"),
    ("tls-version", "TLSv1.3"),
    ("alpn", "h2"),
    ("ja4h", "ge20cr14enus_a1b2c3d4e5f6_0123456789ab_ba9876543210"),
    ("h2-fp", "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"),
];

/// As the engine names a request: `<connection>-<sequence>`. Always as long
/// as [`ID_SLOT`].
fn request_id(conn: u64, n: u64) -> String {
    format!("{}-{}", 1_000_000 + conn, 1_000_000_000 + n)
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
            fields: &[],
            resp_status: None,
            tap: false,
            banned_src: false,
        },
        "browser" => Fixture {
            name: "browser",
            uri: "/products/blue-widget?ref=nav&utm_source=mail".into(),
            headers: chrome_headers(),
            fields: CHROME_FIELDS,
            ..fixture("allow", body_len)
        },
        "held" => Fixture { name: "held", ..fixture("response", body_len) },
        // no body: the agent stops the copy at the NOTIFY unless it scans
        "tap" => Fixture { name: "tap", tap: true, ..fixture("response", 0) },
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
                fields: &[],
                resp_status: None,
                tap: false,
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
            fields: &[],
            resp_status: None,
            tap: false,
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
            fields: &[],
            resp_status: Some(200),
            tap: false,
            banned_src: false,
        },
        "banned-ip" => Fixture {
            name: "banned-ip",
            msg: "http-request",
            method: "GET",
            uri: "/static/app.js?ver=1.2.3".into(),
            headers: browser_headers(),
            body: Vec::new().into(),
            fields: &[],
            resp_status: None,
            tap: false,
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
fn vars_kvl(extra: &[(String, String)]) -> Vec<(Text, Value)> {
    let mut v: Vec<(Text, Value)> = [
        ("listener_id", "1"),
        ("listener_name", "bench"),
        ("backend_id", "1"),
    ]
    .map(|(k, v)| (k.into(), Value::Str(v.into())))
    .into();
    for (k, val) in extra {
        v.push((k.clone().into(), Value::Str(val.clone().into())));
    }
    v
}

/// With `--var unique_id=`, the response brings back what the verdict said,
/// as with `xngin_var unique_id "$xngin_unique_id";`.
fn return_unique_id(resp: &mut Request, v: &Verdict) {
    let Some(Value::Kvl(vars)) = resp.fields.get_mut("vars") else { return };
    let var = vars.iter_mut().find(|(k, _)| k.as_str() == "unique_id");
    let uid = v.vars.iter().find(|(k, _)| k.as_str() == "unique_id");
    if let (Some((_, var)), Some((_, uid))) = (var, uid) {
        *var = Value::Str(uid.clone());
    }
}

/// Fields every fixture carries — mirrored in encode_notify for the
/// wire form.
fn field_kvs(
    fx: &Fixture,
    ip: Ipv4Addr,
    seq: u64,
    id: &str,
    extra: &[(String, String)],
) -> Vec<(Text, Value)> {
    let mut kvs = vec![
        ("src-ip".into(), Value::Ipv4(ip)),
        ("src-port".into(), Value::Uint(40_000 + seq % 20_000)),
        ("dst-ip".into(), Value::Ipv4(Ipv4Addr::new(192, 0, 2, 1))),
        ("dst-port".into(), Value::Uint(443)),
        ("uri".into(), Value::Str(fx.uri.clone().into())),
        ("method".into(), Value::Str(fx.method.into())),
        ("host".into(), Value::Str("bench.local".into())),
        ("http-version".into(), Value::Str("1.1".into())),
        ("ja4".into(), Value::Str("t13d1516h2_8af36bd11f42_ab1cd2ef3".into())),
        ("request-id".into(), Value::Str(id.to_string().into())),
        ("vars".into(), Value::Kvl(vars_kvl(extra))),
    ];
    kvs.extend(fx.fields.iter().map(|(k, v)| (k.to_string().into(), Value::Str(v.to_string().into()))));
    if let Some(status) = fx.resp_status {
        kvs.push(("status".into(), Value::Uint(status.into())));
        // request headers the engine replays on response streams
        let req_headers = browser_headers()
            .into_iter()
            .map(|(k, v)| (k.into(), Value::Str(v.into())))
            .collect();
        kvs.push(("req-headers".into(), Value::Kvl(req_headers)));
        // own fields on the wire, never in the response `headers`
        kvs.push(("content-type".into(), Value::Str("text/html; charset=utf-8".into())));
        kvs.push(("content-length".into(), Value::Uint(fx.body.len() as u64)));
    }
    kvs
}

/// In-process Request — same shape read_request() produces on the
/// socket path (`headers` KVL → req.headers, everything else fields).
fn make_request(fx: &Fixture, ip: Ipv4Addr, seq: u64, extra: &[(String, String)]) -> Request {
    let mut req = Request {
        msg: fx.msg.into(),
        async_mode: fx.tap,
        ..Default::default()
    };
    for (k, v) in field_kvs(fx, ip, seq, "", extra) {
        req.fields.insert(k, v);
    }
    for (k, v) in &fx.headers {
        req.headers.entry(k.clone().into()).or_default().push(v.clone().into());
    }
    req.body = (*fx.body).clone();
    req
}

/// NOTIFY payload (msg name + kvs) for the wire form.
fn encode_notify(fx: &Fixture, ip: Ipv4Addr, id: &str, extra: &[(String, String)]) -> Vec<u8> {
    let mut p = Vec::with_capacity(512);
    enc_varint(&mut p, fx.msg.len() as u64);
    p.extend_from_slice(fx.msg.as_bytes());
    for (k, v) in field_kvs(fx, ip, 0, id, extra) {
        enc_kv(&mut p, &k, &v);
    }
    let headers = fx
        .headers
        .iter()
        .map(|(k, v)| (k.clone().into(), Value::Str(v.clone().into())))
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

/// One stream, as the server runs it: `early_verdict` only sees streams
/// with a body.
async fn decide(agent: &PolicyAgent, req: &Request, name: &'static str, st: &mut Stats) -> Verdict {
    let t0 = Instant::now();
    let early = match req.body.is_empty() {
        true => None,
        false => agent.early_verdict(req).await,
    };
    let v = match early {
        Some(v) => v,
        None => agent.handle(req).await,
    };
    st.record(name, &v.action, t0.elapsed().as_nanos() as u64);
    v
}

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
    let follow = Arc::new(a.follow.map(|name| fixture(name, a.body)));

    let mut tasks = Vec::new();
    for task in 0..a.tasks as u64 {
        let follow = Arc::clone(&follow);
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
            let mut ring: Vec<(&'static str, Request, Option<Request>)> = (0..ring_len)
                .map(|i| {
                    let fx = &fixtures[i % nsched];
                    let ip = if fx.banned_src { BANNED_IP } else { pool_ip(i % pool, octet) };
                    let resp = follow.as_ref().as_ref().map(|fx| make_request(fx, ip, i as u64, &vars));
                    (fx.name, make_request(fx, ip, i as u64, &vars), resp)
                })
                .collect();
            let mut st = Stats::default();
            // warmup — same work, its samples are dropped
            let mut n = 0u64;
            for (until, warmup) in [(Instant::now() + warm, true), (Instant::now() + warm + dur, false)] {
                while Instant::now() < until {
                    let (name, req, resp) = &mut ring[n as usize % ring_len];
                    let id = request_id(task, n);
                    n += 1;
                    req.fields.insert("request-id".into(), Value::Str(id.clone().into()));
                    let v = decide(&agent, req, name, &mut st).await;
                    if let (Some(resp), "allow") = (resp, v.action.as_str()) {
                        resp.fields.insert("request-id".into(), Value::Str(id.into()));
                        return_unique_id(resp, &v);
                        let name = if resp.async_mode { "tap" } else { "held" };
                        decide(&agent, resp, name, &mut st).await;
                    }
                }
                if warmup {
                    st = Stats::default();
                }
            }
            st
        }));
    }
    let mut total = Stats::default();
    for t in tasks {
        total.merge(t.await?);
    }
    let el = dur.as_secs_f64();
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

/// Placeholders in a prepared NOTIFY, for the values of each stream.
const ID_SLOT: &str = "9999999-9999999999";
const IP_SLOT: Ipv4Addr = Ipv4Addr::new(251, 252, 253, 254);

/// One scenario's wire form: its NOTIFY payload plus the optional body,
/// pre-chunked within the negotiated max-frame-size.
#[derive(Clone)]
struct Prepared {
    name: &'static str,
    payload: Vec<u8>,
    /// where the src-ip and the request-id are in `payload`
    ip_at: usize,
    id_at: usize,
    tap: bool,
    body: Arc<Vec<u8>>,
    chunk: usize,
}

impl Prepared {
    fn new(fx: &Fixture, chunk: usize, vars: &[(String, String)]) -> Self {
        let payload = encode_notify(fx, IP_SLOT, ID_SLOT, vars);
        let find = |slot: &[u8]| payload.windows(slot.len()).position(|w| w == slot).unwrap();
        let (ip_at, id_at) = (find(&IP_SLOT.octets()), find(ID_SLOT.as_bytes()));
        Self { name: fx.name, payload, ip_at, id_at, tap: fx.tap, body: fx.body.clone(), chunk }
    }

    /// Append this scenario's frames for `sid` to `out`.
    fn push(&self, out: &mut Vec<u8>, sid: u64, ip: Ipv4Addr, id: &str) {
        let mut flags = if self.body.is_empty() { FL_FIN } else { FL_NOTIFY_HAS_BODY };
        if self.tap {
            flags |= FL_NOTIFY_ASYNC;
        }
        push_frame(out, FT_NOTIFY, flags, sid, 0, &self.payload);
        let start = out.len() - self.payload.len();
        out[start + self.ip_at..][..4].copy_from_slice(&ip.octets());
        out[start + self.id_at..][..ID_SLOT.len()].copy_from_slice(id.as_bytes());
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
        Ok((k, Value::Str(s))) if k == "action" => s.into_string(),
        _ => "?".into(),
    }
}

/// What every conn of a wire run does.
#[derive(Clone)]
struct Load {
    inflight: usize,
    stop: Duration,
    pool: usize,
    octet: u8,
    /// Sent in turn, but for the last one when there is a `follow`.
    scenarios: Arc<Vec<Prepared>>,
    /// Index of the response stream that follows an allowed request.
    follow: Option<usize>,
    results: Arc<Mutex<Stats>>,
}

/// sid → sent at, scenario, number of its request
type Pending = HashMap<u64, (Instant, usize, u64)>;

/// One conn: the writer keeps `inflight` streams outstanding (woken by
/// the reader on verdicts); the reader times each sid send→verdict.
async fn run_conn<WH, RH>(mut wr: WH, mut rd: RH, conn: u64, load: Load)
where
    WH: AsyncWriteExt + Unpin + Send + 'static,
    RH: AsyncReadExt + Unpin + Send + 'static,
{
    let Load { inflight, stop, pool, octet, scenarios, follow, results } = load;
    let mut buf = Vec::new();
    let max_frame = handshake(&mut wr, &mut rd, &mut buf).await;
    let chunk = (max_frame as usize).saturating_sub(FRAME_OVERHEAD);
    // chunk was used at Prepared build time with the negotiated size —
    // rebuild if the conn's cap is smaller.
    let scenarios = if scenarios.iter().any(|s| s.chunk != chunk) {
        // same payloads; only the body chunking changes
        Arc::new(scenarios.iter().map(|s| Prepared { chunk, ..s.clone() }).collect())
    } else {
        scenarios
    };

    let outstanding = Arc::new(AtomicU64::new(0));
    let wake = Arc::new(tokio::sync::Notify::new());
    let pending: Arc<Mutex<Pending>> = Arc::default();
    // allowed requests whose response stream is due
    let due: Arc<Mutex<Vec<u64>>> = Arc::default();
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
        let due = due.clone();
        tokio::spawn(async move {
            let turns = scenarios.len() - follow.iter().count();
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
                    let mut due = due.lock().unwrap();
                    for _ in 0..need {
                        let (scen, n) = match (follow, due.pop()) {
                            (Some(follow), Some(n)) => (follow, n),
                            _ => {
                                seq += 1;
                                (seq as usize % turns, seq)
                            }
                        };
                        let ip = pool_ip(n as usize % pool, octet);
                        scenarios[scen].push(&mut batch, sid, ip, &request_id(conn, n));
                        p.insert(sid, (sent, scen, n));
                        sid += 2;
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
                        let stream = pending.lock().unwrap().remove(&f.sid);
                        if let Some((sent, scen, n)) = stream {
                            let action = action_of(&f);
                            st.record(
                                scenarios[scen].name,
                                &action,
                                sent.elapsed().as_nanos() as u64,
                            );
                            if follow.is_some_and(|f| f != scen) && action == "allow" {
                                due.lock().unwrap().push(n);
                            }
                        }
                        outstanding.fetch_sub(1, Ordering::Relaxed);
                        wake.notify_one();
                    }
                }
            }
        }
    };
    let _ = tokio::time::timeout(stop + Duration::from_secs(5), reader).await;
    wtask.abort();
}

async fn run_wire(a: &Args) -> anyhow::Result<()> {
    let mut fixtures = expand_scenarios(&a.scenarios, a.body, false);
    let follow = a.follow.map(|name| {
        fixtures.push(fixture(name, a.body));
        fixtures.len() - 1
    });
    let pool = a.pool.clamp(1, 1 << 24);
    // Payloads are encoded once; BODY chunking is finalized per conn at
    // handshake time (Prepared::push uses s.chunk).
    let chunk = DEFAULT_MAX_FRAME as usize - FRAME_OVERHEAD;
    let scenarios = fixtures.iter().map(|fx| Prepared::new(fx, chunk, &a.vars)).collect();
    let results = Arc::new(Mutex::new(Stats::default()));
    let load = Load {
        inflight: a.inflight,
        stop: Duration::from_secs_f64(a.warmup + a.secs),
        pool,
        octet: a.pool_octet,
        scenarios: Arc::new(scenarios),
        follow,
        results: results.clone(),
    };

    // Warmup shares the run — its samples are dropped by splitting
    // results at the boundary.
    let mut tasks = Vec::new();
    for conn in 0..a.conns as u64 {
        let addr = a.addr.clone();
        let load = load.clone();
        tasks.push(tokio::spawn(async move {
            if let Some(host) = addr.strip_prefix("tcp:") {
                let s = TcpStream::connect(host).await.unwrap();
                let _ = s.set_nodelay(true);
                let (rd, wr) = tokio::io::split(s);
                run_conn(wr, rd, conn, load).await;
            } else {
                let path = addr.strip_prefix("unix:").unwrap();
                let s = UnixStream::connect(path).await.unwrap();
                let (rd, wr) = tokio::io::split(s);
                run_conn(wr, rd, conn, load).await;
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
    // The agent built here must not change the kernel maps of a live one.
    std::env::set_var("POLICY_AGENT_XDP_PIN_DIR", "off");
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
