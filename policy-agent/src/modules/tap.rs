//! Async response taps (`xngin_response async`) streamed through an SDK
//! body sink instead of the buffered `early_verdict` → `handle` path.
//!
//! The body is decoded per Content-Encoding (gzip, deflate, br, zstd) as
//! BODY frames arrive, and the decoded bytes go to two consumers:
//! - API discovery's response PII scan: the decoded JSON body, buffered
//!   up to `pii.max_bytes`, goes to discovery's worker at the body's end.
//!   Compressed JSON is scanned too (the buffered path skips it);
//! - the leak-watch scan, which stops the copy at its first hit.
//!
//! A tap neither consumer wants gets no sink: `early_verdict` answers it
//! at its NOTIFY and the engine copies no body. A tap cannot block, so a
//! leak hit is only logged, whatever `leak_watch.action` says.
//!
//! Sinks run inline on the connection's read loop (see `xngin_rs::sink`),
//! which all requests of that engine worker go through. So the sink only
//! copies each frame; a few scan threads decode and scan. When they cannot
//! keep up, taps are given up (`skipped`) and traffic goes on.

use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{sync_channel, Receiver, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};
use std::time::Duration;

use serde_json::{json, Value};
use xngin_rs::decode::{Outcome, Progress, StreamDecoder};
use xngin_rs::{BodySink, Flow, NotifyView, ValueRef, Verdict};

use crate::agent::{PolicyAgent, RuntimeBundle};
use crate::modules::armor::discovery::TapScan;
use crate::modules::events::{Action as EvAction, EventSource};
use crate::modules::leak_watch::{LeakHit, LeakScan};
use crate::modules::rid::Rid;

/// Response-body scan counters (`/debug/stats` `response_taps`).
#[derive(Default)]
pub struct TapCounters {
    /// taps given a sink
    pub sinks: AtomicU64,
    /// taps that ended (last frame, a stop, a decode end)
    pub ended: AtomicU64,
    /// taps dropped before their end (engine ABORT, lost conn)
    pub aborted: AtomicU64,
    /// taps given up because the scan threads were behind
    pub skipped: AtomicU64,
    /// not scanned whole: the engine cut the copy, or a scan cap
    pub truncated: AtomicU64,
    /// a list of codings or an unknown one: not decoded
    pub unsupported: AtomicU64,
    /// coded bodies found corrupt
    pub decode_errors: AtomicU64,
    /// JSON bodies handed to the discovery PII scan
    pub pii_scanned: AtomicU64,
    pub leak_hits: AtomicU64,
    /// held responses scanned by leak-watch (buffered path)
    pub held_scanned: AtomicU64,
    pub held_leak_hits: AtomicU64,
    /// held responses leak-watch denied
    pub held_leak_denies: AtomicU64,
    /// body bytes waiting for the scan threads
    waiting: AtomicUsize,
}

impl TapCounters {
    pub fn json(&self) -> Value {
        let g = |c: &AtomicU64| c.load(Relaxed);
        json!({
            "sinks": g(&self.sinks),
            "ended": g(&self.ended),
            "aborted": g(&self.aborted),
            "skipped": g(&self.skipped),
            "truncated": g(&self.truncated),
            "unsupported": g(&self.unsupported),
            "decode_errors": g(&self.decode_errors),
            "pii_scanned": g(&self.pii_scanned),
            "leak_hits": g(&self.leak_hits),
            "held_scanned": g(&self.held_scanned),
            "held_leak_hits": g(&self.held_leak_hits),
            "held_leak_denies": g(&self.held_leak_denies),
        })
    }
}

fn inc(c: &AtomicU64) {
    c.fetch_add(1, Relaxed);
}

/// `status` of a response NOTIFY (UINT32; a string from older producers).
fn view_status(v: &NotifyView) -> Option<u16> {
    match v.get("status")? {
        ValueRef::Str(s) => std::str::from_utf8(s).ok()?.parse().ok(),
        other => other.as_u64().and_then(|n| u16::try_from(n).ok()),
    }
}

fn view_str<'a>(v: &'a NotifyView, name: &str) -> &'a str {
    v.get_str(name).unwrap_or("")
}

/// The `listener_id` var the listener ships in `vars`.
fn view_listener(v: &NotifyView) -> Option<i64> {
    std::str::from_utf8(v.kvl_bytes("vars", "listener_id")?)
        .ok()?
        .parse()
        .ok()
}

fn event_source(agent: &PolicyAgent, v: &NotifyView) -> EventSource {
    let ip = match v.get("src-ip") {
        Some(ValueRef::Ipv4(a)) => Some(a.into()),
        Some(ValueRef::Ipv6(a)) => Some(a.into()),
        _ => None,
    };
    let port = v.get("src-port").and_then(|p| p.as_u64()).unwrap_or(0);
    EventSource {
        unique_id: agent.events.uids.for_response_view(v, ip, port),
        client_ip: ip.map(|a: std::net::IpAddr| a.to_string()).unwrap_or_default(),
        uri: view_str(v, "uri").into(),
        host: view_str(v, "host").into(),
        ja4: view_str(v, "ja4").into(),
        ja4h: view_str(v, "ja4h").into(),
    }
}

/// The event `detail` of a leak hit.
pub(crate) fn leak_detail(
    hit: &LeakHit,
    mode: &str,
    status: Option<u16>,
    encoding: &str,
    truncated: bool,
) -> Value {
    let mut d = json!({
        "msg": format!("leak: {}", hit.entry),
        "rule_id": hit.rule_id(),
        "severity": "CRITICAL",
        "kind": hit.kind,
        "entry": hit.entry,
        "offset": hit.offset,
        "mode": mode,
        "response_status": status,
        "encoding": encoding,
        "truncated": truncated,
    });
    if let Some(f) = &hit.fragment {
        d["fragment"] = Value::String(f.clone());
    }
    d
}

/// The body sink for a response tap, or None to leave the stream on
/// the buffered path (held responses, requests, and taps no consumer
/// wants).
pub fn sink(agent: &Arc<PolicyAgent>, view: &NotifyView) -> Option<Box<dyn BodySink>> {
    if view.msg() != "http-response" || !view.is_async() {
        return None;
    }
    let rt = agent.snapshot();
    let encoding = view
        .header_values("content-encoding")
        .map(String::from_utf8_lossy)
        .collect::<Vec<_>>()
        .join(",");
    // Its own field, never in `headers` (SPEC §4.5)
    let content_type = view
        .header("content-type")
        .or_else(|| view.get_bytes("content-type"))
        .unwrap_or(b"");
    let status = view_status(view);
    let leak_on = rt.leak_watch.in_scope(view_listener(view));
    let pii = rt.discovery.tap_start(
        Rid::of_view(view),
        status,
        &String::from_utf8_lossy(content_type),
        decodable(&encoding),
    );
    if pii.is_none() && !leak_on {
        return None;
    }
    inc(&agent.taps.sinks);
    let tap = Arc::new(Tap {
        mail: Mutex::default(),
        over: AtomicBool::new(false),
        scan: Mutex::new(Scan {
            agent: agent.clone(),
            view: view.clone(),
            status,
            encoding,
            dec: None,
            cons: Consumer {
                rt,
                pii_buf: pii.as_ref().map(|_| Vec::new()),
                pii_max: pii.as_ref().map_or(0, |p| p.max_bytes),
                pii_over: false,
                leak: leak_on.then(LeakScan::default),
                hit: None,
            },
            pii,
            ended: false,
        }),
    });
    Some(Box::new(TapSink { tap, taps: agent.taps.clone() }))
}

/// Whether [`StreamDecoder::new`] takes this Content-Encoding, without the
/// cost of making one.
fn decodable(encoding: &str) -> bool {
    ["", "identity", "gzip", "x-gzip", "deflate", "br", "zstd"]
        .iter()
        .any(|coding| encoding.trim().eq_ignore_ascii_case(coding))
}

/// Taps waiting for a scan thread; more are given up.
const QUEUE: usize = 4096;
/// Body bytes waiting for the scan threads, over all taps.
const WAITING_BYTES: usize = 64 * 1024 * 1024;
/// How long taps gather once a scan thread has caught up, so that few
/// frames have to wake it.
const GATHER: Duration = Duration::from_millis(1);

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A piece of a body that waits to be scanned.
struct Part {
    data: Vec<u8>,
    taps: Arc<TapCounters>,
}

impl Part {
    /// None when too much is waiting already.
    fn new(data: &[u8], taps: &Arc<TapCounters>) -> Option<Self> {
        if taps.waiting.fetch_add(data.len(), Relaxed) + data.len() > WAITING_BYTES {
            taps.waiting.fetch_sub(data.len(), Relaxed);
            return None;
        }
        Some(Part { data: data.to_vec(), taps: taps.clone() })
    }
}

impl Drop for Part {
    fn drop(&mut self) {
        self.taps.waiting.fetch_sub(self.data.len(), Relaxed);
    }
}

/// How the body ended.
enum End {
    /// `LAST`; `truncated`: the engine cut the copy
    Last { truncated: bool },
    Aborted,
    /// Given up, there was no room for more of it.
    Skipped,
}

#[derive(Default)]
struct Mail {
    parts: Vec<Part>,
    end: Option<End>,
    /// The end was sent.
    closed: bool,
    /// A scan thread has the tap, or will get it.
    queued: bool,
}

/// A response body on its way from the read loop to a scan thread. One
/// thread at a time has it, so its parts are scanned in order.
struct Tap {
    mail: Mutex<Mail>,
    /// No consumer wants more of the body.
    over: AtomicBool,
    scan: Mutex<Scan>,
}

impl Tap {
    /// False when no scan thread has room for the tap.
    fn send(self: &Arc<Self>, part: Option<Part>, end: Option<End>) -> bool {
        let mut mail = lock(&self.mail);
        mail.parts.extend(part);
        mail.end = end;
        if !mail.queued {
            mail.queued = scan_queue().try_send(self.clone()).is_ok();
        }
        mail.queued
    }

    /// The first end counts: a sink is dropped after its last frame as well.
    fn end(self: &Arc<Self>, end: End) {
        if std::mem::replace(&mut lock(&self.mail).closed, true) || self.send(None, Some(end)) {
            return;
        }
        let mut scan = lock(&self.scan);
        if !scan.ended {
            scan.drop_it(|c| &c.skipped);
        }
    }

    /// Scan what has come so far.
    fn work(&self) {
        let mut scan = lock(&self.scan);
        loop {
            let (parts, end) = {
                let mut mail = lock(&self.mail);
                if mail.parts.is_empty() && mail.end.is_none() {
                    mail.queued = false;
                    return;
                }
                (std::mem::take(&mut mail.parts), mail.end.take())
            };
            for part in parts {
                if !scan.ended && !scan.chunk(&part.data) {
                    self.over.store(true, Relaxed);
                }
            }
            match end {
                Some(_) if scan.ended => return,
                Some(End::Last { truncated }) => return scan.finish(truncated),
                Some(End::Aborted) => return scan.drop_it(|c| &c.aborted),
                Some(End::Skipped) => return scan.drop_it(|c| &c.skipped),
                None => {}
            }
        }
    }
}

/// The queue of one of the scan threads, which start with the first tap.
fn scan_queue() -> &'static SyncSender<Arc<Tap>> {
    static THREADS: OnceLock<Vec<SyncSender<Arc<Tap>>>> = OnceLock::new();
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let threads = THREADS.get_or_init(|| {
        // Decoding is all CPU: most of it stays with the traffic.
        let cores = std::thread::available_parallelism().map_or(1, |n| n.get());
        let count = (cores / 4).clamp(1, 8);
        let start = |i| {
            let (tx, rx) = sync_channel(QUEUE / count);
            let thread = std::thread::Builder::new().name(format!("tap-scan-{i}"));
            // Without a thread its queue is closed: those taps are skipped.
            if let Err(e) = thread.spawn(move || scan_loop(rx)) {
                tracing::warn!("response taps: cannot start a scan thread: {e}");
            }
            tx
        };
        (0..count).map(start).collect()
    });
    &threads[NEXT.fetch_add(1, Relaxed) % threads.len()]
}

fn scan_loop(rx: Receiver<Arc<Tap>>) {
    while let Ok(first) = rx.recv() {
        for tap in std::iter::once(first).chain(rx.try_iter()) {
            // What breaks on one body goes on with the next.
            if std::panic::catch_unwind(AssertUnwindSafe(|| tap.work())).is_err() {
                tap.over.store(true, Relaxed);
            }
        }
        std::thread::sleep(GATHER);
    }
}

struct TapSink {
    tap: Arc<Tap>,
    taps: Arc<TapCounters>,
}

impl BodySink for TapSink {
    fn chunk(&mut self, data: &[u8]) -> Flow {
        if self.tap.over.load(Relaxed) {
            return Flow::Stop;
        }
        if Part::new(data, &self.taps).is_some_and(|part| self.tap.send(Some(part), None)) {
            return Flow::Continue;
        }
        self.tap.end(End::Skipped);
        Flow::Stop
    }

    fn finish(self: Box<Self>, truncated: bool) -> Option<Verdict> {
        self.tap.end(End::Last { truncated });
        None
    }
}

impl Drop for TapSink {
    fn drop(&mut self) {
        self.tap.end(End::Aborted);
    }
}

/// The decoded side: what each consumer took so far.
struct Consumer {
    rt: Arc<RuntimeBundle>,
    /// decoded body for the PII scan; None once over `pii_max`, or when
    /// no scan is wanted
    pii_buf: Option<Vec<u8>>,
    pii_max: usize,
    pii_over: bool,
    leak: Option<LeakScan>,
    hit: Option<LeakHit>,
}

impl Consumer {
    /// One decoded piece; false once no consumer wants more.
    fn take(&mut self, b: &[u8]) -> bool {
        if let Some(buf) = &mut self.pii_buf {
            if buf.len() + b.len() > self.pii_max {
                self.pii_buf = None;
                self.pii_over = true;
            } else {
                buf.extend_from_slice(b);
            }
        }
        if let Some(s) = &mut self.leak {
            if self.hit.is_none() {
                self.hit = self.rt.leak_watch.feed(s, b);
            }
        }
        self.pii_buf.is_some() || self.leak.as_ref().is_some_and(|s| !s.done && !s.cut)
    }

    fn leak_cut(&self) -> bool {
        self.leak.as_ref().is_some_and(|s| s.cut)
    }
}

/// The scan of one body.
struct Scan {
    agent: Arc<PolicyAgent>,
    view: NotifyView,
    status: Option<u16>,
    encoding: String,
    /// made when the first part is there
    dec: Option<StreamDecoder>,
    cons: Consumer,
    pii: Option<TapScan>,
    ended: bool,
}

impl Scan {
    /// False once no consumer wants more.
    fn chunk(&mut self, data: &[u8]) -> bool {
        let Some(dec) = decoder(&mut self.dec, &self.encoding, &self.cons) else {
            self.unsupported();
            return false;
        };
        let cons = &mut self.cons;
        match dec.push(data, &mut |b, at| cons.take(&b[at..])) {
            Progress::More => return true,
            Progress::Stopped => self.end(false, Outcome::Ok, false),
            Progress::Done(o) => self.end(false, o, false),
        }
        false
    }

    fn finish(&mut self, truncated: bool) {
        let Some(dec) = decoder(&mut self.dec, &self.encoding, &self.cons) else {
            return self.unsupported();
        };
        let cons = &mut self.cons;
        let o = dec.finish(&mut |b, at| cons.take(&b[at..]));
        self.end(truncated, o, true);
    }

    /// The tap is over. `engine_cut`: BODY `LAST|TRUNCATED`; `o`: how
    /// decoding ended; `whole`: the decoder saw the body's end.
    fn end(&mut self, engine_cut: bool, o: Outcome, whole: bool) {
        self.ended = true;
        let c = &self.agent.taps;
        let truncated = engine_cut || o == Outcome::Capped || self.cons.leak_cut();
        if truncated || self.cons.pii_over {
            inc(&c.truncated);
        }
        if matches!(o, Outcome::Partial | Outcome::Error) && !engine_cut {
            inc(&c.decode_errors);
        }
        if let Some(hit) = self.cons.hit.take() {
            inc(&c.leak_hits);
            let src = event_source(&self.agent, &self.view);
            let detail = leak_detail(&hit, "tap", self.status, &self.encoding, truncated);
            self.agent
                .events
                .record_from(&src, "leak_watch", EvAction::Allow, detail);
        }
        if let Some(scan) = self.pii.take() {
            // Discovery's own cap is enforced by `pii_buf`; a cut in the
            // leak-watch scan (its smaller cap) says nothing about it.
            let complete = whole && !engine_cut && o == Outcome::Ok;
            let body = self.cons.pii_buf.take().filter(|_| complete);
            if body.is_some() {
                inc(&c.pii_scanned);
            }
            scan.finish(body);
        }
        inc(&c.ended);
        self.dec = None;
    }

    fn unsupported(&mut self) {
        inc(&self.agent.taps.unsupported);
        self.end(false, Outcome::Ok, false);
    }

    /// Ended without its last frame.
    fn drop_it(&mut self, counter: fn(&TapCounters) -> &AtomicU64) {
        self.ended = true;
        inc(counter(&self.agent.taps));
    }
}

/// None for a list of codings or an unknown one.
fn decoder<'a>(dec: &'a mut Option<StreamDecoder>, encoding: &str, cons: &Consumer) -> Option<&'a mut StreamDecoder> {
    if dec.is_none() {
        let leak_max = if cons.leak.is_some() { cons.rt.leak_watch.max_decoded } else { 0 };
        // one byte over the larger cap, so that output past it reaches the
        // consumers and a body of exactly the cap stays whole
        let max = cons.pii_max.max(leak_max).saturating_add(1);
        *dec = StreamDecoder::new(encoding, max).ok().map(|d| d.with_overlap(0));
    }
    dec.as_mut()
}

impl Drop for Scan {
    fn drop(&mut self) {
        // The last that is heard of the request.
        self.agent.events.uids.forget_id(Rid::of_view(&self.view));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{LeakWatchCfg, PolicyBundle};
    use std::io::Write;
    use xngin_rs::{FL_NOTIFY_ASYNC, FL_NOTIFY_HAS_BODY};

    fn kv(out: &mut Vec<u8>, k: &str, v: &xngin_rs::Value) {
        xngin_rs::proto::enc_kv(out, k, v);
    }

    /// An encoded response-tap NOTIFY view. As the engine sends it,
    /// Content-Type is its own field, never in `headers` (SPEC §4.5).
    fn tap_view(status: u64, headers: &[(&str, &str)], listener: &str) -> NotifyView {
        tap_view_with(status, headers, &[("listener_id", listener)])
    }

    fn tap_view_with(status: u64, headers: &[(&str, &str)], vars: &[(&str, &str)]) -> NotifyView {
        use xngin_rs::Value;
        let mut p = Vec::new();
        xngin_rs::enc_varint(&mut p, "http-response".len() as u64);
        p.extend_from_slice(b"http-response");
        kv(&mut p, "request-id", &Value::Str("rid-1".into()));
        kv(&mut p, "status", &Value::Uint(status));
        kv(&mut p, "uri", &Value::Str("/api/x".into()));
        kv(
            &mut p,
            "headers",
            &Value::Kvl(
                headers
                    .iter()
                    .filter(|(k, _)| *k != "content-type")
                    .map(|(k, v)| (k.to_string().into(), Value::Str(v.to_string().into())))
                    .collect(),
            ),
        );
        for (k, v) in headers.iter().filter(|(k, _)| *k == "content-type") {
            kv(&mut p, k, &Value::Str(v.to_string().into()));
        }
        kv(
            &mut p,
            "vars",
            &Value::Kvl(vars.iter().map(|(k, v)| (k.to_string().into(), Value::Str(v.to_string().into()))).collect()),
        );
        NotifyView::parse(&p, FL_NOTIFY_ASYNC | FL_NOTIFY_HAS_BODY).expect("a valid NOTIFY")
    }

    fn agent_with_leak(phrases: &[&str]) -> Arc<PolicyAgent> {
        let bundle = PolicyBundle {
            leak_watch: LeakWatchCfg {
                enabled: true,
                phrases: phrases.iter().map(|s| s.to_string()).collect(),
                listener_ids: vec![3],
                ..Default::default()
            },
            ..Default::default()
        };
        Arc::new(PolicyAgent::new(bundle, None).unwrap())
    }

    /// The counters once the scan threads are done with every tap.
    fn scanned(a: &PolicyAgent) -> Value {
        for _ in 0..1000 {
            let t = a.taps.json();
            let of = |k: &str| t[k].as_u64().unwrap();
            if of("ended") + of("aborted") + of("skipped") == of("sinks") {
                return t;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        panic!("taps are not done: {}", a.taps.json());
    }

    fn gzip(b: &[u8]) -> Vec<u8> {
        let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        e.write_all(b).unwrap();
        e.finish().unwrap()
    }

    #[test]
    fn gzip_leak_found_across_frames_and_stops_the_copy() {
        let a = agent_with_leak(&["You have an error in your SQL syntax"]);
        let body = gzip(b"<html>... You have an error in your SQL syntax near 'x' ...</html>");
        let v = tap_view(500, &[("content-encoding", "gzip")], "3");
        let mut s = sink(&a, &v).expect("a sink for an in-scope tap");
        let (h1, h2) = body.split_at(body.len() / 2);
        assert!(matches!(s.chunk(h1), Flow::Continue));
        assert!(matches!(s.chunk(h2), Flow::Continue));
        let t = scanned(&a);
        assert_eq!(t["leak_hits"], 1);
        assert_eq!(t["ended"], 1);
        // Not wanted any more, so the engine is told to stop.
        assert!(matches!(s.chunk(b"more"), Flow::Stop));
        drop(s);
        assert_eq!(scanned(&a), t);
    }

    #[test]
    fn out_of_scope_or_unwanted_taps_get_no_sink() {
        let a = agent_with_leak(&["secret"]);
        assert!(sink(&a, &tap_view(200, &[], "9")).is_none(), "listener 9 not in scope");
        let a = Arc::new(PolicyAgent::new(PolicyBundle::default(), None).unwrap());
        assert!(sink(&a, &tap_view(200, &[], "3")).is_none(), "nothing enabled");
    }

    #[test]
    fn unsupported_coding_ends_unscanned() {
        let a = agent_with_leak(&["secret"]);
        let v = tap_view(200, &[("content-encoding", "gzip, br")], "3");
        let mut s = sink(&a, &v).unwrap();
        assert!(matches!(s.chunk(b"secret"), Flow::Continue));
        let t = scanned(&a);
        assert_eq!((t["unsupported"].as_u64(), t["leak_hits"].as_u64()), (Some(1), Some(0)));
        assert!(matches!(s.chunk(b"secret"), Flow::Stop));
        for coding in ["", " identity", "GZIP", "x-gzip", "deflate", "br ", "zstd", "gzip, br", "gzip,", "compress", ","] {
            assert_eq!(decodable(coding), StreamDecoder::new(coding, 1).is_ok(), "{coding:?}");
        }
    }

    /// Discovery (PII on responses, 4 KiB cap) and leak-watch (`leak_max`).
    fn agent_with_discovery_and_leak(leak_max: usize) -> Arc<PolicyAgent> {
        let mut bundle = PolicyBundle {
            leak_watch: LeakWatchCfg {
                enabled: true,
                phrases: vec!["never-in-the-body".into()],
                max_decoded: leak_max,
                ..Default::default()
            },
            ..Default::default()
        };
        bundle.api_armor.api_discovery = crate::config::ApiDiscoveryCfg {
            enabled: true,
            pii: crate::config::ApiDiscoveryPiiCfg {
                response: true,
                sample_rate: 1.0,
                max_bytes: 4096,
                ..Default::default()
            },
            ..Default::default()
        };
        Arc::new(PolicyAgent::new(bundle, None).unwrap())
    }

    /// Register the request `rid-1` that `tap_view` answers.
    fn pending_request(a: &PolicyAgent) {
        pending_request_with(a, &[]);
    }

    fn pending_request_with(a: &PolicyAgent, vars: &[(&str, &str)]) {
        use crate::modules::armor::discovery::Outcome as DiscOutcome;
        use xngin_rs::Request;
        let mut fields = xngin_rs::Map::new();
        fields.insert("method".into(), xngin_rs::Value::Str("GET".into()));
        fields.insert("uri".into(), xngin_rs::Value::Str("/api/x".into()));
        fields.insert("request-id".into(), xngin_rs::Value::Str("rid-1".into()));
        let vars = vars.iter().map(|(k, v)| (k.to_string().into(), xngin_rs::Value::Str(v.to_string().into())));
        fields.insert("vars".into(), xngin_rs::Value::Kvl(vars.collect()));
        let req = Request {
            msg: "http-request".into(),
            async_mode: false,
            fields,
            headers: Default::default(),
            body: Vec::new(),
            full_body: true,
            body_truncated: false,
            headers_truncated: false,
        };
        let d = &a.snapshot().discovery;
        let rec = d.begin(&req, None, None).unwrap();
        d.finish(rec, &req, DiscOutcome::Forwarded);
    }

    fn discovered_pii(a: &PolicyAgent) -> String {
        a.discovery_core.drain_lines().join("\n")
    }

    #[test]
    fn leak_cap_does_not_suppress_a_whole_discovery_sample() {
        // leak-watch stops at 16 bytes; the 28-byte JSON body is within
        // discovery's 4 KiB, so its email must still be found
        let a = agent_with_discovery_and_leak(16);
        pending_request(&a);
        let v = tap_view(200, &[("content-type", "application/json")], "3");
        let mut s = sink(&a, &v).expect("a sink");
        assert!(matches!(s.chunk(br#"{"email":"jane@example.com"}"#), Flow::Continue));
        assert!(s.finish(false).is_none());
        let t = scanned(&a);
        assert_eq!(t["pii_scanned"], 1, "{t}");
        assert_eq!(t["truncated"], 1, "the leak scan was cut");
        let out = discovered_pii(&a);
        assert!(out.contains(r#""class":"email""#), "no email finding: {out}");
        assert!(!out.contains("jane"), "a value leaked: {out}");
    }

    #[test]
    fn a_tap_belongs_to_the_request_of_its_proxy() {
        let a = agent_with_discovery_and_leak(1024);
        pending_request_with(&a, &[("proxy", "angie-a")]);
        for (proxy, found) in [("angie-b", 0), ("angie-a", 1)] {
            let v = tap_view_with(200, &[("content-type", "application/json")], &[("proxy", proxy)]);
            let mut s = sink(&a, &v).expect("a sink for the leak scan at least");
            assert!(matches!(s.chunk(br#"{"email":"jane@example.com"}"#), Flow::Continue));
            assert!(s.finish(false).is_none());
            assert_eq!(scanned(&a)["pii_scanned"], found, "{proxy}");
        }
    }

    #[test]
    fn the_event_of_a_tap_has_the_unique_id_that_the_response_brings() {
        let path = std::env::temp_dir().join(format!("pa-tap-uid-{}.log", rand::random::<u64>()));
        let leak_watch = LeakWatchCfg { enabled: true, phrases: vec!["secret".into()], ..Default::default() };
        let bundle = PolicyBundle { leak_watch, ..Default::default() };
        let a = Arc::new(PolicyAgent::new(bundle, path.to_str()).unwrap());
        let uid = "4A07F20E:8C04_6A9889FC_14FD:0012";
        let mut s = sink(&a, &tap_view_with(200, &[], &[("proxy", "angie-a"), ("unique_id", uid)])).unwrap();
        s.chunk(b"a secret");
        assert!(s.finish(false).is_none());
        assert_eq!(scanned(&a)["leak_hits"], 1);
        let log = (0..200).find_map(|_| {
            std::thread::sleep(Duration::from_millis(5));
            std::fs::read_to_string(&path).ok().filter(|log| log.ends_with('\n'))
        });
        std::fs::remove_file(&path).ok();
        let event: Value = serde_json::from_str(log.expect("an event").lines().next().unwrap()).unwrap();
        assert_eq!(event["unique_id"], uid);
        assert_eq!(a.events.uids.len(), 0);
    }

    #[test]
    fn engine_cut_still_suppresses_discovery_pii() {
        let a = agent_with_discovery_and_leak(1024);
        pending_request(&a);
        let v = tap_view(200, &[("content-type", "application/json")], "3");
        let mut s = sink(&a, &v).unwrap();
        assert!(matches!(s.chunk(br#"{"email":"jane@exa"#), Flow::Continue));
        assert!(s.finish(true).is_none());
        assert_eq!(scanned(&a)["pii_scanned"], 0);
        assert!(!discovered_pii(&a).contains(r#""class":"email""#));
    }

    #[test]
    fn abort_before_last_counts_aborted() {
        let a = agent_with_leak(&["secret"]);
        let mut s = sink(&a, &tap_view(200, &[], "3")).unwrap();
        assert!(matches!(s.chunk(b"nothing here"), Flow::Continue));
        drop(s);
        assert_eq!(scanned(&a)["aborted"], 1);
    }

    #[test]
    fn traffic_does_not_wait_for_a_scan() {
        let a = agent_with_leak(&["secret"]);
        // More than the scan threads get done in time, and than may wait.
        let body = vec![b'x'; 4 << 20];
        let mut busy: Vec<_> = (0..64).map(|_| sink(&a, &tap_view(200, &[], "3")).unwrap()).collect();
        let began = std::time::Instant::now();
        let stopped = busy.iter_mut().filter_map(|s| matches!(s.chunk(&body), Flow::Stop).then_some(())).count();
        // Copying them is all it takes.
        assert!(began.elapsed() < Duration::from_secs(1), "{:?}", began.elapsed());
        assert!(stopped > 0, "all of 256 MB was taken");
        drop(busy);
        let t = scanned(&a);
        assert_eq!(t["skipped"].as_u64(), Some(stopped as u64), "{t}");
        // Nothing is left behind, and the next one is scanned again.
        let mut s = sink(&a, &tap_view(200, &[], "3")).unwrap();
        assert!(matches!(s.chunk(b"a secret"), Flow::Continue));
        assert!(s.finish(false).is_none());
        assert_eq!(scanned(&a)["leak_hits"], 1);
        assert_eq!(a.taps.waiting.load(Relaxed), 0);
    }
}
