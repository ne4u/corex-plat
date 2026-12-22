//! Async response taps (`xngin_response async`) streamed through an SDK
//! body sink instead of the buffered `early_verdict` → `handle` path.
//!
//! The sink decodes the body per Content-Encoding (gzip, deflate, br,
//! zstd) as BODY frames arrive and feeds the decoded bytes to two
//! consumers:
//! - API discovery's response PII scan: the decoded JSON body, buffered
//!   up to `pii.max_bytes`, is parsed and scanned on a tokio task at the
//!   body's end, off the connection's read loop. Compressed JSON is
//!   scanned too (the buffered path skips it);
//! - the leak-watch scan, which stops the copy at its first hit.
//!
//! A tap neither consumer wants gets no sink: `early_verdict` answers it
//! at its NOTIFY and the engine copies no body. A tap cannot block, so a
//! leak hit is only logged, whatever `leak_watch.action` says.
//!
//! Sinks run inline on the connection's read loop (see `xngin_rs::sink`):
//! the work per frame is one decode step, a buffer append and one scan.

use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::Arc;

use serde_json::{json, Value};
use xngin_rs::decode::{Outcome, Progress, StreamDecoder};
use xngin_rs::{BodySink, Flow, NotifyView, ValueRef, Verdict};

use crate::agent::{PolicyAgent, RuntimeBundle};
use crate::modules::armor::discovery::TapScan;
use crate::modules::events::{Action as EvAction, EventSource};
use crate::modules::leak_watch::{LeakHit, LeakScan};

/// Response-body scan counters (`/debug/stats` `response_taps`).
#[derive(Default)]
pub struct TapCounters {
    /// taps given a sink
    pub sinks: AtomicU64,
    /// taps that ended (last frame, a stop, a decode end)
    pub ended: AtomicU64,
    /// taps dropped before their end (engine ABORT, lost conn)
    pub aborted: AtomicU64,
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
}

impl TapCounters {
    pub fn json(&self) -> Value {
        let g = |c: &AtomicU64| c.load(Relaxed);
        json!({
            "sinks": g(&self.sinks),
            "ended": g(&self.ended),
            "aborted": g(&self.aborted),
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
        unique_id: agent.events.uids.for_ids(view_str(v, "request-id"), ip, port),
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
        view_str(view, "request-id"),
        status,
        &String::from_utf8_lossy(content_type),
        StreamDecoder::new(&encoding, 1).is_ok(),
    );
    if pii.is_none() && !leak_on {
        return None;
    }
    let pii_max = pii.as_ref().map_or(0, |p| p.max_bytes);
    let leak_max = if leak_on { rt.leak_watch.max_decoded } else { 0 };
    // one byte over the larger cap, so that output past it reaches the
    // consumers and a body of exactly the cap stays whole
    let dec = StreamDecoder::new(&encoding, pii_max.max(leak_max).saturating_add(1))
        .ok()
        .map(|d| d.with_overlap(0));
    let c = &agent.taps;
    inc(&c.sinks);
    if dec.is_none() {
        inc(&c.unsupported);
    }
    Some(Box::new(TapSink {
        agent: agent.clone(),
        view: view.clone(),
        status,
        encoding,
        dec,
        cons: Consumer {
            rt,
            pii_buf: pii.as_ref().map(|_| Vec::new()),
            pii_max,
            pii_over: false,
            leak: leak_on.then(LeakScan::default),
            hit: None,
        },
        pii,
        ended: false,
    }))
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

struct TapSink {
    agent: Arc<PolicyAgent>,
    view: NotifyView,
    status: Option<u16>,
    encoding: String,
    /// None: unsupported coding, nothing decoded
    dec: Option<StreamDecoder>,
    cons: Consumer,
    pii: Option<TapScan>,
    ended: bool,
}

impl TapSink {
    /// The tap is over. `engine_cut`: BODY `LAST|TRUNCATED`; `o`: how
    /// decoding ended; `whole`: the decoder saw the body's end.
    fn end(&mut self, engine_cut: bool, o: Outcome, whole: bool) {
        self.ended = true;
        let c = &self.agent.taps;
        inc(&c.ended);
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
            finish_pii(scan, body);
        }
    }

    fn unsupported(&mut self) -> Flow {
        self.end(false, Outcome::Ok, false);
        Flow::Stop
    }
}

/// Parse and scan off the read loop when a runtime is there.
fn finish_pii(scan: TapScan, body: Option<Vec<u8>>) {
    match (body, tokio::runtime::Handle::try_current()) {
        (Some(b), Ok(h)) => {
            h.spawn(async move { scan.finish(Some(&b)) });
        }
        (body, _) => scan.finish(body.as_deref()),
    }
}

impl BodySink for TapSink {
    fn chunk(&mut self, data: &[u8]) -> Flow {
        let Some(dec) = &mut self.dec else {
            return self.unsupported();
        };
        let cons = &mut self.cons;
        match dec.push(data, &mut |b, at| cons.take(&b[at..])) {
            Progress::More => Flow::Continue,
            Progress::Stopped => {
                self.end(false, Outcome::Ok, false);
                Flow::Stop
            }
            Progress::Done(o) => {
                self.end(false, o, false);
                Flow::Stop
            }
        }
    }

    fn finish(mut self: Box<Self>, truncated: bool) -> Option<Verdict> {
        let Some(dec) = &mut self.dec else {
            self.unsupported();
            return None;
        };
        let cons = &mut self.cons;
        let o = dec.finish(&mut |b, at| cons.take(&b[at..]));
        self.end(truncated, o, true);
        None
    }
}

impl Drop for TapSink {
    fn drop(&mut self) {
        if !self.ended {
            inc(&self.agent.taps.aborted);
        }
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
                    .map(|(k, v)| (k.to_string(), Value::Str(v.to_string())))
                    .collect(),
            ),
        );
        for (k, v) in headers.iter().filter(|(k, _)| *k == "content-type") {
            kv(&mut p, k, &Value::Str(v.to_string()));
        }
        kv(
            &mut p,
            "vars",
            &Value::Kvl(vec![("listener_id".into(), Value::Str(listener.into()))]),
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
        let mut stopped = false;
        for part in [h1, h2] {
            if !matches!(s.chunk(part), Flow::Continue) {
                stopped = true;
                break;
            }
        }
        if !stopped {
            assert!(s.finish(false).is_none());
        } else {
            drop(s);
        }
        let t = a.taps.json();
        assert_eq!(t["leak_hits"], 1);
        assert_eq!(t["ended"], 1);
        assert_eq!(t["aborted"], 0);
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
        assert!(matches!(s.chunk(b"secret"), Flow::Stop));
        drop(s);
        let t = a.taps.json();
        assert_eq!((t["unsupported"].as_u64(), t["leak_hits"].as_u64()), (Some(1), Some(0)));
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
        use crate::modules::armor::discovery::Outcome as DiscOutcome;
        use xngin_rs::Request;
        let mut fields = std::collections::HashMap::new();
        fields.insert("method".into(), xngin_rs::Value::Str("GET".into()));
        fields.insert("uri".into(), xngin_rs::Value::Str("/api/x".into()));
        fields.insert("request-id".into(), xngin_rs::Value::Str("rid-1".into()));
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
        let flow = s.chunk(br#"{"email":"jane@example.com"}"#);
        if matches!(flow, Flow::Continue) {
            assert!(s.finish(false).is_none());
        } else {
            drop(s);
        }
        let t = a.taps.json();
        assert_eq!(t["pii_scanned"], 1, "{t}");
        assert_eq!(t["truncated"], 1, "the leak scan was cut");
        let out = discovered_pii(&a);
        assert!(out.contains(r#""class":"email""#), "no email finding: {out}");
        assert!(!out.contains("jane"), "a value leaked: {out}");
    }

    #[test]
    fn engine_cut_still_suppresses_discovery_pii() {
        let a = agent_with_discovery_and_leak(1024);
        pending_request(&a);
        let v = tap_view(200, &[("content-type", "application/json")], "3");
        let mut s = sink(&a, &v).unwrap();
        assert!(matches!(s.chunk(br#"{"email":"jane@exa"#), Flow::Continue));
        assert!(s.finish(true).is_none());
        assert_eq!(a.taps.json()["pii_scanned"], 0);
        assert!(!discovered_pii(&a).contains(r#""class":"email""#));
    }

    #[test]
    fn abort_before_last_counts_aborted() {
        let a = agent_with_leak(&["secret"]);
        let mut s = sink(&a, &tap_view(200, &[], "3")).unwrap();
        assert!(matches!(s.chunk(b"nothing here"), Flow::Continue));
        drop(s);
        assert_eq!(a.taps.json()["aborted"], 1);
    }
}
