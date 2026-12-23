//! The agent as the engine sees it: a process behind a socket.
#![cfg(unix)]

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::Ipv4Addr;
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::thread::sleep;
use std::time::{Duration, Instant};

use xngin_rs::proto::*;
use xngin_rs::{Text, Value};

struct Agent {
    dir: PathBuf,
    child: Child,
}

impl Agent {
    fn start(name: &str, bundle: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cxpa-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("bundle.json"), bundle).unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_policy-agent"))
            .arg("--listen")
            .arg(format!("unix:{}", dir.join("agent").display()))
            .arg("--config")
            .arg(dir.join("bundle.json"))
            .arg("--events")
            .arg(dir.join("events.log"))
            .env("POLICY_AGENT_DEBUG_LISTEN", "off")
            .stdout(Stdio::null())
            .spawn()
            .unwrap();
        Self { dir, child }
    }

    fn connect(&self) -> Engine {
        let end = Instant::now() + Duration::from_secs(15);
        let sock = loop {
            match UnixStream::connect(self.dir.join("agent")) {
                Ok(sock) => break sock,
                Err(e) => assert!(Instant::now() < end, "agent does not listen: {e}"),
            }
            sleep(Duration::from_millis(20));
        };
        sock.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
        let mut engine = Engine { sock, buf: Vec::new() };
        let mut hello = Vec::new();
        enc_kv(&mut hello, "version", &Value::Uint(VERSION as u64));
        enc_kv(&mut hello, "max-frame-size", &Value::Uint(DEFAULT_MAX_FRAME as u64));
        let hello = Frame::new(FT_ENGINE_HELLO, 0, 0, 0, hello).marshal();
        engine.sock.write_all(&hello).unwrap();
        while !engine.frames().iter().any(|f| f.typ == FT_AGENT_HELLO) {}
        engine
    }

    fn terminate(&self) {
        let pid = self.child.id().to_string();
        assert!(Command::new("kill").args(["-TERM", &pid]).status().unwrap().success());
    }

    fn exited_within(&mut self, limit: Duration) -> ExitStatus {
        let end = Instant::now() + limit;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < end, "still running");
            sleep(Duration::from_millis(10));
        }
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct Engine {
    sock: UnixStream,
    buf: Vec<u8>,
}

impl Engine {
    /// The frames that came with the next read.
    fn frames(&mut self) -> Vec<Frame> {
        let mut chunk = [0u8; 65536];
        let n = self.sock.read(&mut chunk).unwrap();
        assert!(n > 0, "the agent closed the connection");
        self.buf.extend_from_slice(&chunk[..n]);
        feed(&mut self.buf).unwrap()
    }

    fn verdicts(&mut self, n: usize) -> Vec<HashMap<Text, Value>> {
        let mut verdicts = Vec::new();
        while verdicts.len() < n {
            let new = self.frames().into_iter().filter(|f| f.typ == FT_VERDICT);
            verdicts.extend(new.map(|f| f.kvs().unwrap().into_iter().collect()));
        }
        verdicts
    }
}

/// The frames of a request; `sid` is odd, as the engine opens the stream.
fn request(sid: u64, uri: &str, body: &[u8]) -> Vec<u8> {
    let msg = "http-request";
    let mut p = Vec::new();
    enc_varint(&mut p, msg.len() as u64);
    p.extend_from_slice(msg.as_bytes());
    for (name, value) in [
        ("src-ip", Value::Ipv4(Ipv4Addr::new(192, 0, 2, 1))),
        ("src-port", Value::Uint(65_535)),
        ("method", Value::Str(if body.is_empty() { "GET" } else { "POST" }.into())),
        ("uri", Value::Str(uri.to_string().into())),
        ("host", Value::Str("example.test".into())),
        ("request-id", Value::Str(format!("1-{sid}").into())),
        ("headers", Value::Kvl(Vec::new())),
    ] {
        enc_kv(&mut p, name, &value);
    }
    let flags = if body.is_empty() { FL_FIN } else { FL_NOTIFY_HAS_BODY };
    let mut out = Frame::new(FT_NOTIFY, flags, sid, 0, p).marshal();
    let parts: Vec<&[u8]> = body.chunks(8192).collect();
    for (i, part) in parts.iter().enumerate() {
        let flags = if i + 1 == parts.len() { FL_BODY_LAST | FL_FIN } else { 0 };
        let frame = Frame::new(FT_BODY, flags, sid, i as u64 + 1, part.to_vec());
        out.extend(frame.marshal());
    }
    out
}

fn text<'a>(verdict: &'a HashMap<Text, Value>, field: &str) -> Option<&'a str> {
    match verdict.get(field)? {
        Value::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

#[test]
fn large_reports_and_beacons_are_let_through() {
    let agent = Agent::start(
        "capture",
        r#"{"version":1,"page_protect":{"enabled":true,"report_path":"/_csp-report",
            "beacon":{"enabled":true,"beacon_path":"/_cx-assets"}}}"#,
    );
    let mut engine = agent.connect();
    let mut sid = 1;
    // What the beacon script sends at most, what the proxy lets through by
    // default, and more. Text of several bytes per character is cut in between.
    for (uri, var) in [("/_csp-report", "csp_report"), ("/_cx-assets", "asset_beacon")] {
        for body in ["x".repeat(16_000), "x".repeat(16_384), "x".repeat(30_000), "€".repeat(10_000)] {
            engine.sock.write_all(&request(sid, uri, body.as_bytes())).unwrap();
            sid += 2;
            let verdict = engine.verdicts(1).remove(0);
            let what = format!("{uri} with {} bytes: {:?}", body.len(), text(&verdict, "reason"));
            assert_eq!(text(&verdict, "action"), Some("allow"), "{what}");
            let Some(Value::Kvl(vars)) = verdict.get("vars") else { panic!("{what}: no vars") };
            let captured = vars.iter().find(|(name, _)| name.as_str() == var);
            let Some((_, Value::Str(captured))) = captured else { panic!("{what}: no {var}") };
            assert!(body.starts_with(captured.as_str()), "{what}");
            assert!(captured.len() >= body.len().min(16_000), "{what}: cut to {}", captured.len());
        }
    }
}

const DENY_ALL: &str = r#"{"version":1,"security_rules":[{"id":1,"name":"all","enabled":true,
    "expression_ast":{"type":"literal","value":true},"action":"block","log":true,"status":403}]}"#;

#[test]
fn sigterm_writes_out_the_event_log() {
    let mut agent = Agent::start("term", DENY_ALL);
    let mut engine = agent.connect();
    const N: usize = 5_000;
    let mut writer = engine.sock.try_clone().unwrap();
    let sent = std::thread::spawn(move || {
        for i in 0..N as u64 {
            writer.write_all(&request(2 * i + 1, "/", b"")).unwrap();
        }
    });
    let verdicts = engine.verdicts(N);
    agent.terminate();
    sent.join().unwrap();
    assert!(verdicts.iter().all(|v| text(v, "action") == Some("deny")));

    // The engine keeps its connection open: that must not hold up the exit.
    // It takes 1.5 s at most, and a busy machine some more.
    let status = agent.exited_within(Duration::from_secs(5));
    assert_eq!(status.code(), Some(0), "{status}");
    let log = std::fs::read_to_string(agent.dir.join("events.log")).unwrap();
    let whole = log.lines().filter(|l| serde_json::from_str::<serde_json::Value>(l).is_ok());
    assert_eq!(whole.count(), N);
}

#[test]
fn sigterm_ends_an_agent_that_has_nothing_to_do() {
    let mut agent = Agent::start("idle", r#"{"version":1}"#);
    agent.connect();
    agent.terminate();
    let status = agent.exited_within(Duration::from_secs(5));
    assert_eq!(status.code(), Some(0), "{status}");
}
