//! JSON event log — the agent's replacement for coraza-spoa.log.
//!
//! backend/app/services/waf_metrics.py tails this file with the same
//! rotation/offset scheme (`tail_state.py`), so the line format keeps
//! the fields it parses: rule id, severity, message, client IP, URI,
//! action, unique_id (HAProxy format — minted in `unique_id.rs`),
//! plus our extra fields (module, rule name, fingerprints) under
//! names it ignores.
//!
//! Writes are batched on a dedicated writer thread. A decision never
//! waits for the log: when the queue is full (a slow or full disk) or the
//! writer is gone, the event is dropped and counted in `dropped`.

use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::sync::mpsc::{self, SyncSender};
use std::sync::Arc;
use std::thread;

use serde_json::{json, Value};
use tracing::warn;
use xngin_rs::Request;

use crate::modules::unique_id::UniqueIds;

/// Lines queued for the writer; more are dropped.
const QUEUE: usize = 1024;

/// Most lines the writer takes before it flushes and looks for a
/// reopen: a queue that never runs empty still lets a rotation through.
const BATCH: usize = 256;

enum WriterCmd {
    Line(String),
    Reopen,
}

#[derive(Default)]
struct Counters {
    /// lines handed to the file in a batch the writer finished
    written: AtomicU64,
    /// lines lost to a full queue or a writer that is gone
    dropped: AtomicU64,
    /// failed write/flush/open attempts (the first one is logged)
    write_errors: AtomicU64,
}

impl Counters {
    fn write_failed(&self, what: &str, e: &std::io::Error) {
        if self.write_errors.fetch_add(1, Relaxed) == 0 {
            warn!("events: {what} failed: {e} (further failures counted in write_errors)");
        }
    }
}

pub struct EventLog {
    /// None disables file output.
    tx: Option<SyncSender<WriterCmd>>,
    c: Arc<Counters>,
    /// unique_id minter — the agent also reads it for the
    /// `$xngin_unique_id` verdict var, so both logs agree.
    pub uids: UniqueIds,
}

/// The request fields an event line carries.
#[derive(Debug, Clone, Default)]
pub struct EventSource {
    pub unique_id: String,
    pub client_ip: String,
    pub uri: String,
    pub host: String,
    pub ja4: String,
    pub ja4h: String,
}

#[derive(Debug, Clone, Copy)]
pub enum Action {
    Allow,
    Deny(u16),
    Redirect,
    Challenge,
}

type Writer = std::io::BufWriter<std::fs::File>;

fn open_writer(path: &std::path::Path, c: &Counters) -> Option<Writer> {
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        Ok(f) => Some(std::io::BufWriter::new(f)),
        Err(e) => {
            c.write_failed(&format!("open {}", path.display()), &e);
            None
        }
    }
}

/// Flush and close the old file, then go on in a fresh open of `path`
/// (a rotation renamed the old one). A failed open keeps the old file.
fn reopen(file: &mut Option<Writer>, path: &std::path::Path, c: &Counters) {
    let Some(new) = open_writer(path, c) else {
        return;
    };
    if let Some(mut old) = file.replace(new) {
        if let Err(e) = old.flush() {
            c.write_failed("flush before reopen", &e);
        }
    }
}

fn writer_loop(path: std::path::PathBuf, rx: mpsc::Receiver<WriterCmd>, c: Arc<Counters>) {
    let mut file = open_writer(&path, &c);
    while let Ok(cmd) = rx.recv() {
        let first = match cmd {
            WriterCmd::Reopen => {
                reopen(&mut file, &path, &c);
                continue;
            }
            WriterCmd::Line(l) => l,
        };
        let mut reopen_after = false;
        let mut batch = vec![first];
        while batch.len() < BATCH {
            match rx.try_recv() {
                Ok(WriterCmd::Line(line)) => batch.push(line),
                Ok(WriterCmd::Reopen) => {
                    reopen_after = true;
                    break;
                }
                Err(_) => break,
            }
        }
        if file.is_none() {
            file = open_writer(&path, &c);
        }
        match file.as_mut() {
            Some(f) => {
                for line in &batch {
                    if let Err(e) = writeln!(f, "{line}") {
                        c.write_failed("write", &e);
                    }
                }
                if let Err(e) = f.flush() {
                    c.write_failed("flush", &e);
                }
                c.written.fetch_add(batch.len() as u64, Relaxed);
            }
            None => {
                c.dropped.fetch_add(batch.len() as u64, Relaxed);
            }
        }
        if reopen_after {
            reopen(&mut file, &path, &c);
        }
    }
    if let Some(mut f) = file {
        if let Err(e) = f.flush() {
            c.write_failed("flush", &e);
        }
    }
}

impl EventLog {
    /// Open (append) the event file — SIGUSR1/reopen semantics: the
    /// backend rotates the file then signals; `reopen()` re-creates it.
    pub fn open(path: Option<&str>) -> Self {
        let c = Arc::new(Counters::default());
        let tx = path.and_then(|p| {
            let (tx, rx) = mpsc::sync_channel::<WriterCmd>(QUEUE);
            let path = std::path::PathBuf::from(p);
            let wc = c.clone();
            thread::Builder::new()
                .name("policy-events".into())
                .spawn(move || writer_loop(path, rx, wc))
                .map_err(|e| warn!("events: writer thread: {e} — event log disabled"))
                .ok()
                .map(|_| tx)
        });
        Self {
            tx,
            c,
            uids: UniqueIds::default(),
        }
    }

    pub fn reopen(&self) {
        if let Some(tx) = &self.tx {
            // never blocks a signal task on a stalled writer: a reopen
            // that finds the queue full waits for the next signal
            if tx.try_send(WriterCmd::Reopen).is_err() {
                warn!("events: queue full, reopen skipped");
            }
        }
    }

    /// `{written, dropped, write_errors}` for `/debug/stats`.
    pub fn stats_json(&self) -> Value {
        json!({
            "enabled": self.tx.is_some(),
            "written": self.c.written.load(Relaxed),
            "dropped": self.c.dropped.load(Relaxed),
            "write_errors": self.c.write_errors.load(Relaxed),
        })
    }

    /// Queue one already-serialized JSON line (no newline).
    pub fn record_line(&self, line: String) {
        if let Some(tx) = &self.tx {
            if tx.try_send(WriterCmd::Line(line)).is_err() {
                self.c.dropped.fetch_add(1, Relaxed);
            }
        }
    }

    /// Emit one decision event — called once per request that produced a
    /// non-allow verdict or matched a `log`-flagged rule.
    pub fn record(&self, req: &Request, module: &str, action: Action, detail: Value) {
        let src = EventSource {
            unique_id: self.uids.for_request(req),
            client_ip: req.get_ip("src-ip").map(|a| a.to_string()).unwrap_or_default(),
            uri: req.get("uri").unwrap_or("").into(),
            host: req.get("host").unwrap_or("").into(),
            ja4: req.get("ja4").unwrap_or("").into(),
            ja4h: req.get("ja4h").unwrap_or("").into(),
        };
        self.record_from(&src, module, action, detail);
    }

    /// [`record`](Self::record) for a stream without a `Request` (a body
    /// sink reads the NOTIFY view).
    pub fn record_from(&self, src: &EventSource, module: &str, action: Action, detail: Value) {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let line = json!({
            "time": ts,
            "unique_id": src.unique_id,
            "client_ip": src.client_ip,
            "uri": src.uri,
            "host": src.host,
            "module": module,
            "action": match action {
                Action::Allow => "pass",
                Action::Deny(_) => "deny",
                Action::Redirect => "redirect",
                Action::Challenge => "challenge",
            },
            "status": match action { Action::Deny(s) => s, _ => 0 },
            "rule_id": detail.get("rule_id").cloned().unwrap_or(Value::Null),
            "severity": detail.get("severity").cloned().unwrap_or(Value::Null),
            "msg": detail.get("msg").cloned().unwrap_or(Value::Null),
            "ja4": src.ja4,
            "ja4h": src.ja4h,
            "detail": detail,
        })
        .to_string();
        self.record_line(line);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wait_for(log: &EventLog, n: u64) {
        for _ in 0..200 {
            if log.c.written.load(Relaxed) >= n {
                return;
            }
            std::thread::sleep(std::time::Duration::from_millis(5));
        }
        panic!("writer did not write {n} lines: {}", log.stats_json());
    }

    #[test]
    fn writes_lines_and_reopens_after_rotation() {
        let dir = std::env::temp_dir().join(format!("pa-events-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.log");
        let log = EventLog::open(Some(path.to_str().unwrap()));
        log.record_line("{\"a\":1}".into());
        wait_for(&log, 1);
        std::fs::rename(&path, dir.join("events.log.1")).unwrap();
        log.reopen();
        // the reopen is queued ahead of this line
        log.record_line("{\"a\":2}".into());
        wait_for(&log, 2);
        assert_eq!(std::fs::read_to_string(dir.join("events.log.1")).unwrap(), "{\"a\":1}\n");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), "{\"a\":2}\n");
        let s = log.stats_json();
        assert_eq!(s["dropped"], 0);
        assert_eq!(s["write_errors"], 0);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn full_queue_drops_and_counts_never_blocks() {
        // a sender whose receiver is never read: the queue fills
        let (tx, _rx) = mpsc::sync_channel::<WriterCmd>(2);
        let log = EventLog {
            tx: Some(tx),
            c: Arc::default(),
            uids: UniqueIds::default(),
        };
        for i in 0..5 {
            log.record_line(format!("{i}"));
        }
        assert_eq!(log.stats_json()["dropped"], 3);
    }

    #[test]
    fn disabled_log_counts_nothing() {
        let log = EventLog::open(None);
        log.record_line("x".into());
        assert_eq!(log.stats_json()["enabled"], false);
        assert_eq!(log.stats_json()["dropped"], 0);
    }
}
