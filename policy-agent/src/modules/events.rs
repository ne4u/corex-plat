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

use std::fs::File;
use std::io::{BufWriter, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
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

/// The output under the writer's buffer. It notes whether the last byte
/// the file took ended a line, so a line cut by a failed write can be
/// kept apart from the next one (see [`put`]).
struct Sink<W> {
    out: W,
    /// the output ends inside a line
    cut: bool,
    /// dev and inode of the file written to, if opened from a path
    file: Option<(u64, u64)>,
}

impl<W> Sink<W> {
    #[cfg(test)]
    fn new(out: W) -> Self {
        Sink {
            out,
            cut: false,
            file: None,
        }
    }
}

impl<W: Write> Write for Sink<W> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        let n = self.out.write(b)?;
        if n > 0 {
            self.cut = b[n - 1] != b'\n';
        }
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

type Writer = BufWriter<Sink<File>>;

/// Write one event line and its newline in one `write_all`. A line
/// longer than the buffer goes straight to the file, and a write that
/// fails there (a disk that fills up) can leave a prefix with no
/// newline: the next line then starts with one, so the cut line stays a
/// line of its own and the next event stays parseable. A line still
/// buffered after a failed flush needs none: the next flush goes on
/// with its rest.
fn put<W: Write>(w: &mut BufWriter<Sink<W>>, line: &str, c: &Counters) {
    let mut buf = String::with_capacity(line.len() + 2);
    if w.buffer().is_empty() && w.get_ref().cut {
        buf.push('\n');
    }
    buf.push_str(line);
    buf.push('\n');
    if let Err(e) = w.write_all(buf.as_bytes()) {
        c.write_failed("write", &e);
    }
}

/// The [`Sink`] for `f`, just opened on `path`: cut when the file already
/// ends inside a line (a failed write, or an earlier run that died). The
/// last byte is read through a second, read-only open that must be the
/// same file. Empty and non-regular files end a line. A non-empty file
/// whose last byte cannot be read counts as cut: that costs at most one
/// empty line, where taking a cut file for whole would merge two events.
fn file_sink(f: File, path: &std::path::Path) -> Sink<File> {
    let m = f.metadata().ok();
    let file = m.as_ref().map(|m| (m.dev(), m.ino()));
    let last_cut = |m: &std::fs::Metadata| {
        let r = File::open(path).ok()?;
        let rm = r.metadata().ok()?;
        if (rm.dev(), rm.ino()) != (m.dev(), m.ino()) {
            return None;
        }
        let mut b = [0u8];
        (r.read_at(&mut b, m.len() - 1).ok()? == 1).then_some(b[0] != b'\n')
    };
    let cut = match m.filter(|m| m.is_file() && m.len() > 0) {
        None => false,
        Some(m) => last_cut(&m).unwrap_or(true),
    };
    Sink { out: f, cut, file }
}

fn open_writer(path: &std::path::Path, c: &Counters) -> Option<Writer> {
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        Ok(f) => Some(BufWriter::new(file_sink(f, path))),
        Err(e) => {
            c.write_failed(&format!("open {}", path.display()), &e);
            None
        }
    }
}

/// Go on in a fresh open of `path` (a rotation renamed the old one),
/// after flushing what the old file still has buffered. If that flush
/// fails (a full disk, a file at its size cap) the failure is counted
/// and the bytes it left go to the new file ahead of the next event: the
/// old fd is closed either way, so a full or deleted old file cannot
/// hold the writer. If `path` still names the old file (no rotation)
/// they go on with the line cut there; a different file that ends cut
/// gets a line break before them. A failed open keeps the old file.
fn reopen(file: &mut Option<Writer>, path: &std::path::Path, c: &Counters) {
    let Some(new) = open_writer(path, c) else {
        return;
    };
    let Some(mut old) = file.replace(new) else {
        return;
    };
    if let Err(e) = old.flush() {
        c.write_failed("flush before reopen", &e);
        // into_parts: dropping the old BufWriter would try its file once
        // more, uncounted
        let (old_sink, left) = old.into_parts();
        let left = left.unwrap_or_else(|p| p.into_inner());
        if left.is_empty() {
            return;
        }
        let Some(w) = file.as_mut() else { return };
        let same_file = old_sink.file.is_some() && old_sink.file == w.get_ref().file;
        let apart: &[u8] = if w.get_ref().cut && !same_file { b"\n" } else { b"" };
        if let Err(e) = w
            .write_all(apart)
            .and_then(|()| w.write_all(&left))
            .and_then(|()| w.flush())
        {
            c.write_failed("write carried bytes", &e);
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
                    put(f, line, &c);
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
        self.record_with(req, module, action, detail, None);
    }

    /// [`record`](Self::record) plus extra top-level fields (governance
    /// events carry `principal_id`, `cred_kind`, `chain`, `decision`, …).
    pub fn record_with(
        &self,
        req: &Request,
        module: &str,
        action: Action,
        detail: Value,
        extra: Option<Value>,
    ) {
        let src = EventSource {
            unique_id: self.uids.for_request(req),
            client_ip: req.get_ip("src-ip").map(|a| a.to_string()).unwrap_or_default(),
            uri: req.get("uri").unwrap_or("").into(),
            host: req.get("host").unwrap_or("").into(),
            ja4: req.get("ja4").unwrap_or("").into(),
            ja4h: req.get("ja4h").unwrap_or("").into(),
        };
        self.record_from_with(&src, module, action, detail, extra);
    }

    /// [`record`](Self::record) for a stream without a `Request` (a body
    /// sink reads the NOTIFY view).
    pub fn record_from(&self, src: &EventSource, module: &str, action: Action, detail: Value) {
        self.record_from_with(src, module, action, detail, None);
    }

    fn record_from_with(
        &self,
        src: &EventSource,
        module: &str,
        action: Action,
        detail: Value,
        extra: Option<Value>,
    ) {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let mut line = json!({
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
        });
        if let (Some(Value::Object(extra)), Some(obj)) = (extra, line.as_object_mut()) {
            for (k, v) in extra {
                obj.entry(k).or_insert(v);
            }
        }
        self.record_line(line.to_string());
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

    /// A sink that takes `budget` more bytes, then fails every write (a
    /// disk that fills up); `None` takes everything.
    #[derive(Clone, Default)]
    struct Partial {
        took: Arc<std::sync::Mutex<Vec<u8>>>,
        budget: Arc<std::sync::Mutex<Option<usize>>>,
    }

    impl Write for Partial {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            let mut budget = self.budget.lock().unwrap();
            let n = budget.map_or(b.len(), |left| left.min(b.len()));
            if n == 0 && !b.is_empty() {
                return Err(std::io::Error::other("disk full"));
            }
            if let Some(left) = budget.as_mut() {
                *left -= n;
            }
            self.took.lock().unwrap().extend_from_slice(&b[..n]);
            Ok(n)
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Partial {
        fn set(&self, budget: Option<usize>) {
            *self.budget.lock().unwrap() = budget;
        }
        fn lines(&self) -> Vec<String> {
            let took = String::from_utf8(self.took.lock().unwrap().clone()).unwrap();
            took.lines().map(String::from).collect()
        }
    }

    #[test]
    fn a_line_cut_by_a_failed_write_does_not_take_the_next_one() {
        let c = Counters::default();
        let p = Partial::default();
        let mut w = BufWriter::new(Sink::new(p.clone()));
        // larger than the buffer: BufWriter hands it to the sink at once,
        // which takes a prefix, then fails
        let big = format!("{{\"big\":\"{}\"}}", "x".repeat(3 * w.capacity()));
        p.set(Some(100));
        put(&mut w, &big, &c);
        p.set(None);
        put(&mut w, "{\"next\":1}", &c);
        w.flush().unwrap();
        assert_eq!(p.lines(), [&big[..100], "{\"next\":1}"]);
        assert_eq!(c.write_errors.load(Relaxed), 1);
    }

    #[test]
    fn a_failed_write_adds_no_line_break_where_none_is_cut() {
        let c = Counters::default();
        // nothing of the line taken: dropped whole, no empty line
        let p = Partial::default();
        let mut w = BufWriter::new(Sink::new(p.clone()));
        let big = "y".repeat(3 * w.capacity());
        put(&mut w, "{\"a\":1}", &c);
        w.flush().unwrap();
        p.set(Some(0));
        put(&mut w, &big, &c);
        p.set(None);
        put(&mut w, "{\"b\":2}", &c);
        w.flush().unwrap();
        assert_eq!(p.lines(), ["{\"a\":1}", "{\"b\":2}"]);
        // a buffered line cut by a failed flush: the rest stays buffered
        // and the next flush goes on with it
        let p = Partial::default();
        let mut w = BufWriter::new(Sink::new(p.clone()));
        put(&mut w, "{\"c\":3}", &c);
        p.set(Some(4));
        assert!(w.flush().is_err());
        p.set(None);
        put(&mut w, "{\"d\":4}", &c);
        w.flush().unwrap();
        assert_eq!(p.lines(), ["{\"c\":3}", "{\"d\":4}"]);
    }

    #[test]
    fn a_file_left_cut_gets_a_line_break_on_open() {
        let dir = std::env::temp_dir().join(format!("pa-events-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.log");
        std::fs::write(&path, "{\"a\":1}\n{\"cut").unwrap();
        let log = EventLog::open(Some(path.to_str().unwrap()));
        log.record_line("{\"b\":2}".into());
        wait_for(&log, 1);
        assert_eq!(
            std::fs::read_to_string(&path).unwrap(),
            "{\"a\":1}\n{\"cut\n{\"b\":2}\n"
        );
        // a file that ends a line (or is empty) gets no extra break
        let path2 = dir.join("whole.log");
        std::fs::write(&path2, "{\"a\":1}\n").unwrap();
        let log = EventLog::open(Some(path2.to_str().unwrap()));
        log.record_line("{\"b\":2}".into());
        wait_for(&log, 1);
        assert_eq!(std::fs::read_to_string(&path2).unwrap(), "{\"a\":1}\n{\"b\":2}\n");
        std::fs::remove_dir_all(dir).ok();
    }
}
