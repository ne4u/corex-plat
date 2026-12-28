//! JSON event log — the agent's replacement for coraza-spoa.log.
//!
//! backend/app/services/waf_metrics.py tails this file with the same
//! rotation/offset scheme (`tail_state.py`), so the line format keeps
//! the fields it parses: rule id, severity, message, client IP, URI,
//! action, unique_id (HAProxy format — minted in `unique_id.rs`),
//! plus our extra fields (module, rule name, fingerprints) under
//! names it ignores.
//!
//! A dedicated writer thread turns events into lines and writes them in
//! batches. A decision never waits for the log: when the queue is full (a
//! slow or full disk) or the writer is gone, the event is dropped and
//! counted in `dropped`.

use std::fs::File;
use std::io::{BufWriter, Write};
use std::os::unix::fs::{FileExt, MetadataExt};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use serde::Serialize;
use serde_json::{json, Map, Value};
use tracing::warn;
use xngin_rs::Request;

use crate::modules::unique_id::UniqueIds;

/// Events queued for the writer; more are dropped.
const QUEUE: usize = 16_384;

/// Memory they may take up: a request can have a long URI.
const QUEUE_BYTES: usize = 64 * 1024 * 1024;

/// Most lines the writer takes before it flushes and looks for a
/// reopen: a queue that never runs empty still lets a rotation through.
const BATCH: usize = 256;

/// The backend rotates the log long before this, but only on the node it runs
/// on, and only while it runs. The log must not fill the disk otherwise.
const MAX_BYTES: u64 = 100 * 1024 * 1024;

/// How long the writer lets events gather once it has caught up. Waking it
/// costs a request more than the event does, so not every one should.
const GATHER: Duration = Duration::from_millis(5);

enum WriterCmd {
    #[cfg(test)]
    Line(String),
    Event(Box<Event>),
    Reopen,
    /// Answered once all that was queued before is in the file.
    Flush(SyncSender<()>),
}

/// A decision as the request left it. The writer makes the line.
struct Event {
    /// seconds since 1970
    time: u64,
    src: EventSource,
    module: &'static str,
    action: Action,
    detail: Value,
    /// more top-level fields; they never replace one of [`Line`]
    extra: Option<Map<String, Value>>,
    /// what it counts for in `Counters::queued`
    size: usize,
}

/// Roughly the memory a value takes up.
fn held_by(v: &Value) -> usize {
    size_of_val(v)
        + match v {
            Value::String(s) => s.len(),
            Value::Array(a) => a.iter().map(held_by).sum(),
            Value::Object(o) => o.iter().map(|(k, v)| k.len() + held_by(v)).sum(),
            _ => 0,
        }
}

#[derive(Serialize)]
struct Line<'a> {
    action: &'static str,
    client_ip: &'a str,
    detail: &'a Value,
    host: &'a str,
    ja4: &'a str,
    ja4h: &'a str,
    module: &'static str,
    msg: &'a Value,
    rule_id: &'a Value,
    severity: &'a Value,
    status: u16,
    time: u64,
    unique_id: &'a str,
    uri: &'a str,
    #[serde(flatten)]
    extra: Option<&'a Map<String, Value>>,
}

impl Event {
    fn line(&mut self) -> String {
        const OWN: [&str; 14] = [
            "action", "client_ip", "detail", "host", "ja4", "ja4h", "module", "msg", "rule_id",
            "severity", "status", "time", "unique_id", "uri",
        ];
        if let Some(extra) = &mut self.extra {
            extra.retain(|k, _| !OWN.contains(&k.as_str()));
        }
        let of = |field: &str| self.detail.get(field).unwrap_or(&Value::Null);
        let line = Line {
            action: match self.action {
                Action::Allow => "pass",
                Action::Deny(_) => "deny",
                Action::Redirect => "redirect",
                Action::Challenge => "challenge",
            },
            client_ip: &self.src.client_ip,
            detail: &self.detail,
            host: &self.src.host,
            ja4: &self.src.ja4,
            ja4h: &self.src.ja4h,
            module: self.module,
            msg: of("msg"),
            rule_id: of("rule_id"),
            severity: of("severity"),
            status: match self.action {
                Action::Deny(status) => status,
                _ => 0,
            },
            time: self.time,
            unique_id: &self.src.unique_id,
            uri: &self.src.uri,
            extra: self.extra.as_ref(),
        };
        // Strings, numbers and string keys only: this cannot fail.
        serde_json::to_string(&line).unwrap_or_default()
    }
}

#[derive(Default)]
struct Counters {
    /// lines handed to the file in a batch the writer finished
    written: AtomicU64,
    /// lines lost to a full queue or a writer that is gone
    dropped: AtomicU64,
    /// failed write/flush/open attempts (the first one is logged)
    write_errors: AtomicU64,
    /// bytes of the events in the queue, see [`QUEUE_BYTES`]
    queued: AtomicUsize,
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

/// Rename a log of more than `max` bytes to `.1`, over an older one, and go on
/// in a new file.
fn rotate(file: &mut Option<Writer>, path: &std::path::Path, max: u64, c: &Counters) {
    let Some(sink) = file.as_ref().map(|w| w.get_ref()) else {
        return;
    };
    if !sink.out.metadata().is_ok_and(|m| m.is_file() && m.len() > max) {
        return;
    }
    // Another agent with the same log may have done it already.
    let current = std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()));
    if current.is_some() && current == sink.file {
        let mut old = path.as_os_str().to_owned();
        old.push(".1");
        if let Err(e) = std::fs::rename(path, old) {
            c.write_failed("rotate", &e);
            return;
        }
    }
    reopen(file, path, c);
}

/// Whether the log was rotated since it was opened. The backend tells the agent
/// next to it, but others can have the same log.
fn was_replaced(file: &Option<Writer>, path: &std::path::Path) -> bool {
    let opened = file.as_ref().and_then(|w| w.get_ref().file);
    match std::fs::metadata(path) {
        Ok(m) => opened.is_some_and(|f| f != (m.dev(), m.ino())),
        Err(e) => e.kind() == std::io::ErrorKind::NotFound,
    }
}

fn writer_loop(path: std::path::PathBuf, rx: mpsc::Receiver<WriterCmd>, c: Arc<Counters>) {
    let mut file = open_writer(&path, &c);
    let mut batch: Vec<String> = Vec::with_capacity(BATCH);
    while let Ok(first) = rx.recv() {
        batch.clear();
        let mut reopen_after = false;
        let mut flushed = None;
        let mut next = Some(first);
        while let Some(cmd) = next {
            match cmd {
                #[cfg(test)]
                WriterCmd::Line(line) => batch.push(line),
                WriterCmd::Event(mut event) => {
                    c.queued.fetch_sub(event.size, Relaxed);
                    batch.push(event.line());
                }
                WriterCmd::Reopen => {
                    reopen_after = true;
                    break;
                }
                WriterCmd::Flush(done) => {
                    flushed = Some(done);
                    break;
                }
            }
            next = if batch.len() < BATCH { rx.try_recv().ok() } else { None };
        }
        if batch.is_empty() {
            if let Some(done) = flushed {
                let _ = done.send(());
            } else {
                reopen(&mut file, &path, &c);
            }
            continue;
        }
        if file.is_none() {
            file = open_writer(&path, &c);
        } else if was_replaced(&file, &path) {
            reopen(&mut file, &path, &c);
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
                rotate(&mut file, &path, MAX_BYTES, &c);
            }
            None => {
                c.dropped.fetch_add(batch.len() as u64, Relaxed);
            }
        }
        if let Some(done) = flushed {
            let _ = done.send(());
        } else if reopen_after {
            reopen(&mut file, &path, &c);
        } else if batch.len() < BATCH {
            thread::sleep(GATHER);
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

    /// Wait until the events queued so far are written, but no longer than
    /// `limit`: the disk may be stuck. Returns whether they are. Not for a
    /// thread that requests need.
    pub fn flush(&self, limit: Duration) -> bool {
        let Some(tx) = &self.tx else { return true };
        let end = Instant::now() + limit;
        let (done, flushed) = mpsc::sync_channel(1);
        let mut cmd = WriterCmd::Flush(done);
        loop {
            match tx.try_send(cmd) {
                Ok(()) => break,
                Err(TrySendError::Full(back)) if Instant::now() < end => cmd = back,
                Err(_) => return false,
            }
            thread::sleep(Duration::from_millis(1));
        }
        flushed
            .recv_timeout(end.saturating_duration_since(Instant::now()))
            .is_ok()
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
    #[cfg(test)]
    fn record_line(&self, line: String) {
        if let Some(tx) = &self.tx {
            if tx.try_send(WriterCmd::Line(line)).is_err() {
                self.c.dropped.fetch_add(1, Relaxed);
            }
        }
    }

    /// Emit one decision event — called once per request that produced a
    /// non-allow verdict or matched a `log`-flagged rule.
    pub fn record(&self, req: &Request, module: &'static str, action: Action, detail: Value) {
        self.record_with(req, module, action, detail, None);
    }

    /// [`record`](Self::record) plus extra top-level fields (governance
    /// events carry `principal_id`, `cred_kind`, `chain`, `decision`, …).
    pub fn record_with(
        &self,
        req: &Request,
        module: &'static str,
        action: Action,
        detail: Value,
        extra: Option<Value>,
    ) {
        if self.tx.is_none() {
            return;
        }
        let src = EventSource {
            unique_id: self.uids.for_request(req),
            client_ip: req.get_ip("src-ip").map(|a| a.to_string()).unwrap_or_default(),
            uri: req.get("uri").unwrap_or("").into(),
            host: req.get("host").unwrap_or("").into(),
            ja4: req.get("ja4").unwrap_or("").into(),
            ja4h: req.get("ja4h").unwrap_or("").into(),
        };
        self.queue(src, module, action, detail, extra);
    }

    /// [`record`](Self::record) for a stream without a `Request` (a body
    /// sink reads the NOTIFY view).
    pub fn record_from(&self, src: &EventSource, module: &'static str, action: Action, detail: Value) {
        self.queue(src.clone(), module, action, detail, None);
    }

    fn queue(
        &self,
        src: EventSource,
        module: &'static str,
        action: Action,
        detail: Value,
        extra: Option<Value>,
    ) {
        let Some(tx) = &self.tx else { return };
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let size = size_of::<Event>()
            + [&src.unique_id, &src.client_ip, &src.uri, &src.host, &src.ja4, &src.ja4h]
                .iter()
                .map(|s| s.len())
                .sum::<usize>()
            + held_by(&detail)
            + extra.as_ref().map_or(0, held_by);
        let extra = match extra {
            Some(Value::Object(fields)) => Some(fields),
            _ => None,
        };
        let event = Box::new(Event { time, src, module, action, detail, extra, size });
        let fits = self.c.queued.fetch_add(size, Relaxed) + size <= QUEUE_BYTES;
        if !fits || tx.try_send(WriterCmd::Event(event)).is_err() {
            self.c.queued.fetch_sub(size, Relaxed);
            self.c.dropped.fetch_add(1, Relaxed);
        }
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

    /// The backend tells one agent only, but several can write to the same log.
    #[test]
    fn notices_a_rotation_that_nobody_tells_it() {
        let dir = std::env::temp_dir().join(format!("pa-events-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.log");
        let logs = [EventLog::open(path.to_str()), EventLog::open(path.to_str())];
        for round in 0..3 {
            if round > 0 {
                std::fs::rename(&path, dir.join("events.log.1")).unwrap();
            }
            for log in &logs {
                log.record_line(format!("{{\"a\":{round}}}"));
                wait_for(log, round + 1);
            }
            assert_eq!(std::fs::read_to_string(&path).unwrap(), format!("{{\"a\":{round}}}\n").repeat(2));
        }
        std::fs::remove_dir_all(dir).ok();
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
    fn a_log_that_grows_too_big_is_rotated() {
        let dir = std::env::temp_dir().join(format!("pa-events-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.log");
        let c = Counters::default();
        let read = |name: &str| std::fs::read_to_string(dir.join(name)).unwrap();
        // Two agents can have the same log.
        let (mut one, mut two) = (open_writer(&path, &c), open_writer(&path, &c));
        let write = |w: &mut Option<Writer>, line: &str| {
            put(w.as_mut().unwrap(), line, &c);
            w.as_mut().unwrap().flush().unwrap();
        };
        write(&mut one, "first");
        rotate(&mut one, &path, 6, &c);
        assert_eq!(read("events.log"), "first\n", "not more than the limit");
        write(&mut two, "second");
        rotate(&mut one, &path, 6, &c);
        rotate(&mut two, &path, 6, &c);
        write(&mut one, "third");
        write(&mut two, "fourth");
        assert_eq!(read("events.log.1"), "first\nsecond\n", "rotated once");
        assert_eq!(read("events.log"), "third\nfourth\n");
        rotate(&mut one, &path, 6, &c);
        assert_eq!(read("events.log.1"), "third\nfourth\n", "the older one is gone");
        assert_eq!(c.write_errors.load(Relaxed), 0);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn flush_waits_for_all_that_is_queued() {
        let path = std::env::temp_dir().join(format!("pa-events-{}", rand::random::<u64>()));
        let log = EventLog::open(path.to_str());
        for i in 0..QUEUE {
            log.record_line(format!("{i}"));
        }
        let queued = QUEUE - log.stats_json()["dropped"].as_u64().unwrap() as usize;
        assert!(log.flush(Duration::from_secs(10)));
        let written = std::fs::read_to_string(&path).unwrap();
        assert_eq!(written.lines().count(), queued);
        assert!(log.flush(Duration::from_secs(10)), "nothing queued");
        std::fs::remove_file(path).ok();
    }

    #[test]
    fn flush_gives_up_on_a_writer_that_is_stuck() {
        for queued in [0, 1] {
            let (tx, _rx) = mpsc::sync_channel::<WriterCmd>(1);
            let log = EventLog { tx: Some(tx), c: Arc::default(), uids: UniqueIds::default() };
            for _ in 0..queued {
                log.record_line("{}".into());
            }
            let start = Instant::now();
            assert!(!log.flush(Duration::from_millis(50)));
            assert!(start.elapsed() < Duration::from_secs(5));
        }
    }

    #[test]
    fn an_event_becomes_a_line_with_all_fields() {
        let dir = std::env::temp_dir().join(format!("pa-events-{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("events.log");
        let log = EventLog::open(Some(path.to_str().unwrap()));
        let src = EventSource {
            unique_id: "id-1".into(),
            client_ip: "192.0.2.1".into(),
            uri: "/a?q=\"x\"\n".into(),
            host: "example.com".into(),
            ja4: "t13d".into(),
            ja4h: "ge11".into(),
        };
        let detail = json!({"msg": "why", "rule_id": "942100", "matched_rules": "942100,949110"});
        log.record_from(&src, "waf", Action::Deny(403), detail.clone());
        log.queue(
            src.clone(),
            "governance",
            Action::Allow,
            json!({}),
            Some(json!({"principal_id": "p1", "chain": ["a", "b"], "uri": "not this one"})),
        );
        wait_for(&log, 2);
        let text = std::fs::read_to_string(&path).unwrap();
        let mut lines = text.lines().map(|l| serde_json::from_str::<Value>(l).unwrap());
        let (mut first, mut second) = (lines.next().unwrap(), lines.next().unwrap());
        for line in [&mut first, &mut second] {
            let time = line.as_object_mut().unwrap().remove("time").unwrap();
            assert!(time.as_u64().unwrap() > 1_700_000_000);
        }
        let own = json!({
            "unique_id": "id-1", "client_ip": "192.0.2.1", "uri": "/a?q=\"x\"\n",
            "host": "example.com", "ja4": "t13d", "ja4h": "ge11",
        });
        let with = |more: Value| {
            let mut line = own.clone();
            line.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            line
        };
        assert_eq!(first, with(json!({
            "module": "waf", "action": "deny", "status": 403, "rule_id": "942100",
            "severity": null, "msg": "why", "detail": detail,
        })));
        assert_eq!(second, with(json!({
            "module": "governance", "action": "pass", "status": 0, "rule_id": null,
            "severity": null, "msg": null, "detail": {}, "principal_id": "p1", "chain": ["a", "b"],
        })));
        assert_eq!(log.c.queued.load(Relaxed), 0);
        std::fs::remove_dir_all(dir).ok();
    }

    #[test]
    fn long_requests_cannot_fill_the_memory() {
        let (tx, _rx) = mpsc::sync_channel::<WriterCmd>(QUEUE);
        let log = EventLog { tx: Some(tx), c: Arc::default(), uids: UniqueIds::default() };
        let src = EventSource { uri: "x".repeat(1024 * 1024), ..Default::default() };
        for _ in 0..70 {
            log.record_from(&src, "waf", Action::Deny(403), json!({"msg": "long"}));
        }
        assert_eq!(log.stats_json()["dropped"], 7);
        assert!(log.c.queued.load(Relaxed) <= QUEUE_BYTES);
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
