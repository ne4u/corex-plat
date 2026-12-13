//! JSON event log — the agent's replacement for coraza-spoa.log.
//!
//! backend/app/services/waf_metrics.py tails this file with the same
//! rotation/offset scheme (`tail_state.py`), so the line format keeps
//! the fields it parses: rule id, severity, message, client IP, URI,
//! action, unique_id (HAProxy format — minted in `unique_id.rs`),
//! plus our extra fields (module, rule name, fingerprints) under
//! names it ignores.
//!
//! Writes are batched on a dedicated writer thread; when the channel is
//! full the emitter falls back to a direct append so decisions are not
//! lost under burst.

use std::io::Write;
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::Mutex;
use std::thread;

use serde_json::{json, Value};
use tracing::warn;
use xngin_rs::Request;

use crate::modules::unique_id::UniqueIds;

enum WriterCmd {
    Line(String),
    Reopen,
}

pub struct EventLog {
    /// None disables file output (events still hit tracing logs).
    path: Option<std::path::PathBuf>,
    tx: Option<SyncSender<WriterCmd>>,
    /// Direct-write fallback when the channel is full.
    direct: Mutex<Option<std::io::BufWriter<std::fs::File>>>,
    /// unique_id minter — the agent also reads it for the
    /// `$xngin_unique_id` verdict var, so both logs agree.
    pub uids: UniqueIds,
}

#[derive(Debug, Clone, Copy)]
pub enum Action {
    Allow,
    Deny(u16),
    Redirect,
    Challenge,
}

fn open_writer(path: &std::path::Path) -> Option<std::io::BufWriter<std::fs::File>> {
    match std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
    {
        Ok(f) => Some(std::io::BufWriter::new(f)),
        Err(e) => {
            warn!("events: cannot open {}: {e} — event log disabled", path.display());
            None
        }
    }
}

fn writer_loop(path: std::path::PathBuf, rx: mpsc::Receiver<WriterCmd>) {
    let mut file = open_writer(&path);
    while let Ok(cmd) = rx.recv() {
        match cmd {
            WriterCmd::Reopen => {
                if let Some(mut f) = file.take() {
                    let _ = f.flush();
                }
                file = open_writer(&path);
            }
            WriterCmd::Line(first) => {
                let mut batch = vec![first];
                let mut reopen = false;
                loop {
                    match rx.try_recv() {
                        Ok(WriterCmd::Line(line)) => batch.push(line),
                        Ok(WriterCmd::Reopen) => reopen = true,
                        Err(_) => break,
                    }
                }
                if reopen {
                    if let Some(mut f) = file.take() {
                        let _ = f.flush();
                    }
                    file = open_writer(&path);
                }
                if file.is_none() {
                    file = open_writer(&path);
                }
                if let Some(f) = file.as_mut() {
                    for line in &batch {
                        let _ = writeln!(f, "{line}");
                    }
                    let _ = f.flush();
                }
            }
        }
    }
    if let Some(mut f) = file {
        let _ = f.flush();
    }
}

impl EventLog {
    /// Open (append) the event file — SIGUSR1/reopen semantics: the
    /// backend rotates the file then signals; `reopen()` re-creates it.
    pub fn open(path: Option<&str>) -> Self {
        let path = path.map(std::path::PathBuf::from);
        let (tx, direct) = if let Some(ref p) = path {
            let (tx, rx) = mpsc::sync_channel::<WriterCmd>(1024);
            let path_clone = p.clone();
            thread::Builder::new()
                .name("policy-events".into())
                .spawn(move || writer_loop(path_clone, rx))
                .ok();
            (Some(tx), Mutex::new(open_writer(p)))
        } else {
            (None, Mutex::new(None))
        };
        Self {
            path,
            tx,
            direct,
            uids: UniqueIds::default(),
        }
    }

    pub fn reopen(&self) {
        if let Some(tx) = &self.tx {
            let _ = tx.send(WriterCmd::Reopen);
        }
        if let Some(p) = &self.path {
            *self.direct.lock().unwrap() = open_writer(p);
        }
    }

    /// Emit one decision event — called once per request that produced a
    /// non-allow verdict or matched a `log`-flagged rule.
    pub fn record(&self, req: &Request, module: &str, action: Action, detail: Value) {
        let ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let line = json!({
            "time": ts,
            "unique_id": self.uids.for_request(req),
            "client_ip": req.get_ip("src-ip").map(|a| a.to_string()).unwrap_or_default(),
            "uri": req.get("uri").unwrap_or(""),
            "host": req.get("host").unwrap_or(""),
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
            "ja4": req.get("ja4").unwrap_or(""),
            "ja4h": req.get("ja4h").unwrap_or(""),
            "detail": detail,
        })
        .to_string();

        if let Some(tx) = &self.tx {
            match tx.try_send(WriterCmd::Line(line.clone())) {
                Ok(()) => return,
                Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                    // Fall through to direct write.
                }
            }
        }
        if let Ok(mut guard) = self.direct.lock() {
            if let Some(w) = guard.as_mut() {
                let _ = writeln!(w, "{line}");
                let _ = w.flush();
            }
        }
    }
}
