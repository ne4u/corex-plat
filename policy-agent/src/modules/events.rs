//! JSON event log — the agent's replacement for coraza-spoa.log.
//!
//! backend/app/services/waf_metrics.py tails this file with the same
//! rotation/offset scheme (`tail_state.py`), so the line format keeps
//! the fields it parses: rule id, severity, message, client IP, URI,
//! action, unique_id (HAProxy format — minted in `unique_id.rs`),
//! plus our extra fields (module, rule name, fingerprints) under
//! names it ignores.

use std::io::Write;
use std::sync::Mutex;

use serde_json::{json, Value};
use tracing::warn;
use xngin_rs::Request;

use crate::modules::unique_id::UniqueIds;

pub struct EventLog {
    /// None disables file output (events still hit tracing logs).
    path: Option<std::path::PathBuf>,
    writer: Mutex<Option<std::io::BufWriter<std::fs::File>>>,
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

impl EventLog {
    /// Open (append) the event file — SIGHUP/reopen semantics: the
    /// backend rotates the file then signals; `reopen()` re-creates it.
    pub fn open(path: Option<&str>) -> Self {
        let writer = path.and_then(|p| {
            let file = std::fs::OpenOptions::new().create(true).append(true).open(p);
            match file {
                Ok(f) => Some(std::io::BufWriter::new(f)),
                Err(e) => {
                    warn!("events: cannot open {p}: {e} — event log disabled");
                    None
                }
            }
        });
        Self {
            path: path.map(Into::into),
            writer: Mutex::new(writer),
            uids: UniqueIds::default(),
        }
    }

    pub fn reopen(&self) {
        if let Some(p) = &self.path {
            if let Ok(f) = std::fs::OpenOptions::new().create(true).append(true).open(p) {
                *self.writer.lock().unwrap() = Some(std::io::BufWriter::new(f));
            }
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
        });
        if let Ok(mut guard) = self.writer.lock() {
            if let Some(w) = guard.as_mut() {
                let _ = writeln!(w, "{line}");
                let _ = w.flush();
            }
        }
    }
}
