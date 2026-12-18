//! Response-body data-leak scan: literal phrases (SQL errors, stack
//! traces) and secret detectors (the API discovery PII set) searched in
//! decoded response bodies, after nginx-xngin's `leak_watch` example.
//!
//! A body is fed in decoded pieces ([`LeakWatch::feed`]); a scan keeps a
//! tail of what it saw, so a phrase split across pieces is always found
//! and a detector match that crosses into a piece is found when it starts
//! at most [`RE_WINDOW`] bytes before it. The first hit ends the scan.
//!
//! A detector match that ends exactly at the end of a piece is judged
//! with that end as the end of the text, so a trailing `\b` can fire on
//! a token the next piece continues.

use std::collections::HashSet;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::bytes::{Regex, RegexSet};

use crate::config::LeakWatchCfg;
use crate::modules::armor::pii;

/// Bytes before a new piece that a detector match crossing into it may
/// start in.
pub const RE_WINDOW: usize = 512;

/// Largest `context_bytes`.
pub const CONTEXT_MAX: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LeakAction {
    Log,
    /// deny a held response with this status; a tap only logs
    Deny(u16),
}

struct Phrases {
    ac: AhoCorasick,
    /// as configured, trimmed
    text: Vec<String>,
}

struct Detectors {
    set: RegexSet,
    each: Vec<(&'static str, Regex)>,
}

/// One bundle's compiled leak list.
pub struct LeakWatch {
    enabled: bool,
    listeners: HashSet<i64>,
    phrases: Option<Phrases>,
    detectors: Option<Detectors>,
    /// bytes a scan keeps between pieces
    keep: usize,
    pub action: LeakAction,
    pub max_decoded: usize,
    pub context: usize,
}

/// The first hit of a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeakHit {
    /// `phrase` or `detector`
    pub kind: &'static str,
    /// the phrase as configured, or the detector class
    pub entry: String,
    /// 1-based position of a phrase in the list; 0 for a detector
    pub index: usize,
    /// decoded byte offset of the match in the body
    pub offset: usize,
    /// up to `context` decoded bytes each side of the match, lossy UTF-8;
    /// None under `context_bytes: 0`
    pub fragment: Option<String>,
}

impl LeakHit {
    /// The event's `rule_id`: `leak:phrase:<n>` or `leak:detector:<class>`.
    pub fn rule_id(&self) -> String {
        match self.kind {
            "phrase" => format!("leak:phrase:{}", self.index),
            _ => format!("leak:detector:{}", self.entry),
        }
    }
}

/// One body's scan state.
#[derive(Debug, Default)]
pub struct LeakScan {
    /// tail of what was fed, then the new piece
    win: Vec<u8>,
    /// `win[..ctx]` is look-behind only (the byte before the window)
    ctx: usize,
    /// decoded bytes fed, at most `max_decoded`
    seen: usize,
    /// bytes past `max_decoded` arrived: the body was not scanned whole
    pub cut: bool,
    /// a hit ended the scan
    pub done: bool,
}

impl LeakScan {
    pub fn seen(&self) -> usize {
        self.seen
    }
}

impl LeakWatch {
    pub fn disabled() -> Self {
        Self {
            enabled: false,
            listeners: HashSet::new(),
            phrases: None,
            detectors: None,
            keep: 0,
            action: LeakAction::Log,
            max_decoded: 0,
            context: 0,
        }
    }

    /// Compile `cfg`; a disabled section compiles nothing. The errors are
    /// the ones a reload (or `--check-config`) reports.
    pub fn load(cfg: &LeakWatchCfg) -> anyhow::Result<Self> {
        if !cfg.enabled {
            return Ok(Self::disabled());
        }
        let action = match cfg.action.as_str() {
            "" | "log" => LeakAction::Log,
            "deny" => match cfg.deny_status {
                n @ 400..=599 => LeakAction::Deny(n),
                n => anyhow::bail!("leak_watch: deny_status is 400 to 599, not {n}"),
            },
            a => anyhow::bail!("leak_watch: action is log or deny, not {a:?}"),
        };
        if cfg.max_decoded == 0 {
            anyhow::bail!("leak_watch: max_decoded must be at least 1");
        }
        if cfg.context_bytes > CONTEXT_MAX {
            anyhow::bail!("leak_watch: context_bytes is at most {CONTEXT_MAX}");
        }
        let text: Vec<String> = cfg
            .phrases
            .iter()
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        let phrases = if text.is_empty() {
            None
        } else {
            let ac = AhoCorasickBuilder::new()
                .match_kind(MatchKind::LeftmostFirst)
                .ascii_case_insensitive(cfg.phrases_icase)
                .build(&text)
                .map_err(|e| anyhow::anyhow!("leak_watch: phrases: {e}"))?;
            Some(Phrases { ac, text })
        };
        let mut classes: Vec<&str> = Vec::new();
        for c in &cfg.detectors {
            let c = c.trim();
            if c.is_empty() || classes.contains(&c) {
                continue;
            }
            if pii::detector_pattern(c).is_none() {
                let known: Vec<_> = pii::detector_classes().collect();
                anyhow::bail!(
                    "leak_watch: unknown detector {c:?} (one of {})",
                    known.join(", ")
                );
            }
            classes.push(c);
        }
        let detectors = if classes.is_empty() {
            None
        } else {
            let pats: Vec<(&'static str, &'static str)> = classes
                .iter()
                .filter_map(|c| pii::detector_pattern(c))
                .collect();
            let set = RegexSet::new(pats.iter().map(|(_, p)| p))?;
            let each = pats
                .iter()
                .map(|(c, p)| Ok((*c, Regex::new(p)?)))
                .collect::<Result<Vec<_>, regex::Error>>()?;
            Some(Detectors { set, each })
        };
        if phrases.is_none() && detectors.is_none() {
            anyhow::bail!("leak_watch: enabled with no phrases and no detectors");
        }
        let phrase_keep = phrases
            .as_ref()
            .and_then(|p| p.text.iter().map(String::len).max())
            .map_or(0, |n| n - 1);
        let keep = if detectors.is_some() {
            phrase_keep.max(RE_WINDOW)
        } else {
            phrase_keep
        };
        Ok(Self {
            enabled: true,
            listeners: cfg.listener_ids.iter().copied().collect(),
            phrases,
            detectors,
            keep,
            action,
            max_decoded: cfg.max_decoded,
            context: cfg.context_bytes,
        })
    }

    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// Phrases plus detector classes.
    pub fn pattern_count(&self) -> usize {
        self.phrases.as_ref().map_or(0, |p| p.text.len())
            + self.detectors.as_ref().map_or(0, |d| d.each.len())
    }

    /// Does the scan apply to a response of `listener`?
    pub fn in_scope(&self, listener: Option<i64>) -> bool {
        self.enabled
            && (self.listeners.is_empty() || listener.is_some_and(|l| self.listeners.contains(&l)))
    }

    /// Feed the next decoded piece. Returns the first hit; after a hit,
    /// or once `max_decoded` bytes were fed, later pieces are ignored.
    pub fn feed(&self, s: &mut LeakScan, data: &[u8]) -> Option<LeakHit> {
        if s.done || !self.enabled {
            return None;
        }
        let room = self.max_decoded.saturating_sub(s.seen);
        let n = data.len().min(room);
        s.cut |= n < data.len();
        if n == 0 {
            return None;
        }
        let piece_at = s.win.len();
        let piece_offset = s.seen;
        s.seen += n;
        s.win.extend_from_slice(&data[..n]);
        if let Some((kind, entry, index, start, end)) = self.find(&s.win, s.ctx) {
            s.done = true;
            let offset = (piece_offset + start).saturating_sub(piece_at);
            let fragment = (self.context > 0).then(|| {
                let from = start.saturating_sub(self.context).max(s.ctx);
                let to = (end + self.context).min(s.win.len());
                String::from_utf8_lossy(&s.win[from..to]).into_owned()
            });
            s.win = Vec::new();
            return Some(LeakHit {
                kind,
                entry,
                index,
                offset,
                fragment,
            });
        }
        let keep = self.keep.max(self.context);
        if s.win.len() > keep + 1 {
            let start = s.win.len() - keep;
            s.win.drain(..start - 1);
            s.ctx = 1;
        }
        None
    }

    /// The whole body at once (a held response).
    pub fn scan_all(&self, body: &[u8]) -> (Option<LeakHit>, LeakScan) {
        let mut s = LeakScan::default();
        let hit = self.feed(&mut s, body);
        (hit, s)
    }

    /// The leftmost hit in `win[from..]`: (kind, entry, index, start, end)
    /// in window coordinates.
    fn find(&self, win: &[u8], from: usize) -> Option<(&'static str, String, usize, usize, usize)> {
        let mut best: Option<(&'static str, String, usize, usize, usize)> = None;
        if let Some(p) = &self.phrases {
            if let Some(m) = p.ac.find(&win[from..]) {
                let i = m.pattern().as_usize();
                best = Some(("phrase", p.text[i].clone(), i + 1, from + m.start(), from + m.end()));
            }
        }
        if let Some(d) = &self.detectors {
            if d.set.is_match_at(win, from) {
                for i in d.set.matches_at(win, from).iter() {
                    let (class, re) = &d.each[i];
                    let Some(m) = first_match(class, re, win, from) else {
                        continue;
                    };
                    if best.as_ref().is_none_or(|b| m.0 < b.3) {
                        best = Some(("detector", (*class).to_string(), 0, m.0, m.1));
                    }
                }
            }
        }
        best
    }
}

/// The first match of `re` in `win[from..]` (look-behind sees
/// `win[..from]`); a card candidate must pass Luhn.
fn first_match(class: &str, re: &Regex, win: &[u8], from: usize) -> Option<(usize, usize)> {
    let mut at = from;
    while let Some(m) = re.find_at(win, at) {
        if class != "card" || pii::luhn_ok(&String::from_utf8_lossy(m.as_bytes())) {
            return Some((m.start(), m.end()));
        }
        at = m.end().max(m.start() + 1);
        if at > win.len() {
            break;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(phrases: &[&str], detectors: &[&str]) -> LeakWatchCfg {
        LeakWatchCfg {
            enabled: true,
            phrases: phrases.iter().map(|s| s.to_string()).collect(),
            detectors: detectors.iter().map(|s| s.to_string()).collect(),
            ..Default::default()
        }
    }

    fn fed(w: &LeakWatch, pieces: &[&[u8]]) -> (Option<LeakHit>, LeakScan) {
        let mut s = LeakScan::default();
        for p in pieces {
            if let Some(h) = w.feed(&mut s, p) {
                return (Some(h), s);
            }
        }
        (None, s)
    }

    #[test]
    fn phrase_split_across_pieces_is_found() {
        let w = LeakWatch::load(&cfg(&["Traceback (most recent call last)"], &[])).unwrap();
        let (h, _) = fed(&w, &[b"<pre>Trace", b"back (most rec", b"ent call last)\n"]);
        let h = h.unwrap();
        assert_eq!((h.kind, h.index, h.offset), ("phrase", 1, 5));
        assert_eq!(h.rule_id(), "leak:phrase:1");
        assert_eq!(h.fragment, None, "context 0 keeps no body byte");
    }

    #[test]
    fn detector_hit_with_context_and_offset() {
        let mut c = cfg(&[], &["aws_key"]);
        c.context_bytes = 4;
        let w = LeakWatch::load(&c).unwrap();
        let body = b"0123456789 key=AKIAABCDEFGHIJKLMNOP; end";
        let (h, _) = fed(&w, &[&body[..20], &body[20..]]);
        let h = h.unwrap();
        assert_eq!((h.kind, h.entry.as_str(), h.offset), ("detector", "aws_key", 15));
        assert_eq!(h.fragment.as_deref(), Some("key=AKIAABCDEFGHIJKLMNOP; en"));
        assert_eq!(h.rule_id(), "leak:detector:aws_key");
    }

    #[test]
    fn tail_trim_keeps_word_boundary_context() {
        // `ceyJ...` is no JWT (no \b before e). The first piece is trimmed
        // so that the window starts at `c`: the look-behind byte must keep
        // the trim point from reading as the start of the text.
        let w = LeakWatch::load(&cfg(&[], &["jwt"])).unwrap();
        let mut first = b"xxceyJ".to_vec();
        first.extend(std::iter::repeat_n(b'A', RE_WINDOW - 3));
        assert_eq!(first.len(), RE_WINDOW + 3);
        let second = b".BBBBBBBBBB.sig";
        let (h, s) = fed(&w, &[&first, second]);
        assert_eq!(h, None);
        assert_eq!(s.ctx, 1);
        // the same token at a real word start is found across the trim
        first[2] = b' ';
        assert!(fed(&w, &[&first, second]).0.is_some());
    }

    #[test]
    fn card_needs_luhn_and_leftmost_wins() {
        let w = LeakWatch::load(&cfg(&["SQL syntax"], &["card"])).unwrap();
        let (h, _) = fed(&w, &[b"4111 1111 1111 1112 then 4111 1111 1111 1111 SQL syntax"]);
        assert_eq!(h.unwrap().offset, 25);
    }

    #[test]
    fn icase_and_cap() {
        let mut c = cfg(&["ORA-00933"], &[]);
        c.phrases_icase = true;
        c.max_decoded = 8;
        let w = LeakWatch::load(&c).unwrap();
        let (h, s) = fed(&w, &[b"xx ", b"ora-00933"]);
        assert_eq!(h, None, "past max_decoded");
        assert!(s.cut);
        c.max_decoded = 1024;
        let w = LeakWatch::load(&c).unwrap();
        assert!(w.scan_all(b"xx ora-00933").0.is_some());
    }

    #[test]
    fn scope_and_bad_configs() {
        let mut c = cfg(&["x1"], &[]);
        c.listener_ids = vec![7];
        let w = LeakWatch::load(&c).unwrap();
        assert!(w.in_scope(Some(7)) && !w.in_scope(Some(8)) && !w.in_scope(None));
        assert!(!LeakWatch::load(&LeakWatchCfg::default()).unwrap().in_scope(Some(7)));
        for (bad, msg) in [
            (cfg(&[], &[]), "no phrases"),
            (cfg(&[], &["nope"]), "unknown detector"),
            (
                LeakWatchCfg {
                    action: "block".into(),
                    ..cfg(&["x"], &[])
                },
                "action",
            ),
            (
                LeakWatchCfg {
                    action: "deny".into(),
                    deny_status: 200,
                    ..cfg(&["x"], &[])
                },
                "deny_status",
            ),
            (
                LeakWatchCfg {
                    context_bytes: CONTEXT_MAX + 1,
                    ..cfg(&["x"], &[])
                },
                "context_bytes",
            ),
        ] {
            let e = LeakWatch::load(&bad).err().expect(msg).to_string();
            assert!(e.contains(msg), "{e}");
        }
    }
}
