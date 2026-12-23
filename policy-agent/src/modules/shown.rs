//! Which identifiers the application has shown each user, for rules that let
//! a user open only those.
//!
//! Valkey layout, shared by all agents. `<rule>` includes a hash of what the
//! rule reads, so that a changed rule starts afresh:
//!
//! - `s:<rule>`: since when pages are read for this rule (Unix ms). Agents
//!   keep it alive, so it is gone soon after the rule is, and whenever Valkey
//!   loses its data.
//! - `n:<rule>:<hash of the user>` and `o:<same>`: the identifiers, as keyed
//!   hashes, in two sets. New ones go to `n`. When that is old or full it
//!   replaces `o`, which takes the oldest with it.
//!
//! Whoever logged in before `s` may have seen pages that nobody read. They
//! are not judged until they log in again or those pages are out of date.
//!
//! Each agent also remembers what it read itself. That answers most requests
//! without Valkey, and holds what Valkey still has to be told.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use redis::Script;

use crate::modules::logins::{now_ms, READ_BUDGET, WRITE_BUDGET};
use crate::modules::state::ValkeyClient;

const PREFIX: &str = "cx:shown:v1:";
const START_TTL: Duration = Duration::from_secs(600);
/// Identifiers in one set in Valkey, and in one list of the local copy.
const LIST_MAX: usize = 10_000;
/// Bounds of the local copy: lists, and identifiers in all of them.
const LOCAL_LISTS: usize = 100_000;
const LOCAL_IDS: usize = 2_000_000;
/// Identifiers from earlier pages that one request sends along at most.
const CATCH_UP: usize = 100;
/// Lists that are brought up to date in one call after an outage.
const FLUSH: usize = 50;

/// One user's list for one rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Slot {
    /// `<rule>`
    pub(crate) rule: String,
    pub(crate) user: String,
    /// An identifier is remembered at least this long after it was shown.
    pub(crate) window: Duration,
}

impl Slot {
    fn key(&self) -> String {
        format!("{}:{}", self.rule, self.user)
    }
}

/// The identifiers one request asks for.
#[derive(Debug)]
pub struct Look {
    pub(crate) id: i64,
    pub(crate) slot: Slot,
    pub(crate) login_ms: u64,
    pub(crate) ids: Vec<u64>,
    /// One more than is looked up at once: it counts as never shown.
    pub(crate) over: Option<u64>,
}

/// What a request asks for that the user was not shown.
#[derive(Debug, PartialEq, Eq)]
pub struct Unseen {
    pub ids: HashSet<u64>,
    /// False when Valkey did not say.
    pub sure: bool,
}

/// KEYS: starts. ARGV: time to live, then for each the start to set if there
/// is none. Returns what is there now.
fn start_script() -> &'static Script {
    static S: OnceLock<Script> = OnceLock::new();
    S.get_or_init(|| {
        Script::new(
            r#"
local out = {}
for i, key in ipairs(KEYS) do
  redis.call('SET', key, ARGV[i + 1], 'NX')
  redis.call('PEXPIRE', key, ARGV[1])
  out[i] = redis.call('GET', key)
end
return out
"#,
        )
    })
}

/// KEYS, for each list: start, `n`, `o`. ARGV, for each: how long `n` is
/// filled in ms, its cap, number of identifiers to add, those, number to look
/// up, those. Returns (start, found) per list. What is found is added again,
/// since it is in use and its set may be about to go.
fn list_script() -> &'static Script {
    static S: OnceLock<Script> = OnceLock::new();
    S.get_or_init(|| {
        Script::new(
            r#"
local out, at = {}, 1
for i = 1, #KEYS, 3 do
  local newer, older = KEYS[i + 1], KEYS[i + 2]
  local period, cap, add, found = tonumber(ARGV[at]), tonumber(ARGV[at + 1]), {}, {}
  local last = at + 2 + tonumber(ARGV[at + 2])
  for j = at + 3, last do add[#add + 1] = ARGV[j] end
  at, last = last + 2, last + 1 + tonumber(ARGV[last + 1])
  for j = at, last do
    local known = redis.call('SISMEMBER', newer, ARGV[j])
    if known == 0 then known = redis.call('SISMEMBER', older, ARGV[j]) end
    if known == 1 then add[#add + 1] = ARGV[j] end
    found[#found + 1] = known
  end
  at = last + 1
  if #add > 0 then
    local left = redis.call('PTTL', newer)
    if left >= 0 and (left <= period or redis.call('SCARD', newer) + #add > cap) then
      redis.call('RENAME', newer, older)
      left = -2
    end
    for j = 1, #add, 1000 do
      redis.call('SADD', newer, unpack(add, j, math.min(j + 999, #add)))
    end
    if left < 0 then redis.call('PEXPIRE', newer, 2 * period) end
  end
  out[#out + 1] = {redis.call('GET', KEYS[i]) or '0', found}
end
return out
"#,
        )
    })
}

/// One list of the script.
struct Part {
    slot: Slot,
    add: Vec<u64>,
    look: Vec<u64>,
}

type Answers = Vec<(u64, Vec<u8>)>;

fn script_args(parts: &[Part]) -> (Vec<String>, Vec<String>) {
    let (mut keys, mut args) = (Vec::new(), Vec::new());
    for Part { slot, add, look } in parts {
        let key = slot.key();
        keys.extend([format!("{PREFIX}s:{}", slot.rule), format!("{PREFIX}n:{key}"), format!("{PREFIX}o:{key}")]);
        // An agent tells Valkey again after half the window, so an identifier
        // lasts at least a whole one after the last page that showed it.
        args.extend([(slot.window.as_millis() * 3 / 2).to_string(), LIST_MAX.to_string()]);
        for ids in [add, look] {
            args.push(ids.len().to_string());
            // Valkey packs a set of whole numbers that fit in 64 bits with a sign.
            args.extend(ids.iter().map(|id| id.cast_signed().to_string()));
        }
    }
    (keys, args)
}

/// Seconds of the agent's uptime.
#[derive(Clone, Copy)]
struct Shown {
    at: u32,
    /// When Valkey was last told, 0 for never.
    told: u32,
}

struct List {
    slot: Slot,
    ids: HashMap<u64, Shown>,
    /// Those of `ids` that Valkey was never told.
    untold: HashSet<u64>,
    /// No identifier was last shown before this.
    oldest: u32,
}

impl List {
    fn window(&self) -> u32 {
        self.slot.window.as_secs() as u32
    }

    /// Forget what was last shown before `from`. Returns how many went.
    fn forget(&mut self, from: u32) -> usize {
        let before = self.ids.len();
        self.ids.retain(|_, s| s.at >= from);
        self.untold.retain(|id| self.ids.contains_key(id));
        self.oldest = from;
        before - self.ids.len()
    }
}

type Lists = DashMap<String, List>;

/// Since when pages are read for a rule.
struct Start {
    at_ms: u64,
    /// Valkey had it. If it is not there any more, the lists are gone too.
    shared: bool,
}

/// Agent-owned, so a bundle reload forgets nothing.
pub struct Memory {
    begun: Instant,
    starts: Arc<DashMap<String, Start>>,
    lists: Arc<Lists>,
    /// Identifiers in all lists.
    held: AtomicUsize,
}

impl Default for Memory {
    fn default() -> Self {
        Self { begun: Instant::now(), starts: Default::default(), lists: Default::default(), held: AtomicUsize::new(0) }
    }
}

impl Memory {
    fn now(&self) -> u32 {
        self.begun.elapsed().as_secs() as u32 + 1
    }

    /// The rules pages are read for from now on.
    pub fn watch(&self, valkey: Option<&Arc<ValkeyClient>>, rules: &[&str]) {
        self.starts.retain(|rule, _| rules.contains(&rule.as_str()));
        for rule in rules {
            self.starts.entry(rule.to_string()).or_insert_with(|| Start { at_ms: now_ms(), shared: false });
        }
        self.keep(valkey);
    }

    /// Tell Valkey that pages are still being read, and learn since when.
    fn keep(&self, valkey: Option<&Arc<ValkeyClient>>) {
        let (Some(v), Ok(rt)) = (valkey.cloned(), tokio::runtime::Handle::try_current()) else { return };
        let now = now_ms();
        let begun = |s: &Start| if s.shared { now } else { s.at_ms };
        let (rules, at): (Vec<String>, Vec<u64>) = self.starts.iter().map(|s| (s.key().clone(), begun(&s))).unzip();
        if rules.is_empty() {
            return;
        }
        let starts = self.starts.clone();
        rt.spawn(async move {
            let keys: Vec<String> = rules.iter().map(|r| format!("{PREFIX}s:{r}")).collect();
            let mut args = vec![START_TTL.as_millis().to_string()];
            args.extend(at.iter().map(u64::to_string));
            let found: Option<Vec<u64>> = v.invoke_script(start_script(), &keys, &args).await;
            for (rule, at_ms) in rules.iter().zip(found.unwrap_or_default()) {
                if let Some(mut start) = starts.get_mut(rule) {
                    *start = Start { at_ms, shared: true };
                }
            }
        });
    }

    /// Add to the local copy. Returns what Valkey has to be told.
    fn note(&self, slot: &Slot, ids: &[u64], now: u32) -> Vec<u64> {
        // Before the entry is locked: `len` takes every lock in turn.
        let room = self.lists.len() < LOCAL_LISTS;
        let mut entry = match self.lists.entry(slot.key()) {
            Entry::Occupied(e) => e.into_ref(),
            Entry::Vacant(e) if room && !ids.is_empty() => {
                e.insert(List { slot: slot.clone(), ids: HashMap::new(), untold: HashSet::new(), oldest: now })
            }
            Entry::Vacant(_) => return ids.to_vec(),
        };
        let list = &mut *entry;
        list.slot.window = slot.window;
        let half = list.window() / 2;
        let mut tell = Vec::new();
        for id in ids {
            match list.ids.get_mut(id) {
                Some(s) => {
                    // `now` may be from before a wait for Valkey.
                    s.at = s.at.max(now);
                    if s.told == 0 || now.saturating_sub(s.told) >= half {
                        tell.push(*id);
                    }
                }
                None => {
                    tell.push(*id);
                    if self.held.load(Ordering::Relaxed) < LOCAL_IDS {
                        list.ids.insert(*id, Shown { at: now, told: 0 });
                        list.untold.insert(*id);
                        self.held.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        }
        if list.ids.len() > LIST_MAX {
            let mut at: Vec<u32> = list.ids.values().map(|s| s.at).collect();
            let middle = *at.select_nth_unstable(LIST_MAX / 2).1;
            // All from one moment: there is no older half.
            let from = if middle < now { middle + 1 } else { now };
            self.held.fetch_sub(list.forget(from), Ordering::Relaxed);
        }
        if tell.len() < CATCH_UP {
            let earlier: Vec<u64> = list.untold.iter().copied().filter(|id| !tell.contains(id)).take(CATCH_UP).collect();
            tell.extend(earlier);
        }
        tell
    }

    /// Split the identifiers of a request into those this agent knows of,
    /// which counts as showing them again, and the others.
    fn sort(&self, look: &Look, now: u32) -> Part {
        let (known, unknown): (Vec<u64>, Vec<u64>) = match self.lists.get(&look.slot.key()) {
            Some(list) => {
                let from = now.saturating_sub(list.window());
                look.ids.iter().copied().partition(|id| list.ids.get(id).is_some_and(|s| s.at >= from))
            }
            None => (Vec::new(), look.ids.clone()),
        };
        Part { slot: look.slot.clone(), add: self.note(&look.slot, &known, now), look: unknown }
    }

    /// Whether everything shown to this session has been read.
    fn complete(look: &Look, since: u64) -> bool {
        since > 0 && (look.login_ms >= since || now_ms() >= since + look.slot.window.as_millis() as u64)
    }

    /// Which identifiers a request asks for that its user was not shown, per
    /// rule. `down`: Valkey is known not to answer.
    pub async fn unseen(&self, valkey: Option<&Arc<ValkeyClient>>, down: bool, looks: &[Look]) -> HashMap<i64, Unseen> {
        let mut out = HashMap::new();
        if looks.is_empty() {
            return out;
        }
        let now = self.now();
        let mut parts: Vec<Part> = looks.iter().map(|look| self.sort(look, now)).collect();
        let open = |i: usize, part: &Part| !part.look.is_empty() || looks[i].over.is_some();
        let asks = parts.iter().enumerate().any(|(i, part)| open(i, part));
        let mut found: Option<Answers> = None;
        if let Some(v) = valkey.filter(|_| !down) {
            if asks {
                let (keys, args) = script_args(&parts);
                found = Box::pin(v.ask(READ_BUDGET, list_script(), &keys, &args)).await;
                if found.is_some() {
                    told(&self.lists, &parts, now);
                }
            } else if parts.iter().any(|part| !part.add.is_empty()) {
                parts.retain(|part| !part.add.is_empty());
                tokio::spawn(tell(v.clone(), self.lists.clone(), parts, now));
                return out;
            }
        }
        for (i, (look, part)) in looks.iter().zip(&parts).enumerate().filter(|(i, (_, part))| open(*i, part)) {
            let mut unseen: HashSet<u64> = part.look.iter().copied().chain(look.over).collect();
            let since = match found.as_ref().map(|f| f.get(i)) {
                Some(Some((since, known))) => {
                    let known: Vec<u64> = part.look.iter().zip(known).filter(|(_, k)| **k == 1).map(|(id, _)| *id).collect();
                    known.iter().for_each(|id| {
                        unseen.remove(id);
                    });
                    self.note(&look.slot, &known, now);
                    told(&self.lists, &[Part { slot: look.slot.clone(), add: known, look: Vec::new() }], now);
                    *since
                }
                // This agent is alone and its own copy is complete.
                None if valkey.is_none() && !down => self.starts.get(&look.slot.rule).map_or(0, |s| s.at_ms),
                _ => {
                    out.insert(look.id, Unseen { ids: unseen, sure: false });
                    continue;
                }
            };
            if since == 0 {
                self.keep(valkey);
            }
            if !unseen.is_empty() && Self::complete(look, since) {
                out.insert(look.id, Unseen { ids: unseen, sure: true });
            }
        }
        out
    }

    /// A page showed these to a user. Waits a moment for Valkey, so that the
    /// next request finds them whichever agent it goes to.
    pub async fn show(&self, valkey: Option<&Arc<ValkeyClient>>, pages: &[(Slot, Vec<u64>)]) {
        let now = self.now();
        let mut parts = Vec::new();
        for (slot, ids) in pages {
            let full = self.lists.len() >= LOCAL_LISTS || self.held.load(Ordering::Relaxed) >= LOCAL_IDS;
            let add = self.note(slot, ids, now);
            if valkey.is_none() && full {
                // Nowhere to keep them: judge nobody by what is missing.
                if let Some(mut start) = self.starts.get_mut(&slot.rule) {
                    start.at_ms = now_ms();
                }
            }
            parts.push(Part { slot: slot.clone(), add, look: Vec::new() });
        }
        parts.retain(|part| !part.add.is_empty());
        if let (Some(v), false) = (valkey, parts.is_empty()) {
            let task = tokio::spawn(tell(v.clone(), self.lists.clone(), parts, now));
            let _ = tokio::time::timeout(WRITE_BUDGET, task).await;
        }
    }

    pub fn sweep(&self, valkey: Option<&Arc<ValkeyClient>>) {
        let now = self.now();
        let mut behind: Vec<Part> = Vec::new();
        self.lists.retain(|_, list| {
            let window = list.window();
            // Not every time: that would visit every identifier.
            if now.saturating_sub(list.oldest) > window + window / 8 {
                self.held.fetch_sub(list.forget(now - window), Ordering::Relaxed);
            }
            if !list.untold.is_empty() && valkey.is_some() {
                behind.push(Part { slot: list.slot.clone(), add: list.untold.iter().copied().collect(), look: Vec::new() });
            }
            !list.ids.is_empty()
        });
        self.keep(valkey);
        let (Some(v), Ok(rt)) = (valkey.cloned(), tokio::runtime::Handle::try_current()) else { return };
        if !behind.is_empty() {
            let lists = self.lists.clone();
            rt.spawn(async move {
                while !behind.is_empty() {
                    let some = behind.split_off(behind.len().saturating_sub(FLUSH));
                    if !tell(v.clone(), lists.clone(), some, now).await {
                        break;
                    }
                }
            });
        }
    }

    pub fn stats_json(&self) -> serde_json::Value {
        serde_json::json!({
            "rules": self.starts.len(),
            "lists": self.lists.len(),
            "ids": self.held.load(Ordering::Relaxed),
        })
    }
}

/// Add to the lists in Valkey, in the client's own time.
async fn tell(v: Arc<ValkeyClient>, lists: Arc<Lists>, parts: Vec<Part>, now: u32) -> bool {
    let (keys, args) = script_args(&parts);
    let done = v.invoke_script::<Answers>(list_script(), &keys, &args).await.is_some();
    if done {
        told(&lists, &parts, now);
    }
    done
}

fn told(lists: &Lists, parts: &[Part], now: u32) {
    for part in parts.iter().filter(|part| !part.add.is_empty()) {
        let Some(mut list) = lists.get_mut(&part.slot.key()) else { continue };
        for id in &part.add {
            list.untold.remove(id);
            if let Some(s) = list.ids.get_mut(id) {
                s.told = now;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DirectStateStoreCfg, StateStoreCfg};

    const RULE: &str = "7:abc";

    fn slot(user: &str) -> Slot {
        Slot { rule: RULE.into(), user: user.into(), window: Duration::from_secs(60) }
    }

    fn look(slot: Slot, login_ms: u64, ids: impl IntoIterator<Item = u64>) -> Look {
        Look { id: 7, slot, login_ms, ids: ids.into_iter().collect(), over: None }
    }

    /// The identifiers that count as never shown; None when nobody knows.
    async fn unseen(m: &Memory, v: Option<&Arc<ValkeyClient>>, look: Look) -> Option<Vec<u64>> {
        match m.unseen(v, false, &[look]).await.remove(&7) {
            Some(Unseen { sure: false, .. }) => None,
            Some(Unseen { ids, .. }) => {
                let mut ids: Vec<u64> = ids.into_iter().collect();
                ids.sort_unstable();
                Some(ids)
            }
            None => Some(Vec::new()),
        }
    }

    fn started() -> Memory {
        let m = Memory::default();
        m.watch(None, &[RULE]);
        m
    }

    fn store(host: &str, port: u16) -> Arc<ValkeyClient> {
        ValkeyClient::feature_client_from_state_cfg(&StateStoreCfg {
            direct: DirectStateStoreCfg { host: host.into(), port, db: 0, password: None, username: None },
            connect_timeout_ms: 200,
            command_timeout_ms: 500,
            ..Default::default()
        })
        .unwrap()
    }

    #[tokio::test]
    async fn only_what_was_shown_to_this_user_is_known() {
        let m = started();
        let now = now_ms();
        m.show(None, &[(slot("a"), vec![1, 2])]).await;
        assert_eq!(unseen(&m, None, look(slot("a"), now, [1, 2, 3])).await, Some(vec![3]));
        assert_eq!(unseen(&m, None, look(slot("b"), now, [1])).await, Some(vec![1]));
        assert_eq!(unseen(&m, None, look(slot("a"), now, [2])).await, Some(vec![]));
        let many = Look { over: Some(9), ..look(slot("a"), now, [1]) };
        assert_eq!(unseen(&m, None, many).await, Some(vec![9]));
        // The rule is gone, and comes back later: pages were missed.
        m.watch(None, &[]);
        tokio::time::sleep(Duration::from_millis(5)).await;
        m.watch(None, &[RULE]);
        assert_eq!(unseen(&m, None, look(slot("a"), now, [3])).await, Some(vec![]));
    }

    #[tokio::test]
    async fn logins_from_before_are_not_judged_at_first() {
        let m = started();
        let since = m.starts.get(RULE).unwrap().at_ms;
        assert_eq!(unseen(&m, None, look(slot("a"), since - 1, [1])).await, Some(vec![]));
        assert_eq!(unseen(&m, None, look(slot("a"), since, [1])).await, Some(vec![1]));
        // What they may have seen before is out of date after a window.
        m.starts.get_mut(RULE).unwrap().at_ms = since - 60_000;
        assert_eq!(unseen(&m, None, look(slot("a"), 1, [1])).await, Some(vec![1]));
    }

    #[tokio::test]
    async fn it_forgets_what_is_no_longer_used() {
        let mut m = started();
        let now = now_ms();
        m.show(None, &[(slot("a"), vec![1, 2])]).await;
        m.begun -= Duration::from_secs(50);
        assert_eq!(unseen(&m, None, look(slot("a"), now, [1])).await, Some(vec![]));
        m.begun -= Duration::from_secs(50);
        assert_eq!(unseen(&m, None, look(slot("a"), now, [1, 2])).await, Some(vec![2]));
        m.sweep(None);
        assert_eq!(m.stats_json(), serde_json::json!({"rules": 1, "lists": 1, "ids": 1}));
        m.begun -= Duration::from_secs(100);
        m.sweep(None);
        assert_eq!(m.stats_json(), serde_json::json!({"rules": 1, "lists": 0, "ids": 0}));
        // A list has a limit: the older half goes first.
        m.show(None, &[(slot("a"), (0..LIST_MAX as u64).collect())]).await;
        m.begun -= Duration::from_secs(5);
        m.show(None, &[(slot("a"), vec![u64::MAX])]).await;
        assert_eq!(m.stats_json()["ids"], 1);
    }

    #[tokio::test]
    async fn without_an_answer_only_the_own_copy_counts() {
        let (m, down) = (started(), store("127.0.0.1", 1));
        let now = now_ms();
        m.show(Some(&down), &[(slot("a"), vec![1])]).await;
        assert_eq!(unseen(&m, Some(&down), look(slot("a"), now, [1])).await, Some(vec![]));
        assert_eq!(unseen(&m, Some(&down), look(slot("a"), now, [1, 2])).await, None);
        // The lookup of the login has already failed.
        let found = m.unseen(Some(&down), true, &[look(slot("a"), now, [1, 2])]).await;
        assert_eq!(found[&7], Unseen { ids: [2].into(), sure: false });
    }

    #[test]
    fn valkey_is_told_once_and_again_after_half_the_window() {
        let m = Memory::default();
        let a = slot("a");
        let told = |ids: &[u64], now| told(&m.lists, &[Part { slot: a.clone(), add: ids.to_vec(), look: vec![] }], now);
        assert_eq!(m.note(&a, &[1, 2], 10), [1, 2]);
        told(&[1, 2], 10);
        assert!(m.note(&a, &[1, 2], 39).is_empty());
        assert_eq!(m.note(&a, &[1], 40), [1]);
        // A request that waited for Valkey comes with an earlier time.
        told(&[1], 41);
        assert!(m.note(&a, &[1], 40).is_empty());
        // What it did not confirm goes along with the next page, in parts.
        let many: Vec<u64> = (100..400).collect();
        assert_eq!(m.note(&a, &many, 41).len(), 300);
        assert_eq!(m.note(&a, &[2], 60).len(), 1 + CATCH_UP);
    }

    /// Opt-in: `POLICY_AGENT_TEST_VALKEY=host:port` of a disposable server.
    async fn test_store() -> Option<Arc<ValkeyClient>> {
        let addr = std::env::var("POLICY_AGENT_TEST_VALKEY").ok()?;
        let (host, port) = addr.rsplit_once(':').unwrap_or((&addr, "6379"));
        let v = store(host, port.parse().unwrap());
        assert!(v.connection().await.is_some(), "no Valkey at {addr}");
        Some(v)
    }

    async fn eventually(what: &str, mut ok: impl AsyncFnMut() -> bool) {
        for _ in 0..200 {
            if ok().await {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("{what}");
    }

    #[tokio::test]
    async fn agents_share_what_they_read() {
        let Some(v) = test_store().await else { return };
        let shared = Some(&v);
        let rule = format!("7:{:x}", rand::random::<u64>());
        let at = |user: &str| Slot { rule: rule.clone(), ..slot(user) };
        let (a, b) = (Memory::default(), Memory::default());
        let shares = async |m: &Memory| {
            m.watch(shared, &[&rule]);
            eventually("no start", async || m.starts.get(&rule).unwrap().shared).await;
            let start = m.starts.get(&rule).unwrap().at_ms;
            start
        };
        let since = shares(&a).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        // The earliest agent's start holds for all.
        assert_eq!(shares(&b).await, since);
        a.show(shared, &[(at("x"), vec![1, 2])]).await;
        assert_eq!(unseen(&b, shared, look(at("x"), since, [1, 2, 3])).await, Some(vec![3]));
        assert_eq!(unseen(&b, shared, look(at("x"), since - 1, [3])).await, Some(vec![]));
        // B has its own copy of those now.
        assert_eq!(unseen(&b, Some(&store("127.0.0.1", 1)), look(at("x"), since, [1, 2])).await, Some(vec![]));

        // Pages read while Valkey was away reach the others once it is back.
        a.show(None, &[(at("y"), vec![4])]).await;
        assert_eq!(unseen(&b, shared, look(at("y"), since, [4])).await, Some(vec![4]));
        a.sweep(shared);
        eventually("not told", async || unseen(&b, shared, look(at("y"), since, [4])).await == Some(vec![])).await;

        // Valkey loses its data: nobody is judged by what is missing, except
        // those who log in after that.
        for key in [format!("s:{rule}"), format!("n:{rule}:x"), format!("n:{rule}:y")] {
            v.del(&format!("{PREFIX}{key}")).await;
        }
        let c = Memory::default();
        assert_eq!(unseen(&c, shared, look(at("x"), since, [1])).await, Some(vec![]));
        b.sweep(shared);
        eventually("no new start", async || b.starts.get(&rule).unwrap().at_ms > since).await;
        assert_eq!(unseen(&c, shared, look(at("x"), since, [1])).await, Some(vec![]));
        assert_eq!(unseen(&c, shared, look(at("x"), now_ms(), [1])).await, Some(vec![1]));
    }

    #[tokio::test]
    async fn sets_in_valkey_take_turns_and_expire() {
        let Some(v) = test_store().await else { return };
        let slot = Slot { window: Duration::from_millis(200), rule: format!("8:{:x}", rand::random::<u64>()), ..slot("x") };
        let call = async |add: Vec<u64>, look: Vec<u64>| {
            let (keys, args) = script_args(&[Part { slot: slot.clone(), add, look }]);
            v.invoke_script::<Answers>(list_script(), &keys, &args).await.unwrap().remove(0).1
        };
        let size = async |set: &str| {
            let key = format!("{PREFIX}{set}:{}", slot.key());
            v.command::<usize>(redis::cmd("SCARD").arg(key)).await.unwrap()
        };
        call(vec![1, 2], vec![]).await;
        tokio::time::sleep(Duration::from_millis(310)).await;
        // The first set is old: a new one is begun, and use renews.
        assert_eq!(call(vec![3], vec![1, 3]).await, [1, 0]);
        assert_eq!((size("n").await, size("o").await), (2, 2));
        assert_eq!(call(vec![], vec![1, 2, 3]).await, [1, 1, 1]);
        tokio::time::sleep(Duration::from_millis(610)).await;
        assert_eq!((size("n").await, size("o").await), (0, 0));
        // A full set makes room at once.
        call((0..LIST_MAX as u64).collect(), vec![]).await;
        assert_eq!(call(vec![u64::MAX], vec![]).await, [0u8; 0]);
        assert_eq!((size("n").await, size("o").await), (1, LIST_MAX));
        assert_eq!(call(vec![], vec![5, u64::MAX, 1 << 40]).await, [1, 1, 0]);
    }
}
