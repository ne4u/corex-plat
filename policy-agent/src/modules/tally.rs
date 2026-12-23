//! How many different objects each user asked for, and how many of those the
//! application refused, for enumeration rules.
//!
//! Valkey layout, shared by all agents, one set per rule and user:
//!
//! - `o:<rule>:<window>:<hash of the user>`: objects asked for;
//! - `d:<same>`: objects refused.
//!
//! A set holds keyed hashes of the identifiers, at most one more than the
//! rule's limit. Its window starts with the first object and it expires when
//! the window ends, so whoever went over the limit stays over it until then.
//!
//! What is usual, to suggest limits by, without a trace of who it was:
//!
//! - `cx:usual:v1:<rule and settings>:<day>`: a hash that says in how many
//!   sets the count reached 1, 2, 3 and so on, and in how many the cap. One
//!   script call sees each increase, so agents sharing a set count it once.
//! - `cx:usual:v1:<rule and settings>`: when counting under these settings
//!   began. Sets from before then are left out: they have passed the first
//!   numbers already, and would only add to the high ones.
//!
//! Every count also goes to a local copy. It answers while Valkey does not,
//! and knows which identifiers Valkey has not confirmed: only those are sent,
//! so that a long list costs no more per request than a short one.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use redis::Script;

use crate::modules::endpoint::Refusal;
use crate::modules::logins::READ_BUDGET;
use crate::modules::state::ValkeyClient;

const PREFIX: &str = "cx:ids:v1:";
const USUAL: &str = "cx:usual:v1:";
/// The backend reads four weeks (`USAGE_DAYS`).
const USUAL_TTL: Duration = Duration::from_secs(29 * 86_400);
/// Bounds of the local copy: sets, and identifiers in all of them.
const LOCAL_SETS: usize = 100_000;
const LOCAL_IDS: usize = 2_000_000;
/// Identifiers from earlier requests that one request sends along at most.
const CATCH_UP: usize = 100;

/// When a refused object counts, and how many are allowed.
#[derive(Debug)]
pub struct Denied {
    pub(crate) max: usize,
    pub(crate) refusal: Refusal,
}

/// Where to note how far each count goes; empty for nowhere. The backend
/// names them, with everything in it that the counts depend on.
#[derive(Debug, Default)]
pub struct Usual {
    pub(crate) objects: String,
    pub(crate) denied: String,
}

/// The objects one request asks for, as one rule counts them.
#[derive(Debug)]
pub struct Ask {
    pub(crate) rule: i64,
    /// `<rule>:<window>:<hash of the user>`
    pub(crate) key: String,
    pub(crate) window: Duration,
    /// None: only refused objects count.
    pub(crate) max_objects: Option<usize>,
    pub(crate) denied: Option<Arc<Denied>>,
    pub(crate) usual: Arc<Usual>,
    pub(crate) ids: Vec<u64>,
}

/// Different objects in a set, and the time until they are forgotten.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Level {
    pub n: usize,
    pub left: Duration,
}

/// What one rule has counted for a user, this request included. Neither
/// number goes past the rule's limit by more than one.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Count {
    pub objects: Level,
    pub denied: Level,
}

/// Identifiers to add to a set, none to only read its size.
struct Add<'a> {
    key: String,
    cap: usize,
    window: Duration,
    usual: &'a str,
    ids: &'a [u64],
}

impl Ask {
    fn objects(&self) -> Option<Add<'_>> {
        let cap = self.max_objects? + 1;
        Some(Add { key: format!("o:{}", self.key), cap, window: self.window, usual: &self.usual.objects, ids: &self.ids })
    }

    fn refused<'a>(&'a self, ids: &'a [u64]) -> Option<Add<'a>> {
        let cap = self.denied.as_ref()?.max + 1;
        Some(Add { key: format!("d:{}", self.key), cap, window: self.window, usual: &self.usual.denied, ids })
    }
}

/// KEYS, for each set: its key, that of the day's hash and that of the hash's
/// beginning, or its own in place of these. ARGV: time to live of the last two,
/// then for each set: cap, time to live, window, number of identifiers, the
/// identifiers. Returns (size, time left) per set.
fn script() -> &'static Script {
    static S: OnceLock<Script> = OnceLock::new();
    S.get_or_init(|| {
        Script::new(
            r#"
local marks = {1, 2, 3, 4, 5, 6, 8, 10, 12, 15, 20, 25, 30, 40, 50, 60, 80, 100, 120, 150, 200, 250, 300, 400,
  500, 600, 800, 1000, 1200, 1500, 2000, 2500, 3000, 4000, 5000, 6000, 8000, 10000}
local out, at = {}, 2
for i = 1, #KEYS, 3 do
  local key, usual, since = KEYS[i], KEYS[i + 1], KEYS[i + 2]
  local cap, last = tonumber(ARGV[at]), at + 3 + tonumber(ARGV[at + 3])
  local before = redis.call('SCARD', key)
  local size = before
  for j = at + 4, last do
    if size >= cap then break end
    size = size + redis.call('SADD', key, ARGV[j])
  end
  local left = redis.call('PTTL', key)
  if left == -1 then
    left = tonumber(ARGV[at + 1])
    redis.call('PEXPIRE', key, left)
  end
  if size > before and usual ~= key then
    local start = redis.call('PEXPIRETIME', key) - tonumber(ARGV[at + 2])
    local first = start
    if before > 0 then
      local now = redis.call('TIME')
      first = now[1] * 1000 + math.floor(now[2] / 1000)
    end
    redis.call('SET', since, string.format('%.0f', first), 'NX')
    redis.call('PEXPIRE', since, ARGV[1])
    -- Requests take a moment to get here, and not all the same.
    if before == 0 or start + 50 >= tonumber(redis.call('GET', since)) then
      for _, mark in ipairs(marks) do
        if mark > size or mark >= cap then break end
        if mark > before then redis.call('HINCRBY', usual, mark, 1) end
      end
      if before < cap and size >= cap then redis.call('HINCRBY', usual, 'over', 1) end
      redis.call('PEXPIRE', usual, ARGV[1])
    end
  end
  out[#out + 1] = {size, left}
  at = last + 1
end
return out
"#,
        )
    })
}

/// One set of the script: what to add to it, and the level without Valkey.
struct Part {
    key: String,
    usual: String,
    cap: usize,
    window: Duration,
    level: Level,
    ids: Vec<u64>,
}

fn script_args<'a>(parts: impl IntoIterator<Item = &'a Part>) -> (Vec<String>, Vec<String>) {
    let (mut keys, mut args) = (Vec::new(), vec![USUAL_TTL.as_millis().to_string()]);
    let today = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs() / 86_400);
    for Part { key, usual, cap, window, level, ids } in parts {
        let key = format!("{PREFIX}{key}");
        let [day, since] = if usual.is_empty() {
            [key.clone(), key.clone()]
        } else {
            [format!("{USUAL}{usual}:{today}"), format!("{USUAL}{usual}")]
        };
        keys.extend([key, day, since]);
        let millis = |d: Duration| d.as_millis().max(1).to_string();
        args.extend([cap.to_string(), millis(level.left), millis(*window), ids.len().to_string()]);
        // Valkey packs a set of whole numbers that fit in 64 bits with a sign.
        args.extend(ids.iter().map(|id| id.cast_signed().to_string()));
    }
    (keys, args)
}

/// What the script returns for each set.
type Sizes = Vec<(usize, i64)>;

/// One set as this agent knows it.
struct Set {
    ids: HashSet<u64>,
    /// Its size in Valkey, where other agents add to it as well.
    shared: usize,
    /// Those of `ids` that Valkey has not confirmed, and when it last did.
    unsent: HashSet<u64>,
    confirmed: Instant,
    until: Instant,
}

impl Set {
    fn new(now: Instant, until: Instant) -> Self {
        Set { ids: HashSet::new(), shared: 0, unsent: HashSet::new(), confirmed: now, until }
    }

    fn level(&self, now: Instant) -> Level {
        Level { n: self.ids.len().max(self.shared), left: self.until.duration_since(now) }
    }
}

/// Agent-owned, so a bundle reload does not restart the counting.
#[derive(Default)]
pub struct Tally {
    sets: Arc<DashMap<String, Set>>,
    /// Identifiers in all sets.
    held: AtomicUsize,
}

impl Tally {
    /// Count the objects of a request. One round trip to Valkey for all rules,
    /// and none for a user Valkey said is over the limit. Without `valkey`, it
    /// is told the next time.
    pub async fn count(&self, valkey: Option<&Arc<ValkeyClient>>, asks: &[Ask]) -> HashMap<i64, Count> {
        let start = Instant::now();
        // (rule, whether these are the refused ones, set)
        let mut parts: Vec<(i64, bool, Part)> = Vec::new();
        for ask in asks {
            let sets = [(false, ask.objects()), (true, ask.refused(&[]))];
            for (refused, add) in sets.into_iter().filter_map(|(refused, add)| Some((refused, add?))) {
                parts.push((ask.rule, refused, self.add(add, start)));
            }
        }
        let known = |part: &Part| self.sets.get(&part.key).is_some_and(|set| set.shared >= part.cap);
        let mut open: Vec<_> = parts.iter_mut().map(|(.., part)| part).filter(|part| !known(part)).collect();
        if let (Some(v), false) = (valkey, open.is_empty()) {
            let (keys, args) = script_args(open.iter().map(|part| &**part));
            let found: Option<Sizes> = Box::pin(v.ask(READ_BUDGET, script(), &keys, &args)).await;
            for (part, found) in open.iter_mut().zip(found.unwrap_or_default()) {
                part.level = learn(&self.sets, part, found, start);
            }
        }
        let mut out: HashMap<i64, Count> = HashMap::new();
        for (rule, refused, part) in parts {
            let count = out.entry(rule).or_default();
            *(if refused { &mut count.denied } else { &mut count.objects }) = part.level;
        }
        out
    }

    /// The application refused what this request asked for. The response does
    /// not wait for Valkey: the next request reads the local copy as well.
    pub fn refused(&self, valkey: Option<&Arc<ValkeyClient>>, ask: &Ask) {
        let start = Instant::now();
        let Some(part) = ask.refused(&ask.ids).map(|add| self.add(add, start)) else { return };
        let Some(v) = valkey.filter(|_| !part.ids.is_empty()).cloned() else { return };
        let sets = self.sets.clone();
        tokio::spawn(async move {
            let (keys, args) = script_args([&part]);
            let found: Option<Sizes> = v.invoke_script(script(), &keys, &args).await;
            if let Some([found]) = found.as_deref() {
                learn(&sets, &part, *found, start);
            }
        });
    }

    /// Add to the local copy.
    fn add(&self, add: Add<'_>, now: Instant) -> Part {
        let Add { key, cap, window, usual, ids } = add;
        let usual = usual.to_string();
        // Before the entry is locked: `len` takes every lock in turn.
        let room = self.sets.len() < LOCAL_SETS;
        let mut entry = match self.sets.entry(key.clone()) {
            Entry::Occupied(mut e) => {
                if e.get().until <= now {
                    self.held.fetch_sub(e.insert(Set::new(now, now + window)).ids.len(), Ordering::Relaxed);
                }
                e.into_ref()
            }
            Entry::Vacant(e) if room && !ids.is_empty() => e.insert(Set::new(now, now + window)),
            // Valkey holds the rest: a full table only costs the fallback.
            Entry::Vacant(_) => return Part { key, usual, cap, window, level: Level { n: 0, left: window }, ids: ids.to_vec() },
        };
        let set = &mut *entry;
        for id in ids {
            if set.ids.len() >= cap || self.held.load(Ordering::Relaxed) >= LOCAL_IDS {
                break;
            }
            if set.ids.insert(*id) {
                set.unsent.insert(*id);
                self.held.fetch_add(1, Ordering::Relaxed);
            }
        }
        let sent = |id: &u64| set.ids.contains(id) && !set.unsent.contains(id);
        let mut send: Vec<u64> = ids.iter().copied().filter(|id| !sent(id)).collect();
        if send.len() < CATCH_UP {
            let earlier: Vec<u64> = set.unsent.iter().copied().filter(|id| !send.contains(id)).take(CATCH_UP).collect();
            send.extend(earlier);
        }
        Part { key, usual, cap, window, level: set.level(now), ids: send }
    }

    pub fn sweep(&self) {
        let now = Instant::now();
        self.sets.retain(|_, set| {
            let keep = set.until > now;
            if !keep {
                self.held.fetch_sub(set.ids.len(), Ordering::Relaxed);
            }
            keep
        });
    }

    pub fn stats_json(&self) -> serde_json::Value {
        serde_json::json!({"sets": self.sets.len(), "ids": self.held.load(Ordering::Relaxed)})
    }
}

/// Take over what Valkey says about a set, asked at `start`.
fn learn(sets: &DashMap<String, Set>, part: &Part, (size, left_ms): (usize, i64), start: Instant) -> Level {
    let now = Instant::now();
    // Counted from before the call, so that the local copy never outlives the
    // set and carries objects into the next window.
    let until = start + Duration::from_millis(u64::try_from(left_ms).unwrap_or(0));
    let room = sets.len() < LOCAL_SETS;
    let mut entry = match sets.entry(part.key.clone()) {
        Entry::Occupied(e) => e.into_ref(),
        Entry::Vacant(_) if size == 0 || !room => {
            return Level { n: size, left: until.saturating_duration_since(now) };
        }
        Entry::Vacant(e) => e.insert(Set::new(now, until)),
    };
    let set = &mut *entry;
    set.shared = size;
    if size > 0 {
        set.until = until;
    }
    // An answer older than the last one may not include what that confirmed.
    if start >= set.confirmed && size < set.ids.len() - set.unsent.len() {
        // Valkey has lost its data.
        set.unsent.clone_from(&set.ids);
    }
    if !part.ids.is_empty() {
        part.ids.iter().for_each(|id| {
            set.unsent.remove(id);
        });
        set.confirmed = now;
    }
    set.level(now)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{DirectStateStoreCfg, StateStoreCfg};

    fn ask(user: &str, ids: impl IntoIterator<Item = u64>) -> Ask {
        let refusal = Refusal::load(&[404], "", &[]).unwrap();
        Ask {
            rule: 7,
            key: format!("7:60:{user}"),
            window: Duration::from_secs(60),
            max_objects: Some(3),
            denied: Some(Arc::new(Denied { max: 2, refusal })),
            usual: Default::default(),
            ids: ids.into_iter().collect(),
        }
    }

    /// Objects and refused objects counted for a request.
    async fn count(t: &Tally, v: Option<&Arc<ValkeyClient>>, a: &Ask) -> (usize, usize) {
        let c = t.count(v, std::slice::from_ref(a)).await[&7];
        (c.objects.n, c.denied.n)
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
    async fn different_objects_count_once_each_and_per_user() {
        let t = Tally::default();
        assert_eq!(count(&t, None, &ask("a", [1])).await, (1, 0));
        assert_eq!(count(&t, None, &ask("a", [1, 2])).await, (2, 0));
        assert_eq!(count(&t, None, &ask("b", [1])).await, (1, 0));
        // One more than allowed is as far as it counts.
        assert_eq!(count(&t, None, &ask("a", 10..30)).await, (4, 0));
        assert_eq!(count(&t, None, &ask("a", [1])).await, (4, 0));
        // Refused ones have a set of their own.
        t.refused(None, &ask("b", [1]));
        t.refused(None, &ask("b", [1]));
        assert_eq!(count(&t, None, &ask("b", [1])).await, (1, 1));
        t.refused(None, &ask("b", [2, 3, 4]));
        assert_eq!(count(&t, None, &ask("b", [1])).await, (1, 3));
        assert_eq!(t.stats_json(), serde_json::json!({"sets": 3, "ids": 8}));
    }

    #[tokio::test]
    async fn a_window_ends_as_a_whole() {
        let t = Tally::default();
        let brief = |ids: std::ops::Range<u64>| Ask { window: Duration::from_millis(80), ..ask("a", ids) };
        assert_eq!(count(&t, None, &brief(0..3)).await.0, 3);
        tokio::time::sleep(Duration::from_millis(40)).await;
        // A later object does not make it last longer.
        let c = t.count(None, &[brief(0..9)]).await[&7].objects;
        assert!(c.n == 4 && c.left <= Duration::from_millis(40), "{c:?}");
        tokio::time::sleep(Duration::from_millis(41)).await;
        assert_eq!(count(&t, None, &brief(0..1)).await.0, 1);
        tokio::time::sleep(Duration::from_millis(81)).await;
        t.sweep();
        assert_eq!(t.stats_json(), serde_json::json!({"sets": 0, "ids": 0}));
    }

    #[test]
    fn only_what_valkey_has_not_confirmed_is_sent() {
        let t = Tally::default();
        let add = |ids: std::ops::Range<u64>| {
            let ids: Vec<u64> = ids.collect();
            let add = Add { key: "o:1".into(), cap: 5000, window: Duration::from_secs(60), usual: "", ids: &ids };
            let mut part = t.add(add, Instant::now());
            part.ids.sort_unstable();
            part
        };
        let learn = |part: &Part, size, start| learn(&t.sets, part, (size, 50_000), start).n;
        let first = add(0..300);
        assert_eq!(first.ids.len(), 300);
        let early = Instant::now();
        assert_eq!(learn(&first, 300, early), 300);
        // Nothing again, however long the list has become.
        assert!(add(7..8).ids.is_empty() && add(0..300).ids.is_empty());
        // Without an answer they go along with the next request, a few at a time.
        assert_eq!(add(300..301).ids, [300]);
        assert_eq!(add(301..302).ids, [300, 301]);
        assert_eq!(add(302..802).ids.len(), 500);
        let some = add(802..803);
        assert!(some.ids.len() == 1 + CATCH_UP && some.ids.contains(&802));
        // An answer from before the last one says nothing about a loss.
        let late = Instant::now();
        assert_eq!(learn(&some, 401, late), 803);
        let left = |t: &Tally| t.sets.get("o:1").unwrap().unsent.len();
        assert_eq!(learn(&add(0..0), 300, early), 803);
        assert_eq!(left(&t), 803 - 401 - CATCH_UP);
        // A later one does: all of them are sent again, and only once.
        assert_eq!(learn(&add(0..0), CATCH_UP, Instant::now()), 803);
        assert_eq!(left(&t), 803 - CATCH_UP);
        let mut size = CATCH_UP;
        while left(&t) > 0 {
            let part = add(0..0);
            size += part.ids.len();
            learn(&part, size, Instant::now());
        }
        assert_eq!(size, 803);
    }

    #[tokio::test]
    async fn without_an_answer_the_agent_counts_alone() {
        let (t, down) = (Tally::default(), store("127.0.0.1", 1));
        assert_eq!(count(&t, Some(&down), &ask("a", [1, 2])).await, (2, 0));
        t.refused(Some(&down), &ask("a", [2]));
        assert_eq!(count(&t, Some(&down), &ask("a", [3, 4, 5])).await, (4, 1));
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
    async fn agents_count_together_through_valkey() {
        let Some(v) = test_store().await else { return };
        let (a, b) = (Tally::default(), Tally::default());
        let user = format!("{:x}", rand::random::<u64>());
        let shared = Some(&v);
        assert_eq!(count(&a, shared, &ask(&user, [1, 2])).await, (2, 0));
        assert_eq!(count(&b, shared, &ask(&user, [2, 3])).await, (3, 0));
        // B has seen two of them itself and knows of the third.
        b.refused(shared, &ask(&user, [9]));
        eventually("a does not learn of it", async || count(&a, shared, &ask(&user, [1])).await == (3, 1)).await;

        let key = format!("{PREFIX}o:7:60:{user}");
        let size = async || v.command::<usize>(redis::cmd("SCARD").arg(&key)).await.unwrap();
        let ttl = async || v.command::<i64>(redis::cmd("PTTL").arg(&key)).await.unwrap();
        let before = ttl().await;
        assert!(before > 0 && before <= 60_000);
        assert_eq!(count(&a, shared, &ask(&user, 100..200)).await, (4, 1));
        assert_eq!(size().await, 4);
        assert!(ttl().await <= before);

        // Valkey loses its data: the count goes on where it was, for others
        // too, and the window ends when it would have.
        let user = format!("{user}-2");
        let key = format!("{PREFIX}o:7:60:{user}");
        let half = Ask { window: Duration::from_secs(30), ..ask(&user, [1, 2]) };
        assert_eq!(count(&a, shared, &half).await, (2, 0));
        v.del(&key).await;
        assert_eq!(count(&a, shared, &ask(&user, [1])).await, (2, 0));
        count(&a, shared, &ask(&user, [1])).await;
        assert_eq!(count(&Tally::default(), shared, &ask(&user, [1])).await, (2, 0));
        assert!(v.command::<i64>(redis::cmd("PTTL").arg(&key)).await.unwrap() <= 30_000);

        // What one agent counted while Valkey was down is added to what others
        // counted, even if Valkey has as many by then.
        let (user, down) = (format!("{user}-down"), store("127.0.0.1", 1));
        for (i, store) in [None, Some(&down)].into_iter().enumerate() {
            let user = format!("{user}{i}");
            assert_eq!(count(&a, shared, &ask(&user, [1])).await, (1, 0));
            assert_eq!(count(&a, store, &ask(&user, [2])).await, (2, 0));
            a.refused(store, &ask(&user, [2]));
            assert_eq!(count(&b, shared, &ask(&user, [3])).await, (2, 0));
            b.refused(shared, &ask(&user, [3]));
            eventually("the outage is not made up for", async || {
                count(&a, shared, &ask(&user, [1])).await;
                count(&Tally::default(), shared, &ask(&user, [1])).await == (3, 2)
            })
            .await;
        }

        // How far the counts went, whichever agent they went to.
        let name = format!("7:{user}");
        let usual = Arc::new(Usual { objects: format!("{name}:o"), denied: format!("{name}:d") });
        let ask_as = |usual: &Arc<Usual>, who: &str, ids: std::ops::Range<u64>| Ask {
            usual: usual.clone(),
            max_objects: Some(20),
            ..ask(&format!("{user}-{who}"), ids)
        };
        let ask_of = |who: &str, ids: std::ops::Range<u64>| ask_as(&usual, who, ids);
        for (t, who, ids) in [(&a, "x", 0..1), (&b, "x", 0..4), (&a, "x", 2..5), (&a, "y", 0..2), (&b, "z", 0..90), (&a, "z", 0..90)] {
            count(t, shared, &ask_of(who, ids)).await;
        }
        a.refused(shared, &ask_of("x", 0..1));
        let marks = async |kind: &str| -> Vec<(String, u64)> {
            let days: Vec<String> = v.command(redis::cmd("KEYS").arg(format!("{USUAL}{name}:{kind}:*"))).await.unwrap();
            let Some(day) = days.first() else { return Vec::new() };
            assert!(v.command::<i64>(redis::cmd("TTL").arg(day)).await.unwrap() > 28 * 86_400);
            let all: HashMap<String, u64> = v.command(redis::cmd("HGETALL").arg(day)).await.unwrap();
            let mut all: Vec<_> = all.into_iter().collect();
            all.sort_by_key(|(mark, _)| mark.parse::<u64>().unwrap_or(u64::MAX));
            all
        };
        let reached = [("1", 3), ("2", 3), ("3", 2), ("4", 2), ("5", 2), ("6", 1), ("8", 1), ("10", 1), ("12", 1), ("15", 1), ("20", 1), ("over", 1)];
        assert_eq!(marks("o").await, reached.map(|(mark, n)| (mark.to_string(), n)));
        eventually("no refusal noted", async || marks("d").await == [("1".to_string(), 1)]).await;

        // After a change of settings, windows that began before it are left
        // out, on every agent. Others count as usual.
        let changed = Arc::new(Usual { objects: format!("{name}:changed"), denied: String::new() });
        tokio::time::sleep(Duration::from_millis(60)).await;
        count(&b, shared, &ask_as(&changed, "y", 0..12)).await;
        for (t, who, ids) in [(&a, "new", 0..1), (&a, "y", 0..90), (&b, "new", 0..3), (&b, "x", 0..9), (&a, "new", 0..4)] {
            count(t, shared, &ask_as(&changed, who, ids)).await;
        }
        assert_eq!(marks("changed").await, [("1", 1), ("2", 1), ("3", 1), ("4", 1)].map(|(mark, n)| (mark.to_string(), n)));

        // The next window starts empty, also for an agent that knows the last.
        let user = format!("{user}-3");
        let brief = |ids: std::ops::Range<u64>| Ask { window: Duration::from_millis(100), ..ask(&user, ids) };
        assert_eq!(count(&a, shared, &brief(0..3)).await, (3, 0));
        tokio::time::sleep(Duration::from_millis(101)).await;
        assert_eq!(count(&a, shared, &brief(5..6)).await, (1, 0));
        assert_eq!(count(&b, shared, &brief(5..6)).await, (1, 0));
    }
}
