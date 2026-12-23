//! Who is logged in to the application, learned by watching its own login.
//!
//! Classic web applications keep the user in a server-side session, so
//! nothing in a later request says who sent it. The agent sees the login
//! instead: the username in the request, then success and the session
//! cookie in the response. From then on that cookie stands for that user. A
//! cookie the agent has not seen log in proves nothing.
//!
//! Valkey layout, shared by all agents. Valkey never evicts, so every key
//! expires and every list is capped:
//!
//! - `p:<hash of the cookie>`: `<record id><username>`, the name encrypted
//!   with a key made from the cookie's value. The store alone gives away
//!   neither sessions nor users: hashes of names and addresses, which could
//!   be guessed, are keyed (see [`Names`]).
//! - `r:<record id>`: one login: when, which form, and the sequence steps
//!   done since. Applications that change the session ID get another `p`
//!   for the same record, so parallel requests share their progress.
//! - `k:<record id>`: that record's cookies; `u:<hash of the user>`: that
//!   user's records by login time.
//! - `s:<hash>`: sequence steps of a token subject or a client address.
//!
//! Every write also goes to a local copy. It answers while Valkey does not,
//! and puts back what Valkey has lost.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use aes_gcm::aead::{Aead, KeyInit};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use base64::engine::general_purpose::STANDARD_NO_PAD as B64;
use base64::Engine;
use dashmap::DashMap;
use hmac::{Hmac, Mac};
use redis::Script;
use sha2::{Digest, Sha256};

use crate::modules::logic::{Learn, Login, Step};
use crate::modules::rid::Rid;
use crate::modules::shown::Unseen;
use crate::modules::state::ValkeyClient;
use crate::modules::tally::{Ask, Count};

const PREFIX: &str = "cx:login:v1:";
/// The engine waits 50 ms for a verdict, and this is one stage of many.
pub(crate) const READ_BUDGET: Duration = Duration::from_millis(10);
/// A held login response waits this long for other agents to learn of it.
pub(crate) const WRITE_BUDGET: Duration = Duration::from_millis(20);
const RID_LEN: usize = 32;
/// Laravel and others send a new cookie value with every response.
const COOKIES_PER_LOGIN: usize = 64;
const LOGINS_PER_USER: usize = 200;
const LOCAL_MAX: usize = 50_000;
/// Half of what each table of requests under way holds.
const PENDING_HALF: usize = 25_000;
const PENDING_TTL: Duration = Duration::from_secs(120);
const NOTE_WINDOW: Duration = Duration::from_secs(60);

/// When each finished step was last done, in Unix milliseconds.
pub type Marks = HashMap<String, u64>;

pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Hashes names and addresses for Valkey. There are few enough of those to
/// try them all, so the hash takes a key that Valkey never sees.
#[derive(Clone)]
pub struct Names(Hmac<Sha256>);

impl Names {
    pub fn new(key: &str) -> Self {
        Self(hmac::KeyInit::new_from_slice(key.as_bytes()).expect("HMAC takes a key of any length"))
    }

    pub fn hash(&self, parts: &[&str]) -> String {
        let mut mac = self.0.clone();
        for part in parts {
            // Lengths keep ("a", "bc") and ("ab", "c") apart.
            mac.update(&(part.len() as u64).to_be_bytes());
            mac.update(part.as_bytes());
        }
        mac.finalize().into_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// An object identifier, for telling different ones apart. There are few
    /// enough of those as well.
    pub fn object(&self, id: &str) -> u64 {
        let mut mac = self.0.clone();
        mac.update(b"object|");
        mac.update(id.as_bytes());
        let hash = mac.finalize().into_bytes();
        hash.iter().take(8).fold(0, |n, b| n << 8 | u64::from(*b))
    }
}

impl Default for Names {
    fn default() -> Self {
        Self::new("")
    }
}

/// One login the agent saw succeed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Session {
    pub rid: String,
    pub login: i64,
    pub at_ms: u64,
    /// None when the login did not show a name, or not clearly.
    pub user: Option<String>,
    pub marks: Marks,
    /// Hash of whom the cap on logins counts: the user, else the address.
    owner: String,
    ttl_ms: u64,
}

impl Session {
    #[cfg(test)]
    pub fn for_test(login: i64, at_ms: u64, user: Option<&str>) -> Self {
        Self {
            rid: format!("{login:032x}"),
            login,
            at_ms,
            user: user.map(Into::into),
            marks: Marks::new(),
            owner: Names::default().hash(&["user", &login.to_string(), user.unwrap_or_default()]),
            ttl_ms: 60_000,
        }
    }

    /// The user for counters and bans: the same however the name was typed,
    /// so another spelling or a new login starts nothing afresh. A hash,
    /// because these keys are written to Valkey.
    pub fn user_key(&self) -> String {
        match &self.user {
            Some(_) => format!("login:{}", &self.owner[..32.min(self.owner.len())]),
            None => format!("session:{}", self.rid),
        }
    }

    /// The user for people reading events.
    pub fn label(&self) -> String {
        match &self.user {
            Some(u) => format!("login:{u}"),
            None => format!("session:{}", &self.rid[..8]),
        }
    }
}

/// Whose record a finished step goes to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Subject {
    /// A login, by record id.
    Session(String),
    /// Hash of a token subject or a client address.
    Other(String),
}

/// A step under way: recorded if the application answers with success.
pub struct Proof {
    pub step: Arc<Step>,
    pub subject: Subject,
}

/// What is known about the sender of one request.
#[derive(Debug, Default)]
pub struct Caller {
    pub sessions: Vec<Session>,
    /// Steps of the verified token's subject.
    pub token: Marks,
    /// Steps of the client address.
    pub ip: Marks,
    pub ip_subject: Option<String>,
    /// How many objects the user asked for, per enumeration rule.
    pub counts: HashMap<i64, Count>,
    /// What the user asks for without having been shown it, per rule.
    pub unseen: HashMap<i64, Unseen>,
    /// Valkey did not answer: what is missing here may exist.
    pub unknown: bool,
    pub now_ms: u64,
}

impl Caller {
    pub fn session(&self, logins: &[i64]) -> Option<&Session> {
        self.sessions.iter().find(|s| logins.contains(&s.login))
    }

    /// The logged-in user as a rate-limit key.
    pub fn user_key(&self) -> Option<String> {
        self.sessions.iter().find(|s| s.user.is_some()).map(Session::user_key)
    }

    /// Agents' clocks differ a little: a time in the future is just now.
    pub fn in_time(&self, at_ms: u64, within: Duration) -> bool {
        u128::from(self.now_ms.saturating_sub(at_ms)) <= within.as_millis()
    }
}

/// What to look up for one request.
#[derive(Default)]
pub struct Wanted {
    /// Session cookies as (name, value).
    pub cookies: Vec<(String, String)>,
    pub token: Option<String>,
    pub ip: Option<String>,
}

/// The subject an address stands for. One IPv6 host owns a whole /64.
pub fn ip_subject(names: &Names, ip: IpAddr) -> String {
    let net = match ip.to_canonical() {
        IpAddr::V6(a) => {
            let s = a.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        v4 => v4.to_string(),
    };
    names.hash(&["ip", &net])
}

fn pointer_key(cookie: &str, value: &str) -> String {
    format!("{PREFIX}p:{}", crate::modules::state::hash_parts(&["cookie", cookie, value]))
}

fn cipher(cookie: &str, value: &str) -> Option<Aes256Gcm> {
    let secret = Sha256::digest(format!("cx:login:name|{}|{cookie}|{value}", cookie.len()));
    Some(Aes256Gcm::new(&Key::<Aes256Gcm>::try_from(secret.as_slice()).ok()?))
}

/// `<record id><nonce and encrypted username>`, the second part empty when
/// there is no name.
fn seal(rid: &str, user: Option<&str>, cookie: &str, value: &str) -> String {
    let name = user.and_then(|u| {
        let nonce: [u8; 12] = rand::random();
        let sealed = cipher(cookie, value)?
            .encrypt(&Nonce::try_from(&nonce[..]).ok()?, u.as_bytes())
            .ok()?;
        Some(B64.encode([&nonce[..], &sealed[..]].concat()))
    });
    format!("{rid}{}", name.unwrap_or_default())
}

fn unseal(pointer: &str, cookie: &str, value: &str) -> Option<String> {
    let raw = B64.decode(pointer.get(RID_LEN..)?).ok()?;
    let (nonce, sealed) = raw.split_at_checked(12)?;
    let plain = cipher(cookie, value)?.decrypt(&Nonce::try_from(nonce).ok()?, sealed).ok()?;
    String::from_utf8(plain).ok()
}

/// KEYS: cookies, then subjects. ARGV: number of cookies, prefix. Returns
/// (pointer, record fields) per key and restarts the clock on the logins.
fn lookup_script() -> &'static Script {
    static S: OnceLock<Script> = OnceLock::new();
    S.get_or_init(|| {
        Script::new(
            r#"
local out = {}
for i, key in ipairs(KEYS) do
  local pointer, fields = '', {}
  if i > tonumber(ARGV[1]) then
    fields = redis.call('HGETALL', key)
  else
    pointer = redis.call('GET', key) or ''
    if pointer ~= '' then
      local rid = string.sub(pointer, 1, 32)
      local record = ARGV[2] .. 'r:' .. rid
      fields = redis.call('HGETALL', record)
      if #fields > 0 then
        local own = redis.call('HMGET', record, 'x', 'o')
        redis.call('PEXPIRE', key, own[1])
        redis.call('PEXPIRE', record, own[1])
        redis.call('PEXPIRE', ARGV[2] .. 'k:' .. rid, own[1])
        redis.call('PEXPIRE', ARGV[2] .. 'u:' .. own[2], own[1])
      end
    end
  end
  out[i] = {pointer, fields}
end
return out
"#,
        )
    })
}

/// KEYS: cookie, record, its cookies, the user's records. ARGV: pointer,
/// record id, ttl, prefix, caps on records and cookies, login time, then the
/// record's fields. Also puts back what Valkey lost; returns 0 for what a
/// cap removed, which stays removed. The oldest login goes first, so putting
/// one back never costs the user a newer one.
fn login_script() -> &'static Script {
    static S: OnceLock<Script> = OnceLock::new();
    S.get_or_init(|| {
        Script::new(
            r#"
local rid, ttl = ARGV[2], ARGV[3]
redis.call('ZADD', KEYS[4], ARGV[7], rid)
redis.call('PEXPIRE', KEYS[4], ttl)
while redis.call('ZCARD', KEYS[4]) > tonumber(ARGV[5]) do
  local old = redis.call('ZPOPMIN', KEYS[4])[1]
  local cookies = ARGV[4] .. 'k:' .. old
  for _, key in ipairs(redis.call('LRANGE', cookies, 0, -1)) do
    if string.sub(redis.call('GET', key) or '', 1, 32) == old then
      redis.call('DEL', key)
    end
  end
  redis.call('DEL', cookies, ARGV[4] .. 'r:' .. old)
  if old == rid then return 0 end
end
redis.call('LREM', KEYS[3], 0, KEYS[1])
if redis.call('LLEN', KEYS[3]) >= tonumber(ARGV[6]) then return 0 end
redis.call('SET', KEYS[1], ARGV[1], 'PX', ttl)
redis.call('HSET', KEYS[2], unpack(ARGV, 8))
redis.call('PEXPIRE', KEYS[2], ttl)
redis.call('LPUSH', KEYS[3], KEYS[1])
redis.call('PEXPIRE', KEYS[3], ttl)
return 1
"#,
        )
    })
}

/// KEYS: new cookie, record, its cookies. ARGV: pointer, record id, cap.
fn renew_script() -> &'static Script {
    static S: OnceLock<Script> = OnceLock::new();
    S.get_or_init(|| {
        Script::new(
            r#"
local ttl = redis.call('HGET', KEYS[2], 'x')
if not ttl then return 0 end
redis.call('SET', KEYS[1], ARGV[1], 'PX', ttl)
redis.call('LREM', KEYS[3], 0, KEYS[1])
redis.call('LPUSH', KEYS[3], KEYS[1])
redis.call('PEXPIRE', KEYS[2], ttl)
redis.call('PEXPIRE', KEYS[3], ttl)
while redis.call('LLEN', KEYS[3]) > tonumber(ARGV[3]) do
  local key = redis.call('RPOP', KEYS[3])
  if string.sub(redis.call('GET', key) or '', 1, 32) == ARGV[2] then
    redis.call('DEL', key)
  end
end
return 1
"#,
        )
    })
}

/// KEYS: record. ARGV: ttl, or 0 for a login's record, which must exist and
/// keeps its own; then step and time pairs.
fn mark_script() -> &'static Script {
    static S: OnceLock<Script> = OnceLock::new();
    S.get_or_init(|| {
        Script::new(
            r#"
local ttl = tonumber(ARGV[1])
if ttl == 0 and redis.call('EXISTS', KEYS[1]) == 0 then return 0 end
redis.call('HSET', KEYS[1], unpack(ARGV, 2))
if ttl > redis.call('PTTL', KEYS[1]) then redis.call('PEXPIRE', KEYS[1], ttl) end
return 1
"#,
        )
    })
}

/// Run a script and give it `budget` to answer. It goes on in the background
/// after that, bounded by the client's own timeouts.
async fn write(
    valkey: Option<&Arc<ValkeyClient>>,
    budget: Duration,
    script: &'static Script,
    (keys, args): (Vec<String>, Vec<String>),
) -> Option<i64> {
    let v = valkey?.clone();
    let task = tokio::spawn(async move { v.invoke_script::<i64>(script, &keys, &args).await });
    tokio::time::timeout(budget, task).await.ok()?.ok()?
}

fn login_args(s: &Session, cookie: &str, value: &str) -> (Vec<String>, Vec<String>) {
    let rid = &s.rid;
    let keys = vec![
        pointer_key(cookie, value),
        format!("{PREFIX}r:{rid}"),
        format!("{PREFIX}k:{rid}"),
        format!("{PREFIX}u:{}", s.owner),
    ];
    let mut args = vec![
        seal(rid, s.user.as_deref(), cookie, value),
        rid.clone(),
        s.ttl_ms.to_string(),
        PREFIX.into(),
        LOGINS_PER_USER.to_string(),
        COOKIES_PER_LOGIN.to_string(),
        s.at_ms.to_string(),
    ];
    let fields = [("t", s.at_ms.to_string()), ("l", s.login.to_string()), ("o", s.owner.clone()), ("x", s.ttl_ms.to_string())];
    for (k, v) in fields {
        args.extend([k.into(), v]);
    }
    for (step, at) in &s.marks {
        args.extend([step.clone(), at.to_string()]);
    }
    (keys, args)
}

/// Step times among a record's fields: steps are `<rule>:<hash>`, the
/// record's own fields one letter.
fn marks_of(fields: &HashMap<&str, &str>) -> Marks {
    fields
        .iter()
        .filter(|(k, _)| k.contains(':'))
        .filter_map(|(k, v)| Some((k.to_string(), v.parse().ok()?)))
        .collect()
}

fn by_name(flat: &[String]) -> HashMap<&str, &str> {
    flat.as_chunks().0.iter().map(|[k, v]| (k.as_str(), v.as_str())).collect()
}

fn read_session(pointer: &str, flat: &[String], cookie: &str, value: &str) -> Option<Session> {
    let fields = by_name(flat);
    Some(Session {
        rid: pointer.get(..RID_LEN)?.to_string(),
        login: fields.get("l")?.parse().ok()?,
        at_ms: fields.get("t")?.parse().ok()?,
        user: unseal(pointer, cookie, value),
        marks: marks_of(&fields),
        owner: fields.get("o")?.to_string(),
        ttl_ms: fields.get("x")?.parse().ok()?,
    })
}

fn merge(into: &mut Marks, from: &Marks) {
    for (step, at) in from {
        let have = into.entry(step.clone()).or_default();
        *have = (*have).max(*at);
    }
}

/// The local copy.
#[derive(Default)]
struct Local {
    /// Cookie key to record id.
    cookies: DashMap<String, (String, Instant)>,
    sessions: DashMap<String, (Session, Instant)>,
    subjects: DashMap<String, (Marks, Instant)>,
}

/// Valkey holds the rest: a full table only costs this agent its fallback.
fn put<V>(map: &DashMap<String, (V, Instant)>, key: &str, value: V, ttl_ms: u64) {
    if map.len() < LOCAL_MAX || map.contains_key(key) {
        map.insert(key.to_string(), (value, Instant::now() + Duration::from_millis(ttl_ms)));
    }
}

fn live<V: Clone>(map: &DashMap<String, (V, Instant)>, key: &str) -> Option<V> {
    map.get(key).filter(|e| e.1 > Instant::now()).map(|e| e.0.clone())
}

impl Local {
    fn session(&self, cookie_key: &str) -> Option<Session> {
        live(&self.sessions, &live(&self.cookies, cookie_key)?)
    }

    fn keep(&self, cookie_key: &str, s: &Session) {
        put(&self.cookies, cookie_key, s.rid.clone(), s.ttl_ms);
        if let Some(mut e) = self.sessions.get_mut(&s.rid) {
            // A parallel response may have added a step since `s` was read.
            let earlier = std::mem::replace(&mut e.0, s.clone());
            merge(&mut e.0.marks, &earlier.marks);
            e.1 = Instant::now() + Duration::from_millis(s.ttl_ms);
            return;
        }
        put(&self.sessions, &s.rid, s.clone(), s.ttl_ms);
    }

    fn forget(&self, cookie_key: &str) {
        self.cookies.remove(cookie_key);
    }

    fn mark(&self, subject: &Subject, marks: &Marks, ttl_ms: u64) {
        match subject {
            Subject::Session(rid) => {
                if let Some(mut e) = self.sessions.get_mut(rid) {
                    merge(&mut e.0.marks, marks);
                }
            }
            Subject::Other(hash) => {
                let mut all = live(&self.subjects, hash).unwrap_or_default();
                merge(&mut all, marks);
                put(&self.subjects, hash, all, ttl_ms);
            }
        }
    }

    fn sweep(&self) {
        let now = Instant::now();
        self.cookies.retain(|_, e| e.1 > now);
        self.sessions.retain(|_, e| e.1 > now);
        self.subjects.retain(|_, e| e.1 > now);
    }
}

/// A request whose response decides something.
pub struct Pending {
    pub attempts: Vec<(Arc<Login>, Option<String>)>,
    pub proofs: Vec<Proof>,
    /// Objects asked for, counted if the application refuses them.
    pub asks: Vec<Ask>,
    /// The page may show the user identifiers. Without this, for whatever
    /// reason, nothing is learned from it.
    pub learn: Option<Learn>,
    /// The caller's rate-limit key, for limits that count responses.
    pub user_key: Option<String>,
}

impl Pending {
    fn is_empty(&self) -> bool {
        self.attempts.is_empty() && self.proofs.is_empty() && self.asks.is_empty()
            && self.learn.is_none()
            && self.user_key.is_none()
    }
}

/// Requests whose response is still to come. Some never come back to the
/// agent (a client that hangs up, a 304), and a client can send those on
/// purpose. When it is full, the older half goes, so nobody can keep a new
/// request out.
struct Awaited {
    newer: HashMap<Rid, Pending>,
    older: HashMap<Rid, Pending>,
    since: Instant,
}

impl Default for Awaited {
    fn default() -> Self {
        Self { newer: HashMap::new(), older: HashMap::new(), since: Instant::now() }
    }
}

impl Awaited {
    /// Returns what went, to be dropped outside the lock.
    fn turn(&mut self) -> HashMap<Rid, Pending> {
        self.since = Instant::now();
        std::mem::replace(&mut self.older, std::mem::take(&mut self.newer))
    }

    fn take(&mut self, id: Rid) -> Option<Pending> {
        let older = self.older.remove(&id);
        self.newer.remove(&id).or(older)
    }

    fn len(&self) -> usize {
        self.newer.len() + self.older.len()
    }
}

/// How a login attempt went, for the control plane.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Outcome {
    Ok,
    /// It worked, but the form showed no clear username.
    NoUser,
    /// It worked, but there was no session cookie to remember.
    NoSession,
    Failed,
}

impl Outcome {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "login_ok",
            Self::NoUser => "login_no_user",
            Self::NoSession => "login_no_session",
            Self::Failed => "login_failed",
        }
    }
}

fn locked<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// Agent-owned, so a bundle reload forgets nobody.
#[derive(Default)]
pub struct Logins {
    local: Local,
    /// Login attempts, and the rest: other traffic takes no room from logins.
    awaited: [Mutex<Awaited>; 2],
    notes: Mutex<HashMap<(i64, String, Outcome), Instant>>,
}

impl Logins {
    /// Who sent this request. One round trip to Valkey, and never more than
    /// [`READ_BUDGET`]; the same again for a login that has to be put back.
    pub async fn lookup(&self, valkey: Option<&Arc<ValkeyClient>>, wanted: Wanted) -> Caller {
        let mut caller = Caller {
            now_ms: now_ms(),
            ip_subject: wanted.ip.clone(),
            ..Default::default()
        };
        let subjects: Vec<&String> = [&wanted.token, &wanted.ip].into_iter().flatten().collect();
        if wanted.cookies.is_empty() && subjects.is_empty() {
            return caller;
        }
        let mut keys: Vec<String> = wanted.cookies.iter().map(|(n, v)| pointer_key(n, v)).collect();
        keys.extend(subjects.iter().map(|h| format!("{PREFIX}s:{h}")));
        let args = [wanted.cookies.len().to_string(), PREFIX.into()];
        let found: Option<Vec<(String, Vec<String>)>> = match valkey {
            Some(v) => Box::pin(v.ask(READ_BUDGET, lookup_script(), &keys, &args)).await,
            None => None,
        };
        // Without Valkey this agent is alone and its own copy is complete.
        caller.unknown = valkey.is_some() && found.is_none();

        for (i, (cookie, value)) in wanted.cookies.iter().enumerate() {
            let far = found
                .as_ref()
                .and_then(|f| f.get(i))
                .and_then(|(pointer, fields)| read_session(pointer, fields, cookie, value));
            let near = self.local.session(&keys[i]);
            let session = match (far, near) {
                (Some(mut f), Some(n)) if f.rid == n.rid => {
                    merge(&mut f.marks, &n.marks);
                    f
                }
                (Some(f), near) if near.as_ref().is_none_or(|n| n.at_ms <= f.at_ms) => f,
                (far, Some(n)) => {
                    // Valkey was down when they logged in, or lost its data.
                    // Or a cap removed this login, and that has to hold here
                    // as well.
                    let restore = valkey.filter(|_| found.is_some());
                    let put_back = write(restore, READ_BUDGET, login_script(), login_args(&n, cookie, value));
                    if Box::pin(put_back).await == Some(0) {
                        self.local.forget(&keys[i]);
                        let Some(far) = far else { continue };
                        far
                    } else {
                        n
                    }
                }
                (_, None) => continue,
            };
            self.local.keep(&keys[i], &session);
            caller.sessions.push(session);
        }
        let mut at = wanted.cookies.len();
        for (hash, into) in [(&wanted.token, &mut caller.token), (&wanted.ip, &mut caller.ip)] {
            let Some(hash) = hash else { continue };
            *into = live(&self.local.subjects, hash).unwrap_or_default();
            if let Some((_, fields)) = found.as_ref().and_then(|f| f.get(at)) {
                merge(into, &marks_of(&by_name(fields)));
            }
            at += 1;
        }
        caller
    }

    /// A login worked: `value` of its session cookie now stands for `user`.
    pub async fn logged_in(
        &self,
        valkey: Option<&Arc<ValkeyClient>>,
        login: &Login,
        value: &str,
        user: Option<String>,
        ip: Option<IpAddr>,
    ) {
        let id = login.id.to_string();
        let owner = match (&user, ip) {
            (Some(u), _) => login.names.hash(&["user", &id, &u.to_lowercase()]),
            (None, ip) => {
                let ip = ip.map(|ip| ip_subject(&login.names, ip)).unwrap_or_default();
                login.names.hash(&["address", &id, &ip])
            }
        };
        let session = Session {
            rid: format!("{:032x}", rand::random::<u128>()),
            login: login.id,
            at_ms: now_ms(),
            user,
            marks: Marks::new(),
            owner,
            ttl_ms: login.remember.as_millis() as u64,
        };
        self.local.keep(&pointer_key(&login.cookie, value), &session);
        write(valkey, WRITE_BUDGET, login_script(), login_args(&session, &login.cookie, value)).await;
    }

    /// The application replaced a session cookie: the new one belongs to
    /// whoever the old one did. The old one stays valid, as applications
    /// keep honouring it for requests already under way.
    pub async fn renewed(&self, valkey: Option<&Arc<ValkeyClient>>, cookie: &str, old: &str, new: &str) {
        let wanted = Wanted {
            cookies: vec![(cookie.into(), old.into())],
            ..Default::default()
        };
        let Some(s) = self.lookup(valkey, wanted).await.sessions.pop() else {
            return;
        };
        let key = pointer_key(cookie, new);
        self.local.keep(&key, &s);
        let keys = vec![key, format!("{PREFIX}r:{}", s.rid), format!("{PREFIX}k:{}", s.rid)];
        let args = vec![
            seal(&s.rid, s.user.as_deref(), cookie, new),
            s.rid.clone(),
            COOKIES_PER_LOGIN.to_string(),
        ];
        write(valkey, WRITE_BUDGET, renew_script(), (keys, args)).await;
    }

    /// Record finished steps.
    pub async fn done(&self, valkey: Option<&Arc<ValkeyClient>>, proofs: &[&Proof]) {
        let now = now_ms();
        for (i, first) in proofs.iter().enumerate() {
            if proofs[..i].iter().any(|p| p.subject == first.subject) {
                continue;
            }
            let of_subject = || proofs[i..].iter().filter(|p| p.subject == first.subject);
            let marks: Marks = of_subject().map(|p| (p.step.mark.clone(), now)).collect();
            let within = of_subject().map(|p| p.step.within).max().unwrap_or_default();
            let ttl_ms = within.as_millis() as u64;
            self.local.mark(&first.subject, &marks, ttl_ms);
            let (key, ttl_ms) = match &first.subject {
                Subject::Session(rid) => (format!("{PREFIX}r:{rid}"), 0),
                Subject::Other(hash) => (format!("{PREFIX}s:{hash}"), ttl_ms),
            };
            let mut args = vec![ttl_ms.to_string()];
            for (step, at) in marks {
                args.extend([step, at.to_string()]);
            }
            write(valkey, WRITE_BUDGET, mark_script(), (vec![key], args)).await;
        }
    }

    /// Keep what the response will decide, if anything. The request body, and
    /// with it the username, is not in the response NOTIFY.
    pub(crate) fn expect(&self, id: Option<Rid>, pending: Pending) -> bool {
        let Some(id) = id.filter(|_| !pending.is_empty()) else { return false };
        let mut table = locked(&self.awaited[usize::from(pending.attempts.is_empty())]);
        let gone = (table.newer.len() >= PENDING_HALF).then(|| table.turn());
        table.newer.insert(id, pending);
        drop(table);
        drop(gone);
        true
    }

    pub(crate) fn take(&self, id: Option<Rid>) -> Option<Pending> {
        let id = id?;
        self.awaited.iter().find_map(|t| locked(t).take(id))
    }

    /// Whether to write an event for this outcome: one a minute per login is
    /// enough to show that the definition works.
    pub fn note(&self, login: &Login, outcome: Outcome) -> bool {
        let mut notes = locked(&self.notes);
        let now = Instant::now();
        let key = (login.id, login.rev.clone(), outcome);
        if notes.get(&key).is_some_and(|at| now.duration_since(*at) < NOTE_WINDOW) {
            return false;
        }
        notes.insert(key, now);
        true
    }

    pub fn sweep(&self) {
        self.local.sweep();
        locked(&self.notes).retain(|_, at| at.elapsed() < NOTE_WINDOW);
        for table in &self.awaited {
            let mut table = locked(table);
            let gone = (table.since.elapsed() >= PENDING_TTL).then(|| table.turn());
            drop(table);
            drop(gone);
        }
    }

    pub fn stats_json(&self) -> serde_json::Value {
        serde_json::json!({
            "sessions": self.local.sessions.len(),
            "subjects": self.local.subjects.len(),
            "pending": self.awaited.iter().map(|t| locked(t).len()).sum::<usize>(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{BusinessLogicCfg, DirectStateStoreCfg, StateStoreCfg};
    use crate::modules::logic::Logic;
    use serde_json::json;
    use xngin_rs::{Request, Value};

    fn wanted(value: &str) -> Wanted {
        Wanted { cookies: vec![("PHPSESSID".into(), value.into())], ..Default::default() }
    }

    fn logic() -> Logic {
        let cfg: BusinessLogicCfg = serde_json::from_value(json!({
            "logins": [{"id": 3, "name": "web", "enabled": true, "path": "/login.php", "session_cookie": "PHPSESSID"}],
            "rules": [{"id": 1, "name": "cart-first", "enabled": true, "rule_type": "sequence", "path": "/checkout",
                "steps": [{"kind": "request", "path": "/cart", "statuses": [200], "within_seconds": 60}]}],
        }))
        .unwrap();
        Logic::load(&cfg).unwrap()
    }

    fn login(logic: &Logic) -> Arc<Login> {
        let mut req = Request::default();
        req.fields.insert("method".into(), Value::Str("POST".into()));
        req.fields.insert("uri".into(), Value::Str("/login.php".into()));
        logic.plan(&req, None, false).unwrap().attempts.pop().unwrap().0
    }

    fn step(logic: &Logic) -> Arc<Step> {
        let mut req = Request::default();
        req.fields.insert("uri".into(), Value::Str("/cart".into()));
        let caller = Caller { ip_subject: Some("a".into()), ..Default::default() };
        let plan = logic.plan(&req, None, false).unwrap();
        logic.proofs(&plan, None, &caller).pop().unwrap().step
    }

    #[test]
    fn stored_names_need_the_cookie() {
        let rid = "0".repeat(RID_LEN);
        let sealed = seal(&rid, Some("alice"), "PHPSESSID", "s3cret");
        assert!(sealed.starts_with(&rid) && !sealed.contains("alice"));
        assert_ne!(sealed, seal(&rid, Some("alice"), "PHPSESSID", "s3cret"));
        assert_eq!(unseal(&sealed, "PHPSESSID", "s3cret").as_deref(), Some("alice"));
        assert_eq!(unseal(&sealed, "PHPSESSID", "other"), None);
        assert_eq!(unseal(&seal(&rid, None, "PHPSESSID", "s3cret"), "PHPSESSID", "s3cret"), None);
        assert!(!pointer_key("PHPSESSID", "s3cret").contains("s3cret"));
        assert_ne!(pointer_key("a", "bc"), pointer_key("ab", "c"));
    }

    #[test]
    fn one_ipv6_host_is_one_subject() {
        let s = |a: &str| ip_subject(&Names::default(), a.parse().unwrap());
        assert_eq!(s("2001:db8:1:2::1"), s("2001:db8:1:2:ffff::9"));
        assert_ne!(s("2001:db8:1:2::1"), s("2001:db8:1:3::1"));
        assert_eq!(s("::ffff:192.0.2.1"), s("192.0.2.1"));
        assert_ne!(s("192.0.2.1"), s("192.0.2.2"));
    }

    #[test]
    fn users_have_one_key_however_they_type_their_name() {
        let session = |login, user: &str| Session {
            owner: Names::default().hash(&["user", &format!("{login}"), &user.to_lowercase()]),
            ..Session::for_test(login, 0, Some(user))
        };
        assert_eq!(session(3, "Alice").user_key(), session(3, "alice").user_key());
        assert_ne!(session(3, "alice").user_key(), session(4, "alice").user_key());
        assert!(!session(3, "alice").user_key().contains("alice"));
        assert_eq!(session(3, "Alice").label(), "login:Alice");
        let caller = |s| Caller { sessions: vec![s], ..Default::default() };
        assert_eq!(caller(Session::for_test(3, 0, None)).user_key(), None);
        assert!(caller(session(3, "alice")).user_key().is_some());
    }

    #[tokio::test]
    async fn sessions_steps_and_renewals_without_valkey() {
        let (logins, logic) = (Logins::default(), logic());
        let web = login(&logic);
        // A cookie nobody logged in with proves nothing.
        let nobody = logins.lookup(None, wanted("s1")).await;
        assert!(nobody.sessions.is_empty() && !nobody.unknown);
        logins.logged_in(None, &web, "s1", Some("alice".into()), None).await;
        let alice = logins.lookup(None, wanted("s1")).await.sessions.pop().unwrap();
        assert_eq!((alice.user.as_deref(), alice.login), (Some("alice"), 3));

        // The new ID is the same login; both share later steps.
        logins.renewed(None, "PHPSESSID", "s1", "s2").await;
        let proof = Proof { step: step(&logic), subject: Subject::Session(alice.rid.clone()) };
        logins.done(None, &[&proof]).await;
        for id in ["s1", "s2"] {
            let s = logins.lookup(None, wanted(id)).await.sessions.pop().unwrap();
            assert_eq!((s.rid.as_str(), s.marks.len()), (alice.rid.as_str(), 1), "{id}");
        }
        // Renewing an unknown session creates none.
        logins.renewed(None, "PHPSESSID", "x1", "x2").await;
        assert!(logins.lookup(None, wanted("x2")).await.sessions.is_empty());

        // Someone else logs in on the same browser and session.
        logins.logged_in(None, &web, "s2", Some("bob".into()), None).await;
        let bob = logins.lookup(None, wanted("s2")).await.sessions.pop().unwrap();
        assert_eq!((bob.user.as_deref(), bob.marks.len()), (Some("bob"), 0));

        // Steps of an address.
        let addr = |ip: &str| Wanted { ip: Some(ip.into()), ..Default::default() };
        let proof = Proof { step: step(&logic), subject: Subject::Other("addr".into()) };
        logins.done(None, &[&proof]).await;
        assert_eq!(logins.lookup(None, addr("addr")).await.ip.len(), 1);
        assert_eq!(logins.lookup(None, addr("other")).await.ip.len(), 0);
    }

    #[test]
    fn unanswered_requests_cannot_keep_a_login_out() {
        let (logins, logic) = (Logins::default(), logic());
        let web = login(&logic);
        let attempt = || Pending { attempts: vec![(web.clone(), None)], proofs: vec![], asks: vec![], learn: None, user_key: None };
        let counted = || Pending { attempts: vec![], proofs: vec![], asks: vec![], learn: None, user_key: Some("login:x".into()) };
        let pending = || logins.stats_json()["pending"].as_u64().unwrap() as usize;
        let id = |id: &str| Rid::new("", id);
        // Login attempts that are never answered: the oldest go, not the new.
        for i in 0..3 * PENDING_HALF {
            logins.expect(id(&format!("1-{i}")), attempt());
        }
        assert_eq!(pending(), 2 * PENDING_HALF);
        assert!(logins.expect(id("login"), attempt()));
        for i in 0..PENDING_HALF - 1 {
            logins.expect(id(&format!("2-{i}")), attempt());
        }
        // Other traffic has a table of its own.
        for i in 0..3 * PENDING_HALF {
            logins.expect(id(&format!("3-{i}")), counted());
        }
        assert!(logins.take(id("login")).is_some() && logins.take(id("login")).is_none());
        assert!(logins.take(id("1-0")).is_none() && logins.take(id("3-0")).is_none());
        assert!(pending() <= 4 * PENDING_HALF);
        let nothing = Pending { attempts: vec![], proofs: vec![], asks: vec![], learn: None, user_key: None };
        assert!(!logins.expect(id("nothing"), nothing) && !logins.expect(None, attempt()));
        assert!(logins.take(id("nothing")).is_none());
    }

    #[test]
    fn outcomes_are_noted_once_a_minute_per_settings() {
        let l = Logins::default();
        let web = |id: i64, rev: &str| {
            let cfg = json!({"logins": [{"id": id, "rev": rev, "name": "web", "enabled": true, "path": "/login.php",
                "session_cookie": "PHPSESSID"}]});
            login(&Logic::load(&serde_json::from_value(cfg).unwrap()).unwrap())
        };
        assert!(l.note(&web(3, "a"), Outcome::Ok));
        assert!(!l.note(&web(3, "a"), Outcome::Ok));
        assert!(l.note(&web(3, "a"), Outcome::Failed) && l.note(&web(4, "a"), Outcome::Ok));
        assert!(l.note(&web(3, "b"), Outcome::Ok));
    }

    #[test]
    fn hashes_of_names_depend_on_the_key() {
        let (a, b) = (Names::new("key one"), Names::new("key two"));
        assert_eq!(a.hash(&["user", "3", "alice"]), Names::new("key one").hash(&["user", "3", "alice"]));
        assert_ne!(a.hash(&["user", "3", "alice"]), b.hash(&["user", "3", "alice"]));
        assert_ne!(a.hash(&["a", "bc"]), a.hash(&["ab", "c"]));
        let ip = "192.0.2.1".parse().unwrap();
        assert_ne!(ip_subject(&a, ip), ip_subject(&b, ip));
        let cfg: BusinessLogicCfg = serde_json::from_value(json!({"hash_key": "key one"})).unwrap();
        assert!(!format!("{cfg:?}").contains("key one"));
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
    async fn without_an_answer_the_local_copy_counts() {
        // Nothing listens here.
        let down = store("127.0.0.1", 1);
        let (logins, logic) = (Logins::default(), logic());
        logins.logged_in(Some(&down), &login(&logic), "s1", Some("alice".into()), None).await;
        let known = logins.lookup(Some(&down), wanted("s1")).await;
        assert_eq!(known.sessions[0].user.as_deref(), Some("alice"));
        let other = logins.lookup(Some(&down), wanted("s2")).await;
        assert!(other.sessions.is_empty() && other.unknown);
        // Nothing to look up, nothing unknown.
        assert!(!logins.lookup(Some(&down), Wanted::default()).await.unknown);
    }

    /// Opt-in: `POLICY_AGENT_TEST_VALKEY=host:port` of a disposable server.
    async fn test_store() -> Option<Arc<ValkeyClient>> {
        let addr = std::env::var("POLICY_AGENT_TEST_VALKEY").ok()?;
        let (host, port) = addr.rsplit_once(':').unwrap_or((&addr, "6379"));
        let v = store(host, port.parse().unwrap());
        assert!(v.connection().await.is_some(), "no Valkey at {addr}");
        Some(v)
    }

    async fn keys(v: &ValkeyClient, pattern: &str) -> Vec<String> {
        v.command(redis::cmd("KEYS").arg(format!("{PREFIX}{pattern}"))).await.unwrap()
    }

    #[tokio::test]
    async fn agents_share_logins_through_valkey() {
        let Some(v) = test_store().await else { return };
        let (a, b, logic) = (Logins::default(), Logins::default(), logic());
        let run = format!("{:x}", rand::random::<u64>());
        let (s1, s2, user) = (format!("{run}-1"), format!("{run}-2"), format!("Alice-{run}"));
        a.logged_in(Some(&v), &login(&logic), &s1, Some(user.clone()), None).await;
        let seen = b.lookup(Some(&v), wanted(&s1)).await.sessions.pop().unwrap();
        assert_eq!(seen.user.as_ref(), Some(&user));
        assert_eq!(b.lookup(Some(&v), wanted("nobody")).await.sessions, []);

        // A changes the ID, B records a step on the old one: C sees both.
        a.renewed(Some(&v), "PHPSESSID", &s1, &s2).await;
        let proof = Proof { step: step(&logic), subject: Subject::Session(seen.rid.clone()) };
        b.done(Some(&v), &[&proof]).await;
        let c = Logins::default().lookup(Some(&v), wanted(&s2)).await.sessions.pop().unwrap();
        assert_eq!((c.rid.as_str(), c.user.as_ref(), c.marks.len()), (seen.rid.as_str(), Some(&user), 1));

        // Steps of an address or token subject.
        let proof = Proof { step: step(&logic), subject: Subject::Other(run.clone()) };
        a.done(Some(&v), &[&proof]).await;
        let by = Wanted { token: Some(run.clone()), ..Default::default() };
        assert_eq!(b.lookup(Some(&v), by).await.token.len(), 1);

        // Neither the cookie nor the name is in there, and all of it expires.
        let record = keys(&v, &format!("r:{}", seen.rid)).await;
        let owned = [
            pointer_key("PHPSESSID", &s1),
            pointer_key("PHPSESSID", &s2),
            record[0].clone(),
            format!("{PREFIX}k:{}", seen.rid),
            format!("{PREFIX}u:{}", seen.owner),
            format!("{PREFIX}s:{run}"),
        ];
        for key in &owned {
            let ttl: i64 = v.command(redis::cmd("PTTL").arg(key)).await.unwrap();
            assert!(ttl > 0, "{key}: {ttl}");
        }
        let pointer = v.get(&owned[0]).await.unwrap();
        let fields: HashMap<String, String> = v.command(redis::cmd("HGETALL").arg(&record[0])).await.unwrap();
        for text in fields.values().chain([&pointer]).chain(&owned[..5]) {
            assert!(!text.contains(&run) && !text.to_lowercase().contains("alice"), "{text}");
        }

        // Valkey loses its data: whoever still knows the login puts it back.
        for key in &owned {
            v.del(key).await;
        }
        assert_eq!(b.lookup(Some(&v), wanted(&s1)).await.sessions.len(), 1);
        for _ in 0..100 {
            if v.get(&owned[0]).await.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let back = Logins::default().lookup(Some(&v), wanted(&s1)).await.sessions.pop().unwrap();
        assert_eq!((back.user.as_ref(), back.at_ms, back.marks.len()), (Some(&user), seen.at_ms, 1));
    }

    #[tokio::test]
    async fn valkey_keeps_a_bounded_number_of_keys_per_user() {
        let Some(v) = test_store().await else { return };
        let (logins, logic) = (Logins::default(), logic());
        let web = login(&logic);
        let run = format!("{:x}", rand::random::<u64>());
        for i in 0..LOGINS_PER_USER + 3 {
            if i == 3 {
                // Clearly later than the three that have to go.
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            logins.logged_in(Some(&v), &web, &format!("{run}-{i}"), Some(run.clone()), None).await;
        }
        let fresh = Logins::default();
        let known = |i: usize| {
            let (fresh, v, id) = (&fresh, &v, format!("{run}-{i}"));
            async move { !fresh.lookup(Some(v), wanted(&id)).await.sessions.is_empty() }
        };
        assert!(!known(0).await && !known(2).await);
        assert!(known(3).await && known(LOGINS_PER_USER + 2).await);
        // The agent that saw them all does not bring the removed ones back.
        assert!(logins.lookup(Some(&v), wanted(&format!("{run}-0"))).await.sessions.is_empty());
        assert!(logins.lookup(None, wanted(&format!("{run}-0"))).await.sessions.is_empty());
        assert!(!known(0).await && known(3).await);
        let owner = logins.lookup(Some(&v), wanted(&format!("{run}-3"))).await.sessions.pop().unwrap().owner;
        let logins_of: usize = v.command(redis::cmd("ZCARD").arg(format!("{PREFIX}u:{owner}"))).await.unwrap();
        assert_eq!(logins_of, LOGINS_PER_USER);

        // A new cookie value with every response (Laravel).
        let last = |i: usize| format!("{run}-r{i}");
        logins.logged_in(Some(&v), &web, &last(0), Some(run.clone()), None).await;
        for i in 0..COOKIES_PER_LOGIN + 2 {
            logins.renewed(Some(&v), "PHPSESSID", &last(i), &last(i + 1)).await;
        }
        assert!(fresh.lookup(Some(&v), wanted(&last(0))).await.sessions.is_empty());
        assert!(logins.lookup(Some(&v), wanted(&last(0))).await.sessions.is_empty());
        let s = fresh.lookup(Some(&v), wanted(&last(COOKIES_PER_LOGIN + 2))).await.sessions.pop().unwrap();
        let listed: usize = v.command(redis::cmd("LLEN").arg(format!("{PREFIX}k:{}", s.rid))).await.unwrap();
        assert_eq!(listed, COOKIES_PER_LOGIN);
    }
}
