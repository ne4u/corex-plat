//! Business-logic rules: is this caller allowed to ask for this object, and
//! did they do what has to come first?
//!
//! `claim_match` compares the object identifier in a request (path, query,
//! form or cookie) with a claim of the caller's verified JWT, `login_match`
//! with the name they logged in with. That stops broken object-level
//! authorization (`/users/1002` sent by user 1001) wherever either says who
//! owns the object.
//!
//! `sequence` lets a request through only after an ordered list of steps: a
//! successful login or a fresh token, then requests the application
//! answered with success, each within its time window of the next.
//!
//! `enumeration` counts the different objects a known user asks for, or is
//! refused, in a time window. It needs no owner to compare with, so it is
//! the one for records that belong to nobody in the request. Visitors are
//! not counted: nothing tells them apart, and they could fill the store.
//!
//! `unseen` lets a logged-in user open only objects that a page of the
//! application has shown them, in a link, a form or a redirect. It catches a
//! single changed number where counting needs many.
//!
//! The stage runs after API Armor and agent governance and before risk
//! and security rules, so an `allow` rule cannot skip it. A `challenge`
//! rule proves the caller is human, not that the object is theirs: any
//! solved CAPTCHA passes it. It needs no API Armor gate of its own, but
//! without an auth policy covering the request there is no verified claim
//! to compare with.
//!
//! Rules fail closed on what they cannot read: a truncated body or an
//! encoding that parsers disagree on is a violation on a protected
//! endpoint, not a miss, and an ambiguous path is checked in every reading.
//! The sender picks the encoding, so a condition that cannot be read counts
//! as met: otherwise an odd multipart part would switch the rule off. For a
//! login or a step the same doubt counts against the caller.

use std::collections::{HashMap, HashSet};
use std::hash::{BuildHasher, RandomState};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use serde_json::{Map, Value as Json};
use xngin_rs::Request;

use crate::config::{BusinessLogicCfg, LogicLoginCfg, LogicRuleCfg};
use crate::modules::armor::{request_backend_id, ArmorData};
use crate::modules::endpoint::{Endpoint, Param, Refusal, Source, Success, Target, View};
use crate::modules::logins::{Caller, Names, Proof, Session, Subject};
use crate::modules::params::{Pairs, ParamName};
use crate::modules::page;
use crate::modules::rules::{PreparedAst, RuleCtx};
use crate::modules::shown::{Look, Slot, Unseen};
use crate::modules::state::hash_parts;
use crate::modules::tally::{Ask, Count, Denied, Usual};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    Log,
    Challenge,
    Block,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reason {
    /// The identifier is not the caller's.
    Mismatch,
    /// No verified token, or the token lacks the claim.
    MissingClaim,
    /// A body or header block that could not be read in full.
    Unreadable,
    /// No successful login (or no verified token) for this request.
    LoginRequired,
    /// The login or token is older than the rule allows.
    LoginExpired,
    /// An earlier step was not done, or too long ago.
    StepMissing,
    /// More different objects than the rule allows in its time window.
    TooManyObjects,
    /// More of them refused by the application than the rule allows.
    TooManyDenied,
    /// No page has shown this object to the user.
    UnseenObject,
    /// Valkey did not answer and the rule says to refuse then.
    Unavailable,
    /// The user broke this rule before and is still kept out.
    Banned,
}

impl Reason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Mismatch => "mismatch",
            Self::MissingClaim => "missing_claim",
            Self::Unreadable => "unreadable",
            Self::LoginRequired => "login_required",
            Self::LoginExpired => "login_expired",
            Self::StepMissing => "step_missing",
            Self::TooManyObjects => "too_many_objects",
            Self::TooManyDenied => "too_many_denied",
            Self::UnseenObject => "unseen_object",
            Self::Unavailable => "unavailable",
            Self::Banned => "banned",
        }
    }

    /// Whether the user, not their being unknown, is what broke the rule.
    pub fn earns_ban(self) -> bool {
        matches!(self, Self::Mismatch | Self::TooManyObjects | Self::TooManyDenied | Self::UnseenObject)
    }

    /// Reasons that hold for every further request of the user. One event
    /// says it all; a scan would write thousands.
    pub fn lasts(self) -> bool {
        matches!(self, Self::TooManyObjects | Self::TooManyDenied | Self::Banned)
    }
}

struct Scope {
    listener_ids: Vec<i64>,
    backend_ids: Vec<i64>,
}

fn allows(ids: &[i64], id: Option<i64>) -> bool {
    ids.is_empty() || id.is_some_and(|i| ids.contains(&i))
}

impl Scope {
    fn contains(&self, listener: Option<i64>, backend: Option<i64>) -> bool {
        allows(&self.listener_ids, listener) && allows(&self.backend_ids, backend)
    }
}

/// An application's login form.
pub struct Login {
    pub id: i64,
    pub rev: String,
    pub name: String,
    pub cookie: String,
    pub remember: Duration,
    pub names: Names,
    scope: Scope,
    endpoint: Endpoint,
    username: Option<ParamName>,
    success: Success,
}

impl Login {
    fn load(cfg: &LogicLoginCfg, names: &Names) -> anyhow::Result<Self> {
        anyhow::ensure!(!cfg.session_cookie.is_empty(), "no session cookie");
        Ok(Self {
            id: cfg.id,
            rev: cfg.rev.clone(),
            name: cfg.name.clone(),
            cookie: cfg.session_cookie.clone(),
            remember: Duration::from_secs(cfg.remember_seconds.clamp(60, 90 * 86_400)),
            names: names.clone(),
            scope: Scope {
                listener_ids: cfg.listener_ids.clone(),
                backend_ids: cfg.backend_ids.clone(),
            },
            endpoint: Endpoint::load(&cfg.methods, &cfg.path, &cfg.conditions)?,
            username: (!cfg.username_field.is_empty()).then(|| ParamName::new(&cfg.username_field)),
            success: Success::load(&cfg.success_statuses, &cfg.success_location)?,
        })
    }

    pub fn wants_username(&self) -> bool {
        self.username.is_some()
    }

    pub fn succeeded(&self, uri: &str, status: u16, location: Option<&str>) -> bool {
        self.success.met(&self.endpoint, uri, status, location)
    }
}

/// A request that has to come before a rule's endpoint.
pub struct Step {
    endpoint: Endpoint,
    success: Success,
    path: String,
    /// Field of the caller's record holding when it was last done. It names
    /// the steps up to this one, so editing them voids earlier progress.
    pub mark: String,
    pub within: Duration,
}

impl Step {
    fn load(rule: &LogicRuleCfg, index: usize) -> anyhow::Result<Self> {
        let cfg = &rule.steps[index];
        let done_so_far = format!("{:?}{:?}", rule.login_ids, &rule.steps[..=index]);
        Ok(Self {
            endpoint: Endpoint::load(&cfg.methods, &cfg.path, &cfg.conditions)?,
            success: Success::load(&cfg.statuses, "")?,
            path: cfg.path.clone(),
            mark: format!("{}:{}", rule.id, &hash_parts(&[&done_so_far])[..12]),
            within: Duration::from_secs(cfg.within_seconds),
        })
    }

    pub fn succeeded(&self, uri: &str, status: u16, location: Option<&str>) -> bool {
        self.success.met(&self.endpoint, uri, status, location)
    }
}

/// What a sequence starts with, which also decides whose steps they are: the
/// login session's, the token subject's, or the client address's.
enum Start {
    Login(Duration),
    Token(String, Duration),
    Anyone,
}

enum Owner {
    Claim(String),
    Login,
}

/// Where a request names objects.
struct Ids {
    refs: Vec<Param>,
    ignore_case: bool,
    /// Identifiers anyone may use.
    allowed_values: Vec<String>,
}

/// Object identifiers that have to be the caller's own.
struct Objects {
    ids: Ids,
    owner: Owner,
    missing_is_violation: bool,
}

/// How many different objects a user may ask for, or be refused.
struct Enumeration {
    ids: Ids,
    window: Duration,
    max_objects: Option<usize>,
    denied: Option<Arc<Denied>>,
    usual: Arc<Usual>,
}

/// Objects a user may ask for once a page has shown them.
struct OnlyShown {
    ids: Ids,
    window: Duration,
    /// Names the rule and all that decides what is read for it.
    watch: String,
}

struct Sequence {
    start: Start,
    steps: Vec<Arc<Step>>,
}

enum Check {
    Objects(Objects),
    Sequence(Sequence),
    Enumeration(Enumeration),
    OnlyShown(OnlyShown),
}

/// The caller as one rule sees them: their session on one of its logins.
struct Who<'a> {
    names: &'a Names,
    armor: Option<&'a ArmorData>,
    session: Option<&'a Session>,
    caller: &'a Caller,
}

pub struct LogicRule {
    pub id: i64,
    pub name: String,
    pub action: Action,
    pub status: u16,
    /// Keeps a user out after a blocked request.
    pub ban: Option<Duration>,
    scope: Scope,
    endpoint: Endpoint,
    check: Check,
    login_ids: Vec<i64>,
    deny_unavailable: bool,
    exempt: Option<PreparedAst>,
    names: Names,
}

impl LogicRule {
    fn load(cfg: &LogicRuleCfg, names: &Names) -> anyhow::Result<Self> {
        let endpoint = Endpoint::load(&cfg.methods, &cfg.path, &cfg.conditions)?;
        let check = match cfg.rule_type.as_str() {
            "sequence" => Check::Sequence(Self::load_sequence(cfg)?),
            "enumeration" => Check::Enumeration(Enumeration::load(cfg, &endpoint)?),
            "unseen" => Check::OnlyShown(OnlyShown::load(cfg, &endpoint, names)?),
            _ => Check::Objects(Self::load_objects(cfg, &endpoint)?),
        };
        let action = match cfg.action.as_str() {
            "log" => Action::Log,
            "challenge" => Action::Challenge,
            "block" => Action::Block,
            other => anyhow::bail!("unknown action '{other}'"),
        };
        // The control plane cannot check a pattern exactly as `regex` does.
        // Refusing it here would hold back the whole bundle, so the rule
        // runs without its exemption instead.
        let exempt = cfg.exempt_ast.as_ref().filter(|ast| !ast.is_null()).and_then(|ast| {
            PreparedAst::compile(ast)
                .map_err(|e| tracing::error!("business-logic rule '{}': exemption not applied: {e}", cfg.name))
                .ok()
        });
        let rule = Self {
            id: cfg.id,
            name: cfg.name.clone(),
            action,
            status: cfg.status_code,
            ban: (action == Action::Block && cfg.ban_seconds > 0).then(|| Duration::from_secs(cfg.ban_seconds)),
            scope: Scope {
                listener_ids: cfg.listener_ids.clone(),
                backend_ids: cfg.backend_ids.clone(),
            },
            endpoint,
            check,
            login_ids: cfg.login_ids.clone(),
            deny_unavailable: cfg.on_unavailable == "deny",
            exempt,
            names: names.clone(),
        };
        anyhow::ensure!(!rule.uses_login() || !rule.login_ids.is_empty(), "no login to check");
        Ok(rule)
    }

    fn load_objects(cfg: &LogicRuleCfg, endpoint: &Endpoint) -> anyhow::Result<Objects> {
        let owner = match cfg.rule_type.as_str() {
            "login_match" => Owner::Login,
            _ => {
                anyhow::ensure!(!cfg.claim.is_empty(), "no claim to compare with");
                Owner::Claim(cfg.claim.clone())
            }
        };
        Ok(Objects {
            ids: Ids::load(cfg, endpoint, cfg.ignore_case)?,
            owner,
            missing_is_violation: cfg.missing_claim != "ignore",
        })
    }

    fn load_sequence(cfg: &LogicRuleCfg) -> anyhow::Result<Sequence> {
        let mut start = Start::Anyone;
        let mut steps = Vec::new();
        for (i, step) in cfg.steps.iter().enumerate() {
            anyhow::ensure!(step.within_seconds > 0, "step {} has no time window", i + 1);
            let within = Duration::from_secs(step.within_seconds);
            match step.kind.as_str() {
                kind @ ("login" | "token") if i > 0 => anyhow::bail!("a {kind} step has to come first"),
                "login" => start = Start::Login(within),
                "token" => {
                    let claim = step.claim.clone();
                    anyhow::ensure!(matches!(claim.as_str(), "auth_time" | "iat"), "unknown token time '{claim}'");
                    start = Start::Token(claim, within);
                }
                "request" => steps.push(Arc::new(Step::load(cfg, i)?)),
                other => anyhow::bail!("unknown step '{other}'"),
            }
        }
        anyhow::ensure!(!cfg.steps.is_empty(), "no steps");
        Ok(Sequence { start, steps })
    }

    fn uses_login(&self) -> bool {
        match &self.check {
            Check::Objects(o) => matches!(o.owner, Owner::Login),
            Check::Sequence(s) => matches!(s.start, Start::Login(_)),
            // Without a login it counts the subjects of verified tokens.
            Check::Enumeration(_) => !self.login_ids.is_empty(),
            Check::OnlyShown(_) => true,
        }
    }

    fn who<'a>(&'a self, armor: Option<&'a ArmorData>, caller: &'a Caller) -> Who<'a> {
        let session = self.uses_login().then(|| caller.session(&self.login_ids)).flatten();
        Who { names: &self.names, armor, session, caller }
    }

    /// Hash of the user, the same for all their logins or tokens; None when
    /// nobody is known.
    fn user(&self, armor: Option<&ArmorData>, caller: &Caller) -> Option<String> {
        let who = if self.uses_login() {
            self.who(armor, caller).session?.user_key()
        } else {
            token_subject(&self.names, armor)?
        };
        Some(hash_parts(&[&who]))
    }

    /// Whose requests a ban would hold back. Bans are replicated through
    /// Valkey, so the name goes in as a hash.
    pub fn ban_key(&self, armor: Option<&ArmorData>, caller: &Caller) -> Option<String> {
        Some(format!("{BAN_PREFIX}{}:{}", self.id, self.user(armor, caller)?))
    }

    fn is_exempt(&self, view: &View<'_>, ctx: &RuleCtx<'_>) -> bool {
        self.exempt.as_ref().is_some_and(|e| e.eval(view.req, ctx, false))
    }

    /// What an enumeration rule counts in this request.
    fn ask(&self, view: &View<'_>, captures: &Pairs, ctx: &RuleCtx<'_>, caller: &Caller) -> Option<Ask> {
        let Check::Enumeration(e) = &self.check else {
            return None;
        };
        let user = self.user(ctx.armor, caller)?;
        let (found, partial) = e.ids.find(view, captures);
        if (found.is_empty() && !partial) || self.is_exempt(view, ctx) {
            return None;
        }
        // One more than the limit is enough, however many the request holds.
        let limit = e.max_objects.max(e.denied.as_ref().map(|d| d.max)).unwrap_or(0);
        Some(Ask {
            rule: self.id,
            key: format!("{}:{}:{}", self.id, e.window.as_secs(), &user[..32.min(user.len())]),
            window: e.window,
            max_objects: e.max_objects,
            denied: e.denied.clone(),
            usual: e.usual.clone(),
            ids: self.objects(found.iter().map(|(_, id)| id.as_str()), limit + 1),
        })
    }

    /// The first `max` different objects. Another spelling is not another one.
    fn objects<'a>(&self, ids: impl Iterator<Item = &'a str>, max: usize) -> Vec<u64> {
        let mut seen: HashSet<String> = HashSet::new();
        for id in ids {
            if seen.len() >= max {
                break;
            }
            seen.insert(id.to_lowercase());
        }
        seen.iter().map(|id| self.names.object(id)).collect()
    }

    /// Where this user's list of shown objects is.
    fn slot(&self, armor: Option<&ArmorData>, caller: &Caller) -> Option<(&OnlyShown, Slot)> {
        let Check::OnlyShown(s) = &self.check else {
            return None;
        };
        let mut user = self.user(armor, caller)?;
        user.truncate(32);
        Some((s, Slot { rule: s.watch.clone(), user, window: s.window }))
    }

    /// What an `unseen` rule has to look up for this request.
    fn look(&self, view: &View<'_>, captures: &Pairs, ctx: &RuleCtx<'_>, caller: &Caller) -> Option<Look> {
        let (s, slot) = self.slot(ctx.armor, caller)?;
        let login_ms = self.who(ctx.armor, caller).session?.at_ms;
        let (found, _) = s.ids.find(view, captures);
        if found.is_empty() || self.is_exempt(view, ctx) {
            return None;
        }
        let mut ids = self.objects(found.iter().map(|(_, id)| id.as_str()), OBJECTS_MAX + 1);
        let over = (ids.len() > OBJECTS_MAX).then(|| ids.pop()).flatten();
        Some(Look { id: self.id, slot, login_ms, ids, over })
    }

    /// How events name the caller.
    pub fn identity(&self, armor: Option<&ArmorData>, caller: &Caller) -> String {
        let token = armor.map(|a| a.identity.as_str()).filter(|i| !i.is_empty());
        match (self.who(armor, caller).session, token) {
            (Some(s), _) => s.label(),
            (None, Some(t)) => t.to_string(),
            (None, None) => caller.sessions.first().map(Session::label).unwrap_or_default(),
        }
    }

    pub fn claim(&self) -> &str {
        match &self.check {
            Check::Objects(Objects { owner: Owner::Claim(c), .. }) => c,
            _ => "",
        }
    }

    fn check(&self, view: &View<'_>, captures: &Pairs, ctx: &RuleCtx<'_>, caller: &Caller) -> Option<Finding> {
        if self.is_exempt(view, ctx) {
            return None;
        }
        let who = self.who(ctx.armor, caller);
        let found = match &self.check {
            Check::Objects(o) => o.check(view, captures, &who),
            Check::Sequence(s) => s.check(&who),
            Check::Enumeration(e) => {
                let unknown = self.uses_login() && who.session.is_none() && caller.unknown;
                e.check(view, captures, caller.counts.get(&self.id), unknown)
            }
            Check::OnlyShown(s) => s.check(view, captures, &who, caller.unseen.get(&self.id)),
        }?;
        if found.reason == Reason::Unavailable && !self.deny_unavailable {
            return None;
        }
        Some(found)
    }
}

impl Ids {
    fn load(cfg: &LogicRuleCfg, endpoint: &Endpoint, ignore_case: bool) -> anyhow::Result<Self> {
        let refs = cfg.object_refs.iter().map(Param::load).collect::<Result<Vec<_>, _>>()?;
        anyhow::ensure!(!refs.is_empty(), "no object identifier");
        for p in &refs {
            anyhow::ensure!(
                p.source != Source::Path || endpoint.has_param(&p.label),
                "the path has no parameter ':{}'",
                p.label
            );
        }
        Ok(Self { refs, ignore_case, allowed_values: cfg.allowed_values.clone() })
    }

    fn same(&self, a: &str, b: &str) -> bool {
        a == b || (self.ignore_case && a.to_lowercase() == b.to_lowercase())
    }

    /// Every identifier in the request with where it was, and whether there
    /// may be more in a part that could not be read.
    fn find(&self, view: &View<'_>, captures: &Pairs) -> (Vec<(&Param, String)>, bool) {
        let (mut ids, mut partial) = (Vec::new(), false);
        for p in &self.refs {
            let found = view.values(p, captures);
            partial |= found.partial;
            let checked = |v: &String| !v.is_empty() && !self.allowed_values.iter().any(|a| self.same(a, v));
            ids.extend(found.values.into_iter().filter(checked).map(|v| (p, v)));
        }
        (ids, partial)
    }
}

impl Enumeration {
    fn load(cfg: &LogicRuleCfg, endpoint: &Endpoint) -> anyhow::Result<Self> {
        anyhow::ensure!(cfg.window_seconds > 0, "no time window");
        anyhow::ensure!(cfg.max_objects > 0 || cfg.max_denied > 0, "no limit");
        let denied = (cfg.max_denied > 0)
            .then(|| {
                let refusal = Refusal::load(&cfg.denied_statuses, &cfg.denied_location, &cfg.denied_texts)?;
                anyhow::Ok(Arc::new(Denied { max: cfg.max_denied.min(MAX_LIMIT), refusal }))
            })
            .transpose()?;
        Ok(Self {
            ids: Ids::load(cfg, endpoint, true)?,
            window: Duration::from_secs(cfg.window_seconds.min(86_400)),
            max_objects: (cfg.max_objects > 0).then(|| cfg.max_objects.min(MAX_LIMIT)),
            denied,
            usual: Arc::new(Usual { objects: cfg.objects_usage.clone(), denied: cfg.denied_usage.clone() }),
        })
    }

    /// `count` is there for a known user. `unknown`: there may be one.
    fn check(&self, view: &View<'_>, captures: &Pairs, count: Option<&Count>, unknown: bool) -> Option<Finding> {
        let (ids, partial) = self.ids.find(view, captures);
        let first = ids.into_iter().next();
        let (reason, lasts) = match count {
            Some(c) if self.max_objects.is_some_and(|max| c.objects.n > max) => {
                (Reason::TooManyObjects, Some(c.objects.left))
            }
            Some(c) if self.denied.as_ref().is_some_and(|d| c.denied.n > d.max) => {
                (Reason::TooManyDenied, Some(c.denied.left))
            }
            Some(_) if partial => (Reason::Unreadable, None),
            None if unknown && (partial || first.is_some()) => (Reason::Unavailable, None),
            _ => return None,
        };
        let mut finding = first.map_or_else(|| Finding::bare(reason), |(p, id)| Finding::about(reason, p, id));
        finding.quiet = lasts.unwrap_or(finding.quiet);
        Some(finding)
    }
}

impl OnlyShown {
    fn load(cfg: &LogicRuleCfg, endpoint: &Endpoint, names: &Names) -> anyhow::Result<Self> {
        anyhow::ensure!(cfg.window_seconds > 0, "no time window");
        let ids = Ids::load(cfg, endpoint, true)?;
        anyhow::ensure!(ids.refs.iter().all(|p| p.source != Source::Cookie), "no page shows what a cookie holds");
        let reads = format!(
            "{:?}{:?}{:?}{:?}{:?}",
            cfg.path, cfg.conditions, cfg.object_refs, cfg.listener_ids, cfg.login_ids
        );
        Ok(Self {
            ids,
            window: Duration::from_secs(cfg.window_seconds.clamp(60, 86_400)),
            watch: format!("{}:{}", cfg.id, &names.hash(&[&reads])[..12]),
        })
    }

    /// `unseen` is there when something in this request was not shown.
    /// Visitors are not judged: there is nobody to remember it for.
    fn check(&self, view: &View<'_>, captures: &Pairs, who: &Who<'_>, unseen: Option<&Unseen>) -> Option<Finding> {
        if who.session.is_none() && !who.caller.unknown {
            return None;
        }
        let (ids, partial) = self.ids.find(view, captures);
        let (reason, about) = match unseen {
            _ if who.session.is_none() => (Reason::Unavailable, ids.into_iter().next()),
            Some(Unseen { ids: new, sure }) => {
                let is_new = |(_, id): &(&Param, String)| new.contains(&who.names.object(&id.to_lowercase()));
                (if *sure { Reason::UnseenObject } else { Reason::Unavailable }, ids.into_iter().find(is_new))
            }
            None => (Reason::Unreadable, None),
        };
        match about {
            Some((p, id)) => Some(Finding::about(reason, p, id)),
            None => partial.then(|| Finding::bare(reason)),
        }
    }
}

impl Objects {
    fn check(&self, view: &View<'_>, captures: &Pairs, who: &Who<'_>) -> Option<Finding> {
        let (owned, missing) = match (&self.owner, who.session) {
            (Owner::Claim(name), _) => (
                who.armor.map(|a| claim_values(&a.claims, name)).unwrap_or_default(),
                Reason::MissingClaim,
            ),
            (Owner::Login, Some(s)) => (s.user.iter().cloned().collect(), Reason::MissingClaim),
            (Owner::Login, None) if who.caller.unknown => (Vec::new(), Reason::Unavailable),
            (Owner::Login, None) => (Vec::new(), Reason::LoginRequired),
        };
        // Skipping is for visitors. A session whose login left its name in
        // doubt is someone's, and the doubt may be of their own making.
        let visitor = who.session.is_none() && missing != Reason::Unavailable;
        if owned.is_empty() && visitor && !self.missing_is_violation {
            return None;
        }
        let (ids, partial) = self.ids.find(view, captures);
        let theirs = |id: &str| owned.iter().any(|o| self.ids.same(o, id));
        if let Some((p, id)) = ids.into_iter().find(|(_, id)| !theirs(id)) {
            let reason = if owned.is_empty() { missing } else { Reason::Mismatch };
            return Some(Finding::about(reason, p, id));
        }
        partial.then(|| Finding::bare(Reason::Unreadable))
    }
}

impl Sequence {
    /// When it was started: the login, or the token's own time.
    fn started(&self, who: &Who<'_>) -> Option<u64> {
        match &self.start {
            Start::Login(_) => who.session.map(|s| s.at_ms),
            Start::Token(claim, _) => {
                let at = who.armor?.claims.get(claim)?;
                // NumericDate may have a fraction; some issuers send a string.
                let secs = at.as_f64().or_else(|| at.as_str()?.parse().ok())?;
                (secs > 0.0).then_some((secs * 1000.0) as u64)
            }
            Start::Anyone => None,
        }
    }

    fn done(&self, step: usize, who: &Who<'_>) -> Option<u64> {
        let marks = match self.start {
            Start::Login(_) => &who.session?.marks,
            Start::Token(..) => &who.caller.token,
            Start::Anyone => &who.caller.ip,
        };
        marks.get(&self.steps[step].mark).copied()
    }

    /// The first step that is missing or too old, if any. A step is only
    /// recorded while the one before it was in time, so the last one done
    /// vouches for those before it.
    fn check(&self, who: &Who<'_>) -> Option<Finding> {
        let caller = who.caller;
        let offset = usize::from(!matches!(self.start, Start::Anyone));
        let missing = |i: usize| Finding {
            source: format!("step:{}", i + 1 + offset),
            object: self.steps[i].path.clone(),
            ..Finding::bare(if caller.unknown { Reason::Unavailable } else { Reason::StepMissing })
        };
        let last = (0..self.steps.len()).rev().find_map(|i| Some((i, self.done(i, who)?)));
        if let Some((i, at)) = last {
            if !caller.in_time(at, self.steps[i].within) {
                return Some(missing(i));
            }
            return (i + 1 < self.steps.len()).then(|| missing(i + 1));
        }
        let within = match self.start {
            Start::Anyone => return Some(missing(0)),
            Start::Login(w) | Start::Token(_, w) => w,
        };
        let reason = match self.started(who) {
            // A token carries its own time: Valkey has no part in it.
            None if caller.unknown && matches!(self.start, Start::Login(_)) => Reason::Unavailable,
            None => Reason::LoginRequired,
            Some(at) if !caller.in_time(at, within) => Reason::LoginExpired,
            Some(_) => return (!self.steps.is_empty()).then(|| missing(0)),
        };
        Some(Finding { source: "step:1".into(), ..Finding::bare(reason) })
    }

    /// Whether step `i` may be recorded now: the one before it is in time.
    fn may_take(&self, i: usize, who: &Who<'_>) -> bool {
        let (at, within) = match (i.checked_sub(1), &self.start) {
            (Some(p), _) => (self.done(p, who), self.steps[p].within),
            (None, Start::Login(w) | Start::Token(_, w)) => (self.started(who), *w),
            (None, Start::Anyone) => return true,
        };
        at.is_some_and(|at| who.caller.in_time(at, within))
    }

    fn subject(&self, who: &Who<'_>) -> Option<Subject> {
        match self.start {
            Start::Login(_) => who.session.map(|s| Subject::Session(s.rid.clone())),
            Start::Token(..) => token_subject(who.names, who.armor).map(Subject::Other),
            Start::Anyone => who.caller.ip_subject.clone().map(Subject::Other),
        }
    }
}

/// A verified token's subject. The same `sub` from two issuers is two users.
pub fn token_subject(names: &Names, armor: Option<&ArmorData>) -> Option<String> {
    let a = armor.filter(|a| a.auth_valid && !a.identity.is_empty())?;
    let issuer = a.claims.get("iss").and_then(Json::as_str).unwrap_or("");
    Some(names.hash(&["token", issuer, &a.identity]))
}

struct Finding {
    reason: Reason,
    source: String,
    object: String,
    quiet: Duration,
}

impl Finding {
    fn bare(reason: Reason) -> Self {
        Self { reason, source: String::new(), object: String::new(), quiet: REPEAT_WINDOW }
    }

    fn about(reason: Reason, p: &Param, object: String) -> Self {
        Self { source: format!("{}:{}", p.source.as_str(), p.label), object, ..Self::bare(reason) }
    }
}

/// One broken rule.
pub struct Hit<'a> {
    pub rule: &'a LogicRule,
    pub reason: Reason,
    /// `query:id`, `step:2`; empty when no value could be read.
    pub source: String,
    pub object: String,
    /// How long the same again is not news.
    quiet: Duration,
}

impl<'a> Hit<'a> {
    fn new(rule: &'a LogicRule, Finding { reason, source, object, quiet }: Finding) -> Self {
        Self { rule, reason, source, object, quiet }
    }
}

/// What this stage tells risk scoring and security rules. A rule that only
/// logs, or a solved challenge, lets a request get that far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LogicFields {
    /// `bola.flagged`: broke a rule about object identifiers.
    pub flagged: bool,
    /// `bola.distinct_objects`: the highest count of an enumeration rule.
    pub distinct_objects: usize,
    /// `sequence.violated`: broke a rule about what comes first.
    pub out_of_order: bool,
}

/// What to know when the response comes: which identifiers on the page say
/// nothing, because the request brought them along.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Learn {
    /// Links in the request. A page that repeats one shows nothing new, or
    /// `?back=/invoice.php?id=7` would be all it takes.
    links: Vec<String>,
    /// What the request asked for, per rule, whether or not it was judged: a
    /// page does not vouch for itself. Asking for something known has already
    /// renewed it.
    asked: HashMap<i64, HashSet<u64>>,
}

/// A response to read.
pub struct Page<'a> {
    pub uri: &'a str,
    /// `Location` and the URL in `Refresh`.
    pub redirects: [Option<&'a str>; 2],
    /// Empty when it is not HTML.
    pub html: &'a [u8],
}

/// Bans of this stage are string keys, `logic:<rule>:<hash of the user>`.
pub const BAN_PREFIX: &str = "logic:";

#[derive(Default)]
pub struct Logic {
    rules: Vec<LogicRule>,
    logins: Vec<Arc<Login>>,
    /// Session cookies of the logins, each name once.
    cookies: Vec<String>,
    pub names: Names,
}

/// What one request has to do with the rules, found before anything is
/// looked up.
pub struct Plan<'a> {
    view: View<'a>,
    covered: Vec<(&'a LogicRule, Pairs)>,
    /// Steps this request takes, if the application answers with success.
    steps: Vec<(&'a LogicRule, usize)>,
    bans: Vec<&'a LogicRule>,
    /// Rules that learn from what the application answers.
    learn: Vec<&'a LogicRule>,
    /// Logins this request attempts, with the name typed in.
    pub attempts: Vec<(Arc<Login>, Option<String>)>,
    pub needs_session: bool,
    pub needs_token: bool,
    pub needs_ip: bool,
}

impl Logic {
    pub fn load(cfg: &BusinessLogicCfg) -> anyhow::Result<Self> {
        let names = Names::new(&cfg.hash_key);
        let mut rules = Vec::new();
        for r in cfg.rules.iter().filter(|r| r.enabled) {
            if !matches!(r.rule_type.as_str(), "claim_match" | "login_match" | "sequence" | "enumeration" | "unseen") {
                tracing::warn!("business-logic rule '{}': unknown type '{}', skipped", r.name, r.rule_type);
                continue;
            }
            rules.push(
                LogicRule::load(r, &names)
                    .map_err(|e| anyhow::anyhow!("business-logic rule '{}' (id {}): {e}", r.name, r.id))?,
            );
        }
        let logins = cfg
            .logins
            .iter()
            .filter(|l| l.enabled)
            .map(|l| {
                Login::load(l, &names)
                    .map(Arc::new)
                    .map_err(|e| anyhow::anyhow!("login '{}' (id {}): {e}", l.name, l.id))
            })
            .collect::<anyhow::Result<Vec<_>>>()?;
        let mut cookies: Vec<String> = Vec::new();
        for l in &logins {
            if !cookies.contains(&l.cookie) {
                cookies.push(l.cookie.clone());
            }
        }
        Ok(Self { rules, logins, cookies, names })
    }

    pub fn len(&self) -> usize {
        self.rules.len()
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// Session cookies to follow, empty without a login definition.
    pub fn cookies(&self) -> &[String] {
        &self.cookies
    }

    /// `bans`: whether anyone is kept out right now, which takes knowing
    /// who the caller is on every request in a banning rule's scope.
    pub fn plan<'a>(&'a self, req: &'a Request, listener: Option<i64>, bans: bool) -> Option<Plan<'a>> {
        if self.rules.is_empty() && self.logins.is_empty() {
            return None;
        }
        let backend = request_backend_id(req);
        let mut plan = Plan {
            view: View::new(req),
            covered: Vec::new(),
            steps: Vec::new(),
            bans: Vec::new(),
            learn: Vec::new(),
            attempts: Vec::new(),
            needs_session: false,
            needs_token: false,
            needs_ip: false,
        };
        for rule in &self.rules {
            let in_scope = rule.scope.contains(listener, backend);
            let mut uses = false;
            if in_scope {
                if let Some(captures) = rule.endpoint.covers(&plan.view) {
                    plan.covered.push((rule, captures));
                    uses = true;
                }
                if bans && rule.ban.is_some() {
                    plan.bans.push(rule);
                    uses = true;
                }
            }
            // The link to a page may be on another backend as well.
            if matches!(rule.check, Check::OnlyShown(_)) && allows(&rule.scope.listener_ids, listener) {
                plan.learn.push(rule);
            }
            if let Check::Sequence(seq) = &rule.check {
                // Steps may live on another backend of the same listener.
                if allows(&rule.scope.listener_ids, listener) {
                    for (i, step) in seq.steps.iter().enumerate() {
                        if step.endpoint.proves(&plan.view) {
                            plan.steps.push((rule, i));
                            uses = true;
                        }
                    }
                }
            }
            if uses {
                match &rule.check {
                    Check::Sequence(Sequence { start: Start::Token(..), steps }) => {
                        plan.needs_token |= !steps.is_empty();
                    }
                    Check::Sequence(Sequence { start: Start::Anyone, .. }) => plan.needs_ip = true,
                    _ => plan.needs_session |= rule.uses_login(),
                }
            }
        }
        for login in &self.logins {
            if login.scope.contains(listener, backend) && login.endpoint.proves(&plan.view) {
                let user = login.username.as_ref().and_then(|name| plan.view.username(name));
                plan.attempts.push((login.clone(), user));
            }
        }
        Some(plan)
    }

    /// The first rule whose ban holds this caller back.
    pub fn banned<'a>(
        &self,
        plan: &Plan<'a>,
        ctx: &RuleCtx<'_>,
        caller: &Caller,
        is_banned: impl Fn(&str) -> bool,
    ) -> Option<Hit<'a>> {
        let rule = plan
            .bans
            .iter()
            .find(|r| r.ban_key(ctx.armor, caller).is_some_and(|k| is_banned(&k)))?;
        Some(Hit::new(rule, Finding::bare(Reason::Banned)))
    }

    /// What there is to count in this request, for `caller.counts`.
    pub fn asks(&self, plan: &Plan<'_>, ctx: &RuleCtx<'_>, caller: &Caller) -> Vec<Ask> {
        let ask = |(rule, captures): &(&LogicRule, Pairs)| rule.ask(&plan.view, captures, ctx, caller);
        plan.covered.iter().filter_map(ask).collect()
    }

    /// What has to be looked up for `caller.unseen`.
    pub fn looks(&self, plan: &Plan<'_>, ctx: &RuleCtx<'_>, caller: &Caller) -> Vec<Look> {
        let look = |(rule, captures): &(&LogicRule, Pairs)| rule.look(&plan.view, captures, ctx, caller);
        plan.covered.iter().filter_map(look).collect()
    }

    /// Names of the lists that pages are read for.
    pub fn watched(&self) -> Vec<&str> {
        self.rules
            .iter()
            .filter_map(|r| match &r.check {
                Check::OnlyShown(s) => Some(s.watch.as_str()),
                _ => None,
            })
            .collect()
    }

    /// What to keep for the response, if a page can show this caller
    /// something.
    pub fn learn(&self, plan: &Plan<'_>) -> Option<Learn> {
        if plan.learn.is_empty() {
            return None;
        }
        let marks: Vec<&str> = plan.learn.iter().map(|r| r.endpoint.landmark()).collect();
        let links = plan.view.links(&marks)?;
        let mut asked = HashMap::new();
        for (rule, captures) in &plan.covered {
            let Check::OnlyShown(s) = &rule.check else { continue };
            let (found, _) = s.ids.find(&plan.view, captures);
            let ids = rule.objects(found.iter().map(|(_, id)| id.as_str()), OBJECTS_MAX + 1);
            if ids.len() > OBJECTS_MAX {
                return None;
            }
            asked.insert(rule.id, ids.into_iter().collect());
        }
        Some(Learn { links, asked })
    }

    /// The objects that a page shows, for each rule that wants to know.
    pub fn shown<'a>(&'a self, page: &Page<'_>, learn: &Learn, listener: Option<i64>) -> Vec<(&'a LogicRule, Vec<u64>)> {
        let mut found: Vec<(&LogicRule, &Ids, HashSet<String>)> = self
            .rules
            .iter()
            .filter(|r| allows(&r.scope.listener_ids, listener))
            .filter_map(|r| match &r.check {
                Check::OnlyShown(s) => Some((r, &s.ids, HashSet::new())),
                _ => None,
            })
            .collect();
        if found.is_empty() {
            return Vec::new();
        }
        let mut read = |to: Target| {
            for (rule, ids, seen) in &mut found {
                let Some(captures) = rule.endpoint.leads(&to) else { continue };
                for id in ids.refs.iter().flat_map(|p| p.sent(&to, &captures)) {
                    if !id.is_empty() && id.len() <= OBJECT_LEN && seen.len() < OBJECTS_MAX {
                        seen.insert(id.to_lowercase());
                    }
                }
            }
        };
        page.redirects.iter().flatten().filter_map(|url| Target::of(page.uri, url)).for_each(&mut read);
        page::targets(page.uri, page.html, &mut read);
        let news = found.into_iter().map(|(rule, _, seen)| {
            let mark = rule.endpoint.landmark();
            let links: Vec<&String> = learn.links.iter().filter(|l| l.contains(mark)).collect();
            let new = seen.iter().filter(|id| !links.iter().any(|l| holds(l, id))).map(|id| rule.names.object(id));
            let asked = learn.asked.get(&rule.id);
            (rule, new.filter(|id| asked.is_none_or(|a| !a.contains(id))).collect::<Vec<_>>())
        });
        news.filter(|(_, ids)| !ids.is_empty()).collect()
    }

    /// Whose lists the objects go to.
    pub fn pages(&self, shown: Vec<(&LogicRule, Vec<u64>)>, caller: &Caller) -> Vec<(Slot, Vec<u64>)> {
        shown.into_iter().filter_map(|(rule, ids)| Some((rule.slot(None, caller)?.1, ids))).collect()
    }

    /// Every rule this request breaks, in rule order.
    pub fn evaluate<'a>(&self, plan: &Plan<'a>, ctx: &RuleCtx<'_>, caller: &Caller) -> Vec<Hit<'a>> {
        plan.covered
            .iter()
            .filter_map(|(rule, captures)| {
                Some(Hit::new(rule, rule.check(&plan.view, captures, ctx, caller)?))
            })
            .collect()
    }

    pub fn fields(hits: &[Hit<'_>], caller: &Caller) -> LogicFields {
        let of_sequence = |h: &Hit<'_>| matches!(h.rule.check, Check::Sequence(_));
        LogicFields {
            flagged: hits.iter().any(|h| !of_sequence(h)),
            distinct_objects: caller.counts.values().map(|c| c.objects.n).max().unwrap_or(0),
            out_of_order: hits.iter().any(of_sequence),
        }
    }

    /// Steps to record once the application answers with success: those
    /// whose predecessor was done in time.
    pub fn proofs(&self, plan: &Plan<'_>, armor: Option<&ArmorData>, caller: &Caller) -> Vec<Proof> {
        plan.steps
            .iter()
            .filter_map(|(rule, i)| {
                let Check::Sequence(seq) = &rule.check else {
                    return None;
                };
                let who = rule.who(armor, caller);
                let subject = seq.subject(&who)?;
                seq.may_take(*i, &who).then(|| Proof { step: seq.steps[*i].clone(), subject })
            })
            .collect()
    }
}

/// Whether `id` is in `text` as a word of its own.
fn holds(text: &str, id: &str) -> bool {
    let word = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    text.match_indices(id).any(|(i, _)| {
        !word(text[..i].chars().next_back()) && !word(text[i + id.len()..].chars().next())
    })
}

/// Values of a claim: the exact name first (namespaced claims are URLs
/// with dots), then a dotted path into objects. A list grants each entry.
fn claim_values(claims: &Map<String, Json>, name: &str) -> Vec<String> {
    let found = claims.get(name).or_else(|| {
        let mut parts = name.split('.');
        let first = claims.get(parts.next()?)?;
        parts.try_fold(first, |v, key| v.get(key))
    });
    let scalar = |v: &Json| match v {
        Json::String(s) if !s.is_empty() => Some(s.clone()),
        Json::Number(n) => Some(n.to_string()),
        _ => None,
    };
    match found {
        Some(Json::Array(items)) => items.iter().filter_map(scalar).collect(),
        Some(v) => scalar(v).into_iter().collect(),
        None => Vec::new(),
    }
}

/// Different objects of one request, or of one page, for an `unseen` rule.
const OBJECTS_MAX: usize = 5_000;
const OBJECT_LEN: usize = 256;

/// No rule counts further than this.
const MAX_LIMIT: usize = 10_000;

/// Repeats of one log-only finding within this window are counted, not
/// written: a rule in log mode sees every request of a busy endpoint.
const REPEAT_WINDOW: Duration = Duration::from_secs(60);
const REPEAT_MAX: usize = 20_000;

/// Agent-owned, so a bundle reload does not restart the windows.
#[derive(Default)]
pub struct Repeats {
    hasher: RandomState,
    /// When a finding is news again, and how often it was not until then.
    seen: Mutex<HashMap<u64, (Instant, u64)>>,
}

impl Repeats {
    /// `Some(n)` when the finding should be written, with the number of
    /// repeats left out since it last was.
    pub fn admit(&self, who: &str, hit: &Hit<'_>) -> Option<u64> {
        let about = if hit.reason.lasts() { ("", "") } else { (hit.source.as_str(), hit.object.as_str()) };
        let key = self.hasher.hash_one((hit.rule.id, hit.reason.as_str(), who, about));
        self.admit_at(key, Instant::now(), hit.quiet)
    }

    fn admit_at(&self, key: u64, now: Instant, quiet: Duration) -> Option<u64> {
        let mut seen = self.seen.lock().unwrap_or_else(|p| p.into_inner());
        if let Some((until, skipped)) = seen.get_mut(&key) {
            if now < *until {
                *skipped += 1;
                return None;
            }
            let n = *skipped;
            (*until, *skipped) = (now + quiet, 0);
            return Some(n);
        }
        if seen.len() >= REPEAT_MAX {
            seen.retain(|_, (until, _)| now < *until);
            if seen.len() >= REPEAT_MAX {
                // Too many distinct findings to track: write them all.
                return Some(0);
            }
        }
        seen.insert(key, (now + quiet, 0));
        Some(0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::modules::armor::{fingerprint, ArmorData};
    use crate::modules::geoip::GeoIp;
    use crate::modules::lists::Lists;
    use serde_json::json;
    use xngin_rs::Value;

    fn rule(over: Json) -> LogicRuleCfg {
        let mut base = json!({
            "id": 7, "name": "own", "enabled": true, "path": "/users/:id", "action": "block",
            "object_refs": [{"source": "path", "name": "id"}], "claim": "sub",
        });
        base.as_object_mut().unwrap().extend(over.as_object().unwrap().clone());
        serde_json::from_value(base).unwrap()
    }

    fn load(rules: Vec<LogicRuleCfg>) -> anyhow::Result<Logic> {
        Logic::load(&BusinessLogicCfg { rules, ..Default::default() })
    }

    fn get(uri: &str) -> Request {
        let mut r = Request::default();
        r.fields.insert("method".into(), Value::Str("GET".into()));
        r.fields.insert("uri".into(), Value::Str(uri.to_string().into()));
        r
    }

    fn post(uri: &str, ct: &str, body: &str) -> Request {
        let mut r = get(uri);
        r.fields.insert("method".into(), Value::Str("POST".into()));
        r.fields.insert("body-len".into(), Value::Uint(body.len() as u64));
        r.headers.insert("content-type".into(), vec![ct.to_string().into()]);
        r.body = body.as_bytes().to_vec();
        r
    }

    const FORM: &str = "application/x-www-form-urlencoded";

    /// Reason and object of the first broken rule for a caller with `claims`.
    fn run_on(logic: &Logic, req: &Request, claims: Json) -> Option<(Reason, String, Action)> {
        run_as(logic, req, claims, &Caller::default()).0.map(|(r, _, o, a)| (r, o, a))
    }

    type Broken = Option<(Reason, String, String, Action)>;

    /// The first broken rule, and the steps the request would complete.
    fn run_as(logic: &Logic, req: &Request, claims: Json, caller: &Caller) -> (Broken, Vec<Proof>) {
        let (lists, geoip) = (Lists::load(&Default::default()), GeoIp::load(&Default::default()));
        let mut armor = ArmorData::fp_only(fingerprint::compute(req, fingerprint::Body::Skip));
        armor.claims = claims.as_object().unwrap().clone();
        let ctx = RuleCtx {
            lists: &lists,
            geoip: &geoip,
            armor: Some(&armor),
            risk: None,
            beacon_trusted: false,
            crowdsec: None,
            bot: None,
            gov: None,
            logic: Default::default(),
        };
        let plan = logic.plan(req, Some(1), false).unwrap();
        let hits = logic.evaluate(&plan, &ctx, caller);
        let proofs = logic.proofs(&plan, Some(&armor), caller);
        (hits.into_iter().next().map(|h| (h.reason, h.source, h.object, h.rule.action)), proofs)
    }

    fn run(over: Json, req: &Request, claims: Json) -> Option<(Reason, String)> {
        run_on(&load(vec![rule(over)]).unwrap(), req, claims).map(|(r, o, _)| (r, o))
    }

    fn mismatch(object: &str) -> Option<(Reason, String)> {
        Some((Reason::Mismatch, object.into()))
    }

    #[test]
    fn path_identifier_must_be_the_callers() {
        let me = || json!({"sub": "aB3"});
        assert_eq!(run(json!({}), &get("/users/aB3"), me()), None);
        assert_eq!(run(json!({}), &get("/Users/%61B3/?x=1"), me()), None);
        // Letter case is part of the identifier.
        assert_eq!(run(json!({}), &get("/users/ab3"), me()), mismatch("ab3"));
        assert_eq!(run(json!({"ignore_case": true}), &get("/users/ab3"), me()), None);
        // Other endpoints are not this rule's business.
        for other in ["/users", "/users/1/orders", "/accounts/1"] {
            assert_eq!(run(json!({}), &get(other), me()), None, "{other}");
        }
        let rest = json!({"path": "/tenants/:id/*"});
        assert_eq!(run(rest.clone(), &get("/tenants/aB3/files/a%2Fb"), me()), None);
        assert_eq!(run(rest.clone(), &get("/tenants/other/files/x"), me()), mismatch("other"));
        assert_eq!(run(rest, &get("/tenants/other"), me()), mismatch("other"));
    }

    #[test]
    fn escaped_separators_do_not_hide_an_identifier() {
        let me = || json!({"sub": "1001"});
        for uri in [
            "/users/1001/../1002",
            "/users/1001%2F..%2F1002",
            "/users/1001%5c..%5c1002",
            "/x%5cy%2F..%2Fusers%2F1002",
            "/x%2Fy%5c..%5cusers%5c1002",
            "/users//./1002;v=1",
            "/users/1002%00.jpg",
            "/users/%2e%2e/users/1002",
        ] {
            assert!(run(json!({}), &get(uri), me()).is_some(), "{uri}");
        }
    }

    #[test]
    fn php_script_paths_cover_path_info_and_the_index() {
        let q = |path: &str| json!({"path": path, "object_refs": [{"source": "query", "name": "id"}]});
        let me = || json!({"sub": "1"});
        for uri in ["/invoice.php?id=2", "/Invoice.PHP?id=2", "/invoice.php/x/y?id=2"] {
            assert_eq!(run(q("/invoice.php"), &get(uri), me()), mismatch("2"), "{uri}");
        }
        for uri in ["/?id=2", "/index.php?id=2", "/index.php/a?id=2"] {
            assert_eq!(run(q("/index.php"), &get(uri), me()), mismatch("2"), "{uri}");
        }
        assert_eq!(run(json!({}), &get("/index.php/users/2"), me()), mismatch("2"));
        // PATH_INFO belongs to scripts, not to every path.
        assert_eq!(run(q("/invoice"), &get("/invoice/x?id=2"), me()), None);
        assert_eq!(run(q("/invoice.php"), &get("/other.php/invoice.php?id=2"), me()), None);
    }

    #[test]
    fn every_value_of_a_parameter_is_checked() {
        let me = || json!({"sub": "1"});
        let over = json!({"path": "/invoice.php", "object_refs": [{"source": "param", "name": "user_id"}]});
        for uri in [
            "/invoice.php?user_id=1&user_id=2",
            "/invoice.php?user_id=2&user_id=1",
            "/invoice.php?user_id=1&user.id=2",
            "/invoice.php?user_id=1&USER_ID=2",
            "/invoice.php?user_id=1&user_id[]=2",
            "/invoice.php?user_id=1&x=;user_id=2",
        ] {
            assert_eq!(run(over.clone(), &get(uri), me()), mismatch("2"), "{uri}");
        }
        // $_REQUEST: the body wins over the query string.
        let uri = "/invoice.php?user_id=1";
        assert_eq!(run(over.clone(), &post(uri, FORM, "user_id=2"), me()), mismatch("2"));
        assert_eq!(run(over.clone(), &post(uri, "application/json", r#"{"user_id":2}"#), me()), mismatch("2"));
        let multi = "--b\r\nContent-Disposition: form-data; name=\"user_id\"\r\n\r\n2\r\n--b--\r\n";
        assert_eq!(run(over.clone(), &post(uri, "multipart/form-data; boundary=b", multi), me()), mismatch("2"));
        // and the cookie over both, unless php.ini leaves cookies out.
        let mut both = get(uri);
        both.headers.insert("cookie".into(), vec!["user_id=2".into()]);
        assert_eq!(run(over.clone(), &both, me()), mismatch("2"));
        both.headers.insert("cookie".into(), vec!["user_id=1; id=2".into()]);
        assert_eq!(run(over.clone(), &both, me()), None);
        both.headers_truncated = true;
        assert_eq!(run(over.clone(), &both, me()), Some((Reason::Unreadable, String::new())));
        // Absent or empty: the caller asked for no particular object.
        assert_eq!(run(over.clone(), &get("/invoice.php"), me()), None);
        assert_eq!(run(over, &get("/invoice.php?user_id="), me()), None);
    }

    #[test]
    fn cookie_identifiers_and_cut_headers() {
        let over = json!({"path": "/account.php", "object_refs": [{"source": "cookie", "name": "uid"}]});
        let mut r = get("/account.php");
        r.headers.insert("cookie".into(), vec!["a=b; uid=1".into(), "uid=2".into()]);
        assert_eq!(run(over.clone(), &r, json!({"sub": "1"})), mismatch("2"));
        r.headers.insert("cookie".into(), vec!["uid=1".into()]);
        assert_eq!(run(over.clone(), &r, json!({"sub": "1"})), None);
        r.headers_truncated = true;
        assert_eq!(run(over, &r, json!({"sub": "1"})), Some((Reason::Unreadable, String::new())));
    }

    #[test]
    fn conditions_select_a_front_controller_page() {
        let logic = load(vec![rule(json!({
            "path": "/index.php",
            "conditions": [{"source": "param", "name": "page", "value": "invoice"}],
            "object_refs": [{"source": "param", "name": "id"}],
        }))])
        .unwrap();
        let me = || json!({"sub": "1"});
        let hit = |r: &Request| run_on(&logic, r, me()).map(|(r, _, a)| (r, a));
        assert_eq!(hit(&get("/index.php?page=home&id=2")), None);
        assert_eq!(hit(&get("/index.php?page=Invoice&id=2")), Some((Reason::Mismatch, Action::Block)));
        assert_eq!(hit(&get("/index.php?page=home&page=invoice&id=2")), Some((Reason::Mismatch, Action::Block)));
        // The page is known, the identifiers are not all: enforced.
        let mut cut = post("/index.php?page=invoice", FORM, "id=1");
        cut.body_truncated = true;
        assert_eq!(hit(&cut), Some((Reason::Unreadable, Action::Block)));
        // PHP reads this `page` as a plain field. Not being able to tell
        // must not turn the rule off.
        let multi = "multipart/form-data; boundary=b";
        let page = "--b\r\nContent-Disposition: form-data; name=\"page\"; filename*=UTF-8''x\r\n\r\ninvoice\r\n--b--\r\n";
        assert_eq!(hit(&post("/index.php?id=2", multi, page)), Some((Reason::Mismatch, Action::Block)));
        assert_eq!(hit(&post("/index.php?page=home", multi, page)), Some((Reason::Unreadable, Action::Block)));
        // An ordinary upload elsewhere on the same script is left alone.
        let upload = "--b\r\nContent-Disposition: form-data; name=\"f\"; filename=\"a;b.txt\"\r\n\r\nx\r\n--b--\r\n";
        assert_eq!(hit(&post("/index.php?page=upload&id=2", multi, upload)), None);
    }

    #[test]
    fn missing_claims_follow_the_rule() {
        let missing = Some((Reason::MissingClaim, "5".to_string()));
        assert_eq!(run(json!({}), &get("/users/5"), json!({})), missing);
        assert_eq!(run(json!({}), &get("/users/5"), json!({"sub": ""})), missing);
        assert_eq!(run(json!({"missing_claim": "ignore"}), &get("/users/5"), json!({})), None);
        let allow = json!({"allowed_values": ["me"]});
        assert_eq!(run(allow.clone(), &get("/users/me"), json!({})), None);
        assert_eq!(run(allow, &get("/users/you"), json!({"sub": "x"})), mismatch("you"));
    }

    #[test]
    fn claims_may_be_numbers_lists_or_nested() {
        for (claim, claims) in [
            ("uid", json!({"uid": 5})),
            ("tenants", json!({"tenants": ["4", 5]})),
            ("app.user.id", json!({"app": {"user": {"id": "5"}}})),
            ("https://acme.example/uid", json!({"https://acme.example/uid": "5"})),
        ] {
            assert_eq!(run(json!({"claim": claim}), &get("/users/5"), claims.clone()), None, "{claim}");
            assert_eq!(run(json!({"claim": claim}), &get("/users/6"), claims), mismatch("6"), "{claim}");
        }
    }

    #[test]
    fn methods_and_scope() {
        let me = || json!({"sub": "1"});
        let with = |m: &str, extra: Option<(&str, &str)>| {
            let mut r = get("/users/2");
            r.fields.insert("method".into(), Value::Str(m.to_string().into()));
            if let Some((k, v)) = extra {
                r.headers.insert(k.to_string().into(), vec![v.to_string().into()]);
            }
            r
        };
        // A preflight carries no token; it must not count as a violation.
        assert_eq!(run(json!({}), &with("OPTIONS", None), json!({})), None);
        let only_get = json!({"methods": ["get"]});
        assert!(run(only_get.clone(), &with("GET", None), me()).is_some());
        assert!(run(only_get.clone(), &with("HEAD", None), me()).is_some());
        assert!(run(only_get, &with("POST", None), me()).is_none());
        let only_delete = json!({"methods": ["DELETE"]});
        assert!(run(only_delete, &with("POST", Some(("x-http-method-override", "delete"))), me()).is_some());
        assert!(run(json!({"listener_ids": [1]}), &get("/users/2"), me()).is_some());
        assert!(run(json!({"listener_ids": [2]}), &get("/users/2"), me()).is_none());
        // An unknown backend does not match a backend-scoped rule.
        assert!(run(json!({"backend_ids": [3]}), &get("/users/2"), me()).is_none());
        let mut routed = get("/users/2");
        routed.fields.insert("vars".into(), Value::Kvl(vec![("backend_id".into(), Value::Str("3".into()))]));
        assert!(run(json!({"backend_ids": [3]}), &routed, me()).is_some());
    }

    #[test]
    fn exemption_expression_skips_the_rule() {
        let ast = json!({"type": "compare", "field": "auth.claim.aud", "op": "=", "value": "staff"});
        let over = json!({"exempt_ast": ast});
        assert_eq!(run(over.clone(), &get("/users/2"), json!({"sub": "1", "aud": "staff"})), None);
        assert_eq!(run(over, &get("/users/2"), json!({"sub": "1", "aud": "web"})), mismatch("2"));
        // One the engine cannot compile costs the exemption, not the bundle.
        for bad in [
            json!({"type": "nope"}),
            json!({"type": "compare", "field": "http.request.uri.path", "op": "~", "value": "(?=/users)"}),
        ] {
            assert_eq!(run(json!({"exempt_ast": bad}), &get("/users/2"), json!({"sub": "1"})), mismatch("2"));
        }
    }

    #[test]
    fn bad_rules_are_refused_and_unknown_types_skipped() {
        for bad in [
            json!({"path": "users/:id"}),
            json!({"path": "/users/*/x"}),
            json!({"claim": ""}),
            json!({"object_refs": []}),
            json!({"object_refs": [{"source": "path", "name": "other"}]}),
            json!({"object_refs": [{"source": "body", "name": "id"}]}),
            json!({"action": "drop"}),
            json!({"rule_type": "login_match"}),
            json!({"rule_type": "sequence"}),
            sequence(json!([{"kind": "login"}])),
            sequence(json!([{"kind": "token", "claim": "exp", "within_seconds": 60}])),
            sequence(json!([{"kind": "request", "path": "/a", "within_seconds": 60}])),
            sequence(json!([step("/a", 60), {"kind": "login", "within_seconds": 60}])),
            json!({"rule_type": "enumeration"}),
            json!({"rule_type": "enumeration", "max_objects": 5, "window_seconds": 0}),
            json!({"rule_type": "enumeration", "max_objects": 5, "object_refs": []}),
            json!({"rule_type": "enumeration", "max_denied": 5, "denied_statuses": []}),
            json!({"rule_type": "enumeration", "max_denied": 5, "denied_location": "error.php"}),
        ] {
            assert!(load(vec![rule(bad.clone())]).is_err(), "{bad}");
        }
        assert!(load(vec![rule(json!({"rule_type": "velocity"}))]).unwrap().is_empty());
        assert!(load(vec![rule(json!({"enabled": false, "claim": ""}))]).unwrap().is_empty());
        assert_eq!(load(vec![rule(json!({}))]).unwrap().len(), 1);
    }

    fn step(path: &str, within: u64) -> Json {
        json!({"kind": "request", "methods": ["POST"], "path": path, "statuses": [200, 302], "within_seconds": within})
    }

    fn sequence(steps: Json) -> Json {
        json!({"rule_type": "sequence", "path": "/customers.php", "login_ids": [3], "steps": steps})
    }

    const NOW: u64 = 1_800_000_000_000;

    fn caller(sessions: Vec<Session>) -> Caller {
        Caller { sessions, now_ms: NOW, ip_subject: Some("addr".into()), ..Default::default() }
    }

    #[test]
    fn identifiers_can_belong_to_the_logged_in_user() {
        let over = json!({"path": "/invoice.php", "rule_type": "login_match", "claim": "", "login_ids": [3],
            "object_refs": [{"source": "param", "name": "user"}]});
        let logic = load(vec![rule(over.clone())]).unwrap();
        let ask = |logic: &Logic, user: &str, caller: &Caller| {
            // A token's claims play no part in a rule about the login.
            let req = get(&format!("/invoice.php?user={user}"));
            run_as(logic, &req, json!({"sub": "bob"}), caller).0.map(|(r, ..)| r)
        };
        let alice = || Session::for_test(3, NOW, Some("alice"));
        assert_eq!(ask(&logic, "alice", &caller(vec![alice()])), None);
        assert_eq!(ask(&logic, "bob", &caller(vec![alice()])), Some(Reason::Mismatch));
        assert_eq!(ask(&logic, "Alice", &caller(vec![alice()])), Some(Reason::Mismatch));
        // A login elsewhere, one without a name, and none at all.
        let elsewhere = Session::for_test(4, NOW, Some("alice"));
        assert_eq!(ask(&logic, "alice", &caller(vec![elsewhere])), Some(Reason::LoginRequired));
        let nameless = Session::for_test(3, NOW, None);
        assert_eq!(ask(&logic, "alice", &caller(vec![nameless])), Some(Reason::MissingClaim));
        assert_eq!(ask(&logic, "alice", &caller(vec![])), Some(Reason::LoginRequired));
        assert_eq!(ask(&logic, "", &caller(vec![])), None);
        // Valkey does not answer: the rule decides.
        let down = Caller { unknown: true, ..caller(vec![]) };
        assert_eq!(ask(&logic, "alice", &down), None);
        let mut strict = over.clone();
        strict["on_unavailable"] = json!("deny");
        let strict = load(vec![rule(strict)]).unwrap();
        assert_eq!(ask(&strict, "alice", &down), Some(Reason::Unavailable));
        let known = Caller { unknown: true, ..caller(vec![alice()]) };
        assert_eq!(ask(&strict, "bob", &known), Some(Reason::Mismatch));
        let mut lenient = over;
        lenient["missing_claim"] = json!("ignore");
        // Skipping lets visitors through, not a login that hides its name.
        let lenient = load(vec![rule(lenient)]).unwrap();
        assert_eq!(ask(&lenient, "alice", &caller(vec![])), None);
        let nameless = Session::for_test(3, NOW, None);
        assert_eq!(ask(&lenient, "alice", &caller(vec![nameless])), Some(Reason::MissingClaim));
        assert_eq!(ask(&lenient, "bob", &caller(vec![alice()])), Some(Reason::Mismatch));
    }

    #[test]
    fn a_recent_login_can_be_required() {
        let logic = load(vec![rule(sequence(json!([{"kind": "login", "within_seconds": 900}])))]).unwrap();
        let ask = |c: &Caller| run_as(&logic, &get("/customers.php"), json!({}), c).0.map(|(r, s, ..)| (r, s));
        let login = |age: u64| caller(vec![Session::for_test(3, NOW - age * 1000, None)]);
        assert_eq!(ask(&login(0)), None);
        assert_eq!(ask(&login(900)), None);
        assert_eq!(ask(&login(901)), Some((Reason::LoginExpired, "step:1".into())));
        assert_eq!(ask(&caller(vec![])), Some((Reason::LoginRequired, "step:1".into())));
        // Another agent's clock may be ahead of ours.
        assert_eq!(ask(&caller(vec![Session::for_test(3, NOW + 2000, None)])), None);
        assert_eq!(run_as(&logic, &get("/index.php"), json!({}), &caller(vec![])).0, None);
    }

    #[test]
    fn steps_count_only_in_order_and_in_time() {
        let steps = json!([{"kind": "login", "within_seconds": 600}, step("/otp.php", 300), step("/terms", 60)]);
        let logic = load(vec![rule(sequence(steps))]).unwrap();
        let ask = |c: &Caller| run_as(&logic, &get("/customers.php"), json!({}), c).0.map(|(r, s, o, _)| (r, s, o));
        let take = |path: &str, c: &Caller| {
            let proofs = run_as(&logic, &post(path, FORM, "a=1"), json!({}), c).1;
            proofs.into_iter().map(|p| (p.step.mark.clone(), p.subject)).collect::<Vec<_>>()
        };
        let missing = |step: &str, path: &str| Some((Reason::StepMissing, step.to_string(), path.to_string()));

        let mut me = Session::for_test(3, NOW - 500_000, None);
        // The third step before the second proves nothing.
        assert_eq!(take("/terms", &caller(vec![me.clone()])), []);
        assert_eq!(ask(&caller(vec![me.clone()])), missing("step:2", "/otp.php"));
        let [(otp, subject)] = &take("/otp.php", &caller(vec![me.clone()]))[..] else { panic!() };
        assert_eq!(*subject, Subject::Session(me.rid.clone()));
        // Nor does one taken without a login, or long after it.
        assert_eq!(take("/otp.php", &caller(vec![])), []);
        assert_eq!(take("/otp.php", &caller(vec![Session::for_test(3, NOW - 601_000, None)])), []);

        // From here on the login may age: the second step vouches for it.
        (me.at_ms, _) = (NOW - 700_000, me.marks.insert(otp.clone(), NOW - 200_000));
        assert_eq!(ask(&caller(vec![me.clone()])), missing("step:3", "/terms"));
        let [(terms, _)] = &take("/terms", &caller(vec![me.clone()]))[..] else { panic!() };
        me.marks.insert(terms.clone(), NOW - 60_000);
        assert_eq!(ask(&caller(vec![me.clone()])), None);
        me.marks.insert(terms.clone(), NOW - 61_000);
        assert_eq!(ask(&caller(vec![me.clone()])), missing("step:3", "/terms"));

        // Edited steps do not inherit what was done before.
        let edited = json!([{"kind": "login", "within_seconds": 600}, step("/otp2.php", 300), step("/terms", 60)]);
        let edited = load(vec![rule(sequence(edited))]).unwrap();
        me.at_ms = NOW;
        let broken = run_as(&edited, &get("/customers.php"), json!({}), &caller(vec![me])).0.unwrap();
        assert_eq!((broken.0, broken.2.as_str()), (Reason::StepMissing, "/otp2.php"));
    }

    #[test]
    fn sequences_without_a_login_follow_the_token_or_the_address() {
        let token = |claim: &str| {
            let steps = json!([{"kind": "token", "claim": claim, "within_seconds": 60}]);
            load(vec![rule(sequence(steps))]).unwrap()
        };
        let page = get("/customers.php");
        let ask = |l: &Logic, claims: Json| run_as(l, &page, claims, &caller(vec![])).0.map(|(r, ..)| r);
        let secs = NOW / 1000;
        assert_eq!(ask(&token("auth_time"), json!({"auth_time": secs - 60})), None);
        assert_eq!(ask(&token("auth_time"), json!({"auth_time": (secs - 60).to_string()})), None);
        assert_eq!(ask(&token("auth_time"), json!({"auth_time": secs - 61, "iat": secs})), Some(Reason::LoginExpired));
        assert_eq!(ask(&token("auth_time"), json!({"iat": secs})), Some(Reason::LoginRequired));
        assert_eq!(ask(&token("iat"), json!({"iat": secs as f64 - 0.5})), None);

        let logic = load(vec![rule(sequence(json!([step("/cart", 60)])))]).unwrap();
        let mut c = caller(vec![]);
        assert_eq!(ask(&logic, json!({})), Some(Reason::StepMissing));
        let proof = run_as(&logic, &post("/cart", FORM, ""), json!({}), &c).1.pop().unwrap();
        assert_eq!(proof.subject, Subject::Other("addr".into()));
        c.ip.insert(proof.step.mark.clone(), NOW);
        assert_eq!(run_as(&logic, &page, json!({}), &c).0, None);
    }

    #[test]
    fn doubt_counts_against_a_step() {
        let mut front = step("/index.php", 60);
        front["conditions"] = json!([{"source": "param", "name": "page", "value": "otp"}]);
        let logic = load(vec![rule(sequence(json!([front])))]).unwrap();
        let took = |r: &Request| !run_as(&logic, r, json!({}), &caller(vec![])).1.is_empty();
        assert!(took(&post("/index.php?page=otp", FORM, "code=1")));
        // Which page the application showed cannot be told.
        assert!(!took(&post("/index.php?page=otp", FORM, "page=home")));
        assert!(!took(&post("/index.php", "text/plain", "page=otp")));
        let mut cut = post("/index.php", FORM, "page=otp");
        cut.body_truncated = true;
        assert!(!took(&cut));
        // Nor which method, or which path.
        let mut faked = get("/index.php?page=otp");
        faked.headers.insert("x-http-method-override".into(), vec!["POST".into()]);
        assert!(!took(&faked));
        assert!(!took(&post("/x%2F..%2Findex.php?page=otp", FORM, "")));
    }

    #[test]
    fn enumeration_counts_what_a_known_user_asks_for() {
        let base = json!({"rule_type": "enumeration", "path": "/invoice.php", "claim": "", "login_ids": [3],
            "object_refs": [{"source": "param", "name": "id"}], "max_objects": 2, "allowed_values": ["new"]});
        let logic = |over: Json| {
            let mut cfg = base.clone();
            cfg.as_object_mut().unwrap().extend(over.as_object().unwrap().clone());
            load(vec![rule(cfg)]).unwrap()
        };
        let asks = |logic: &Logic, req: &Request, claims: Json, caller: &Caller| {
            let (lists, geoip) = (Lists::load(&Default::default()), GeoIp::load(&Default::default()));
            let mut armor = ArmorData::fp_only(fingerprint::compute(req, fingerprint::Body::Skip));
            (armor.auth_valid, armor.identity) = (claims["sub"].is_string(), claims["sub"].as_str().unwrap_or("").into());
            armor.claims = claims.as_object().unwrap().clone();
            let ctx = RuleCtx {
                lists: &lists,
                geoip: &geoip,
                armor: Some(&armor),
                risk: None,
                beacon_trusted: false,
                crowdsec: None,
                bot: None,
                gov: None,
                logic: Default::default(),
            };
            logic.asks(&logic.plan(req, Some(1), false).unwrap(), &ctx, caller)
        };
        let web = logic(json!({}));
        let alice = caller(vec![Session::for_test(3, NOW, Some("alice"))]);
        let ids = |uri: &str| asks(&web, &get(uri), json!({}), &alice).pop().map(|a| a.ids.len());
        assert_eq!(ids("/invoice.php?id=1"), Some(1));
        assert_eq!(ids("/invoice.php?id=a&id=A&id=b"), Some(2));
        // One over the limit says it all.
        assert_eq!(ids("/invoice.php?id=1&id=2&id=3&id=4&id=5"), Some(3));
        for none in ["/invoice.php", "/invoice.php?id=", "/invoice.php?id=NEW", "/other.php?id=1"] {
            assert_eq!(ids(none), None, "{none}");
        }
        let one = get("/invoice.php?id=1");
        assert!(asks(&web, &one, json!({"sub": "alice"}), &caller(vec![])).is_empty());
        let exempt = json!({"exempt_ast": {"type": "compare", "field": "http.request.uri.query", "op": "=", "value": "id=1"}});
        assert!(asks(&logic(exempt), &one, json!({}), &alice).is_empty());

        // By token: the same name at two issuers is two users.
        let api = logic(json!({"login_ids": []}));
        let key = |claims: Json| asks(&api, &one, claims, &caller(vec![])).pop().map(|a| a.key);
        let (a, b) = (json!({"sub": "alice", "iss": "https://a"}), json!({"sub": "alice", "iss": "https://b"}));
        assert!(key(a.clone()).is_some() && key(a.clone()) == key(a.clone()) && key(a) != key(b));
        assert_eq!(key(json!({"iss": "https://a"})), None);
    }

    #[test]
    fn enumeration_refuses_a_user_over_a_limit() {
        use crate::modules::tally::Level;
        let base = json!({"rule_type": "enumeration", "path": "/invoice.php", "claim": "", "login_ids": [3],
            "object_refs": [{"source": "param", "name": "id"}], "max_objects": 2, "max_denied": 1});
        let logic = load(vec![rule(base.clone())]).unwrap();
        let level = |n| Level { n, left: Duration::from_secs(9) };
        let known = |objects, denied| {
            let mut c = caller(vec![Session::for_test(3, NOW, Some("alice"))]);
            c.counts.insert(7, Count { objects: level(objects), denied: level(denied) });
            c
        };
        let ask = |req: &Request, c: &Caller| run_as(&logic, req, json!({}), c).0.map(|(r, s, o, _)| (r, s, o));
        let one = get("/invoice.php?id=9");
        assert_eq!(ask(&one, &known(2, 1)), None);
        assert_eq!(ask(&one, &known(3, 0)), Some((Reason::TooManyObjects, "param:id".into(), "9".into())));
        assert_eq!(ask(&one, &known(1, 2)), Some((Reason::TooManyDenied, "param:id".into(), "9".into())));
        // What cannot be read may hide any number of them.
        let mut cut = post("/invoice.php", FORM, "a=1");
        cut.body_truncated = true;
        assert_eq!(ask(&cut, &known(1, 0)).map(|f| f.0), Some(Reason::Unreadable));
        // Visitors pass. If Valkey may know the user, the rule decides.
        assert_eq!(ask(&one, &caller(vec![])), None);
        let down = Caller { unknown: true, ..caller(vec![]) };
        assert_eq!(ask(&one, &down), None);
        let mut strict = base;
        strict["on_unavailable"] = json!("deny");
        let strict = load(vec![rule(strict)]).unwrap();
        assert_eq!(run_as(&strict, &one, json!({}), &down).0.map(|f| f.0), Some(Reason::Unavailable));
        assert_eq!(run_as(&strict, &get("/invoice.php"), json!({}), &down).0, None);
    }

    #[test]
    fn logins_are_recognised_with_their_username() {
        let logic = |over: Json| {
            let mut cfg = json!({"id": 3, "name": "web", "enabled": true, "path": "/login.php",
                "username_field": "user", "session_cookie": "PHPSESSID"});
            cfg.as_object_mut().unwrap().extend(over.as_object().unwrap().clone());
            Logic::load(&serde_json::from_value(json!({"logins": [cfg]})).unwrap())
        };
        let web = logic(json!({})).unwrap();
        let attempt = |r: &Request| {
            let plan = web.plan(r, Some(1), false).unwrap();
            plan.attempts.into_iter().map(|(_, user)| user).next()
        };
        let form = |body: &str| attempt(&post("/login.php", FORM, body));
        assert_eq!(form("user=+alice+&password=x"), Some(Some("alice".into())));
        assert_eq!(attempt(&post("/login.php", "application/json", r#"{"user":"alice"}"#)), Some(Some("alice".into())));
        assert_eq!(attempt(&get("/login.php")), None);
        // Two names: the application takes one of them, we cannot say which.
        assert_eq!(form("user=alice&user=bob"), Some(None));
        assert_eq!(form("user=alice&user[]=bob"), Some(None));
        assert_eq!(attempt(&post("/login.php?user=bob", FORM, "user=alice")), Some(None));
        assert_eq!(form("password=x"), Some(None));
        assert_eq!(form(&format!("user={}", "a".repeat(300))), Some(None));
        // PHP's $_REQUEST may take the cookie instead: it can cast doubt on
        // the name, but not supply it.
        let with_cookie = |cookie: &str, body: &str| {
            let mut r = post("/login.php", FORM, body);
            r.headers.insert("cookie".into(), vec![cookie.to_string().into()]);
            attempt(&r)
        };
        assert_eq!(with_cookie("user=bob", "user=alice"), Some(None));
        assert_eq!(with_cookie("user[]=bob", "user=alice"), Some(None));
        assert_eq!(with_cookie("user=alice; theme=dark", "user=alice"), Some(Some("alice".into())));
        assert_eq!(with_cookie("user=bob", "email=alice&password=x"), Some(None));
        let mut cut = post("/login.php", FORM, "user=alice");
        cut.headers_truncated = true;
        assert_eq!(attempt(&cut), Some(None));

        assert!(logic(json!({"session_cookie": ""})).is_err());
        assert!(logic(json!({"success_statuses": []})).is_err());
        assert!(logic(json!({"success_location": "home.php"})).is_err());
        assert!(logic(json!({"enabled": false})).unwrap().cookies().is_empty());
        assert!(logic(json!({"listener_ids": [2]})).unwrap().plan(&post("/login.php", FORM, ""), Some(1), false).unwrap().attempts.is_empty());
    }

    #[test]
    fn repeats_are_counted_not_written() {
        let r = Repeats::default();
        let t0 = Instant::now();
        assert_eq!(r.admit_at(1, t0, REPEAT_WINDOW), Some(0));
        assert_eq!(r.admit_at(1, t0 + Duration::from_secs(1), REPEAT_WINDOW), None);
        assert_eq!(r.admit_at(2, t0 + Duration::from_secs(1), REPEAT_WINDOW), Some(0));
        assert_eq!(r.admit_at(1, t0 + Duration::from_secs(59), REPEAT_WINDOW), None);
        assert_eq!(r.admit_at(1, t0 + Duration::from_secs(60), REPEAT_WINDOW), Some(2));
        assert_eq!(r.admit_at(1, t0 + Duration::from_secs(61), REPEAT_WINDOW), None);
    }
}
