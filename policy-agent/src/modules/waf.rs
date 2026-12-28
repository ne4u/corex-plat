//! WAF — zentinel-modsec profiles keyed by name, selected per request via
//! the `waf_profile` var in the NOTIFY `vars` KVL (backend emits one
//! `xngin_var waf_profile` per server block; profile names match
//! `waf_directives.waf_profile_for_listener` — "listener_<id>" / "default").
//!
//! Transaction flow follows nginx-xngin's `crs_waf` example: phases 1+2 on
//! `http-request` streams, 3+4 on `http-response`, response bodies decoded
//! under a cap. Own fail-closed 403s (truncated head/body, undecodable
//! bodies) apply only when the engine enforces, matching ModSecurity v3.
//! Engines are deduplicated by sha256(directives) / conf_path so identical
//! CRS trees share one `Arc<Profile>` across listeners (and across reloads
//! when reused).

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tracing::{info, warn};
use xngin_rs::{Request, Text, Value, Verdict};
use zentinel_modsec::actions::{DisruptiveOutcome, Severity};
use zentinel_modsec::engine::phase::Phase;
use zentinel_modsec::engine::ruleset::{CompiledRule, RuleEngineMode};
use zentinel_modsec::engine::CtlDirective;
use zentinel_modsec::parser::{Action, DataAction, DisruptiveAction, Selection, SetVarSpec, SetVarValue};
use zentinel_modsec::variables::MutableCollection;
use zentinel_modsec::engine::transaction::MatchedData;
use zentinel_modsec::{Intervention, ModSecurity, Transaction};

use crate::config::PolicyBundle;

/// Own deny of a request body that was not received in full.
const TRUNCATED: &str = "waf: request body truncated";
/// Own deny of a trimmed head (`headers-truncated`).
const HEADERS_TRUNCATED: &str = "waf: request headers truncated";
/// The reason of an allow under `body_prefix`.
const PREFIX_CHECKED: &str = "waf: only the start of the request body checked";
/// Set for an [`is_binary`] body.
const BINARY_BODY: &str = "corex_binary_body";
/// Set where only the start of a body is checked: it has no end, so that it
/// cannot be read says nothing about the sender.
const CUT_BODY: &str = "corex_cut_body";
/// The last rule of every profile's phase 1: such a body is not cut up into
/// form fields. The library does that with every type it does not know; a
/// file becomes thousands of fields, and each rule runs on each of them.
/// As in ModSecurity v3, only rules on `REQUEST_BODY` look at it. The rule
/// has no id: with one, the logs would name it as a rule that matched.
const BINARY_BODY_RULE: &str = r#"
SecRule TX:corex_binary_body "@eq 1" "phase:1,pass,nolog,ctl:requestBodyAccess=Off"
"#;

/// The check of a response runs the request's rules again, and the library runs
/// none of the later ones after a match. For a request that got through anyway,
/// [`Waf::replay`] starts over with [`REPLAY`] set: these rules, before all
/// others, then keep the request's rules from denying it, but not those for
/// the response. Exceptions and scores stay as the request's rules leave them.
/// They have no id for the same reason as [`BINARY_BODY_RULE`], but a tag, as
/// they say nothing about what the profile itself does.
const REPLAY_RULES: &str = r#"
SecRule TX:corex_replay "@eq 1" "phase:1,pass,nolog,tag:'corex/replay',ctl:ruleEngine=DetectionOnly"
SecRule TX:corex_replay "@eq 2" "phase:3,pass,nolog,tag:'corex/replay',ctl:ruleEngine=On"
"#;
const REPLAY: &str = "corex_replay";
const REPLAY_TAG: &str = "corex/replay";

/// One profile: its engine and the facts the WAF reads from its rules,
/// computed once at load (the rules never change after it).
struct Profile {
    waf: ModSecurity,
    /// `SecRuleEngine Off`: no rule runs, so none can switch it on either.
    off: bool,
    /// Whether a rule can deny: not under `DetectionOnly`, unless one of them
    /// switches the engine on.
    denies: bool,
    /// [`head_enforced`].
    head_enforced: bool,
    /// No rule would deny anything, with the engine On either.
    never_denies: bool,
    /// Every rule id, at its first rule: what [`allowed`] looks up.
    ids: HashMap<String, IdRule>,
    /// The first phase with a rule that has no id and carries a
    /// `ctl:ruleEngine` (see [`allowed`]).
    idless_engine_ctl: Option<Phase>,
    /// Per rule id, the phases (bit `1 << number`) where a rule of that
    /// id, or a link of its chain, carries `ctl:ruleEngine=On`.
    engine_on: HashMap<String, u8>,
    /// The phases where such a rule has no id (a chain without one).
    idless_engine_on: u8,
}

/// The first rule with an id, and the phase of a second one.
struct IdRule {
    phase: Phase,
    /// Its `allow`: None when its disruptive action is not one.
    allow: Option<AllowScope>,
    /// Whether it denies, or redirects.
    denies: bool,
    /// The phase of the next rule with the same id, if any.
    again: Option<Phase>,
    /// What its first condition only counts (`&ARGS`), as the engine reports it.
    counted: Vec<String>,
    /// Whether its first condition is about one thing only.
    single: bool,
    /// Whether that is a single field, such as `ARGS:q`.
    one_field: bool,
    /// The collections its first condition looks at.
    collections: Vec<&'static str>,
    /// Whether its first condition keeps what it matched in `TX:0` to `TX:9`.
    captures: bool,
    /// What its first condition stores about each field it matches.
    stored: Vec<Stored>,
}

/// A `setvar` that depends on what matched, as CRS uses it to have a later
/// condition decide about each field: `tx.rfi_parameter_%{MATCHED_VAR_NAME}`.
/// The group `field` is the name of the field, `member` that without its
/// collection.
struct Stored {
    key: Regex,
    value: Regex,
}

impl Stored {
    /// `names`: whether the rule matches names as a whole, so that what it
    /// matched is the name.
    fn of(spec: &SetVarSpec, names: bool) -> Option<Self> {
        let value = match &spec.value {
            SetVarValue::Macro(raw) | SetVarValue::String(raw) => raw.as_str(),
            _ => "",
        };
        if !spec.collection.eq_ignore_ascii_case("tx") || !(spec.key.contains("%{") || value.contains("%{")) {
            return None;
        }
        Some(Self { key: pattern_of(&spec.key, names)?, value: pattern_of(value, names)? })
    }

    /// The field that `record` is about, a match on what was stored.
    fn field(&self, rule: &IdRule, key: &str, value: &str) -> Option<String> {
        let found = [self.value.captures(value), self.key.captures(key)];
        let group = |name| found.iter().flatten().find_map(|c| c.name(name)).map(|m| m.as_str());
        if let (Some(member), [collection]) = (group("member"), rule.collections.as_slice()) {
            return Some(format!("{collection}:{member}"));
        }
        // The engine keeps its keys in lower case.
        let (collection, member) = group("field")?.split_once(':')?;
        let collection = rule.collections.iter().find(|c| c.eq_ignore_ascii_case(collection))?;
        Some(format!("{collection}:{member}"))
    }
}

/// What a text with macros (`header_%{tx.0}`) can become.
fn pattern_of(text: &str, names: bool) -> Option<Regex> {
    let mut pattern = String::from("(?is)^");
    let mut rest = text;
    while let Some((before, (name, after))) = rest.split_once("%{").and_then(|(b, a)| Some((b, a.split_once('}')?))) {
        pattern += &regex::escape(before);
        let group = match name.to_ascii_lowercase().as_str() {
            "matched_var_name" => "?<field>",
            "tx.0" | "matched_var" if names => "?<member>",
            _ => "",
        };
        // A group has its name only once.
        pattern += &format!("({}.*?)", if pattern.contains(group) { "" } else { group });
        rest = after;
    }
    Regex::new(&(pattern + &regex::escape(rest) + "$")).ok()
}

/// The scope of an `allow`, from the rule's last disruptive action.
#[derive(Clone, Copy)]
enum AllowScope {
    /// `allow:phase`: no later phase.
    Phase,
    /// `allow:request`: phases 1-2.
    Request,
    /// plain `allow`: every phase but logging.
    All,
}

impl AllowScope {
    fn of(r: &CompiledRule) -> Option<AllowScope> {
        if !matches!(r.on_match.disruptive, Some(DisruptiveOutcome::Allow)) {
            return None;
        }
        let last = r.actions.iter().rev().find_map(|a| match a {
            Action::Disruptive(d) => Some(d),
            _ => None,
        });
        Some(match last {
            Some(DisruptiveAction::AllowRequest) => AllowScope::Request,
            Some(DisruptiveAction::AllowPhase) => AllowScope::Phase,
            _ => AllowScope::All,
        })
    }

    /// Whether it leaves `phase` unevaluated.
    fn covers(self, phase: Phase) -> bool {
        match self {
            AllowScope::Request => phase <= Phase::RequestBody,
            AllowScope::Phase => false,
            AllowScope::All => phase != Phase::Logging,
        }
    }
}

/// Whether a request that matches the rule goes no further.
fn stops(r: &CompiledRule) -> bool {
    use DisruptiveOutcome::{Block, Deny, Drop, Redirect};
    matches!(r.on_match.disruptive, Some(Deny(_) | Block | Drop | Redirect(_)))
}

/// What the first condition of a chain stores about each field it matches.
fn stored_by(r: &CompiledRule) -> Vec<Stored> {
    if !r.is_chain {
        return Vec::new();
    }
    let names = r.operator_spec.argument == "^.*$"
        && matches!(r.variables.as_slice(), [v] if v.name.seclang_name().ends_with("_NAMES"));
    let specs = r.actions.iter().filter_map(|a| match a {
        Action::Data(DataAction::SetVar(spec)) => Some(spec),
        _ => None,
    });
    specs.filter_map(|spec| Stored::of(spec, names)).collect()
}

impl Profile {
    fn new(waf: ModSecurity) -> Profile {
        let set = waf.ruleset();
        let mut ids: HashMap<String, IdRule> = HashMap::new();
        let mut idless_engine_ctl = None;
        let mut engine_on: HashMap<String, u8> = HashMap::new();
        let mut idless_engine_on = 0u8;
        for p in Phase::ALL {
            // the id a chain's links act under: its starter's
            let mut chain: Option<Option<&str>> = None;
            for r in set.rules_for_phase(p) {
                if r.tags().any(|tag| tag == REPLAY_TAG) {
                    continue;
                }
                let owner = chain.unwrap_or(r.id.as_deref());
                if carries_ctl(r, |c| {
                    matches!(c, CtlDirective::RuleEngine(RuleEngineMode::On))
                }) {
                    match owner {
                        Some(id) => *engine_on.entry(id.to_string()).or_default() |= bit(p),
                        None => idless_engine_on |= bit(p),
                    }
                }
                chain = r.is_chain.then_some(owner);
                match r.id.as_deref() {
                    Some(id) => match ids.get_mut(id) {
                        Some(first) => {
                            first.again.get_or_insert(p);
                        }
                        None => {
                            ids.insert(
                                id.to_string(),
                                IdRule {
                                    phase: p,
                                    allow: AllowScope::of(r),
                                    denies: stops(r),
                                    again: None,
                                    counted: r.variables.iter().filter(|v| v.count_mode).map(|v| v.counted_name()).collect(),
                                    single: r.variables.len() == 1,
                                    one_field: matches!(r.variables.as_slice(), [v] if matches!(v.selection, Some(Selection::Key(_)))),
                                    collections: r.variables.iter().map(|v| v.name.seclang_name()).collect(),
                                    captures: r.actions.iter().any(|a| matches!(a, Action::Data(DataAction::Capture))),
                                    stored: stored_by(r),
                                },
                            );
                        }
                    },
                    None => {
                        if idless_engine_ctl.is_none()
                            && carries_ctl(r, |c| matches!(c, CtlDirective::RuleEngine(_)))
                        {
                            idless_engine_ctl = Some(p);
                        }
                    }
                }
            }
        }
        let mode = set.engine_mode();
        let switches_on = !engine_on.is_empty() || idless_engine_on != 0;
        Profile {
            off: mode == RuleEngineMode::Off,
            denies: mode == RuleEngineMode::On || (mode == RuleEngineMode::DetectionOnly && switches_on),
            head_enforced: head_enforced(&waf),
            never_denies: !ids.values().any(|r| r.denies),
            ids,
            idless_engine_ctl,
            engine_on,
            idless_engine_on,
            waf,
        }
    }

    fn rule_count(&self) -> usize {
        self.waf.rule_count()
    }
}

/// What the WAF's own checks after phase 1 leave of an `http-request`
/// stream when they deny nothing.
struct Checked {
    /// The engine mode waived the trimmed head's own deny.
    head_waived: bool,
    /// The body-side own deny the engine mode waived.
    body_waived: Option<Cow<'static, str>>,
    /// An [`allowed`] covering phase 2 waives the body checks.
    allow_waives_body: bool,
    /// The start of a longer body is enough for the profile.
    prefix_checked: bool,
}

/// What [`Waf::evaluate`] has to do for a request.
pub struct Task {
    /// How much of the body the rules get, which is what takes long.
    pub bytes: usize,
    /// Whether the answer matters to the request, and not only to the log.
    pub denies: bool,
}

/// What becomes of a request that the rules of a profile deny.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OnMatch {
    Block,
    /// It goes through, and the log says what would have stopped it.
    Allow,
    /// As `Allow`, and it counts towards the rate limits on WAF events.
    Log,
    Redirect(String),
    Challenge {
        rule_id: i64,
        rule_name: String,
        url: Option<String>,
    },
}

impl OnMatch {
    fn of(profile: &crate::config::WafProfile) -> Self {
        let url = profile.redirect_url.clone().filter(|u| !u.is_empty());
        match (profile.action.as_str(), url) {
            ("allow", _) => Self::Allow,
            ("log", _) => Self::Log,
            ("redirect", Some(url)) => Self::Redirect(url),
            ("challenge", url) => Self::Challenge {
                rule_id: profile.rule_id,
                rule_name: profile.rule_name.clone(),
                url,
            },
            _ => Self::Block,
        }
    }

    /// Whether the WAF stops nothing at all, also when it fails or did not see
    /// all of a request.
    fn lets_through(&self) -> bool {
        matches!(self, Self::Allow | Self::Log)
    }

    /// Whether a request can get through that a rule denies.
    fn may_let_through(&self) -> bool {
        self.lets_through() || matches!(self, Self::Challenge { .. })
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Stream {
    Request,
    Response,
}

pub struct Waf {
    /// Whether the bundle has profiles, loaded or not.
    configured: bool,
    /// The profiles that did not load.
    failed: HashSet<String>,
    engines: HashMap<String, Arc<Profile>>,
    /// sha256 of directives/conf key per profile name — enables Arc reuse
    /// across reloads when content is unchanged.
    content_hashes: HashMap<String, [u8; 32]>,
    /// `body_prefix` per profile name: profiles with the same rules share
    /// their [`Profile`], but not this.
    body_prefixes: HashMap<String, usize>,
    /// The action per profile name, where it is not to block.
    on_match: HashMap<String, OnMatch>,
    /// `status` per profile name.
    statuses: HashMap<String, u16>,
    /// `detect_rules` per profile name, where there are any.
    detect_rules: HashMap<String, HashSet<String>>,
    default_profile: Option<String>,
    /// Decoded-size bound for coded response bodies (XNAP v2 carries wire
    /// bytes; decoded plaintext is unbounded without this).
    pub max_decoded: usize,
    /// Per profile name, so per listener: a busy one must leave some for the
    /// others. Not in [`Profile`], which those with the same rules share.
    noticed: HashMap<String, PerSecond>,
}

/// Lets [`NOTICED_PER_SECOND`] through each second. Ordinary traffic can match
/// rules all the time. The log is short, and is there for what was denied.
#[derive(Default)]
struct PerSecond {
    second: AtomicU64,
    taken: AtomicU64,
}

const NOTICED_PER_SECOND: u64 = 5;

impl PerSecond {
    fn take(&self) -> bool {
        let now = std::time::UNIX_EPOCH.elapsed().unwrap_or_default().as_secs();
        if self.second.swap(now, Ordering::Relaxed) != now {
            self.taken.store(0, Ordering::Relaxed);
        }
        self.taken.fetch_add(1, Ordering::Relaxed) < NOTICED_PER_SECOND
    }
}

const DEFAULT_MAX_DECODED: usize = 1 << 20;

/// Hash directive text plus the contents of any `Include` targets so a
/// remote signature refresh that rewrites the same path invalidates the
/// cached `Arc<Profile>` even when the directive string is unchanged.
fn profile_content_hash(directives: Option<&str>, conf_path: Option<&str>) -> Option<[u8; 32]> {
    let mut hasher = Sha256::new();
    match (directives, conf_path) {
        (Some(d), _) => {
            hasher.update(d.as_bytes());
            hash_include_targets(&mut hasher, d);
            Some(hasher.finalize().into())
        }
        (None, Some(p)) => {
            hasher.update(format!("file:{p}").as_bytes());
            hash_path_contents(&mut hasher, p);
            if let Ok(text) = std::fs::read_to_string(p) {
                hash_include_targets(&mut hasher, &text);
            }
            Some(hasher.finalize().into())
        }
        (None, None) => None,
    }
}

fn hash_path_contents(hasher: &mut Sha256, path: &str) {
    match std::fs::read(path) {
        Ok(bytes) => hasher.update(&bytes),
        Err(_) => hasher.update(path.as_bytes()),
    }
}

fn hash_include_targets(hasher: &mut Sha256, directives: &str) {
    for line in directives.lines() {
        let trimmed = line.trim();
        let Some(rest) = trimmed
            .strip_prefix("Include ")
            .or_else(|| trimmed.strip_prefix("Include\t"))
        else {
            continue;
        };
        let path = rest.trim().trim_matches('"').trim_matches('\'');
        if path.is_empty() {
            continue;
        }
        if path.contains('*') || path.contains('?') || path.contains('[') {
            if let Ok(paths) = glob_includes(path) {
                for p in paths {
                    hash_path_contents(hasher, &p);
                }
            } else {
                hasher.update(path.as_bytes());
            }
        } else {
            hash_path_contents(hasher, path);
        }
    }
}

fn glob_includes(pattern: &str) -> Result<Vec<String>, ()> {
    // Minimal glob: expand a single trailing `*.conf` / `*` segment without
    // pulling in an extra crate. Other patterns fall back to the pattern string.
    let (dir, file_pat) = match pattern.rsplit_once('/') {
        Some((d, f)) => (d, f),
        None => (".", pattern),
    };
    let entries = std::fs::read_dir(dir).map_err(|_| ())?;
    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name();
        let name = name.to_string_lossy();
        if glob_match(file_pat, &name) {
            out.push(entry.path().to_string_lossy().into_owned());
        }
    }
    out.sort();
    Ok(out)
}

fn glob_match(pat: &str, name: &str) -> bool {
    match pat.split_once('*') {
        None => pat == name,
        Some((pre, rest)) => {
            if let Some((mid, suf)) = rest.split_once('*') {
                // Only one `*` is supported cleanly; extra stars require
                // prefix/suffix match with the middle ignored.
                name.starts_with(pre)
                    && name.ends_with(suf)
                    && name.len() >= pre.len() + mid.len() + suf.len()
                    && name[pre.len()..name.len() - suf.len()].contains(mid)
            } else if rest.is_empty() {
                name.starts_with(pre)
            } else {
                name.starts_with(pre)
                    && name.ends_with(rest)
                    && name.len() >= pre.len() + rest.len()
            }
        }
    }
}

impl Waf {
    /// Build engines from the bundle. Unknown/absent profiles are fine —
    /// engine_for fails closed per request, which is the safe side for a
    /// WAF that can't find its rules.
    pub fn load(bundle: &PolicyBundle) -> anyhow::Result<Self> {
        Self::load_reusing(bundle, None)
    }

    /// Profiles with a compiled engine.
    pub fn profile_count(&self) -> usize {
        self.engines.len()
    }

    /// Like [`load`], but reuses unchanged `Arc<Profile>` instances
    /// from `previous` when the directive/conf content hash matches.
    ///
    /// With a `previous`, it is an error if a profile does not load: without it,
    /// its listener answers every request with 500. What runs is better. One
    /// that did not load before either does not hold up other changes.
    pub fn load_reusing(bundle: &PolicyBundle, previous: Option<&Waf>) -> anyhow::Result<Self> {
        let mut problems = Vec::new();
        let waf = Self::build(bundle, previous, &mut problems)?;
        problems.retain(|p| {
            previous.is_some_and(|w| !w.failed.iter().any(|n| p.starts_with(&format!("profile '{n}'"))))
        });
        if !problems.is_empty() {
            problems.sort();
            anyhow::bail!("waf: {}", problems.join("; "));
        }
        Ok(waf)
    }

    /// Like [`load`], but a profile the runtime would drop (no source,
    /// unreadable file, rules that fail to compile) is an error. For
    /// `--check-config`; the runtime loader keeps skipping such profiles.
    pub fn load_strict(bundle: &PolicyBundle) -> anyhow::Result<Self> {
        let mut problems = Vec::new();
        let waf = Self::build(bundle, None, &mut problems)?;
        if !problems.is_empty() {
            problems.sort();
            anyhow::bail!("waf: {}", problems.join("; "));
        }
        Ok(waf)
    }

    fn build(
        bundle: &PolicyBundle,
        previous: Option<&Waf>,
        problems: &mut Vec<String>,
    ) -> anyhow::Result<Self> {
        let mut prev_by_hash: HashMap<[u8; 32], Arc<Profile>> = HashMap::new();
        if let Some(prev) = previous {
            for (name, eng) in &prev.engines {
                if let Some(h) = prev.content_hashes.get(name) {
                    prev_by_hash.entry(*h).or_insert_with(|| Arc::clone(eng));
                }
            }
        }

        let mut by_hash: HashMap<[u8; 32], Arc<Profile>> = HashMap::new();
        let mut engines = HashMap::new();
        let mut hashes = HashMap::new();
        for (name, prof) in &bundle.waf_profiles {
            let directives = prof.directives.as_deref().map(|d| format!("{REPLAY_RULES}{d}"));
            let Some(hash) =
                profile_content_hash(directives.as_deref(), prof.conf_path.as_deref())
            else {
                warn!("waf profile '{name}': no directives or conf_path");
                problems.push(format!("profile '{name}': no directives or conf_path"));
                continue;
            };

            let engine = if let Some(shared) = by_hash.get(&hash) {
                Arc::clone(shared)
            } else if let Some(shared) = prev_by_hash.get(&hash) {
                info!("waf profile '{name}': reusing compiled engine (hash match)");
                let shared = Arc::clone(shared);
                by_hash.insert(hash, Arc::clone(&shared));
                shared
            } else {
                let compiled = match (&directives, &prof.conf_path) {
                    (Some(d), _) => ModSecurity::from_string(&format!("{d}{BINARY_BODY_RULE}")),
                    (None, Some(p)) => ModSecurity::from_file(p),
                    (None, None) => unreachable!("hash requires source"),
                };
                match compiled {
                    Ok(m) => {
                        let profile = Profile::new(m);
                        info!("waf profile '{name}': {} rules", profile.rule_count());
                        let shared = Arc::new(profile);
                        by_hash.insert(hash, Arc::clone(&shared));
                        shared
                    }
                    Err(e) => {
                        warn!("waf profile '{name}' failed to load: {e}");
                        problems.push(format!("profile '{name}' failed to load: {e}"));
                        continue;
                    }
                }
            };
            hashes.insert(name.clone(), hash);
            engines.insert(name.clone(), engine);
        }
        Ok(Self {
            configured: !bundle.waf_profiles.is_empty(),
            failed: bundle.waf_profiles.keys().filter(|n| !engines.contains_key(*n)).cloned().collect(),
            engines,
            content_hashes: hashes,
            body_prefixes: bundle
                .waf_profiles
                .iter()
                .filter_map(|(name, prof)| Some((name.clone(), prof.body_prefix?)))
                .collect(),
            on_match: bundle
                .waf_profiles
                .iter()
                .map(|(name, prof)| (name.clone(), OnMatch::of(prof)))
                .filter(|(_, on)| *on != OnMatch::Block)
                .collect(),
            statuses: bundle
                .waf_profiles
                .iter()
                .filter_map(|(name, prof)| {
                    let status = prof.status.filter(|s| (400..=599).contains(s))?;
                    Some((name.clone(), status))
                })
                .collect(),
            detect_rules: bundle
                .waf_profiles
                .iter()
                .filter(|(_, prof)| !prof.detect_rules.is_empty())
                .map(|(name, prof)| (name.clone(), prof.detect_rules.iter().map(u64::to_string).collect()))
                .collect(),
            default_profile: bundle.waf_default_profile.clone(),
            max_decoded: DEFAULT_MAX_DECODED,
            noticed: bundle.waf_profiles.keys().map(|name| (name.clone(), PerSecond::default())).collect(),
        })
    }

    /// Bundle-level default profile name (used when the NOTIFY carries
    /// no `waf_profile` var — and by the WAF-rate counters).
    pub fn default_profile(&self) -> Option<String> {
        self.default_profile.clone()
    }

    fn profile_name<'a>(&'a self, req: &'a Request) -> Option<&'a str> {
        req_var(req, "waf_profile")
            .filter(|s| !s.is_empty())
            .or(self.default_profile.as_deref())
    }

    fn engine_for<'a>(&'a self, req: &Request) -> Result<(String, &'a Profile), String> {
        let name = self
            .profile_name(req)
            .ok_or_else(|| "no waf_profile var and no default profile".to_string())?;
        match self.engines.get(name) {
            Some(m) => Ok((name.to_string(), m.as_ref())),
            None => Err(format!("unknown waf profile '{name}'")),
        }
    }

    /// How many bytes of a body that Angie does not send in full must have
    /// come for the request to pass. None: it does not pass.
    pub fn body_prefix(&self, req: &Request) -> Option<usize> {
        if self.body_prefixes.is_empty() {
            return None;
        }
        self.body_prefixes.get(self.profile_name(req)?).copied()
    }

    /// What becomes of `req` if the rules of its profile deny it.
    pub fn on_match(&self, req: &Request) -> &OnMatch {
        if self.on_match.is_empty() {
            return &OnMatch::Block;
        }
        self.profile_name(req)
            .and_then(|name| self.on_match.get(name))
            .unwrap_or(&OnMatch::Block)
    }

    /// Populate a transaction's request context: addresses, URI, method,
    /// protocol and request headers — everything phase-1 rules see.
    /// Header pairs come from the request `headers` KVL on
    /// `http-request` and from `req-headers` on `http-response`.
    fn tx_request(
        &self,
        engine: &ModSecurity,
        req: &Request,
        response_stream: bool,
    ) -> zentinel_modsec::Result<Transaction> {
        let mut tx = engine.new_transaction();
        if let Some(ip) = req.get_ip("src-ip") {
            tx.set_client_addr(&ip.to_string(), u16_of(req, "src-port"));
        }
        if let Some(ip) = req.get_ip("dst-ip") {
            tx.set_server_addr(&ip.to_string(), u16_of(req, "dst-port"));
        }
        if let Some(host) = super::rules::request_host(req, response_stream) {
            if !host.is_empty() {
                tx.set_server_name(&host);
            }
        }
        tx.process_uri(
            req.get("uri").unwrap_or("/"),
            req.get("method").unwrap_or("GET"),
            &protocol(req),
        )?;
        if response_stream {
            if let Some(Value::Kvl(pairs)) = req.fields.get("req-headers") {
                for (k, v) in pairs {
                    if let Value::Str(s) = v {
                        tx.add_request_header(k, s)?;
                    }
                }
            }
        } else {
            for (k, vs) in &req.headers {
                for v in vs {
                    tx.add_request_header(k, v)?;
                }
            }
        }
        Ok(tx)
    }

    /// Turn a modsec intervention into a verdict. XNAP has no
    /// connection-drop action, so `drop_connection` collapses to deny.
    fn deny_of(
        &self,
        req: &Request,
        p: &Profile,
        itv: &Intervention,
        tx: &Transaction,
        profile: &str,
        stream: Stream,
    ) -> Verdict {
        let mut v = if let Some(url) = &itv.url {
            let mut v = Verdict {
                action: "redirect".into(),
                location: Some(url.clone()),
                ..Default::default()
            };
            v.status = Some(if itv.status == 0 {
                302
            } else {
                itv.status as i32
            });
            v
        } else {
            let reason = itv
                .log
                .clone()
                .unwrap_or_else(|| format!("waf: rules {}", itv.rule_ids.join(",")));
            // 403 is also what a rule has that names none.
            let status = match itv.status {
                0 | 403 => self.statuses.get(profile).copied().unwrap_or(403),
                own => own,
            };
            Verdict::deny(status.into(), &reason)
        };
        let score = score_of(tx, Some(itv.phase.number()), stream);
        v.score = Some(score);
        v.vars.push(("waf_profile".into(), profile.to_string().into()));
        v.vars.push(("waf_action".into(), "deny".into()));
        v.vars.push(("waf_rules".into(), itv.rule_ids.join(",").into()));
        v.vars.push(("waf_anomaly_score".into(), score.to_string().into()));
        if let Some(first) = itv.rule_ids.first() {
            v.vars.push(("waf_rule_id".into(), first.to_string().into()));
            let severity = itv.metadata.first().and_then(|m| m.severity);
            Denial::new(p, tx, itv.phase, first, severity, itv.log.as_deref()).put(&mut v, req);
        }
        v
    }

    /// Allow verdict annotated with score and any rules that matched
    /// under DetectionOnly. `reason` is an own deny the engine mode waived.
    fn allow_of(
        &self,
        req: &Request,
        p: &Profile,
        tx: &Transaction,
        profile: &str,
        stream: Stream,
        reason: Option<&str>,
    ) -> Verdict {
        let mut v = pass_of(profile, score_of(tx, None, stream));
        v.reason = reason.map(str::to_string);
        if !tx.matched_rules().is_empty() {
            v.vars
                .push(("waf_rules".into(), tx.matched_rules().join(",").into()));
            v.vars
                .push(("waf_rule_id".into(), tx.matched_rules()[0].to_string().into()));
        }
        let detected = || Denial::detected(p, tx, stream, self.detect_rules.get(profile)?);
        let noticed = || Denial::noticed(p, tx, stream, self.noticed.get(profile)?);
        // With the engine On, the WAF itself denies what it does not see all of.
        let own = || {
            let denies = matches!(reason, Some(TRUNCATED | HEADERS_TRUNCATED));
            (denies && tx.engine_mode() == RuleEngineMode::DetectionOnly)
                .then(|| Denial { reason: reason.map(str::to_string), ..Denial::default() })
        };
        if let Some(denial) = Denial::waived(p, tx, stream).or_else(own).or_else(detected).or_else(noticed) {
            denial.put(&mut v, req);
        }
        v
    }

    fn own_deny(&self, tx: &Transaction, profile: &str, stream: Stream, reason: &str) -> Verdict {
        let mut v = Verdict::deny(403, reason);
        let score = score_of(tx, None, stream);
        v.score = Some(score);
        v.vars.push(("waf_profile".into(), profile.to_string().into()));
        v.vars.push(("waf_action".into(), "deny".into()));
        v.vars.push(("waf_anomaly_score".into(), score.to_string().into()));
        v
    }

    /// Phase-1 only — called from `early_verdict` on `http-request`
    /// NOTIFY: protocol-enforcement/header denials cut the body upload
    /// short instead of streaming the whole thing to `handle` first.
    /// When no phase-1 rule answered first, an own 403 of a truncated
    /// head or body is answered here as [`own_checks`] says. A profile that
    /// does not simply block has its answer in `handle`.
    pub fn early(&self, req: &Request) -> Option<Verdict> {
        if req.msg != "http-request" {
            return None;
        }
        if self.engines.is_empty() {
            return None; // no WAF configured at all — skip the stage
        }
        if *self.on_match(req) != OnMatch::Block {
            return None;
        }
        let (profile, p) = self.engine_for(req).ok()?;
        let mut tx = self.tx_request(&p.waf, req, false).ok()?;
        if tx.process_request_headers().is_err() {
            return None;
        }
        if let Some(i) = tx.intervention() {
            return Some(self.deny_of(req, p, i, &tx, &profile, Stream::Request));
        }
        // The body is still to come: `handle_request` sees how much of it did.
        match own_checks(p, &tx, req, self.body_prefix(req).is_some()) {
            Err(reason) => Some(self.own_deny(&tx, &profile, Stream::Request, reason)),
            Ok(_) => None,
        }
    }

    /// http-request: phases 1+2. `process_request_body` runs even with
    /// no body — CRS ARGS/query rules are phase:2 and only evaluate
    /// there.
    fn handle_request(&self, p: &Profile, req: &Request, profile: &str) -> Verdict {
        let mut tx = match self.tx_request(&p.waf, req, false) {
            Ok(t) => t,
            Err(e) => return Verdict::deny(500, &format!("waf: {e}")),
        };
        let binary = is_binary(req);
        if binary {
            tx.tx_mut().set(BINARY_BODY.into(), "1".into());
            // now: once the rule has run, the library takes no body
            let _ = tx.append_request_body(&req.body);
        }
        if tx.process_request_headers().is_err() {
            return Verdict::deny(500, "waf: header phase error");
        }
        if let Some(i) = tx.intervention() {
            return self.deny_of(req, p, i, &tx, profile, Stream::Request);
        }
        // A body can also be cut because nothing of it was read.
        let enough = self.body_prefix(req).is_some_and(|min| req.body.len() >= min);
        let checked = match own_checks(p, &tx, req, enough) {
            Ok(c) => c,
            Err(reason) => return self.own_deny(&tx, profile, Stream::Request, reason),
        };
        let waived = checked.body_waived;
        // under Off (or an allow) no phase-2 rule runs: the body is not
        // needed. Request bodies reach phase 2 as received, Content-Encoding
        // still applied, as ModSecurity v3 behind nginx sees them.
        if req.body_truncated {
            tx.tx_mut().set(CUT_BODY.into(), "1".into());
        }
        if !binary && !req.body.is_empty() && runs(&tx) && !checked.allow_waives_body {
            let _ = tx.append_request_body(&req.body);
        }
        if tx.process_request_body().is_err() {
            return Verdict::deny(500, "waf: body phase error");
        }
        match tx.intervention() {
            Some(i) => self.deny_of(req, p, i, &tx, profile, Stream::Request),
            // a body-side deny waived before phase 2 stands when phase
            // 2 enforced after all: its rules saw a prefix, not the body
            // v3 sees
            None => match &waived {
                Some(why) if enforced_in(p, &tx, Phase::RequestBody) => {
                    self.own_deny(&tx, profile, Stream::Request, why)
                }
                _ => {
                    let reason = match checked.head_waived {
                        true => Some(HEADERS_TRUNCATED),
                        false if checked.prefix_checked => Some(PREFIX_CHECKED),
                        false => waived.as_deref(),
                    };
                    self.allow_of(req, p, &tx, profile, Stream::Request, reason)
                }
            },
        }
    }

    /// The request of a response once more, without a match that ends it (see
    /// [`REPLAY_RULES`]). One is left only where a rule of its own switches the
    /// engine on again, or in a profile loaded from a file.
    fn replay(&self, p: &Profile, req: &Request) -> zentinel_modsec::Result<Transaction> {
        let mut tx = self.tx_request(&p.waf, req, true)?;
        tx.tx_mut().set(REPLAY.into(), "1".into());
        tx.process_request_headers()?;
        tx.process_request_body()?;
        tx.tx_mut().set(REPLAY.into(), "2".into());
        Ok(tx)
    }

    /// http-response (`xngin_response on`): rebuild request context
    /// from `req-headers`, then run response phases 3+4 — CRS
    /// RESPONSE-9xx data-leak rules live there. An intervention
    /// discards the held response and denies.
    fn handle_response(&self, p: &Profile, req: &Request, profile: &str) -> Verdict {
        // The proxy's own page for a request that it could not read. There is
        // nothing to rebuild, and no application that could leak something.
        if req.get("uri").is_none_or(str::is_empty) {
            return Verdict::allow();
        }
        let mut tx = match self.tx_request(&p.waf, req, true) {
            Ok(t) => t,
            Err(e) => return Verdict::deny(500, &format!("waf: {e}")),
        };
        if tx.process_request_headers().is_err() || tx.process_request_body().is_err() {
            return Verdict::deny(500, "waf: request replay error");
        }
        // The request had its answer when it came. If that let it through, or
        // the visitor solved the challenge, the page is not stopped for it, but
        // checked as any other. So is that for a request with a body: an
        // exception can depend on what was in there, and here it is gone.
        if tx.intervention().is_some() && (self.on_match(req).may_let_through() || may_have_had_body(req)) {
            tx = match self.replay(p, req) {
                Ok(t) => t,
                Err(_) => return Verdict::deny(500, "waf: request replay error"),
            };
        }
        // A replay that denies keeps its intervention: the library runs
        // no phase 3 or 4 after it, and the body is not decoded.
        for (k, vs) in &req.headers {
            for v in vs {
                if tx.add_response_header(k, v).is_err() {
                    return Verdict::deny(500, "waf: response header error");
                }
            }
        }
        // phase 3 and SecResponseBodyMimeType read it from the header
        let ct = response_type(req);
        if let (Some(ct), false) = (ct, req.headers.contains_key("content-type")) {
            if tx.add_response_header("Content-Type", ct).is_err() {
                return Verdict::deny(500, "waf: response header error");
            }
        }
        // RESPONSE_STATUS / RESPONSE_PROTOCOL; a NOTIFY without a
        // usable status leaves RESPONSE_STATUS at "0"
        let status: Option<u16> = match req.fields.get("status") {
            Some(Value::Uint(n)) => u16::try_from(*n).ok(),
            Some(Value::Int(n)) if *n >= 0 => u16::try_from(*n as u64).ok(),
            Some(Value::Str(s)) => s.parse().ok(),
            _ => None,
        };
        if let Some(status) = status {
            tx.set_response_status(status, response_protocol(req));
        }
        if tx.process_response_headers().is_err() {
            return Verdict::deny(500, "waf: response phase error");
        }
        let mut capped = false;
        let mut waived = None;
        if phase4_gets_body(p, &tx, req, ct.unwrap_or("")) {
            // XNAP v2: body holds the wire bytes — decode per
            // content-encoding. A body that decodes past max_decoded is
            // inspected up to the cap (as SecResponseBodyLimitAction
            // ProcessPartial) and marked waf_decode=capped. Undecodable
            // bodies fail closed when the engine enforces; else phase 4
            // sees the wire bytes, as v3 (which decodes nothing) does.
            let body = match decode(req, self.max_decoded) {
                Ok((plain, cut)) => {
                    capped = cut;
                    plain
                }
                Err(why) => {
                    if enforces(&tx) {
                        return self.own_deny(&tx, profile, Stream::Response, &why);
                    }
                    waive(&mut waived, why);
                    Cow::Borrowed(req.body.as_slice())
                }
            };
            let _ = tx.append_response_body(&body);
        }
        if tx.process_response_body().is_err() {
            return Verdict::deny(500, "waf: response body phase error");
        }
        let mut v = match tx.intervention() {
            Some(i) => self.deny_of(req, p, i, &tx, profile, Stream::Response),
            // the decode error waived after phase 3 stands when phase 4
            // enforced after all (a ctl:ruleEngine=On there)
            None => match &waived {
                Some(why) if enforced_in(p, &tx, Phase::ResponseBody) => {
                    return self.own_deny(&tx, profile, Stream::Response, why);
                }
                _ => self.allow_of(req, p, &tx, profile, Stream::Response, waived.as_deref()),
            },
        };
        if capped {
            v.vars.push(("waf_decode".into(), "capped".into()));
        }
        v
    }

    /// What there is to do for `req`. A profile that is off, or does not read
    /// responses of this type, has no work with a body of any length.
    pub fn task(&self, req: &Request) -> Task {
        let profile = self.profile_name(req).and_then(|name| self.engines.get(name));
        let reads = |p: &Arc<Profile>| {
            !p.off
                && (req.msg != "http-response"
                    || keeps_response_body(&p.waf, response_type(req).unwrap_or("")))
        };
        Task {
            bytes: if profile.is_some_and(reads) { req.body.len() } else { 0 },
            denies: !self.on_match(req).lets_through() && profile.is_none_or(|p| p.denies),
        }
    }

    /// The answer when a [`Task`] that denies nothing was not done.
    pub fn undone(&self, req: &Request, why: &str) -> Verdict {
        let mut v = pass_of(self.profile_name(req).unwrap_or(""), 0);
        v.reason = Some(why.into());
        v
    }

    /// Whether there is to be a WAF: also if none of its profiles loaded.
    pub fn configured(&self) -> bool {
        self.configured
    }

    /// Pipeline entry — request phases on `http-request`, response
    /// phases on `http-response`.
    pub fn evaluate(&self, req: &Request) -> Verdict {
        if !self.configured {
            return Verdict::allow(); // stage skipped
        }
        let (profile, engine) = match self.engine_for(req) {
            Ok(v) => v,
            Err(e) => return Verdict::deny(500, &format!("waf: {e}")),
        };
        // What the engine would say, without handing it the request. What
        // was cut from a request is named in the reason: not decided here.
        if engine.off && !req.headers_truncated && !req.body_truncated {
            return pass_of(&profile, 0);
        }
        if req.msg == "http-response" {
            self.handle_response(engine, req, &profile)
        } else {
            self.handle_request(engine, req, &profile)
        }
    }
}

/// An allow with what the access log shows of the WAF.
fn pass_of(profile: &str, score: i64) -> Verdict {
    let mut v = Verdict::allow();
    v.score = Some(score);
    v.vars.push(("waf_profile".into(), profile.to_string().into()));
    v.vars.push(("waf_action".into(), "pass".into()));
    v.vars.push(("waf_anomaly_score".into(), score.to_string().into()));
    v
}

/// The WAF's answer `v` as an allow, which still names the rules that would
/// have denied the request.
pub fn let_through(mut v: Verdict) -> Verdict {
    set_waf_action(&mut v, "pass");
    Verdict {
        reason: v.reason,
        score: v.score,
        vars: v.vars,
        ..Verdict::allow()
    }
}

/// Var with the [`Denial`] of a verdict, on its way to the event log.
/// [`take_denial`] removes it: the proxy has no use for it.
const DENIAL: &str = "waf_denial";

/// What one event names at most, as the request decides how many rules match
/// and a message can quote it.
const LOGGED_RULES: usize = 16;
const LOGGED_MSG_CHARS: usize = 256;

/// What the event log says about a request that a rule denies, or would deny
/// if the engine were On or the rule did more than detect.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Denial {
    /// The rule that denies.
    pub rule_id: String,
    /// Its message.
    pub reason: Option<String>,
    /// The rules that it is for: itself, unless it [`only_scores`], and then
    /// all others that matched, the most severe first.
    pub rules: Vec<LoggedRule>,
    /// What the CRS added up for them, and from where on it denies.
    #[serde(default)]
    pub score: Option<(i64, i64)>,
    /// Nothing denies: the rules matched, but the score stayed below that.
    #[serde(default)]
    pub noticed: bool,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct LoggedRule {
    pub rule_id: String,
    pub severity: Option<String>,
    pub msg: Option<String>,
    /// The part of the request that an exception can leave out, such as
    /// `ARGS:comment`: see [`target_of`]. Not its value, which can be a password.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target: Option<String>,
    /// The letters of `target` can differ in case from what was sent.
    #[serde(skip)]
    any_case: bool,
}

/// What a rule matched, if it checks anything else without it. The engine keeps
/// the first match of each condition, and leaves parts out of the first
/// condition only. It counts (`&ARGS`) them all the same. A rule about one
/// thing, such as the method, is as good as off without it.
///
/// With it: whether its letters can differ in case from what was sent.
fn target_of(p: &Profile, tx: &Transaction, rule_id: &str) -> Option<(String, bool)> {
    let rule = p.ids.get(rule_id)?;
    let records: Vec<_> = tx.matched_data().iter().filter(|m| m.rule_id.as_deref() == Some(rule_id)).collect();
    let (name, any_case) = &field_of(rule, &records)?;
    // What the rules keep for themselves is no part of the request.
    let own = name.is_empty() || name.starts_with("TX") || name.starts_with("MATCHED_VAR");
    let all_of_it = rule.single && !name.contains(':');
    let usable = !own && !all_of_it && !rule.counted.contains(name);
    // Cut off, it would be the name of another one.
    (usable && name.len() <= LOGGED_MSG_CHARS).then(|| (name.to_string(), *any_case))
}

/// The field that a rule is about. `records` has the first match of each
/// condition. The first condition can match several fields, such as every
/// header, and a later one then says which of them it is. None if that cannot
/// be told: the wrong field would make an exception that does nothing.
fn field_of(rule: &IdRule, records: &[&MatchedData]) -> Option<(String, bool)> {
    let first = records.first()?.variable.clone();
    if rule.one_field {
        return Some((first, false));
    }
    let mut unknown = false;
    for (n, record) in records.iter().enumerate().skip(1).rev() {
        // Each condition can look at what the one before it matched.
        let (mut name, mut back) = (record.variable.as_str(), 0);
        while let Some(rest) = name.strip_prefix("MATCHED_VARS:").or_else(|| name.strip_prefix("MATCHED_VARS_NAMES:")) {
            (name, back) = (rest, back + 1);
        }
        if back == n {
            return Some((name.to_string(), false));
        }
        // These are about the last match, not the first.
        unknown |= n == 1 && matches!(name, "MATCHED_VAR" | "MATCHED_VAR_NAME");
        let Some(key) = name.strip_prefix("TX:") else { continue };
        unknown |= n == 1 && rule.captures && key.len() == 1 && key.as_bytes()[0].is_ascii_digit();
        for stored in rule.stored.iter().filter(|s| s.key.is_match(key)) {
            match stored.field(rule, key, &record.value) {
                Some(field) => return Some((field, true)),
                None => unknown = true,
            }
        }
    }
    (!unknown).then_some((first, false))
}

/// `target` as the request spells it: the engine stores it in lower case, but
/// an exception for `ARGS:note` leaves `Note` on. None if the request has it in
/// more than one way, or in none that is found.
fn as_sent(req: &Request, target: &str) -> Option<String> {
    let (collection, member) = target.split_once(':')?;
    // The engine reads these in any case.
    if collection.starts_with("REQUEST_HEADERS") {
        return Some(target.to_string());
    }
    let uri = req.get("uri").unwrap_or_default();
    let cookies = req.headers.get("cookie").into_iter().flatten().map(|c| Cow::Borrowed(c.as_str()));
    let sent: Vec<Cow<str>> = [Cow::Borrowed(uri), String::from_utf8_lossy(&req.body)].into_iter().chain(cookies).collect();
    let decoded: Vec<String> = sent.iter().filter(|t| t.contains('%') || t.contains('+')).map(|t| super::rules::url_decode(t)).collect();
    let texts: Vec<&str> = sent.iter().map(|t| &**t).chain(decoded.iter().map(String::as_str)).collect();
    if let Some(name) = spelling(&texts, member) {
        return Some(format!("{collection}:{name}"));
    }
    // A field in JSON has the names of those around it: `json.user.note`.
    let path = member.strip_prefix("json.")?;
    let names: Option<Vec<_>> = path.split('.').map(|name| spelling(&texts, name)).collect();
    Some(format!("{collection}:json.{}", names?.join(".")))
}

/// How the texts write a name, if all of them do so in one way.
fn spelling<'a>(texts: &[&'a str], name: &'a str) -> Option<&'a str> {
    if !name.bytes().any(|b| b.is_ascii_alphabetic()) {
        return Some(name);
    }
    let found = Regex::new(&format!(r#"(?i-u:(?:^|[?&;\s"'])({})["'=])"#, regex::escape(name))).ok()?;
    let mut ways = texts.iter().flat_map(|t| found.captures_iter(t)).filter_map(|c| c.get(1)).map(|m| m.as_str());
    let first = ways.next()?;
    ways.all(|w| w == first).then_some(first)
}

/// Whether a CRS rule only adds up the scores of the others: it denies, but
/// does not say for what. `_CRS_ANOMALY_PREFIXES` in waf_metrics.py.
fn only_scores(id: &str) -> bool {
    id.len() == 6 && ["949", "959", "980"].iter().any(|p| id.starts_with(p))
}

/// Whether a phase is about the response. What is odd about a request is no
/// reason to deny its page.
fn of_response(phase: Phase) -> bool {
    phase > Phase::RequestBody
}

impl Denial {
    /// `phase` is that of the rule that denies.
    fn new(p: &Profile, tx: &Transaction, phase: Phase, rule_id: &str, severity: Option<u8>, reason: Option<&str>) -> Self {
        // First the rule itself, as one with `nolog` has no message.
        let logged = tx.messages().iter().filter_map(|m| Some((m.rule_id.as_deref()?, m.severity, m.msg.as_deref())));
        let same_side = |id: &str| p.ids.get(id).is_none_or(|r| of_response(r.phase) == of_response(phase));
        let mut rules: Vec<(&str, Option<u8>, Option<&str>)> = Vec::new();
        for rule in std::iter::once((rule_id, severity, reason)).chain(logged) {
            let named = rules.iter().any(|(id, ..)| *id == rule.0);
            if !named && !only_scores(rule.0) && same_side(rule.0) {
                rules.push(rule);
            }
        }
        rules.sort_by_key(|(id, severity, _)| (*id != rule_id, severity.unwrap_or(u8::MAX)));
        let cut = |m: &str| m.chars().take(LOGGED_MSG_CHARS).collect::<String>();
        let side = if of_response(phase) { Stream::Response } else { Stream::Request };
        Denial {
            rule_id: rule_id.to_string(),
            reason: reason.map(cut),
            score: threshold_of(tx, side).map(|from| (score_of(tx, None, side), from)),
            noticed: false,
            rules: rules
                .into_iter()
                .take(LOGGED_RULES)
                .map(|(id, severity, msg)| {
                    let (target, any_case) = target_of(p, tx, id).unzip();
                    LoggedRule {
                        rule_id: id.to_string(),
                        severity: severity.map(|s| Severity::from(s).name().to_string()),
                        msg: msg.map(cut),
                        target,
                        any_case: any_case.unwrap_or_default(),
                    }
                })
                .collect(),
        }
    }

    /// What the rules would have denied if the engine were On. The engine
    /// itself says nothing about it.
    fn waived(p: &Profile, tx: &Transaction, stream: Stream) -> Option<Self> {
        // While it is On, a rule that denies has denied.
        if enforces(tx) || p.never_denies {
            return None;
        }
        Self::of_first(p, tx, stream, |_, rule| rule.denies)
    }

    /// What the rules that only `detect` would have denied. It names no other
    /// rules: with this one On, the engine would not have come to them.
    fn detected(p: &Profile, tx: &Transaction, stream: Stream, detect: &HashSet<String>) -> Option<Self> {
        // Hardly a request has a message, but many match rules without one.
        if !tx.messages().iter().any(|m| m.rule_id.as_ref().is_some_and(|id| detect.contains(id))) {
            return None;
        }
        let mut denial = Self::of_first(p, tx, stream, |id, _| detect.contains(id))?;
        denial.rules.retain(|r| detect.contains(&r.rule_id));
        Some(denial)
    }

    /// Rules that matched and deny nothing: the score is not reached, or they
    /// only log. An exception can be due before it is.
    fn noticed(p: &Profile, tx: &Transaction, stream: Stream, limit: &PerSecond) -> Option<Self> {
        let logged: Vec<&str> =
            tx.messages().iter().filter_map(|m| m.rule_id.as_deref()).filter(|id| !only_scores(id)).collect();
        if logged.is_empty() {
            return None;
        }
        let first = Self::first(p, tx, stream, |id, _| logged.contains(&id))?;
        // Before the work that is only for the log.
        limit.take().then(|| Denial { noticed: true, ..Self::of(p, tx, first) })
    }

    /// The denial by the first rule that matched and `denies`.
    fn of_first(
        p: &Profile,
        tx: &Transaction,
        stream: Stream,
        denies: impl Fn(&str, &IdRule) -> bool,
    ) -> Option<Self> {
        Self::first(p, tx, stream, denies).map(|first| Self::of(p, tx, first))
    }

    fn first<'t>(
        p: &Profile,
        tx: &'t Transaction,
        stream: Stream,
        denies: impl Fn(&str, &IdRule) -> bool,
    ) -> Option<(&'t str, Phase)> {
        let mut allowed: Option<(Phase, AllowScope)> = None;
        tx.matched_rules().iter().find_map(|id| {
            let rule = p.ids.get(id.as_str())?;
            // An `allow` does nothing under DetectionOnly either.
            if let (Some(scope), None) = (rule.allow, allowed) {
                allowed = Some((rule.phase, scope));
            }
            let let_through = allowed.is_some_and(|(from, scope)| from == rule.phase || scope.covers(rule.phase));
            // The event of the request has said this about the request.
            let said = stream == Stream::Response && !of_response(rule.phase);
            (denies(id, rule) && !let_through && !said).then_some((id.as_str(), rule.phase))
        })
    }

    fn of(p: &Profile, tx: &Transaction, (id, phase): (&str, Phase)) -> Self {
        let own = tx.messages().iter().find(|m| m.rule_id.as_deref() == Some(id));
        Denial::new(p, tx, phase, id, own.and_then(|m| m.severity), own.and_then(|m| m.msg.as_deref()))
    }

    fn put(mut self, v: &mut Verdict, req: &Request) {
        for rule in self.rules.iter_mut().filter(|r| r.any_case) {
            rule.target = rule.target.take().and_then(|t| as_sent(req, &t));
        }
        // Strings only: this cannot fail.
        v.vars.push((DENIAL.into(), serde_json::to_string(&self).unwrap_or_default().into()));
    }
}

/// Take the [`Denial`] out of a verdict; None if no rule denies.
pub fn take_denial(v: &mut Verdict) -> Option<Denial> {
    let at = v.vars.iter().position(|(k, _)| k == DENIAL)?;
    serde_json::from_str(&v.vars.remove(at).1).ok()
}

/// Whether there is something to log about a verdict that lets through: it
/// would be a denial with the engine On, or rules matched all the same.
pub fn is_waived(v: &Verdict) -> bool {
    v.action == "allow" && v.vars.iter().any(|(k, _)| k == DENIAL)
}

/// What the access log shows as the WAF's action.
pub fn set_waf_action(v: &mut Verdict, action: &'static str) {
    v.vars.retain(|(k, _)| k != "waf_action");
    v.vars.push(("waf_action".into(), action.into()));
}

/// The WAF's own fail-closed checks of an `http-request` stream after
/// phase 1 answered nothing: `Err` names the own 403, `Ok` what is
/// left. A trimmed head is denied as [`head_enforced`] says. A truncated
/// body is denied when [`enforces`], unless an [`allowed`] leaves phase
/// 2 unevaluated; not enforcing, its reason is waived and phase 2 scores
/// the prefix, as it does when `prefix_is_enough`.
fn own_checks(
    p: &Profile,
    tx: &Transaction,
    req: &Request,
    prefix_is_enough: bool,
) -> Result<Checked, &'static str> {
    let mut body_waived = None;
    if req.headers_truncated && p.head_enforced {
        return Err(HEADERS_TRUNCATED);
    }
    let allow_waives_body =
        !req.headers_truncated && req.body_truncated && allowed(p, tx, Phase::RequestBody);
    let prefix_checked = req.body_truncated && !allow_waives_body && prefix_is_enough;
    if req.body_truncated && !allow_waives_body && !prefix_checked {
        if enforces(tx) {
            return Err(TRUNCATED);
        }
        waive(&mut body_waived, TRUNCATED);
    }
    Ok(Checked {
        head_waived: req.headers_truncated,
        body_waived,
        allow_waives_body,
        prefix_checked,
    })
}

/// Whether the engine mode in force — `SecRuleEngine`, or a
/// `ctl:ruleEngine` of a rule run so far — is On.
fn enforces(tx: &Transaction) -> bool {
    tx.engine_mode() == RuleEngineMode::On
}

/// Whether the engine was On during `phase`, the body phase just run.
fn enforced_in(p: &Profile, tx: &Transaction, phase: Phase) -> bool {
    enforces(tx)
        || p.idless_engine_on & bit(phase) != 0
        || tx.matched_rules().iter().any(|id| {
            p.engine_on
                .get(id.as_str())
                .is_some_and(|m| m & bit(phase) != 0)
        })
}

fn bit(phase: Phase) -> u8 {
    1 << phase.number()
}

/// Whether a truncated head (`headers-truncated`) is the WAF's own 403.
/// The configured `SecRuleEngine` decides: On denies, Off runs nothing,
/// and DetectionOnly denies nothing unless a request-phase rule carries
/// `ctl:ruleEngine=On`.
fn head_enforced(waf: &ModSecurity) -> bool {
    let set = waf.ruleset();
    match set.engine_mode() {
        RuleEngineMode::On => true,
        RuleEngineMode::Off => false,
        RuleEngineMode::DetectionOnly => [Phase::RequestHeaders, Phase::RequestBody]
            .into_iter()
            .flat_map(|p| set.rules_for_phase(p))
            .any(|r| {
                carries_ctl(r, |c| {
                    matches!(c, CtlDirective::RuleEngine(RuleEngineMode::On))
                })
            }),
    }
}

/// Whether the engine mode in force is not Off: under Off no rule runs,
/// so a body is neither decoded nor handed over.
fn runs(tx: &Transaction) -> bool {
    tx.engine_mode() != RuleEngineMode::Off
}

/// Whether an `allow` leaves `phase` unevaluated. Fails closed (false)
/// when the lookup is ambiguous.
fn allowed(p: &Profile, tx: &Transaction, phase: Phase) -> bool {
    if !enforces(tx) {
        return false;
    }
    let Some(last) = tx.matched_rules().last() else {
        return false;
    };
    if p.idless_engine_ctl.is_some_and(|q| q < phase) {
        return false;
    }
    let Some(r) = p.ids.get(last.as_str()) else {
        return false;
    };
    r.phase < phase
        && r.again.is_none_or(|q| q >= phase)
        && r.allow.is_some_and(|a| a.covers(phase))
}

/// Whether phase 4 gets the response body: it has one, the replay and
/// phase 3 denied nothing, the mode in force is not Off, the library
/// keeps it, and no [`allowed`] of phases 1-3 leaves phase 4 unevaluated.
fn phase4_gets_body(p: &Profile, tx: &Transaction, req: &Request, ct: &str) -> bool {
    !req.body.is_empty()
        && tx.intervention().is_none()
        && runs(tx)
        && keeps_response_body(&p.waf, ct)
        && !(coded(req) && allowed(p, tx, Phase::ResponseBody))
}

/// Whether there can have been a body to the request that `req` is the response to.
fn may_have_had_body(req: &Request) -> bool {
    let announced = |(k, v): &(_, Value)| {
        let k: &str = AsRef::<str>::as_ref(k);
        k.eq_ignore_ascii_case("transfer-encoding")
            || (k.eq_ignore_ascii_case("content-length") && !matches!(v, Value::Str(n) if n.trim() == "0"))
    };
    let headers = match req.fields.get("req-headers") {
        Some(Value::Kvl(headers)) => headers.as_slice(),
        _ => &[],
    };
    !matches!(req.get("method").unwrap_or("GET"), "GET" | "HEAD") || headers.iter().any(announced)
}

/// The Content-Type of a response. Angie sends it in a NOTIFY field of its
/// own, not in `headers`.
fn response_type(req: &Request) -> Option<&str> {
    match req.headers.get("content-type") {
        Some(vs) => vs.last().map(Text::as_str),
        None => req.get("content-type"),
    }
}

/// Whether phase 4 gets the response body of Content-Type `ct`.
fn keeps_response_body(waf: &ModSecurity, ct: &str) -> bool {
    let c = waf.ruleset().body_config();
    let media = ct.split(';').next().unwrap_or("").trim();
    c.response_access
        && (c.response_mime_types.is_empty()
            || c.response_mime_types
                .iter()
                .any(|t| t.eq_ignore_ascii_case(media)))
}

fn carries_ctl(r: &CompiledRule, f: impl Fn(&CtlDirective) -> bool) -> bool {
    r.on_match
        .control_ops
        .iter()
        .any(|c| f(&CtlDirective::parse(c)))
}

fn waive(waived: &mut Option<Cow<'static, str>>, reason: impl Into<Cow<'static, str>>) {
    if waived.is_none() {
        *waived = Some(reason.into());
    }
}

/// Whether the body is a file or the like: it has a NUL byte, which text has
/// not, and a type that nobody reads fields from.
fn is_binary(req: &Request) -> bool {
    let ct = req.header("content-type").unwrap_or("").to_ascii_lowercase();
    !["x-www-form-urlencoded", "multipart/", "json", "xml"].iter().any(|t| ct.contains(t)) && req.body.contains(&0)
}

/// Whether the message names a `content-encoding` to decode.
fn coded(req: &Request) -> bool {
    req.headers.get("content-encoding").is_some_and(|vs| {
        vs.iter().any(|v| {
            let t = v.trim();
            !(t.is_empty() || t.eq_ignore_ascii_case("identity"))
        })
    })
}

/// The body to inspect: as received when it names no coding, else
/// decoded up to `max` and whether `max` cut it.
fn decode(req: &Request, max: usize) -> Result<(Cow<'_, [u8]>, bool), String> {
    if !coded(req) {
        return Ok((Cow::Borrowed(req.body.as_slice()), false));
    }
    match req.decoded_prefix(max) {
        Ok((plain, cut)) => Ok((Cow::Owned(plain), cut)),
        Err(e) => Err(format!("waf: {e}")),
    }
}

/// The anomaly score a decision reports. CRS v4 fills `TX:anomaly_score`
/// only in phase 5, which this agent does not run; what its blocking
/// checks compare is `TX:blocking_inbound_anomaly_score` (phases 1-2)
/// and `TX:blocking_outbound_anomaly_score` (phases 3-4). A rule set
/// without them keeps `TX:anomaly_score`.
fn score_of(tx: &Transaction, phase: Option<u8>, stream: Stream) -> i64 {
    let inbound = phase.map_or(stream == Stream::Request, |p| p <= 2);
    let name = if inbound {
        "blocking_inbound_anomaly_score"
    } else {
        "blocking_outbound_anomaly_score"
    };
    tx.tx()
        .values(name)
        .first()
        .and_then(|v| v.parse().ok())
        .unwrap_or_else(|| i64::from(tx.anomaly_score()))
}

/// The score from which on the CRS denies. None without the CRS.
fn threshold_of(tx: &Transaction, stream: Stream) -> Option<i64> {
    let name = match stream {
        Stream::Request => "inbound_anomaly_score_threshold",
        Stream::Response => "outbound_anomaly_score_threshold",
    };
    tx.tx().values(name).first()?.parse().ok()
}

/// Read a var out of the NOTIFY `vars` KVL (config-bound, not
/// client-controlled — same semantics as crs_waf's var_of).
fn req_var<'a>(req: &'a Request, name: &str) -> Option<&'a str> {
    if let Some(Value::Kvl(pairs)) = req.fields.get("vars") {
        for (k, v) in pairs {
            if k == name {
                if let Value::Str(s) = v {
                    return Some(s);
                }
            }
        }
    }
    None
}

fn u16_of(req: &Request, name: &str) -> u16 {
    match req.fields.get(name) {
        Some(Value::Uint(u)) => *u as u16,
        Some(Value::Int(i)) => *i as u16,
        _ => 0,
    }
}

/// RESPONSE_PROTOCOL as the ModSecurity-nginx connector passes it:
/// nginx answers every HTTP/1.x request with HTTP/1.1, HTTP/2 and
/// HTTP/3 requests with their own version.
fn response_protocol(req: &Request) -> &'static str {
    match req.get("http-version") {
        Some("2.0") | Some("2") => "HTTP 2.0",
        Some("3.0") | Some("3") => "HTTP 3.0",
        _ => "HTTP 1.1",
    }
}

/// `http-version` is "1.0"/"1.1"/"2.0"/"3.0"; modsec wants a protocol
/// string.
fn protocol(req: &Request) -> String {
    match req.get("http-version") {
        Some(v) if v.starts_with("HTTP/") => v.to_string(),
        Some(v) => format!("HTTP/{v}"),
        None => "HTTP/1.1".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{PolicyBundle, WafProfile};

    fn waf_with(engine: &str) -> Waf {
        let mut bundle = PolicyBundle {
            waf_default_profile: Some("default".into()),
            ..Default::default()
        };
        bundle.waf_profiles.insert(
            "default".into(),
            WafProfile {
                directives: Some(format!("SecRuleEngine {engine}\n")),
                ..Default::default()
            },
        );
        Waf::load(&bundle).expect("profile loads")
    }

    fn req() -> Request {
        let mut r = Request {
            msg: "http-request".into(),
            ..Default::default()
        };
        r.fields.insert("method".into(), Value::Str("GET".into()));
        r.fields.insert("uri".into(), Value::Str("/".into()));
        r
    }

    #[test]
    fn truncated_headers_deny_when_engine_on() {
        let waf = waf_with("On");
        let mut r = req();
        r.headers_truncated = true;
        let v = waf.early(&r).expect("own deny");
        assert_eq!(v.action, "deny");
        assert_eq!(v.reason.as_deref(), Some(HEADERS_TRUNCATED));
        let v = waf.evaluate(&r);
        assert_eq!(v.action, "deny");
    }

    #[test]
    fn switched_off_answers_as_the_engine_would() {
        // Not even a rule that would switch it on.
        let waf = waf_with(
            "Off\nSecAction \"id:1,phase:1,pass,nolog,ctl:ruleEngine=On,setvar:tx.anomaly_score=7\"\n\
             SecRule REQUEST_URI \"@contains x\" \"id:2,phase:1,deny,status:403\"",
        );
        let engine = &waf.engines["default"];
        assert!(engine.off);
        let mut r = req();
        r.fields.insert("uri".into(), Value::Str("/x?a=<script>".into()));
        r.headers.insert("content-type".into(), vec!["application/json".into()]);
        r.body = b"{broken".to_vec();
        assert_eq!(format!("{:?}", waf.evaluate(&r)), format!("{:?}", waf.handle_request(engine, &r, "default")));
        r.body_truncated = true;
        let cut = waf.evaluate(&r);
        assert_eq!(cut.reason.as_deref(), Some(TRUNCATED));
        assert_eq!(format!("{cut:?}"), format!("{:?}", waf.handle_request(engine, &r, "default")));
        r.body_truncated = false;
        r.msg = "http-response".into();
        r.fields.insert("status".into(), Value::Uint(500));
        assert_eq!(format!("{:?}", waf.evaluate(&r)), format!("{:?}", waf.handle_response(engine, &r, "default")));
        assert!(!waf_with("DetectionOnly").engines["default"].off);
    }

    #[test]
    fn truncated_headers_pass_under_detection_only() {
        let waf = waf_with("DetectionOnly");
        let mut r = req();
        r.headers_truncated = true;
        assert!(waf.early(&r).is_none());
        let v = waf.evaluate(&r);
        assert_eq!(v.action, "allow");
        assert_eq!(v.reason.as_deref(), Some(HEADERS_TRUNCATED));
    }

    #[test]
    fn the_start_of_a_longer_body_is_enough_where_the_profile_says_so() {
        let load = |engine: &str| {
            let mut bundle = PolicyBundle::default();
            for (name, body_prefix) in [("whole", None), ("uploads", Some(8))] {
                let directives = format!(
                    "SecRequestBodyAccess On\n\
                     SecRule ARGS \"@contains evil\" \"id:1,phase:2,deny,status:403\"\n\
                     SecRuleEngine {engine}"
                );
                bundle.waf_profiles.insert(
                    name.into(),
                    WafProfile { directives: Some(directives), body_prefix, ..Default::default() },
                );
            }
            Waf::load(&bundle).expect("profiles load")
        };
        let cut = |profile: &str, body: &str| {
            let mut r = req();
            r.fields.insert(
                "vars".into(),
                Value::Kvl(vec![("waf_profile".into(), Value::Str(profile.to_string().into()))]),
            );
            r.headers
                .insert("content-type".into(), vec!["application/x-www-form-urlencoded".into()]);
            r.body = body.as_bytes().to_vec();
            r.body_truncated = true;
            r
        };
        let waf = load("On");
        // They share one engine: the switch is not part of it.
        assert!(Arc::ptr_eq(&waf.engines["whole"], &waf.engines["uploads"]));
        let answer = |profile: &str, body: &str| {
            let v = waf.evaluate(&cut(profile, body));
            (v.action.to_string(), v.reason.unwrap_or_default())
        };
        let is = |action: &str, reason: &str| (action.to_string(), reason.to_string());
        assert_eq!(answer("uploads", "a=1&b=22"), is("allow", PREFIX_CHECKED));
        assert_eq!(answer("uploads", "a=evil&b=2").0, "deny");
        assert_eq!(answer("whole", "a=1&b=22"), is("deny", TRUNCATED));
        // Less than Angie sends of a longer body: it is cut for another reason.
        assert_eq!(answer("uploads", "a=1&b=2"), is("deny", TRUNCATED));
        assert_eq!(answer("uploads", ""), is("deny", TRUNCATED));
        // Announced, and still to come.
        assert!(waf.early(&cut("uploads", "")).is_none());
        assert_eq!(waf.early(&cut("whole", "")).unwrap().reason.as_deref(), Some(TRUNCATED));
        // A cut head is another matter.
        let mut r = cut("uploads", "a=1&b=22");
        r.headers_truncated = true;
        assert_eq!(waf.evaluate(&r).reason.as_deref(), Some(HEADERS_TRUNCATED));

        let waf = load("DetectionOnly");
        let v = waf.evaluate(&cut("uploads", "a=evil&b=2"));
        assert_eq!((v.action.as_str(), v.reason.as_deref()), ("allow", Some(PREFIX_CHECKED)));
        assert!(v.vars.iter().any(|(k, id)| k == "waf_rule_id" && id == "1"));
    }

    /// Fields are looked for in everything that may be text, in files not.
    #[test]
    fn a_file_is_checked_as_a_whole_and_not_as_form_fields() {
        let rules = r#"SecRuleEngine On
SecRequestBodyAccess On
SecRule ARGS "@streq evil" "id:1,phase:2,deny,status:403"
SecRule REQUEST_BODY "@contains worse" "id:2,phase:2,deny,status:406""#;
        let mut bundle = PolicyBundle::default();
        bundle.waf_profiles.insert(
            "p".into(),
            WafProfile { directives: Some(rules.into()), ..Default::default() },
        );
        bundle.waf_default_profile = Some("p".into());
        let waf = Waf::load_strict(&bundle).unwrap();
        let status = |ct: Option<&str>, body: &[u8]| {
            let mut r = req();
            if let Some(ct) = ct {
                r.headers.insert("content-type".into(), vec![ct.to_string().into()]);
            }
            r.body = body.to_vec();
            let v = waf.evaluate(&r);
            let matched = v.vars.iter().any(|(k, _)| k == "waf_rules");
            assert_eq!(matched, v.action == "deny", "{:?}", v.vars);
            v.status.unwrap_or(200)
        };
        let (field, file) = (b"a=1&b=evil&c=2".as_slice(), b"\0a=1&b=evil&c=2".as_slice());
        for ct in [Some("application/octet-stream"), Some("image/png"), Some("text/plain"), None] {
            assert_eq!(status(ct, field), 403, "{ct:?}");
            assert_eq!(status(ct, file), 200, "{ct:?}");
            assert_eq!(status(ct, b"\0 worse"), 406, "{ct:?}");
        }
        assert_eq!(status(Some("application/x-www-form-urlencoded"), file), 403);
    }

    #[test]
    fn truncated_body_denies_when_engine_on() {
        let waf = waf_with("On");
        let mut r = req();
        r.body_truncated = true;
        let v = waf.evaluate(&r);
        assert_eq!(v.action, "deny");
        assert_eq!(v.reason.as_deref(), Some(TRUNCATED));
    }
}
