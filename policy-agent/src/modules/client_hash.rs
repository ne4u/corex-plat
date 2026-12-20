//! Page Protect client-side asset hashing.
//!
//! The beacon POSTs `{cxid, proof, items:[{u, h, n}]}` to the query path.
//! Each report from a verified cxid adds the reporter's network bucket
//! (IPv4 /24, IPv6 /48) to a per-(hash, url) HyperLogLog in Valkey. A hash
//! the backend does not already hold, reported from at least
//! `min_reporters` distinct buckets, earns exactly one client (`SET NX`
//! claim) a signed upload ticket, returned in the `x-cx-want` response
//! header. Uploads must match the ticket's hash, size and source IP; the
//! agent re-hashes the body and stages it in Valkey for the backend ingest
//! worker. Unknown or uncorroborated hashes never get a ticket, so random
//! or per-user content is never requested.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Digest, Sha256};

use crate::config::ClientHashCfg;
use crate::modules::state::ValkeyClient;

type HmacSha256 = Hmac<Sha256>;

pub(crate) const MAX_ITEMS: usize = 50;
pub(crate) const MAX_URL_LEN: usize = 2048;
/// One uploader per hash for this long; the backend clears it on ingest.
const CLAIM_TTL_SECS: u64 = 600;
pub(crate) const TICKET_TTL_SECS: u64 = 300;
/// Reporter sets and url-key → url mappings expire after this.
const OBS_TTL_SECS: u64 = 7 * 86_400;
/// Bounds on what reports can create in the shared Valkey (which runs
/// `noeviction`): distinct reported URLs, distinct (hash, url) reporter
/// sets, and the backend-drained queues. Reports past a cap are dropped
/// and not acknowledged, so browsers retry them later.
pub(crate) const MAX_URL_KEYS: usize = 10_000;
pub(crate) const MAX_PAIRS: usize = 50_000;
const MAX_PENDING_OBS: u64 = 50_000;
const MAX_UPLOAD_QUEUE: u64 = 1_000;
/// Total bytes of staged upload bodies; the backend releases its share as
/// it ingests, and entries past their stage TTL are reclaimed on the next
/// upload.
pub(crate) const MAX_STAGED_BYTES: u64 = 32 * 1024 * 1024;
/// Upload tickets across all reporters, per hour.
pub(crate) const MAX_TICKETS_PER_HOUR: u32 = 200;
const UPLOAD_STAGE_TTL_SECS: u64 = 3_600;
const DEFAULT_MIN_REPORTERS: u32 = 3;
const DEFAULT_TICKETS_PER_HOUR: u32 = 20;
const DEFAULT_QUERIES_PER_HOUR: u32 = 120;

pub(crate) const WANT_HEADER: &str = "x-cx-want";
/// One `1`/`0` per submitted item: whether the report was recorded.
pub(crate) const ACK_HEADER: &str = "x-cx-ack";
pub(crate) const TICKET_HEADER: &str = "x-cx-ticket";
pub(crate) const CONTENT_TYPE_HEADER: &str = "x-cx-ct";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReportItem {
    pub url: String,
    pub url_key: String,
    pub hash: String,
    pub size: u64,
    /// Position in the submitted `items` array.
    pub idx: usize,
}

#[derive(Debug)]
pub(crate) struct QueryBody {
    pub cxid: String,
    pub proof: String,
    pub items: Vec<ReportItem>,
    /// Items considered from the request (invalid ones are dropped from `items`).
    pub submitted: usize,
}

/// `(hash, url_key, size)` granted an upload ticket.
pub(crate) type Grant = (String, String, u64);

/// Result of a recorded report batch.
#[derive(Debug, Default)]
pub(crate) struct ReportOutcome {
    /// Parallel to the parsed `QueryBody::items`.
    pub accepted: Vec<bool>,
    pub grants: Vec<Grant>,
}

impl ReportOutcome {
    /// One char per submitted item; items dropped at parse are `0`.
    pub(crate) fn ack(&self, items: &[ReportItem], submitted: usize) -> String {
        let mut out = vec![b'0'; submitted];
        for (it, ok) in items.iter().zip(&self.accepted) {
            if *ok && it.idx < submitted {
                out[it.idx] = b'1';
            }
        }
        String::from_utf8(out).unwrap_or_default()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TicketClaims {
    pub hash: String,
    pub url_key: String,
    pub size: u64,
}

pub(crate) fn min_reporters(cfg: &ClientHashCfg) -> u32 {
    if cfg.min_reporters == 0 {
        DEFAULT_MIN_REPORTERS
    } else {
        cfg.min_reporters
    }
}

fn tickets_per_hour(cfg: &ClientHashCfg) -> u32 {
    if cfg.tickets_per_ip_per_hour == 0 {
        DEFAULT_TICKETS_PER_HOUR
    } else {
        cfg.tickets_per_ip_per_hour
    }
}

fn queries_per_hour(cfg: &ClientHashCfg) -> u32 {
    if cfg.queries_per_ip_per_hour == 0 {
        DEFAULT_QUERIES_PER_HOUR
    } else {
        cfg.queries_per_ip_per_hour
    }
}

pub(crate) fn is_sha256_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn is_url_key(s: &str) -> bool {
    s.len() == 16 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// First 16 hex chars of SHA-256(url) — compact, header-safe url id.
pub(crate) fn url_key(url: &str) -> String {
    Sha256::digest(url.as_bytes())
        .iter()
        .take(8)
        .map(|b| format!("{b:02x}"))
        .collect()
}

pub(crate) fn sha256_hex(body: &[u8]) -> String {
    Sha256::digest(body)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Corroboration bucket: a /24 (IPv4) or /48 (IPv6) counts once, so one
/// host or small range cannot reach `min_reporters` alone.
pub(crate) fn net_bucket(ip: IpAddr) -> String {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            format!("4:{}.{}.{}", o[0], o[1], o[2])
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return net_bucket(IpAddr::V4(v4));
            }
            let s = v6.segments();
            format!("6:{:x}:{:x}:{:x}", s[0], s[1], s[2])
        }
    }
}

pub(crate) fn parse_query_body(body: &[u8]) -> Option<QueryBody> {
    let j: serde_json::Value = serde_json::from_slice(body).ok()?;
    let cxid = j.get("cxid")?.as_str()?.to_string();
    let proof = j.get("proof")?.as_str()?.to_string();
    let raw = j.get("items")?.as_array()?;
    let mut items = Vec::new();
    let submitted = raw.len().min(MAX_ITEMS);
    for (idx, it) in raw.iter().take(MAX_ITEMS).enumerate() {
        let Some(url) = it.get("u").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(hash) = it.get("h").and_then(|v| v.as_str()) else {
            continue;
        };
        let size = it.get("n").and_then(|v| v.as_u64()).unwrap_or(0);
        if url.len() > MAX_URL_LEN
            || !(url.starts_with("https://") || url.starts_with("http://"))
            || url.bytes().any(|b| b.is_ascii_control())
        {
            continue;
        }
        let hash = hash.to_ascii_lowercase();
        if !is_sha256_hex(&hash) || size == 0 {
            continue;
        }
        if items
            .iter()
            .any(|i: &ReportItem| i.url == url && i.hash == hash)
        {
            continue;
        }
        items.push(ReportItem {
            url: url.to_string(),
            url_key: url_key(url),
            hash,
            size,
            idx,
        });
    }
    Some(QueryBody {
        cxid,
        proof,
        items,
        submitted,
    })
}

fn ticket_mac(key: &str, hash: &str, url_key: &str, size: u64, ip: IpAddr, exp: u64) -> [u8; 16] {
    let mut mac = HmacSha256::new_from_slice(key.as_bytes())
        .unwrap_or_else(|_| HmacSha256::new_from_slice(&[0u8; 32]).expect("hmac"));
    mac.update(b"upload|");
    mac.update(hash.as_bytes());
    mac.update(b"|");
    mac.update(url_key.as_bytes());
    mac.update(b"|");
    mac.update(size.to_string().as_bytes());
    mac.update(b"|");
    mac.update(ip.to_string().as_bytes());
    mac.update(b"|");
    mac.update(exp.to_string().as_bytes());
    let full = mac.finalize().into_bytes();
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

pub(crate) fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `<hash>.<url_key>.<size>.<exp>.<b64 mac>` — opaque to the client except
/// the leading hash, which tells it which resource to upload.
pub(crate) fn mint_ticket(key: &str, grant: &Grant, ip: IpAddr, now: u64) -> String {
    let (hash, uk, size) = grant;
    let exp = now + TICKET_TTL_SECS;
    let mac = ticket_mac(key, hash, uk, *size, ip, exp);
    format!("{hash}.{uk}.{size}.{exp}.{}", URL_SAFE_NO_PAD.encode(mac))
}

pub(crate) fn verify_ticket(key: &str, token: &str, ip: IpAddr, now: u64) -> Option<TicketClaims> {
    if key.is_empty() {
        return None;
    }
    let mut parts = token.trim().split('.');
    let hash = parts.next()?;
    let uk = parts.next()?;
    let size: u64 = parts.next()?.parse().ok()?;
    let exp: u64 = parts.next()?.parse().ok()?;
    let mac = URL_SAFE_NO_PAD.decode(parts.next()?).ok()?;
    if parts.next().is_some() || !is_sha256_hex(hash) || !is_url_key(uk) || now > exp {
        return None;
    }
    let expected = ticket_mac(key, hash, uk, size, ip, exp);
    if !super::page_protect::constant_time_eq(&mac, &expected) {
        return None;
    }
    Some(TicketClaims {
        hash: hash.to_string(),
        url_key: uk.to_string(),
        size,
    })
}

/// Keeps only printable ASCII so the staged metadata stays well-formed.
pub(crate) fn sanitize_content_type(ct: Option<String>) -> String {
    ct.unwrap_or_default()
        .chars()
        .filter(|c| c.is_ascii_graphic() || *c == ' ')
        .take(128)
        .collect()
}

/// Atomic report + grant. ARGV: ip, bucket, min_reporters, per-network
/// ticket quota, per-IP query quota, claim TTL, observation TTL, pending-obs
/// cap, now, URL cap, pair cap, global ticket quota, then
/// `(url_key, hash, url, uploadable)` quads. Returns `[ack, hash, url_key, ...]`
/// for granted claims, or `{-1}` when the IP is over its query quota.
/// Tickets are only granted for URL keys in the backend-published `pp:inv`.
const REPORT_LUA: &str = r#"
local ip, bucket = ARGV[1], ARGV[2]
local minrep = tonumber(ARGV[3])
local tquota = tonumber(ARGV[4])
local qquota = tonumber(ARGV[5])
local claim_ttl = tonumber(ARGV[6])
local obs_ttl = tonumber(ARGV[7])
local max_obs = tonumber(ARGV[8])
local now = tonumber(ARGV[9])
local max_urls = tonumber(ARGV[10])
local max_pairs = tonumber(ARGV[11])
local gquota = tonumber(ARGV[12])
local qk = 'pp:qrate:' .. ip
local q = redis.call('INCR', qk)
if q == 1 then redis.call('EXPIRE', qk, 3600) end
if q > qquota then return {-1} end
-- Ticket quotas follow the corroboration granularity (network bucket), so
-- an address pool inside one network cannot multiply them.
local tk = 'pp:trate:' .. bucket
local gk = 'pp:trate:all'
local acc = {}
local out = {''}
local pending = redis.call('SCARD', 'pp:obs')
redis.call('ZREMRANGEBYSCORE', 'pp:ukeys', '-inf', now - obs_ttl)
redis.call('ZREMRANGEBYSCORE', 'pp:pairs', '-inf', now - obs_ttl)
local nurls = redis.call('ZCARD', 'pp:ukeys')
local npairs = redis.call('ZCARD', 'pp:pairs')
for i = 13, #ARGV, 4 do
  local uk, h, url, uploadable = ARGV[i], ARGV[i + 1], ARGV[i + 2], ARGV[i + 3]
  local pair = h .. ':' .. uk
  local ok = true
  if not redis.call('ZSCORE', 'pp:pairs', pair) then
    local new_url = not redis.call('ZSCORE', 'pp:ukeys', uk)
    if npairs >= max_pairs or (new_url and nurls >= max_urls) then
      ok = false
    else
      npairs = npairs + 1
      if new_url then nurls = nurls + 1 end
    end
  end
  if not ok then
    table.insert(acc, '0')
  else
  table.insert(acc, '1')
  redis.call('ZADD', 'pp:pairs', now, pair)
  redis.call('ZADD', 'pp:ukeys', now, uk)
  local rep = 'pp:rep:' .. pair
  redis.call('PFADD', rep, bucket)
  redis.call('EXPIRE', rep, obs_ttl)
  redis.call('SET', 'pp:u:' .. uk, url, 'EX', obs_ttl)
  if pending < max_obs then
    pending = pending + redis.call('SADD', 'pp:obs', h .. ':' .. uk)
  end
  -- Content is only ever requested for URLs the backend inventories.
  if uploadable == '1' and redis.call('EXISTS', 'pp:known:' .. h) == 0
    and redis.call('SISMEMBER', 'pp:inv', uk) == 1 then
    if redis.call('PFCOUNT', rep) >= minrep then
      local used = tonumber(redis.call('GET', tk) or '0')
      local gused = tonumber(redis.call('GET', gk) or '0')
      if used < tquota and gused < gquota
        and redis.call('SET', 'pp:claim:' .. h, ip, 'EX', claim_ttl, 'NX') then
        local n = redis.call('INCR', tk)
        if n == 1 then redis.call('EXPIRE', tk, 3600) end
        local g = redis.call('INCR', gk)
        if g == 1 then redis.call('EXPIRE', gk, 3600) end
        table.insert(out, h)
        table.insert(out, uk)
      end
    end
  end
  end
end
out[1] = table.concat(acc)
return out
"#;

/// ARGV: hash, metadata JSON, body, stage TTL, queue cap, now, byte budget.
/// Returns 1 staged, 0 duplicate / already known, -1 queue or budget full.
///
/// Staged bytes are accounted in `pp:upbytes` with per-hash sizes in
/// `pp:upsize` and expiries in `pp:upstage`; the backend releases an entry
/// when it ingests it, and expired entries are reclaimed here.
const UPLOAD_LUA: &str = r#"
local h = ARGV[1]
local ttl = tonumber(ARGV[4])
local now = tonumber(ARGV[6])
local n = #ARGV[3]
if redis.call('EXISTS', 'pp:known:' .. h) == 1 then return 0 end
for _, old in ipairs(redis.call('ZRANGEBYSCORE', 'pp:upstage', '-inf', now)) do
  local sz = redis.call('HGET', 'pp:upsize', old)
  if sz then
    redis.call('HDEL', 'pp:upsize', old)
    redis.call('DECRBY', 'pp:upbytes', sz)
  end
  redis.call('ZREM', 'pp:upstage', old)
end
if redis.call('LLEN', 'pp:uploads') >= tonumber(ARGV[5]) then return -1 end
if tonumber(redis.call('GET', 'pp:upbytes') or '0') + n > tonumber(ARGV[7]) then return -1 end
if not redis.call('SET', 'pp:upload:' .. h, ARGV[3], 'EX', ttl, 'NX') then return 0 end
redis.call('SET', 'pp:upmeta:' .. h, ARGV[2], 'EX', ttl)
redis.call('ZADD', 'pp:upstage', now + ttl, h)
redis.call('HSET', 'pp:upsize', h, n)
redis.call('INCRBY', 'pp:upbytes', n)
redis.call('LPUSH', 'pp:uploads', h)
return 1
"#;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum StageResult {
    Staged,
    Duplicate,
    QueueFull,
    Unavailable,
}

/// Valkey in production; an in-memory mirror of the Lua semantics in tests.
#[derive(Clone)]
pub enum ClientHashStore {
    Valkey(Arc<ValkeyClient>),
    #[cfg(test)]
    Memory(Arc<mem::MemStore>),
}

impl ClientHashStore {
    /// Records the reports and returns the grants, or `None` when the
    /// store is unavailable or the IP is over its query quota.
    pub(crate) async fn report(
        &self,
        cfg: &ClientHashCfg,
        ip: IpAddr,
        items: &[ReportItem],
    ) -> Option<ReportOutcome> {
        let bucket = net_bucket(ip);
        match self {
            ClientHashStore::Valkey(client) => {
                let mut args = vec![
                    ip.to_string(),
                    bucket,
                    min_reporters(cfg).to_string(),
                    tickets_per_hour(cfg).to_string(),
                    queries_per_hour(cfg).to_string(),
                    CLAIM_TTL_SECS.to_string(),
                    OBS_TTL_SECS.to_string(),
                    MAX_PENDING_OBS.to_string(),
                    now_secs().to_string(),
                    MAX_URL_KEYS.to_string(),
                    MAX_PAIRS.to_string(),
                    MAX_TICKETS_PER_HOUR.to_string(),
                ];
                for it in items {
                    let uploadable = cfg.upload_max_bytes > 0 && it.size <= cfg.upload_max_bytes;
                    args.push(it.url_key.clone());
                    args.push(it.hash.clone());
                    args.push(it.url.clone());
                    args.push(if uploadable { "1" } else { "0" }.into());
                }
                let script = redis::Script::new(REPORT_LUA);
                let out: Vec<redis::Value> = client.invoke_script(&script, &[], &args).await?;
                if matches!(out.first(), Some(redis::Value::Int(-1))) {
                    return None;
                }
                let flat: Vec<String> = out
                    .into_iter()
                    .filter_map(|v| redis::from_redis_value::<String>(v).ok())
                    .collect();
                let (ack, rest) = flat.split_first()?;
                let accepted: Vec<bool> = ack.chars().map(|c| c == '1').collect();
                if accepted.len() != items.len() {
                    return None;
                }
                let grants = rest
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .filter_map(|c| {
                        let it = items.iter().find(|i| i.hash == c[0] && i.url_key == c[1])?;
                        Some((c[0].clone(), c[1].clone(), it.size))
                    })
                    .collect();
                Some(ReportOutcome { accepted, grants })
            }
            #[cfg(test)]
            ClientHashStore::Memory(m) => m.report(cfg, ip, &bucket, items),
        }
    }

    pub(crate) async fn stage_upload(&self, hash: &str, meta: &str, body: &[u8]) -> StageResult {
        match self {
            ClientHashStore::Valkey(client) => {
                let script = redis::Script::new(UPLOAD_LUA);
                let ttl = UPLOAD_STAGE_TTL_SECS.to_string();
                let cap = MAX_UPLOAD_QUEUE.to_string();
                let now = now_secs().to_string();
                let budget = MAX_STAGED_BYTES.to_string();
                let args: [&[u8]; 7] = [
                    hash.as_bytes(),
                    meta.as_bytes(),
                    body,
                    ttl.as_bytes(),
                    cap.as_bytes(),
                    now.as_bytes(),
                    budget.as_bytes(),
                ];
                match client.invoke_script_bin::<i64>(&script, &args).await {
                    Some(1) => StageResult::Staged,
                    Some(-1) => StageResult::QueueFull,
                    Some(_) => StageResult::Duplicate,
                    None => StageResult::Unavailable,
                }
            }
            #[cfg(test)]
            ClientHashStore::Memory(m) => m.stage(hash, body),
        }
    }
}

#[cfg(test)]
pub(crate) mod mem {
    use super::*;
    use std::collections::{HashMap, HashSet};
    use std::sync::Mutex;

    pub struct MemStore {
        pub max_pairs: usize,
        pub max_urls: usize,
        pub max_global_tickets: u32,
        pub max_staged_bytes: usize,
        /// `pp:inv`; `None` treats every URL as inventoried.
        pub inventory: Mutex<Option<HashSet<String>>>,
        pub global_tickets: Mutex<u32>,
        pub pairs: Mutex<HashSet<String>>,
        pub urls: Mutex<HashSet<String>>,
        pub known: Mutex<HashSet<String>>,
        pub reporters: Mutex<HashMap<(String, String), HashSet<String>>>,
        pub claims: Mutex<HashSet<String>>,
        pub tickets: Mutex<HashMap<String, u32>>,
        pub staged: Mutex<HashMap<String, Vec<u8>>>,
    }

    impl Default for MemStore {
        fn default() -> Self {
            Self {
                max_pairs: MAX_PAIRS,
                max_urls: MAX_URL_KEYS,
                max_global_tickets: MAX_TICKETS_PER_HOUR,
                max_staged_bytes: MAX_STAGED_BYTES as usize,
                inventory: Mutex::default(),
                global_tickets: Mutex::default(),
                pairs: Mutex::default(),
                urls: Mutex::default(),
                known: Mutex::default(),
                reporters: Mutex::default(),
                claims: Mutex::default(),
                tickets: Mutex::default(),
                staged: Mutex::default(),
            }
        }
    }

    impl MemStore {
        pub(super) fn report(
            &self,
            cfg: &ClientHashCfg,
            _ip: IpAddr,
            bucket: &str,
            items: &[ReportItem],
        ) -> Option<ReportOutcome> {
            let mut out = ReportOutcome::default();
            for it in items {
                let pair = format!("{}:{}", it.hash, it.url_key);
                {
                    let mut pairs = self.pairs.lock().unwrap();
                    let mut urls = self.urls.lock().unwrap();
                    if !pairs.contains(&pair) {
                        let new_url = !urls.contains(&it.url_key);
                        if pairs.len() >= self.max_pairs || (new_url && urls.len() >= self.max_urls)
                        {
                            out.accepted.push(false);
                            continue;
                        }
                        pairs.insert(pair);
                        urls.insert(it.url_key.clone());
                    }
                }
                out.accepted.push(true);
                let count = {
                    let mut reps = self.reporters.lock().unwrap();
                    let set = reps
                        .entry((it.hash.clone(), it.url_key.clone()))
                        .or_default();
                    set.insert(bucket.to_string());
                    set.len() as u32
                };
                let uploadable = cfg.upload_max_bytes > 0 && it.size <= cfg.upload_max_bytes;
                if !uploadable || self.known.lock().unwrap().contains(&it.hash) {
                    continue;
                }
                let inventoried = self
                    .inventory
                    .lock()
                    .unwrap()
                    .as_ref()
                    .is_none_or(|inv| inv.contains(&it.url_key));
                if !inventoried || count < min_reporters(cfg) {
                    continue;
                }
                let mut tickets = self.tickets.lock().unwrap();
                let used = tickets.entry(bucket.to_string()).or_default();
                let mut global = self.global_tickets.lock().unwrap();
                if *used >= tickets_per_hour(cfg) || *global >= self.max_global_tickets {
                    continue;
                }
                if self.claims.lock().unwrap().insert(it.hash.clone()) {
                    *used += 1;
                    *global += 1;
                    out.grants
                        .push((it.hash.clone(), it.url_key.clone(), it.size));
                }
            }
            Some(out)
        }

        pub(super) fn stage(&self, hash: &str, body: &[u8]) -> StageResult {
            if self.known.lock().unwrap().contains(hash) {
                return StageResult::Duplicate;
            }
            let mut staged = self.staged.lock().unwrap();
            if staged.contains_key(hash) {
                return StageResult::Duplicate;
            }
            let used: usize = staged.values().map(Vec::len).sum();
            if used + body.len() > self.max_staged_bytes {
                return StageResult::QueueFull;
            }
            staged.insert(hash.to_string(), body.to_vec());
            StageResult::Staged
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buckets_group_by_network() {
        let a: IpAddr = "203.0.113.7".parse().unwrap();
        let b: IpAddr = "203.0.113.200".parse().unwrap();
        let c: IpAddr = "203.0.114.7".parse().unwrap();
        assert_eq!(net_bucket(a), net_bucket(b));
        assert_ne!(net_bucket(a), net_bucket(c));
        let v6a: IpAddr = "2001:db8:1:2::1".parse().unwrap();
        let v6b: IpAddr = "2001:db8:1:ffff::9".parse().unwrap();
        assert_eq!(net_bucket(v6a), net_bucket(v6b));
        let mapped: IpAddr = "::ffff:203.0.113.9".parse().unwrap();
        assert_eq!(net_bucket(mapped), net_bucket(a));
    }

    #[test]
    fn parse_rejects_bad_items() {
        let h = "a".repeat(64);
        let body = format!(
            r#"{{"cxid":"c","proof":"p","items":[
                {{"u":"https://cdn.example/a.js","h":"{h}","n":10}},
                {{"u":"https://cdn.example/a.js","h":"{h}","n":10}},
                {{"u":"javascript:alert(1)","h":"{h}","n":10}},
                {{"u":"https://cdn.example/b.js","h":"zz","n":10}},
                {{"u":"https://cdn.example/c.js","h":"{h}","n":0}}
            ]}}"#
        );
        let q = parse_query_body(body.as_bytes()).unwrap();
        assert_eq!(q.items.len(), 1);
        assert_eq!(q.items[0].url_key, url_key("https://cdn.example/a.js"));
        assert_eq!(q.submitted, 5);
        let outcome = ReportOutcome {
            accepted: vec![true],
            grants: vec![],
        };
        assert_eq!(outcome.ack(&q.items, q.submitted), "10000");
    }

    #[test]
    fn parse_caps_items() {
        let items: Vec<String> = (0..MAX_ITEMS + 10)
            .map(|i| {
                format!(
                    r#"{{"u":"https://x.example/{i}.js","h":"{}","n":1}}"#,
                    "b".repeat(64)
                )
            })
            .collect();
        let body = format!(
            r#"{{"cxid":"c","proof":"p","items":[{}]}}"#,
            items.join(",")
        );
        assert_eq!(
            parse_query_body(body.as_bytes()).unwrap().items.len(),
            MAX_ITEMS
        );
    }

    #[test]
    fn ticket_round_trip_and_binding() {
        let ip: IpAddr = "198.51.100.4".parse().unwrap();
        let other: IpAddr = "198.51.100.5".parse().unwrap();
        let grant = ("c".repeat(64), url_key("https://x/a.js"), 42);
        let now = 1_000_000;
        let t = mint_ticket("k", &grant, ip, now);
        let claims = verify_ticket("k", &t, ip, now + 10).unwrap();
        assert_eq!(claims.hash, grant.0);
        assert_eq!(claims.size, 42);
        assert!(verify_ticket("k", &t, other, now).is_none(), "IP-bound");
        assert!(verify_ticket("other", &t, ip, now).is_none(), "key-bound");
        assert!(
            verify_ticket("k", &t, ip, now + TICKET_TTL_SECS + 1).is_none(),
            "expires"
        );
        assert!(
            verify_ticket("", &t, ip, now).is_none(),
            "empty key fails closed"
        );
        let tampered = t.replacen(".42.", ".43.", 1);
        assert!(
            verify_ticket("k", &tampered, ip, now).is_none(),
            "size-bound"
        );
    }

    #[test]
    fn content_type_sanitized() {
        assert_eq!(
            sanitize_content_type(Some("text/javascript\r\nx: y".into())),
            "text/javascriptx: y"
        );
    }
}
