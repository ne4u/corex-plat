//! Human approval for destructive or sensitive calls.
//!
//! Flow, identical on both planes:
//!
//! 1. A call needs approval (policy `require_approval`, a binding with
//!    `requires_approval`, or a budget with `on_exceed = require_approval`).
//! 2. The engine runs [`SUBMIT_LUA`]: it reuses the open request for the same
//!    principal and exact arguments, or creates `cx:gov:appr:{id}` (status
//!    `pending`) and appends the id to the `cx:gov:appr:new` stream, which the
//!    backend ingests into `approval_requests`.
//! 3. The engine answers "approval pending" with the id (MCP error
//!    [`MCP_APPROVAL_REQUIRED`], HTTP 403 `approval_required`).
//! 4. A human approves in the UI or through the signed webhook link; the
//!    backend sets `status = approved`.
//! 5. The agent retries the identical call carrying the id; [`CONSUME_LUA`]
//!    checks principal + argument hash + expiry and spends one use.

use serde_json::Value;

use crate::util::{canonical_json, new_id, now_secs, sha256_hex};
use crate::GOV_PREFIX;

pub const MCP_APPROVAL_REQUIRED: i32 = -32030;
pub const HTTP_APPROVAL_HEADER: &str = "corex-approval";
pub const HTTP_APPROVAL_ID_HEADER: &str = "corex-approval-id";
/// `_meta` key carrying the approval id on an MCP retry.
pub const MCP_META_KEY: &str = "corex_approval_id";
pub const STREAM_KEY: &str = "cx:gov:appr:new";

pub fn request_key(id: &str) -> String {
    format!("{GOV_PREFIX}appr:{id}")
}

/// Open requests are deduplicated per identity, delegation chain and call, so
/// a different root acting through the same identity never inherits one.
pub fn index_key(principal_id: i64, chain: &str, args_hash: &str) -> String {
    format!(
        "{GOV_PREFIX}appr:idx:{principal_id}:{}:{args_hash}",
        &sha256_hex(chain)[..16]
    )
}

/// Hash binding an approval to one MCP call. `kind` ("tool", "resource" or
/// "prompt") keeps an approval for one kind from redeeming another kind
/// with the same name.
pub fn mcp_args_hash(kind: &str, server: &str, name: &str, args: &Value) -> String {
    sha256_hex(format!(
        "mcp\n{kind}\n{server}\n{name}\n{}",
        canonical_json(args)
    ))
}

/// Hash binding an approval to one HTTP request (backend, method, path,
/// query, body), so an approval for one backend cannot be spent on another
/// that serves the same path.
pub fn http_args_hash(
    backend_id: Option<i64>,
    method: &str,
    path: &str,
    query: &str,
    body: &[u8],
) -> String {
    sha256_hex(format!(
        "http\n{}\n{}\n{path}\n{query}\n{}",
        backend_id.map(|b| b.to_string()).unwrap_or_default(),
        method.to_ascii_uppercase(),
        sha256_hex(body)
    ))
}

/// Remove the approval id from MCP arguments' `_meta` so the hash covers
/// only the business arguments. Returns the id when present.
pub fn take_mcp_approval_id(meta: Option<&Value>) -> Option<String> {
    meta?.get(MCP_META_KEY)?.as_str().map(String::from)
}

#[derive(Debug, Clone)]
pub struct PendingRequest {
    pub principal_id: i64,
    pub team_id: i64,
    pub principal_chain: String,
    pub plane: String,
    pub target: String,
    pub args_hash: String,
    /// DLP-redacted preview shown to the approver.
    pub preview: String,
    pub reason: String,
    pub ttl_secs: u64,
    pub uses: u32,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// A new or still-pending request.
    Pending {
        id: String,
        expires_at: i64,
    },
    /// An earlier identical request was already approved — consume it.
    Approved {
        id: String,
    },
    Denied {
        id: String,
    },
}

/// KEYS[1] index key. ARGV: new_id, principal_id, team_id, chain, plane,
/// target, args_hash, preview, reason, ttl, uses, now, stream, prefix.
pub const SUBMIT_LUA: &str = r#"
local existing = redis.call('GET', KEYS[1])
if existing then
  local k = ARGV[14] .. existing
  local st = redis.call('HGET', k, 'status')
  local exp = tonumber(redis.call('HGET', k, 'exp') or '0')
  if st and exp >= tonumber(ARGV[12]) then
    if st == 'pending' or st == 'approved' or st == 'denied' then
      return {st, existing, tostring(exp)}
    end
  end
end
local id = ARGV[1]
local k = ARGV[14] .. id
local exp = tonumber(ARGV[12]) + tonumber(ARGV[10])
redis.call('HSET', k,
  'status', 'pending', 'principal_id', ARGV[2], 'team_id', ARGV[3],
  'chain', ARGV[4], 'plane', ARGV[5], 'target', ARGV[6], 'args_hash', ARGV[7],
  'preview', ARGV[8], 'reason', ARGV[9], 'exp', tostring(exp), 'uses', ARGV[11],
  'created', ARGV[12])
redis.call('EXPIRE', k, tonumber(ARGV[10]) + 86400)
redis.call('SET', KEYS[1], id, 'EX', tonumber(ARGV[10]))
redis.call('XADD', ARGV[13], 'MAXLEN', '~', '10000', '*', 'id', id)
return {'created', id, tostring(exp)}
"#;

/// KEYS[1] request key. ARGV: args_hash, principal_id, now, chain.
/// Returns {status}: ok | missing | mismatch | expired | pending | denied | consumed.
pub const CONSUME_LUA: &str = r#"
local k = KEYS[1]
local st = redis.call('HGET', k, 'status')
if not st then return {'missing'} end
if redis.call('HGET', k, 'args_hash') ~= ARGV[1] then return {'mismatch'} end
if redis.call('HGET', k, 'principal_id') ~= ARGV[2] then return {'mismatch'} end
if redis.call('HGET', k, 'chain') ~= ARGV[4] then return {'mismatch'} end
local exp = tonumber(redis.call('HGET', k, 'exp') or '0')
if exp > 0 and exp < tonumber(ARGV[3]) then return {'expired'} end
if st ~= 'approved' then return {st} end
local uses = redis.call('HINCRBY', k, 'uses', -1)
if uses <= 0 then
  redis.call('HSET', k, 'status', 'consumed', 'consumed_at', ARGV[3])
end
if uses < 0 then return {'consumed'} end
return {'ok'}
"#;

/// KEYS[1] request key. Gives back one use spent by [`CONSUME_LUA`] when the
/// call it approved was then refused (for example by a budget).
pub const REFUND_LUA: &str = r#"
local k = KEYS[1]
local st = redis.call('HGET', k, 'status')
if st ~= 'approved' and st ~= 'consumed' then return 0 end
redis.call('HINCRBY', k, 'uses', 1)
redis.call('HSET', k, 'status', 'approved')
redis.call('HDEL', k, 'consumed_at')
return 1
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConsumeOutcome {
    Ok,
    /// Not approved yet, denied, expired, consumed, or bound to another call.
    Rejected(String),
}

pub async fn submit<C>(conn: &mut C, req: &PendingRequest) -> redis::RedisResult<SubmitOutcome>
where
    C: redis::aio::ConnectionLike + Send,
{
    let id = new_id("apr_");
    let prefix = format!("{GOV_PREFIX}appr:");
    let res: Vec<String> = redis::Script::new(SUBMIT_LUA)
        .key(index_key(
            req.principal_id,
            &req.principal_chain,
            &req.args_hash,
        ))
        .arg(&id)
        .arg(req.principal_id)
        .arg(req.team_id)
        .arg(&req.principal_chain)
        .arg(&req.plane)
        .arg(&req.target)
        .arg(&req.args_hash)
        .arg(&req.preview)
        .arg(&req.reason)
        .arg(req.ttl_secs.max(60))
        .arg(req.uses.max(1))
        .arg(now_secs())
        .arg(STREAM_KEY)
        .arg(&prefix)
        .invoke_async(conn)
        .await?;
    let status = res.first().cloned().unwrap_or_default();
    let id = res.get(1).cloned().unwrap_or(id);
    let exp = res.get(2).and_then(|e| e.parse().ok()).unwrap_or(0);
    Ok(match status.as_str() {
        "approved" => SubmitOutcome::Approved { id },
        "denied" => SubmitOutcome::Denied { id },
        _ => SubmitOutcome::Pending {
            id,
            expires_at: exp,
        },
    })
}

pub async fn consume<C>(
    conn: &mut C,
    id: &str,
    args_hash: &str,
    principal_id: i64,
    chain: &str,
) -> redis::RedisResult<ConsumeOutcome>
where
    C: redis::aio::ConnectionLike + Send,
{
    if !valid_id(id) {
        return Ok(ConsumeOutcome::Rejected("missing".into()));
    }
    let res: Vec<String> = redis::Script::new(CONSUME_LUA)
        .key(request_key(id))
        .arg(args_hash)
        .arg(principal_id)
        .arg(now_secs())
        .arg(chain)
        .invoke_async(conn)
        .await?;
    Ok(match res.first().map(String::as_str) {
        Some("ok") => ConsumeOutcome::Ok,
        Some(other) => ConsumeOutcome::Rejected(other.to_string()),
        None => ConsumeOutcome::Rejected("missing".into()),
    })
}

pub async fn refund<C>(conn: &mut C, id: &str) -> redis::RedisResult<()>
where
    C: redis::aio::ConnectionLike + Send,
{
    if !valid_id(id) {
        return Ok(());
    }
    let _: i64 = redis::Script::new(REFUND_LUA)
        .key(request_key(id))
        .invoke_async(conn)
        .await?;
    Ok(())
}

/// Approval ids are generated by [`new_id`]; reject anything else before it
/// becomes part of a Valkey key.
pub fn valid_id(id: &str) -> bool {
    id.len() <= 64 && id.starts_with("apr_") && id[4..].chars().all(|c| c.is_ascii_hexdigit())
}

const SENSITIVE_KEYS: &[&str] = &[
    "password",
    "passwd",
    "secret",
    "token",
    "apikey",
    "api_key",
    "authorization",
    "cookie",
    "credential",
    "private_key",
    "card",
    "ssn",
    "cvv",
];

/// Mask values under credential-like keys before they reach an approver.
pub fn redact(value: &Value) -> Value {
    match value {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, v)| {
                    let lk = k.to_ascii_lowercase();
                    if SENSITIVE_KEYS.iter().any(|s| lk.contains(s)) {
                        (k.clone(), Value::String("[redacted]".into()))
                    } else {
                        (k.clone(), redact(v))
                    }
                })
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(redact).collect()),
        other => other.clone(),
    }
}

/// Truncated preview of arguments for the approver (callers redact first).
pub fn preview(value: &Value, max: usize) -> String {
    let s = canonical_json(value);
    if s.len() <= max {
        return s;
    }
    let mut end = max;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn redact_masks_nested_credentials() {
        let v = redact(&json!({"user": "a", "auth": {"api_key": "k", "x": [{"password": "p"}]}}));
        assert_eq!(v["user"], "a");
        assert_eq!(v["auth"]["api_key"], "[redacted]");
        assert_eq!(v["auth"]["x"][0]["password"], "[redacted]");
    }

    #[test]
    fn mcp_hash_ignores_key_order() {
        let a = mcp_args_hash(
            "tool",
            "jira",
            "delete_issue",
            &json!({"id": 1, "force": true}),
        );
        let b = mcp_args_hash(
            "tool",
            "jira",
            "delete_issue",
            &json!({"force": true, "id": 1}),
        );
        assert_eq!(a, b);
        let c = mcp_args_hash(
            "tool",
            "jira",
            "delete_issue",
            &json!({"id": 2, "force": true}),
        );
        assert_ne!(a, c);
        let prompt = mcp_args_hash(
            "prompt",
            "jira",
            "delete_issue",
            &json!({"id": 1, "force": true}),
        );
        assert_ne!(a, prompt);
    }

    #[test]
    fn http_hash_binds_body_and_method() {
        let a = http_args_hash(Some(1), "delete", "/v1/items/1", "", b"");
        let b = http_args_hash(Some(1), "DELETE", "/v1/items/1", "", b"");
        assert_eq!(a, b);
        assert_ne!(a, http_args_hash(Some(1), "DELETE", "/v1/items/2", "", b""));
        assert_ne!(a, http_args_hash(Some(2), "DELETE", "/v1/items/1", "", b""));
        assert_ne!(
            http_args_hash(Some(1), "POST", "/x", "", b"{\"a\":1}"),
            http_args_hash(Some(1), "POST", "/x", "", b"{\"a\":2}")
        );
    }

    #[test]
    fn ids_validated() {
        assert!(valid_id(&new_id("apr_")));
        assert!(!valid_id("apr_../../x"));
        assert!(!valid_id("other_123"));
    }

    #[test]
    fn preview_truncates_on_char_boundary() {
        let p = preview(&json!({"note": "ééééééééé"}), 12);
        assert!(p.ends_with('…'));
    }
}
