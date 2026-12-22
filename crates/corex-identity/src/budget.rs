//! Token and cost budgets shared by both planes.
//!
//! A budget caps `requests`, `tokens` or `cost_micros` per calendar window
//! (UTC hour/day/month) for an identity, a team or a root subject. Calls
//! reserve an estimate up front ([`RESERVE_LUA`], all-or-nothing across every
//! applicable budget) and settle the difference once actual usage is known
//! ([`SETTLE_LUA`]). Counters live at `cx:gov:bud:{id}:{subject}:{period}`
//! and expire after their window.

use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::{Date, Month, OffsetDateTime, Time};

use crate::principal::{scope_covers, Principal};
use crate::util::{json_path, sha256_hex};
use crate::GOV_PREFIX;

pub const MCP_BUDGET_EXCEEDED: i32 = -32031;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BudgetConfig {
    pub id: i64,
    #[serde(default)]
    pub slug: String,
    #[serde(default)]
    pub team_id: Option<i64>,
    #[serde(default)]
    pub identity_id: Option<i64>,
    /// "http" | "mcp" | "both"
    #[serde(default = "default_both")]
    pub applies_to: String,
    /// Only calls whose matched scope this covers (e.g. `llm:*`).
    #[serde(default)]
    pub scope: Option<String>,
    /// "requests" | "tokens" | "cost_micros"
    #[serde(default = "default_metric")]
    pub metric: String,
    /// "hour" | "day" | "month"
    #[serde(default = "default_window")]
    pub window: String,
    pub limit: u64,
    /// "identity" | "team" | "root"
    #[serde(default = "default_per")]
    pub per: String,
    /// "block" | "require_approval" | "log"
    #[serde(default = "default_block")]
    pub on_exceed: String,
    /// Reserved per call when the binding has no `cost_units`.
    #[serde(default)]
    pub reserve_estimate: u64,
    /// Response header carrying actual usage (HTTP).
    #[serde(default)]
    pub usage_header: Option<String>,
    /// Dotted JSON path to actual usage in the response body / tool result.
    #[serde(default)]
    pub usage_path: Option<String>,
    /// Allow calls when Valkey is unreachable.
    #[serde(default)]
    pub fail_open: bool,
    #[serde(default = "default_true")]
    pub enabled: bool,
}

fn default_both() -> String {
    "both".into()
}
fn default_metric() -> String {
    "requests".into()
}
fn default_window() -> String {
    "day".into()
}
fn default_per() -> String {
    "identity".into()
}
fn default_block() -> String {
    "block".into()
}
fn default_true() -> bool {
    true
}

impl BudgetConfig {
    /// Whether this budget covers a call by `p` on `plane` whose matched
    /// scope is `scope`.
    pub fn applies(&self, p: &Principal, plane: &str, scope: Option<&str>) -> bool {
        if !self.enabled || !(self.applies_to == "both" || self.applies_to == plane) {
            return false;
        }
        if self.team_id.is_some_and(|t| t != p.team_id) {
            return false;
        }
        if self.identity_id.is_some_and(|i| i != p.identity_id) {
            return false;
        }
        match self.scope.as_deref() {
            None | Some("") => true,
            Some(want) => scope.is_some_and(|s| scope_covers(want, s)),
        }
    }

    pub fn subject(&self, p: &Principal) -> String {
        match self.per.as_str() {
            "team" => format!("t{}", p.team_id),
            "root" => format!("r{}", &sha256_hex(p.root())[..16]),
            _ => format!("i{}", p.identity_id),
        }
    }

    /// Units reserved for one call.
    pub fn reserve_amount(&self, cost_units: u64) -> u64 {
        match self.metric.as_str() {
            "requests" => 1,
            _ if cost_units > 0 => cost_units,
            _ => self.reserve_estimate,
        }
    }
}

/// Start and end (exclusive) of the window containing `now`.
pub fn period_bounds(window: &str, now: OffsetDateTime) -> (OffsetDateTime, OffsetDateTime) {
    let now = now.to_offset(time::UtcOffset::UTC);
    match window {
        "hour" => {
            let start = now.replace_time(Time::from_hms(now.hour(), 0, 0).unwrap());
            (start, start + time::Duration::hours(1))
        }
        "month" => {
            let first = Date::from_calendar_date(now.year(), now.month(), 1).unwrap();
            let (ny, nm) = if now.month() == Month::December {
                (now.year() + 1, Month::January)
            } else {
                (now.year(), now.month().next())
            };
            let next = Date::from_calendar_date(ny, nm, 1).unwrap();
            (first.midnight().assume_utc(), next.midnight().assume_utc())
        }
        _ => {
            let start = now.date().midnight().assume_utc();
            (start, start + time::Duration::days(1))
        }
    }
}

pub fn counter_key(budget: &BudgetConfig, p: &Principal, now: OffsetDateTime) -> (String, i64) {
    let (start, end) = period_bounds(&budget.window, now);
    (
        format!(
            "{GOV_PREFIX}bud:{}:{}:{}",
            budget.id,
            budget.subject(p),
            start.unix_timestamp()
        ),
        end.unix_timestamp(),
    )
}

/// One budget line in a reservation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub budget_id: i64,
    pub slug: String,
    pub key: String,
    pub amount: u64,
    pub limit: u64,
    pub expire_at: i64,
    pub on_exceed: String,
    pub fail_open: bool,
    pub usage_header: Option<String>,
    pub usage_path: Option<String>,
    pub metric: String,
}

/// The applicable budgets for a call, ready to reserve.
pub fn plan(
    budgets: &[BudgetConfig],
    p: &Principal,
    plane: &str,
    scope: Option<&str>,
    cost_units: u64,
    now: OffsetDateTime,
) -> Vec<Line> {
    budgets
        .iter()
        .filter(|b| b.applies(p, plane, scope))
        .map(|b| {
            let (key, expire_at) = counter_key(b, p, now);
            Line {
                budget_id: b.id,
                slug: b.slug.clone(),
                key,
                amount: b.reserve_amount(cost_units),
                limit: b.limit,
                expire_at,
                on_exceed: b.on_exceed.clone(),
                fail_open: b.fail_open,
                usage_header: b.usage_header.clone(),
                usage_path: b.usage_path.clone(),
                metric: b.metric.clone(),
            }
        })
        .collect()
}

/// [`plan`] at the current time.
pub fn plan_now(
    budgets: &[BudgetConfig],
    p: &Principal,
    plane: &str,
    scope: Option<&str>,
    cost_units: u64,
) -> Vec<Line> {
    plan(
        budgets,
        p,
        plane,
        scope,
        cost_units,
        OffsetDateTime::now_utc(),
    )
}

/// KEYS = counters. ARGV = [n, amount_1..n, limit_1..n, expire_at_1..n,
/// enforce_1..n]. Returns {0, used_1..n} on success or {i, used_i} for the
/// first enforced line that would overflow or is already at its limit (a
/// zero reservation must not slip past an exhausted budget); nothing is
/// incremented then.
pub const RESERVE_LUA: &str = r#"
local n = tonumber(ARGV[1])
local used = {}
for i = 1, n do
  local cur = tonumber(redis.call('GET', KEYS[i]) or '0')
  local amt = tonumber(ARGV[1 + i])
  local lim = tonumber(ARGV[1 + n + i])
  local enforce = ARGV[1 + 3 * n + i] == '1'
  if enforce and (cur + amt > lim or cur >= lim) then
    return {i, cur}
  end
  used[i] = cur
end
local out = {0}
for i = 1, n do
  local amt = tonumber(ARGV[1 + i])
  local v = redis.call('INCRBY', KEYS[i], amt)
  redis.call('EXPIREAT', KEYS[i], tonumber(ARGV[1 + 2 * n + i]) + 3600)
  out[i + 1] = v
end
return out
"#;

/// KEYS = counters. ARGV = [delta_1..n]. Negative deltas refund, floored at 0.
pub const SETTLE_LUA: &str = r#"
for i = 1, #KEYS do
  local d = tonumber(ARGV[i])
  if d ~= 0 and redis.call('EXISTS', KEYS[i]) == 1 then
    local v = redis.call('INCRBY', KEYS[i], d)
    if v < 0 then redis.call('SET', KEYS[i], '0', 'KEEPTTL') end
  end
end
return 1
"#;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReserveOutcome {
    Reserved {
        used: Vec<u64>,
    },
    /// The line at this index would overflow; carries its action.
    Exceeded {
        index: usize,
        used: u64,
        on_exceed: String,
    },
}

pub async fn reserve<C>(conn: &mut C, lines: &[Line]) -> redis::RedisResult<ReserveOutcome>
where
    C: redis::aio::ConnectionLike + Send,
{
    if lines.is_empty() {
        return Ok(ReserveOutcome::Reserved { used: Vec::new() });
    }
    let script = redis::Script::new(RESERVE_LUA);
    let mut inv = script.prepare_invoke();
    for l in lines {
        inv.key(&l.key);
    }
    inv.arg(lines.len());
    for l in lines {
        inv.arg(l.amount);
    }
    for l in lines {
        inv.arg(l.limit);
    }
    for l in lines {
        inv.arg(l.expire_at);
    }
    for l in lines {
        inv.arg(if l.on_exceed == "log" { "0" } else { "1" });
    }
    let res: Vec<i64> = inv.invoke_async(conn).await?;
    let status = res.first().copied().unwrap_or(0);
    if status == 0 {
        return Ok(ReserveOutcome::Reserved {
            used: res[1..].iter().map(|v| (*v).max(0) as u64).collect(),
        });
    }
    let index = (status - 1) as usize;
    Ok(ReserveOutcome::Exceeded {
        index,
        used: res.get(1).copied().unwrap_or(0).max(0) as u64,
        on_exceed: lines
            .get(index)
            .map(|l| l.on_exceed.clone())
            .unwrap_or_default(),
    })
}

pub async fn settle<C>(
    conn: &mut C,
    lines: &[Line],
    actual: &[Option<u64>],
) -> redis::RedisResult<()>
where
    C: redis::aio::ConnectionLike + Send,
{
    let mut keys = Vec::new();
    let mut deltas = Vec::new();
    for (l, a) in lines.iter().zip(actual) {
        if let Some(a) = a {
            let d = *a as i64 - l.amount as i64;
            if d != 0 {
                keys.push(l.key.clone());
                deltas.push(d);
            }
        }
    }
    if keys.is_empty() {
        return Ok(());
    }
    let script = redis::Script::new(SETTLE_LUA);
    let mut inv = script.prepare_invoke();
    for k in &keys {
        inv.key(k);
    }
    for d in &deltas {
        inv.arg(*d);
    }
    let _: i64 = inv.invoke_async(conn).await?;
    Ok(())
}

/// Return a whole reservation (the call never reached the upstream).
pub async fn refund<C>(conn: &mut C, lines: &[Line]) -> redis::RedisResult<()>
where
    C: redis::aio::ConnectionLike + Send,
{
    settle(conn, lines, &vec![Some(0); lines.len()]).await
}

/// Read current usage for `budget.<slug>.remaining_pct` without reserving.
pub async fn peek<C>(conn: &mut C, lines: &[Line]) -> redis::RedisResult<Vec<u64>>
where
    C: redis::aio::ConnectionLike + Send,
{
    if lines.is_empty() {
        return Ok(Vec::new());
    }
    let keys: Vec<&str> = lines.iter().map(|l| l.key.as_str()).collect();
    let vals: Vec<Option<u64>> = redis::cmd("MGET").arg(&keys).query_async(conn).await?;
    Ok(vals.into_iter().map(|v| v.unwrap_or(0)).collect())
}

/// `(field, value)` pairs for `budget.<slug>.remaining_pct` / `.used`.
pub fn expression_fields(lines: &[Line], used: &[u64]) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (l, u) in lines.iter().zip(used) {
        if l.slug.is_empty() {
            continue;
        }
        let remaining = l.limit.saturating_sub(*u);
        let pct = (remaining * 100).checked_div(l.limit).unwrap_or(0);
        out.push((format!("budget.{}.remaining_pct", l.slug), pct.to_string()));
        out.push((format!("budget.{}.used", l.slug), u.to_string()));
    }
    out
}

/// Actual usage of one line from a JSON body / tool result and headers.
/// `None` = unknown (keep the reservation as charged).
pub fn actual_usage(
    line: &Line,
    body: Option<&Value>,
    header: &(dyn Fn(&str) -> Option<String> + Sync),
) -> Option<u64> {
    if line.metric == "requests" {
        return None;
    }
    if let Some(h) = line.usage_header.as_deref().filter(|h| !h.is_empty()) {
        if let Some(v) = header(h).and_then(|v| v.trim().parse::<f64>().ok()) {
            return Some(v.max(0.0) as u64);
        }
    }
    let path = line.usage_path.as_deref().filter(|p| !p.is_empty())?;
    let v = json_path(body?, path)?;
    v.as_u64()
        .or_else(|| v.as_f64().map(|f| f.max(0.0) as u64))
        .or_else(|| v.as_str().and_then(|s| s.trim().parse::<u64>().ok()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::datetime;

    fn budget(window: &str, per: &str) -> BudgetConfig {
        serde_json::from_value(serde_json::json!({
            "id": 7, "slug": "llm", "limit": 1000, "metric": "tokens",
            "window": window, "per": per, "reserve_estimate": 100,
            "usage_path": "usage.total_tokens", "usage_header": "x-usage-tokens"
        }))
        .unwrap()
    }

    #[test]
    fn periods() {
        let now = datetime!(2026-12-31 23:30:00 UTC);
        let (s, e) = period_bounds("hour", now);
        assert_eq!(s, datetime!(2026-12-31 23:00:00 UTC));
        assert_eq!(e, datetime!(2027-01-01 00:00:00 UTC));
        let (s, e) = period_bounds("day", now);
        assert_eq!(s, datetime!(2026-12-31 00:00:00 UTC));
        assert_eq!(e, datetime!(2027-01-01 00:00:00 UTC));
        let (s, e) = period_bounds("month", now);
        assert_eq!(s, datetime!(2026-12-01 00:00:00 UTC));
        assert_eq!(e, datetime!(2027-01-01 00:00:00 UTC));
    }

    #[test]
    fn subjects_and_keys() {
        let p = Principal {
            identity_id: 3,
            team_id: 2,
            subject: "agent".into(),
            ..Default::default()
        };
        let now = datetime!(2026-12-21 10:00:00 UTC);
        let (k, _) = counter_key(&budget("day", "identity"), &p, now);
        assert!(k.starts_with("cx:gov:bud:7:i3:"));
        let (k, _) = counter_key(&budget("day", "team"), &p, now);
        assert!(k.starts_with("cx:gov:bud:7:t2:"));
        let (k, _) = counter_key(&budget("day", "root"), &p, now);
        assert!(k.starts_with("cx:gov:bud:7:r"));
    }

    #[test]
    fn applicability_and_amounts() {
        let p = Principal {
            identity_id: 3,
            team_id: 2,
            ..Default::default()
        };
        let mut b = budget("day", "identity");
        assert!(b.applies(&p, "mcp", None));
        b.scope = Some("llm:*".into());
        assert!(!b.applies(&p, "mcp", None));
        assert!(b.applies(&p, "mcp", Some("llm:chat")));
        b.applies_to = "http".into();
        assert!(!b.applies(&p, "mcp", Some("llm:chat")));
        assert_eq!(b.reserve_amount(0), 100);
        assert_eq!(b.reserve_amount(25), 25);
        b.metric = "requests".into();
        assert_eq!(b.reserve_amount(25), 1);
    }

    #[test]
    fn usage_extraction() {
        let p = Principal::default();
        let lines = plan(
            &[budget("day", "identity")],
            &p,
            "mcp",
            None,
            0,
            OffsetDateTime::now_utc(),
        );
        let body = serde_json::json!({"usage": {"total_tokens": 321}});
        let none = |_: &str| None;
        assert_eq!(actual_usage(&lines[0], Some(&body), &none), Some(321));
        let hdr = |h: &str| (h == "x-usage-tokens").then(|| "55".to_string());
        assert_eq!(actual_usage(&lines[0], Some(&body), &hdr), Some(55));
        assert_eq!(actual_usage(&lines[0], None, &none), None);
    }

    #[test]
    fn remaining_pct_fields() {
        let p = Principal::default();
        let lines = plan(
            &[budget("day", "identity")],
            &p,
            "mcp",
            None,
            0,
            OffsetDateTime::now_utc(),
        );
        let f = expression_fields(&lines, &[250]);
        assert!(f.contains(&("budget.llm.remaining_pct".into(), "75".into())));
        assert!(f.contains(&("budget.llm.used".into(), "250".into())));
    }
}
