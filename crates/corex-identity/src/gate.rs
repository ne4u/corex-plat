//! The per-call governance decision shared by both data planes, after the
//! principal is authenticated and the engine has evaluated its agent
//! policies (evaluators differ per plane; everything else lives here):
//!
//! scope → policy verdict → human approval → budget reservation.

use time::OffsetDateTime;

use crate::approval::{self, ConsumeOutcome, PendingRequest, SubmitOutcome};
use crate::budget::{self, Line, ReserveOutcome};
use crate::governance::GovernanceConfig;
use crate::principal::Principal;
use crate::scope::{Matched, ScopeDecision, Target};

/// Outcome of the engine's agent-policy evaluation.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum PolicyVerdict {
    #[default]
    NoMatch,
    Allow(String),
    Deny(String),
    RequireApproval(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Denial {
    /// The principal lacks the bound scope (HTTP 403 `insufficient_scope`,
    /// MCP -32010).
    InsufficientScope(String),
    /// A governed target with no scope binding (default deny).
    Ungoverned,
    PolicyDenied(String),
    ApprovalDenied(String),
    /// Approval needed but the call cannot be bound (e.g. truncated body).
    ApprovalUnverifiable(String),
    BudgetExceeded {
        slug: String,
        used: u64,
        limit: u64,
    },
    /// Valkey needed and unreachable for a fail-closed check.
    Unavailable(String),
}

impl Denial {
    pub fn code(&self) -> &'static str {
        match self {
            Denial::InsufficientScope(_) => "insufficient_scope",
            Denial::Ungoverned => "no_scope_binding",
            Denial::PolicyDenied(_) => "policy_denied",
            Denial::ApprovalDenied(_) => "approval_denied",
            Denial::ApprovalUnverifiable(_) => "approval_unverifiable",
            Denial::BudgetExceeded { .. } => "budget_exceeded",
            Denial::Unavailable(_) => "governance_unavailable",
        }
    }

    pub fn message(&self) -> String {
        match self {
            Denial::InsufficientScope(s) => format!("insufficient scope: requires {s}"),
            Denial::Ungoverned => "no scope binding covers this target".into(),
            Denial::PolicyDenied(n) => format!("agent policy denied: {n}"),
            Denial::ApprovalDenied(id) => format!("approval {id} was denied"),
            Denial::ApprovalUnverifiable(m) => format!("approval cannot be bound: {m}"),
            Denial::BudgetExceeded { slug, used, limit } => {
                format!("budget {slug} exceeded ({used}/{limit})")
            }
            Denial::Unavailable(m) => format!("governance state unavailable: {m}"),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct Proceed {
    pub scope: Option<Matched>,
    pub approval_id: Option<String>,
    /// Reserved budget lines, to settle with actual usage after the call.
    pub lines: Vec<Line>,
    pub used: Vec<u64>,
}

#[derive(Debug, Clone)]
pub enum GateOutcome {
    Proceed(Proceed),
    Denied(Denial),
    Pending {
        id: String,
        expires_at: i64,
        reason: String,
    },
}

impl GateOutcome {
    /// Short decision label for audit (`allow` | `deny:<code>` | `approval_pending`).
    pub fn label(&self) -> String {
        match self {
            GateOutcome::Proceed(p) if p.approval_id.is_some() => "allow:approved".into(),
            GateOutcome::Proceed(_) => "allow".into(),
            GateOutcome::Denied(d) => format!("deny:{}", d.code()),
            GateOutcome::Pending { .. } => "approval_pending".into(),
        }
    }
}

pub struct GateInput<'a> {
    pub plane: &'a str,
    pub target: Target<'a>,
    /// Target is under governance: a missing binding denies.
    pub governed: bool,
    pub scope: ScopeDecision,
    pub policy: PolicyVerdict,
    /// Binding hash for approvals; `None` when it cannot be computed.
    pub args_hash: Option<String>,
    /// Redacted preview shown to approvers.
    pub preview: String,
    /// Approval id presented on a retry.
    pub presented_approval: Option<String>,
}

fn chain_label(p: &Principal) -> String {
    if p.chain.is_empty() {
        p.subject.clone()
    } else {
        p.chain
            .iter()
            .map(|a| a.sub.as_str())
            .collect::<Vec<_>>()
            .join(" > ")
    }
}

/// Reach an approved state for this exact call, or explain why not.
async fn approve<C>(
    conn: Option<&mut C>,
    cfg: &GovernanceConfig,
    p: &Principal,
    input: &GateInput<'_>,
    reason: &str,
) -> Result<String, GateOutcome>
where
    C: redis::aio::ConnectionLike + Send,
{
    let Some(hash) = input.args_hash.as_deref() else {
        return Err(GateOutcome::Denied(Denial::ApprovalUnverifiable(
            "request arguments unavailable".into(),
        )));
    };
    let Some(conn) = conn else {
        return Err(GateOutcome::Denied(Denial::Unavailable(
            "approval store".into(),
        )));
    };
    let unavailable = |e: redis::RedisError| {
        GateOutcome::Denied(Denial::Unavailable(format!("approval store: {e}")))
    };
    let chain = chain_label(p);
    if let Some(id) = input.presented_approval.as_deref() {
        match approval::consume(conn, id, hash, p.identity_id, &chain)
            .await
            .map_err(unavailable)?
        {
            ConsumeOutcome::Ok => return Ok(id.to_string()),
            ConsumeOutcome::Rejected(s) if s == "denied" => {
                return Err(GateOutcome::Denied(Denial::ApprovalDenied(id.to_string())))
            }
            // pending / mismatch / expired / consumed / missing: (re)submit,
            // which deduplicates onto a live request for the same call.
            ConsumeOutcome::Rejected(_) => {}
        }
    }
    let req = PendingRequest {
        principal_id: p.identity_id,
        team_id: p.team_id,
        principal_chain: chain.clone(),
        plane: input.plane.to_string(),
        target: input.target.describe(),
        args_hash: hash.to_string(),
        preview: input.preview.clone(),
        reason: reason.to_string(),
        ttl_secs: cfg.approval.ttl_secs,
        uses: cfg.approval.uses,
    };
    match approval::submit(conn, &req).await.map_err(unavailable)? {
        SubmitOutcome::Pending { id, expires_at } => Err(GateOutcome::Pending {
            id,
            expires_at,
            reason: reason.to_string(),
        }),
        SubmitOutcome::Denied { id } => Err(GateOutcome::Denied(Denial::ApprovalDenied(id))),
        SubmitOutcome::Approved { id } => {
            match approval::consume(conn, &id, hash, p.identity_id, &chain)
                .await
                .map_err(unavailable)?
            {
                ConsumeOutcome::Ok => Ok(id),
                _ => Err(GateOutcome::Pending {
                    id,
                    expires_at: 0,
                    reason: reason.to_string(),
                }),
            }
        }
    }
}

/// Run the shared decision. `conn` is `None` when the engine has no Valkey;
/// approvals then fail closed and budgets follow their `fail_open` setting.
pub async fn gate<C>(
    mut conn: Option<&mut C>,
    cfg: &GovernanceConfig,
    p: &Principal,
    input: GateInput<'_>,
) -> GateOutcome
where
    C: redis::aio::ConnectionLike + Send,
{
    let mut spent = None;
    let outcome = decide(conn.as_deref_mut(), cfg, p, input, &mut spent).await;
    if let (Some(id), GateOutcome::Denied(_), Some(c)) = (spent.as_deref(), &outcome, conn) {
        // The approval was spent on a call that was then refused.
        let _ = approval::refund(c, id).await;
    }
    outcome
}

async fn decide<C>(
    mut conn: Option<&mut C>,
    cfg: &GovernanceConfig,
    p: &Principal,
    input: GateInput<'_>,
    spent: &mut Option<String>,
) -> GateOutcome
where
    C: redis::aio::ConnectionLike + Send,
{
    let (matched, mut reason) = match &input.scope {
        ScopeDecision::Missing(s) => {
            return GateOutcome::Denied(Denial::InsufficientScope(s.clone()))
        }
        ScopeDecision::NoBinding if input.governed => {
            return GateOutcome::Denied(Denial::Ungoverned)
        }
        ScopeDecision::NoBinding => (None, None),
        ScopeDecision::Allowed(m) => (Some(m.clone()), None),
        ScopeDecision::ApprovalRequired(m) => (
            Some(m.clone()),
            Some(format!("scope {} requires approval", m.scope)),
        ),
    };
    match &input.policy {
        PolicyVerdict::Deny(name) => {
            return GateOutcome::Denied(Denial::PolicyDenied(name.clone()))
        }
        PolicyVerdict::RequireApproval(name) => {
            reason = Some(format!("policy {name} requires approval"));
        }
        PolicyVerdict::Allow(_) | PolicyVerdict::NoMatch => {}
    }

    let mut approval_id = None;
    if let Some(r) = reason.as_deref() {
        match approve(conn.as_deref_mut(), cfg, p, &input, r).await {
            Ok(id) => {
                *spent = Some(id.clone());
                approval_id = Some(id);
            }
            Err(outcome) => return outcome,
        }
    }

    let scope_name = matched.as_ref().map(|m| m.scope.as_str());
    let cost = matched.as_ref().map(|m| m.cost_units).unwrap_or(0);
    let mut lines = budget::plan(
        &cfg.budgets,
        p,
        input.plane,
        scope_name,
        cost,
        OffsetDateTime::now_utc(),
    );
    if lines.is_empty() {
        return GateOutcome::Proceed(Proceed {
            scope: matched,
            approval_id,
            lines,
            used: Vec::new(),
        });
    }
    if approval_id.is_some() {
        // An approved call may run over budgets that escalate to approval.
        for l in lines
            .iter_mut()
            .filter(|l| l.on_exceed == "require_approval")
        {
            l.on_exceed = "log".into();
        }
    }
    let all_fail_open = lines.iter().all(|l| l.fail_open || l.on_exceed == "log");
    for _ in 0..2 {
        let Some(c) = conn.as_deref_mut() else {
            return if all_fail_open {
                GateOutcome::Proceed(Proceed {
                    scope: matched,
                    approval_id,
                    lines: Vec::new(),
                    used: Vec::new(),
                })
            } else {
                GateOutcome::Denied(Denial::Unavailable("budget store".into()))
            };
        };
        match budget::reserve(c, &lines).await {
            Ok(ReserveOutcome::Reserved { used }) => {
                return GateOutcome::Proceed(Proceed {
                    scope: matched,
                    approval_id,
                    lines,
                    used,
                })
            }
            Ok(ReserveOutcome::Exceeded {
                index,
                used,
                on_exceed,
            }) => {
                let line = &lines[index];
                if on_exceed == "require_approval" && approval_id.is_none() {
                    let r = format!("budget {} exhausted ({used}/{})", line.slug, line.limit);
                    match approve(conn.as_deref_mut(), cfg, p, &input, &r).await {
                        Ok(id) => {
                            *spent = Some(id.clone());
                            approval_id = Some(id);
                            for l in lines
                                .iter_mut()
                                .filter(|l| l.on_exceed == "require_approval")
                            {
                                l.on_exceed = "log".into();
                            }
                            continue;
                        }
                        Err(outcome) => return outcome,
                    }
                }
                return GateOutcome::Denied(Denial::BudgetExceeded {
                    slug: line.slug.clone(),
                    used,
                    limit: line.limit,
                });
            }
            Err(e) => {
                return if all_fail_open {
                    GateOutcome::Proceed(Proceed {
                        scope: matched,
                        approval_id,
                        lines: Vec::new(),
                        used: Vec::new(),
                    })
                } else {
                    GateOutcome::Denied(Denial::Unavailable(format!("budget store: {e}")))
                };
            }
        }
    }
    GateOutcome::Denied(Denial::Unavailable(
        "budget reservation did not settle".into(),
    ))
}

/// Settle reserved lines with the actual usage found in a response body /
/// tool result and response headers.
pub async fn settle<C>(
    conn: &mut C,
    lines: &[Line],
    body: Option<&serde_json::Value>,
    header: &(dyn Fn(&str) -> Option<String> + Sync),
) -> redis::RedisResult<()>
where
    C: redis::aio::ConnectionLike + Send,
{
    if lines.is_empty() {
        return Ok(());
    }
    let actual: Vec<Option<u64>> = lines
        .iter()
        .map(|l| budget::actual_usage(l, body, header))
        .collect();
    budget::settle(conn, lines, &actual).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::scope::Target;

    fn principal() -> Principal {
        Principal {
            identity_id: 3,
            team_id: 1,
            subject: "bot".into(),
            scopes: vec!["a:*".into()],
            ..Default::default()
        }
    }

    fn input(scope: ScopeDecision, policy: PolicyVerdict, governed: bool) -> GateInput<'static> {
        GateInput {
            plane: "http",
            target: Target::Http {
                backend_id: Some(1),
                method: "GET",
                path: "/x",
            },
            governed,
            scope,
            policy,
            args_hash: Some("h".into()),
            preview: String::new(),
            presented_approval: None,
        }
    }

    async fn run(i: GateInput<'static>, cfg: &GovernanceConfig) -> GateOutcome {
        gate::<redis::aio::MultiplexedConnection>(None, cfg, &principal(), i).await
    }

    #[tokio::test]
    async fn scope_and_policy_denials() {
        let cfg = GovernanceConfig::default();
        let out = run(
            input(
                ScopeDecision::Missing("a:w".into()),
                PolicyVerdict::NoMatch,
                false,
            ),
            &cfg,
        )
        .await;
        assert!(matches!(
            out,
            GateOutcome::Denied(Denial::InsufficientScope(_))
        ));
        let out = run(
            input(ScopeDecision::NoBinding, PolicyVerdict::NoMatch, true),
            &cfg,
        )
        .await;
        assert!(matches!(out, GateOutcome::Denied(Denial::Ungoverned)));
        let out = run(
            input(ScopeDecision::NoBinding, PolicyVerdict::NoMatch, false),
            &cfg,
        )
        .await;
        assert_eq!(out.label(), "allow");
        let out = run(
            input(
                ScopeDecision::NoBinding,
                PolicyVerdict::Deny("p".into()),
                false,
            ),
            &cfg,
        )
        .await;
        assert_eq!(out.label(), "deny:policy_denied");
    }

    #[tokio::test]
    async fn approval_without_store_fails_closed() {
        let cfg = GovernanceConfig::default();
        let out = run(
            input(
                ScopeDecision::NoBinding,
                PolicyVerdict::RequireApproval("p".into()),
                false,
            ),
            &cfg,
        )
        .await;
        assert!(matches!(out, GateOutcome::Denied(Denial::Unavailable(_))));
        let mut i = input(
            ScopeDecision::NoBinding,
            PolicyVerdict::RequireApproval("p".into()),
            false,
        );
        i.args_hash = None;
        let out = run(i, &cfg).await;
        assert!(matches!(
            out,
            GateOutcome::Denied(Denial::ApprovalUnverifiable(_))
        ));
    }

    #[tokio::test]
    async fn budget_without_store_respects_fail_open() {
        let mut cfg: GovernanceConfig = serde_json::from_value(serde_json::json!({
            "budgets": [{"id": 1, "slug": "b", "limit": 5, "fail_open": false}]
        }))
        .unwrap();
        let out = run(
            input(ScopeDecision::NoBinding, PolicyVerdict::NoMatch, false),
            &cfg,
        )
        .await;
        assert_eq!(out.label(), "deny:governance_unavailable");
        cfg.budgets[0].fail_open = true;
        let out = run(
            input(ScopeDecision::NoBinding, PolicyVerdict::NoMatch, false),
            &cfg,
        )
        .await;
        assert_eq!(out.label(), "allow");
    }
}
