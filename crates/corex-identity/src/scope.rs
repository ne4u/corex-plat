//! Per-endpoint and per-tool scope bindings.
//!
//! A [`ScopeBinding`] says "calling this HTTP endpoint / MCP tool requires
//! scope X" (and optionally human approval and a cost). A target covered by
//! at least one binding is *governed*: callers without a matching scope are
//! denied. Targets with no binding are left to the plane's normal policy.

use serde::{Deserialize, Serialize};

use crate::principal::Principal;
use crate::util::glob_match;

pub const TARGET_HTTP: &str = "http";
pub const TARGET_MCP: &str = "mcp";

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ScopeBinding {
    pub id: i64,
    /// `None` applies to every team.
    #[serde(default)]
    pub team_id: Option<i64>,
    pub scope: String,
    /// "http" | "mcp"
    pub target_kind: String,
    #[serde(default)]
    pub backend_id: Option<i64>,
    /// HTTP methods (upper-case); empty = any.
    #[serde(default)]
    pub methods: Vec<String>,
    /// `/v1/items/:id`, `/v1/admin/**` or a `*` glob; empty = any path.
    #[serde(default)]
    pub path_pattern: Option<String>,
    /// MCP server namespace; empty = any server.
    #[serde(default)]
    pub mcp_server: Option<String>,
    #[serde(default)]
    pub tool_glob: Option<String>,
    #[serde(default)]
    pub resource_glob: Option<String>,
    #[serde(default)]
    pub prompt_glob: Option<String>,
    #[serde(default)]
    pub requires_approval: bool,
    #[serde(default)]
    pub cost_units: u64,
}

#[derive(Debug, Clone, Copy)]
pub enum Target<'a> {
    Http {
        backend_id: Option<i64>,
        method: &'a str,
        path: &'a str,
    },
    McpTool {
        server: &'a str,
        tool: &'a str,
    },
    McpResource {
        server: &'a str,
        uri: &'a str,
    },
    McpPrompt {
        server: &'a str,
        name: &'a str,
    },
}

impl Target<'_> {
    pub fn kind(&self) -> &'static str {
        match self {
            Target::Http { .. } => TARGET_HTTP,
            _ => TARGET_MCP,
        }
    }

    /// Stable description used in audit events and approval requests.
    pub fn describe(&self) -> String {
        match self {
            Target::Http {
                backend_id,
                method,
                path,
            } => format!(
                "http:{}:{} {}",
                backend_id.map(|b| b.to_string()).unwrap_or_default(),
                method.to_ascii_uppercase(),
                path
            ),
            Target::McpTool { server, tool } => format!("mcp:tool:{server}/{tool}"),
            Target::McpResource { server, uri } => format!("mcp:resource:{server}/{uri}"),
            Target::McpPrompt { server, name } => format!("mcp:prompt:{server}/{name}"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Matched {
    pub binding_id: i64,
    pub scope: String,
    pub requires_approval: bool,
    pub cost_units: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopeDecision {
    /// No binding covers the target: it is not scope-governed.
    NoBinding,
    Allowed(Matched),
    ApprovalRequired(Matched),
    /// Governed, and the principal lacks every covering scope. Carries the
    /// first required scope (for `insufficient_scope` errors).
    Missing(String),
}

impl ScopeDecision {
    pub fn matched(&self) -> Option<&Matched> {
        match self {
            ScopeDecision::Allowed(m) | ScopeDecision::ApprovalRequired(m) => Some(m),
            _ => None,
        }
    }
}

/// Path pattern match. Patterns containing `:name` / `{name}` segments or a
/// `**` segment match segment-wise (`:x` and `*` = exactly one non-empty
/// segment, `**` = zero or more segments); other patterns are plain `*` globs.
pub fn path_matches(pattern: &str, path: &str) -> bool {
    let path = path.split('?').next().unwrap_or(path);
    let segmented = pattern
        .split('/')
        .any(|s| s.starts_with(':') || (s.starts_with('{') && s.ends_with('}')) || s == "**");
    if !segmented {
        return glob_match(pattern, path);
    }
    let pat: Vec<&str> = pattern.trim_end_matches('/').split('/').collect();
    let segs: Vec<&str> = path.trim_end_matches('/').split('/').collect();
    segments_match(&pat, &segs)
}

fn segments_match(pat: &[&str], segs: &[&str]) -> bool {
    let Some((p, rest)) = pat.split_first() else {
        return segs.is_empty();
    };
    if *p == "**" {
        return rest.is_empty() || (0..=segs.len()).any(|k| segments_match(rest, &segs[k..]));
    }
    let Some((seg, tail)) = segs.split_first() else {
        return false;
    };
    let wildcard = p.starts_with(':') || (p.starts_with('{') && p.ends_with('}')) || *p == "*";
    let ok = if wildcard {
        !seg.is_empty()
    } else {
        glob_match(p, seg)
    };
    ok && segments_match(rest, tail)
}

/// Canonical form of a request path for binding matches: query dropped,
/// percent-escapes decoded (except `%2F`, which stays escaped so it cannot
/// forge a separator), repeated slashes collapsed and dot-segments resolved.
pub fn normalize_path(raw: &str) -> String {
    let raw = raw.split('?').next().unwrap_or(raw);
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).ok();
            if let Some(b) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                if b == b'/' {
                    decoded.extend_from_slice(b"%2F");
                } else {
                    decoded.push(b);
                }
                i += 3;
                continue;
            }
        }
        decoded.push(bytes[i]);
        i += 1;
    }
    let s = String::from_utf8_lossy(&decoded);
    let mut out: Vec<&str> = Vec::new();
    for seg in s.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    let mut path = format!("/{}", out.join("/"));
    if s.ends_with('/') && path.len() > 1 {
        path.push('/');
    }
    path
}

fn opt_glob(pattern: &Option<String>, value: &str) -> bool {
    match pattern.as_deref() {
        None | Some("") => true,
        Some(p) => glob_match(p, value),
    }
}

/// Whether a binding covers a target.
/// A team binding never covers callers outside that team, including
/// anonymous callers.
pub fn binding_covers(b: &ScopeBinding, team_id: Option<i64>, target: &Target<'_>) -> bool {
    if b.team_id.is_some() && b.team_id != team_id {
        return false;
    }
    match target {
        Target::Http {
            backend_id,
            method,
            path,
        } => {
            if b.target_kind != TARGET_HTTP {
                return false;
            }
            if let Some(bid) = b.backend_id {
                if *backend_id != Some(bid) {
                    return false;
                }
            }
            if !b.methods.is_empty() && !b.methods.iter().any(|m| m.eq_ignore_ascii_case(method)) {
                return false;
            }
            match b.path_pattern.as_deref() {
                None | Some("") => true,
                Some(p) => path_matches(p, &normalize_path(path)),
            }
        }
        Target::McpTool { server, tool } => {
            b.target_kind == TARGET_MCP
                && opt_glob(&b.mcp_server, server)
                && b.tool_glob
                    .as_deref()
                    .is_some_and(|g| !g.is_empty() && glob_match(g, tool))
        }
        Target::McpResource { server, uri } => {
            b.target_kind == TARGET_MCP
                && opt_glob(&b.mcp_server, server)
                && b.resource_glob
                    .as_deref()
                    .is_some_and(|g| !g.is_empty() && glob_match(g, uri))
        }
        Target::McpPrompt { server, name } => {
            b.target_kind == TARGET_MCP
                && opt_glob(&b.mcp_server, server)
                && b.prompt_glob
                    .as_deref()
                    .is_some_and(|g| !g.is_empty() && glob_match(g, name))
        }
    }
}

/// Decide scope access for a principal (or an anonymous caller when
/// `principal` is `None`). Bindings are tried in id order; the first covering
/// binding whose scope the principal holds wins. When a global (team-less)
/// binding covers the target, only global bindings can grant access, so a
/// team binding can narrow an admin's governance but never widen it.
pub fn decide_scope(
    principal: Option<&Principal>,
    target: &Target<'_>,
    bindings: &[ScopeBinding],
) -> ScopeDecision {
    let team = principal.map(|p| p.team_id);
    let mut covering: Vec<&ScopeBinding> = bindings
        .iter()
        .filter(|b| binding_covers(b, team, target))
        .collect();
    if covering.iter().any(|b| b.team_id.is_none()) {
        covering.retain(|b| b.team_id.is_none());
    }
    covering.sort_by_key(|b| b.id);
    let mut first_required: Option<&str> = None;
    for b in covering {
        if first_required.is_none() {
            first_required = Some(&b.scope);
        }
        if principal.is_some_and(|p| p.has_scope(&b.scope)) {
            let m = Matched {
                binding_id: b.id,
                scope: b.scope.clone(),
                requires_approval: b.requires_approval,
                cost_units: b.cost_units,
            };
            return if b.requires_approval {
                ScopeDecision::ApprovalRequired(m)
            } else {
                ScopeDecision::Allowed(m)
            };
        }
    }
    match first_required {
        Some(s) => ScopeDecision::Missing(s.to_string()),
        None => ScopeDecision::NoBinding,
    }
}

/// Whether a principal could call a target (list filtering): ungoverned or
/// scope held. Approval requirements do not hide a tool.
pub fn visible(principal: &Principal, target: &Target<'_>, bindings: &[ScopeBinding]) -> bool {
    !matches!(
        decide_scope(Some(principal), target, bindings),
        ScopeDecision::Missing(_)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_patterns() {
        assert!(path_matches("/v1/items/:id", "/v1/items/42"));
        assert!(!path_matches("/v1/items/:id", "/v1/items/42/sub"));
        assert!(!path_matches("/v1/items/:id", "/v1/items/"));
        assert!(path_matches("/v1/admin/**", "/v1/admin/users/1"));
        assert!(path_matches("/v1/{tenant}/billing", "/v1/acme/billing"));
        assert!(path_matches("/v1/*", "/v1/anything/deep"));
        assert!(path_matches("/v1/items/:id", "/v1/items/42?x=1"));
        assert!(path_matches("/v1/**/admin", "/v1/a/b/admin"));
        assert!(path_matches("/v1/**/admin", "/v1/admin"));
        assert!(!path_matches("/v1/**/admin", "/v1/a/b/public"));
        assert!(!path_matches("/v1/**/admin", "/v1/admin/extra"));
    }

    #[test]
    fn normalized_paths_cannot_dodge_bindings() {
        assert_eq!(normalize_path("/v1//items/./42"), "/v1/items/42");
        assert_eq!(normalize_path("/v1/x/../admin/%75sers"), "/v1/admin/users");
        assert_eq!(normalize_path("/v1/a%2fb"), "/v1/a%2Fb");
        assert_eq!(normalize_path("/../../etc"), "/etc");
        assert_eq!(normalize_path("/v1/items/?q=1"), "/v1/items/");
        assert_eq!(normalize_path("/bad%zz"), "/bad%zz");
        let b = ScopeBinding {
            id: 1,
            scope: "admin".into(),
            target_kind: TARGET_HTTP.into(),
            path_pattern: Some("/v1/admin/**".into()),
            ..Default::default()
        };
        let t = Target::Http {
            backend_id: None,
            method: "GET",
            path: "/v1/public/..//admin/users",
        };
        assert!(binding_covers(&b, None, &t));
    }

    fn http_binding(id: i64, team_id: Option<i64>, scope: &str, approval: bool) -> ScopeBinding {
        ScopeBinding {
            id,
            team_id,
            scope: scope.into(),
            target_kind: TARGET_HTTP.into(),
            path_pattern: Some("/v1/refunds".into()),
            requires_approval: approval,
            ..Default::default()
        }
    }

    #[test]
    fn team_bindings_cannot_widen_global_ones() {
        let bindings = vec![
            http_binding(1, None, "payments:refund", true),
            http_binding(2, Some(7), "t1:refund", false),
        ];
        let t = Target::Http {
            backend_id: None,
            method: "POST",
            path: "/v1/refunds",
        };
        let team_only = Principal {
            team_id: 7,
            scopes: vec!["t1:refund".into()],
            ..Default::default()
        };
        assert_eq!(
            decide_scope(Some(&team_only), &t, &bindings),
            ScopeDecision::Missing("payments:refund".into())
        );
        let global = Principal {
            team_id: 7,
            scopes: vec!["payments:refund".into()],
            ..Default::default()
        };
        assert!(matches!(
            decide_scope(Some(&global), &t, &bindings),
            ScopeDecision::ApprovalRequired(_)
        ));
    }

    #[test]
    fn team_bindings_do_not_cover_anonymous_callers() {
        let bindings = vec![http_binding(1, Some(7), "t1:refund", false)];
        let t = Target::Http {
            backend_id: None,
            method: "POST",
            path: "/v1/refunds",
        };
        assert_eq!(decide_scope(None, &t, &bindings), ScopeDecision::NoBinding);
    }
}
