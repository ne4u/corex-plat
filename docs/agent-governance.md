# Agent governance

Agent governance gives an AI agent one identity and one policy across both
coreX data planes: HTTP APIs (served by Angie and the policy agent) and MCP
tools (served by the MCP gateway). The same credential, scopes, approvals,
budgets and audit trail apply whether an agent calls `POST /orders` or the
`orders__create` tool.

Turn it on under **Feature Flags → Agent governance** or
**Agent Governance → Settings**. The same setting is the UI feature flag and
the enforcement switch. While it is off, both engines behave exactly as they
did before.

This guide is for people writing agents that call governed services, and
for people operating the services those agents call.

## Credentials

Every governed request must carry one of the credentials below. Requests
without credentials get `401` with `WWW-Authenticate: Bearer realm="corex"`,
unless a listener or MCP server has anonymous access enabled. In that case
the decision is recorded as `allow:anonymous`.

| Kind | How to send it | Identity match |
| --- | --- | --- |
| Personal access token (PAT) | `Authorization: Bearer mcp_<8 hex>.<secret>` | The PAT's prefix, then a hash check |
| OIDC / JWT | `Authorization: Bearer <JWT>` | Issuer, audience and subject configured on the identity, verified against the issuer's JWKS |
| Web Bot Auth (WBA) | `Signature-Input`, `Signature` and optionally `Signature-Agent` headers (RFC 9421) | The signing key's JWK thumbprint, listed on the identity |
| CoreX delegation token | `Authorization: Bearer <JWT issued by /api/v1/agents/token>` | `cx_iid` and the `act` chain, verified against the CoreX JWKS |

**PATs** are issued from **Agent Governance → Identities**. They are shown
once. Rotating a PAT revokes the previous one in both engines within seconds.
The new PAT works at the MCP gateway within seconds, and on governed HTTP
listeners after the next **Apply**, so apply right after rotating a PAT that an
agent uses there. Rotating also revokes the delegation tokens issued before
that with this identity in their chain; exchange again to get new ones.

Revocations are saved in the coreX database and published to Valkey, where
both engines look them up. If Valkey is away or has lost its data, coreX
publishes them again within about 5 seconds of its return. **Revoke all
tokens** (`POST /api/v1/mcp/identities/{id}/revoke`) answers 503 if it could
only save the revocation. Disabling, moving or deleting an identity and
rotating its PAT succeed in that case, and the revocation follows.

**OIDC JWTs** must be signed with an asymmetric algorithm (RS256/384/512,
PS256/384/512, ES256/384 or EdDSA). `exp` is required and the configured
audience is enforced.

**Web Bot Auth** requests are signed as the Web Bot Auth draft describes
(RFC 9421 HTTP message signatures with `tag="web-bot-auth"`). Signatures
must carry a `nonce`; expired signatures, signatures without a nonce and
replayed nonces are rejected. A nonce is remembered until its signature
expires (at least 10 minutes). When Valkey is configured but cannot be
reached, signed requests are rejected rather than checked against one
replica's memory. The keys come from the
identity's inline JWKS or from the key directory at its `Signature-Agent`
URL. While that directory is being fetched for the first time, the request
gets `503` (with `Retry-After: 2` on the HTTP plane).

## Scopes

A scope (for example `orders:write`) is bound to HTTP endpoints (backend,
methods and path pattern) and/or MCP tools (server and tool, resource or
prompt globs). A request matching a binding needs that scope. An identity's
scopes may use `*` suffix wildcards (`orders:*`).

Global (team-less) scopes and bindings are admin-only, and only admins can
bind a global scope, including in a team binding. HTTP scope bindings are also
admin-only because HTTP backends and listeners are shared across teams and
default-deny when unbound. When a global
binding covers a request, only global bindings can grant it: a team binding
on the same target narrows access but never bypasses the global binding's
scope or approval. Team bindings never apply to anonymous callers.

Admins can grant any scope to an identity, including `*`. Other users can
only grant their team's own scopes. A wildcard such as `orders:*` is
expanded when it is saved into the team scopes it matches at that moment.
Scopes an admin already granted stay on the identity when someone else
edits it. Renaming a scope renames it on every identity that holds it.

On the MCP plane, `tools/list`, `resources/list` and `prompts/list` are
filtered to what the caller's scopes allow, so agents never see a tool they
cannot call.

On governed HTTP listeners and backends, a request that matches no
binding is denied with `deny:no_scope_binding`, so new endpoints are closed
until someone scopes them. On the MCP plane, unbound tools fall through to
the gateway's existing team policies.

Scopes can be imported from OpenAPI `security` requirements (API Armor
specs) and from MCP tool annotations (`destructiveHint`, `readOnlyHint`).

## Policies

Agent policies use the existing coreX expression language, plus these
fields on both planes:

- `principal.id`, `principal.name`, `principal.kind`, `principal.subject`,
  `principal.key_id`, `principal.team`, `principal.team_id`,
  `principal.scopes`, `principal.actors`, `principal.chain_depth` and
  `principal.root`.
- `mcp.tool.destructive` and `mcp.tool.read_only`, from the tool's
  annotations, on the MCP plane. Missing hints take the MCP defaults (not
  read-only, destructive). The upstream server declares these hints, so a
  rule that must hold even against a misbehaving server should use a scope
  binding with `requires_approval` instead.

Actions are `allow`, `deny` and `require_approval`. Policies can apply to
`http`, `mcp` or `both`.

## Delegation and token exchange

An agent acting for a user, or for another agent, exchanges credentials for
a short-lived CoreX delegation token (RFC 8693):

```bash
curl -s https://corex.example.com/api/v1/agents/token \
  -d grant_type=urn:ietf:params:oauth:grant-type:token-exchange \
  -d subject_token="$USER_OR_AGENT_TOKEN" \
  -d actor_token="$AGENT_PAT" \
  -d scope="orders:read orders:write" \
  -d audience=corex-agents
```

```json
{
  "access_token": "eyJ...",
  "issued_token_type": "urn:ietf:params:oauth:token-type:jwt",
  "token_type": "Bearer",
  "expires_in": 300,
  "scope": "orders:read",
  "chain": ["alice", "planner-bot", "ci-bot"]
}
```

Three rules apply to every hop:

1. **Scopes only narrow.** The effective scope is the intersection of what
   was requested, what the subject holds and what the actor holds. In the
   example, `orders:write` was dropped because one party lacked it.
2. **Depth is limited.** Each identity's `max_delegation_depth` caps how
   long a chain it may appear in.
3. **The chain is verified.** Both engines verify the nested `act` claim
   against the CoreX JWKS and the identity registry, and reject revoked
   members. The token endpoint applies the same revocation markers, so a
   revoked PAT, session or delegation token cannot be exchanged for a fresh
   token.

Tokens live at most 300 seconds, and exchanging a delegation token (or
session) never extends the original token's expiry. To verify one yourself, use the keys at
`/.well-known/jwks.json` and audience `corex-agents`. The issuer value is
returned by `GET /api/v1/agents/issuer`.

## Approvals

Destructive tools and endpoints can require a human decision. The engine
does not hold the connection open. Instead it creates an approval request
and tells the agent to retry later.

### Step 1: the first call is refused

HTTP:

```http
HTTP/1.1 403 Forbidden
Corex-Approval-Id: apr_0123456789abcdef

{"error":"approval_required","approval_id":"apr_0123456789abcdef",
 "expires_at":1766361600,"reason":"orders:delete requires approval",
 "status_url":"/api/v1/agents/approvals/apr_0123456789abcdef",
 "retry_header":"Corex-Approval"}
```

MCP (JSON-RPC error `-32030`):

```json
{"jsonrpc":"2.0","id":7,"error":{"code":-32030,
 "message":"Approval required: orders:delete requires approval",
 "data":{"error":"approval_required","approval_id":"apr_0123456789abcdef",
  "expires_at":1766361600,"reason":"orders:delete requires approval",
  "status_url":"/api/v1/agents/approvals/apr_0123456789abcdef",
  "retry":"_meta.corex_approval_id"}}}
```

### Step 2: wait for a decision

Approvers decide in **Agent Governance → Approvals**, by API
(`POST /api/v1/agents/approvals/{id}/approve` or `/deny`), or through the
approval webhook.

The agent can poll `status_url` with its own PAT or CoreX delegation token.
The response contains `id`, `status` (`pending`, `approved`, `denied`,
`expired` or `consumed`), `reason` and `expires_at`. Web Bot Auth agents
cannot poll; they retry on a backoff instead.

### Step 3: retry the identical call

- **HTTP:** send the same method, path, query and body with
  `Corex-Approval: apr_0123456789abcdef`.
- **MCP:** send the same `tools/call` (same server, tool and arguments) with
  `params._meta.corex_approval_id` set to the id.

The approval is bound to a hash of the request and its arguments, and to
the same identity. It is consumed by the first successful retry. A changed
argument returns `deny:approval_unverifiable`, and a denied request returns
`deny:approval_denied`. Repeating an identical call before a decision
returns the same approval id rather than creating another. Once approved,
an identical retry is let through even without the id.

### Webhook

When `agent_approval_webhook_url` is set, each new request is POSTed there
with these headers:

- `X-Corex-Event: approval.requested`
- `X-Corex-Timestamp: <unix seconds>`
- `X-Corex-Signature: sha256=<hex HMAC-SHA256 of "<timestamp>.<body>">`,
  keyed with the webhook secret.

The body contains the approval and two single-use decision actions:

```json
{"event":"approval.requested","approval":{...},
 "actions":{"approve":{"method":"POST","path":"/api/v1/agents/approvals/decide",
   "url":"https://corex.example.com/api/v1/agents/approvals/decide","token":"..."},
  "deny":{...}}}
```

To decide, `POST` `{"token": "..."}` to that URL. Decision links are
POST-only, so chat clients that prefetch links cannot approve anything.

## Budgets

Budgets cap `requests`, `tokens` or `cost_micros` per `hour`, `day` or
`month`. A budget can count per identity, per team or per root of the
delegation chain. It can be scoped to a team, an identity, a plane or a
scope.

The cost of a request is reserved before it is forwarded (using
`reserve_estimate`) and settled from the response afterwards. Usage is read
from `usage_header` if the response has it, otherwise from `usage_path`
(for example `usage.total_tokens`) in the JSON body or MCP tool result.

When a budget is exhausted, its `on_exceed` setting decides the outcome:

- `block` refuses the call (see the table below).
- `require_approval` starts the approval flow above.
- `log` allows the call and records the overrun.

If Valkey is unreachable, a `fail_open` budget allows the call. Otherwise
the call is refused with `deny:governance_unavailable`.

## Error reference

| Decision | HTTP | MCP | Meaning |
| --- | --- | --- | --- |
| `deny:unauthenticated` | 401 `unauthorized` / `invalid_token` | HTTP 401 | Missing, invalid, expired or replayed credential |
| `deny:revoked` | 401 `invalid_token` | HTTP 401 | Identity or PAT revoked |
| `deny:revocation_unavailable` | 503 `temporarily_unavailable`, `Retry-After: 2` | n/a | Valkey could not be asked about revocation, and **Deny when revocation cannot be checked** is on (the default). The MCP plane follows `MCP_REVOCATION_FAIL_CLOSED` |
| `deny:insufficient_scope` | 403, `WWW-Authenticate: ... scope="x"` | -32010, `data.scope` | Caller lacks the bound scope |
| `deny:no_scope_binding` | 403 | n/a | Governed HTTP route with no scope binding |
| `deny:policy_denied` | 403 | -32010 | An agent policy denied the call |
| `approval_pending` | 403 `approval_required`, `Corex-Approval-Id` | -32030 | Approval required. Retry once it has been approved |
| `deny:approval_denied` | 403, `Corex-Approval-Id` | -32030 | An approver denied it |
| `deny:approval_unverifiable` | 403 | -32030 | The approval id does not match this call |
| `deny:budget_exceeded` | 429, `Corex-Budget: <slug>`, body has `budget`, `used` and `limit` | -32031 | A budget is exhausted |
| `deny:governance_unavailable` | 503, `Retry-After: 1` | -32000 | Governance state (Valkey) unreachable |

Successful calls are recorded as `allow`, or as `allow:approved` when they
were let through by an approval.

## What upstream services receive

When principal propagation is enabled (the HTTP setting
`propagate_principal`, or `identity_propagation = signed_assertion` on an
MCP server), the engine adds `X-Corex-Principal` to the upstream request.
It is a 60-second HS256 JWT with these claims:

| Claim | Value |
| --- | --- |
| `iss` | `urn:corex:policy-agent` or `urn:corex:mcp-gateway` |
| `aud` | `corex-backend:<backend id>` or `corex-mcp:<server namespace>` |
| `sub` | The root of the delegation chain |
| `cx_iid`, `cx_team`, `cx_kind` | The calling identity |
| `cx_actor` | The immediate caller |
| `scope` | Effective scopes, space-separated |
| `cx_chain_depth` and `act` | The delegation chain |
| `iat`, `exp` and `jti` | Standard timing and uniqueness claims |

The HMAC key is HKDF-SHA256 of the coreX `SECRET_KEY` (salt
`corex-agent-governance`, info `principal-assertion`), hex encoded. The
policy agent strips any `X-Corex-Principal` header sent by the client, so
agents cannot forge it.

## Audit and tracing

Every governed decision on either plane is stored in `agent_events` and
shown under **Agent Governance → Activity**. You can filter by plane,
identity, team, decision, approval id or trace.

Decision filters are hierarchical: `deny` matches every `deny:*` label. The
same events are available from `GET /api/v1/agents/events`, and from Vector
as the `.agent` object on WAF and MCP log events.

To link an agent's HTTP and MCP calls, send a W3C `traceparent` header. Its
trace id is recorded on events from both planes, and clicking a trace in
the Activity tab shows the whole sequence.

## Current limitations

- MCP `identity_propagation` supports `none` and `signed_assertion`.
  Upstream OAuth token exchange (`token_exchange`) is not implemented yet.
- Approval status polling needs a PAT or a CoreX delegation token. Web Bot
  Auth agents retry on a backoff instead.
- Webhook decision links are POST-only.
- MCP decisions are copied into `agent_events` only while governance is
  enabled. Events emitted from background tasks (for example upstream
  reconnects) carry no trace id.
