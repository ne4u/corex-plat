"""MCP self-registration — idempotently registers the coreX Manager MCP server
and skill into the mcp-gateway's database tables.

Called from main.py lifespan when MCP_GATEWAY_ENABLED is True. Ensures:
1. A "platform" team exists.
2. An McpServer row (namespace "corex-manager") points at the mcp-server container.
3. An McpSkill ("corex-manager") with a published version containing the skill guide.
4. The config bundle is regenerated so the gateway picks up the changes.
"""

import hashlib
import logging
import os

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.mcp import McpServer, McpSkill, McpSkillVersion, Team
from ..models.models import Setting
from .mcp_secrets import encrypt_secret, has_secrets_key

logger = logging.getLogger(__name__)
settings = get_settings()

NAMESPACE = "corex-manager"
SERVER_NAME = "corex-manager"
DISPLAY_NAME = "coreX Manager"
SKILL_NAME = "corex-manager"
TEAM_NAME = "platform"
TEAM_SLUG = "platform"
SERVER_DESCRIPTION = (
    "coreX Manager control plane — nginx/Angie data plane and security management via MCP tools."
)


# ---------------------------------------------------------------------------
# Skill content — mirrors .devin/skills/corex-manager/SKILL.md
# ---------------------------------------------------------------------------

SKILL_FRONTMATTER = {
    "name": SKILL_NAME,
    "description": "Manage coreX Manager (nginx/Angie data plane + security control plane) via MCP tools",
    "argument-hint": "[task]",
}

SKILL_BODY = """\
# coreX Manager — Operating Guide

You are managing **coreX Manager**, the control plane for an **Angie data plane**
(Angie is an nginx fork) plus the surrounding security, performance, and traffic
management services. Treat **nginx/Angie** as the proxy server. Legacy `haproxy`
names in API paths, schema fields, and tools are compatibility artifacts only;
they expose Angie status, metrics, and shared-zone state.

The MCP server exposes the backend REST API as MCP tools, plus read-only resources
and workflow prompts. Tools are generated dynamically from the backend OpenAPI
schema, so exact names and availability depend on the server version and configured
tool scope.

## Platform Map

- **Angie** (`angie` service) — nginx/Angie data plane: listeners/server blocks,
  upstream pools, TLS, HTTP/2 + QUIC, proxy protocol, load balancing, health checks,
  caching, compression, WebP conversion, GeoIP, and the status API.
- **XNAP policy agent** (`policy-agent`, Rust) — enforcement point for security
  rules, WAF/OWASP CRS, rate limits, bans, risk rules, API Armor, Page Protect,
  bot/CAPTCHA enforcement, and related shared state.
- **API** (`api`, FastAPI) — control plane, database access, config generation,
  validation/apply/snapshot lifecycle, certificates, metrics samplers, and tasks.
- **Valkey** — cache, shared rate-limit state, sessions, task queue, MCP catalog/
  health data, and coordination.
- **PostgreSQL** — primary database in production (SQLite may be used in development).
- **Vector** — optional log pipeline and sinks.
- **Cap** — optional built-in CAPTCHA service; reCAPTCHA and Turnstile are also supported.
- **MCP server / gateway** — this MCP interface plus an optional multi-tenant gateway
  with identities, policies, DLP/guardrails, and skill delivery.
- **HA deployments** — can add a second Angie node, second policy agent, Valkey
  replica/Sentinel, and keepalived/VRRP. Applies can push artifacts to all dataplane nodes.

## Config Lifecycle

Most configuration changes are database changes until applied. `apply_config`:
generates `angie.conf` and `policy-agent.json`, refreshes security-list files and
other side artifacts, validates the Angie config, writes artifacts atomically,
records a snapshot, hot-reloads Angie, and reloads/signals the policy agent. In
Swarm mode the write path also pushes artifacts to remote dataplane receivers.
For compose HA, `apply_ha_config` is the explicit Angie-config push workflow;
still verify per-node Angie/policy-agent convergence with `get_ha_health`.

Artifacts that may appear in previews/diffs/status include:

- `angie.conf` — listeners, upstreams, TLS, routing, cache zones, compression, etc.
- `policy-agent.json` — WAF, security, rate-limit, risk, API Armor, and Page Protect bundle.
- `mcp-bundle.json` — MCP gateway bundle when the gateway is enabled.
- `vector.toml` — log pipeline when configured.
- `lists/**.lst` — network/ASN/GeoIP/JA4/pattern security-list files.
- `resp-transform/*.json` — response-transform and Page Protect runtime files.

Use `preview_config` for the generated Angie config, `preview_all_configs` for all
artifacts, and `config_diff` before applying. `config_status` returns whether
unapplied changes exist. Applies can be asynchronous; if the response includes a
`task_id`, use `get_task_status` until it succeeds or fails.

## Tool Naming, Discovery, and Scope

- **Direct connection** to this MCP server: bare names such as `list_backends`,
  `create_backend`, `apply_config`.
- **Via the MCP gateway**: names are namespace-prefixed, such as
  `corex-manager__list_backends`, `corex-manager__apply_config`.
- Always call `tools/list` first and use the returned input schemas. Do not assume
  a tool exists or guess argument shapes.
- Path parameters are top-level tool arguments; JSON/form request bodies are exposed
  as a body object (usually `body`, or `request_body`/`json_body` if needed to avoid
  a name collision). Query parameters are also top-level arguments.
- `MCP_TOOL_SCOPE=read` is the default and exposes GET read tools only.
  `MCP_TOOL_SCOPE=write` additionally exposes POST/PUT/PATCH/DELETE tools. If create,
  update, delete, or apply tools are absent, the server is probably in read scope;
  do not try to bypass it — ask the user/operator to enable write scope.
- The server intentionally excludes the auth, users, MCP gateway/admin, system
  export/restore, global settings, and Valkey inspection API surfaces. Binary or
  file-upload/download style endpoints may also be omitted.
- Legacy names such as `metrics`, `metrics_debug`, `waf_metrics`,
  `list_stick_tables`, `get_stick_table`, `clear_stick_table`, and API paths under
  `/haproxy*` are compatibility names. They refer to Angie status data, Angie shared
  zones, cache zones, and policy-agent state — not to a HAProxy process.
- Legacy schema fields such as `haproxy_options` are escape hatches rendered into
  Angie configuration; use Angie/nginx syntax and semantics when supplying them.

## Safety Rules

1. **Read before writing.** List/get current objects and IDs first; never guess IDs.
2. **Confirm before production-impacting or destructive actions.** This includes
   `apply_config`, `apply_ha_config`, `restart_service`, all `delete_*` tools, `revert_config`,
   `rollback_config_snapshot`, cache clears, shared-zone/table clears, report/anomaly
   clears, WAF/CRS rollback, certificate issuance/renewal, and dynamic-feed or baseline
   actions when they overwrite existing state. Describe exactly what will happen.
3. **Never delete anything the user did not explicitly ask to delete.**
4. **Prefer validators and previews before mutation/apply** when available:
   `validate_security_rule`, `validate_risk_rule`, `validate_resp_transform`,
   `validate_config` (Vector), `preview_waf_exception`, `test_sink`, `config_diff`,
   `preview_config`, and `preview_all_configs`.
5. **Check dependencies before deleting.** Examples: backends referenced by listener
   default backends or backend rules; certificates attached to listeners; lists and
   rulesets referenced by security/risk rules; cache configs attached to backends.
6. **Apply deliberately.** Changes are pending until `apply_config`. After applying,
   verify `config_status`, `system_health`, relevant metrics, and the affected object.
7. **Protect secrets.** Never ask for, print, or exfiltrate private keys, passwords,
   tokens, CAPTCHA secrets, API keys, or MCP secrets. Treat secret-bearing API fields
   as write-only even when the API accepts them.
8. **Small, reversible changes.** Prefer `log`/monitor modes before blocking where
   available, and prefer narrow match conditions over broad denies.

## Core Workflows

### Inspect current state

1. `system_health` — Angie status API, Valkey, runtime, Vector, GeoIP, policy agent, MCP.
2. `stats` — current Angie process/status summary, connections, requests, listeners, backends.
3. `metrics` — time-series dataplane metrics; `metrics_debug` for sampler/status debugging.
4. `list_listener_endpoints` — listeners/server blocks and bind points.
5. `list_backends` — upstream pools and servers; use `get_backend` for details.
6. `list_backend_rules` — listener-to-backend routing conditions.
7. `config_status` and `config_diff` — pending changes and exact artifact differences.
8. Domain health as needed: `get_waf_health`, `get_cache_metrics`, `get_logs_health`,
   `get_ha_health`, `get_pipeline`, `get_page_protect_stats`, `get_captcha_settings`.

### Make a traffic/configuration change

1. Identify existing objects with list/get tools; do not guess IDs.
2. Make the smallest necessary mutation(s).
3. Validate/preview the result, then show the user the planned apply when production
   traffic may be affected.
4. Confirm with the user, then call `apply_config`.
5. If a `task_id` is returned, poll `get_task_status` until completion.
6. Verify `config_status` has no unapplied changes, then check `system_health`,
   `stats`, `metrics`, logs, and the specific domain object.
7. If the apply fails or traffic regresses, use snapshots/rollback only after explicit
   user confirmation.

### Add a backend server and route traffic

1. `create_backend` if the upstream pool does not exist (it can include initial servers).
2. `add_server` for additional servers; use `update_server` for weight, health checks,
   TLS/SNI, protocol, backup status, etc.
3. `list_listener_endpoints` and choose the listener, or `create_listener` if needed.
4. Either set the listener `default_backend_id` with `update_listener`, or use
   `create_backend_rule` for host/path/header/cookie/source-based routing.
5. Preview/diff, confirm, `apply_config`, and verify.

### Rollback or revert

- `list_config_snapshots` — inspect applied config history.
- `rollback_config_snapshot` — restore a selected snapshot and reload Angie/policy agent.
- `revert_config` — restore the last applied state and discard pending DB changes.
- Both are destructive to current pending/intended state. Explain the difference and
  obtain explicit confirmation first.

## Tool Surface by Domain

The exact list is dynamic; use `tools/list`. The write-scope surface includes these
families:

### Traffic routing and delivery

- Listeners: `list_listener_endpoints`, `create_listener`, `get_listener`,
  `update_listener`, `delete_listener`.
- Backend pools: `list_backends`, `create_backend`, `get_backend`, `update_backend`,
  `delete_backend`, `set_health_checks` (on or off for several backends).
- Backend servers: `add_server`, `update_server`, `delete_server`.
- Routing rules: `list_backend_rules`, `create_backend_rule`, `get_backend_rule`,
  `update_backend_rule`, `delete_backend_rule`.
- URL/host behavior: `list_redirects`/`create_redirect`/`update_redirect`/`delete_redirect`,
  `list_rewrites`/`create_rewrite`/`update_rewrite`/`delete_rewrite`.
- Headers: `list_request_headers`/`create_request_header`/`update_request_header`/`delete_request_header`,
  `list_response_headers`/`create_response_header`/`update_response_header`/`delete_response_header`,
  `set_hsts` (Strict-Transport-Security of several backends).
- Custom error pages: `list_error_pages`, `create_error_page`, `update_error_page`,
  `delete_error_page`, `preview_error_page`.
- FastCGI apps: `list_fcgi_apps`, `create_fcgi_app`, `get_fcgi_app`, `update_fcgi_app`,
  `delete_fcgi_app`.

### Config lifecycle and operations

- `preview_config`, `preview_all_configs`, `config_diff`, `config_status`,
  `apply_config`, `revert_config`.
- `list_config_snapshots`, `rollback_config_snapshot`, `get_max_snapshots`,
  `set_max_snapshots`.
- `health`, `system_health`, `stats`, `metrics`, `metrics_debug`, `waf_metrics`.
- `get_recent_logs`, `get_logs_health`, `lookup_asn`.
- `restart_service` for platform services such as `angie`, `policy-agent`, `vector`,
  `valkey`, `cap`, `mcp-server`, and `mcp-gateway-rs` (confirm first).
- `get_task_status`, `cancel_task` for asynchronous work.
- HA: `get_ha_config`, `update_ha_config`, `apply_ha_config`, `get_ha_health`.

### WAF, exceptions, and CRS

- Rules: `list_waf_rules`, `create_waf_rule`, `update_waf_rule`, `delete_waf_rule`,
  `reorder_waf_rules`.
- Exceptions: `list_waf_exceptions`, `create_waf_exception`, `update_waf_exception`,
  `delete_waf_exception`, `reorder_waf_exceptions`, `get_waf_exception_options`,
  `preview_waf_exception`.
- Versions: `list_waf_rule_versions`, `snapshot_waf_rule`, `restore_waf_rule`,
  `delete_waf_rule_version`, `get_waf_rule_version_max`, `set_waf_rule_version_max`.
- Operations: `get_waf_health`, `get_waf_logs`, `waf_metrics`, `export_waf_rules`,
  `import_waf_rules`.
- OWASP CRS/rule sets: `get_crs_status`, `download_crs`, `list_crs_snapshots`,
  `rollback_crs`, `delete_crs_snapshot`, `set_crs_pinned_version`, `refresh_rule_set`.

### Security rules, lists, feeds, and risk

- Security rules: `list_security_rules`, `create_security_rule`, `update_security_rule`,
  `delete_security_rule`, `reorder_security_rules`, `validate_security_rule`.
- Network/IP lists: `list_network_lists`/`create_network_list`/`update_network_list`/`delete_network_list`
  and `list_network_entries`/`create_network_entry`/`update_network_entry`/`delete_network_entry`.
- ASN lists: `list_asn_lists`, `create_asn_list`, entries, updates, and deletes.
- GeoIP lists: `list_geo_lists`, `create_geo_list`, `list_geo_countries`, entries,
  updates, and deletes.
- JA4 fingerprint lists: `list_ja4_lists`, `create_ja4_list`, entries, updates, and deletes.
- Pattern lists: `list_pattern_lists`, `create_pattern_list`, entries, updates, and deletes.
- Dynamic feeds: `list_dynamic_feeds`, `create_dynamic_feed`, `update_dynamic_feed`,
  `delete_dynamic_feed`, `refresh_feed_now`.
- Risk rules: `list_risk_rules`, `create_risk_rule`, `update_risk_rule`,
  `delete_risk_rule`, `reorder_risk_rules`, `validate_risk_rule`, `seed_baseline`.
- Risk rulesets: `list_rulesets`, `create_ruleset`, `update_ruleset`, `delete_ruleset`.

### Rate limits and shared state

- Rate limits: `list_rate_limits`, `create_rate_limit`, `update_rate_limit`,
  `delete_rate_limit`, `reorder_rate_limits`, `validate_rate_limit`. The `expression`
  of an `advanced` rate limit has the syntax of security rules, such as
  `http.request.method = "HEAD"`, without fields of the response.
- Shared-zone/state inspection (legacy names): `list_stick_tables`, `get_stick_table`,
  `clear_stick_table`, `clear_stick_table_entry`. These expose Angie limit/cache/slab
  zones plus policy-agent bans, rate-limit windows, and beacon trust state.
- Angie global escape-hatch options: `get_haproxy_global_options`,
  `update_haproxy_global_options` (legacy tool names; content is rendered for Angie).

### TLS and certificates

- Certificates: `list_certs`, `create_cert`, `update_cert`, `delete_cert`,
  `issue_cert`, `renew_all`, `upload_cert`, `get_cert_issue_status`.
- ACME/DNS: `list_acme_cas`, `list_dns_providers`, DNS accounts and records under `/dns`.
  Zones, records and lookups need the setting `dns_management_enabled`; accounts do not.
- SSL Labs: `get_ssllabs_settings`, `update_ssllabs_settings`, `get_ssllabs_hosts`,
  `start_ssllabs_scan`, `list_ssllabs_scans`, `get_ssllabs_scan`, `poll_ssllabs_scan`,
  `delete_ssllabs_scan`.
- Cipher baselines: `list_cipher_suites`, `create_cipher_suite`, `update_cipher_suite`,
  `delete_cipher_suite`.

### Cache and response processing

- Cache: `get_cache_metrics`, `list_cache_configs`,
  `create_cache_config`, `get_cache_config`, `update_cache_config`, `delete_cache_config`.
- Cache rules: `list_cache_rules`, `create_cache_rule`, `update_cache_rule`,
  `delete_cache_rule`, `reorder_cache_rules`.
- Cache clearing: `clear_backend_cache`, `clear_all_caches` (confirm first).
- Response transforms: `list_resp_transforms`, `create_resp_transform`,
  `update_resp_transform`, `delete_resp_transform`, `reorder_resp_transforms`,
  `validate_resp_transform`, `preview_resp_transform` (what a rule makes of
  a sample text).

### API Armor

- Settings/presets: `get_api_armor_settings`, `update_api_armor_settings`,
  `list_preset_rules`, `apply_preset_rules`.
- OpenAPI specs/schemas: `list_openapi_specs`, `create_openapi_spec`,
  `delete_openapi_spec`, `list_spec_schemas`, `list_all_schemas`, `update_schema`,
  `delete_schema`, `learn_schema`, `approve_schema`, `delete_learned_schemas`.
- Auth policies: `list_auth_policies`, `create_auth_policy`, `update_auth_policy`,
  `delete_auth_policy`.
- API-key lists: `list_api_key_lists`, `create_api_key_list`, `get_api_key_list`,
  `update_api_key_list`, `delete_api_key_list`, `create_api_key_entry`,
  `delete_api_key_entry`.
- Profiling/anomalies: `list_profiles`, `get_profile`, `delete_profile`,
  `finalize_profile`, `update_profile_enforcement`, `ingest_profile`,
  `list_anomalies`, `ingest_anomaly`, `clear_anomalies`.

### Business logic

- Rules (an ID in the request must match a JWT claim or the username of the
  login; a user may ask for only so many different IDs in a time window, or only
  for IDs that a page of the application has shown them; or steps such as a
  recent login must come first):
  `list_business_logic_rules`, `create_business_logic_rule`,
  `update_business_logic_rule` (replaces every field; send the merged object),
  `delete_business_logic_rule`.
- Application logins those rules rely on: `list_business_logic_logins`,
  `create_business_logic_login`, `update_business_logic_login` (replaces every
  field), `delete_business_logic_login`.
- Advice: `list_business_logic_pages` (pages with an ID and no rule, from API
  discovery), `get_business_logic_rule_usage` (how many IDs users usually ask
  for under a limit, and a limit that would fit).
- Hits: `list_business_logic_events`. Risk and security rules can use
  `bola.flagged`, `bola.distinct_objects` and `sequence.violated`.

### Page Protect and client-side security

- Policies: `list_page_protect_policies`, `create_page_protect_policy`,
  `update_page_protect_policy`, `delete_page_protect_policy`.
- Scripts: `list_page_protect_scripts`, `create_page_protect_script`,
  `update_page_protect_script`, `delete_page_protect_script`,
  `get_page_protect_script_content`, `check_page_protect_script`,
  `check_all_page_protect_scripts`, `reset_page_protect_script_hash`,
  `ignore_page_protect_scripts` (several at once, `ignored: false` to stop; ignored ones are not
  checked, raise no alerts and are left out of recommended CSP policies).
  `client_hash` / `client_hash_mismatch` on a script come from visitors'
  browsers; the browser-uploaded bodies themselves are not exposed as tools.
- Script analysis (category, 0-100 risk score, behaviors with evidence):
  `analyze_page_protect_script`, `analyze_all_page_protect_scripts`,
  `list_page_protect_script_analyses`. `list_page_protect_scripts` accepts
  `category`, `risk_level` and `min_risk_score` filters.
- Dynamic URLs (cache-busters, bundler hashes like `app-BQ1GWyz6.js`) are grouped under one
  script with a variant history: `list_page_protect_script_variants`, and
  `consolidate_page_protect_scripts` (dry run by default) merges rows that predate grouping.
- Exclusions (keep matching assets out of the inventory; match types exact, starts_with,
  ends_with, contains, wildcard with `*`, domain): `list_page_protect_exclusions`,
  `create_page_protect_exclusion`, `update_page_protect_exclusion`,
  `delete_page_protect_exclusion`, `test_page_protect_exclusion`,
  `purge_page_protect_exclusions` (dry run by default; removes or ignores rows that
  already match). Excluded assets are also left out of recommended CSP policies.
- Domain rules (how origins map to categories/trust): `list_page_protect_domain_rules`,
  `test_page_protect_domain_rule`, `create_page_protect_domain_rule`,
  `update_page_protect_domain_rule`, `delete_page_protect_domain_rule`,
  `reanalyze_page_protect_domain`. Built-in and AI rules are read-only except
  `enabled`; add a user rule for the same domain to override them.
- Review: scripts, frames and plugins nobody has seen before have `review_status` `new`
  (filter `list_page_protect_scripts` by it). `approve_page_protect_script` approves a new
  or changed one with the content it has now: pass the `hash` you looked at (a must for a change).
  `approve_page_protect_scripts` approves several new ones. `list_page_protect_script_pages`
  lists the pages that load one. Approve only what the user told you to.
- Baselines/recommendations: `get_page_protect_baseline`, `start_page_protect_baseline`,
  `stop_page_protect_baseline`, `clear_page_protect_baseline`,
  `get_page_protect_recommendation` (origins it holds back are listed under `held_back`),
  `review_page_protect_policy` (AI review of a draft policy; suggestions only, nothing applied).
- CSP/reporting: `list_csp_reports`, `export_csp_reports`, `clear_csp_reports`.
- Settings/stats: `get_page_protect_settings`, `update_page_protect_settings`,
  `get_page_protect_stats`.

### CAPTCHA and bot mitigation

- Settings: `get_captcha_settings`, `update_captcha_settings`.
- Cap keys: `list_cap_keys`, `create_cap_key`, `get_cap_key`, `delete_cap_key`,
  `rotate_cap_key_secret`, `update_cap_key_config`.
- Operations: `get_challenge_events`, `get_challenge_stats`, `get_challenge_timeseries`,
  `get_cap_assets_info`, `validate_cap_assets`.
- WAF challenge helpers: `get_captcha_challenge`, `verify_captcha` (normally used by
  browsers/challenge flows, not for routine management).
- Invisible proof-of-work: a `challenge` security rule with `challenge_mode: "pow"` runs
  the Cap solver without a widget (needs the Cap service; the `_cv` exemption is shared).
- Verified bots / AI crawlers: `list_verified_bots`, `create_verified_bot`,
  `update_verified_bot`, `delete_verified_bot`, `test_verified_bot`. Core entries ship
  disabled and only `enabled`/`notes` can change; enabling one subscribes its IP feeds.
  Verification only sets `bot.*` rule fields — it never allows traffic by itself.
  If an IP feed did not load (`refresh_ok` false), real visits cannot be verified: call
  `update_verified_bot` with `enabled: true` again to load it. In `test_verified_bot`, the
  `verdict` `unknown` means that a check could not be made, not that the bot is fake.

### Logging pipeline (Vector)

- `get_pipeline`, `preview_config_get`, `validate_config`, `restart_vector`.
- Sinks: `list_sinks`, `create_sink`, `update_sink`, `delete_sink`, `test_sink`.

### Audit and history

- `list_audit_events`, `get_audit_event_filters`, `export_audit_events`.
- Also read `corex://audit-events` for recent configuration mutations and auth events.

## Resources (read-only)

- `corex://config/preview` — generated Angie configuration preview.
- `corex://config/status` — applied vs pending state.
- `corex://config/snapshots` — applied configuration history.
- `corex://system/stats` — Angie process/status summary and connection counts.
- `corex://system/proxy-stats` — listener/upstream/server metrics from the Angie status API.
- `corex://audit-events` — recent audit events.
- `corex://health` — backend health.

## Workflow Prompts

- `diagnose-traffic` — diagnose traffic/routing issues.
- `security-review` — review WAF, security lists/rules, rate limits, and headers.
- `add-backend` — guided backend creation and listener routing.
- `waf-investigation` — investigate WAF events and tune rules.
- `apply-and-verify` — apply pending config and verify the result.

## Note

The same guidance is available as the `corex-manager-guide` MCP prompt — agents that
support MCP prompts can fetch it via `prompts/get` instead of loading this file.
"""


def _content_hash(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _truthy(value: str | None) -> bool:
    return (value or "").strip().lower() in ("true", "1", "yes")


def _gateway_enabled(db: Session) -> bool:
    """Resolve the runtime feature flag, preferring the DB over process env.

    Most feature flags in coreX are runtime settings written by the UI. The
    MCP gateway is no different: docker-compose's MCP_GATEWAY_ENABLED is only
    the initial default, while the authoritative value after an operator toggles
    the feature is the ``mcp_gateway_enabled`` row in the settings table.
    """
    row = db.query(Setting).filter(Setting.key == "mcp_gateway_enabled").first()
    if row and row.value is not None:
        return _truthy(row.value)
    return bool(settings.MCP_GATEWAY_ENABLED)


def ensure_self_registration(db: Session) -> None:
    """Idempotently register the coreX Manager MCP server and skill.

    Guarded by the runtime mcp_gateway_enabled feature flag and the
    MCP_SELF_REGISTER process setting. Requires MCP_SECRETS_KEY to be set (for
    encrypting the auth secret).
    """
    if not _gateway_enabled(db):
        logger.debug("MCP gateway not enabled — skipping self-registration")
        return
    if not getattr(settings, "MCP_SELF_REGISTER", True):
        logger.debug("MCP_SELF_REGISTER is False — skipping self-registration")
        return
    if not has_secrets_key():
        logger.warning(
            "MCP_SECRETS_KEY not configured — cannot self-register coreX Manager "
            "MCP server (the gateway needs it to encrypt the auth secret). "
            "Set MCP_SECRETS_KEY to enable self-registration."
        )
        return

    # 1. Ensure platform team
    team = db.query(Team).filter(Team.slug == TEAM_SLUG).first()
    if not team:
        team = Team(name=TEAM_NAME, slug=TEAM_SLUG, description="Platform-managed MCP resources")
        db.add(team)
        db.commit()
        db.refresh(team)
        logger.info("Created platform team (id=%d)", team.id)

    # 2. Ensure McpServer row
    mcp_token = (os.environ.get("COREX_MCP_TOKEN") or "").strip()
    server_url = f"http://{settings.MCP_SERVER_INTERNAL_HOST}:{settings.MCP_SERVER_INTERNAL_PORT}/mcp"

    server = db.query(McpServer).filter(McpServer.namespace == NAMESPACE).first()
    if not mcp_token and (not server or not server.auth_secret_enc):
        logger.warning(
            "COREX_MCP_TOKEN not configured — cannot self-register coreX Manager "
            "MCP server because the gateway would not share a bearer token with it."
        )
        return
    if not server:
        server = McpServer(
            team_id=team.id,
            name=SERVER_NAME,
            display_name=DISPLAY_NAME,
            description=SERVER_DESCRIPTION,
            url=server_url,
            enabled=True,
            verify_tls=True,
            auth_type="bearer",
            auth_header="Authorization",
            auth_secret_enc=encrypt_secret(mcp_token),
            timeout_ms=60000,
            max_body_bytes=10485760,
            namespace=NAMESPACE,
            transport_type="streamable_http",
        )
        db.add(server)
        db.commit()
        db.refresh(server)
        logger.info("Registered coreX Manager MCP server (id=%d, namespace=%s)", server.id, NAMESPACE)
    else:
        changed = False
        if server.url != server_url:
            server.url = server_url
            changed = True
        if not server.enabled:
            server.enabled = True
            changed = True
        if server.description != SERVER_DESCRIPTION:
            server.description = SERVER_DESCRIPTION
            changed = True
        # Update auth secret if COREX_MCP_TOKEN is set and differs
        if mcp_token:
            try:
                from .mcp_secrets import decrypt_secret

                existing = decrypt_secret(server.auth_secret_enc) if server.auth_secret_enc else ""
                if existing != mcp_token:
                    server.auth_secret_enc = encrypt_secret(mcp_token)
                    changed = True
            except Exception:
                server.auth_secret_enc = encrypt_secret(mcp_token)
                changed = True
        if changed:
            db.commit()
            logger.info("Updated coreX Manager MCP server registration")

    # 3. Ensure McpSkill + published version
    skill = db.query(McpSkill).filter(McpSkill.name == SKILL_NAME).first()
    if not skill:
        skill = McpSkill(
            team_id=team.id,
            name=SKILL_NAME,
            description="Operating guide for coreX Manager via MCP tools.",
            enabled=True,
            tags=["angie", "waf", "load-balancer", "corex"],
        )
        db.add(skill)
        db.commit()
        db.refresh(skill)
        logger.info("Created coreX Manager skill (id=%d)", skill.id)

    # Check if we need a new version (content changed)
    content_hash = _content_hash(SKILL_BODY)
    latest = (
        db.query(McpSkillVersion)
        .filter(McpSkillVersion.skill_id == skill.id)
        .order_by(McpSkillVersion.version.desc())
        .first()
    )

    needs_new_version = not latest or latest.body != SKILL_BODY or (latest.frontmatter or {}) != SKILL_FRONTMATTER

    if needs_new_version:
        version_num = (latest.version + 1) if latest else 1
        version = McpSkillVersion(
            skill_id=skill.id,
            version=version_num,
            frontmatter=SKILL_FRONTMATTER,
            body=SKILL_BODY,
            created_by="system",
        )
        db.add(version)
        db.commit()
        db.refresh(version)
        skill.published_version_id = version.id
        db.commit()
        db.refresh(skill)
        logger.info("Published coreX Manager skill version %d", version_num)

    # 4. Regenerate config bundle
    try:
        from .mcp_config import write_config_bundle

        write_config_bundle(db)
        logger.info("MCP config bundle regenerated after self-registration")
    except Exception as e:
        logger.warning("Failed to regenerate MCP config bundle: %s", e)

    # 5. Refresh the coreX catalog immediately and retry for a short window.
    # The bundle has just been written, but mcp-server may still be starting, so
    # we retry every 5 seconds for up to a minute instead of waiting for the
    # gateway's 60-second refresh cycle.
    try:
        from .mcp_policies import trigger_background_catalog_refresh

        trigger_background_catalog_refresh([server.id], max_attempts=12, interval_seconds=5)
        logger.info("Triggered catalog refresh for coreX Manager (id=%d)", server.id)
    except Exception as e:
        logger.warning("Failed to trigger catalog refresh for coreX Manager: %s", e)
