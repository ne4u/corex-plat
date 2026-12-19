"""Workflow prompts (skills) that mirror the UI setup wizards.

Each prompt renders the same objects the matching UI wizard creates, with the
preset values pulled from the shared catalog, so an agent and the UI produce
identical configuration. Security wizards default to monitor-only actions
(``log``/``DetectionOnly``/``detect``) unless the caller passes ``enforce=true``.
"""

import json
import re
from typing import Any

try:
    from . import wizard_presets
except ImportError:
    import wizard_presets

STRICTNESS = ("relaxed", "balanced", "strict")


def _presets() -> dict[str, Any]:
    return wizard_presets.load()


def _arg(args: dict[str, Any], key: str, default: str = "") -> str:
    value = args.get(key)
    return str(value).strip() if value not in (None, "") else default


def _flag(args: dict[str, Any], key: str, default: bool = False) -> bool:
    value = _arg(args, key).lower()
    if not value:
        return default
    return value in ("true", "1", "yes", "on", "enforce")


def _choice(args: dict[str, Any], key: str, options: tuple[str, ...] | list[str], default: str) -> str:
    value = _arg(args, key, default).lower()
    return next((opt for opt in options if opt.lower() == value), default)


def _block(obj: Any) -> str:
    return "```json\n" + json.dumps(obj, indent=2) + "\n```\n"


def choose_action(enforce: bool, enforce_action: str) -> str:
    return enforce_action if enforce else "log"


def _mode_line(enforce: bool) -> str:
    if enforce:
        return "Mode: **enforce** (the action applies to live traffic)."
    return (
        "Mode: **monitor** (matching requests are only logged). Re-run with `enforce=true` "
        "once the logs show no false positives."
    )


_HEADER = (
    "This mirrors the coreX UI wizard. Use these exact names and values so the result "
    "matches what the UI would create, and so re-running updates objects instead of "
    "duplicating them. Do the read-only lookups first, then show the user every object you "
    "will create or change and **confirm** before the first write.\n\n"
)


def _listener_step(listener: str, multi: bool = False, optional: bool = True) -> str:
    if listener:
        target = f'"{listener}"'
    elif multi and optional:
        target = "the listeners the user wants (an empty list means every listener)"
    elif multi:
        target = "the listeners the user wants"
    elif optional:
        target = "the listener the user wants (or use null for every listener)"
    else:
        target = "the listener the user wants"
    return (
        f"Call `list_listener_endpoints` and resolve {target} to numeric listener ids. "
        "Never guess IDs; ask the user if it is ambiguous."
    )


def _finish(start: int, comment: str, verify: str) -> str:
    return (
        f"{start}. Call `config_diff` and show the user the pending changes.\n"
        f'{start + 1}. **Confirm with the user**, then call `apply_config` with comment "{comment}". '
        "If it returns a `task_id`, poll `get_task_status` until it succeeds or fails.\n"
        f"{start + 2}. Call `config_status` (expect no unapplied changes) and `system_health`. {verify}\n"
    )


# ---------------------------------------------------------------------------
# Rate limit
# ---------------------------------------------------------------------------


def rate_limit_scope(target: str, path: str | None = None, method: str | None = None) -> tuple[str | None, str | None]:
    preset = _presets()["rateLimit"]["targets"][target]
    raw_path = preset["path_pattern"] if path is None else path
    raw_method = preset["method"] if method is None else method
    return (raw_path.strip() or None) if raw_path else None, (
        raw_method.strip().upper() or None
    ) if raw_method else None


def rate_limit_name(target: str, path: str | None = None, listener_name: str | None = None) -> str:
    scoped_path, _ = rate_limit_scope(target, path)
    where = f" {scoped_path}" if scoped_path else ""
    on = f" on {listener_name}" if listener_name else ""
    return wizard_presets.wizard_name(f"rate limit {target}{where}{on}")


def rate_limit_payload(
    target: str,
    strictness: str,
    enforce: bool,
    action: str | None = None,
    path: str | None = None,
    method: str | None = None,
    listener_id: int | None = None,
    listener_name: str | None = None,
) -> dict[str, Any]:
    cfg = _presets()["rateLimit"]
    preset = cfg["targets"][target]
    tier = preset["tiers"][strictness]
    scoped_path, scoped_method = rate_limit_scope(target, path, method)
    return {
        "name": rate_limit_name(target, path, listener_name),
        "enabled": True,
        "listener_id": listener_id,
        "limit_type": "basic",
        "events": tier["events"],
        "window_seconds": tier["window_seconds"],
        "burst": tier["burst"],
        "duration_seconds": tier["duration_seconds"],
        "action": choose_action(enforce, action or preset["enforce_action"]),
        "algorithm": cfg["algorithm"],
        "rate_key": cfg["rate_key"],
        "consistency": "strict",
        "path_pattern": scoped_path,
        "method": scoped_method,
        "log": True,
    }


_RATE_NAME_NOTE = (
    'Use the name "{name}" when the limit covers every listener; when it is scoped to one listener, '
    'append " on <listener name>" (the listener\'s `name`) so each listener keeps its own rate limit.'
)


def _render_rate_limit(args: dict[str, Any]) -> str:
    targets = list(_presets()["rateLimit"]["targets"])
    target = _choice(args, "target", targets, "login")
    strictness = _choice(args, "strictness", STRICTNESS, "balanced")
    enforce = _flag(args, "enforce")
    action = _choice(args, "action", ("challenge", "block"), "") or None
    path = args.get("path")
    path = None if path is None else str(path)
    if target == "custom" and not (path or "").strip():
        return (
            "Rate limit wizard: the `custom` target needs a `path` argument (a path prefix such as "
            "`/checkout`). Ask the user which path to protect, then fetch this prompt again."
        )
    payload = rate_limit_payload(target, strictness, enforce, action, path)
    listener = _arg(args, "listener")
    tiers = _presets()["rateLimit"]["targets"][target]["tiers"]
    tier_table = "\n".join(
        f"- {name}: {t['events']} requests / {t['window_seconds']}s, burst {t['burst']}, hold {t['duration_seconds']}s"
        for name, t in tiers.items()
    )
    return (
        f"# Rate limit wizard: {target} ({strictness})\n\n"
        + _HEADER
        + _mode_line(enforce)
        + "\n\nRate limits match `path_pattern` as a path prefix and `method` exactly; null means any.\n"
        f"Strictness tiers for `{target}`:\n{tier_table}\n\n"
        "Steps:\n"
        f"1. {_listener_step(listener)}\n"
        f"2. {_RATE_NAME_NOTE.format(name=payload['name'])} Call `list_rate_limits`. If one has that "
        "name, call `update_rate_limit` with its id; otherwise call `create_rate_limit`.\n"
        "3. Use this body, with `listener_id` set to the id from step 1 (or null) and the final `name`:\n"
        + _block(payload)
        + _finish(
            4,
            "Rate limit wizard",
            "Then watch `get_recent_logs` for clients hitting the limit"
            + ("." if enforce else " before re-running in enforce mode."),
        )
    )


# ---------------------------------------------------------------------------
# Security rule
# ---------------------------------------------------------------------------


def list_slug(value: str) -> str:
    return re.sub(r"[^a-z0-9_]+", "_", value.strip().lower()).strip("_")


def _split_values(text: str) -> list[str]:
    out: list[str] = []
    for item in re.split(r"[\s,]+", text or ""):
        item = item.strip()
        if item and item not in out:
            out.append(item)
    return out


def normalize_list_value(list_type: str, value: str) -> str:
    v = value.strip()
    if list_type == "geo":
        return v.upper()
    if list_type == "asn":
        return "AS" + re.sub(r"^AS", "", v, flags=re.IGNORECASE)
    if list_type == "ja4":
        return v.lower()
    return v


def rule_list_type(template: str, feed: str | None = None) -> str:
    templates = _presets()["securityRule"]["templates"]
    if template == "threatFeed":
        return templates["threatFeed"]["feeds"][feed]["list_type"]
    return templates[template]["list_type"]


def rule_list_name(template: str, label: str = "", feed: str | None = None) -> str:
    if template == "threatFeed":
        return f"corex_{feed}"
    return list_slug(f"wizard_{template}_{label}")


def rule_name(template: str, label: str = "", feed: str | None = None) -> str:
    words = _presets()["securityRule"]["templates"][template]["name"]
    if template == "threatFeed":
        return wizard_presets.wizard_name(f"{words} {feed}")
    return wizard_presets.wizard_name(f"{words} {label.strip()}")


def rule_expression(template: str, label: str = "", feed: str | None = None, path: str | None = None) -> str:
    cfg = _presets()["securityRule"]
    lst = rule_list_name(template, label, feed)
    if template == "threatFeed":
        list_type = rule_list_type(template, feed)
        values = {"field": cfg["fields"][list_type], "list_type": list_type, "list": lst}
        tpl = cfg["templates"]["threatFeed"]["expression"]
    else:
        values = {"list": lst, "path": (path or "").strip() or cfg["templates"]["allowOnlyIps"]["default_path"]}
        tpl = cfg["templates"][template]["expression"]
    return re.sub(r"\{(\w+)\}", lambda m: values[m.group(1)], tpl)


def rule_payload(
    template: str,
    label: str = "",
    feed: str | None = None,
    path: str | None = None,
    listener_ids: list[int] | None = None,
    enforce: bool = False,
    action: str | None = None,
) -> dict[str, Any]:
    cfg = _presets()["securityRule"]
    if template == "threatFeed":
        enforce_action = cfg["templates"]["threatFeed"]["feeds"][feed]["enforce_action"]
    else:
        enforce_action = cfg["templates"][template]["enforce_action"]
    chosen = choose_action(enforce, action or enforce_action)
    payload: dict[str, Any] = {
        "name": rule_name(template, label, feed),
        "enabled": True,
        "listener_ids": listener_ids or [],
        "expression": rule_expression(template, label, feed, path),
        "action": chosen,
        "log": True,
    }
    if chosen == "challenge":
        payload["challenge_mode"] = cfg["challenge_mode"]
    return payload


def _render_security_rule(args: dict[str, Any]) -> str:
    cfg = _presets()["securityRule"]
    templates = list(cfg["templates"])
    feeds = list(cfg["templates"]["threatFeed"]["feeds"])
    template = _choice(args, "template", templates, "")
    if not template:
        lines = "\n".join(f"- `{k}`: {v['name']}" for k, v in cfg["templates"].items())
        return (
            "Security rule wizard: pass a `template` argument. Templates:\n"
            f"{lines}\n\nThreat feeds for `threatFeed`: {', '.join(f'`{f}`' for f in feeds)}.\n"
        )
    enforce = _flag(args, "enforce")
    action = _choice(args, "action", ("block", "challenge"), "") or None
    label = _arg(args, "label")
    feed = _choice(args, "feed", feeds, "") or None
    path = _arg(args, "path") or None

    if template == "threatFeed" and not feed:
        return f"Security rule wizard: `threatFeed` needs a `feed` argument, one of: {', '.join(feeds)}."
    if template != "threatFeed" and not list_slug(label):
        return (
            "Security rule wizard: pass a short `label` (letters or numbers) that names the list and rule, "
            "and `values` with the entries. Ask the user for both, then fetch this prompt again."
        )

    list_type = rule_list_type(template, feed)
    lst = rule_list_name(template, label, feed)
    payload = rule_payload(template, label, feed, path, None, enforce, action)
    listener = _arg(args, "listeners")
    values = [normalize_list_value(list_type, v) for v in _split_values(_arg(args, "values"))]

    steps = [f"1. {_listener_step(listener, multi=True)}"]
    if template == "threatFeed":
        steps.append(
            f"2. Call `get_feed_catalog` and find entry `{feed}`. Read its `caution` to the user. If "
            f'`subscription` is null, call `subscribe_feed_catalog_entry` with `entry_id: "{feed}"` and body '
            '`{"auto_apply": true, "starter_rule": "none"}`. This creates and fills the network list '
            f"`{lst}`. If already subscribed, reuse it."
        )
    else:
        entries = values or ["<ask the user for the entries>"]
        steps.append(
            f"2. Call `list_{list_type}_lists`. If a list named `{lst}` exists, call `list_{list_type}_entries` "
            f"and add only the missing values with `create_{list_type}_entry`. Otherwise call "
            f"`create_{list_type}_list` with:\n"
            + _block(
                {
                    "name": lst,
                    "description": "Created by the security rule wizard",
                    "entries": [{"value": v} for v in entries],
                }
            )
        )
    steps.append(
        f"3. Call `validate_security_rule` with expression `{payload['expression']}`. Stop and report if "
        "`ok` is false (for example a missing GeoIP/ASN database)."
    )
    steps.append(
        f'4. Call `list_security_rules`. If one is named "{payload["name"]}", call `update_security_rule`; '
        "otherwise `create_security_rule`, with `listener_ids` from step 1:\n" + _block(payload)
    )
    return (
        f"# Security rule wizard: {cfg['templates'][template]['name']}\n\n"
        + _HEADER
        + _mode_line(enforce)
        + "\n\nSteps:\n"
        + "\n".join(steps)
        + "\n"
        + _finish(
            5,
            "Security rule wizard",
            "Then check `get_recent_logs` for requests the rule matched"
            + ("." if enforce else " before re-running in enforce mode."),
        )
    )


# ---------------------------------------------------------------------------
# Bot management
# ---------------------------------------------------------------------------

SPOOFER_ACTIONS = ("off", "log", "challenge", "block")
AI_CRAWLER_ACTIONS = ("off", "log", "block")


def _bot_rule_payload(name: str, expression: str, action: str) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "name": wizard_presets.wizard_name(name),
        "enabled": True,
        "listener_ids": [],
        "expression": expression,
        "action": action,
        "log": True,
    }
    if action == "challenge":
        payload["challenge_mode"] = _presets()["securityRule"]["challenge_mode"]
    return payload


def spoofer_rule_payload(action: str) -> dict[str, Any]:
    return _bot_rule_payload("bot spoofers", _presets()["bots"]["spoofer_expression"], action)


def ai_crawler_rule_payload(action: str) -> dict[str, Any]:
    return _bot_rule_payload("AI crawlers", _presets()["bots"]["ai_crawler_expression"], action)


def _render_bots(args: dict[str, Any]) -> str:
    cfg = _presets()["bots"]
    categories = cfg["categories"]
    requested = [c for c in _split_values(_arg(args, "verify_categories").lower()) if c in categories]
    verify = requested or list(cfg["default_verify_categories"])
    spoofer = _choice(args, "spoofer_action", SPOOFER_ACTIONS, "log")
    ai = _choice(args, "ai_crawler_action", AI_CRAWLER_ACTIONS, "off")
    if ai != "off" and "ai_crawler" not in verify:
        verify.append("ai_crawler")
    listener = _arg(args, "listeners")

    steps = [
        f"1. {_listener_step(listener, multi=True)}",
        f"2. Call `list_verified_bots`. For every bot in categories {', '.join(f'`{c}`' for c in verify)} "
        'that has `enabled: false`, call `update_verified_bot` with `{"enabled": true}`. Leave bots that are '
        "already on alone. Only enabled bots are verified or matched by `bot.*` fields.",
    ]
    n = 3
    rules = []
    if spoofer != "off":
        rules.append(spoofer_rule_payload(spoofer))
    if ai != "off":
        rules.append(ai_crawler_rule_payload(ai))
    for payload in rules:
        steps.append(
            f"{n}. Call `validate_security_rule` with expression `{payload['expression']}`, then "
            f'`list_security_rules`. If one is named "{payload["name"]}", call `update_security_rule`; '
            "otherwise `create_security_rule`, with `listener_ids` from step 1:\n" + _block(payload)
        )
        n += 1
    monitor = spoofer in ("off", "log") and ai in ("off", "log")
    return (
        "# Bot management wizard\n\n"
        + _HEADER
        + _mode_line(not monitor)
        + "\n\nVerification alone only labels traffic; it never allows or blocks a request.\n\nSteps:\n"
        + "\n".join(steps)
        + "\n"
        + _finish(
            n,
            "Bot management wizard",
            "Then check `get_recent_logs` for requests matched by the bot rules.",
        )
    )


# ---------------------------------------------------------------------------
# Caching
# ---------------------------------------------------------------------------


def caching_rules(profile: str, bypass: bool = True) -> list[dict[str, Any]]:
    cfg = _presets()["caching"]
    prof = cfg["profiles"][profile]
    base = cfg["bypass_rules"] if bypass else []
    return [{**r, "tier": prof["tier"]} for r in [*base, *prof["rules"]]]


def caching_config(profile: str) -> dict[str, Any]:
    return dict(_presets()["caching"]["profiles"][profile]["config"])


def _render_caching(args: dict[str, Any]) -> str:
    profiles = _presets()["caching"]["profiles"]
    profile = _choice(args, "profile", tuple(profiles), "static")
    bypass = _flag(args, "bypass", True)
    backend = _arg(args, "backend")
    prof = profiles[profile]
    rules = caching_rules(profile, bypass)
    config = caching_config(profile)
    backend_hint = f'"{backend}"' if backend else "the backend the user wants to cache"

    steps = [
        f"1. Call `list_backends` and resolve {backend_hint} to its numeric `id`. TCP-mode backends cannot "
        "be cached; stop and say so if that is the only choice.",
    ]
    if prof.get("requires_disk"):
        steps.append(
            "2. Call `get_cache_status`. If `disk_cache_globally_enabled` is false, stop: the user must "
            "turn on the disk cache in Settings first, or choose a memory profile."
        )
    else:
        steps.append("2. (No global setting needed for the memory tier.)")
    steps.append(
        "3. Call `list_cache_configs`. If the backend already has one, call `update_cache_config` with "
        "`backend_id` and the body below; otherwise call `create_cache_config` with the body plus "
        "`backend_id`:\n" + _block(config)
    )
    steps.append(
        "4. Call `list_cache_rules` for the backend. Rules are first match wins and new rules are appended, "
        "so call `create_cache_rule` once per rule below, **in this order**, skipping any rule whose "
        "`match_type`, `pattern`, `action`, and `tier` already exist:\n" + _block(rules)
    )
    if any(r["action"] == "bypass" for r in rules):
        steps[-1] += (
            "\n   If the backend had rules before this wizard, call `list_cache_rules` again and then "
            "`reorder_cache_rules` with `rule_ids` listing the bypass rules above first and every other "
            "rule after them in its current order, so an existing cache rule cannot shadow a bypass."
        )
    return (
        f"# Caching wizard: {profile} ({prof['tier']} tier)\n\n"
        + _HEADER
        + "\nSteps:\n"
        + "\n".join(steps)
        + "\n"
        + _finish(5, "Caching wizard", "Cache hit rates appear on the Caching page once traffic flows.")
    )


# ---------------------------------------------------------------------------
# Certificate
# ---------------------------------------------------------------------------

CERT_METHODS = ("http", "dns", "upload")


def normalize_domain(raw: str) -> tuple[str, bool]:
    domain = raw.strip().lower().rstrip(".")
    wildcard = domain.startswith("*.")
    return (domain[2:] if wildcard else domain), wildcard


def cert_payload(
    method: str, domain: str, wildcard: bool = False, email: str = "", dns_provider: str = ""
) -> dict[str, Any]:
    domain, typed_wildcard = normalize_domain(domain)
    wildcard = method == "dns" and (wildcard or typed_wildcard)
    base: dict[str, Any] = {
        "name": f"*.{domain}" if wildcard else domain,
        "domain": domain,
        "kind": "server",
        "auto_renew": True,
    }
    if method == "upload":
        return {**base, "provider": "custom", "fullchain": "<PEM from the user>", "key": "<PEM from the user>"}
    cfg = _presets()["certificate"]
    payload = {
        **base,
        "provider": "letsencrypt",
        "acme_challenge": method,
        "is_wildcard": wildcard,
        "key_type": cfg["key_type"],
        "auto_renew": cfg["auto_renew"],
    }
    if email.strip():
        payload["email"] = email.strip()
    if method == "dns":
        payload["dns_provider"] = dns_provider or "<provider id>"
        payload["dns_credentials"] = {"<field name>": "<value from the user>"}
    return payload


def _render_certificate(args: dict[str, Any]) -> str:
    method = _choice(args, "method", CERT_METHODS, "http")
    raw_domain = _arg(args, "domain")
    if not raw_domain:
        return "Certificate wizard: pass the `domain` (for example www.example.com). Ask the user, then fetch this prompt again."
    domain, typed_wildcard = normalize_domain(raw_domain)
    if typed_wildcard and method == "http":
        return "Certificate wizard: wildcard certificates need `method=dns`."
    payload = cert_payload(method, raw_domain, _flag(args, "wildcard"), _arg(args, "email"), _arg(args, "dns_provider"))
    listener = _arg(args, "listener")

    steps = [
        f'1. Call `list_certs`. Certificates are stored by domain: if one already has `domain` "{domain}", '
        "reuse it with `update_cert` instead of creating a second one (that returns 409). Apex and wildcard "
        "share that record, and a wildcard certificate also covers the apex. If the existing record has "
        "`is_wildcard: true`, keep `is_wildcard: true` and its `name` in the body below (HTTP-01 cannot "
        "renew it; use `method=dns`). If it is an apex certificate and this run asks for a wildcard, tell the "
        "user it will be replaced by one covering both names. If another valid certificate already covers "
        "the domain (`sans`), tell the user before continuing.",
    ]
    if method == "http":
        steps.append(
            "2. Pre-flight: call `list_listener_endpoints` and check there is an enabled non-TLS listener on port "
            "80 (or a force-HTTPS redirect from port 80). Without one the HTTP-01 challenge cannot succeed; "
            "stop and suggest the DNS method. The domain's DNS must already point at this server."
        )
    elif method == "dns":
        steps.append(
            "2. Pre-flight: call `list_dns_providers`. Use `client` to pick the `acme_sh` or `certbot` entry "
            "of the chosen provider and read its `env` (or `credentials_keys`) fields. Ask the user for every "
            "required field; never echo secrets back. Providers marked `custom_code` or `custom_plugin` "
            "need the full certificate form in the UI."
        )
    else:
        steps.append(
            "2. Ask the user to paste the full-chain certificate (PEM, `-----BEGIN CERTIFICATE-----`) and the "
            "private key (PEM, `PRIVATE KEY` block). Never echo the key back."
        )
    verb = "`create_cert` (or `update_cert` with the existing id)"
    steps.append(f"3. Call {verb} with:\n" + _block(payload))
    n = 4
    if method != "upload":
        steps.append(
            f"{n}. Call `issue_cert` with the certificate id. Poll `get_task_status` with the returned `task_id` "
            "(issuance can take several minutes; `get_cert_issue_status` shows progress). Then `list_certs` and "
            "confirm `not_after` is set and newer than before."
        )
        n += 1
    target = f'"{listener}"' if listener else "the HTTPS listener (port 443, `ssl_enabled: true`) the user wants"
    steps.append(
        f"{n}. Call `list_listener_endpoints` and find {target}. If the certificate is not in its "
        "`certificate_ids` yet, call `update_listener` with `certificate_ids` set to the existing ids plus the "
        "new one (and `certificate_id` too if it was empty). If there is no HTTPS listener, skip this and "
        "suggest the quick site setup on the dashboard."
    )
    n += 1
    return (
        f"# Certificate wizard: {payload['name']} ({method})\n\n"
        + _HEADER
        + "\nSteps:\n"
        + "\n".join(steps)
        + "\n"
        + _finish(n, "Certificate wizard", f"Then check that https://{domain}/ serves the new certificate.")
    )


# ---------------------------------------------------------------------------
# API Armor onboarding
# ---------------------------------------------------------------------------


def _render_api_armor(args: dict[str, Any]) -> str:
    cfg = _presets()["apiArmor"]
    enforce = _flag(args, "enforce")
    learn = _flag(args, "learn_schemas", True)
    listener = _arg(args, "listeners")
    prefix = cfg["preset_prefix"]
    report = cfg["report_only_action"]
    settings_change: dict[str, Any] = {"api_armor_enabled": True}
    if learn:
        settings_change["api_armor_schema_learning_enabled"] = True

    steps = [
        f"1. {_listener_step(listener, multi=True, optional=False)} Pick the HTTP listeners that serve the API; at least one is required.",
        "2. Call `get_api_armor_settings`. The update replaces every field, so build the body from the "
        "returned object, drop `warnings`, and set:\n"
        + _block(settings_change)
        + "Call `update_api_armor_settings` with that merged body (skip it if nothing changes). If it fails "
        "because HTTP Request Fingerprinting is off, stop and ask the user to turn it on under Feature "
        "Flags in the UI, then fetch this prompt again. Keep `api_armor_scope` as it is; listener opt-ins "
        "only take effect when it is `listener`.",
        "3. For each chosen listener whose `options.api_armor` is not true: call `get_listener`, then "
        '`update_listener` with `options` set to its existing options plus `"api_armor": true`.',
        f'4. Call `get_discovery_settings`. Unless it already shows `enabled: true` and `scope: "{cfg["discovery"]["scope"]}"`, '
        "call `update_discovery_settings` with:\n" + _block(cfg["discovery"]),
        "5. Call `run_analysis` to analyze what discovery has seen so far (it may be empty on a new "
        "setup; `list_endpoints` and `discovery_diff` show results later).",
        f"6. Call `list_preset_rules`, then `apply_preset_rules` with `listener_ids` from step 1. It only "
        f'creates presets that do not exist yet (names start with "{prefix}").',
    ]
    if enforce:
        steps.append(
            f"7. Call `list_security_rules`. For each rule whose name matches a preset from step 6, if its "
            "`action` differs from the preset's `action`, call `update_security_rule` with the preset action."
        )
    else:
        steps.append(
            f'7. Report-only: call `list_security_rules` and, for every rule whose name starts with "{prefix}" '
            f'and whose `action` is not `{report}`, call `update_security_rule` with `{{"action": "{report}"}}`.'
        )
    return (
        "# API Armor onboarding\n\n"
        + _HEADER
        + (
            "Mode: **enforce** (preset rules use their own actions)."
            if enforce
            else "Mode: **report-only** (preset rules only log). Re-run with `enforce=true` once the logs "
            "and discovery findings look right."
        )
        + "\n\nSteps:\n"
        + "\n".join(steps)
        + "\n"
        + _finish(
            8, "API Armor onboarding", "Then check `list_endpoints` and `get_recent_logs` after some API traffic."
        )
    )


# ---------------------------------------------------------------------------
# Protect this site
# ---------------------------------------------------------------------------


def waf_rule_name(listener_name: str) -> str:
    return wizard_presets.wizard_name(f"WAF {listener_name}")


def protect_waf_payload(listener_name: str, strictness: str, enforce: bool) -> dict[str, Any]:
    cfg = _presets()["protectSite"]
    return {
        "name": waf_rule_name(listener_name),
        "listener_id": "<listener id>",
        "enabled": True,
        "rule_set": cfg["waf"]["rule_set"],
        "engine": "On" if enforce else "DetectionOnly",
        "paranoia_level": cfg["paranoia_level"][strictness],
        "inbound_anomaly_threshold": cfg["waf"]["inbound_anomaly_threshold"],
        "outbound_anomaly_threshold": cfg["waf"]["outbound_anomaly_threshold"],
        "action": "block",
    }


def _spoofer_action(enforce: bool) -> str:
    return _presets()["bots"]["spoofer_enforce_action"] if enforce else "log"


def _render_protect_site(args: dict[str, Any]) -> str:
    cfg = _presets()["protectSite"]
    site_type = _choice(args, "site_type", tuple(cfg["siteTypes"]), "web")
    strictness = _choice(args, "strictness", STRICTNESS, "balanced")
    enforce = _flag(args, "enforce")
    listener = _arg(args, "listener")
    site = cfg["siteTypes"][site_type]
    lname = listener or "<listener name>"
    vp_mode = "block" if enforce else "detect"

    rate_limits = []
    for target in site["rate_limits"]:
        path = site["login_path"] if target == "login" else None
        body = rate_limit_payload(target, strictness, enforce, None, path, None, None, lname)
        body["listener_id"] = "<listener id>"
        rate_limits.append(body)

    feed_rules = [
        rule_payload("threatFeed", feed=feed, enforce=enforce, listener_ids=["<listener id>"]) for feed in cfg["feeds"]
    ]
    spoofer = spoofer_rule_payload(_spoofer_action(enforce))
    spoofer["listener_ids"] = ["<listener id>"]

    steps = [
        f"1. {_listener_step(listener, optional=False)} Use that listener's `name` wherever this prompt says "
        f'"{lname}".',
        "2. Call `get_crs_status`. If `mode` is not `filesystem`, call `download_crs`.",
        f'3. Call `list_waf_rules`. If another WAF rule (not named "{waf_rule_name(lname)}") already uses this '
        "listener, leave it alone and skip to step 4. Otherwise call `update_waf_rule` on the rule with this "
        "name, or `create_waf_rule`:\n" + _block(protect_waf_payload(lname, strictness, enforce)),
        "4. Call `bulk_update_vpatches` with:\n"
        + _block({"severities": cfg["vpatch_severities"], "enabled": True, "mode": vp_mode}),
        "5. Call `list_rate_limits`. For each body below, call `update_rate_limit` on the rate limit with the "
        "same name, or `create_rate_limit`:\n" + _block(rate_limits),
        "6. Call `get_feed_catalog`. For each of "
        + ", ".join(f"`{f}`" for f in cfg["feeds"])
        + " whose `subscription` is null, call `subscribe_feed_catalog_entry` with "
        '`{"auto_apply": true, "starter_rule": "none"}`.',
        "7. Call `list_security_rules`. For each rule below, `validate_security_rule` its expression, then "
        "`update_security_rule` on the rule with the same name or `create_security_rule`. When a rule "
        "already exists, keep its `listener_ids` and add this listener; if they are empty (every listener) "
        "keep them empty:\n" + _block([*feed_rules, spoofer]),
        f'8. Call `list_verified_bots` and `update_verified_bot` with `{{"enabled": true}}` for every bot in '
        + ", ".join(f"`{c}`" for c in cfg["verify_bot_categories"])
        + " that is off.",
    ]
    n = 9
    if site["api_armor"]:
        steps.append(
            f"{n}. Run the `api-armor-onboarding` workflow for this listener with "
            f"`enforce={'true' if enforce else 'false'}`."
        )
        n += 1
    return (
        f"# Protect this site: {site_type} ({strictness})\n\n"
        + _HEADER
        + (
            "Mode: **enforce** (the WAF blocks, virtual patches block, rules use their actions)."
            if enforce
            else "Mode: **monitor** (WAF detection only, virtual patches detect, rules log). Re-run with "
            "`enforce=true` once `get_waf_logs` and `get_recent_logs` show no false positives."
        )
        + "\n\nSteps:\n"
        + "\n".join(steps)
        + "\n"
        + _finish(n, "Protect this site wizard", "Then check `get_waf_logs` and `get_recent_logs` after some traffic.")
    )


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

_STRICTNESS_ARG = {
    "name": "strictness",
    "description": "relaxed, balanced (default), or strict",
    "required": False,
}
_ENFORCE_ARG = {
    "name": "enforce",
    "description": "true to apply the action to live traffic; default false logs only",
    "required": False,
}
_LISTENER_ARG = {
    "name": "listener",
    "description": "Listener name or id to scope to (optional)",
    "required": False,
}

PROMPTS: list[dict[str, Any]] = [
    {
        "name": "rate-limit-wizard",
        "description": "Create a preset rate limit for a login form, API, search, the whole site, "
        "or a custom path, at a chosen strictness. Mirrors the UI rate limit wizard.",
        "arguments": [
            {"name": "target", "description": "login (default), api, search, site, or custom", "required": False},
            _STRICTNESS_ARG,
            _LISTENER_ARG,
            {"name": "path", "description": "Path prefix override; required for target=custom", "required": False},
            {
                "name": "action",
                "description": "challenge or block when enforcing (default from preset)",
                "required": False,
            },
            _ENFORCE_ARG,
        ],
        "_render": _render_rate_limit,
    },
    {
        "name": "security-rule-wizard",
        "description": "Create a security list and a rule on it from a template: block countries, "
        "allow only certain IPs on a path, block ASNs or JA4 fingerprints, or block a "
        "threat feed. Mirrors the UI security rule wizard.",
        "arguments": [
            {
                "name": "template",
                "description": "blockCountries, allowOnlyIps, blockAsns, blockJa4, or threatFeed",
                "required": True,
            },
            {
                "name": "label",
                "description": "Short name for the list and rule (not used for threatFeed)",
                "required": False,
            },
            {
                "name": "values",
                "description": "Comma- or newline-separated entries (countries, IPs/CIDRs, ASNs, JA4)",
                "required": False,
            },
            {"name": "path", "description": "Path prefix for allowOnlyIps (default /admin)", "required": False},
            {"name": "feed", "description": "Catalog feed id for threatFeed, e.g. feodo_c2", "required": False},
            {"name": "listeners", "description": "Listener names or ids to scope to (optional)", "required": False},
            {
                "name": "action",
                "description": "block or challenge when enforcing (default from preset)",
                "required": False,
            },
            _ENFORCE_ARG,
        ],
        "_render": _render_security_rule,
    },
    {
        "name": "bot-management-wizard",
        "description": "Turn on verification for core bots (search engines, AI crawlers, AI agents), "
        "then log, challenge, or block clients that spoof a bot, and optionally AI "
        "training crawlers. Mirrors the UI bot management wizard.",
        "arguments": [
            {
                "name": "verify_categories",
                "description": "Bot categories to verify, comma-separated (default search)",
                "required": False,
            },
            {
                "name": "spoofer_action",
                "description": "off, log, challenge, or block for fake bots (default log)",
                "required": False,
            },
            {
                "name": "ai_crawler_action",
                "description": "off, log, or block for verified AI crawlers (default off)",
                "required": False,
            },
            {
                "name": "listeners",
                "description": "Listener names or ids to scope the rules to (optional)",
                "required": False,
            },
        ],
        "_render": _render_bots,
    },
    {
        "name": "caching-wizard",
        "description": "Turn on caching for a backend from a content profile (static assets, API "
        "responses, HTML, or large downloads on disk) with ordered bypass and cache "
        "rules. Mirrors the UI caching wizard.",
        "arguments": [
            {"name": "backend", "description": "Backend name or id", "required": False},
            {"name": "profile", "description": "static, api, html, or downloads (default static)", "required": False},
            {
                "name": "bypass",
                "description": "true (default) to add bypass rules for POST, /admin/, and ?nocache first",
                "required": False,
            },
        ],
        "_render": _render_caching,
    },
    {
        "name": "certificate-wizard",
        "description": "Get a TLS certificate for a domain with the HTTP or DNS challenge (or upload "
        "your own), with pre-flight checks, then attach it to an HTTPS listener. "
        "Mirrors the UI certificate wizard.",
        "arguments": [
            {
                "name": "domain",
                "description": "Domain, e.g. www.example.com (prefix *. for a wildcard)",
                "required": True,
            },
            {"name": "method", "description": "http (default), dns, or upload", "required": False},
            {"name": "wildcard", "description": "true to also cover *.domain (dns only)", "required": False},
            {
                "name": "dns_provider",
                "description": "DNS provider id from list_dns_providers (dns only)",
                "required": False,
            },
            {"name": "email", "description": "Contact email for expiry notices (optional)", "required": False},
            {"name": "listener", "description": "HTTPS listener name or id to attach to (optional)", "required": False},
        ],
        "_render": _render_certificate,
    },
    {
        "name": "api-armor-onboarding",
        "description": "Turn on API Armor for chosen listeners: opt them in, start endpoint "
        "discovery, learn schemas, and add the preset rules in report-only mode "
        "(or enforcing). Mirrors the UI API Armor onboarding wizard.",
        "arguments": [
            {"name": "listeners", "description": "Listener names or ids that serve the API", "required": False},
            {
                "name": "learn_schemas",
                "description": "true (default) to learn request schemas from traffic",
                "required": False,
            },
            {
                "name": "enforce",
                "description": "true to use the presets' own actions instead of log-only",
                "required": False,
            },
        ],
        "_render": _render_api_armor,
    },
    {
        "name": "protect-site",
        "description": "Apply a security baseline to a site's listener in one pass: OWASP CRS WAF, "
        "virtual patches, rate limits, threat feeds, bot verification, and API Armor "
        "for APIs, all in monitor mode unless enforcing. Mirrors the UI Protect this "
        "site wizard.",
        "arguments": [
            {"name": "listener", "description": "Listener name or id that serves the site", "required": False},
            {"name": "site_type", "description": "web (default), wordpress, api, or static", "required": False},
            _STRICTNESS_ARG,
            _ENFORCE_ARG,
        ],
        "_render": _render_protect_site,
    },
]
