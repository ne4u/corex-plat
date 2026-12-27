import os
import re
from dataclasses import dataclass

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.models import (
    Listener,
    WafException,
    WafRule,
)
from . import vpatch

settings = get_settings()


def _safe_token(value: str | None) -> str:
    """Sanitize a value used as a SecLang config token."""
    if not isinstance(value, str):
        value = str(value) if value is not None else ""
    return value.replace("\r", "").replace("\n", " ").replace('"', "'").strip()


def _escape_pattern(value: str) -> str:
    """Escape double quotes and backslashes for a SecLang regex pattern token."""
    return value.replace("\\", "\\\\").replace('"', '\\"')


def _scope_check_lines(primary: WafRule) -> list[str]:
    """Generate a skipAfter block if the rule has path/method/content type filters."""
    lines = []
    checks = []
    marker = "HAPROXY-WAF-SCOPE-END"

    path = _safe_token(primary.path_pattern)
    if path:
        pat = _escape_pattern(path)
        checks.append(f'SecRule REQUEST_URI "!@beginsWith {pat}" "id:990100,phase:1,pass,nolog,skipAfter:{marker}"')
    ctypes = _safe_token(primary.content_types)
    if ctypes:
        ctypes_list = [c.strip() for c in ctypes.split(",") if c.strip()]
        # Chain the content-type rules so the skip only happens when none of the
        # allowed prefixes match.
        for i, ct in enumerate(ctypes_list):
            rule_id = 990102 + i
            is_last = i == len(ctypes_list) - 1
            if is_last:
                checks.append(
                    f'SecRule REQUEST_HEADERS:Content-Type "!@beginsWith {ct}" "id:{rule_id},phase:1,pass,nolog,skipAfter:{marker}"'
                )
            else:
                checks.append(
                    f'SecRule REQUEST_HEADERS:Content-Type "!@beginsWith {ct}" "id:{rule_id},phase:1,pass,nolog,chain"'
                )

    if checks:
        lines.append("# Scope / context filters")
        lines.extend(checks)
        lines.append(f"SecMarker {marker}")
    return lines


# Content types of the responses whose body the CRS reads, as in
# modsecurity.conf-recommended. Without the directive the engine reads every
# type, and the CRS takes minified JavaScript for leaked PHP or Ruby errors
# (953100, 956100). Custom rules can add a type: the directive accumulates.
_RESPONSE_BODY_TYPES = "text/plain text/html text/xml"

_OP_MAP = {
    "equals": "@streq",
    "contains": "@contains",
    "regex": "@rx",
    "startsWith": "@beginsWith",
    "gt": "@gt",
    "lt": "@lt",
}


def _seclang_op(op: str | None) -> str:
    """Map a matcher/condition operator name to a SecLang @operator."""
    return _OP_MAP.get(_safe_token(op), "@streq")


def _split_multi(value: str | None) -> list[str]:
    """Split a multi-value exception field into clean, de-duplicated tokens.

    The UI stores multi-select values as comma-separated strings, but values
    saved before that UI existed may be whitespace-separated. Split on both.
    """
    tok = _safe_token(value)
    if not tok:
        return []
    out: list[str] = []
    seen = set()
    for part in re.split(r"[,\s]+", tok):
        part = part.strip()
        if part and part not in seen:
            seen.add(part)
            out.append(part)
    return out


def _split_msgs(value: str | None) -> list[str]:
    """Split a multi-message field on commas only.

    Rule messages legitimately contain spaces ("Path Traversal Attack"), so
    unlike _split_multi only commas are treated as separators.
    """
    tok = _safe_token(value)
    if not tok:
        return []
    out: list[str] = []
    seen = set()
    for part in tok.split(","):
        part = part.strip()
        if part and part not in seen:
            seen.add(part)
            out.append(part)
    return out


def _exception_targets(zone: str | None, variable: str | None) -> list[str]:
    """Build exclusion target list ("ZONE:variable") from multi-zone + variable."""
    zones = _split_multi(zone)
    var = _safe_token(variable)
    if zones:
        return [f"{z}:{var}" if var else z for z in zones]
    return [var] if var else []


def _exception_ctl_actions(
    action: str,
    rule_ids: list[str],
    rule_tags: list[str],
    rule_msgs: list[str],
    targets: list[str],
) -> list[str]:
    """Build the ctl: action strings for a conditional exception.

    Returns one ctl action per selector value (and per target for target
    exclusions), so a multi-value exception removes/excludes every selected
    rule and zone.
    """
    selectors = [("Id", v) for v in rule_ids] + [("Tag", v) for v in rule_tags] + [("Msg", v) for v in rule_msgs]
    if action == "remove":
        if selectors:
            return [f"ctl:ruleRemoveBy{k}={v}" for k, v in selectors]
        # No specific rule target: disable the entire rule engine for the
        # remainder of this transaction. This is the "bypass all rules" case
        # (e.g. skip the WAF entirely when REQUEST_URI contains a given path).
        # Without this, a "remove" exception with no rule_id/tag/msg was
        # silently dropped and never reached the generated config.
        return ["ctl:ruleEngine=Off"]
    elif action == "allow" and targets:
        return [f"ctl:ruleRemoveTargetBy{k}={v};{t}" for k, v in selectors for t in targets]
    elif action == "comment":
        return [f"ctl:ruleRemoveBy{k}={v}" for k, v in selectors]
    return []


def _exception_lines(exceptions: list[WafException]) -> tuple[list[str], list[str]]:
    """Split exception directives into conditional and unconditional groups.

    Returns ``(conditional_lines, unconditional_lines)``.

    **Conditional** exceptions use runtime ``ctl:ruleRemove*`` actions inside a
    ``SecRule``. These only affect rules evaluated *after* the ctl action fires
    in the current transaction, so they **must** be emitted before the CRS
    ``Include`` directives. Otherwise the CRS rules have already run (and the
    blocking meta-rules like 949110/959100 have already denied the request) by
    the time the ctl takes effect.

    **Unconditional** exceptions use config-time directives
    (``SecRuleRemoveById``, ``SecRuleUpdateTargetByTag``, etc.) that remove or
    alter rules regardless of when they execute, so they can stay after the
    includes (matching the CRS convention where ``crs-setup.conf`` removals
    appear before the rules, and post-include removals also work).
    """
    conditional: list[str] = []
    unconditional: list[str] = []

    for ex in exceptions:
        action = _safe_token(ex.action) or "remove"
        # rule_id/rule_tag/zone may hold comma- or space-separated lists;
        # rule_msg only splits on commas (messages legitimately contain spaces).
        rule_ids = _split_multi(ex.rule_id)
        rule_tags = _split_multi(ex.rule_tag)
        rule_msgs = _split_msgs(ex.rule_msg)
        variable = _safe_token(ex.variable)
        update_action = _safe_token(ex.update_action)
        update_target = _safe_token(ex.update_target)
        matcher = _safe_token(ex.matcher)
        value = _safe_token(ex.value)
        cond_var = _safe_token(ex.condition_variable)
        cond_op = _safe_token(ex.condition_operator)
        cond_val = _safe_token(ex.condition_value)
        first_selector = (rule_ids or rule_tags or rule_msgs or [""])[0]

        targets = _exception_targets(ex.zone, variable)
        has_condition = bool(cond_var and cond_val)
        has_matcher = bool(matcher and value and targets and action == "allow")

        # Each emitted conditional SecRule gets its own rule id, spaced per
        # exception so multi-value expansions can't collide with the next
        # exception's ids. ex.id is None for unsaved (preview) exceptions.
        id_base = 990200 + (ex.id or 0) * 100
        id_seq = 0

        # --- Conditional exceptions (condition_variable + condition_value) ---
        # Use ctl:ruleRemoveById / ctl:ruleRemoveTargetById as SecRule actions
        # so the exception only applies when the condition matches.
        if has_condition:
            cond_operator = _seclang_op(cond_op)
            cond_pattern = _escape_pattern(cond_val)
            if has_matcher:
                # Chain condition + matcher: only exclude when both match.
                # Emit one chained pair per target so each selected zone is
                # checked against the matcher independently.
                matcher_op = _seclang_op(matcher)
                matcher_pattern = _escape_pattern(value)
                for target in targets:
                    for ctl in _exception_ctl_actions("allow", rule_ids, rule_tags, rule_msgs, [target]):
                        ex_id = id_base + id_seq
                        id_seq += 1
                        conditional.append(
                            f'SecRule {cond_var} "{cond_operator} {cond_pattern}" "id:{ex_id},phase:1,pass,nolog,chain"'
                        )
                        conditional.append(f'    SecRule {target} "{matcher_op} {matcher_pattern}" "{ctl}"')
            else:
                for ctl in _exception_ctl_actions(action, rule_ids, rule_tags, rule_msgs, targets):
                    ex_id = id_base + id_seq
                    id_seq += 1
                    conditional.append(
                        f'SecRule {cond_var} "{cond_operator} {cond_pattern}" "id:{ex_id},phase:1,pass,nolog,{ctl}"'
                    )
            if action == "comment":
                conditional.append(f"# Exception '{_safe_token(ex.name)}': conditional {action} for {first_selector}")
            continue

        # --- Matcher-only exceptions (matcher + value, no condition) ---
        # Exclude a variable from a rule only when the variable content matches.
        if has_matcher:
            matcher_op = _seclang_op(matcher)
            matcher_pattern = _escape_pattern(value)
            for target in targets:
                for ctl in _exception_ctl_actions("allow", rule_ids, rule_tags, rule_msgs, [target]):
                    ex_id = id_base + id_seq
                    id_seq += 1
                    conditional.append(
                        f'SecRule {target} "{matcher_op} {matcher_pattern}" "id:{ex_id},phase:1,pass,nolog,{ctl}"'
                    )
            continue

        # --- Unconditional exceptions (no condition, no matcher) ---
        for rule_id in rule_ids:
            if action == "remove":
                unconditional.append(f"SecRuleRemoveById {rule_id}")
            elif action == "comment":
                unconditional.append(f"# Exception '{_safe_token(ex.name)}': disabled rule {rule_id}")
                unconditional.append(f"SecRuleRemoveById {rule_id}")
            elif action == "allow" and targets:
                for target in targets:
                    unconditional.append(f"SecRuleUpdateTargetById {rule_id} !{target}")
            elif action == "update" and update_target and update_action:
                unconditional.append(f'SecRuleUpdateActionById {rule_id} "{update_action}"')
                unconditional.append(f"SecRuleUpdateTargetById {rule_id} !{update_target}")

        for rule_tag in rule_tags:
            if action == "remove":
                unconditional.append(f"SecRuleRemoveByTag {rule_tag}")
            elif action == "allow" and targets:
                for target in targets:
                    unconditional.append(f"SecRuleUpdateTargetByTag {rule_tag} !{target}")
            elif action == "update" and update_target and update_action:
                unconditional.append(f'SecRuleUpdateActionByTag {rule_tag} "{update_action}"')
                unconditional.append(f"SecRuleUpdateTargetByTag {rule_tag} !{update_target}")

        for rule_msg in rule_msgs:
            if action == "remove":
                unconditional.append(f"SecRuleRemoveByMsg {rule_msg}")
            elif action == "allow" and targets:
                for target in targets:
                    unconditional.append(f"SecRuleUpdateTargetByMsg {rule_msg} !{target}")
            elif action == "update" and update_target and update_action:
                unconditional.append(f'SecRuleUpdateActionByMsg {rule_msg} "{update_action}"')
                unconditional.append(f"SecRuleUpdateTargetByMsg {rule_msg} !{update_target}")

    return conditional, unconditional


def _rate_limit_lines(primary: WafRule) -> list[str]:
    """Generate rate-limiting directives using the IP collection.

    NOTE: the SecLang engine's setvar action only supports the TX collection, so
    persistent IP-based counting inside the WAF is not currently supported.
    Rate limiting is enforced in HAProxy (stick-tables / sc-inc-gpc0).
    """
    # Returning an empty list avoids the invalid "setvar:ip.*" directives that
    # would cause: "invalid arguments, expected collection TX".
    return []


def _app_directives(
    db: Session,
    rules: list[WafRule],
    exceptions: list[WafException],
    *,
    listener_id: int | None = None,
    vpatch_states: dict | None = None,
) -> str:
    """Build SecLang directives for one application as a multi-line string."""
    if not rules:
        return "SecRuleEngine Off\n"

    # Use the first enabled rule for the base engine / paranoia / thresholds.
    # If multiple rules are bound to the same listener, their custom rules and
    # exceptions are merged, but the tuning parameters come from the first.
    primary = rules[0]
    # The engine mode is independent of the rule's action. Even with "allow" or
    # "log" the engine has to deny, or nobody knows what would have been
    # blocked; the policy agent gets the action beside these directives and
    # decides with it what becomes of the request.
    engine = _safe_token(primary.engine) or "On"
    paranoia = max(1, min(4, int(primary.paranoia_level or 1)))
    inbound = int(primary.inbound_anomaly_threshold or 5)
    outbound = int(primary.outbound_anomaly_threshold or 4)

    lines = [
        f'SecAction "id:900001,phase:1,nolog,pass,setvar:tx.paranoia_level={paranoia}"',
        f'SecAction "id:900002,phase:1,nolog,pass,setvar:tx.inbound_anomaly_score_threshold={inbound}"',
        f'SecAction "id:900003,phase:1,nolog,pass,setvar:tx.outbound_anomaly_score_threshold={outbound}"',
    ]

    # Methods listed on any bound rule extend the CRS allowed-methods policy.
    # Rule 911100 enforces tx.allowed_methods, whose crs-setup default
    # (GET HEAD POST OPTIONS) would otherwise reject PUT/DELETE/PATCH.
    allowed_methods = ["GET", "HEAD", "POST", "OPTIONS"]
    for r in rules:
        for m in _safe_token(r.http_methods).split(","):
            m = re.sub(r"[^A-Za-z0-9_-]", "", m).upper()
            if m and m not in allowed_methods:
                allowed_methods.append(m)
    if len(allowed_methods) > 4:
        lines.append(
            f"SecAction \"id:990110,phase:1,nolog,pass,"
            f"setvar:'tx.allowed_methods={' '.join(allowed_methods)}'\""
        )

    # Rule set version / plugin metadata
    for r in rules:
        if r.rule_set_version:
            lines.append(f"# Rule set {r.rule_set} version {r.rule_set_version}")
        plugins = r.rule_set_plugins or []
        if plugins:
            lines.append(f"# Plugins: {','.join(str(p) for p in plugins)}")

    # Scope checks must appear before the rules they should skip
    scope = _scope_check_lines(primary)
    if scope:
        lines.extend(scope)

    rate = _rate_limit_lines(primary)
    if rate:
        lines.extend(rate)

    # Conditional/matcher exceptions use runtime ctl: actions that only affect
    # rules evaluated AFTER them in the transaction, so they must appear before
    # the CRS Include directives. Otherwise CRS rules (and the blocking
    # meta-rules 949110/959100) have already fired by the time the ctl takes
    # effect, and the exception silently does nothing.
    conditional_exceptions, unconditional_exceptions = _exception_lines(exceptions)
    if conditional_exceptions:
        lines.append("# Conditional exceptions (must precede rule set includes)")
        lines.extend(conditional_exceptions)

    if engine != "Off":
        if vpatch_states is None:
            vpatch_states = vpatch.load_states(db)
        lines.extend(vpatch.directive_lines(vpatch_states, listener_id))

    # CRS lives on the shared volume once downloaded (WAF > Signatures).
    # zentinel-modsec has no @-prefixed embedded aliases like coraza-spoa's
    # image did, so the coraza.conf-recommended body-access directives are
    # emitted inline and a missing download degrades to a comment rather
    # than an Include that fails the whole profile load.
    rule_sets = {r.rule_set for r in rules}
    if rule_sets & {"coraza", "owasp-crs", "crs"}:
        from .crs_downloader import _agent_crs_path, _crs_dir, get_active_crs_version

        lines.extend(["SecRequestBodyAccess On", "SecResponseBodyAccess On"])
        lines.append(f"SecResponseBodyMimeType {_RESPONSE_BODY_TYPES}")
        active_crs = get_active_crs_version(db)
        if active_crs and os.path.exists(_crs_dir(active_crs)):
            crs_path = _agent_crs_path(active_crs)
            lines.append(f"Include {crs_path}/crs-setup.conf.example")
            lines.append(f"Include {crs_path}/rules/*.conf")
        else:
            lines.append("# OWASP CRS rule set selected but not installed — download a version under WAF > Signatures")

    # Remote rule sets: Include downloaded .conf files from the shared volume.
    from .rule_set_downloader import _agent_include_path, _rule_file_path

    for r in rules:
        if r.rule_set == "remote" and r.rule_set_url:
            abs_path = _rule_file_path(r.name)
            if os.path.exists(abs_path):
                agent_path = _agent_include_path(r.name)
                lines.append(f"Include {agent_path}")
            else:
                lines.append(f"# Remote rule set '{r.name}' not yet downloaded from {r.rule_set_url}")

    # Unconditional exceptions (config-time SecRuleRemove*/SecRuleUpdate*
    # directives) are emitted after the includes. These work regardless of
    # position because they modify the rule set at config load time.
    if unconditional_exceptions:
        lines.append("# Unconditional exceptions")
        lines.extend(unconditional_exceptions)

    # Custom rules from all enabled rules, as they were written: `"` around an
    # action list and `'` around a message in it mean different things.
    for r in rules:
        lines.extend(line.strip() for line in (r.sec_rules or "").splitlines() if line.strip())

    # Set the rule engine last so it overrides the DetectionOnly default in
    # the engine defaults. CRS ships with crs-setup.conf which uses pass
    # by default; the scoring meta-rules (e.g. 949110) use explicit deny so
    # they will block once the engine is On.
    lines.append(f"SecRuleEngine {engine}")

    return "\n".join(lines) + "\n"


def _enabled_rules(rules: list[WafRule]) -> list[WafRule]:
    return [r for r in rules if r.enabled]


def _listener_default_backend_id(db: Session, listener_id: int | None) -> int | None:
    if listener_id is None:
        return None
    listener = db.get(Listener, listener_id)
    return listener.default_backend_id if listener else None


def _preload_waf_context(db: Session) -> tuple[list[WafRule], list[WafException], dict[int, int | None]]:
    """One-shot load of WAF rules, exceptions, and listener→default backend."""
    all_rules = db.query(WafRule).order_by(WafRule.priority, WafRule.id).all()
    all_exceptions = db.query(WafException).order_by(WafException.priority, WafException.id).all()
    listeners = db.query(Listener).all()
    defaults = {l.id: l.default_backend_id for l in listeners}
    return all_rules, all_exceptions, defaults


def _rules_for_listener_cached(
    enabled: list[WafRule],
    listener_id: int | None,
    defaults: dict[int, int | None],
) -> list[WafRule]:
    default_backend_id = defaults.get(listener_id) if listener_id is not None else None
    if listener_id is None:
        default_backend_id = None

    specific = [
        r
        for r in enabled
        if r.listener_id == listener_id and (r.backend_id is None or r.backend_id == default_backend_id)
    ]
    if specific:
        global_rules = [
            r for r in enabled if r.listener_id is None and (r.backend_id is None or r.backend_id == default_backend_id)
        ]
        return specific + global_rules

    return [
        r for r in enabled if r.listener_id is None and (r.backend_id is None or r.backend_id == default_backend_id)
    ]


def _rules_for_listener(db: Session, listener_id: int | None) -> list[WafRule]:
    all_rules, _, defaults = _preload_waf_context(db)
    return _rules_for_listener_cached(_enabled_rules(all_rules), listener_id, defaults)


@dataclass
class WafRuleIndex:
    """Preloaded WAF rules, exceptions, and listener defaults for one generation."""

    enabled_rules: list[WafRule]
    defaults: dict[int, int | None]
    all_exceptions: list[WafException]

    def rules_for(self, listener_id: int | None) -> list[WafRule]:
        return _rules_for_listener_cached(self.enabled_rules, listener_id, self.defaults)


def waf_rule_index(db: Session) -> WafRuleIndex:
    all_rules, all_exceptions, defaults = _preload_waf_context(db)
    return WafRuleIndex(_enabled_rules(all_rules), defaults, all_exceptions)


def _exceptions_for_rules(
    rules: list[WafRule],
    all_exceptions: list[WafException] | None = None,
    db: Session | None = None,
) -> list[WafException]:
    rule_ids = {r.id for r in rules}
    # Global exceptions (waf_rule_id is None) apply to every app block, matching
    # the nullable FK and the UI's "Global" option. Without this, a global
    # exception is silently dropped and never reaches the generated config, so
    # the on-disk file doesn't change and the "unapplied changes" banner never
    # appears after creating one.
    if all_exceptions is None:
        assert db is not None
        all_exceptions = db.query(WafException).order_by(WafException.priority, WafException.id).all()
    return [
        e
        for e in all_exceptions
        if e.waf_rule_id is None or e.waf_rule_id in rule_ids
    ]


def rules_for_listener(
    db: Session,
    listener_id: int | None,
    *,
    index: WafRuleIndex | None = None,
) -> list[WafRule]:
    """Return all enabled WAF rules that apply to a listener."""
    if index is not None:
        return index.rules_for(listener_id)
    return _rules_for_listener(db, listener_id)


# What the policy agent gets of a request body at most.
INSPECTED_BODY_MAX = 1024 * 1024


def allows_large_bodies(rules: list[WafRule]) -> bool:
    """Whether a longer body gets through once its start was checked. As for
    Fail Open, the first rule that covers a listener decides."""
    return bool(rules and rules[0].allow_large_bodies)


def has_waf_for_listener(
    db: Session,
    listener_id: int,
    *,
    index: WafRuleIndex | None = None,
) -> bool:
    """Return True when at least one enabled WAF rule matches the listener."""
    return bool(rules_for_listener(db, listener_id, index=index))


def per_listener_directives(db: Session) -> list[tuple[int | None, str, list[WafRule]]]:
    """Return ``(listener_id, directives)`` pairs for the policy-agent bundle.

    One entry per enabled listener that has matching enabled WAF rules, plus a
    ``(None, directives)`` global fallback for backend-agnostic rules. The
    directive text is the same SecLang the coraza-spoa apps consumed — the
    agent compiles each profile into its own engine instance.

    Replaces ``generate_coraza_spoa_config``: the SPOA YAML packaging
    (bind/log/applications) is gone — profiles are keyed by listener in
    ``policy-agent.json`` and selected via the ``xngin_var listener_id``
    metadata the dataplane attaches to each request.
    """
    index = waf_rule_index(db)
    listeners = db.query(Listener).all()
    vpatch_states = vpatch.load_states(db)

    out: list[tuple[int | None, str, list[WafRule]]] = []
    seen: set[int] = set()
    for listener in listeners:
        if not listener.enabled or listener.id in seen:
            continue
        rules = index.rules_for(listener.id)
        if not rules:
            continue
        seen.add(listener.id)
        out.append((
            listener.id,
            _app_directives(
                db, rules, _exceptions_for_rules(rules, index.all_exceptions),
                listener_id=listener.id, vpatch_states=vpatch_states,
            ),
            rules,
        ))

    global_rules = index.rules_for(None)
    if global_rules:
        out.append((
            None,
            _app_directives(
                db, global_rules, _exceptions_for_rules(global_rules, index.all_exceptions),
                vpatch_states=vpatch_states,
            ),
            global_rules,
        ))

    return out


def waf_profile_for_listener(
    listener_id: int | None,
    db: Session,
    *,
    index: WafRuleIndex | None = None,
) -> str:
    """Profile name the dataplane/agent resolve for a given listener."""
    if listener_id is not None and rules_for_listener(db, listener_id, index=index):
        return f"listener_{listener_id}"
    return "default"
