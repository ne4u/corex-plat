"""WAF rule, exception, CRS, and snapshot endpoints."""

import os
from collections.abc import Iterator
from contextlib import contextmanager
from itertools import islice
from typing import Any, Literal

from fastapi import APIRouter, Depends, Form, HTTPException, Query, Request
from fastapi.encoders import jsonable_encoder
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import ValidationError
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from ...core.config import get_settings
from ...models.models import *
from ...schemas.settings import SettingCreate, SettingResponse
from ...schemas.waf import *
from ...services import vpatch, waf_before_limits
from ...services.settings import get_cap_keys, get_setting, set_setting
from ...services.waf_directives import *
from ...services.waf_signatures import crs_only_adds, signature_problem
from ..deps import get_current_user, get_db, rate_limit, rate_limit_by_ip, require_admin, require_write

settings = get_settings()
router = APIRouter()


# WAF
def _check_rule(db: Session, name: str | None, listener_id: int | None, backend_id: int | None, rid: int | None) -> None:
    if name and db.query(WafRule.id).filter(WafRule.name == name, WafRule.id != rid).first():
        raise HTTPException(status_code=409, detail=f"There is already a WAF policy called “{name}”")
    if listener_id is not None and not db.get(Listener, listener_id):
        raise HTTPException(status_code=400, detail=f"The listener of “{name}” does not exist")
    if backend_id is not None and not db.get(Backend, backend_id):
        raise HTTPException(status_code=400, detail=f"The backend of “{name}” does not exist")


@contextmanager
def _writes_rule(
    db: Session, name: str | None, listener_id: int | None, backend_id: int | None, rid: int | None = None
) -> Iterator[None]:
    """Says why a WAF rule cannot be written."""
    _check_rule(db, name, listener_id, backend_id, rid)
    try:
        yield
    except IntegrityError:
        db.rollback()
        # Another request may have taken the name in the meantime.
        _check_rule(db, name, listener_id, backend_id, rid)
        raise


def _check_signatures(db: Session, sec_rules: str | None, rule_set: str | None) -> None:
    # Beside the CRS of another policy, they can still work on other listeners.
    # The page names the problem then.
    if problem := signature_problem(sec_rules, crs_only_adds(db) if rule_set == "crs" else ()):
        raise HTTPException(status_code=400, detail=problem)


def _next_priority(db: Session, model: type[WafRule] | type[WafException]) -> int:
    last = db.query(model).order_by(model.priority.desc(), model.id.desc()).first()
    return (last.priority + 1) if last else 0


@router.get("/waf-rules", response_model=list[WafRuleResponse])
def list_waf_rules(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    return db.query(WafRule).order_by(WafRule.priority, WafRule.id).all()


@router.post("/waf-rules", response_model=WafRuleResponse)
def create_waf_rule(
    r: WafRuleCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    _check_signatures(db, r.sec_rules, r.rule_set)
    with _writes_rule(db, r.name, r.listener_id, r.backend_id):
        obj = WafRule(**r.model_dump(), priority=_next_priority(db, WafRule))
        db.add(obj)
        db.commit()
    db.refresh(obj)
    return obj


@router.put("/waf-rules/reorder")
def reorder_waf_rules(
    payload: WafRuleReorder, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    for priority, rid in enumerate(payload.ordered_ids):
        obj = db.get(WafRule, rid)
        if obj:
            obj.priority = priority
    db.commit()
    return {"ok": True}


@router.put("/waf-rules/{rid}", response_model=WafRuleResponse)
def update_waf_rule(
    rid: int, r_in: WafRuleUpdate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = db.get(WafRule, rid)
    if not obj:
        raise HTTPException(status_code=404, detail="WAF rule not found")
    changes = r_in.model_dump(exclude_unset=True)
    # Old ones do not keep a policy from being changed.
    signatures = changes.get("sec_rules", obj.sec_rules), changes.get("rule_set") or obj.rule_set
    if signatures != (obj.sec_rules, obj.rule_set):
        _check_signatures(db, *signatures)
    with _writes_rule(
        db, changes.get("name") or obj.name, changes.get("listener_id"), changes.get("backend_id"), rid
    ):
        for k, v in changes.items():
            setattr(obj, k, v)
        db.commit()
    db.refresh(obj)
    return obj


@router.delete("/waf-rules/{rid}")
def delete_waf_rule(rid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)):
    obj = db.get(WafRule, rid)
    if not obj:
        raise HTTPException(status_code=404, detail="WAF rule not found")
    # Its exceptions go too: kept without a rule, they would be for all of them.
    db.query(WafException).filter(WafException.waf_rule_id == rid).delete()
    db.query(WafRuleVersion).filter(WafRuleVersion.waf_rule_id == rid).delete()
    db.delete(obj)
    db.commit()
    return {"status": "ok"}


def _check_exception(db: Session, ex: WafException, known: tuple[str | None, str | None] = (None, None)) -> None:
    """``known``: how its condition and its field compared until now."""
    with db.no_autoflush:
        problem = exception_problem(ex)
        if ex.waf_rule_id is not None and not db.get(WafRule, ex.waf_rule_id):
            problem = "The WAF policy of the exception does not exist"
        # The WAF takes any other for "equals". So old ones stay as they are.
        for operator, before in zip((ex.condition_operator, ex.matcher), known, strict=True):
            if operator and operator not in EXCEPTION_OPERATORS and operator != before:
                problem = f"There is no way to compare called “{operator}”"
    if problem:
        db.rollback()
        raise HTTPException(status_code=400, detail=problem)


@router.get("/waf-exceptions", response_model=list[WafExceptionResponse])
def list_waf_exceptions(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    return db.query(WafException).order_by(WafException.priority, WafException.id).all()


@router.post("/waf-exceptions", response_model=WafExceptionResponse)
def create_waf_exception(
    e: WafExceptionCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    obj = WafException(**e.model_dump(), priority=_next_priority(db, WafException))
    _check_exception(db, obj)
    db.add(obj)
    db.commit()
    db.refresh(obj)
    return obj


@router.put("/waf-exceptions/reorder")
def reorder_waf_exceptions(
    payload: WafExceptionReorder, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    for priority, eid in enumerate(payload.ordered_ids):
        obj = db.get(WafException, eid)
        if obj:
            obj.priority = priority
    db.commit()
    return {"ok": True}


@router.put("/waf-exceptions/{eid}", response_model=WafExceptionResponse)
def update_waf_exception(
    eid: int,
    e_in: WafExceptionUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    obj = db.get(WafException, eid)
    if not obj:
        raise HTTPException(status_code=404, detail="Exception not found")
    known = obj.condition_operator, obj.matcher
    for k, v in e_in.model_dump(exclude_unset=True).items():
        setattr(obj, k, v)
    _check_exception(db, obj, known)
    db.commit()
    db.refresh(obj)
    return obj


@router.delete("/waf-exceptions/{eid}")
def delete_waf_exception(eid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)):
    obj = db.get(WafException, eid)
    if not obj:
        raise HTTPException(status_code=404, detail="Exception not found")
    db.delete(obj)
    db.commit()
    return {"status": "ok"}


@router.get("/waf/exception-options", response_model=WafExceptionOptionsResponse)
def get_waf_exception_options(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    """Merged suggestion catalog (rule ids/tags/msgs/zones/variables) used to
    populate the exception editor's type-ahead fields."""
    from ...services.waf_exception_options import get_exception_options

    return get_exception_options(db)


@router.post("/waf/exceptions/preview", response_model=WafExceptionPreviewResponse)
def preview_waf_exception(
    e: WafExceptionPreviewRequest, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)
):
    """Render the SecLang directives an exception would generate, without saving."""
    from ...services.waf_directives import _exception_lines

    obj = WafException(**e.model_dump())
    patched = bool(vpatch.directive_lines(vpatch.load_states(db), None))
    conditional, unconditional = _exception_lines([obj], patched)
    return {"conditional": conditional, "unconditional": unconditional, "problem": exception_problem(obj)}


@router.get("/waf/captcha", response_class=HTMLResponse)
def get_captcha_challenge(
    request: Request,
    cid: str = Query(""),
    db: Session = Depends(get_db),
    _=Depends(rate_limit_by_ip),
):
    from ...core.valkey_client import cache_get, cache_set
    from ...services.captcha_providers import render_challenge_page, render_error_page

    cfg = get_settings()
    # Look up the challenge context from Valkey using the opaque token.
    # The token was generated by HAProxy's captcha_ctx Lua action and stored
    # server-side with a short TTL covering only the redirect -> page load.
    # This keeps internal rule details (rule_id, rule_type, rule_name,
    # request_id) and the redirect destination out of the URL entirely,
    # preventing open redirect attacks.
    #
    # The challenge page is only served for a real issued challenge: a
    # missing, expired, already-solved, or fabricated token gets an error
    # page instead of a solvable widget. Otherwise anyone could request this
    # URL directly, solve the rendered challenge, and mint a _cv bypass
    # cookie without any rule ever matching their traffic.
    context = cache_get(f"cap:cid:{cid}") if cid else None
    if not (context and isinstance(context, dict)):
        return HTMLResponse(
            render_error_page(
                "Challenge Expired",
                "This security check link is invalid or has expired. Return to the page you were visiting to start a new one.",
                "",
                400,
            ),
            status_code=400,
        )
    pow_mode = _is_pow(context)
    provider_name = _challenge_provider_name(db, context)
    # Determine the site key for the provider this challenge renders with
    site_key = _get_provider_site_key(db, provider_name, cfg)
    if not site_key:
        detail = (
            "Invisible proof-of-work challenges need the Native (Cap) site key and secret."
            if pow_mode
            else "Set the site key and secret for the active captcha provider."
        )
        return HTMLResponse(render_error_page("CAPTCHA Not Configured", detail, "", 503), status_code=503)
    rule_id = int(context.get("i", 0) or 0)
    rule_type = str(context.get("t", "waf"))
    rule_name = str(context.get("n", ""))
    request_id = str(context.get("r", ""))

    cap_path = cfg.CAPTCHA_PROXY_PATH.rstrip("/")
    # Build provider instance (reCAPTCHA needs version + min_score from settings)
    provider = _build_provider(db, provider_name, cfg, pow_mode=pow_mode)
    # Render provider-specific widget + script + CSP
    widget_html = provider.render_widget_html(site_key, cap_path)
    script_html = provider.render_script_html(cfg, db)
    csp = provider.get_csp_directives(cfg, db)
    # The verify endpoint resolves everything it needs (rule attribution,
    # redirect target) from the server-side context — the only client input
    # it needs is the cid token itself.
    hidden_fields = {"cid": cid}
    html = render_challenge_page(
        widget_html=widget_html,
        script_html=script_html,
        csp=csp,
        form_action=f"{cap_path}/verify",
        hidden_fields=hidden_fields,
        request_id=request_id,
        is_invisible=provider.is_invisible(),
        **({"subtitle": "Verifying your browser. This takes a moment and needs no action."} if pow_mode else {}),
    )
    # Keep the token alive until verify: re-store it with the solve-window
    # TTL (the Lua-side TTL only covers redirect -> page load). The "l" flag
    # marks that the issued event was already logged so a refresh or
    # re-render of the same challenge page doesn't double-count. The token
    # is finally consumed (deleted) by the verify endpoint on a successful
    # solve.
    first_render = not context.get("l")
    if first_render:
        context["l"] = 1
        _log_challenge_event(db, rule_id, rule_type, rule_name, "issued", request_id=request_id or None)
    cache_set(f"cap:cid:{cid}", context, ttl=cfg.CAPTCHA_CHALLENGE_TTL_SECONDS)
    return HTMLResponse(html)


@router.post("/waf/verify-captcha")
async def verify_captcha(
    request: Request,
    cid: str = Form(""),
    cap_token: str | None = Form(None),
    g_recaptcha_response: str | None = Form(None, alias="g-recaptcha-response"),
    cf_turnstile_response: str | None = Form(None, alias="cf-turnstile-response"),
    db: Session = Depends(get_db),
    _=Depends(rate_limit_by_ip),
):
    from ...core import valkey_client
    from ...core.valkey_client import cache_get
    from ...services.captcha_providers import render_error_page

    cfg = get_settings()
    # Require the server-side challenge context bound to this cid. The token
    # is issued by HAProxy's captcha_store_ctx Lua action when a challenge
    # rule matches, and its TTL is extended when the challenge page renders.
    # Without a live context there is no real challenge — refuse rather than
    # mint a _cv bypass cookie for an arbitrary POST. Rule attribution and
    # the post-solve redirect target come from the stored context, so
    # client-supplied form fields can no longer forge stats or redirects.
    context = cache_get(f"cap:cid:{cid}") if cid else None
    if not (context and isinstance(context, dict)):
        return HTMLResponse(
            render_error_page(
                "Challenge Expired",
                "This security check has expired or was already completed. Return to the page you were visiting to start a new one.",
                "",
                400,
            ),
            status_code=400,
        )
    rule_id = int(context.get("i", 0) or 0)
    rule_type = str(context.get("t", "waf"))
    rule_name = str(context.get("n", ""))
    request_id = str(context.get("r", ""))
    redirect = _same_origin_redirect(str(context.get("u", "/")) or "/", request)

    provider_name = _challenge_provider_name(db, context)
    provider = _build_provider(db, provider_name, cfg, pow_mode=_is_pow(context))
    token_field = provider.get_token_field_name()
    # Pick the token from the provider-specific form field
    if token_field == "cap_token":
        token = cap_token
    elif token_field == "g-recaptcha-response":
        token = g_recaptcha_response
    elif token_field == "cf-turnstile-response":
        token = cf_turnstile_response
    else:
        token = None
    secret = _get_provider_secret(db, provider_name, cfg)
    if not secret:
        _log_challenge_event(db, rule_id, rule_type, rule_name, "failed", request_id=request_id or None)
        return HTMLResponse(
            render_error_page(
                "Verification Failed",
                "Captcha secret is not configured. Set the secret key for the active captcha provider.",
                request_id,
                400,
            ),
            status_code=400,
        )
    if not token:
        _log_challenge_event(db, rule_id, rule_type, rule_name, "failed", request_id=request_id or None)
        return HTMLResponse(
            render_error_page("Verification Failed", "No captcha token received. Please try again.", request_id, 400),
            status_code=400,
        )
    try:
        success = await provider.verify(token, secret, remote_ip=None)
    except Exception as exc:
        _log_challenge_event(db, rule_id, rule_type, rule_name, "failed", request_id=request_id or None)
        return HTMLResponse(
            render_error_page(
                "Service Unavailable", f"Captcha verification service is temporarily unavailable.", request_id, 502
            ),
            status_code=502,
        )

    if not success:
        _log_challenge_event(db, rule_id, rule_type, rule_name, "failed", request_id=request_id or None)
        return HTMLResponse(
            render_error_page("Verification Failed", "Captcha verification failed. Please try again.", request_id, 403),
            status_code=403,
        )

    _log_challenge_event(db, rule_id, rule_type, rule_name, "solved", request_id=request_id or None)
    # Ignore the client-supplied TTL — it comes from a hidden form field that
    # was populated from the query string, both of which are user-controlled.
    # An attacker could change the TTL to a huge value to get a long-lived
    # bypass cookie after solving just one challenge. Always use the
    # server-side captcha_valid_seconds setting instead.
    server_ttl = int(get_setting(db, "captcha_valid_seconds", "3600") or 3600)
    max_age = max(0, server_ttl)
    # Generate an opaque random token and store it in Valkey with the same TTL
    # as the cookie. HAProxy validates the cookie by looking up the token in
    # Valkey via a Lua action — if the key exists, the user previously solved
    # a challenge and the TTL hasn't expired. This replaces the old cap_valid=1
    # cookie which was trivially forgeable (any value bypassed challenge rules
    # because HAProxy only checked for cookie existence).
    #
    # The token is bound to the client that solved the challenge via a hash of
    # the client IP + User-Agent + JA4 TLS fingerprint. The HAProxy Lua action
    # recomputes this hash from the live request and compares it to the stored
    # value, so a leaked cookie cannot be replayed from a different client.
    import secrets as _secrets

    from ...core.valkey_client import set_cv_token
    from ...services.captcha_providers import compute_cv_binding_hash

    cookie_token = _secrets.token_hex(32)
    client_ip = request.client.host if request.client else ""
    user_agent = request.headers.get("user-agent", "")
    ja4_fp = request.headers.get("x-ja4-fingerprint", "")
    binding_hash = compute_cv_binding_hash(client_ip, user_agent, ja4_fp)
    # Valkey TTL must be > 0. With 0, the cookie goes when the browser closes, and
    # the token after 1 hour: browsers that restore their tabs keep such cookies.
    cv_ttl = max_age if max_age > 0 else 3600
    set_cv_token(cookie_token, binding_hash, ttl=cv_ttl)
    # Consume the challenge token so each issued challenge can mint exactly
    # one _cv cookie. Failed solve attempts leave it in place so the user can
    # retry within the solve window.
    client = valkey_client._get_client()
    if client:
        try:
            client.delete(f"cap:cid:{cid}")
        except Exception:
            pass
    response = RedirectResponse(url=redirect, status_code=302)
    response.set_cookie(
        key="_cv",
        value=cookie_token,
        # With 0, browsers would drop it at once, and the next page would ask again.
        max_age=max_age or None,
        httponly=True,
        samesite="lax",
    )
    return response


def _same_origin_redirect(url: str, request: Request) -> str:
    """Return ``url`` if its host matches the live request's, else ``"/"``.

    The stored redirect target was built by HAProxy from the original
    request's Host header, which is client-controlled on listeners without
    host restrictions. Without this check an attacker could craft a challenge
    link whose stored target points at an external origin and hand it to a
    victim (open redirect). The verify request always arrives on the same
    listener/host as the challenge, so the live request's hostname is the
    authoritative same-origin reference. Relative URLs and explicit
    http(s) URLs on the same host are allowed; everything else (other hosts,
    non-HTTP schemes like ``javascript:``, protocol-relative ``//host``,
    userinfo tricks like ``https://legit@evil``) falls back to ``"/"``.
    """
    from urllib.parse import urlparse

    try:
        parsed = urlparse(url)
    except Exception:
        return "/"
    if parsed.scheme and parsed.scheme.lower() not in ("http", "https"):
        return "/"
    if parsed.netloc:
        req_host = (request.url.hostname or "").lower()
        if not req_host or (parsed.hostname or "") != req_host:
            return "/"
    return url


def _get_provider_site_key(db: Session, provider_name: str, cfg: Any) -> str | None:
    """Return the site key for the active provider (settings table > env var)."""
    if provider_name == "cap":
        return get_cap_keys(db)[0]
    elif provider_name == "recaptcha":
        return get_setting(db, "recaptcha_site_key") or cfg.RECAPTCHA_SITE_KEY
    elif provider_name == "turnstile":
        return get_setting(db, "turnstile_site_key") or cfg.TURNSTILE_SITE_KEY
    return None


def _get_provider_secret(db: Session, provider_name: str, cfg: Any) -> str | None:
    """Return the secret for the active provider (settings table > env var)."""
    if provider_name == "cap":
        return get_cap_keys(db)[1]
    elif provider_name == "recaptcha":
        return get_setting(db, "recaptcha_secret") or cfg.RECAPTCHA_SECRET
    elif provider_name == "turnstile":
        return get_setting(db, "turnstile_secret") or cfg.TURNSTILE_SECRET
    return None


def _is_pow(context: dict) -> bool:
    """True when the agent issued this cid for an invisible PoW challenge."""
    return context.get("m") == "pow"


def _challenge_provider_name(db: Session, context: dict) -> str:
    """PoW challenges always use Cap; others use the configured provider."""
    if _is_pow(context):
        return "cap"
    return get_setting(db, "captcha_provider", "cap") or "cap"


def _build_provider(db: Session, provider_name: str, cfg: Any, pow_mode: bool = False):
    """Build a provider instance, reading version/min_score for reCAPTCHA."""
    from ...services.captcha_providers import CapInvisibleProvider, get_provider

    if pow_mode:
        return CapInvisibleProvider()
    if provider_name == "recaptcha":
        version = get_setting(db, "recaptcha_version") or cfg.RECAPTCHA_VERSION or "v2"
        min_score = float(get_setting(db, "recaptcha_min_score") or cfg.RECAPTCHA_MIN_SCORE or 0.5)
        return get_provider("recaptcha", version=version, min_score=min_score)
    return get_provider(provider_name)


def _log_challenge_event(
    db: Session, rule_id: int, rule_type: str, rule_name: str, event_type: str, request_id: str | None = None
) -> None:
    """Log a ChallengeEvent for per-rule solve rate statistics.

    Events without a rule association (rule_id <= 0) are dropped. Challenges
    are only ever issued by rules, and HAProxy's captcha_store_ctx action is
    always emitted with a real rule id — a rule_id of 0 means the request
    carried no server-side challenge context (e.g. a direct POST to the verify
    endpoint or a form rendered from an expired/invalid cid token). Recording
    those would create stats rows that belong to no rule.
    """
    if rule_id <= 0:
        return
    try:
        from ...models.waf import ChallengeEvent

        # If the rule name was not captured (e.g. Valkey context missing at
        # challenge-issue time), look it up from the source table so the stats
        # UI shows a human-readable label instead of "Rule #<id>".
        effective_name = rule_name or None
        if not effective_name and rule_id > 0:
            effective_name = _lookup_rule_name(db, rule_type, rule_id)
        db.add(
            ChallengeEvent(
                rule_type=rule_type,
                rule_id=rule_id if rule_id > 0 else None,
                rule_name=effective_name,
                event_type=event_type,
                client_ip=None,
                request_id=request_id,
            )
        )
        db.commit()
    except Exception:
        db.rollback()


def _lookup_rule_name(db: Session, rule_type: str, rule_id: int) -> str | None:
    """Look up a rule's name by type and ID from the source table."""
    try:
        if rule_type == "waf":
            from ...models.waf import WafRule

            rule = db.query(WafRule).filter(WafRule.id == rule_id).first()
            return rule.name if rule else None
        elif rule_type == "security":
            from ...models.models import SecurityRule

            rule = db.query(SecurityRule).filter(SecurityRule.id == rule_id).first()
            return rule.name if rule else None
        elif rule_type == "rate_limit":
            from ...models.models import RateLimit

            rule = db.query(RateLimit).filter(RateLimit.id == rule_id).first()
            return rule.name if rule else None
    except Exception:
        pass
    return None


# What writes events in the policy agent, see `record` in policy-agent/src.
EventModule = Literal[
    "waf", "rules", "ratelimit", "bans", "policy", "armor", "req_fp", "logic", "leak_watch", "governance"
]
EventResult = Literal["blocked", "redirected", "challenged", "wouldBlock", "noticed", "passed"]


def _event_result(event: dict[str, Any], module: str) -> str:
    """As outcomeOf in frontend/src/lib/waf.ts."""
    results = {"redirect": "redirected", "challenge": "challenged", "deny": "blocked", "drop": "blocked", "block": "blocked"}
    if result := results.get(event.get("action") or ""):
        return result
    if module != "waf":
        return "passed"
    return "noticed" if event.get("noticed") else "wouldBlock"


def _event_has(event: dict[str, Any], module: str, text: str) -> bool:
    """As the search in frontend/src/components/logging/EventsTab.tsx."""
    signatures = (event.get("rules") or [event]) if module == "waf" else []
    values = [event.get(k) for k in ("client", "uri", "host", "unique_id", "msg", "ja4")]
    values += [one.get(k) for one in signatures for k in ("rule_id", "msg", "target", "severity")]
    return any(text in str(value).lower() for value in values if value)


# The log can have 100 MB if it is not rotated by lines. The page asks every 10 seconds.
_MAX_LINES_READ = 50_000


@router.get("/waf/logs")
def get_waf_logs(
    limit: int = Query(100, ge=1, le=1000),
    module: EventModule | None = Query(None, description="Only events of this protection. Without it, those of all."),
    result: EventResult | None = Query(None, description="Only events with this result."),
    listener: int | None = Query(None, description="Only events of this listener. Only those of the WAF name it."),
    search: str = Query("", description="Only events with this in the address, path, host, ID, TLS fingerprint (JA4), or signatures."),
    user=Depends(get_current_user),
    _=Depends(rate_limit),
):
    """The latest events of the WAF and the other protections, the newest first."""
    from ...services.waf_metrics import _parse_line, event_module, latest_lines

    text = search.strip().lower()
    events: list[dict[str, Any]] = []
    try:
        for line in islice(latest_lines(), _MAX_LINES_READ):
            line = line.strip()
            own = event_module(line)
            if (module and own != module) or not (parsed := _parse_line(line)):
                continue
            # Not a decision, but a message of an older agent, such as that it started.
            if parsed.get("action") in (None, "unknown"):
                continue
            if (
                (result and _event_result(parsed, own) != result)
                or (listener is not None and parsed.get("listener_id") != listener)
                or (text and not _event_has(parsed, own, text))
            ):
                continue
            events.append({**parsed, "module": own, "raw": line})
            # Bans come in crowds. The limit is for what is asked for, or they push out the rest.
            if len(events) == limit:
                break
        return {"events": events}
    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))


@router.get("/waf/health")
def get_waf_health(user=Depends(get_current_user), _=Depends(rate_limit)):
    import socket
    import time

    from ...core.config import get_settings
    from ...core.database import SessionLocal
    from ...services.policy_agent import generate_bundle

    cfg = get_settings()
    config_ok = os.path.exists(cfg.POLICY_AGENT_CONFIG_PATH)
    log_ok = os.path.exists(cfg.POLICY_AGENT_LOG_PATH)
    reachable = False
    latency_ms = None
    last_error = None
    try:
        start = time.time()
        sock_addr = cfg.POLICY_AGENT_SOCKET
        if sock_addr.startswith("unix:"):
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
                s.settimeout(2)
                s.connect(sock_addr[5:])
        else:
            host, port = sock_addr.removeprefix("tcp:").rsplit(":", 1)
            with socket.create_connection((host, int(port)), timeout=2):
                pass
        reachable = True
        latency_ms = round((time.time() - start) * 1000, 2)
    except Exception as e:
        last_error = str(e)

    generated = False
    db = None
    counts = {}
    last_log_line = None
    try:
        db = SessionLocal()
        generate_bundle(db)  # not written: the agent would load changes that are not applied
        generated = True
        counts = {
            "waf_rules": db.query(WafRule).filter(WafRule.enabled == True).count(),
            "waf_exceptions": db.query(WafException).count(),
            "waf_rules_fail_open": db.query(WafRule).filter(WafRule.fail_open == True).count(),
        }
    except Exception as e:
        last_error = str(e)
    finally:
        if db:
            db.close()

    if log_ok:
        try:
            with open(cfg.POLICY_AGENT_LOG_PATH) as f:
                last_lines = deque(f, maxlen=1)
                if last_lines:
                    last_log_line = last_lines[0].strip()
        except Exception:
            pass

    return {
        "status": "ok" if (reachable and config_ok and generated) else "degraded",
        "agent_reachable": reachable,
        "agent_latency_ms": latency_ms,
        "config_present": config_ok,
        "log_present": log_ok,
        "config_generated": generated,
        "last_error": last_error,
        "last_log_line": last_log_line,
        "counts": counts,
        "agent_socket": cfg.POLICY_AGENT_SOCKET,
    }


# ---- CRS management ----


@router.get("/waf/crs/status")
def get_crs_status_endpoint(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    from ...services.crs_downloader import get_crs_status

    return get_crs_status(db)


@router.post("/waf/crs/download")
def download_crs_endpoint(db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)):
    from ...services.crs_downloader import download_crs

    result = download_crs(db, created_by=user.username if user else None)
    if not result["ok"]:
        raise HTTPException(status_code=400, detail=result.get("error", "Download failed"))
    return result


@router.get("/waf/crs/snapshots")
def list_crs_snapshots_endpoint(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    from ...services.crs_downloader import list_crs_snapshots

    return list_crs_snapshots(db)


@router.post("/waf/crs/rollback/{snapshot_id}")
def rollback_crs_endpoint(
    snapshot_id: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    from ...services.crs_downloader import rollback_crs

    result = rollback_crs(db, snapshot_id, created_by=user.username if user else None)
    if not result["ok"]:
        raise HTTPException(status_code=400, detail=result.get("error", "Rollback failed"))
    return result


@router.delete("/waf/crs/snapshots/{snapshot_id}")
def delete_crs_snapshot_endpoint(
    snapshot_id: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    from ...services.crs_downloader import delete_crs_snapshot

    result = delete_crs_snapshot(db, snapshot_id)
    if not result["ok"]:
        raise HTTPException(status_code=400, detail=result.get("error", "Delete failed"))
    return result


@router.put("/waf/crs/pinned-version", response_model=SettingResponse)
def set_crs_pinned_version_endpoint(
    s_in: SettingCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    from ...services.settings import set_setting

    version = s_in.value.strip() or None
    return set_setting(db, "crs_pinned_version", version)


@router.get("/waf/rules/export")
def export_waf_rules(db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)):
    return {
        waf_before_limits.MARK: True,
        "rules": [_columns(r) for r in db.query(WafRule).order_by(WafRule.priority, WafRule.id)],
        "exceptions": [_columns(e) for e in db.query(WafException).order_by(WafException.priority, WafException.id)],
    }


def _columns(row: WafRule | WafException) -> dict[str, Any]:
    return {c.key: getattr(row, c.key) for c in row.__table__.columns}


@router.post("/waf/rules/import")
def import_waf_rules(data: dict, db: Session = Depends(get_db), user=Depends(require_admin), _=Depends(rate_limit)):
    """Add all rules and exceptions of an export, or none of them."""
    rules, exceptions = data.get("rules") or [], data.get("exceptions") or []
    if not isinstance(rules, list) or not isinstance(exceptions, list) or not (rules or exceptions):
        raise HTTPException(status_code=400, detail="This is not an export of WAF policies")
    # The first policy of a listener decides. Older exports are in no order.
    rules, exceptions = _by_priority(rules), _by_priority(exceptions)
    left_out = waf_before_limits.keep_idle({
        waf_before_limits.MARK: data.get(waf_before_limits.MARK),
        "waf_rules": [r for r in rules if isinstance(r, dict)],
        "waf_exceptions": [e for e in exceptions if isinstance(e, dict)],
    })
    # The ids of the export belong to other rows here, or to none.
    new_ids: dict[Any, int] = {}
    entry: Any = None
    try:
        for entry in rules:
            # Its files are not in the export, so nothing is downloaded yet.
            rule = WafRuleImport.model_validate({**entry, "rule_set_last_updated_at": None, "rule_set_last_error": None}
                                                if isinstance(entry, dict) else entry)
            with _writes_rule(db, rule.name, rule.listener_id, rule.backend_id):
                obj = WafRule(**rule.model_dump(), priority=_next_priority(db, WafRule))
                db.add(obj)
                db.flush()
            new_ids[entry.get("id")] = obj.id
        for entry in exceptions:
            ex = WafExceptionCreate.model_validate(entry)
            if ex.waf_rule_id is not None:
                if ex.waf_rule_id not in new_ids:
                    raise HTTPException(status_code=400, detail=f"The policy of the exception “{ex.name}” is missing")
                ex.waf_rule_id = new_ids[ex.waf_rule_id]
            # One with a problem is not used, and the list says why.
            db.add(WafException(**ex.model_dump(), priority=_next_priority(db, WafException)))
            db.flush()
    except ValidationError as e:
        db.rollback()
        name = entry.get("name") if isinstance(entry, dict) else entry
        first = e.errors()[0]
        where = ".".join(str(part) for part in first["loc"])
        raise HTTPException(status_code=400, detail=f"“{name}” cannot be imported: {where}: {first['msg']}") from e
    except HTTPException:
        db.rollback()
        raise
    db.commit()
    return {"status": "ok", "rules": len(rules), "exceptions": len(exceptions), "left_out": left_out}


def _by_priority(entries: list[Any]) -> list[Any]:
    def place(entry: Any) -> int:
        priority = entry.get("priority") if isinstance(entry, dict) else None
        return priority if isinstance(priority, int) else 0

    return sorted(entries, key=place)


@router.get("/waf/rule-versions", response_model=list[WafRuleVersionResponse])
def list_waf_rule_versions(
    waf_rule_id: int | None = None, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)
):
    q = db.query(WafRuleVersion)
    if waf_rule_id:
        q = q.filter(WafRuleVersion.waf_rule_id == waf_rule_id)
    return q.order_by(WafRuleVersion.created_at.desc()).all()


def _waf_rule_version_max(db: Session) -> int:
    """Return the per-rule max snapshot count (0 = unlimited).

    Prefers the DB-backed setting, falling back to the env var default.
    """
    default = str(settings.WAF_RULE_VERSION_MAX_PER_RULE)
    try:
        return int(get_setting(db, "waf_rule_version_max_per_rule", default) or default)
    except (TypeError, ValueError):
        return settings.WAF_RULE_VERSION_MAX_PER_RULE


def _prune_waf_rule_versions(db: Session, waf_rule_id: int) -> int:
    """Delete oldest snapshots beyond the per-rule max for the given rule.

    Returns the number of snapshots removed. No-op when max is 0 (unlimited).
    """
    max_keep = _waf_rule_version_max(db)
    if max_keep <= 0:
        return 0
    total = db.query(WafRuleVersion).filter(WafRuleVersion.waf_rule_id == waf_rule_id).count()
    if total <= max_keep:
        return 0
    to_remove = (
        db.query(WafRuleVersion)
        .filter(WafRuleVersion.waf_rule_id == waf_rule_id)
        .order_by(WafRuleVersion.created_at.desc())
        .offset(max_keep)
        .all()
    )
    for v in to_remove:
        db.delete(v)
    db.commit()
    return len(to_remove)


@router.post("/waf/rules/{rid}/refresh-rule-set")
def refresh_rule_set(rid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)):
    """Manually trigger a download of a remote rule set."""
    rule = db.get(WafRule, rid)
    if not rule:
        raise HTTPException(status_code=404, detail="WAF rule not found")
    if rule.rule_set != "remote":
        raise HTTPException(status_code=400, detail="Rule set is not 'remote'")
    if not rule.rule_set_url:
        raise HTTPException(status_code=400, detail="No rule set URL configured")
    from ...services.rule_set_downloader import download_rule_set

    return download_rule_set(db, rule, created_by=user.username if user else "system")


@router.post("/waf/rules/{rid}/snapshot", response_model=WafRuleVersionResponse)
def snapshot_waf_rule(
    rid: int, version: str, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    rule = db.get(WafRule, rid)
    if not rule:
        raise HTTPException(status_code=404, detail="WAF rule not found")
    snapshot = WafRuleVersion(
        waf_rule_id=rid,
        version=version,
        snapshot=jsonable_encoder(_columns(rule)),
        created_by=user.username if user else None,
    )
    db.add(snapshot)
    db.commit()
    db.refresh(snapshot)
    _prune_waf_rule_versions(db, rid)
    return snapshot


@router.post("/waf/rules/{rid}/restore/{vid}", response_model=WafRuleResponse)
def restore_waf_rule(
    rid: int, vid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    rule = db.get(WafRule, rid)
    if not rule:
        raise HTTPException(status_code=404, detail="WAF rule not found")
    snapshot = db.query(WafRuleVersion).filter(WafRuleVersion.id == vid, WafRuleVersion.waf_rule_id == rid).first()
    if not snapshot:
        raise HTTPException(status_code=404, detail="Snapshot not found")
    # Its place, its name and whether it is on are not what was saved a version of.
    kept = {"name", "enabled", "rule_set_last_updated_at", "rule_set_last_error"}
    saved = {k: v for k, v in snapshot.snapshot.items() if k not in kept}
    try:
        settings_then = WafRuleRestore.model_validate(saved).model_dump(exclude_unset=True)
    except ValidationError as e:
        raise HTTPException(status_code=400, detail=f"This version cannot be restored: {e.errors()[0]['msg']}") from e
    with _writes_rule(db, rule.name, settings_then.get("listener_id"), settings_then.get("backend_id"), rid):
        for k, v in settings_then.items():
            setattr(rule, k, v)
        db.commit()
    db.refresh(rule)
    return rule


@router.get("/waf/rule-versions/max", response_model=SettingResponse)
def get_waf_rule_version_max(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    default = str(settings.WAF_RULE_VERSION_MAX_PER_RULE)
    value = get_setting(db, "waf_rule_version_max_per_rule", default)
    row = db.query(Setting).filter(Setting.key == "waf_rule_version_max_per_rule").first()
    if not row:
        row = Setting(key="waf_rule_version_max_per_rule", value=value)
    return row


@router.put("/waf/rule-versions/max", response_model=SettingResponse)
def set_waf_rule_version_max(
    s_in: SettingCreate, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    try:
        val = int(s_in.value)
        if val < 0:
            raise ValueError
    except (TypeError, ValueError):
        raise HTTPException(
            status_code=400, detail="waf_rule_version_max_per_rule must be a non-negative integer (0 = unlimited)"
        )
    return set_setting(db, "waf_rule_version_max_per_rule", str(val))


@router.delete("/waf/rule-versions/{vid}")
def delete_waf_rule_version(
    vid: int, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    snap = db.query(WafRuleVersion).filter(WafRuleVersion.id == vid).first()
    if not snap:
        raise HTTPException(status_code=404, detail="Snapshot not found")
    db.delete(snap)
    db.commit()
    return {"status": "ok"}


# CVE virtual patches
def _vpatch_packs() -> tuple[vpatch.VpatchPack, ...]:
    try:
        return vpatch.load_packs()
    except vpatch.VpatchManifestError as exc:
        raise HTTPException(status_code=500, detail=f"Bundled virtual-patch packs failed validation: {exc}") from exc


def _vpatch_or_404(pack_id: str) -> vpatch.VpatchPack:
    pack = next((p for p in _vpatch_packs() if p.id == pack_id), None)
    if pack is None:
        raise HTTPException(status_code=404, detail="Virtual patch not found")
    return pack


@router.get("/waf/vpatches")
def list_vpatches(db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    _vpatch_packs()
    return vpatch.list_view(db)


@router.get("/waf/vpatches/{pack_id}")
def get_vpatch(pack_id: str, db: Session = Depends(get_db), user=Depends(get_current_user), _=Depends(rate_limit)):
    pack = _vpatch_or_404(pack_id)
    state = vpatch.load_states(db).get(pack.id)
    return vpatch.pack_view(pack, state, vpatch.hits_by_pack(db), include_rules=True)


@router.put("/waf/vpatches/{pack_id}")
def update_vpatch(
    pack_id: str,
    body: VpatchStateUpdate,
    db: Session = Depends(get_db),
    user=Depends(require_write),
    _=Depends(rate_limit),
):
    pack = _vpatch_or_404(pack_id)
    state = vpatch.apply_update(
        db, pack, enabled=body.enabled, mode=body.mode, excluded_listener_ids=body.excluded_listener_ids,
    )
    db.commit()
    db.refresh(state)
    return vpatch.pack_view(pack, state, vpatch.hits_by_pack(db))


def _select_vpatches(pack_ids: list[str] | None, severities: list[str] | None = None) -> list[vpatch.VpatchPack]:
    packs = list(_vpatch_packs())
    if pack_ids is not None:
        unknown = sorted(set(pack_ids) - {p.id for p in packs})
        if unknown:
            raise HTTPException(status_code=404, detail=f"Unknown virtual patches: {', '.join(unknown)}")
        packs = [p for p in packs if p.id in set(pack_ids)]
    if severities:
        packs = [p for p in packs if p.severity in severities]
    return packs


@router.post("/waf/vpatches/bulk")
def bulk_update_vpatches(
    body: VpatchBulkRequest, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    if body.enabled is None and body.mode is None:
        raise HTTPException(status_code=400, detail="Nothing to change: set enabled and/or mode")
    packs = _select_vpatches(body.pack_ids, body.severities)
    states = vpatch.load_states(db)
    if body.only_off:
        packs = [p for p in packs if not (states.get(p.id) and states[p.id].enabled)]
    if body.only_new:
        packs = [
            p for p in packs
            if states.get(p.id) is None or (states[p.id].seen_revision or 0) < p.revision
        ]
    for pack in packs:
        vpatch.apply_update(db, pack, enabled=body.enabled, mode=body.mode)
    db.commit()
    return {"updated": [p.id for p in packs], **vpatch.list_view(db)}


@router.post("/waf/vpatches/seen")
def mark_vpatches_seen(
    body: VpatchSeenRequest, db: Session = Depends(get_db), user=Depends(require_write), _=Depends(rate_limit)
):
    packs = _select_vpatches(body.pack_ids)
    for pack in packs:
        vpatch.get_or_create_state(db, pack.id).seen_revision = pack.revision
    db.commit()
    return {"seen": [p.id for p in packs]}
