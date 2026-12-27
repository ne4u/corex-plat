import re
from datetime import date, datetime
from typing import Annotated, Any, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

_METHODS = ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS")
_PATH_PARAM = re.compile(r":[A-Za-z_][A-Za-z0-9_-]*")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
MAX_REMEMBER_SECONDS = 90 * 86400
_DENIED_STATUSES = [401, 403, 404]


class LogicObjectRef(BaseModel):
    """Where a request names an object. ``param`` is the query string, the
    body or a cookie, like PHP's ``$_REQUEST``."""

    source: Literal["path", "query", "form", "param", "cookie"]
    name: str = Field(min_length=1, max_length=128)

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = value.strip().removeprefix(":")
        if not value or _CONTROL.search(value):
            raise ValueError("parameter name is empty or has control characters")
        return value


class LogicCondition(LogicObjectRef):
    source: Literal["query", "form", "param", "cookie"]  # type: ignore[assignment]
    value: str = Field(min_length=1, max_length=256)


def _clean_path(value: str) -> str:
    """Refuse templates the agent rejects or could never match."""
    value = value.strip()
    if not value.startswith("/"):
        raise ValueError("path must start with '/'")
    if _CONTROL.search(value) or any(c in value for c in "?#%;\\"):
        raise ValueError("path must be written decoded, without a query string")
    segments = [s for s in value.split("/") if s]
    seen: set[str] = set()
    for i, seg in enumerate(segments):
        if seg in (".", ".."):
            raise ValueError("path must not contain '.' or '..' segments")
        if seg == "*":
            if i != len(segments) - 1:
                raise ValueError("'*' is only allowed as the last path segment")
        elif seg.startswith(":"):
            if not _PATH_PARAM.fullmatch(seg):
                raise ValueError(f"invalid path parameter '{seg}'")
            if seg.lower() in seen:
                raise ValueError(f"path parameter '{seg}' is used twice")
            seen.add(seg.lower())
    return "/" + "/".join(segments)


def _clean_location(value: str | None) -> str | None:
    """A page to be redirected to: a path and, if any, query parameters."""
    value = (value or "").strip()
    if not value:
        return None
    path, sep, query = value.partition("?")
    if _CONTROL.search(query) or "#" in query:
        raise ValueError("the redirect has an invalid query string")
    return _clean_path(path) + sep + query


def _seen_statuses(value: list[int]) -> list[int]:
    """The engine shows the agent no response without a body to inspect, so
    one of these would never count."""
    if unseen := sorted(set(value) & {204, 304}):
        raise ValueError(f"coreX does not see responses with status {', '.join(map(str, unseen))}")
    if any(not 200 <= s <= 399 for s in value):
        raise ValueError("a success status is between 200 and 399")
    return sorted(set(value))


class LogicEndpoint(BaseModel):
    """A page or API call."""

    methods: list[str] = Field(default_factory=list)
    path: str = Field(min_length=1, max_length=512)
    conditions: list[LogicCondition] = Field(default_factory=list, max_length=10)

    @field_validator("methods", "conditions", mode="before")
    @classmethod
    def _no_null_lists(cls, value: Any) -> Any:
        return [] if value is None else value

    @field_validator("methods")
    @classmethod
    def _methods(cls, value: list[str]) -> list[str]:
        methods = {m.strip().upper() for m in value}
        if unknown := methods - set(_METHODS):
            raise ValueError(f"unknown method: {', '.join(sorted(unknown))}")
        return [m for m in _METHODS if m in methods]

    @field_validator("path")
    @classmethod
    def _path(cls, value: str) -> str:
        return _clean_path(value)


class _Answered(LogicEndpoint):
    """An endpoint whose response is looked at."""

    @field_validator("methods")
    @classmethod
    def _no_head(cls, value: list[str]) -> list[str]:
        if value == ["HEAD"]:
            raise ValueError("coreX does not see responses to HEAD requests")
        return value


class LogicLoginStep(BaseModel):
    """A successful login on one of the rule's ``login_ids``."""

    kind: Literal["login"]
    within_seconds: int = Field(default=900, ge=1, le=MAX_REMEMBER_SECONDS)


class LogicTokenStep(BaseModel):
    """The age of the verified JWT, for logins at an identity provider."""

    kind: Literal["token"]
    claim: Literal["auth_time", "iat"] = "auth_time"
    within_seconds: int = Field(default=900, ge=1, le=MAX_REMEMBER_SECONDS)


class LogicRequestStep(_Answered):
    kind: Literal["request"]
    statuses: list[int] = Field(default_factory=lambda: [200], min_length=1, max_length=20)
    within_seconds: int = Field(default=900, ge=1, le=86400)

    _statuses = field_validator("statuses")(_seen_statuses)


LogicStep = Annotated[LogicLoginStep | LogicTokenStep | LogicRequestStep, Field(discriminator="kind")]


class LogicRuleBase(LogicEndpoint):
    """``path``, ``methods`` and ``conditions`` say what the rule protects.

    - ``claim_match``: the identifiers in ``object_refs`` must equal a claim of
      the caller's verified JWT.
    - ``login_match``: they must equal the username typed at one of the logins
      in ``login_ids``.
    - ``enumeration``: a user may ask for at most ``max_objects`` different
      identifiers in ``window_seconds``, and be refused at most ``max_denied``
      of them by the application; 0 turns a limit off. Users are those of the
      logins in ``login_ids`` or, without any, the subjects of verified JWTs.
      Nobody else is counted. A request was refused when the response has one of
      ``denied_statuses``, redirects to ``denied_location`` or contains one of
      ``denied_texts``. Over a limit, the rule applies to every request for an
      identifier until the window ends.
    - ``unseen``: a user of the logins in ``login_ids`` may ask only for
      identifiers that the application has shown them. coreX reads them from
      the links and forms to this endpoint in HTML pages and from redirects,
      and remembers each for ``window_seconds`` (default here: one day) after
      it was last shown or asked for. An identifier in a link that the request
      itself contained does not count as shown. Requests without a login are
      not checked, nor are logins from before the rule was applied until
      ``window_seconds`` have passed.
    - ``sequence``: the ``steps`` must have been done before, in this order. A
      ``login`` or ``token`` step comes first. Each ``within_seconds`` is the
      time until the next step, or the protected request after the last one.
      Without a ``login`` or ``token`` step, coreX follows the client address.

    ``missing_claim: ignore`` skips callers without a verified token or login; a
    login that showed no clear username still counts as a violation. Set
    ``ignore_case`` for ``login_match`` if the application's login accepts any
    spelling: else a user who types ``Alice`` is refused ``alice``.

    ``challenge`` lets anyone with a solved CAPTCHA through, so only ``block``
    protects the object. ``on_unavailable`` decides when Valkey does not answer
    and the login, step or identifier is not known locally. ``ban_seconds``
    (with ``block``) keeps a user who asked for someone else's object, for too
    many or for one never shown, away from everything the rule's listeners and
    backends serve.
    """

    name: str = Field(min_length=1, max_length=120)
    description: str | None = Field(default=None, max_length=1000)
    enabled: bool = True
    rule_type: Literal["claim_match", "login_match", "sequence", "enumeration", "unseen"] = "claim_match"
    listener_ids: list[int] = Field(default_factory=list)
    backend_ids: list[int] = Field(default_factory=list)
    object_refs: list[LogicObjectRef] = Field(default_factory=list, max_length=10)
    claim: str | None = Field(default=None, max_length=200)
    login_ids: list[int] = Field(default_factory=list, max_length=20)
    steps: list[LogicStep] = Field(default_factory=list, max_length=5)
    window_seconds: int = Field(default=3600, ge=60, le=86400)
    max_objects: int = Field(default=0, ge=0, le=10_000)
    max_denied: int = Field(default=0, ge=0, le=10_000)
    denied_statuses: list[int] = Field(default_factory=lambda: list(_DENIED_STATUSES), max_length=20)
    denied_location: str | None = Field(default=None, max_length=512)
    denied_texts: list[str] = Field(default_factory=list, max_length=10)
    missing_claim: Literal["violation", "ignore"] = "violation"
    on_unavailable: Literal["allow", "deny"] = "allow"
    ignore_case: bool = False
    allowed_values: list[str] = Field(default_factory=list, max_length=100)
    exempt_expression: str | None = Field(default=None, max_length=8192)
    action: Literal["log", "challenge", "block"] = "log"
    status_code: int = Field(default=403, ge=400, le=599)
    ban_seconds: int = Field(default=0, ge=0, le=MAX_REMEMBER_SECONDS)

    @field_validator("name", "claim")
    @classmethod
    def _stripped(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value or _CONTROL.search(value):
            raise ValueError("must not be blank")
        return value

    _location = field_validator("denied_location")(_clean_location)

    @field_validator(
        "listener_ids",
        "backend_ids",
        "allowed_values",
        "object_refs",
        "login_ids",
        "steps",
        "denied_statuses",
        "denied_texts",
        mode="before",
    )
    @classmethod
    def _null_is_empty(cls, value: Any) -> Any:
        return [] if value is None else value

    @field_validator("allowed_values")
    @classmethod
    def _allowed(cls, value: list[str]) -> list[str]:
        out = list(dict.fromkeys(v.strip() for v in value if v.strip()))
        if any(len(v) > 256 for v in out):
            raise ValueError("an allowed value is longer than 256 characters")
        return out

    @field_validator("denied_statuses")
    @classmethod
    def _refusals(cls, value: list[int]) -> list[int]:
        if any(not 400 <= s <= 599 for s in value):
            raise ValueError("denied_statuses: a refusal has a status between 400 and 599")
        return sorted(set(value))

    @field_validator("denied_texts")
    @classmethod
    def _texts(cls, value: list[str]) -> list[str]:
        out = list(dict.fromkeys(v.strip() for v in value if v.strip()))
        if any(len(v) > 256 for v in out):
            raise ValueError("denied_texts: a text is longer than 256 characters")
        return out

    @property
    def uses_login(self) -> bool:
        if self.rule_type == "enumeration":
            return bool(self.login_ids)
        return self.rule_type in ("login_match", "unseen") or any(s.kind == "login" for s in self.steps)

    @model_validator(mode="after")
    def _fits_its_type(self) -> LogicRuleBase:
        """Require what the type needs and drop what it does not use, so a
        rule that changed its type carries nothing over."""
        if self.rule_type == "sequence":
            if not self.steps:
                raise ValueError("a sequence needs at least one step")
            if any(s.kind != "request" for s in self.steps[1:]):
                raise ValueError("a login or token step has to come first")
            if self.ban_seconds:
                raise ValueError("a sequence cannot ban a user")
            self.object_refs, self.allowed_values = [], []
        else:
            if not self.object_refs:
                raise ValueError("object_refs: name at least one identifier")
            self.steps = []
        if self.rule_type == "enumeration":
            if not self.max_objects and not self.max_denied:
                raise ValueError("max_objects, max_denied: set at least one limit")
        else:
            self.max_objects = self.max_denied = 0
        if self.rule_type == "unseen":
            if any(ref.source == "cookie" for ref in self.object_refs):
                raise ValueError("object_refs: no page shows what a cookie holds")
            if "window_seconds" not in self.model_fields_set:
                self.window_seconds = 86400
        elif self.rule_type != "enumeration":
            self.window_seconds = 3600
        if self.rule_type in ("enumeration", "unseen"):
            # Spelling never makes another object here.
            self.ignore_case = False
        if not self.max_denied:
            self.denied_statuses, self.denied_location, self.denied_texts = list(_DENIED_STATUSES), None, []
        elif not (self.denied_statuses or self.denied_location or self.denied_texts):
            raise ValueError("max_denied: say how the application refuses a request")
        if self.rule_type == "claim_match":
            if not self.claim:
                raise ValueError("claim: name the JWT claim to compare with")
        else:
            self.claim = None
        if not self.uses_login:
            self.login_ids = []
        elif not self.login_ids:
            raise ValueError("login_ids: choose at least one login")
        if self.ban_seconds and self.action != "block":
            raise ValueError("only a blocking rule can ban a user")
        params = {s[1:].lower() for s in self.path.split("/") if s.startswith(":")}
        for ref in self.object_refs:
            if ref.source == "path" and ref.name.lower() not in params:
                raise ValueError(f"the path has no parameter ':{ref.name}'")
        return self


class LogicLoginBase(_Answered):
    """An application's own login form: the request that logs in, and what the
    response looks like when it worked.

    A redirect back to the login page never counts as success. Set
    ``success_location`` when failures redirect somewhere else, or when a
    successful login leads back to the same page. ``remember_seconds`` counts
    from the last request a rule looked at; make it at least as long as the
    application keeps users logged in.
    """

    name: str = Field(min_length=1, max_length=120)
    enabled: bool = True
    listener_ids: list[int] = Field(default_factory=list)
    backend_ids: list[int] = Field(default_factory=list)
    methods: list[str] = Field(default_factory=lambda: ["POST"])
    username_field: str | None = Field(default=None, max_length=128)
    session_cookie: str = Field(min_length=1, max_length=128)
    success_statuses: list[int] = Field(default_factory=lambda: [302, 303], min_length=1, max_length=20)
    success_location: str | None = Field(default=None, max_length=512)
    remember_seconds: int = Field(default=86400, ge=300, le=MAX_REMEMBER_SECONDS)

    _statuses = field_validator("success_statuses")(_seen_statuses)
    _location = field_validator("success_location")(_clean_location)

    @field_validator("listener_ids", "backend_ids", mode="before")
    @classmethod
    def _null_is_empty(cls, value: Any) -> Any:
        return [] if value is None else value

    @field_validator("name")
    @classmethod
    def _name(cls, value: str) -> str:
        value = value.strip()
        if not value or _CONTROL.search(value):
            raise ValueError("must not be blank")
        return value

    @field_validator("username_field")
    @classmethod
    def _username_field(cls, value: str | None) -> str | None:
        value = (value or "").strip()
        if _CONTROL.search(value):
            raise ValueError("username_field has control characters")
        return value or None

    @field_validator("session_cookie")
    @classmethod
    def _session_cookie(cls, value: str) -> str:
        value = value.strip()
        # RFC 6265 cookie-name (an HTTP token).
        if not re.fullmatch(r"[A-Za-z0-9!#$%&'*+.^_`|~-]+", value):
            raise ValueError("session_cookie must be a valid cookie name")
        return value

    @model_validator(mode="after")
    def _location_needs_a_redirect(self) -> LogicLoginBase:
        if self.success_location and not any(300 <= s <= 399 for s in self.success_statuses):
            raise ValueError("success_location needs a redirect status such as 302")
        return self


class LogicLoginCreate(LogicLoginBase):
    pass


class LogicLoginResponse(BaseModel):
    """``seen``: when the agent last reported each outcome (``login_ok``,
    ``login_failed``, ``login_no_user``, ``login_no_session``)."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    enabled: bool
    listener_ids: list[int] | None = None
    backend_ids: list[int] | None = None
    methods: list[str] | None = None
    path: str
    conditions: list[dict[str, Any]] | None = None
    username_field: str | None = None
    session_cookie: str
    success_statuses: list[int] | None = None
    success_location: str | None = None
    remember_seconds: int
    created_at: datetime | None = None
    updated_at: datetime | None = None
    seen: dict[str, datetime] = Field(default_factory=dict)
    used_by: list[str] = Field(default_factory=list)


class LogicRuleCreate(LogicRuleBase):
    pass


class LogicExemption(BaseModel):
    expression: str = Field(max_length=8192)


class LogicExemptionCheck(BaseModel):
    ok: bool
    error: str | None = None


class LogicRuleWarning(BaseModel):
    code: str
    items: list[str] = Field(default_factory=list)


class LogicRuleResponse(BaseModel):
    """Stored rows as they are, without the write checks: a rule saved under
    older validation must still load so it can be fixed."""

    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    description: str | None = None
    enabled: bool
    rule_type: str
    listener_ids: list[int] | None = None
    backend_ids: list[int] | None = None
    methods: list[str] | None = None
    path: str
    conditions: list[dict[str, Any]] | None = None
    object_refs: list[dict[str, Any]] | None = None
    claim: str | None = None
    login_ids: list[int] | None = None
    steps: list[dict[str, Any]] | None = None
    window_seconds: int
    max_objects: int
    max_denied: int
    denied_statuses: list[int] | None = None
    denied_location: str | None = None
    denied_texts: list[str] | None = None
    missing_claim: str
    on_unavailable: str
    ignore_case: bool
    allowed_values: list[str] | None = None
    exempt_expression: str | None = None
    action: str
    status_code: int
    ban_seconds: int
    created_at: datetime | None = None
    updated_at: datetime | None = None
    events_24h: int = 0
    warnings: list[LogicRuleWarning] = Field(default_factory=list)


class LogicEventResponse(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    captured_at: datetime
    unique_id: str | None = None
    rule_id: int | None = None
    rule_name: str | None = None
    action: str | None = None
    reason: str | None = None
    identity: str | None = None
    issuer: str | None = None
    client_ip: str | None = None
    method: str | None = None
    host: str | None = None
    path: str | None = None
    source: str | None = None
    object: str | None = None
    status: int | None = None
    listener_id: int | None = None
    repeats: int = 0


class LogicUsage(BaseModel):
    """How far one of a rule's counts goes. ``windows``: how many time windows
    of users were counted, ``over``: in how many the limit was passed.
    ``usual``: 99 % of them stayed at or below this; ``suggested``: a limit
    that leaves room above it. Both are None while there are too few windows,
    or while more than 1 % pass the limit, which hides how far they would go."""

    windows: int
    over: int
    usual: int | None = None
    suggested: int | None = None


class LogicRuleUsage(BaseModel):
    """Usage in the last four weeks under the rule's present settings. A part
    is None without that limit, or when Valkey does not answer."""

    windows_needed: int
    since: date | None = None
    objects: LogicUsage | None = None
    denied: LogicUsage | None = None


class LogicPage(BaseModel):
    """An endpoint that takes an identifier no rule looks at. ``login_ids``:
    logins on its listener. ``verified_tokens``: whether API Armor has verified
    a token there."""

    listener_id: int
    hosts: list[str] = Field(default_factory=list)
    path: str
    conditions: list[LogicCondition] = Field(default_factory=list)
    object_ref: LogicObjectRef
    requests: int
    login_ids: list[int] = Field(default_factory=list)
    verified_tokens: bool = False


class LogicPages(BaseModel):
    """``discovery``: which requests API discovery looks at. With ``off`` the
    pages are those it saw before."""

    discovery: Literal["off", "armor", "all"]
    pages: list[LogicPage] = Field(default_factory=list)


__all__ = [
    "LogicCondition",
    "LogicEventResponse",
    "LogicLoginBase",
    "LogicLoginCreate",
    "LogicLoginResponse",
    "LogicObjectRef",
    "LogicPage",
    "LogicPages",
    "LogicRuleBase",
    "LogicRuleCreate",
    "LogicRuleResponse",
    "LogicRuleUsage",
    "LogicRuleWarning",
    "LogicUsage",
]
