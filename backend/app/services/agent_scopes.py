"""Agent scopes, scope bindings and policy expressions across both planes.

Bindings say "calling this HTTP endpoint / MCP tool needs scope X". They can be
written by hand or imported from two machine-readable sources:

- OpenAPI ``security`` requirements (``source="openapi"``)
- MCP tool annotations (``source="mcp_annotations"``): ``readOnlyHint`` maps to
  ``<namespace>:read``, everything else to ``<namespace>:write``, and an
  explicit ``destructiveHint: true`` requires human approval.
"""

from __future__ import annotations

from typing import Any

from sqlalchemy.orm import Session

from ..models.agent_governance import AgentScope, ScopeBinding
from ..models.api_armor import OpenApiSpec
from ..models.mcp import McpServer
from .agent_governance import normalize_scopes
from .mcp_policies import _shared_parse_expression as parse_expression  # also puts shared/ on sys.path

from shared.expression_core import (  # noqa: E402  isort:skip
    GOVERNANCE_PREFIXES as SHARED_PREFIXES,
    MCP_TOOL_BOOL_FIELDS as MCP_BOOL_FIELDS,
    is_governance_field,
    mcp_field_error,
)

SHARED_FIELDS = {"ip.src"}
MCP_PREFIXES = ("mcp.", "auth.")


def _http_bool_fields() -> set[str]:
    from .security_rules import _BOOL_FIELDS_SET

    return set(_BOOL_FIELDS_SET)


def _ast_fields_with_keys(node: Any) -> list[str]:
    """The fields as written, such as `mcp.arg["path"]`."""
    out: list[str] = []

    def walk(n: Any) -> None:
        if not isinstance(n, dict):
            return
        if n.get("field"):
            out.append(str(n["field"]))
        for child in n.get("children") or []:
            walk(child)
        walk(n.get("child"))

    walk(node)
    return list(dict.fromkeys(out))


def ast_fields(node: Any) -> list[str]:
    return list(dict.fromkeys(field.split("[", 1)[0] for field in _ast_fields_with_keys(node)))


def _is_shared(field: str) -> bool:
    return field in SHARED_FIELDS or field.startswith(SHARED_PREFIXES)


def _is_mcp(field: str) -> bool:
    return field.startswith(MCP_PREFIXES) or field in MCP_BOOL_FIELDS


def parse_policy_expression(expression: str, applies_to: str, action: str = "allow") -> tuple[dict, list[str]]:
    """Parse an agent policy for its plane(s); raise ValueError on fields the
    target engine cannot resolve (they would silently never match)."""
    if applies_to not in ("mcp", "http", "both"):
        raise ValueError(f"unknown applies_to {applies_to!r}")
    if action == "skip_dlp" and applies_to != "mcp":
        raise ValueError("skip_dlp only applies to MCP policies")
    if action == "skip_ratelimit" and applies_to == "both":
        raise ValueError("skip_ratelimit is plane-specific; use applies_to=http or mcp")
    bool_fields = set(MCP_BOOL_FIELDS)
    if applies_to == "http":
        bool_fields = _http_bool_fields()
    ast = parse_expression(expression, bool_fields=bool_fields)
    fields = ast_fields(ast)
    for f in fields:
        if f.startswith(SHARED_PREFIXES) and not is_governance_field(f):
            raise ValueError(f"unknown governance field {f!r}")
        if applies_to == "both" and not _is_shared(f):
            raise ValueError(
                f"field {f!r} is plane-specific; policies that apply to both planes may only use "
                "principal.*, target.*, budget.* and ip.src"
            )
        if applies_to == "http" and _is_mcp(f):
            raise ValueError(f"field {f!r} only exists on MCP calls")
        if applies_to == "mcp" and not (_is_mcp(f) or _is_shared(f)):
            raise ValueError(f"field {f!r} is not available on MCP calls")
    if applies_to == "mcp":
        for f in _ast_fields_with_keys(ast):
            if error := mcp_field_error(f):
                raise ValueError(error)
    return ast, fields


def updated_policy_ast(policy: Any, data: dict[str, Any]) -> dict | None:
    """The AST of a saved policy after an update with `data`; raise ValueError
    like `parse_policy_expression`.

    A policy from before a check was added can have an expression that fails it
    now. It must still be possible to turn such a policy off, or to rename it.
    """
    saved = (policy.expression, policy.applies_to or "mcp", policy.action or "allow")
    new = tuple(data.get(key, value) for key, value in zip(("expression", "applies_to", "action"), saved))
    try:
        return parse_policy_expression(*new)[0]
    except ValueError:
        if new != saved or (data.get("enabled") and not policy.enabled):
            raise
        return policy.expression_ast


# ---------------------------------------------------------------- suggestions


def _binding_key(b: dict[str, Any]) -> tuple:
    return (
        b.get("scope"),
        b.get("target_kind"),
        b.get("backend_id"),
        tuple(sorted(m.upper() for m in (b.get("methods") or []))),
        b.get("path_pattern") or None,
        b.get("mcp_server_id"),
        b.get("tool_glob") or None,
    )


def _existing_keys(db: Session) -> set[tuple]:
    scopes = {s.id: s.name for s in db.query(AgentScope).all()}
    keys: set[tuple] = set()
    for b in db.query(ScopeBinding).all():
        keys.add(
            _binding_key(
                {
                    "scope": scopes.get(b.scope_id),
                    "target_kind": b.target_kind,
                    "backend_id": b.backend_id,
                    "methods": b.methods or [],
                    "path_pattern": b.path_pattern,
                    "mcp_server_id": b.mcp_server_id,
                    "tool_glob": b.tool_glob,
                }
            )
        )
    return keys


def _mark_existing(db: Session, rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    keys = _existing_keys(db)
    for r in rows:
        r["exists"] = _binding_key(r) in keys
    return rows


def openapi_suggestions(db: Session, spec: OpenApiSpec) -> list[dict[str, Any]]:
    from .api_armor_schemas import extract_security_bindings, parse_openapi_spec

    doc = spec.spec_json if isinstance(spec.spec_json, dict) else parse_openapi_spec(spec.spec)[0]
    backends = list(spec.backend_ids or []) or [None]
    rows: list[dict[str, Any]] = []
    for op in extract_security_bindings(doc):
        note = f"{op['operation']} (OpenAPI spec {spec.name})"
        if op["requires_all"]:
            note += f"; the spec requires all of {', '.join(op['scopes'])} — bindings grant any one"
        for scope in op["scopes"]:
            for backend_id in backends:
                rows.append(
                    {
                        "source": "openapi",
                        "scope": scope,
                        "target_kind": "http",
                        "backend_id": backend_id,
                        "methods": [op["method"]],
                        "path_pattern": op["path"],
                        "requires_approval": False,
                        "cost_units": op["cost_units"],
                        "description": note,
                    }
                )
    return _mark_existing(db, rows)


def mcp_tool_suggestion(server: McpServer, tool: dict[str, Any]) -> dict[str, Any] | None:
    name = tool.get("name") if isinstance(tool, dict) else None
    if not isinstance(name, str) or not name:
        return None
    ann = tool.get("annotations") if isinstance(tool.get("annotations"), dict) else {}
    read_only = ann.get("readOnlyHint") is True
    destructive = ann.get("destructiveHint") is True and not read_only
    namespace = server.namespace or server.name
    hints = [h for h, on in (("read-only", read_only), ("destructive", destructive)) if on]
    title = ann.get("title") or tool.get("title")
    note = f"{title} — " if isinstance(title, str) and title else ""
    note += f"MCP tool {namespace}/{name}" + (f" ({', '.join(hints)})" if hints else "")
    return {
        "source": "mcp_annotations",
        "scope": f"{namespace}:{'read' if read_only else 'write'}",
        "target_kind": "mcp",
        "mcp_server_id": server.id,
        "tool_glob": name,
        "methods": [],
        "requires_approval": destructive,
        "cost_units": 0,
        "description": note,
    }


def mcp_suggestions(db: Session, server: McpServer) -> list[dict[str, Any]]:
    from ..core.valkey_client import _get_client
    from .mcp_policies import _get_server_catalog

    catalog = _get_server_catalog(server, _get_client()) or {}
    rows = [r for r in (mcp_tool_suggestion(server, t) for t in catalog.get("tools") or []) if r]
    return _mark_existing(db, rows)


def import_suggestions(
    db: Session, suggestions: list[dict[str, Any]], team_id: int | None, *, allow_global_scopes: bool = True
) -> dict[str, Any]:
    """Create missing scopes and bindings; existing identical bindings are skipped.
    Without ``allow_global_scopes`` a team import cannot bind an existing
    global scope."""
    keys = _existing_keys(db)
    by_name = {s.name: s for s in db.query(AgentScope).all()}
    created = skipped = 0
    new_scopes: list[str] = []
    for s in suggestions:
        name = normalize_scopes([s.get("scope")])
        if not name or name[0].endswith("*") or name[0] == "*":
            raise ValueError(f"invalid scope {s.get('scope')!r}")
        s = {**s, "scope": name[0]}
        if s.get("target_kind") not in ("http", "mcp"):
            raise ValueError("target_kind must be http or mcp")
        if s["target_kind"] == "mcp" and not (s.get("mcp_server_id") and s.get("tool_glob")):
            raise ValueError("MCP bindings need mcp_server_id and tool_glob")
        if _binding_key(s) in keys:
            skipped += 1
            continue
        scope = by_name.get(s["scope"])
        if scope is None:
            scope = AgentScope(name=s["scope"], team_id=team_id, description=None)
            db.add(scope)
            db.flush()
            by_name[scope.name] = scope
            new_scopes.append(scope.name)
        elif scope.team_id is not None and scope.team_id != team_id:
            raise ValueError(f"scope {scope.name!r} belongs to another team and can only be bound for that team")
        elif scope.team_id is None and team_id is not None and not allow_global_scopes:
            raise ValueError(f"scope {scope.name!r} is a global scope; only admins can bind it")
        db.add(
            ScopeBinding(
                scope_id=scope.id,
                team_id=team_id,
                target_kind=s["target_kind"],
                backend_id=s.get("backend_id"),
                methods=sorted({m.upper() for m in s.get("methods") or []}),
                path_pattern=s.get("path_pattern"),
                mcp_server_id=s.get("mcp_server_id"),
                tool_glob=s.get("tool_glob"),
                requires_approval=bool(s.get("requires_approval")),
                cost_units=int(s.get("cost_units") or 0),
                enabled=True,
                source=s.get("source") if s.get("source") in ("openapi", "mcp_annotations") else "manual",
                description=s.get("description"),
            )
        )
        keys.add(_binding_key(s))
        created += 1
    db.commit()
    return {"created": created, "skipped": skipped, "scopes_created": new_scopes}


def validate_binding(b: ScopeBinding) -> None:
    if b.target_kind == "http":
        if b.mcp_server_id or b.tool_glob or b.resource_glob or b.prompt_glob:
            raise ValueError("HTTP bindings cannot name MCP targets")
        if b.path_pattern and not b.path_pattern.startswith("/"):
            raise ValueError("path_pattern must start with /")
        for m in b.methods or []:
            if m.upper() not in ("GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
                raise ValueError(f"unknown HTTP method {m!r}")
        b.methods = sorted({m.upper() for m in b.methods or []})
    elif b.target_kind == "mcp":
        if b.backend_id or b.path_pattern or b.methods:
            raise ValueError("MCP bindings cannot name HTTP targets")
        if not (b.tool_glob or b.resource_glob or b.prompt_glob):
            raise ValueError("MCP bindings need a tool, resource or prompt glob")
    else:
        raise ValueError("target_kind must be http or mcp")
