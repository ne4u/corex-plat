"""API Armor schema management service.

Handles OpenAPI spec import (parsing OpenAPI 3.x JSON/YAML into per-endpoint
JSON Schemas) and learned schema inference (merging observed request bodies
into per-endpoint schemas).
"""

import json
import re
from typing import Any

from sqlalchemy.orm import Session
from sqlalchemy.orm.attributes import flag_modified

from ..core.config import get_settings
from ..models.api_armor import ApiSchema, OpenApiSpec
from .api_armor_paths import PathRejected, canonicalize_path
from .api_armor_paths import path_matches as segments_match

_MAX_SPEC_BYTES = 2_000_000
_MAX_REF_DEPTH = 32
_MAX_REF_NODES = 10_000
_MAX_LEARNED_SCHEMAS = 5_000


class _Budget:
    def __init__(self) -> None:
        self.nodes = 0

    def tick(self) -> None:
        self.nodes += 1
        if self.nodes > _MAX_REF_NODES:
            raise ValueError("OpenAPI schema expansion exceeded the size cap")


def parse_openapi_spec(spec_text: str) -> tuple[dict, str]:
    """Parse an OpenAPI spec string (JSON or YAML) into a dict.

    Returns (parsed_spec, version_string).
    Raises ValueError on parse failure.
    """
    if spec_text is None or len(spec_text) > _MAX_SPEC_BYTES:
        raise ValueError("OpenAPI spec exceeds the 2MB size cap")
    # Try JSON first
    try:
        spec = json.loads(spec_text)
    except json.JSONDecodeError:
        # Try YAML (simple fallback — requires PyYAML). Aliases are rejected
        # so a YAML anchor bomb cannot expand without bound.
        try:
            import yaml

            class _NoAliasLoader(yaml.SafeLoader):
                def ignore_aliases(self, data: Any) -> bool:
                    return True

            spec = yaml.load(spec_text, Loader=_NoAliasLoader)
        except ImportError:
            raise ValueError("Spec is not valid JSON and PyYAML is not installed for YAML parsing")
        except ValueError:
            raise
        except Exception as e:
            raise ValueError(f"Failed to parse spec as YAML: {e}")

    if not isinstance(spec, dict):
        raise ValueError("Spec must be a JSON/YAML object")

    # Detect OpenAPI version
    if "openapi" in spec:
        version = str(spec["openapi"])
    elif "swagger" in spec:
        version = f"swagger/{spec['swagger']}"
    else:
        version = "unknown"

    return spec, version


def extract_schemas_from_openapi(spec: dict) -> list[dict]:
    """Extract per-endpoint request body schemas from an OpenAPI spec.

    Returns a list of dicts with keys: method, path, schema, name.
    Only extracts request body schemas (not response schemas).
    """
    schemas = []
    paths = spec.get("paths", {})
    components = spec.get("components", {}).get("schemas", {}) if isinstance(spec.get("components"), dict) else {}
    definitions = spec.get("definitions", {}) if isinstance(spec.get("definitions"), dict) else {}
    budget = _Budget()

    for path, path_item in paths.items():
        if not isinstance(path_item, dict):
            continue

        for method in ["get", "post", "put", "patch", "delete", "head", "options"]:
            if method not in path_item or not isinstance(path_item[method], dict):
                continue

            operation = path_item[method]
            request_body = operation.get("requestBody", {})
            body_required = bool(request_body.get("required")) if isinstance(request_body, dict) else False
            if isinstance(request_body, dict) and "$ref" in request_body:
                request_body = resolve_ref(request_body, components, definitions, budget, [], spec)
                body_required = bool(request_body.get("required")) if isinstance(request_body, dict) else body_required
            content = request_body.get("content", {}) if isinstance(request_body, dict) else {}
            # Swagger 2 keeps the body schema under parameters[].
            if not content and isinstance(operation.get("parameters"), list):
                for param in operation["parameters"]:
                    if isinstance(param, dict) and param.get("in") == "body" and "schema" in param:
                        content = {"application/json": {"schema": param["schema"]}}
                        body_required = bool(param.get("required"))
                        break

            schema_ref = _json_media_schema(content)
            if not schema_ref:
                continue

            resolved_schema = resolve_ref(schema_ref, components, definitions, budget, [], spec)

            # Build a descriptive name
            operation_id = operation.get("operationId", "")
            name = operation_id or f"{method.upper()} {path}"

            schemas.append(
                {
                    "name": name,
                    "method": method.upper(),
                    "path": normalize_path(path),
                    "schema": resolved_schema,
                    "body_required": body_required,
                }
            )

    return schemas


def _json_media_schema(content: Any) -> dict:
    """Pick the JSON request schema, including ``+json`` vendor types."""
    if not isinstance(content, dict):
        return {}
    preferred = content.get("application/json")
    if isinstance(preferred, dict) and preferred.get("schema"):
        return preferred["schema"]
    for media, body in content.items():
        if not isinstance(media, str) or not isinstance(body, dict):
            continue
        essence = media.split(";", 1)[0].strip().lower()
        subtype = essence.split("/", 1)[-1]
        if subtype == "json" or subtype.endswith("+json"):
            schema = body.get("schema")
            if isinstance(schema, dict):
                return schema
    return {}


def resolve_ref(
    schema: dict,
    components: dict,
    definitions: dict | None = None,
    budget: _Budget | None = None,
    stack: list[str] | None = None,
    root: dict | None = None,
) -> dict:
    """Resolve a $ref, including OpenAPI 3 and Swagger 2 definitions.

    Cycles and expansion bombs raise ValueError instead of recursing forever.
    """
    if definitions is None:
        definitions = components
    if budget is None:
        budget = _Budget()
    if stack is None:
        stack = []
    budget.tick()
    if not isinstance(schema, dict):
        return schema
    if "$ref" not in schema:
        return resolve_nested_refs(schema, components, definitions, budget, stack, root)

    ref = schema["$ref"]
    if not isinstance(ref, str):
        raise ValueError("OpenAPI $ref must be a string")
    if ref in stack:
        raise ValueError(f"cyclic $ref: {ref}")
    if len(stack) >= _MAX_REF_DEPTH:
        raise ValueError("OpenAPI $ref expansion exceeded the depth cap")
    document = root if root is not None else {"components": {"schemas": components}, "definitions": definitions}
    current: Any = document
    parts = ref[2:].split("/") if ref.startswith("#/") else []
    if not parts:
        raise ValueError(f"unsupported $ref: {ref}")
    for part in parts:
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            raise ValueError(f"unresolvable $ref: {ref}")
    if not isinstance(current, dict):
        raise ValueError(f"unresolvable $ref: {ref}")
    return resolve_nested_refs(current, components, definitions, budget, stack + [ref], root)


def resolve_nested_refs(
    schema: Any,
    components: dict,
    definitions: dict | None = None,
    budget: _Budget | None = None,
    stack: list[str] | None = None,
    root: dict | None = None,
) -> Any:
    """Recursively resolve all $ref references in a schema."""
    if budget is None:
        budget = _Budget()
    budget.tick()
    if isinstance(schema, dict):
        if "$ref" in schema:
            return resolve_ref(schema, components, definitions, budget, stack or [], root)
        return {k: resolve_nested_refs(v, components, definitions, budget, stack, root) for k, v in schema.items()}
    if isinstance(schema, list):
        return [resolve_nested_refs(item, components, definitions, budget, stack, root) for item in schema]
    return schema


_HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options")
_READ_METHODS = {"GET", "HEAD", "OPTIONS"}


def _requirement_scopes(requirement: Any, schemes: dict) -> list[str]:
    """OAuth2/OIDC scopes named by one security requirement object.

    Schemes without scopes (apiKey, http bearer) contribute nothing; the caller
    derives a resource scope for those.
    """
    out: list[str] = []
    if not isinstance(requirement, dict):
        return out
    for name, scopes in requirement.items():
        kind = (schemes.get(name) or {}).get("type") if isinstance(schemes.get(name), dict) else None
        if kind not in (None, "oauth2", "openIdConnect"):
            continue
        for s in scopes if isinstance(scopes, list) else []:
            if isinstance(s, str) and s.strip() and s.strip() not in out:
                out.append(s.strip())
    return out


def _resource_name(path: str, operation: dict) -> str:
    tags = operation.get("tags")
    if isinstance(tags, list) and tags and isinstance(tags[0], str) and tags[0].strip():
        raw = tags[0]
    else:
        segments = [s for s in path.split("/") if s and not s.startswith("{") and not re.fullmatch(r"v\d+", s)]
        raw = segments[0] if segments else "api"
    return re.sub(r"[^a-z0-9_.-]+", "-", raw.strip().lower()).strip("-") or "api"


def extract_security_bindings(spec: dict) -> list[dict]:
    """Per-operation scope requirements from an OpenAPI spec.

    Each returned dict is ``{method, path, scopes, requires_all, operation,
    cost_units}``. Alternative requirement objects (OR) each contribute their
    scopes; scopes inside one object are all required, which a binding cannot
    express, so ``requires_all`` flags it for review. Operations whose
    effective ``security`` is ``[]`` are public and omitted; secured operations
    without OAuth scopes get ``<resource>:read`` / ``<resource>:write``.
    ``x-corex-cost-units`` sets the budget weight.
    """
    out: list[dict] = []
    paths = spec.get("paths") if isinstance(spec.get("paths"), dict) else {}
    components = spec.get("components") if isinstance(spec.get("components"), dict) else {}
    schemes = components.get("securitySchemes") if isinstance(components.get("securitySchemes"), dict) else {}
    if not schemes and isinstance(spec.get("securityDefinitions"), dict):
        schemes = spec["securityDefinitions"]
    global_security = spec.get("security")
    for path, item in paths.items():
        if not isinstance(item, dict) or not isinstance(path, str):
            continue
        for method in _HTTP_METHODS:
            op = item.get(method)
            if not isinstance(op, dict):
                continue
            security = op.get("security", global_security)
            if security is None or (isinstance(security, list) and not security):
                continue
            if not isinstance(security, list):
                continue
            if any(isinstance(r, dict) and not r for r in security):
                # `{}` is an anonymous alternative: the operation is public.
                continue
            scopes: list[str] = []
            requires_all = False
            for req in security:
                found = _requirement_scopes(req, schemes)
                requires_all = requires_all or len(found) > 1
                scopes.extend(s for s in found if s not in scopes)
            upper = method.upper()
            if not scopes:
                verb = "read" if upper in _READ_METHODS else "write"
                scopes = [f"{_resource_name(path, op)}:{verb}"]
            cost = op.get("x-corex-cost-units", item.get("x-corex-cost-units", 0))
            out.append(
                {
                    "method": upper,
                    "path": re.sub(r"\{([^}]+)\}", r":\1", path),
                    "scopes": scopes,
                    "requires_all": requires_all,
                    "operation": op.get("operationId") or f"{upper} {path}",
                    "cost_units": cost if isinstance(cost, int) and cost >= 0 else 0,
                }
            )
    return out


def normalize_path(path: str) -> str:
    """Normalize an OpenAPI path for matching.

    Converts ``{param}`` to ``:param``, then applies the same canonicalization
    the policy agent uses (case, dot segments, trailing slash).
    """
    converted = re.sub(r"\{([^}]+)\}", r":\1", path or "")
    try:
        return canonicalize_path(converted)
    except PathRejected:
        return converted.lower() or "/"


def import_openapi_spec(
    db: Session,
    name: str,
    spec_text: str,
    listener_ids: list[int] | None = None,
    backend_ids: list[int] | None = None,
) -> tuple[OpenApiSpec, list[ApiSchema]]:
    """Import an OpenAPI spec and create per-endpoint ApiSchema rows.

    Returns (spec, schemas).
    Raises ValueError on parse failure or duplicate name.
    """
    # Check for duplicate name
    existing = db.query(OpenApiSpec).filter(OpenApiSpec.name == name).first()
    if existing:
        raise ValueError(f"OpenAPI spec with name '{name}' already exists")

    # Parse the spec
    spec_dict, version = parse_openapi_spec(spec_text)

    # Create the OpenApiSpec row
    spec = OpenApiSpec(
        name=name,
        spec=spec_text,
        spec_json=spec_dict,
        version=version,
        listener_ids=listener_ids or [],
        backend_ids=backend_ids or [],
        enabled=True,
    )
    db.add(spec)
    db.flush()

    # Extract per-endpoint schemas
    extracted = extract_schemas_from_openapi(spec_dict)

    # Create ApiSchema rows
    schemas = []
    for item in extracted:
        schema = ApiSchema(
            name=item["name"],
            method=item["method"],
            path=item["path"],
            schema=item["schema"],
            spec_id=spec.id,
            source="openapi",
            enabled=True,
            body_required=bool(item.get("body_required")),
        )
        db.add(schema)
        schemas.append(schema)

    db.commit()
    for s in schemas:
        db.refresh(s)

    return spec, schemas


def _schema_sort_key(schema: ApiSchema) -> tuple:
    source = schema.source or ""
    rank = 0 if source == "openapi" else 1
    wildcards = sum(1 for seg in (schema.path or "").split("/") if seg.startswith(":"))
    return (rank, wildcards, -len(schema.path or ""), schema.id or 0)


def get_schema_for_endpoint(
    db: Session,
    method: str,
    path: str,
) -> dict | None:
    """Look up the JSON Schema for a given method + path.

    OpenAPI schemas win over learned schemas, and a more specific path wins
    over a wildcard. The lookup is deterministic.
    """
    try:
        normalized = canonicalize_path(path)
    except PathRejected:
        return None
    rows = (
        db.query(ApiSchema)
        .filter(ApiSchema.method == method.upper())
        .filter(ApiSchema.enabled == True)  # noqa: E712
        .all()
    )
    rows.sort(key=_schema_sort_key)
    for schema in rows:
        if schema.path == normalized or path_matches(schema.path, normalized):
            return schema.schema
    return None


def path_matches(pattern: str, path: str) -> bool:
    """Check if a path matches a pattern with :param wildcards.

    Both sides are canonicalized first. Example: ``/api/v1/users/:id`` matches
    ``/API/v1/users/123/``.
    """
    try:
        pattern_c = canonicalize_path(pattern)
        path_c = canonicalize_path(path)
    except PathRejected:
        return False
    return segments_match(pattern_c, path_c)


def merge_learned_schema(
    db: Session,
    method: str,
    path: str,
    body: dict,
    *,
    commit: bool = True,
) -> ApiSchema | None:
    """Merge an observed request body into a learned schema for the endpoint.

    Learned schemas stay disabled until ``approve_learned_schema`` and the
    configured minimum sample count. Paths are normalized before they are
    stored so ``/users/1`` and ``/users/2`` share one row.
    """
    from .api_armor_profiler import normalize_path

    try:
        path = normalize_path(path)
    except PathRejected:
        return None
    return _merge_learned_document(db, method, path, _infer_schema_python(body), commit=commit)


def merge_learned_shape(
    db: Session,
    method: str,
    path: str,
    shape: dict,
    *,
    commit: bool = True,
) -> ApiSchema | None:
    """Merge a structural shape (no raw values) produced by the policy agent."""
    from .api_armor_profiler import normalize_path

    try:
        path = normalize_path(path)
    except PathRejected:
        return None
    node = shape.get("node") if isinstance(shape, dict) and shape.get("__armor_shape") else shape
    if not isinstance(node, dict):
        return None
    return _merge_learned_document(db, method, path, _infer_schema_from_shape(node), commit=commit)


def approve_learned_schema(db: Session, schema_id: int) -> ApiSchema:
    """Enable a learned schema after it has enough samples."""
    schema = db.get(ApiSchema, schema_id)
    if schema is None or schema.source != "learned":
        raise ValueError("learned schema not found")
    minimum = int(get_settings().API_ARMOR_SCHEMA_LEARN_MIN_SAMPLES)
    if (schema.sample_count or 0) < minimum:
        raise ValueError(f"learned schema needs at least {minimum} samples before approval")
    schema.enabled = True
    db.commit()
    db.refresh(schema)
    return schema


def _merge_learned_document(db: Session, method: str, path: str, new_schema: dict, *, commit: bool) -> ApiSchema | None:
    method = method.upper()
    existing = (
        db.query(ApiSchema)
        .filter(ApiSchema.method == method)
        .filter(ApiSchema.path == path)
        .filter(ApiSchema.source == "learned")
        .first()
    )
    if existing:
        merged = _merge_schemas_python(existing.schema or {}, new_schema)
        existing.schema = merged
        flag_modified(existing, "schema")
        existing.sample_count = (existing.sample_count or 0) + 1
        if commit:
            db.commit()
            db.refresh(existing)
        return existing

    learned_count = db.query(ApiSchema).filter(ApiSchema.source == "learned").count()
    if learned_count >= _MAX_LEARNED_SCHEMAS:
        return None
    schema = ApiSchema(
        name=f"learned:{method} {path}",
        method=method,
        path=path,
        schema=new_schema,
        source="learned",
        enabled=False,
        sample_count=1,
    )
    db.add(schema)
    db.flush()
    if commit:
        db.commit()
        db.refresh(schema)
    return schema


def _infer_schema_python(value: Any) -> dict:
    """Python equivalent of the Rust infer_schema function."""
    if value is None:
        return {"type": "null"}
    elif isinstance(value, bool):
        return {"type": "boolean"}
    elif isinstance(value, int):
        return {"type": "integer"}
    elif isinstance(value, float):
        return {"type": "number"}
    elif isinstance(value, str):
        return {"type": "string", "minLength": 0, "maxLength": len(value)}
    elif isinstance(value, list):
        items = _infer_schema_python(value[0]) if value else {}
        return {"type": "array", "items": items, "minItems": 0, "maxItems": len(value)}
    elif isinstance(value, dict):
        properties = {k: _infer_schema_python(v) for k, v in value.items()}
        required = list(value.keys())
        return {
            "type": "object",
            "properties": properties,
            "required": required,
            "additionalProperties": True,
        }
    return {}


def _type_names(value: Any) -> list[str]:
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        names: list[str] = []
        for item in value:
            for name in _type_names(item):
                if name not in names:
                    names.append(name)
        return names
    return []


def _merge_schemas_python(s1: dict, s2: dict) -> dict:
    """Widen constraints. Type unions stay flat and arrays grow maxItems."""
    names = _type_names(s1.get("type"))
    for name in _type_names(s2.get("type")):
        if name not in names:
            names.append(name)
    if not names:
        return {}
    if len(names) > 1:
        return {"type": names}

    kind = names[0]
    merged = dict(s1)
    merged["type"] = kind

    if kind == "object":
        props1 = s1.get("properties", {})
        props2 = s2.get("properties", {})
        merged_props = dict(props1)
        for key, val2 in props2.items():
            if key in merged_props:
                merged_props[key] = _merge_schemas_python(merged_props[key], val2)
            else:
                merged_props[key] = val2
        req1 = set(s1.get("required", []))
        req2 = set(s2.get("required", []))
        merged["properties"] = merged_props
        merged["required"] = sorted(req1 & req2)
    elif kind == "string":
        merged["maxLength"] = max(s1.get("maxLength", 0), s2.get("maxLength", 0))
        merged["minLength"] = min(s1.get("minLength", 0), s2.get("minLength", 0))
    elif kind == "array":
        items1 = s1.get("items") or {}
        items2 = s2.get("items") or {}
        merged["items"] = _merge_schemas_python(items1, items2) if items1 and items2 else (items1 or items2)
        merged["minItems"] = min(s1.get("minItems", 0), s2.get("minItems", 0))
        if "maxItems" in s1 and "maxItems" in s2:
            merged["maxItems"] = max(s1["maxItems"], s2["maxItems"])
        else:
            merged.pop("maxItems", None)
    elif kind in ("integer", "number"):
        mins = [v for v in (s1.get("minimum"), s2.get("minimum")) if isinstance(v, (int, float))]
        maxs = [v for v in (s1.get("maximum"), s2.get("maximum")) if isinstance(v, (int, float))]
        if mins:
            merged["minimum"] = min(mins)
        if maxs:
            merged["maximum"] = max(maxs)
    return merged


def _infer_schema_from_shape(node: dict) -> dict:
    """Infer a schema from a structural shape that contains no raw values."""
    kind = node.get("t")
    if kind == "object":
        fields = node.get("fields") or {}
        properties = {key: _infer_schema_from_shape(value) for key, value in fields.items() if isinstance(value, dict)}
        return {
            "type": "object",
            "properties": properties,
            "required": sorted(properties),
            "additionalProperties": True,
        }
    if kind == "array":
        items = node.get("items") if isinstance(node.get("items"), dict) else {"t": "null"}
        schema: dict[str, Any] = {"type": "array", "items": _infer_schema_from_shape(items), "minItems": 0}
        if isinstance(node.get("len"), int):
            schema["maxItems"] = node["len"]
        return schema
    if kind == "string":
        schema = {"type": "string", "minLength": 0}
        if isinstance(node.get("len"), int):
            schema["maxLength"] = node["len"]
        return schema
    if kind in ("integer", "number", "boolean", "null"):
        return {"type": kind}
    return {}
