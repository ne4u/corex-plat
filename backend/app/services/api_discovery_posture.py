"""API discovery ingest, spec diff and posture analyzer.

``ApiDiscoveryIngest`` tails the policy-agent's ``api-discovery.ndjson`` (same
rotated-tail pattern as ``ApiArmorProfiler``) and merges the deltas into
``api_endpoints``. ``analyze`` diffs the inventory against the enabled OpenAPI
specs and the auth policies and maintains ``api_findings``.

Known limits: ingest is single-node like the profiler; spec matching is
template-to-template with spec path params matching any observed segment, and
ignores the host.
"""

from __future__ import annotations

import json
import logging
import os
import threading
from datetime import UTC, date, datetime, timedelta
from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.orm import Session

from ..core.database import SessionLocal
from ..models.api_armor import ApiEndpoint, ApiFinding, AuthPolicy, OpenApiSpec
from ..models.base import utcnow
from .api_armor_profiler import read_rotated_tail
from .api_discovery import discovery_log_path, get_discovery_settings

logger = logging.getLogger(__name__)

HTTP_METHODS = ("get", "post", "put", "patch", "delete", "head", "options", "trace")
MAX_ENDPOINTS_TOTAL = 200_000
MAX_PII_KEYS = 64
MAX_ID_FIELDS = 256
ID_FIELDS_DAYS = 30
HIGH_SENSITIVITY = {
    "card",
    "ssn",
    "secret_field",
    "aws_key",
    "private_key",
    "github_token",
    "slack_token",
    "jwt",
}
SEVERITIES = ("info", "low", "medium", "high", "critical")


# ---------------------------------------------------------------------------
# Ingest
# ---------------------------------------------------------------------------


def _add_counts(dst: dict, src: Any, cap: int = 64) -> dict:
    out = dict(dst or {})
    if not isinstance(src, dict):
        return out
    for key, value in src.items():
        if not isinstance(value, (int, float)) or value < 0:
            continue
        k = str(key)[:64]
        if k in out:
            out[k] = int(out[k]) + int(value)
        elif len(out) < cap:
            out[k] = int(value)
    return out


def _ts(value: Any) -> datetime | None:
    try:
        n = int(value)
    except TypeError, ValueError:
        return None
    if n <= 0:
        return None
    return datetime.fromtimestamp(n, UTC).replace(tzinfo=None)


def _int(value: Any) -> int:
    try:
        return max(0, int(value))
    except TypeError, ValueError:
        return 0


def _add_id_fields(current: dict | None, items: Any, day: date) -> dict:
    """Query fields that held identifiers, with the day of the last report.
    Agents tell up to 20 different values of a field apart and count on from
    one report to the next."""
    fields = dict(current or {})
    known = len(fields)
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict) or not item.get("name"):
            continue
        key = f"{str(item.get('when') or '')[:256]}|{str(item['name'])[:64]}"
        seen = fields.get(key) or {"n": 0, "values": 0}
        values = max(_int(seen.get("values")), _int(item.get("values")))
        last = max(str(seen.get("last") or ""), day.isoformat())
        fields[key] = {"n": _int(seen.get("n")) + _int(item.get("n")), "values": values, "last": last}
    if len(fields) > known:
        oldest = (day - timedelta(days=ID_FIELDS_DAYS)).isoformat()
        # Scanners leave fields with one or two values behind. Among the others,
        # a page that is new goes before one that is no longer used.
        best = sorted(fields, key=lambda k: [fields[k][x] for x in ("values", "last", "n")], reverse=True)
        fields = {key: fields[key] for key in best[:MAX_ID_FIELDS] if fields[key]["last"] >= oldest}
    return fields


def ingest_discovery_entry(db: Session, entry: dict) -> ApiEndpoint | None:
    """Merge one agent delta into ``api_endpoints`` (caller commits)."""
    if not isinstance(entry, dict) or entry.get("v") != 1:
        return None
    method = str(entry.get("method") or "").upper()[:16]
    path = str(entry.get("path") or "")[:512]
    if not method or not path:
        return None
    host = str(entry.get("host") or "")[:253]
    listener_id = _int(entry.get("listener_id"))
    backend_id = _int(entry.get("backend_id"))
    ep = (
        db.query(ApiEndpoint)
        .filter(
            ApiEndpoint.host == host,
            ApiEndpoint.method == method,
            ApiEndpoint.path_template == path,
            ApiEndpoint.listener_id == listener_id,
            ApiEndpoint.backend_id == backend_id,
        )
        .first()
    )
    first = _ts(entry.get("first_seen")) or utcnow()
    last = _ts(entry.get("last_seen")) or utcnow()
    if ep is None:
        if db.query(ApiEndpoint).count() >= MAX_ENDPOINTS_TOTAL:
            return None
        ep = ApiEndpoint(
            host=host,
            method=method,
            path_template=path,
            listener_id=listener_id,
            backend_id=backend_id,
            request_count=0,
            denied_count=0,
            policy_matched_count=0,
            status_counts={},
            auth_counts={},
            auth_status_counts={},
            auth_kinds={},
            content_types={},
            policy_ids=[],
            on_failure=[],
            pii={},
            id_fields={},
            first_seen=first,
            last_seen=last,
        )
        db.add(ep)
        # Session may run with autoflush off; make the row visible to the next
        # delta for the same key within this batch.
        db.flush()
    ep.request_count = (ep.request_count or 0) + _int(entry.get("count"))
    ep.denied_count = (ep.denied_count or 0) + _int(entry.get("denied"))
    ep.policy_matched_count = (ep.policy_matched_count or 0) + _int(entry.get("policy_matched"))
    ep.status_counts = _add_counts(ep.status_counts, entry.get("status"), 16)
    ep.auth_counts = _add_counts(ep.auth_counts, entry.get("auth"), 16)
    ep.auth_status_counts = _add_counts(ep.auth_status_counts, entry.get("auth_status"), 64)
    ep.auth_kinds = _add_counts(ep.auth_kinds, entry.get("auth_kinds"), 16)
    ep.content_types = _add_counts(ep.content_types, entry.get("content_types"), 8)
    ids = set(ep.policy_ids or [])
    for pid in entry.get("policy_ids") or []:
        if isinstance(pid, int) and len(ids) < 16:
            ids.add(pid)
    ep.policy_ids = sorted(ids)
    of = set(ep.on_failure or [])
    for item in entry.get("on_failure") or []:
        if isinstance(item, str) and item in ("block", "challenge", "log_only"):
            of.add(item)
    ep.on_failure = sorted(of)
    pii = dict(ep.pii or {})
    for item in entry.get("pii") or []:
        if not isinstance(item, dict):
            continue
        key = f"{str(item.get('class', ''))[:32]}|{str(item.get('loc', ''))[:128]}"
        cur = pii.get(key)
        if cur is None and len(pii) >= MAX_PII_KEYS:
            continue
        cur = cur or {"n": 0, "unauth": 0}
        cur["n"] = int(cur["n"]) + _int(item.get("n"))
        cur["unauth"] = int(cur["unauth"]) + _int(item.get("unauth"))
        pii[key] = cur
    ep.pii = pii
    ep.id_fields = _add_id_fields(ep.id_fields, entry.get("ids"), last.date())
    if ep.first_seen is None or first < ep.first_seen:
        ep.first_seen = first
    if ep.last_seen is None or last > ep.last_seen:
        ep.last_seen = last
    if _int((entry.get("status") or {}).get("2xx")) > 0:
        if ep.last_2xx_at is None or last > ep.last_2xx_at:
            ep.last_2xx_at = last
    return ep


class ApiDiscoveryIngest:
    """Background thread: tail the discovery log, merge deltas, run the analyzer."""

    ANALYZE_EVERY = 300.0
    PRUNE_EVERY = 3600.0

    def __init__(self, log_path: str | None = None, sample_interval: float = 10.0):
        self.log_path = log_path or discovery_log_path()
        self.sample_interval = sample_interval
        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._offset = 0
        self._inode = 0
        self._dirty = False
        self._last_analyze = 0.0
        self._last_prune = 0.0
        self._load_offset()

    # -- lifecycle --------------------------------------------------------
    def start(self) -> None:
        if self._thread and self._thread.is_alive():
            return
        self._stop_event.clear()
        self._thread = threading.Thread(target=self._run, daemon=True, name="api-discovery-ingest")
        self._thread.start()
        logger.info("API discovery ingest started (log: %s)", self.log_path)

    def stop(self) -> None:
        self._stop_event.set()
        if self._thread:
            self._thread.join(timeout=10)

    def _run(self) -> None:
        import time

        self._stop_event.wait(3.0)
        while not self._stop_event.is_set():
            try:
                if self._process_new_lines():
                    self._dirty = True
                now = time.monotonic()
                if self._dirty and now - self._last_analyze >= self.ANALYZE_EVERY:
                    self._last_analyze = now
                    self._dirty = False
                    self._analyze()
                if now - self._last_prune >= self.PRUNE_EVERY:
                    self._last_prune = now
                    self._prune()
            except Exception as exc:  # pragma: no cover - defensive
                logger.error("API discovery ingest error: %s", exc)
            self._stop_event.wait(self.sample_interval)

    def _analyze(self) -> None:
        db = SessionLocal()
        try:
            analyze(db)
        except Exception as exc:
            logger.error("API discovery analysis failed: %s", exc)
            db.rollback()
        finally:
            db.close()

    def _prune(self) -> None:
        db = SessionLocal()
        try:
            retention = get_discovery_settings(db)["retention_days"]
            prune_discovery(db, retention)
            db.commit()
        except Exception as exc:
            logger.error("API discovery prune failed: %s", exc)
            db.rollback()
        finally:
            db.close()

    # -- offset persistence ----------------------------------------------
    def _state_path(self) -> str:
        return self.log_path + ".ingest.offset"

    def _load_offset(self) -> None:
        try:
            with open(self._state_path()) as handle:
                data = json.load(handle)
            self._offset = int(data.get("offset", 0))
            self._inode = int(data.get("inode", 0))
        except OSError, ValueError, TypeError:
            self._offset = 0
            self._inode = 0

    def _save_offset(self, inode: int) -> None:
        tmp = self._state_path() + ".tmp"
        with open(tmp, "w") as handle:
            handle.write(json.dumps({"offset": self._offset, "inode": inode}))
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp, self._state_path())

    # -- tailing -----------------------------------------------------------
    def _process_new_lines(self) -> int:
        if not os.path.exists(self.log_path):
            return 0
        try:
            stat = os.stat(self.log_path)
        except OSError:
            return 0
        rotated: list[dict] = []
        if self._inode and stat.st_ino != self._inode:
            rotated = read_rotated_tail(self.log_path, self._inode, self._offset)
            self._offset = 0
        if stat.st_size < self._offset:
            self._offset = 0
        if stat.st_size == self._offset and not rotated:
            return 0
        entries: list[dict] = list(rotated)
        try:
            with open(self.log_path) as handle:
                handle.seek(self._offset)
                for line in handle:
                    line = line.strip()
                    if not line:
                        continue
                    try:
                        entries.append(json.loads(line))
                    except ValueError:
                        continue
                self._offset = handle.tell()
        except OSError as exc:
            logger.error("Error reading discovery log: %s", exc)
            return 0
        if entries:
            db = SessionLocal()
            try:
                for entry in entries:
                    ingest_discovery_entry(db, entry)
                db.commit()
            except Exception as exc:
                logger.error("Error processing discovery batch: %s", exc)
                db.rollback()
                return 0
            finally:
                db.close()
        try:
            self._save_offset(stat.st_ino)
            self._inode = stat.st_ino
        except OSError as exc:
            logger.error("Error persisting discovery offset: %s", exc)
        return len(entries)


_ingest: ApiDiscoveryIngest | None = None
_ingest_lock = threading.Lock()


def start_ingest() -> None:
    global _ingest
    with _ingest_lock:
        if _ingest is None:
            _ingest = ApiDiscoveryIngest()
        _ingest.start()


def stop_ingest() -> None:
    global _ingest
    with _ingest_lock:
        if _ingest is not None:
            _ingest.stop()
            _ingest = None


def sync_discovery_ingest(db: Session) -> None:
    """Run the ingest thread while discovery is enabled (leader only)."""
    if get_discovery_settings(db)["enabled"]:
        start_ingest()
    else:
        stop_ingest()


def prune_discovery(db: Session, retention_days: int) -> int:
    """Drop endpoints (and their findings) unseen for ``retention_days``."""
    if retention_days <= 0:
        return 0
    cutoff = utcnow() - timedelta(days=retention_days)
    stale_ids = [r[0] for r in db.query(ApiEndpoint.id).filter(ApiEndpoint.last_seen < cutoff).all()]
    if stale_ids:
        db.query(ApiFinding).filter(ApiFinding.endpoint_id.in_(stale_ids)).delete(synchronize_session=False)
        db.query(ApiEndpoint).filter(ApiEndpoint.id.in_(stale_ids)).delete(synchronize_session=False)
    db.query(ApiFinding).filter(ApiFinding.status == "resolved", ApiFinding.last_seen < cutoff).delete(
        synchronize_session=False
    )
    return len(stale_ids)


def reset_discovery(db: Session) -> None:
    db.query(ApiFinding).delete(synchronize_session=False)
    db.query(ApiEndpoint).delete(synchronize_session=False)
    db.commit()


# ---------------------------------------------------------------------------
# Spec index
# ---------------------------------------------------------------------------


def _base_path(spec: dict) -> str:
    """Path prefix from OpenAPI 3 ``servers[0].url`` or Swagger 2 ``basePath``."""
    prefix = ""
    servers = spec.get("servers")
    if isinstance(servers, list) and servers and isinstance(servers[0], dict):
        url = str(servers[0].get("url") or "")
        if "{" not in url:
            prefix = urlsplit(url).path if "://" in url or url.startswith("//") else url
    elif isinstance(spec.get("basePath"), str):
        prefix = spec["basePath"]
    prefix = "/" + prefix.strip("/") if prefix.strip("/") else ""
    return prefix


def _spec_template(base: str, path: str) -> str:
    segs = [s for s in (base + "/" + path.strip("/")).split("/") if s]
    out = []
    for seg in segs:
        out.append("{}" if seg.startswith("{") and seg.endswith("}") else seg)
    return "/" + "/".join(out) if out else "/"


def _requires_security(requirements: Any) -> bool:
    """Effective security: a non-empty list without an empty `{}` alternative."""
    if not isinstance(requirements, list) or not requirements:
        return False
    return all(isinstance(r, dict) and r for r in requirements)


def spec_operations(db: Session) -> list[dict[str, Any]]:
    """Every operation of every enabled spec with ``deprecated``/``security``."""
    ops: list[dict[str, Any]] = []
    for spec in db.query(OpenApiSpec).filter(OpenApiSpec.enabled.is_(True)).all():
        doc = spec.spec_json
        if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
            continue
        base = _base_path(doc)
        global_security = doc.get("security")
        for path, item in doc["paths"].items():
            if not isinstance(item, dict):
                continue
            for method in HTTP_METHODS:
                op = item.get(method)
                if not isinstance(op, dict):
                    continue
                security = op["security"] if "security" in op else global_security
                ops.append(
                    {
                        "spec_id": spec.id,
                        "spec_name": spec.name,
                        "method": method.upper(),
                        "path": path,
                        "template": _spec_template(base, str(path)),
                        "deprecated": bool(op.get("deprecated")),
                        "requires_auth": _requires_security(security),
                        "operation_id": op.get("operationId") or "",
                        "listener_ids": list(spec.listener_ids or []),
                        "backend_ids": list(spec.backend_ids or []),
                    }
                )
    return ops


def _segments(template: str) -> list[str]:
    return [s for s in template.split("/") if s]


def _template_matches(spec_tpl: str, observed_tpl: str) -> bool:
    a, b = _segments(spec_tpl), _segments(observed_tpl)
    if len(a) != len(b):
        return False
    return all(x == "{}" or x == y for x, y in zip(a, b, strict=True))


def _op_scope_ok(op: dict, ep: ApiEndpoint) -> bool:
    if op["listener_ids"] and ep.listener_id and ep.listener_id not in op["listener_ids"]:
        return False
    return not (op["backend_ids"] and ep.backend_id and ep.backend_id not in op["backend_ids"])


def match_operation(ops: list[dict], ep: ApiEndpoint) -> dict | None:
    """Most specific spec operation for ``ep`` (fewest wildcards wins)."""
    best = None
    best_key = None
    for op in ops:
        if op["method"] != ep.method or not _op_scope_ok(op, ep):
            continue
        if _template_matches(op["template"], ep.path_template):
            key = (op["template"].count("{}"), op["spec_id"])
            if best_key is None or key < best_key:
                best, best_key = op, key
    return best


def _same_path_other_method(ops: list[dict], ep: ApiEndpoint) -> bool:
    return any(
        op["method"] != ep.method and _op_scope_ok(op, ep) and _template_matches(op["template"], ep.path_template)
        for op in ops
    )


# ---------------------------------------------------------------------------
# Diff + findings
# ---------------------------------------------------------------------------


def _served(ep: ApiEndpoint) -> int:
    return _int((ep.status_counts or {}).get("2xx"))


def _unauth_served(ep: ApiEndpoint) -> int:
    asc = ep.auth_status_counts or {}
    return _int(asc.get("none:2xx"))


def _failed_but_served(ep: ApiEndpoint) -> int:
    return _int((ep.auth_status_counts or {}).get("fail:2xx"))


def _ep_label(ep: ApiEndpoint) -> str:
    host = ep.host or "*"
    return f"{ep.method} {host}{ep.path_template}"


def _ep_dict(ep: ApiEndpoint) -> dict[str, Any]:
    return {
        "id": ep.id,
        "host": ep.host,
        "method": ep.method,
        "path": ep.path_template,
        "listener_id": ep.listener_id,
        "backend_id": ep.backend_id,
        "requests": ep.request_count,
        "served_2xx": _served(ep),
        "last_seen": ep.last_seen.isoformat() if ep.last_seen else None,
        "last_2xx_at": ep.last_2xx_at.isoformat() if ep.last_2xx_at else None,
    }


def compute_diff(db: Session, now: datetime | None = None) -> dict[str, Any]:
    """Spec-vs-traffic buckets: matched, shadow, zombie, dormant."""
    now = now or utcnow()
    cfg = get_discovery_settings(db)
    ops = spec_operations(db)
    endpoints = db.query(ApiEndpoint).filter(ApiEndpoint.state == "active", ApiEndpoint.request_count > 0).all()
    matched: list[dict] = []
    shadow: list[dict] = []
    zombie: list[dict] = []
    seen_ops: set[tuple[int, str, str]] = set()
    for ep in endpoints:
        op = match_operation(ops, ep)
        if op is None:
            if ops and _served(ep) > 0:
                row = _ep_dict(ep)
                row["reason"] = "method_not_in_spec" if _same_path_other_method(ops, ep) else "not_in_spec"
                shadow.append(row)
            continue
        seen_ops.add((op["spec_id"], op["method"], op["path"]))
        row = _ep_dict(ep)
        row["operation"] = {"spec": op["spec_name"], "path": op["path"], "deprecated": op["deprecated"]}
        matched.append(row)
        if op["deprecated"] and _served(ep) > 0:
            zombie.append(row)
    observed_since = db.query(ApiEndpoint.first_seen).order_by(ApiEndpoint.first_seen.asc()).limit(1).scalar()
    ready = bool(observed_since and now - observed_since >= timedelta(days=cfg["dormant_days"]))
    dormant: list[dict] = []
    if ready:
        cutoff = now - timedelta(days=cfg["dormant_days"])
        for op in ops:
            if (op["spec_id"], op["method"], op["path"]) in seen_ops:
                continue
            dormant.append(
                {
                    "spec": op["spec_name"],
                    "method": op["method"],
                    "path": op["path"],
                    "deprecated": op["deprecated"],
                    "since": cutoff.isoformat(),
                }
            )
    return {
        "spec_operations": len(ops),
        "observed_since": observed_since.isoformat() if observed_since else None,
        "dormant_ready": ready,
        "dormant_days": cfg["dormant_days"],
        "matched": matched,
        "shadow": shadow,
        "zombie": zombie,
        "dormant": dormant,
    }


def _applicable_policies(policies: list[AuthPolicy], ep: ApiEndpoint) -> int:
    n = 0
    for p in policies:
        if p.listener_ids and ep.listener_id and ep.listener_id not in p.listener_ids:
            continue
        if p.backend_ids and ep.backend_id and ep.backend_id not in p.backend_ids:
            continue
        n += 1
    return n


def _pii_severity(cls: str, unauth_response: bool) -> str:
    sensitive = cls in HIGH_SENSITIVITY or cls == "pii_field"
    if unauth_response:
        return "critical" if sensitive else "high"
    return "high" if sensitive else "medium"


Desired = dict[tuple[str, str], dict[str, Any]]


def _want(desired: Desired, kind: str, key: str, ep: ApiEndpoint | None, subject: str, severity: str, details: dict):
    desired[(kind, key)] = {
        "endpoint_id": ep.id if ep is not None else None,
        "subject": subject,
        "severity": severity,
        "details": details,
    }


def desired_findings(db: Session, now: datetime | None = None) -> Desired:
    """All findings the current inventory justifies."""
    now = now or utcnow()
    desired: Desired = {}
    ops = spec_operations(db)
    policies = db.query(AuthPolicy).filter(AuthPolicy.enabled.is_(True)).all()
    endpoints = db.query(ApiEndpoint).filter(ApiEndpoint.state == "active", ApiEndpoint.request_count > 0).all()
    for ep in endpoints:
        label = _ep_label(ep)
        ek = f"{ep.host}|{ep.method}|{ep.path_template}|{ep.listener_id}|{ep.backend_id}"
        served = _served(ep)
        op = match_operation(ops, ep) if ops else None
        shadow = bool(ops) and op is None and served > 0
        if shadow:
            other = _same_path_other_method(ops, ep)
            _want(
                desired,
                "method_not_in_spec" if other else "shadow_endpoint",
                ek,
                ep,
                label,
                "medium" if other else "high",
                {"requests": ep.request_count, "served_2xx": served, "content_types": ep.content_types},
            )
        if op is not None:
            if op["deprecated"] and served > 0:
                _want(
                    desired,
                    "zombie_endpoint",
                    ek,
                    ep,
                    label,
                    "medium",
                    {"spec": op["spec_name"], "served_2xx": served, "last_2xx_at": str(ep.last_2xx_at)},
                )
            if op["requires_auth"]:
                bad = _unauth_served(ep) + _failed_but_served(ep)
                if bad > 0:
                    _want(
                        desired,
                        "spec_requires_auth_unauthenticated",
                        ek,
                        ep,
                        label,
                        "high",
                        {"spec": op["spec_name"], "unauthenticated_2xx": bad},
                    )
        # Auth coverage
        if served > 0 and _int(ep.policy_matched_count) == 0:
            _want(
                desired,
                "no_auth_policy",
                ek,
                ep,
                label,
                "medium",
                {
                    "served_2xx": served,
                    "unauthenticated_2xx": _unauth_served(ep),
                    "applicable_policies": _applicable_policies(policies, ep),
                },
            )
        weak = set(ep.on_failure or []) & {"log_only", "challenge"}
        if weak and _failed_but_served(ep) > 0:
            _want(
                desired,
                "weak_auth_config",
                ek,
                ep,
                label,
                "medium" if "log_only" in weak else "low",
                {"on_failure": sorted(weak), "failed_but_served_2xx": _failed_but_served(ep)},
            )
        # PII
        for key, val in (ep.pii or {}).items():
            cls, _, loc = key.partition("|")
            n = _int((val or {}).get("n"))
            unauth = _int((val or {}).get("unauth"))
            if n <= 0:
                continue
            detail = {"class": cls, "location": loc, "occurrences": n, "unauthenticated": unauth}
            if loc.startswith("req.query."):
                _want(desired, "pii_in_query", f"{ek}|{key}", ep, label, _pii_severity(cls, False), detail)
            elif loc.startswith("resp."):
                if unauth > 0:
                    _want(
                        desired,
                        "pii_unauth_response",
                        f"{ek}|{key}",
                        ep,
                        label,
                        _pii_severity(cls, True),
                        detail,
                    )
                if shadow:
                    _want(
                        desired,
                        "pii_shadow_response",
                        f"{ek}|{key}",
                        ep,
                        label,
                        _pii_severity(cls, False) if cls not in HIGH_SENSITIVITY else "high",
                        detail,
                    )
    for row in compute_diff(db, now)["dormant"]:
        key = f"{row['spec']}|{row['method']}|{row['path']}"
        _want(
            desired,
            "dormant_operation",
            key,
            None,
            f"{row['method']} {row['path']}",
            "info",
            {"spec": row["spec"], "dormant_days": get_discovery_settings(db)["dormant_days"]},
        )
    return desired


def analyze(db: Session, now: datetime | None = None) -> dict[str, int]:
    """Reconcile ``api_findings`` with the current inventory; commits."""
    from ..models.models import AuditEvent

    now = now or utcnow()
    desired = desired_findings(db, now)
    existing = {(f.kind, f.dedupe_key): f for f in db.query(ApiFinding).all()}
    stats = {"opened": 0, "reopened": 0, "updated": 0, "resolved": 0}

    def audit(action: str, f: ApiFinding) -> None:
        db.add(
            AuditEvent(
                username="system",
                action=action,
                method="SYSTEM",
                path="/api-armor/discovery/findings",
                resource_type="api_finding",
                resource_id=str(f.id),
                status_code=200,
                payload={"kind": f.kind, "severity": f.severity, "subject": f.subject},
                config_change=False,
            )
        )

    for (kind, key), want in desired.items():
        f = existing.get((kind, key))
        if f is None:
            f = ApiFinding(
                kind=kind,
                dedupe_key=key,
                endpoint_id=want["endpoint_id"],
                subject=want["subject"],
                severity=want["severity"],
                details=want["details"],
                status="open",
                first_seen=now,
                last_seen=now,
            )
            db.add(f)
            db.flush()
            audit("api_finding_opened", f)
            stats["opened"] += 1
            continue
        f.endpoint_id = want["endpoint_id"]
        f.subject = want["subject"]
        f.severity = want["severity"]
        f.details = want["details"]
        f.last_seen = now
        if f.status == "resolved":
            f.status = "open"
            f.resolved_at = None
            f.acked_by = None
            f.acked_at = None
            audit("api_finding_reopened", f)
            stats["reopened"] += 1
        else:
            stats["updated"] += 1
    for (kind, key), f in existing.items():
        if (kind, key) in desired or f.status == "resolved":
            continue
        f.status = "resolved"
        f.resolved_at = now
        stats["resolved"] += 1
    db.commit()
    return stats


# ---------------------------------------------------------------------------
# OpenAPI skeleton export
# ---------------------------------------------------------------------------

_PARAM_SCHEMA = {
    ":id": {"type": "integer"},
    ":uuid": {"type": "string", "format": "uuid"},
    ":date": {"type": "string", "format": "date"},
    ":hash": {"type": "string"},
    ":param": {"type": "string"},
}
_STATUS_EXAMPLE = {"1xx": "100", "2xx": "200", "3xx": "302", "4xx": "400", "5xx": "500"}


def openapi_skeleton(endpoints: list[ApiEndpoint], title: str = "Discovered API") -> dict[str, Any]:
    """OpenAPI 3.0 skeleton for observed (typically shadow) endpoints."""
    paths: dict[str, dict] = {}
    for ep in endpoints:
        names: dict[str, int] = {}
        params: list[dict] = []
        segs = []
        for seg in _segments(ep.path_template):
            if seg.startswith(":") and seg in _PARAM_SCHEMA:
                base = seg[1:]
                names[base] = names.get(base, 0) + 1
                name = base if names[base] == 1 else f"{base}{names[base]}"
                segs.append("{" + name + "}")
                params.append({"name": name, "in": "path", "required": True, "schema": _PARAM_SCHEMA[seg]})
            else:
                segs.append(seg)
        path = "/" + "/".join(segs) if segs else "/"
        method = ep.method.lower()
        if method not in HTTP_METHODS:
            continue
        responses = {}
        for cls in sorted(ep.status_counts or {}):
            code = _STATUS_EXAMPLE.get(cls)
            if code:
                responses[code] = {"description": f"Observed {cls} response"}
        operation: dict[str, Any] = {
            "summary": f"Discovered {ep.method} {ep.path_template}",
            "responses": responses or {"default": {"description": "Observed"}},
            "x-corex-observed": {"requests": ep.request_count, "host": ep.host},
        }
        if params:
            operation["parameters"] = params
        cts = [ct for ct in (ep.content_types or {}) if ct]
        if cts and method in ("post", "put", "patch"):
            operation["requestBody"] = {"content": {ct: {"schema": {"type": "object"}} for ct in cts}}
        paths.setdefault(path, {})[method] = operation
    return {
        "openapi": "3.0.3",
        "info": {"title": title, "version": "0.0.0-discovered"},
        "paths": paths,
    }
