"""MCP Gateway config bundle generator.

Reads MCP entities from the database, decrypts secrets, and writes a JSON
config bundle to the file path configured by MCP_CONFIG_PATH. The gateway
reads this file on startup and watches for changes.

The bundle contains everything the gateway needs to operate:
- servers (with decrypted auth secrets)
- identities (with PAT hashes for verification)
- teams
- global settings (JWT, origins, etc.)
"""

import hashlib
import json
import logging
import os
import stat
import tempfile
from datetime import UTC
from urllib.parse import urlparse

from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.models import (
    McpDlpRule,
    McpGuardrail,
    McpIdentity,
    McpPolicy,
    McpServer,
    McpServerReplica,
    McpSkill,
    McpSkillVersion,
    Team,
)
from ..models.security import (
    AsnList,
    GeoList,
    Ja4List,
    NetworkList,
    PatternList,
)
from ..schemas.mcp import skill_files
from ..services.agent_governance import build_governance_section, identity_record, mcp_team_policies, redact_section
from ..services.mcp_alerts import bundle_section as alerts_section
from ..services.mcp_regex import validate_rust_compatible_regex
from ..services.mcp_secrets import _get_fernet, decrypt_secret, has_secrets_key
from ..services.mcp_url import mcp_pool
from ..services.settings import get_setting

logger = logging.getLogger(__name__)
settings = get_settings()


def _serialize_datetime(dt) -> str | None:
    """Serialize a datetime as RFC3339, treating DB-naive values as UTC."""
    if dt is None:
        return None
    if getattr(dt, "tzinfo", None) is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.isoformat()


def _mask_secret(value: str | None) -> str | None:
    """Mask a sensitive string with an opaque, stable token for diffing.

    Returns the original value if it is None or empty. If the value is already
    a mask token from a previous redaction, return it as-is so we don't
    double-redact an .applied bundle.
    """
    if value is None or not isinstance(value, str):
        return value
    if not value:
        return value
    # Already masked, e.g. ***a1b2c3d4***
    if value.startswith("***") and value.endswith("***") and len(value) >= 14:
        inner = value[3:-3]
        if len(inner) == 8 and all(c in "0123456789abcdef" for c in inner):
            return value
    digest = hashlib.sha256(value.encode("utf-8")).hexdigest()[:8]
    return f"***{digest}***"


def _redact_bundle(bundle: dict) -> dict:
    """Redact secrets from a bundle in place so diffs/previews don't leak them.

    The gateway still uses the unredacted bundle; this only affects generated
    text returned for comparison, preview, and the .applied copy.
    """
    for server in bundle.get("servers", []):
        for key in (
            "auth_secret",
            "oauth_client_secret",
            "oauth_access_token",
            "oauth_refresh_token",
        ):
            if key in server:
                server[key] = _mask_secret(server.get(key))
        env_vars = server.get("env_vars")
        if isinstance(env_vars, dict):
            for k, v in env_vars.items():
                env_vars[k] = _mask_secret(v)
    # The address is often all it takes to post there.
    if isinstance(bundle.get("alerts"), dict):
        bundle["alerts"]["webhook_url"] = _mask_secret(bundle["alerts"].get("webhook_url"))
    if isinstance(bundle.get("governance"), dict):
        bundle["governance"] = redact_section(bundle["governance"])
    return bundle


def _build_server_dict(server: McpServer, replicas: list[McpServerReplica]) -> dict:
    """Build a server dict for the config bundle, decrypting the auth secret."""
    auth_secret = None
    if server.auth_secret_enc and server.auth_type != "none":
        try:
            auth_secret = decrypt_secret(server.auth_secret_enc)
        except (ValueError, RuntimeError):
            logger.error("Failed to decrypt secret for server %s", server.name)

    # Decrypt OAuth client secret if present
    oauth_client_secret = None
    if server.oauth_client_secret_enc:
        try:
            oauth_client_secret = decrypt_secret(server.oauth_client_secret_enc)
        except (ValueError, RuntimeError):
            logger.error("Failed to decrypt OAuth client secret for server %s", server.name)

    # Decrypt OAuth access/refresh tokens if present
    oauth_access_token = None
    if server.oauth_token_enc:
        try:
            oauth_access_token = decrypt_secret(server.oauth_token_enc)
        except (ValueError, RuntimeError):
            logger.error("Failed to decrypt OAuth access token for server %s", server.name)

    oauth_refresh_token = None
    if server.oauth_refresh_token_enc:
        try:
            oauth_refresh_token = decrypt_secret(server.oauth_refresh_token_enc)
        except (ValueError, RuntimeError):
            logger.error("Failed to decrypt OAuth refresh token for server %s", server.name)

    # Decrypt env vars (stored as JSON: {"key": "encrypted_value", ...})
    env_vars: dict[str, str] = {}
    if server.env_vars_json:
        try:
            raw_env = json.loads(server.env_vars_json)
            for k, v in raw_env.items():
                if v and isinstance(v, str):
                    try:
                        env_vars[k] = decrypt_secret(v)
                    except (ValueError, RuntimeError):
                        env_vars[k] = v  # might be plaintext
                else:
                    env_vars[k] = v
        except (json.JSONDecodeError, TypeError):
            logger.error("Failed to parse env_vars_json for server %s", server.name)

    # Parse args_json
    args: list[str] = []
    if server.args_json:
        try:
            args = json.loads(server.args_json)
        except (json.JSONDecodeError, TypeError):
            logger.error("Failed to parse args_json for server %s", server.name)

    # If Angie runs a replica pool for the server, send the gateway there
    url = server.url
    has_replicas = len(replicas) > 0
    pool = mcp_pool(server, replicas)
    if pool:
        # Replicas share the server's path, and its own URL may be invalid
        path = urlparse(next(m.url for m in pool if m.endpoint)).path or "/"
        url = f"http://angie:{settings.MCP_UPSTREAM_PORT}/mcp-up/{server.namespace}{path}"

    return {
        "id": server.id,
        "team_id": server.team_id,
        "name": server.name,
        "namespace": server.namespace,
        "display_name": server.display_name,
        "description": server.description,
        "url": url,
        "original_url": server.url,
        "enabled": server.enabled,
        "verify_tls": server.verify_tls,
        "auth_type": server.auth_type,
        "auth_header": server.auth_header,
        "auth_secret": auth_secret,
        "timeout_ms": server.timeout_ms,
        "max_body_bytes": server.max_body_bytes,
        "has_replicas": has_replicas,
        "replica_count": len(replicas),
        # stdio transport
        "transport_type": server.transport_type or "streamable_http",
        "command": server.command,
        "args": args,
        "env_vars": env_vars,
        # marketplace
        "package_manager": server.package_manager,
        "source_package_name": server.source_package_name,
        "installed_version": server.installed_version,
        # OAuth
        "oauth_enabled": server.oauth_enabled or False,
        "oauth_client_id": server.oauth_client_id,
        "oauth_client_secret": oauth_client_secret,
        "oauth_scopes": server.oauth_scopes,
        "oauth_auth_status": server.oauth_auth_status or "not_configured",
        "oauth_access_token": oauth_access_token,
        "oauth_refresh_token": oauth_refresh_token,
        "oauth_token_expires_at": _serialize_datetime(server.oauth_token_expires_at),
        "oauth_auth_server_metadata_url": server.oauth_auth_server_metadata_url,
        "oauth_protected_resource_metadata_url": server.oauth_protected_resource_metadata_url,
        "identity_propagation": server.identity_propagation or "none",
    }


def _build_identity_dict(identity: McpIdentity) -> dict:
    """Build an identity dict for the config bundle."""
    return identity_record(identity)


def _build_policy_dict(policy: McpPolicy) -> dict:
    """Build a policy dict for the config bundle, including the compiled AST."""
    return {
        "id": policy.id,
        "team_id": policy.team_id,
        "name": policy.name,
        "enabled": policy.enabled,
        "priority": policy.priority,
        "expression": policy.expression,
        "expression_ast": policy.expression_ast,
        "action": policy.action,
        "applies_to": policy.applies_to or "mcp",
        "log": policy.log,
        "no_log": policy.no_log,
    }


def _build_dlp_rule_dict(rule: McpDlpRule) -> dict:
    """Build a DLP rule dict for the config bundle."""
    if rule.detector == "custom":
        error, _ = validate_rust_compatible_regex(rule.find_regex or "", "i")
        if error:
            raise ValueError(f"enabled MCP DLP rule {rule.id} has a Rust-incompatible regex: {error}")
    return {
        "id": rule.id,
        "team_id": rule.team_id,
        "name": rule.name,
        "enabled": rule.enabled,
        "priority": rule.priority,
        "direction": rule.direction,
        "detector": rule.detector,
        "find_regex": rule.find_regex,
        "action": rule.action,
        "token_prefix": rule.token_prefix,
        "token_ttl": rule.token_ttl,
        "apply_to": rule.apply_to,
    }


def _build_guardrail_dict(gr: McpGuardrail) -> dict:
    """Build a guardrail dict for the config bundle."""
    if gr.pack == "custom":
        error, _ = validate_rust_compatible_regex(gr.find_regex or "", "im")
        if error:
            raise ValueError(f"enabled MCP guardrail {gr.id} has a Rust-incompatible regex: {error}")
    return {
        "id": gr.id,
        "team_id": gr.team_id,
        "name": gr.name,
        "enabled": gr.enabled,
        "priority": gr.priority,
        "direction": gr.direction,
        "pack": gr.pack,
        "find_regex": gr.find_regex,
        "action": gr.action,
    }


def _build_skill_dict(skill: McpSkill, published_version: McpSkillVersion | None) -> dict:
    """Build a skill dict for the config bundle, including published version content."""
    d = {
        "id": skill.id,
        "team_id": skill.team_id,
        "name": skill.name,
        "description": skill.description,
        "enabled": skill.enabled,
        "enable_when": skill.enable_when,
        "enable_when_ast": skill.enable_when_ast,
        "tags": skill.tags,
        "published_version_id": skill.published_version_id,
        "published_body": None,
        "published_frontmatter": None,
        "published_files": None,
    }
    if published_version:
        d["published_body"] = published_version.body
        d["published_frontmatter"] = published_version.frontmatter
        d["published_files"] = skill_files(published_version.files) or None
    return d


def _build_security_lists(db: Session) -> dict:
    """Export security-list contents referenced by MCP policy expressions.

    The Rust policy engine evaluates `$network:name`, `$asn:name`, `$geo:name`,
    `$ja4:name`, and `$pattern:name` locally. Omitting the contents would make
    every such list reference fail closed, so the authoritative database rows
    must travel inside the authenticated bundle.
    """

    def export(model):
        return {
            lst.name: sorted(entry.value for entry in lst.entries) for lst in db.query(model).order_by(model.name).all()
        }

    return {
        "network": export(NetworkList),
        "asn": export(AsnList),
        "geo": export(GeoList),
        "ja4": export(Ja4List),
        "pattern": export(PatternList),
    }


def build_config_bundle(db: Session) -> dict:
    """Build the full config bundle from the database."""
    # Order by stable IDs so the generated JSON is deterministic and the config
    # diff does not flip the order of servers/identities/policies between runs.
    servers = db.query(McpServer).filter(McpServer.enabled == True).order_by(McpServer.id).all()  # noqa: E712
    identities = db.query(McpIdentity).filter(McpIdentity.enabled == True).order_by(McpIdentity.id).all()  # noqa: E712
    teams = db.query(Team).order_by(Team.id).all()
    policies = mcp_team_policies(db)
    dlp_rules = db.query(McpDlpRule).filter(McpDlpRule.enabled == True).order_by(McpDlpRule.id).all()  # noqa: E712
    guardrails = db.query(McpGuardrail).filter(McpGuardrail.enabled == True).order_by(McpGuardrail.id).all()  # noqa: E712
    skills = db.query(McpSkill).filter(McpSkill.enabled == True).order_by(McpSkill.id).all()  # noqa: E712

    # Build servers with replicas
    server_list = []
    for server in servers:
        replicas = (
            db.query(McpServerReplica)
            .filter(
                McpServerReplica.server_id == server.id,
                McpServerReplica.enabled == True,  # noqa: E712
            )
            .order_by(McpServerReplica.id)
            .all()
        )
        server_list.append(_build_server_dict(server, replicas))

    # Build identities
    identity_list = [_build_identity_dict(i) for i in identities]

    # Build policies
    policy_list = [_build_policy_dict(p) for p in policies]

    # Build DLP rules
    dlp_rule_list = [_build_dlp_rule_dict(r) for r in dlp_rules]

    # Build guardrails
    guardrail_list = [_build_guardrail_dict(g) for g in guardrails]

    # Build skills with published version content
    skill_list = []
    for skill in skills:
        pv = None
        if skill.published_version_id:
            pv = db.get(McpSkillVersion, skill.published_version_id)
        skill_list.append(_build_skill_dict(skill, pv))

    # Global settings
    allowed_origins_str = get_setting(db, "mcp_allowed_origins", settings.MCP_ALLOWED_ORIGINS or "")
    allowed_origins = (
        sorted([o.strip() for o in allowed_origins_str.split(",") if o.strip()]) if allowed_origins_str else []
    )

    # Per-IP and concurrent limits are exposed in the UI and can be set via the
    # settings table; fall back to env vars for backward compatibility.
    per_ip_limit = int(get_setting(db, "mcp_per_ip_limit", os.environ.get("MCP_MAX_IP_RPM", "0")))
    concurrent_limit = int(get_setting(db, "mcp_concurrent_limit", os.environ.get("MCP_MAX_CONCURRENT", "0")))

    bundle = {
        "servers": server_list,
        "identities": identity_list,
        "teams": [{"id": t.id, "name": t.name, "slug": t.slug} for t in teams],
        "policies": policy_list,
        "dlp_rules": dlp_rule_list,
        "guardrails": guardrail_list,
        "skills": skill_list,
        **jwt_settings(db),
        "allowed_origins": allowed_origins,
        "log_payloads": get_setting(db, "mcp_log_payloads", str(settings.MCP_LOG_PAYLOADS)).lower()
        in ("true", "1", "yes"),
        "default_rpm": int(get_setting(db, "mcp_default_rpm", str(settings.MCP_DEFAULT_RPM))),
        "per_ip_limit": per_ip_limit,
        "concurrent_limit": concurrent_limit,
        "catalog_refresh_seconds": settings.MCP_CATALOG_REFRESH_SECONDS,
        "team_rpm_overrides": _build_team_rpm_overrides(db, teams),
        "security_lists": _build_security_lists(db),
        "governance": build_governance_section(db, "mcp"),
    }
    # Only if set, so that an update of coreX does not ask for an Apply.
    alerts = alerts_section(db)
    if any(alerts.values()):
        bundle["alerts"] = alerts

    return bundle


def _auth0_issuer() -> str:
    """Derive the MCP JWT issuer from Auth0 domain if not explicitly set."""
    if settings.AUTH0_DOMAIN:
        return f"https://{settings.AUTH0_DOMAIN}/"
    return ""


def _auth0_audience() -> str:
    """Derive the MCP JWT audience from Auth0 API audience or client ID."""
    if settings.AUTH0_MCP_AUDIENCE:
        return settings.AUTH0_MCP_AUDIENCE
    if settings.AUTH0_CLIENT_ID:
        return settings.AUTH0_CLIENT_ID
    return ""


def _auth0_jwks_url() -> str:
    """Derive the MCP JWT JWKS URL from Auth0 domain."""
    if settings.AUTH0_DOMAIN:
        return f"https://{settings.AUTH0_DOMAIN}/.well-known/jwks.json"
    return ""


def jwt_settings(db: Session) -> dict[str, str]:
    """Whose tokens are accepted. Emptied on the page means the default, too."""
    return {
        "jwt_issuer": get_setting(db, "mcp_jwt_issuer") or settings.MCP_JWT_ISSUER or _auth0_issuer(),
        "jwt_audience": get_setting(db, "mcp_jwt_audience") or settings.MCP_JWT_AUDIENCE or _auth0_audience(),
        "jwt_jwks_url": get_setting(db, "mcp_jwt_jwks_url") or settings.MCP_JWT_JWKS_URL or _auth0_jwks_url(),
    }


def _build_team_rpm_overrides(db: Session, teams: list[Team]) -> dict:
    """Requests per minute of teams that have their own limit.

    The page keeps them in one setting. Before that there was one for each team,
    which only counts until the page is saved.
    """
    try:
        saved = json.loads(get_setting(db, "mcp_team_rpm_overrides", "") or "null")
    except ValueError:
        saved = None
    overrides = {}
    for team in teams:
        if isinstance(saved, dict):
            val = saved.get(str(team.id))
        else:
            val = get_setting(db, f"mcp_team_rpm_{team.id}", "")
        try:
            rpm = int(val)
        except (TypeError, ValueError):
            continue
        if rpm >= 0:
            overrides[str(team.id)] = rpm
    return overrides


def _sign_bundle(bundle: dict) -> dict:
    """Sign the config bundle for the Rust gateway when MCP_SECRETS_KEY is set.

    The Rust gateway derives its HMAC key with HKDF-SHA256
    (info=b"mcp-gateway-sig") and verifies the compact canonical JSON with all
    signature fields removed. Do not use the legacy direct-key `_signature`
    format here: it is not accepted as a substitute in production bundles.
    """
    if not has_secrets_key():
        return bundle
    from .mcp_secrets import canonical_bundle_json, normalize_bundle_json_numbers, sign_bundle_aesgcm

    bundle = normalize_bundle_json_numbers(bundle)
    bundle.pop("_sig", None)
    bundle.pop("_signature", None)
    bundle["_sig"] = sign_bundle_aesgcm(canonical_bundle_json(bundle))
    return bundle


def _encrypt_bundle_bytes(data: bytes) -> bytes:
    """Encrypt config bundle bytes with Fernet when a key is configured.

    Plaintext is only returned in explicit key-less development mode. Once
    MCP_SECRETS_KEY is configured, encryption failures must abort the write:
    silently falling back to plaintext would both expose secrets and be
    rejected by the Rust gateway's authenticated loader.
    """
    if not has_secrets_key():
        return data
    return _get_fernet().encrypt(data)


MCP_GATEWAY_GROUP_ID = 10001


def _secure_shared_mcp_dir(config_dir: str) -> None:
    """Give the non-root Rust gateway group access to the shared MCP directory.

    The backend container currently runs as root while the Rust gateway runs as
    uid/gid 10001. Keep the directory group-writeable (and setgid) so the
    gateway can create/rotate its event log, while remaining inaccessible to
    unrelated users. Non-root development installs cannot chown and simply skip
    this normalization; local permissions are already user-correct there.
    """
    if not config_dir or not hasattr(os, "geteuid") or os.geteuid() != 0:
        return
    try:
        os.chown(config_dir, -1, MCP_GATEWAY_GROUP_ID)
        os.chmod(config_dir, 0o2770)
        for name in ("events.ndjson", "events.ndjson.1"):
            _secure_shared_file_no_follow(os.path.join(config_dir, name), MCP_GATEWAY_GROUP_ID)
    except OSError as e:
        logger.warning("Failed to normalize MCP shared directory permissions: %s", e)


def _secure_shared_file_no_follow(path: str, gid: int) -> None:
    """Normalize one event-log file without following symlinks or hard links.

    The shared directory is writable by the non-root gateway uid. Opening with
    O_NOFOLLOW and then using fchown/fchmod ensures a replaced symlink cannot
    make the root-owned backend chmod/chown an arbitrary host file. Skipping
    multi-linked regular files avoids the same ambiguity for hard links.
    """
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(path, flags)
    except FileNotFoundError:
        return
    except OSError as e:
        logger.warning("Skipping insecure MCP event log path %s: %s", path, e)
        return
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1:
            logger.warning("Skipping insecure MCP event log path %s: not a single-link regular file", path)
            return
        if hasattr(os, "fchown"):
            os.fchown(fd, -1, gid)
        if hasattr(os, "fchmod"):
            os.fchmod(fd, 0o660)
    finally:
        os.close(fd)


def _write_file_atomically(path: str, data: bytes, mode: int = 0o640) -> None:
    """Write a file atomically without path-based chmod/follow races.

    The shared MCP directory is writable by the non-root gateway user. A random
    mkstemp name plus fchmod on the open descriptor prevents a pre-created or
    swapped symlink at a predictable temporary path from redirecting root's
    write or permission change outside the directory.
    """
    directory = os.path.dirname(path) or "."
    basename = os.path.basename(path)
    fd, tmp_path = tempfile.mkstemp(prefix=f".{basename}.", dir=directory)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.close(fd)
        except OSError:
            pass
        try:
            os.unlink(tmp_path)
        except FileNotFoundError:
            pass
        raise


def _warn_about_unknown_fields(policies: list[dict]) -> None:
    """Name the policies from before their fields were checked. The gateway takes
    them, but to it such a field has no value, so a `deny` protects nothing."""
    from .agent_scopes import parse_policy_expression

    for policy in policies:
        try:
            parse_policy_expression(policy["expression"], policy["applies_to"], policy["action"])
        except ValueError as exc:
            logger.warning("MCP policy %r does not work as written: %s", policy["name"], exc)


def write_config_bundle(db: Session) -> str:
    """Build and write the config bundle to MCP_CONFIG_PATH. Returns the path.

    Writes two formats during the Rust migration window:
    - ``config.json``       — Fernet-encrypted (Python gateway)
    - ``config.bundle.json`` — AES-256-GCM binary envelope (Rust gateway)
    """
    bundle = build_config_bundle(db)
    _warn_about_unknown_fields(bundle["policies"])
    bundle = _sign_bundle(bundle)
    config_path = settings.MCP_CONFIG_PATH

    # Ensure directory exists
    config_dir = os.path.dirname(config_path)
    if config_dir:
        os.makedirs(config_dir, exist_ok=True)
        _secure_shared_mcp_dir(config_dir)

    # Serialize and encrypt.  Use sort_keys so the bundle is byte-for-byte
    # comparable with the .applied copy and so the on-disk file is stable.
    plaintext = json.dumps(bundle, indent=2, sort_keys=True, default=str).encode("utf-8")
    encrypted = _encrypt_bundle_bytes(plaintext)

    # Write atomically (write to temp, then rename)
    # The setgid shared directory gives this file the mcp group; keep the
    # encrypted bundle readable by that non-root gateway user but not by
    # unrelated users on the host.
    _write_file_atomically(config_path, encrypted, 0o640)

    logger.info(
        "Wrote MCP config bundle to %s (%d servers, %d identities)",
        config_path,
        len(bundle["servers"]),
        len(bundle["identities"]),
    )

    # Also write the AES-256-GCM envelope for the Rust gateway.
    # The Rust gateway reads config.bundle.json alongside the Python config.json.
    rust_path = os.path.join(os.path.dirname(config_path), "config.bundle.json")
    try:
        from .mcp_secrets import encrypt_bundle_aesgcm, has_secrets_key

        if has_secrets_key():
            rust_encrypted = encrypt_bundle_aesgcm(plaintext)
            _write_file_atomically(rust_path, rust_encrypted, 0o640)
            logger.info("Wrote Rust MCP config bundle to %s", rust_path)
        else:
            # No secrets key — write plaintext JSON for dev mode.
            _write_file_atomically(rust_path, plaintext, 0o640)
            logger.info("Wrote plaintext Rust MCP config bundle to %s", rust_path)
    except Exception as e:
        # The Rust bundle is the production control-plane input. Do not report
        # a successful config write while the gateway keeps enforcing a stale
        # bundle because its authenticated replacement could not be written.
        logger.error("Failed to write Rust config bundle: %s", e)
        raise

    return config_path


def generate_mcp_bundle_text(db: Session) -> str:
    """Build the config bundle and return it as a comparable JSON string.

    Used by _config_status_data to detect unapplied MCP changes by comparing
    the generated bundle against the .applied copy. Returns the decrypted
    plaintext JSON so comparison is stable (Fernet uses a random IV, so
    ciphertext comparison would always show a diff).

    Secrets are redacted so the returned text is safe to show in UI previews
    and diffs without leaking auth tokens.
    """
    bundle = build_config_bundle(db)
    bundle = _sign_bundle(bundle)
    bundle = _redact_bundle(bundle)
    return json.dumps(bundle, indent=2, default=str, sort_keys=True)


def read_applied_mcp_bundle() -> str:
    """Read and decrypt the .applied MCP config bundle for comparison.

    Returns empty string if no .applied file exists yet (first apply or
    feature never enabled).
    """
    applied_path = f"{settings.MCP_CONFIG_PATH}.applied"
    if not os.path.exists(applied_path):
        return ""
    with open(applied_path, "rb") as f:
        raw = f.read()
    # Try to decrypt; if decryption fails (no key, corrupted), return raw text
    try:
        f_obj = _get_fernet()
        text = f_obj.decrypt(raw).decode("utf-8")
    except Exception:
        text = raw.decode("utf-8", errors="replace")

    # Normalize and redact secrets from an old .applied file that may have
    # been written before redaction was added, or re-dumped without leaking.
    try:
        bundle = json.loads(text)
        bundle = _redact_bundle(bundle)
        return json.dumps(bundle, indent=2, default=str, sort_keys=True)
    except Exception:
        return text


def write_applied_mcp_bundle(db: Session) -> None:
    """Write a .applied copy of the MCP config bundle for change detection.

    Called from write_config after the live bundle is written. Stores the
    decrypted plaintext so _config_status_data can compare with
    generate_mcp_bundle_text without dealing with Fernet's random IV.
    """
    text = generate_mcp_bundle_text(db)
    applied_path = f"{settings.MCP_CONFIG_PATH}.applied"
    applied_dir = os.path.dirname(applied_path)
    if applied_dir:
        os.makedirs(applied_dir, exist_ok=True)
    _write_file_atomically(applied_path, text.encode("utf-8"), 0o640)


def get_multi_replica_servers(db: Session) -> list[McpServer]:
    """Return enabled servers that have at least one enabled replica."""
    result = []
    for server in db.query(McpServer).filter(McpServer.enabled == True).all():  # noqa: E712
        replica_count = (
            db.query(McpServerReplica)
            .filter(
                McpServerReplica.server_id == server.id,
                McpServerReplica.enabled == True,  # noqa: E712
            )
            .count()
        )
        if replica_count > 0:
            result.append(server)
    return result
