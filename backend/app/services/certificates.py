import contextlib
import fcntl
import json
import logging
import os
import re
import shutil
import subprocess
import tempfile
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from urllib.parse import urlparse

from cryptography import x509
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..models.models import Certificate
from .acme_cas import (
    ACME_CA_MAP,
    ca_display_name,
    ca_is_insecure,
    ca_is_zerossl,
    eab_for_ca,
    resolve_ca_server,
    validate_ca_value,
)
from .dns_accounts import (
    credentials_for_client,
    materialize_google_credentials,
    resolve_certificate_dns,
)
from .dns_providers import (
    dns_credential_values,
    get_provider_credentials_config,
    validate_dns_credentials,
)

logger = logging.getLogger(__name__)
settings = get_settings()

# acme.sh exit status when it decides there is nothing to do (RENEW_SKIP):
# the cert is not yet due and the requested domain list is unchanged.
_ACME_SH_RENEW_SKIP = 2

# Directories under CERT_DIR that belong to the platform, not to a certificate.
_RESERVED_CERT_DIRS = {"internal"}

_DOMAIN_RE = re.compile(
    r"^(?:\*\.)?(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$"
)
_MAX_EXTRA_DOMAINS = 20

_KEY_LENGTHS = {
    "rsa-2048": "2048",
    "rsa-3072": "3072",
    "rsa-4096": "4096",
    "rsa-8192": "8192",
    "ecdsa-p256": "ec-256",
    "ecdsa-p384": "ec-384",
    "ecdsa-p521": "ec-521",
}

# Key types no longer offered for new certificates, mapped to what existing
# certificates move to at their next issue/renewal. acme.sh >= 3.1.8 refuses
# ec-256 without --force; Let's Encrypt recommends P-384.
RETIRED_KEY_TYPES = {"ecdsa-p256": "ecdsa-p384"}

# acme.sh has a known bug where it emits hundreds of shell test-builtin
# errors to stderr — e.g. "[: INFO: integer expression expected" (bash/dash)
# or "sh: INFO: out of range" (busybox ash on Alpine). They come from the
# `[ "$SYS_LOG" -ge N ]` numeric tests in _info/_err/_debug running with a
# non-numeric SYS_LOG value, and they drown out the real error message.
# acme.sh also appends a generic "Please add '--debug'" and "See: https://..."
# footer to every error. Filter both out.
#
# Pattern shape: "<shell>: <one-word operand>: <test error>" spanning the
# whole line. Requiring a single-token operand avoids eating real messages
# like "[date] ASN value out of range".
_ACME_NOISE_RE = re.compile(
    r".*:\s*[^\s:]+:\s*"
    r"(?:integer expression expected|out of range|illegal number|bad number|unexpected operator|argument expected)\s*$"
)
_ACME_FOOTER_RE = re.compile(
    r"Please add '--debug' or '--log' to see more information\.|See: https://github\.com/acmesh-official/acme\.sh/wiki/How-to-debug-acme\.sh"
)


def _filter_acme_lines(output: str) -> list[str]:
    return [l for l in output.splitlines() if not _ACME_NOISE_RE.search(l) and not _ACME_FOOTER_RE.search(l)]


def _clean_acme_output(output: str) -> str:
    """Remove acme.sh's noise lines and generic debug footer from error output."""
    if not output:
        return output
    return "\n".join(_filter_acme_lines(output)).strip() or output


def _acme_error_message(result: subprocess.CompletedProcess) -> str:
    """Best error text from an acme.sh/certbot run.

    Prefers cleaned stderr; falls back to cleaned stdout — acme.sh logs
    progress details (provider API responses, record adds) on stdout, which
    ``result.stderr or result.stdout`` would discard whenever stderr is
    non-empty (even when stderr is pure noise).
    """
    for stream in (result.stderr, result.stdout):
        if not stream:
            continue
        lines = _filter_acme_lines(stream)
        if lines:
            return "\n".join(lines).strip()
    return (result.stderr or result.stdout or "").strip()


def _acme_env(extra: dict | None = None) -> dict:
    """Environment for an acme.sh subprocess.

    Drops a non-numeric SYS_LOG: acme.sh numeric-tests it in every log call
    (`[ "$SYS_LOG" -ge N ]`), and a value like "INFO" makes busybox/dash emit
    "sh: INFO: out of range" per log line, flooding stderr.
    """
    env = os.environ.copy()
    sys_log = env.get("SYS_LOG")
    if sys_log is not None and not sys_log.isdigit():
        env.pop("SYS_LOG")
    if extra:
        env.update(extra)
    return env


def _sanitize_acme_account_conf() -> None:
    """Drop non-numeric SYS_LOG entries from acme.sh's account.conf.

    acme.sh sources account.conf on every run, so a stale `SYS_LOG='INFO'`
    line (e.g. saved by `acme.sh --syslog info` — it doesn't validate the
    value) persists and produces "sh: INFO: out of range" on every log call
    under busybox/dash. Removing the bad line restores quiet logging.
    """
    conf = os.path.join(settings.ACME_SH_HOME, "account.conf")
    try:
        with open(conf) as f:
            lines = f.readlines()
    except OSError:
        return

    def _bad_syslog(line: str) -> bool:
        if not re.match(r"\s*(?:SAVED_)?SYS_LOG\s*=", line):
            return False
        value = line.split("=", 1)[1].strip().strip("'\"")
        return not value.isdigit()

    if not any(_bad_syslog(line) for line in lines):
        return
    try:
        _write_private_file(conf, "".join(line for line in lines if not _bad_syslog(line)))
    except OSError:
        pass


def _acme_timeout() -> int:
    return max(settings.ACME_SH_TIMEOUT_SECONDS, 60) + max(settings.ACME_SH_DNS_SLEEP, 0)


def _run_acme_client(cmd: list[str], extra_env: dict | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, capture_output=True, text=True, env=_acme_env(extra_env), timeout=_acme_timeout())


@contextlib.contextmanager
def _client_lock(state_dir: str, cancelled: Callable[[], bool] = lambda: False):
    """Serialize ACME client runs that share account/domain state in ``state_dir``.

    An flock on a file in the state directory also covers API replicas that
    share the certs volume, not just threads in this process.

    Waiting runs get the lock in any order. One that was ``cancelled`` gives up,
    or it would replace the files of a later issue with its own, older request.
    """
    os.makedirs(state_dir, exist_ok=True)
    deadline = time.monotonic() + _acme_timeout()
    with open(os.path.join(state_dir, ".corex.lock"), "a") as fh:
        while True:
            if cancelled():
                raise InterruptedError("Cancelled before the certificate was requested")
            try:
                fcntl.flock(fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("Timed out waiting for another certificate operation to finish")
                time.sleep(1)
        try:
            yield
        finally:
            fcntl.flock(fh, fcntl.LOCK_UN)


def _write_private_file(path: str, data: str) -> None:
    """Atomically replace ``path`` with ``data``, readable only by the owner."""
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path) or ".", prefix=".tmp-")
    try:
        with os.fdopen(fd, "w") as f:
            f.write(data)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _acme_sh_bin() -> str:
    return shutil.which("acme.sh") or settings.ACME_SH_BIN


def _acme_keylength(key_type: str | None) -> str:
    return _KEY_LENGTHS.get(key_type or "ecdsa-p384", "ec-384")


def _acme_sh_is_ecc(cert: Certificate) -> bool:
    return _acme_keylength(cert.key_type).startswith("ec-")


def _effective_ca(cert: Certificate) -> str | None:
    return cert.acme_ca or settings.ACME_SH_CA or None


def acme_ca_name(cert: Certificate) -> str | None:
    """Who issues an ACME certificate, for people to read."""
    return ca_display_name(_effective_ca(cert)) if cert.provider == "letsencrypt" else None


def _account_email(cert: Certificate) -> str | None:
    return (cert.email or "").strip() or (settings.ACME_ACCOUNT_EMAIL or "").strip() or None


def _acme_sh_base(cert: Certificate) -> list[str]:
    ca = _effective_ca(cert)
    cmd = [_acme_sh_bin(), "--home", settings.ACME_SH_HOME, "--cert-home", settings.ACME_SH_HOME]
    server = resolve_ca_server(ca, "acme.sh")
    if server:
        cmd.extend(["--server", server])
    email = _account_email(cert)
    if email:
        cmd.extend(["--accountemail", email])
    if ca_is_insecure(ca):
        cmd.append("--insecure")
    return cmd


def _read_shell_conf(path: str) -> dict[str, str]:
    """Parse ``KEY='VALUE'`` lines from an acme.sh ``*.conf`` file."""
    conf: dict[str, str] = {}
    try:
        with open(path) as f:
            for line in f:
                m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line.rstrip("\n"))
                if m:
                    conf[m.group(1)] = m.group(2).strip().strip("'\"")
    except OSError:
        pass
    return conf


def _has_usable_saved_email(value: str | None) -> bool:
    email = (value or "").strip()
    return bool(email) and not email.lower().endswith("@example.com")


def _zerossl_account_ready() -> bool:
    """Return True if the active ACME client already has a ZeroSSL account or saved bootstrap credentials."""
    parsed = urlparse(ACME_CA_MAP["zerossl"]["url"])
    host = parsed.netloc
    subpath = [p for p in parsed.path.split("/") if p]
    if settings.ACME_SH_ENABLED:
        acc_conf = _read_shell_conf(os.path.join(settings.ACME_SH_HOME, "account.conf"))
        if _has_usable_saved_email(acc_conf.get("ACCOUNT_EMAIL")):
            return True
        ca_dirs = [
            os.path.join(settings.ACME_SH_HOME, "ca", host, *subpath),
            os.path.join(settings.ACME_SH_HOME, "ca", host),
        ]
        for ca_dir in ca_dirs:
            ca_conf = _read_shell_conf(os.path.join(ca_dir, "ca.conf"))
            account_key = os.path.join(ca_dir, "account.key")
            if (
                os.path.isfile(account_key)
                and os.path.getsize(account_key) > 0
                and ca_conf.get("ACCOUNT_URL")
                and ca_conf.get("CA_KEY_HASH")
            ):
                return True
            if ca_conf.get("CA_EAB_KEY_ID") and ca_conf.get("CA_EAB_HMAC_KEY"):
                return True
            if _has_usable_saved_email(ca_conf.get("CA_EMAIL")):
                return True
        return False

    accounts_root = os.path.join(_certbot_config_dir(), "accounts", host)
    if os.path.isdir(accounts_root):
        for root, _dirs, files in os.walk(accounts_root):
            if "regr.json" in files and "private_key.json" in files:
                key_file = os.path.join(root, "private_key.json")
                if os.path.getsize(key_file) > 0:
                    return True
    return False


def parse_extra_domains(value: str | None) -> list[str]:
    """Return unique extra SAN hostnames from a comma-separated string."""
    names: list[str] = []
    seen: set[str] = set()
    for raw in str(value or "").split(","):
        name = raw.strip().lower().rstrip(".")
        if not name or name in seen:
            continue
        seen.add(name)
        names.append(name)
    return names


def normalize_extra_domains(value: str | None) -> str | None:
    names = parse_extra_domains(value)
    return ", ".join(names) if names else None


def acme_domains(cert: Certificate) -> list[str]:
    """Primary name, optional wildcard, then any extra SANs."""
    domains = [cert.domain]
    if cert.is_wildcard:
        domains.append(f"*.{cert.domain}")
    seen = {d.lower() for d in domains if d}
    for extra in parse_extra_domains(getattr(cert, "extra_domains", None)):
        if extra not in seen:
            domains.append(extra)
            seen.add(extra)
    return domains


def validate_acme_settings(cert: Certificate, for_issue: bool = False, db: Session | None = None) -> str | None:
    """Return an error message when an ACME certificate's settings can't be issued.

    ``for_issue`` adds checks that only matter once issuance is attempted
    (a record may be saved before its DNS provider is configured).
    """
    if cert.provider != "letsencrypt":
        return None
    domain = cert.domain or ""
    if len(domain) > 253 or not _DOMAIN_RE.match(domain):
        return f"Invalid domain {domain!r}"
    if cert.is_wildcard and domain.startswith("*."):
        return "Enter the base domain (e.g. example.com) when Wildcard is enabled; *.domain is added automatically"
    extras = parse_extra_domains(getattr(cert, "extra_domains", None))
    if len(extras) > _MAX_EXTRA_DOMAINS:
        return f"At most {_MAX_EXTRA_DOMAINS} extra domains are allowed"
    for extra in extras:
        if extra.startswith("*."):
            return "Extra domains cannot be wildcards; enable Wildcard on the base domain instead"
        if len(extra) > 253 or not _DOMAIN_RE.match(extra):
            return f"Invalid extra domain {extra!r}"
    if cert.acme_challenge not in ("http", "dns"):
        return "ACME challenge must be 'http' or 'dns'"
    if (cert.is_wildcard or domain.startswith("*.")) and cert.acme_challenge != "dns":
        return "Wildcard certificates require the DNS-01 challenge"
    if cert.key_type and cert.key_type not in _KEY_LENGTHS:
        return f"Unsupported key type {cert.key_type!r}"
    ca_error = validate_ca_value(cert.acme_ca)
    if ca_error:
        return ca_error
    if for_issue:
        if cert.acme_challenge == "dns":
            provider, creds = resolve_certificate_dns(cert, db)
            if not cert.dns_account_id and not provider:
                return "Select a DNS provider for the DNS-01 challenge"
            if not cert.dns_account_id and not creds and not cert.dns_credentials:
                return "Select a saved DNS account for the DNS-01 challenge"
        ca = _effective_ca(cert)
        if ca_is_zerossl(ca) and not _account_email(cert) and not eab_for_ca(ca) and not _zerossl_account_ready():
            return (
                "ZeroSSL requires an account email (set one on the certificate or ACME_ACCOUNT_EMAIL) "
                "or EAB credentials in ACME_EAB"
            )
    return None


def _safe_cert_name(value: str) -> str:
    """Sanitize a value used in a certificate directory/file path."""
    if not isinstance(value, str):
        value = str(value)
    # Reject path traversal, absolute paths, and hidden names (ACME client
    # state lives in dot-directories under CERT_DIR).
    if (
        not value
        or value.startswith(".")
        or os.path.isabs(value)
        or ".." in value
        or "/" in value
        or "\\" in value
        or "\x00" in value
    ):
        raise ValueError("Invalid certificate domain/name")
    name = re.sub(r"[^A-Za-z0-9_.-]", "_", value)
    if name in _RESERVED_CERT_DIRS:
        raise ValueError(f"Certificate domain/name {value!r} is reserved")
    return name


def _storage_key(cert: Certificate) -> str | None:
    try:
        return _safe_cert_name(cert.domain or cert.name)
    except ValueError:
        return None


def _dir_key_under_cert_dir(path: str | None) -> str | None:
    """Return the sanitized subdirectory name under ``CERT_DIR`` for ``path``, if any."""
    if not path:
        return None
    parent = os.path.dirname(os.path.abspath(path))
    if os.path.dirname(parent) != os.path.abspath(settings.CERT_DIR):
        return None
    try:
        return _safe_cert_name(os.path.basename(parent))
    except ValueError:
        return None


def _owned_storage_keys(cert: Certificate) -> set[str]:
    """All storage directory keys reserved by ``cert`` (both configured and deployed paths)."""
    keys: set[str] = set()
    cfg_key = _storage_key(cert)
    if cfg_key:
        keys.add(cfg_key)
    for path in (cert.cert_path, cert.key_path, cert.chain_path):
        dir_key = _dir_key_under_cert_dir(path)
        if dir_key:
            keys.add(dir_key)
    return keys


def validate_storage_name(cert: Certificate) -> str | None:
    """Error when ``cert``'s domain/name can't be used as its directory under CERT_DIR."""
    try:
        _safe_cert_name(cert.domain or cert.name)
    except ValueError as exc:
        return str(exc)
    return None


def certificate_storage_conflict(cert: Certificate, db: Session) -> str | None:
    """Error when ``cert`` would share its on-disk directory with another certificate."""
    key = _storage_key(cert)
    if key is None:
        return None
    with db.no_autoflush:
        others = (
            db.query(Certificate).filter(Certificate.id != cert.id).all() if cert.id else db.query(Certificate).all()
        )
    for other in others:
        if other is not cert and key in _owned_storage_keys(other):
            return f"Certificate {other.name!r} already uses {cert.domain or cert.name!r}"
    return None


def _cert_dir(cert: Certificate) -> str:
    return os.path.join(settings.CERT_DIR, _safe_cert_name(cert.domain or cert.name))


def _haproxy_bundle_path(cert: Certificate) -> str:
    return os.path.join(_cert_dir(cert), "haproxy.pem")


def _ca_bundle_path(cert: Certificate) -> str:
    return os.path.join(_cert_dir(cert), "ca.pem")


def _assign_paths(cert: Certificate) -> None:
    cert_dir = _cert_dir(cert)
    if cert.kind == "ca":
        cert.cert_path = _ca_bundle_path(cert)
        cert.key_path = None
        cert.chain_path = _ca_bundle_path(cert)
    else:
        cert.cert_path = _haproxy_bundle_path(cert)
        cert.key_path = os.path.join(cert_dir, "privkey.pem")
        cert.chain_path = os.path.join(cert_dir, "chain.pem")


def certificate_files_exist(cert: Certificate) -> bool:
    return bool(cert.cert_path and os.path.exists(cert.cert_path))


def certificate_written_since(cert: Certificate, since: datetime) -> bool:
    """Whether the files are newer than ``since`` (naive UTC, like the times of a task).

    That they exist says nothing about a re-issue: the ones before it stay until it succeeds.
    """
    try:
        written = os.path.getmtime(cert.cert_path or "")
    except OSError:
        return False
    return datetime.fromtimestamp(written, UTC).replace(tzinfo=None) >= since


def _certbot_config_dir() -> str:
    return settings.CERTBOT_CONFIG_DIR or os.path.join(settings.CERT_DIR, ".certbot")


def _delete_acme_client_state(domain: str) -> None:
    """Remove acme.sh and certbot state (including saved DNS credentials) for ``domain``."""
    if not _DOMAIN_RE.match(domain or ""):
        return
    for state_dir in (
        os.path.join(settings.ACME_SH_HOME, domain),
        os.path.join(settings.ACME_SH_HOME, f"{domain}_ecc"),
    ):
        if os.path.isdir(state_dir):
            shutil.rmtree(state_dir, ignore_errors=True)
    try:
        lineage = _safe_cert_name(domain)
    except ValueError:
        return
    certbot_dir = _certbot_config_dir()
    for sub in ("live", "archive"):
        path = os.path.join(certbot_dir, sub, lineage)
        if os.path.isdir(path):
            shutil.rmtree(path, ignore_errors=True)
    with contextlib.suppress(OSError):
        os.unlink(os.path.join(certbot_dir, "renewal", f"{lineage}.conf"))


def delete_cert_files(domain_or_name: str) -> None:
    """Remove a certificate's files and ACME client state from disk by domain or name."""
    cert_dir = os.path.join(settings.CERT_DIR, _safe_cert_name(domain_or_name))
    if os.path.isdir(cert_dir):
        shutil.rmtree(cert_dir, ignore_errors=True)
    _delete_acme_client_state(domain_or_name)


def certificate_storage_names(cert: Certificate, db: Session) -> list[str]:
    """Domains/names whose files belong only to ``cert`` (for ``delete_cert_files`` after deleting it).

    Includes the directory the current files live in when the domain was
    changed after the last issue, while preserving any directory that is still
    configured on or referenced by another certificate's live paths.
    """
    candidates = [cert.domain or cert.name]
    for path in (cert.cert_path, cert.key_path, cert.chain_path):
        if _dir_key_under_cert_dir(path):
            candidates.append(os.path.basename(os.path.dirname(os.path.abspath(path))))
    others = db.query(Certificate).filter(Certificate.id != cert.id).all() if cert.id else db.query(Certificate).all()
    reserved_keys: set[str] = set()
    other_paths: set[str] = set()
    for other in others:
        if other is cert:
            continue
        reserved_keys.update(_owned_storage_keys(other))
        for path in (other.cert_path, other.key_path, other.chain_path):
            if path:
                other_paths.add(os.path.abspath(path))
    names: list[str] = []
    seen: set[str] = set()
    for candidate in candidates:
        try:
            key = _safe_cert_name(candidate)
        except ValueError:
            continue
        if key in seen:
            continue
        seen.add(key)
        if key in reserved_keys:
            continue
        dir_prefix = os.path.abspath(os.path.join(settings.CERT_DIR, key)) + os.sep
        if any(p.startswith(dir_prefix) for p in other_paths):
            continue
        names.append(candidate)
    return names


def _write_haproxy_bundle(cert: Certificate) -> None:
    """Combine the private key and fullchain into a single PEM for HAProxy crt."""
    cert_dir = _cert_dir(cert)
    key_path = os.path.join(cert_dir, "privkey.pem")
    fullchain_path = os.path.join(cert_dir, "fullchain.pem")
    if not os.path.exists(key_path):
        raise FileNotFoundError(f"Private key not found at {key_path}")
    if not os.path.exists(fullchain_path):
        raise FileNotFoundError(f"Fullchain not found at {fullchain_path}")
    with open(fullchain_path) as f:
        fullchain = f.read()
    with open(key_path) as f:
        key = f.read()
    if fullchain and not fullchain.endswith("\n"):
        fullchain += "\n"
    _write_private_file(_haproxy_bundle_path(cert), fullchain + key)


def migrate_cert_bundles(db: Session) -> None:
    """On startup, rebuild HAProxy-compatible bundles for any existing certs that still
    reference the old fullchain/cert path. This also fixes certs uploaded before the
    haproxy.pem bundle logic was introduced.
    """
    from sqlalchemy import select

    try:
        certs = db.execute(select(Certificate)).scalars().all()
    except Exception:
        logger.exception("Unable to migrate certificate bundles")
        return
    for cert in certs:
        if not cert.domain:
            continue
        try:
            cert_dir = _cert_dir(cert)
            haproxy_path = _haproxy_bundle_path(cert)
            if cert.cert_path == haproxy_path and os.path.exists(haproxy_path):
                continue
            fullchain_path = os.path.join(cert_dir, "fullchain.pem")
            privkey_path = os.path.join(cert_dir, "privkey.pem")
            if not os.path.exists(fullchain_path) or not os.path.exists(privkey_path):
                continue
            _write_haproxy_bundle(cert)
            cert.cert_path = haproxy_path
            db.add(cert)
        except Exception:
            logger.exception("Failed to migrate certificate bundle for %s", cert.domain)
    try:
        db.commit()
    except Exception:
        logger.exception("Failed to commit certificate bundle migration")
        db.rollback()


def _sync_cert_metadata(cert: Certificate):
    # Parse NotBefore/NotAfter, CN, and SANs from PEM if possible using openssl
    fullchain = os.path.join(_cert_dir(cert), "fullchain.pem")
    if os.path.exists(fullchain) and shutil.which("openssl"):
        try:
            out = subprocess.check_output(["openssl", "x509", "-in", fullchain, "-noout", "-dates"], text=True)
            for line in out.splitlines():
                if line.startswith("notBefore="):
                    cert.not_before = _parse_openssl_date(line.split("=", 1)[1])
                elif line.startswith("notAfter="):
                    cert.not_after = _parse_openssl_date(line.split("=", 1)[1])
        except Exception:
            logger.warning("Could not read validity dates from %s", fullchain, exc_info=True)

        try:
            subject = subprocess.check_output(
                ["openssl", "x509", "-in", fullchain, "-noout", "-subject", "-nameopt", "RFC2253"], text=True
            )
            subject_value = subject.strip().split("=", 1)[1]
            for part in subject_value.split(","):
                part = part.strip()
                if part.startswith("CN="):
                    cert.subject_cn = part.split("=", 1)[1]
                    break
        except Exception:
            cert.subject_cn = None

        try:
            san_out = subprocess.check_output(
                ["openssl", "x509", "-in", fullchain, "-noout", "-ext", "subjectAltName"], text=True
            )
            sans = []
            for line in san_out.splitlines():
                sans.extend(re.findall(r"DNS:([^,\s]+)", line))
            cert.sans = ", ".join(sans) if sans else None
        except Exception:
            cert.sans = None


def _parse_openssl_date(s: str) -> datetime | None:
    try:
        # OpenSSL always prints GMT; strip the timezone and return a naive UTC datetime
        return datetime.strptime(s.strip(), "%b %d %H:%M:%S %Y %Z").replace(tzinfo=None)
    except Exception:
        return None


def generate_certificate(
    cert: Certificate, db: Session, issue: bool = True, cancelled: Callable[[], bool] = lambda: False
) -> dict:
    # Validate domain before any filesystem or ACME client operation
    _safe_cert_name(cert.domain)

    if cert.provider == "letsencrypt" and issue:
        # Paths are (re)assigned only after a successful issue, so a failed
        # issue after a domain change keeps serving the previous files.
        if settings.ACME_SH_ENABLED:
            return _run_acme_sh(cert, db, cancelled=cancelled)
        return _run_certbot(cert, db, cancelled=cancelled)

    os.makedirs(_cert_dir(cert), exist_ok=True)
    _assign_paths(cert)
    if cert.provider == "custom":
        return {"status": "ok", "message": "Custom certificate paths registered", "cert": cert}
    return {"status": "ok", "message": "Certificate paths registered", "cert": cert}


_ACME_STATE_FILE = ".acme-state.json"

_CURVE_TO_ACME_KEYLENGTH = {
    "secp256r1": "ec-256",
    "prime256v1": "ec-256",
    "secp384r1": "ec-384",
    "secp521r1": "ec-521",
}


def _x509_keylength(pub) -> str | None:
    if isinstance(pub, rsa.RSAPublicKey):
        return str(pub.key_size)
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return _CURVE_TO_ACME_KEYLENGTH.get(pub.curve.name.lower())
    return None


def _x509_covered_domains(cert_obj: x509.Certificate) -> set[str]:
    covered: set[str] = set()
    try:
        san = cert_obj.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        covered.update(name.lower() for name in san.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        pass
    for attr in cert_obj.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME):
        if isinstance(attr.value, str) and attr.value:
            covered.add(attr.value.lower())
    return covered


def _validate_cert_and_key_files(
    fullchain_path: str,
    key_path: str,
    chain_path: str | None = None,
    expected_keylength: str | None = None,
    expected_domains: list[str] | None = None,
) -> str | None:
    """Verify that PEM certificate/key files parse, match cryptographically, and satisfy requested settings."""
    try:
        with open(fullchain_path, "rb") as f:
            fullchain_bytes = f.read()
        with open(key_path, "rb") as f:
            key_bytes = f.read()
    except OSError as exc:
        return f"Missing certificate or private key file: {exc}"

    try:
        certs = x509.load_pem_x509_certificates(fullchain_bytes)
    except Exception as exc:
        return f"Invalid certificate PEM: {exc}"
    if not certs:
        return "Fullchain PEM contains no certificates"
    leaf = certs[0]

    try:
        privkey = serialization.load_pem_private_key(key_bytes, password=None)
    except Exception as exc:
        return f"Invalid private key PEM: {exc}"

    try:
        leaf_pub = leaf.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        key_pub = privkey.public_key().public_bytes(
            serialization.Encoding.DER,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
    except Exception as exc:
        return f"Unable to compare certificate and private key: {exc}"
    if leaf_pub != key_pub:
        return "Issued certificate and private key do not match"

    if chain_path and os.path.exists(chain_path) and os.path.getsize(chain_path) > 0:
        try:
            with open(chain_path, "rb") as f:
                chain_certs = x509.load_pem_x509_certificates(f.read())
            if not chain_certs:
                return "CA chain PEM contains no certificates"
        except Exception as exc:
            return f"Invalid CA chain PEM: {exc}"

    if expected_keylength:
        actual_keylength = _x509_keylength(leaf.public_key())
        if actual_keylength != expected_keylength:
            return f"Issued certificate key ({actual_keylength}) does not match requested {expected_keylength}"

    if expected_domains:
        covered = _x509_covered_domains(leaf)
        missing = [d for d in expected_domains if d.lower() not in covered]
        if missing:
            return f"Issued certificate does not cover {', '.join(missing)}"

    return None


def _read_acme_state(cert_dir: str) -> dict | None:
    try:
        with open(os.path.join(cert_dir, _ACME_STATE_FILE)) as f:
            data = json.load(f)
        return data if isinstance(data, dict) else None
    except OSError, ValueError:
        return None


def _commit_staged_cert_files(stage_dir: str, cert_dir: str, state: dict | None = None) -> None:
    """Build ``haproxy.pem`` in ``stage_dir`` and atomically move verified artifacts into ``cert_dir``."""
    with open(os.path.join(stage_dir, "fullchain.pem")) as f:
        fullchain = f.read()
    with open(os.path.join(stage_dir, "privkey.pem")) as f:
        key = f.read()
    if fullchain and not fullchain.endswith("\n"):
        fullchain += "\n"
    bundle_stage = os.path.join(stage_dir, "haproxy.pem")
    with open(bundle_stage, "w") as f:
        f.write(fullchain + key)
    for secret_name in ("privkey.pem", "haproxy.pem"):
        with contextlib.suppress(OSError):
            os.chmod(os.path.join(stage_dir, secret_name), 0o600)
    if state is not None:
        with open(os.path.join(stage_dir, _ACME_STATE_FILE), "w") as f:
            json.dump(state, f, sort_keys=True)
            f.write("\n")

    os.makedirs(cert_dir, exist_ok=True)
    to_move = ["cert.pem", "chain.pem", "fullchain.pem", "privkey.pem", "haproxy.pem"]
    if state is not None:
        to_move.append(_ACME_STATE_FILE)
    for name in to_move:
        src = os.path.join(stage_dir, name)
        if os.path.exists(src):
            os.replace(src, os.path.join(cert_dir, name))


def _acme_sh_domain_dir(cert: Certificate) -> str:
    return os.path.join(settings.ACME_SH_HOME, f"{cert.domain}_ecc" if _acme_sh_is_ecc(cert) else cert.domain)


def _read_acme_sh_domain_conf(cert: Certificate) -> dict[str, str]:
    return _read_shell_conf(os.path.join(_acme_sh_domain_dir(cert), f"{cert.domain}.conf"))


def _acme_sh_needs_force(
    cert: Certificate,
    cert_dir: str,
    server: str | None,
    keylength: str,
    mode: str,
    domains: list[str],
) -> bool:
    """Return True when ``acme.sh --issue`` needs ``--force`` instead of allowing ``RENEW_SKIP``.

    Checks ``<domain>.conf`` AND the last successfully installed state / on-disk
    X.509 files, because a failed ``--force`` reissue mutates ``Le_Keylength``,
    ``Le_API``, ``Le_Webroot``, and ``<domain>.key`` before ACME validation
    completes while leaving the old certificate and ``Le_NextRenewTime`` intact.
    """
    domain_dir = _acme_sh_domain_dir(cert)
    conf = _read_acme_sh_domain_conf(cert)
    state = _read_acme_state(cert_dir)
    acme_cert = os.path.join(domain_dir, "fullchain.cer")
    acme_key = os.path.join(domain_dir, f"{cert.domain}.key")
    has_acme_artifacts = os.path.exists(acme_cert) or os.path.exists(acme_key)
    live_fullchain = os.path.join(cert_dir, "fullchain.pem")
    live_key = os.path.join(cert_dir, "privkey.pem")
    has_live_artifacts = os.path.exists(live_fullchain) or os.path.exists(live_key)

    if not conf and state is None and not has_acme_artifacts and not has_live_artifacts:
        return False

    norm_server = (server or "").rstrip("/").lower()
    if conf:
        saved_api = conf.get("Le_API", "").rstrip("/").lower()
        if saved_api and norm_server and saved_api != norm_server:
            return True
        saved_keylength = conf.get("Le_Keylength")
        if saved_keylength and saved_keylength != keylength:
            return True
        saved_modes = {m for m in conf.get("Le_Webroot", "").split(",") if m}
        if saved_modes and saved_modes != {mode}:
            return True
        saved_main = conf.get("Le_Domain", "").strip().lower()
        if saved_main:
            saved_alts = {
                d.strip().lower() for d in conf.get("Le_Alt", "").split(",") if d.strip() and d.strip().lower() != "no"
            }
            if ({saved_main} | saved_alts) != {d.lower() for d in domains}:
                return True

    if state is not None and (
        (state.get("server") or "") != norm_server
        or state.get("keylength") != keylength
        or state.get("mode") != mode
        or sorted(d.lower() for d in (state.get("domains") or [])) != sorted(d.lower() for d in domains)
    ):
        return True

    if has_live_artifacts and (
        _validate_cert_and_key_files(
            live_fullchain,
            live_key,
            expected_keylength=keylength,
            expected_domains=domains,
        )
        is not None
    ):
        return True

    if has_acme_artifacts and (
        _validate_cert_and_key_files(
            acme_cert,
            acme_key,
            expected_keylength=keylength,
            expected_domains=domains,
        )
        is not None
    ):
        return True

    return False


def _install_acme_sh_cert(
    cert: Certificate,
    cert_dir: str,
    expected_keylength: str,
    expected_domains: list[str],
    state: dict,
) -> dict:
    """Stage, cryptographically verify, and atomically install an acme.sh certificate."""
    os.makedirs(cert_dir, exist_ok=True)
    stage_dir = tempfile.mkdtemp(dir=cert_dir, prefix=".stage-")
    try:
        install_cmd = _acme_sh_base(cert) + ["--install-cert", "-d", cert.domain]
        if _acme_sh_is_ecc(cert):
            install_cmd.append("--ecc")
        staged_fullchain = os.path.join(stage_dir, "fullchain.pem")
        staged_key = os.path.join(stage_dir, "privkey.pem")
        staged_chain = os.path.join(stage_dir, "chain.pem")
        install_cmd += [
            "--cert-file",
            os.path.join(stage_dir, "cert.pem"),
            "--key-file",
            staged_key,
            "--fullchain-file",
            staged_fullchain,
            "--ca-file",
            staged_chain,
            "--reloadcmd",
            "echo 'certificate installed'",
        ]
        install = _run_acme_client(install_cmd)
        if install.returncode != 0:
            return {"status": "error", "message": _acme_error_message(install)}
        validation_error = _validate_cert_and_key_files(
            staged_fullchain,
            staged_key,
            chain_path=staged_chain,
            expected_keylength=expected_keylength,
            expected_domains=expected_domains,
        )
        if validation_error:
            return {"status": "error", "message": validation_error}
        try:
            _commit_staged_cert_files(stage_dir, cert_dir, state=state)
        except Exception as exc:
            return {"status": "error", "message": f"Failed to build HAProxy bundle: {exc}"}
        return {"status": "ok"}
    finally:
        shutil.rmtree(stage_dir, ignore_errors=True)


def _upgrade_retired_key_type(cert: Certificate) -> None:
    replacement = RETIRED_KEY_TYPES.get(cert.key_type or "")
    if replacement:
        logger.info("Certificate %s: moving key type %s to %s", cert.name, cert.key_type, replacement)
        cert.key_type = replacement


def _finalize_issued_cert(cert: Certificate, db: Session, message: str) -> dict:
    old_paths = (cert.cert_path, cert.key_path, cert.chain_path)
    old_dir = os.path.dirname(cert.cert_path) if cert.cert_path else None
    had_files = certificate_files_exist(cert)
    _assign_paths(cert)
    new_paths = (cert.cert_path, cert.key_path, cert.chain_path)
    path_changed = old_paths != new_paths
    in_place = had_files and not path_changed
    _sync_cert_metadata(cert)
    db.commit()
    return {
        "status": "ok",
        "message": message,
        "cert": cert,
        "in_place": in_place,
        "path_changed": path_changed,
        "previous_cert_dir": old_dir if path_changed else None,
        "cert_dir": _cert_dir(cert),
    }


def _run_acme_sh(
    cert: Certificate,
    db: Session,
    force: bool = False,
    action: str = "issued",
    cancelled: Callable[[], bool] = lambda: False,
) -> dict:
    error = validate_acme_settings(cert, for_issue=True, db=db)
    if error:
        return {"status": "error", "message": error}
    _upgrade_retired_key_type(cert)

    ca = _effective_ca(cert)
    server = resolve_ca_server(ca, "acme.sh")
    keylength = _acme_keylength(cert.key_type)
    domains = acme_domains(cert)
    cmd = _acme_sh_base(cert) + ["--issue"]
    for d in domains:
        cmd.extend(["-d", d])
    cmd.extend(["--keylength", keylength])
    eab = eab_for_ca(ca)
    if eab:
        cmd.extend(["--eab-kid", eab[0], "--eab-hmac-key", eab[1]])

    dns_env: dict = {}
    google_tmp = None
    if cert.acme_challenge == "dns":
        provider, raw_creds = resolve_certificate_dns(cert, db)
        raw_creds, google_tmp = materialize_google_credentials(raw_creds)
        creds = credentials_for_client(provider or "", raw_creds, "acme.sh")
        validation = validate_dns_credentials(provider, creds, "acme.sh")
        if validation:
            if google_tmp:
                os.unlink(google_tmp)
            return {"status": "error", "message": validation}
        config = get_provider_credentials_config(provider, "acme.sh")
        code = config.get("code")
        if config.get("custom_code"):
            code = creds.get("_provider_code") or raw_creds.get("_provider_code")
        mode = code
        cmd.extend(["--dns", code])
        if settings.ACME_SH_DNS_SLEEP > 0:
            # Replaces acme.sh's built-in DoH propagation check with a fixed
            # wait — useful when the provider's authoritative nameservers
            # replicate slowly and Let's Encrypt secondary validation sees
            # NXDOMAIN while public resolvers already have the record.
            cmd.extend(["--dnssleep", str(settings.ACME_SH_DNS_SLEEP)])
        dns_env = dns_credential_values(provider, creds, "acme.sh")
    else:
        # Use webroot mode so acme.sh writes challenge files to the shared
        # volume that HAProxy serves directly — no port 80 listener needed in
        # the API container, eliminating the backend proxy security risk.
        webroot = settings.ACME_WEBROOT_PATH
        os.makedirs(webroot, exist_ok=True)
        mode = webroot
        cmd.extend(["--webroot", webroot])

    cert_dir = _cert_dir(cert)
    state = {
        "server": (server or "").rstrip("/").lower(),
        "keylength": keylength,
        "mode": mode,
        "domains": domains,
    }
    try:
        os.makedirs(cert_dir, exist_ok=True)
        with _client_lock(settings.ACME_SH_HOME, cancelled):
            _sanitize_acme_account_conf()
            if force or _acme_sh_needs_force(cert, cert_dir, server, keylength, mode, domains):
                cmd.append("--force")
            result = _run_acme_client(cmd, dns_env)
            skipped = result.returncode == _ACME_SH_RENEW_SKIP
            if result.returncode != 0 and not skipped:
                return {"status": "error", "message": _acme_error_message(result)}
            install = _install_acme_sh_cert(cert, cert_dir, keylength, domains, state)
            if install.get("status") != "ok":
                return install
    except subprocess.TimeoutExpired:
        return {"status": "error", "message": f"acme.sh did not finish within {_acme_timeout()} seconds"}
    except Exception as e:
        return {"status": "error", "message": str(e)}
    finally:
        if google_tmp:
            try:
                os.unlink(google_tmp)
            except OSError:
                pass

    if skipped:
        message = "Certificate is not yet due for renewal; reinstalled the existing certificate"
    else:
        message = f"Certificate {action} via acme.sh"
    return _finalize_issued_cert(cert, db, message)


def _run_certbot(
    cert: Certificate, db: Session, action: str = "issued", cancelled: Callable[[], bool] = lambda: False
) -> dict:
    error = validate_acme_settings(cert, for_issue=True, db=db)
    if error:
        return {"status": "error", "message": error}
    _upgrade_retired_key_type(cert)
    # Credentials and logs go to a throwaway dir; account and lineage state
    # persist in the config dir so renewals reuse one ACME account.
    work_dir = tempfile.mkdtemp(prefix="certbot-")
    try:
        return _run_certbot_in(cert, db, work_dir, action, cancelled)
    finally:
        shutil.rmtree(work_dir, ignore_errors=True)


def _run_certbot_in(cert: Certificate, db: Session, work_dir: str, action: str, cancelled: Callable[[], bool]) -> dict:
    cert_name = _safe_cert_name(cert.domain)
    cert_dir = _cert_dir(cert)
    config_dir = _certbot_config_dir()
    logs_dir = os.path.join(work_dir, "logs")
    os.makedirs(logs_dir, exist_ok=True)

    domains = acme_domains(cert)

    # Only explicit issues and due renewals reach certbot, so always reissue.
    cmd = [
        "certbot",
        "certonly",
        "--non-interactive",
        "--agree-tos",
        "--force-renewal",
        "--cert-name",
        cert_name,
        "--work-dir",
        os.path.join(work_dir, "work"),
        "--logs-dir",
        logs_dir,
        "--config-dir",
        config_dir,
    ]
    email = _account_email(cert)
    if email:
        cmd.extend(["--email", email])
    else:
        cmd.append("--register-unsafely-without-email")
    ca = _effective_ca(cert)
    ca_server = resolve_ca_server(ca, "certbot")
    if ca_server:
        cmd.extend(["--server", ca_server])
    if ca_is_insecure(ca):
        cmd.append("--no-verify-ssl")
    eab = eab_for_ca(ca)
    if eab:
        cmd.extend(["--eab-kid", eab[0], "--eab-hmac-key", eab[1]])

    key_type = cert.key_type or "ecdsa-p384"
    keylength = _acme_keylength(key_type)
    if key_type.startswith("rsa-"):
        cmd.extend(["--key-type", "rsa", "--rsa-key-size", key_type.split("-", 1)[1]])
    elif key_type.startswith("ecdsa-"):
        curve_map = {"p256": "secp256r1", "p384": "secp384r1", "p521": "secp521r1"}
        curve = curve_map.get(key_type.split("-", 1)[1], key_type.split("-", 1)[1])
        cmd.extend(["--key-type", "ecdsa", "--elliptic-curve", curve])

    google_tmp = None
    if cert.acme_challenge == "dns":
        provider, raw_creds = resolve_certificate_dns(cert, db)
        raw_creds, google_tmp = materialize_google_credentials(raw_creds)
        creds = credentials_for_client(provider or "", raw_creds, "certbot")
        validation = validate_dns_credentials(provider, creds, "certbot")
        if validation:
            if google_tmp:
                os.unlink(google_tmp)
            return {"status": "error", "message": validation}
        config = get_provider_credentials_config(provider, "certbot")
        plugin = config.get("plugin")
        if config.get("custom_plugin"):
            plugin = creds.get("_plugin") or raw_creds.get("_plugin")
        plugin_flag = plugin.replace("_", "-")
        cmd.append(f"--dns-{plugin_flag}")
        values = dns_credential_values(provider, creds, "certbot")
        if values:
            cred_path = os.path.join(work_dir, "credentials.ini")
            fd = os.open(cred_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as f:
                for k, v in values.items():
                    f.write(f"{k} = {v}\n")
            cmd.extend([f"--dns-{plugin_flag}-credentials", cred_path])
    else:
        # Use webroot mode so certbot writes challenge files to the shared
        # volume that HAProxy serves directly — no port 80 listener needed.
        webroot = settings.ACME_WEBROOT_PATH
        os.makedirs(webroot, exist_ok=True)
        cmd.extend(["--webroot", "--webroot-path", webroot, "--preferred-challenges", "http"])

    for d in domains:
        cmd.extend(["-d", d])

    try:
        with _client_lock(config_dir, cancelled):
            result = _run_acme_client(cmd)
            if result.returncode != 0:
                return {"status": "error", "message": _acme_error_message(result)}

            os.makedirs(cert_dir, exist_ok=True)
            stage_dir = tempfile.mkdtemp(dir=cert_dir, prefix=".stage-")
            try:
                src_dir = os.path.join(config_dir, "live", cert_name)
                for name in ("fullchain.pem", "privkey.pem", "chain.pem"):
                    src = os.path.join(src_dir, name)
                    if not os.path.exists(src):
                        continue
                    with open(src) as f:
                        data = f.read()
                    dst = os.path.join(stage_dir, name)
                    if name == "privkey.pem":
                        _write_private_file(dst, data)
                    else:
                        with open(dst, "w") as f:
                            f.write(data)
                validation_error = _validate_cert_and_key_files(
                    os.path.join(stage_dir, "fullchain.pem"),
                    os.path.join(stage_dir, "privkey.pem"),
                    chain_path=os.path.join(stage_dir, "chain.pem"),
                    expected_keylength=keylength,
                    expected_domains=domains,
                )
                if validation_error:
                    return {"status": "error", "message": validation_error}
                try:
                    _commit_staged_cert_files(stage_dir, cert_dir)
                except Exception as exc:
                    return {"status": "error", "message": f"Failed to build HAProxy bundle: {exc}"}
            finally:
                shutil.rmtree(stage_dir, ignore_errors=True)
    except subprocess.TimeoutExpired:
        return {"status": "error", "message": f"certbot did not finish within {_acme_timeout()} seconds"}
    except Exception as e:
        return {"status": "error", "message": str(e)}
    finally:
        if google_tmp:
            try:
                os.unlink(google_tmp)
            except OSError:
                pass

    return _finalize_issued_cert(cert, db, f"Certificate {action}")


def _renew_acme_sh(cert: Certificate, db: Session) -> dict:
    # Reissue with the certificate's current settings rather than `--renew`,
    # which replays whatever CA/key/challenge acme.sh saved at first issue.
    # The caller has already decided the cert is due, hence --force.
    return _run_acme_sh(cert, db, force=True, action="renewed")


def _renewal_window(cert: Certificate) -> timedelta:
    """Remaining validity at which a cert is renewed: a third of its lifetime, at most 30 days."""
    window = timedelta(days=30)
    if cert.not_before and cert.not_after and cert.not_after > cert.not_before:
        window = min(window, (cert.not_after - cert.not_before) / 3)
    return window


def renew_certificates(db: Session) -> dict:
    results = []
    now = datetime.now(UTC)
    for cert in (
        db.query(Certificate).filter(Certificate.auto_renew == True, Certificate.provider == "letsencrypt").all()
    ):
        if not cert.not_after:
            results.append(
                {
                    "cert": cert.name,
                    "cert_id": cert.id,
                    "result": {"status": "skipped", "message": "Certificate has not been issued yet"},
                }
            )
            continue
        # not_after may be naive (SQLite strips tzinfo); treat it as UTC
        not_after = cert.not_after
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=UTC)
        if not_after - now > _renewal_window(cert):
            continue
        if settings.ACME_SH_ENABLED:
            result = _renew_acme_sh(cert, db)
        else:
            result = _run_certbot(cert, db, action="renewed")
        results.append({"cert": cert.name, "cert_id": cert.id, "result": result})
    return {"status": "ok", "results": results}


_PEM_CERT_BEGIN = "-----BEGIN CERTIFICATE-----"
_PEM_CERT_RE = re.compile(rf"{_PEM_CERT_BEGIN}.+?-----END CERTIFICATE-----", re.DOTALL)

# What reading the key or an extension of a certificate raises that is itself intact.
_UNREADABLE = (ValueError, UnsupportedAlgorithm, x509.DuplicateExtension, x509.UnsupportedGeneralNameType)


def _pem_certificates(text: str) -> list[tuple[str, x509.Certificate]]:
    """Every certificate of a PEM text once, in the order given. ValueError when one is broken."""
    found: dict[bytes, tuple[str, x509.Certificate]] = {}
    pems = _PEM_CERT_RE.findall(text)
    if len(pems) != text.count(_PEM_CERT_BEGIN):
        raise ValueError("A certificate has no end")
    for pem in pems:
        cert = x509.load_pem_x509_certificate(pem.encode())
        found.setdefault(cert.fingerprint(hashes.SHA256()), (pem, cert))
    return list(found.values())


def _public_der(key) -> bytes:
    return key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)


def _is_ca_certificate(cert: x509.Certificate) -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def _serving_order(certs: list[tuple[str, x509.Certificate]], private_key) -> list[tuple[str, x509.Certificate]]:
    """The certificate of the key first, then each issuer after the one it signed, as TLS wants it."""
    rest = list(certs)
    own = _public_der(private_key.public_key()) if private_key else None
    current = (
        next((c for c in rest if _public_der(c[1].public_key()) == own), None)
        or next((c for c in rest if not _is_ca_certificate(c[1])), None)
        or next(iter(rest), None)
    )
    ordered = []
    while current:
        rest.remove(current)
        ordered.append(current)
        current = next((c for c in rest if c[1].subject == current[1].issuer), None)
    return ordered + rest


def _served_chain(fullchain: str, chain: str, key: str) -> str:
    """The one file that is served, whatever order or field its certificates came in.

    ValueError when a certificate is broken: openssl only looks at the first one of a file.
    """
    certs = _pem_certificates(f"{fullchain}\n{chain}")
    try:
        ordered = _serving_order(certs, serialization.load_pem_private_key(key.encode(), password=None))
    except (TypeError, *_UNREADABLE):
        # Not for this function to judge: openssl checks them next.
        return f"{fullchain.rstrip()}\n{chain}" if chain.strip() else fullchain
    pems = [pem for pem, _ in ordered]
    return fullchain if pems == _PEM_CERT_RE.findall(fullchain) else "".join(f"{pem}\n" for pem in pems)


def _readable_name(name: x509.Name) -> str:
    for oid in (NameOID.COMMON_NAME, NameOID.ORGANIZATION_NAME):
        for attribute in name.get_attributes_for_oid(oid):
            if attribute.value:
                return str(attribute.value)
    return name.rfc4514_string()


def describe_certificate(fullchain: str, key: str = "") -> dict:
    """What a pasted certificate is, before it is saved. ValueError says what is wrong with it."""
    try:
        certs = _pem_certificates(fullchain)
    except ValueError as exc:
        raise ValueError("The certificate is damaged or incomplete") from exc
    if not certs:
        raise ValueError("No certificate found: a PEM file has a line -----BEGIN CERTIFICATE-----")
    private_key = None
    if key.strip():
        try:
            private_key = serialization.load_pem_private_key(key.strip().encode(), password=None)
        except TypeError as exc:
            raise ValueError("The private key is protected with a password. Remove the password first") from exc
        except (ValueError, UnsupportedAlgorithm) as exc:
            raise ValueError("The private key is not valid") from exc

    try:
        return _describe_chain(certs, private_key)
    except _UNREADABLE as exc:
        raise ValueError("The certificate cannot be read: its key type or an extension is not supported") from exc


def _describe_chain(certs: list[tuple[str, x509.Certificate]], private_key) -> dict:
    ordered = _serving_order(certs, private_key)
    leaf = ordered[0][1]
    names = [_readable_name(leaf.subject)] if leaf.subject else []
    with contextlib.suppress(x509.ExtensionNotFound):
        san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        names += san.get_values_for_type(x509.DNSName) + [str(ip) for ip in san.get_values_for_type(x509.IPAddress)]
    return {
        "names": list(dict.fromkeys(names)),
        "issuer": _readable_name(leaf.issuer),
        "not_before": leaf.not_valid_before_utc.replace(tzinfo=None),
        "not_after": leaf.not_valid_after_utc.replace(tzinfo=None),
        "is_ca": _is_ca_certificate(leaf),
        "key_matches": _public_der(leaf.public_key()) == _public_der(private_key.public_key()) if private_key else None,
        "issuer_missing": leaf.issuer not in [cert.subject for _, cert in ordered],
    }


def upload_custom_certificate(cert: Certificate, key: str, chain: str, fullchain: str, db: Session) -> dict:
    cert_dir = _cert_dir(cert)
    os.makedirs(cert_dir, exist_ok=True)

    if cert.kind == "ca":
        if key.strip():
            return {"status": "error", "message": "CA certificate must not include a private key"}
        if not fullchain.strip() and not chain.strip():
            return {"status": "error", "message": "CA certificate requires a certificate chain"}

        # Validate the CA/chain PEM(s) before writing.
        temp_files = []
        try:
            if fullchain.strip():
                fullchain_tmp = tempfile.NamedTemporaryFile("w", delete=False, suffix=".pem")
                fullchain_tmp.write(fullchain)
                fullchain_tmp.close()
                temp_files.append(fullchain_tmp.name)
                subprocess.run(
                    ["openssl", "x509", "-noout", "-in", fullchain_tmp.name],
                    check=True,
                    capture_output=True,
                    text=True,
                )
            if chain.strip():
                chain_tmp = tempfile.NamedTemporaryFile("w", delete=False, suffix=".pem")
                chain_tmp.write(chain)
                chain_tmp.close()
                temp_files.append(chain_tmp.name)
                subprocess.run(
                    ["openssl", "x509", "-noout", "-in", chain_tmp.name],
                    check=True,
                    capture_output=True,
                    text=True,
                )
        except subprocess.CalledProcessError as e:
            return {"status": "error", "message": f"Invalid CA certificate: {e.stderr or e.stdout}"}
        finally:
            for f in temp_files:
                try:
                    os.unlink(f)
                except Exception:
                    pass

        ca_bundle = _ca_bundle_path(cert)
        cert.cert_path = ca_bundle
        cert.key_path = None
        cert.chain_path = ca_bundle

        with open(ca_bundle, "w") as f:
            if fullchain.strip():
                f.write(fullchain)
                if not fullchain.endswith("\n"):
                    f.write("\n")
            if chain.strip():
                f.write(chain)
                if not chain.endswith("\n"):
                    f.write("\n")

        _sync_cert_metadata(cert)
        db.commit()
        return {"status": "ok", "message": "CA certificate uploaded", "cert": cert}

    if not fullchain.strip() or not key.strip():
        return {"status": "error", "message": "Fullchain and private key are required"}
    try:
        fullchain = _served_chain(fullchain, chain, key)
    except ValueError:
        return {"status": "error", "message": "A certificate is damaged or incomplete"}

    cert.cert_path = _haproxy_bundle_path(cert)
    cert.key_path = os.path.join(cert_dir, "privkey.pem")
    cert.chain_path = os.path.join(cert_dir, "chain.pem")

    # Validate cert/key pair (and optional chain) in temporary files before writing to final paths
    temp_files = []
    try:
        fullchain_tmp = tempfile.NamedTemporaryFile("w", delete=False, suffix=".pem")
        fullchain_tmp.write(fullchain)
        fullchain_tmp.close()
        temp_files.append(fullchain_tmp.name)

        key_tmp = tempfile.NamedTemporaryFile("w", delete=False, suffix=".pem")
        key_tmp.write(key)
        key_tmp.close()
        temp_files.append(key_tmp.name)

        if chain.strip():
            chain_tmp = tempfile.NamedTemporaryFile("w", delete=False, suffix=".pem")
            chain_tmp.write(chain)
            chain_tmp.close()
            temp_files.append(chain_tmp.name)
            subprocess.run(
                ["openssl", "x509", "-noout", "-in", chain_tmp.name], check=True, capture_output=True, text=True
            )

        subprocess.run(
            ["openssl", "x509", "-noout", "-in", fullchain_tmp.name], check=True, capture_output=True, text=True
        )
        subprocess.run(["openssl", "pkey", "-noout", "-in", key_tmp.name], check=True, capture_output=True, text=True)

        pubkey_cert = subprocess.run(
            ["openssl", "x509", "-noout", "-pubkey", "-in", fullchain_tmp.name],
            check=True,
            capture_output=True,
            text=True,
        ).stdout.strip()
        pubkey_key = subprocess.run(
            ["openssl", "pkey", "-pubout", "-in", key_tmp.name], check=True, capture_output=True, text=True
        ).stdout.strip()
        if pubkey_cert != pubkey_key:
            return {"status": "error", "message": "Private key does not match certificate"}
    except subprocess.CalledProcessError as e:
        return {"status": "error", "message": f"Invalid certificate or key: {e.stderr or e.stdout}"}
    finally:
        for f in temp_files:
            try:
                os.unlink(f)
            except Exception:
                pass

    with open(os.path.join(cert_dir, "fullchain.pem"), "w") as f:
        f.write(fullchain)
    _write_private_file(cert.key_path, key)
    with open(cert.chain_path, "w") as f:
        f.write(chain)
    if fullchain and not fullchain.endswith("\n"):
        _write_private_file(cert.cert_path, fullchain + "\n" + key)
    else:
        _write_private_file(cert.cert_path, fullchain + key)

    _sync_cert_metadata(cert)
    db.commit()
    return {"status": "ok", "message": "Custom certificate uploaded", "cert": cert}
