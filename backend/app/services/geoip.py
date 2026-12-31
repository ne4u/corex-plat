"""MaxMind GeoLite2 database download and extraction."""

import logging
import os
import re
import shutil
import tarfile
import tempfile
from collections.abc import Iterable
from datetime import UTC, datetime
from functools import lru_cache
from typing import Any

import geoip2.database
import geoip2.errors
import requests
from sqlalchemy.orm import Session

from ..core.config import get_settings
from ..core.database import SessionLocal
from .scheduler import PeriodicTask
from .settings import get_maxmind_license_key

settings = get_settings()
logger = logging.getLogger(__name__)

EDITIONS = [
    {"edition_id": "GeoLite2-ASN", "path": settings.ASN_DB_PATH},
    {"edition_id": "GeoLite2-Country", "path": settings.GEOIP_DB_PATH},
    {"edition_id": "GeoLite2-City", "path": settings.GEOIP_CITY_DB_PATH},
]


class GeoIpDownloader(PeriodicTask):
    """Background thread that downloads MaxMind GeoLite2 DBs at a fixed interval.

    Restart-safe: skips the immediate download on startup when the databases
    were recently fetched (within ``interval_hours``) and the .mmdb files
    exist. Stamps ``geoip_download_last_run_at`` only on a fully successful
    download so a partial failure retries on the next interval.
    """

    def __init__(self, interval_hours: float = 24.0):
        super().__init__(
            name="geoip_download",
            interval_seconds=interval_hours * 3600,
            files_required=[settings.GEOIP_DB_PATH, settings.ASN_DB_PATH, settings.GEOIP_CITY_DB_PATH],
        )
        self.last_status: dict[str, Any] = {}

    def _tick(self) -> bool:
        try:
            with SessionLocal() as db:
                result = download_maxmind_dbs(db)
                # The geoip2 module loads MMDBs at config parse; a dataplane
                # reload picks up freshly downloaded DBs (no map files —
                # ngx_http_geoip2_module reads .mmdb directly).
                if result.get("ok"):
                    from .proxy_engine import reload_proxy

                    reload_proxy()
                self.last_status = {
                    "ts": datetime.now(UTC).isoformat(),
                    "ok": True,
                    "result": result,
                }
                return bool(result.get("ok", False))
        except Exception as exc:
            self.last_status = {
                "ts": datetime.now(UTC).isoformat(),
                "ok": False,
                "error": str(exc),
            }
            return False


def _mmdb_filename(edition_id: str) -> str:
    return f"{edition_id}.mmdb"


def _find_mmdb_member(tar: tarfile.TarFile, edition_id: str) -> tarfile.TarInfo | None:
    pattern = re.compile(rf"{re.escape(edition_id)}.*\.mmdb$")
    for member in tar.getmembers():
        if pattern.search(member.name):
            return member
    return None


def _download_url(edition_id: str, license_key: str) -> str:
    return (
        "https://download.maxmind.com/app/geoip_download"
        f"?edition_id={edition_id}&suffix=tar.gz&license_key={license_key}"
    )


def _download_one(edition_id: str, dest_path: str, license_key: str) -> dict[str, Any]:
    if not license_key:
        return {"edition_id": edition_id, "ok": False, "error": "Missing MaxMind license key"}

    os.makedirs(os.path.dirname(os.path.abspath(dest_path)), exist_ok=True)

    url = _download_url(edition_id, license_key)
    try:
        resp = requests.get(url, timeout=120, stream=True)
        resp.raise_for_status()
    except requests.RequestException as exc:
        return {"edition_id": edition_id, "ok": False, "error": str(exc)}

    temp_archive = tempfile.NamedTemporaryFile(delete=False, suffix=".tar.gz")
    try:
        with open(temp_archive.name, "wb") as f:
            for chunk in resp.iter_content(chunk_size=8192):
                if chunk:
                    f.write(chunk)

        with tarfile.open(temp_archive.name, "r:gz") as tar:
            member = _find_mmdb_member(tar, edition_id)
            if not member:
                return {
                    "edition_id": edition_id,
                    "ok": False,
                    "error": f"No {edition_id}.mmdb file found in archive",
                }
            extracted = tar.extractfile(member)
            if not extracted:
                return {
                    "edition_id": edition_id,
                    "ok": False,
                    "error": f"Could not read {member.name} from archive",
                }

            temp_mmdb = f"{dest_path}.tmp"
            with open(temp_mmdb, "wb") as out:
                shutil.copyfileobj(extracted, out)
            shutil.move(temp_mmdb, dest_path)

        return {"edition_id": edition_id, "ok": True, "path": dest_path}
    finally:
        try:
            os.unlink(temp_archive.name)
        except OSError:
            pass



def download_maxmind_dbs(db: Session) -> dict[str, Any]:
    """Download all configured MaxMind editions and return per-file results."""
    license_key = get_maxmind_license_key(db)
    results = []
    all_ok = True
    for edition in EDITIONS:
        res = _download_one(edition["edition_id"], edition["path"], license_key or "")
        results.append(res)
        if not res.get("ok"):
            all_ok = False
    return {"ok": all_ok, "results": results}


@lru_cache(maxsize=len(EDITIONS))
def _open_reader(path: str, mtime_ns: int, size: int) -> geoip2.database.Reader:
    """The reader of one database, kept until the file is replaced. The old one
    is not closed here, as another request may still read from it."""
    return geoip2.database.Reader(path)


def readable(path: str) -> bool:
    """Whether there is a database at ``path`` that can be used."""
    try:
        file = os.stat(path)
        _open_reader(path, file.st_mtime_ns, file.st_size)
        return True
    except FileNotFoundError:
        return False
    except Exception as exc:
        logger.warning("Could not read the GeoIP database %s: %s", path, exc)
        return False


def locate(ips: Iterable[str]) -> dict[str, dict[str, str]]:
    """City name, country code and ``AS<number>`` per address.

    Only what the installed databases know is in there: an address without
    any of the three is left out.
    """
    wanted = {ip for ip in ips if ip}
    found: dict[str, dict[str, str]] = {}

    def read(path: str, lookup: str, fields: dict[str, Any]) -> None:
        if not wanted or not path or not os.path.exists(path):
            return
        try:
            file = os.stat(path)
            reader = _open_reader(path, file.st_mtime_ns, file.st_size)
            for ip in wanted:
                try:
                    record = getattr(reader, lookup)(ip)
                except (geoip2.errors.AddressNotFoundError, ValueError):
                    continue
                for name, value_of in fields.items():
                    if value := value_of(record):
                        found.setdefault(ip, {}).setdefault(name, value)
        except Exception as exc:
            logger.warning("Could not read the GeoIP database %s: %s", path, exc)

    def country(record: Any) -> str | None:
        return record.country.iso_code

    def asn(record: Any) -> str | None:
        number = record.autonomous_system_number
        return f"AS{number}" if number else None

    read(settings.GEOIP_CITY_DB_PATH, "city", {"city": lambda r: r.city.name, "country": country})
    read(settings.GEOIP_DB_PATH, "country", {"country": country})
    read(settings.ASN_DB_PATH, "asn", {"asn": asn})
    return found
