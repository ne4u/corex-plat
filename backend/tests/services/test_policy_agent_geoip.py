"""GeoIP database path emission for the policy-agent bundle."""

import json
import os

from app.services import policy_agent
from app.services.policy_agent import generate_bundle


def test_geoip_db_paths_are_absolutized_for_the_agent(db, monkeypatch):
    """Relative control-plane paths must not depend on the agent's cwd."""
    monkeypatch.setattr(policy_agent.settings, "GEOIP_DB_PATH", "data/GeoLite2-Country.mmdb")
    monkeypatch.setattr(policy_agent.settings, "GEOIP_CITY_DB_PATH", "data/GeoLite2-City.mmdb")
    monkeypatch.setattr(policy_agent.settings, "ASN_DB_PATH", "data/GeoLite2-ASN.mmdb")

    sec = json.loads(generate_bundle(db))["geoip_dbs"]

    assert sec["country"] == os.path.abspath("data/GeoLite2-Country.mmdb")
    assert sec["city"] == os.path.abspath("data/GeoLite2-City.mmdb")
    assert sec["asn"] == os.path.abspath("data/GeoLite2-ASN.mmdb")
    assert all(os.path.isabs(sec[k]) for k in ("country", "city", "asn"))


def test_geoip_db_absolute_paths_are_preserved(db, monkeypatch):
    monkeypatch.setattr(policy_agent.settings, "GEOIP_DB_PATH", "/custom/GeoLite2-Country.mmdb")
    monkeypatch.setattr(policy_agent.settings, "GEOIP_CITY_DB_PATH", "/custom/GeoLite2-City.mmdb")
    monkeypatch.setattr(policy_agent.settings, "ASN_DB_PATH", "/custom/GeoLite2-ASN.mmdb")

    sec = json.loads(generate_bundle(db))["geoip_dbs"]

    assert sec == {
        "country": "/custom/GeoLite2-Country.mmdb",
        "city": "/custom/GeoLite2-City.mmdb",
        "asn": "/custom/GeoLite2-ASN.mmdb",
    }
