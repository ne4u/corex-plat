"""API/service-layer listener bind validation."""

import pytest
from app.schemas.listeners import ListenerCreate
from app.services.listener_validation import validate_listener_set
from app.services.listeners import create_listener
from tests.factories import make_listener


def _create(**kw):
    data = {
        "name": "new",
        "bind_address": "0.0.0.0",
        "bind_port": 8088,
        "mode": "http",
        "protocol": "http",
    }
    data.update(kw)
    return ListenerCreate(**data)


def test_create_duplicate_enabled_bind_raises_value_error(db):
    make_listener(db, name="existing", bind_port=8088)

    with pytest.raises(ValueError, match="both bind"):
        create_listener(db, _create(bind_port=8088))


def test_force_https_companion_conflict_raises_at_api_service_layer(db):
    make_listener(db, name="plain", bind_port=80)

    with pytest.raises(ValueError, match="force-HTTPS companion"):
        create_listener(db, _create(
            bind_port=443,
            ssl_enabled=True,
            force_https=True,
        ))


def test_custom_companion_port_is_accepted(db):
    obj = create_listener(db, _create(
        bind_port=443,
        ssl_enabled=True,
        force_https=True,
        options={"force_https_source_port": 8080},
    ))
    assert obj.id is not None


def test_force_https_source_port_must_be_valid(db):
    with pytest.raises(ValueError, match="force_https_source_port"):
        validate_listener_set([
            type("L", (), {
                "id": 1, "name": "tls", "bind_address": "0.0.0.0", "bind_port": 443,
                "enabled": True, "ssl_enabled": True, "force_https": True,
                "options": {"force_https_source_port": 70000},
            })()
        ])

def test_companion_cannot_claim_tls_listeners_own_bind(db):
    with pytest.raises(ValueError, match="own bind"):
        create_listener(db, _create(
            bind_port=80,
            ssl_enabled=True,
            force_https=True,
        ))

