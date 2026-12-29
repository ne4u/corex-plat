"""Tests for the restore_client_ip_trusted_network_list setting validation."""

from app.models.models import NetworkList


def test_enable_mcp_gateway_triggers_self_registration(client, monkeypatch):
    """Turning the runtime feature flag on should not require an API restart."""
    from app.services import mcp_self_register as mod

    called = []
    monkeypatch.setattr(mod, "ensure_self_registration", lambda db: called.append(db))

    r = client.put("/api/v1/settings/mcp_gateway_enabled", json={"value": "true"})

    assert r.status_code == 200
    assert len(called) == 1


def test_disable_mcp_gateway_does_not_trigger_self_registration(client, monkeypatch):
    from app.services import mcp_self_register as mod

    called = []
    monkeypatch.setattr(mod, "ensure_self_registration", lambda db: called.append(db))

    r = client.put("/api/v1/settings/mcp_gateway_enabled", json={"value": "false"})

    assert r.status_code == 200
    assert called == []


def test_set_trusted_network_list_existing(client, db):
    """PUT setting to an existing NetworkList name returns 200."""
    nl = NetworkList(name="cdn_edges")
    db.add(nl)
    db.commit()

    r = client.put("/api/v1/settings/restore_client_ip_trusted_network_list", json={"value": "cdn_edges"})
    assert r.status_code == 200
    assert r.json()["value"] == "cdn_edges"


def test_set_trusted_network_list_multiple_existing(client, db):
    """PUT setting with multiple comma-separated existing names returns 200."""
    db.add(NetworkList(name="cloudflare"))
    db.add(NetworkList(name="fastly"))
    db.commit()

    r = client.put("/api/v1/settings/restore_client_ip_trusted_network_list", json={"value": "cloudflare,fastly"})
    assert r.status_code == 200
    assert r.json()["value"] == "cloudflare,fastly"


def test_set_trusted_network_list_one_nonexistent_returns_400(client, db):
    """PUT setting where one of multiple names doesn't exist returns 400."""
    db.add(NetworkList(name="cloudflare"))
    db.commit()

    r = client.put("/api/v1/settings/restore_client_ip_trusted_network_list", json={"value": "cloudflare,no_such_list"})
    assert r.status_code == 400
    assert "no_such_list" in r.json()["detail"]


def test_set_trusted_network_list_nonexistent_returns_400(client, db):
    """PUT setting to a non-existent NetworkList name returns 400."""
    r = client.put("/api/v1/settings/restore_client_ip_trusted_network_list", json={"value": "no_such_list"})
    assert r.status_code == 400
    assert "not found" in r.json()["detail"].lower()


def test_set_trusted_network_list_empty_clears(client, db):
    """PUT setting with empty string clears it (200)."""
    # First set it
    nl = NetworkList(name="cdn_edges")
    db.add(nl)
    db.commit()
    client.put("/api/v1/settings/restore_client_ip_trusted_network_list", json={"value": "cdn_edges"})

    # Then clear it
    r = client.put("/api/v1/settings/restore_client_ip_trusted_network_list", json={"value": ""})
    assert r.status_code == 200


# ---------------------------------------------------------------------------
# Password policy setting validation
# ---------------------------------------------------------------------------


def test_set_password_min_length_valid(client, db):
    r = client.put("/api/v1/settings/password_min_length", json={"value": "12"})
    assert r.status_code == 200
    assert r.json()["value"] == "12"


def test_set_password_min_length_too_low(client, db):
    r = client.put("/api/v1/settings/password_min_length", json={"value": "7"})
    assert r.status_code == 400
    assert "between 8 and 128" in r.json()["detail"]


def test_set_password_min_length_too_high(client, db):
    r = client.put("/api/v1/settings/password_min_length", json={"value": "129"})
    assert r.status_code == 400


def test_set_password_min_length_non_integer(client, db):
    r = client.put("/api/v1/settings/password_min_length", json={"value": "abc"})
    assert r.status_code == 400


def test_set_password_require_uppercase_true(client, db):
    r = client.put("/api/v1/settings/password_require_uppercase", json={"value": "true"})
    assert r.status_code == 200
    assert r.json()["value"] == "true"


def test_set_password_require_uppercase_false(client, db):
    r = client.put("/api/v1/settings/password_require_uppercase", json={"value": "false"})
    assert r.status_code == 200


def test_set_password_require_digit_invalid(client, db):
    r = client.put("/api/v1/settings/password_require_digit", json={"value": "maybe"})
    assert r.status_code == 400
    assert "boolean" in r.json()["detail"]


def test_set_password_require_symbol_invalid(client, db):
    r = client.put("/api/v1/settings/password_require_symbol", json={"value": "yesno"})
    assert r.status_code == 400


def test_set_password_rotation_months_valid(client, db):
    r = client.put("/api/v1/settings/password_rotation_months", json={"value": "3"})
    assert r.status_code == 200
    assert r.json()["value"] == "3"


def test_set_password_rotation_months_disabled(client, db):
    r = client.put("/api/v1/settings/password_rotation_months", json={"value": "0"})
    assert r.status_code == 200


def test_set_password_rotation_months_too_high(client, db):
    r = client.put("/api/v1/settings/password_rotation_months", json={"value": "25"})
    assert r.status_code == 400


def test_set_password_rotation_months_negative(client, db):
    r = client.put("/api/v1/settings/password_rotation_months", json={"value": "-1"})
    assert r.status_code == 400


def test_set_password_rotation_months_non_integer(client, db):
    r = client.put("/api/v1/settings/password_rotation_months", json={"value": "abc"})
    assert r.status_code == 400


# ---------------------------------------------------------------------------
# Request-fingerprint body-size validation
# ---------------------------------------------------------------------------


def test_set_req_fp_max_body_bytes_zero_is_allowed(client, db):
    r = client.put("/api/v1/settings/req_fp_max_body_bytes", json={"value": "0"})
    assert r.status_code == 200
    assert r.json()["value"] == "0"


def test_set_req_fp_max_body_bytes_rejects_negative(client, db):
    r = client.put("/api/v1/settings/req_fp_max_body_bytes", json={"value": "-1"})
    assert r.status_code == 400


def test_set_req_fp_max_body_bytes_rejects_non_integer(client, db):
    r = client.put("/api/v1/settings/req_fp_max_body_bytes", json={"value": "abc"})
    assert r.status_code == 400


def test_set_req_fp_max_body_bytes_rejects_values_above_u64(client, db):
    r = client.put("/api/v1/settings/req_fp_max_body_bytes", json={"value": str(2**64)})
    assert r.status_code == 400


# ---------------------------------------------------------- angie tuning --


def test_angie_tuning_state_lists_stored_and_defaults(client, db):
    from app.services.settings import set_setting

    set_setting(db, "angie_proxy_read_timeout", "")

    r = client.get("/api/v1/settings/angie/tuning")

    assert r.status_code == 200
    body = r.json()
    assert body["stored"]["angie_proxy_read_timeout"] == ""
    assert body["stored"]["angie_proxy_connect_timeout"] is None
    assert body["defaults"]["angie_proxy_connect_timeout"] == "5s"
    assert body["defaults"]["angie_listen_backlog"].isdigit()


def test_angie_tuning_batch_update_writes_and_deletes(client, db):
    from app.models.models import Setting
    from app.services.settings import set_setting

    set_setting(db, "angie_listen_backlog", "1024")

    r = client.put(
        "/api/v1/settings/angie/tuning",
        json={"values": {"angie_listen_backlog": None, "angie_send_timeout": " 90s "}},
    )

    assert r.status_code == 200
    assert r.json()["stored"]["angie_listen_backlog"] is None
    assert r.json()["stored"]["angie_send_timeout"] == "90s"
    assert db.query(Setting).filter(Setting.key == "angie_listen_backlog").first() is None


def test_angie_tuning_batch_update_rejects_invalid_buffer_group(client, db):
    from app.models.models import Setting

    r = client.put(
        "/api/v1/settings/angie/tuning",
        json={"values": {"angie_proxy_buffer_size": "256k", "angie_send_timeout": "90s"}},
    )

    assert r.status_code == 400
    assert "too small" in r.json()["detail"]
    # nothing from the rejected batch is written
    assert db.query(Setting).filter(Setting.key == "angie_send_timeout").first() is None


def test_angie_tuning_batch_update_rejects_unknown_key(client):
    r = client.put("/api/v1/settings/angie/tuning", json={"values": {"haproxy_global_options": "[]"}})

    assert r.status_code == 400


def test_single_key_put_validates_angie_tuning_values(client):
    r = client.put("/api/v1/settings/angie_proxy_busy_buffers_size", json={"value": "512k"})
    assert r.status_code == 400
    assert "at most" in r.json()["detail"]

    r = client.put("/api/v1/settings/angie_send_timeout", json={"value": "5s; x"})
    assert r.status_code == 400

    r = client.put("/api/v1/settings/angie_send_timeout", json={"value": "45s"})
    assert r.status_code == 200


def test_other_users_can_read_the_dns_switch_but_no_other_setting(client):
    """Without it, the DNS page would be missing from their menu."""
    from app.api.deps import get_current_user
    from app.main import app
    from app.models.models import User

    url = "/api/v1/settings/dns_management_enabled"
    assert client.put(url, json={"value": "true"}).status_code == 200
    app.dependency_overrides[get_current_user] = lambda: User(username="viewer", role="viewer", hashed_password="x")
    assert client.get(url).json()["value"] == "true"
    assert client.put(url, json={"value": "false"}).status_code == 403
    assert client.get("/api/v1/settings/crowdsec_api_key").status_code == 403
