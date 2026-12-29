"""The HA passwords can be set through the API, but never read back."""

from types import SimpleNamespace

import pytest
from app.models.models import Setting
from app.services import ha as ha_service

INSTANCES = "corex=http://angie:9100,admin,stats-pass;corex2=http://angie2:9100,admin,second-pass"


@pytest.fixture
def saved(db, monkeypatch):
    monkeypatch.setattr(ha_service, "write_keepalived_configs", lambda _db: None)
    monkeypatch.setattr("app.core.valkey_client.refresh_topology", lambda: None)
    db.add(Setting(key="keepalived_auth_password", value="vrrp-pass"))
    db.add(Setting(key="haproxy_instances", value=INSTANCES))
    db.commit()

    def read():
        db.expire_all()
        instances = {i.name: i.password for i in ha_service.get_haproxy_instances(db)}
        return SimpleNamespace(vrrp=ha_service._get_keepalived_setting(db, "keepalived_auth_password", ""), **instances)

    return read


def test_passwords_are_not_returned(client, saved):
    for resp in (client.get("/api/v1/ha/config"), client.put("/api/v1/ha/config", json={"ha_topology": "single"})):
        assert resp.status_code == 200, resp.text
        assert not any(secret in resp.text for secret in ("vrrp-pass", "stats-pass", "second-pass"))
        assert resp.json()["keepalived"]["auth_password_set"] is True
        assert [i["password_set"] for i in resp.json()["haproxy_instances"]] == [True, True]


def test_saving_what_was_read_keeps_the_passwords(client, saved):
    config = client.get("/api/v1/ha/config").json()
    config["haproxy_instances"][0]["name"] = "renamed"
    assert client.put("/api/v1/ha/config", json=config).status_code == 200
    now = saved()
    assert (now.vrrp, now.renamed, now.corex2) == ("vrrp-pass", "stats-pass", "second-pass")


def test_a_password_does_not_follow_to_another_url_or_user(client, saved):
    instances = client.get("/api/v1/ha/config").json()["haproxy_instances"]
    instances[0]["url"] = "http://elsewhere:9100"
    instances[1]["user"] = "other"
    body = client.put("/api/v1/ha/config", json={"haproxy_instances": instances}).json()
    assert [i["password_set"] for i in body["haproxy_instances"]] == [False, False]
    now = saved()
    assert now.corex is None and now.corex2 is None


@pytest.mark.parametrize("change", [
    {"password": "new;SECRET"}, {"password": "new,SECRET"}, {"user": "a,b"}, {"name": "a=b"}, {"name": "a;b"},
    {"url": "http://a:9100,b"}, {"url": "angie:9100"},
])
def test_an_instance_that_cannot_be_stored_is_refused(client, saved, change):
    instances = client.get("/api/v1/ha/config").json()["haproxy_instances"]
    instances[1].update(change)
    resp = client.put("/api/v1/ha/config", json={"ha_topology": "changed", "haproxy_instances": instances})
    assert resp.status_code == 400, resp.text
    assert "SECRET" not in resp.text
    now = saved()
    assert (now.corex, now.corex2) == ("stats-pass", "second-pass")
    assert client.get("/api/v1/ha/config").json()["ha_topology"] != "changed"


def test_an_empty_row_is_not_saved(client, saved):
    instances = [*client.get("/api/v1/ha/config").json()["haproxy_instances"], {"name": "", "url": ""}]
    resp = client.put("/api/v1/ha/config", json={"haproxy_instances": instances})
    assert resp.status_code == 200, resp.text
    assert [i["name"] for i in resp.json()["haproxy_instances"]] == ["corex", "corex2"]


def test_the_rest_of_a_password_is_not_returned(client, db):
    db.add(Setting(key="haproxy_instances", value="corex=http://angie:9100,admin,one;SECRET=x"))
    db.commit()
    resp = client.get("/api/v1/ha/config")
    assert [i["name"] for i in resp.json()["haproxy_instances"]] == ["corex"]
    assert "SECRET" not in resp.text


def test_passwords_can_be_replaced_and_removed(client, saved):
    instances = client.get("/api/v1/ha/config").json()["haproxy_instances"]
    instances[0]["password"] = "new-pass"
    instances[1]["password"] = ""
    body = {"haproxy_instances": instances, "keepalived": {"auth_password": "new-vrrp"}}
    assert client.put("/api/v1/ha/config", json=body).status_code == 200
    now = saved()
    assert (now.vrrp, now.corex, now.corex2) == ("new-vrrp", "new-pass", None)
    body = client.put("/api/v1/ha/config", json={"keepalived": {"auth_password": ""}}).json()
    assert body["keepalived"]["auth_password_set"] is False
    assert saved().vrrp == ""


@pytest.mark.parametrize("vip", ["10.0.0.100", "10.0.0.100/24", "2001:db8::1/64", "10.0.0.100/24 dev eth0", ""])
def test_a_virtual_ip_is_saved(client, saved, vip):
    resp = client.put("/api/v1/ha/config", json={"keepalived": {"vip": vip}})
    assert resp.status_code == 200, resp.text
    assert resp.json()["keepalived"]["vip"] == vip


@pytest.mark.parametrize("vip", ["not an ip", "10.0.0.300", "10.0.0.1\n}", "10.0.0.1 }\nvrrp_script x {"])
def test_a_virtual_ip_that_is_none_is_refused(client, saved, vip):
    before = client.get("/api/v1/ha/config").json()["keepalived"]["vip"]
    resp = client.put("/api/v1/ha/config", json={"keepalived": {"vip": vip}})
    assert resp.status_code == 422
    assert client.get("/api/v1/ha/config").json()["keepalived"]["vip"] == before
