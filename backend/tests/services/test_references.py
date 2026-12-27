import pytest
from app.core.database import Base
from app.models.models import (
    ApiAnomaly,
    Backend,
    BackendRule,
    CustomErrorPage,
    Listener,
    RateLimit,
    Redirect,
    RequestHeader,
    ResponseHeader,
    SecurityRule,
)
from app.services import references
from tests.factories import make_backend, make_listener, make_server, make_waf_rule


def _foreign_keys(table: str) -> set[str]:
    """Columns that make the database refuse to delete a row of `table`."""
    return {
        f"{fk.parent.table.name}.{fk.parent.name}"
        for t in Base.metadata.tables.values()
        for fk in t.foreign_keys
        if fk.column.table.name == table and not fk.ondelete
    }


@pytest.mark.parametrize(
    "table, checked, handled",
    [
        ("backends", references._BACKEND_REFERENCES, {"servers.backend_id"}),
        ("listeners", references._LISTENER_REFERENCES, {"backend_rules.listener_id"}),
    ],
)
def test_every_foreign_key_is_checked(table, checked, handled):
    names = {f"{column.class_.__tablename__}.{column.key}" for columns, _, _ in checked for column in columns}
    # An empty list means every listener, one with only a deleted listener means none.
    lists = {f"{t.name}.listener_ids" for t in Base.metadata.tables.values() if "listener_ids" in t.columns}
    rules = {f"{t}.backend_ids" for t in ("request_headers", "response_headers", "response_transforms")}
    assert names | handled == _foreign_keys(table) | (lists if table == "listeners" else rules)


def _rule(db, listener_id, backend_id, name):
    db.add(BackendRule(listener_id=listener_id, backend_id=backend_id, name=name, value="/x"))


def test_a_backend_in_use_is_kept_and_says_why(client, db):
    pool = make_backend(db, name="web")
    edge = make_listener(db, pool, name="edge", bind_port=443)
    for i in range(5):
        _rule(db, edge.id, pool.id, f"r{i}")
    db.commit()

    r = client.delete(f"/api/v1/backends/{pool.id}")

    assert r.status_code == 409
    assert r.json()["detail"] == (
        "Backend 'web' is still used by listener 'edge'; routing rules 'r0', 'r1', 'r2' and 2 more. "
        "Change or delete that first."
    )
    assert db.get(Backend, pool.id) is not None


def test_a_free_backend_goes_with_its_servers(client, db):
    pool = make_backend(db, name="web")
    make_server(db, pool.id)
    db.commit()
    assert client.delete(f"/api/v1/backends/{pool.id}").status_code == 200
    assert client.delete(f"/api/v1/backends/{pool.id}").status_code == 404


def test_a_listener_in_use_keeps_its_routing_rules(client, db):
    pool = make_backend(db, name="web")
    edge = make_listener(db, name="edge", bind_port=443)
    _rule(db, edge.id, pool.id, "r")
    make_waf_rule(db, name="crs", listener_id=edge.id)
    db.add(CustomErrorPage(listener_id=edge.id, code=404, content="x"))
    db.commit()

    r = client.delete(f"/api/v1/listeners/{edge.id}")

    assert r.status_code == 409
    assert "WAF rule 'crs'; 1 error page." in r.json()["detail"]
    assert db.query(BackendRule).count() == 1


def test_a_listener_in_a_list_is_kept(client, db):
    """The pages for redirects, headers and error pages only save the list."""
    edge, other = (make_listener(db, name=name, bind_port=port) for name, port in (("edge", 443), ("other", 444)))
    db.add(Redirect(name="both", source="/a", target="/b", listener_id=edge.id, listener_ids=[edge.id, other.id]))
    db.add(Redirect(name="elsewhere", source="/c", target="/d", listener_ids=[other.id]))
    db.add(SecurityRule(name="admin only", expression="true", listener_ids=[edge.id]))
    db.add(SecurityRule(name="everywhere", expression="true", listener_ids=[]))
    db.commit()

    r = client.delete(f"/api/v1/listeners/{edge.id}")

    assert r.status_code == 409
    assert "used by security rule 'admin only'; redirect 'both'. Change" in r.json()["detail"]


def test_a_backend_in_the_list_of_a_header_rule_is_kept(client, db):
    """The page only saves the list."""
    pool = make_backend(db, name="web")
    db.add(ResponseHeader(name="X-A", header="X-A", value="1", backend_ids=[pool.id]))
    db.add(RequestHeader(name="X-B", header="X-B", value="1", backend_ids=[pool.id]))
    db.add(ResponseHeader(name="X-C", header="X-C", value="1", backend_ids=[]))
    db.commit()

    r = client.delete(f"/api/v1/backends/{pool.id}")

    assert r.status_code == 409
    assert "request header 'X-B'; response header 'X-A'. Change" in r.json()["detail"]


def test_a_free_listener_goes_with_its_routing_rules(client, db):
    pool = make_backend(db, name="web")
    edge = make_listener(db, name="edge", bind_port=443)
    _rule(db, edge.id, pool.id, "r")
    # A rate limit for all listeners does not hold on to this one.
    db.add(RateLimit(name="all", listener_id=None))
    db.commit()
    assert client.delete(f"/api/v1/listeners/{edge.id}").status_code == 200
    assert db.query(BackendRule).count() == 0
    assert db.query(Listener).count() == 0


def test_anomalies_do_not_hold_on_to_their_listener(client, db):
    edge = make_listener(db, name="edge", bind_port=443)
    db.add(ApiAnomaly(listener_id=edge.id, method="GET", path="/a", dimension="content_type"))
    db.commit()
    assert client.delete(f"/api/v1/listeners/{edge.id}").status_code == 200
    assert db.query(ApiAnomaly).count() == 1


def test_every_use_of_a_certificate_is_known():
    """Also the columns that the database would clear by itself."""
    keys = {
        f"{fk.parent.table.name}.{fk.parent.name}"
        for t in Base.metadata.tables.values()
        for fk in t.foreign_keys
        if fk.column.table.name == "certificates"
    }
    known = {f"{c.class_.__tablename__}.{c.key}" for _, _, columns in references._CERTIFICATE_USERS for c in columns}
    # Scans go with their certificate; TLS settings of a server have moved to its backend.
    unused = {"ssllabs_scans.certificate_id", "servers.ca_certificate_id", "servers.client_certificate_id"}
    assert known | unused == keys | {"listeners.certificate_ids"}
