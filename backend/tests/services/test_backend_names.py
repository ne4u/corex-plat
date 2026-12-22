"""Backend names that would make Angie refuse the whole config.

Every backend's http{} upstream has a shared memory zone named
`_safe_name(backend.name)`. All clashes below were reproduced with `angie -t`.
"""

import io
import json
import re
import zipfile

import pytest
from app.models.mcp import McpServer, McpServerReplica, Team
from app.models.models import Backend
from app.services import angie, cache
from app.services.backend_names import validate_backend_name
from app.services.backup import restore_export
from app.services.snapshots import load_config_snapshot
from tests.factories import make_backend, make_cache_config, make_cache_rule, make_listener, make_server

LEARN = {
    "sticky_mode": "learn",
    "sticky_learn_create": ["$upstream_cookie_s"],
    "sticky_learn_lookup": ["$cookie_s"],
}
# Every zone the generator names itself, for a cached sticky-learn backend `x`.
GENERATOR_ZONES = {
    "0cx_ssl",
    "0cx_policy_verdicts",
    "0cx_xngin_bans",
    "0cx_cache_x",
    "0cx_sticky_x",
}


def _backend(db, name, port=None, tcp=False, **fields):
    mode = {"protocol": "tcp", "mode": "tcp"} if tcp else {}
    backend = make_backend(db, name=name, **mode, **fields)
    make_server(db, backend.id)
    if port:
        make_listener(db, backend=backend, name=f"l{port}", bind_port=port, **mode)
    return backend


def _cached(db, name, **kwargs):
    backend = _backend(db, name, **kwargs)
    config = make_cache_config(db, backend.id, haproxy_enabled=True)
    make_cache_rule(db, config.id, match_type="status_code", pattern="5xx", action="bypass")
    return backend


def _zones(cfg):
    """(names of upstream zones, names of all other zones) declared in a config."""
    upstream = re.findall(r"^\s*zone\s+(?:0cx_stream_)?(\S+) 1m;", cfg, re.M)
    other = re.findall(r"keys_zone=([^:\s]+):", cfg)
    other += re.findall(r"\szone=([^:\s]+):", cfg)
    other += re.findall(r"\sshared:([^:\s]+):", cfg)
    other += re.findall(r"xngin_cache_zone\s+([^:\s]+):", cfg)
    return upstream, other


# ------------------------------------------------------------------
# Zones the generator names itself
# ------------------------------------------------------------------

@pytest.mark.parametrize("tcp", [False, True])
@pytest.mark.parametrize("name", [
    # What these zones used to be called.
    "SSL", "policy_verdicts", "xngin_bans", "cache_x", "x_sticky",
    # What they are called now.
    *sorted(GENERATOR_ZONES),
])
def test_backend_named_like_a_generator_zone(db, name, tcp):
    _cached(db, "x", port=80, sticky_sessions=True, options=LEARN)
    _backend(db, name, port=81, tcp=tcp)

    upstream, other = _zones(angie.generate_config(db))

    assert set(other) == GENERATOR_ZONES
    assert {"x", angie._safe_name(name)} <= set(upstream)
    assert not set(upstream) & set(other)


def test_generator_zone_names_are_out_of_reach_of_backends():
    for zone in GENERATOR_ZONES:
        assert angie._safe_name(zone) != zone


def test_cache_keeps_its_directory_and_purge_path(db):
    """Only the zone was renamed: cached files and purge URLs stay valid."""
    _cached(db, "x", port=80)
    cfg = angie.generate_config(db)
    assert "proxy_cache_path /var/cache/angie/cache_x levels=1:2 keys_zone=0cx_cache_x:" in cfg
    assert "proxy_cache  0cx_cache_x;" in cfg
    purge = cfg.split("location = /_purge/cache_x {", 1)[1]
    assert 'proxy_cache_purge  0cx_cache_x  "*";' in purge.split("location", 1)[0]


@pytest.mark.parametrize("name", ["web", "my-app", "my.app", "1app", "é x"])
def test_cached_backend_name(db, name):
    """`-` and `.` end a variable name, and purges must reach the emitted path."""
    backend = _cached(db, name, port=80)
    cfg = angie.generate_config(db)

    defined = set(re.findall(r'^\s*map ".*" (\$cache_\S+) \{', cfg, re.M))
    used = set(re.findall(r"\$cache_[^\s;]+", " ".join(re.findall(r"proxy_(?:no_cache|cache_bypass)[^;]*;", cfg))))
    assert defined == used and len(defined) == 2
    assert all(re.fullmatch(r"\$\w+", var, re.ASCII) for var in defined)
    assert f"location = /_purge/{cache._zone_for_backend(backend)} {{" in cfg


def test_builtin_upstreams_are_reserved(db, monkeypatch):
    """Everything that the generator adds itself, with all features on."""
    team = Team(name="t", slug="t")
    db.add(team)
    db.flush()
    server = McpServer(team_id=team.id, name="files", namespace="files", url="http://files", enabled=True)
    db.add(server)
    db.flush()
    db.add(McpServerReplica(server_id=server.id, url="http://files2", enabled=True))
    db.commit()
    monkeypatch.setattr(angie, "_mcp_gateway_enabled", lambda db: True)
    monkeypatch.setattr(angie, "_any_listener_has_challenge", lambda db: True)

    names = re.findall(r"^\s*upstream (\S+) \{", angie.generate_config(db), re.M)

    assert sorted(names) == ["cap_api_proxy", "cap_service_proxy", "mcp_gateway", "mcp_up_files"]
    for name in names:
        with pytest.raises(ValueError, match="reserved by coreX"):
            validate_backend_name(db, name.upper())


# ------------------------------------------------------------------
# Restore: archive and snapshot
# ------------------------------------------------------------------

def _row(row_id, name, protocol="http"):
    return {"id": row_id, "name": name, "protocol": protocol}


def _tcp_listener(backend_id, enabled=True):
    return {"id": 1, "name": "t", "bind_port": 9, "mode": "tcp", "protocol": "tcp", "enabled": enabled,
            "default_backend_id": backend_id}


def _web_listener(backend_id, enabled=True):
    return {"id": 5, "name": "w", "bind_port": 80, "mode": "http", "protocol": "http", "enabled": enabled,
            "default_backend_id": backend_id}


def _web_rule(backend_id, enabled=True):
    return {"id": 1, "listener_id": 5, "backend_id": backend_id, "name": "r", "value": "/x", "enabled": enabled}


_GATEWAY_ON = {"id": 1, "key": "mcp_gateway_enabled", "value": "true"}


def _restore_archive(db, tables, tmp_path):
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("manifest.json", "{}")
        zf.writestr("db.json", json.dumps(tables))
    restore_export(db, buf.getvalue(), apply_config=False)


def _restore_snapshot(db, tables, tmp_path):
    path = tmp_path / "snapshot.json"
    path.write_text(json.dumps(tables))
    load_config_snapshot(db, str(path))


@pytest.fixture(params=[_restore_archive, _restore_snapshot])
def restore(request, db, tmp_path, monkeypatch):
    # Restoring an archive also replaces these directories.
    from app.services import backup, snapshots

    for key in ("CERT_DIR", "SECURITY_LISTS_DIR", "CRS_DIR", "CUSTOM_RULES_DIR"):
        monkeypatch.setattr(backup.settings, key, str(tmp_path / key))
    monkeypatch.setattr(snapshots, "_snapshots_dir", lambda: str(tmp_path / "snapshots"))
    return lambda tables: request.param(db, tables, tmp_path)


@pytest.mark.parametrize("tables, message", [
    ({"backends": [_row(1, "a b"), _row(2, "a_b")]}, "backends 'a b' and 'a_b'"),
    ({"backends": [_row(1, "Web"), _row(2, "web")]}, "differ only in case"),
    # Two stream upstreams, one of them an http backend behind a TCP listener.
    ({"backends": [_row(1, "Web"), _row(2, "web", "tcp")],
      "listeners": [_tcp_listener(1), {**_tcp_listener(2), "id": 2, "name": "t2", "bind_port": 10}]},
     "'Web' and 'web'"),
    # Two http upstreams, one of them a TCP backend behind an HTTP listener.
    ({"backends": [_row(1, "Web"), _row(2, "web", "tcp")], "listeners": [_web_listener(2)]}, "'Web' and 'web'"),
    ({"backends": [_row(1, "Web"), _row(2, "web", "tcp")], "listeners": [_web_listener(1)],
      "backend_rules": [_web_rule(2)]}, "'Web' and 'web'"),
    ({"backends": [_row(1, "xngin_stats")]}, "'xngin_stats' is reserved"),
    ({"backends": [_row(1, "angie_http_server_status_zone_w")], "listeners": [_web_listener(None)]}, "is reserved"),
    ({"backends": [_row(1, "angie_stream_status_zone_t")], "listeners": [_tcp_listener(None)]}, "is reserved"),
    ({"backends": [_row(1, "MCP_Gateway")], "settings": [_GATEWAY_ON]}, "'MCP_Gateway' is reserved by coreX"),
])
def test_restore_refuses_clashing_backends(db, restore, tables, message):
    make_backend(db, name="existing")
    db.commit()
    with pytest.raises(ValueError, match=re.escape(message)) as exc:
        restore(tables)
    assert "Nothing was restored" in str(exc.value)
    assert [b.name for b in db.query(Backend)] == ["existing"]


@pytest.mark.parametrize("tables", [
    # One http and one stream upstream.
    {"backends": [_row(1, "Web"), _row(2, "web", "tcp")], "listeners": [_tcp_listener(2)]},
    {"backends": [_row(1, "a b"), _row(2, "a_b", "tcp")], "listeners": [_tcp_listener(2)]},
    # A TCP backend has no upstream until an enabled TCP listener uses it.
    {"backends": [_row(1, "a b", "tcp"), _row(2, "a_b", "tcp")], "listeners": [_tcp_listener(2)]},
    {"backends": [_row(1, "a b"), _row(2, "a_b", "tcp")], "listeners": [_tcp_listener(1, enabled=False)]},
    {"backends": [_row(1, "a b"), _row(2, "a_b", "tcp")], "listeners": [_web_listener(2, enabled=False)]},
    # Protocol tcp makes it a TCP listener, whatever its mode.
    {"backends": [_row(1, "a b"), _row(2, "a_b", "tcp")], "listeners": [{**_web_listener(2), "protocol": "tcp"}]},
    {"backends": [_row(1, "a b"), _row(2, "a_b", "tcp")], "listeners": [_web_listener(1)],
     "backend_rules": [_web_rule(2, enabled=False)]},
    # Listeners without a free port are left out of the config.
    {"backends": [_row(1, "a b"), _row(2, "a_b", "tcp")], "listeners": [{**_web_listener(2), "bind_port": 8404}]},
    # These names are only taken while something else has them.
    {"backends": [_row(1, "angie_http_server_status_zone_x")], "listeners": [_web_listener(1)]},
    {"backends": [_row(1, "mcp_gateway"), _row(2, "cap_api_proxy"), _row(3, "mcp_up_x")],
     "settings": [{**_GATEWAY_ON, "value": "false"}]},
])
def test_restore_accepts_what_angie_accepts(db, restore, tables):
    restore(tables)
    assert {b.name for b in db.query(Backend)} == {r["name"] for r in tables["backends"]}


# ------------------------------------------------------------------
# Rows that already clash
# ------------------------------------------------------------------

@pytest.mark.parametrize("names, hint", [
    (("a b", "a_b"), "backends 'a b' and 'a_b' both become Angie upstream \"a_b\". Rename a backend"),
    (("one", "two"), ""),
])
def test_apply_says_which_backends_to_rename(db, tmp_path, monkeypatch, names, hint):
    for port, name in enumerate(names, start=80):
        _backend(db, name, port=port)
    db.commit()
    monkeypatch.setattr(angie.settings, "ANGIE_CONFIG_PATH", str(tmp_path / "angie.conf"))
    monkeypatch.setattr(angie.settings, "POLICY_AGENT_CONFIG_PATH", str(tmp_path / "agent.json"))
    monkeypatch.setattr(angie.settings, "SECURITY_LISTS_DIR", str(tmp_path / "lists"))
    monkeypatch.setattr(angie, "validate_config_text", lambda text: (False, "[emerg] from angie"))

    with pytest.raises(ValueError) as exc:
        angie.write_config(db)

    assert str(exc.value).endswith("[emerg] from angie")
    assert hint in str(exc.value)
    assert bool(hint) == ("Rename" in str(exc.value))
    assert not (tmp_path / "angie.conf").exists()
