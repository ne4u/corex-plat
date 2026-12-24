import json
from pathlib import Path


def _matrix():
    path = Path(__file__).parents[3] / "shared" / "ui-runtime-parity.json"
    return json.loads(path.read_text())


def test_ui_runtime_parity_matrix_is_well_formed():
    matrix = _matrix()
    assert matrix["version"] == 1
    assert set(matrix["statuses"]) == {"implemented", "partial", "policy-agent", "unsupported", "deferred"}
    for entry in matrix["fields"]:
        assert entry["status"] in matrix["statuses"]
        assert entry["surface"]
        assert entry["field"]
        assert "ui" in entry
        if entry["status"] in {"unsupported", "deferred"}:
            assert entry["consumer"] is None
            assert "hidden" in entry["ui"]


def test_confirmed_dead_controls_are_marked_hidden():
    matrix = _matrix()
    fields = {entry["field"]: entry for entry in matrix["fields"]}
    for field in [
        "balance_args",
        "protocol",
        "maxqueue",
        "ciphers,alpn",
        "agent_check,agent_port",
        "init_addr,track",
        "log_stderr_enabled,log_stderr_target,mpxs_conns,max_reqs",
    ]:
        assert field in fields
        assert "hidden" in fields[field]["ui"]


def test_phase3_tls_controls_are_no_longer_marked_hidden():
    matrix = _matrix()
    fields = {entry["field"]: entry for entry in matrix["fields"]}

    assert fields["cipher_suite_id (legacy options.cipher_suite name fallback)"]["status"] == "implemented"
    assert fields["alpn"]["ui"] == "visible only for TCP TLS listeners"
    assert fields["options.alt_svc"]["status"] == "implemented"
    assert fields["options.allow_0rtt"]["status"] == "implemented"
    assert any(
        entry["surface"] == "backend" and entry["field"].startswith("upstream_tls_enabled")
        for entry in matrix["fields"]
    )


def test_phase4_retry_and_legacy_advanced_field_statuses():
    fields = {entry["field"]: entry for entry in _matrix()["fields"]}

    retries = fields["retries"]
    assert retries["status"] == "partial"
    assert retries["consumer"] == "angie"
    assert retries["ui"] == "visible"
    assert "distinct upstream peers" in retries["notes"]

    redispatch = fields["redispatch"]
    assert redispatch["status"] == "unsupported"
    assert redispatch["consumer"] is None
    assert "hidden" in redispatch["ui"]

    assert "PRO-only" in fields["timeout_queue"]["notes"]
    assert fields["timeout_tunnel"]["status"] == "implemented"
    assert "PRO-only" in fields["maxqueue"]["notes"]
    assert "deployment-global" in fields["resolvers"]["notes"]
    assert "new non-empty writes are rejected" in fields["resolvers"]["notes"]


def test_phase4_health_resolver_and_send_proxy_ownership_entries():
    matrix = _matrix()
    fields = {entry["field"]: entry for entry in matrix["fields"]}

    backend_health = fields["health_check_enabled,health_check_interval,health_check_uri,health_check_method,health_check_expect_status,health_check_expect_body,timeout_check"]
    assert backend_health["status"] == "policy-agent"
    assert "passive" in backend_health["notes"]

    server_health = fields["check,inter,rise,fall,check_ssl,check_sni,check_port"]
    assert server_health["surface"] == "backend.server"
    assert server_health["status"] == "policy-agent"
    assert "main server form" in server_health["ui"]
    assert "advanced settings" in server_health["ui"]

    slowstart = fields["slowstart"]
    assert slowstart["surface"] == "backend.server"
    assert slowstart["status"] == "implemented"
    assert slowstart["consumer"] == "angie"

    resolve = fields["resolve"]
    assert resolve["surface"] == "backend.server"
    assert resolve["status"] == "implemented"
    assert "HAPROXY_RESOLVER_NAMESERVER" in resolve["notes"]

    send_proxy = fields["send_proxy,send_proxy_v2"]
    assert send_proxy["status"] == "partial"
    assert send_proxy["consumer"] == "angie"
    assert "TCP backend pools" in send_proxy["ui"]
    assert "pool-wide" in send_proxy["notes"]
