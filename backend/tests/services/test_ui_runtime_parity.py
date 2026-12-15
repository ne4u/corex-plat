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
