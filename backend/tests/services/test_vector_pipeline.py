"""Tests for the Vector log-pipeline service (vector_pipeline.py)."""

import os
import tomllib

import pytest
from app.core.config import get_settings
from app.models.logging import VectorSink
from app.services import vector_pipeline as vp


@pytest.fixture(autouse=True)
def _vector_tmp(tmp_path, monkeypatch):
    """Point VECTOR_CONFIG_PATH at a temp dir for file-lifecycle tests."""
    s = get_settings()
    monkeypatch.setattr(s, "VECTOR_CONFIG_PATH", str(tmp_path / "vector" / "vector.toml"))
    yield


def _make_sink(db, name="s3", type="aws_s3", source="corex", options=None, enabled=True):
    sink = VectorSink(
        name=name, type=type, source=source, options=vp.encrypt_sink_options(type, options or {}), enabled=enabled
    )
    db.add(sink)
    db.commit()
    return sink


# ── Sources (derived from enabled sinks) ────────────────────────────────────


def test_sources_default_off(db):
    assert vp.get_vector_sources(db) == {"corex": False, "waf": False, "mcp": False}


def test_sources_derived_from_enabled_sinks(db):
    _make_sink(db, name="s3corex", source="corex", options={"bucket": "b", "region": "r"})
    _make_sink(db, name="s3waf", source="waf", options={"bucket": "b", "region": "r"})
    assert vp.get_vector_sources(db) == {"corex": True, "waf": True, "mcp": False}


def test_sources_disabled_sink_does_not_activate(db):
    _make_sink(db, name="off", source="corex", enabled=False, options={"bucket": "b", "region": "r"})
    assert vp.get_vector_sources(db) == {"corex": False, "waf": False, "mcp": False}


def test_corex_source_enabled(db):
    assert vp.corex_source_enabled(db) is False
    _make_sink(db, options={"bucket": "b", "region": "r"})
    assert vp.corex_source_enabled(db) is True


def test_vector_pipeline_active(db):
    assert vp.vector_pipeline_active(db) is False
    _make_sink(db, options={"bucket": "b", "region": "r"})
    assert vp.vector_pipeline_active(db) is True
    # A disabled sink row also marks the pipeline active
    _make_sink(db, name="off", enabled=False, options={"bucket": "b", "region": "r"})
    assert vp.vector_pipeline_active(db) is True


# ── Secret encryption / masking ──────────────────────────────────────────────


def test_encrypt_decrypt_round_trip(db):
    opts = {"bucket": "b", "secret_access_key": "supersecret"}
    enc = vp.encrypt_sink_options("aws_s3", opts)
    assert enc["secret_access_key"].startswith("enc:")
    assert enc["bucket"] == "b"  # non-secret untouched

    dec, plaintexts = vp.decrypt_sink_options("aws_s3", enc)
    assert dec["secret_access_key"] == "supersecret"
    assert "supersecret" in plaintexts


def test_mask_sink_options(db):
    enc = vp.encrypt_sink_options("datadog_logs", {"api_key": "dd-key-123"})
    masked = vp.mask_sink_options("datadog_logs", enc)
    assert masked["api_key"] == "********"


def test_encrypt_skips_mask_and_enc(db):
    enc = vp.encrypt_sink_options("splunk_hec_logs", {"token": "tok1"})
    # Re-encrypting an already-encrypted value must not double-wrap
    enc2 = vp.encrypt_sink_options("splunk_hec_logs", enc)
    assert enc2["token"] == enc["token"]
    # The mask sentinel is never encrypted
    m = vp.encrypt_sink_options("splunk_hec_logs", {"token": "********"})
    assert m["token"] == "********"


def test_redact_text(db):
    assert vp.redact_text("key = 'abc123'", ["abc123"]) == "key = '********'"


def test_redact_vector_text_masks_known_secret_keys():
    text = 'default_api_key = "secret-val"\nbucket = "b"\ntoken = "tok"'
    out = vp.redact_vector_text(text)
    assert "secret-val" not in out
    assert 'token = "tok"' not in out
    assert 'bucket = "b"' in out


# ── TOML generation ─────────────────────────────────────────────────────────


def test_empty_pipeline_emits_noop(db):
    toml_text, secrets = vp.generate_vector_toml(db)
    assert "[sinks.blackhole]" in toml_text
    assert secrets == []


def test_corex_source_address_without_containers(db, monkeypatch):
    """There, port 601 would be open to the network."""
    monkeypatch.setattr(vp.settings, "VECTOR_SYSLOG_LISTEN", "127.0.0.1:601")
    _make_sink(db, options={"bucket": "logs", "region": "us-east-1"})
    toml_text, _ = vp.generate_vector_toml(db)
    assert 'address = "127.0.0.1:601"' in toml_text
    assert "0.0.0.0" not in toml_text


def test_corex_source_and_transforms(db):
    _make_sink(db, options={"bucket": "logs", "region": "us-east-1"})
    toml_text, _ = vp.generate_vector_toml(db)
    assert "[sources.corex_syslog]" in toml_text
    assert 'mode = "udp"' in toml_text
    assert 'address = "0.0.0.0:601"' in toml_text
    assert "[transforms.corex_finalize]" in toml_text
    assert "[transforms.corex_parse_json]" not in toml_text
    assert "[transforms.decode_ja4]" not in toml_text
    assert "[transforms.decode_req_fp]" not in toml_text
    # VRL content is preserved inside the merged remap
    assert "parse_json(.message)" in toml_text
    assert '.corex_source = "corex"' in toml_text
    # Angie's ts is ISO-8601 ($time_iso8601) — must parse with %+, not the
    # legacy HAProxy %d/%b/%Y format.
    assert 'parse_timestamp(ts_raw, format: "%+")' in toml_text
    assert "haproxy" not in toml_text.lower()


def test_unique_id_ipv6_decode_present(db):
    """The unique_id remap must decode 32-hex IPv6 client IPs to RFC 5952
    canonical form — not just the 8-hex IPv4 case."""
    _make_sink(db, options={"bucket": "logs", "region": "us-east-1"})
    toml_text, _ = vp.generate_vector_toml(db)
    assert "if length(ip_hex) == 8" in toml_text
    assert "else if length(ip_hex) == 32" in toml_text
    # Zero-run compression cascade (longest-first) and lowercase canonical form
    assert "downcase(ip_hex)" in toml_text
    assert toml_text.count("(?::0){") == 6


def test_waf_and_mcp_sources(db):
    _make_sink(db, name="s3waf", source="waf", options={"bucket": "logs", "region": "us-east-1"})
    _make_sink(db, name="s3mcp", source="mcp", options={"bucket": "logs", "region": "us-east-1"})
    toml_text, _ = vp.generate_vector_toml(db)
    assert "[sources.waf_file]" in toml_text
    assert "policy-agent.log" in toml_text
    # The rotated .1 file is tailed too (rename rotation keeps the tail live)
    assert '"/app/data/policy-agent.log.1"' in toml_text
    assert "[sources.mcp_file]" in toml_text
    assert "events.ndjson" in toml_text
    assert "[transforms.waf_parse_json]" in toml_text
    assert "[transforms.mcp_parse_json]" in toml_text
    assert '.corex_source = "waf"' in toml_text
    assert '.corex_source = "mcp"' in toml_text


@pytest.fixture
def location_dbs(tmp_path, monkeypatch):
    """Makes (city, country, asn) databases of which only the named ones can be read."""
    paths = {"city": tmp_path / "City.mmdb", "country": tmp_path / "Country.mmdb", "asn": tmp_path / "ASN.mmdb"}
    monkeypatch.setattr(vp.settings, "GEOIP_CITY_DB_PATH", str(paths["city"]))
    monkeypatch.setattr(vp.settings, "GEOIP_DB_PATH", str(paths["country"]))
    monkeypatch.setattr(vp.settings, "ASN_DB_PATH", str(paths["asn"]))

    def install(*names):
        good = {str(paths[name]) for name in names}
        monkeypatch.setattr(vp.geoip, "readable", lambda path: path in good)
        return paths

    return install


def _location_table(db):
    return tomllib.loads(vp.generate_vector_toml(db)[0]).get("enrichment_tables", {}).get("client_location")


def test_requests_and_waf_events_get_the_client_location(db, location_dbs):
    paths = location_dbs("city", "country")
    for source in ("corex", "waf", "mcp"):
        _make_sink(db, name=source, source=source, options={"bucket": "b", "region": "r"})
    config = tomllib.loads(vp.generate_vector_toml(db)[0])
    assert _location_table(db) == {"type": "mmdb", "path": str(paths["city"])}
    lookup = 'get_enrichment_table_record("client_location"'
    located = {name for name, t in config["transforms"].items() if lookup in t.get("source", "")}
    # MCP Gateway events have no client address.
    assert located == {"corex_finalize", "waf_parse_json"}
    for field in (".country =", ".country_name =", ".city ="):
        assert all(field in config["transforms"][name]["source"] for name in located)
    # Old WAF lines only have a client_ip once their "match" is flattened.
    waf = config["transforms"]["waf_parse_json"]["source"]
    assert waf.index(".client_ip = m.client") < waf.index(lookup)


def test_requests_and_waf_events_get_the_client_network(db, location_dbs):
    paths = location_dbs("city", "asn")
    for source in ("corex", "waf", "mcp"):
        _make_sink(db, name=source, source=source, options={"bucket": "b", "region": "r"})
    config = tomllib.loads(vp.generate_vector_toml(db)[0])
    assert config["enrichment_tables"] == {
        "client_location": {"type": "mmdb", "path": str(paths["city"])},
        "client_network": {"type": "mmdb", "path": str(paths["asn"])},
    }
    lookup = 'get_enrichment_table_record("client_network"'
    located = {name for name, t in config["transforms"].items() if lookup in t.get("source", "")}
    assert located == {"corex_finalize", "waf_parse_json"}
    for field in ('.asn = "AS" +', ".asn_org ="):
        assert all(field in config["transforms"][name]["source"] for name in located)
    waf = config["transforms"]["waf_parse_json"]["source"]
    assert waf.index(".client_ip = m.client") < waf.index(lookup)


@pytest.mark.parametrize("installed, table", [("city", "client_location"), ("asn", "client_network")])
def test_location_and_network_do_not_need_each_other(db, location_dbs, installed, table):
    """A lookup in a table that is not there keeps Vector from starting."""
    location_dbs(installed)
    for source in ("corex", "waf"):
        _make_sink(db, name=source, source=source, options={"bucket": "b", "region": "r"})
    config = tomllib.loads(vp.generate_vector_toml(db)[0])
    assert set(config["enrichment_tables"]) == {table}
    other = ({"client_location", "client_network"} - {table}).pop()
    assert other not in "".join(t.get("source", "") for t in config["transforms"].values())


def test_client_location_falls_back_to_the_country_database(db, location_dbs):
    paths = location_dbs("country")
    _make_sink(db, options={"bucket": "b", "region": "r"})
    assert _location_table(db)["path"] == str(paths["country"])


def test_no_client_location_without_a_database_vector_can_read(db, location_dbs, monkeypatch, tmp_path):
    """Vector would not start, and no logs would arrive."""
    paths = location_dbs()
    _make_sink(db, options={"bucket": "b", "region": "r"})
    assert "client_location" not in vp.generate_vector_toml(db)[0]
    # Readable here, but not in the folder that Vector gets.
    location_dbs("city")
    monkeypatch.setattr(vp.settings, "VECTOR_CONFIG_PATH", str(tmp_path / "other" / "vector" / "vector.toml"))
    assert paths["city"].parent == tmp_path
    assert "client_location" not in vp.generate_vector_toml(db)[0]


def test_staging_config_has_the_table_its_transforms_use(db, location_dbs):
    location_dbs("city")
    _make_sink(db, options={"bucket": "b", "region": "r"})
    text, _ = vp.generate_staging_sink_toml(db, "aws_s3", "corex", {"bucket": "b", "region": "r"}, False)
    assert "client_location" in tomllib.loads(text)["enrichment_tables"]


def test_multiple_sinks_same_source(db):
    """Two sinks with the same source each get their own sink block."""
    _make_sink(db, name="s3", source="corex", options={"bucket": "logs", "region": "us-east-1"})
    _make_sink(db, name="dd", type="datadog_logs", source="corex", options={"api_key": "ddkey"})
    toml_text, _ = vp.generate_vector_toml(db)
    assert "[sinks.s3_corex]" in toml_text
    assert "[sinks.dd_corex]" in toml_text
    assert 'inputs = ["corex_finalize"]' in toml_text


def test_disabled_sink_excluded(db):
    _make_sink(db, name="off", enabled=False, options={"bucket": "logs", "region": "us-east-1"})
    toml_text, _ = vp.generate_vector_toml(db)
    assert "off" not in toml_text


def test_secrets_inlined_and_reported(db):
    _make_sink(
        db,
        options={
            "bucket": "logs",
            "region": "us-east-1",
            "access_key_id": "AKIAIOSFODNN7EXAMPLE",
            "secret_access_key": "wJalrXUtnFEMI",
        },
    )
    toml_text, secrets = vp.generate_vector_toml(db)
    assert 'access_key_id = "AKIAIOSFODNN7EXAMPLE"' in toml_text
    assert 'secret_access_key = "wJalrXUtnFEMI"' in toml_text
    assert "wJalrXUtnFEMI" in secrets
    # Redacted variant must not contain plaintext
    redacted = vp.generate_vector_toml_redacted(db)
    assert "wJalrXUtnFEMI" not in redacted
    assert "AKIAIOSFODNN7EXAMPLE" not in redacted


def test_all_sink_types_render(db):
    fixtures = {
        "azure_logs_ingestion": {
            "endpoint": "https://dce.ingest.monitor.azure.com",
            "dcr_immutable_id": "dcr-123",
            "stream_name": "Custom-x",
            "tenant_id": "t",
            "client_id": "c",
            "client_secret": "cs",
        },
        "datadog_logs": {"api_key": "ddkey"},
        "elasticsearch": {"endpoints": ["https://es:9200"], "auth_strategy": "basic", "user": "u", "password": "p"},
        "http": {
            "uri": "https://logs.example.com/in",
            "auth_strategy": "bearer",
            "token": "tok",
            "headers": {"X-A": "b"},
        },
        "new_relic": {"account_id": "12345", "license_key": "nrlic"},
        "splunk_hec_logs": {"endpoint": "https://splunk:8088", "token": "hec"},
    }
    for i, (stype, opts) in enumerate(fixtures.items()):
        _make_sink(db, name=f"s{i}", type=stype, options=opts)
    toml_text, _ = vp.generate_vector_toml(db)
    for i, stype in enumerate(fixtures):
        assert f"[sinks.s{i}_corex]" in toml_text
        assert f'type = "{stype}"' in toml_text
    assert 'strategy = "basic"' in toml_text
    assert 'strategy = "bearer"' in toml_text
    assert 'api = "logs"' in toml_text  # new_relic
    assert 'bulk.index = "corex-log-%Y.%m.%d"' in toml_text  # es default index
    assert 'endpoint_target = "event"' in toml_text
    assert '"X-A" = "b"' in toml_text  # http headers table
    # Every sink gets a disk buffer with when_full=block
    for i in range(len(fixtures)):
        assert f"[sinks.s{i}_corex.buffer]" in toml_text
    assert 'type = "disk"' in toml_text
    assert 'when_full = "block"' in toml_text


def test_sink_buffer_overrides(db):
    """Per-sink buffer options override the disk-buffer defaults."""
    _make_sink(db, name="es", type="elasticsearch", source="waf", options={
        "endpoints": "https://es:9200",
        "buffer_max_size": 1048576,
        "buffer_when_full_waf": "drop_newest",
    })
    _make_sink(db, name="dd", type="datadog_logs", source="corex", options={
        "api_key": "ddkey",
        "buffer_type": "memory",
        "buffer_max_events": 1000,
    })
    toml_text, _ = vp.generate_vector_toml(db)
    assert "[sinks.es_waf.buffer]" in toml_text
    assert "max_size = 1048576" in toml_text
    assert 'when_full = "drop_newest"' in toml_text
    assert "[sinks.dd_corex.buffer]" in toml_text
    assert 'type = "memory"' in toml_text
    assert "max_events = 1000" in toml_text


def test_elasticsearch_per_source_index(db):
    _make_sink(
        db,
        name="es_corex",
        type="elasticsearch",
        source="corex",
        options={"endpoints": "https://es:9200", "index_corex": "custom-corex-%F"},
    )
    _make_sink(db, name="es_waf", type="elasticsearch", source="waf", options={"endpoints": "https://es:9200"})
    toml_text, _ = vp.generate_vector_toml(db)
    assert 'bulk.index = "custom-corex-%F"' in toml_text
    assert 'bulk.index = "waf-logs-%Y.%m.%d"' in toml_text


def _sink(db):
    """The only sink of the generated config, parsed."""
    (sink,) = tomllib.loads(vp.generate_vector_toml(db)[0])["sinks"].values()
    return sink


@pytest.mark.parametrize(
    "stype, options",
    [
        ("aws_s3", {"bucket": "b", "region": "r"}),
        ("http", {"uri": "https://x"}),
        ("http", {"uri": "https://x", "encoding": "ndjson"}),  # stored by older versions
    ],
)
def test_newline_json_uses_a_codec_vector_has(db, stype, options):
    """Vector has no "ndjson" codec and refuses the whole config over it."""
    _make_sink(db, type=stype, source="waf", options=options)
    sink = _sink(db)
    assert sink["encoding"] == {"codec": "json"}
    assert sink["framing"] == {"method": "newline_delimited"}


def test_http_explicit_encoding_and_headers(db):
    _make_sink(
        db, type="http", source="waf", options={"uri": "https://x", "encoding": "text", "headers": {"X-A": "b"}}
    )
    sink = _sink(db)
    assert sink["encoding"] == {"codec": "text"}
    assert "framing" not in sink
    assert sink["request"]["headers"] == {"X-A": "b"}
    assert "headers" not in sink


def test_azure_client_secret_uses_vector_names(db):
    creds = {"tenant_id": "t", "client_id": "c", "client_secret": "az-secret"}
    base = {"endpoint": "https://dce", "dcr_immutable_id": "dcr-1", "stream_name": "Custom-x"}
    _make_sink(db, type="azure_logs_ingestion", source="waf", options={**base, **creds})
    assert _sink(db)["auth"] == {
        "azure_credential_kind": "client_secret_credential",
        "azure_tenant_id": "t",
        "azure_client_id": "c",
        "azure_client_secret": "az-secret",
    }
    assert "az-secret" not in vp.redact_vector_text(vp.generate_vector_toml(db)[0])


def test_azure_managed_identity(db):
    options = {"endpoint": "https://dce", "dcr_immutable_id": "dcr-1", "stream_name": "Custom-x"}
    options["azure_credential_kind"] = "managed_identity"
    _make_sink(db, type="azure_logs_ingestion", source="waf", options=options)
    assert _sink(db)["auth"] == {"azure_credential_kind": "managed_identity"}


def test_elasticsearch_api_key_is_sent_as_header(db):
    options = {"endpoints": "https://es:9200", "auth_strategy": "api_key", "api_key": "es-key=="}
    _make_sink(db, type="elasticsearch", source="waf", options=options)
    sink = _sink(db)
    assert "auth" not in sink
    assert sink["request"]["headers"] == {"Authorization": "ApiKey es-key=="}
    assert "es-key" not in vp.redact_vector_text(vp.generate_vector_toml(db)[0])


def test_redact_vector_text_headers_and_escaped_quotes():
    text = '"authorization" = "Bearer abc"\npassword = "a\\"tail"\n"X-A" = "keep"\n'
    out = vp.redact_vector_text(text)
    assert "abc" not in out and "tail" not in out
    assert '"X-A" = "keep"' in out


@pytest.mark.parametrize("source, field", [("corex", "uri"), ("waf", "msg"), ("mcp", "method")])
@pytest.mark.parametrize(
    "stype, options",
    [("datadog_logs", {"api_key": "k"}), ("new_relic", {"account_id": "1", "license_key": "k"})],
)
def test_sinks_billed_by_size_do_not_send_the_raw_line(db, stype, options, source, field):
    _make_sink(db, name="v", type=stype, source=source, options=options)
    cfg = tomllib.loads(vp.generate_vector_toml(db)[0])
    assert cfg["sinks"][f"v_{source}"]["inputs"] == [f"v_{source}_prepare"]
    prepare = cfg["transforms"][f"v_{source}_prepare"]
    assert prepare["inputs"] == [vp.TERMINAL_TRANSFORMS[source]]
    assert f"to_string(.{field})" in prepare["source"]
    assert ".message = msg" in prepare["source"]


# ── VictoriaLogs ────────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "source, msg, streams",
    [
        ("waf", "msg", "corex_source,module"),
        ("mcp", "method", "corex_source,action"),
    ],
)
def test_victorialogs_defaults(db, source, msg, streams):
    _make_sink(db, name="vl", type="victorialogs", source=source, options={"endpoint": "http://vl:9428/"})
    cfg = tomllib.loads(vp.generate_vector_toml(db)[0])
    sink = cfg["sinks"][f"vl_{source}"]
    assert sink["type"] == "http"
    assert sink["uri"] == (
        f"http://vl:9428/insert/jsonline?_time_field=@timestamp&_msg_field={msg},message&_stream_fields={streams}"
    )
    assert sink["healthcheck"]["uri"] == "http://vl:9428/health"
    assert sink["compression"] == "gzip"
    assert sink["encoding"]["codec"] == "json"
    assert sink["framing"] == {"method": "newline_delimited"}
    assert "request" not in sink and "auth" not in sink
    # The raw line is dropped once parsed, or every event is stored twice.
    assert sink["inputs"] == [f"vl_{source}_prepare"]
    prepare = cfg["transforms"][f"vl_{source}_prepare"]
    assert prepare["inputs"] == [vp.TERMINAL_TRANSFORMS[source]]
    assert "del(.message)" in prepare["source"]


def test_victorialogs_corex_streams_exclude_client_chosen_fields(db):
    _make_sink(db, name="vl", type="victorialogs", options={"endpoint": "http://vl:9428"})
    toml_text, _ = vp.generate_vector_toml(db)
    assert "_msg_field=uri,message&_stream_fields=corex_source,listener" in toml_text


def test_victorialogs_options(db):
    _make_sink(
        db,
        type="victorialogs",
        source="waf",
        options={
            "endpoint": "https://vl",
            "stream_fields": "module, action",
            "account_id": "12",
            "project_id": 0,
            "auth_strategy": "bearer",
            "token": "vl-tok",
            "tls_verify_certificate": False,
            "compression": "zstd",
        },
    )
    sink = _sink(db)
    assert sink["uri"].endswith("&_stream_fields=module,action")
    assert sink["request"]["headers"] == {"AccountID": "12", "ProjectID": "0"}
    assert sink["auth"] == {"strategy": "bearer", "token": "vl-tok"}
    assert sink["tls"]["verify_certificate"] is False
    assert sink["compression"] == "zstd"
    assert "vl-tok" not in vp.generate_vector_toml_redacted(db)


# ── Staging config (check sink) ─────────────────────────────────────────────


def test_staging_uses_demo_source_when_no_sinks(db):
    toml_text, secrets = vp.generate_staging_sink_toml(
        db, "splunk_hec_logs", "corex", {"endpoint": "https://splunk:8088", "token": "hec-tok"}, False
    )
    assert "[sources.test_events]" in toml_text
    assert 'type = "demo_logs"' in toml_text
    assert 'inputs = ["test_events"]' in toml_text
    assert "[sinks.check_corex]" in toml_text
    assert 'default_token = "hec-tok"' in toml_text
    assert "hec-tok" in secrets


def test_staging_uses_enabled_transform(db):
    _make_sink(db, options={"bucket": "b", "region": "r"})
    toml_text, _ = vp.generate_staging_sink_toml(db, "aws_s3", "corex", {"bucket": "b", "region": "r"}, False)
    assert "[sources.corex_syslog]" in toml_text
    assert 'inputs = ["corex_finalize"]' in toml_text
    assert "demo_logs" not in toml_text


def test_staging_send_test_event_uses_demo_even_with_sinks(db):
    _make_sink(db, options={"bucket": "b", "region": "r"})
    toml_text, _ = vp.generate_staging_sink_toml(db, "http", "corex", {"uri": "https://x"}, True)
    assert "demo_logs" in toml_text
    assert 'inputs = ["test_events"]' in toml_text


# ── File lifecycle ──────────────────────────────────────────────────────────


def test_write_vector_config(db):
    s = get_settings()
    assert vp.write_vector_config(db, restart=False) is True
    assert os.path.exists(s.VECTOR_CONFIG_PATH)
    assert os.path.exists(f"{s.VECTOR_CONFIG_PATH}.applied")
    # Second write with identical content is a no-op
    assert vp.write_vector_config(db, restart=False) is False


def test_write_only_if_missing(db):
    s = get_settings()
    vp.write_vector_config(db, restart=False)
    # Modify on-disk file, then only_if_missing must not touch it
    with open(s.VECTOR_CONFIG_PATH, "w") as f:
        f.write("custom")
    assert vp.write_vector_config(db, restart=False, only_if_missing=True) is False
    with open(s.VECTOR_CONFIG_PATH) as f:
        assert f.read() == "custom"
