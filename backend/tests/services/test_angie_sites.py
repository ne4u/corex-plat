"""A server block for each host.

Angie finds the block of a host in a hash, but checks the backend rules of a
block one by one on every request. One block with 500 host rules cost five
times the CPU of a single site, and every certificate repeated all of them.
"""

import random
import re

import pytest
from app.models.proxy import BackendRule
from app.services import angie
from app.services.settings import set_setting
from tests.factories import make_backend, make_listener, make_rewrite, make_server, make_waf_rule

DEFAULT = 1


def _backend(db, name, **fields):
    backend = make_backend(db, name=name, **fields)
    make_server(db, backend.id)
    return backend


def _rule(db, listener, backend, value, *, op="eq", ctype="host", priority=100, **fields):
    rule = BackendRule(
        listener_id=listener.id, backend_id=backend.id, name=f"to-{backend.name}", priority=priority,
        condition_type=ctype, operator=op, value=value, enabled=True, **fields)
    db.add(rule)
    db.flush()
    return rule


def _path(value, join="and"):
    return {"condition_type": "path", "operator": "beg", "value": value, "join": join}


def server_blocks(cfg, listener="http_in"):
    blocks = [m[0] for m in re.finditer(r"^    server \{\n.*?\n    \}$", cfg, re.S | re.M)]
    return [block for block in blocks if f"status_zone  {listener};" in block]


def server_names(block):
    return re.search(r"server_name  (.*);", block)[1].split()


def block_for(cfg, host, listener="http_in"):
    """The server block that Angie picks for a host."""
    blocks = server_blocks(cfg, listener)
    named = [(name, block) for block in blocks for name in server_names(block)]
    exact = [block for name, block in named if name == host]
    below = [(len(name), block) for name, block in named if name.startswith("*.") and host.endswith(name[1:])]
    regex = [block for name, block in named if name.startswith("~") and re.search(name[1:], host)]
    return (exact or [max(below, key=lambda item: item[0])[1]] if exact or below else regex or blocks)[0]


def site_of(block):
    """Upstream behind the plain `location /` of a block."""
    return re.search(r"location / \{\n.*?proxy_pass  http://([^;]+);", block, re.S)[1]


# -- Routing ----------------------------------------------------------------

def test_the_block_of_a_wildcard_has_a_plain_name_first(db):
    """Angie takes the first one as `$host` for a request without one."""
    listener = make_listener(db, backend=_backend(db, "main"))
    _rule(db, listener, _backend(db, "shop"), "*.shop.test")

    names = server_names(block_for(angie.generate_config(db), "www.shop.test"))

    assert names == ["_.shop.test", "*.shop.test"]


def test_a_host_gets_a_block_with_only_its_own_rule(db):
    listener = make_listener(db, backend=_backend(db, "main"))
    for name in ("shop", "blog", "docs"):
        _rule(db, listener, _backend(db, name), f"{name}.test")

    cfg = angie.generate_config(db)

    assert len(server_blocks(cfg)) == 4
    assert "goto" not in cfg and "cx_br" not in cfg
    assert {host: site_of(block_for(cfg, host)) for host in ("shop.test", "blog.test", "docs.test", "else.test")} == {
        "shop.test": "shop", "blog.test": "blog", "docs.test": "docs", "else.test": "main"}
    # The first block on a socket is the default one, and names the rule.
    assert server_names(server_blocks(cfg)[0]) == ["http_in"]
    assert "# backend rule 1: to-shop" in block_for(cfg, "shop.test")


def test_hosts_with_the_same_site_share_a_block(db):
    shop = _backend(db, "shop")
    listener = make_listener(db, backend=_backend(db, "main"))
    _rule(db, listener, shop, "shop.test")
    _rule(db, listener, shop, "WWW.Shop.test")

    cfg = angie.generate_config(db)

    assert len(server_blocks(cfg)) == 2
    block = block_for(cfg, "www.shop.test")
    assert server_names(block) == ["shop.test", "www.shop.test"]
    assert "# backend rule 1:" in block and "# backend rule 2:" in block


def test_what_the_host_does_not_decide_is_still_checked(db):
    main, api, shop, assets = (_backend(db, name) for name in ("main", "api", "shop", "assets"))
    listener = make_listener(db, backend=main)
    _rule(db, listener, api, "shop.test", priority=1, conditions=[_path("/api")])
    _rule(db, listener, assets, "/assets", ctype="path", op="beg", priority=2)
    _rule(db, listener, shop, "shop.test", priority=3)
    _rule(db, listener, main, "/late", ctype="path", op="beg", priority=4)

    cfg = angie.generate_config(db)
    block = block_for(cfg, "shop.test")

    assert '"^/api"' in block and "$host" not in re.findall(r"if \((\S+)", block)
    assert block.index("goto  @cx_br_1;") < block.index("goto  @cx_br_2;")
    assert site_of(block) == "shop"
    assert "/late" not in block  # rule 3 already takes every request
    other = block_for(cfg, "else.test")
    assert '"^/api"' not in other and '"^/assets"' in other and '"^/late"' in other


def test_subdomain_rules_use_a_wildcard_name(db):
    listener = make_listener(db, backend=_backend(db, "main"))
    _rule(db, listener, _backend(db, "tenants"), ".tenant.test", op="end")
    _rule(db, listener, _backend(db, "vip"), ".vip.tenant.test", op="end", priority=1)
    _rule(db, listener, _backend(db, "both"), "apex.test", op="end")

    cfg = angie.generate_config(db)

    assert {host: site_of(block_for(cfg, host)) for host in (
        "a.tenant.test", "a.b.tenant.test", "a.vip.tenant.test", "tenant.test", "apex.test", "www.apex.test")} == {
        "a.tenant.test": "tenants", "a.b.tenant.test": "tenants", "a.vip.tenant.test": "vip",
        "tenant.test": "main", "apex.test": "both", "www.apex.test": "both"}
    # "ends with apex.test" also means notapex.test, which no name can say.
    default = server_blocks(cfg)[0]
    assert re.findall(r'if \(\$host ~\* "(.*)"\)', default) == [r"apex\\.test$"]


def test_conditions_read_the_host_that_the_agent_checks(db):
    """`GET http://public.test/` with `Host: admin.test` got past a rule that
    blocks admin.test and still reached it: routing read the raw header."""
    listener = make_listener(db, backend=_backend(db, "main"))
    _rule(db, listener, _backend(db, "admin"), r"^admin\d*\.test$", op="reg")
    _rule(db, listener, _backend(db, "ported"), "ported.test:8443")

    cfg = angie.generate_config(db)

    assert 'if ($host ~* "^admin' in cfg
    # Only a rule about the port needs the header, for the right host.
    assert re.findall(r'if \(\$http_host ~\* "(.*)"\)', cfg) == [r"^ported\\.test:8443$"]
    assert "$http_host" in block_for(cfg, "ported.test")


def test_a_host_without_any_site_gets_503(db):
    """Angie served its own files when no rule matched and there is no default."""
    listener = make_listener(db)
    _rule(db, listener, _backend(db, "shop"), "/shop", ctype="path", op="beg")

    assert "try_files  /.cx-no-backend  =503;" in server_blocks(angie.generate_config(db))[0]


def test_the_policy_agent_is_asked_about_a_host_without_any_site(db):
    """A rule that blocks IP addresses as the host had no effect on listeners
    without a default backend: `return` answers before the agent is asked, so
    the visitor got a 503 instead of the 403."""
    listener = make_listener(db)
    _rule(db, listener, _backend(db, "shop"), "shop.test")

    block = block_for(angie.generate_config(db), "192.0.2.1")
    body = re.search(r"location / \{\n(.*?)\n        \}", block, re.S)[1]

    assert "xngin_enable  on;" in block
    assert "=503;" in body
    assert "return" not in body


# -- What every block needs --------------------------------------------------

def _listener_lines(block):
    """Server-level lines of a block besides its names, sockets and routing."""
    own = ("listen", "server_name", "ssl_certificate", "#", "set", "if", "location / ", "location @cx_br", "}")
    return [line.strip() for line in block.splitlines()
            if re.match(r" {8}\S", line) and not line.strip().startswith(own)]


def test_every_block_has_the_listeners_protection(db):
    from app.models.routing import ResponseHeader

    listener = make_listener(db, backend=_backend(db, "main"))
    listener.haproxy_options = [
        {"directive": "client_body_timeout", "value": "20s"},
        {"directive": "backlog=99", "value": "", "target": "bind"},
        {"directive": "listen", "value": "[::]:80 ipv6only=on reuseport"},
        {"directive": "server_name", "value": "shop.test extra.test"},
    ]
    make_waf_rule(db, listener_id=listener.id, action="challenge")
    db.add(ResponseHeader(name="h", header="X-Frame-Options", value="DENY", action="set", listener_id=listener.id))
    _rule(db, listener, _backend(db, "shop"), "shop.test", conditions=[_path("/api", "or")])
    _rule(db, listener, _backend(db, "blog"), "blog.test")

    cfg = angie.generate_config(db)
    blocks = server_blocks(cfg)

    assert len(blocks) == 3
    lines = _listener_lines(blocks[0])
    assert all(_listener_lines(block) == lines for block in blocks)
    for part in ("xngin_enable  on;", "xngin_group   policy;", "client_body_timeout 20s;",
                 "location = /_cap/challenge {", "location ~ ^/\\.well-known/acme-challenge/ {"):
        assert part in lines
    assert any("X-Frame-Options" in line for line in lines)
    # Angie refuses socket options that two blocks set for the same socket.
    assert cfg.count("backlog=99") == cfg.count("reuseport") == cfg.count("ipv6only=on") == 1
    assert cfg.count("listen [::]:80") == 3
    # A raw server_name must not take the host away from its rule.
    assert server_names(blocks[0]) == ["http_in", "extra.test"]


def test_listener_named_like_a_host_does_not_claim_it(db):
    listener = make_listener(db, backend=_backend(db, "main"), name="shop.test")
    _rule(db, listener, _backend(db, "shop"), "shop.test")

    cfg = angie.generate_config(db)

    assert [server_names(block) for block in server_blocks(cfg, "shop.test")] == [["_"], ["shop.test"]]


def test_internal_paths_are_guarded_wherever_rules_are_checked(db):
    set_setting(db, "mcp_gateway_enabled", True)
    listener = make_listener(db, backend=_backend(db, "main"), options={"mcp_route_enabled": True})
    _rule(db, listener, _backend(db, "shop"), "shop.test")
    _rule(db, listener, _backend(db, "all"), "/", ctype="path", op="beg", priority=200)
    _rule(db, listener, _backend(db, "docs"), "docs.test", conditions=[_path("/v1")], priority=1)

    cfg = angie.generate_config(db)

    for host, guarded in (("shop.test", False), ("docs.test", True), ("else.test", True)):
        block = block_for(cfg, host)
        assert ("$cx_internal_path" in block) == guarded == ("goto" in block)
        assert "location ^~ /mcp {" in block


def test_a_rewrite_for_one_host_stays_in_its_block(db):
    listener = make_listener(db, backend=_backend(db, "main"))
    _rule(db, listener, _backend(db, "shop"), "shop.test")
    _rule(db, listener, _backend(db, "blog"), "blog.test")
    make_rewrite(db, name="one", listener_id=listener.id, source_regex="^/old|^/older", target="/new",
                 host_match="Shop.test")
    make_rewrite(db, name="rest", listener_id=listener.id, source_regex="^/x", target="/y", host_match="else.test")

    cfg = angie.generate_config(db)

    # It used to print `{re.escape(host)}` into the config, which Angie refuses.
    assert 'map $host $cx_rw_1 {\n        "shop.test" $uri;\n        default "";' in cfg
    rewrite = 'if ($cx_rw_1) { rewrite "^/old|^/older" "/new"; }'
    assert rewrite in block_for(cfg, "shop.test") and cfg.count(rewrite) == 1
    assert "$cx_rw_2" in server_blocks(cfg)[0] and cfg.count("($cx_rw_2)") == 1


# -- Size ---------------------------------------------------------------------

def test_certificates_do_not_multiply_the_rules(db, tmp_path):
    """100 certificates with a rule each made 10,000 locations: 465 MB."""
    from app.models.proxy import Certificate

    listener = make_listener(db, backend=_backend(db, "main"), ssl_enabled=True, bind_port=443)
    ids = []
    for i in range(20):
        for part in ("pem", "key"):
            (tmp_path / f"{i}.{part}").write_text(part)
        cert = Certificate(name=f"c{i}", cert_path=str(tmp_path / f"{i}.pem"), key_path=str(tmp_path / f"{i}.key"),
                           sans=f"site{i}.test, *.site{i}.test")
        db.add(cert)
        db.flush()
        ids.append(cert.id)
        _rule(db, listener, _backend(db, f"site{i}"), f"site{i}.test")
        _rule(db, listener, _backend(db, f"sub{i}"), f".site{i}.test", op="end")
    listener.certificate_ids = ids
    db.flush()

    cfg = angie.generate_config(db)
    blocks = server_blocks(cfg)

    for i in range(20):
        for host, site in ((f"site{i}.test", f"site{i}"), (f"www.site{i}.test", f"sub{i}")):
            block = block_for(cfg, host)
            assert site_of(block) == site
            assert re.findall(r"ssl_certificate  .*/(\d+)\.pem;", block) == [str(i)]
    # One location each, and the subdomain rules for deeper hosts, which no
    # certificate covers, in the default block.
    assert len(blocks) == 41
    assert sum(block.count("location ") for block in blocks) == 41 + 20


def test_rules_are_checked_in_one_block_when_the_copies_get_too_big(db, monkeypatch):
    listener = make_listener(db, backend=_backend(db, "main"))
    _rule(db, listener, _backend(db, "assets"), "/assets", ctype="path", op="beg", priority=1)
    for i in range(3):
        _rule(db, listener, _backend(db, f"site{i}"), f"site{i}.test")
    assert len(server_blocks(angie.generate_config(db))) == 4

    monkeypatch.setattr(angie, "_SITES_COST", 0)
    monkeypatch.setattr(angie, "_SITES_COST_PER_HOST", 1)
    [block] = server_blocks(angie.generate_config(db))

    assert block.count("goto  @cx_br_") == 4
    assert 'if ($host ~* "^site0\\\\.test$")' in block


def test_long_and_many_names_fit_angies_name_table(db):
    listener = make_listener(db, backend=_backend(db, "main"))
    assert "server_names_hash_max_size  512;" in angie.generate_config(db)
    shop = _backend(db, "shop")
    for i in range(300):
        _rule(db, listener, shop, f"a-rather-long-name-for-a-tenant-{i}.region.example.com")

    cfg = angie.generate_config(db)

    assert "server_names_hash_bucket_size  512;" in cfg  # the default stops at 46 characters
    assert "server_names_hash_max_size  1204;" in cfg


# -- The plan against the rules themselves --------------------------------------

HOSTS = ["a.test", "www.a.test", "x.www.a.test", "b.test", "c.b.test", "d.c.b.test", "nota.test", "other.org", ""]
PATHS = ["/", "/api/v1", "/static"]
CONDITIONS = [
    *(("host", "eq", value) for value in ("a.test", "WWW.a.test", "b.test", "c.b.test", "a.test:8443", "no host")),
    *(("host", "end", value) for value in (".a.test", "a.test", ".www.a.test", ".b.test", ".test", "test", ":8443")),
    *(("host", "beg", value) for value in ("www.", "a", "c.b")),
    *(("host", "sub", value) for value in (".b.", "a", "Test")),
    *(("host", "reg", value) for value in (r"^(?:www\.)?a\.test$", r"^[ab]\.", r":8443$")),
    ("host", "len", "6"), ("host", "dir", "/a.test/"), ("host", "found", None),
    ("path", "beg", "/api"), ("path", "beg", "/"), ("path", "eq", "/static"),
]
CERTIFICATES = [
    [],
    [([], "one")],
    [(["a.test", "*.a.test"], "a"), (["b.test"], "b"), (["*.b.test", "c.b.test"], "c")],
    [([], "none"), (["www.a.test"], "w"), (["*.a.test", "*.www.a.test"], "a"), (["other.org"], "o")],
]


def _holds(cond, host, header, path):
    op, value = cond["operator"], cond["value"]
    sample = path
    if cond["condition_type"] == "host":
        sample = header if op == "found" or ":" in value.replace("(?:", "") else host
    return bool(sample) if op == "found" else bool(re.search(angie._operator_regex(cond), sample, re.I))


def _matches(conds, *request):
    """All of the conditions between two "or"s; none at all always match."""
    result = parts = True
    for idx, cond in enumerate(conds):
        if idx and cond["join"] == "or":
            if parts:
                return True
            parts = True
        parts = parts and _holds(cond, *request)
        result = parts
    return result


def _pick(sites, host, any_depth):
    """Angie's choice: the exact name, then the longest wildcard, then the first block."""
    by_name = {name: site for site in sites for name in site.names}
    assert len(by_name) == sum(len(site.names) for site in sites)
    wildcards = [name for name in by_name if name.startswith("*.") and host.endswith(name[1:])
                 and (any_depth or "." not in host.removesuffix(name[1:]))]
    name = host if host in by_name else max(wildcards, key=len, default=None)
    return by_name.get(name, sites[0])


@pytest.mark.parametrize("crowded", [False, True])
def test_blocks_route_like_the_rules_in_order(crowded, monkeypatch):
    if crowded:
        monkeypatch.setattr(angie, "_SITES_COST", 0)
        monkeypatch.setattr(angie, "_SITES_COST_PER_HOST", 0)
    rng = random.Random(6)
    separate = 0
    for _ in range(400):
        rules = []
        for rule_id in range(1, rng.randint(2, 7)):
            conds = []
            for _ in range(rng.choice((1, 1, 2, 3))):
                ctype, op, value = rng.choice(CONDITIONS)
                conds.append({"condition_type": ctype, "condition_name": None, "operator": op, "value": value,
                              "join": rng.choice(("and", "or"))})
            rules.append((BackendRule(id=rule_id, backend_id=rng.randint(DEFAULT, 4)), conds))
        certs = rng.choice(CERTIFICATES)
        any_depth = len(certs) <= 1
        sites = angie._listener_sites(rules, certs, DEFAULT, 0)
        separate += len(sites) - 1
        for host in HOSTS:
            site = _pick(sites, host, any_depth)
            covering = [idx for idx, (sans, _) in enumerate(certs) if host in sans] or [
                idx for idx, (sans, _) in enumerate(certs) if any(angie._sni_name_covers(san, host) for san in sans)]
            assert site.cert_group == (covering or [0])[0]
            assert angie._site_of_host(host, sites, any_depth) is site
            for header in (host, f"{host}:8443") if host else ("",):
                for path in PATHS:
                    expected = next((rule.backend_id for rule, conds in rules
                                     if _matches(conds, host, header, path)), DEFAULT)
                    got = next((route.rule.backend_id for route in site.routes
                                if _matches(route.conds, host, header, path)), DEFAULT)
                    assert got == expected, (host, header, path, rules, site)
    assert separate > 500 or crowded
