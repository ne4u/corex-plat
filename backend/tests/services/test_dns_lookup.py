"""DNS lookups like dig. The network is replaced by a few made-up servers."""

import dns.edns
import dns.exception
import dns.flags
import dns.message
import dns.name
import dns.rcode
import dns.rrset
import pytest
from app.services import dns_lookup
from app.services.dns_lookup import MAX_LOOKUPS, Options, lookup, questions, trace
from app.services.settings import set_setting


def _answer(query, records=(), *, rcode=dns.rcode.NOERROR, authority=(), additional=(), flags=0, options=()):
    response = dns.message.make_response(query)
    response.set_rcode(rcode)
    response.flags |= flags
    for section, rows in ((response.answer, records), (response.authority, authority), (response.additional, additional)):
        section += [dns.rrset.from_text(name, ttl, "IN", rtype, *values) for name, ttl, rtype, *values in rows]
    if options:
        response.use_edns(0, options=list(options))
    # As it comes in from the network.
    return dns.message.from_wire(response.to_wire())


@pytest.fixture
def network(monkeypatch):
    """Answers by server address. Each is a function of the query, or an error."""
    servers, sent = {}, []

    def send(query, address, tcp):
        sent.append((address, query, tcp))
        reply = servers.get(address, dns.exception.Timeout())
        if isinstance(reply, Exception):
            raise reply
        return reply(query)

    monkeypatch.setattr(dns_lookup, "_send", send)
    monkeypatch.setattr(dns_lookup, "_resolve", lambda host: {"ns1.example.net": ["192.0.2.53"]}.get(host, []))
    servers["sent"] = sent
    return servers


@pytest.mark.parametrize(
    ("entered", "name", "qname"),
    [
        ("Example.COM.", "example.com", "example.com."),
        ("https://user@www.example.com:8443/path?q=1", "www.example.com", "www.example.com."),
        ("www.example.com/path", "www.example.com", "www.example.com."),
        ("example.com:443", "example.com", "example.com."),
        ("someone@example.com", "example.com", "example.com."),
        ("_dmarc.münchen.example", "_dmarc.münchen.example", "_dmarc.xn--mnchen-3ya.example."),
        ("*.example.com", "*.example.com", "*.example.com."),
        ("192.0.2.1", "192.0.2.1", "1.2.0.192.in-addr.arpa."),
        ("http://192.0.2.1:8080/", "192.0.2.1", "1.2.0.192.in-addr.arpa."),
    ],
)
def test_names_can_be_pasted_as_they_are(entered, name, qname):
    [question] = questions([entered], ["A"])
    assert (question.name, question.qname.to_text()) == (name, qname)


@pytest.mark.parametrize("entered", ["", "  ", "a b", "x" * 70 + ".com", "https://", "https://[bad", "exa;mple.com", "$(id).com"])
def test_what_is_not_a_name_is_refused(entered):
    with pytest.raises(ValueError, match="is not a valid host name"):
        questions([entered], ["A"])


def test_addresses_are_looked_up_in_reverse_once():
    asked = questions(["192.0.2.1", "example.com", "EXAMPLE.com", "2001:db8::1"], ["A", "MX"])
    assert [(q.name, q.rtype) for q in asked] == [
        ("192.0.2.1", "PTR"), ("example.com", "A"), ("example.com", "MX"), ("2001:db8::1", "PTR"),
    ]  # fmt: skip


def test_lookup_reports_what_each_server_says(network):
    network["1.1.1.1"] = lambda q: _answer(
        q,
        [("example.com.", 300, "MX", "10 mail.example.com.", "20 backup.example.net.")],
        flags=dns.flags.RA | dns.flags.AD,
        options=[dns.edns.NSIDOption(b"sea07")],
    )
    network["8.8.8.8"] = lambda q: _answer(
        q, rcode=dns.rcode.SERVFAIL, options=[dns.edns.EDEOption(dns.edns.EDECode.DNSKEY_MISSING, "no match")]
    )
    ok, failed, silent = lookup(["example.com"], ["MX"], ["cloudflare", "google", "quad9"], Options(nsid=True))
    assert ok["server"] == {"id": "cloudflare", "name": "Cloudflare", "address": "1.1.1.1"}
    assert (ok["status"], ok["nsid"], ok["raw"]) == ("NOERROR", "sea07", None)
    assert "ad" in ok["flags"] and ok["command"] == "dig @1.1.1.1 example.com MX +nsid"
    assert min(ok["records"], key=lambda r: r["value"]) == {
        "name": "example.com", "type": "MX", "ttl": 300, "value": "10 mail.example.com.", "follow": "mail.example.com",
    }  # fmt: skip
    assert failed["status"] == "SERVFAIL" and "DNSKEY Missing" in failed["notes"][0]
    assert silent["error"] == "No answer in time" and "status" not in silent
    # A lost packet is not a missing answer.
    assert [address for address, *_ in network["sent"]].count("9.9.9.9") == 2


def test_options_reach_the_server(network):
    network["1.1.1.1"] = _answer
    lookup(["example.com"], ["A"], ["cloudflare"], Options(dnssec=True, recurse=False, tcp=True))
    lookup(["example.com"], ["A"], ["cloudflare"])
    (_, special, tcp), (_, plain, udp) = network["sent"]
    assert tcp and special.ednsflags & dns.flags.DO and not special.flags & dns.flags.RD
    assert not udp and not plain.ednsflags & dns.flags.DO and plain.flags & dns.flags.RD


def test_long_texts_are_joined(network):
    network["1.1.1.1"] = lambda q: _answer(q, [("example.com.", 60, "TXT", '"v=DKIM1; p=AAA" "BBB"')])
    [result] = lookup(["example.com"], ["TXT"], ["cloudflare"], raw=True)
    assert result["records"][0]["value"] == "v=DKIM1; p=AAABBB"
    assert '"v=DKIM1; p=AAA" "BBB"' in result["raw"]
    assert ";; SERVER: 1.1.1.1#53" in result["raw"] and "status: NOERROR" in result["raw"]


def test_own_servers(network):
    network["192.0.2.53"] = lambda q: _answer(q, [("example.com.", 60, "A", "192.0.2.10")])
    by_name, by_address, unknown = lookup(["example.com"], ["A"], ["NS1.example.net", "192.0.2.53", "gone.example.net"])
    assert by_name["server"] == {"id": "ns1.example.net", "name": "ns1.example.net", "address": "192.0.2.53"}
    assert by_address["records"][0]["value"] == "192.0.2.10"
    assert unknown["error"] == "The address of this server was not found"
    assert unknown["command"] == "dig @gone.example.net example.com A"
    with pytest.raises(ValueError, match="is not a DNS server"):
        lookup(["example.com"], ["A"], ["postgres"])


@pytest.mark.parametrize("address", ["127.0.0.1", "::1", "::ffff:127.0.0.1", "169.254.169.254", "0.0.0.0", "224.0.0.1"])
def test_addresses_that_lead_back_inside_are_not_asked(network, address):
    [result] = lookup(["example.com"], ["A"], [address])
    assert "cannot be used as a DNS server" in result["error"]
    assert network["sent"] == []


def test_a_domain_cannot_send_queries_back_inside(network, monkeypatch):
    monkeypatch.setattr(dns_lookup, "_resolve", lambda host: ["127.0.0.1"])
    server = dns_lookup._named_server("authoritative", "ns.evil.example")
    assert server.addresses == () and server.error


def test_too_many_lookups_are_refused_before_anything_is_sent(network):
    names = [f"n{i}.example.com" for i in range(26)]
    with pytest.raises(ValueError, match=f"104 lookups, but {MAX_LOOKUPS}"):
        lookup(names, ["A", "MX"], ["cloudflare", "google"])
    assert network["sent"] == []


def test_authoritative_asks_every_name_server_of_the_zone(network, monkeypatch):
    asked = []

    def authoritative(question):
        asked.append((question.name, question.rtype))
        return [dns_lookup.Server("authoritative", f"ns{i}.example.com", (f"192.0.2.{i}",)) for i in (1, 2)]

    monkeypatch.setattr(dns_lookup, "_authoritative", authoritative)
    network["192.0.2.1"] = network["192.0.2.2"] = lambda q: _answer(q, flags=dns.flags.AA)
    results = lookup(["example.com"], ["A", "MX"], ["authoritative"])
    assert [(r["type"], r["server"]["name"]) for r in results] == [
        ("A", "ns1.example.com"), ("A", "ns2.example.com"), ("MX", "ns1.example.com"), ("MX", "ns2.example.com"),
    ]  # fmt: skip
    # The zone is the same for both types.
    assert len(asked) == 1


ROOT = [("com.", 172800, "NS", "a.gtld.example.")]
GLUE = [("a.gtld.example.", 172800, "A", "192.0.2.20")]


@pytest.fixture
def one_root(monkeypatch):
    monkeypatch.setattr(dns_lookup, "ROOT_SERVERS", {"a.root.example": "192.0.2.10"})


def test_trace_follows_the_delegations(network, one_root):
    network["192.0.2.10"] = lambda q: _answer(q, authority=ROOT, additional=GLUE)
    # No address comes with this one, so it has to be looked up.
    network["192.0.2.20"] = lambda q: _answer(q, authority=[("example.com.", 172800, "NS", "ns1.example.net.")])
    network["192.0.2.53"] = lambda q: _answer(q, [("www.example.com.", 60, "A", "192.0.2.80")], flags=dns.flags.AA)
    result = trace("www.example.com", "A")
    assert result["error"] is None
    assert [(s["zone"], s["server"]["name"], s.get("next_zone")) for s in result["steps"]] == [
        (".", "a.root.example", "com"), ("com", "a.gtld.example", "example.com"), ("example.com", "ns1.example.net", None),
    ]  # fmt: skip
    assert result["steps"][-1]["records"][0]["value"] == "192.0.2.80"
    assert not any(query.flags & dns.flags.RD for _, query, _ in network["sent"])


def test_trace_ends_where_no_server_answers(network, one_root):
    network["192.0.2.10"] = lambda q: _answer(q, authority=ROOT, additional=GLUE)
    network["192.0.2.20"] = lambda q: _answer(q, rcode=dns.rcode.REFUSED)
    result = trace("www.example.com", "A")
    assert result["error"] == "No name server of com gave an answer"
    assert result["steps"][-1]["failed"] == [{"server": "a.gtld.example", "error": "The server answered REFUSED"}]


def test_trace_ignores_a_referral_that_does_not_lead_to_the_name(network, one_root):
    """Otherwise two servers could send it back and forth."""
    for authority in ([("org.", 60, "NS", "a.gtld.example.")], [(".", 60, "NS", "a.root.example.")]):
        network["192.0.2.10"] = lambda q, rows=authority: _answer(q, authority=rows)
        result = trace("www.example.com", "A")
        assert len(result["steps"]) == 1 and result["error"] is None


def test_api(client, db, network, monkeypatch):
    set_setting(db, "dns_management_enabled", "true")
    network["1.1.1.1"] = lambda q: _answer(q, [("example.com.", 300, "A", "192.0.2.1")])
    url = "/api/v1/dns/lookup"
    res = client.get(url, params={"name": ["example.com"], "type": ["A", "AAAA"], "server": "cloudflare", "raw": True})
    assert res.status_code == 200, res.text
    assert [(r["type"], r["error"], r["records"][0]["value"]) for r in res.json()] == [("A", None, "192.0.2.1"), ("AAAA", None, "192.0.2.1")]
    assert client.get(url, params={"name": "a b"}).status_code == 400
    assert client.get(url).status_code == 422
    # Copying a whole zone is not a lookup.
    assert client.get(url, params={"name": "example.com", "type": "AXFR"}).status_code == 422
    assert client.get("/api/v1/dns/trace", params={"name": "a b"}).status_code == 400

    from app.api.v1 import dns as dns_api

    monkeypatch.setattr(dns_api, "check_rate_limit", lambda *_: False)
    assert client.get(url, params={"name": "example.com"}).status_code == 429
    assert client.get("/api/v1/dns/trace", params={"name": "example.com"}).status_code == 429
