"""Security lists in the policy-agent bundle (policy_agent._lists)."""

from app.models.security import (
    AsnList,
    AsnListEntry,
    Ja4List,
    Ja4ListEntry,
    NetworkList,
    NetworkListEntry,
    PatternList,
    PatternListEntry,
)
from app.services.policy_agent import _lists


def test_same_name_in_different_kinds_does_not_collide(db):
    net = NetworkList(name="corex_shared")
    asn = AsnList(name="corex_shared")
    ja4 = Ja4List(name="corex_shared")
    db.add_all([net, asn, ja4])
    db.flush()
    db.add_all(
        [
            NetworkListEntry(list_id=net.id, value="10.0.0.0/8"),
            AsnListEntry(list_id=asn.id, value="AS16509"),
            Ja4ListEntry(list_id=ja4.id, value="t13d190900_9dc949149365_97f8aa674fd9"),
        ]
    )
    db.commit()

    out = _lists(db)

    assert out["network:corex_shared"] == {"kind": "network", "name": "corex_shared", "entries": ["10.0.0.0/8"]}
    assert out["asn:corex_shared"] == {"kind": "asn", "name": "corex_shared", "entries": ["AS16509"]}
    assert out["ja4:corex_shared"]["entries"] == ["t13d190900_9dc949149365_97f8aa674fd9"]
    assert "corex_shared" not in out


def test_pattern_lists_ship_their_regexes(db):
    lst = PatternList(name="h2_bots")
    db.add(lst)
    db.flush()
    db.add_all([PatternListEntry(list_id=lst.id, value=r"^1:65536;"), PatternListEntry(list_id=lst.id, value="curl")])
    db.commit()

    assert _lists(db)["pattern:h2_bots"] == {"kind": "pattern", "name": "h2_bots", "entries": [r"^1:65536;", "curl"]}
