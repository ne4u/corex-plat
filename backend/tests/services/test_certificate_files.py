"""Custom certificates: what is served, and what the page is told before saving."""

import datetime as dt

import pytest
from app.models.models import Certificate
from app.services.certificates import describe_certificate
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519
from cryptography.x509.oid import NameOID

NOW = dt.datetime.now(dt.UTC)
URL = "/api/v1/certificates"


def _name(cn):
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _make(cn, issuer=None, issuer_key=None, ca=False, sans=()):
    key = ec.generate_private_key(ec.SECP256R1())
    builder = (
        x509.CertificateBuilder()
        .subject_name(_name(cn))
        .issuer_name(_name(issuer or cn))
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(NOW)
        .not_valid_after(NOW + dt.timedelta(days=60))
        .add_extension(x509.BasicConstraints(ca, None), critical=True)
    )
    if sans:
        builder = builder.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
    return builder.sign(issuer_key or key, hashes.SHA256()).public_bytes(serialization.Encoding.PEM).decode(), key


def _pem(key, password=None):
    encryption = serialization.BestAvailableEncryption(password) if password else serialization.NoEncryption()
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, encryption).decode()


ROOT, _root_key = _make("Root", ca=True)
INTERMEDIATE, _intermediate_key = _make("Intermediate", "Root", _root_key, ca=True)
LEAF, _leaf_key = _make("shop.example", "Intermediate", _intermediate_key, sans=["shop.example", "www.shop.example"])
KEY = _pem(_leaf_key)
OTHER_KEY = _pem(_root_key)
_middle = INTERMEDIATE.splitlines(keepends=True)
DAMAGED = "".join([*_middle[:3], "AAAA\n", *_middle[3:]])


def _unsupported():
    """A certificate for a kind of key that has no name."""
    key = ed25519.Ed25519PrivateKey.generate()
    cert = (
        x509.CertificateBuilder(_name("x"), _name("x"), key.public_key(), 1, NOW, NOW + dt.timedelta(days=60))
        .sign(key, None)
        .public_bytes(serialization.Encoding.DER)
    )
    ed25519_oid, unknown_oid = bytes.fromhex("06032b6570"), bytes.fromhex("06032b6578")
    unknown = x509.load_der_x509_certificate(cert.replace(ed25519_oid, unknown_oid))
    return unknown.public_bytes(serialization.Encoding.PEM).decode()


def _create(client, **fields):
    body = {"name": "shop", "provider": "custom", "fullchain": LEAF, "key": KEY, **fields}
    r = client.post(URL, json=body)
    assert r.status_code == 200, r.text
    return r.json()["id"]


def _served(db, cert_id):
    with open(db.get(Certificate, cert_id).cert_path) as f:
        return f.read()


@pytest.mark.parametrize(
    "fields",
    [
        {"chain": INTERMEDIATE},
        {"fullchain": LEAF + INTERMEDIATE},
        {"fullchain": LEAF + INTERMEDIATE, "chain": INTERMEDIATE},
        {"fullchain": INTERMEDIATE + LEAF},
        {"fullchain": INTERMEDIATE, "chain": LEAF + INTERMEDIATE},
    ],
)
def test_the_intermediate_is_served_after_the_certificate(client, db, fields):
    assert _served(db, _create(client, **fields)) == LEAF + INTERMEDIATE + KEY


def test_upload_replaces_the_files(client, db):
    cert_id = _create(client)
    leaf, key = _make("shop.example", sans=["new.example"])
    r = client.post(f"{URL}/{cert_id}/upload", data={"fullchain": leaf, "key": _pem(key), "chain": ""})
    assert r.status_code == 200
    assert _served(db, cert_id) == leaf + _pem(key)
    db.expire_all()
    assert db.get(Certificate, cert_id).sans == "new.example"


@pytest.mark.parametrize("broken", [DAMAGED, INTERMEDIATE[:200]])
@pytest.mark.parametrize("field", ["fullchain", "chain"])
def test_a_damaged_intermediate_is_never_served(client, db, field, broken):
    """openssl reads only the first certificate of a file, but Angie reads them all."""
    cert_id = _create(client)
    files = {"fullchain": LEAF, "chain": INTERMEDIATE, "key": KEY}
    r = client.post(f"{URL}/{cert_id}/upload", data=files | {field: files[field] + broken})
    assert (r.status_code, r.json()["detail"]) == (400, "A certificate is damaged or incomplete")
    assert _served(db, cert_id) == LEAF + KEY


def test_upload_says_when_the_key_is_another_one(client, db):
    cert_id = _create(client)
    r = client.post(f"{URL}/{cert_id}/upload", data={"fullchain": LEAF, "key": OTHER_KEY})
    assert (r.status_code, r.json()["detail"]) == (400, "Private key does not match certificate")
    assert KEY in _served(db, cert_id)


def test_a_new_key_alone_is_refused_instead_of_ignored(client, db):
    cert_id = _create(client)
    r = client.put(f"{URL}/{cert_id}", json={"key": OTHER_KEY})
    assert (r.status_code, r.json()["detail"]) == (400, "Fullchain and private key are required")
    assert client.put(f"{URL}/{cert_id}", json={"name": "renamed", "key": "", "fullchain": ""}).status_code == 200


def test_inspect_describes_the_certificate_of_the_key(client):
    r = client.post(f"{URL}/inspect", data={"fullchain": INTERMEDIATE + LEAF + INTERMEDIATE, "key": KEY})
    assert r.status_code == 200
    preview = r.json()
    assert preview["names"] == ["shop.example", "www.shop.example"]
    assert preview["issuer"] == "Intermediate"
    assert (preview["key_matches"], preview["is_ca"], preview["issuer_missing"]) == (True, False, False)


def test_describe_warns_about_what_will_not_work():
    alone = describe_certificate(LEAF)
    assert (alone["key_matches"], alone["issuer_missing"]) == (None, True)
    assert describe_certificate(LEAF, OTHER_KEY)["key_matches"] is False
    root = describe_certificate(ROOT)
    assert (root["is_ca"], root["issuer_missing"]) == (True, False)


@pytest.mark.parametrize(
    "fullchain, key, message",
    [
        ("hello", "", "No certificate found"),
        ("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----", "", "damaged"),
        (LEAF + INTERMEDIATE[:200], "", "damaged"),
        (_unsupported(), KEY, "not supported"),
        (LEAF, "hello", "private key is not valid"),
        (LEAF, _pem(_leaf_key, b"secret"), "protected with a password"),
    ],
)
def test_inspect_says_what_is_wrong(client, fullchain, key, message):
    r = client.post(f"{URL}/inspect", data={"fullchain": fullchain, "key": key})
    assert r.status_code == 400
    assert message in r.json()["detail"]
