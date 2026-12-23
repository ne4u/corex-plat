"""Connection reuse and TLS pinning in mcp-server, and the AI chat MCP client."""

import asyncio
import datetime
import json
import ssl
import sys
from pathlib import Path

import httpx
import pytest
import pytest_asyncio
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID

_MCP_DIR = str(Path(__file__).resolve().parents[2] / "mcp-server")
if _MCP_DIR not in sys.path:
    sys.path.insert(0, _MCP_DIR)


def _make_cert(tmp_path, name, host="localhost"):
    key = ec.generate_private_key(ec.SECP256R1())
    subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(subject)
        .issuer_name(subject)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=1))
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(host)]), False)
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), False)
        .sign(key, hashes.SHA256())
    )
    crt, pem = tmp_path / f"{name}.crt", tmp_path / f"{name}.key"
    crt.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    pem.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    return crt, pem


class _Api:
    """Small HTTPS server whose certificate can be rotated."""

    def __init__(self):
        self.requests = 0
        self.delay = 0.0
        self.port = 0

    async def _serve(self, reader, writer):
        try:
            await reader.readuntil(b"\r\n\r\n")
            self.requests += 1
            await asyncio.sleep(self.delay)
            writer.write(
                b"HTTP/1.1 200 OK\r\ncontent-type: application/json\r\n"
                b"content-length: 11\r\nconnection: close\r\n\r\n" + b'{"ok":true}'
            )
            await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError, ssl.SSLError):
            pass
        finally:
            writer.close()

    async def start(self, crt, key):
        context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH)
        context.load_cert_chain(crt, key)
        self.server = await asyncio.start_server(self._serve, "localhost", self.port, ssl=context)
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self):
        self.server.close()
        await self.server.wait_closed()


@pytest_asyncio.fixture
async def api(tmp_path, monkeypatch):
    import tools

    await tools.close_client()
    server = _Api()
    server.cert = _make_cert(tmp_path, "one")
    await server.start(*server.cert)
    monkeypatch.setattr(tools, "_BACKEND_URL", f"https://localhost:{server.port}")
    monkeypatch.setattr(tools, "_BACKEND_CA", str(tmp_path / "missing.crt"))
    monkeypatch.setattr(tools, "_peer_lock", asyncio.Lock())
    server.fetches = 0
    fetch = tools._fetch_peer_pem

    def counted():
        server.fetches += 1
        return fetch()

    monkeypatch.setattr(tools, "_fetch_peer_pem", counted)
    yield server
    await tools.close_client()
    await server.stop()


@pytest.mark.asyncio
async def test_missing_ca_pins_once_and_reuses_client(api):
    import tools

    clients = set()
    await asyncio.gather(*[tools.backend_request("GET", "/x") for _ in range(8)])
    for _ in range(5):
        assert (await tools.backend_request("GET", "/x")).status_code == 200
        clients.add(tools._client)
    assert len(clients) == 1
    assert api.fetches == 1


@pytest.mark.asyncio
async def test_rotated_certificate_is_pinned_again_once(api, tmp_path):
    import tools

    await tools.backend_request("GET", "/x")
    await api.stop()
    await api.start(*_make_cert(tmp_path, "two"))
    seen = api.requests
    results = await asyncio.gather(*[tools.backend_request("POST", "/x") for _ in range(8)])
    assert all(r.status_code == 200 for r in results)
    assert api.fetches == 2
    assert api.requests == seen + 8


@pytest.mark.asyncio
async def test_unchanged_bad_certificate_keeps_the_client(api, tmp_path):
    import tools

    await api.stop()
    await api.start(*_make_cert(tmp_path, "wrong-host", host="other.example"))
    clients = set()
    for _ in range(3):
        with pytest.raises(httpx.ConnectError):
            await tools.backend_request("GET", "/x")
        clients.add(tools._client)
    assert len(clients) == 1
    assert not tools._retired
    assert api.requests == 0


@pytest.mark.asyncio
async def test_ca_file_mismatch_is_not_repinned(api, tmp_path, monkeypatch):
    import tools

    other, _ = _make_cert(tmp_path, "other")
    monkeypatch.setattr(tools, "_BACKEND_CA", str(other))
    with pytest.raises(httpx.ConnectError):
        await tools.backend_request("GET", "/x")
    assert api.fetches == 0


@pytest.mark.asyncio
async def test_client_change_keeps_calls_in_flight(api, monkeypatch):
    import tools

    api.delay = 0.3
    call = asyncio.create_task(tools.backend_request("GET", "/x"))
    while not api.requests:
        await asyncio.sleep(0.01)
    old = tools._client
    # The CA file shows up while the call is running.
    monkeypatch.setattr(tools, "_BACKEND_CA", str(api.cert[0]))
    assert tools._get_client() is not old
    assert (await call).status_code == 200
    assert not old.is_closed
    await tools.close_client()
    assert old.is_closed


@pytest.mark.asyncio
async def test_tool_results_are_compact_json(monkeypatch):
    import tools

    async def fake(method, path, **kwargs):
        return httpx.Response(200, json={"name": "café", "items": [1, 2]})

    monkeypatch.setattr(tools, "backend_request", fake)
    monkeypatch.setattr(tools, "_backend_headers", lambda: {})
    text, is_error = await tools.call_tool({"_method": "GET", "_path": "/x"}, {})
    assert not is_error
    assert text == '{"name":"café","items":[1,2]}'


@pytest.mark.asyncio
async def test_chat_calls_share_a_client_but_not_credentials(monkeypatch):
    from app.services.ai import corex_mcp

    await corex_mcp.close_client()
    built, tokens = [], []

    def handler(request):
        tokens.append(request.headers[corex_mcp.DELEGATED_TOKEN_HEADER])
        body = json.loads(request.content)
        return httpx.Response(200, json={"jsonrpc": "2.0", "id": body["id"], "result": {"content": []}})

    def build():
        built.append(httpx.AsyncClient(transport=httpx.MockTransport(handler)))
        return built[-1]

    monkeypatch.setattr(corex_mcp, "http_client", build)
    monkeypatch.setattr(corex_mcp, "mint_delegated_token", lambda user, role, pwd_exp: f"token-{user}")
    await corex_mcp.CorexMcpClient("alice", "admin").call_tool("x", {})
    await corex_mcp.CorexMcpClient("bob", "viewer").call_tool("x", {})
    assert len(built) == 1
    assert tokens == ["token-alice", "token-bob"]
    await corex_mcp.close_client()
    assert built[0].is_closed
