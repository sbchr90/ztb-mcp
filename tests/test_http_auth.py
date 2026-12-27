"""streamable-http protection: bearer token, Host/Origin checks, and refusing to start without a token.

The ASGI app runs in-process (httpx2's ASGITransport, which the MCP SDK client uses), so nothing
listens on a port.
"""

import logging
import secrets
from contextlib import asynccontextmanager

import httpx2
import pytest
from mcp import Client
from mcp.client.streamable_http import streamable_http_client
from pydantic import SecretStr

from ztb_mcp import server
from ztb_mcp.config import Settings
from ztb_mcp.http_auth import HttpConfigError, StaticTokenVerifier, check_token, http_security
from ztb_mcp.server import build_server, http_app_options

PORT = 8765
BASE_URL = f"http://127.0.0.1:{PORT}"
INIT = {
    "jsonrpc": "2.0",
    "id": 1,
    "method": "initialize",
    "params": {
        "protocolVersion": "2025-06-18",
        "capabilities": {},
        "clientInfo": {"name": "test", "version": "0"},
    },
}
MCP_HEADERS = {"accept": "application/json, text/event-stream", "content-type": "application/json"}


@pytest.fixture
def token() -> str:
    return secrets.token_urlsafe(32)


@pytest.fixture
def http(token):
    return http_security(SecretStr(token), "127.0.0.1", PORT)


@pytest.fixture
def serve(settings, transport, http):
    """Start the app (lifespan included) and yield a raw HTTP client for it.

    A context manager rather than an async fixture: the session manager's task group must be entered
    and left in the same task.
    """

    @asynccontextmanager
    async def _serve():
        mcp = build_server(settings, http_transport=transport, http=http)
        app = mcp.streamable_http_app(**http_app_options(http))
        async with (
            app.router.lifespan_context(app),
            httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), base_url=BASE_URL) as raw,
        ):
            yield app, raw

    return _serve


@pytest.fixture
def post(serve):
    """POST one initialize request with extra headers; returns the response."""

    async def _post(headers: dict[str, str]) -> httpx2.Response:
        async with serve() as (_app, raw):
            return await raw.post("/mcp", json=INIT, headers={**MCP_HEADERS, **headers})

    return _post


async def test_missing_token_is_401_without_detail(post):
    response = await post({})
    assert response.status_code == 401
    assert response.headers["www-authenticate"].startswith("Bearer")
    assert response.json() == {"error": "invalid_token", "error_description": "Authentication required"}


@pytest.mark.parametrize(
    "authorization",
    [
        "Bearer wrong-token-0123456789abcdefghijklmnop",
        "Bearer ",
        "Basic dXNlcjpwYXNz",
        "{token}",
        "Bearer {token}x",
    ],
)
async def test_wrong_token_is_401(post, token, authorization):
    response = await post({"authorization": authorization.format(token=token)})
    assert response.status_code == 401
    assert token not in response.text
    assert token not in str(response.headers)


async def test_get_and_delete_need_the_token_too(serve):
    async with serve() as (_app, raw):
        assert (await raw.get("/mcp", headers={"accept": "text/event-stream"})).status_code == 401
        assert (await raw.delete("/mcp", headers={"mcp-session-id": "x"})).status_code == 401


async def test_right_token_initializes_and_lists_tools(serve, token):
    headers = {"authorization": f"Bearer {token}"}
    async with (
        serve() as (app, _raw),
        httpx2.AsyncClient(transport=httpx2.ASGITransport(app=app), headers=headers) as http_client,
        Client(streamable_http_client(f"{BASE_URL}/mcp", http_client=http_client)) as client,
    ):
        assert client.server_info is not None
        assert client.server_info.name == "ztb"
        names = {tool.name for tool in (await client.list_tools()).tools}
    assert "ztb_list_sites" in names
    assert all(name.startswith("ztb_") for name in names)


async def test_localhost_host_header_is_accepted(post, token):
    response = await post({"authorization": f"Bearer {token}", "host": f"localhost:{PORT}"})
    assert response.status_code == 200


@pytest.mark.parametrize(
    "host",
    [
        "evil.example",
        f"evil.example:{PORT}",
        "127.0.0.1:1",  # another port: a rebinding page would name its own port
        f"[::1]:{PORT}",
        f"10.0.0.1:{PORT}",
    ],
)
async def test_foreign_host_is_rejected(post, token, host):
    response = await post({"authorization": f"Bearer {token}", "host": host})
    assert response.status_code == 421


@pytest.mark.parametrize(
    "origin",
    [
        "https://evil.example",
        f"http://evil.example:{PORT}",
        "http://localhost:3000",
        "null",
        f"https://127.0.0.1:{PORT}",
    ],
)
async def test_foreign_origin_is_rejected(post, token, origin):
    response = await post({"authorization": f"Bearer {token}", "origin": origin})
    assert response.status_code == 403


@pytest.mark.parametrize("origin", [f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"])
async def test_own_origin_is_accepted(post, token, origin):
    response = await post({"authorization": f"Bearer {token}", "origin": origin})
    assert response.status_code == 200


async def test_foreign_origin_without_token_gets_nothing(post):
    response = await post({"origin": "https://evil.example", "host": "evil.example"})
    assert response.status_code in (401, 403, 421)


async def test_token_never_reaches_logs_or_responses(serve, token, caplog):
    caplog.set_level(logging.DEBUG)
    bodies: list[str] = []
    async with serve() as (_app, raw):
        for headers in (
            {"authorization": f"Bearer {token}x"},
            {"authorization": f"Bearer {token}", "host": "evil.example"},
            {"authorization": f"Bearer {token}", "origin": "https://evil.example"},
            {"authorization": f"Bearer {token}"},
        ):
            response = await raw.post("/mcp", json=INIT, headers={**MCP_HEADERS, **headers})
            bodies.append(response.text + str(response.headers))
    assert caplog.records  # the checks did log something
    assert token not in caplog.text
    assert all(token not in body for body in bodies)


async def test_verifier_does_not_keep_the_token(token):
    verifier = StaticTokenVerifier(SecretStr(token))
    accepted = await verifier.verify_token(token)
    assert accepted is not None
    assert token not in accepted.model_dump_json()
    assert await verifier.verify_token(token[:-1]) is None
    assert await verifier.verify_token("") is None


@pytest.mark.parametrize(
    ("value", "message"),
    [
        (None, "is not set"),
        ("", "is not set"),
        ("short-but-random-Xy7", "too short (20 characters, minimum 32)"),
        ("ab" * 20, "too predictable"),
        ("contains spaces " + secrets.token_urlsafe(32), "printable ASCII"),
    ],
)
def test_weak_or_missing_token_is_refused(value, message):
    with pytest.raises(HttpConfigError, match=message.replace("(", r"\(").replace(")", r"\)")) as exc:
        check_token(SecretStr(value) if value is not None else None)
    if value:
        assert value not in str(exc.value)
    assert "token_urlsafe" in str(exc.value)  # says how to make one


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "10.0.0.1", "example.com"])
def test_non_loopback_host_is_refused(token, host):
    with pytest.raises(HttpConfigError, match="local only"):
        http_security(SecretStr(token), host, PORT)


def test_settings_reads_the_token_from_the_environment(monkeypatch, token):
    from ztb_mcp.config import Settings

    monkeypatch.setenv("ZTB_MCP_HTTP_TOKEN", f'"{token}"')
    settings = Settings(api_url="https://ztb.test", api_key="test-key", _env_file=None)
    assert settings.mcp_http_token is not None
    assert settings.mcp_http_token.get_secret_value() == token  # quotes stripped
    assert token not in repr(settings)


def _run_main(monkeypatch, settings, argv):
    monkeypatch.setattr(server, "load_settings", lambda *_a, **_k: settings)
    monkeypatch.setattr("sys.argv", ["ztb-mcp", *argv])

    def no_run(*args, **kwargs):
        raise AssertionError("the server must not start")

    monkeypatch.setattr(server.MCPServer, "run", no_run)
    with pytest.raises(SystemExit) as exc:
        server.main()
    return str(exc.value.code)


def test_http_transport_refuses_to_start_without_token(monkeypatch, settings):
    message = _run_main(monkeypatch, settings, ["--transport", "streamable-http"])
    assert "ZTB_MCP_HTTP_TOKEN is not set" in message


def test_http_transport_refuses_a_weak_token_without_echoing_it(monkeypatch, settings):
    weak = "weak-token-value"
    weak_settings = settings.model_copy(update={"mcp_http_token": SecretStr(weak)})
    message = _run_main(monkeypatch, weak_settings, ["--transport", "streamable-http"])
    assert "too short" in message
    assert weak not in message


def test_non_loopback_host_flag_is_rejected(monkeypatch, settings, capsys):
    message = _run_main(monkeypatch, settings, ["--transport", "streamable-http", "--host", "0.0.0.0"])
    assert message == "2"  # argparse usage error
    assert "invalid choice" in capsys.readouterr().err


def test_http_run_uses_the_checked_options(monkeypatch, settings, token):
    good = settings.model_copy(update={"mcp_http_token": SecretStr(token)})
    seen = {}

    def fake_run(self, transport="stdio", **kwargs):
        seen.update(transport=transport, **kwargs)

    monkeypatch.setattr(server, "load_settings", lambda *_a, **_k: good)
    monkeypatch.setattr("sys.argv", ["ztb-mcp", "--transport", "streamable-http", "--port", str(PORT)])
    monkeypatch.setattr(server.MCPServer, "run", fake_run)
    server.main()
    security = seen.pop("transport_security")
    assert seen == {"transport": "streamable-http", "port": PORT, "host": "127.0.0.1"}
    assert security.enable_dns_rebinding_protection
    assert security.allowed_hosts == [f"127.0.0.1:{PORT}", f"localhost:{PORT}"]
    assert security.allowed_origins == [f"http://127.0.0.1:{PORT}", f"http://localhost:{PORT}"]


def test_stdio_needs_no_token(monkeypatch, settings):
    seen = {}

    def fake_run(self, transport="stdio", **kwargs):
        seen.update(transport=transport, **kwargs)

    monkeypatch.setattr(server, "load_settings", lambda *_a, **_k: settings)
    monkeypatch.setattr("sys.argv", ["ztb-mcp"])
    monkeypatch.setattr(server.MCPServer, "run", fake_run)
    server.main()
    assert seen == {"transport": "stdio"}


def test_localhost_still_binds_the_loopback_address(token):
    options = server.http_app_options(http_security(SecretStr(token), "localhost", PORT))
    assert options["host"] == "127.0.0.1"
    assert f"localhost:{PORT}" in options["transport_security"].allowed_hosts


def test_token_whitespace_and_quotes_from_env_files_are_stripped(settings, token):
    parsed = Settings(api_url=settings.api_url, api_key="test-key", mcp_http_token=f' "{token}" \n')
    assert parsed.mcp_http_token.get_secret_value() == token
