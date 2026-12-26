import base64
import json
import time

import httpx
import pytest
import respx

from ztb_mcp.config import Settings

BASE = "https://ztb.test"


def make_jwt(exp_in: float = 3600, claims: dict | None = None) -> str:
    def b64(obj: dict) -> str:
        return base64.urlsafe_b64encode(json.dumps(obj).encode()).decode().rstrip("=")

    return f"{b64({'alg': 'none'})}.{b64({'exp': time.time() + exp_in, **(claims or {})})}.sig"


@pytest.fixture
def settings() -> Settings:
    return Settings(api_url=BASE + "/", api_key="test-key", _env_file=None)


@pytest.fixture
def api():
    """A mocked ZTB API. Login is pre-wired; add routes per test."""
    with respx.mock(base_url=BASE, assert_all_called=False) as mock:
        mock.post("/api/v3/api-key-auth/login", name="login").respond(
            json={"result": {"delegate_token": make_jwt(), "customer_name": "Acme"}}
        )
        yield mock


@pytest.fixture
def transport(api) -> httpx.AsyncBaseTransport:
    # respx patches httpx globally, so the default transport is already mocked.
    return httpx.AsyncHTTPTransport()


SITE_ID = "11111111-1111-1111-1111-111111111111"
GW_ID = "22222222-2222-2222-2222-222222222222"


@pytest.fixture
def call(settings, transport):
    """Call one tool through a real in-process MCP client; returns the CallToolResult."""
    from mcp import Client

    from ztb_mcp.server import build_server

    async def _call(name: str, args: dict | None = None):
        async with Client(build_server(settings, http_transport=transport)) as client:
            return await client.call_tool(name, args or {})

    return _call


def query(route, n: int = 0) -> dict:
    """The query params of the n-th request a respx route received."""
    return dict(route.calls[n].request.url.params)


@pytest.fixture
def no_retry_sleep(monkeypatch):
    """Client retries without the back-off delay (for tests of retried requests)."""

    async def no_sleep(_seconds):
        return None

    monkeypatch.setattr("ztb_mcp.client.asyncio.sleep", no_sleep)
