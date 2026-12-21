from pathlib import Path

import httpx
import pytest

from tests.conftest import make_jwt
from ztb_mcp.client import ZTBClient, ZTBError


async def test_login_is_lazy_and_cached(settings, api):
    route = api.get("/api/v2/Site/").respond(json={"result": {"count": 0, "rows": []}})
    async with ZTBClient(settings) as client:
        await client.get("/api/v2/Site/")
        await client.get("/api/v2/Site/")
    assert api["login"].call_count == 1
    assert route.call_count == 2
    assert route.calls[0].request.headers["authorization"].startswith("Bearer ey")
    assert client.customer_name == "Acme"


async def test_login_sends_api_key(settings, api):
    async with ZTBClient(settings) as client:
        await client.login()
    assert api["login"].calls[0].request.content == b'{"api_key":"test-key"}'


async def test_expiring_token_is_refreshed(settings, api):
    api["login"].respond(json={"result": {"delegate_token": make_jwt(exp_in=10)}})
    api.get("/x").respond(json={})
    async with ZTBClient(settings) as client:
        await client.get("/x")
        await client.get("/x")
    assert api["login"].call_count == 2  # token expires within the refresh margin


async def test_401_triggers_one_relogin(settings, api):
    api.get("/x").mock(side_effect=[httpx.Response(401), httpx.Response(200, json={"ok": True})])
    async with ZTBClient(settings) as client:
        assert await client.get("/x") == {"ok": True}
    assert api["login"].call_count == 2


async def test_retries_transient_errors(settings, api, monkeypatch):
    monkeypatch.setattr("ztb_mcp.client.asyncio.sleep", _no_sleep)
    api.get("/x").mock(side_effect=[httpx.Response(503), httpx.Response(200, json={"ok": 1})])
    async with ZTBClient(settings) as client:
        assert await client.get("/x") == {"ok": 1}


async def test_http_error_becomes_ztberror(settings, api):
    api.get("/x").respond(404, json={"message": "site not found"})
    async with ZTBClient(settings) as client:
        with pytest.raises(ZTBError) as info:
            await client.get("/x")
    assert info.value.status == 404
    assert "site not found" in str(info.value)


async def test_error_inside_200_envelope(settings, api):
    api.get("/x").respond(json={"statusCode": 400, "message": "bad filter"})
    async with ZTBClient(settings) as client:
        with pytest.raises(ZTBError, match="bad filter"):
            await client.get("/x")


async def test_failed_login_does_not_leak_key(settings, api):
    api["login"].respond(403, json={"message": "invalid api key"})
    async with ZTBClient(settings) as client:
        with pytest.raises(ZTBError) as info:
            await client.get("/x")
    assert "test-key" not in str(info.value)
    assert info.value.status == 403


async def test_none_params_are_dropped(settings, api):
    route = api.get("/x").respond(json={})
    async with ZTBClient(settings) as client:
        await client.get("/x", {"search": None, "page": 1})
    assert str(route.calls[0].request.url.query, "ascii") == "page=1"


async def _no_sleep(_seconds):
    return None


def test_tls_uses_os_trust_store_by_default(settings):
    import truststore

    from ztb_mcp.client import tls_verify

    assert isinstance(tls_verify(settings), truststore.SSLContext)
    assert tls_verify(settings.model_copy(update={"verify_tls": False})) is False


def test_tls_custom_ca_bundle(settings):
    import ssl

    import certifi

    from ztb_mcp.client import tls_verify

    ctx = tls_verify(settings.model_copy(update={"ca_bundle": certifi.where()}))
    assert isinstance(ctx, ssl.SSLContext) and ctx.verify_mode == ssl.CERT_REQUIRED
    assert ctx.cert_store_stats()["x509_ca"] > 0


def test_tls_ca_bundle_adds_to_default_store(settings, tmp_path, monkeypatch):
    """The extra CA is trusted on top of the default store, not instead of it."""
    import ssl

    import certifi

    from ztb_mcp.client import tls_verify

    # Make the "default store" a known, non-empty bundle and the extra CA a single cert from it.
    monkeypatch.setenv("SSL_CERT_FILE", certifi.where())
    pem = Path(certifi.where()).read_text()
    first = pem[: pem.index("-----END CERTIFICATE-----") + len("-----END CERTIFICATE-----")]
    first = first[first.index("-----BEGIN CERTIFICATE-----") :]
    extra = tmp_path / "extra.pem"
    extra.write_text(first + "\n")

    only_extra = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    only_extra.load_verify_locations(cafile=extra)
    assert only_extra.cert_store_stats()["x509_ca"] == 1

    ctx = tls_verify(settings.model_copy(update={"ca_bundle": str(extra)}))
    assert ctx.cert_store_stats()["x509_ca"] > 1
    # Inspection roots often lack a critical basicConstraints, which strict mode rejects.
    assert not ctx.verify_flags & ssl.VERIFY_X509_STRICT
    assert ctx.verify_mode == ssl.CERT_REQUIRED and ctx.check_hostname
