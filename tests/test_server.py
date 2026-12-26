"""End-to-end: a real MCP client talking to our server in-process, with the ZTB API mocked."""

import json
import re

from mcp import Client

from tests.conftest import make_jwt
from ztb_mcp.client import tenant_ref_for
from ztb_mcp.server import build_server


async def test_check_connection(settings, transport):
    async with Client(build_server(settings, http_transport=transport)) as client:
        result = await client.call_tool("ztb_check_connection", {})
    assert not result.is_error
    out = result.structured_content
    assert out["connected"] is True and out["customer_name"] == "Acme"
    # the test token has no customer_id claim, so the name is the fallback
    assert out["tenant_ref_source"] == "customer_name"
    assert re.fullmatch(r"t_[0-9a-f]{16}", out["tenant_ref"])


async def test_tenant_ref_comes_from_the_customer_id_claim(settings, api, transport):
    token = make_jwt(claims={"customer_id": "1234567", "customer_name": "Acme"})
    api["login"].respond(json={"result": {"delegate_token": token, "customer_name": "Acme"}})
    async with Client(build_server(settings, http_transport=transport)) as client:
        out = (await client.call_tool("ztb_check_connection", {})).structured_content
    assert out["tenant_ref_source"] == "customer_id"
    assert out["tenant_ref"] == tenant_ref_for("https://ztb.test", "1234567")
    assert "1234567" not in json.dumps(out)  # opaque: the customer ID itself is never returned
    # stable for the same tenant, different for another host or customer
    assert tenant_ref_for("https://ZTB.test/", "1234567") == out["tenant_ref"]
    assert tenant_ref_for("https://other.test", "1234567") != out["tenant_ref"]
    assert tenant_ref_for("https://ztb.test", "7654321") != out["tenant_ref"]


async def test_check_connection_reports_login_failure(settings, api, transport):
    api["login"].respond(403, json={"message": "invalid api key"})
    async with Client(build_server(settings, http_transport=transport)) as client:
        result = await client.call_tool("ztb_check_connection", {})
    assert result.is_error
    assert "invalid api key" in result.content[0].text


async def test_all_tools_are_read_only(settings, transport):
    async with Client(build_server(settings, http_transport=transport)) as client:
        tools = (await client.list_tools()).tools
    assert tools
    for tool in tools:
        assert tool.name.startswith("ztb_")
        assert tool.annotations and tool.annotations.read_only_hint is True
