"""End-to-end: a real MCP client talking to our server in-process, with the ZTB API mocked."""

from mcp import Client

from ztb_mcp.server import build_server


async def test_check_connection(settings, transport):
    async with Client(build_server(settings, http_transport=transport)) as client:
        result = await client.call_tool("ztb_check_connection", {})
    assert not result.is_error
    assert result.structured_content == {"connected": True, "customer_name": "Acme"}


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
