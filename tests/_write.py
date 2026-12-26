"""Helpers for the write tool tests (tests/test_write_<group>.py)."""

import json

from mcp import Client
from mcp.types import ElicitResult

from ztb_mcp.server import build_server
from ztb_mcp.tools.write import resolve


def prompt(action: str = "accept", confirm: bool = True):
    """An elicitation callback that records each question and answers it."""

    async def callback(_context, params):
        callback.messages.append(params.message)
        if action == "accept":
            return ElicitResult(action="accept", content={"confirm": confirm})
        return ElicitResult(action=action)

    callback.messages = []
    return callback


async def call(settings, transport, group, name, args, *, elicitation=None, mode="auto"):
    server = build_server(settings, http_transport=transport, write_tools=resolve(group))
    async with Client(server, elicitation_callback=elicitation, mode=mode) as client:
        return await client.call_tool(name, args)


async def tool_schemas(settings, transport, group):
    server = build_server(settings, http_transport=transport, write_tools=resolve(group))
    async with Client(server) as client:
        return {t.name: t for t in (await client.list_tools()).tools if not t.annotations.read_only_hint}


def sent(route, n: int = 0):
    """The JSON body of the n-th request a route received."""
    return json.loads(route.calls[n].request.content)


def other_writes(api):
    """Catch-all for any changing request no test route expected. Add it after the test's routes."""
    return api.route(
        method__in=["POST", "PUT", "PATCH", "DELETE"], path__regex=r"^/api/v[23]/(?!api-key-auth)"
    ).respond(json={})


def text(result) -> str:
    return result.content[0].text if result.content else ""
