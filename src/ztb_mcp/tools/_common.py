"""Helpers shared by all tool modules."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable
from dataclasses import dataclass
from typing import Annotated, Any
from urllib.parse import quote

from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from ..client import ZTBClient, ZTBError
from ..shaping import DEFAULT_LIMIT, MAX_LIMIT, extract_rows

# Every v1 tool only reads data from the ZTB API.
READ_ONLY = ToolAnnotations(read_only_hint=True, idempotent_hint=True, open_world_hint=True)

# ---- reusable parameter types (the descriptions are what the LLM sees) -----------------------

UUID_PATTERN = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"

SiteId = Annotated[str, Field(pattern=UUID_PATTERN, description="Site ID (UUID), from ztb_list_sites")]
OptSiteId = Annotated[
    str | None, Field(pattern=UUID_PATTERN, description="Only this site (site ID UUID, from ztb_list_sites)")
]
GatewayId = Annotated[
    str, Field(pattern=UUID_PATTERN, description="Gateway ID (UUID), from ztb_list_gateways")
]
ClusterId = Annotated[
    int,
    Field(ge=1, description="Cluster ID (integer), from ztb_list_sites, ztb_get_site or ztb_list_gateways"),
]
Page = Annotated[int, Field(ge=1, description="Page number, starting at 1")]
Limit = Annotated[int, Field(ge=1, le=MAX_LIMIT, description=f"Results per page (max {MAX_LIMIT})")]
DEFAULT_PAGE = 1
DEFAULT_PAGE_SIZE = DEFAULT_LIMIT


@dataclass
class AppContext:
    """State created once at server startup (see server.lifespan) and shared by all tools."""

    client: ZTBClient


def get_client(ctx: Context) -> ZTBClient:
    app: AppContext = ctx.request_context.lifespan_context
    return app.client


def seg(value: object) -> str:
    """Encode a value for use as one URL path segment, so it can't add path components."""
    return quote(str(value), safe="")


def _tool_error(exc: ZTBError, hint: str) -> ToolError:
    message = str(exc)
    if exc.status in (400, 404) and hint:
        message += f". {hint}"
    return ToolError(message)


async def api_get(ctx: Context, path: str, params: dict[str, Any] | None = None, *, hint: str = "") -> Any:
    """GET from the ZTB API, turning API failures into MCP tool errors the LLM can act on."""
    try:
        return await get_client(ctx).get(path, params)
    except ZTBError as exc:
        raise _tool_error(exc, hint) from exc


async def api_get_optional(ctx: Context, path: str, params: dict[str, Any] | None = None) -> Any | None:
    """GET that returns None when ZTB reports the thing as absent or not configured.

    ZTB signals "nothing configured" inconsistently: HTTP 404, HTTP 400 ("No bgp config found"),
    or a 200 envelope with statusCode 204. Other errors still raise.
    """
    try:
        body = await get_client(ctx).get(path, params)
    except ZTBError as exc:
        if exc.status == 404 or (exc.status == 400 and "no " in exc.message.lower()):
            return None
        raise _tool_error(exc, "") from exc
    if isinstance(body, dict) and body.get("statusCode") == 204:
        return None
    return body


async def gather(*calls: Awaitable[Any]) -> list[Any]:
    """Run independent API calls concurrently."""
    return list(await asyncio.gather(*calls))


async def cluster_sites(ctx: Context) -> dict[int, dict[str, Any]]:
    """Map cluster_id -> {site_id, site_name, gateway_type}. Gateways only carry a cluster_id."""
    body = await api_get(ctx, "/api/v2/Site/", {"page": 0, "limit": MAX_LIMIT})
    index: dict[int, dict[str, Any]] = {}
    for site in extract_rows(body)[0]:
        for cluster in site.get("clusters") or []:
            if cluster.get("cluster_id") is not None:
                index[cluster["cluster_id"]] = {
                    "site_id": site.get("id"),
                    "site_name": site.get("name"),
                    "gateway_type": site.get("gateway_type"),
                }
    return index


def require_one(**named: Any) -> tuple[str, Any]:
    """Exactly one of the given arguments must be set; returns (name, value)."""
    given = [(k, v) for k, v in named.items() if v not in (None, "")]
    if len(given) != 1:
        raise ToolError(f"Provide exactly one of: {', '.join(named)}")
    return given[0]
