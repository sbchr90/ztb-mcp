"""Site tools."""

from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from pydantic import Field

from ..shaping import ListResult, clamp_limit, clean, list_result
from ._common import (
    DEFAULT_PAGE,
    DEFAULT_PAGE_SIZE,
    READ_ONLY,
    UUID_PATTERN,
    Limit,
    Page,
    SiteId,
    api_get,
    api_get_section,
    gather,
    require_one,
    section_report,
    seg,
)

SITE_LIST_FIELDS = (
    "id",
    "name",
    "display_name",
    "gateway_type",
    "site_status",
    "site_type",
    "public_ip",
    "location_id",
    "clusters",
)
NOT_FOUND_HINT = "Use ztb_list_sites to find valid site IDs and names"


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_sites(
        ctx: Context,
        search: Annotated[str | None, Field(description="Filter by text in the site name")] = None,
        gateway_type: Annotated[
            Literal["access", "isolation"] | None,
            Field(description="Only sites whose gateways run in this mode"),
        ] = None,
        page: Page = DEFAULT_PAGE,
        limit: Limit = DEFAULT_PAGE_SIZE,
    ) -> ListResult:
        """List ZTB sites (branch locations) with their ID, name, gateway mode, status and clusters.

        Use this to find a site's ID, which most other ZTB tools need as `site_id`.
        Each site lists its clusters by `cluster_id`; gateways belong to clusters.
        """
        limit = clamp_limit(limit)
        body = await api_get(
            ctx,
            "/api/v2/Site/",
            # The ZTB API counts pages from 0.
            {"search": search, "gatewayType": gateway_type, "page": page - 1, "limit": limit},
        )
        return list_result(body, fields=SITE_LIST_FIELDS, page=page, limit=limit)

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_site(
        ctx: Context,
        site_id: Annotated[
            str | None, Field(pattern=UUID_PATTERN, description="Site ID (UUID), from ztb_list_sites")
        ] = None,
        site_name: Annotated[
            str | None, Field(description="Exact site name, as an alternative to site_id")
        ] = None,
    ) -> dict[str, Any]:
        """Get one site in detail: settings, plus each cluster with its gateways, health colors,
        software versions, VRRP/BGP state and VLAN count.

        Give either site_id or site_name. Good starting point for "is this branch healthy?".
        """
        key, value = require_one(site_id=site_id, site_name=site_name)
        if key == "site_name":
            by_name = await api_get(ctx, f"/api/v2/Site/siteByName/{seg(value)}", hint=NOT_FOUND_HINT)
            value = (by_name.get("result") or by_name).get("id")
        detail, overview = await gather(
            api_get(ctx, f"/api/v2/Site/siteByID/{seg(value)}", hint=NOT_FOUND_HINT),
            api_get_section(ctx, f"/api/v2/Site/siteByID/{seg(value)}/overview"),
        )
        settings = detail.get("result") or detail
        summary = (overview.body or {}).get("result") or {}
        # The overview is the richer view; add the settings it doesn't include.
        merged = {
            k: v for k, v in settings.items() if k not in summary and k not in ("createdAt", "updatedAt")
        }
        merged.update(summary)
        return {**clean(merged), **section_report({"overview": overview})}

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_site_sublocations(ctx: Context, site_id: SiteId) -> dict[str, Any]:
        """List the ZIA sub-locations synced for a site."""
        body = await api_get(ctx, f"/api/v2/Site/{seg(site_id)}/sublocations", hint=NOT_FOUND_HINT)
        rows = body.get("sublocations") if isinstance(body, dict) and "sublocations" in body else body
        return {"site_id": site_id, "sublocations": clean(rows) or []}
