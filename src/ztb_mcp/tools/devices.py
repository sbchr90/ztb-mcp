"""Device / asset inventory tools."""

import ipaddress
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from ..shaping import ListResult, clamp_limit, clean, list_result
from ._common import (
    DEFAULT_PAGE,
    DEFAULT_PAGE_SIZE,
    READ_ONLY,
    UUID_PATTERN,
    Limit,
    OptSiteId,
    Page,
    api_get,
    seg,
)

DEVICE_FIELDS = (
    "device_id",
    "device_name",
    "ip_address",
    "mac_address",
    "category",
    "type",
    "brand",
    "model",
    "status",
    "network_name",
    "location",
    "assignment_type",
    "protection",
    "is_quarantined",
    "tags",
    "ad_users",
    "last_timestamp",
)
COMPROMISED_FIELDS = (
    "id",
    "compromised_device_name",
    "compromised_device_ip",
    "compromised_device_mac",
    "attack_type",
    "target_device_name",
    "target_device_ip",
    "target_device_ip_range",
    "ip_proto_name",
    "tcp_dport",
    "tcp_port_range",
    "count",
    "first_occurence",
    "status",
    "is_quarantined",
    "site_name",
    "site_id",
    "network_name",
    "action_taken_time",
    "action_taken_user",
    "updated_at",
)

# Live-verified: the fields /device/filters/{field}/values accepts.
FilterField = Literal[
    "category", "type", "status", "brand", "model", "location", "network_name", "protection", "tags"
]
# Live-verified: the names /device/group-by/list returns (display names, some with spaces).
GroupByField = Literal[
    "Assignment type",
    "Brand",
    "Capability",
    "Category",
    "Group",
    "Location",
    "Model",
    "Network",
    "OS Name",
    "OS Version",
    "Protection",
    "SNMP Channel",
    "Site",
    "Status",
    "Tag",
    "Type",
]
DEVICE_HINT = "Use ztb_list_devices to find valid device IDs"


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_devices(
        ctx: Context,
        search: Annotated[
            str | None, Field(description="Text to search for: name, IP or MAC address")
        ] = None,
        category: Annotated[
            str | None,
            Field(description="Exact device category, e.g. Computers (see ztb_list_device_filter_values)"),
        ] = None,
        device_type: Annotated[
            str | None,
            Field(
                description="Exact device type, e.g. 'Personal Computer' (see ztb_list_device_filter_values)"
            ),
        ] = None,
        os_name: Annotated[
            str | None, Field(description="Only devices running this operating system")
        ] = None,
        os_version: Annotated[
            str | None, Field(description="Only this OS version (use with os_name)")
        ] = None,
        page: Page = DEFAULT_PAGE,
        limit: Limit = DEFAULT_PAGE_SIZE,
    ) -> ListResult:
        """List devices (assets) discovered behind ZTB gateways: name, IP, MAC, category and type,
        vendor and model, status (active/inactive), network, protection state, quarantine flag,
        tags and when it was last seen."""
        limit = clamp_limit(limit)
        body = await api_get(
            ctx,
            "/api/v3/device",
            {
                "search": search,
                "category": category,
                "type": device_type,
                "osname": os_name,
                "osversion": os_version,
                "page": page - 1,  # 0-based in the API
                "limit": limit,
            },
        )
        return list_result(body, fields=DEVICE_FIELDS, page=page, limit=limit)

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_device(
        ctx: Context,
        device_id: Annotated[
            str, Field(pattern=UUID_PATTERN, description="Device ID (UUID), from ztb_list_devices")
        ],
    ) -> dict[str, Any]:
        """Get one device in full: network information (IP, MAC, network), location, security
        attributes (risk score, CrowdStrike posture, quarantine, protection), IP allocation and DHCP
        history, base attributes (vendor, model, OS, serial number, Purdue level, tags) and data sources."""
        body = await api_get(ctx, f"/api/v3/device/details/{seg(device_id)}", hint=DEVICE_HINT)
        device = ((body or {}).get("result") or {}).get("device") or {}
        # curated_attributes repeats the base attributes with UI metadata; keep name -> value only.
        curated = {
            a.get("display_name") or a.get("tag_name"): a.get("value")
            for a in device.pop("curated_attributes", None) or []
            if a.get("value") not in (None, "", [])
        }
        out = clean(device)
        if curated:
            out["curated_attributes"] = curated
        return out

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_device_filter_values(
        ctx: Context,
        field: Annotated[FilterField, Field(description="The device field to list values for")],
        limit: Annotated[int, Field(ge=1, le=200, description="Maximum values to return")] = 100,
    ) -> dict[str, Any]:
        """List the distinct values a device field has in this tenant, e.g. all categories or
        types. Use it to get exact values for ztb_list_devices filters."""
        body = await api_get(ctx, f"/api/v3/device/filters/{seg(field)}/values", {"limit": limit, "page": 0})
        result = (body or {}).get("result") or {}
        return {"field": field, "count": result.get("count"), "values": result.get("values") or []}

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_summarize_devices(
        ctx: Context,
        group_by: Annotated[GroupByField, Field(description="Count devices per value of this field")],
        category: Annotated[str | None, Field(description="Only devices in this exact category")] = None,
        device_type: Annotated[str | None, Field(description="Only devices of this exact type")] = None,
        top: Annotated[int, Field(ge=1, le=100, description="Return the N largest groups")] = 20,
        days: Annotated[int, Field(ge=1, le=90, description="Only devices seen in the last N days")] = 7,
    ) -> dict[str, Any]:
        """Count devices grouped by a field (OS, vendor, category, network, site, tag, status,
        ...), largest groups first. Use it for questions like "how many Windows devices?" or
        "which vendors are on the network?"."""
        body = await api_get(
            ctx,
            f"/api/v3/device/group-by/{seg(group_by)}",
            {
                "category": category,
                "type": device_type,
                "top": top,
                "interval": days,
                "sortdir": "desc",
            },
        )
        rows = ((body or {}).get("result") or {}).get("rows") or []
        groups = [{"name": r.get("name"), "count": r.get("count")} for r in rows]
        # The API's own "count" field disagrees with the rows it returns, so count here.
        return {
            "group_by": group_by,
            "days": days,
            "group_count": len(groups),
            "device_count": sum(g["count"] or 0 for g in groups),
            "groups": groups,
        }

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_compromised_devices(
        ctx: Context,
        site_id: OptSiteId = None,
        search: Annotated[str | None, Field(description="Text to search for")] = None,
        page: Page = DEFAULT_PAGE,
        limit: Limit = DEFAULT_PAGE_SIZE,
    ) -> ListResult:
        """List devices flagged as compromised (active threats): the attacking device, attack
        type, the target device and port, how often it happened, and whether it was quarantined."""
        limit = clamp_limit(limit)
        body = await api_get(
            ctx,
            "/api/v2/compromised-device/get/Active",  # the only tab value the API accepts
            {"siteId": site_id, "search": search, "page": page - 1, "limit": limit},
        )
        return list_result(body, fields=COMPROMISED_FIELDS, page=page, limit=limit)

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_device_attributes(
        ctx: Context,
        device_ip: Annotated[str, Field(description="Device IP address, e.g. 10.0.0.1")],
    ) -> dict[str, Any]:
        """Get the discovered attributes for a device IP (mDNS service discovery data, network
        and site). Returns an empty list when ZTB has no attributes for that IP."""
        try:
            ip = str(ipaddress.ip_address(device_ip.strip()))
        except ValueError as exc:
            raise ToolError(f"{device_ip!r} is not a valid IP address") from exc
        body = await api_get(ctx, f"/api/v2/device-attributes/device_ip/{seg(ip)}")
        rows = (body or {}).get("result") if isinstance(body, dict) else body
        return {"device_ip": ip, "attributes": clean(rows) or []}
