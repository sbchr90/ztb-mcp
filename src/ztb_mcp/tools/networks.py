"""Network (VLAN) tools.

The ZTB API calls a site's VLANs and LAN/WAN segments "networks". Live-verified shapes:
- `GET /api/v2/Network/?siteId=&page=&limit=` is 0-based and its `count` is the site's total. Filtering
  by `cluster_id=` returns no rows at all, so the list is always read by `siteId` and filtered by
  cluster locally (rows carry `cluster_id`).
- In the list, `interface` holds interface **names** (`ge2`, or `ge2,ge3` with one per gateway, in the
  order of `gateway_id`). `GET /api/v2/Network/get/{id}` has `interface` as interface **IDs** and no
  `gateway_id`, so the get tool adds both from the list row.
- `tag` is the VLAN ID and `subnet` the prefix length, both as digit strings; `ip_range` is the
  network address.
- WAN and HA networks are listed too (zones `WAN Zone`, `HA Zone`, `HA Data Zone`).
"""

from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from ..shaping import clamp_limit, clean, compact, extract_rows, redact
from ._common import (
    DEFAULT_PAGE,
    DEFAULT_PAGE_SIZE,
    READ_ONLY,
    Limit,
    Page,
    SiteId,
    api_get,
    cluster_index,
    fetch_all,
    seg,
)

NETWORK_ID_PATTERN = r"^[A-Za-z0-9_-]{1,64}$"
NETWORK_PAGE_SIZE = 200
MAX_NETWORK_PAGES = 20
NETWORK_HINT = "Use ztb_list_networks to find valid network IDs"
# Zones of the built-in WAN and HA networks (case-insensitive): never LAN networks.
NON_LAN_ZONES = frozenset({"wan zone", "ha zone", "ha data zone"})
NETWORK_LIST_FIELDS = (
    "id",
    "name",
    "display_name",
    "cluster_id",
    "gateway_id",
    "interface",
    "zone",
    "vlan_id",
    "ip_range",
    "prefix_length",
    "default_gateway",
    "dhcp_service",
    "dhcp_range",
    "per_network_dns",
    "current_state",
    "enforcement_on",
    "status",
    "nat",
    "max_devices",
    "vrrp_enabled",
    "description",
)

NetworkId = Annotated[
    str, Field(pattern=NETWORK_ID_PATTERN, description="Network (VLAN) ID, from ztb_list_networks")
]


def digits_to_int(value: Any) -> Any:
    """ "24" -> 24; anything that isn't a digit string is returned unchanged."""
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return value


def cluster_int(record: dict[str, Any]) -> int | None:
    value = record.get("cluster_id")
    if isinstance(value, int) and not isinstance(value, bool):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def is_lan(record: dict[str, Any]) -> bool:
    """False for WAN and HA networks (by zone, or a WAN next hop)."""
    zone = str(record.get("zone") or "").strip().casefold()
    return zone not in NON_LAN_ZONES and not record.get("wan_nexthop_ip")


def shape_network(row: dict[str, Any]) -> dict[str, Any]:
    """A list row with `tag` as `vlan_id` and `subnet` as `prefix_length` (ints where they are digits)."""
    item = redact(row)
    item = {
        **item,
        "vlan_id": digits_to_int(item.get("tag")),
        "prefix_length": digits_to_int(item.get("subnet")),
    }
    return compact({k: item.get(k) for k in NETWORK_LIST_FIELDS})


async def site_networks(ctx: Context, site_id: str, *, until: Any = None, search: str | None = None) -> Any:
    """Every network row of a site (Fetched), read by siteId (the cluster_id filter returns nothing)."""
    params: dict[str, Any] = {"siteId": site_id}
    if search:
        params["search"] = search
    return await fetch_all(
        ctx,
        "/api/v2/Network/",
        params,
        key="id",
        size=NETWORK_PAGE_SIZE,
        max_pages=MAX_NETWORK_PAGES,
        until=until,
        hint="Use ztb_list_sites to find valid site IDs",
    )


async def network_row(ctx: Context, network: dict[str, Any]) -> tuple[dict[str, Any] | None, str | None]:
    """(the network's row in its site's network list, None) or (None, why it wasn't found).

    Only the list row has `gateway_id` and interface names. The cluster is mapped to its site with
    the site index, and that site's list is paged until the row turns up.
    """
    wanted = str(network.get("id"))
    index = await cluster_index(ctx)
    cid = cluster_int(network)
    site = index.sites.get(cid) if cid is not None else None
    if site is None:
        detail = f"the site of cluster {network.get('cluster_id')} could not be determined"
        if not index.complete:
            detail += f" (site index incomplete: {index.reason})"
        return None, detail

    def found(rows: list[Any]) -> bool:
        return any(isinstance(r, dict) and str(r.get("id")) == wanted for r in rows)

    fetched = await site_networks(ctx, site["site_id"], until=found)
    row = next((r for r in fetched.rows if isinstance(r, dict) and str(r.get("id")) == wanted), None)
    if row is not None:
        return row, None
    return None, "not in the site's network list" + ("" if fetched.complete else f" ({fetched.reason})")


async def get_network(ctx: Context, network_id: str) -> dict[str, Any]:
    """The raw stored network (GET by ID). Unknown IDs are a tool error."""
    body = await api_get(ctx, f"/api/v2/Network/get/{seg(network_id)}", hint=NETWORK_HINT)
    network = body.get("result") if isinstance(body, dict) and "result" in body else body
    if not isinstance(network, dict) or not network.get("id"):
        raise ToolError(f"Network {network_id} not found. {NETWORK_HINT}")
    return network


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_networks(
        ctx: Context,
        site_id: SiteId,
        cluster_id: Annotated[
            int | None, Field(ge=1, description="Only networks of this cluster (from ztb_get_site)")
        ] = None,
        search: Annotated[str | None, Field(max_length=100, description="Text to search for")] = None,
        page: Page = DEFAULT_PAGE,
        limit: Limit = DEFAULT_PAGE_SIZE,
    ) -> dict[str, Any]:
        """List a site's networks (VLANs and LAN/WAN/HA segments): VLAN ID, address range and prefix
        length, default gateway, zone, interface names, gateway IDs, DHCP service, enforcement state
        (current_state, enforcement_on) and provisioning status. Network IDs feed ztb_get_network.
        With cluster_id the site's whole list is read and filtered locally."""
        limit = clamp_limit(limit)
        if cluster_id is None:
            params: dict[str, Any] = {"siteId": site_id, "page": page - 1, "limit": limit}  # 0-based
            if search:
                params["search"] = search
            body = await api_get(ctx, "/api/v2/Network/", params, hint="Use ztb_list_sites")
            rows, count = extract_rows(body)
            items = [shape_network(r) for r in rows if isinstance(r, dict)]
            has_more = page * limit < count if count is not None else len(rows) >= limit
            return {"items": items, "count": count, "page": page, "limit": limit, "has_more": has_more}
        fetched = await site_networks(ctx, site_id, search=search)
        rows = [r for r in fetched.rows if isinstance(r, dict) and cluster_int(r) == cluster_id]
        start = (page - 1) * limit
        out: dict[str, Any] = {
            "items": [shape_network(r) for r in rows[start : start + limit]],
            "count": len(rows),
            "page": page,
            "limit": limit,
            "has_more": start + limit < len(rows),
            "complete": fetched.complete,
        }
        if not fetched.complete:
            out["warnings"] = [f"the site's network list could not be read completely ({fetched.reason})"]
        return out

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_network(ctx: Context, network_id: NetworkId) -> dict[str, Any]:
        """Get one network (VLAN) in full: zone, VLAN ID, address range, default gateway, DHCP and
        DNS settings, VRRP, NAT, enforcement state, plus its interface names and gateway IDs (from
        the site's network list). ID from ztb_list_networks."""
        network = await get_network(ctx, network_id)
        row, problem = await network_row(ctx, network)
        out = clean(network)
        if "interface" in out:
            out["interface_ids"] = out.pop("interface")  # the GET by ID lists interface IDs
        out["vlan_id"] = digits_to_int(network.get("tag"))
        out["prefix_length"] = digits_to_int(network.get("subnet"))
        if row is not None:
            for key in ("interface", "gateway_id", "site_name", "site_display_name"):
                if row.get(key) not in (None, ""):
                    out[key] = row[key]
        else:
            out["warnings"] = [f"interface names and gateway IDs are missing: the network is {problem}"]
        return compact(out)
