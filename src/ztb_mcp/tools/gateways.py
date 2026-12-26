"""Gateway, cluster and appliance inventory tools.

Interface speed tests (live-verified shape): a WAN interface that ran one has `if_stats`
`download_speed`, `upload_speed` and `server_url` of the last test, and `isp_speedtest_history`, a
dict keyed by ISO timestamp. `isp_speedtest_pending_at` was never seen; absent means none pending.
"""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from ..shaping import ListResult, clamp_limit, clean, compact, extract_rows, list_result, pick, redact
from ._common import (
    DEFAULT_PAGE,
    DEFAULT_PAGE_SIZE,
    READ_ONLY,
    UUID_PATTERN,
    GatewayId,
    Limit,
    OptSiteId,
    Page,
    api_get,
    cluster_index,
    gather,
    require_one,
    seg,
)

GATEWAY_LIST_FIELDS = (
    "gateway_id",
    "gateway_name",
    "display_name",
    "site_id",
    "site_name",
    "cluster_id",
    "gateway_type",
    "health_color",
    "operational_state",
    "vrrp_state",
    "running_version",
    "desired_version",
    "public_ip",
    "gateway_ip_address",
    "last_poll_updated",
    "error",
)
INTERFACE_FIELDS = (
    "name",
    "interface_type",
    "admin_state",
    "operational_state",
    "description",
    "ip",
    "subnet",
    "netmask",
    "nexthop",
    "mac",
    "if_speed",
    "if_duplex",
    "if_mtu",
    "bonding_parent",
)
APPLIANCE_FIELDS = (
    "sn",
    "model_type",
    "mac",
    "site_name",
    "site_id",
    "gw_display_name",
    "gw_running_version",
    "gw_operational_state",
    "location_name",
    "location_country",
    "template_name",
    "sync_status",
    "sync_status_message",
    "source",
    "created_at",
)
GATEWAY_HINT = "Use ztb_list_gateways to find valid gateway IDs and names"

GatewayType = Literal["isolation", "access", "application", "service_edge"]


SPEED_TEST_WINDOW = timedelta(hours=24)


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        when = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    return when if when.tzinfo else when.replace(tzinfo=UTC)


def speed_test_info(iface: dict[str, Any], now: datetime | None = None) -> dict[str, Any] | None:
    """{last: {download_speed, upload_speed, server_url, at}, tests_last_24h, pending_at} of an
    interface, or None if it has no speed test data. `at` is the newest history entry's time."""
    stats = iface.get("if_stats") if isinstance(iface.get("if_stats"), dict) else {}
    history = stats.get("isp_speedtest_history")
    history = history if isinstance(history, dict) else {}
    pending = stats.get("isp_speedtest_pending_at") or iface.get("isp_speedtest_pending_at") or None
    last = {k: stats[k] for k in ("download_speed", "upload_speed", "server_url") if k in stats}
    if not (history or last or pending):
        return None
    now = now or datetime.now(UTC)
    times = [(t, key) for key in history if (t := _parse_time(key)) is not None]
    if times:
        last["at"] = max(times)[1]
    # A history key that isn't a readable time counts as recent: the speed test tool's daily-limit
    # check must not let a test through because a time format changed.
    unreadable = len(history) - len(times)
    recent = sum(1 for t, _ in times if now - t <= SPEED_TEST_WINDOW) + unreadable
    out: dict[str, Any] = {"last": last or None, "tests_last_24h": recent, "pending_at": pending}
    if unreadable:
        out["unreadable_history_entries"] = unreadable
    return out


def _site_of(sites: dict[int, dict[str, Any]], gateway: dict[str, Any]) -> dict[str, Any]:
    site = sites.get(gateway.get("cluster_id")) or {}
    return {"site_id": site.get("site_id"), "site_name": site.get("site_name")}


async def _cluster_by_id(ctx: Context, cluster_id: int) -> tuple[dict[str, Any], str, str]:
    """(site, cluster_name, site_name) of a cluster ID, via the site index and the site overview.

    There is no cluster-by-ID endpoint: the site list maps the cluster to its site, the site
    overview gives the cluster's name, and clusterByName then returns its configuration.
    """
    index = await cluster_index(ctx)
    if cluster_id in index.conflicts:
        raise ToolError(f"Cluster {cluster_id} is listed under more than one site; use ztb_get_site.")
    site = index.sites.get(cluster_id)
    if site is None:
        detail = "" if index.complete else f" (the site index is incomplete: {index.reason})"
        raise ToolError(f"Cluster {cluster_id} not found{detail}. Use ztb_list_sites or ztb_list_gateways.")
    overview = await api_get(
        ctx, f"/api/v2/Site/siteByID/{seg(site['site_id'])}/overview", hint="Use ztb_list_sites"
    )
    clusters = ((overview or {}).get("result") or {}).get("clusters") or []
    names = [c.get("cluster_name") for c in clusters if c.get("cluster_id") == cluster_id]
    if len(names) != 1 or not names[0] or not site.get("site_name"):
        raise ToolError(f"Cluster {cluster_id} is not in its site's overview; use ztb_get_site.")
    return site, names[0], site["site_name"]


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_gateways(
        ctx: Context,
        site_id: OptSiteId = None,
        gateway_type: Annotated[GatewayType | None, Field(description="Only gateways of this type")] = None,
        search: Annotated[str | None, Field(description="Filter by text in the gateway name")] = None,
        page: Page = DEFAULT_PAGE,
        limit: Limit = DEFAULT_PAGE_SIZE,
    ) -> ListResult:
        """List gateways (ZTB appliances or VMs) with health color, operational and VRRP state,
        software version, IPs, and the site and cluster they belong to.

        health_color is green/yellow/red. vrrp_state shows which gateway of an HA pair is master.
        """
        limit = clamp_limit(limit)
        body, index = await gather(
            api_get(
                ctx,
                "/api/v2/Gateway/",
                {
                    "siteID": site_id,
                    "gateway_type": gateway_type,
                    "search": search,
                    "page": page - 1,  # 0-based in the API
                    "limit": limit,
                },
            ),
            cluster_index(ctx),
        )
        rows, count = extract_rows(body)
        # Gateways only carry a cluster_id; add the site they belong to.
        rows = [{**row, **_site_of(index.sites, row)} for row in rows]
        result = list_result(body, fields=GATEWAY_LIST_FIELDS, page=page, limit=limit, rows=rows, count=count)
        warnings = index.warnings()
        if warnings:
            result["warnings"] = warnings
        return result

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_gateway(
        ctx: Context,
        gateway_id: Annotated[
            str | None, Field(pattern=UUID_PATTERN, description="Gateway ID (UUID), from ztb_list_gateways")
        ] = None,
        gateway_name: Annotated[
            str | None, Field(description="Exact gateway name, instead of gateway_id")
        ] = None,
    ) -> dict[str, Any]:
        """Get one gateway in full: states, versions, IPs, software image status, capabilities,
        last poll time and any error. Give either gateway_id or gateway_name."""
        key, value = require_one(gateway_id=gateway_id, gateway_name=gateway_name)
        kind = "id" if key == "gateway_id" else "name"
        body = await api_get(ctx, f"/api/v3/Gateway/{kind}/{seg(value)}", hint=GATEWAY_HINT)
        return clean(body.get("result") or body)

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_gateway_interfaces(
        ctx: Context,
        gateway_id: GatewayId,
        interface_type: Annotated[
            str | None,
            Field(
                description="Only this interface type, e.g. wan, lan, ha, ha-data, management, zia_dtls, zpa"
            ),
        ] = None,
    ) -> dict[str, Any]:
        """List a gateway's network interfaces with ID, type (wan/lan/ha/...), admin and operational
        state (up/down), IP, MAC, speed and byte counters, and for WAN interfaces the last ISP
        speed test (speed_test: last result, tests in the last 24 h, pending)."""
        body = await api_get(ctx, "/api/v2/Gateway/interfaces", {"gatewayId": gateway_id}, hint=GATEWAY_HINT)
        gateways = body if isinstance(body, list) else []
        interfaces = []
        for gw in gateways:
            for iface in gw.get("interfaces") or []:
                if interface_type and iface.get("interface_type") != interface_type:
                    continue
                item = pick(redact(iface), INTERFACE_FIELDS)
                stats = iface.get("if_stats") or {}
                for key in ("rx_bytes", "tx_bytes"):
                    if key in stats:
                        item[key] = stats[key]
                if iface.get("id"):
                    item["id"] = iface["id"]
                speed = speed_test_info(iface)
                if speed is not None:
                    item["speed_test"] = redact(speed)
                interfaces.append(compact(item))
        name = gateways[0].get("gateway_name") if gateways else None
        return {
            "gateway_id": gateway_id,
            "gateway_name": name,
            "count": len(interfaces),
            "interfaces": interfaces,
        }

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_gateway_releases(
        ctx: Context,
        limit: Annotated[
            int, Field(ge=1, le=100, description="How many releases to return, newest first")
        ] = 10,
    ) -> dict[str, Any]:
        """List available ZTB gateway software releases (version and release date), newest first.
        Compare with running_version from ztb_list_gateways to see which gateways are behind."""
        body = await api_get(ctx, "/api/v2/Gateway/releases")
        releases = sorted(body.get("result") or [], key=lambda r: r.get("release_date") or "", reverse=True)
        return {
            "total": len(releases),
            "releases": [compact(pick(r, ("version_number", "release_date"))) for r in releases[:limit]],
        }

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_cluster(
        ctx: Context,
        cluster_id: Annotated[
            int | None,
            Field(ge=1, description="Cluster ID (integer), from ztb_list_sites or ztb_list_gateways"),
        ] = None,
        cluster_name: Annotated[
            str | None,
            Field(description="Cluster name, from ztb_get_site (clusters[].cluster_name); needs site_name"),
        ] = None,
        site_name: Annotated[
            str | None, Field(description="Name of the site the cluster belongs to (with cluster_name)")
        ] = None,
    ) -> dict[str, Any]:
        """Get a cluster's configuration: DHCP, DNS, NTP, NAT, WAN monitoring, ZIA tunnel type,
        route sharing over VPN, and allowed WAN access (SSH/SNMP/ICMP).

        Give either cluster_id, or cluster_name together with site_name. A lookup by ID checks that
        the cluster belongs to exactly one site and returns that site's site_id and site_name."""
        if cluster_id is not None and (cluster_name or site_name):
            raise ToolError("Give either cluster_id, or cluster_name and site_name, not both")
        expected_site: dict[str, Any] | None = None
        if cluster_id is not None:
            expected_site, cluster_name, site_name = await _cluster_by_id(ctx, cluster_id)
        elif not (cluster_name and site_name):
            raise ToolError("Give either cluster_id, or both cluster_name and site_name")
        body = await api_get(
            ctx,
            "/api/v2/cluster/clusterByName/get",
            {"cluster_name": cluster_name, "site_name": site_name},
            hint="Use ztb_get_site to find the site's cluster names",
        )
        result = body.get("result") or {}
        if not result.get("cluster_id"):
            raise ToolError(
                f"Cluster {cluster_name!r} not found at site {site_name!r}. "
                "Use ztb_get_site to list the site's clusters."
            )
        if expected_site is None:
            return clean(result)
        if result.get("cluster_id") != cluster_id:
            raise ToolError(
                f"Cluster {cluster_id} could not be verified: the lookup by name returned a different "
                "cluster. Cluster names may not be unique; use ztb_get_site."
            )
        out = clean(result)
        out.update({"site_id": expected_site["site_id"], "site_name": expected_site["site_name"]})
        return out

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_appliances(
        ctx: Context,
        search: Annotated[str | None, Field(description="Text to search for, e.g. a serial number")] = None,
        platform: Annotated[str | None, Field(description="Only this hardware model, e.g. zt600")] = None,
        unassigned_only: Annotated[
            bool, Field(description="Only appliances not yet assigned to a site")
        ] = False,
        page: Page = DEFAULT_PAGE,
        limit: Limit = DEFAULT_PAGE_SIZE,
    ) -> ListResult:
        """List hardware appliances in the inventory: serial number, model, the site and gateway
        they are assigned to, running version and sync status."""
        limit = clamp_limit(limit)
        body = await api_get(
            ctx,
            "/api/v2/appliance/",
            {
                "search": search,
                "platform": platform,
                "unassigned": "true" if unassigned_only else None,
                "offset": (page - 1) * limit,
                "pageSize": limit,
            },
        )
        return list_result(body, fields=APPLIANCE_FIELDS, page=page, limit=limit)
