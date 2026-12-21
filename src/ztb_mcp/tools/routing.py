"""Routing, high-availability and tunnel status tools.

Each tool combines several ZTB endpoints concurrently, so one call answers one question
("is BGP up?", "is the HA pair healthy?", "are the ZIA tunnels up?"). Features that are not
configured come back as `configured: false` rather than as errors.
"""

from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from pydantic import Field

from ..ipsec import parse_ipsec_status
from ..shaping import MAX_LIMIT, clean, compact, extract_rows, pick
from ._common import READ_ONLY, ClusterId, SiteId, api_get, api_get_optional, gather, seg

HA_GATEWAY_FIELDS = (
    "gateway_id",
    "gateway_name",
    "display_name",
    "vrrp_state",
    "operational_state",
    "desired_state",
    "health_color",
    "running_version",
    "last_poll_updated",
)
DTLS_FIELDS = (
    "gateway_name",
    "gateway_id",
    "tun_intf_name",
    "tun_mode",
    "status",
    "wan_interface",
    "zia_gateway_name",
    "remote_endpoint",
    "uptime",
    "rx_bytes",
    "tx_bytes",
    "last_timestamp",
)


def shape_ipsec_tunnel(tunnel: dict[str, Any], include_raw: bool) -> dict[str, Any]:
    """Replace the raw strongSwan status text with parsed fields (kept raw if unparseable)."""
    tunnel = clean(tunnel)
    raw = tunnel.pop("status", None)
    out = {
        "child_sa_status": tunnel.pop("child_sa_status", None),
        "identity": tunnel.pop("user_id", None),
        "status_since": tunnel.pop("time_stamp", None),
        **tunnel,
    }
    parsed = parse_ipsec_status(raw) if raw else None
    if parsed is not None:
        out["security_associations"] = parsed
    if raw and (include_raw or parsed is None):
        out["raw_status"] = raw
    return compact(out)


def _section(body: Any, value: Any) -> dict[str, Any]:
    if body is None:
        return {"configured": False}
    return {"configured": True, **value}


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_routing_status(ctx: Context, cluster_id: ClusterId) -> dict[str, Any]:
        """Get dynamic routing and site-to-site VPN state for a cluster: BGP session status and
        peers, site-to-site BGP peers, OSPF configuration, and site-to-site VPN hub connections.

        Sections that aren't configured on the cluster are returned as configured=false.
        """
        cid = seg(cluster_id)
        bgp_status, bgp_config, s2s_bgp, ospf, s2s_vpn = await gather(
            api_get_optional(ctx, f"/api/v3/Bgp/bgpstatus/{cid}"),
            api_get_optional(ctx, f"/api/v3/Bgp/config/{cid}"),
            api_get_optional(ctx, f"/api/v3/Bgp/s2s_bgp_status/{cid}"),
            api_get_optional(ctx, f"/api/v3/Ospf/config/{cid}"),
            api_get_optional(ctx, f"/api/v3/CloudGateway/s2s/{cid}"),
        )
        peers = clean(extract_rows(bgp_config)[0]) if bgp_config else []
        bgp_present = bgp_status is not None or bool(peers)
        return {
            "cluster_id": cluster_id,
            "bgp": _section(
                bgp_status if bgp_present else None,
                {"status": clean((bgp_status or {}).get("status")), "peers": peers},
            ),
            "site_to_site_bgp_peers": clean(extract_rows(s2s_bgp)[0]) if s2s_bgp else [],
            "ospf": _section(ospf, {"config": clean((ospf or {}).get("result", ospf))}),
            "site_to_site_vpn": clean((s2s_vpn or {}).get("result")) or {"connect_to_hub": False},
        }

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_ha_status(ctx: Context, cluster_id: ClusterId) -> dict[str, Any]:
        """Get high-availability (VRRP) state for a cluster: cluster VRRP status, VRRP settings
        (priority, preemption, tracking), and each member gateway's role (master/backup),
        operational state and health color.
        """
        cid = seg(cluster_id)
        status, config, gateways = await gather(
            api_get_optional(ctx, f"/api/v3/vrrp/vrrpstatus/{cid}"),
            api_get_optional(ctx, f"/api/v3/vrrp/config/{cid}"),
            api_get(ctx, "/api/v2/Gateway/", {"page": 0, "limit": MAX_LIMIT}),
        )
        members = [
            compact(pick(gw, HA_GATEWAY_FIELDS))
            for gw in extract_rows(gateways)[0]
            if gw.get("cluster_id") == cluster_id
        ]
        vrrp = clean((config or {}).get("result")) if config else None
        return {
            "cluster_id": cluster_id,
            "vrrp_status": (status or {}).get("status"),
            "vrrp": {"configured": bool(vrrp), **(vrrp or {})},
            "gateway_count": len(members),
            "gateways": members,
        }

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_tunnel_status(
        ctx: Context,
        site_id: SiteId,
        include_raw: Annotated[
            bool, Field(description="Also return the raw IPsec status text the parsed fields come from")
        ] = False,
    ) -> dict[str, Any]:
        """Get the state of a site's tunnels to the Zscaler cloud: DTLS tunnels to ZIA (status,
        uptime, bytes, remote endpoint) and IPsec tunnels per cluster, parsed into IKE and child
        security associations (state, IKE version, endpoints, proposals, uptime and rekey timers,
        traffic counters). Times are in seconds."""
        site = await api_get(ctx, f"/api/v2/Site/siteByID/{seg(site_id)}", hint="Use ztb_list_sites")
        site = site.get("result") or site
        cluster_ids = [c["cluster_id"] for c in site.get("clusters") or [] if c.get("cluster_id")]
        dtls, *ipsec = await gather(
            api_get_optional(ctx, f"/api/v3/Gateway/dtls/stats/{seg(site_id)}"),
            *(
                api_get_optional(ctx, "/api/v2/cluster/ipsec-status", {"cluster_id": cid})
                for cid in cluster_ids
            ),
        )
        dtls_rows = (dtls or {}).get("result") or []
        return {
            "site_id": site_id,
            "site_name": site.get("name"),
            "dtls_tunnels": [compact(pick(t, DTLS_FIELDS)) for t in dtls_rows],
            "ipsec": [
                {
                    "cluster_id": cid,
                    "tunnels": [
                        shape_ipsec_tunnel(t, include_raw) for t in (body or {}).get("tun_status") or []
                    ],
                }
                for cid, body in zip(cluster_ids, ipsec, strict=True)
            ],
        }
