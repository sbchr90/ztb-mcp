"""Routing, high-availability and tunnel status tools.

Each tool combines several ZTB endpoints concurrently, so one call answers one question
("is BGP up?", "is the HA pair healthy?", "are the ZIA tunnels up?"). Features that are not
configured come back as `configured: false` rather than as errors, and an endpoint that fails is
reported in `availability`/`errors` instead of failing the whole tool.
"""

from datetime import datetime
from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from ..ipsec import parse_ipsec_status
from ..shaping import clean, compact, extract_rows, pick
from ._common import (
    READ_ONLY,
    ClusterId,
    Fetched,
    Section,
    SiteId,
    api_get,
    api_get_section,
    cluster_index,
    fetch_all,
    gather,
    now_iso,
    section_report,
    seg,
)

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


def _section(section: Section, value: Any, *, present: bool | None = None) -> dict[str, Any]:
    if section.availability in ("unavailable", "unsupported"):
        return {"availability": section.availability}
    configured = section.body is not None if present is None else present
    if not configured:
        return {"configured": False}
    return {"configured": True, **value}


def _parse_time(value: Any) -> datetime | None:
    if not isinstance(value, str) or not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def oldest_time(values: list[Any]) -> str | None:
    """The oldest of some ISO timestamps (the stalest observation), as given by the API."""
    parsed = [(t, v) for v in values if (t := _parse_time(v)) is not None]
    if not parsed:
        return None
    try:
        return min(parsed, key=lambda p: p[0])[1]
    except TypeError:  # naive and aware timestamps mixed
        return min(v for _, v in parsed)


async def _cluster_gateways(ctx: Context, cluster_id: int) -> tuple[list[dict[str, Any]], bool, list[str]]:
    """Every gateway of a cluster: (rows, complete, warnings).

    /api/v2/Gateway/ has no cluster filter, so the cluster is mapped to its site first and that
    site's gateways are paged through. An unknown cluster is an error.
    """
    index = await cluster_index(ctx)
    warnings = index.warnings()
    if cluster_id in index.sites:
        site_ids = [index.sites[cluster_id]["site_id"]]
    elif cluster_id in index.conflicts:
        site_ids = index.conflicts[cluster_id]  # read them all and keep only this cluster's rows
    elif index.complete:
        raise ToolError(
            f"Cluster {cluster_id} not found: no site lists it. Use ztb_list_sites or ztb_list_gateways."
        )
    else:
        site_ids = [None]  # incomplete index: fall back to paging through every gateway
    fetches: list[Fetched] = await gather(
        *(fetch_all(ctx, "/api/v2/Gateway/", {"siteID": sid}, key="gateway_id") for sid in site_ids)
    )
    members: dict[Any, dict[str, Any]] = {}
    for fetched in fetches:
        for gw in fetched.rows:
            if isinstance(gw, dict) and gw.get("cluster_id") == cluster_id:
                members.setdefault(gw.get("gateway_id"), gw)
    complete = index.complete and not index.conflicts.get(cluster_id) and all(f.complete for f in fetches)
    for fetched in fetches:
        if not fetched.complete:
            warnings.append(f"the gateway list is incomplete ({fetched.reason})")
    if site_ids == [None] and not members:
        raise ToolError(f"Cluster {cluster_id} not found (the site index was incomplete: {index.reason}).")
    return list(members.values()), complete, warnings


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_routing_status(ctx: Context, cluster_id: ClusterId) -> dict[str, Any]:
        """Get dynamic routing and site-to-site VPN state for a cluster: BGP session status and
        peers, site-to-site BGP peers, OSPF configuration, and site-to-site VPN hub connections.

        Sections that aren't configured on the cluster are returned as configured=false.
        """
        cid = seg(cluster_id)
        bgp_status, bgp_config, s2s_bgp, ospf, s2s_vpn = await gather(
            api_get_section(ctx, f"/api/v3/Bgp/bgpstatus/{cid}"),
            api_get_section(ctx, f"/api/v3/Bgp/config/{cid}"),
            api_get_section(ctx, f"/api/v3/Bgp/s2s_bgp_status/{cid}"),
            api_get_section(ctx, f"/api/v3/Ospf/config/{cid}"),
            api_get_section(ctx, f"/api/v3/CloudGateway/s2s/{cid}"),
        )
        peers = clean(extract_rows(bgp_config.body)[0]) if bgp_config.body else []
        s2s_peers = clean(extract_rows(s2s_bgp.body)[0]) if s2s_bgp.body else []
        bgp_present = bgp_status.body is not None or bool(peers)
        # BGP is one section built from two endpoints: it is unreadable only if both are.
        failed = ("unavailable", "unsupported")
        bgp_failed = bgp_status.availability in failed and bgp_config.availability in failed
        bgp = bgp_status if bgp_failed else Section(bgp_status.body, "ok")
        vpn = clean((s2s_vpn.body or {}).get("result"))
        if s2s_vpn.availability in ("unavailable", "unsupported"):
            vpn_out: dict[str, Any] = {"availability": s2s_vpn.availability}
        else:
            vpn_out = vpn or {"connect_to_hub": False}
        return {
            "cluster_id": cluster_id,
            "bgp": _section(
                bgp,
                {"status": clean((bgp_status.body or {}).get("status")), "peers": peers},
                present=bgp_present,
            ),
            "site_to_site_bgp_peers": s2s_peers,
            "ospf": _section(ospf, {"config": clean((ospf.body or {}).get("result", ospf.body))}),
            "site_to_site_vpn": vpn_out,
            **section_report(
                {
                    "bgp_status": bgp_status,
                    "bgp_peers": bgp_config,
                    "site_to_site_bgp_peers": s2s_bgp,
                    "ospf": ospf,
                    "site_to_site_vpn": s2s_vpn,
                },
                empty={n for n, v in (("bgp_peers", peers), ("site_to_site_bgp_peers", s2s_peers)) if not v},
            ),
        }

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_ha_status(ctx: Context, cluster_id: ClusterId) -> dict[str, Any]:
        """Get high-availability (VRRP) state for a cluster: cluster VRRP status, VRRP settings
        (priority, preemption, tracking), and every member gateway's ID, role (vrrp_state
        master/backup), operational state, health color and last poll time.

        meta.complete is false if not every member could be read for sure; meta.source_time is the
        oldest member poll time (how old the observation is), meta.retrieved_at when it was read.
        An unknown cluster_id is an error.
        """
        cid = seg(cluster_id)
        retrieved_at = now_iso()
        status, config, (gateways, complete, warnings) = await gather(
            api_get_section(ctx, f"/api/v3/vrrp/vrrpstatus/{cid}"),
            api_get_section(ctx, f"/api/v3/vrrp/config/{cid}"),
            _cluster_gateways(ctx, cluster_id),
        )
        members = [compact(pick(gw, HA_GATEWAY_FIELDS)) for gw in gateways]
        vrrp = clean((config.body or {}).get("result")) if config.body else None
        if config.availability in ("unavailable", "unsupported"):
            vrrp_out: dict[str, Any] = {"availability": config.availability}
        else:
            vrrp_out = {"configured": bool(vrrp), **(vrrp or {})}
        out: dict[str, Any] = {
            "cluster_id": cluster_id,
            "vrrp_status": (status.body or {}).get("status"),
            "vrrp": vrrp_out,
            "gateway_count": len(members),
            "gateways": members,
            "meta": {
                "complete": complete,
                "retrieved_at": retrieved_at,
                "source_time": oldest_time([gw.get("last_poll_updated") for gw in gateways]),
                "source_time_field": "last_poll_updated",
            },
            **section_report({"vrrp_status": status, "vrrp_config": config}),
        }
        if warnings:
            out["warnings"] = warnings
        return out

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
            api_get_section(ctx, f"/api/v3/Gateway/dtls/stats/{seg(site_id)}"),
            *(
                api_get_section(ctx, "/api/v2/cluster/ipsec-status", {"cluster_id": cid})
                for cid in cluster_ids
            ),
        )
        dtls_rows = (dtls.body or {}).get("result") or []
        sections = {"dtls": dtls} | {
            f"ipsec_cluster_{cid}": s for cid, s in zip(cluster_ids, ipsec, strict=True)
        }
        empty = {"dtls"} if not dtls_rows else set()
        clusters = []
        for cid, section in zip(cluster_ids, ipsec, strict=True):
            tunnels = [
                shape_ipsec_tunnel(t, include_raw) for t in (section.body or {}).get("tun_status") or []
            ]
            if not tunnels:
                empty.add(f"ipsec_cluster_{cid}")
            entry: dict[str, Any] = {"cluster_id": cid, "tunnels": tunnels}
            if section.availability in ("unavailable", "unsupported"):
                entry["availability"] = section.availability
            clusters.append(entry)
        return {
            "site_id": site_id,
            "site_name": site.get("name"),
            "dtls_tunnels": [compact(pick(t, DTLS_FIELDS)) for t in dtls_rows],
            "ipsec": clusters,
            **section_report(sections, empty),
        }
