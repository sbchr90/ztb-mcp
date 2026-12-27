"""Routing, high-availability and tunnel status tools, plus static route and BGP peer lists.

Each status tool combines several ZTB endpoints concurrently, so one call answers one question
("is BGP up?", "is the HA pair healthy?", "are the ZIA tunnels up?"). Features that are not
configured come back as `configured: false` rather than as errors, and an endpoint that fails is
reported in `availability`/`errors` instead of failing the whole tool.

Live-verified list shapes:
- `GET /api/v3/Staticroute/?siteId=` -> `{result: {count, rows}}`; a route's identifier is `id`
  (a UUID), not `static_route_id` (empty). There is no GET by ID.
- `GET /api/v3/Bgp/?cluster_id=` -> `{result: {count, rows}}`. `bgp_id` is chosen by whoever created
  the peer and may be empty; `id` is the synthetic "<bgp_id>-<cluster_id>". `psk` is the BGP
  password in plaintext: it is never returned, only `authentication_configured` (true/false).
  A peer with an empty bgp_id can't be changed or deleted through the API (`addressable: false`).
- `GET /api/v3/Ospf/config/{cluster_id}` -> `{cluster_id, result: [rows]}` (one row per OSPF
  configuration, `id` a UUID), or `{statusCode: 204}` when the cluster has none. A row's
  `authentication_password` is the OSPF key in plaintext: it is never returned, only
  `authentication_configured`. `interface` is `{gateway_id: "ge1,ge2"}`, `network` a comma-separated
  CIDR list.
"""

from datetime import datetime
from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from ..ipsec import parse_ipsec_status
from ..shaping import clamp_limit, clean, compact, extract_rows, pick, redact
from ._common import (
    DEFAULT_PAGE,
    DEFAULT_PAGE_SIZE,
    READ_ONLY,
    ClusterId,
    Fetched,
    Limit,
    Page,
    Section,
    SiteId,
    api_get,
    api_get_section,
    cluster_index,
    fetch_all,
    gather,
    now_iso,
    require_one,
    section_report,
    seg,
)
from .networks import cluster_int
from .policies import names_for_group_ids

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


# ---- status words -------------------------------------------------------------------------------
# The API's status vocabulary is not documented. Words outside these sets are reported as unknown,
# never as up. ("active" is a BGP state that means "not established yet".)
BGP_UP = frozenset({"established", "up", "green"})
BGP_DOWN = frozenset({"idle", "connect", "active", "opensent", "openconfirm", "down", "red"})
TUNNEL_UP = frozenset({"up", "established", "connected", "active", "green", "installed"})
TUNNEL_DOWN = frozenset({"down", "disconnected", "failed", "inactive", "red", "connecting"})


def classify(value: Any, up: frozenset[str], down: frozenset[str]) -> str | None:
    """ "up", "down", or None when the word is unknown."""
    if not isinstance(value, str):
        return None
    word = value.strip().casefold()
    if word in up:
        return "up"
    if word in down:
        return "down"
    return None


# ---- static routes and BGP peers -----------------------------------------------------------------

ROUTE_PAGE_SIZE = 200
MAX_ROUTE_PAGES = 20
ROUTE_FIELDS = (
    "id",
    "subnet",
    "nexthop",
    "nexthop_type",
    "interface",
    "metrics",
    "enabled",
    "share_over_rt",
    "enable_nexthop_per_gateway",
    "nexthop_per_gateway",
    "description",
    "cluster_id",
    "site_id",
    "updated_at",
)
BGP_FIELDS = (
    "bgp_id",
    "id",
    "cluster_id",
    "site_id",
    "neigh_router_id",
    "neigh_as_number",
    "local_as_number",
    "local_router_id",
    "router_id",
    "ebgp_multihop",
    "hold_time",
    "graceful_restart_enabled",
    "graceful_restart_time",
    "enabled",
    "share_over_rt",
    "route_filter_enabled",
    "route_filter",
    "status",
    "status_updated_at",
    "updated_at",
)
BGP_ID_PATTERN = r"^[A-Za-z0-9_.:-]{0,64}$"
PEER_ID_PATTERN = r"^[A-Za-z0-9_.:-]{1,80}$"
BGP_HINT = "Use ztb_list_bgp_peers to find the cluster's peers"


def shape_route(row: dict[str, Any]) -> dict[str, Any]:
    item = redact(row)
    return compact({k: item.get(k) for k in ROUTE_FIELDS})


async def site_static_routes(ctx: Context, site_id: str) -> Fetched:
    """Every static route of a site (0-based paging; there is no GET by ID)."""
    return await fetch_all(
        ctx,
        "/api/v3/Staticroute/",
        {"siteId": site_id},
        key="id",
        size=ROUTE_PAGE_SIZE,
        max_pages=MAX_ROUTE_PAGES,
        hint="Use ztb_list_sites to find valid site IDs",
    )


async def cluster_bgp_peers(ctx: Context, cluster_id: int) -> tuple[list[dict[str, Any]], Fetched]:
    """Every BGP peer row of a cluster (raw, psk included: never return these rows as they are)."""
    fetched = await fetch_all(
        ctx,
        "/api/v3/Bgp/",
        {"cluster_id": cluster_id},
        key="id",
        size=ROUTE_PAGE_SIZE,
        max_pages=MAX_ROUTE_PAGES,
        hint="Use ztb_list_sites to find valid cluster IDs",
    )
    rows = [r for r in fetched.rows if isinstance(r, dict) and cluster_int(r) == cluster_id]
    return rows, fetched


def route_filter_entries(route_filter: Any) -> list[dict[str, Any]]:
    """[{direction, group_id, action}] of a stored route filter (unknown shapes give [])."""
    if not isinstance(route_filter, dict):
        return []
    out = []
    for direction in ("import", "export"):
        for entry in route_filter.get(direction) or []:
            if isinstance(entry, dict):
                out.append(
                    {
                        "direction": direction,
                        "group_id": entry.get("network_object_group"),
                        "action": entry.get("action"),
                    }
                )
    return out


def shape_bgp_peer(row: dict[str, Any], names: dict[int, str] | None = None) -> dict[str, Any]:
    """A peer without its password: `authentication_configured` is computed before redaction."""
    configured = bool(row.get("psk"))
    item = redact(row)
    out = compact({k: item.get(k) for k in BGP_FIELDS})
    out["bgp_id"] = row.get("bgp_id") or ""
    out["addressable"] = bool(row.get("bgp_id"))
    out["authentication_configured"] = configured
    if isinstance(out.get("route_filter"), dict) and names is not None:
        for direction in ("import", "export"):
            for entry in out["route_filter"].get(direction) or []:
                gid = entry.get("network_object_group") if isinstance(entry, dict) else None
                if isinstance(gid, int) and gid in names:
                    entry["group_name"] = names[gid]
    return out


async def shape_bgp_peers(ctx: Context, rows: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], bool]:
    """Shaped peers with route filter group names, and whether every group name was found."""
    ids = {
        e["group_id"]
        for r in rows
        for e in route_filter_entries(r.get("route_filter"))
        if isinstance(e["group_id"], int) and e["group_id"] > 0
    }
    groups = await names_for_group_ids(ctx, ids) if ids else None
    names = groups.names if groups else {}
    return [shape_bgp_peer(r, names) for r in rows], groups.complete if groups else True


def shape_ospf_config(row: dict[str, Any]) -> dict[str, Any]:
    """An OSPF configuration row without its key: `authentication_configured` is computed before
    redaction (the stored key is plaintext)."""
    configured = bool(row.get("authentication_password"))
    out = clean(row)
    out["authentication_configured"] = configured
    return out


async def cluster_ospf_configs(ctx: Context, cluster_id: int) -> list[dict[str, Any]]:
    """Every OSPF configuration row of a cluster, raw (the key included: never return these rows as
    they are). [] only for the explicit "none" envelope (statusCode 204). Write plans and read-backs
    rely on this list, so it is strict: any HTTP error or unexpected reply raises a ToolError
    (plans then send nothing, read-backs report "unknown") instead of reading as "no OSPF"."""
    body = await api_get(ctx, f"/api/v3/Ospf/config/{seg(cluster_id)}")
    if isinstance(body, dict) and body.get("statusCode") == 204:
        return []
    rows = body.get("result") if isinstance(body, dict) else None
    if not isinstance(rows, list):
        raise ToolError(
            "The cluster's OSPF configurations came back in an unexpected form; nothing was changed."
        )
    return [r for r in rows if isinstance(r, dict) and cluster_int(r) in (None, cluster_id)]


def bgp_session(section: Section) -> dict[str, Any]:
    """The cluster's BGP session status (one per cluster, not per peer)."""
    if section.availability in ("unavailable", "unsupported"):
        return {"availability": section.availability}
    if section.body is None:
        return {"configured": False}
    status = (section.body or {}).get("status") if isinstance(section.body, dict) else None
    return {
        "configured": True,
        "status": status,
        "state": classify(status, BGP_UP, BGP_DOWN) or "unknown",
    }


def _ospf_rows(body: Any) -> Any:
    rows = (body or {}).get("result", body) if isinstance(body, dict) else body
    if isinstance(rows, list):
        return [shape_ospf_config(r) if isinstance(r, dict) else r for r in rows]
    return clean(rows)


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_routing_status(ctx: Context, cluster_id: ClusterId) -> dict[str, Any]:
        """Get dynamic routing and site-to-site VPN state for a cluster: BGP session status and
        peers, site-to-site BGP peers, OSPF configuration (one row per configuration, with its `id`
        for ztb_update_ospf_config and `authentication_configured`; the key is never returned), and
        site-to-site VPN hub connections.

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
            "ospf": _section(ospf, {"config": _ospf_rows(ospf.body)}),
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

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_static_routes(
        ctx: Context,
        site_id: SiteId,
        cluster_id: Annotated[int | None, Field(ge=1, description="Only routes of this cluster")] = None,
        page: Page = DEFAULT_PAGE,
        limit: Limit = DEFAULT_PAGE_SIZE,
    ) -> dict[str, Any]:
        """List a site's static routes: route `id` (needed to update or delete one), destination
        subnet, next hop, interface, metric, enabled, sharing over the routing table, per-gateway
        next hops, description and cluster. With cluster_id the site's list is filtered locally."""
        limit = clamp_limit(limit)
        if cluster_id is None:
            body = await api_get(
                ctx,
                "/api/v3/Staticroute/",
                {"siteId": site_id, "page": page - 1, "limit": limit},  # 0-based in the API
                hint="Use ztb_list_sites to find valid site IDs",
            )
            rows, count = extract_rows(body)
            items = [shape_route(r) for r in rows if isinstance(r, dict)]
            has_more = page * limit < count if count is not None else len(rows) >= limit
            return {"items": items, "count": count, "page": page, "limit": limit, "has_more": has_more}
        fetched = await site_static_routes(ctx, site_id)
        rows = [r for r in fetched.rows if isinstance(r, dict) and cluster_int(r) == cluster_id]
        start = (page - 1) * limit
        out: dict[str, Any] = {
            "items": [shape_route(r) for r in rows[start : start + limit]],
            "count": len(rows),
            "page": page,
            "limit": limit,
            "has_more": start + limit < len(rows),
            "complete": fetched.complete,
        }
        if not fetched.complete:
            out["warnings"] = [f"the site's static routes could not be read completely ({fetched.reason})"]
        return out

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_bgp_peers(ctx: Context, cluster_id: ClusterId) -> dict[str, Any]:
        """List a cluster's BGP peers: bgp_id (needed to change or delete one; empty for peers that
        can only be edited in the admin UI, see `addressable`), neighbor IP and AS, local AS and
        router IDs, timers, graceful restart, enabled, route sharing, route filter (network groups
        by ID and name), per-peer status, and whether a BGP password is set
        (`authentication_configured`; the password itself is never returned). `session_status` is
        the cluster's BGP status."""
        (rows, fetched), status = await gather(
            cluster_bgp_peers(ctx, cluster_id),
            api_get_section(ctx, f"/api/v3/Bgp/bgpstatus/{seg(cluster_id)}"),
        )
        peers, names_complete = await shape_bgp_peers(ctx, rows)
        out: dict[str, Any] = {
            "cluster_id": cluster_id,
            "count": len(peers),
            "peers": peers,
            "session_status": bgp_session(status),
            "complete": fetched.complete and names_complete,
            **section_report({"session_status": status}),
        }
        if not fetched.complete:
            out["warnings"] = [f"the peer list could not be read completely ({fetched.reason})"]
        return out

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_bgp_peer(
        ctx: Context,
        cluster_id: ClusterId,
        bgp_id: Annotated[
            str | None,
            Field(pattern=BGP_ID_PATTERN, description="The peer's bgp_id, from ztb_list_bgp_peers"),
        ] = None,
        peer_id: Annotated[
            str | None,
            Field(
                pattern=PEER_ID_PATTERN,
                description="The peer's `id` instead (for peers whose bgp_id is empty)",
            ),
        ] = None,
    ) -> dict[str, Any]:
        """Get one BGP peer of a cluster with its route filter (group names resolved), whether a
        password is set (never the password), whether the API can change it (`addressable`), and
        the cluster's BGP session status. Give bgp_id or peer_id (from ztb_list_bgp_peers)."""
        key, value = require_one(bgp_id=bgp_id, peer_id=peer_id)
        field_name = "bgp_id" if key == "bgp_id" else "id"
        (rows, fetched), status = await gather(
            cluster_bgp_peers(ctx, cluster_id),
            api_get_section(ctx, f"/api/v3/Bgp/bgpstatus/{seg(cluster_id)}"),
        )
        matches = [r for r in rows if str(r.get(field_name) or "") == value]
        if not matches:
            detail = "" if fetched.complete else f" (the peer list was incomplete: {fetched.reason})"
            raise ToolError(f"No BGP peer with {key} {value!r} in cluster {cluster_id}{detail}. {BGP_HINT}")
        if len(matches) > 1:
            raise ToolError(f"{len(matches)} peers have {key} {value!r}; use peer_id. {BGP_HINT}")
        (peer,), names_complete = await shape_bgp_peers(ctx, matches)
        return {
            **peer,
            "session_status": bgp_session(status),
            "complete": names_complete,
            **section_report({"session_status": status}),
        }
