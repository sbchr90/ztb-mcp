"""Routing write tools: static routes, BGP peers and networks (VLANs).

Lab-verified behaviour this module relies on (2026-12-26):
- Static routes: `POST /api/v3/Staticroute/config` answers only `{message}` (no ID); a second route
  with the same subnet and next hop is accepted (so the plan blocks duplicates); ZTB stores a subnet
  exactly as sent, host bits or a missing prefix included (so subnets are validated strictly and sent
  normalized). `PUT /api/v3/Staticroute/config` needs the full field set plus `id` (a partial body is
  HTTP 400 "Invalid Subnet"). `DELETE /api/v3/Staticroute/{id}` removes one route. Only
  `nexthop_type: "ip"` is known. Whether per-gateway next hops survive a PUT is unknown, so routes
  that use them are not updated.
- BGP: `bgp_id` is chosen by the client and is what ZTB matches PUT and DELETE on. Peers created
  here get a deterministic UUIDv5 bgp_id (cluster and neighbor), so a plan stays the same across
  confirmation rounds and the read-back finds the peer. A peer with an empty bgp_id can't be changed
  or deleted through the API. The list row's `psk` is the BGP password in plaintext: a PUT without
  `password` clears it, and a PUT without `route_filter_enabled` deletes the route filter. Updates
  therefore copy both from the stored row, and the password is added to the request only when it is
  sent (`Plan.finalize`): it is never in a preview, a diff, a plan_id or a result. The create body has
  no cluster_id, only site_id, so sites with more than one cluster are refused.
- Networks: `POST /api/v2/Network/` needs `gateways` (gateway IDs) with one interface name per gateway
  in the same order; `name` is at most 16 characters; `tag` (the VLAN ID) and `subnet` (the prefix
  length) are digit strings; the response `result` is the new record. A new network comes up with
  enforcement on. Updates reuse the configuration module's read-modify-write. `DELETE
  /api/v2/Network/delete/{id}` removes the network.
- Network updates (`PUT /api/v2/Network/update/{id}`): `ip_range` can't be changed (HTTP 400 "IpRange
  can not be changed"), and `subnet` can only be widened ("Subnet cannot be greater than existing"),
  which can't be undone except by deleting the network. ZTB keeps the DHCP range as it was. A
  `default_gateway` outside the range is refused by ZTB. A `zone` is stored **without any check**
  (`WAN Zone` and names that don't exist are accepted), so the plan only allows LAN zones that the
  site's LAN networks already use. ZTB's ip-range-validation reports a network's own range as taken,
  so overlaps of a widened range are checked locally against the site's other networks.
No `from __future__ import annotations` (see _guard.py).
"""

import hashlib
import hmac
import ipaddress
import secrets
import uuid
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.resolve import Resolve
from pydantic import BaseModel, ConfigDict, Field

from ...shaping import compact
from .._common import UUID_PATTERN, ClusterId, SiteId, api_get, api_get_section, cluster_index, seg
from ..networks import (
    NON_LAN_ZONES,
    NetworkId,
    cluster_int,
    digits_to_int,
    get_network,
    is_lan,
    network_row,
    site_networks,
)
from ..policies import groups_by_id
from ..routing import (
    BGP_ID_PATTERN,
    _cluster_gateways,
    cluster_bgp_peers,
    route_filter_entries,
    shape_bgp_peer,
    shape_route,
    site_static_routes,
)
from ._guard import (
    Check,
    DryRun,
    ExpectedPlanId,
    Plan,
    WriteOptions,
    WriteResult,
    execute,
    scope_checks,
    tenant_of,
)
from ._merge import Patch, UpdateContract, field_diff, is_masked, merge_update
from ._ospf import (
    OspfArea,
    OspfInterfaces,
    OspfNetworks,
    OspfPatch,
    Redistribute,
    Seconds,
    plan_create_ospf,
    plan_update_ospf,
)
from ._support import NAME_PATTERN, TEXT_PATTERN, constructed, get_or_status, readback, result_of
from .configuration import _plan_network

GROUP = "routing"
TOOLS = (
    "ztb_create_static_route",
    "ztb_update_static_route",
    "ztb_delete_static_route",
    "ztb_create_bgp_peer",
    "ztb_update_bgp_peer",
    "ztb_delete_bgp_peer",
    "ztb_create_network",
    "ztb_update_network",
    "ztb_delete_network",
    "ztb_create_ospf_config",
    "ztb_update_ospf_config",
)

INTERFACE_PATTERN = r"^[A-Za-z0-9_.:/-]{1,32}$"
ROUTE_INTERFACE_TYPES = frozenset({"lan", "wan"})
# Fixed namespace for the bgp_id of peers this server creates (uuid5 of "<cluster_id>/<neighbor>").
BGP_ID_NAMESPACE = uuid.UUID("5d1f6c2e-8b0a-4f43-9a5e-3c7d2b9e4a10")
# A per-process key: the stored BGP password is part of a plan's identity only as an HMAC with it,
# so a changed password is detected as drift but the plan_id reveals nothing about the password.
# Because the key is random per process, a plan_id from a dry run in one server process doesn't
# match in another (expected_plan_id then blocks, which fails safe).
_PROCESS_KEY = secrets.token_bytes(32)
PASSWORD_PLACEHOLDER = "<stored password, sent back unchanged>"
NETWORK_NAME_PATTERN = r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,15}$"

InterfaceName = Annotated[
    str,
    Field(
        pattern=INTERFACE_PATTERN,
        description="Gateway interface name, e.g. ge1 (ztb_list_gateway_interfaces)",
    ),
]
RouteId = Annotated[
    str, Field(pattern=UUID_PATTERN, description="Static route id (UUID), from ztb_list_static_routes")
]
Description = Annotated[str | None, Field(max_length=256, pattern=TEXT_PATTERN, description="Description")]
Metric = Annotated[int, Field(ge=0, le=255, description="Route metric (lower wins), default 1")]
Asn = Annotated[int, Field(ge=1, le=4294967295, description="AS number (1-4294967295)")]
BgpId = Annotated[
    str, Field(pattern=BGP_ID_PATTERN, description="The peer's bgp_id, from ztb_list_bgp_peers")
]
RouterId = Annotated[str | None, Field(max_length=15, description="IPv4 router ID, e.g. 10.0.0.1")]


# ---- shared validation ---------------------------------------------------------------------------


def strict_network(value: str, what: str = "subnet") -> ipaddress.IPv4Network | ipaddress.IPv6Network:
    """A CIDR with an explicit prefix and no host bits (ZTB stores whatever it is sent)."""
    text = value.strip()
    if "/" not in text:
        raise ToolError(f"{what} {value!r} needs a prefix length, e.g. 10.0.40.0/24")
    try:
        return ipaddress.ip_network(text, strict=True)
    except ValueError as exc:
        raise ToolError(
            f"{what} {value!r} is not a network address with a prefix (host bits set?), e.g. 10.0.40.0/24"
        ) from exc


def ip(value: str, what: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    try:
        return ipaddress.ip_address(value.strip())
    except ValueError as exc:
        raise ToolError(f"{what} {value!r} is not a valid IP address") from exc


def ipv4(value: str, what: str) -> str:
    address = ip(value, what)
    if address.version != 4:
        raise ToolError(f"{what} must be an IPv4 address")
    return str(address)


def _normalized_subnet(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_network(str(value).strip(), strict=False))
    except ValueError:
        return None


def _normalized_ip(value: Any) -> str | None:
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        return None


async def site_interfaces(ctx: Context, site_id: str) -> list[dict[str, Any]]:
    """Every gateway of a site with its interfaces: [{gateway_id, gateway_name, interfaces}]."""
    body = await api_get(ctx, "/api/v2/Gateway/interfaces", {"siteID": site_id}, hint="Use ztb_list_sites")
    return [g for g in body if isinstance(g, dict)] if isinstance(body, list) else []


# ---- static routes -------------------------------------------------------------------------------

ROUTE_PUT_FIELDS = (
    "site_id",
    "subnet",
    "nexthop",
    "nexthop_type",
    "interface",
    "metrics",
    "enabled",
    "share_over_rt",
    "description",
)
ROUTE_CONTRACT = UpdateContract(fields=ROUTE_PUT_FIELDS)


class StaticRoutePatch(Patch):
    """Route fields to change. Omitted fields stay as they are."""

    subnet: Annotated[
        str | None, Field(max_length=49, description="Destination network, e.g. 10.0.50.0/24")
    ] = None
    nexthop: Annotated[str | None, Field(max_length=45, description="Next hop IP address")] = None
    interface: Annotated[str | None, Field(pattern=INTERFACE_PATTERN, description="Interface name")] = None
    metric: Annotated[int | None, Field(ge=0, le=255, description="Route metric")] = None
    enabled: Annotated[bool | None, Field(description="Route enabled")] = None
    share_over_rt: Annotated[bool | None, Field(description="Share the route over the routing table")] = None
    description: Description = None


class _RoutePut(Patch):
    subnet: Any = None
    nexthop: Any = None
    interface: Any = None
    metrics: Any = None
    enabled: Any = None
    share_over_rt: Any = None
    description: Any = None


def _route_identity(rows: list[dict[str, Any]]) -> list[Any]:
    keys = ("id", "subnet", "nexthop", "interface", "metrics", "enabled", "share_over_rt", "description")
    return sorted(([r.get(k) for k in keys] for r in rows), key=str)


def _same_route(row: dict[str, Any], subnet: str, nexthop: str) -> bool:
    return _normalized_subnet(row.get("subnet")) == subnet and _normalized_ip(row.get("nexthop")) == nexthop


async def _routes(ctx: Context, site_id: str) -> tuple[list[dict[str, Any]], Check]:
    fetched = await site_static_routes(ctx, site_id)
    rows = [r for r in fetched.rows if isinstance(r, dict)]
    detail = None if fetched.complete else f"the static route list is incomplete ({fetched.reason})"
    return rows, Check("static route list complete", fetched.complete, True, detail)


async def _interface_blockers(ctx: Context, site_id: str, name: str) -> tuple[list[str], list[str]]:
    """(blockers, sorted interface names seen) for a route interface at a site."""
    gateways = await site_interfaces(ctx, site_id)
    names = sorted(
        {
            str(i.get("name"))
            for g in gateways
            for i in g.get("interfaces") or []
            if isinstance(i, dict) and i.get("interface_type") in ROUTE_INTERFACE_TYPES
        }
    )
    if name in names:
        return [], names
    shown = ", ".join(names[:20]) or "none"
    return [
        f"interface {name!r} is not a LAN or WAN interface of the site's gateways (found: {shown})"
    ], names


def _route_body(site_id: str, values: dict[str, Any]) -> dict[str, Any]:
    return {"site_id": site_id, "nexthop_type": "ip", **values}


async def _plan_create_route(
    ctx: Context,
    site_id: str,
    subnet: str,
    nexthop: str,
    interface: str,
    metric: int,
    enabled: bool,
    share_over_rt: bool,
    description: str | None,
) -> Plan:
    network = strict_network(subnet)
    hop = ip(nexthop, "nexthop")
    if hop.version != network.version:
        raise ToolError("subnet and nexthop must both be IPv4 or both IPv6")
    wanted_subnet, wanted_hop = str(network), str(hop)
    checks = list(await scope_checks(ctx, site_id=site_id))
    rows, list_check = await _routes(ctx, site_id)
    checks.append(list_check)
    blockers, names = await _interface_blockers(ctx, site_id, interface)
    duplicates = [r for r in rows if _same_route(r, wanted_subnet, wanted_hop)]
    if duplicates:
        blockers.append(
            f"the site already has a route to {wanted_subnet} via {wanted_hop} "
            f"(id {duplicates[0].get('id')}): ZTB would accept a second, identical one"
        )
    body = _route_body(
        site_id,
        {
            "subnet": wanted_subnet,
            "nexthop": wanted_hop,
            "interface": interface,
            "metrics": metric,
            "enabled": enabled,
            "share_over_rt": share_over_rt,
            "description": description or "",
        },
    )

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh, _ = await _routes(ctx, site_id)
        found = [r for r in fresh if _same_route(r, wanted_subnet, wanted_hop)]
        if not found:
            return readback("failed", read_back="the site's static route list")
        if len(found) > 1:
            return readback("unknown", detail=f"{len(found)} routes to {wanted_subnet} via {wanted_hop}")
        new = found[0]
        same = all(new.get(k) == body[k] for k in ("interface", "metrics", "enabled", "share_over_rt"))
        return readback(
            "verified" if same else "unknown", route_id=new.get("id"), created_ids=[new.get("id")]
        )

    return Plan(
        tool="ztb_create_static_route",
        action=f"add a static route to {wanted_subnet} via {wanted_hop} at site {site_id}",
        method="POST",
        path="/api/v3/Staticroute/config",
        body=body,
        current={
            "site_id": site_id,
            "existing_routes": len(rows),
            "same_destination": [
                shape_route(r) for r in rows if _normalized_subnet(r.get("subnet")) == wanted_subnet
            ],
        },
        identity={"routes": _route_identity(rows), "interfaces": names},
        targets=[f"{wanted_subnet} via {wanted_hop}"],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(blockers),
        checks=tuple(checks),
        warnings=("the route is active on the site's gateways as soon as it is saved",) if enabled else (),
        verify=verify,
        verify_with={"tool": "ztb_list_static_routes", "arguments": {"site_id": site_id}},
        recovery=("Delete the route with ztb_delete_static_route if it is not wanted.",),
    )


async def _route_row(
    ctx: Context, site_id: str, route_id: str
) -> tuple[dict[str, Any], list[dict[str, Any]], Check]:
    rows, check = await _routes(ctx, site_id)
    row = next((r for r in rows if str(r.get("id")) == route_id), None)
    if row is None:
        detail = "" if check.passed else f" ({check.detail})"
        raise ToolError(
            f"Static route {route_id} not found at site {site_id}{detail}. Use ztb_list_static_routes"
        )
    return row, rows, check


def _route_values(changes: StaticRoutePatch) -> dict[str, Any]:
    values = changes.model_dump(exclude_unset=True)
    if "metric" in values:
        values["metrics"] = values.pop("metric")
    if values.get("subnet") is not None:
        values["subnet"] = str(strict_network(values["subnet"]))
    if values.get("nexthop") is not None:
        values["nexthop"] = str(ip(values["nexthop"], "nexthop"))
    return values


async def _plan_update_route(ctx: Context, site_id: str, route_id: str, changes: StaticRoutePatch) -> Plan:
    values = _route_values(changes)
    checks = list(await scope_checks(ctx, site_id=site_id))
    row, rows, list_check = await _route_row(ctx, site_id, route_id)
    checks.append(list_check)
    raw = {k: row[k] for k in ROUTE_PUT_FIELDS if k in row}
    if "site_id" not in raw:
        raw["site_id"] = site_id  # the row was found in this site's list
    update = merge_update(raw, constructed(_RoutePut, values), ROUTE_CONTRACT)
    blockers = list(update.blockers)
    if row.get("enable_nexthop_per_gateway"):
        blockers.append(
            "the route uses per-gateway next hops, which a PUT may not keep: change it in the ZTB admin UI"
        )
    if row.get("site_id") not in (None, "", site_id):
        blockers.append("the route belongs to another site")
    subnet, hop = update.body.get("subnet"), update.body.get("nexthop")
    new_subnet, new_hop = _normalized_subnet(subnet), _normalized_ip(hop)
    if new_subnet is None or new_hop is None:
        blockers.append("the route's subnet or next hop is not a valid address: fix it in the admin UI")
    elif ipaddress.ip_network(new_subnet).version != ipaddress.ip_address(new_hop).version:
        blockers.append("subnet and nexthop must both be IPv4 or both IPv6")
    elif ("subnet" in values or "nexthop" in values) and any(
        str(r.get("id")) != route_id and _same_route(r, new_subnet, new_hop) for r in rows
    ):
        blockers.append(f"another route of the site already goes to {new_subnet} via {new_hop}")
    if "interface" in values:
        found, _ = await _interface_blockers(ctx, site_id, values["interface"])
        blockers += found
    body = {**update.body, "id": route_id}

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh, _ = await _routes(ctx, site_id)
        now = next((r for r in fresh if str(r.get("id")) == route_id), None)
        if now is None:
            return readback("unknown", detail="the route is no longer listed")
        states = []
        for change in update.diff:
            value = now.get(change["field"])
            states.append(
                "done" if value == change["after"] else "before" if value == change["before"] else "other"
            )
        if states and all(s == "done" for s in states):
            return readback("verified")
        if states and all(s == "before" for s in states):
            return readback("failed")
        return readback("unknown")

    return Plan(
        tool="ztb_update_static_route",
        action=f"change static route {route_id} at site {site_id}",
        method="PUT",
        path="/api/v3/Staticroute/config",
        body=body,
        current=shape_route(row),
        identity={
            k: row.get(k)
            for k in (
                *ROUTE_PUT_FIELDS,
                "id",
                "enable_nexthop_per_gateway",
                "nexthop_per_gateway",
                "updated_at",
            )
        },
        targets=[route_id],
        tenant_ref=await tenant_of(ctx),
        diff=update.diff,
        blockers=tuple(blockers),
        checks=tuple(checks),
        no_change=update.no_change,
        show_body=False,
        safe_to_repeat=True,  # a full PUT of the route: sending it twice sets the same state
        verify=verify,
        verify_with={"tool": "ztb_list_static_routes", "arguments": {"site_id": site_id}},
    )


async def _plan_delete_route(ctx: Context, site_id: str, route_id: str) -> Plan:
    checks = list(await scope_checks(ctx, site_id=site_id))
    row, _, list_check = await _route_row(ctx, site_id, route_id)
    checks.append(list_check)
    blockers = []
    if row.get("site_id") not in (None, "", site_id):
        blockers.append("the route belongs to another site")

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh, check = await _routes(ctx, site_id)
        present = any(str(r.get("id")) == route_id for r in fresh)
        if present:
            return readback("failed", read_back="the route is still listed")
        return readback(
            "verified" if check.passed else "unknown", read_back="gone from the site's route list"
        )

    shown = shape_route(row)
    return Plan(
        tool="ztb_delete_static_route",
        action=f"delete static route {route_id} at site {site_id}",
        method="DELETE",
        path=f"/api/v3/Staticroute/{seg(route_id)}",
        current=shown,
        identity={k: row.get(k) for k in (*ROUTE_PUT_FIELDS, "id", "updated_at")},
        targets=[route_id],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(blockers),
        checks=tuple(checks),
        warnings=("traffic to this destination falls back to other routes as soon as it is deleted",),
        verify=verify,
        verify_with={"tool": "ztb_list_static_routes", "arguments": {"site_id": site_id}},
        recovery=(
            "Re-create it with ztb_create_static_route: "
            + ", ".join(
                f"{k}={shown.get(k)}" for k in ("subnet", "nexthop", "interface", "metrics") if k in shown
            ),
        ),
    )


# ---- BGP peers -----------------------------------------------------------------------------------

BGP_PUT_FIELDS = (
    "bgp_id",
    "site_id",
    "neigh_as_number",
    "neigh_router_id",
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
)
# The password is not in the contract: it is added only to the request that is sent (finalize).
BGP_CONTRACT = UpdateContract(
    fields=BGP_PUT_FIELDS,
    clearable={"route_filter": None},
    optional=frozenset({"route_filter"}),  # only present while the filter is enabled
)
FILTER_MEMBER_KEYS = frozenset({"ip_prefix", "ip_prefix_local"})


class RouteFilterEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    group_id: Annotated[
        int, Field(ge=1, description="A user network group with IP prefixes (ztb_list_groups)")
    ]
    action: Annotated[Literal["include", "exclude"], Field(description="include or exclude its prefixes")]


class RouteFilter(BaseModel):
    """A complete BGP route filter: prefixes accepted from (import) and sent to (export) the peer."""

    model_config = ConfigDict(extra="forbid", populate_by_name=True)

    import_: Annotated[
        list[RouteFilterEntry] | None, Field(alias="import", max_length=50, description="Import entries")
    ] = None
    export: Annotated[list[RouteFilterEntry] | None, Field(max_length=50, description="Export entries")] = (
        None
    )


class BgpPatch(Patch):
    """Peer fields to change. Omitted fields stay as they are."""

    neighbor_ip: Annotated[str | None, Field(max_length=45, description="Neighbor IP address")] = None
    neighbor_asn: Annotated[int | None, Field(ge=1, le=4294967295, description="Neighbor AS number")] = None
    local_asn: Annotated[int | None, Field(ge=1, le=4294967295, description="Local AS number")] = None
    local_router_id: RouterId = None
    router_id: RouterId = None
    hold_time: Annotated[int | None, Field(ge=3, le=65535, description="Hold time in seconds")] = None
    ebgp_multihop: Annotated[int | None, Field(ge=1, le=255, description="eBGP multihop TTL")] = None
    graceful_restart: Annotated[bool | None, Field(description="Graceful restart")] = None
    graceful_restart_time: Annotated[int | None, Field(ge=1, le=3600, description="Restart time (s)")] = None
    enabled: Annotated[bool | None, Field(description="Peer enabled")] = None
    share_over_rt: Annotated[
        bool | None, Field(description="Share learned routes over the routing table")
    ] = None
    route_filter: Annotated[RouteFilter | None, Field(description="The complete new route filter")] = None


class _BgpPut(Patch):
    neigh_router_id: Any = None
    neigh_as_number: Any = None
    local_as_number: Any = None
    local_router_id: Any = None
    router_id: Any = None
    hold_time: Any = None
    ebgp_multihop: Any = None
    graceful_restart_enabled: Any = None
    graceful_restart_time: Any = None
    enabled: Any = None
    share_over_rt: Any = None
    route_filter: Any = None
    route_filter_enabled: Any = None


BGP_PATCH_TO_PUT = {
    "neighbor_ip": "neigh_router_id",
    "neighbor_asn": "neigh_as_number",
    "local_asn": "local_as_number",
    "graceful_restart": "graceful_restart_enabled",
}


def bgp_id_for(cluster_id: int, neighbor_ip: str) -> str:
    return str(uuid.uuid5(BGP_ID_NAMESPACE, f"{cluster_id}/{neighbor_ip}"))


def filter_to_api(route_filter: RouteFilter) -> dict[str, Any]:
    def entries(items: list[RouteFilterEntry] | None) -> list[dict[str, Any]] | None:
        if not items:
            return None
        return [{"network_object_group": e.group_id, "action": e.action} for e in items]

    return {"import": entries(route_filter.import_), "export": entries(route_filter.export)}


def normalized_filter(value: Any) -> list[Any]:
    """A stored or requested route filter, comparable (None, [] and a missing direction are equal)."""
    return sorted((e["direction"], e["group_id"], e["action"]) for e in route_filter_entries(value))


async def _filter_blockers(ctx: Context, api_filter: dict[str, Any] | None) -> tuple[list[str], list[Check]]:
    """Route filter groups must be user network groups holding only IP prefixes."""
    if api_filter is None:
        return [], []
    entries = route_filter_entries(api_filter)
    if not entries:
        return ["a route filter needs at least one import or export entry"], []
    ids = {e["group_id"] for e in entries}
    groups, complete, reason = await groups_by_id(ctx, ids)
    checks = [Check("route filter groups read", complete, True, None if complete else reason)]
    blockers = []
    for gid in sorted(ids):
        group = groups.get(gid)
        if group is None:
            if complete:
                blockers.append(f"route filter group {gid} does not exist")
            continue
        attributes = (
            group.get("member_attributes") if isinstance(group.get("member_attributes"), dict) else {}
        )
        used = {k for k, v in attributes.items() if v not in (None, "", [], {})}
        if group.get("type") != "network" or group.get("owner") != "user":
            blockers.append(f"route filter group {gid} is not a user network group")
        elif not used or not used <= FILTER_MEMBER_KEYS or not attributes.get("ip_prefix"):
            blockers.append(f"route filter group {gid} must hold IP prefixes only")
    return blockers, checks


async def _bgp_site(ctx: Context, cluster_id: int) -> tuple[str | None, list[str]]:
    """(site_id, blockers): the BGP body names a site, not a cluster, so one cluster per site."""
    index = await cluster_index(ctx)
    site = index.sites.get(cluster_id)
    if site is None:
        return None, []  # scope_checks reports it
    row = next((r for r in index.site_rows if isinstance(r, dict) and r.get("id") == site["site_id"]), {})
    clusters = [c for c in row.get("clusters") or [] if isinstance(c, dict) and c.get("cluster_id")]
    if len(clusters) > 1:
        return site["site_id"], [
            f"the cluster's site has {len(clusters)} clusters, and ZTB's BGP request names only the site: "
            "add or change this peer in the ZTB admin UI"
        ]
    return site["site_id"], []


PEER_TELEMETRY = ("status", "status_updated_at")


def _peer_view(row: dict[str, Any]) -> dict[str, Any]:
    """The peer as shown in a confirmation: without its live session status, which the gateways
    report on their own. A question whose text changes is asked again on every round."""
    return {k: v for k, v in shape_bgp_peer(row).items() if k not in PEER_TELEMETRY}


def _peer_status(row: dict[str, Any] | None) -> dict[str, Any] | None:
    if not row:
        return None
    return {k: row.get(k) for k in PEER_TELEMETRY if row.get(k) is not None} or None


def _peer_identity(row: dict[str, Any]) -> dict[str, Any]:
    keys = (*BGP_PUT_FIELDS, "id", "cluster_id", "updated_at")
    out = {k: row.get(k) for k in keys}
    psk = row.get("psk")
    out["password_fingerprint"] = (
        hmac.new(_PROCESS_KEY, psk.encode(), hashlib.sha256).hexdigest()[:16]
        if isinstance(psk, str)
        else None
    )
    return out


async def _plan_create_bgp(
    ctx: Context,
    cluster_id: int,
    neighbor_ip: str,
    neighbor_asn: int,
    local_asn: int,
    local_router_id: str,
    router_id: str | None,
    hold_time: int,
    ebgp_multihop: int,
    graceful_restart: bool,
    graceful_restart_time: int,
    enabled: bool,
    share_over_rt: bool,
    route_filter: RouteFilter | None,
) -> Plan:
    neighbor = str(ip(neighbor_ip, "neighbor_ip"))
    bgp_id = bgp_id_for(cluster_id, neighbor)
    checks = list(await scope_checks(ctx, cluster_id=cluster_id))
    site_id, blockers = await _bgp_site(ctx, cluster_id)
    rows, fetched = await cluster_bgp_peers(ctx, cluster_id)
    checks.append(Check("BGP peer list complete", fetched.complete, True, fetched.reason))
    for row in rows:
        if _normalized_ip(row.get("neigh_router_id")) == neighbor:
            blockers.append(f"the cluster already has a peer with neighbor {neighbor} (id {row.get('id')})")
        elif row.get("bgp_id") == bgp_id:
            blockers.append(f"a peer with bgp_id {bgp_id} already exists")
    api_filter = filter_to_api(route_filter) if route_filter is not None else None
    filter_blockers, filter_checks = await _filter_blockers(ctx, api_filter)
    blockers += filter_blockers
    checks += filter_checks
    body: dict[str, Any] = {
        "bgp_id": bgp_id,
        "site_id": site_id,
        "neigh_as_number": neighbor_asn,
        "neigh_router_id": neighbor,
        "local_as_number": local_asn,
        "ebgp_multihop": ebgp_multihop,
        "hold_time": hold_time,
        "graceful_restart_enabled": graceful_restart,
        "graceful_restart_time": graceful_restart_time,
        "enabled": enabled,
        "share_over_rt": share_over_rt,
        "route_filter_enabled": api_filter is not None,
    }
    # Lab-verified: ZTB rejects a peer without local_router_id ("Invalid local router id").
    body["local_router_id"] = ipv4(local_router_id, "local_router_id")
    body["router_id"] = ipv4(router_id, "router_id") if router_id is not None else body["local_router_id"]
    if api_filter is not None:
        body["route_filter"] = api_filter

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh, _ = await cluster_bgp_peers(ctx, cluster_id)
        found = [r for r in fresh if r.get("bgp_id") == bgp_id]
        if not found:
            return readback("failed", read_back="the cluster's BGP peer list")
        new = found[0]
        same = (
            _normalized_ip(new.get("neigh_router_id")) == neighbor
            and new.get("neigh_as_number") == neighbor_asn
            and new.get("local_as_number") == local_asn
            and normalized_filter(new.get("route_filter")) == normalized_filter(api_filter)
        )
        return readback(
            "verified" if same else "unknown", bgp_id=bgp_id, peer_id=new.get("id"), created_ids=[bgp_id]
        )

    return Plan(
        tool="ztb_create_bgp_peer",
        action=f"add BGP peer {neighbor} (AS {neighbor_asn}) to cluster {cluster_id}",
        method="POST",
        path="/api/v3/Bgp/config",
        body=body,
        current={
            "cluster_id": cluster_id,
            "site_id": site_id,
            "existing_peers": [
                {
                    k: v
                    for k, v in shape_bgp_peer(r).items()
                    if k in ("bgp_id", "id", "neigh_router_id", "neigh_as_number")
                }
                for r in rows
            ],
        },
        identity={"peers": sorted((_peer_identity(r) for r in rows), key=lambda p: str(p.get("id")))},
        targets=[bgp_id],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(blockers),
        checks=tuple(checks),
        warnings=(
            "BGP authentication (a password) can only be set in the ZTB admin UI: the peer is created "
            "without one",
        ),
        verify=verify,
        verify_with={"tool": "ztb_get_bgp_peer", "arguments": {"cluster_id": cluster_id, "bgp_id": bgp_id}},
        recovery=(f"Delete the peer with ztb_delete_bgp_peer (bgp_id {bgp_id}) if it is not wanted.",),
    )


async def _peer(
    ctx: Context, cluster_id: int, bgp_id: str
) -> tuple[dict[str, Any] | None, list[dict[str, Any]], Check]:
    rows, fetched = await cluster_bgp_peers(ctx, cluster_id)
    check = Check("BGP peer list complete", fetched.complete, True, fetched.reason)
    matches = [r for r in rows if (r.get("bgp_id") or "") == bgp_id]
    if not matches and bgp_id:
        detail = "" if fetched.complete else f" (the peer list was incomplete: {fetched.reason})"
        raise ToolError(
            f"No BGP peer with bgp_id {bgp_id!r} in cluster {cluster_id}{detail}. Use ztb_list_bgp_peers"
        )
    return (matches[0] if len(matches) == 1 else None), rows, check


def _bgp_values(changes: BgpPatch, clear: list[str]) -> tuple[dict[str, Any], dict[str, Any] | None]:
    """(PUT-named values for merge_update, the new route filter if one is given). A new filter
    replaces the stored one as a whole, so it is not deep-merged."""
    values = changes.model_dump(exclude_unset=True, exclude={"route_filter"})
    values = {BGP_PATCH_TO_PUT.get(k, k): v for k, v in values.items()}
    if values.get("neigh_router_id") is not None:
        values["neigh_router_id"] = str(ip(values["neigh_router_id"], "neighbor_ip"))
    for key in ("local_router_id", "router_id"):
        if values.get(key) is not None:
            values[key] = ipv4(values[key], key)
    if "route_filter" in changes.model_fields_set:
        if changes.route_filter is None:
            raise ToolError("null is not a value here (route_filter): omit it, or name it in clear_fields")
        if "route_filter" in clear:
            raise ToolError("A field can't be both changed and cleared: route_filter")
        values["route_filter_enabled"] = True
        new_filter: dict[str, Any] | None = filter_to_api(changes.route_filter)
    else:
        new_filter = None
    if "route_filter" in clear:
        values["route_filter_enabled"] = False
    return values, new_filter


async def _plan_update_bgp(
    ctx: Context, cluster_id: int, bgp_id: str, changes: BgpPatch, clear_fields: list[str] | None
) -> Plan:
    clear = list(clear_fields or [])
    values, new_filter = _bgp_values(changes, clear)
    checks = list(await scope_checks(ctx, cluster_id=cluster_id))
    row, rows, list_check = await _peer(ctx, cluster_id, bgp_id)
    checks.append(list_check)
    # The PUT names only site_id + bgp_id: on a site with several clusters it could hit another one.
    _, blockers = await _bgp_site(ctx, cluster_id)
    if not bgp_id:
        blockers.append("the peer has no bgp_id, so the API can't address it: edit it in the ZTB admin UI")
    if row is None:
        blockers.append("the bgp_id does not name exactly one peer")
        row = {}
    raw = {k: row[k] for k in BGP_PUT_FIELDS if k in row}
    update = merge_update(raw, constructed(_BgpPut, values), BGP_CONTRACT, clear=clear)
    blockers += list(update.blockers)
    body, diff = dict(update.body), list(update.diff)
    if new_filter is not None:
        body["route_filter"] = new_filter
        diff += field_diff("route_filter", raw.get("route_filter"), new_filter)
    psk = row.get("psk")
    if row and not isinstance(psk, str):
        blockers.append("the stored BGP password can't be read, and sending the update would clear it")
    elif isinstance(psk, str) and is_masked(psk):
        blockers.append("the stored BGP password is masked, and sending it back would overwrite it")
    if "neigh_router_id" in values and any(
        r is not row and _normalized_ip(r.get("neigh_router_id")) == values["neigh_router_id"] for r in rows
    ):
        blockers.append(f"another peer of the cluster already has neighbor {values['neigh_router_id']}")
    if new_filter is not None:
        found, filter_checks = await _filter_blockers(ctx, new_filter)
        blockers += found
        checks += filter_checks
    old_filter = (raw.get("route_filter_enabled"), normalized_filter(raw.get("route_filter")))

    def finalize(body: dict[str, Any], preview: bool) -> dict[str, Any]:
        # A PUT without the password clears it: send the stored one back, but only on the wire.
        return {
            **body,
            "password": PASSWORD_PLACEHOLDER if preview else (psk if isinstance(psk, str) else ""),
        }

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh, _ = await cluster_bgp_peers(ctx, cluster_id)
        now = next((r for r in fresh if (r.get("bgp_id") or "") == bgp_id), None)
        if now is None:
            return readback("unknown", detail="the peer is no longer listed")
        preserved = now.get("psk") == psk
        filter_now = (now.get("route_filter_enabled"), normalized_filter(now.get("route_filter")))
        wanted_filter = (body.get("route_filter_enabled"), normalized_filter(body.get("route_filter")))
        evidence: dict[str, Any] = {
            "authentication_preserved": preserved,
            "route_filter_as_requested": filter_now == wanted_filter,
        }
        if not preserved:
            evidence["warning"] = "the BGP password changed or was cleared: set it again in the ZTB admin UI"
        fields = [k for k in BGP_PUT_FIELDS if k not in ("route_filter", "route_filter_enabled", "site_id")]
        done = all(now.get(k) == body.get(k) for k in fields if k in body)
        before = all(now.get(k) == raw.get(k) for k in fields if k in raw) and filter_now == old_filter
        if done and filter_now == wanted_filter and preserved:
            return readback("verified", **evidence)
        if before and not (done and filter_now == wanted_filter) and preserved:
            return readback("failed", **evidence)
        return readback("unknown", **evidence)

    return Plan(
        tool="ztb_update_bgp_peer",
        action=f"change BGP peer {bgp_id or '(no bgp_id)'} of cluster {cluster_id}",
        method="PUT",
        path="/api/v3/Bgp/config",
        body=body,
        finalize=finalize,
        current=_peer_view(row) if row else {"bgp_id": bgp_id},
        identity=_peer_identity(row),
        observed=_peer_status(row),
        targets=[bgp_id],
        tenant_ref=await tenant_of(ctx),
        diff=tuple(diff),
        blockers=tuple(blockers),
        checks=tuple(checks),
        warnings=(
            "the stored BGP password and route filter are sent back unchanged unless you change the filter",
        ),
        no_change=not diff,
        show_body=False,
        safe_to_repeat=True,  # a full PUT of the peer
        verify=verify,
        verify_with={"tool": "ztb_get_bgp_peer", "arguments": {"cluster_id": cluster_id, "bgp_id": bgp_id}},
    )


def delete_bgp_request(cluster_id: int, bgp_id: str) -> tuple[str, dict[str, Any] | None]:
    """(path, params) of a peer delete. Without a bgp_id there are no params, and the plan blocks."""
    return f"/api/v3/Bgp/config/{seg(cluster_id)}", ({"bgp_id": bgp_id} if bgp_id else None)


async def _plan_delete_bgp(ctx: Context, cluster_id: int, bgp_id: str) -> Plan:
    checks = list(await scope_checks(ctx, cluster_id=cluster_id))
    row, _, list_check = await _peer(ctx, cluster_id, bgp_id)
    checks.append(list_check)
    blockers = []
    if not bgp_id:
        blockers.append("the peer has no bgp_id, so the API can't delete it: delete it in the ZTB admin UI")
    if row is None:
        blockers.append("the bgp_id does not name exactly one peer")
    path, params = delete_bgp_request(cluster_id, bgp_id)

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh, fetched = await cluster_bgp_peers(ctx, cluster_id)
        if any((r.get("bgp_id") or "") == bgp_id for r in fresh):
            return readback("failed", read_back="the peer is still listed")
        return readback("verified" if fetched.complete else "unknown", read_back="gone from the peer list")

    shown = _peer_view(row) if row else {"bgp_id": bgp_id}
    return Plan(
        tool="ztb_delete_bgp_peer",
        action=f"delete BGP peer {bgp_id or '(no bgp_id)'} of cluster {cluster_id}",
        method="DELETE",
        path=path,
        params=params,
        current=shown,
        identity=_peer_identity(row or {}),
        observed=_peer_status(row),
        targets=[bgp_id],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(blockers),
        checks=tuple(checks),
        warnings=("routes learned from this peer are withdrawn as soon as it is deleted",),
        verify=verify,
        verify_with={"tool": "ztb_list_bgp_peers", "arguments": {"cluster_id": cluster_id}},
        recovery=(
            "Re-create it with ztb_create_bgp_peer; a BGP password has to be set again in the ZTB admin UI.",
        ),
    )


# ---- networks ------------------------------------------------------------------------------------


class NetworkPatch(Patch):
    """Network fields to change. Omitted fields stay as they are. The VLAN ID and the network
    address can't be changed (ZTB refuses both): to move a network, delete and re-create it."""

    name: Annotated[
        str | None, Field(pattern=NETWORK_NAME_PATTERN, description="Name (max 16 characters)")
    ] = None
    display_name: Annotated[str | None, Field(pattern=NAME_PATTERN, description="Display name")] = None
    max_devices: Annotated[int | None, Field(ge=1, le=65535, description="Maximum number of devices")] = None
    default_gateway: Annotated[
        str | None,
        Field(max_length=15, description="Gateway IP: a host address inside the network's range"),
    ] = None
    zone: Annotated[
        str | None,
        Field(
            pattern=NAME_PATTERN,
            description="LAN zone already used by a LAN network of the site (WAN/HA zones are refused)",
        ),
    ] = None
    prefix_length: Annotated[
        int | None,
        Field(
            ge=8,
            le=30,
            description="Widen the range to this prefix length (smaller number). ZTB can't narrow it "
            "again: undoing it means deleting and re-creating the network",
        ),
    ] = None


def _zones(rows: list[dict[str, Any]]) -> list[str]:
    return sorted({str(r["zone"]) for r in rows if r.get("zone") and is_lan(r)})


async def _validation(ctx: Context, path: str, params: dict[str, Any], key: str) -> tuple[bool | None, str]:
    section = await api_get_section(ctx, path, params)
    result = result_of(section.body) if section.availability == "ok" else None
    value = result.get(key) if isinstance(result, dict) else None
    if isinstance(value, bool):
        return value, "ok"
    return None, section.error or section.availability


async def _plan_create_network(
    ctx: Context,
    cluster_id: int,
    name: str,
    vlan_id: int,
    interface: str,
    network: str,
    default_gateway: str,
    zone: str,
    dhcp_service: str,
    display_name: str | None,
    description: str | None,
) -> Plan:
    net = strict_network(network, "network")
    if net.version != 4:
        raise ToolError("network must be an IPv4 network")
    if net.prefixlen > 30:
        raise ToolError("network must be /30 or larger, so it has room for a default gateway and devices")
    gateway_ip = ip(default_gateway, "default_gateway")
    if gateway_ip not in net or gateway_ip in (net.network_address, net.broadcast_address):
        raise ToolError(
            f"default_gateway must be a host address inside {net} (not its network or broadcast address)"
        )
    checks = list(await scope_checks(ctx, cluster_id=cluster_id))
    index = await cluster_index(ctx)
    site = index.sites.get(cluster_id) or {}
    site_id = site.get("site_id")
    blockers: list[str] = []
    if zone.strip().casefold() in NON_LAN_ZONES:
        blockers.append(f"zone {zone!r} is a WAN or HA zone: this tool creates LAN networks only")
    members, complete, _ = await _cluster_gateways(ctx, cluster_id)
    checks.append(
        Check("cluster members complete", complete, True, None if complete else "member list incomplete")
    )
    gateway_ids = sorted(str(m.get("gateway_id")) for m in members if m.get("gateway_id"))
    if not gateway_ids:
        blockers.append("the cluster has no gateways")
    rows: list[dict[str, Any]] = []
    vlan_exists = range_exists = None
    if site_id:
        interfaces = {
            str(g.get("gateway_id")): g.get("interfaces") or [] for g in await site_interfaces(ctx, site_id)
        }
        for gid in gateway_ids:
            names = {
                i.get("name")
                for i in interfaces.get(gid, [])
                if isinstance(i, dict) and i.get("interface_type") == "lan"
            }
            if interface not in names:
                blockers.append(f"gateway {gid} has no LAN interface named {interface!r}")
        fetched = await site_networks(ctx, site_id)
        checks.append(Check("site network list complete", fetched.complete, True, fetched.reason))
        rows = [r for r in fetched.rows if isinstance(r, dict)]
        zones = _zones(rows)
        if zone not in zones:
            blockers.append(
                f"zone {zone!r} is not used by any LAN network of this site (zones in use: "
                f"{', '.join(zones[:20]) or 'none'}): create the first network of a zone in the ZTB admin UI"
            )
        if any(str(r.get("name", "")).casefold() == name.casefold() for r in rows):
            blockers.append(f"the site already has a network named {name!r}")
        # ZTB's ip-range-validation is only verified for a range equal to or inside an existing one,
        # so check every overlap (including a new range that contains an existing one) locally too.
        for r in rows:
            try:
                existing = ipaddress.ip_network(f"{r.get('ip_range')}/{r.get('subnet')}", strict=False)
            except ValueError:
                continue
            if existing.version == net.version and existing.overlaps(net):
                blockers.append(f"{net} overlaps network {r.get('name')!r} ({existing})")
        vlan_exists, vlan_detail = await _validation(
            ctx, "/api/v2/Network/vlan-validation", {"site_id": site_id, "vlan_tag": vlan_id}, "vlanExists"
        )
        if vlan_exists is None:
            blockers.append(f"the VLAN ID could not be validated ({vlan_detail})")
        elif vlan_exists:
            blockers.append(f"VLAN {vlan_id} is already used at this site")
        range_exists, range_detail = await _validation(
            ctx,
            "/api/v2/Network/ip-range-validation",
            {"site_id": site_id, "ip": str(net.network_address), "subnet": net.prefixlen},
            "ipRangeExists",
        )
        if range_exists is None:
            blockers.append(f"the address range could not be validated ({range_detail})")
        elif range_exists:
            blockers.append(f"{net} overlaps a network that already exists at this site")
    body: dict[str, Any] = {
        "name": name,
        "display_name": display_name or name,
        "cluster_id": cluster_id,
        "interface": ",".join([interface] * len(gateway_ids)),
        "gateways": ",".join(gateway_ids),
        "tag": str(vlan_id),
        "ip_range": str(net.network_address),
        "subnet": str(net.prefixlen),
        "default_gateway": str(gateway_ip),
        "zone": zone,
        "network_type": "slash32",
        "dhcp_service": dhcp_service,
        "description": description or "",
    }

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh = await site_networks(ctx, site_id or "")
        found = [
            r
            for r in fresh.rows
            if isinstance(r, dict) and str(r.get("name", "")).casefold() == name.casefold()
        ]
        if not found:
            return readback("failed" if fresh.complete else "unknown", read_back="the site's network list")
        if len(found) > 1:
            return readback("unknown", detail=f"{len(found)} networks named {name!r}")
        new_id = str(found[0].get("id"))
        record, status = await get_or_status(ctx, f"/api/v2/Network/get/{seg(new_id)}")
        stored = result_of(record) if status is None else None
        same = isinstance(stored, dict) and (
            digits_to_int(stored.get("tag")) == vlan_id
            and stored.get("ip_range") == body["ip_range"]
            and str(stored.get("subnet")) == body["subnet"]
            and cluster_int(stored) == cluster_id
        )
        evidence = {"network_id": new_id}
        if isinstance(stored, dict):
            evidence |= {
                "current_state": stored.get("current_state"),
                "enforcement_on": stored.get("enforcement_on"),
            }
        return readback("verified" if same else "unknown", created_ids=[new_id], **evidence)

    return Plan(
        tool="ztb_create_network",
        action=f"create LAN network {name!r} (VLAN {vlan_id}, {net}) in cluster {cluster_id}",
        method="POST",
        path="/api/v2/Network/",
        body=body,
        current={
            "cluster_id": cluster_id,
            "site_id": site_id,
            "gateways": gateway_ids,
            "vlan_in_use": vlan_exists,
            "range_in_use": range_exists,
            "existing_networks": len(rows),
        },
        identity={
            "networks": sorted(
                (
                    [
                        r.get("id"),
                        r.get("name"),
                        r.get("tag"),
                        r.get("ip_range"),
                        r.get("subnet"),
                        r.get("zone"),
                    ]
                    for r in rows
                ),
                key=str,
            ),
            "gateways": gateway_ids,
            "vlan_in_use": vlan_exists,
            "range_in_use": range_exists,
        },
        targets=[name],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(blockers),
        checks=tuple(checks),
        warnings=(
            "the network comes up with enforcement on (current_state protected): ZTB policies apply to "
            "devices on it immediately",
        ),
        verify=verify,
        verify_with={
            "tool": "ztb_list_networks",
            "arguments": {"site_id": site_id, "cluster_id": cluster_id},
        },
        recovery=("Delete the network with ztb_delete_network if it is not wanted.",),
    )


def _stored_range(record: dict[str, Any]) -> ipaddress.IPv4Network | ipaddress.IPv6Network | None:
    try:
        return ipaddress.ip_network(f"{record.get('ip_range')}/{record.get('subnet')}", strict=False)
    except ValueError:
        return None


def _range_blockers(
    network: dict[str, Any], others: list[dict[str, Any]], prefix: int
) -> tuple[list[str], ipaddress.IPv4Network | ipaddress.IPv6Network | None]:
    """(blockers, the widened range) for a new prefix length. ZTB only widens a range."""
    current = _stored_range(network)
    if current is None:
        return ["the network's stored range can't be read"], None
    if prefix > current.prefixlen:
        return [
            f"ZTB can't narrow a network (/{current.prefixlen} to /{prefix}): delete and re-create it"
        ], None
    try:
        wider = ipaddress.ip_network(f"{network.get('ip_range')}/{prefix}", strict=True)
    except ValueError:
        start = ipaddress.ip_network(f"{network.get('ip_range')}/{prefix}", strict=False).network_address
        return [
            f"{current.network_address} is not the start of a /{prefix} (that would be {start}), and ZTB "
            "can't move a network's address: delete and re-create it"
        ], None
    blockers = []
    for row in others:
        existing = _stored_range(row)
        if existing is not None and existing.version == wider.version and existing.overlaps(wider):
            blockers.append(f"{wider} overlaps network {row.get('name')!r} ({existing})")
    return blockers, wider


async def _plan_update_network(ctx: Context, network_id: str, changes: NetworkPatch) -> Plan:
    values = changes.model_dump(exclude_unset=True)
    for key in ("name", "display_name", "max_devices", "default_gateway", "zone", "prefix_length"):
        if key in values and values[key] is None:
            raise ToolError(f"null is not a value here ({key}): omit it to keep the stored value")
    if values.get("max_devices") is not None:
        values["max_devices"] = str(values["max_devices"])  # stored as a digit string
    if not values:
        raise ToolError(
            "Nothing to change: set name, display_name, max_devices, default_gateway, zone or prefix_length"
        )
    blockers: list[str] = []
    warnings: list[str] = []
    if values.keys() & {"name", "zone", "prefix_length", "default_gateway"}:
        network = await get_network(ctx, network_id)
        site = (await cluster_index(ctx)).sites.get(cluster_int(network))
        rows: list[dict[str, Any]] = []
        if site is None:
            blockers.append("the network's site can't be determined, so the change can't be checked")
        else:
            fetched = await site_networks(ctx, site["site_id"])
            if not fetched.complete:
                blockers.append(f"the site's network list is incomplete ({fetched.reason})")
            rows = [r for r in fetched.rows if isinstance(r, dict)]
        others = [r for r in rows if str(r.get("id")) != network_id]
        if values.get("name") is not None:
            # Network names identify networks in ZTB's UI (and the create read-back): keep them unique.
            wanted = values["name"].casefold()
            if any(str(r.get("name", "")).casefold() == wanted for r in others):
                blockers.append(f"the site already has another network named {values['name']!r}")
        effective = _stored_range(network)
        if "prefix_length" in values:
            prefix = values.pop("prefix_length")
            values["subnet"] = str(prefix)  # an unchanged prefix leaves no diff: no_change
            if effective is None or prefix != effective.prefixlen:
                found, wider = _range_blockers(network, others, prefix)
                blockers += found
                if wider is not None:
                    effective = wider
                warnings += [
                    "ZTB can't narrow a network again: undoing this means deleting and re-creating it",
                    "the DHCP range is not widened with it (it stays as stored)",
                ]
        if "default_gateway" in values:
            gateway = ip(values["default_gateway"], "default_gateway")
            values["default_gateway"] = str(gateway)
            if effective is None:
                blockers.append("the network's range can't be read, so the gateway can't be checked")
            elif gateway not in effective or gateway in (
                effective.network_address,
                effective.broadcast_address,
            ):
                blockers.append(f"default_gateway must be a host address inside {effective}")
        if "zone" in values:
            # ZTB stores any zone string unchecked (WAN Zone and unknown names included).
            wanted_zone = values["zone"].strip().casefold()
            known = {z.casefold(): z for z in _zones(rows)}
            if wanted_zone in NON_LAN_ZONES:
                blockers.append(f"zone {values['zone']!r} is a WAN or HA zone: LAN networks only")
            elif wanted_zone not in known:
                blockers.append(
                    f"zone {values['zone']!r} is not used by any LAN network of this site (zones in use: "
                    f"{', '.join(sorted(known.values())[:20]) or 'none'})"
                )
            else:
                values["zone"] = known[wanted_zone]
                if values["zone"] != network.get("zone"):
                    warnings.append(
                        "the policies of the new zone apply to devices on this network immediately"
                    )
    return await _plan_network(
        ctx,
        "ztb_update_network",
        network_id,
        values,
        f"change network {network_id}",
        warnings=tuple(warnings),
        lan_only=True,
        extra_blockers=tuple(blockers),
        verify_with={"tool": "ztb_get_network", "arguments": {"network_id": network_id}},
    )


async def _plan_delete_network(ctx: Context, network_id: str) -> Plan:
    network = await get_network(ctx, network_id)
    cluster_id = cluster_int(network)
    checks = list(await scope_checks(ctx, cluster_id=cluster_id)) if cluster_id is not None else []
    blockers: list[str] = []
    warnings = ["devices on this network lose connectivity as soon as it is deleted"]
    if cluster_id is None:
        blockers.append("the network has no cluster_id")
    if not is_lan(network):
        blockers.append("only LAN networks can be deleted with this tool (this one is a WAN or HA network)")
    row, problem = await network_row(ctx, network)
    checks.append(Check("network listed in its site", row is not None, True, problem))
    site = (await cluster_index(ctx)).sites.get(cluster_id) if cluster_id is not None else None
    dangling: list[str] = []
    try:
        cidr = ipaddress.ip_network(f"{network.get('ip_range')}/{network.get('subnet')}", strict=False)
    except ValueError:
        cidr = None
        blockers.append("the network's address range can't be read")
    if site is not None and cidr is not None:
        routes, route_check = await _routes(ctx, site["site_id"])
        checks.append(route_check)
        for route in routes:
            hop = _normalized_ip(route.get("nexthop"))
            if hop is not None and ipaddress.ip_address(hop) in cidr:
                dangling.append(str(route.get("id")))
        if dangling:
            blockers.append(
                f"static route(s) {', '.join(dangling[:10])} use a next hop inside this network: delete or "
                "change them first"
            )
    assignments = await api_get_section(
        ctx, f"/api/v2/Network/assignments/{seg(network_id)}", {"page": 0, "limit": 1}
    )
    count = (result_of(assignments.body) or {}).get("count") if assignments.availability == "ok" else None
    # The live device count goes to `observed` only: devices come and go, and the prompt and the
    # plan_id must not change with them.
    if isinstance(count, int):
        warnings.append("devices assigned to it lose connectivity: see observed.assigned_devices")
    else:
        warnings.append("the devices assigned to this network could not be counted")

    async def verify(ctx: Context, plan: Plan) -> Any:
        body, status = await get_or_status(ctx, f"/api/v2/Network/get/{seg(network_id)}")
        record = result_of(body) if status is None else None
        if (
            status == 404
            or not (isinstance(record, dict) and record.get("id"))
            or (record or {}).get("is_deleted")
        ):
            return readback("verified", read_back="the network is gone")
        if site is None:
            return readback("unknown")
        fetched = await site_networks(ctx, site["site_id"])
        listed = any(isinstance(r, dict) and str(r.get("id")) == network_id for r in fetched.rows)
        if not listed and fetched.complete:
            return readback("verified", read_back="gone from the site's network list")
        return readback("failed" if listed else "unknown")

    view = {
        "id": network.get("id"),
        "name": network.get("name"),
        "vlan_id": digits_to_int(network.get("tag")),
        "network": str(cidr) if cidr else None,
        "zone": network.get("zone"),
        "cluster_id": cluster_id,
    }
    return Plan(
        tool="ztb_delete_network",
        action=f"delete network {network_id} of cluster {cluster_id}",
        method="DELETE",
        path=f"/api/v2/Network/delete/{seg(network_id)}",
        current=compact(view),
        identity={
            k: network.get(k)
            for k in ("id", "name", "tag", "ip_range", "subnet", "zone", "cluster_id", "updated_at")
        }
        | {"dangling_routes": sorted(dangling)},
        observed={"assigned_devices": count} if isinstance(count, int) else None,
        targets=[network_id],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(blockers),
        checks=tuple(checks),
        warnings=tuple(warnings),
        verify=verify,
        verify_with={"tool": "ztb_get_network", "arguments": {"network_id": network_id}},
        recovery=("A deleted network can't be restored: re-create it with ztb_create_network.",),
    )


# ---- tools ---------------------------------------------------------------------------------------


def register(mcp: MCPServer, options: WriteOptions) -> None:
    tool, confirmation = options.tool, options.confirmation_for

    @tool(mcp, TOOLS, destructive=False, idempotent=False)
    async def ztb_create_static_route(
        ctx: Context,
        site_id: SiteId,
        subnet: Annotated[
            str, Field(max_length=49, description="Destination network with prefix, e.g. 10.0.50.0/24")
        ],
        nexthop: Annotated[str, Field(max_length=45, description="Next hop IP address (same family)")],
        interface: InterfaceName,
        plan: Annotated[Plan, Resolve(_plan_create_route)],
        answer: confirmation(_plan_create_route),
        metric: Metric = 1,
        enabled: Annotated[bool, Field(description="Route enabled")] = True,
        share_over_rt: Annotated[bool, Field(description="Share the route over the routing table")] = False,
        description: Description = None,
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Add a static route at a site (all its gateways), active immediately. The subnet must be
        a network address with a prefix (no host bits); a route with the same subnet and next hop
        is refused. The interface must be a LAN or WAN interface of the site's gateways. Asks the
        user to confirm. Returns the new route's id in created_ids."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_update_static_route(
        ctx: Context,
        site_id: SiteId,
        route_id: RouteId,
        changes: StaticRoutePatch,
        plan: Annotated[Plan, Resolve(_plan_update_route)],
        answer: confirmation(_plan_update_route),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Change a static route: subnet, next hop, interface, metric, enabled, sharing or
        description. Everything else is sent back unchanged. Routes with per-gateway next hops are
        refused. Asks the user to confirm. IDs from ztb_list_static_routes."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_delete_static_route(
        ctx: Context,
        site_id: SiteId,
        route_id: RouteId,
        plan: Annotated[Plan, Resolve(_plan_delete_route)],
        answer: confirmation(_plan_delete_route),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Delete one static route of a site, effective immediately. Asks the user to confirm.
        IDs from ztb_list_static_routes."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=False, idempotent=False)
    async def ztb_create_bgp_peer(
        ctx: Context,
        cluster_id: ClusterId,
        neighbor_ip: Annotated[str, Field(max_length=45, description="Neighbor IP address")],
        neighbor_asn: Asn,
        local_asn: Asn,
        local_router_id: Annotated[
            str,
            Field(
                max_length=15,
                description="IPv4 router ID of the cluster's side (ZTB requires it), e.g. its LAN gateway IP",
            ),
        ],
        plan: Annotated[Plan, Resolve(_plan_create_bgp)],
        answer: confirmation(_plan_create_bgp),
        router_id: Annotated[
            str | None, Field(max_length=15, description="IPv4 router ID (default: local_router_id)")
        ] = None,
        hold_time: Annotated[int, Field(ge=3, le=65535, description="Hold time in seconds")] = 180,
        ebgp_multihop: Annotated[int, Field(ge=1, le=255, description="eBGP multihop TTL")] = 1,
        graceful_restart: Annotated[bool, Field(description="Graceful restart")] = False,
        graceful_restart_time: Annotated[int, Field(ge=1, le=3600, description="Restart time (s)")] = 120,
        enabled: Annotated[bool, Field(description="Peer enabled")] = True,
        share_over_rt: Annotated[
            bool, Field(description="Share learned routes over the routing table")
        ] = False,
        route_filter: Annotated[
            RouteFilter | None,
            Field(description="Optional route filter: import/export entries of network groups"),
        ] = None,
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Add a BGP peer to a cluster, active immediately. No password can be set here (only in
        the ZTB admin UI). Route filter groups must be user network groups with IP prefixes. A peer
        with the same neighbor is refused, and so are sites with more than one cluster. Asks the
        user to confirm. Returns the peer's bgp_id in created_ids."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_update_bgp_peer(
        ctx: Context,
        cluster_id: ClusterId,
        bgp_id: BgpId,
        changes: BgpPatch,
        plan: Annotated[Plan, Resolve(_plan_update_bgp)],
        answer: confirmation(_plan_update_bgp),
        clear_fields: Annotated[
            list[Literal["route_filter"]] | None, Field(description="route_filter: remove the route filter")
        ] = None,
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Change a BGP peer: neighbor IP or AS, local AS, router IDs, timers, graceful restart,
        enabled, route sharing, or the route filter (a new complete filter, or clear_fields
        ["route_filter"]). The stored password and route filter are kept unless changed; the
        read-back reports authentication_preserved. Peers without a bgp_id are refused. Asks the
        user to confirm. IDs from ztb_list_bgp_peers."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_delete_bgp_peer(
        ctx: Context,
        cluster_id: ClusterId,
        bgp_id: BgpId,
        plan: Annotated[Plan, Resolve(_plan_delete_bgp)],
        answer: confirmation(_plan_delete_bgp),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Delete one BGP peer of a cluster, effective immediately (its routes are withdrawn).
        Peers without a bgp_id are refused. Asks the user to confirm. IDs from ztb_list_bgp_peers."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=False, idempotent=False)
    async def ztb_create_network(
        ctx: Context,
        cluster_id: ClusterId,
        name: Annotated[
            str, Field(pattern=NETWORK_NAME_PATTERN, description="Name: letters, digits, _ . - (max 16)")
        ],
        vlan_id: Annotated[
            int, Field(ge=1, le=4094, description="VLAN ID (1-4094), not used at the site yet")
        ],
        interface: InterfaceName,
        network: Annotated[
            str, Field(max_length=18, description="IPv4 network with prefix, e.g. 10.0.40.0/24")
        ],
        default_gateway: Annotated[
            str, Field(max_length=15, description="Gateway address inside the network")
        ],
        zone: Annotated[
            str, Field(min_length=1, max_length=64, pattern=TEXT_PATTERN, description="Zone name")
        ],
        plan: Annotated[Plan, Resolve(_plan_create_network)],
        answer: confirmation(_plan_create_network),
        dhcp_service: Annotated[
            Literal["no_dhcp", "inherit"], Field(description="no_dhcp or inherit")
        ] = "no_dhcp",
        display_name: Annotated[str | None, Field(pattern=NAME_PATTERN, description="Display name")] = None,
        description: Description = None,
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Create a LAN network (VLAN) in a cluster, on the LAN interface with this name on every
        gateway of the cluster. Enforcement is on immediately. The VLAN ID and address range must be
        free at the site (checked with ZTB's own validation), and the zone must already be used by a
        LAN network of the site. Asks the user to confirm. Returns the new network ID in created_ids."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_update_network(
        ctx: Context,
        network_id: NetworkId,
        changes: NetworkPatch,
        plan: Annotated[Plan, Resolve(_plan_update_network)],
        answer: confirmation(_plan_update_network),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Change a LAN network: name, display name, maximum devices, default gateway (inside its
        range), zone (a LAN zone the site already uses) or prefix_length (widen only: ZTB can't
        narrow it again or move the network address; overlaps with the site's networks are refused).
        Every other setting is sent back unchanged (DHCP and DNS have their own tools); the VLAN ID
        can't be changed. Asks the user to confirm. ID from ztb_list_networks."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_delete_network(
        ctx: Context,
        network_id: NetworkId,
        plan: Annotated[Plan, Resolve(_plan_delete_network)],
        answer: confirmation(_plan_delete_network),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Delete a LAN network, effective immediately. The preview shows its VLAN, range and how
        many devices are assigned; it is refused while a static route's next hop lies inside it.
        Asks the user to confirm. ID from ztb_list_networks."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=False, idempotent=False)
    async def ztb_create_ospf_config(
        ctx: Context,
        cluster_id: ClusterId,
        area: OspfArea,
        networks: OspfNetworks,
        interfaces: OspfInterfaces,
        plan: Annotated[Plan, Resolve(plan_create_ospf)],
        answer: confirmation(plan_create_ospf),
        router_id: Annotated[
            str | None,
            Field(
                max_length=15,
                description="IPv4 router ID. Default: the one the cluster's OSPF configurations already "
                "use (ZTB keeps one per VRF), else none (the gateways pick one)",
            ),
        ] = None,
        hello_interval: Annotated[Seconds, Field(description="Hello interval in seconds")] = 10,
        dead_interval: Annotated[Seconds, Field(description="Dead interval in seconds (> hello)")] = 40,
        retransmit_interval: Annotated[Seconds, Field(description="Retransmit interval in seconds")] = 5,
        transmit_delay: Annotated[
            int | None, Field(ge=1, le=65535, description="Transmit delay in seconds (default: ZTB's)")
        ] = None,
        cost: Annotated[
            int | None, Field(ge=1, le=65535, description="Interface cost (default: from bandwidth)")
        ] = None,
        priority: Annotated[int, Field(ge=0, le=255, description="Router priority (0: never DR)")] = 1,
        bandwidth: Annotated[int, Field(ge=1, le=100000, description="Bandwidth in Mbit/s")] = 100,
        mtu_ignore: Annotated[bool, Field(description="Ignore MTU mismatches with neighbours")] = False,
        redistribute: Annotated[
            Redistribute, Field(description="none, or connected: redistribute connected networks")
        ] = "none",
        enabled: Annotated[bool, Field(description="Configuration enabled")] = True,
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Add an OSPF configuration (OSPFv2, default VRF) to a cluster: an area on networks inside
        the cluster's LAN networks, on LAN interfaces every gateway of the cluster has. Active
        immediately. Networks another OSPF configuration of the cluster already covers are refused,
        and so are WAN/HA networks, a router ID other than the one the cluster already uses, and sites
        with more than one cluster. No authentication key can be set here (only in the ZTB admin
        UI), and there is deliberately no delete tool (disable it instead). Asks the user to
        confirm. Returns the new configuration's id in created_ids; existing ones are listed by
        ztb_get_routing_status."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_update_ospf_config(
        ctx: Context,
        cluster_id: ClusterId,
        ospf_id: Annotated[
            str,
            Field(pattern=UUID_PATTERN, description="The configuration's id, from ztb_get_routing_status"),
        ],
        changes: OspfPatch,
        plan: Annotated[Plan, Resolve(plan_update_ospf)],
        answer: confirmation(plan_update_ospf),
        clear_fields: Annotated[
            list[Literal["cost", "transmit_delay"]] | None,
            Field(description="cost or transmit_delay: back to ZTB's default"),
        ] = None,
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Change an OSPF configuration of a cluster: area, networks (the complete new list), LAN
        interfaces (set on every current gateway of the cluster), timers, cost, priority, bandwidth,
        MTU ignore, redistribution or enabled. Every other field, including the stored
        authentication key, is sent back unchanged; the read-back reports authentication_preserved,
        and phase partial with a message if ZTB dropped the key. The router ID, VRF and
        authentication can't be changed here. Asks the user to confirm. IDs from
        ztb_get_routing_status."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)
