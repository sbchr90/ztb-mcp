"""Configuration write tools: cluster NTP, site settings and DNS, network DHCP and DNS, and
per-interface WAN monitoring.

Every update is read-modify-write: the plan GETs the stored object, changes only what the caller
set, and sends the rest back as it was (`_merge.merge_update`). Live-verified shapes:
- NTP: `GET /api/v2/cluster/ntp-servers/{id}` answers `{response: {cluster_id, ntp_servers: "a,b"}}`
  (the envelope key is `response`); the write is `POST /api/v2/cluster/ntp-servers`.
- Site: `siteByID` returns `dns` as a list of strings (`[""]` when empty) while the PUT takes a
  string. NAT, hub connection and route sharing are not in the site GET: they are per cluster
  (`clusterByName`), so the PUT gets the value all the site's clusters share, and the call is
  blocked if they disagree. `secret_key` is never sent.
- Network: the GET by ID lacks `gateway_id`, which the PUT needs as `gateways`; it comes from
  the network's row in its site's network list (`/api/v2/Network/?siteId=`; listed by
  `cluster_id`, the rows have no gateway_id). `dhcp_range` is not part of the PUT.
- DHCP reservations are not offered (lab-verified 2026-12-26): `reserveIPByNetwork` only adds, no
  endpoint removes one, `ip-reservations` reads back null, and the entry shows up only in
  `/Network/assignments` with an empty `assignment_type`, so neither the result nor the `type`
  ZTB expects can be checked.
- Gateway interfaces (LAN only, admin state and MTU): see `_interface.py`.
- Interface monitoring has no envelope: `{gateway_id, interfaces: [...] | null}`; each interface's
  `status` is live telemetry and is neither compared nor shown.
Cluster-scope DNS is not offered: its only write path is the full cluster PUT, which also carries
HA switchover and upgrade fields.
No `from __future__ import annotations` (see _guard.py).
"""

import re
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.resolve import Resolve
from pydantic import Field

from .._common import (
    UUID_PATTERN,
    ClusterId,
    GatewayId,
    SiteId,
    api_get,
    api_get_section,
    seg,
)
from ..networks import cluster_int, is_lan, network_row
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
from ._interface import InterfacePatch, plan_interface
from ._merge import Patch, UpdateContract, merge_update
from ._support import (
    NAME_PATTERN,
    constructed,
    readback,
    result_of,
    server_address,
    split_list,
    unique_servers,
)

GROUP = "configuration"
TOOLS = (
    "ztb_set_cluster_ntp_servers",
    "ztb_update_site_settings",
    "ztb_update_dns_settings",
    "ztb_update_network_dhcp",
    "ztb_update_interface_monitoring",
    "ztb_update_gateway_interface",
)

SITE_HINT = "Use ztb_list_sites to find valid site IDs"
NETWORK_ID_PATTERN = r"^[A-Za-z0-9_-]{1,64}$"
DnsServers = Annotated[
    list[Annotated[str, Field(max_length=45)]],
    Field(min_length=1, max_length=4, description="DNS server IP addresses, in priority order (1-4)"),
]
NetworkId = Annotated[
    str, Field(pattern=NETWORK_ID_PATTERN, description="Network (VLAN) ID, from ztb_get_site or the admin UI")
]


# ---- NTP -------------------------------------------------------------------------------------------


async def _ntp(ctx: Context, cluster_id: int) -> tuple[list[str], dict[str, Any]]:
    body = await api_get(ctx, f"/api/v2/cluster/ntp-servers/{seg(cluster_id)}", hint="Use ztb_list_sites")
    record = body.get("response") if isinstance(body, dict) and "response" in body else result_of(body)
    if not isinstance(record, dict):
        raise ToolError(f"The NTP configuration of cluster {cluster_id} could not be read")
    return split_list(record.get("ntp_servers")), record


async def _plan_ntp(ctx: Context, cluster_id: int, servers: list[str]) -> Plan:
    wanted = unique_servers(servers, what="NTP servers")
    checks = await scope_checks(ctx, cluster_id=cluster_id)
    current, record = await _ntp(ctx, cluster_id)
    blockers = []
    if record.get("cluster_id") is not None and str(record.get("cluster_id")) != str(cluster_id):
        blockers.append(f"the NTP read returned cluster {record.get('cluster_id')}, not {cluster_id}")

    async def verify(ctx: Context, plan: Plan) -> Any:
        now, _ = await _ntp(ctx, cluster_id)
        phase = "verified" if now == wanted else "failed" if now == current else "unknown"
        return readback(phase, ntp_servers=now)

    return Plan(
        tool="ztb_set_cluster_ntp_servers",
        action=f"set the NTP servers of cluster {cluster_id}",
        method="POST",
        path="/api/v2/cluster/ntp-servers",
        body={"cluster_id": cluster_id, "ntp_servers": ",".join(wanted)},
        current={"cluster_id": cluster_id, "ntp_servers": current},
        identity={"cluster_id": cluster_id, "ntp_servers": current},
        targets=[cluster_id],
        tenant_ref=await tenant_of(ctx),
        diff=({"field": "ntp_servers", "before": current, "after": wanted},),
        blockers=tuple(blockers),
        checks=checks,
        no_change=current == wanted,
        safe_to_repeat=True,  # sets the complete list
        verify=verify,
        verify_with={"tool": "ztb_get_cluster", "arguments": {"cluster_id": cluster_id}},
        recovery=(f"Restore the previous servers: {', '.join(current) or '(none)'}.",),
    )


# ---- site ----------------------------------------------------------------------------------------------

CLUSTER_LEVEL = ("nat_enabled", "connect_to_hub", "share_bgp_route_over_vpn", "share_ospf_route_over_vpn")
SITE_PUT_FIELDS = (
    "name",
    "display_name",
    "dns",
    "dns_proxy_mode",
    "dnsproxy_ddns_enabled",
    "dnssec_mode",
    "doh_enabled",
    "doh_upstreams",
    "prealloc_ip_range",
    "proxy_rt_vlan",
    "public_ip",
    "synthetic_ip_range",
    *CLUSTER_LEVEL,
)
SITE_CONTRACT = UpdateContract(fields=SITE_PUT_FIELDS)
SITE_PREVIEW = (
    "id",
    "name",
    "display_name",
    "dns",
    "dns_proxy_mode",
    "dnssec_mode",
    "doh_enabled",
    "doh_upstreams",
    "dnsproxy_ddns_enabled",
    "template_id",
)


class SitePatch(Patch):
    """Site settings to change. Omitted fields stay as they are."""

    display_name: Annotated[str | None, Field(pattern=NAME_PATTERN, description="Display name")] = None
    dns_servers: Annotated[
        list[Annotated[str, Field(max_length=45)]] | None,
        Field(min_length=1, max_length=4, description="Site DNS server IPs, in priority order (1-4)"),
    ] = None
    doh_enabled: Annotated[bool | None, Field(description="DNS over HTTPS")] = None
    dnsproxy_ddns_enabled: Annotated[
        bool | None, Field(description="Dynamic DNS updates by the DNS proxy")
    ] = None


class _SitePut(Patch):
    display_name: Any = None
    dns: Any = None
    doh_enabled: Any = None
    dnsproxy_ddns_enabled: Any = None


async def _site_state(ctx: Context, site_id: str) -> tuple[dict[str, Any], list[dict[str, Any]], list[str]]:
    """(site record, per-cluster values of the four cluster-level fields, blockers)."""
    body = await api_get(ctx, f"/api/v2/Site/siteByID/{seg(site_id)}", hint=SITE_HINT)
    site = result_of(body)
    if not isinstance(site, dict) or not site.get("name"):
        raise ToolError(f"Site {site_id} not found. {SITE_HINT}")
    overview = await api_get(ctx, f"/api/v2/Site/siteByID/{seg(site_id)}/overview", hint=SITE_HINT)
    clusters = (result_of(overview) or {}).get("clusters") or []
    blockers: list[str] = []
    values: list[dict[str, Any]] = []
    if not clusters:
        blockers.append("the site has no clusters, so its NAT, hub and route-sharing settings can't be read")
    for cluster in clusters:
        cid, cname = cluster.get("cluster_id"), cluster.get("cluster_name")
        found = await api_get(
            ctx,
            "/api/v2/cluster/clusterByName/get",
            {"cluster_name": cname, "site_name": site.get("name")},
            hint="Use ztb_get_site",
        )
        record = result_of(found) or {}
        if record.get("cluster_id") != cid:
            blockers.append(f"cluster {cid} could not be read by name (the lookup returned another cluster)")
            continue
        entry = {"cluster_id": cid, "cluster_name": cname}
        for key in CLUSTER_LEVEL:
            value = record.get(key)
            if not isinstance(value, bool):
                blockers.append(f"cluster {cid}: {key} is missing or not a boolean")
            entry[key] = value
        values.append(entry)
    for key in CLUSTER_LEVEL:
        seen = {v.get(key) for v in values}
        if len(seen) > 1:
            blockers.append(
                f"the site's clusters disagree on {key}: the site update would overwrite it on every "
                "cluster, so change it per cluster in the admin UI first"
            )
    return site, values, blockers


def _site_raw(site: dict[str, Any], clusters: list[dict[str, Any]]) -> dict[str, Any]:
    raw = {k: site[k] for k in SITE_PUT_FIELDS if k in site}
    if "dns" in site:
        raw["dns"] = ",".join(split_list(site.get("dns")))  # GET: list (or [""]), PUT: string
    if clusters:
        for key in CLUSTER_LEVEL:
            raw[key] = clusters[0].get(key)
    return raw


def _site_view(site: dict[str, Any], clusters: list[dict[str, Any]]) -> dict[str, Any]:
    view = {k: site.get(k) for k in SITE_PREVIEW if k in site}
    if "dns" in view:
        view["dns"] = split_list(view["dns"])
    view["clusters"] = clusters
    return view


async def _plan_site(ctx: Context, tool: str, site_id: str, values: dict[str, Any], action: str) -> Plan:
    checks = await scope_checks(ctx, site_id=site_id)
    site, clusters, blockers = await _site_state(ctx, site_id)
    update = merge_update(_site_raw(site, clusters), constructed(_SitePut, values), SITE_CONTRACT)
    blockers += list(update.blockers)
    warnings = [
        "secret_key is never sent by this tool; the site GET returns it empty, so whether ZTB keeps "
        "it can't be checked"
    ]
    if site.get("template_id"):
        warnings.append("the site uses a template, whose settings may override this change")
    warnings.append(
        f"{', '.join(CLUSTER_LEVEL)} are sent with the value the site's clusters share now; the "
        "read-back checks that they stayed"
    )

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh, fresh_clusters, _ = await _site_state(ctx, site_id)
        # Without every cluster's four values read back, "unchanged" can't be claimed. (Clusters that
        # now disagree are not a read problem: that is a change the comparison below reports.)
        unread = sorted(
            {c.get("cluster_id") for c in clusters}
            - {
                c.get("cluster_id")
                for c in fresh_clusters
                if all(isinstance(c.get(k), bool) for k in CLUSTER_LEVEL)
            },
            key=str,
        )
        if unread:
            return readback("unknown", cluster_values_unchanged=None, clusters_not_read_back=unread)
        now = _site_raw(fresh, fresh_clusters)
        states = []
        for change in update.diff:
            value = now.get(change["field"])
            states.append(
                "done" if value == change["after"] else "before" if value == change["before"] else "other"
            )
        moved = [
            {"cluster_id": c.get("cluster_id"), "field": k, "before": before.get(k), "after": c.get(k)}
            for c in fresh_clusters
            for before in clusters
            if before.get("cluster_id") == c.get("cluster_id")
            for k in CLUSTER_LEVEL
            if before.get(k) != c.get(k)
        ]
        evidence: dict[str, Any] = {"cluster_values_unchanged": not moved}
        if moved:
            evidence["cluster_values_changed"] = moved
        if states and all(s == "done" for s in states) and not moved:
            return readback("verified", **evidence)
        if states and all(s == "before" for s in states) and not moved:
            return readback("failed", **evidence)
        return readback("unknown", **evidence)

    return Plan(
        tool=tool,
        action=action,
        method="PUT",
        path=f"/api/v2/Site/{seg(site_id)}",
        body=update.body,
        current=_site_view(site, clusters),
        identity={k: site.get(k) for k in SITE_PUT_FIELDS + ("id", "template_id")} | {"clusters": clusters},
        targets=[site_id],
        tenant_ref=await tenant_of(ctx),
        diff=update.diff,
        blockers=tuple(blockers),
        checks=checks,
        warnings=tuple(warnings),
        no_change=update.no_change,
        show_body=False,
        safe_to_repeat=True,
        verify=verify,
        verify_with={"tool": "ztb_get_site", "arguments": {"site_id": site_id}},
    )


def _site_values(changes: SitePatch) -> dict[str, Any]:
    values = changes.model_dump(exclude_unset=True)
    if "dns_servers" in values:
        servers = values.pop("dns_servers")
        values["dns"] = (
            None if servers is None else ",".join(unique_servers(servers, what="DNS servers", ips_only=True))
        )
    return values


async def _plan_site_settings(ctx: Context, site_id: str, changes: SitePatch) -> Plan:
    return await _plan_site(
        ctx, "ztb_update_site_settings", site_id, _site_values(changes), f"update settings of site {site_id}"
    )


# ---- networks ------------------------------------------------------------------------------------------

NETWORK_PUT_FIELDS = (
    "airgap_plus_mask",
    "broadcast_relay_port",
    "default_gateway",
    "dhcp_client",
    "dhcp_profile_id",
    "dhcp_service",
    "display_name",
    "dns_forwarding",
    "gateways",
    "interface",
    "ip_range",
    "max_devices",
    "name",
    "nat",
    "per_network_dns",
    "publish_as_zpa",
    "secondary_wan_mode",
    "slash30_range",
    "status",
    "subnet",
    "vrrp_enabled",
    "vrrp_virtual_ip",
    "vrrp_virtual_router_id",
    "wan_nexthop_ip",
    "zone",
)
_NETWORK_BOOL = frozenset({"dhcp_client", "dns_forwarding", "nat", "publish_as_zpa", "vrrp_enabled"})
_NETWORK_INT = frozenset({"airgap_plus_mask", "broadcast_relay_port", "dhcp_profile_id"})
NETWORK_CONTRACT = UpdateContract(
    fields=NETWORK_PUT_FIELDS,
    get_names={"gateways": "gateway_id"},
    # "saved only when supplied" (spec): omitting them keeps the stored value
    optional=frozenset({"publish_as_zpa", "secondary_wan_mode"}),
)
NETWORK_PREVIEW = (
    "id",
    "name",
    "display_name",
    "cluster_id",
    "zone",
    "interface",
    "ip_range",
    "subnet",
    "default_gateway",
    "dhcp_service",
    "dhcp_profile_id",
    "per_network_dns",
    "dns_forwarding",
    "status",
    "updated_at",
)
DhcpService = Literal["inherit", "no_dhcp", "non_airgapped"]


class _NetworkPut(Patch):
    per_network_dns: Any = None
    dhcp_service: Any = None
    dhcp_profile_id: Any = None
    name: Any = None
    display_name: Any = None
    max_devices: Any = None
    default_gateway: Any = None
    zone: Any = None
    subnet: Any = None


def _coerce(field_name: str, value: Any) -> tuple[Any, bool]:
    """A GET value in the type the PUT takes (the spec types several booleans and integers as
    strings in the GET). Returns (value, ok)."""
    if value is None:
        return None, True
    if field_name in _NETWORK_BOOL:
        if isinstance(value, bool):
            return value, True
        if isinstance(value, str) and value.lower() in ("true", "false"):
            return value.lower() == "true", True
        if isinstance(value, int) and value in (0, 1):
            return bool(value), True
        return value, False
    if field_name in _NETWORK_INT:
        if isinstance(value, bool):
            return value, False
        if isinstance(value, int):
            return value, True
        if isinstance(value, str) and value.strip().isdigit():
            return int(value.strip()), True
        if value == "":
            return None, True
        return value, False
    if isinstance(value, bool):
        return value, False
    if isinstance(value, int):
        return str(value), True
    return value, isinstance(value, str)


async def _network(ctx: Context, network_id: str) -> dict[str, Any]:
    body = await api_get(ctx, f"/api/v2/Network/get/{seg(network_id)}", hint="Check the network ID")
    network = result_of(body)
    if not isinstance(network, dict) or not network.get("id"):
        raise ToolError(f"Network {network_id} not found")
    return network


async def _network_row(ctx: Context, network: dict[str, Any]) -> tuple[dict[str, Any] | None, Check]:
    """The network's row in its site's network list (only the list has gateway_id). The list must be
    read by `siteId`: by `cluster_id` it returns no rows (lab-verified 2026-12-26)."""
    row, problem = await network_row(ctx, network)
    if row is not None:
        return row, Check("network listed in its site", True)
    return None, Check("network listed in its site", False, True, problem)


def _cluster_int(network: dict[str, Any]) -> int | None:
    return cluster_int(network)


async def _dhcp_profiles(ctx: Context, cluster_id: int | None) -> tuple[set[Any], Check]:
    if cluster_id is None:
        return set(), Check("DHCP profiles read", False, True, "the network has no cluster_id")
    section = await api_get_section(ctx, f"/api/v2/cluster/dhcp-profile/{seg(cluster_id)}")
    if section.availability == "not_configured":
        return set(), Check("DHCP profiles read", True)
    if section.availability != "ok":
        return set(), Check("DHCP profiles read", False, True, section.error or section.availability)
    rows = result_of(section.body)
    ids = {p.get("profile_id") for p in rows if isinstance(p, dict)} if isinstance(rows, list) else set()
    return ids, Check("DHCP profiles read", True)


async def _plan_network(
    ctx: Context,
    tool: str,
    network_id: str,
    values: dict[str, Any],
    action: str,
    *,
    warnings: tuple[str, ...] = (),
    dhcp_profile_id: int | None = None,
    lan_only: bool = False,
    extra_blockers: tuple[str, ...] = (),
    verify_with: dict[str, Any] | None = None,
) -> Plan:
    network = await _network(ctx, network_id)
    cluster_id = _cluster_int(network)
    checks = list(await scope_checks(ctx, cluster_id=cluster_id)) if cluster_id is not None else []
    if cluster_id is None:
        checks.append(Check("cluster exists", False, True, "the network has no cluster_id"))
    row, row_check = await _network_row(ctx, network)
    checks.append(row_check)
    blockers: list[str] = list(extra_blockers)
    if lan_only and not is_lan(network):
        blockers.append("only LAN networks can be changed with this tool (this one is a WAN or HA network)")
    raw: dict[str, Any] = {}
    for key in NETWORK_PUT_FIELDS:
        if key in network:
            value, ok = _coerce(key, network[key])
            if not ok:
                blockers.append(
                    f"{key}: the stored value has an unexpected type, so it can't be sent back safely"
                )
            raw[key] = value
    if row is not None:
        if not isinstance(row.get("gateway_id"), str) or not row["gateway_id"]:
            blockers.append("the network's list row has no gateway_id")
        else:
            raw["gateway_id"] = row["gateway_id"]
    if dhcp_profile_id is not None:
        profiles, profile_check = await _dhcp_profiles(ctx, cluster_id)
        checks.append(profile_check)
        if profile_check.passed and dhcp_profile_id not in profiles:
            blockers.append(f"DHCP profile {dhcp_profile_id} does not exist in cluster {cluster_id}")
    update = merge_update(raw, constructed(_NetworkPut, values), NETWORK_CONTRACT)
    blockers += list(update.blockers)

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh = await _network(ctx, network_id)
        states = []
        for change in update.diff:
            value, _ = _coerce(change["field"], fresh.get(change["field"]))
            if change["field"] == "per_network_dns":
                value, after, before = (
                    split_list(value),
                    split_list(change["after"]),
                    split_list(change["before"]),
                )
            else:
                after, before = change["after"], change["before"]
            states.append("done" if value == after else "before" if value == before else "other")
        if states and all(s == "done" for s in states):
            return readback("verified")
        if states and all(s == "before" for s in states):
            return readback("failed")
        return readback("unknown")

    return Plan(
        tool=tool,
        action=action,
        method="PUT",
        path=f"/api/v2/Network/update/{seg(network_id)}",
        body=update.body,
        current={k: network.get(k) for k in NETWORK_PREVIEW if k in network},
        identity={k: network.get(k) for k in NETWORK_PUT_FIELDS + ("id", "cluster_id", "updated_at")}
        | {"gateway_id": (row or {}).get("gateway_id")},
        targets=[network_id],
        tenant_ref=await tenant_of(ctx),
        diff=update.diff,
        blockers=tuple(blockers),
        checks=tuple(checks),
        warnings=warnings,
        no_change=update.no_change,
        show_body=False,
        safe_to_repeat=True,
        verify=verify,
        verify_with=verify_with,
    )


async def _plan_dns(ctx: Context, scope: str, target_id: str, servers: list[str]) -> Plan:
    wanted = ",".join(unique_servers(servers, what="DNS servers", ips_only=True))
    if scope == "site":
        if not _is_uuid(target_id):
            raise ToolError("For scope site, target_id is the site ID (UUID), from ztb_list_sites")
        return await _plan_site(
            ctx,
            "ztb_update_dns_settings",
            target_id,
            {"dns": wanted},
            f"set the DNS servers of site {target_id}",
        )
    return await _plan_network(
        ctx,
        "ztb_update_dns_settings",
        target_id,
        {"per_network_dns": wanted},
        f"set the DNS servers of network {target_id}",
    )


def _is_uuid(value: str) -> bool:
    return bool(re.match(UUID_PATTERN, value))


async def _plan_dhcp(
    ctx: Context, network_id: str, dhcp_service: str | None, dhcp_profile_id: int | None
) -> Plan:
    values = {
        k: v
        for k, v in {"dhcp_service": dhcp_service, "dhcp_profile_id": dhcp_profile_id}.items()
        if v is not None
    }
    if not values:
        raise ToolError("Nothing to change: give dhcp_service and/or dhcp_profile_id")
    return await _plan_network(
        ctx,
        "ztb_update_network_dhcp",
        network_id,
        values,
        f"change DHCP of network {network_id}",
        warnings=("a wrong DHCP setting stops address assignment for every device on this network",),
        dhcp_profile_id=dhcp_profile_id,
    )


# ---- interface monitoring -------------------------------------------------------------------------------

INTMON_CONTRACT = UpdateContract(
    fields=("gateway_id", "interface_name", "name", "probe_address", "retry_count", "retry_interval")
)
INTMON_PREVIEW = ("interface_name", "name", "probe_address", "retry_count", "retry_interval")


class InterfaceMonitoringPatch(Patch):
    """Monitoring settings to change. Omitted fields stay as they are."""

    probe_address: Annotated[
        str | None, Field(max_length=253, description="IP address or host name to probe")
    ] = None
    retry_count: Annotated[
        int | None, Field(ge=1, le=10, description="Failed probes before the link is down")
    ] = None
    retry_interval: Annotated[int | None, Field(ge=1, le=60, description="Seconds between probes")] = None


async def _interfaces(ctx: Context, gateway_id: str) -> tuple[Any, list[dict[str, Any]]]:
    body = await api_get(
        ctx, "/api/v3/pbr/interface-monitoring", {"gateway_id": gateway_id}, hint="Use ztb_list_gateways"
    )
    record = result_of(body) if isinstance(body, dict) and "interfaces" not in body else body
    if not isinstance(record, dict):
        raise ToolError(f"The interface monitoring of gateway {gateway_id} could not be read")
    rows = record.get("interfaces") or []
    return record.get("gateway_id"), [r for r in rows if isinstance(r, dict)]


async def _plan_intmon(
    ctx: Context, gateway_id: str, interface_name: str, changes: InterfaceMonitoringPatch
) -> Plan:
    values = changes.model_dump(exclude_unset=True)
    if values.get("probe_address") is not None:
        values["probe_address"] = server_address(values["probe_address"])
    reported, rows = await _interfaces(ctx, gateway_id)
    blockers = []
    if reported not in (None, "", gateway_id):
        blockers.append("the API returned the monitoring of another gateway")
    matches = [r for r in rows if r.get("interface_name") == interface_name]
    if not matches:
        names = sorted({str(r.get("interface_name")) for r in rows})[:20]
        blockers.append(
            f"interface {interface_name!r} has no monitoring entry on this gateway"
            + (f" (entries: {', '.join(names)})" if names else " (it has none)")
        )
    elif len(matches) > 1:
        blockers.append(f"interface {interface_name!r} is listed {len(matches)} times")
    entry = matches[0] if len(matches) == 1 else {}
    raw = {**{k: v for k, v in entry.items() if k != "status"}, "gateway_id": gateway_id}
    if entry:
        update = merge_update(raw, constructed(InterfaceMonitoringPatch, values), INTMON_CONTRACT)
        blockers += list(update.blockers)
    else:
        update = None

    async def verify(ctx: Context, plan: Plan) -> Any:
        _, fresh = await _interfaces(ctx, gateway_id)
        now = next((r for r in fresh if r.get("interface_name") == interface_name), None)
        if now is None or update is None:
            return readback("unknown", detail="the interface could not be read back")
        states = [
            "done"
            if now.get(c["field"]) == c["after"]
            else "before"
            if now.get(c["field"]) == c["before"]
            else "other"
            for c in update.diff
        ]
        if states and all(s == "done" for s in states):
            return readback("verified")
        if states and all(s == "before" for s in states):
            return readback("failed")
        return readback("unknown")

    return Plan(
        tool="ztb_update_interface_monitoring",
        action=f"change WAN monitoring of interface {interface_name} on gateway {gateway_id}",
        method="PUT",
        path="/api/v3/pbr/interface-monitoring",
        body=update.body if update else None,
        current={k: entry.get(k) for k in INTMON_PREVIEW if k in entry} | {"gateway_id": gateway_id},
        identity=dict(raw),
        observed={"status": entry.get("status")} if entry.get("status") else None,
        targets=[f"{gateway_id}/{interface_name}"],
        tenant_ref=await tenant_of(ctx),
        diff=update.diff if update else None,
        blockers=tuple(blockers),
        warnings=("bad probe or retry values can cause failovers or link flapping",),
        no_change=bool(update and update.no_change),
        show_body=False,
        safe_to_repeat=True,
        verify=verify,
        verify_with={
            "tool": "ztb_get_gateway_metrics",
            "arguments": {"gateway_id": gateway_id, "metrics": ["wan_quality"]},
        },
    )


# ---- tools -----------------------------------------------------------------------------------------------


def register(mcp: MCPServer, options: WriteOptions) -> None:
    tool, confirmation = options.tool, options.confirmation_for

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_set_cluster_ntp_servers(
        ctx: Context,
        cluster_id: ClusterId,
        servers: Annotated[
            list[Annotated[str, Field(max_length=253)]],
            Field(min_length=1, max_length=5, description="NTP servers (IP or host name), in order (1-5)"),
        ],
        plan: Annotated[Plan, Resolve(_plan_ntp)],
        answer: confirmation(_plan_ntp),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Replace a cluster's NTP server list (applies to every gateway of the cluster at once).
        Asks the user to confirm. Cluster IDs from ztb_list_sites or ztb_get_site."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_update_site_settings(
        ctx: Context,
        site_id: SiteId,
        changes: SitePatch,
        plan: Annotated[Plan, Resolve(_plan_site_settings)],
        answer: confirmation(_plan_site_settings),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Change a site's display name, DNS servers, DNS over HTTPS or DNS-proxy dynamic DNS.
        Everything else is sent back unchanged; NAT, hub and route sharing keep the value the
        site's clusters share (blocked if they differ). Asks the user to confirm."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_update_dns_settings(
        ctx: Context,
        scope: Annotated[Literal["site", "network"], Field(description="site or network")],
        target_id: Annotated[
            str, Field(pattern=NETWORK_ID_PATTERN, description="Site ID (UUID) or network (VLAN) ID")
        ],
        servers: DnsServers,
        plan: Annotated[Plan, Resolve(_plan_dns)],
        answer: confirmation(_plan_dns),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Set the DNS servers of a site or of one network (VLAN). Cluster-level DNS is not offered:
        ZTB only changes it through the full cluster update, which also carries HA and upgrade
        settings. Asks the user to confirm."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_update_network_dhcp(
        ctx: Context,
        network_id: NetworkId,
        plan: Annotated[Plan, Resolve(_plan_dhcp)],
        answer: confirmation(_plan_dhcp),
        dhcp_service: Annotated[
            DhcpService | None, Field(description="inherit, no_dhcp or non_airgapped")
        ] = None,
        dhcp_profile_id: Annotated[
            int | None, Field(ge=1, description="A DHCP profile of the network's cluster")
        ] = None,
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Change a network's (VLAN's) DHCP service or DHCP profile. Every other network setting is
        sent back unchanged. A wrong value stops address assignment on the network. Asks the user
        to confirm."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_update_interface_monitoring(
        ctx: Context,
        gateway_id: GatewayId,
        interface_name: Annotated[
            str, Field(pattern=r"^[A-Za-z0-9_.:/-]{1,64}$", description="Interface name, e.g. ge1")
        ],
        changes: InterfaceMonitoringPatch,
        plan: Annotated[Plan, Resolve(_plan_intmon)],
        answer: confirmation(_plan_intmon),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Change WAN link monitoring of one gateway interface: probe address, retry count and
        retry interval. Bad values can cause failovers. Asks the user to confirm. Gateway IDs from
        ztb_list_gateways."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_update_gateway_interface(
        ctx: Context,
        gateway_id: GatewayId,
        interface_id: Annotated[
            str,
            Field(pattern=UUID_PATTERN, description="Interface ID (UUID), from ztb_list_gateway_interfaces"),
        ],
        changes: InterfacePatch,
        plan: Annotated[Plan, Resolve(plan_interface)],
        answer: confirmation(plan_interface),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Change the admin state (up/down) or MTU of one LAN interface of a gateway. WAN, HA,
        management, bond-member and unclassified interfaces are refused, and so is taking down an
        interface that carries a network (VLAN). Every other interface setting is sent back
        unchanged. Asks the user to confirm. IDs from ztb_list_gateways and
        ztb_list_gateway_interfaces."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)
