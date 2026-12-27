"""OSPF configuration plans for the `routing` write group (the tools are registered in routing.py).

Lab-verified behaviour this module relies on (2026-12-27, a single-gateway cluster without OSPF
neighbours; the request shape matches the ZTB admin UI's OSPF drawer):
- A cluster has any number of OSPF configuration rows (read by `routing.cluster_ospf_configs`:
  `{cluster_id, result: [rows]}`, or `{statusCode: 204}` when there are none). Each row has its own
  area, networks, interfaces, timers and authentication; the UI keeps one router ID per VRF.
- `POST /api/v3/Ospf/config` answers only `{message}` (no ID). The body names `site_id`, not the
  cluster, so sites with more than one cluster are refused (as for BGP). ZTB validates very little:
  it stores an empty network, networks with host bits, any interface name, any `redistribute` text
  and a second router ID in the same VRF. It refuses a network another row already has (exactly
  equal), a bad router ID and negative timers. So the plan validates everything itself.
- `interface` is `{gateway_id: "ge1,ge2"}` (LAN/WAN interface names per gateway), `network` a
  comma-separated CIDR list, `gateway_router_id` "" unless per-gateway router IDs are on (HA only).
  `version` is 2 and `vrf_id` 0 (the default VRF) in everything this module sends.
- `PUT /api/v3/Ospf/config` matches the row by `id` and replaces it: a field left out is reset (an
  unset network or router ID becomes "", the authentication type null). It needs `site_id`
  ("Site not found" otherwise). So updates are full read-modify-write PUTs. With authentication
  off, ZTB stores the PUT's `authentication_type` as null (a POST stores "MD5"), so the read-back
  ignores that field then.
- `authentication_password` is the OSPF key in **plaintext** in both GETs, and a PUT without it
  clears it. Updates send the stored key back only on the wire (`Plan.finalize`); it is never in a
  preview, a diff, a plan_id or a result, and the read-back reports `authentication_preserved`.
  Authentication can't be set or changed here (no secrets as tool parameters).
- There is no OSPF status endpoint, so the read-back can only show what is stored, not adjacencies.
- Deleting is deliberately not offered. ZTB has a per-row delete (`DELETE /api/v3/Ospf/{id}`,
  lab-verified; only the lab test's cleanup helper uses it) besides the cluster-wide one, which is
  denylisted. A delete drops the routes OSPF learned at once and has no undo: the row, its stored key
  included, can't be re-created through this server. Disabling (`enabled: false`) keeps everything
  and can be reverted; removing a row is left to the admin UI.
- ZTB answers 200 for OSPF writes it doesn't fully store, so plans set `ok_may_be_ignored`: a
  read-back that shows the old values after a 200 is an error, not "accepted".
No `from __future__ import annotations` (see _guard.py).
"""

import dataclasses
import hashlib
import hmac
import ipaddress
import secrets
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from .._common import api_get, cluster_index
from ..networks import cluster_int, is_lan, site_networks
from ..routing import _cluster_gateways, cluster_ospf_configs, shape_ospf_config
from ._guard import Check, Plan, scope_checks, tenant_of
from ._merge import Patch, UpdateContract, field_diff, is_masked, merge_update
from ._support import constructed, readback

OSPF_PATH = "/api/v3/Ospf/config"
OSPF_VERSION = 2
DEFAULT_VRF = 0
MAX_AREA = 4294967295
KEY_PLACEHOLDER = "<stored OSPF key, sent back unchanged>"
KEY_LOST = (
    "ZTB did not keep this OSPF configuration's authentication key: OSPF authentication with its "
    "neighbours fails until the key is entered again in the ZTB admin UI."
)
_INTERFACE_PATTERN = r"^[A-Za-z0-9_.:/-]{1,32}$"
# A per-process key: the stored OSPF key is part of a plan's identity only as an HMAC with it, so a
# changed key is drift, but the plan_id reveals nothing about the key (see routing.py, BGP).
_PROCESS_KEY = secrets.token_bytes(32)

OspfArea = Annotated[
    str,
    Field(
        min_length=1,
        max_length=15,
        pattern=r"^[0-9.]{1,15}$",
        description="OSPF area: a number 0-4294967295 or dotted, e.g. 0.0.0.0 for the backbone",
    ),
]
OspfNetworks = Annotated[
    list[Annotated[str, Field(max_length=18)]],
    Field(
        min_length=1,
        max_length=16,
        description='IPv4 networks to run OSPF on, e.g. ["10.0.40.0/24"]: each inside a LAN network of '
        "the cluster (ztb_list_networks), no host bits",
    ),
]
OspfInterfaces = Annotated[
    list[Annotated[str, Field(pattern=_INTERFACE_PATTERN)]],
    Field(
        min_length=1,
        max_length=8,
        description='LAN interface names, e.g. ["ge1"], that every gateway of the cluster has '
        "(ztb_list_gateway_interfaces)",
    ),
]
Seconds = Annotated[int, Field(ge=1, le=65535)]
Redistribute = Literal["none", "connected"]


class OspfPatch(Patch):
    """OSPF configuration fields to change. Omitted fields stay as they are. The router ID, VRF and
    authentication can't be changed here (the admin UI doesn't allow the first two on an existing
    configuration either)."""

    area: Annotated[str | None, Field(max_length=15, pattern=r"^[0-9.]{1,15}$", description="Area")] = None
    networks: Annotated[
        list[Annotated[str, Field(max_length=18)]] | None,
        Field(min_length=1, max_length=16, description="The complete new network list (replaces it)"),
    ] = None
    interfaces: Annotated[
        list[Annotated[str, Field(pattern=_INTERFACE_PATTERN)]] | None,
        Field(min_length=1, max_length=8, description="LAN interface names on every gateway of the cluster"),
    ] = None
    hello_interval: Annotated[int | None, Field(ge=1, le=65535, description="Hello interval (s)")] = None
    dead_interval: Annotated[int | None, Field(ge=1, le=65535, description="Dead interval (s)")] = None
    retransmit_interval: Annotated[int | None, Field(ge=1, le=65535, description="Retransmit (s)")] = None
    transmit_delay: Annotated[int | None, Field(ge=1, le=65535, description="Transmit delay (s)")] = None
    cost: Annotated[int | None, Field(ge=1, le=65535, description="Interface cost")] = None
    priority: Annotated[int | None, Field(ge=0, le=255, description="Router priority (0: never DR)")] = None
    bandwidth: Annotated[int | None, Field(ge=1, le=100000, description="Bandwidth (Mbit/s)")] = None
    mtu_ignore: Annotated[bool | None, Field(description="Ignore MTU mismatches")] = None
    redistribute: Annotated[Redistribute | None, Field(description="none or connected")] = None
    enabled: Annotated[bool | None, Field(description="Configuration enabled")] = None


class _OspfPut(Patch):
    area: Any = None
    network: Any = None
    interface: Any = None
    hello_interval: Any = None
    dead_interval: Any = None
    retransmit_interval: Any = None
    transmit_delay: Any = None
    cost: Any = None
    priority: Any = None
    bandwidth: Any = None
    mtu_ignore: Any = None
    redistribute: Any = None
    enabled: Any = None


# The PUT body: every field of the row (a field left out is reset). The key is not in the contract:
# it is added only to the request that is sent (finalize).
OSPF_PUT_FIELDS = (
    "id",
    "site_id",
    "area",
    "network",
    "router_id",
    "interface",
    "hello_interval",
    "dead_interval",
    "retransmit_interval",
    "transmit_delay",
    "cost",
    "priority",
    "bandwidth",
    "mtu_ignore",
    "redistribute",
    "enabled",
    "version",
    "vrf_id",
    "authentication_enabled",
    "authentication_type",
    "key_id",
    "enable_router_id_per_gateway",
    "gateway_router_id",
)
# 0 is ZTB's "not set" for cost (derived from bandwidth) and transmit delay.
OSPF_CONTRACT = UpdateContract(fields=OSPF_PUT_FIELDS, clearable={"cost": 0, "transmit_delay": 0})
COMPARED = tuple(f for f in OSPF_PUT_FIELDS if f not in ("id", "site_id"))


# ---- validation ----------------------------------------------------------------------------------


def ospf_area(value: str) -> str:
    """An area as ZTB's UI accepts it: a number 0-4294967295 or a dotted IPv4 form (canonical)."""
    text = value.strip()
    if text.isdigit():
        number = int(text)
        if number > MAX_AREA:
            raise ToolError(f"area {value!r} is out of range (0-{MAX_AREA})")
        return str(number)
    try:
        return str(ipaddress.IPv4Address(text))
    except ValueError as exc:
        raise ToolError(f"area {value!r} must be a number 0-{MAX_AREA} or dotted, e.g. 0.0.0.0") from exc


def area_number(value: str) -> int:
    """An area as the 32-bit number it stands for: "0", "0.0.0.0" and "00" are the same area."""
    area = ospf_area(value)
    return int(area) if area.isdigit() else int(ipaddress.IPv4Address(area))


def valid_router_id(value: str) -> str:
    try:
        address = ipaddress.IPv4Address(value.strip())
    except ValueError as exc:
        raise ToolError(f"router_id {value!r} must be an IPv4 address, e.g. 10.0.40.1") from exc
    if int(address) == 0:
        raise ToolError("router_id 0.0.0.0 is not a valid router ID")
    return str(address)


def ospf_networks(values: list[str]) -> list[ipaddress.IPv4Network]:
    """IPv4 CIDRs with an explicit prefix and no host bits, in the given order, no duplicates."""
    out: list[ipaddress.IPv4Network] = []
    for value in values:
        text = value.strip()
        try:
            if "/" not in text:
                raise ValueError(text)
            net = ipaddress.IPv4Network(text, strict=True)
        except ValueError as exc:
            raise ToolError(
                f"network {value!r} must be an IPv4 network with a prefix and no host bits, e.g. 10.0.40.0/24"
            ) from exc
        if net in out:
            raise ToolError(f"network {net} is listed twice")
        out.append(net)
    return out


def interface_names(values: list[str]) -> list[str]:
    names = [v.strip() for v in values]
    if len(set(names)) != len(names):
        raise ToolError("an interface is listed twice")
    return names


def stored_networks(row: dict[str, Any]) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    """The parseable networks of a stored row ("a,b"); unparseable entries are skipped."""
    out = []
    for part in str(row.get("network") or "").split(","):
        try:
            out.append(ipaddress.ip_network(part.strip(), strict=False))
        except ValueError:
            continue
    return out


def key_fingerprint(row: dict[str, Any]) -> str | None:
    key = row.get("authentication_password")
    if not isinstance(key, str) or not key:
        return None
    return hmac.new(_PROCESS_KEY, key.encode(), hashlib.sha256).hexdigest()[:16]


def row_identity(row: dict[str, Any]) -> dict[str, Any]:
    out = {k: row.get(k) for k in (*OSPF_PUT_FIELDS, "cluster_id", "updated_at")}
    out["key_fingerprint"] = key_fingerprint(row)
    return out


def _vrf(row: dict[str, Any]) -> int | None:
    value = row.get("vrf_id")
    if value in (None, ""):
        return DEFAULT_VRF
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _router_ids(rows: list[dict[str, Any]]) -> set[str]:
    return {str(r["router_id"]).strip() for r in rows if _vrf(r) == DEFAULT_VRF and r.get("router_id")}


# ---- the cluster around a configuration ----------------------------------------------------------


class _Cluster:
    """What a plan checks an OSPF configuration against: the cluster's site, gateways, LAN
    interfaces and networks, read fresh."""

    def __init__(self) -> None:
        self.site_id: str | None = None
        self.gateway_ids: list[str] = []
        self.lan_interfaces: dict[str, set[str]] = {}
        self.lan_ranges: list[tuple[str, Any]] = []
        self.other_ranges: list[tuple[str, Any]] = []
        self.checks: list[Check] = []
        self.blockers: list[str] = []


async def _cluster(ctx: Context, cluster_id: int, *, interfaces: bool, networks: bool) -> _Cluster:
    out = _Cluster()
    out.checks = list(await scope_checks(ctx, cluster_id=cluster_id))
    index = await cluster_index(ctx)
    site = index.sites.get(cluster_id)
    if site is not None:
        out.site_id = site["site_id"]
        row = next((r for r in index.site_rows if isinstance(r, dict) and r.get("id") == out.site_id), {})
        clusters = [c for c in row.get("clusters") or [] if isinstance(c, dict) and c.get("cluster_id")]
        if len(clusters) > 1:
            out.blockers.append(
                f"the cluster's site has {len(clusters)} clusters, and ZTB's OSPF request names only the "
                "site: change OSPF in the ZTB admin UI"
            )
    if interfaces:
        members, complete, _ = await _cluster_gateways(ctx, cluster_id)
        out.checks.append(
            Check("cluster members complete", complete, True, None if complete else "member list incomplete")
        )
        out.gateway_ids = sorted(str(m.get("gateway_id")) for m in members if m.get("gateway_id"))
        if not out.gateway_ids:
            out.blockers.append("the cluster has no gateways")
        if out.site_id:
            body = await api_get(
                ctx, "/api/v2/Gateway/interfaces", {"siteID": out.site_id}, hint="Use ztb_list_sites"
            )
            for gateway in body if isinstance(body, list) else []:
                if isinstance(gateway, dict) and str(gateway.get("gateway_id")) in out.gateway_ids:
                    out.lan_interfaces[str(gateway.get("gateway_id"))] = {
                        str(i.get("name"))
                        for i in gateway.get("interfaces") or []
                        if isinstance(i, dict) and i.get("interface_type") == "lan"
                    }
    if networks and out.site_id:
        fetched = await site_networks(ctx, out.site_id)
        out.checks.append(Check("site network list complete", fetched.complete, True, fetched.reason))
        for row in fetched.rows:
            if not isinstance(row, dict) or cluster_int(row) != cluster_id:
                continue
            try:
                net = ipaddress.ip_network(f"{row.get('ip_range')}/{row.get('subnet')}", strict=False)
            except ValueError:
                continue
            entry = (str(row.get("name") or row.get("id")), net)
            (out.lan_ranges if is_lan(row) else out.other_ranges).append(entry)
    return out


def _interface_blockers(cluster: _Cluster, names: list[str]) -> list[str]:
    blockers = []
    for gid in cluster.gateway_ids:
        available = cluster.lan_interfaces.get(gid, set())
        for name in names:
            if name not in available:
                shown = ", ".join(sorted(available)[:20]) or "none"
                blockers.append(
                    f"gateway {gid} has no LAN interface named {name!r} (LAN interfaces: {shown})"
                )
    return blockers


def _network_blockers(
    cluster: _Cluster, nets: list[ipaddress.IPv4Network], others: list[dict[str, Any]]
) -> list[str]:
    """Each network inside a LAN network of the cluster, clear of WAN/HA networks and of the networks
    of the cluster's other OSPF configurations."""
    blockers = []
    lans = ", ".join(str(n) for _, n in cluster.lan_ranges[:10]) or "none"
    for net in nets:
        if not any(r.version == 4 and net.subnet_of(r) for _, r in cluster.lan_ranges):
            blockers.append(f"{net} is not inside a LAN network of the cluster (LAN networks: {lans})")
        for name, r in cluster.other_ranges:
            if r.version == 4 and r.overlaps(net):
                blockers.append(f"{net} overlaps the WAN or HA network {name!r} ({r}): LAN networks only")
        for row in others:
            for existing in stored_networks(row):
                if existing.version == 4 and existing.overlaps(net):
                    blockers.append(
                        f"{net} overlaps {existing} of OSPF configuration {row.get('id')}: change that one"
                    )
    return blockers


def _timer_blockers(hello: Any, dead: Any) -> list[str]:
    if isinstance(hello, int) and isinstance(dead, int) and hello > 0 and dead > 0 and dead <= hello:
        return [f"dead_interval ({dead}) must be longer than hello_interval ({hello}), usually 4 times it"]
    return []


def _config_view(row: dict[str, Any]) -> dict[str, Any]:
    keys = ("id", "area", "network", "router_id", "enabled", "vrf_id")
    return {k: row.get(k) for k in keys}


# ---- create --------------------------------------------------------------------------------------


async def plan_create_ospf(
    ctx: Context,
    cluster_id: int,
    area: str,
    networks: list[str],
    interfaces: list[str],
    router_id: str | None,
    hello_interval: int,
    dead_interval: int,
    retransmit_interval: int,
    transmit_delay: int | None,
    cost: int | None,
    priority: int,
    bandwidth: int,
    mtu_ignore: bool,
    redistribute: str,
    enabled: bool,
) -> Plan:
    wanted_area = ospf_area(area)
    nets = ospf_networks(networks)
    names = interface_names(interfaces)
    wanted_rid = valid_router_id(router_id) if router_id is not None else None
    if dead_interval <= hello_interval:
        raise ToolError(_timer_blockers(hello_interval, dead_interval)[0])
    cluster = await _cluster(ctx, cluster_id, interfaces=True, networks=True)
    rows = await cluster_ospf_configs(ctx, cluster_id)
    blockers = list(cluster.blockers)
    blockers += _interface_blockers(cluster, names)
    blockers += _network_blockers(cluster, nets, rows)
    in_use = _router_ids(rows)
    if len(in_use) > 1:
        blockers.append(
            "the cluster's OSPF configurations use different router IDs: make them agree in the ZTB admin UI"
        )
    elif in_use and wanted_rid is not None and wanted_rid not in in_use:
        blockers.append(
            f"the cluster's OSPF configurations use router ID {next(iter(in_use))}, and ZTB keeps one router "
            "ID per VRF: omit router_id or pass that one"
        )
    rid = wanted_rid if wanted_rid is not None else (next(iter(in_use)) if len(in_use) == 1 else "")
    body: dict[str, Any] = {
        "site_id": cluster.site_id,
        "area": wanted_area,
        "network": ",".join(str(n) for n in nets),
        "router_id": rid,
        "interface": {gid: ",".join(names) for gid in cluster.gateway_ids},
        "hello_interval": hello_interval,
        "dead_interval": dead_interval,
        "retransmit_interval": retransmit_interval,
        "priority": priority,
        "bandwidth": bandwidth,
        "mtu_ignore": mtu_ignore,
        "redistribute": "" if redistribute == "none" else redistribute,
        "enabled": enabled,
        "version": OSPF_VERSION,
        "vrf_id": DEFAULT_VRF,
        "authentication_enabled": False,
        "enable_router_id_per_gateway": False,
        "gateway_router_id": "",
    }
    if cost is not None:
        body["cost"] = cost
    if transmit_delay is not None:
        body["transmit_delay"] = transmit_delay
    before_ids = sorted(str(r.get("id")) for r in rows)
    wanted_networks = sorted(str(n) for n in nets)

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh = await cluster_ospf_configs(ctx, cluster_id)
        new_rows = [r for r in fresh if str(r.get("id")) not in before_ids]
        found = [r for r in new_rows if sorted(str(n) for n in stored_networks(r)) == wanted_networks]
        if not new_rows:
            # Provably nothing stored: the cluster has no row it didn't have before.
            return readback("failed", read_back="the cluster's OSPF configurations")
        if not found:
            return readback("unknown", detail="a new OSPF configuration appeared with other networks")
        if len(found) > 1:
            return readback("unknown", detail=f"{len(found)} new OSPF configurations with these networks")
        new = found[0]
        same = all(
            new.get(k) == body[k] for k in ("area", "router_id", "interface", "enabled", "hello_interval")
        )
        return readback("verified" if same else "unknown", ospf_id=new.get("id"), created_ids=[new.get("id")])

    warnings = [
        "OSPF authentication can only be set in the ZTB admin UI: the configuration is created without it",
    ]
    if enabled:
        warnings.insert(0, "the gateways start OSPF on these interfaces as soon as it is saved")
    if body["redistribute"] == "connected":
        warnings.append("every connected network of the gateways is redistributed into OSPF")
    if not rid:
        warnings.append("no router ID is set: the gateways choose one themselves")
    return Plan(
        tool="ztb_create_ospf_config",
        action=f"add OSPF area {wanted_area} on {', '.join(wanted_networks)} to cluster {cluster_id}",
        method="POST",
        path=OSPF_PATH,
        body=body,
        current={
            "cluster_id": cluster_id,
            "site_id": cluster.site_id,
            "gateways": cluster.gateway_ids,
            "existing_configs": [_config_view(r) for r in rows],
        },
        identity={
            "configs": sorted((row_identity(r) for r in rows), key=lambda r: str(r.get("id"))),
            "gateways": cluster.gateway_ids,
            "interfaces": {g: sorted(v) for g, v in sorted(cluster.lan_interfaces.items())},
            "lan_ranges": sorted(str(n) for _, n in cluster.lan_ranges),
            "other_ranges": sorted(str(n) for _, n in cluster.other_ranges),
        },
        targets=[f"cluster {cluster_id}: {', '.join(wanted_networks)}"],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(blockers),
        checks=tuple(cluster.checks),
        warnings=tuple(warnings),
        verify=verify,
        verify_with={"tool": "ztb_get_routing_status", "arguments": {"cluster_id": cluster_id}},
        ok_may_be_ignored=True,  # ZTB answers 200 for OSPF bodies it stores only in part
        recovery=(
            "There is no OSPF delete tool (deliberately: a delete can't be undone here): disable the "
            "configuration with ztb_update_ospf_config (changes.enabled=false), or delete it in the "
            "ZTB admin UI.",
        ),
    )


# ---- update --------------------------------------------------------------------------------------


def _values(
    changes: OspfPatch, clear: list[str]
) -> tuple[dict[str, Any], list[ipaddress.IPv4Network], list[str]]:
    """(PUT-named values without `interface`, the new networks, the new interface names)."""
    values = changes.model_dump(exclude_unset=True)
    nulls = sorted(k for k, v in values.items() if v is None)
    if nulls:
        raise ToolError(
            f"null is not a value here ({', '.join(nulls)}): omit a field to keep it, "
            "or name it in clear_fields"
        )
    both = sorted(set(values) & set(clear))
    if both:
        raise ToolError(f"A field can't be both changed and cleared: {', '.join(both)}")
    nets: list[ipaddress.IPv4Network] = []
    names: list[str] = []
    if "area" in values:
        values["area"] = ospf_area(values["area"])
    if "networks" in values:
        nets = ospf_networks(values.pop("networks"))
        values["network"] = ",".join(str(n) for n in nets)
    if "interfaces" in values:
        names = interface_names(values.pop("interfaces"))
    if "redistribute" in values:
        values["redistribute"] = "" if values["redistribute"] == "none" else values["redistribute"]
    return values, nets, names


async def plan_update_ospf(
    ctx: Context,
    cluster_id: int,
    ospf_id: str,
    changes: OspfPatch,
    clear_fields: list[str] | None,
) -> Plan:
    clear = list(clear_fields or [])
    values, nets, names = _values(changes, clear)
    cluster = await _cluster(ctx, cluster_id, interfaces=bool(names), networks=bool(nets))
    rows = await cluster_ospf_configs(ctx, cluster_id)
    row = next((r for r in rows if str(r.get("id")) == ospf_id), None)
    if row is None:
        raise ToolError(
            f"No OSPF configuration {ospf_id} in cluster {cluster_id}. "
            "Use ztb_get_routing_status to find its id"
        )
    blockers = list(cluster.blockers)
    warnings = ["the stored OSPF key and every field you don't change are sent back unchanged"]
    if "area" in values:
        # "0" and "0.0.0.0" are the same area: keep the stored spelling, so it is no change.
        try:
            same_area = area_number(str(row.get("area") or "")) == area_number(values["area"])
        except ToolError:
            same_area = False
        if same_area:
            values["area"] = row.get("area")
    new_interfaces: dict[str, str] | None = None
    if names:
        blockers += _interface_blockers(cluster, names)
        # The whole map is replaced: exactly the cluster's current gateways (a gateway that left the
        # cluster loses its entry), not merged into the stored map.
        new_interfaces = {gid: ",".join(names) for gid in cluster.gateway_ids}
        values["interface"] = new_interfaces
        stale = (
            sorted(set(row.get("interface") or {}) - set(cluster.gateway_ids))
            if isinstance(row.get("interface"), dict)
            else []
        )
        if stale:
            warnings.append(
                f"{len(stale)} gateway(s) in the stored interface map are not in the cluster any more and "
                "are dropped from it"
            )
    if nets:
        blockers += _network_blockers(cluster, nets, [r for r in rows if r is not row])
    if _vrf(row) != DEFAULT_VRF:
        blockers.append(
            "the configuration is in a VRF other than the default one: change it in the ZTB admin UI"
        )
    if row.get("site_id") not in (None, "", cluster.site_id) and cluster.site_id is not None:
        blockers.append("the configuration names another site than the cluster's")
    raw = {k: row[k] for k in OSPF_PUT_FIELDS if k in row}
    if not raw.get("site_id"):
        # Lab-verified: a PUT without site_id fails ("Site not found"). The cluster is the only one
        # of its site (checked above), so its site is the configuration's.
        if cluster.site_id:
            raw["site_id"] = cluster.site_id
            warnings.append("the configuration has no site stored: the request names the cluster's site")
        else:
            blockers.append("the configuration has no site stored, and the cluster's site is unknown")
    update = merge_update(raw, constructed(_OspfPut, values), OSPF_CONTRACT, clear=clear)
    blockers += list(update.blockers)
    body = dict(update.body)
    diff = list(update.diff)
    if new_interfaces is not None:
        # merge_update merges nested objects; this map is replaced as a whole instead.
        body["interface"] = new_interfaces
        diff = [d for d in diff if d["field"] != "interface" and not d["field"].startswith("interface.")]
        diff += field_diff("interface", raw.get("interface"), new_interfaces)
    blockers += _timer_blockers(body.get("hello_interval"), body.get("dead_interval"))
    key = row.get("authentication_password")
    if row.get("authentication_enabled") and not (isinstance(key, str) and key):
        blockers.append(
            "authentication is on but the stored OSPF key can't be read, and sending the update would "
            "clear it"
        )
    elif isinstance(key, str) and is_masked(key):
        blockers.append("the stored OSPF key is masked, and sending it back would overwrite it")

    def finalize(body: dict[str, Any], preview: bool) -> dict[str, Any]:
        # A PUT without the key clears it: send the stored one back, but only on the wire.
        if isinstance(key, str) and key:
            return {**body, "authentication_password": KEY_PLACEHOLDER if preview else key}
        return {**body, "authentication_password": key}

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh = await cluster_ospf_configs(ctx, cluster_id)
        now = next((r for r in fresh if str(r.get("id")) == ospf_id), None)
        if now is None:
            return readback("unknown", detail="the OSPF configuration is no longer listed")
        preserved = now.get("authentication_password") == key
        evidence: dict[str, Any] = {"authentication_preserved": preserved}
        # Lab-verified: with authentication off, ZTB stores the PUT's authentication_type as null.
        fields = [k for k in COMPARED if body.get("authentication_enabled") or k != "authentication_type"]
        done = all(now.get(k) == body.get(k) for k in fields if k in body)
        before = all(now.get(k) == raw.get(k) for k in fields if k in raw)
        if preserved:
            if done:
                return readback("verified", **evidence)
            if before:
                return readback("failed", **evidence)  # every stored value is provably unchanged
            return readback("unknown", **evidence)
        # The key was cleared or changed. With the requested values stored the change is "partial"
        # (not "verified": the plan's intended state includes the key it sent back).
        if done:
            result = readback("partial", persisted=True, **evidence)
            message = "The requested changes were saved, but " + KEY_LOST[0].lower() + KEY_LOST[1:]
        else:
            result = readback("unknown", **evidence)
            message = "The read-back doesn't show the requested values. Also, " + KEY_LOST
        return dataclasses.replace(result, message=message)

    if values.get("enabled") is False and row.get("enabled"):
        warnings.append("OSPF adjacencies on these interfaces go down as soon as it is saved")
    return Plan(
        tool="ztb_update_ospf_config",
        action=f"change OSPF configuration {ospf_id} of cluster {cluster_id}",
        method="PUT",
        path=OSPF_PATH,
        body=body,
        finalize=finalize,
        current=shape_ospf_config(row),
        identity=row_identity(row)
        | {
            "gateways": cluster.gateway_ids,
            "interfaces": {g: sorted(v) for g, v in sorted(cluster.lan_interfaces.items())},
            "lan_ranges": sorted(str(n) for _, n in cluster.lan_ranges),
            "others": sorted((str(r.get("id")), str(r.get("network"))) for r in rows if r is not row),
        },
        targets=[ospf_id],
        tenant_ref=await tenant_of(ctx),
        diff=tuple(diff),
        blockers=tuple(blockers),
        checks=tuple(cluster.checks),
        warnings=tuple(warnings),
        no_change=not diff,
        show_body=False,
        safe_to_repeat=True,  # a full PUT of the row: sending it twice sets the same state
        ok_may_be_ignored=True,  # ZTB answers 200 for OSPF bodies it stores only in part
        verify=verify,
        verify_with={"tool": "ztb_get_routing_status", "arguments": {"cluster_id": cluster_id}},
    )
