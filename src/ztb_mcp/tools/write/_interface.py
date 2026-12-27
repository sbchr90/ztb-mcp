"""The plan behind `ztb_update_gateway_interface` (configuration group): admin state and MTU of
one LAN interface, nothing else.

Lab-verified 2026-12-27 (one gateway, LAN parent with VLAN subinterfaces `<parent>.<vlan>`):
- `GET /api/v2/Gateway/interfaces?gatewayId=` returns `[{gateway_id, gateway_name, interfaces}]`.
  `operational_state` and `if_stats` (counters, and the MTU the gateway reports) are live telemetry.
- `PUT /api/v2/Gateway/interface/{id}` takes `{gateway_id, gateway_name, interface: {...}}` and
  answers 200 "Interface interface-type update completed!" whatever it did: the update is keyed by
  `interface_type` (without it nothing changes), and an interface with only some fields changes
  nothing either, so the whole stored record goes back (read-modify-write).
- Stored and applied: `admin_state` (`up`/`down`; the gateway takes the link down within about a
  minute) and `if_mtu` (the gateway-reported `if_stats.if_mtu` follows within about 30 s).
- Ignored with HTTP 200 (the stored value stays): `description`, an MTU outside 576-9000, and a
  VLAN subinterface MTU above its parent's. The plan sets `ok_may_be_ignored`, so a read-back that
  still shows the old values makes the call fail (a ToolError with phase `failed`), not "applied";
  the request is not resent.
- Not offered: `interface_type` (the role), IP fields, speed/duplex/auto-negotiation (platform
  link modes) and the description (ignored). `DELETE` of an interface and the bulk
  `POST /Gateway/interfaces` are denylisted.
Network rows (`/api/v2/Network/?siteId=`) name the interface per gateway (`interface` and
`gateway_id`, comma-separated in the same order) plus the VLAN `tag`; a subinterface `ge1.40`
carries the network listed as `ge1` with tag 40.
Taking an interface down is blocked while anything uses it or a subinterface of it: a network, an
IP address of its own, an OSPF configuration of the cluster naming it for this gateway, or a static
route of the site naming it. A source that can't be read completely blocks as well (fail closed).
No `from __future__ import annotations` (see _guard.py).
"""

from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from .._common import api_get, cluster_index, seg
from ..networks import is_lan, site_networks
from ..routing import cluster_ospf_configs, site_static_routes
from ._guard import Check, Plan, scope_checks, tenant_of
from ._merge import Patch, UpdateContract, merge_update
from ._support import readback, result_of, split_list

TOOL = "ztb_update_gateway_interface"
INTERFACE_HINT = "Use ztb_list_gateway_interfaces to find interface IDs"
MIN_MTU, MAX_MTU = 576, 9000  # lab-verified: ZTB ignores values outside this range
# Every field of the stored interface except live telemetry (operational_state, if_stats).
INTERFACE_PUT_FIELDS = (
    "id",
    "name",
    "interface_type",
    "admin_state",
    "if_mtu",
    "description",
    "bonding_parent",
    "ip",
    "subnet",
    "netmask",
    "nexthop",
    "wan_nexthop_ip",
    "mac",
    "if_speed",
    "if_duplex",
    "auto_neg",
)
INTERFACE_CONTRACT = UpdateContract(fields=INTERFACE_PUT_FIELDS)
ADMIN_STATES = ("up", "down")


class InterfacePatch(Patch):
    """Interface settings to change. Omitted fields stay as they are."""

    admin_state: Annotated[
        Literal["up", "down"] | None,
        Field(description="up or down. Down is refused while the interface carries a network"),
    ] = None
    if_mtu: Annotated[
        int | None,
        Field(
            ge=MIN_MTU,
            le=MAX_MTU,
            description=f"MTU in bytes ({MIN_MTU}-{MAX_MTU}), at most the parent's for a VLAN subinterface",
        ),
    ] = None


def _int(value: Any) -> int | None:
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def parent_name(name: str) -> str | None:
    """`ge1` for the VLAN subinterface `ge1.40`, None for anything else."""
    base, dot, vlan = name.rpartition(".")
    return base if dot and base and vlan.isdigit() else None


async def gateway_interfaces(ctx: Context, gateway_id: str) -> tuple[str | None, list[dict[str, Any]]]:
    """(gateway_name, interfaces) of exactly this gateway; anything else is a tool error."""
    body = await api_get(ctx, "/api/v2/Gateway/interfaces", {"gatewayId": gateway_id}, hint=INTERFACE_HINT)
    entries = body if isinstance(body, list) else []
    mine = [e for e in entries if isinstance(e, dict) and e.get("gateway_id") == gateway_id]
    if len(mine) != 1:
        raise ToolError(
            f"The interfaces of gateway {gateway_id} could not be read (the API returned "
            f"{len(mine)} matching gateway entries). Use ztb_list_gateways to find gateway IDs"
        )
    name = mine[0].get("gateway_name")
    rows = [i for i in mine[0].get("interfaces") or [] if isinstance(i, dict)]
    return (name if isinstance(name, str) and name else None), rows


def carried_networks(rows: list[Any], gateway_id: str, name: str) -> list[dict[str, Any]]:
    """Networks whose traffic passes this interface on this gateway: listed on it, on its parent
    with its VLAN tag (`ge1` + tag 40 for `ge1.40`), or on one of its subinterfaces. A row whose
    gateway list doesn't line up with its interface list counts if any of its names match."""
    out = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        names, gateways = split_list(row.get("interface")), split_list(row.get("gateway_id"))
        if len(names) == len(gateways):
            here = [n for n, g in zip(names, gateways, strict=True) if g.casefold() == gateway_id.casefold()]
        else:
            here = names
        tag = str(row.get("tag") or "").strip()
        if any(n == name or f"{n}.{tag}" == name or n.startswith(name + ".") for n in here):
            out.append(
                {
                    "id": row.get("id"),
                    "name": row.get("name"),
                    "zone": row.get("zone"),
                    "vlan_id": tag or None,
                    "lan": is_lan(row),
                }
            )
    return sorted(out, key=lambda n: str(n.get("id")))


async def _cluster_of(ctx: Context, gateway_id: str) -> int | None:
    body = await api_get(ctx, f"/api/v3/Gateway/id/{seg(gateway_id)}", hint="Use ztb_list_gateways")
    record = result_of(body)
    value = record.get("cluster_id") if isinstance(record, dict) else None
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return _int(value)


class _Scope:
    """Where the interface sits: its gateway's cluster and site, the networks it carries, and the
    checks that say whether those could be read."""

    def __init__(self) -> None:
        self.cluster_id: int | None = None
        self.site_id: str | None = None
        self.networks: list[dict[str, Any]] = []
        self.checks: list[Check] = []


async def _scope(ctx: Context, gateway_id: str, name: str) -> _Scope:
    out = _Scope()
    out.cluster_id = await _cluster_of(ctx, gateway_id)
    if out.cluster_id is None:
        out.checks.append(
            Check("gateway's cluster known", False, True, "the gateway record has no cluster_id")
        )
        return out
    out.checks += list(await scope_checks(ctx, cluster_id=out.cluster_id))
    site = (await cluster_index(ctx)).sites.get(out.cluster_id)
    if site is None:
        return out
    out.site_id = site["site_id"]
    fetched = await site_networks(ctx, out.site_id)
    out.checks.append(
        Check(
            "site network list complete",
            fetched.complete,
            True,
            None if fetched.complete else f"the network list is incomplete ({fetched.reason})",
        )
    )
    out.networks = carried_networks(fetched.rows, gateway_id, name)
    return out


def _interface_names(value: Any, gateway_id: str) -> set[str]:
    """Interface names in a route or OSPF field: a comma-separated string or list, or a
    `{gateway_id: "ge1,ge2"}` map (only this gateway's entry; gateway IDs compared case-insensitively)."""
    if isinstance(value, dict):
        return {
            n for k, v in value.items() if str(k).casefold() == gateway_id.casefold() for n in split_list(v)
        }
    if isinstance(value, (str, list)):
        return set(split_list(value))
    return set()


def route_users(rows: list[Any], names: set[str]) -> list[Any]:
    """IDs of static routes whose interface (or a per-gateway next hop's interface) is in `names`.
    Static routes apply to every gateway of the site, so any gateway's entry counts."""

    def found(value: Any, key: str = "") -> bool:
        if isinstance(value, dict):
            return any(found(v, str(k)) for k, v in value.items())
        if isinstance(value, list) and not (key and "interface" in key.casefold()):
            return any(found(v, key) for v in value)
        return "interface" in key.casefold() and bool(set(split_list(value)) & names)

    return sorted((r.get("id") for r in rows if isinstance(r, dict) and found(r)), key=str)


def ospf_users(rows: list[Any], gateway_id: str, names: set[str]) -> list[Any]:
    """IDs of OSPF configurations that run on one of `names` on this gateway."""
    return sorted(
        (
            r.get("id")
            for r in rows
            if isinstance(r, dict) and _interface_names(r.get("interface"), gateway_id) & names
        ),
        key=str,
    )


async def _users(ctx: Context, scope: _Scope, gateway_id: str, names: set[str]) -> dict[str, Any]:
    """{static_routes, ospf_configs, checks}: what else would lose its interface. Read only when the
    interface is to go down; an unreadable source is a failed required check (fail closed)."""
    out: dict[str, Any] = {"static_routes": [], "ospf_configs": [], "checks": []}
    if scope.site_id is None or scope.cluster_id is None:
        out["checks"].append(
            Check("routing users read", False, True, "the gateway's site is unknown, so routes can't be read")
        )
        return out
    try:
        fetched = await site_static_routes(ctx, scope.site_id)
    except ToolError as exc:
        out["checks"].append(Check("static routes read", False, True, str(exc)[:200]))
    else:
        detail = None if fetched.complete else f"the static route list is incomplete ({fetched.reason})"
        out["checks"].append(Check("static routes read", fetched.complete, True, detail))
        out["static_routes"] = route_users(fetched.rows, names)
    try:
        rows = await cluster_ospf_configs(ctx, scope.cluster_id)
    except ToolError as exc:
        out["checks"].append(Check("OSPF configurations read", False, True, str(exc)[:200]))
    else:
        out["checks"].append(Check("OSPF configurations read", True))
        out["ospf_configs"] = ospf_users(rows, gateway_id, names)
    return out


def _blockers(
    iface: dict[str, Any],
    rows: list[dict[str, Any]],
    networks: list[dict[str, Any]],
    values: dict[str, Any],
    users: dict[str, Any] | None = None,
) -> tuple[list[str], list[str]]:
    """(blockers, warnings) for changing `iface` to `values`. `users`: static routes and OSPF
    configurations that name the interface (read only when it is to go down)."""
    blockers: list[str] = []
    warnings: list[str] = []
    name = str(iface.get("name") or "")
    kind = iface.get("interface_type")
    if kind != "lan":
        blockers.append(
            "only LAN interfaces can be changed with this tool (see current.interface_type: WAN, HA, "
            "management and other types are refused)"
        )
    if iface.get("bonding_parent"):
        blockers.append("the interface is a member of a bond; members are not changed by this tool")
    if sum(1 for r in rows if r.get("name") == name) != 1:
        blockers.append("the interface name is not unique on this gateway")
    not_lan = [n for n in networks if not n["lan"]]
    if not_lan:
        blockers.append(
            f"the interface carries {len(not_lan)} WAN or HA network(s) (see current.networks), so it "
            "can't be treated as a LAN interface"
        )
    parent = None
    if (pname := parent_name(name)) is not None:
        parents = [r for r in rows if r.get("name") == pname]
        if len(parents) != 1:
            blockers.append("the parent interface of this VLAN subinterface could not be read")
        else:
            parent = parents[0]
            if parent.get("interface_type") != "lan":
                blockers.append("the parent interface of this VLAN subinterface is not a LAN interface")
    children = [r for r in rows if parent_name(str(r.get("name") or "")) == name]
    current_state, current_mtu = iface.get("admin_state"), _int(iface.get("if_mtu"))
    if current_state not in ADMIN_STATES:
        blockers.append(f"the stored admin_state {current_state!r} is neither up nor down")
    if current_mtu is None:
        blockers.append("the stored if_mtu is not a number")
    carried = f"{len(networks)} network(s) it carries (see current.networks)"

    if values.get("admin_state") == "down" and current_state != "down":
        users = users or {}
        in_use = False
        if networks:
            in_use = True
            blockers.append(
                f"taking the interface down would cut off every device on the {carried}. Move or "
                "delete those networks first"
            )
        if any(r.get("ip") for r in [iface, *children]):
            in_use = True
            blockers.append(
                "the interface (or a subinterface) has an IP address of its own, so it may route traffic "
                "or carry management; it can't be taken down with this tool"
            )
        for key, what in (("static_routes", "static route(s)"), ("ospf_configs", "OSPF configuration(s)")):
            if users.get(key):
                in_use = True
                blockers.append(
                    f"{len(users[key])} {what} use the interface (see current.used_by.{key}); "
                    "change or remove them first"
                )
        if not in_use:
            warnings.append("the interface stops passing traffic until it is set up again")
        if children:
            warnings.append(
                f"its {len(children)} VLAN subinterface(s) go down with it (see current.subinterfaces)"
            )
    mtu = values.get("if_mtu")
    if mtu is not None and current_mtu is not None and mtu != current_mtu:
        parent_mtu = _int(parent.get("if_mtu")) if parent else None
        if parent is not None and parent_mtu is None:
            blockers.append("the parent interface's MTU is not a number, so the limit can't be checked")
        elif parent_mtu is not None and mtu > parent_mtu:
            blockers.append(
                f"a VLAN subinterface's MTU can't exceed its parent's ({parent_mtu}); ZTB would ignore it"
            )
        child_mtus = [m for c in children if (m := _int(c.get("if_mtu"))) is not None]
        if len(child_mtus) != len(children):
            blockers.append("a subinterface's MTU is not a number, so the limit can't be checked")
        elif child_mtus and mtu < max(child_mtus):
            blockers.append(f"its VLAN subinterfaces use an MTU up to {max(child_mtus)}: lower theirs first")
        if mtu < current_mtu and networks:
            warnings.append(
                f"a lower MTU drops frames larger than {mtu} bytes from devices that don't adapt, on "
                f"the {carried}"
            )
    return blockers, warnings


def _view(
    gateway_id: str,
    gateway_name: str | None,
    iface: dict[str, Any],
    rows: list[dict[str, Any]],
    networks: Any,
) -> dict[str, Any]:
    name = str(iface.get("name") or "")
    pname = parent_name(name)
    parent = next((r for r in rows if pname and r.get("name") == pname), None)
    children = [r for r in rows if parent_name(str(r.get("name") or "")) == name]
    return {
        "gateway_id": gateway_id,
        "gateway_name": gateway_name,
        **{k: iface.get(k) for k in ("id", "name", "interface_type", "admin_state", "if_mtu")},
        "parent": {"name": pname, "if_mtu": parent.get("if_mtu")} if parent else None,
        "subinterfaces": [{"name": c.get("name"), "if_mtu": c.get("if_mtu")} for c in children],
        "networks": [{k: v for k, v in n.items() if k != "lan"} for n in networks],
        "ip_configured": bool(iface.get("ip")),
    }


def _live(iface: dict[str, Any] | None) -> dict[str, Any]:
    """Telemetry: in results only, never in the prompt or the plan_id."""
    if not iface:
        return {}
    stats = iface.get("if_stats") if isinstance(iface.get("if_stats"), dict) else {}
    return {"operational_state": iface.get("operational_state"), "gateway_reported_mtu": stats.get("if_mtu")}


async def plan_interface(ctx: Context, gateway_id: str, interface_id: str, changes: InterfacePatch) -> Plan:
    values = changes.model_dump(exclude_unset=True)
    gateway_name, rows = await gateway_interfaces(ctx, gateway_id)
    matches = [r for r in rows if r.get("id") == interface_id]
    if not matches:
        raise ToolError(f"Interface {interface_id} not found on gateway {gateway_id}. {INTERFACE_HINT}")
    iface = matches[0]
    raw = {k: v for k, v in iface.items() if k in INTERFACE_PUT_FIELDS}
    update = merge_update(raw, changes, INTERFACE_CONTRACT)
    name = str(iface.get("name") or "")
    scope = await _scope(ctx, gateway_id, name)
    networks, checks = scope.networks, scope.checks
    users = None
    if values.get("admin_state") == "down" and iface.get("admin_state") != "down":
        names = {name} | {str(r.get("name")) for r in rows if parent_name(str(r.get("name") or "")) == name}
        users = await _users(ctx, scope, gateway_id, names)
        checks = [*checks, *users.pop("checks")]
    blockers, warnings = _blockers(iface, rows, networks, values, users)
    if len(matches) > 1:
        blockers.append(f"interface {interface_id} is listed {len(matches)} times")
    blockers += list(update.blockers)
    body: dict[str, Any] = {"gateway_id": gateway_id, "interface": update.body}
    if gateway_name:
        body["gateway_name"] = gateway_name
    current = _view(gateway_id, gateway_name, iface, rows, networks)
    if users is not None:
        current["used_by"] = users

    async def verify(ctx: Context, plan: Plan) -> Any:
        _, fresh = await gateway_interfaces(ctx, gateway_id)
        now = next((r for r in fresh if r.get("id") == interface_id), None)
        if now is None:
            return readback("unknown", detail="the interface could not be read back")
        states = [
            "done"
            if now.get(c["field"]) == c["after"]
            else "before"
            if now.get(c["field"]) == c["before"]
            else "other"
            for c in update.diff
        ]
        live = _live(now) | {"note": "the gateway applies a stored change within about a minute"}
        if states and all(s == "done" for s in states):
            return readback("verified", **live)
        if states and all(s == "before" for s in states):
            return readback(
                "failed",
                detail="ZTB answered but kept the stored values (it ignores values it doesn't accept)",
                **live,
            )
        return readback("unknown", **live)

    previous = ", ".join(f"{c['field']}={c['before']}" for c in update.diff)
    return Plan(
        tool=TOOL,
        action=f"change interface {interface_id} on gateway {gateway_id}",
        method="PUT",
        path=f"/api/v2/Gateway/interface/{seg(interface_id)}",
        body=body,
        current=current,
        identity={"interface": raw, "view": current},
        observed=_live(iface) or None,
        targets=[f"{gateway_id}/{interface_id}"],
        tenant_ref=await tenant_of(ctx),
        diff=update.diff,
        blockers=tuple(blockers),
        checks=tuple(checks),
        warnings=tuple(warnings),
        no_change=update.no_change,
        show_body=False,
        safe_to_repeat=True,  # the whole stored record with the changed fields: a pure read-modify-write
        verify=verify,
        ok_may_be_ignored=True,  # ZTB answers 200 for values it ignores (lab-verified)
        verify_with={"tool": "ztb_list_gateway_interfaces", "arguments": {"gateway_id": gateway_id}},
        recovery=(f"Run this tool again with the previous values ({previous}).",) if previous else (),
    )
