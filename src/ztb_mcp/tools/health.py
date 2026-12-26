"""Composite read tools: site health report, configuration snapshot and diff, and a local policy
decision prediction.

None of these has a native ZTB endpoint. They combine existing reads, report per-section
availability, and never turn a section that failed to load into "ok". The snapshot is a redacted,
hashed view for change detection, not a restorable backup; the diff compares it with a baseline the
caller supplies (the server keeps no state). The policy prediction walks the site's rules locally
and says so in its output: it is not ZTB's enforcement decision.
"""

import hashlib
import ipaddress
import json
import re
from datetime import UTC, datetime
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from ..shaping import clean, compact, extract_rows, redact
from ._common import (
    READ_ONLY,
    ClusterId,
    Section,
    SiteId,
    api_get,
    api_get_section,
    fetch_all,
    gather,
    now_iso,
    require_one,
    section_report,
    seg,
)
from .gateways import _cluster_by_id
from .networks import cluster_int, site_networks
from .policies import API_NAME_FIELDS, groups_by_id, rules_in_order
from .routing import (
    bgp_session,
    cluster_bgp_peers,
    shape_bgp_peer,
    site_static_routes,
)
from .upgrades import OPERATIONAL, is_fresh, parse_time, tunnel_states

# ---- site health report -------------------------------------------------------------------------

HealthStatus = Literal["ok", "degraded", "down", "unknown", "not_configured"]
_RANK = {"down": 4, "degraded": 3, "unknown": 2, "ok": 1, "not_configured": 0}
SITE_UP = frozenset({"up", "online", "active", "connected", "green"})
SITE_DOWN = frozenset({"down", "offline", "disconnected", "red"})


def _health(status: str, **evidence: Any) -> dict[str, Any]:
    return {"status": status, "evidence": compact(evidence)}


def rollup(statuses: list[str]) -> str:
    """The worst status: down > degraded > unknown > ok; not_configured never counts."""
    counted = [s for s in statuses if s != "not_configured"]
    if not counted:
        return "ok"
    return max(counted, key=lambda s: _RANK[s])


def _site_section(section: Section) -> dict[str, Any]:
    if section.availability != "ok":
        return _health("unknown", reason=f"the site could not be read ({section.availability})")
    site = section.body.get("result") or section.body if isinstance(section.body, dict) else {}
    value = site.get("site_status") if isinstance(site, dict) else None
    word = str(value or "").strip().casefold()
    if word in SITE_UP:
        status = "ok"
    elif word in SITE_DOWN:
        status = "down"
    else:
        status = "unknown"
    return _health(status, site_status=value, gateway_type=(site or {}).get("gateway_type"))


def _gateway_section(gateways: list[dict[str, Any]], complete: bool) -> dict[str, Any]:
    if not gateways:
        return _health("unknown" if not complete else "not_configured", gateways=0)
    colors: dict[str, int] = {}
    for gw in gateways:
        color = str(gw.get("health_color") or "unknown")
        colors[color] = colors.get(color, 0) + 1
    not_green = sorted(str(g.get("gateway_id")) for g in gateways if g.get("health_color") != "green")
    not_operational = sorted(
        str(g.get("gateway_id")) for g in gateways if g.get("operational_state") not in OPERATIONAL
    )
    if len(not_green) == len(gateways) and colors.get("red", 0) == len(gateways):
        status = "down"
    elif not_green or not_operational:
        status = "degraded"
    elif not complete:
        status = "unknown"
    else:
        status = "ok"
    return _health(
        status,
        gateways=len(gateways),
        by_health_color=colors,
        not_green=not_green,
        not_operational=not_operational,
        complete=complete,
    )


def _ha_section(cluster_id: int, members: list[dict[str, Any]], vrrp: Section) -> dict[str, Any]:
    roles = sorted(str(m.get("vrrp_state") or "") for m in members)
    evidence = {
        "cluster_id": cluster_id,
        "members": len(members),
        "roles": roles,
        "vrrp_status": (vrrp.body or {}).get("status") if isinstance(vrrp.body, dict) else None,
    }
    if not members:
        return _health("unknown", **evidence, reason="no member gateways found")
    if len(members) == 1:
        return _health("not_configured", **evidence, reason="single gateway (standalone)")
    healthy = all(m.get("health_color") == "green" for m in members)
    if len(members) == 2 and roles == ["backup", "master"] and healthy:
        return _health("ok", **evidence)
    return _health("degraded", **evidence)


def _tunnel_section(states: dict[str, Any]) -> dict[str, Any]:
    if states["availability"] != "ok":
        return _health("unknown", reason="tunnel status could not be read")
    total = states["up"] + states["down"] + states["unknown"]
    evidence = {"up": states["up"], "down": states["down"], "unknown_state": states["unknown"]}
    if not total:
        return _health("not_configured", **evidence)
    if states["down"] == total:
        return _health("down", **evidence)
    if states["down"]:
        return _health("degraded", **evidence)
    if states["unknown"]:
        return _health("unknown", **evidence)
    return _health("ok", **evidence)


def _routing_section(cluster_id: int, bgp: Section) -> dict[str, Any]:
    session = bgp_session(bgp)
    if "availability" in session:
        return _health("unknown", cluster_id=cluster_id, reason="BGP status could not be read")
    if not session.get("configured"):
        return _health("not_configured", cluster_id=cluster_id, bgp="not configured")
    state = session.get("state")
    status = "ok" if state == "up" else "down" if state == "down" else "unknown"
    return _health(status, cluster_id=cluster_id, bgp_status=session.get("status"))


def _alarm_section(section: Section) -> dict[str, Any]:
    if section.availability != "ok":
        return _health("unknown", reason=f"alarms could not be read ({section.availability})")
    result = (section.body or {}).get("result") or {}
    rows = [r for r in result.get("alarms") or [] if isinstance(r, dict)]
    by_severity: dict[str, int] = {}
    for row in rows:
        key = str(row.get("severity") or "unknown")
        by_severity[key] = by_severity.get(key, 0) + 1
    total = result.get("totalAlarmsCount")
    status = "degraded" if by_severity.get("critical") or by_severity.get("error") else "ok"
    if status == "ok" and isinstance(total, int) and total > len(rows):
        status = "unknown"
    return _health(status, active=total if isinstance(total, int) else len(rows), by_severity=by_severity)


def _updates_section(section: Section) -> dict[str, Any]:
    if section.availability != "ok" or not isinstance(section.body, dict):
        return _health("unknown", reason=f"update counts could not be read ({section.availability})")
    body = section.body.get("result") if isinstance(section.body.get("result"), dict) else section.body
    keys = ("updates_count", "access_gw_updates_count", "isolation_gw_updates_count", "gateways_count")
    return _health("ok", **{k: body.get(k) for k in keys if isinstance(body.get(k), int)})


# ---- configuration snapshot ---------------------------------------------------------------------

SnapshotSection = Literal[
    "cluster", "ntp", "site", "networks", "static_routes", "bgp_peers", "ospf", "vrrp_config", "policies"
]
SNAPSHOT_SECTIONS: tuple[str, ...] = (
    "cluster",
    "ntp",
    "site",
    "networks",
    "static_routes",
    "bgp_peers",
    "ospf",
    "vrrp_config",
    "policies",
)
# Values that change without a configuration change (state, telemetry, timestamps, counters).
_SNAPSHOT_VOLATILE = re.compile(
    r"^(status|status_updated_at|updated_at|updatedAt|created_at|createdAt|last_\w+|\w*hit_?count\w*|hits"
    r"|uptime|\w*_bytes|rx_\w+|tx_\w+|health_color|operational_state|vrrp_state|vrrp_status|current_state"
    r"|prev_state|running_version|desired_version|cluster_desired_version|error|retrieved_at|md5"
    r"|site_status|\w*_seen|statusCode|message)$",
    re.IGNORECASE,
)
MAX_BASELINE_BYTES = 500_000
MAX_DIFF_ENTRIES = 200
_DIFF_TEXT = 200
_ID_KEYS = ("id", "policy_id", "rule_id", "bgp_id", "group_id", "gateway_id")
HASH_PATTERN = r"^[0-9a-f]{64}$"


def stable(value: Any) -> Any:
    """Redacted, without volatile keys and empty values."""
    if isinstance(value, dict):
        return {k: stable(v) for k, v in redact(value).items() if not _SNAPSHOT_VOLATILE.match(str(k))}
    if isinstance(value, list):
        return [stable(v) for v in value]
    return value


def canonical_hash(value: Any) -> str:
    text = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str)
    return hashlib.sha256(text.encode()).hexdigest()


def _sorted_by_id(rows: list[Any]) -> list[Any]:
    return sorted(rows, key=lambda r: str(r.get("id")) if isinstance(r, dict) else "")


async def _snapshot_section(
    ctx: Context, name: str, cluster_id: int, site: dict[str, Any]
) -> tuple[Any, str]:
    """(value, source) of one section. Raises on a failed read (the caller marks it incomplete)."""
    cid, site_id = seg(cluster_id), site["site_id"]
    if name == "cluster":
        body = await api_get(
            ctx,
            "/api/v2/cluster/clusterByName/get",
            {"cluster_name": site["cluster_name"], "site_name": site["site_name"]},
        )
        record = (body or {}).get("result") or {}
        if record.get("cluster_id") != cluster_id:
            raise ToolError("the lookup by name returned another cluster")
        return compact(stable(record)), "/api/v2/cluster/clusterByName/get"
    if name == "ntp":
        body = await api_get(ctx, f"/api/v2/cluster/ntp-servers/{cid}")
        record = (body or {}).get("response") or (body or {}).get("result") or {}
        servers = [s.strip() for s in str(record.get("ntp_servers") or "").split(",") if s.strip()]
        return {"ntp_servers": servers}, f"/api/v2/cluster/ntp-servers/{cid}"
    if name == "site":
        body = await api_get(ctx, f"/api/v2/Site/siteByID/{seg(site_id)}")
        record = (body or {}).get("result") or body or {}
        return compact(stable({k: v for k, v in record.items() if k != "clusters"})), "/api/v2/Site/siteByID"
    if name == "networks":
        fetched = await site_networks(ctx, site_id)
        if not fetched.complete:
            raise ToolError(f"the network list is incomplete ({fetched.reason})")
        rows = [r for r in fetched.rows if isinstance(r, dict) and cluster_int(r) == cluster_id]
        return _sorted_by_id([compact(stable(r)) for r in rows]), "/api/v2/Network/?siteId="
    if name == "static_routes":
        fetched = await site_static_routes(ctx, site_id)
        if not fetched.complete:
            raise ToolError(f"the static route list is incomplete ({fetched.reason})")
        rows = [r for r in fetched.rows if isinstance(r, dict) and cluster_int(r) == cluster_id]
        return _sorted_by_id([compact(stable(r)) for r in rows]), "/api/v3/Staticroute/?siteId="
    if name == "bgp_peers":
        rows, fetched = await cluster_bgp_peers(ctx, cluster_id)
        if not fetched.complete:
            raise ToolError(f"the BGP peer list is incomplete ({fetched.reason})")
        return _sorted_by_id([compact(stable(shape_bgp_peer(r))) for r in rows]), "/api/v3/Bgp/?cluster_id="
    if name == "ospf":
        section = await api_get_section(ctx, f"/api/v3/Ospf/config/{cid}")
        return _config_section(section), f"/api/v3/Ospf/config/{cid}"
    if name == "vrrp_config":
        section = await api_get_section(ctx, f"/api/v3/vrrp/config/{cid}")
        return _config_section(section), f"/api/v3/vrrp/config/{cid}"
    body = await api_get(ctx, "/api/v2/group-policies", {"site_id": site_id})
    rows, _ = extract_rows(body)
    policies = []
    for entry in rows:
        if isinstance(entry, dict):
            policy = compact(stable(entry.get("policy") or {}))
            policy["rules"] = [compact(stable(r)) for r in rules_in_order([entry])]
            for rule in policy["rules"]:
                for key in ("policy_name", "policy_type"):
                    rule.pop(key, None)
            policies.append(policy)
    return policies, "/api/v2/group-policies?site_id="


def _config_section(section: Section) -> Any:
    if section.availability == "not_configured":
        return {"configured": False}
    if section.availability != "ok":
        raise ToolError(section.error or section.availability)
    body = section.body
    record = body.get("result", body) if isinstance(body, dict) else body
    return {"configured": True, "config": compact(stable(record))}


async def snapshot(ctx: Context, cluster_id: int, sections: list[str] | None) -> dict[str, Any]:
    wanted = [s for s in SNAPSHOT_SECTIONS if sections is None or s in sections]
    site, cluster_name, site_name = await _cluster_by_id(ctx, cluster_id)
    site = {**site, "cluster_name": cluster_name, "site_name": site_name}

    async def one(name: str) -> tuple[str, Any, str | None, str | None]:
        try:
            value, source = await _snapshot_section(ctx, name, cluster_id, site)
        except ToolError as exc:
            return name, None, None, str(exc)[:200]
        return name, value, source, None

    results = await gather(*(one(n) for n in wanted))
    data = {n: v for n, v, _, e in results if e is None}
    errors = {n: e for n, _, _, e in results if e is not None}
    out: dict[str, Any] = {
        "cluster_id": cluster_id,
        "site_id": site["site_id"],
        "sections": wanted,
        "snapshot": data,
        "content_hash": canonical_hash(data),
        "section_hashes": {n: canonical_hash(v) for n, v in data.items()},
        "retrieved_at": now_iso(),
        "sources": {n: s for n, _, s, e in results if e is None},
        "incomplete": sorted(errors),
    }
    if errors:
        out["errors"] = errors
    return out


def _path_key(item: Any, index: int) -> str:
    if isinstance(item, dict):
        for key in _ID_KEYS:
            if item.get(key) not in (None, ""):
                return f"[{key}={item[key]}]"
    return f"[{index}]"


def _shown(value: Any) -> Any:
    value = redact(value)
    if isinstance(value, str) and len(value) > _DIFF_TEXT:
        return value[:_DIFF_TEXT] + "…"
    if isinstance(value, (dict, list)):
        text = json.dumps(value, sort_keys=True, default=str)
        return value if len(text) <= _DIFF_TEXT else text[:_DIFF_TEXT] + "…"
    return value


def structured_diff(before: Any, after: Any, path: str = "") -> list[dict[str, Any]]:
    """[{path, change: added|removed|changed, before?, after?}] between two JSON values."""
    if before == after:
        return []
    if isinstance(before, dict) and isinstance(after, dict):
        out = []
        for key in sorted(set(before) | set(after), key=str):
            sub = f"{path}.{key}" if path else str(key)
            if key not in before:
                out.append({"path": sub, "change": "added", "after": _shown(after[key])})
            elif key not in after:
                out.append({"path": sub, "change": "removed", "before": _shown(before[key])})
            else:
                out += structured_diff(before[key], after[key], sub)
        return out
    if isinstance(before, list) and isinstance(after, list):
        old = {_path_key(v, i): v for i, v in enumerate(before)}
        new = {_path_key(v, i): v for i, v in enumerate(after)}
        out = []
        for key in list(old) + [k for k in new if k not in old]:
            sub = f"{path}{key}"
            if key not in new:
                out.append({"path": sub, "change": "removed", "before": _shown(old[key])})
            elif key not in old:
                out.append({"path": sub, "change": "added", "after": _shown(new[key])})
            else:
                out += structured_diff(old[key], new[key], sub)
        return out
    return [{"path": path, "change": "changed", "before": _shown(before), "after": _shown(after)}]


# ---- policy decision prediction -------------------------------------------------------------------

ANY_ENDPOINT_GROUP = "System-Allow-All-Group"
_PORT = re.compile(r"^(tcp|udp):(\d{1,5})(?:-(\d{1,5}))?$", re.IGNORECASE)
CAVEATS = (
    "local prediction from the API's rule and group data, not ZTB's enforcement decision",
    "group membership of the IPs comes from ZTB's group lookup by IP (directly or via a containing subnet)",
    "zone, time schedule, source port and application conditions are not evaluated: such rules make "
    "the result indeterminate",
    "policy order is the site's policy list order (user, global, system), rules by sequence_number",
)


def _gid(value: Any) -> int:
    if isinstance(value, bool):
        return -1
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    if value in (None, ""):
        return 0
    return -1


def _endpoint(
    rule: dict[str, Any], side: str, ip_groups: set[int], groups: dict[int, dict[str, Any]]
) -> tuple[bool | None, str | None]:
    """(matches, why indeterminate) for the source or destination slot."""
    gid = _gid(rule.get(f"{side}_group_id"))
    negate = bool(rule.get(f"{side}_group_negate"))
    name = rule.get(API_NAME_FIELDS[f"{side}_group_id"])
    group = groups.get(gid) or {}
    if gid == 0 or name == ANY_ENDPOINT_GROUP or group.get("name") == ANY_ENDPOINT_GROUP:
        result: bool | None = True
    elif gid < 0:
        return None, f"{side} group ID is not a number"
    elif gid in ip_groups:
        result = True
    elif not group:
        return None, f"{side} group {gid} was not found"
    elif group.get("type") == "network":
        result = False
    else:
        return None, f"{side} group {gid} is a {group.get('type')} group: IP membership can't be decided"
    return (not result) if negate else result, None


def _port(
    rule: dict[str, Any], protocol: str, port: int | None, groups: dict[int, dict[str, Any]]
) -> tuple[bool | None, str | None]:
    gid = _gid(rule.get("dst_port_group_id"))
    negate = bool(rule.get("dst_port_group_negate"))
    if gid == 0:
        if negate:
            return None, "the rule negates an any-port wildcard"
        return True, None
    group = groups.get(gid)
    if group is None:
        return None, f"port group {gid} was not found"
    if protocol not in ("tcp", "udp") or port is None:
        return None, "the rule has a port group: give protocol tcp/udp and dst_port"
    attributes = group.get("member_attributes") if isinstance(group.get("member_attributes"), dict) else {}
    members = attributes.get("port_group")
    if not isinstance(members, list):
        return None, f"port group {gid} has no readable members"
    hit = False
    for member in members:
        match = _PORT.match(str(member).strip())
        if not match:
            return None, f"port group {gid} has a member in an unknown format"
        low = int(match.group(2))
        high = int(match.group(3) or low)
        if match.group(1).lower() == protocol and low <= port <= high:
            hit = True
    return (not hit) if negate else hit, None


def evaluate_rule(
    rule: dict[str, Any],
    src_groups: set[int],
    dst_groups: set[int],
    protocol: str,
    port: int | None,
    groups: dict[int, dict[str, Any]],
) -> tuple[bool | None, list[str]]:
    """(True: matches, False: doesn't, None: can't tell, with reasons)."""
    reasons: list[str] = []
    definite_miss = False
    for value, why in (
        _endpoint(rule, "src", src_groups, groups),
        _endpoint(rule, "dst", dst_groups, groups),
        _port(rule, protocol, port, groups),
    ):
        if value is False:
            definite_miss = True
        elif value is None and why:
            reasons.append(why)
    for key, label in (
        ("src_zone_group_id", "source zone"),
        ("dst_zone_group_id", "destination zone"),
        ("ts_group_id", "time schedule"),
        ("src_port_group_id", "source port group"),
    ):
        if _gid(rule.get(key)) != 0:
            reasons.append(f"the rule has a {label} condition")
    if rule.get("dst_app_segment_id") not in (None, "", 0, "0"):
        reasons.append("the rule has an application segment condition")
    if definite_miss:
        return False, []
    if reasons:
        return None, reasons
    return True, []


def _rule_ref(rule: dict[str, Any]) -> dict[str, Any]:
    return compact(
        {
            "rule_id": rule.get("rule_id"),
            "policy_id": rule.get("policy_id"),
            "policy_name": rule.get("policy_name"),
            "policy_type": rule.get("policy_type"),
            "sequence_number": rule.get("sequence_number"),
            "action": rule.get("action"),
        }
    )


async def _ip_groups(ctx: Context, site_id: str, ip: str) -> set[int]:
    body = await api_get(ctx, "/api/v2/group-membership/groups", {"site_id": site_id, "device_ip": ip})
    rows, _ = extract_rows(body)
    return {g["group_id"] for g in rows if isinstance(g, dict) and isinstance(g.get("group_id"), int)}


def _ip(value: str, what: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ToolError(f"{what} {value!r} is not a valid IP address") from exc


# ---- tools ---------------------------------------------------------------------------------------


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_site_health_report(ctx: Context, site_id: SiteId) -> dict[str, Any]:
        """One health report for a site: sections site, gateways (health color, operational
        state), ha (per cluster: roles, VRRP), tunnels (ZIA DTLS and IPsec per cluster), routing
        (BGP per cluster), alarms (active, by severity) and updates (available software updates).
        Each section has status ok, degraded, down, unknown or not_configured plus its evidence;
        a section that could not be read is unknown, never ok. overall is the worst status."""
        retrieved_at = now_iso()
        site_section, gateway_fetch, alarms, updates, dtls = await gather(
            api_get_section(ctx, f"/api/v2/Site/siteByID/{seg(site_id)}"),
            fetch_all(ctx, "/api/v2/Gateway/", {"siteID": site_id}, key="gateway_id"),
            api_get_section(
                ctx, "/api/v2/alarm", {"tab": "active", "siteId": site_id, "page": 0, "size": 1000}
            ),
            api_get_section(ctx, "/api/v2/dashboard/site-info", {"siteID": site_id}),
            api_get_section(ctx, f"/api/v3/Gateway/dtls/stats/{seg(site_id)}"),
        )
        site = (site_section.body or {}).get("result") or site_section.body or {}
        if site_section.availability == "not_configured":
            raise ToolError(f"Site {site_id} not found. Use ztb_list_sites to find valid site IDs")
        cluster_ids = sorted(
            {
                c["cluster_id"]
                for c in site.get("clusters") or []
                if isinstance(c, dict) and c.get("cluster_id")
            }
            if isinstance(site, dict)
            else set()
        )
        gateways = [g for g in gateway_fetch.rows if isinstance(g, dict)]
        cluster_ids = sorted(set(cluster_ids) | {g["cluster_id"] for g in gateways if g.get("cluster_id")})
        per_cluster = await gather(
            *(
                gather(
                    api_get_section(ctx, f"/api/v3/vrrp/vrrpstatus/{seg(cid)}"),
                    api_get_section(ctx, f"/api/v3/Bgp/bgpstatus/{seg(cid)}"),
                    api_get_section(ctx, "/api/v2/cluster/ipsec-status", {"cluster_id": cid}),
                )
                for cid in cluster_ids
            )
        )
        sections: dict[str, Any] = {
            "site": _site_section(site_section),
            "gateways": _gateway_section(gateways, gateway_fetch.complete),
        }
        availability: dict[str, Section] = {
            "site": site_section,
            "alarms": alarms,
            "updates": updates,
            "dtls": dtls,
        }
        ha, tunnels, routing = [], [], []
        ipsec_up = ipsec_down = ipsec_unknown = 0
        tunnel_failed = dtls.availability in ("unavailable", "unsupported")
        for cid, (vrrp, bgp, ipsec) in zip(cluster_ids, per_cluster, strict=True):
            members = [g for g in gateways if g.get("cluster_id") == cid]
            ha.append(_ha_section(cid, members, vrrp))
            routing.append(_routing_section(cid, bgp))
            states = tunnel_states(Section({"result": []}, "ok"), ipsec)
            if states["availability"] != "ok":
                tunnel_failed = True
            ipsec_up += states["up"]
            ipsec_down += states["down"]
            ipsec_unknown += states["unknown"]
            availability |= {f"vrrp_status_{cid}": vrrp, f"bgp_status_{cid}": bgp, f"ipsec_{cid}": ipsec}
        dtls_states = tunnel_states(dtls, Section({}, "ok"))
        tunnels = _tunnel_section(
            {
                "availability": "unavailable" if tunnel_failed else "ok",
                "up": dtls_states["up"] + ipsec_up,
                "down": dtls_states["down"] + ipsec_down,
                "unknown": dtls_states["unknown"] + ipsec_unknown,
            }
        )
        sections["ha"] = {
            "status": rollup([h["status"] for h in ha]) if ha else "unknown",
            "clusters": ha,
        }
        sections["tunnels"] = tunnels
        sections["routing"] = {
            "status": rollup([r["status"] for r in routing]) if routing else "unknown",
            "clusters": routing,
        }
        if routing and all(r["status"] == "not_configured" for r in routing):
            sections["routing"]["status"] = "not_configured"
        if ha and all(h["status"] == "not_configured" for h in ha):
            sections["ha"]["status"] = "not_configured"
        sections["alarms"] = _alarm_section(alarms)
        sections["updates"] = _updates_section(updates)
        out: dict[str, Any] = {
            "site_id": site_id,
            "site_name": site.get("name") if isinstance(site, dict) else None,
            "overall": rollup([s["status"] for s in sections.values()]),
            "sections": sections,
            "retrieved_at": retrieved_at,
            "source_time": min(
                (g.get("last_poll_updated") for g in gateways if parse_time(g.get("last_poll_updated"))),
                default=None,
            ),
            **section_report(availability),
        }
        stale = sorted(
            str(g.get("gateway_id"))
            for g in gateways
            if is_fresh(g.get("last_poll_updated"), datetime.now(UTC)) is False
        )
        if stale:
            out["warnings"] = [f"gateway data older than 10 minutes: {', '.join(stale)}"]
        if not gateway_fetch.complete:
            out.setdefault("warnings", []).append(f"the gateway list is incomplete ({gateway_fetch.reason})")
        return redact(out)

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_configuration_snapshot(
        ctx: Context,
        cluster_id: ClusterId,
        sections: Annotated[
            list[SnapshotSection] | None,
            Field(
                min_length=1,
                description="Only these sections (default: all): cluster, ntp, site, networks, "
                "static_routes, bgp_peers, ospf, vrrp_config, policies",
            ),
        ] = None,
    ) -> dict[str, Any]:
        """Take a redacted snapshot of a cluster's configuration (cluster settings, NTP, site
        settings, networks, static routes, BGP peers, OSPF, VRRP and the site's policies) with a
        sha256 content_hash and per-section hashes, for change detection with
        ztb_get_configuration_diff. Volatile values (state, counters, timestamps) are left out, so
        the hash changes only when the configuration does. Not a restorable backup: secrets such as
        BGP passwords are redacted and not covered by the hash. Sections that failed to load are
        listed in incomplete."""
        return await snapshot(ctx, cluster_id, sections)

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_configuration_diff(
        ctx: Context,
        cluster_id: ClusterId,
        baseline: Annotated[
            dict[str, Any] | None,
            Field(
                description="A result of ztb_get_configuration_snapshot to compare with (the whole object)"
            ),
        ] = None,
        baseline_hash: Annotated[
            str | None, Field(pattern=HASH_PATTERN, description="Or only its content_hash")
        ] = None,
        sections: Annotated[
            list[SnapshotSection] | None,
            Field(min_length=1, description="With baseline_hash: the sections that snapshot was taken with"),
        ] = None,
    ) -> dict[str, Any]:
        """Compare a cluster's configuration now with an earlier ztb_get_configuration_snapshot.
        Give the snapshot (baseline) for a structured diff (added/removed/changed paths, at most 200
        entries) and per-section hash comparison, or only its content_hash (baseline_hash) for
        changed true/false. changed is null when a section could not be compared (it failed to
        load now or in the baseline: see incomplete and sections). The server keeps no history: the
        baseline is whatever you pass."""
        kind, _ = require_one(baseline=baseline, baseline_hash=baseline_hash)
        if kind == "baseline":
            size = len(json.dumps(baseline, default=str))
            if size > MAX_BASELINE_BYTES:
                raise ToolError(f"The baseline is too large ({size} bytes, limit {MAX_BASELINE_BYTES})")
            if baseline.get("cluster_id") not in (None, cluster_id):
                raise ToolError("The baseline is a snapshot of another cluster")
            old_snapshot = baseline.get("snapshot")
            old_hashes = baseline.get("section_hashes")
            if not isinstance(old_snapshot, dict) and not isinstance(old_hashes, dict):
                raise ToolError("The baseline has neither snapshot nor section_hashes")
            failed_before = baseline.get("incomplete")
            failed_before = [str(n) for n in failed_before] if isinstance(failed_before, list) else []
            # Sections that failed when the baseline was taken still belong to it: report them unknown.
            names = set(old_snapshot or {}) | set(old_hashes or {}) | set(failed_before)
            wanted = [s for s in SNAPSHOT_SECTIONS if s in names]
            if not wanted:
                raise ToolError("The baseline names no known snapshot section")
        else:
            wanted = list(sections) if sections else list(SNAPSHOT_SECTIONS)
        now = await snapshot(ctx, cluster_id, wanted)
        out: dict[str, Any] = {
            "cluster_id": cluster_id,
            "content_hash": now["content_hash"],
            "retrieved_at": now["retrieved_at"],
            "incomplete": now["incomplete"],
        }
        if kind == "baseline_hash":
            out["baseline_hash"] = baseline_hash
            if now["incomplete"]:
                # A section that failed to load changes the hash (or, if it also failed for the
                # baseline, was never compared): either way the hash can't answer.
                out["changed"] = None
                out["changed_reason"] = "sections failed to load (see incomplete): pass the whole snapshot"
            else:
                out["changed"] = baseline_hash != now["content_hash"]
            out["sections"] = wanted
            return out
        unreadable = set(now["incomplete"]) | set(failed_before)
        if not isinstance(old_hashes, dict) or not old_hashes:
            old_hashes = {n: canonical_hash(v) for n, v in (old_snapshot or {}).items()}
        per_section = {}
        for name in wanted:
            before, after = old_hashes.get(name), now["section_hashes"].get(name)
            if after is None or name in unreadable:
                per_section[name] = "unknown"  # not read now, or not read when the baseline was taken
            elif before is None:
                per_section[name] = "added"
            else:
                per_section[name] = "unchanged" if before == after else "changed"
        out["sections"] = per_section
        if any(v in ("changed", "added") for v in per_section.values()):
            out["changed"] = True
        elif any(v == "unknown" for v in per_section.values()):
            out["changed"] = None  # nothing changed among the sections that could be compared
        else:
            out["changed"] = False
        if isinstance(old_snapshot, dict):
            entries = []
            for name in wanted:
                if per_section.get(name) == "changed" and name in old_snapshot:
                    entries += structured_diff(stable(old_snapshot[name]), now["snapshot"][name], name)
            out["diff"] = entries[:MAX_DIFF_ENTRIES]
            out["truncated"] = len(entries) > MAX_DIFF_ENTRIES
            out["diff_count"] = len(entries)
        return out

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_predict_policy_decision(
        ctx: Context,
        site_id: SiteId,
        src_ip: Annotated[str, Field(max_length=45, description="Source IP address")],
        dst_ip: Annotated[str, Field(max_length=45, description="Destination IP address")],
        protocol: Annotated[
            Literal["tcp", "udp", "icmp", "any"], Field(description="tcp, udp, icmp or any")
        ] = "any",
        dst_port: Annotated[int | None, Field(ge=1, le=65535, description="Destination port")] = None,
    ) -> dict[str, Any]:
        """Predict LOCALLY which segmentation rule of a site would decide traffic from src_ip to
        dst_ip, by walking the site's rules in evaluation order with the groups both IPs belong to.
        This is a prediction from the API's data, not ZTB's enforcement: rules with zone, time
        schedule, source port or application conditions, groups whose membership an IP can't
        decide, or port groups without a protocol and port make the result indeterminate at that
        rule. decision is accept, reject, drop, skip, indeterminate or no_match."""
        src, dst = _ip(src_ip, "src_ip"), _ip(dst_ip, "dst_ip")
        policies, src_groups, dst_groups, hits = await gather(
            api_get(ctx, "/api/v2/group-policies", {"site_id": site_id}, hint="Use ztb_list_sites"),
            _ip_groups(ctx, site_id, src),
            _ip_groups(ctx, site_id, dst),
            api_get_section(ctx, f"/api/v2/group-policies/{seg(site_id)}/hitcount"),
        )
        entries, _ = extract_rows(policies)
        rules = rules_in_order(entries)
        referenced = {
            g
            for r in rules
            for k in ("src_group_id", "dst_group_id", "dst_port_group_id")
            if (g := _gid(r.get(k))) > 0
        }
        groups, groups_complete, reason = await groups_by_id(ctx, referenced)
        decision, matched, why, considered = "no_match", None, [], 0
        for rule in rules:
            considered += 1
            result, reasons = evaluate_rule(rule, src_groups, dst_groups, protocol, dst_port, groups)
            if result is False:
                continue
            matched = _rule_ref(rule)
            if result is None:
                decision, why = "indeterminate", reasons
            else:
                decision = str(rule.get("action") or "indeterminate")
                if decision not in ("accept", "reject", "drop", "skip"):
                    decision, why = "indeterminate", [f"unknown action {rule.get('action')!r}"]
            break
        caveats = list(CAVEATS)
        if not groups_complete:
            caveats.append(f"the group list could not be read completely ({reason})")
        if decision == "skip":
            caveats.append("a skip rule's effect on later policies is not modelled")
        hit_rows = (hits.body or {}).get("result") if isinstance(hits.body, dict) else None
        out: dict[str, Any] = {
            "prediction": "local",
            "decision": decision,
            "matched_rule": matched,
            "considered": considered,
            "rules_total": len(rules),
            "src": {"ip": src, "group_ids": sorted(src_groups)},
            "dst": {"ip": dst, "group_ids": sorted(dst_groups)},
            "caveats": caveats,
            "observed_hit_counts": clean(hit_rows) if hit_rows else None,
            **section_report({"hit_counts": hits}),
        }
        if why:
            out["indeterminate_because"] = why
        return compact(out) | {"matched_rule": matched}
