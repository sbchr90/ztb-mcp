"""Group policy, rule, group and policy module tools.

Rules reference groups by numeric ID. The tools add each group's name next to its ID (the API's own
`*_name` fields first, then the paged group list, then one lookup per remaining ID), so the LLM
can read a rule without a lookup per group.

Live-verified encoding: a wildcard is group ID 0 (names "All", "None" or ""), listed in a rule's
`any`. A non-zero ID whose group can't be found is listed in `unresolved`, and the response's
`complete` is then false. `/api/v2/groups` ignores `site_id`, so names are looked up tenant-wide.
ZTB rules have no enabled/disabled flag.
"""

import ipaddress
from dataclasses import dataclass, field
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from ..client import ZTBError
from ..shaping import ListResult, clamp_limit, clean, compact, extract_rows, list_result, pick, redact
from ._common import (
    DEFAULT_PAGE,
    DEFAULT_PAGE_SIZE,
    READ_ONLY,
    Limit,
    OptSiteId,
    Page,
    api_get,
    api_get_section,
    fetch_all,
    gather,
    get_client,
    section_report,
    seg,
)

PolicyGatewayType = Literal["isolation", "access", "application"]
PolicyType = Literal["global", "system", "user"]

POLICY_FIELDS = (
    "policy_id",
    "name",
    "policy_description",
    "type",
    "site_name",
    "is_shadow_policy",
    "is_recommended",
    "is_module",
    "disable_logging",
    "updated_at",
)
# group-id field -> (name field to add, negate flag)
GROUP_REFS = {
    "src_group_id": ("src_group", "src_group_negate"),
    "dst_group_id": ("dst_group", "dst_group_negate"),
    "src_port_group_id": ("src_port_group", None),
    "dst_port_group_id": ("dst_port_group", "dst_port_group_negate"),
    "src_zone_group_id": ("src_zone", "src_zone_negate"),
    "dst_zone_group_id": ("dst_zone", "dst_zone_negate"),
    "ts_group_id": ("time_schedule", None),
}
# group-id field -> the name the API itself returns for it (rules have no src_port_group_name)
API_NAME_FIELDS = {
    "src_group_id": "src_group_name",
    "dst_group_id": "dst_group_name",
    "dst_port_group_id": "dst_port_group_name",
    "src_zone_group_id": "src_zone_group_name",
    "dst_zone_group_id": "dst_zone_group_name",
    "ts_group_id": "ts_group_name",
}
RULE_FIELDS = (
    "rule_id",
    "policy_id",
    "policy_name",
    "policy_sequence",
    "sequence_number",
    "action",
    "action_params",
    *[name for name, _ in GROUP_REFS.values()],
    *GROUP_REFS,
    *[flag for _, flag in GROUP_REFS.values() if flag],
    "dst_app_segment_id",
    "log",
    "any",
    "unresolved",
)
GROUP_FIELDS = (
    "group_id",
    "name",
    "display_name",
    "type",
    "owner",
    "members_count",
    "members",
    "member_attributes",
    "policy_count",
    "is_recommended",
    "autonomous",
    "hidden",
    "updated_at",
)
MEMBERS_PREVIEW = 20
GROUP_PAGE_SIZE = 1000
MAX_GROUP_PAGES = 20
MAX_GROUP_LOOKUPS = 50  # per-ID lookups for groups the list didn't return
POLICY_HINT = "Use ztb_list_group_policies to find valid policy IDs"
RULE_HINT = "Use ztb_list_group_policy_rules to find valid rule IDs"
GROUP_HINT = "Use ztb_list_groups to find valid group IDs"


def group_id(value: Any) -> int | None:
    """A rule's group reference as an int (the spec says string, the API sends ints)."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip().isdigit():
        return int(value.strip())
    return None


def _is_wildcard(value: Any) -> bool:
    return value is None or value == "" or group_id(value) == 0


@dataclass
class GroupNames:
    """Names for the group IDs some rules reference."""

    names: dict[int, str] = field(default_factory=dict)
    complete: bool = True
    warnings: list[str] = field(default_factory=list)


def _referenced_ids(rules: list[dict[str, Any]]) -> set[int]:
    ids = set()
    for rule in rules:
        for id_field in GROUP_REFS:
            gid = group_id(rule.get(id_field))
            if gid:
                ids.add(gid)
    return ids


async def resolve_group_names(ctx: Context, rules: list[dict[str, Any]]) -> GroupNames:
    """Find a name for every non-zero group ID the rules reference.

    Order: the API's own `*_name` fields, then every page of /api/v2/groups (until all are found),
    then GET /api/v2/groups/{id} for at most MAX_GROUP_LOOKUPS remaining IDs. IDs still unknown
    stay unresolved and make the result incomplete.
    """
    out = GroupNames()
    wanted = _referenced_ids(rules)
    for rule in rules:
        for id_field, name_field in API_NAME_FIELDS.items():
            gid, name = group_id(rule.get(id_field)), rule.get(name_field)
            if gid and isinstance(name, str) and name.strip():
                out.names.setdefault(gid, name)
    missing = wanted - out.names.keys()
    if not missing:
        return out

    def found_all(rows: list[Any]) -> bool:
        return missing <= {r.get("group_id") for r in rows if isinstance(r, dict)}

    fetched = await fetch_all(
        ctx,
        "/api/v2/groups",
        key="group_id",
        size_key="size",
        size=GROUP_PAGE_SIZE,
        max_pages=MAX_GROUP_PAGES,
        until=found_all,
    )
    for row in fetched.rows:
        gid = row.get("group_id") if isinstance(row, dict) else None
        if gid in missing:
            out.names[gid] = row.get("display_name") or row.get("name") or f"group {gid}"
    if not fetched.complete:
        out.warnings.append(f"the group list could not be read completely ({fetched.reason})")
    missing = sorted(wanted - out.names.keys())
    lookups, skipped = missing[:MAX_GROUP_LOOKUPS], missing[MAX_GROUP_LOOKUPS:]
    results = await gather(*(_lookup_group(ctx, gid) for gid in lookups))
    for gid, (name, error) in zip(lookups, results, strict=True):
        if name:
            out.names[gid] = name
        elif error:
            out.warnings.append(f"group {gid} could not be read: {error}")
    if skipped:
        out.warnings.append(
            f"{len(skipped)} referenced group(s) were not looked up (limit {MAX_GROUP_LOOKUPS})"
        )
    out.complete = wanted <= out.names.keys()
    return out


async def names_for_group_ids(ctx: Context, ids: set[int]) -> GroupNames:
    """Names for plain group IDs (e.g. a BGP route filter's network groups), resolved like rules'."""
    return await resolve_group_names(ctx, [{"src_group_id": gid} for gid in sorted(ids)])


async def groups_by_id(ctx: Context, ids: set[int]) -> tuple[dict[int, dict[str, Any]], bool, str | None]:
    """(group rows by ID, complete, reason) from every page of /api/v2/groups, stopping once all
    are found. Rows carry type, owner and member_attributes."""
    if not ids:
        return {}, True, None

    def found_all(rows: list[Any]) -> bool:
        return ids <= {r.get("group_id") for r in rows if isinstance(r, dict)}

    fetched = await fetch_all(
        ctx,
        "/api/v2/groups",
        key="group_id",
        size_key="size",
        size=GROUP_PAGE_SIZE,
        max_pages=MAX_GROUP_PAGES,
        until=found_all,
    )
    rows = {r["group_id"]: r for r in fetched.rows if isinstance(r, dict) and r.get("group_id") in ids}
    complete = fetched.complete or found_all(fetched.rows)
    return rows, complete, None if complete else fetched.reason


def rules_in_order(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every rule of a site's flat policy list in evaluation order: policies in list order (user,
    global, system), rules by sequence_number. Each rule gets its policy's name and type."""
    out = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        policy = entry.get("policy") or {}
        for rule in _rules_in_order(entry):
            if isinstance(rule, dict):
                out.append(
                    {
                        **rule,
                        "policy_id": rule.get("policy_id", policy.get("policy_id")),
                        "policy_name": policy.get("name"),
                        "policy_type": policy.get("type"),
                    }
                )
    return out


async def _lookup_group(ctx: Context, gid: int) -> tuple[str | None, str | None]:
    """(name, error) of one group; a 404 is (None, None): the group doesn't exist."""
    try:
        body = await get_client(ctx).get(f"/api/v2/groups/{seg(gid)}")
    except ZTBError as exc:
        return None, None if exc.status == 404 else str(exc)[:200]
    group = (body or {}).get("result") or {}
    return (group.get("display_name") or group.get("name") or None), None


def shape_rule(rule: dict[str, Any], groups: GroupNames, *, detail: bool = False) -> dict[str, Any]:
    """A rule with "<name> (id N)" strings next to typed group IDs, plus `any` (wildcards, ID 0)
    and `unresolved` (IDs no group was found for). `detail` keeps every field the API returned."""
    out = dict(redact(rule))
    wildcards, unresolved = [], []
    for id_field, (name_field, negate_field) in GROUP_REFS.items():
        if id_field in out:
            raw = out[id_field]
            gid = group_id(raw)
            if _is_wildcard(raw):
                wildcards.append(name_field)
                out.pop(id_field)
            elif gid is None:
                unresolved.append(name_field)
                out[name_field] = f"group {raw}"
            else:
                out[id_field] = gid
                name = groups.names.get(gid)
                if name is None:
                    unresolved.append(name_field)
                    name = f"group {gid}"
                out[name_field] = f"{name} (id {gid})"
        if not detail and negate_field and not out.get(negate_field):
            out.pop(negate_field, None)  # only show negation when it is on
    for name_field in API_NAME_FIELDS.values():
        out.pop(name_field, None)  # now part of the "<name> (id N)" string
    if wildcards:
        out["any"] = wildcards
    if unresolved:
        out["unresolved"] = unresolved
    if detail:
        return clean(out)
    out = pick(out, RULE_FIELDS)
    if not out.get("log"):
        out.pop("log", None)
    return compact(out)


def _rules_in_order(entry: dict[str, Any]) -> list[dict[str, Any]]:
    return sorted(entry.get("policy_rules") or [], key=lambda r: r.get("sequence_number") or 0)


def shape_policy(entry: dict[str, Any], groups: GroupNames, *, detail: bool = False) -> dict[str, Any]:
    raw = entry.get("policy") or {}
    policy = clean(raw) if detail else pick(redact(raw), POLICY_FIELDS)
    if detail and entry.get("rks") not in (None, "", [], {}) and "rks" not in policy:
        policy["rks"] = clean(entry["rks"])
    policy["rules"] = [shape_rule(r, groups, detail=detail) for r in _rules_in_order(entry)]
    if entry.get("hit_count") not in (None, "", [], {}):
        policy["hit_count"] = clean(entry["hit_count"])
    return compact(policy)


def _all_rules(entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    return [r for e in entries if isinstance(e, dict) for r in e.get("policy_rules") or []]


def _names_report(groups: GroupNames) -> dict[str, Any]:
    out: dict[str, Any] = {"complete": groups.complete}
    if groups.warnings:
        out["warnings"] = groups.warnings
    return out


def _members_preview(group: dict[str, Any]) -> dict[str, Any]:
    members = group.get("members")
    if isinstance(members, list) and len(members) > MEMBERS_PREVIEW:
        group["members"] = members[:MEMBERS_PREVIEW]
        group["members_truncated"] = True
    return group


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_group_policies(
        ctx: Context,
        site_id: OptSiteId = None,
        gateway_type: Annotated[
            PolicyGatewayType | None, Field(description="Only policies for this gateway mode")
        ] = None,
        policy_type: Annotated[
            PolicyType | None, Field(description="global, system or user policies")
        ] = None,
        name: Annotated[str | None, Field(description="Only the policy with this name")] = None,
    ) -> dict[str, Any]:
        """List segmentation (group) policies in evaluation order (user, then global, then system;
        the API's own order, verified against its sequence numbers), each with its rules
        in evaluation order (sequence_number). Each rule shows its action (accept/reject/...) and
        the source, destination, port and zone groups it matches as "<name> (id N)", plus the typed
        IDs. Wildcards (ID 0) are listed in the rule's `any`; IDs with no known group in
        `unresolved` (then `complete` is false)."""
        body = await api_get(
            ctx,
            "/api/v2/group-policies",
            {"site_id": site_id, "gateway_type": gateway_type, "type": policy_type, "name": name},
        )
        rows, _ = extract_rows(body)
        groups = await resolve_group_names(ctx, _all_rules(rows))
        return {
            "count": len(rows),
            "policies": [shape_policy(r, groups) for r in rows],
            **_names_report(groups),
        }

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_group_policy(
        ctx: Context,
        policy_id: Annotated[int, Field(ge=1, description="Policy ID, from ztb_list_group_policies")],
    ) -> dict[str, Any]:
        """Get one group policy in full: every field ZTB returns (template_id, module ownership
        is_module, rks ransomware kill state, logging flags, updated_at) and all its rules in
        evaluation order with every rule field (negation flags, zone types, time schedule,
        module_rule_id, updated_at), group names resolved, and hit counts. For one rule use
        ztb_get_group_policy_rule."""
        body = await api_get(ctx, f"/api/v2/group-policies/{seg(policy_id)}", hint=POLICY_HINT)
        entry = (body or {}).get("result") or {}
        groups = await resolve_group_names(ctx, _all_rules([entry]))
        return {**shape_policy(entry, groups, detail=True), **_names_report(groups)}

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_group_policy_rule(
        ctx: Context,
        rule_id: Annotated[int, Field(ge=1, description="Rule ID, from ztb_list_group_policy_rules")],
    ) -> dict[str, Any]:
        """Get one group policy rule in full: action, sequence number, policy ID, source and
        destination groups, ports, zones (with zone types) and time schedule as "<name> (id N)"
        plus typed IDs, every negation flag, logging, module ownership and updated_at. Wildcards
        (ID 0) are listed in `any`, unknown group IDs in `unresolved`."""
        body = await api_get(ctx, f"/api/v2/group-policy-rules/{seg(rule_id)}", hint=RULE_HINT)
        rule = (body or {}).get("result") or {}
        if not rule.get("rule_id"):
            raise ToolError(f"Rule {rule_id} not found. {RULE_HINT}")
        groups = await resolve_group_names(ctx, [rule])
        return {**shape_rule(rule, groups, detail=True), **_names_report(groups)}

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_group_policy_rules(
        ctx: Context,
        site_id: OptSiteId = None,
        policy_id: Annotated[int | None, Field(ge=1, description="Only rules of this policy")] = None,
        policy_type: Annotated[PolicyType | None, Field(description="global, system or user")] = None,
    ) -> dict[str, Any]:
        """List policy rules as one flat list in evaluation order, with group names resolved:
        policies in the order ztb_list_group_policies returns them (policy_sequence, 1-based),
        then rules by sequence_number. `order` says which policy order was used. Useful to see
        everything that applies at a site."""
        rules_call = api_get(
            ctx,
            "/api/v2/group-policy-rules",
            {"site_id": site_id, "policy_id": policy_id, "type": policy_type},
        )
        policies = None
        if policy_id is None:
            # The flat policy list has no sequence field, but its order is the evaluation order
            # (live-verified against format=nested, whose slots carry real sequence numbers).
            rules_body, policies = await gather(
                rules_call,
                api_get_section(ctx, "/api/v2/group-policies", {"site_id": site_id, "type": policy_type}),
            )
        else:
            rules_body = await rules_call
        rows, _ = extract_rows(rules_body)
        warnings: list[str] = []
        position: dict[Any, int] = {}
        if policies is None:
            order = "single_policy"
        elif policies.availability == "ok":
            for entry in extract_rows(policies.body)[0]:
                pid = ((entry or {}).get("policy") or {}).get("policy_id")
                if pid is not None and pid not in position:
                    position[pid] = len(position) + 1
            order = "policy_list"
        else:
            order = "policy_id"
            warnings.append(
                f"the policy order could not be read ({policies.availability}); ordered by policy_id"
            )
        unknown = {r.get("policy_id") for r in rows} - position.keys()
        if order == "policy_list" and unknown:
            warnings.append(f"{len(unknown)} policy ID(s) not in the policy list; their rules come last")

        def key(rule: dict[str, Any]) -> tuple[int, int, int]:
            pos = position.get(rule.get("policy_id"))
            return (
                pos if pos is not None else 10**9,
                rule.get("policy_id") or 0,
                rule.get("sequence_number") or 0,
            )

        rows = sorted(rows, key=key)
        groups = await resolve_group_names(ctx, rows)
        shaped = []
        for row in rows:
            pos = position.get(row.get("policy_id"))
            shaped.append(shape_rule({**row, "policy_sequence": pos} if pos else row, groups))
        out: dict[str, Any] = {"count": len(rows), "order": order, "rules": shaped, **_names_report(groups)}
        if warnings:
            out["warnings"] = warnings + out.get("warnings", [])
        return out

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_groups(
        ctx: Context,
        site_id: OptSiteId = None,
        group_type: Annotated[
            str | None,
            Field(description="Only this group type, e.g. device, network, domains, mac, l4port, saas_apps"),
        ] = None,
        search: Annotated[str | None, Field(description="Text to search for in the group name")] = None,
        recommended: Annotated[
            bool | None,
            Field(description="true: only groups created from recommendations; false: only others"),
        ] = None,
        page: Page = DEFAULT_PAGE,
        limit: Limit = DEFAULT_PAGE_SIZE,
    ) -> ListResult:
        """List groups (sets of devices, networks, domains, MACs, ports, apps or zones used in
        policies) with type, member count, a preview of members, and how many policies use them."""
        limit = clamp_limit(limit)
        body = await api_get(
            ctx,
            "/api/v2/groups",
            {
                "site_id": site_id,
                "group_type": group_type,
                "search": search,
                "recommended": None if recommended is None else str(recommended).lower(),
                "page": page - 1,  # 0-based in the API
                "size": limit,
            },
        )
        result = list_result(body, fields=GROUP_FIELDS, page=page, limit=limit)
        result["items"] = [_members_preview(g) for g in result["items"]]
        return result

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_group(
        ctx: Context,
        group_id: Annotated[int, Field(ge=1, description="Group ID, from ztb_list_groups")],
    ) -> dict[str, Any]:
        """Get one group in full (members, member attributes, parent and child groups) plus the
        policies that reference it."""
        gid = seg(group_id)
        group, refs = await gather(
            api_get(ctx, f"/api/v2/groups/{gid}", hint=GROUP_HINT),
            api_get_section(ctx, f"/api/v2/groups/{gid}/policies"),
        )
        out = clean((group or {}).get("result") or {})
        members, count = out.get("members"), out.get("members_count")
        if isinstance(count, int) and count > (len(members) if isinstance(members, list) else 0):
            out["members_truncated"] = True  # the API returned fewer members than it counts
        out["referenced_by_policies"] = clean((refs.body or {}).get("result")) or []
        out.update(
            section_report(
                {"referenced_by_policies": refs},
                empty=set() if out["referenced_by_policies"] else {"referenced_by_policies"},
            )
        )
        return out

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_find_groups_for_ip(
        ctx: Context,
        device_ip: Annotated[str, Field(description="IP address to look up, e.g. 10.0.0.1")],
        site_id: OptSiteId = None,
        port: Annotated[
            int | None, Field(ge=1, le=65535, description="Also match port groups for this L4 port")
        ] = None,
        exact_match: Annotated[
            bool, Field(description="Only groups listing this exact IP, not subnets that contain it")
        ] = False,
    ) -> dict[str, Any]:
        """Find every group an IP address belongs to (directly or via a containing subnet),
        and optionally the port groups containing a port. Combine with ztb_list_group_policies
        to see which rules apply to a device."""
        try:
            ip = str(ipaddress.ip_address(device_ip.strip()))
        except ValueError as exc:
            raise ToolError(f"{device_ip!r} is not a valid IP address") from exc
        body = await api_get(
            ctx,
            "/api/v2/group-membership/groups",
            {"site_id": site_id, "device_ip": ip, "l4_port": port, "exact_match": 1 if exact_match else None},
        )
        rows, _ = extract_rows(body)  # the API's own count field is unreliable (0 with results)
        groups = [
            compact(pick(redact(g), ("group_id", "name", "display_name", "type", "owner"))) for g in rows
        ]
        return {"device_ip": ip, "count": len(groups), "groups": groups}

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_policy_modules(
        ctx: Context,
        module_type: Annotated[
            Literal["security", "dns", "forwarding"] | None, Field(description="Only modules of this type")
        ] = None,
        site_id: OptSiteId = None,
    ) -> dict[str, Any]:
        """List policy modules (reusable policy bundles applied to several sites) with the sites
        they apply to and their policies (action, source and destination group names)."""
        body = await api_get(ctx, "/api/v3/PolicyModule", {"type": module_type, "site_id": site_id})
        rows, count = extract_rows(body)
        return {"count": count if count is not None else len(rows), "modules": clean(rows)}
