"""Group policy, rule, group and policy module tools.

Rules reference groups by numeric ID only; the tools resolve those IDs to group names
(one extra request) so the LLM can read a rule without a lookup per group.
"""

import ipaddress
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import Field

from ..shaping import ListResult, clamp_limit, clean, compact, extract_rows, list_result, pick, redact
from ._common import (
    DEFAULT_PAGE,
    DEFAULT_PAGE_SIZE,
    READ_ONLY,
    Limit,
    OptSiteId,
    Page,
    api_get,
    gather,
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
RULE_FIELDS = (
    "rule_id",
    "policy_id",
    "policy_name",
    "sequence_number",
    "action",
    "action_params",
    *[name for name, _ in GROUP_REFS.values()],
    *[flag for _, flag in GROUP_REFS.values() if flag],
    "dst_app_segment_id",
    "log",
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
POLICY_HINT = "Use ztb_list_group_policies to find valid policy IDs"
GROUP_HINT = "Use ztb_list_groups to find valid group IDs"


async def group_names(ctx: Context, site_id: str | None = None) -> dict[int, str]:
    body = await api_get(ctx, "/api/v2/groups", {"site_id": site_id, "page": 0, "size": 1000})
    return {
        g["group_id"]: g.get("display_name") or g.get("name")
        for g in extract_rows(body)[0]
        if "group_id" in g
    }


def shape_rule(rule: dict[str, Any], names: dict[int, str]) -> dict[str, Any]:
    out = dict(redact(rule))
    for id_field, (name_field, negate_field) in GROUP_REFS.items():
        gid = out.get(id_field)
        if gid:  # 0 / None means "any"
            out[name_field] = f"{names.get(gid, f'group {gid}')} (id {gid})"
        if negate_field and not out.get(negate_field):
            out.pop(negate_field, None)  # only show negation when it is on
    out = pick(out, RULE_FIELDS)
    if not out.get("log"):
        out.pop("log", None)
    return compact(out)


def shape_policy(entry: dict[str, Any], names: dict[int, str]) -> dict[str, Any]:
    policy = pick(redact(entry.get("policy") or {}), POLICY_FIELDS)
    rules = sorted(entry.get("policy_rules") or [], key=lambda r: r.get("sequence_number") or 0)
    policy["rules"] = [shape_rule(r, names) for r in rules]
    if entry.get("hit_count") not in (None, "", [], {}):
        policy["hit_count"] = clean(entry["hit_count"])
    return compact(policy)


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
        """List segmentation (group) policies with their rules in evaluation order. Each rule
        shows its action (accept/reject/...) and the source, destination, port and zone groups
        it matches, by name. A missing group in a rule means "any"."""
        body, names = await gather(
            api_get(
                ctx,
                "/api/v2/group-policies",
                {"site_id": site_id, "gateway_type": gateway_type, "type": policy_type, "name": name},
            ),
            group_names(ctx, site_id),
        )
        rows, _ = extract_rows(body)
        return {"count": len(rows), "policies": [shape_policy(r, names) for r in rows]}

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_group_policy(
        ctx: Context,
        policy_id: Annotated[int, Field(ge=1, description="Policy ID, from ztb_list_group_policies")],
    ) -> dict[str, Any]:
        """Get one group policy with all its rules (in order, group names resolved) and hit counts."""
        body, names = await gather(
            api_get(ctx, f"/api/v2/group-policies/{seg(policy_id)}", hint=POLICY_HINT),
            group_names(ctx),
        )
        return shape_policy((body or {}).get("result") or {}, names)

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_group_policy_rules(
        ctx: Context,
        site_id: OptSiteId = None,
        policy_id: Annotated[int | None, Field(ge=1, description="Only rules of this policy")] = None,
        policy_type: Annotated[PolicyType | None, Field(description="global, system or user")] = None,
    ) -> dict[str, Any]:
        """List policy rules as one flat list in evaluation order (by policy, then sequence),
        with group names resolved. Useful to see everything that applies at a site."""
        body, names = await gather(
            api_get(
                ctx,
                "/api/v2/group-policy-rules",
                {"site_id": site_id, "policy_id": policy_id, "type": policy_type},
            ),
            group_names(ctx, site_id),
        )
        rows, _ = extract_rows(body)
        rows = sorted(rows, key=lambda r: (r.get("policy_id") or 0, r.get("sequence_number") or 0))
        return {"count": len(rows), "rules": [shape_rule(r, names) for r in rows]}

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
            api_get(ctx, f"/api/v2/groups/{gid}/policies", hint=GROUP_HINT),
        )
        out = clean((group or {}).get("result") or {})
        out["referenced_by_policies"] = clean((refs or {}).get("result")) or []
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
