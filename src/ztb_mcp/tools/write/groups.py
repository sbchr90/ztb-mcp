"""Group write tools: create, change the members of, and delete user groups.

Only user-owned network, MAC and L4 port groups are handled: system, hidden, recommender-owned
and shadow (IdP or zone) groups are blockers. ZTB returns HTTP 406 on GET for most system groups,
which is a blocker too. Groups are tenant-wide (no site), and a member change applies at once at
every site whose policies use the group, so updates and deletes show the referencing policies.

Live-verified member formats (`member_attributes`, lab writes 2026-12-26): network
`{ip_prefix: [cidr], ip_prefix_local: [cidr]}`, MAC `{macs: [mac], macs_local: [mac]}` (lowercase,
colons), L4 port `{port_group: ["tcp:443", "udp:1000-2000"]}`. Network and MAC groups need both
keys, kept equal: with the base key alone ZTB answers 200 but stores no members, and a PATCH with it
alone empties the group. Renaming a group is refused by ZTB (HTTP 400), so updates change members only.
No `from __future__ import annotations` (see _guard.py).
"""

import ipaddress
import json
import re
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.resolve import Resolve
from pydantic import Field

from .._common import api_get_section, fetch_all, seg
from ._guard import Check, DryRun, ExpectedPlanId, Plan, WriteOptions, WriteResult, execute, tenant_of
from ._support import NAME_PATTERN, get_or_status, mac_address, readback, result_of

GROUP = "groups"
TOOLS = ("ztb_create_group", "ztb_update_group", "ztb_delete_group")

GroupType = Literal["network", "mac", "l4port"]
MEMBER_KEY: dict[str, str] = {"network": "ip_prefix", "mac": "macs", "l4port": "port_group"}
# Twin keys ZTB needs alongside MEMBER_KEY, always sent with the same list (see the module docstring).
MIRROR_KEY: dict[str, str] = {"network": "ip_prefix_local", "mac": "macs_local"}
MAX_MEMBERS = 1000
GROUP_PAGE_SIZE = 1000
MAX_GROUP_PAGES = 20
GROUP_HINT = "Use ztb_list_groups to find valid group IDs"
_PORT = re.compile(r"^(tcp|udp):(\d{1,5})(?:-(\d{1,5}))?$", re.IGNORECASE)
_MEMBER_FORMAT = {
    "network": "an IP address or CIDR, e.g. 10.0.0.0/24",
    "mac": "a MAC address, e.g. aa:bb:cc:dd:ee:ff",
    "l4port": "protocol:port or protocol:low-high, e.g. tcp:443 or udp:1000-2000",
}

GroupName = Annotated[
    str, Field(pattern=NAME_PATTERN, description="Group name: letters, digits, space, _ . - (max 64)")
]
GroupId = Annotated[int, Field(ge=1, description="Group ID (group_id), from ztb_list_groups")]
Members = Annotated[
    list[Annotated[str, Field(min_length=1, max_length=64)]],
    Field(
        min_length=1,
        max_length=MAX_MEMBERS,
        description="Members: network groups take IPs or CIDRs (10.0.0.0/24), mac groups MAC addresses "
        "(aa:bb:cc:dd:ee:ff), l4port groups protocol:port or protocol:low-high (tcp:443, udp:1000-2000)",
    ),
]
OptMembers = Annotated[
    list[Annotated[str, Field(min_length=1, max_length=64)]] | None,
    Field(min_length=1, max_length=MAX_MEMBERS, description="Members, in the group type's format"),
]


# ---- members ------------------------------------------------------------------------------------


def normalize_member(group_type: str, value: str) -> str:
    """One member in the canonical form for its group type; invalid input raises a ToolError."""
    text = value.strip()
    if group_type == "network":
        try:
            return str(ipaddress.ip_network(text, strict=True))
        except ValueError as exc:
            try:
                hint = f" (did you mean {ipaddress.ip_network(text, strict=False)}?)"
            except ValueError:
                hint = ""
            raise ToolError(f"{value!r} is not {_MEMBER_FORMAT['network']}{hint}") from exc
    if group_type == "mac":
        return mac_address(text)
    if group_type == "l4port":
        match = _PORT.match(text)
        if not match:
            raise ToolError(f"{value!r} is not {_MEMBER_FORMAT['l4port']}")
        proto, low, high = match.group(1).lower(), int(match.group(2)), int(match.group(3) or match.group(2))
        if not (1 <= low <= 65535 and 1 <= high <= 65535) or low > high:
            raise ToolError(f"{value!r}: ports must be 1-65535, low <= high")
        return f"{proto}:{low}" if low == high else f"{proto}:{low}-{high}"
    raise ToolError(f"Group type {group_type!r} is not supported by this tool")


def normalize_members(group_type: str, values: list[str]) -> list[str]:
    """Validated members, de-duplicated in their given order."""
    out: list[str] = []
    for value in values:
        member = normalize_member(group_type, value)
        if member not in out:
            out.append(member)
    if not out:
        raise ToolError("Give at least one member")
    return out


def _member_key(group_type: str, stored: Any) -> str:
    """Comparison key of a stored member (stored values may not be in canonical form)."""
    try:
        return normalize_member(group_type, str(stored))
    except ToolError:
        return str(stored).strip().lower()


def _attributes(group: dict[str, Any]) -> dict[str, Any] | None:
    raw = group.get("member_attributes")
    if isinstance(raw, str):  # the spec says string; the live API sends an object
        try:
            raw = json.loads(raw) if raw.strip() else {}
        except ValueError:
            return None
    if raw is None:
        return {}
    return raw if isinstance(raw, dict) else None


def _stored_members(group: dict[str, Any]) -> list[Any] | None:
    attributes = _attributes(group)
    key = MEMBER_KEY.get(str(group.get("type")))
    if attributes is None or key is None:
        return None
    members = attributes.get(key)
    if members is None:
        return []
    return members if isinstance(members, list) else None


def member_attributes(group_type: str, members: list[Any]) -> dict[str, list[Any]]:
    """The `member_attributes` body for `members`: the member key plus its twin, if the type has one."""
    out = {MEMBER_KEY[group_type]: list(members)}
    if group_type in MIRROR_KEY:
        out[MIRROR_KEY[group_type]] = list(members)
    return out


def _mirror_matches(group: dict[str, Any]) -> bool:
    """Whether the stored twin key holds the same members as the member key (True if no twin)."""
    group_type = str(group.get("type"))
    if group_type not in MIRROR_KEY:
        return True
    attributes = _attributes(group) or {}
    base, twin = attributes.get(MEMBER_KEY[group_type]), attributes.get(MIRROR_KEY[group_type])
    if not isinstance(base, list) or not isinstance(twin, list):
        return False
    return {_member_key(group_type, m) for m in base} == {_member_key(group_type, m) for m in twin}


# ---- reads --------------------------------------------------------------------------------------


async def _group_by_name(ctx: Context, name: str) -> dict[str, Any] | None:
    """The group with exactly this name, or None (ZTB answers 404 when there is none)."""
    body, status = await get_or_status(ctx, f"/api/v2/groups/name/{seg(name)}")
    if status is not None:
        if status == 404:
            return None
        raise ToolError(f"The group name {name!r} could not be checked (HTTP {status})")
    found = result_of(body)
    if isinstance(found, dict) and found.get("group_id"):
        return found
    return None


async def _group(ctx: Context, group_id: int) -> tuple[dict[str, Any] | None, int | None]:
    body, status = await get_or_status(ctx, f"/api/v2/groups/{seg(group_id)}")
    if status == 404:
        raise ToolError(f"Group {group_id} not found. {GROUP_HINT}")
    if status is not None:
        return None, status
    group = result_of(body)
    if not isinstance(group, dict) or not group.get("group_id"):
        raise ToolError(f"Group {group_id} not found. {GROUP_HINT}")
    return group, None


async def _referencing_policies(ctx: Context, group_id: int) -> tuple[list[dict[str, Any]], Check]:
    """Every policy (group, dns, pbr, remote access) that references the group, and a check that
    says whether that list could be read.

    Only a 200 with a list counts as read (live, a group with no references returns `result: []`).
    Any error, a 204 envelope or another shape fails the check: "couldn't read" is never "none".
    """
    section = await api_get_section(ctx, f"/api/v2/groups/{seg(group_id)}/policies")
    if section.availability != "ok":
        return [], Check("referencing policies read", False, True, section.error or section.availability)
    entries = result_of(section.body)
    if not isinstance(entries, list):
        return [], Check("referencing policies read", False, True, "unexpected response shape")
    refs: list[dict[str, Any]] = []
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        for policy in entry.get("policies") or []:
            if isinstance(policy, dict):
                refs.append(
                    {
                        "policy_type": entry.get("type"),
                        "policy_id": policy.get("policy_id"),
                        "name": policy.get("name"),
                    }
                )
    return refs, Check("referencing policies read", True)


def _parent_groups(group: dict[str, Any] | None) -> list[str]:
    """The groups this group is nested in (`parent_groups`: null, "", a comma string or a list)."""
    raw = (group or {}).get("parent_groups")
    if isinstance(raw, list):
        items = [str(x).strip() for x in raw]
    elif isinstance(raw, (str, int)):
        items = [x.strip() for x in str(raw).split(",")]
    else:
        items = []
    return [x for x in items if x]


async def _list_row(ctx: Context, group_id: int) -> tuple[dict[str, Any] | None, Check]:
    """The group's row in /api/v2/groups (it has policy_count and members_count, the GET doesn't)."""

    def found(rows: list[Any]) -> bool:
        return any(isinstance(r, dict) and r.get("group_id") == group_id for r in rows)

    fetched = await fetch_all(
        ctx,
        "/api/v2/groups",
        key="group_id",
        size_key="size",
        size=GROUP_PAGE_SIZE,
        max_pages=MAX_GROUP_PAGES,
        until=found,
    )
    row = next((r for r in fetched.rows if isinstance(r, dict) and r.get("group_id") == group_id), None)
    if row is not None:
        return row, Check("group listed", True)
    detail = "not in the group list" + ("" if fetched.complete else f" (list incomplete: {fetched.reason})")
    return None, Check("group listed", False, True, detail)


def _editable_blockers(group: dict[str, Any] | None, status: int | None, *, types: bool) -> list[str]:
    if group is None:
        return [f"the group can't be read through the API (HTTP {status}): system groups are read-only here"]
    out = []
    if group.get("owner") != "user":
        out.append(f"owner is {group.get('owner')!r}, not 'user': only user groups can be changed")
    if group.get("hidden"):
        out.append("the group is hidden (internal)")
    if group.get("is_recommended"):
        out.append("the group is owned by the Policy Recommender: use the recommendation tools")
    if group.get("shadow_grpid"):
        out.append("the group is a shadow group (synced from an identity provider or a zone)")
    if group.get("is_deleted"):
        out.append("the group is marked as deleted")
    if types and group.get("type") not in MEMBER_KEY:
        out.append(f"group type {group.get('type')!r} is not supported (only network, mac, l4port)")
    return out


GROUP_IDENTITY = (
    "group_id",
    "name",
    "display_name",
    "type",
    "owner",
    "hidden",
    "is_recommended",
    "shadow_grpid",
    "is_deleted",
    "member_attributes",
    "member_groups",
    "parent_groups",
    "updated_at",
)
GROUP_PREVIEW = ("group_id", "name", "display_name", "type", "owner", "updated_at")
MEMBERS_SHOWN = 20


def _summary(group: dict[str, Any] | None, group_id: int) -> dict[str, Any]:
    if group is None:
        return {"group_id": group_id}
    out = {k: group.get(k) for k in GROUP_PREVIEW}
    members = _stored_members(group)
    if members is not None:
        out["members_count"] = len(members)
        out["members"] = members[:MEMBERS_SHOWN]
        if len(members) > MEMBERS_SHOWN:
            out["members_truncated"] = True
    return out


# ---- plans --------------------------------------------------------------------------------------


async def _plan_create_group(
    ctx: Context, name: str, group_type: str, members: list[str], display_name: str | None
) -> Plan:
    wanted = normalize_members(group_type, members)
    existing = await _group_by_name(ctx, name)
    blockers = []
    if existing is not None:
        blockers.append(f"a group named {name!r} already exists (group_id {existing.get('group_id')})")
    body = {
        "name": name,
        "display_name": display_name or name,
        "type": group_type,
        "member_attributes": member_attributes(group_type, wanted),
    }

    async def verify(ctx: Context, plan: Plan) -> Any:
        found = await _group_by_name(ctx, name)
        if found is None:
            return readback("failed", read_back=f"/api/v2/groups/name/{name}")
        stored = _stored_members(found)
        same = (
            found.get("type") == group_type
            and stored is not None
            and {_member_key(group_type, m) for m in stored} == set(wanted)
            and _mirror_matches(found)
        )
        return readback("verified" if same else "unknown", group_id=found.get("group_id"), members_match=same)

    current = {"name": name, "name_in_use": existing is not None}
    if existing is not None:
        current["existing_group"] = {k: existing.get(k) for k in GROUP_PREVIEW}
    return Plan(
        tool="ztb_create_group",
        action=f"create {group_type} group {name!r} with {len(wanted)} member(s)",
        method="POST",
        path="/api/v2/groups",
        body=body,
        current=current,
        identity=current,
        targets=[name],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(blockers),
        verify=verify,
        verify_with={"tool": "ztb_list_groups", "arguments": {"search": name}},
        recovery=("Delete the group with ztb_delete_group if it is not wanted.",),
    )


def _new_members(
    group_type: str,
    stored: list[Any],
    add: list[str] | None,
    remove: list[str] | None,
    replace: list[str] | None,
) -> tuple[list[Any], list[str], list[str], list[str]]:
    """(new member list, added, removed, blockers). Stored entries that stay keep their form."""
    if replace is not None:
        wanted = normalize_members(group_type, replace)
        keys = {_member_key(group_type, m): m for m in stored}
        new = [keys.get(m, m) for m in wanted]
        added = [m for m in wanted if m not in keys]
        removed = [str(m) for k, m in keys.items() if k not in set(wanted)]
        return new, added, removed, []
    new = list(stored)
    blockers, removed, added = [], [], []
    for member in normalize_members(group_type, remove) if remove else []:
        matches = [m for m in new if _member_key(group_type, m) == member]
        if not matches:
            blockers.append(f"{member} is not a member, so it can't be removed")
            continue
        new = [m for m in new if _member_key(group_type, m) != member]
        removed += [str(m) for m in matches]
    for member in normalize_members(group_type, add) if add else []:
        if member not in {_member_key(group_type, m) for m in new}:
            new.append(member)
            added.append(member)
    return new, added, removed, blockers


async def _plan_update_group(
    ctx: Context,
    group_id: int,
    add: list[str] | None,
    remove: list[str] | None,
    replace: list[str] | None,
) -> Plan:
    if replace is not None and (add or remove):
        raise ToolError("Give either replace, or add and/or remove, not both")
    if not (add or remove or replace is not None):
        raise ToolError("Nothing to change: give add, remove or replace")
    group, status = await _group(ctx, group_id)
    refs, refs_check = await _referencing_policies(ctx, group_id)
    blockers = _editable_blockers(group, status, types=True)
    body: dict[str, Any] = {}
    diff: list[dict[str, Any]] = []
    warnings: list[str] = []
    new: list[Any] | None = None
    group_type = str((group or {}).get("type"))
    stored = _stored_members(group) if group is not None else None
    if not blockers and stored is None:
        blockers.append("the group's member_attributes are not in a known format")
    if not blockers and stored is not None and (add or remove or replace is not None):
        new, added, removed, member_blockers = _new_members(group_type, stored, add, remove, replace)
        blockers += member_blockers
        if not new:
            blockers.append("the group would have no members left: delete it instead")
        if added or removed:
            key = MEMBER_KEY[group_type]
            attributes = _attributes(group) or {}
            body["member_attributes"] = member_attributes(group_type, new)
            others = sorted(k for k in attributes if k not in body["member_attributes"])
            if not _mirror_matches(group):
                warnings.append(
                    f"{MIRROR_KEY[group_type]} differs from {key} today; both are set to the new member list"
                )
            if others:
                warnings.append(
                    f"member_attributes keys {', '.join(others)} are not sent; whether ZTB recomputes "
                    "them is unverified"
                )
            if added:
                diff.append({"field": f"member_attributes.{key} (added)", "before": None, "after": added})
            if removed:
                diff.append({"field": f"member_attributes.{key} (removed)", "before": removed, "after": None})
            diff.append({"field": "members_count", "before": len(stored), "after": len(new)})
    if refs and body:
        names = sorted({str(r["name"]) for r in refs if r.get("name")})
        warnings.append(
            f"the change applies at once to {len(refs)} referencing policy(ies): " + ", ".join(names[:20])
        )
    parents = _parent_groups(group)
    if parents and "member_attributes" in body:
        warnings.append(
            f"the group is nested in group(s) {', '.join(parents)}: the change also applies wherever "
            "those groups are used (check them with ztb_get_group)"
        )

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh, fresh_status = await _group(ctx, group_id)
        if fresh is None:
            return readback("unknown", read_back_status=fresh_status)
        checks = []
        if new is not None and "member_attributes" in body:
            members = _stored_members(fresh) or []
            now = {_member_key(group_type, m) for m in members}
            checks.append(
                "done"
                if now == {_member_key(group_type, m) for m in new} and _mirror_matches(fresh)
                else "before"
                if now == {_member_key(group_type, m) for m in stored or []}
                else "other"
            )
        if checks and all(c == "done" for c in checks):
            return readback("verified")
        if checks and all(c == "before" for c in checks):
            return readback("failed")
        return readback("unknown")

    identity = {k: (group or {}).get(k) for k in GROUP_IDENTITY} | {"read_status": status, "refs": refs}
    return Plan(
        tool="ztb_update_group",
        action=f"change group {group_id}" + (f" ({group.get('name')})" if group else ""),
        method="PATCH",
        path=f"/api/v2/groups/{seg(group_id)}",
        body=body,
        current=_summary(group, group_id),
        identity=identity,
        targets=[group_id],
        tenant_ref=await tenant_of(ctx),
        diff=tuple(diff),
        blockers=tuple(blockers),
        checks=(refs_check,),
        warnings=tuple(warnings),
        dependencies=tuple(refs),
        no_change=not blockers and not body,
        show_body=False,
        safe_to_repeat=True,  # the PATCH sets the complete member list: sending it twice is the same
        verify=verify,
        verify_with={"tool": "ztb_get_group", "arguments": {"group_id": group_id}},
    )


async def _plan_delete_group(ctx: Context, group_id: int) -> Plan:
    group, status = await _group(ctx, group_id)
    refs, refs_check = await _referencing_policies(ctx, group_id)
    blockers = _editable_blockers(group, status, types=False)
    row, row_check = (None, Check("group listed", True)) if group is None else await _list_row(ctx, group_id)
    policy_count = (row or {}).get("policy_count")
    if isinstance(policy_count, int) and policy_count > 0:
        blockers.append(f"the group is used by {policy_count} policy(ies): remove it from them first")
    if refs:
        blockers.append(
            f"the group is referenced by {len(refs)} policy(ies): "
            + ", ".join(f"{r.get('name')} ({r.get('policy_type')})" for r in refs[:20])
        )
    parents = _parent_groups(group)
    if parents:
        blockers.append(
            f"the group is a member of group(s) {', '.join(parents)}: deleting it would shrink them "
            "wherever they are used; remove it from those groups first"
        )
    current = _summary(group, group_id)
    if parents:
        current["parent_groups"] = parents
    if row is not None:
        current["members_count"] = row.get("members_count", current.get("members_count"))
        current["policy_count"] = policy_count

    async def verify(ctx: Context, plan: Plan) -> Any:
        _, gone_status = await get_or_status(ctx, f"/api/v2/groups/{seg(group_id)}")
        if gone_status == 404:
            return readback("verified", read_back="404 not found")
        return readback("failed" if gone_status is None else "unknown", read_back_status=gone_status)

    identity = {k: (group or {}).get(k) for k in GROUP_IDENTITY} | {
        "read_status": status,
        "refs": refs,
        "policy_count": policy_count,
    }
    return Plan(
        tool="ztb_delete_group",
        action=f"delete group {group_id}" + (f" ({group.get('name')})" if group else ""),
        method="DELETE",
        path=f"/api/v2/groups/{seg(group_id)}",
        current=current,
        identity=identity,
        targets=[group_id],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(blockers),
        checks=(refs_check, row_check),
        dependencies=tuple(refs),
        verify=verify,
        verify_with={"tool": "ztb_get_group", "arguments": {"group_id": group_id}},
        recovery=("A deleted group can't be restored: re-create it with ztb_create_group.",),
    )


# ---- tools ----------------------------------------------------------------------------------------


def register(mcp: MCPServer, options: WriteOptions) -> None:
    tool, confirmation = options.tool, options.confirmation_for

    @tool(mcp, TOOLS, destructive=False, idempotent=False)
    async def ztb_create_group(
        ctx: Context,
        name: GroupName,
        group_type: Annotated[GroupType, Field(description="network, mac or l4port")],
        members: Members,
        plan: Annotated[Plan, Resolve(_plan_create_group)],
        answer: confirmation(_plan_create_group),
        display_name: Annotated[
            str | None, Field(pattern=NAME_PATTERN, description="Display name (default: the name)")
        ] = None,
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Create a tenant-wide user group of network addresses, MAC addresses or L4 ports, for use
        in group policies. Members are validated and de-duplicated; the name must be unused. Asks
        the user to confirm. Returns the new group_id in evidence. Time-schedule and domain groups
        are not supported yet."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_update_group(
        ctx: Context,
        group_id: GroupId,
        plan: Annotated[Plan, Resolve(_plan_update_group)],
        answer: confirmation(_plan_update_group),
        add: OptMembers = None,
        remove: OptMembers = None,
        replace: OptMembers = None,
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Change a user network, mac or l4port group: add and/or remove members, or replace the
        whole member list (ZTB doesn't allow renaming a group). Removing a member that isn't there is refused.
        The change applies immediately wherever the group is used; the preview lists every
        referencing policy. Asks the user to confirm. IDs from ztb_list_groups."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_delete_group(
        ctx: Context,
        group_id: GroupId,
        plan: Annotated[Plan, Resolve(_plan_delete_group)],
        answer: confirmation(_plan_delete_group),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Delete a user group. Refused while any policy (group, DNS, PBR or remote access) still
        references it, and for system, hidden, shadow or recommender-owned groups. Asks the user
        to confirm. ID from ztb_list_groups."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)
