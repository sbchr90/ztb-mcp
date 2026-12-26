"""Segmentation (group) policy write tools: create, change, reorder and delete site user policies
and their rules.

Only `type: user` policies that are not module members, recommender-created, shadow or template
policies are handled; anything else is a blocker. Live-verified facts this relies on:
- every policy in the tenant has exactly one rule; a policy's PUT is set-based (src/dst ID sets),
  so a metadata update rebuilds the body from the policy and its single rule;
- rules have their own GET/POST/PUT; the rule GET says `src_zone_negate`/`dst_zone_negate` where the
  PUT says `*_zone_group_negate`, and has no `type` (taken from the parent policy);
- `GET /api/v2/group-policies?site_id=&format=nested` gives each policy or module slot a
  `sequence_number` (user 1..k, then global, then system); the flat list has the same order.

Wildcards are explicit: a group slot takes a group ID or "any" (ID 0); source and destination
have no default. Previews add a local duplicate/shadowing analysis, labelled "prediction (local)",
and ZTB's own policychecker output for the site, labelled "server validation".
No `from __future__ import annotations` (see _guard.py).
"""

from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.resolve import Resolve
from pydantic import Field

from .._common import SiteId, api_get, api_get_section, cluster_index, fetch_all, seg
from ..policies import POLICY_HINT, RULE_HINT, group_id
from ._guard import (
    MAX_IDS,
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
from ._merge import Patch, UpdateContract, merge_update
from ._support import NAME_PATTERN, TEXT_PATTERN, constructed, get_or_status, readback, result_of

GROUP = "policies"
TOOLS = (
    "ztb_create_group_policy",
    "ztb_update_group_policy",
    "ztb_create_group_policy_rule",
    "ztb_update_group_policy_rule",
    "ztb_reorder_group_policies",
    "ztb_delete_group_policy",
)

Action = Literal["accept", "reject", "drop", "skip"]
ZONE_TYPES = frozenset({"lan_zone", "wan_zone", "mgt_zone", "ha_zone", "ha_data_zone"})
GROUP_PAGE_SIZE = 1000
MAX_GROUP_PAGES = 20
MAX_PREDICTIONS = 10
MAX_INVALIDATIONS = 20
SERVER_VALIDATION = "server validation"
PREDICTION = "prediction (local)"

# tool slot -> (rule GET id field, rule GET negate field, PUT negate field, kind of group it takes)
SLOTS: dict[str, tuple[str, str, str, str]] = {
    "src_group": ("src_group_id", "src_group_negate", "src_group_negate", "endpoint"),
    "dst_group": ("dst_group_id", "dst_group_negate", "dst_group_negate", "endpoint"),
    "dst_port_group": ("dst_port_group_id", "dst_port_group_negate", "dst_port_group_negate", "port"),
    "src_zone_group": ("src_zone_group_id", "src_zone_negate", "src_zone_group_negate", "zone"),
    "dst_zone_group": ("dst_zone_group_id", "dst_zone_negate", "dst_zone_group_negate", "zone"),
}
# What a rule matches (GET names). Two rules with equal values match the same traffic.
MATCH_IDS = ("src_group_id", "dst_group_id", "dst_port_group_id", "src_zone_group_id", "dst_zone_group_id")
MATCH_FIXED_IDS = ("src_port_group_id", "ts_group_id")  # not settable here: always 0 (any)
MATCH_FLAGS = (
    "src_group_negate",
    "dst_group_negate",
    "dst_port_group_negate",
    "src_zone_negate",
    "dst_zone_negate",
)
NEGATE_OF = {
    "src_group_id": "src_group_negate",
    "dst_group_id": "dst_group_negate",
    "dst_port_group_id": "dst_port_group_negate",
    "src_zone_group_id": "src_zone_negate",
    "dst_zone_group_id": "dst_zone_negate",
}
RULE_PUT_FIELDS = (
    "action",
    "action_params",
    "dst_app_segment_id",
    "dst_group_id",
    "dst_group_negate",
    "dst_port_group_id",
    "dst_port_group_negate",
    "dst_zone_group_id",
    "dst_zone_group_negate",
    "log",
    "policy_id",
    "sequence_number",
    "site_id",
    "src_group_id",
    "src_group_negate",
    "src_port_group_id",
    "src_zone_group_id",
    "src_zone_group_negate",
    "ts_group_id",
    "type",
)
ZONE_GET_NAMES = {"src_zone_group_negate": "src_zone_negate", "dst_zone_group_negate": "dst_zone_negate"}
RULE_CONTRACT = UpdateContract(
    fields=RULE_PUT_FIELDS,
    get_names=ZONE_GET_NAMES,
    optional=frozenset({"action_params", "dst_app_segment_id"}),
)
POLICY_PUT_FIELDS = (
    "name",
    "policy_description",
    "site_id",
    "type",
    "action",
    "action_params",
    "src_group_id_set",
    "dst_group_id_set",
    "dst_app_segment_id_set",
    "src_port_group_id",
    "dst_port_group_id",
    "src_zone_group_id",
    "dst_zone_group_id",
    "ts_group_id",
    "src_group_negate",
    "dst_group_negate",
    "dst_port_group_negate",
    "src_zone_group_negate",
    "dst_zone_group_negate",
    "log",
    "disable_logging",
    "disable_log_throttling",
    "is_shadow_policy",
    "rks",
    "sequence_number",
)
POLICY_CONTRACT = UpdateContract(fields=POLICY_PUT_FIELDS, optional=frozenset({"action_params"}))
POLICY_PREVIEW = (
    "policy_id",
    "name",
    "policy_description",
    "type",
    "site_name",
    "is_module",
    "is_recommended",
    "is_shadow_policy",
    "template_id",
    "disable_logging",
    "disable_log_throttling",
    "updated_at",
)
RULE_PREVIEW = (
    "rule_id",
    "policy_id",
    "sequence_number",
    "action",
    "src_group_id",
    "src_group_name",
    "src_group_negate",
    "dst_group_id",
    "dst_group_name",
    "dst_group_negate",
    "dst_port_group_id",
    "dst_port_group_name",
    "dst_port_group_negate",
    "src_zone_group_id",
    "src_zone_group_name",
    "src_zone_negate",
    "dst_zone_group_id",
    "dst_zone_group_name",
    "dst_zone_negate",
    "ts_group_id",
    "log",
    "updated_at",
)

PolicyId = Annotated[int, Field(ge=1, description="Policy ID, from ztb_list_group_policies")]
RuleId = Annotated[int, Field(ge=1, description="Rule ID, from ztb_list_group_policy_rules")]
PolicyName = Annotated[
    str, Field(pattern=NAME_PATTERN, description="Policy name: letters, digits, space, _ . - (max 64)")
]
Description = Annotated[
    str | None, Field(max_length=256, pattern=TEXT_PATTERN, description="Policy description")
]
SlotGroup = Annotated[int, Field(ge=1)] | Literal["any"]
SrcGroup = Annotated[
    SlotGroup,
    Field(description='Source group ID (not a port, zone or time-schedule group), or "any"'),
]
DstGroup = Annotated[
    SlotGroup,
    Field(description='Destination group ID (not a port, zone or time-schedule group), or "any"'),
]
PortGroup = Annotated[SlotGroup, Field(description='Destination port group ID (an l4port group), or "any"')]
ZoneGroup = Annotated[
    SlotGroup,
    Field(description='Zone group ID (lan_zone, wan_zone, mgt_zone, ha_zone or ha_data_zone), or "any"'),
]
Negate = Annotated[bool, Field(description="Match everything except this group")]
Log = Annotated[bool, Field(description="Log matching traffic")]
Placement = Annotated[
    Literal["top", "bottom"] | None,
    Field(description="top or bottom of the site's user policies (or give before_/after_policy_id)"),
]
RulePlacement = Annotated[
    Literal["top", "bottom"] | None,
    Field(description="first or last rule of the policy (or give before_/after_rule_id)"),
]


class RulePatch(Patch):
    """Changes to one rule. Omitted fields stay as they are."""

    action: Action | None = None
    src_group: SrcGroup | None = None
    dst_group: DstGroup | None = None
    dst_port_group: PortGroup | None = None
    src_zone_group: ZoneGroup | None = None
    dst_zone_group: ZoneGroup | None = None
    src_group_negate: bool | None = None
    dst_group_negate: bool | None = None
    dst_port_group_negate: bool | None = None
    src_zone_negate: bool | None = None
    dst_zone_negate: bool | None = None
    log: bool | None = None


# RulePatch field -> PUT field
RULE_PATCH_TO_PUT = {
    "action": "action",
    "src_group": "src_group_id",
    "dst_group": "dst_group_id",
    "dst_port_group": "dst_port_group_id",
    "src_zone_group": "src_zone_group_id",
    "dst_zone_group": "dst_zone_group_id",
    "src_group_negate": "src_group_negate",
    "dst_group_negate": "dst_group_negate",
    "dst_port_group_negate": "dst_port_group_negate",
    "src_zone_negate": "src_zone_group_negate",
    "dst_zone_negate": "dst_zone_group_negate",
    "log": "log",
}


class _RulePut(Patch):
    """The rule PUT body's settable fields (server-side: values already converted)."""

    action: Any = None
    src_group_id: Any = None
    dst_group_id: Any = None
    dst_port_group_id: Any = None
    src_zone_group_id: Any = None
    dst_zone_group_id: Any = None
    src_group_negate: Any = None
    dst_group_negate: Any = None
    dst_port_group_negate: Any = None
    src_zone_group_negate: Any = None
    dst_zone_group_negate: Any = None
    log: Any = None


class _PolicyPut(Patch):
    name: Any = None
    policy_description: Any = None
    log: Any = None
    disable_logging: Any = None
    disable_log_throttling: Any = None


# ---- small helpers ------------------------------------------------------------------------------


def _slot_id(value: Any) -> int:
    return 0 if value == "any" else int(value)


def _int(value: Any) -> Any:
    """IDs as ints (the spec says strings; the API sends ints): digit strings are converted."""
    converted = group_id(value)
    return value if converted is None else converted


def match_of(rule: dict[str, Any]) -> dict[str, Any]:
    """What a rule matches, normalized (GET names)."""
    out: dict[str, Any] = {k: group_id(rule.get(k)) or 0 for k in MATCH_IDS + MATCH_FIXED_IDS}
    out.update({k: bool(rule.get(k)) for k in MATCH_FLAGS})
    return out


def requested_match(
    src_group: Any,
    dst_group: Any,
    dst_port_group: Any,
    src_zone_group: Any,
    dst_zone_group: Any,
    src_group_negate: bool,
    dst_group_negate: bool,
    dst_port_group_negate: bool,
    src_zone_negate: bool,
    dst_zone_negate: bool,
) -> dict[str, Any]:
    return {
        "src_group_id": _slot_id(src_group),
        "dst_group_id": _slot_id(dst_group),
        "dst_port_group_id": _slot_id(dst_port_group),
        "src_zone_group_id": _slot_id(src_zone_group),
        "dst_zone_group_id": _slot_id(dst_zone_group),
        "src_port_group_id": 0,
        "ts_group_id": 0,
        "src_group_negate": src_group_negate,
        "dst_group_negate": dst_group_negate,
        "dst_port_group_negate": dst_port_group_negate,
        "src_zone_negate": src_zone_negate,
        "dst_zone_negate": dst_zone_negate,
    }


def covers(wide: dict[str, Any], narrow: dict[str, Any]) -> bool:
    """Whether every packet `narrow` matches is also matched by `wide` (approximate: groups are
    compared by ID, not by their members). A non-negated wildcard covers anything."""
    for id_field in MATCH_IDS + MATCH_FIXED_IDS:
        negate = NEGATE_OF.get(id_field)
        wide_neg = bool(wide.get(negate)) if negate else False
        if wide[id_field] == 0 and not wide_neg:
            continue
        if wide[id_field] != narrow[id_field] or wide_neg != (bool(narrow.get(negate)) if negate else False):
            return False
    return True


def _rules_sorted(entry: dict[str, Any]) -> list[dict[str, Any]]:
    rules = [r for r in entry.get("policy_rules") or [] if isinstance(r, dict)]
    return sorted(rules, key=lambda r: r.get("sequence_number") or 0)


def _label(policy: dict[str, Any]) -> str:
    return f"{policy.get('name')!r} (id {policy.get('policy_id')})"


def policy_blockers(policy: dict[str, Any]) -> list[str]:
    """Why this policy can't be changed with these tools (empty: it can)."""
    out = []
    if policy.get("type") != "user":
        out.append(f"only user policies can be changed (this one is {policy.get('type')!r})")
    if policy.get("is_module"):
        out.append("the policy belongs to a policy module: change it in the ZTB admin UI")
    if policy.get("is_recommended"):
        out.append("the policy was created by the Policy Recommender")
    if policy.get("is_shadow_policy"):
        out.append("the policy is a shadow policy")
    if policy.get("template_id") not in (None, "", 0):
        out.append("the policy is owned by a template: change the template instead")
    return out


def _preview_rule(rule: dict[str, Any]) -> dict[str, Any]:
    return {k: rule.get(k) for k in RULE_PREVIEW if k in rule}


def _preview_policy(policy: dict[str, Any]) -> dict[str, Any]:
    return {k: policy.get(k) for k in POLICY_PREVIEW if k in policy}


def _identity_of_rule(rule: dict[str, Any]) -> dict[str, Any]:
    return {
        k: rule.get(k)
        for k in RULE_PUT_FIELDS + ("rule_id", "src_zone_negate", "dst_zone_negate", "updated_at")
    }


# ---- reads --------------------------------------------------------------------------------------


async def _policy_entry(ctx: Context, policy_id: int) -> dict[str, Any]:
    """GET one policy: {policy, policy_rules, hit_count, rks}. Unknown IDs are a tool error."""
    body = await api_get(ctx, f"/api/v2/group-policies/{seg(policy_id)}", hint=POLICY_HINT)
    entry = result_of(body)
    if not isinstance(entry, dict) or not (entry.get("policy") or {}).get("policy_id"):
        raise ToolError(f"Policy {policy_id} not found. {POLICY_HINT}")
    return entry


async def _site_entries(ctx: Context, site_id: str) -> list[dict[str, Any]]:
    """The site's policies in evaluation order (the flat list: user, then global, then system)."""
    body = await api_get(ctx, "/api/v2/group-policies", {"site_id": site_id})
    rows = result_of(body)
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []


async def _nested(ctx: Context, site_id: str) -> list[dict[str, Any]]:
    """The site's policy and module slots with their real sequence numbers, sorted."""
    body = await api_get(ctx, "/api/v2/group-policies", {"site_id": site_id, "format": "nested"})
    rows = result_of(body)
    entries = [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
    return sorted(entries, key=lambda e: e.get("sequence_number") or 0)


def _is_module(entry: dict[str, Any]) -> bool:
    return bool(entry.get("is_module")) or entry.get("module_id") is not None


def _slot_type(entry: dict[str, Any]) -> str | None:
    return (entry.get("policy") or {}).get("type") or entry.get("type")


def user_slots(nested: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Nested slots in the user part of the order: user policies and policy modules."""
    return [e for e in nested if _is_module(e) or _slot_type(e) == "user"]


def _slot_name(entry: dict[str, Any]) -> str:
    if _is_module(entry):
        return f"module {entry.get('module_name')!r} (module_id {entry.get('module_id')})"
    return f"{entry.get('name') or (entry.get('policy') or {}).get('name')!r} (id {entry.get('policy_id')})"


async def _groups_by_id(ctx: Context, ids: set[int]) -> tuple[dict[int, dict[str, Any]], Check]:
    """The group rows for these IDs, from every page of /api/v2/groups (stopping once all are found).
    The per-ID GET is not used: it answers HTTP 406 for system groups such as zones."""
    if not ids:
        return {}, Check("referenced groups found", True)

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
    detail = None if complete else f"the group list could not be read completely ({fetched.reason})"
    return rows, Check("group list complete", complete, True, detail)


async def slot_checks(
    ctx: Context, match: dict[str, Any], slots: tuple[str, ...] = tuple(SLOTS)
) -> tuple[list[str], Check, dict[str, Any]]:
    """Blockers for groups in the wrong slot, a check that the group list was read, and a
    {slot: "name (id N, type)"} view of the groups used."""
    ids = {match[SLOTS[s][0]] for s in slots} - {0}
    rows, check = await _groups_by_id(ctx, ids)
    blockers: list[str] = []
    view: dict[str, Any] = {}
    for slot in slots:
        id_field, negate_field, _, kind = SLOTS[slot]
        gid = match[id_field]
        if gid == 0:
            view[slot] = "any"
            if match[negate_field]:
                blockers.append(f"{slot}: negating 'any' would match nothing")
            continue
        row = rows.get(gid)
        if row is None:
            if check.passed:
                blockers.append(f"{slot}: group {gid} not found. Use ztb_list_groups")
            continue
        gtype = row.get("type")
        view[slot] = f"{row.get('display_name') or row.get('name')} (id {gid}, {gtype or 'no type'})"
        if kind == "endpoint" and (gtype in ZONE_TYPES or gtype in ("l4port", "timeschedule")):
            blockers.append(f"{slot}: group {gid} is a {gtype} group, not a source/destination group")
        elif kind == "port" and gtype != "l4port":
            blockers.append(f"{slot}: group {gid} is a {gtype!r} group, not an l4port group")
        elif kind == "zone" and gtype not in ZONE_TYPES:
            blockers.append(f"{slot}: group {gid} is a {gtype!r} group, not a zone group")
    return blockers, check, view


async def server_validation(ctx: Context, site_id: str) -> dict[str, Any]:
    """ZTB's policychecker output for the site's user policies, as it is before this change."""
    section = await api_get_section(
        ctx, "/api/v2/group-policies/policychecker", {"site_id": site_id, "type": "user"}
    )
    out: dict[str, Any] = {"source": "ZTB policychecker, current user policies (before this change)"}
    if section.availability != "ok":
        out["availability"] = section.availability
        return out
    body = result_of(section.body)
    if not isinstance(body, dict):
        out["availability"] = "unavailable"
        return out
    invalidations = [i for i in body.get("invalidations") or [] if isinstance(i, dict)]
    out["invalidations"] = [
        {"name": i.get("name"), "type": i.get("type"), "reason": i.get("reason")}
        for i in invalidations[:MAX_INVALIDATIONS]
    ]
    if len(invalidations) > MAX_INVALIDATIONS:
        out["invalidations_not_shown"] = len(invalidations) - MAX_INVALIDATIONS
    for key in ("num_policies", "num_groups"):
        if key in body:
            out[key] = body[key]
    return out


async def site_of_policy(
    ctx: Context, policy: dict[str, Any], rules: list[dict[str, Any]]
) -> tuple[dict[str, Any] | None, list[str], Check]:
    """The policy's site ({site_id, site_name}): the rules' site_id if set, else the site whose
    name the policy carries, from the complete site index. The policy itself has no site_id."""
    index = await cluster_index(ctx)
    check = Check("site index complete", index.complete, True, index.reason)
    name = policy.get("site_name")
    by_name = [r for r in index.site_rows if isinstance(r, dict) and name and r.get("name") == name]
    rule_sites = {str(r.get("site_id")) for r in rules if r.get("site_id")}
    if len(rule_sites) > 1:
        return None, ["the policy's rules name different sites"], check
    if rule_sites:
        site_id = next(iter(rule_sites))
        if by_name and site_id not in {r.get("id") for r in by_name}:
            return None, ["the policy's site name and its rules' site_id disagree"], check
        return {"site_id": site_id, "site_name": name}, [], check
    if len(by_name) == 1:
        return {"site_id": by_name[0].get("id"), "site_name": name}, [], check
    reason = "no site has" if not by_name else "several sites have"
    return None, [f"the policy's site could not be determined ({reason} the name {name!r})"], check


# ---- analysis -----------------------------------------------------------------------------------


def analyze(
    entries: list[dict[str, Any]],
    new_match: dict[str, Any],
    action: str,
    new_key: tuple[float, float],
    *,
    exclude_rule_id: Any = None,
) -> tuple[list[str], list[str]]:
    """(blockers, predictions) for a rule placed at `new_key` = (policy position, rule sequence)
    among the site's policies in evaluation order. Blocks an exact duplicate of a user rule;
    everything else is a local prediction (groups are compared by ID, not by members)."""
    blockers: list[str] = []
    predictions: list[str] = []
    for position, entry in enumerate(entries):
        policy = entry.get("policy") or {}
        for rule in _rules_sorted(entry):
            if exclude_rule_id is not None and rule.get("rule_id") == exclude_rule_id:
                continue
            other = match_of(rule)
            key = (float(position), float(rule.get("sequence_number") or 0))
            if other == new_match:
                if rule.get("action") == action and policy.get("type") == "user":
                    blockers.append(
                        f"an identical rule (same match and action) exists in policy {_label(policy)}"
                    )
                    continue
                predictions.append(
                    f"same match as policy {_label(policy)} "
                    f"({policy.get('type')}, action {rule.get('action')})"
                )
            elif key < new_key and covers(other, new_match):
                predictions.append(
                    f"would be shadowed by the earlier policy {_label(policy)} "
                    f"(action {rule.get('action')}): it matches everything this rule matches"
                )
            elif key > new_key and covers(new_match, other):
                predictions.append(
                    f"would shadow the later policy {_label(policy)} (action {rule.get('action')})"
                )
    if len(predictions) > MAX_PREDICTIONS:
        extra = len(predictions) - MAX_PREDICTIONS
        predictions = predictions[:MAX_PREDICTIONS] + [f"... and {extra} more"]
    return blockers, [f"{PREDICTION}: {p}" for p in predictions]


def _site_identity(entries: list[dict[str, Any]]) -> list[Any]:
    out = []
    for entry in entries:
        policy = entry.get("policy") or {}
        out.append(
            {
                "policy": {
                    k: policy.get(k) for k in ("policy_id", "name", "type", "is_module", "updated_at")
                },
                "rules": [
                    match_of(r) | {"action": r.get("action"), "rule_id": r.get("rule_id")}
                    for r in _rules_sorted(entry)
                ],
            }
        )
    return out


def _nested_identity(nested: list[dict[str, Any]]) -> list[Any]:
    return [
        {k: e.get(k) for k in ("policy_id", "module_id", "sequence_number", "is_module", "name")}
        | {"type": _slot_type(e)}
        for e in nested
    ]


# ---- create policy -------------------------------------------------------------------------------


def _placement(
    nested: list[dict[str, Any]], placement: str | None, before: int | None, after: int | None
) -> tuple[int | None, dict[str, Any], list[str]]:
    """(sequence_number, description, blockers) for a new user policy."""
    given = [p for p in (placement, before, after) if p is not None]
    if len(given) != 1:
        raise ToolError("Give exactly one of placement (top/bottom), before_policy_id or after_policy_id")
    slots = user_slots(nested)
    if placement == "top":
        nxt = slots[0] if slots else None
        return 1, {"requested": "top", "before": _slot_name(nxt) if nxt else None}, []
    if placement == "bottom":
        last = slots[-1] if slots else None
        seq = (last.get("sequence_number") or 0) + 1 if last else 1
        return seq, {"requested": "bottom", "after": _slot_name(last) if last else None}, []
    anchor_id = before if before is not None else after
    anchor = next(
        (e for e in slots if not _is_module(e) and e.get("policy_id") == anchor_id),
        None,
    )
    if anchor is None:
        return (
            None,
            {"requested": f"{'before' if before else 'after'} policy {anchor_id}"},
            [f"policy {anchor_id} is not a user policy of this site, so it can't be the anchor"],
        )
    seq = anchor.get("sequence_number") or 0
    if before is not None:
        return seq, {"requested": "before", "before": _slot_name(anchor)}, []
    index = slots.index(anchor)
    nxt = slots[index + 1] if index + 1 < len(slots) else None
    return (
        seq + 1,
        {"requested": "after", "after": _slot_name(anchor), "before": _slot_name(nxt) if nxt else None},
        [],
    )


def _flat_insert_index(
    entries: list[dict[str, Any]], placement: str | None, before: int | None, after: int | None
) -> float:
    """Where the new policy lands in the flat (evaluation) order, for the analysis."""
    users = [i for i, e in enumerate(entries) if (e.get("policy") or {}).get("type") == "user"]
    if placement == "top":
        return (users[0] if users else 0) - 0.5
    if placement == "bottom":
        return (users[-1] if users else -1) + 0.5
    anchor = before if before is not None else after
    for i, entry in enumerate(entries):
        if (entry.get("policy") or {}).get("policy_id") == anchor:
            return i - 0.5 if before is not None else i + 0.5
    return len(entries) + 0.5


def _position_as_requested(
    nested: list[dict[str, Any]], policy_id: Any, placement: str | None, before: int | None, after: int | None
) -> tuple[int | None, bool]:
    slots = user_slots(nested)
    ids = [None if _is_module(e) else e.get("policy_id") for e in slots]
    if policy_id not in ids:
        return None, False
    index = ids.index(policy_id)
    if placement == "top":
        ok = index == 0
    elif placement == "bottom":
        ok = index == len(ids) - 1
    elif before is not None:
        ok = index + 1 < len(ids) and ids[index + 1] == before
    else:
        ok = index > 0 and ids[index - 1] == after
    return index + 1, ok


async def _plan_create_policy(
    ctx: Context,
    site_id: str,
    name: str,
    action: str,
    src_group: Any,
    dst_group: Any,
    dst_port_group: Any,
    src_zone_group: Any,
    dst_zone_group: Any,
    src_group_negate: bool,
    dst_group_negate: bool,
    dst_port_group_negate: bool,
    src_zone_negate: bool,
    dst_zone_negate: bool,
    log: bool,
    description: str | None,
    placement: str | None,
    before_policy_id: int | None,
    after_policy_id: int | None,
) -> Plan:
    match = requested_match(
        src_group,
        dst_group,
        dst_port_group,
        src_zone_group,
        dst_zone_group,
        src_group_negate,
        dst_group_negate,
        dst_port_group_negate,
        src_zone_negate,
        dst_zone_negate,
    )
    checks = list(await scope_checks(ctx, site_id=site_id))
    entries = await _site_entries(ctx, site_id)
    nested = await _nested(ctx, site_id)
    seq, where, blockers = _placement(nested, placement, before_policy_id, after_policy_id)
    slot_blockers, group_check, groups = await slot_checks(ctx, match)
    blockers += slot_blockers
    checks.append(group_check)
    for entry in entries:
        policy = entry.get("policy") or {}
        if str(policy.get("name", "")).casefold() == name.casefold():
            blockers.append(
                f"the site already has a policy named {policy.get('name')!r} (id {policy.get('policy_id')})"
            )
    insert_at = _flat_insert_index(entries, placement, before_policy_id, after_policy_id)
    dup_blockers, predictions = analyze(entries, match, action, (insert_at, 0.0))
    blockers += dup_blockers
    where["sequence_number"] = seq
    index = await cluster_index(ctx)
    site_name = next(
        (r.get("name") for r in index.site_rows if isinstance(r, dict) and r.get("id") == site_id), None
    )
    body: dict[str, Any] = {
        "name": name,
        "site_id": site_id,
        "type": "user",
        "action": action,
        "sequence_number": seq,
        "src_group_id_set": [match["src_group_id"]],
        "dst_group_id_set": [match["dst_group_id"]],
        "src_port_group_id": 0,
        "dst_port_group_id": match["dst_port_group_id"],
        "src_zone_group_id": match["src_zone_group_id"],
        "dst_zone_group_id": match["dst_zone_group_id"],
        "ts_group_id": 0,
        "src_group_negate": src_group_negate,
        "dst_group_negate": dst_group_negate,
        "dst_port_group_negate": dst_port_group_negate,
        "src_zone_group_negate": src_zone_negate,
        "dst_zone_group_negate": dst_zone_negate,
        "log": log,
        "disable_logging": False,
        "disable_log_throttling": False,
        "is_shadow_policy": False,
    }
    if description is not None:
        body["policy_description"] = description

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh = await _nested(ctx, site_id)
        found = [
            e
            for e in fresh
            if not _is_module(e) and (e.get("name") or (e.get("policy") or {}).get("name")) == name
        ]
        if not found:
            return readback("failed", read_back="policy list (format=nested)")
        if len(found) > 1:
            return readback("unknown", detail=f"{len(found)} policies named {name!r}")
        new = found[0]
        position, as_requested = _position_as_requested(
            fresh, new.get("policy_id"), placement, before_policy_id, after_policy_id
        )
        rules = _rules_sorted(new)
        rule_ok = len(rules) == 1 and match_of(rules[0]) == match and rules[0].get("action") == action
        evidence: dict[str, Any] = {
            "policy_id": new.get("policy_id"),
            "position": position,
            "sequence_number": new.get("sequence_number"),
            "position_as_requested": as_requested,
            "rule_as_requested": rule_ok,
        }
        if isinstance(new.get("rks"), dict):
            evidence["rks"] = new["rks"]
        if not as_requested:
            evidence["warning"] = (
                "the policy is not at the requested position: move it with ztb_reorder_group_policies"
            )
        return readback("verified" if rule_ok else "unknown", **evidence)

    current: dict[str, Any] = {
        "site": {"site_id": site_id, "site_name": site_name},
        "placement": where,
        "groups": groups,
        SERVER_VALIDATION: await server_validation(ctx, site_id),
    }
    return Plan(
        tool="ztb_create_group_policy",
        action=f"create {action} policy {name!r} at site {site_name or site_id}",
        method="POST",
        path="/api/v2/group-policies",
        body=body,
        current=current,
        identity={"site": _site_identity(entries), "nested": _nested_identity(nested), "groups": groups},
        targets=[name],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(blockers),
        checks=tuple(checks),
        warnings=tuple(predictions),
        verify=verify,
        verify_with={"tool": "ztb_list_group_policies", "arguments": {"site_id": site_id}},
        recovery=("Delete the policy with ztb_delete_group_policy if it is not wanted.",),
    )


# ---- update policy (metadata) ---------------------------------------------------------------------


def policy_put_raw(
    policy: dict[str, Any], rule: dict[str, Any], rks: Any, site_id: Any, sequence_number: Any
) -> dict[str, Any]:
    """The policy PUT body as it is stored now (PUT names), built from the policy and its single
    rule. Only fields the GET has are included, so merge_update blocks on anything missing."""
    raw: dict[str, Any] = {}
    for key in (
        "name",
        "policy_description",
        "type",
        "disable_logging",
        "disable_log_throttling",
        "is_shadow_policy",
    ):
        if key in policy:
            raw[key] = policy[key]
    for key in (
        "action",
        "action_params",
        "src_port_group_id",
        "dst_port_group_id",
        "src_zone_group_id",
        "dst_zone_group_id",
        "ts_group_id",
        "src_group_negate",
        "dst_group_negate",
        "dst_port_group_negate",
        "log",
    ):
        if key in rule:
            raw[key] = _int(rule[key]) if key.endswith("_id") else rule[key]
    for put_name, get_name in ZONE_GET_NAMES.items():
        if get_name in rule:
            raw[put_name] = rule[get_name]
    for key in ("src_group_id", "dst_group_id"):
        if key in rule:
            raw[key + "_set"] = [_int(rule[key])]
    if "dst_app_segment_id" in rule:
        segment = rule["dst_app_segment_id"]
        raw["dst_app_segment_id_set"] = [] if segment in (None, "") else [str(segment)]
    if isinstance(rks, dict):
        raw["rks"] = rks
    if site_id:
        raw["site_id"] = site_id
    if isinstance(sequence_number, int):
        raw["sequence_number"] = sequence_number
    return raw


async def _plan_update_policy(
    ctx: Context,
    policy_id: int,
    name: str | None,
    description: str | None,
    log: bool | None,
    disable_logging: bool | None,
    disable_log_throttling: bool | None,
) -> Plan:
    values = {
        k: v
        for k, v in {
            "name": name,
            "policy_description": description,
            "log": log,
            "disable_logging": disable_logging,
            "disable_log_throttling": disable_log_throttling,
        }.items()
        if v is not None
    }
    if not values:
        raise ToolError(
            "Nothing to change: give name, description, log, disable_logging or disable_log_throttling"
        )
    entry = await _policy_entry(ctx, policy_id)
    policy, rules = entry.get("policy") or {}, _rules_sorted(entry)
    blockers = policy_blockers(policy)
    if len(rules) != 1:
        blockers.append(f"the policy has {len(rules)} rules; only single-rule policies can be updated here")
    site, site_blockers, site_check = await site_of_policy(ctx, policy, rules)
    blockers += site_blockers
    sequence = None
    nested: list[dict[str, Any]] = []
    entries: list[dict[str, Any]] = []
    if site is not None:
        nested = await _nested(ctx, site["site_id"])
        sequence = next(
            (
                e.get("sequence_number")
                for e in nested
                if not _is_module(e) and e.get("policy_id") == policy_id
            ),
            None,
        )
        if sequence is None:
            blockers.append("the policy is not in its site's policy order (format=nested)")
        entries = await _site_entries(ctx, site["site_id"])
        if "name" in values and values["name"] != policy.get("name"):
            for other in entries:
                other_policy = other.get("policy") or {}
                if (
                    other_policy.get("policy_id") != policy_id
                    and str(other_policy.get("name", "")).casefold() == values["name"].casefold()
                ):
                    blockers.append(f"the site already has a policy named {other_policy.get('name')!r}")
    rule = rules[0] if len(rules) == 1 else {}
    raw = policy_put_raw(policy, rule, entry.get("rks"), (site or {}).get("site_id"), sequence)
    update = merge_update(raw, constructed(_PolicyPut, values), POLICY_CONTRACT)
    if not blockers:  # otherwise a missing rule or site would only be reported twice
        blockers += list(update.blockers)
    before_match = match_of(rule) if rule else None

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh = await _policy_entry(ctx, policy_id)
        fresh_policy, fresh_rules = fresh.get("policy") or {}, _rules_sorted(fresh)
        if len(fresh_rules) != 1:
            return readback("unknown", detail=f"the policy now has {len(fresh_rules)} rules")
        fresh_rule = fresh_rules[0]
        states = []
        for change in update.diff:
            field_name = change["field"]
            source = fresh_rule if field_name == "log" else fresh_policy
            value = source.get(field_name)
            states.append(
                "done" if value == change["after"] else "before" if value == change["before"] else "other"
            )
        rule_kept = fresh_rule.get("rule_id") == rule.get("rule_id")
        rule_unchanged = match_of(fresh_rule) == before_match and fresh_rule.get("action") == rule.get(
            "action"
        )
        evidence = {
            "rule_id_before": rule.get("rule_id"),
            "rule_id_after": fresh_rule.get("rule_id"),
            "rule_id_kept": rule_kept,
            "rule_match_unchanged": rule_unchanged,
        }
        if states and all(s == "done" for s in states) and rule_unchanged:
            return readback("verified", **evidence)
        if states and all(s == "before" for s in states):
            return readback("failed", **evidence)
        return readback("unknown", **evidence)

    current = {"policy": _preview_policy(policy), "rules": [_preview_rule(r) for r in rules], "site": site}
    return Plan(
        tool="ztb_update_group_policy",
        action=f"update policy {_label(policy)}",
        method="PUT",
        path=f"/api/v2/group-policies/{seg(policy_id)}",
        body=update.body,
        current=current,
        identity={
            "policy": {k: policy.get(k) for k in POLICY_PREVIEW},
            "rules": [_identity_of_rule(r) for r in rules],
            "rks": entry.get("rks"),
            "sequence_number": sequence,
            "site": site,
        },
        observed={"hit_count": entry.get("hit_count")},
        targets=[policy_id],
        tenant_ref=await tenant_of(ctx),
        diff=update.diff,
        blockers=tuple(blockers),
        checks=(site_check,),
        no_change=update.no_change,
        show_body=False,
        safe_to_repeat=True,
        verify=verify,
        verify_with={"tool": "ztb_get_group_policy", "arguments": {"policy_id": policy_id}},
        warnings=(
            "The policy PUT is set-based: its single rule is sent back unchanged. Whether ZTB keeps "
            "the rule's rule_id is reported in evidence.",
        ),
    )


# ---- create rule ----------------------------------------------------------------------------------


def _rule_placement(
    rules: list[dict[str, Any]], placement: str | None, before: int | None, after: int | None
) -> tuple[int | None, dict[str, Any], list[str]]:
    given = [p for p in (placement, before, after) if p is not None]
    if len(given) != 1:
        raise ToolError("Give exactly one of placement (top/bottom), before_rule_id or after_rule_id")
    if placement == "top":
        return 1, {"requested": "top"}, []
    if placement == "bottom":
        last = max((r.get("sequence_number") or 0 for r in rules), default=0)
        return last + 1, {"requested": "bottom"}, []
    anchor_id = before if before is not None else after
    anchor = next((r for r in rules if r.get("rule_id") == anchor_id), None)
    if anchor is None:
        return (
            None,
            {"requested": f"next to rule {anchor_id}"},
            [f"rule {anchor_id} is not a rule of this policy"],
        )
    seq = anchor.get("sequence_number") or 0
    if before is not None:
        return seq, {"requested": "before", "before_rule_id": anchor_id}, []
    return seq + 1, {"requested": "after", "after_rule_id": anchor_id}, []


async def _plan_create_rule(
    ctx: Context,
    policy_id: int,
    action: str,
    src_group: Any,
    dst_group: Any,
    dst_port_group: Any,
    src_zone_group: Any,
    dst_zone_group: Any,
    src_group_negate: bool,
    dst_group_negate: bool,
    dst_port_group_negate: bool,
    src_zone_negate: bool,
    dst_zone_negate: bool,
    log: bool,
    placement: str | None,
    before_rule_id: int | None,
    after_rule_id: int | None,
) -> Plan:
    match = requested_match(
        src_group,
        dst_group,
        dst_port_group,
        src_zone_group,
        dst_zone_group,
        src_group_negate,
        dst_group_negate,
        dst_port_group_negate,
        src_zone_negate,
        dst_zone_negate,
    )
    entry = await _policy_entry(ctx, policy_id)
    policy, rules = entry.get("policy") or {}, _rules_sorted(entry)
    blockers = policy_blockers(policy)
    seq, where, placement_blockers = _rule_placement(rules, placement, before_rule_id, after_rule_id)
    blockers += placement_blockers
    site, site_blockers, site_check = await site_of_policy(ctx, policy, rules)
    blockers += site_blockers
    slot_blockers, group_check, groups = await slot_checks(ctx, match)
    blockers += slot_blockers
    predictions: list[str] = []
    entries: list[dict[str, Any]] = []
    validation: dict[str, Any] | None = None
    if site is not None:
        entries = await _site_entries(ctx, site["site_id"])
        position = next(
            (i for i, e in enumerate(entries) if (e.get("policy") or {}).get("policy_id") == policy_id),
            len(entries),
        )
        dup_blockers, predictions = analyze(entries, match, action, (float(position), (seq or 0) - 0.5))
        blockers += dup_blockers
        validation = await server_validation(ctx, site["site_id"])
    existing_ids = {r.get("rule_id") for r in rules}
    body = {
        "policy_id": policy_id,
        "site_id": (site or {}).get("site_id"),
        "type": policy.get("type"),
        "action": action,
        "sequence_number": seq,
        "src_group_id": match["src_group_id"],
        "dst_group_id": match["dst_group_id"],
        "src_port_group_id": 0,
        "dst_port_group_id": match["dst_port_group_id"],
        "src_zone_group_id": match["src_zone_group_id"],
        "dst_zone_group_id": match["dst_zone_group_id"],
        "ts_group_id": 0,
        "src_group_negate": src_group_negate,
        "dst_group_negate": dst_group_negate,
        "dst_port_group_negate": dst_port_group_negate,
        "src_zone_group_negate": src_zone_negate,
        "dst_zone_group_negate": dst_zone_negate,
        "log": log,
    }

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh = _rules_sorted(await _policy_entry(ctx, policy_id))
        new = [
            r
            for r in fresh
            if r.get("rule_id") not in existing_ids and match_of(r) == match and r.get("action") == action
        ]
        if len(new) == 1:
            ids = [r.get("rule_id") for r in fresh]
            return readback(
                "verified",
                rule_id=new[0].get("rule_id"),
                position=ids.index(new[0].get("rule_id")) + 1,
                sequence_number=new[0].get("sequence_number"),
            )
        if not new and {r.get("rule_id") for r in fresh} == existing_ids:
            return readback("failed")
        return readback("unknown", new_rules=len(new))

    current: dict[str, Any] = {
        "policy": _preview_policy(policy),
        "rules": [_preview_rule(r) for r in rules],
        "site": site,
        "placement": where | {"sequence_number": seq},
        "groups": groups,
    }
    if validation is not None:
        current[SERVER_VALIDATION] = validation
    warnings = list(predictions)
    if rules:
        warnings.append(
            f"the policy will have {len(rules) + 1} rules; ztb_update_group_policy only handles "
            "single-rule policies"
        )
    return Plan(
        tool="ztb_create_group_policy_rule",
        action=f"add a {action} rule to policy {_label(policy)}",
        method="POST",
        path="/api/v2/group-policy-rules",
        body=body,
        current=current,
        identity={
            "policy": {k: policy.get(k) for k in POLICY_PREVIEW},
            "rules": [_identity_of_rule(r) for r in rules],
            "site": _site_identity(entries),
            "groups": groups,
        },
        observed={"hit_count": entry.get("hit_count")},
        targets=[policy_id],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(blockers),
        checks=(site_check, group_check),
        warnings=tuple(warnings),
        verify=verify,
        verify_with={"tool": "ztb_get_group_policy", "arguments": {"policy_id": policy_id}},
    )


# ---- update rule ----------------------------------------------------------------------------------


_STRING_IDS = frozenset({"site_id", "dst_app_segment_id"})


def rule_put_raw(rule: dict[str, Any], *, policy_type: Any, site_id: Any) -> dict[str, Any]:
    """The rule GET plus what its PUT needs and the GET lacks: `type` (from the parent policy)
    and a non-empty `site_id`. Group, policy and module IDs are sent as ints; site_id and
    dst_app_segment_id (a ZPA segment ID, a numeric string in the PUT) keep their string form."""
    raw = {k: (_int(v) if k.endswith("_id") and k not in _STRING_IDS else v) for k, v in rule.items()}
    raw["type"] = policy_type
    if site_id:
        raw["site_id"] = site_id
    return raw


def rule_put_values(changes: RulePatch) -> dict[str, Any]:
    """The caller's changes in PUT names, "any" as group ID 0 (explicit nulls are kept, so
    merge_update can reject them)."""
    out = {}
    for name, value in changes.model_dump(exclude_unset=True).items():
        put = RULE_PATCH_TO_PUT[name]
        if put.endswith("_id") and value is not None:
            value = _slot_id(value)
        out[put] = value
    return out


def _match_from_put(body: dict[str, Any]) -> dict[str, Any]:
    get_view = {ZONE_GET_NAMES.get(k, k): v for k, v in body.items()}
    return match_of(get_view)


async def _plan_update_rule(ctx: Context, rule_id: int, changes: RulePatch) -> Plan:
    values = rule_put_values(changes)
    body = await api_get(ctx, f"/api/v2/group-policy-rules/{seg(rule_id)}", hint=RULE_HINT)
    rule = result_of(body)
    if not isinstance(rule, dict) or not rule.get("rule_id"):
        raise ToolError(f"Rule {rule_id} not found. {RULE_HINT}")
    entry = await _policy_entry(ctx, _int(rule.get("policy_id")))
    policy, rules = entry.get("policy") or {}, _rules_sorted(entry)
    blockers = policy_blockers(policy)
    site, site_blockers, site_check = await site_of_policy(ctx, policy, [rule])
    blockers += site_blockers
    raw = rule_put_raw(rule, policy_type=policy.get("type"), site_id=(site or {}).get("site_id"))
    update = merge_update(raw, constructed(_RulePut, values), RULE_CONTRACT)
    blockers += list(update.blockers)
    new_match = _match_from_put(update.body)
    changed_slots = tuple(
        s for s, (id_field, _, put_negate, _) in SLOTS.items() if id_field in values or put_negate in values
    )
    slot_blockers, group_check, groups = await slot_checks(ctx, new_match, changed_slots)
    blockers += slot_blockers
    predictions: list[str] = []
    entries: list[dict[str, Any]] = []
    if site is not None and not update.no_change:
        entries = await _site_entries(ctx, site["site_id"])
        position = next(
            (
                i
                for i, e in enumerate(entries)
                if (e.get("policy") or {}).get("policy_id") == policy.get("policy_id")
            ),
            len(entries),
        )
        dup_blockers, predictions = analyze(
            entries,
            new_match,
            update.body.get("action"),
            (float(position), float(rule.get("sequence_number") or 0)),
            exclude_rule_id=rule.get("rule_id"),
        )
        blockers += dup_blockers
    before = match_of(rule)

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh = result_of(await api_get(ctx, f"/api/v2/group-policy-rules/{seg(rule_id)}", hint=RULE_HINT))
        if not isinstance(fresh, dict) or not fresh.get("rule_id"):
            return readback("unknown", detail="the rule could not be read back")
        states = []
        for change in update.diff:
            value = fresh.get(ZONE_GET_NAMES.get(change["field"], change["field"]))
            if change["field"].endswith("_id"):
                value = _int(value)
            states.append(
                "done" if value == change["after"] else "before" if value == change["before"] else "other"
            )
        untouched = {k: v for k, v in match_of(fresh).items() if before[k] == new_match[k]}
        others_kept = all(untouched[k] == before[k] for k in untouched)
        if states and all(s == "done" for s in states) and others_kept:
            return readback("verified", other_fields_unchanged=True)
        if states and all(s == "before" for s in states):
            return readback("failed")
        return readback("unknown", other_fields_unchanged=others_kept)

    current: dict[str, Any] = {
        "rule": _preview_rule(rule),
        "policy": _preview_policy(policy),
        "site": site,
        "groups": groups,
    }
    if site is not None and not update.no_change:
        current[SERVER_VALIDATION] = await server_validation(ctx, site["site_id"])
    return Plan(
        tool="ztb_update_group_policy_rule",
        action=f"update rule {rule_id} of policy {_label(policy)}",
        method="PUT",
        path=f"/api/v2/group-policy-rules/{seg(rule_id)}",
        body=update.body,
        current=current,
        identity={
            "rule": _identity_of_rule(rule),
            "policy": {k: policy.get(k) for k in POLICY_PREVIEW},
            "rules": [r.get("rule_id") for r in rules],
            "site": _site_identity(entries),
        },
        targets=[rule_id],
        tenant_ref=await tenant_of(ctx),
        diff=update.diff,
        blockers=tuple(blockers),
        checks=(site_check, group_check),
        warnings=tuple(predictions),
        no_change=update.no_change,
        show_body=False,
        safe_to_repeat=True,
        verify=verify,
        verify_with={"tool": "ztb_get_group_policy_rule", "arguments": {"rule_id": rule_id}},
    )


# ---- reorder ----------------------------------------------------------------------------------------


async def _plan_reorder(ctx: Context, site_id: str, ordered_policy_ids: list[int]) -> Plan:
    if len(set(ordered_policy_ids)) != len(ordered_policy_ids):
        raise ToolError("ordered_policy_ids lists a policy more than once")
    checks = await scope_checks(ctx, site_id=site_id)
    nested = await _nested(ctx, site_id)
    blockers = []
    modules = [e for e in nested if _is_module(e)]
    if modules:
        blockers.append(
            f"the site has {len(modules)} policy module(s) in its order: reorder it in the ZTB admin UI "
            "(this tool only reorders sites without modules)"
        )
    users = [e for e in nested if not _is_module(e) and _slot_type(e) == "user"]
    names = {e.get("policy_id"): _slot_name(e) for e in users}
    current_order = [e.get("policy_id") for e in users]
    missing = [pid for pid in current_order if pid not in ordered_policy_ids]
    extra = [pid for pid in ordered_policy_ids if pid not in names]
    if missing:
        blockers.append(
            "ordered_policy_ids must list every user policy of the site; missing: "
            + ", ".join(names[p] for p in missing)
        )
    if extra:
        blockers.append(f"not user policies of this site: {', '.join(str(p) for p in extra)}")
    if not missing and not extra:
        # A policy this tool may not change (template, recommender, shadow) must keep its position.
        for old, (entry, new_pid) in enumerate(zip(users, ordered_policy_ids, strict=True)):
            pid = entry.get("policy_id")
            reasons = [r for r in policy_blockers(entry.get("policy") or entry) if "module" not in r]
            if reasons and (new_pid != pid or ordered_policy_ids.index(pid) != old):
                blockers.append(f"policy {names[pid]} can't be moved: {'; '.join(reasons)}")
    sequence_numbers = sorted(e.get("sequence_number") or 0 for e in users)
    body = {
        "policy_sequence": [
            {"policy_id": pid, "sequence_number": seq}
            for pid, seq in zip(ordered_policy_ids, sequence_numbers, strict=False)
        ]
    }
    after = [names.get(p, f"id {p}") for p in ordered_policy_ids]

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh = [
            e.get("policy_id")
            for e in await _nested(ctx, site_id)
            if not _is_module(e) and _slot_type(e) == "user"
        ]
        if fresh == list(ordered_policy_ids):
            return readback("verified", order=fresh)
        if fresh == current_order:
            return readback("failed", order=fresh)
        return readback("unknown", order=fresh)

    return Plan(
        tool="ztb_reorder_group_policies",
        action=f"reorder {len(ordered_policy_ids)} user policies at site {site_id}",
        method="POST",
        path="/api/v2/group-policies/resequence",
        params={"site_id": site_id},
        body=body,
        current={
            "user_policies": [
                {
                    "position": i,
                    "policy_id": e.get("policy_id"),
                    "name": e.get("name"),
                    "sequence_number": e.get("sequence_number"),
                }
                for i, e in enumerate(users, 1)
            ]
        },
        identity=_nested_identity(nested),
        targets=list(ordered_policy_ids),
        tenant_ref=await tenant_of(ctx),
        diff=({"field": "order", "before": [names[p] for p in current_order], "after": after},),
        blockers=tuple(blockers),
        checks=checks,
        no_change=not blockers and current_order == list(ordered_policy_ids),
        verify=verify,
        verify_with={"tool": "ztb_list_group_policies", "arguments": {"site_id": site_id}},
        recovery=(
            "Restore the previous order with ztb_reorder_group_policies and the diff's 'before' list.",
        ),
    )


# ---- delete -------------------------------------------------------------------------------------------


async def _plan_delete_policy(ctx: Context, policy_id: int) -> Plan:
    entry = await _policy_entry(ctx, policy_id)
    policy, rules = entry.get("policy") or {}, _rules_sorted(entry)
    blockers = policy_blockers(policy)

    async def verify(ctx: Context, plan: Plan) -> Any:
        body, status = await get_or_status(ctx, f"/api/v2/group-policies/{seg(policy_id)}")
        if status == 404:
            return readback("verified", read_back="404 not found")
        fresh = result_of(body)
        if status is None and not (isinstance(fresh, dict) and (fresh.get("policy") or {}).get("policy_id")):
            return readback("verified", read_back="empty result")
        return readback("failed" if status is None else "unknown", read_back_status=status)

    return Plan(
        tool="ztb_delete_group_policy",
        action=f"delete policy {_label(policy)} at site {policy.get('site_name')}",
        method="DELETE",
        path=f"/api/v2/group-policies/{seg(policy_id)}",
        current={"policy": _preview_policy(policy), "rules": [_preview_rule(r) for r in rules]},
        identity={
            "policy": {k: policy.get(k) for k in POLICY_PREVIEW},
            "rules": [_identity_of_rule(r) for r in rules],
        },
        observed={"hit_count": entry.get("hit_count")},
        targets=[policy_id],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(blockers),
        verify=verify,
        verify_with={"tool": "ztb_get_group_policy", "arguments": {"policy_id": policy_id}},
        recovery=("A deleted policy can't be restored: re-create it with ztb_create_group_policy.",),
    )


# ---- tools --------------------------------------------------------------------------------------------


def register(mcp: MCPServer, options: WriteOptions) -> None:
    tool, confirmation = options.tool, options.confirmation_for

    @tool(mcp, TOOLS, destructive=False, idempotent=False)
    async def ztb_create_group_policy(
        ctx: Context,
        site_id: SiteId,
        name: PolicyName,
        action: Annotated[Action, Field(description="accept, reject, drop or skip")],
        src_group: SrcGroup,
        dst_group: DstGroup,
        plan: Annotated[Plan, Resolve(_plan_create_policy)],
        answer: confirmation(_plan_create_policy),
        dst_port_group: PortGroup = "any",
        src_zone_group: ZoneGroup = "any",
        dst_zone_group: ZoneGroup = "any",
        src_group_negate: Negate = False,
        dst_group_negate: Negate = False,
        dst_port_group_negate: Negate = False,
        src_zone_negate: Negate = False,
        dst_zone_negate: Negate = False,
        log: Log = False,
        description: Description = None,
        placement: Placement = None,
        before_policy_id: Annotated[
            int | None, Field(ge=1, description="Insert before this user policy")
        ] = None,
        after_policy_id: Annotated[
            int | None, Field(ge=1, description="Insert after this user policy")
        ] = None,
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Create a user segmentation policy (one rule) at a site, enforced immediately. Source and
        destination are required: a group ID (from ztb_list_groups) or "any". Give exactly one of
        placement (top/bottom), before_policy_id or after_policy_id (IDs from
        ztb_list_group_policies). Exact duplicates are refused; the preview adds a local
        shadowing prediction and ZTB's policychecker output. Asks the user to confirm. Returns the
        policy_id and its actual position in evidence."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_update_group_policy(
        ctx: Context,
        policy_id: PolicyId,
        plan: Annotated[Plan, Resolve(_plan_update_policy)],
        answer: confirmation(_plan_update_policy),
        name: Annotated[str | None, Field(pattern=NAME_PATTERN, description="New policy name")] = None,
        description: Description = None,
        log: Annotated[bool | None, Field(description="Log matching traffic")] = None,
        disable_logging: Annotated[bool | None, Field(description="Turn logging off for the policy")] = None,
        disable_log_throttling: Annotated[bool | None, Field(description="Turn log throttling off")] = None,
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Change a user policy's metadata: name, description and logging flags. Its rule (match
        and action) is sent back unchanged; change it with ztb_update_group_policy_rule. Only
        single-rule user policies. Asks the user to confirm. ID from ztb_list_group_policies."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=False, idempotent=False)
    async def ztb_create_group_policy_rule(
        ctx: Context,
        policy_id: PolicyId,
        action: Annotated[Action, Field(description="accept, reject, drop or skip")],
        src_group: SrcGroup,
        dst_group: DstGroup,
        plan: Annotated[Plan, Resolve(_plan_create_rule)],
        answer: confirmation(_plan_create_rule),
        dst_port_group: PortGroup = "any",
        src_zone_group: ZoneGroup = "any",
        dst_zone_group: ZoneGroup = "any",
        src_group_negate: Negate = False,
        dst_group_negate: Negate = False,
        dst_port_group_negate: Negate = False,
        src_zone_negate: Negate = False,
        dst_zone_negate: Negate = False,
        log: Log = False,
        placement: RulePlacement = None,
        before_rule_id: Annotated[int | None, Field(ge=1, description="Insert before this rule")] = None,
        after_rule_id: Annotated[int | None, Field(ge=1, description="Insert after this rule")] = None,
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Add a rule to an existing user policy, enforced immediately. Same match fields as
        ztb_create_group_policy; give exactly one of placement (top/bottom), before_rule_id or
        after_rule_id. Asks the user to confirm. Returns the new rule_id in evidence."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_update_group_policy_rule(
        ctx: Context,
        rule_id: RuleId,
        changes: RulePatch,
        plan: Annotated[Plan, Resolve(_plan_update_rule)],
        answer: confirmation(_plan_update_rule),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Change one rule of a user policy: action, groups ("any" for a wildcard), negation flags
        or logging. Fields you don't set stay as they are, zone negation included. The preview
        shows the diff, a local shadowing prediction and ZTB's policychecker output. Asks the user
        to confirm. ID from ztb_list_group_policy_rules."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=False, idempotent=True)
    async def ztb_reorder_group_policies(
        ctx: Context,
        site_id: SiteId,
        ordered_policy_ids: Annotated[
            list[Annotated[int, Field(ge=1)]],
            Field(
                min_length=1,
                max_length=MAX_IDS,
                description="Every user policy ID of the site, in the new evaluation order (first = top)",
            ),
        ],
        plan: Annotated[Plan, Resolve(_plan_reorder)],
        answer: confirmation(_plan_reorder),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Reorder a site's user policies (first match wins, so this changes enforcement at once).
        List every user policy of the site exactly once; global and system policies keep their
        place. Sites with policy modules are refused. Asks the user to confirm. IDs from
        ztb_list_group_policies."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_delete_group_policy(
        ctx: Context,
        policy_id: PolicyId,
        plan: Annotated[Plan, Resolve(_plan_delete_policy)],
        answer: confirmation(_plan_delete_policy),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Delete a user policy and its rules, effective immediately (traffic may then hit a later
        policy). Module, recommender, shadow, template, global and system policies are refused.
        Asks the user to confirm. ID from ztb_list_group_policies."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)
