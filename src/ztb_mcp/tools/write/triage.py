"""Triage write tools: alarms, compromised devices and Policy Recommender decisions.

Acknowledge and snooze are low-impact and run without a confirmation prompt. Ignoring (which
removes the item from the lists) and approving or rejecting recommendations (approve pushes an
enforced policy to ZTB; reject is permanent) need the user's confirmation.

Structure: see _guard.py. Each `_plan_*` function fetches the affected objects and describes the
request; each tool only wires its plan into `execute()`.
"""

from datetime import UTC, datetime
from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.resolve import Resolve
from pydantic import Field

from ...shaping import extract_rows, pick
from .._common import api_get, gather, seg
from ..alarms import ALARM_FIELDS, _alarm_rows
from ..devices import COMPROMISED_FIELDS
from ..recommendations import GROUP_REC_FIELDS, POLICY_REC_FIELDS
from ._guard import MAX_IDS, DryRun, Plan, WriteOptions, WriteResult, check_ids, execute

GROUP = "triage"
TOOLS = (
    "ztb_acknowledge_alarms",
    "ztb_ignore_alarms",
    "ztb_acknowledge_compromised_devices",
    "ztb_ignore_compromised_devices",
    "ztb_approve_policy_recommendations",
    "ztb_reject_policy_recommendations",
    "ztb_snooze_policy_recommendations",
    "ztb_approve_group_recommendation",
    "ztb_reject_group_recommendation",
)

ACTION_USER = "ztb-mcp"  # shown as "action taken by" in the ZTB admin UI
ACTION_TIME_FORMAT = "%m/%d/%Y %H:%M"  # UTC; see _stamped
ALARM_PAGE_SIZE = 1000
COMPROMISED_PAGE_SIZE = 200
MAX_LOOKUP_PAGES = 10

AlarmIds = Annotated[
    list[int],
    Field(min_length=1, max_length=MAX_IDS, description="Alarm IDs (alarm_id), from ztb_list_alarms"),
]
CompromisedIds = Annotated[
    list[Annotated[str, Field(pattern=r"^[A-Za-z0-9_-]{1,64}$")]],
    Field(
        min_length=1,
        max_length=MAX_IDS,
        description="Compromised-device IDs (id), from ztb_list_compromised_devices",
    ),
]
PolicyRecIds = Annotated[
    list[Annotated[int, Field(ge=1)]],
    Field(
        min_length=1,
        max_length=MAX_IDS,
        description="Policy recommendation IDs, from ztb_list_policy_recommendations",
    ),
]
GroupRecId = Annotated[
    int, Field(ge=1, description="Group recommendation ID, from ztb_list_group_recommendations")
]
SnoozeDays = Annotated[int, Field(ge=1, le=365, description="Snooze for this many days")]


def _stamped(body: dict[str, Any], preview: bool) -> dict[str, Any]:
    """Add who/when the action was taken. The time is set at send time, so the preview (and the
    confirmation question, which must not change between rounds) shows a placeholder."""
    if preview:
        when = "<time of sending, UTC>"
    else:
        # Live-verified: ZTB parses this with Go layout "01/02/2006 15:04" (no seconds, no zone) and
        # stores it as UTC. ISO 8601 is rejected with HTTP 400 ("month out of range").
        when = datetime.now(UTC).strftime(ACTION_TIME_FORMAT)
    return {**body, "action_taken_user": ACTION_USER, "action_taken_time": when}


# ---- lookups: the current state shown in previews -----------------------------------------------


async def _find_alarms(ctx: Context, ids: list[int], tabs: tuple[str, ...]) -> list[dict[str, Any]]:
    """Fetch the alarms with these IDs (from the given tabs); fail if any is unknown."""
    wanted, found = set(ids), {}
    for tab in tabs:
        for page in range(MAX_LOOKUP_PAGES):
            body = await api_get(ctx, "/api/v2/alarm", {"tab": tab, "page": page, "size": ALARM_PAGE_SIZE})
            rows, total = _alarm_rows(body)
            for row in rows:
                if row.get("alarm_id") in wanted:
                    found[row["alarm_id"]] = {**pick(row, ALARM_FIELDS), "state": tab}
            done = wanted <= found.keys() or len(rows) < ALARM_PAGE_SIZE
            if done or (page + 1) * ALARM_PAGE_SIZE >= (total or 0):
                break
        if wanted <= found.keys():
            break
    missing = [i for i in ids if i not in found]
    if missing:
        raise ToolError(
            f"No {' or '.join(tabs)} alarm with ID {missing}. Use ztb_list_alarms to find valid IDs."
        )
    return [found[i] for i in ids]


async def _find_compromised(ctx: Context, ids: list[str]) -> list[dict[str, Any]]:
    wanted, found = set(ids), {}
    for page in range(MAX_LOOKUP_PAGES):
        body = await api_get(
            ctx, "/api/v2/compromised-device/get/Active", {"page": page, "limit": COMPROMISED_PAGE_SIZE}
        )
        rows, _count = extract_rows(body)
        for row in rows:
            if str(row.get("id")) in wanted:
                found[str(row["id"])] = pick(row, COMPROMISED_FIELDS)
        if wanted <= found.keys() or len(rows) < COMPROMISED_PAGE_SIZE:
            break
    missing = [i for i in ids if i not in found]
    if missing:
        raise ToolError(
            f"No active compromised device with ID {missing}. "
            "Use ztb_list_compromised_devices to find valid IDs."
        )
    return [found[i] for i in ids]


async def _policy_recs(ctx: Context, ids: list[int]) -> list[dict[str, Any]]:
    hint = "Use ztb_list_policy_recommendations to find valid IDs"
    bodies = await gather(
        *(api_get(ctx, f"/api/v3/recommendations/policies/{seg(i)}", hint=hint) for i in ids)
    )
    return [pick((b or {}).get("result", b) or {}, POLICY_REC_FIELDS) for b in bodies]


async def _group_rec(ctx: Context, rec_id: int) -> dict[str, Any]:
    body = await api_get(
        ctx,
        f"/api/v3/recommendations/groups/{seg(rec_id)}",
        hint="Use ztb_list_group_recommendations to find valid IDs",
    )
    return pick((body or {}).get("result", body) or {}, GROUP_REC_FIELDS)


# ---- plans --------------------------------------------------------------------------------------


async def _plan_acknowledge_alarms(ctx: Context, alarm_ids: list[int]) -> Plan:
    ids = check_ids(alarm_ids, "alarm")
    return Plan(
        tool="ztb_acknowledge_alarms",
        action=f"acknowledge {len(ids)} alarm(s)",
        method="PATCH",
        path="/api/v2/alarm/bulkAcknowledge",
        body={"ids": ids},
        finalize=_stamped,
        current=await _find_alarms(ctx, ids, ("active",)),
        targets=ids,
        confirm=False,
    )


async def _plan_ignore_alarms(ctx: Context, alarm_ids: list[int]) -> Plan:
    ids = check_ids(alarm_ids, "alarm")
    return Plan(
        tool="ztb_ignore_alarms",
        action=f"ignore (dismiss) {len(ids)} alarm(s)",
        method="DELETE",
        path="/api/v2/alarm/bulkIgnore",
        body={"ids": ids},
        finalize=_stamped,
        current=await _find_alarms(ctx, ids, ("active", "acknowledged")),
        targets=ids,
    )


async def _plan_acknowledge_compromised(ctx: Context, ids: list[str]) -> Plan:
    ids = check_ids(ids, "compromised-device")
    return Plan(
        tool="ztb_acknowledge_compromised_devices",
        action=f"acknowledge {len(ids)} compromised-device threat(s)",
        method="PATCH",
        path="/api/v2/compromised-device/bulkAcknowledge",
        body={"ids": ids},
        finalize=_stamped,
        current=await _find_compromised(ctx, ids),
        targets=ids,
        confirm=False,
    )


async def _plan_ignore_compromised(ctx: Context, ids: list[str]) -> Plan:
    ids = check_ids(ids, "compromised-device")
    return Plan(
        tool="ztb_ignore_compromised_devices",
        action=f"ignore (dismiss) {len(ids)} compromised-device threat(s)",
        method="DELETE",
        path="/api/v2/compromised-device/bulkIgnore",
        body={"ids": ids},
        finalize=_stamped,
        current=await _find_compromised(ctx, ids),
        targets=ids,
    )


async def _plan_approve_policy_recs(ctx: Context, recommendation_ids: list[int]) -> Plan:
    ids = check_ids(recommendation_ids, "recommendation")
    return Plan(
        tool="ztb_approve_policy_recommendations",
        action=f"approve {len(ids)} policy recommendation(s) and push them to ZTB as enforced policies",
        method="POST",
        path="/api/v3/recommendations/policies/bulk/approve",
        body={"ids": ids},
        current=await _policy_recs(ctx, ids),
        targets=ids,
    )


async def _plan_reject_policy_recs(ctx: Context, recommendation_ids: list[int]) -> Plan:
    ids = check_ids(recommendation_ids, "recommendation")
    return Plan(
        tool="ztb_reject_policy_recommendations",
        action=f"permanently reject {len(ids)} policy recommendation(s)",
        method="POST",
        path="/api/v3/recommendations/policies/bulk/reject",
        body={"ids": ids},
        current=await _policy_recs(ctx, ids),
        targets=ids,
    )


async def _plan_snooze_policy_recs(ctx: Context, recommendation_ids: list[int], days: int) -> Plan:
    ids = check_ids(recommendation_ids, "recommendation")
    return Plan(
        tool="ztb_snooze_policy_recommendations",
        action=f"snooze {len(ids)} policy recommendation(s) for {days} day(s)",
        method="POST",
        path="/api/v3/recommendations/policies/bulk/snooze",
        body={"ids": ids, "days": days},
        current=await _policy_recs(ctx, ids),
        targets=ids,
        confirm=False,
    )


async def _plan_approve_group_rec(ctx: Context, recommendation_id: int) -> Plan:
    return Plan(
        tool="ztb_approve_group_recommendation",
        action="approve a group recommendation and push the group to ZTB",
        method="POST",
        path=f"/api/v3/recommendations/groups/{seg(recommendation_id)}/approve",
        current=await _group_rec(ctx, recommendation_id),
        targets=[recommendation_id],
    )


async def _plan_reject_group_rec(ctx: Context, recommendation_id: int) -> Plan:
    return Plan(
        tool="ztb_reject_group_recommendation",
        action="permanently dismiss a group recommendation",
        method="POST",
        path=f"/api/v3/recommendations/groups/{seg(recommendation_id)}/reject",
        current=await _group_rec(ctx, recommendation_id),
        targets=[recommendation_id],
    )


# ---- tools ----------------------------------------------------------------------------------------


def register(mcp: MCPServer, options: WriteOptions) -> None:
    tool, confirmation = options.tool, options.confirmation_for

    @tool(mcp, TOOLS, destructive=False, idempotent=True)
    async def ztb_acknowledge_alarms(
        ctx: Context,
        alarm_ids: AlarmIds,
        plan: Annotated[Plan, Resolve(_plan_acknowledge_alarms)],
        answer: confirmation(_plan_acknowledge_alarms),
        dry_run: DryRun = False,
    ) -> WriteResult:
        """Acknowledge active alarms: they move from the active to the acknowledged list, marked
        as handled by "ztb-mcp". Get IDs from ztb_list_alarms. Reversible in the ZTB admin UI."""
        return await execute(ctx, options, plan, answer, dry_run)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_ignore_alarms(
        ctx: Context,
        alarm_ids: AlarmIds,
        plan: Annotated[Plan, Resolve(_plan_ignore_alarms)],
        answer: confirmation(_plan_ignore_alarms),
        dry_run: DryRun = False,
    ) -> WriteResult:
        """Ignore (dismiss) active or acknowledged alarms, removing them from both alarm lists.
        Asks the user to confirm. Prefer ztb_acknowledge_alarms unless the user asked to ignore."""
        return await execute(ctx, options, plan, answer, dry_run)

    @tool(mcp, TOOLS, destructive=False, idempotent=True)
    async def ztb_acknowledge_compromised_devices(
        ctx: Context,
        ids: CompromisedIds,
        plan: Annotated[Plan, Resolve(_plan_acknowledge_compromised)],
        answer: confirmation(_plan_acknowledge_compromised),
        dry_run: DryRun = False,
    ) -> WriteResult:
        """Acknowledge active compromised-device threats (IDs from ztb_list_compromised_devices),
        marked as handled by "ztb-mcp". This does not quarantine or unblock anything."""
        return await execute(ctx, options, plan, answer, dry_run)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_ignore_compromised_devices(
        ctx: Context,
        ids: CompromisedIds,
        plan: Annotated[Plan, Resolve(_plan_ignore_compromised)],
        answer: confirmation(_plan_ignore_compromised),
        dry_run: DryRun = False,
    ) -> WriteResult:
        """Ignore (dismiss) compromised-device threats, removing them from the list. Asks the user
        to confirm. Prefer ztb_acknowledge_compromised_devices unless the user asked to ignore."""
        return await execute(ctx, options, plan, answer, dry_run)

    @tool(mcp, TOOLS, destructive=True, idempotent=False)
    async def ztb_approve_policy_recommendations(
        ctx: Context,
        recommendation_ids: PolicyRecIds,
        plan: Annotated[Plan, Resolve(_plan_approve_policy_recs)],
        answer: confirmation(_plan_approve_policy_recs),
        dry_run: DryRun = False,
    ) -> WriteResult:
        """Approve deny-policy recommendations and push them to ZTB as enforced policies: traffic
        they match will be blocked. Asks the user to confirm. IDs from
        ztb_list_policy_recommendations (status pending)."""
        return await execute(ctx, options, plan, answer, dry_run)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_reject_policy_recommendations(
        ctx: Context,
        recommendation_ids: PolicyRecIds,
        plan: Annotated[Plan, Resolve(_plan_reject_policy_recs)],
        answer: confirmation(_plan_reject_policy_recs),
        dry_run: DryRun = False,
    ) -> WriteResult:
        """Reject deny-policy recommendations permanently (they will not be suggested again).
        Asks the user to confirm. To postpone instead, use ztb_snooze_policy_recommendations."""
        return await execute(ctx, options, plan, answer, dry_run)

    @tool(mcp, TOOLS, destructive=False, idempotent=True)
    async def ztb_snooze_policy_recommendations(
        ctx: Context,
        recommendation_ids: PolicyRecIds,
        plan: Annotated[Plan, Resolve(_plan_snooze_policy_recs)],
        answer: confirmation(_plan_snooze_policy_recs),
        days: SnoozeDays = 7,
        dry_run: DryRun = False,
    ) -> WriteResult:
        """Snooze deny-policy recommendations for some days; they come back as pending afterwards."""
        return await execute(ctx, options, plan, answer, dry_run)

    @tool(mcp, TOOLS, destructive=True, idempotent=False)
    async def ztb_approve_group_recommendation(
        ctx: Context,
        recommendation_id: GroupRecId,
        plan: Annotated[Plan, Resolve(_plan_approve_group_rec)],
        answer: confirmation(_plan_approve_group_rec),
        dry_run: DryRun = False,
    ) -> WriteResult:
        """Approve a pending allow-group recommendation and push the group to ZTB. Asks the user
        to confirm. ID from ztb_list_group_recommendations."""
        return await execute(ctx, options, plan, answer, dry_run)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_reject_group_recommendation(
        ctx: Context,
        recommendation_id: GroupRecId,
        plan: Annotated[Plan, Resolve(_plan_reject_group_rec)],
        answer: confirmation(_plan_reject_group_rec),
        dry_run: DryRun = False,
    ) -> WriteResult:
        """Dismiss a pending allow-group recommendation permanently. Asks the user to confirm."""
        return await execute(ctx, options, plan, answer, dry_run)
