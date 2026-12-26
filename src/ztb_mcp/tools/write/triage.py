"""Triage write tools: alarms, compromised devices and Policy Recommender decisions.

Acknowledge and snooze are low-impact and run without a confirmation prompt. Ignoring (which
removes the item from the lists) and approving or rejecting recommendations (approve pushes an
enforced policy to ZTB; reject is permanent) need the user's confirmation.

Structure: see _guard.py. Each `_plan_*` function fetches the affected objects and describes the
request; each tool only wires its plan into `execute()`. Alarm plans can read the alarms back, so a
lost response after acknowledging or ignoring is resolved without sending the request again.
"""

from datetime import UTC, datetime
from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.resolve import Resolve
from pydantic import Field

from ...shaping import pick
from .._common import api_get, fetch_all, gather, seg
from ..alarms import ALARM_FIELDS, _alarm_rows
from ..devices import COMPROMISED_FIELDS
from ..recommendations import GROUP_REC_FIELDS, POLICY_REC_FIELDS
from ._guard import (
    MAX_IDS,
    DryRun,
    ExpectedPlanId,
    Plan,
    Verification,
    WriteOptions,
    WriteResult,
    check_ids,
    execute,
    tenant_of,
)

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
# What the confirmation shows per target (the full state is in the dry-run result).
ALARM_PREVIEW = ("alarm_id", "state", "severity", "service", "site_name", "gateway_name", "description")
COMPROMISED_PREVIEW = ("id", "attack_type", "compromised_device_name", "compromised_device_ip", "site_name")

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


async def _alarms_by_tab(ctx: Context, ids: list[int], tabs: tuple[str, ...]) -> tuple[dict[int, dict], bool]:
    """The alarms with these IDs found in the given tabs, and whether every tab was read fully."""
    wanted, found, complete = set(ids), {}, True
    for tab in tabs:
        remaining = wanted - found.keys()

        def all_found(rows: list[Any], remaining: set[int] = remaining) -> bool:
            return remaining <= {r.get("alarm_id") for r in rows}

        fetched = await fetch_all(
            ctx,
            "/api/v2/alarm",
            {"tab": tab},
            key="alarm_id",
            size_key="size",
            size=ALARM_PAGE_SIZE,
            max_pages=MAX_LOOKUP_PAGES,
            rows_of=_alarm_rows,
            until=all_found,
        )
        complete = complete and (fetched.complete or all_found(fetched.rows))
        for row in fetched.rows:
            if row.get("alarm_id") in remaining:
                found[row["alarm_id"]] = {**pick(row, ALARM_FIELDS), "state": tab}
        if wanted <= found.keys():
            break
    return found, complete


async def _find_alarms(ctx: Context, ids: list[int], tabs: tuple[str, ...]) -> list[dict[str, Any]]:
    """Fetch the alarms with these IDs (from the given tabs); fail if any is unknown."""
    found, complete = await _alarms_by_tab(ctx, ids, tabs)
    missing = [i for i in ids if i not in found]
    if missing:
        detail = "" if complete else " (the alarm list could not be read completely)"
        raise ToolError(
            f"No {' or '.join(tabs)} alarm with ID {missing}{detail}. Use ztb_list_alarms to find valid IDs."
        )
    return [found[i] for i in ids]


def _alarm_read_back(goal: str):
    """A Plan.verify for alarm actions. goal "acknowledged": each alarm is now in the acknowledged
    tab; goal "gone": it is in neither tab (ignored)."""

    async def verify(ctx: Context, plan: Plan) -> Verification:
        ids = list(plan.targets or [])
        found, complete = await _alarms_by_tab(ctx, ids, ("active", "acknowledged"))
        results = []
        for alarm_id in ids:
            state = (found.get(alarm_id) or {}).get("state")
            if goal == "acknowledged":
                phase = {"acknowledged": "verified", "active": "failed"}.get(state, "unknown")
            elif state is None:
                phase = "verified" if complete else "unknown"
            else:
                phase = "failed"
            results.append({"id": alarm_id, "phase": phase, "state": state or "not listed"})
        phases = {r["phase"] for r in results}
        if phases == {"verified"}:
            overall = "verified"
        elif phases == {"failed"}:
            overall = "failed"
        elif "verified" in phases:
            overall = "partial"
        else:
            overall = "unknown"
        return Verification(overall, {"read_back": "alarm lists", "complete": complete}, results)

    return verify


async def _find_compromised(ctx: Context, ids: list[str]) -> list[dict[str, Any]]:
    wanted = set(ids)

    def all_found(rows: list[Any]) -> bool:
        return wanted <= {str(r.get("id")) for r in rows}

    fetched = await fetch_all(
        ctx,
        "/api/v2/compromised-device/get/Active",
        key="id",
        size=COMPROMISED_PAGE_SIZE,
        max_pages=MAX_LOOKUP_PAGES,
        until=all_found,
    )
    found = {str(r["id"]): pick(r, COMPROMISED_FIELDS) for r in fetched.rows if str(r.get("id")) in wanted}
    missing = [i for i in ids if i not in found]
    if missing:
        detail = "" if fetched.complete else " (the list could not be read completely)"
        raise ToolError(
            f"No active compromised device with ID {missing}{detail}. "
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


# What a triage plan is bound to: the target and its triage state. Occurrence counters and
# row-touch times (count, updated_at, last_seen...) move while a threat is active, and must not
# count as drift, or every confirmation round would see a "changed" plan.
ALARM_IDENTITY = ("alarm_id", "state", "status", "severity", "site_id")
COMPROMISED_IDENTITY = ("id", "attack_type", "status", "is_quarantined", "site_id")


def _identity(records: list[dict[str, Any]], keys: tuple[str, ...]) -> list[dict[str, Any]]:
    return [{k: r.get(k) for k in keys} for r in records]


# ---- plans --------------------------------------------------------------------------------------


async def _plan_acknowledge_alarms(ctx: Context, alarm_ids: list[int]) -> Plan:
    ids = check_ids(alarm_ids, "alarm")
    current = await _find_alarms(ctx, ids, ("active",))
    return Plan(
        tool="ztb_acknowledge_alarms",
        action=f"acknowledge {len(ids)} alarm(s)",
        method="PATCH",
        path="/api/v2/alarm/bulkAcknowledge",
        body={"ids": ids},
        finalize=_stamped,
        current=current,
        identity=_identity(current, ALARM_IDENTITY),
        targets=ids,
        confirm=False,
        tenant_ref=await tenant_of(ctx),
        preview_fields=ALARM_PREVIEW,
        verify=_alarm_read_back("acknowledged"),
        verify_with={"tool": "ztb_list_alarms", "arguments": {"state": "acknowledged"}},
    )


async def _plan_ignore_alarms(ctx: Context, alarm_ids: list[int]) -> Plan:
    ids = check_ids(alarm_ids, "alarm")
    current = await _find_alarms(ctx, ids, ("active", "acknowledged"))
    return Plan(
        tool="ztb_ignore_alarms",
        action=f"ignore (dismiss) {len(ids)} alarm(s)",
        method="DELETE",
        path="/api/v2/alarm/bulkIgnore",
        body={"ids": ids},
        finalize=_stamped,
        current=current,
        identity=_identity(current, ALARM_IDENTITY),
        targets=ids,
        tenant_ref=await tenant_of(ctx),
        preview_fields=ALARM_PREVIEW,
        safe_to_repeat=True,  # ignoring an ignored alarm changes nothing
        verify=_alarm_read_back("gone"),
        verify_with={"tool": "ztb_list_alarms", "arguments": {}},
        recovery=("Ignored alarms can't be restored through the API.",),
    )


async def _plan_acknowledge_compromised(ctx: Context, ids: list[str]) -> Plan:
    ids = check_ids(ids, "compromised-device")
    current = await _find_compromised(ctx, ids)
    return Plan(
        tool="ztb_acknowledge_compromised_devices",
        action=f"acknowledge {len(ids)} compromised-device threat(s)",
        method="PATCH",
        path="/api/v2/compromised-device/bulkAcknowledge",
        body={"ids": ids},
        finalize=_stamped,
        current=current,
        identity=_identity(current, COMPROMISED_IDENTITY),
        targets=ids,
        confirm=False,
        tenant_ref=await tenant_of(ctx),
        preview_fields=COMPROMISED_PREVIEW,
        verify_with={"tool": "ztb_list_compromised_devices", "arguments": {}},
    )


async def _plan_ignore_compromised(ctx: Context, ids: list[str]) -> Plan:
    ids = check_ids(ids, "compromised-device")
    current = await _find_compromised(ctx, ids)
    return Plan(
        tool="ztb_ignore_compromised_devices",
        action=f"ignore (dismiss) {len(ids)} compromised-device threat(s)",
        method="DELETE",
        path="/api/v2/compromised-device/bulkIgnore",
        body={"ids": ids},
        finalize=_stamped,
        current=current,
        identity=_identity(current, COMPROMISED_IDENTITY),
        targets=ids,
        tenant_ref=await tenant_of(ctx),
        preview_fields=COMPROMISED_PREVIEW,
        safe_to_repeat=True,  # ignoring an ignored threat changes nothing
        verify_with={"tool": "ztb_list_compromised_devices", "arguments": {}},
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
        tenant_ref=await tenant_of(ctx),
        verify_with={"tool": "ztb_list_policy_recommendations", "arguments": {}},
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
        tenant_ref=await tenant_of(ctx),
        verify_with={"tool": "ztb_list_policy_recommendations", "arguments": {}},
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
        tenant_ref=await tenant_of(ctx),
        verify_with={"tool": "ztb_list_policy_recommendations", "arguments": {}},
    )


async def _plan_approve_group_rec(ctx: Context, recommendation_id: int) -> Plan:
    return Plan(
        tool="ztb_approve_group_recommendation",
        action="approve a group recommendation and push the group to ZTB",
        method="POST",
        path=f"/api/v3/recommendations/groups/{seg(recommendation_id)}/approve",
        current=await _group_rec(ctx, recommendation_id),
        targets=[recommendation_id],
        tenant_ref=await tenant_of(ctx),
        verify_with={
            "tool": "ztb_get_group_recommendation",
            "arguments": {"recommendation_id": recommendation_id},
        },
    )


async def _plan_reject_group_rec(ctx: Context, recommendation_id: int) -> Plan:
    return Plan(
        tool="ztb_reject_group_recommendation",
        action="permanently dismiss a group recommendation",
        method="POST",
        path=f"/api/v3/recommendations/groups/{seg(recommendation_id)}/reject",
        current=await _group_rec(ctx, recommendation_id),
        targets=[recommendation_id],
        tenant_ref=await tenant_of(ctx),
        verify_with={
            "tool": "ztb_get_group_recommendation",
            "arguments": {"recommendation_id": recommendation_id},
        },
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
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Acknowledge active alarms: they move from the active to the acknowledged list, marked
        as handled by "ztb-mcp". Get IDs from ztb_list_alarms. Reversible in the ZTB admin UI."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_ignore_alarms(
        ctx: Context,
        alarm_ids: AlarmIds,
        plan: Annotated[Plan, Resolve(_plan_ignore_alarms)],
        answer: confirmation(_plan_ignore_alarms),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Ignore (dismiss) active or acknowledged alarms, removing them from both alarm lists.
        Asks the user to confirm. Prefer ztb_acknowledge_alarms unless the user asked to ignore."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=False, idempotent=True)
    async def ztb_acknowledge_compromised_devices(
        ctx: Context,
        ids: CompromisedIds,
        plan: Annotated[Plan, Resolve(_plan_acknowledge_compromised)],
        answer: confirmation(_plan_acknowledge_compromised),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Acknowledge active compromised-device threats (IDs from ztb_list_compromised_devices),
        marked as handled by "ztb-mcp". This does not quarantine or unblock anything."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_ignore_compromised_devices(
        ctx: Context,
        ids: CompromisedIds,
        plan: Annotated[Plan, Resolve(_plan_ignore_compromised)],
        answer: confirmation(_plan_ignore_compromised),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Ignore (dismiss) compromised-device threats, removing them from the list. Asks the user
        to confirm. Prefer ztb_acknowledge_compromised_devices unless the user asked to ignore."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=False)
    async def ztb_approve_policy_recommendations(
        ctx: Context,
        recommendation_ids: PolicyRecIds,
        plan: Annotated[Plan, Resolve(_plan_approve_policy_recs)],
        answer: confirmation(_plan_approve_policy_recs),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Approve deny-policy recommendations and push them to ZTB as enforced policies: traffic
        they match will be blocked. Asks the user to confirm. IDs from
        ztb_list_policy_recommendations (status pending)."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_reject_policy_recommendations(
        ctx: Context,
        recommendation_ids: PolicyRecIds,
        plan: Annotated[Plan, Resolve(_plan_reject_policy_recs)],
        answer: confirmation(_plan_reject_policy_recs),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Reject deny-policy recommendations permanently (they will not be suggested again).
        Asks the user to confirm. To postpone instead, use ztb_snooze_policy_recommendations."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=False, idempotent=True)
    async def ztb_snooze_policy_recommendations(
        ctx: Context,
        recommendation_ids: PolicyRecIds,
        plan: Annotated[Plan, Resolve(_plan_snooze_policy_recs)],
        answer: confirmation(_plan_snooze_policy_recs),
        days: SnoozeDays = 7,
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Snooze deny-policy recommendations for some days; they come back as pending afterwards."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=False)
    async def ztb_approve_group_recommendation(
        ctx: Context,
        recommendation_id: GroupRecId,
        plan: Annotated[Plan, Resolve(_plan_approve_group_rec)],
        answer: confirmation(_plan_approve_group_rec),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Approve a pending allow-group recommendation and push the group to ZTB. Asks the user
        to confirm. ID from ztb_list_group_recommendations."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_reject_group_recommendation(
        ctx: Context,
        recommendation_id: GroupRecId,
        plan: Annotated[Plan, Resolve(_plan_reject_group_rec)],
        answer: confirmation(_plan_reject_group_rec),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Dismiss a pending allow-group recommendation permanently. Asks the user to confirm."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)
