"""Recovery write tool (EXPERIMENTAL): switch the roles of a cluster's HA pair.

`POST /api/v2/cluster/initiateSwitchover {cluster_id}` answers `{statusCode, message, requestKey}`;
there is no status API. Tested against a mocked API only, never live.

The plan refuses unless the cluster has exactly two members, one master and one backup, both
green, operational and polled within 10 minutes, and no software version change pending. The
read-back looks once: swapped roles are "verified"; anything else leaves the phase "accepted" (the
switchover may still be running), never "failed".
No `from __future__ import annotations` (see _guard.py).
"""

from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.resolve import Resolve

from .._common import ClusterId
from ..upgrades import FRESH_POLL, cluster_members, pending_version
from ._guard import (
    DryRun,
    ExpectedPlanId,
    Plan,
    WriteOptions,
    WriteResult,
    execute,
    freshness_check,
    scope_checks,
    tenant_of,
)
from ._support import readback

GROUP = "recovery"
TOOLS = ("ztb_switchover_ha",)
SWITCHOVER_STATES = frozenset({"active", "standby"})


def _member(m: dict[str, Any]) -> dict[str, Any]:
    return {
        "gateway_id": m.get("gateway_id"),
        "gateway_name": m.get("gateway_name"),
        "vrrp_state": m.get("vrrp_state"),
        "operational_state": m.get("operational_state"),
        "health_color": m.get("health_color"),
        "running_version": m.get("running_version"),
    }


async def _plan_switchover(ctx: Context, cluster_id: int) -> Plan:
    checks = list(await scope_checks(ctx, cluster_id=cluster_id))
    found = await cluster_members(ctx, cluster_id)
    members = found["members"]
    blockers: list[str] = []
    if not found["complete"]:
        blockers.append("not every member of the cluster could be read")
    if len(members) != 2:
        blockers.append(f"a switchover needs exactly 2 members; the cluster has {len(members)}")
    master = [m for m in members if m.get("vrrp_state") == "master"]
    backup = [m for m in members if m.get("vrrp_state") == "backup"]
    if len(master) != 1 or len(backup) != 1:
        blockers.append("the cluster does not have exactly one master and one backup")
    for m in members:
        gid = m.get("gateway_id")
        if m.get("health_color") != "green":
            blockers.append(f"gateway {gid} is not green")
        if m.get("operational_state") not in SWITCHOVER_STATES:
            blockers.append(f"gateway {gid} is not active or standby")
        if pending_version(m):
            blockers.append(f"gateway {gid} has a software version change pending")
        checks.append(
            freshness_check(
                f"gateway {gid} polled recently", m.get("last_poll_updated"), FRESH_POLL.total_seconds()
            )
        )
    roles = {str(m.get("gateway_id")): m.get("vrrp_state") for m in members}
    switch = None
    if len(master) == 1 and len(backup) == 1:
        a, b = master[0], backup[0]
        switch = (
            f"{a.get('gateway_name')} ({a.get('gateway_id')}) master -> backup, "
            f"{b.get('gateway_name')} ({b.get('gateway_id')}) backup -> master"
        )

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh = await cluster_members(ctx, cluster_id)
        now = {str(m.get("gateway_id")): m.get("vrrp_state") for m in fresh["members"]}
        swapped = (
            len(master) == 1
            and len(backup) == 1
            and now.get(str(master[0].get("gateway_id"))) == "backup"
            and now.get(str(backup[0].get("gateway_id"))) == "master"
        )
        # Not swapped yet is not a failure: the switchover may still be running.
        return readback("verified" if swapped else "unknown", roles_now=now)

    current = {"cluster_id": cluster_id, "members": [_member(m) for m in members], "switchover": switch}
    return Plan(
        tool="ztb_switchover_ha",
        action=f"switch the HA roles of cluster {cluster_id} (EXPERIMENTAL)",
        method="POST",
        path="/api/v2/cluster/initiateSwitchover",
        body={"cluster_id": cluster_id},
        current=current,
        identity={"members": current["members"], "roles": roles},
        targets=[cluster_id],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(blockers),
        checks=tuple(checks),
        warnings=(
            "EXPERIMENTAL: this tool was never run against a live ZTB tenant",
            "traffic through the cluster may be interrupted briefly while the roles change",
            "ZTB has no switchover status API: check the roles with ztb_get_ha_status",
        ),
        safe_to_repeat=False,
        verify=verify,
        verify_with={"tool": "ztb_get_ha_status", "arguments": {"cluster_id": cluster_id}},
        recovery=("Switch back with another ztb_switchover_ha once both gateways are healthy again.",),
    )


def register(mcp: MCPServer, options: WriteOptions) -> None:
    tool, confirmation = options.tool, options.confirmation_for

    @tool(mcp, TOOLS, destructive=True, idempotent=False)
    async def ztb_switchover_ha(
        ctx: Context,
        cluster_id: ClusterId,
        plan: Annotated[Plan, Resolve(_plan_switchover)],
        answer: confirmation(_plan_switchover),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """EXPERIMENTAL (never tested live): make the backup gateway of a 2-member HA cluster the
        master and the master the backup. Refused unless both members are green, operational,
        recently polled and not mid-upgrade. Asks the user to confirm. Check the result with
        ztb_get_ha_status."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)
