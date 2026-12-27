"""Upgrade write tool (EXPERIMENTAL): start a cluster software upgrade.

`POST /api/v2/cluster/upgrade {cluster_id, desired_version}` starts ZTB's own cluster upgrade job.
Its response is only `{statusCode, message, requestKey}`; ZTB has no upgrade status, cancel or
rollback API. Tried once live (lab HA pair, 2026-12-27): ZTB accepted it and started on the
standby gateway, whose `operational_state` then cycled downloading -> download-failed -> standby
although the target image was already `installed` on both gateways.

The plan runs the shared readiness checks (`tools/upgrades.readiness`): any check that failed or
can't be decided blocks the call, and a cluster already on the target is "no change". The plan's
identity holds versions, roles and check results, never poll times, so a dry run and the following
confirmation match while the state stays the same. Progress is read with ztb_get_upgrade_status.
No `from __future__ import annotations` (see _guard.py).
"""

from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.resolve import Resolve

from .._common import ClusterId
from ..upgrades import TargetVersion, readiness
from ._guard import DryRun, ExpectedPlanId, Plan, WriteOptions, WriteResult, execute, scope_checks, tenant_of

GROUP = "upgrades"
TOOLS = ("ztb_start_cluster_upgrade",)


async def _plan_upgrade(ctx: Context, cluster_id: int, target_version: str) -> Plan:
    checks = await scope_checks(ctx, cluster_id=cluster_id)
    ready = await readiness(ctx, cluster_id, target_version)
    already = ready["already_at_target"]
    blockers = [
        f"readiness check {c['name']} is {c['status']}: {c['evidence']}"
        for c in ready["checks"]
        if c["status"] != "pass" and not (already and c["name"] == "not_already_at_target")
    ]
    members = [
        {
            "gateway_id": m.get("gateway_id"),
            "gateway_name": m.get("gateway_name"),
            "role": m.get("vrrp_state") or m.get("operational_state"),
            "operational_state": m.get("operational_state"),
            "health_color": m.get("health_color"),
            "running_version": m.get("running_version"),
            "target_image": m.get("target_image"),
        }
        for m in ready["members"]
    ]
    current: dict[str, Any] = {
        "cluster_id": cluster_id,
        "site_id": ready.get("site_id"),
        "target_version": target_version,
        "members": members,
        "readiness": [{"name": c["name"], "status": c["status"]} for c in ready["checks"]],
    }
    return Plan(
        tool="ztb_start_cluster_upgrade",
        action=f"upgrade every gateway of cluster {cluster_id} to {target_version} (EXPERIMENTAL)",
        method="POST",
        path="/api/v2/cluster/upgrade",
        body={"cluster_id": cluster_id, "desired_version": target_version},
        current=current,
        identity=current,
        targets=[cluster_id],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(() if already else blockers),
        checks=checks,
        warnings=(
            "EXPERIMENTAL: tried once on a lab HA cluster, where ZTB accepted the request but the standby "
            "gateway's download kept failing although the image was already installed",
            "the gateways reboot into the new release; traffic through the cluster is interrupted while "
            "they do",
            "ZTB has no API to cancel or roll back an upgrade, and none that reports its progress: watch it "
            "with ztb_get_upgrade_status",
            "readiness is inferred from gateway, alarm, tunnel and BGP reads; ZTB itself decides whether the "
            "release can be installed",
        ),
        no_change=already,
        safe_to_repeat=False,
        verify_with={
            "tool": "ztb_get_upgrade_status",
            "arguments": {"cluster_id": cluster_id, "target_version": target_version},
        },
        recovery=(
            "There is no cancel or rollback API: if the upgrade fails, use the ZTB admin UI or Zscaler "
            "support.",
        ),
    )


def register(mcp: MCPServer, options: WriteOptions) -> None:
    tool, confirmation = options.tool, options.confirmation_for

    @tool(mcp, TOOLS, destructive=True, idempotent=False)
    async def ztb_start_cluster_upgrade(
        ctx: Context,
        cluster_id: ClusterId,
        target_version: TargetVersion,
        plan: Annotated[Plan, Resolve(_plan_upgrade)],
        answer: confirmation(_plan_upgrade),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """EXPERIMENTAL (tried once on a lab cluster only): start ZTB's software upgrade of every
        gateway of a cluster to a release. Refused unless every ztb_check_upgrade_readiness check
        passes. There is no cancel, rollback or status API: the result is phase accepted, and
        progress is read with ztb_get_upgrade_status. Asks the user to confirm, showing each member's version,
        role and whether the target image is already on it (target_image)."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)
