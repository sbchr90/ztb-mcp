"""Diagnostics write tool: run an ISP speed test on a gateway's WAN interface.

`POST /api/v3/Gateway/trigger-speed-test {gateway_id, interface_id}` is rate limited by ZTB to 4
requests per day per interface (spec). Results appear in the interface's `if_stats` (see
ztb_list_gateway_interfaces): the last test and `isp_speedtest_history`, keyed by time. Not tested
live yet; the request shape is from the spec.
No `from __future__ import annotations` (see _guard.py).
"""

from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.resolve import Resolve
from pydantic import Field

from .._common import GatewayId, api_get
from ..gateways import speed_test_info
from ._guard import DryRun, ExpectedPlanId, Plan, WriteOptions, WriteResult, execute, tenant_of

GROUP = "diagnostics"
TOOLS = ("ztb_run_speed_test",)
DAILY_LIMIT = 4


async def _plan_speed_test(ctx: Context, gateway_id: str, interface_name: str) -> Plan:
    body = await api_get(
        ctx, "/api/v2/Gateway/interfaces", {"gatewayId": gateway_id}, hint="Use ztb_list_gateways"
    )
    gateways = [g for g in body if isinstance(g, dict)] if isinstance(body, list) else []
    blockers: list[str] = []
    gateway = next((g for g in gateways if g.get("gateway_id") == gateway_id), None)
    if gateway is None:
        blockers.append("the interface list did not return this gateway")
    interfaces = [i for i in (gateway or {}).get("interfaces") or [] if isinstance(i, dict)]
    matches = [i for i in interfaces if i.get("name") == interface_name]
    iface: dict[str, Any] = matches[0] if len(matches) == 1 else {}
    if not matches and gateway is not None:
        blockers.append(f"the gateway has no interface named {interface_name!r}")
    elif len(matches) > 1:
        blockers.append(f"the gateway lists {len(matches)} interfaces named {interface_name!r}")
    speed = speed_test_info(iface) if iface else None
    used = (speed or {}).get("tests_last_24h") or 0
    if iface:
        if iface.get("interface_type") != "wan":
            blockers.append(
                f"{interface_name} is a {iface.get('interface_type')} interface; speed tests run on WAN"
            )
        if iface.get("operational_state") != "up":
            blockers.append(f"{interface_name} is not up")
        if not iface.get("id"):
            blockers.append(f"{interface_name} has no interface ID")
        if (speed or {}).get("pending_at"):
            blockers.append("a speed test is already pending on this interface")
        if used >= DAILY_LIMIT:
            blockers.append(f"{used} speed tests ran in the last 24 h; ZTB allows {DAILY_LIMIT} per day")
    current = {
        "gateway_id": gateway_id,
        "gateway_name": (gateway or {}).get("gateway_name"),
        "interface": interface_name,
        "interface_type": iface.get("interface_type"),
        "operational_state": iface.get("operational_state"),
    }
    last_at = ((speed or {}).get("last") or {}).get("at")
    # The 24 h count drifts as tests age out of the window, so it is only `observed` (shown in the
    # result, never in the prompt or the plan_id). A new test (last_at) does count as drift.
    identity = {**current, "last_test_at": last_at, "limit_reached": used >= DAILY_LIMIT}
    return Plan(
        tool="ztb_run_speed_test",
        action=f"run an ISP speed test on {interface_name} of gateway {gateway_id}",
        method="POST",
        path="/api/v3/Gateway/trigger-speed-test",
        body={"gateway_id": gateway_id, "interface_id": iface.get("id")},
        current=current,
        identity=identity,
        observed={"tests_last_24h": used, "last_test_at": last_at},
        targets=[f"{gateway_id}/{interface_name}"],
        tenant_ref=await tenant_of(ctx),
        blockers=tuple(blockers),
        warnings=(
            "the test saturates the WAN link while it runs: users at the site may notice slow traffic",
            f"ZTB allows {DAILY_LIMIT} tests per day per interface (only completed tests are counted "
            "here: see observed.tests_last_24h)",
        ),
        safe_to_repeat=False,
        verify_with={
            "tool": "ztb_list_gateway_interfaces",
            "arguments": {"gateway_id": gateway_id, "interface_type": "wan"},
        },
    )


def register(mcp: MCPServer, options: WriteOptions) -> None:
    tool, confirmation = options.tool, options.confirmation_for

    @tool(mcp, TOOLS, destructive=False, idempotent=False)
    async def ztb_run_speed_test(
        ctx: Context,
        gateway_id: GatewayId,
        interface_name: Annotated[
            str, Field(pattern=r"^[A-Za-z0-9_.:/-]{1,32}$", description="WAN interface name, e.g. ge1")
        ],
        plan: Annotated[Plan, Resolve(_plan_speed_test)],
        answer: confirmation(_plan_speed_test),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Run an ISP speed test on a gateway's WAN interface (it must be up). The test saturates
        the link while it runs, and ZTB allows 4 per day per interface: refused when the limit is
        reached or a test is pending. Asks the user to confirm. Read the result later with
        ztb_list_gateway_interfaces (speed_test)."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)
