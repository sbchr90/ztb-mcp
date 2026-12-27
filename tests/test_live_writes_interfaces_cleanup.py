"""The lab-only interface live write test must restore the MTU even when the write raises. Runs
offline: the MCP calls are faked."""

import pytest

from tests import test_live_writes_interfaces as live
from tests.conftest import GW_ID

PARENT = {"id": "i-1", "name": "ge1", "interface_type": "lan", "if_mtu": 1500}
VLAN = {"id": "i-2", "name": "ge1.40", "interface_type": "lan", "if_mtu": 1500}


def fake(fail: bool):
    calls = []

    async def call(name, args):
        calls.append((name, args.get("changes"), bool(args.get("dry_run"))))
        if name == "ztb_list_gateway_interfaces":
            return {"interfaces": [PARENT, VLAN]}
        changes = args["changes"]
        if args.get("dry_run"):
            blocked = "admin_state" in changes or changes.get("if_mtu", 0) > 1500
            return {
                "phase": "blocked" if blocked else "preview",
                "plan_id": "p_x",
                "current": {"networks": [1]},
            }
        if fail and changes == {"if_mtu": 1400}:
            raise AssertionError("ztb_update_gateway_interface failed: phase unknown (response lost)")
        return {"phase": "verified"}

    return call, calls


def restores(calls):
    return [c for c in calls if c[0] == live.TOOL and not c[2] and c[1] == {"if_mtu": 1500}]


async def test_restore_runs_when_the_live_write_raises():
    call, calls = fake(fail=True)
    with pytest.raises(AssertionError):
        await live._interface(call, GW_ID)
    assert len(restores(calls)) == 1, calls


async def test_restore_runs_after_a_successful_change():
    call, calls = fake(fail=False)
    with pytest.raises(AssertionError):  # the fake list never shows the lowered MTU
        await live._interface(call, GW_ID)
    assert len(restores(calls)) == 1, calls
