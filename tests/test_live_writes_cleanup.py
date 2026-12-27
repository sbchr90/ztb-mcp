"""The lab-only live write test must clean up what it created even when a step isn't verified.
Runs offline: the MCP calls are faked."""

import pytest

from tests import test_live_writes as live


async def test_live_cleanup_deletes_the_group_even_if_create_is_not_verified():
    calls = []

    async def fake_call(name, args):
        calls.append(name)
        if name == "ztb_create_group":
            return {"status": "applied", "phase": "accepted", "evidence": {"group_id": 9}}
        if name == "ztb_get_group":
            return {"name": live.PREFIX + "x"}
        if name == "ztb_list_group_policies":
            return {"policies": []}
        return {"phase": "verified"}

    with pytest.raises(AssertionError):
        await live._group_and_policy(fake_call, "site-1")
    assert "ztb_delete_group" in calls, calls


async def test_live_cleanup_finds_an_unconfirmed_group_by_name():
    calls = []
    names = {}

    async def fake_call(name, args):
        calls.append(name)
        if name == "ztb_create_group":
            names["group"] = args["name"]
            return {"status": "applied", "phase": "unknown", "evidence": {}}
        if name == "ztb_list_groups":
            return {"items": [{"group_id": 9, "name": names["group"]}]}
        if name == "ztb_get_group":
            return {"name": names["group"]}
        if name == "ztb_list_group_policies":
            return {"policies": []}
        return {"phase": "verified"}

    with pytest.raises(AssertionError):
        await live._group_and_policy(fake_call, "site-1")
    assert "ztb_delete_group" in calls, calls


async def test_live_cleanup_deletes_the_route_and_network_even_if_a_step_fails():
    calls = []
    seen = {}

    async def fake_call(name, args):
        calls.append(name)
        if name == "ztb_create_static_route":
            seen["route"] = args["description"]
            return {"phase": "verified", "created_ids": ["r-1"]}
        if name == "ztb_list_static_routes":
            return {"items": [{"id": "r-1", "description": seen["route"] + "-u"}]}
        if name == "ztb_create_network" and args.get("dry_run"):
            return {"phase": "preview"}
        if name == "ztb_create_network":
            seen["network"] = args["name"]
            return {"phase": "accepted", "created_ids": ["n-1"]}
        if name == "ztb_get_network":
            return {"name": seen["network"]}
        if name in ("ztb_update_static_route", "ztb_update_network"):
            return {"phase": "unknown"}
        return {"phase": "verified"}

    lan = {"interface": "ge2", "zone": "Corp Zone", "ip_range": "10.0.40.0", "prefix_length": 24}
    with pytest.raises(AssertionError):
        await live._static_route(fake_call, "site-1", lan)
    with pytest.raises(AssertionError):
        await live._network_and_bgp(fake_call, "site-1", 7, [lan], single_cluster=False)
    assert "ztb_delete_static_route" in calls and "ztb_delete_network" in calls, calls
    assert len(seen["network"]) <= 16 and seen["network"].startswith(live.PREFIX)
