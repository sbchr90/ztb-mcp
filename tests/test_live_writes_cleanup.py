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
