"""The lab-only OSPF live write test must clean up even when a step fails. Runs offline: the MCP
calls are faked."""

import pytest

from tests import test_live_writes_ospf as live


async def _fake(fail_at: str, created_ids):
    calls, cleaned = [], []

    async def call(name, args):
        calls.append(name)
        if name == fail_at and not args.get("dry_run"):
            raise AssertionError(f"{name} failed")
        if args.get("dry_run"):
            return {"phase": "preview"}
        if name == "ztb_create_ospf_config":
            return {"phase": "verified", "created_ids": created_ids}
        return {"phase": "unknown"}

    async def cleanup(created, network):
        cleaned.append((set(created), network))

    with pytest.raises(AssertionError):
        await live.ospf_cycle(call, cleanup, 7, "10.0.40.0/24", "ge2")
    return calls, cleaned


async def test_cleanup_runs_with_the_created_id_when_an_update_fails():
    calls, cleaned = await _fake("ztb_update_ospf_config", ["o-1"])
    assert cleaned == [({"o-1"}, "10.0.40.0/24")], calls


async def test_cleanup_runs_by_network_when_the_create_fails():
    _, cleaned = await _fake("ztb_create_ospf_config", [])
    assert cleaned == [(set(), "10.0.40.0/24")]


async def test_the_lab_delete_helper_refuses_ids_it_did_not_create(settings):
    with pytest.raises(AssertionError):
        await live._lab_delete_ospf_config(settings, 7, "eeeeeeee-0000-0000-0000-000000000001", set())


def test_lab_network_picks_a_single_interface_lan():
    lans = [
        {"interface": "ge2,ge3", "ip_range": "10.0.30.0", "prefix_length": 24},
        {"interface": "ge2", "ip_range": "10.0.40.0", "prefix_length": 24},
    ]
    assert live.lab_network(lans) == ("10.0.40.0/24", "ge2")
