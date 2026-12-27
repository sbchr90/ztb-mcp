"""HA switchover: preconditions, preview, polling read-back."""

from datetime import UTC, datetime, timedelta

import httpx
import pytest

from tests._write import call, other_writes, prompt, sent, tool_schemas
from tests.test_tools_upgrades import GW_A, GW_B, member, mock_cluster, pair
from ztb_mcp.tools.write import recovery

pytestmark = pytest.mark.usefixtures("no_retry_sleep")


@pytest.fixture
def waits(monkeypatch):
    """The read-back's polling delays, recorded instead of slept. Test hooks run per wait."""
    seen: list[float] = []
    hooks: dict[int, object] = {}

    async def fake_sleep(seconds):
        seen.append(seconds)
        if len(seen) in hooks:
            hooks[len(seen)]()

    monkeypatch.setattr("ztb_mcp.tools.write.recovery.sleep", fake_sleep)
    return seen, hooks


async def run(settings, transport, **kw):
    return await call(settings, transport, "recovery", "ztb_switchover_ha", {"cluster_id": 7}, **kw)


async def test_switchover_annotations(settings, transport):
    tools = await tool_schemas(settings, transport, "recovery")
    tool = tools["ztb_switchover_ha"]
    assert tool.annotations.destructive_hint is True and tool.annotations.idempotent_hint is False


async def test_switchover_swaps_roles_and_verifies(settings, api, transport):
    mock_cluster(api, pair())
    swapped = [member(GW_A, "backup", "standby"), member(GW_B, "master", "active")]

    def switch(request):
        api.get("/api/v2/Gateway/").respond(json={"result": {"count": 2, "rows": swapped}})
        for m in swapped:
            api.get(f"/api/v3/Gateway/id/{m['gateway_id']}").respond(json={"result": m})
        return httpx.Response(200, json={"statusCode": 200, "requestKey": "rk-2"})

    write = api.post("/api/v2/cluster/initiateSwitchover").mock(side_effect=switch)
    others = other_writes(api)
    ask = prompt()
    out = (await run(settings, transport, elicitation=ask)).structured_content
    assert sent(write) == {"cluster_id": 7} and write.call_count == 1 and not others.called
    assert out["phase"] == "verified"
    assert f"gw-master ({GW_A}) master -> backup" in ask.messages[0]


async def test_switchover_polls_until_the_roles_swap(settings, api, transport, waits):
    mock_cluster(api, pair())
    write = api.post("/api/v2/cluster/initiateSwitchover").respond(json={"statusCode": 200})
    seen, hooks = waits
    hooks[2] = lambda: mock_cluster(
        api, [member(GW_A, "backup", "standby"), member(GW_B, "master", "active")]
    )
    out = (await run(settings, transport, elicitation=prompt())).structured_content
    assert out["phase"] == "verified" and write.call_count == 1
    assert out["evidence"]["reads"] == 3 and seen == [recovery.VERIFY_INTERVAL] * 2


async def test_switchover_not_yet_swapped_stays_accepted(settings, api, transport, waits):
    mock_cluster(api, pair())
    write = api.post("/api/v2/cluster/initiateSwitchover").respond(json={"statusCode": 200})
    out = (await run(settings, transport, elicitation=prompt())).structured_content
    assert out["phase"] == "accepted" and out["verify_with"]["tool"] == "ztb_get_ha_status"
    assert write.call_count == 1 and len(waits[0]) == recovery.VERIFY_READS - 1


@pytest.mark.parametrize(
    ("members", "blocker"),
    [
        ([member(GW_A, "master", "standalone")], "exactly 2 members"),
        (pair(b={"vrrp_state": "master"}), "one master and one backup"),
        (pair(b={"health_color": "yellow"}), "not green"),
        (pair(a={"operational_state": "preactivate"}), "not active or standby"),
        (pair(b={"desired_version": "9.0.0"}), "version change pending"),
        (
            pair(b={"last_poll_updated": (datetime.now(UTC) - timedelta(hours=2)).isoformat()}),
            "polled recently",
        ),
    ],
)
async def test_switchover_blockers(settings, api, transport, members, blocker):
    mock_cluster(api, members)
    others = other_writes(api)
    ask = prompt()
    out = (await run(settings, transport, elicitation=ask)).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not ask.messages and not others.called
