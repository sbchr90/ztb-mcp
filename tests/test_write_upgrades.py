"""EXPERIMENTAL cluster upgrade: readiness as blockers, no_change at target, stable plan, no resend.
Mocked here; one lab run so far (see the module docstring of tools/write/upgrades.py)."""

import httpx
import pytest

from tests._write import call, other_writes, prompt, sent, tool_schemas
from tests.test_tools_upgrades import GW_A, GW_B, mock_cluster, pair

pytestmark = pytest.mark.usefixtures("no_retry_sleep")
TARGET = "8.1.2+b5"
ARGS = {"cluster_id": 7, "target_version": TARGET}


async def run(settings, transport, args, **kw):
    return await call(settings, transport, "upgrades", "ztb_start_cluster_upgrade", args, **kw)


async def test_upgrade_tool_annotations(settings, transport):
    tools = await tool_schemas(settings, transport, "upgrades")
    assert set(tools) == {"ztb_start_cluster_upgrade"}
    tool = tools["ztb_start_cluster_upgrade"]
    assert tool.annotations.destructive_hint is True and tool.annotations.idempotent_hint is False
    assert "EXPERIMENTAL" in tool.description


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_ready_cluster_is_upgraded_after_confirmation(settings, api, transport, mode):
    mock_cluster(api, pair(), bgp="Established", tunnels=["Established"])
    write = api.post("/api/v2/cluster/upgrade").respond(
        json={"statusCode": 200, "message": "upgrade started", "requestKey": "rk-1"}
    )
    others = other_writes(api)
    dry = (await run(settings, transport, {**ARGS, "dry_run": True})).structured_content
    assert dry["phase"] == "preview", dry.get("blockers")
    ask = prompt()
    out = (
        await run(
            settings, transport, {**ARGS, "expected_plan_id": dry["plan_id"]}, elicitation=ask, mode=mode
        )
    ).structured_content
    assert sent(write) == {"cluster_id": 7, "desired_version": TARGET}
    assert write.call_count == 1 and not others.called
    assert out["phase"] == "accepted" and out["verify_with"]["tool"] == "ztb_get_upgrade_status"
    message = ask.messages[0]
    assert GW_A in message and GW_B in message and "8.0.0" in message and "master" in message
    assert "last_poll_updated" not in message  # no timestamps: the question must not change per round
    assert '"target_image": "absent"' in message  # the mocked gateways only carry their running image


async def test_any_failed_or_unknown_check_blocks(settings, api, transport):
    mock_cluster(api, pair(b={"health_color": "red"}), bgp="Established")
    others = other_writes(api)
    ask = prompt()
    out = (await run(settings, transport, ARGS, elicitation=ask)).structured_content
    assert out["phase"] == "blocked" and any("members_healthy is fail" in b for b in out["blockers"])
    mock_cluster(api, pair(), bgp="something new")
    unknown = (await run(settings, transport, ARGS, elicitation=ask)).structured_content
    assert unknown["phase"] == "blocked" and any(
        "bgp_established is unknown" in b for b in unknown["blockers"]
    )
    assert not ask.messages and not others.called


async def test_already_at_target_is_no_change(settings, api, transport):
    mock_cluster(api, pair(a={"running_version": TARGET}, b={"running_version": TARGET}))
    others = other_writes(api)
    out = (await run(settings, transport, ARGS, elicitation=prompt())).structured_content
    assert out["phase"] == "no_change" and not others.called


async def test_lost_response_is_not_resent(settings, api, transport):
    mock_cluster(api, pair())
    write = api.post("/api/v2/cluster/upgrade").mock(side_effect=httpx.ReadTimeout("lost"))
    result = await run(settings, transport, ARGS, elicitation=prompt())
    assert result.is_error and write.call_count == 1
    assert "ztb_get_upgrade_status" in result.content[0].text


async def test_disabled_bgp_peers_do_not_block(settings, api, transport):
    mock_cluster(api, pair(), bgp="Idle", peers=(False,))
    others = other_writes(api)
    out = (await run(settings, transport, {**ARGS, "dry_run": True})).structured_content
    assert out["phase"] == "preview", out.get("blockers")
    assert not others.called
