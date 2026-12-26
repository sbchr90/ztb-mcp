"""Speed test: WAN-only, rate limit from the history, pending test, exact body."""

from datetime import UTC, datetime, timedelta

import pytest

from tests._write import call, other_writes, prompt, sent, tool_schemas
from tests.conftest import GW_ID

pytestmark = pytest.mark.usefixtures("no_retry_sleep")


def interfaces(history_hours=(), pending=None, state="up", kind="wan"):
    now = datetime.now(UTC)
    stats = {"isp_speedtest_history": {(now - timedelta(hours=h)).isoformat(): {} for h in history_hours}}
    if pending:
        stats["isp_speedtest_pending_at"] = pending
    return [
        {
            "gateway_id": GW_ID,
            "gateway_name": "gw-1",
            "interfaces": [
                {
                    "id": "iface-wan-1",
                    "name": "ge1",
                    "interface_type": kind,
                    "operational_state": state,
                    "if_stats": stats,
                },
                {"id": "iface-lan-1", "name": "ge2", "interface_type": "lan", "operational_state": "up"},
            ],
        }
    ]


async def run(settings, transport, name="ge1", **kw):
    args = {"gateway_id": GW_ID, "interface_name": name}
    return await call(settings, transport, "diagnostics", "ztb_run_speed_test", args, **kw)


async def test_speed_test_annotations(settings, transport):
    tool = (await tool_schemas(settings, transport, "diagnostics"))["ztb_run_speed_test"]
    assert tool.annotations.destructive_hint is False and tool.annotations.idempotent_hint is False


async def test_speed_test_triggers_on_a_wan_interface(settings, api, transport):
    api.get("/api/v2/Gateway/interfaces").respond(json=interfaces(history_hours=(1, 30)))
    write = api.post("/api/v3/Gateway/trigger-speed-test").respond(
        json={"statusCode": 200, "requestKey": "rk"}
    )
    others = other_writes(api)
    ask = prompt()
    out = (await run(settings, transport, elicitation=ask)).structured_content
    assert sent(write) == {"gateway_id": GW_ID, "interface_id": "iface-wan-1"}
    assert out["phase"] == "accepted" and not others.called
    assert "saturates" in ask.messages[0] and "1 ran in the last 24 h" in ask.messages[0]


@pytest.mark.parametrize(
    ("kw", "name", "blocker"),
    [
        ({"history_hours": (1, 2, 3, 4)}, "ge1", "4 speed tests ran"),
        ({"pending": "2026-12-26T10:00:00Z"}, "ge1", "already pending"),
        ({"state": "down"}, "ge1", "not up"),
        ({}, "ge2", "speed tests run on WAN"),
        ({}, "ge9", "no interface named"),
    ],
)
async def test_speed_test_blockers(settings, api, transport, kw, name, blocker):
    api.get("/api/v2/Gateway/interfaces").respond(json=interfaces(**kw))
    others = other_writes(api)
    out = (await run(settings, transport, name=name, elicitation=prompt())).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not others.called
