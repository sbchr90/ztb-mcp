"""Triage write tools: exact requests, lookups, and which ones ask for confirmation."""

import json
import re

import pytest
from mcp import Client
from mcp.types import ElicitResult

from ztb_mcp.server import build_server
from ztb_mcp.tools.write import resolve

ALARMS = {"result": {"alarms": [{"alarm_id": 7, "severity": "critical", "site_name": "branch-1"}]}}
COMPROMISED = {"result": {"rows": [{"id": "abc123", "attack_type": "port scan", "site_name": "branch-1"}]}}
POLICY_REC = {"result": {"id": 5, "display_name": "block telnet", "status": "pending"}}
GROUP_REC = {"result": {"id": 9, "group_name": "printers", "status": "pending"}}


@pytest.fixture
def run(settings, transport):
    """Call a triage tool, confirming any prompt; returns (result, prompts shown)."""

    async def _run(name: str, args: dict):
        prompts: list[str] = []

        async def confirm(_context, params):
            prompts.append(params.message)
            return ElicitResult(action="accept", content={"confirm": True})

        server = build_server(settings, http_transport=transport, write_tools=resolve("triage"))
        async with Client(server, elicitation_callback=confirm) as client:
            return await client.call_tool(name, args), prompts

    return _run


def body(route) -> dict:
    return json.loads(route.calls[0].request.content)


@pytest.mark.parametrize(
    ("tool", "method", "path", "prompted"),
    [
        ("ztb_acknowledge_alarms", "PATCH", "/api/v2/alarm/bulkAcknowledge", False),
        ("ztb_ignore_alarms", "DELETE", "/api/v2/alarm/bulkIgnore", True),
    ],
)
async def test_alarm_tools(api, run, tool, method, path, prompted):
    api.get("/api/v2/alarm").respond(json=ALARMS)
    write = api.route(method=method, path=path).respond(json={"statusCode": 200})
    result, prompts = await run(tool, {"alarm_ids": [7, 7]})
    assert result.structured_content["status"] == "applied"
    sent = body(write)
    assert sent["ids"] == [7]  # de-duplicated
    assert sent["action_taken_user"] == "ztb-mcp"
    assert re.fullmatch(r"\d\d/\d\d/\d{4} \d\d:\d\d", sent["action_taken_time"])  # ZTB's format
    assert bool(prompts) is prompted


async def test_acknowledge_only_looks_at_active_alarms(api, run):
    lookup = api.get("/api/v2/alarm").respond(json={"result": {"alarms": []}})
    result, _ = await run("ztb_acknowledge_alarms", {"alarm_ids": [7]})
    assert result.is_error
    assert {c.request.url.params["tab"] for c in lookup.calls} == {"active"}


async def test_ignore_also_finds_acknowledged_alarms(api, run):
    api.get("/api/v2/alarm", params={"tab": "active"}).respond(json={"result": {"alarms": []}})
    api.get("/api/v2/alarm", params={"tab": "acknowledged"}).respond(json=ALARMS)
    api.delete("/api/v2/alarm/bulkIgnore").respond(json={"statusCode": 200})
    result, prompts = await run("ztb_ignore_alarms", {"alarm_ids": [7]})
    assert result.structured_content["status"] == "applied"
    assert '"state": "acknowledged"' in prompts[0]


@pytest.mark.parametrize(
    ("tool", "method", "path", "prompted"),
    [
        ("ztb_acknowledge_compromised_devices", "PATCH", "/api/v2/compromised-device/bulkAcknowledge", False),
        ("ztb_ignore_compromised_devices", "DELETE", "/api/v2/compromised-device/bulkIgnore", True),
    ],
)
async def test_compromised_device_tools(api, run, tool, method, path, prompted):
    api.get("/api/v2/compromised-device/get/Active").respond(json=COMPROMISED)
    write = api.route(method=method, path=path).respond(json={"statusCode": 200})
    result, prompts = await run(tool, {"ids": ["abc123"]})
    assert result.structured_content["status"] == "applied"
    assert body(write)["ids"] == ["abc123"]
    assert bool(prompts) is prompted


async def test_compromised_ids_are_validated(run):
    result, _ = await run("ztb_ignore_compromised_devices", {"ids": ["../../api-key-auth/list"]})
    assert result.is_error


@pytest.mark.parametrize(
    ("tool", "path", "extra", "expected_body", "prompted"),
    [
        ("ztb_approve_policy_recommendations", "/bulk/approve", {}, {"ids": [5]}, True),
        ("ztb_reject_policy_recommendations", "/bulk/reject", {}, {"ids": [5]}, True),
        ("ztb_snooze_policy_recommendations", "/bulk/snooze", {"days": 14}, {"ids": [5], "days": 14}, False),
    ],
)
async def test_policy_recommendation_tools(api, run, tool, path, extra, expected_body, prompted):
    api.get("/api/v3/recommendations/policies/5").respond(json=POLICY_REC)
    write = api.post("/api/v3/recommendations/policies" + path).respond(json={"result": "ok"})
    result, prompts = await run(tool, {"recommendation_ids": [5], **extra})
    assert result.structured_content["status"] == "applied"
    assert body(write) == expected_body
    assert bool(prompts) is prompted
    if prompts:
        assert "block telnet" in prompts[0]


async def test_snooze_days_are_bounded(run):
    result, _ = await run("ztb_snooze_policy_recommendations", {"recommendation_ids": [5], "days": 9999})
    assert result.is_error


async def test_unknown_recommendation_gives_a_hint(api, run):
    api.get("/api/v3/recommendations/policies/5").respond(404, json={"message": "not found"})
    write = api.post("/api/v3/recommendations/policies/bulk/approve").respond(json={})
    result, _ = await run("ztb_approve_policy_recommendations", {"recommendation_ids": [5]})
    assert result.is_error
    assert "ztb_list_policy_recommendations" in result.content[0].text
    assert not write.called


@pytest.mark.parametrize("verb", ["approve", "reject"])
async def test_group_recommendation_tools(api, run, verb):
    api.get("/api/v3/recommendations/groups/9").respond(json=GROUP_REC)
    write = api.post(f"/api/v3/recommendations/groups/9/{verb}").respond(json={"result": "ok"})
    result, prompts = await run(f"ztb_{verb}_group_recommendation", {"recommendation_id": 9})
    assert result.structured_content["status"] == "applied"
    assert write.call_count == 1
    assert "printers" in prompts[0]
