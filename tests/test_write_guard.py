"""Guard v2: plan identity, blockers, no-change, drift, tenant binding, lost responses, steps.

The rule for every test here: anything short of a confirmed, unblocked plan sends zero writes.
"""

import dataclasses
import json
from types import SimpleNamespace
from typing import Annotated

import httpx
import pytest
from mcp import Client
from mcp.server.elicitation import AcceptedElicitation
from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.resolve import Resolve
from mcp.types import ElicitResult

from tests.conftest import make_jwt
from ztb_mcp.client import ZTBClient
from ztb_mcp.denylist import forbidden
from ztb_mcp.server import build_server
from ztb_mcp.tools._common import AppContext
from ztb_mcp.tools.write import _guard, resolve
from ztb_mcp.tools.write._guard import (
    _NOT_ASKED,
    Approval,
    Check,
    DryRun,
    ExpectedPlanId,
    Plan,
    Step,
    Verification,
    WriteOptions,
    WriteResult,
    execute,
    freshness_check,
    scope_checks,
    strip_volatile,
    tenant_of,
)
from ztb_mcp.tools.write._merge import Patch, UpdateContract, merge_update

ALARM = {"alarm_id": 7, "severity": "critical", "service": "Network", "site_name": "branch-1", "count": 3}


def alarms(*rows):
    return {"result": {"alarms": list(rows), "totalAlarmsCount": len(rows)}}


def confirm_all():
    async def callback(_context, params):
        callback.messages.append(params.message)
        return ElicitResult(action="accept", content={"confirm": True})

    callback.messages = []
    return callback


async def call(settings, transport, name, args, *, elicitation=None, mode="auto"):
    server = build_server(settings, http_transport=transport, write_tools=resolve("triage"))
    async with Client(server, elicitation_callback=elicitation, mode=mode) as client:
        return await client.call_tool(name, args)


# ---- plan identity ------------------------------------------------------------------------------


async def test_dry_run_returns_plan_id_and_identity_fields(settings, api, transport):
    api.get("/api/v2/alarm").respond(json=alarms(ALARM))
    write = api.delete("/api/v2/alarm/bulkIgnore").respond(json={})
    out = (
        await call(settings, transport, "ztb_ignore_alarms", {"alarm_ids": [7], "dry_run": True})
    ).structured_content
    assert out["status"] == "dry_run" and out["phase"] == "preview"
    assert out["plan_id"].startswith("p_") and len(out["plan_id"]) == 26
    assert out["tenant_ref"].startswith("t_") and out["operation_id"].startswith("op_")
    assert out["targets"] == [7] and out["mode"] == "immediate"
    assert out["verify_with"]["tool"] == "ztb_list_alarms"
    assert not write.called


async def test_plan_id_ignores_volatile_values_but_not_real_changes(settings, api, transport):
    route = api.get("/api/v2/alarm")
    ids = []
    for alarm in (ALARM, {**ALARM, "count": 99}, {**ALARM, "severity": "warning"}):
        route.respond(json=alarms(alarm))
        out = await call(settings, transport, "ztb_ignore_alarms", {"alarm_ids": [7], "dry_run": True})
        ids.append(out.structured_content["plan_id"])
    assert ids[0] == ids[1]  # an occurrence counter is not drift
    assert ids[0] != ids[2]  # a changed severity is


def test_strip_volatile():
    assert strip_volatile([{"id": 1, "count": 2, "last_seen": "x", "rx_bytes": 5, "name": "a"}]) == [
        {"id": 1, "name": "a"}
    ]


# ---- expected_plan_id ---------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_expected_plan_id_matching_applies(settings, api, transport, mode):
    api.get("/api/v2/alarm").respond(json=alarms(ALARM))
    write = api.delete("/api/v2/alarm/bulkIgnore").respond(json={})
    plan_id = (
        await call(settings, transport, "ztb_ignore_alarms", {"alarm_ids": [7], "dry_run": True})
    ).structured_content["plan_id"]
    prompt = confirm_all()
    out = await call(
        settings,
        transport,
        "ztb_ignore_alarms",
        {"alarm_ids": [7], "expected_plan_id": plan_id},
        elicitation=prompt,
        mode=mode,
    )
    assert out.structured_content["status"] == "applied"
    assert out.structured_content["plan_id"] == plan_id
    assert plan_id in prompt.messages[0]  # the user confirms this exact plan
    assert write.call_count == 1


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_stale_expected_plan_id_blocks_without_asking(settings, api, transport, mode):
    route = api.get("/api/v2/alarm").respond(json=alarms(ALARM))
    write = api.delete("/api/v2/alarm/bulkIgnore").respond(json={})
    plan_id = (
        await call(settings, transport, "ztb_ignore_alarms", {"alarm_ids": [7], "dry_run": True})
    ).structured_content["plan_id"]
    route.respond(json=alarms({**ALARM, "severity": "warning"}))  # someone changed it meanwhile
    prompt = confirm_all()
    out = (
        await call(
            settings,
            transport,
            "ztb_ignore_alarms",
            {"alarm_ids": [7], "expected_plan_id": plan_id},
            elicitation=prompt,
            mode=mode,
        )
    ).structured_content
    assert out["status"] == "cancelled" and out["phase"] == "blocked"
    assert any(plan_id in b for b in out["blockers"])
    assert not prompt.messages
    assert not write.called


async def test_expected_plan_id_is_validated(settings, api, transport):
    write = api.patch("/api/v2/alarm/bulkAcknowledge").respond(json={})
    result = await call(
        settings, transport, "ztb_acknowledge_alarms", {"alarm_ids": [7], "expected_plan_id": "nope"}
    )
    assert result.is_error and not write.called


# ---- drift after confirmation, tenant binding, unknown arguments --------------------------------


@pytest.mark.parametrize(("mode", "reads_before_change"), [("legacy", 1), ("auto", 2)])
async def test_state_change_while_confirming_blocks(settings, api, transport, mode, reads_before_change):
    seen = []

    def lookup(request):
        seen.append(1)
        alarm = ALARM if len(seen) <= reads_before_change else {**ALARM, "severity": "warning"}
        return httpx.Response(200, json=alarms(alarm))

    api.get("/api/v2/alarm").mock(side_effect=lookup)
    write = api.delete("/api/v2/alarm/bulkIgnore").respond(json={})
    prompt = confirm_all()
    out = (
        await call(
            settings, transport, "ztb_ignore_alarms", {"alarm_ids": [7]}, elicitation=prompt, mode=mode
        )
    ).structured_content
    assert len(prompt.messages) == 1  # the user said yes ...
    assert out["phase"] == "blocked" and "while the user was confirming" in out["blockers"][0]
    assert not write.called  # ... but the re-read after the yes saw a different state


async def test_tenant_mismatch_blocks_the_write(settings, api, transport):
    logins = []

    def login(request):
        logins.append(1)
        customer = "1001" if len(logins) <= 2 else "2002"  # the key now belongs to another tenant
        token = make_jwt(exp_in=10, claims={"customer_id": customer})  # expiring: every call logs in
        return httpx.Response(200, json={"result": {"delegate_token": token, "customer_name": "Acme"}})

    api["login"].mock(side_effect=login)
    api.get("/api/v2/alarm").respond(json=alarms(ALARM))
    write = api.patch("/api/v2/alarm/bulkAcknowledge").respond(json={})
    out = (await call(settings, transport, "ztb_acknowledge_alarms", {"alarm_ids": [7]})).structured_content
    assert out["phase"] == "blocked"
    assert any("different tenant" in b for b in out["blockers"])
    assert not write.called


@pytest.mark.parametrize("extra", [{"dryrun": True}, {"confirm": True}, {"alarm_id": 7}])
async def test_unknown_arguments_are_rejected(settings, api, transport, extra):
    api.get("/api/v2/alarm").respond(json=alarms(ALARM))
    write = api.patch("/api/v2/alarm/bulkAcknowledge").respond(json={})
    result = await call(settings, transport, "ztb_acknowledge_alarms", {"alarm_ids": [7], **extra})
    assert result.is_error and "Unknown argument" in result.content[0].text
    assert not write.called


# ---- oversized confirmations --------------------------------------------------------------------


@pytest.mark.parametrize("dry_run", [True, False])
async def test_oversized_confirmation_blocks_instead_of_truncating(
    settings, api, transport, monkeypatch, dry_run
):
    monkeypatch.setattr(_guard, "MAX_PROMPT_CHARS", 200)
    api.get("/api/v2/alarm").respond(json=alarms(ALARM))
    write = api.delete("/api/v2/alarm/bulkIgnore").respond(json={})
    prompt = confirm_all()
    out = (
        await call(
            settings,
            transport,
            "ztb_ignore_alarms",
            {"alarm_ids": [7], "dry_run": dry_run},
            elicitation=prompt,
        )
    ).structured_content
    assert out["phase"] == "blocked" and out["status"] == ("dry_run" if dry_run else "cancelled")
    assert any("smaller calls" in b for b in out["blockers"])
    assert not prompt.messages and not write.called


async def test_a_full_batch_of_100_alarms_fits_one_confirmation(settings, api, transport):
    rows = [{**ALARM, "alarm_id": i, "description": "x" * 500} for i in range(1, 101)]
    api.get("/api/v2/alarm").respond(json=alarms(*rows))
    write = api.delete("/api/v2/alarm/bulkIgnore").respond(json={})
    prompt = confirm_all()
    out = await call(
        settings, transport, "ztb_ignore_alarms", {"alarm_ids": list(range(1, 101))}, elicitation=prompt
    )
    assert out.structured_content["status"] == "applied"
    (message,) = prompt.messages
    assert all(f'"alarm_id": {i},' in message for i in range(1, 101))  # every target is shown
    assert "truncated" not in message
    assert write.call_count == 1


# ---- lost responses: read back, never resend ------------------------------------------------------


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_lost_response_is_read_back_and_not_resent(settings, api, transport, mode):
    active = api.get("/api/v2/alarm", params={"tab": "active"}).mock(
        side_effect=[httpx.Response(200, json=alarms(ALARM)), httpx.Response(200, json=alarms())]
    )
    api.get("/api/v2/alarm", params={"tab": "acknowledged"}).respond(json=alarms(ALARM))
    write = api.patch("/api/v2/alarm/bulkAcknowledge").mock(side_effect=httpx.ReadTimeout("lost"))
    out = (
        await call(settings, transport, "ztb_acknowledge_alarms", {"alarm_ids": [7]}, mode=mode)
    ).structured_content
    assert write.call_count == 1  # never sent twice
    assert active.call_count == 2  # plan + read-back
    assert out["status"] == "applied" and out["phase"] == "verified"
    assert out["results"] == [{"id": 7, "phase": "verified", "state": "acknowledged"}]


async def test_lost_response_with_unchanged_state_is_reported_as_not_applied(settings, api, transport):
    api.get("/api/v2/alarm", params={"tab": "active"}).respond(json=alarms(ALARM))
    api.get("/api/v2/alarm", params={"tab": "acknowledged"}).respond(json=alarms())
    write = api.patch("/api/v2/alarm/bulkAcknowledge").respond(504)
    result = await call(settings, transport, "ztb_acknowledge_alarms", {"alarm_ids": [7]})
    assert result.is_error
    text = result.content[0].text
    assert "not applied" in text and "phase failed" in text and "op_" in text
    assert write.call_count == 1


async def test_lost_response_without_read_back_is_unknown(settings, api, transport):
    api.get("/api/v2/compromised-device/get/Active").respond(json={"result": {"rows": [{"id": "abc123"}]}})
    write = api.patch("/api/v2/compromised-device/bulkAcknowledge").mock(
        side_effect=httpx.ReadTimeout("lost")
    )
    result = await call(settings, transport, "ztb_acknowledge_compromised_devices", {"ids": ["abc123"]})
    assert result.is_error
    text = result.content[0].text
    assert "phase unknown" in text and "ztb_list_compromised_devices" in text and "not resent" in text
    assert write.call_count == 1


# ---- execute() directly, with plans no tool builds yet -------------------------------------------


def fake_ctx(client, arguments=None):
    request = SimpleNamespace(
        lifespan_context=AppContext(client=client), params={"arguments": arguments or {}}
    )
    return SimpleNamespace(request_context=request)


OPTIONS = WriteOptions(enabled=frozenset())
NO_PROMPT = Approval(AcceptedElicitation.model_construct(data=_NOT_ASKED))


async def tenant(client):
    await client.login()
    return client.tenant_ref


def put_plan(client_tenant, **extra):
    base = {
        "tool": "ztb_test_update",
        "action": "update thing 1",
        "method": "PUT",
        "path": "/api/v2/thing/1",
        "current": {"id": 1, "name": "old"},
        "body": {"name": "new"},
        "targets": [1],
        "confirm": False,
        "tenant_ref": client_tenant,
    }
    return Plan(**(base | extra))


async def test_put_with_lost_response_reads_back_once_and_never_resends(settings, api):
    write = api.put("/api/v2/thing/1").mock(side_effect=httpx.ReadTimeout("lost"))
    read = api.get("/api/v2/thing/1").respond(json={"result": {"id": 1, "name": "new"}})

    async def verify(ctx, plan):
        body = await ctx.request_context.lifespan_context.client.get("/api/v2/thing/1")
        name = body["result"]["name"]
        return Verification("verified" if name == "new" else "failed", {"name": name})

    async with ZTBClient(settings) as client:
        plan = put_plan(await tenant(client), verify=verify)  # safe_to_repeat defaults to False
        out = await execute(fake_ctx(client), OPTIONS, plan, NO_PROMPT, False)
    assert write.call_count == 1 and read.call_count == 1
    assert out["status"] == "applied" and out["phase"] == "verified"
    assert out["evidence"] == {"name": "new"}


@pytest.mark.parametrize("ignorable", [True, False])
async def test_ok_reply_with_unchanged_state(settings, api, ignorable):
    """A 200 whose read-back shows nothing stored is an error only for plans that say ZTB may
    ignore the request; otherwise it stays "accepted" (an asynchronous effect may still come)."""
    write = api.put("/api/v2/thing/1").respond(json={"statusCode": 200})

    async def verify(ctx, plan):
        return Verification("failed", {"name": "old"})

    async with ZTBClient(settings) as client:
        plan = put_plan(await tenant(client), verify=verify, ok_may_be_ignored=ignorable)
        if ignorable:
            with pytest.raises(
                ToolError, match="answered OK, but a fresh read shows the change was not applied"
            ):
                await execute(fake_ctx(client), OPTIONS, plan, NO_PROMPT, False)
        else:
            out = await execute(fake_ctx(client), OPTIONS, plan, NO_PROMPT, False)
            assert out["status"] == "applied" and out["phase"] == "accepted"
    assert write.call_count == 1  # never resent


async def test_verify_with_a_response_keyword_gets_the_write_response(settings, api):
    api.put("/api/v2/thing/1").respond(json={"result": [{"id": 1, "is_error": True}]})
    lost = api.put("/api/v2/thing/2").mock(side_effect=httpx.ReadTimeout("lost"))
    seen = []

    async def verify(ctx, plan, response=None):
        seen.append(response)
        return Verification("verified", {"name": "new"})

    async with ZTBClient(settings) as client:
        await execute(
            fake_ctx(client), OPTIONS, put_plan(await tenant(client), verify=verify), NO_PROMPT, False
        )
        lost_plan = put_plan(await tenant(client), verify=verify, path="/api/v2/thing/2")
        await execute(fake_ctx(client), OPTIONS, lost_plan, NO_PROMPT, False)
    assert seen == [{"result": [{"id": 1, "is_error": True}]}, None] and lost.call_count == 1


async def test_read_back_message_reaches_the_result(settings, api):
    api.put("/api/v2/thing/1").respond(json={"statusCode": 200})

    async def verify(ctx, plan):
        return Verification("verified", {"name": "new"}, message="the stored key was cleared")

    async with ZTBClient(settings) as client:
        out = await execute(
            fake_ctx(client), OPTIONS, put_plan(await tenant(client), verify=verify), NO_PROMPT, False
        )
    assert out["phase"] == "verified" and out["message"] == "the stored key was cleared"


@pytest.mark.parametrize(
    "extra",
    [
        {"no_change": True},
        {"blockers": ("the group is still referenced by 2 policies",)},
        {"checks": (Check("gateway telemetry fresh", False, True, "stale"),)},
        {"tenant_ref": None},
        {"path": "/api/v3/settings"},
        {"method": "DELETE", "path": "/api/v2/groups"},
        {"steps": (Step("DELETE", "/api/v2/group-policy-rules"),)},
    ],
)
@pytest.mark.parametrize("dry_run", [True, False])
async def test_blocked_and_no_change_plans_send_nothing(settings, api, extra, dry_run):
    writes = api.route(method__in=["POST", "PUT", "PATCH", "DELETE"], path__regex=r"^/api/v[23]/(?!api-key)")
    writes.respond(json={})
    async with ZTBClient(settings) as client:
        plan = dataclasses.replace(put_plan(await tenant(client)), **extra)
        out = await execute(fake_ctx(client), OPTIONS, plan, NO_PROMPT, dry_run)
    assert out["phase"] == ("no_change" if "no_change" in extra else "blocked")
    assert out["status"] == ("dry_run" if dry_run else "cancelled")
    assert not writes.called


async def test_unconfirmed_plan_sends_nothing(settings, api):
    write = api.put("/api/v2/thing/1").respond(json={})
    async with ZTBClient(settings) as client:
        plan = put_plan(await tenant(client), confirm=True)  # needs a "yes" that never came
        out = await execute(fake_ctx(client), OPTIONS, plan, NO_PROMPT, False)
    assert out["status"] == "cancelled" and out["phase"] == "cancelled"
    assert not write.called


async def test_steps_stop_at_the_first_failure_and_report_created_ids(settings, api):
    first = api.post("/api/v2/things").respond(json={"result": {"id": 41}})
    second = api.post("/api/v2/things/41/rules").respond(400, json={"message": "bad rule"})
    third = api.post("/api/v2/things/41/enable").respond(json={})
    async with ZTBClient(settings) as client:
        plan = put_plan(
            await tenant(client),
            method="POST",
            path="/api/v2/things",
            steps=(
                Step(
                    "POST",
                    "/api/v2/things",
                    {"name": "x"},
                    label="create",
                    created_id=lambda r: r["result"]["id"],
                ),
                Step("POST", "/api/v2/things/41/rules", {"rule": 1}, label="add rule"),
                Step("POST", "/api/v2/things/41/enable", label="enable"),
            ),
            recovery=("delete thing 41",),
        )
        out = await execute(fake_ctx(client), OPTIONS, plan, NO_PROMPT, False)
    assert out["status"] == "applied" and out["phase"] == "partial"
    assert out["created_ids"] == [41]
    assert [r["phase"] for r in out["results"]] == ["accepted", "failed"]
    assert out["recovery"] == ["delete thing 41"]
    assert first.call_count == 1 and second.call_count == 1 and not third.called


async def test_safe_to_repeat_plan_retries_a_502(settings, api, monkeypatch):
    async def no_sleep(_s):
        return None

    monkeypatch.setattr("ztb_mcp.client.asyncio.sleep", no_sleep)
    write = api.put("/api/v2/thing/1").mock(side_effect=[httpx.Response(502), httpx.Response(200, json={})])
    async with ZTBClient(settings) as client:
        plan = put_plan(await tenant(client), safe_to_repeat=True)
        out = await execute(fake_ctx(client), OPTIONS, plan, NO_PROMPT, False)
    assert out["phase"] == "accepted" and write.call_count == 2


async def test_update_results_show_the_diff_not_the_body(settings, api):
    write = api.put("/api/v2/thing/1").respond(json={"result": {"password": "stored-secret"}})
    async with ZTBClient(settings) as client:
        plan = put_plan(
            await tenant(client),
            body={"name": "new", "password": "stored-secret"},
            diff=({"field": "name", "before": "old", "after": "new"},),
            show_body=False,
        )
        out = await execute(fake_ctx(client), OPTIONS, plan, NO_PROMPT, False)
    assert json.loads(write.calls[0].request.content)["password"] == "stored-secret"  # sent back unchanged
    assert "body" not in out["request"]
    assert out["diff"] == [{"field": "name", "before": "old", "after": "new"}]
    assert "stored-secret" not in json.dumps(out)


# ---- checks -------------------------------------------------------------------------------------


def test_freshness_check():
    assert freshness_check("poll", "2000-01-01T00:00:00Z", 900).passed is False
    assert freshness_check("poll", None, 900).passed is False
    assert freshness_check("poll", _guard.now_iso(), 900).passed is True


async def test_scope_checks(settings, api):
    site = "11111111-1111-1111-1111-111111111111"
    api.get("/api/v2/Site/").respond(
        json={
            "result": {
                "count": 1,
                "rows": [{"id": site, "name": "branch-1", "clusters": [{"cluster_id": 7}]}],
            }
        }
    )
    async with ZTBClient(settings) as client:
        ctx = fake_ctx(client)
        assert all(c.passed for c in await scope_checks(ctx, site_id=site, cluster_id=7))
        assert not all(c.passed for c in await scope_checks(ctx, site_id=site, cluster_id=8))
        other = "22222222-2222-2222-2222-222222222222"
        assert not all(c.passed for c in await scope_checks(ctx, site_id=other, cluster_id=7))
        assert not all(c.passed for c in await scope_checks(ctx, site_id=other))


# ---- denylist -------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("DELETE", "/api/v2/groups"),
        ("DELETE", "/api/v2/group-policy-rules"),
        ("DELETE", "/api/v3/access/group-policy-rules"),
        ("DELETE", "/api/v2/group-policies"),
        ("DELETE", "/api/v2/group-policies/bulk"),
        ("DELETE", "/api/v3/Staticroute/config/7"),
        ("POST", "/api/v2/group-policies/removeunusedgroups"),
        ("POST", "/api/v2/group-policies/import"),
        ("POST", "/api/v2/group-policies/site-1/clearhitcount"),
        ("PUT", "/api/v3/settings"),
        ("PUT", "/api/v2/cluster/7/secure-dns"),
        ("PUT", "/api/v2/group-membership"),
        ("GET", "/api/v2/ClusterGateway/get"),
        ("GET", "/api/v3/pub/tenants"),
        ("POST", "/api/v3/Bgp/bgpstatusall"),
        ("POST", "/api/v3/Bgp/bgpstatus"),  # gateways report BGP state (deprecated)
        ("POST", "/api/v3/vrrp/vrrpstatus"),
        ("PUT", "/api/v2/Gateway/updateVrrpState/1"),
        ("POST", "/api/v2/cluster/ipsec-status"),
        ("POST", "/api/v2/cluster/execute-cmd"),
        ("POST", "/api/v2/troubleshoot/publish"),
        ("POST", "/api/v2/cluster/bulk-update-tenants-releases"),
        ("POST", "/api/v3/settings/gwimages/8.1/files"),
        ("PATCH", "/api/v2/alarm/bulkAcknowledgeAll"),
        ("POST", "/api/v3/api-key-auth/list"),
        ("PATCH", "/api/v2/groups/name/web-servers"),
        ("DELETE", "/api/v2/groups/name/web-servers"),
        ("PUT", "/api/v2/group-policies/name/allow-web"),
        ("DELETE", "/api/v2/group-policies/name/allow-web"),
        ("DELETE", "/api/v3/templates/tpl-1/policies"),
        ("PUT", "/api/v2/integrations/global/private-dns-servers"),
        ("DELETE", "/api/v3/Bgp/peer-1"),  # deprecated (HTTP 500)
        ("DELETE", "/api/v3/Bgp/peer-1/"),
        ("POST", "/api/v2/cluster/restore"),
        ("POST", "/api/v2/Gateway/upgrade"),
        ("POST", "/api/v2/cluster/download"),
        ("POST", "/api/v2/Gateway/sw_image_update/id/gw-1"),
        ("POST", "/api/v3/vrrp/initiateFailOpen/7"),
        ("PATCH", "/api/v2/Network/enforcement"),
        ("POST", "/api/v2/Network/state-transition/next/net-1"),
        ("POST", "/api/v2/Network/state-transition/cancel/net-1"),
        ("DELETE", "/api/v3/Ospf/config/7"),
        ("POST", "/api/v3/access/importexport/upload/staticroutes"),
        ("DELETE", "/api/v3/device"),
        ("PATCH", "/api/v3/device"),
        ("PATCH", "/api/v2/devices/11111111-1111-1111-1111-111111111111"),
        ("DELETE", "/api/v2/device-attributes"),
        ("POST", "/api/v3/device/upload/assets-csv"),
        ("POST", "/api/v3/device/validate/assets-csv"),
        ("PUT", "/api/v2/groups/quarantine-mac"),
        ("POST", "/api/v2/group-policies/device-protection/policies"),
        ("POST", "/api/v2/device-attributes"),
        ("PUT", "/api/v2/device-attributes/device_ip/10.0.0.1"),
        ("DELETE", "/api/v2/device-attributes/device_ip/10.0.0.1"),
        ("POST", "/api/v3/device"),
        ("PATCH", "/api/v3/settings/nsg/channels/11111111-1111-1111-1111-111111111111/devices"),
        ("PUT", "/api/v3/settings/nsg/channels/11111111-1111-1111-1111-111111111111"),
        ("DELETE", "/api/v3/settings/nsg/channels/11111111-1111-1111-1111-111111111111"),
        ("POST", "/api/v3/pbr/interface-monitoring/status"),
        ("POST", "/api/v2/compromised-device/insert"),
        ("POST", "/api/v2/scanned-devices"),
        # repeated slashes are collapsed before matching
        ("PATCH", "/api/v3//device"),
        ("DELETE", "//api//v2//groups"),
        ("PATCH", "/api/v3/device//"),
        ("DELETE", "/api/v2/Gateway/interface/11111111-2222-3333-4444-555555555555"),
        ("POST", "/api/v2/Gateway/interfaces"),
    ],
)
def test_denylisted_requests(method, path):
    assert forbidden(method, path)


@pytest.mark.parametrize(
    ("method", "path"),
    [
        ("DELETE", "/api/v2/groups/5"),
        ("PUT", "/api/v2/group-policy-rules/5"),
        ("DELETE", "/api/v2/alarm/bulkIgnore"),
        ("PATCH", "/api/v2/alarm/bulkAcknowledge"),
        ("POST", "/api/v2/group-policies/resequence"),
        ("PUT", "/api/v2/cluster/ntp-servers/7"),
        ("GET", "/api/v2/groups/name/web-servers"),  # a lookup, not a write
        ("PATCH", "/api/v2/groups/5"),
        ("POST", "/api/v2/groups"),
        ("POST", "/api/v2/group-policies"),
        ("DELETE", "/api/v2/group-policies/5"),
        ("POST", "/api/v2/group-policy-rules"),
        ("POST", "/api/v2/cluster/ntp-servers"),
        ("PUT", "/api/v2/Site/11111111-1111-1111-1111-111111111111"),
        ("PUT", "/api/v2/Network/update/net-1"),
        ("POST", "/api/v2/Network/reserveIPByNetwork/net-1"),
        ("PUT", "/api/v3/pbr/interface-monitoring"),
        ("POST", "/api/v3/Staticroute/config"),
        ("PUT", "/api/v3/Staticroute/config"),
        ("DELETE", "/api/v3/Staticroute/11111111-2222-3333-4444-555555555555"),
        ("POST", "/api/v3/Bgp/config"),
        ("PUT", "/api/v3/Bgp/config"),
        ("DELETE", "/api/v3/Bgp/config/7"),
        ("POST", "/api/v2/Network/"),
        ("DELETE", "/api/v2/Network/delete/net-1"),
        ("POST", "/api/v2/cluster/upgrade"),
        ("POST", "/api/v2/cluster/initiateSwitchover"),
        ("POST", "/api/v3/Gateway/trigger-speed-test"),
        ("POST", "/api/v3/device/details/11111111-1111-1111-1111-111111111111"),
        ("PUT", "/api/v2/devices/tags"),
        ("PUT", "/api/v2/Gateway/interface/11111111-2222-3333-4444-555555555555"),
    ],
)
def test_allowed_requests(method, path):
    assert forbidden(method, path) is None


async def test_disabled_write_tools_cannot_be_called(settings, api, transport):
    api.get("/api/v2/alarm").respond(json=alarms(ALARM))
    write = api.delete("/api/v2/alarm/bulkIgnore").respond(json={})
    server = build_server(settings, http_transport=transport, write_tools=resolve("ztb_acknowledge_alarms"))
    async with Client(server, elicitation_callback=confirm_all()) as client:
        result = await client.call_tool("ztb_ignore_alarms", {"alarm_ids": [7]})
    assert result.is_error and not write.called


# ---- an update tool built the way PR B's tools will be (registered only in these tests) ----------


class ThingPatch(Patch):
    name: str | None = None
    enabled: bool | None = None


THING_CONTRACT = UpdateContract(fields=("name", "enabled", "secret_ref"), secret=frozenset({"secret_ref"}))


async def _thing_read_back(ctx, plan):
    body = await ctx.request_context.lifespan_context.client.get("/api/v2/thing/1")
    stored = body["result"]
    done = all(stored.get(d["field"]) == d["after"] for d in plan.diff)
    return Verification("verified" if done else "failed", {"read_back": "/api/v2/thing/1"})


async def _plan_update_thing(ctx: Context, thing_id: int, changes: ThingPatch) -> Plan:
    raw = (await ctx.request_context.lifespan_context.client.get(f"/api/v2/thing/{thing_id}"))["result"]
    update = merge_update(raw, changes, THING_CONTRACT)
    return Plan(
        tool="ztb_update_thing",
        action=f"update thing {thing_id}",
        method="PUT",
        path=f"/api/v2/thing/{thing_id}",
        current=raw,
        body=update.body,
        targets=[thing_id],
        tenant_ref=await tenant_of(ctx),
        diff=update.diff,
        blockers=update.blockers,
        no_change=update.no_change,
        show_body=False,
        verify=_thing_read_back,
    )


def _register_thing(mcp, options):
    tool, confirmation = options.tool, options.confirmation_for

    @tool(mcp, ("ztb_update_thing",), destructive=False, idempotent=True)
    async def ztb_update_thing(
        ctx: Context,
        thing_id: int,
        changes: ThingPatch,
        plan: Annotated[Plan, Resolve(_plan_update_thing)],
        answer: confirmation(_plan_update_thing),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Test-only update tool."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)


@pytest.fixture
def thing(monkeypatch, settings, transport):
    from ztb_mcp.tools import write

    module = SimpleNamespace(GROUP="configuration", TOOLS=("ztb_update_thing",), register=_register_thing)
    monkeypatch.setattr(write, "MODULES", [*write.MODULES, module])
    monkeypatch.setattr(write, "ALL_TOOLS", write.ALL_TOOLS | {"ztb_update_thing"})

    async def run(args, *, elicitation=None, mode="auto"):
        server = build_server(settings, http_transport=transport, write_tools=frozenset({"ztb_update_thing"}))
        async with Client(server, elicitation_callback=elicitation, mode=mode) as client:
            return await client.call_tool("ztb_update_thing", args)

    return run


STORED = {"id": 1, "name": "old", "enabled": True, "secret_ref": "stored-secret", "updated_at": "x"}


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_update_tool_sends_only_the_change_and_shows_only_the_diff(api, thing, mode):
    api.get("/api/v2/thing/1").respond(json={"result": STORED})
    write = api.put("/api/v2/thing/1").respond(json={"result": {"ok": True}})
    prompt = confirm_all()
    result = await thing({"thing_id": 1, "changes": {"enabled": False}}, elicitation=prompt, mode=mode)
    out = result.structured_content
    assert out["status"] == "applied"
    assert json.loads(write.calls[0].request.content) == {
        "name": "old",
        "enabled": False,
        "secret_ref": "stored-secret",
    }
    assert out["diff"] == [{"field": "enabled", "before": True, "after": False}]
    assert "stored-secret" not in result.content[0].text and "stored-secret" not in prompt.messages[0]
    assert "body" not in out["request"]


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_update_tool_no_change_sends_nothing_and_asks_nothing(api, thing, mode):
    api.get("/api/v2/thing/1").respond(json={"result": STORED})
    write = api.put("/api/v2/thing/1").respond(json={})
    prompt = confirm_all()
    out = (
        await thing({"thing_id": 1, "changes": {"name": "old"}}, elicitation=prompt, mode=mode)
    ).structured_content
    assert out["phase"] == "no_change" and out["status"] == "cancelled"
    assert not prompt.messages and not write.called


async def test_update_tool_rejects_unknown_keys_and_empty_patches(api, thing):
    api.get("/api/v2/thing/1").respond(json={"result": STORED})
    write = api.put("/api/v2/thing/1").respond(json={})
    assert (await thing({"thing_id": 1, "changes": {"nmae": "typo"}})).is_error
    assert (await thing({"thing_id": 1, "changes": {}})).is_error
    assert (await thing({"thing_id": 1, "changes": {"name": "x"}, "clear": ["name"]})).is_error
    assert not write.called


async def test_update_tool_masked_field_blocks(api, thing):
    api.get("/api/v2/thing/1").respond(json={"result": {**STORED, "secret_ref": "******"}})
    write = api.put("/api/v2/thing/1").respond(json={})
    prompt = confirm_all()
    out = (await thing({"thing_id": 1, "changes": {"enabled": False}}, elicitation=prompt)).structured_content
    assert out["phase"] == "blocked" and any("masked" in b for b in out["blockers"])
    assert not prompt.messages and not write.called


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_update_tool_lost_put_response_is_read_back_without_resending(api, thing, mode):
    reads = api.get("/api/v2/thing/1").mock(
        side_effect=lambda request: httpx.Response(
            200, json={"result": STORED if not write.called else {**STORED, "enabled": False}}
        )
    )
    write = api.put("/api/v2/thing/1").mock(side_effect=httpx.ReadTimeout("lost"))
    out = (
        await thing({"thing_id": 1, "changes": {"enabled": False}}, elicitation=confirm_all(), mode=mode)
    ).structured_content
    assert write.call_count == 1  # a PUT that is not safe_to_repeat is never resent
    assert out["status"] == "applied" and out["phase"] == "verified"
    assert reads.calls[-1].request.url.path == "/api/v2/thing/1"


# ---- regressions from the adversarial review --------------------------------------------------


async def test_blocker_found_after_confirmation_stops_the_write(settings, api):
    write = api.put("/api/v2/thing/1").respond(json={})
    async with ZTBClient(settings) as client:
        plan = put_plan(await tenant(client), confirm=True)
        fresh = dataclasses.replace(plan, blockers=("now referenced by a policy",))
        answer = Approval(AcceptedElicitation(data=_guard.Confirm(confirm=True)), fresh)
        out = await execute(fake_ctx(client), OPTIONS, plan, answer, False)
    assert out["phase"] == "blocked" and out["status"] == "cancelled"
    assert not write.called


def test_blockers_and_warnings_are_part_of_the_plan_id():
    plan = put_plan("t_x")
    assert dataclasses.replace(plan, blockers=("b",)).plan_id != plan.plan_id
    assert dataclasses.replace(plan, warnings=("w",)).plan_id != plan.plan_id


async def test_4xx_on_a_retry_after_502_is_outcome_unknown_not_nothing_changed(settings, api, transport):
    seen = []
    api.get("/api/v2/alarm", params={"tab": "active"}).mock(
        side_effect=lambda r: httpx.Response(200, json=alarms() if seen else alarms(ALARM))
    )
    api.get("/api/v2/alarm", params={"tab": "acknowledged"}).respond(json=alarms())

    def ignore(request):
        seen.append(1)
        if len(seen) == 1:
            return httpx.Response(502)
        return httpx.Response(400, json={"message": "alarm 7 not found"})

    write = api.delete("/api/v2/alarm/bulkIgnore").mock(side_effect=ignore)
    result = await call(
        settings, transport, "ztb_ignore_alarms", {"alarm_ids": [7]}, elicitation=confirm_all()
    )
    assert write.call_count == 2  # safe_to_repeat: the 502 is retried once
    assert "nothing was changed" not in result.content[0].text
    assert result.structured_content["phase"] == "verified"  # the read-back shows it was ignored


async def test_recurring_threat_does_not_reprompt_or_block(settings, api, transport):
    lookups = []

    def lookup(request):
        lookups.append(1)
        row = {"id": "abc123", "attack_type": "scan", "count": len(lookups), "updated_at": f"t{len(lookups)}"}
        return httpx.Response(200, json={"result": {"rows": [row]}})

    api.get("/api/v2/compromised-device/get/Active").mock(side_effect=lookup)
    write = api.delete("/api/v2/compromised-device/bulkIgnore").respond(json={})
    for mode in ("auto", "legacy"):
        prompt = confirm_all()
        result = await call(
            settings,
            transport,
            "ztb_ignore_compromised_devices",
            {"ids": ["abc123"]},
            elicitation=prompt,
            mode=mode,
        )
        assert len(prompt.messages) == 1, mode
        assert result.structured_content["status"] == "applied", mode
    assert write.call_count == 2


async def test_dot_segment_cannot_reach_a_mass_delete(settings, api):
    mass = api.delete("/api/v2/groups").respond(json={})
    async with ZTBClient(settings) as client:
        for path in ("/api/v2/groups/.", "/api/v2/groups/%2E", "/api/v2/groups/x/.."):
            plan = put_plan(await tenant(client), method="DELETE", path=path, body=None)
            out = await execute(fake_ctx(client), OPTIONS, plan, NO_PROMPT, False)
            assert out["phase"] == "blocked", path
    assert not mass.called


@pytest.mark.parametrize("value", [".", "..", "..."])
def test_seg_rejects_dot_segments(value):

    from ztb_mcp.tools._common import seg

    with pytest.raises(ToolError):
        seg(value)


# ---- volatile observations ------------------------------------------------------------------------


async def test_observed_values_are_returned_but_never_asked_or_hashed(settings, api):
    async with ZTBClient(settings) as client:
        plan = put_plan(await tenant(client), confirm=True, observed={"hit_count": 98765})
        moved = dataclasses.replace(plan, observed={"hit_count": 98766})
        out = await execute(fake_ctx(client), OPTIONS, plan, NO_PROMPT, True)
    assert out["observed"] == {"hit_count": 98765}
    assert plan.plan_id == moved.plan_id  # a moving counter is not drift
    assert _guard.confirmation_message(plan) == _guard.confirmation_message(moved)
    assert "98765" not in _guard.confirmation_message(plan)
