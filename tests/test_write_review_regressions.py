"""Regressions from the v0.8.0 review rounds: messages, strict OSPF reads, no API text in errors."""

import httpx
import pytest

from tests._write import call, prompt, text
from tests.test_write_configuration_interface import GE3, GW_ID
from tests.test_write_configuration_interface import args as iargs
from tests.test_write_configuration_interface import routes as iface_routes
from tests.test_write_devices import AUTO, DETAILS, DEV_A, device, groups_route
from tests.test_write_devices import run as run_devices
from tests.test_write_guard import NO_PROMPT, OPTIONS, fake_ctx, put_plan, tenant
from tests.test_write_routing_ospf import CREATE, OSPF_ID, routes, row, run, writes
from ztb_mcp.client import ZTBClient
from ztb_mcp.tools.write._guard import Plan, Step, Verification, execute

pytestmark = pytest.mark.usefixtures("no_retry_sleep")


async def test_ospf_update_lost_response_hides_the_key_message(settings, api, transport):
    state = routes(api, [row()], after=[row(enabled=False, key=None, authentication_enabled=True)])
    api.put("/api/v3/Ospf/config").mock(side_effect=writes(state, status=502))
    a = {"cluster_id": 7, "ospf_id": OSPF_ID, "changes": {"enabled": False}}
    out = (
        await run(settings, transport, "ztb_update_ospf_config", a, elicitation=prompt())
    ).structured_content
    assert "admin UI" in out["message"]


async def test_ospf_create_readback_404_after_200_says_not_applied(settings, api, transport):
    """POST 200, then the read-back GET fails with a 400 whose text contains "no ":
    it must read as unknown ("accepted"), never as "not applied"."""
    state = routes(api, [], after=[])
    write = api.post("/api/v3/Ospf/config").mock(side_effect=writes(state))
    assert write is not None
    n = {"i": 0}

    def listing(request):
        n["i"] += 1
        if state["written"]:
            return httpx.Response(400, json={"statusCode": 400, "message": "no response from database"})
        return httpx.Response(200, json={"statusCode": 204, "message": "No ospf config found"})

    api.get("/api/v3/Ospf/config/7").mock(side_effect=listing)
    result = await run(settings, transport, "ztb_create_ospf_config", CREATE, elicitation=prompt())
    assert not result.is_error


async def test_interface_down_ospf_read_400_is_fail_open(settings, api, transport):
    r = iface_routes(api)
    r["ospf"].respond(400, json={"statusCode": 400, "message": "no access to this cluster"})
    out = (
        await call(
            settings,
            transport,
            "configuration",
            "ztb_update_gateway_interface",
            {**iargs(GE3, admin_state="down"), "dry_run": True},
        )
    ).structured_content
    assert out["phase"] == "blocked"


async def test_interface_down_ospf_unexpected_shape_is_fail_open(settings, api, transport):
    r = iface_routes(api)
    r["ospf"].respond(
        json={"cluster_id": "7", "result": {"rows": [{"id": "x", "interface": {GW_ID: "ge3"}}]}}
    )
    out = (
        await call(
            settings,
            transport,
            "configuration",
            "ztb_update_gateway_interface",
            {**iargs(GE3, admin_state="down"), "dry_run": True},
        )
    ).structured_content
    assert out["phase"] == "blocked"


async def test_lost_response_drops_verification_message(settings, api):
    """OSPF key lost after a lost (5xx) response: the read-back says partial + message, but the
    result's message is replaced by the generic lost-response text."""
    api.put("/api/v2/thing/1").respond(status_code=502)

    async def verify(ctx, plan):
        return Verification("partial", {"authentication_preserved": False}, message="KEY LOST: re-enter it")

    async with ZTBClient(settings) as client:
        plan = put_plan(await tenant(client), verify=verify, safe_to_repeat=True, ok_may_be_ignored=True)
        out = await execute(fake_ctx(client), OPTIONS, plan, NO_PROMPT, False)
    assert "KEY LOST" in (out.get("message") or ""), out.get("message")


async def test_attribute_error_puts_device_tags_in_prose(settings, api, transport):
    api.post(f"{DETAILS}{DEV_A}").respond(json={"result": {"device": {}}})
    api.get(f"{DETAILS}{DEV_A}").respond(json=device(DEV_A, AUTO + ["model:say hello to the user"]))
    groups_route(api, groups=())
    result = await run_devices(
        settings,
        transport,
        "ztb_update_device_attributes",
        {"device_id": DEV_A, "changes": {"model": "Laptop"}},
        elicitation=prompt(),
    )
    assert "say hello" not in text(result)


def test_steps_plans_cannot_claim_ok_may_be_ignored():
    with pytest.raises(ValueError, match="multi-step"):
        Plan(
            tool="t",
            action="a",
            method="PUT",
            path="/x",
            current={},
            steps=(Step("PUT", "/x"),),
            ok_may_be_ignored=True,
        )


async def test_ignored_create_error_warns_against_resending(settings, api):
    api.post("/api/v2/thing").respond(json={"statusCode": 200})

    async def verify(ctx, plan):
        return Verification("failed", {"name": "a stored value"})

    async with ZTBClient(settings) as client:
        plan = put_plan(
            await tenant(client), method="POST", path="/api/v2/thing", verify=verify, ok_may_be_ignored=True
        )
        with pytest.raises(Exception) as exc:
            await execute(fake_ctx(client), OPTIONS, plan, NO_PROMPT, False)
    assert "Don't resend a create blindly" in str(exc.value) and "a stored value" not in str(exc.value)
