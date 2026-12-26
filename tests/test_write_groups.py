"""Group write tools: exact requests, member validation, blockers, read-back, no resends."""

import httpx
import pytest

from tests._write import call, other_writes, prompt, sent, text, tool_schemas
from ztb_mcp.client import MAX_ATTEMPTS

pytestmark = pytest.mark.usefixtures("no_retry_sleep")

GROUP_ID = 41
GROUP = {
    "group_id": GROUP_ID,
    "name": "web-servers",
    "display_name": "web-servers",
    "type": "network",
    "owner": "user",
    "hidden": False,
    "is_recommended": False,
    "is_deleted": False,
    "shadow_grpid": "",
    "member_attributes": {
        "ip_prefix": ["10.0.0.0/24", "10.0.1.5/32"],
        "ip_prefix_local": ["10.0.0.0/24", "10.0.1.5/32"],
    },
    "members": None,
    "updated_at": "2026-01-01T00:00:00Z",
    "secret_key": "s3cr3t-value",
}
ROW = {**GROUP, "members_count": 2, "policy_count": 0}
REFS = {"result": [{"type": "group", "policies": [{"policy_id": 7, "name": "allow-web", "description": ""}]}]}
NO_REFS = {"result": []}
TWIN = {"network": "ip_prefix_local", "mac": "macs_local"}


def attrs(group_type, members):
    """member_attributes as ZTB stores them: network and MAC groups carry an equal twin key."""
    key = {"network": "ip_prefix", "mac": "macs", "l4port": "port_group"}[group_type]
    out = {key: members}
    if group_type in TWIN:
        out[TWIN[group_type]] = members
    return out


async def run(settings, transport, name, args, **kw):
    return await call(settings, transport, "groups", name, args, **kw)


def group_routes(api, group=GROUP, refs=NO_REFS):
    api.get(f"/api/v2/groups/{GROUP_ID}").respond(json={"result": group})
    api.get(f"/api/v2/groups/{GROUP_ID}/policies").respond(json=refs)
    api.get("/api/v2/groups").respond(json={"result": [{**ROW, **group}]})


async def test_group_tools_are_registered_with_hidden_plan(settings, transport):
    tools = await tool_schemas(settings, transport, "groups")
    assert set(tools) == {"ztb_create_group", "ztb_update_group", "ztb_delete_group"}
    for tool in tools.values():
        props = tool.input_schema["properties"]
        assert "plan" not in props and "answer" not in props and "dry_run" in props
    assert tools["ztb_create_group"].annotations.destructive_hint is False
    assert tools["ztb_delete_group"].annotations.destructive_hint is True


# ---- create ---------------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("group_type", "members", "key", "stored"),
    [
        ("network", ["10.0.0.0/24", "10.0.0.1", "10.0.0.0/24"], "ip_prefix", ["10.0.0.0/24", "10.0.0.1/32"]),
        (
            "mac",
            ["AA-BB-CC-DD-EE-FF", "aa:bb:cc:dd:ee:01"],
            "macs",
            ["aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:01"],
        ),
        (
            "l4port",
            ["TCP:443", "udp:1000-2000", "tcp:80-80"],
            "port_group",
            ["tcp:443", "udp:1000-2000", "tcp:80"],
        ),
    ],
)
async def test_create_group_sends_validated_members_and_reads_back(
    settings, api, transport, group_type, members, key, stored
):
    lookup = api.get("/api/v2/groups/name/web-servers").mock(
        side_effect=lambda r: (
            httpx.Response(
                200,
                json={
                    "result": {
                        "group_id": 77,
                        "type": group_type,
                        "member_attributes": attrs(group_type, stored),
                    }
                },
            )
            if create.called
            else httpx.Response(404, json={"message": "not found"})
        )
    )
    create = api.post("/api/v2/groups").respond(201, json={"result": {"group_id": 77}})
    others = other_writes(api)
    ask = prompt()
    result = await run(
        settings,
        transport,
        "ztb_create_group",
        {"name": "web-servers", "group_type": group_type, "members": members},
        elicitation=ask,
    )
    out = result.structured_content
    assert out["status"] == "applied" and out["phase"] == "verified"
    assert sent(create) == {
        "name": "web-servers",
        "display_name": "web-servers",
        "type": group_type,
        "member_attributes": attrs(group_type, stored),
    }
    assert create.call_count == 1 and not others.called
    assert out["evidence"]["group_id"] == 77 and out["evidence"]["persisted"] is True
    assert out["evidence"]["deployment"] == "not observable via the ZTB API"
    assert len(ask.messages) == 1 and "POST /api/v2/groups" in ask.messages[0]
    assert lookup.called


@pytest.mark.parametrize(
    ("group_type", "member"),
    [
        ("network", "10.0.0.1/24"),
        ("network", "not-an-ip"),
        ("mac", "zz:zz:zz:zz:zz:zz"),
        ("l4port", "tcp:0"),
        ("l4port", "tcp:70000"),
        ("l4port", "tcp:200-100"),
        ("l4port", "icmp:1"),
    ],
)
async def test_create_group_rejects_invalid_members(settings, api, transport, group_type, member):
    lookup = api.get("/api/v2/groups/name/web-servers").respond(404, json={})
    others = other_writes(api)
    result = await run(
        settings,
        transport,
        "ztb_create_group",
        {"name": "web-servers", "group_type": group_type, "members": [member]},
    )
    assert result.is_error
    assert not lookup.called and not others.called


@pytest.mark.parametrize(
    "args",
    [
        {"name": "../api-key-auth", "group_type": "network", "members": ["10.0.0.0/24"]},
        {"name": "web", "group_type": "domains", "members": ["example.com"]},
        {"name": "web", "group_type": "network", "members": []},
        {"name": "web", "group_type": "network", "members": ["10.0.0.0/24"], "owner": "system"},
    ],
)
async def test_create_group_input_is_validated(settings, api, transport, args):
    others = other_writes(api)
    result = await run(settings, transport, "ztb_create_group", args)
    assert result.is_error and not others.called


async def test_create_group_with_a_taken_name_is_blocked_without_asking(settings, api, transport):
    api.get("/api/v2/groups/name/web-servers").respond(
        json={"result": {"group_id": 41, "name": "web-servers"}}
    )
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(
            settings,
            transport,
            "ztb_create_group",
            {"name": "web-servers", "group_type": "network", "members": ["10.0.0.0/24"]},
            elicitation=ask,
        )
    ).structured_content
    assert out["phase"] == "blocked" and "already exists" in out["blockers"][0]
    assert not ask.messages and not others.called


@pytest.mark.parametrize("action", ["decline", "cancel"])
async def test_create_group_declined_sends_nothing(settings, api, transport, action):
    api.get("/api/v2/groups/name/web-servers").respond(404, json={})
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_create_group",
            {"name": "web-servers", "group_type": "network", "members": ["10.0.0.0/24"]},
            elicitation=prompt(action),
        )
    ).structured_content
    assert out["status"] == "cancelled" and not others.called


async def test_create_group_dry_run_sends_nothing(settings, api, transport):
    api.get("/api/v2/groups/name/web-servers").respond(404, json={})
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(
            settings,
            transport,
            "ztb_create_group",
            {"name": "web-servers", "group_type": "network", "members": ["10.0.0.0/24"], "dry_run": True},
            elicitation=ask,
        )
    ).structured_content
    assert out["status"] == "dry_run" and out["phase"] == "preview"
    assert out["request"]["body"]["member_attributes"] == attrs("network", ["10.0.0.0/24"])
    assert not others.called and not ask.messages


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_create_group_lost_response_is_read_back_and_not_resent(settings, api, transport, mode):
    api.get("/api/v2/groups/name/web-servers").mock(
        side_effect=lambda r: (
            httpx.Response(
                200,
                json={
                    "result": {
                        "group_id": 77,
                        "type": "network",
                        "member_attributes": attrs("network", ["10.0.0.0/24"]),
                    }
                },
            )
            if create.called
            else httpx.Response(404, json={})
        )
    )
    create = api.post("/api/v2/groups").mock(side_effect=httpx.ReadTimeout("lost"))
    out = (
        await run(
            settings,
            transport,
            "ztb_create_group",
            {"name": "web-servers", "group_type": "network", "members": ["10.0.0.0/24"]},
            elicitation=prompt(),
            mode=mode,
        )
    ).structured_content
    assert create.call_count == 1
    assert out["status"] == "applied" and out["phase"] == "verified"


async def test_create_group_lost_response_with_no_group_is_not_applied(settings, api, transport):
    api.get("/api/v2/groups/name/web-servers").respond(404, json={})
    create = api.post("/api/v2/groups").respond(504)
    result = await run(
        settings,
        transport,
        "ztb_create_group",
        {"name": "web-servers", "group_type": "network", "members": ["10.0.0.0/24"]},
        elicitation=prompt(),
    )
    assert result.is_error and "not applied" in text(result)
    assert create.call_count == 1


# ---- update ---------------------------------------------------------------------------------------


async def test_update_group_adds_members_and_sends_only_the_member_list(settings, api, transport):
    group_routes(api, refs=REFS)
    write = api.patch(f"/api/v2/groups/{GROUP_ID}").respond(json={"result": {}})
    others = other_writes(api)
    ask = prompt()
    result = await run(
        settings,
        transport,
        "ztb_update_group",
        {"group_id": GROUP_ID, "add": ["10.0.2.0/24", "10.0.0.0/24"]},
        elicitation=ask,
    )
    out = result.structured_content
    assert sent(write) == {
        "member_attributes": attrs("network", ["10.0.0.0/24", "10.0.1.5/32", "10.0.2.0/24"])
    }
    assert write.call_count == 1 and not others.called
    assert {"field": "member_attributes.ip_prefix (added)", "before": None, "after": ["10.0.2.0/24"]} in out[
        "diff"
    ]
    assert not any("ip_prefix_local" in w for w in out["warnings"])  # sent, equal to ip_prefix
    assert out["dependencies"] == [{"policy_type": "group", "policy_id": 7, "name": "allow-web"}]
    assert "allow-web" in ask.messages[0]
    assert "s3cr3t" not in text(result) and "s3cr3t" not in ask.messages[0]
    assert "body" not in out["request"]
    # the read-back still sees the old members (the mock doesn't change): not verified
    assert out["phase"] == "accepted"


async def test_update_group_remove(settings, api, transport):
    group_routes(api)
    write = api.patch(f"/api/v2/groups/{GROUP_ID}").respond(json={})
    await run(
        settings,
        transport,
        "ztb_update_group",
        {"group_id": GROUP_ID, "remove": ["10.0.1.5"]},
        elicitation=prompt(),
    )
    # Both keys: a PATCH with ip_prefix alone empties the group (lab-verified).
    assert sent(write) == {"member_attributes": attrs("network", ["10.0.0.0/24"])}


async def test_update_group_replace(settings, api, transport):
    group_routes(api)
    write = api.patch(f"/api/v2/groups/{GROUP_ID}").respond(json={})
    await run(
        settings,
        transport,
        "ztb_update_group",
        {"group_id": GROUP_ID, "replace": ["10.9.0.0/16"]},
        elicitation=prompt(),
    )
    assert sent(write) == {"member_attributes": attrs("network", ["10.9.0.0/16"])}


async def test_update_group_already_satisfied_is_no_change(settings, api, transport):
    group_routes(api)
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(
            settings,
            transport,
            "ztb_update_group",
            {"group_id": GROUP_ID, "add": ["10.0.1.5"]},
            elicitation=ask,
        )
    ).structured_content
    assert out["phase"] == "no_change" and not ask.messages and not others.called


@pytest.mark.parametrize(
    ("change", "blocker"),
    [
        ({"owner": "system"}, "only user groups"),
        ({"hidden": True}, "hidden"),
        ({"is_recommended": True}, "Policy Recommender"),
        ({"shadow_grpid": "okta"}, "shadow"),
        ({"type": "domains", "member_attributes": {"fqdn": ["example.com"]}}, "not supported"),
    ],
)
async def test_update_group_blocks_groups_it_must_not_touch(settings, api, transport, change, blocker):
    group_routes(api, group={**GROUP, **change})
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(
            settings,
            transport,
            "ztb_update_group",
            {"group_id": GROUP_ID, "add": ["10.0.9.0/24"]},
            elicitation=ask,
        )
    ).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"])
    assert not ask.messages and not others.called


async def test_update_group_406_system_group_is_blocked(settings, api, transport):
    api.get(f"/api/v2/groups/{GROUP_ID}").respond(406, json={"message": "not acceptable"})
    api.get(f"/api/v2/groups/{GROUP_ID}/policies").respond(json=NO_REFS)
    others = other_writes(api)
    out = (
        await run(settings, transport, "ztb_update_group", {"group_id": GROUP_ID, "add": ["10.0.9.0/24"]})
    ).structured_content
    assert out["phase"] == "blocked" and "406" in out["blockers"][0]
    assert not others.called


@pytest.mark.parametrize(
    ("args", "blocker"),
    [
        ({"remove": ["10.7.7.0/24"]}, "is not a member"),
        ({"remove": ["10.0.0.0/24", "10.0.1.5"]}, "no members left"),
    ],
)
async def test_update_group_blockers(settings, api, transport, args, blocker):
    group_routes(api)
    others = other_writes(api)
    out = (
        await run(settings, transport, "ztb_update_group", {"group_id": GROUP_ID, **args})
    ).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"])
    assert not others.called


@pytest.mark.parametrize(
    "args",
    [
        {},
        {"replace": ["10.0.0.0/24"], "add": ["10.0.1.0/24"]},
        {"add": ["bad"]},
        {"add": ["10.0.0.0/24"], "members": ["x"]},
        {"add": ["10.0.9.0/24"], "name": "frontends"},  # ZTB refuses renames: not a parameter
    ],
)
async def test_update_group_rejects_bad_input(settings, api, transport, args):
    group_routes(api)
    others = other_writes(api)
    result = await run(settings, transport, "ztb_update_group", {"group_id": GROUP_ID, **args})
    assert result.is_error and not others.called


async def test_update_group_unreadable_references_block(settings, api, transport):
    api.get(f"/api/v2/groups/{GROUP_ID}").respond(json={"result": GROUP})
    api.get(f"/api/v2/groups/{GROUP_ID}/policies").respond(500, json={"message": "boom"})
    others = other_writes(api)
    out = (
        await run(settings, transport, "ztb_update_group", {"group_id": GROUP_ID, "add": ["10.0.9.0/24"]})
    ).structured_content
    assert out["phase"] == "blocked" and any("referencing policies" in b for b in out["blockers"])
    assert not others.called


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_update_group_lost_response_reads_back_without_resending(settings, api, transport, mode):
    updated = {**GROUP, "member_attributes": attrs("network", ["10.0.0.0/24", "10.0.1.5/32", "10.0.2.0/24"])}
    api.get(f"/api/v2/groups/{GROUP_ID}").mock(
        side_effect=lambda r: httpx.Response(200, json={"result": updated if write.called else GROUP})
    )
    api.get(f"/api/v2/groups/{GROUP_ID}/policies").respond(json=NO_REFS)
    write = api.patch(f"/api/v2/groups/{GROUP_ID}").mock(side_effect=httpx.ReadTimeout("lost"))
    out = (
        await run(
            settings,
            transport,
            "ztb_update_group",
            {"group_id": GROUP_ID, "add": ["10.0.2.0/24"]},
            elicitation=prompt(),
            mode=mode,
        )
    ).structured_content
    assert out["phase"] == "verified" and out["status"] == "applied"
    # The PATCH sets the whole member list (safe_to_repeat): the client may retry it, but after the
    # last attempt the guard reads the group back and never sends it again.
    assert write.call_count == MAX_ATTEMPTS


async def test_update_group_dry_run_and_decline_send_nothing(settings, api, transport):
    group_routes(api)
    others = other_writes(api)
    dry = (
        await run(
            settings,
            transport,
            "ztb_update_group",
            {"group_id": GROUP_ID, "add": ["10.0.9.0/24"], "dry_run": True},
        )
    ).structured_content
    assert dry["phase"] == "preview" and dry["plan_id"].startswith("p_")
    declined = (
        await run(
            settings,
            transport,
            "ztb_update_group",
            {"group_id": GROUP_ID, "add": ["10.0.9.0/24"]},
            elicitation=prompt("decline"),
        )
    ).structured_content
    assert declined["status"] == "cancelled" and declined["phase"] == "cancelled"
    assert not others.called


# ---- delete ---------------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_delete_group_sends_delete_and_verifies_404(settings, api, transport, mode):
    api.get(f"/api/v2/groups/{GROUP_ID}").mock(
        side_effect=lambda r: (
            httpx.Response(404, json={}) if delete.called else httpx.Response(200, json={"result": GROUP})
        )
    )
    api.get(f"/api/v2/groups/{GROUP_ID}/policies").respond(json=NO_REFS)
    api.get("/api/v2/groups").respond(json={"result": [ROW]})
    delete = api.delete(f"/api/v2/groups/{GROUP_ID}").respond(204)
    others = other_writes(api)
    ask = prompt()
    result = await run(
        settings, transport, "ztb_delete_group", {"group_id": GROUP_ID}, elicitation=ask, mode=mode
    )
    out = result.structured_content
    assert out["status"] == "applied" and out["phase"] == "verified"
    assert delete.call_count == 1 and not others.called
    assert "web-servers" in ask.messages[0] and '"members_count": 2' in ask.messages[0]
    assert "s3cr3t" not in text(result)


@pytest.mark.parametrize(
    ("row", "refs", "blocker"),
    [
        ({"policy_count": 2}, NO_REFS, "used by 2"),
        ({}, REFS, "referenced by 1"),
        ({"owner": "system"}, NO_REFS, "only user groups"),
        ({"is_recommended": True}, NO_REFS, "Policy Recommender"),
    ],
)
async def test_delete_group_blockers(settings, api, transport, row, refs, blocker):
    group = {**GROUP, **{k: v for k, v in row.items() if k != "policy_count"}}
    api.get(f"/api/v2/groups/{GROUP_ID}").respond(json={"result": group})
    api.get(f"/api/v2/groups/{GROUP_ID}/policies").respond(json=refs)
    api.get("/api/v2/groups").respond(json={"result": [{**ROW, **row}]})
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(settings, transport, "ztb_delete_group", {"group_id": GROUP_ID}, elicitation=ask)
    ).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"])
    assert not ask.messages and not others.called


async def test_delete_group_not_in_the_list_is_blocked(settings, api, transport):
    api.get(f"/api/v2/groups/{GROUP_ID}").respond(json={"result": GROUP})
    api.get(f"/api/v2/groups/{GROUP_ID}/policies").respond(json=NO_REFS)
    api.get("/api/v2/groups").respond(json={"result": []})
    others = other_writes(api)
    out = (await run(settings, transport, "ztb_delete_group", {"group_id": GROUP_ID})).structured_content
    assert out["phase"] == "blocked" and any("group listed" in b for b in out["blockers"])
    assert not others.called


async def test_delete_group_lost_response_is_read_back(settings, api, transport):
    api.get(f"/api/v2/groups/{GROUP_ID}").mock(
        side_effect=lambda r: (
            httpx.Response(404, json={}) if delete.called else httpx.Response(200, json={"result": GROUP})
        )
    )
    api.get(f"/api/v2/groups/{GROUP_ID}/policies").respond(json=NO_REFS)
    api.get("/api/v2/groups").respond(json={"result": [ROW]})
    delete = api.delete(f"/api/v2/groups/{GROUP_ID}").mock(side_effect=httpx.ReadTimeout("lost"))
    out = (
        await run(settings, transport, "ztb_delete_group", {"group_id": GROUP_ID}, elicitation=prompt())
    ).structured_content
    assert out["phase"] == "verified" and delete.call_count == 1


async def test_delete_group_dry_run_and_decline_send_nothing(settings, api, transport):
    group_routes(api)
    others = other_writes(api)
    dry = (
        await run(settings, transport, "ztb_delete_group", {"group_id": GROUP_ID, "dry_run": True})
    ).structured_content
    assert dry["phase"] == "preview"
    declined = (
        await run(
            settings, transport, "ztb_delete_group", {"group_id": GROUP_ID}, elicitation=prompt("decline")
        )
    ).structured_content
    assert declined["phase"] == "cancelled"
    assert not others.called


async def test_unknown_group_is_an_error_with_a_hint(settings, api, transport):
    api.get(f"/api/v2/groups/{GROUP_ID}").respond(404, json={"message": "not found"})
    api.get(f"/api/v2/groups/{GROUP_ID}/policies").respond(404, json={})
    others = other_writes(api)
    result = await run(settings, transport, "ztb_delete_group", {"group_id": GROUP_ID})
    assert result.is_error and "ztb_list_groups" in text(result)
    assert not others.called


async def test_update_group_with_a_stale_plan_id_is_blocked(settings, api, transport):
    route = api.get(f"/api/v2/groups/{GROUP_ID}").respond(json={"result": GROUP})
    api.get(f"/api/v2/groups/{GROUP_ID}/policies").respond(json=NO_REFS)
    others = other_writes(api)
    args = {"group_id": GROUP_ID, "add": ["10.0.9.0/24"]}
    plan_id = (
        await run(settings, transport, "ztb_update_group", {**args, "dry_run": True})
    ).structured_content["plan_id"]
    route.respond(json={"result": {**GROUP, "updated_at": "2026-02-01T00:00:00Z"}})  # changed meanwhile
    ask = prompt()
    out = (
        await run(
            settings, transport, "ztb_update_group", {**args, "expected_plan_id": plan_id}, elicitation=ask
        )
    ).structured_content
    assert out["phase"] == "blocked" and any(plan_id in b for b in out["blockers"])
    assert not ask.messages and not others.called


# ---- review regressions ---------------------------------------------------------------------------


async def test_delete_group_blocks_when_the_reference_list_cannot_be_read(settings, api, transport):
    api.get(f"/api/v2/groups/{GROUP_ID}").respond(json={"result": GROUP})
    api.get(f"/api/v2/groups/{GROUP_ID}/policies").respond(
        400, json={"statusCode": 400, "message": "failed to read policies: no response from policy service"}
    )
    api.get("/api/v2/groups").respond(json={"result": [ROW]})
    delete = api.delete(f"/api/v2/groups/{GROUP_ID}").respond(204)
    others = other_writes(api)
    result = await call(
        settings, transport, "groups", "ztb_delete_group", {"group_id": GROUP_ID}, elicitation=prompt()
    )
    assert (
        result.structured_content["phase"] == "blocked" or result.structured_content["status"] == "cancelled"
    )
    assert not delete.called and not others.called


@pytest.mark.parametrize("parents", ["50", "50,51", ["50"]])
async def test_delete_group_blocks_a_group_nested_in_another_group(settings, api, transport, parents):
    child = {**GROUP, "parent_groups": parents}
    api.get(f"/api/v2/groups/{GROUP_ID}").respond(json={"result": child})
    api.get(f"/api/v2/groups/{GROUP_ID}/policies").respond(json=NO_REFS)
    api.get("/api/v2/groups").respond(json={"result": [{**ROW, **child}]})
    delete = api.delete(f"/api/v2/groups/{GROUP_ID}").respond(204)
    others = other_writes(api)
    result = await call(
        settings, transport, "groups", "ztb_delete_group", {"group_id": GROUP_ID}, elicitation=prompt()
    )
    out = result.structured_content
    assert any("member of group" in b for b in out.get("blockers") or []), out
    assert not delete.called and not others.called


# ---- twin member keys (lab-verified: the base key alone stores no members) -----------------------


@pytest.mark.parametrize("stored", [{"ip_prefix": ["10.0.0.0/24"]}, {}])
async def test_create_group_without_the_stored_twin_key_is_not_verified(settings, api, transport, stored):
    api.get("/api/v2/groups/name/web-servers").mock(
        side_effect=lambda r: (
            httpx.Response(
                200, json={"result": {"group_id": 77, "type": "network", "member_attributes": stored}}
            )
            if create.called
            else httpx.Response(404, json={})
        )
    )
    create = api.post("/api/v2/groups").respond(201, json={"result": {"group_id": 77}})
    out = (
        await run(
            settings,
            transport,
            "ztb_create_group",
            {"name": "web-servers", "group_type": "network", "members": ["10.0.0.0/24"]},
            elicitation=prompt(),
        )
    ).structured_content
    assert out["phase"] == "accepted" and out["evidence"]["members_match"] is False


async def test_update_group_with_a_differing_twin_key_warns_and_sets_both(settings, api, transport):
    group = {**GROUP, "type": "mac", "member_attributes": {"macs": ["aa:bb:cc:dd:ee:01"], "macs_local": []}}
    group_routes(api, group=group)
    write = api.patch(f"/api/v2/groups/{GROUP_ID}").respond(json={})
    out = (
        await run(
            settings,
            transport,
            "ztb_update_group",
            {"group_id": GROUP_ID, "add": ["AA-BB-CC-DD-EE-02"]},
            elicitation=prompt(),
        )
    ).structured_content
    assert sent(write) == {"member_attributes": attrs("mac", ["aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"])}
    assert any("macs_local differs" in w for w in out["warnings"])


async def test_update_group_verify_needs_the_twin_key_too(settings, api, transport):
    half = {**GROUP, "member_attributes": {"ip_prefix": ["10.0.0.0/24"], "ip_prefix_local": []}}
    api.get(f"/api/v2/groups/{GROUP_ID}").mock(
        side_effect=lambda r: httpx.Response(200, json={"result": half if write.called else GROUP})
    )
    api.get(f"/api/v2/groups/{GROUP_ID}/policies").respond(json=NO_REFS)
    write = api.patch(f"/api/v2/groups/{GROUP_ID}").respond(json={})
    out = (
        await run(
            settings,
            transport,
            "ztb_update_group",
            {"group_id": GROUP_ID, "remove": ["10.0.1.5"]},
            elicitation=prompt(),
        )
    ).structured_content
    assert out["phase"] == "accepted"
