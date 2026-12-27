"""Device write tools: exact requests, tag normalization, affected device groups, read-back."""

import httpx
import pytest

from tests._write import call, other_writes, prompt, sent, text, tool_schemas
from ztb_mcp.client import MAX_ATTEMPTS

pytestmark = pytest.mark.usefixtures("no_retry_sleep")

DEV_A = "11111111-1111-4111-8111-111111111111"
DEV_B = "22222222-2222-4222-8222-222222222222"
UNKNOWN = "33333333-3333-4333-8333-333333333333"
DETAILS = "/api/v3/device/details/"


def curated(**values):
    defaults = {
        "manufacturer": ("Manufacturer", "manufacturer", "Example Corp"),
        "model": ("Model", "model", "Computer"),
        "category": ("Category", "category", "Computers"),
        "type": ("Type", "type", "Personal Computer"),
        "operating_system": ("Operating System", "operating_system", ""),
        "domain": ("Domain", "domain", ""),
        "risk_score": ("Risk Score", "", "0"),
    }
    out = []
    for attribute_id, (display, tag_name, value) in defaults.items():
        out.append(
            {
                "attribute_id": attribute_id,
                "display_name": display,
                "tag_name": tag_name,
                "value": values.get(attribute_id, value),
                "disallow_edit": attribute_id == "risk_score",
            }
        )
    return out


def device(device_id, tags, **values):
    return {
        "result": {
            "device": {
                "device_id": device_id,
                "network_information": {
                    "device_name": "branch-1-pc",
                    "network_name": "lan-1",
                    "ip_address": "10.0.0.1",
                },
                "location_information": {"location_name": "branch-1"},
                "security_attributes": {"protection": "Airgap", "is_quarantined": False},
                "device_base_attributes": {"tags": tags},
                "curated_attributes": curated(**values),
            }
        },
        "token": "leaked-token-value",
    }


AUTO = ["category:computers", "manufacturer:example corp", "model:computer", "type:personal computer"]
TAG_GROUP = {
    "group_id": 90,
    "name": "kiosk-devices",
    "type": "device",
    "owner": "user",
    "member_attributes": {"device_attribute": ["Tags"], "attribute_value": ["kiosk"], "operator": [""]},
}
OS_GROUP = {
    "group_id": 48,
    "name": "debian-devices",
    "type": "device",
    "owner": "user",
    "member_attributes": {
        "device_attribute": ["Operating System"],
        "attribute_value": ["Debian"],
        "operator": [""],
    },
}
NET_GROUP = {"group_id": 5, "name": "servers", "type": "network", "member_attributes": {"ip_prefix": []}}
REFS = {"result": [{"type": "group", "policies": [{"policy_id": 7, "name": "kiosk-to-web"}]}]}


def groups_route(api, groups=(TAG_GROUP, OS_GROUP, NET_GROUP)):
    return api.get("/api/v2/groups").respond(json={"result": list(groups)})


def stateful_device(api, device_id, before, after, route):
    """Details that show `after` once `route` was called."""
    return api.get(f"{DETAILS}{device_id}").mock(
        side_effect=lambda r: httpx.Response(200, json=after if route.called else before)
    )


async def run(settings, transport, name, args, **kw):
    return await call(settings, transport, "devices", name, args, **kw)


async def test_device_tools_are_registered_with_hidden_plan(settings, transport):
    tools = await tool_schemas(settings, transport, "devices")
    assert set(tools) == {"ztb_update_device_attributes", "ztb_tag_devices", "ztb_untag_devices"}
    for tool in tools.values():
        props = tool.input_schema["properties"]
        assert "plan" not in props and "answer" not in props and "dry_run" in props
    assert tools["ztb_tag_devices"].annotations.destructive_hint is False
    assert tools["ztb_untag_devices"].annotations.destructive_hint is True
    assert tools["ztb_update_device_attributes"].annotations.idempotent_hint is True


# ---- tags -----------------------------------------------------------------------------------------


async def test_tag_devices_sends_user_tags_only_and_names_affected_groups(settings, api, transport):
    put = api.put("/api/v2/devices/tags").respond(
        json={"result": [{"device_id": DEV_A, "is_error": False, "message": ""}]}
    )
    stateful_device(
        api, DEV_A, device(DEV_A, AUTO + ["floor-2"]), device(DEV_A, AUTO + ["floor-2", "kiosk"]), put
    )
    api.get(f"{DETAILS}{DEV_B}").respond(json=device(DEV_B, AUTO + ["kiosk"]))
    groups_route(api)
    refs = api.get("/api/v2/groups/90/policies").respond(json=REFS)
    others = other_writes(api)
    ask = prompt()
    result = await run(
        settings,
        transport,
        "ztb_tag_devices",
        {"device_ids": [DEV_A, DEV_B, DEV_A.upper()], "tags": [" KIOSK ", "kiosk"]},
        elicitation=ask,
    )
    out = result.structured_content
    assert out["status"] == "applied" and out["phase"] == "verified", text(result)
    # DEV_B already has the tag: left out. Derived name:value tags are never sent.
    assert sent(put) == {"result": [{"device_id": DEV_A, "Tags": "floor-2,kiosk"}]}
    assert put.call_count == 1 and not others.called and refs.called
    assert out["targets"] == [DEV_A, DEV_B]
    assert out["diff"] == [{"field": f"tags ({DEV_A})", "before": ["floor-2"], "after": ["floor-2", "kiosk"]}]
    assert out["dependencies"][0]["group_id"] == 90
    assert out["dependencies"][0]["policies"][0]["name"] == "kiosk-to-web"
    assert any("kiosk-devices" in w and "kiosk-to-web" in w for w in out["warnings"])
    assert len(ask.messages) == 1
    message = ask.messages[0]
    assert "PUT /api/v2/devices/tags" in message and "kiosk-to-web" in message
    assert "leaked-token-value" not in text(result) and "leaked-token-value" not in message
    assert out["results"] == [{"device_id": DEV_A, "phase": "verified", "user_tags": ["floor-2", "kiosk"]}]


async def test_untag_devices_keeps_other_tags(settings, api, transport):
    put = api.put("/api/v2/devices/tags").respond(json={"result": []})
    stateful_device(api, DEV_A, device(DEV_A, AUTO + ["kiosk", "lab"]), device(DEV_A, AUTO + ["lab"]), put)
    groups_route(api)
    api.get("/api/v2/groups/90/policies").respond(json={"result": []})
    ask = prompt()
    result = await run(
        settings, transport, "ztb_untag_devices", {"device_ids": [DEV_A], "tags": ["kiosk"]}, elicitation=ask
    )
    out = result.structured_content
    assert out["phase"] == "verified", text(result)
    assert sent(put) == {"result": [{"device_id": DEV_A, "Tags": "lab"}]}
    assert any("not used by any policy" in w for w in out["warnings"])
    assert len(ask.messages) == 1


async def test_untag_last_user_tag_sends_empty_string(settings, api, transport):
    put = api.put("/api/v2/devices/tags").respond(json={"result": []})
    stateful_device(api, DEV_A, device(DEV_A, AUTO + ["kiosk"]), device(DEV_A, AUTO), put)
    groups_route(api, groups=())
    result = await run(
        settings,
        transport,
        "ztb_untag_devices",
        {"device_ids": [DEV_A], "tags": ["kiosk"]},
        elicitation=prompt(),
    )
    assert result.structured_content["phase"] == "verified"
    assert sent(put) == {"result": [{"device_id": DEV_A, "Tags": ""}]}


async def test_tags_already_in_place_are_no_change(settings, api, transport):
    api.get(f"{DETAILS}{DEV_A}").respond(json=device(DEV_A, AUTO + ["kiosk"]))
    groups_route(api)
    others = other_writes(api)
    ask = prompt()
    result = await run(
        settings, transport, "ztb_tag_devices", {"device_ids": [DEV_A], "tags": ["kiosk"]}, elicitation=ask
    )
    out = result.structured_content
    assert out["status"] == "cancelled" and out["phase"] == "no_change"
    assert not others.called and ask.messages == []


async def test_unknown_device_blocks_before_anything_is_sent(settings, api, transport):
    api.get(f"{DETAILS}{DEV_A}").respond(json=device(DEV_A, AUTO))
    api.get(f"{DETAILS}{UNKNOWN}").respond(404, json={"message": "Device not found!"})
    groups_route(api)
    api.get("/api/v2/groups/90/policies").respond(json={"result": []})
    others = other_writes(api)
    ask = prompt()
    result = await run(
        settings,
        transport,
        "ztb_tag_devices",
        {"device_ids": [DEV_A, UNKNOWN], "tags": ["kiosk"]},
        elicitation=ask,
    )
    out = result.structured_content
    assert out["phase"] == "blocked" and any(UNKNOWN in b for b in out["blockers"])
    assert not others.called and ask.messages == []


async def test_unclear_colon_tag_blocks_the_device(settings, api, transport):
    api.get(f"{DETAILS}{DEV_A}").respond(json=device(DEV_A, AUTO + ["site:branch-1"]))
    groups_route(api)
    others = other_writes(api)
    result = await run(settings, transport, "ztb_tag_devices", {"device_ids": [DEV_A], "tags": ["kiosk"]})
    out = result.structured_content
    assert out["phase"] == "blocked" and any("site:branch-1" in b for b in out["blockers"])
    assert not others.called


async def test_incomplete_group_list_blocks(settings, api, transport):
    api.get(f"{DETAILS}{DEV_A}").respond(json=device(DEV_A, AUTO))
    # The same full page again and again: the list can't be read completely.
    api.get("/api/v2/groups").respond(
        json={"result": [{**TAG_GROUP, "group_id": 1000 + i} for i in range(1000)]}
    )
    others = other_writes(api)
    result = await run(settings, transport, "ztb_tag_devices", {"device_ids": [DEV_A], "tags": ["other"]})
    out = result.structured_content
    assert out["phase"] == "blocked" and any("group list complete" in b for b in out["blockers"])
    assert not others.called


@pytest.mark.parametrize(
    ("tags", "error"),
    [
        (["category:printers"], "derived"),
        (["a,b"], "pattern"),
        (["   "], "Empty"),
    ],
)
async def test_invalid_tags_are_refused(settings, api, transport, tags, error):
    others = other_writes(api)
    result = await run(settings, transport, "ztb_tag_devices", {"device_ids": [DEV_A], "tags": tags})
    assert result.is_error and error in text(result)
    assert not others.called


async def test_more_than_max_ids_refused(settings, api, transport):
    ids = [f"{i:08x}-0000-4000-8000-000000000000" for i in range(101)]
    result = await run(settings, transport, "ztb_tag_devices", {"device_ids": ids, "tags": ["kiosk"]})
    assert result.is_error


async def test_tag_dry_run_shows_compact_lines_and_sends_nothing(settings, api, transport):
    api.get(f"{DETAILS}{DEV_A}").respond(json=device(DEV_A, AUTO))
    groups_route(api, groups=())
    others = other_writes(api)
    result = await run(
        settings, transport, "ztb_tag_devices", {"device_ids": [DEV_A], "tags": ["kiosk"], "dry_run": True}
    )
    out = result.structured_content
    assert out["status"] == "dry_run" and out["phase"] == "preview"
    assert out["plan_id"].startswith("p_") and "body" not in out["request"]
    assert "user_tags" not in out["current"][0] and out["current"][0]["location_name"] == "branch-1"
    assert not others.called


async def test_lost_tag_response_is_read_back_not_resent(settings, api, transport):
    put = api.put("/api/v2/devices/tags").mock(side_effect=httpx.ReadTimeout("lost"))
    api.get(f"{DETAILS}{DEV_A}").respond(json=device(DEV_A, AUTO))
    groups_route(api, groups=())
    result = await run(
        settings,
        transport,
        "ztb_tag_devices",
        {"device_ids": [DEV_A], "tags": ["kiosk"]},
        elicitation=prompt(),
    )
    # safe_to_repeat: the client retries the same complete tag list, then the guard reads back.
    assert result.is_error and "phase failed" in text(result)
    assert put.call_count == MAX_ATTEMPTS


# ---- attributes -----------------------------------------------------------------------------------


async def test_update_attributes_sends_only_changed_attributes(settings, api, transport):
    post = api.post(f"{DETAILS}{DEV_A}").respond(json={"result": {"device": {}}})
    stateful_device(
        api,
        DEV_A,
        device(DEV_A, AUTO),
        device(DEV_A, ["category:it equipment"] + AUTO[1:], category="IT Equipment"),
        post,
    )
    groups_route(api)
    api.get("/api/v3/device/filters/category/values").respond(
        json={"result": {"count": 2, "values": ["Computers", "IT Equipment"]}}
    )
    others = other_writes(api)
    ask = prompt()
    result = await run(
        settings,
        transport,
        "ztb_update_device_attributes",
        {"device_id": DEV_A, "changes": {"category": "IT Equipment", "model": "Computer"}},
        elicitation=ask,
    )
    out = result.structured_content
    assert out["status"] == "applied" and out["phase"] == "verified", text(result)
    assert sent(post) == {"curated_attributes": [{"attribute_id": "category", "value": "IT Equipment"}]}
    assert post.call_count == 1 and not others.called
    assert {"field": "category", "before": "Computers", "after": "IT Equipment"} in out["diff"]
    assert {
        "field": "derived tag (category)",
        "before": ["category:computers"],
        "after": ["category:it equipment"],
    } in out["diff"]
    assert "category:it equipment" in out["evidence"]["derived_tags"]
    assert len(ask.messages) == 1 and f"POST {DETAILS}{DEV_A}" in ask.messages[0]
    assert "leaked-token-value" not in text(result)


async def test_update_attributes_names_groups_matching_the_attribute(settings, api, transport):
    api.get(f"{DETAILS}{DEV_A}").respond(json=device(DEV_A, AUTO))
    groups_route(api)
    refs = api.get("/api/v2/groups/48/policies").respond(json=REFS)
    result = await run(
        settings,
        transport,
        "ztb_update_device_attributes",
        {"device_id": DEV_A, "changes": {"operating_system": "Debian"}, "dry_run": True},
    )
    out = result.structured_content
    assert out["phase"] == "preview" and refs.called
    assert [d["group_id"] for d in out["dependencies"]] == [48]
    assert any("can't be emptied again" in w for w in out["warnings"])
    assert out["request"]["body"] == {
        "curated_attributes": [{"attribute_id": "operating_system", "value": "Debian"}]
    }


async def test_unknown_category_value_warns(settings, api, transport):
    api.get(f"{DETAILS}{DEV_A}").respond(json=device(DEV_A, AUTO))
    groups_route(api, groups=())
    api.get("/api/v3/device/filters/category/values").respond(json={"result": {"values": ["Computers"]}})
    result = await run(
        settings,
        transport,
        "ztb_update_device_attributes",
        {"device_id": DEV_A, "changes": {"category": "computers "}, "dry_run": True},
    )
    out = result.structured_content
    assert any("did you mean 'Computers'" in w for w in out["warnings"])


async def test_same_value_is_no_change(settings, api, transport):
    api.get(f"{DETAILS}{DEV_A}").respond(json=device(DEV_A, AUTO))
    groups_route(api)
    others = other_writes(api)
    result = await run(
        settings,
        transport,
        "ztb_update_device_attributes",
        {"device_id": DEV_A, "changes": {"model": "Computer"}},
    )
    assert result.structured_content["phase"] == "no_change" and not others.called


@pytest.mark.parametrize(
    ("changes", "error"),
    [
        ({}, "Nothing to change"),
        ({"model": None}, "null is not a value"),
        ({"model": "  "}, "Empty values"),
        ({"risk_score": "5"}, "risk_score"),
        ({"model": "a\nb"}, "pattern"),
    ],
)
async def test_invalid_attribute_changes_are_refused(settings, api, transport, changes, error):
    api.get(f"{DETAILS}{DEV_A}").respond(json=device(DEV_A, AUTO))
    groups_route(api)
    others = other_writes(api)
    result = await run(
        settings, transport, "ztb_update_device_attributes", {"device_id": DEV_A, "changes": changes}
    )
    assert result.is_error and error in text(result), text(result)
    assert not others.called


async def test_unknown_device_is_an_error(settings, api, transport):
    api.get(f"{DETAILS}{UNKNOWN}").respond(404, json={"message": "Device not found!"})
    others = other_writes(api)
    result = await run(
        settings, transport, "ztb_update_device_attributes", {"device_id": UNKNOWN, "changes": {"model": "x"}}
    )
    assert result.is_error and "ztb_list_devices" in text(result) and not others.called


async def test_read_only_attribute_blocks(settings, api, transport):
    payload = device(DEV_A, AUTO)
    for attribute in payload["result"]["device"]["curated_attributes"]:
        if attribute["attribute_id"] == "model":
            attribute["disallow_edit"] = True
    api.get(f"{DETAILS}{DEV_A}").respond(json=payload)
    groups_route(api)
    others = other_writes(api)
    result = await run(
        settings, transport, "ztb_update_device_attributes", {"device_id": DEV_A, "changes": {"model": "x"}}
    )
    out = result.structured_content
    assert out["phase"] == "blocked" and any("doesn't allow editing" in b for b in out["blockers"])
    assert not others.called


async def test_declined_update_sends_nothing(settings, api, transport):
    api.get(f"{DETAILS}{DEV_A}").respond(json=device(DEV_A, AUTO))
    groups_route(api, groups=())
    others = other_writes(api)
    result = await run(
        settings,
        transport,
        "ztb_update_device_attributes",
        {"device_id": DEV_A, "changes": {"model": "Laptop"}},
        elicitation=prompt(confirm=False),
    )
    assert result.structured_content["status"] == "cancelled" and not others.called
