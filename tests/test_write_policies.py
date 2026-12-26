"""Policy write tools: placement, slot checks, duplicate/shadow analysis, GET->PUT mapping,
reorder, delete, read-back and no resends. Synthetic site: two user policies, one global, one system."""

import copy

import httpx
import pytest

from tests._write import call, other_writes, prompt, sent, text, tool_schemas
from tests.conftest import SITE_ID
from ztb_mcp.client import MAX_ATTEMPTS
from ztb_mcp.tools.write._merge import merge_update
from ztb_mcp.tools.write._support import constructed
from ztb_mcp.tools.write.policies import (
    MATCH_FIXED_IDS,
    MATCH_IDS,
    RULE_CONTRACT,
    RulePatch,
    _RulePut,
    covers,
    rule_put_raw,
    rule_put_values,
)

pytestmark = pytest.mark.usefixtures("no_retry_sleep")

SITES = {
    "result": {"count": 1, "rows": [{"id": SITE_ID, "name": "branch-1", "clusters": [{"cluster_id": 7}]}]}
}
# ZTB's built-in "any" for source/destination slots
ALLOW_ALL = {
    "group_id": 4,
    "name": "System-Allow-All-Group",
    "type": "network",
    "owner": "system",
    "member_attributes": {"ip_prefix": ["0.0.0.0/0"]},
}
GROUPS = {
    "result": [
        {"group_id": 11, "name": "web-servers", "type": "network"},
        {"group_id": 12, "name": "db-servers", "type": "network"},
        {"group_id": 21, "name": "https", "type": "l4port"},
        {"group_id": 31, "name": "lan", "type": "lan_zone"},
        {"group_id": 32, "name": "wan", "type": "wan_zone"},
        {"group_id": 41, "name": "office-hours", "type": "timeschedule"},
        ALLOW_ALL,
    ]
}


def rule(rule_id, policy_id, **extra):
    base = {
        "rule_id": rule_id,
        "policy_id": policy_id,
        "sequence_number": 1,
        "action": "accept",
        "action_params": None,
        "src_group_id": 11,
        "src_group_name": "web-servers",
        "src_group_negate": False,
        "dst_group_id": 12,
        "dst_group_name": "db-servers",
        "dst_group_negate": True,
        "dst_port_group_id": 21,
        "dst_port_group_name": "https",
        "dst_port_group_negate": False,
        "src_port_group_id": 0,
        "src_zone_group_id": 31,
        "src_zone_group_name": "lan",
        "src_zone_negate": True,
        "src_zone_type": "lan",
        "dst_zone_group_id": 0,
        "dst_zone_group_name": "",
        "dst_zone_negate": False,
        "dst_zone_type": "",
        "ts_group_id": 0,
        "ts_group_name": "None",
        "dst_app_segment_id": None,
        "dst_app_segment_name": "",
        "module_rule_id": None,
        "log": True,
        "site_id": "",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-02T00:00:00Z",
    }
    return base | extra


def policy(policy_id, name, ptype="user", **extra):
    base = {
        "policy_id": policy_id,
        "name": name,
        "type": ptype,
        "policy_description": None,
        "site_name": "branch-1",
        "site_display_name": "Branch 1",
        "is_module": False,
        "is_recommended": False,
        "is_shadow_policy": False,
        "template_id": None,
        "disable_logging": False,
        "disable_log_throttling": False,
        "rks": "",
        "created_at": "2026-01-01T00:00:00Z",
        "updated_at": "2026-01-02T00:00:00Z",
    }
    return base | extra


def site_state():
    """(flat entries, nested entries) of the synthetic site."""
    p1 = policy(101, "allow-web")
    p2 = policy(102, "deny-db")
    g = policy(201, "global-allow", "global")
    s = policy(301, "system-default", "system")
    rules = {
        101: [rule(1001, 101)],
        102: [
            rule(
                1002,
                102,
                action="drop",
                src_group_id=0,
                src_group_name="",
                src_zone_group_id=0,
                src_zone_negate=False,
                dst_group_negate=False,
                dst_port_group_id=0,
            )
        ],
        201: [
            rule(
                2001,
                201,
                src_group_id=0,
                dst_group_id=0,
                dst_port_group_id=0,
                src_zone_group_id=0,
                src_zone_negate=False,
                dst_group_negate=False,
            )
        ],
        301: [
            rule(
                3001,
                301,
                action="drop",
                src_group_id=0,
                dst_group_id=0,
                dst_port_group_id=0,
                src_zone_group_id=0,
                src_zone_negate=False,
                dst_group_negate=False,
            )
        ],
    }
    seqs = {101: 1, 102: 2, 201: 3, 301: 2147483645}
    flat, nested = [], []
    for p in (p1, p2, g, s):
        pid = p["policy_id"]
        flat.append({"policy": p, "policy_rules": rules[pid], "hit_count": 5, "rks": ""})
        nested.append(
            {
                "policy_id": pid,
                "name": p["name"],
                "is_module": False,
                "sequence_number": seqs[pid],
                "action": rules[pid][0]["action"],
                "policy": p,
                "policy_rules": rules[pid],
                "hit_count": 5,
                "rks": {"green": True, "orange": True, "red": False, "yellow": True},
            }
        )
    return flat, nested


CHECKER = {
    "result": {
        "invalidations": [{"name": "deny-db", "type": "user", "reason": ["unused group"]}],
        "num_groups": 6,
        "num_policies": 4,
    }
}


def wire(api, flat=None, nested=None, *, one=None, groups=GROUPS):
    """Routes for the site, groups and policy reads. `one` maps policy_id -> GET-one entry."""
    default_flat, default_nested = site_state()
    flat = default_flat if flat is None else flat
    nested = default_nested if nested is None else nested
    api.get("/api/v2/Site/").respond(json=SITES)
    api.get("/api/v2/groups").respond(json=groups)
    api.get("/api/v2/group-policies/policychecker").respond(json=CHECKER)
    routes = {
        "nested": api.get("/api/v2/group-policies", params={"format": "nested"}).respond(
            json={"result": nested}
        ),
        "flat": api.get("/api/v2/group-policies").respond(json={"result": flat}),
    }
    entries = one or {e["policy"]["policy_id"]: e for e in flat}
    for pid, entry in entries.items():
        body = {"result": {**entry, "rks": {"green": True, "orange": True, "red": False, "yellow": True}}}
        routes[pid] = api.get(f"/api/v2/group-policies/{pid}").respond(json=body)
    return routes


async def run(settings, transport, name, args, **kw):
    return await call(settings, transport, "policies", name, args, **kw)


NEW_RULE = rule(
    5001, 555, dst_group_negate=False, dst_port_group_id=0, src_zone_group_id=0, src_zone_negate=False
)
CREATE = {"site_id": SITE_ID, "name": "allow-db", "action": "accept", "src_group": 11, "dst_group": 12}


async def test_policy_tools_are_registered(settings, transport):
    tools = await tool_schemas(settings, transport, "policies")
    assert set(tools) == {
        "ztb_create_group_policy",
        "ztb_update_group_policy",
        "ztb_update_group_policy_rule",
        "ztb_reorder_group_policies",
        "ztb_delete_group_policy",
    }  # no rule create: a second rule gets its own slot in the site's order (lab-verified)
    create = tools["ztb_create_group_policy"].input_schema
    assert {"src_group", "dst_group"} <= set(create["required"])  # wildcards are never a default
    for tool in tools.values():
        assert "plan" not in tool.input_schema["properties"]


# ---- create policy ---------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("placement", "sequence"),
    [
        ({"placement": "bottom"}, 3),
        ({"placement": "top"}, 1),
        ({"before_policy_id": 102}, 2),
        ({"after_policy_id": 101}, 2),
    ],
)
async def test_create_policy_body_and_sequence(settings, api, transport, placement, sequence):
    wire(api)
    write = api.post("/api/v2/group-policies").respond(201, json={"result": {"policy": {"policy_id": 555}}})
    others = other_writes(api)
    ask = prompt()
    result = await run(
        settings, transport, "ztb_create_group_policy", {**CREATE, **placement}, elicitation=ask
    )
    assert sent(write) == {
        "name": "allow-db",
        "site_id": SITE_ID,
        "type": "user",
        "action": "accept",
        "sequence_number": sequence,
        "src_group_id_set": [11],
        "dst_group_id_set": [12],
        "src_port_group_id": 0,
        "dst_port_group_id": 0,
        "src_zone_group_id": 0,
        "dst_zone_group_id": 0,
        "ts_group_id": 0,
        "src_group_negate": False,
        "dst_group_negate": False,
        "dst_port_group_negate": False,
        "src_zone_group_negate": False,
        "dst_zone_group_negate": False,
        "log": False,
        "disable_logging": False,
        "disable_log_throttling": False,
        "is_shadow_policy": False,
        "rks": {"green": True, "yellow": False, "orange": False, "red": False},
    }
    assert write.call_count == 1 and not others.called
    message = ask.messages[0]
    assert "ransomware_kill_switch_levels" in message
    assert "server validation" in message and "unused group" in message
    assert result.structured_content["status"] == "applied"


async def test_create_policy_verifies_position_and_returns_the_id(settings, api, transport):
    flat, nested = site_state()
    new = {
        "policy_id": 555,
        "name": "allow-db",
        "is_module": False,
        "sequence_number": 3,
        "policy": policy(555, "allow-db"),
        "policy_rules": [
            rule(
                5001,
                555,
                dst_group_negate=False,
                dst_port_group_id=0,
                src_zone_group_id=0,
                src_zone_negate=False,
            )
        ],
    }
    after = nested[:2] + [new] + nested[2:]
    routes = wire(api)
    routes["nested"].mock(
        side_effect=lambda r: httpx.Response(200, json={"result": after if write.called else nested})
    )
    write = api.post("/api/v2/group-policies").respond(201, json={"result": {}})
    out = (
        await run(
            settings,
            transport,
            "ztb_create_group_policy",
            {**CREATE, "placement": "bottom"},
            elicitation=prompt(),
        )
    ).structured_content
    assert out["phase"] == "verified"
    evidence = out["evidence"]
    assert evidence["policy_id"] == 555 and evidence["position"] == 3 and evidence["position_as_requested"]
    assert evidence["persisted"] is True and evidence["deployment"] == "not observable via the ZTB API"


async def test_create_policy_at_the_wrong_position_warns(settings, api, transport):
    flat, nested = site_state()
    new = {
        "policy_id": 555,
        "name": "allow-db",
        "is_module": False,
        "sequence_number": 1,
        "policy": policy(555, "allow-db"),
        "policy_rules": [
            rule(
                5001,
                555,
                dst_group_negate=False,
                dst_port_group_id=0,
                src_zone_group_id=0,
                src_zone_negate=False,
            )
        ],
    }
    routes = wire(api)
    routes["nested"].mock(
        side_effect=lambda r: httpx.Response(200, json={"result": [new] + nested if write.called else nested})
    )
    write = api.post("/api/v2/group-policies").respond(201, json={"result": {}})
    out = (
        await run(
            settings,
            transport,
            "ztb_create_group_policy",
            {**CREATE, "placement": "bottom"},
            elicitation=prompt(),
        )
    ).structured_content
    assert out["evidence"]["position_as_requested"] is False
    assert "ztb_reorder_group_policies" in out["evidence"]["warning"]


@pytest.mark.parametrize(
    ("args", "blocker"),
    [
        ({"name": "Allow-Web"}, "already has a policy named"),
        (
            {
                "dst_group_negate": True,
                "dst_port_group": 21,
                "src_zone_group": 31,
                "src_zone_negate": True,
                "name": "dup",
            },
            "identical rule",
        ),
        ({"src_group": 21}, "not a source/destination group"),
        ({"dst_group": 31}, "not a source/destination group"),
        ({"dst_group": 41}, "not a source/destination group"),
        ({"dst_port_group": 11}, "not an l4port group"),
        ({"src_zone_group": 12}, "not a zone group"),
        ({"dst_group": 99}, "group 99 not found"),
        ({"src_group": "any", "src_group_negate": True}, "negating 'any'"),
        ({"before_policy_id": 201}, "not a user policy"),
    ],
)
async def test_create_policy_blockers(settings, api, transport, args, blocker):
    wire(api)
    others = other_writes(api)
    ask = prompt()
    request = {**CREATE, **args}
    if "before_policy_id" not in args:
        request["placement"] = "bottom"
    out = (
        await run(settings, transport, "ztb_create_group_policy", request, elicitation=ask)
    ).structured_content
    assert out["phase"] == "blocked", out
    assert any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not ask.messages and not others.called


async def test_create_policy_unknown_site_is_blocked(settings, api, transport):
    wire(api)
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_create_group_policy",
            {**CREATE, "site_id": "22222222-2222-2222-2222-222222222222", "placement": "top"},
        )
    ).structured_content
    assert out["phase"] == "blocked" and any("site exists" in b for b in out["blockers"])
    assert not others.called


async def test_create_policy_predicts_shadowing(settings, api, transport):
    wire(api)
    others = other_writes(api)
    out = (
        await run(
            settings, transport, "ztb_create_group_policy", {**CREATE, "placement": "bottom", "dry_run": True}
        )
    ).structured_content
    # deny-db (drop, any -> db-servers) comes earlier and matches everything the new rule matches
    assert any(
        w.startswith("prediction (local)") and "deny-db" in w and "shadowed" in w for w in out["warnings"]
    )
    assert not others.called


@pytest.mark.parametrize(
    "args",
    [
        {k: v for k, v in CREATE.items() if k != "src_group"},  # source is required
        {**CREATE},  # no placement
        {**CREATE, "placement": "top", "after_policy_id": 101},  # two placements
        {**CREATE, "placement": "top", "action": "allow"},
        {**CREATE, "placement": "top", "src_group": 0},
        {**CREATE, "placement": "top", "confirm": True},
    ],
)
async def test_create_policy_input_is_validated(settings, api, transport, args):
    wire(api)
    others = other_writes(api)
    result = await run(settings, transport, "ztb_create_group_policy", args)
    assert result.is_error and not others.called


async def test_create_policy_dry_run_and_decline_send_nothing(settings, api, transport):
    wire(api)
    others = other_writes(api)
    dry = (
        await run(
            settings, transport, "ztb_create_group_policy", {**CREATE, "placement": "top", "dry_run": True}
        )
    ).structured_content
    assert dry["phase"] == "preview" and dry["current"]["placement"]["sequence_number"] == 1
    assert dry["current"]["placement"]["before"].startswith("'allow-web'")
    declined = (
        await run(
            settings,
            transport,
            "ztb_create_group_policy",
            {**CREATE, "placement": "top"},
            elicitation=prompt("decline"),
        )
    ).structured_content
    assert declined["status"] == "cancelled"
    assert not others.called


async def test_create_policy_lost_response_is_read_back_and_not_resent(settings, api, transport):
    flat, nested = site_state()
    new = {
        "policy_id": 555,
        "name": "allow-db",
        "is_module": False,
        "sequence_number": 3,
        "policy": policy(555, "allow-db"),
        "policy_rules": [NEW_RULE],
    }
    routes = wire(api)
    routes["nested"].mock(
        side_effect=lambda r: httpx.Response(
            200, json={"result": nested[:2] + [new] + nested[2:] if write.called else nested}
        )
    )
    write = api.post("/api/v2/group-policies").mock(side_effect=httpx.ReadTimeout("lost"))
    out = (
        await run(
            settings,
            transport,
            "ztb_create_group_policy",
            {**CREATE, "placement": "bottom"},
            elicitation=prompt(),
        )
    ).structured_content
    assert write.call_count == 1
    assert out["status"] == "applied" and out["evidence"]["policy_id"] == 555


async def test_create_policy_lost_response_without_the_policy_is_not_applied(settings, api, transport):
    wire(api)
    write = api.post("/api/v2/group-policies").respond(502)
    result = await run(
        settings,
        transport,
        "ztb_create_group_policy",
        {**CREATE, "placement": "bottom"},
        elicitation=prompt(),
    )
    assert result.is_error and "not applied" in text(result)
    assert write.call_count == 1


# ---- update policy ---------------------------------------------------------------------------------


async def test_update_policy_rebuilds_the_set_based_body_from_policy_and_rule(settings, api, transport):
    wire(api)
    write = api.put("/api/v2/group-policies/101").respond(json={"result": {}})
    others = other_writes(api)
    ask = prompt()
    result = await run(
        settings,
        transport,
        "ztb_update_group_policy",
        {"policy_id": 101, "name": "allow-web-2", "log": False},
        elicitation=ask,
    )
    out = result.structured_content
    assert sent(write) == {
        "name": "allow-web-2",
        "policy_description": None,
        "site_id": SITE_ID,  # from the policy's site name: the policy has none, the rule's is ""
        "type": "user",
        "action": "accept",
        "action_params": None,
        "src_group_id_set": [11],
        "dst_group_id_set": [12],
        "dst_app_segment_id_set": [],
        "src_port_group_id": 0,
        "dst_port_group_id": 21,
        "src_zone_group_id": 31,
        "dst_zone_group_id": 0,
        "ts_group_id": 0,
        "src_group_negate": False,
        "dst_group_negate": True,
        "dst_port_group_negate": False,
        "src_zone_group_negate": True,  # GET src_zone_negate
        "dst_zone_group_negate": False,
        "log": False,
        "disable_logging": False,
        "disable_log_throttling": False,
        "is_shadow_policy": False,
        "rks": {"green": True, "orange": True, "red": False, "yellow": True},
        "sequence_number": 1,  # from format=nested
    }
    assert write.call_count == 1 and not others.called
    assert {d["field"] for d in out["diff"]} == {"name", "log"}
    assert "body" not in out["request"]
    assert out["observed"] == {"hit_count": 5}
    assert '"hit_count"' not in ask.messages[0]  # volatile: never in the confirmation


@pytest.mark.parametrize(
    ("change", "blocker"),
    [
        ({"type": "global"}, "only user policies"),
        ({"is_module": True}, "policy module"),
        ({"is_recommended": True}, "Policy Recommender"),
        ({"is_shadow_policy": True}, "shadow"),
        ({"template_id": "tpl-1"}, "template"),
        ({"site_name": "elsewhere"}, "site could not be determined"),
    ],
)
async def test_update_policy_blockers(settings, api, transport, change, blocker):
    flat, nested = site_state()
    entry = copy.deepcopy(flat[0])
    entry["policy"].update(change)
    wire(api, one={101: entry})
    others = other_writes(api)
    out = (
        await run(settings, transport, "ztb_update_group_policy", {"policy_id": 101, "log": False})
    ).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not others.called


async def test_update_policy_with_two_rules_is_blocked(settings, api, transport):
    flat, _ = site_state()
    entry = copy.deepcopy(flat[0])
    entry["policy_rules"].append(rule(1009, 101, sequence_number=2))
    wire(api, one={101: entry})
    others = other_writes(api)
    out = (
        await run(settings, transport, "ztb_update_group_policy", {"policy_id": 101, "log": False})
    ).structured_content
    assert out["phase"] == "blocked" and any("2 rules" in b for b in out["blockers"])
    assert not others.called


async def test_update_policy_no_change_and_empty_input(settings, api, transport):
    wire(api)
    others = other_writes(api)
    ask = prompt()
    same = (
        await run(
            settings,
            transport,
            "ztb_update_group_policy",
            {"policy_id": 101, "name": "allow-web"},
            elicitation=ask,
        )
    ).structured_content
    assert same["phase"] == "no_change" and not ask.messages
    assert (await run(settings, transport, "ztb_update_group_policy", {"policy_id": 101})).is_error
    assert not others.called


async def test_update_policy_lost_response_reads_back(settings, api, transport):
    flat, _ = site_state()
    rks = {"green": True, "orange": True, "red": False, "yellow": True}
    stored = {**flat[0], "rks": rks}
    renamed = copy.deepcopy(stored)
    renamed["policy"]["name"] = "allow-web-2"
    routes = wire(api)
    routes[101].mock(
        side_effect=lambda r: httpx.Response(200, json={"result": renamed if write.called else stored})
    )
    write = api.put("/api/v2/group-policies/101").mock(side_effect=httpx.ReadTimeout("lost"))
    out = (
        await run(
            settings,
            transport,
            "ztb_update_group_policy",
            {"policy_id": 101, "name": "allow-web-2"},
            elicitation=prompt(),
        )
    ).structured_content
    assert write.call_count == MAX_ATTEMPTS  # safe_to_repeat: client retries, then one read-back, no resend
    assert out["phase"] == "verified" and out["evidence"]["rule_id_kept"] is True


# ---- update rule ------------------------------------------------------------------------------------

EXPECTED_RULE_BODY = {
    "action": "accept",
    "action_params": None,
    "dst_app_segment_id": None,
    "dst_group_id": 12,
    "dst_group_negate": True,
    "dst_port_group_id": 21,
    "dst_port_group_negate": False,
    "dst_zone_group_id": 0,
    "dst_zone_group_negate": False,
    "log": True,
    "policy_id": 101,
    "sequence_number": 1,
    "site_id": SITE_ID,
    "src_group_id": 11,
    "src_group_negate": False,
    "src_port_group_id": 0,
    "src_zone_group_id": 31,
    "src_zone_group_negate": True,
    "ts_group_id": 0,
    "type": "user",
}


def test_rule_round_trip_reproduces_every_flag():
    """An unchanged rule GET -> PUT body keeps every field, zone negation included."""
    raw = rule_put_raw(rule(1001, 101), policy_type="user", site_id=SITE_ID)
    unchanged = merge_update(raw, constructed(_RulePut, {"action": "accept"}), RULE_CONTRACT)
    assert unchanged.no_change and unchanged.body == EXPECTED_RULE_BODY
    flipped = merge_update(raw, constructed(_RulePut, rule_put_values(RulePatch(log=False))), RULE_CONTRACT)
    assert flipped.body == EXPECTED_RULE_BODY | {"log": False}
    assert flipped.diff == ({"field": "log", "before": True, "after": False},)
    # IDs the spec types as strings are sent as ints
    as_strings = rule(1001, 101, src_group_id="11", dst_zone_group_id="0")
    assert (
        merge_update(
            rule_put_raw(as_strings, policy_type="user", site_id=SITE_ID),
            constructed(_RulePut, {"log": True}),
            RULE_CONTRACT,
        ).body
        == EXPECTED_RULE_BODY
    )


def rule_routes(api, the_rule=None, **kw):
    routes = wire(api, **kw)
    routes["rule"] = api.get("/api/v2/group-policy-rules/1001").respond(
        json={"result": the_rule or rule(1001, 101)}
    )
    return routes


async def test_update_rule_changes_one_slot_and_keeps_the_rest(settings, api, transport):
    rule_routes(api)
    write = api.put("/api/v2/group-policy-rules/1001").respond(json={"result": {}})
    others = other_writes(api)
    ask = prompt()
    result = await run(
        settings,
        transport,
        "ztb_update_group_policy_rule",
        {"rule_id": 1001, "changes": {"dst_zone_group": 32}},
        elicitation=ask,
    )
    out = result.structured_content
    assert sent(write) == EXPECTED_RULE_BODY | {"dst_zone_group_id": 32}
    assert out["diff"] == [{"field": "dst_zone_group_id", "before": 0, "after": 32}]
    assert "body" not in out["request"] and not others.called
    assert "server validation" in ask.messages[0]


async def test_update_rule_any_is_id_zero_and_negation_maps_to_the_put_name(settings, api, transport):
    rule_routes(api)
    write = api.put("/api/v2/group-policy-rules/1001").respond(json={})
    await run(
        settings,
        transport,
        "ztb_update_group_policy_rule",
        {"rule_id": 1001, "changes": {"dst_port_group": "any", "src_zone_negate": False}},
        elicitation=prompt(),
    )
    assert sent(write) == EXPECTED_RULE_BODY | {"dst_port_group_id": 0, "src_zone_group_negate": False}


@pytest.mark.parametrize(
    ("changes", "blocker"),
    [
        ({"dst_port_group": 11}, "not an l4port group"),
        ({"src_zone_group": 21}, "not a zone group"),
        ({"dst_zone_negate": True}, "negating 'any'"),
    ],
)
async def test_update_rule_slot_blockers(settings, api, transport, changes, blocker):
    rule_routes(api)
    others = other_writes(api)
    out = (
        await run(settings, transport, "ztb_update_group_policy_rule", {"rule_id": 1001, "changes": changes})
    ).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not others.called


async def test_update_rule_that_would_duplicate_another_is_blocked(settings, api, transport):
    flat, nested = site_state()
    other = rule(1002, 102, action="accept")  # same match as rule 1001, except it is about to become equal
    routes = wire(api)
    api.get("/api/v2/group-policy-rules/1002").respond(json={"result": {**other, "log": False}})
    flat[1]["policy_rules"] = [other]
    routes["flat"].respond(json={"result": flat})
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_update_group_policy_rule",
            {"rule_id": 1002, "changes": {"log": True}},
        )
    ).structured_content
    assert out["phase"] == "blocked" and any("identical rule" in b for b in out["blockers"])
    assert not others.called


async def test_update_rule_of_a_module_policy_is_blocked(settings, api, transport):
    flat, _ = site_state()
    entry = copy.deepcopy(flat[0])
    entry["policy"]["is_module"] = True
    rule_routes(api, one={101: entry})
    others = other_writes(api)
    out = (
        await run(
            settings, transport, "ztb_update_group_policy_rule", {"rule_id": 1001, "changes": {"log": False}}
        )
    ).structured_content
    assert out["phase"] == "blocked" and not others.called


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"log": None},
        {"lgo": True},
        {"dst_group": "all"},
        {"ts_group_id": 41},
        {"src_zone_group_negate": True},
    ],
)
async def test_update_rule_rejects_bad_changes(settings, api, transport, changes):
    rule_routes(api)
    others = other_writes(api)
    result = await run(
        settings, transport, "ztb_update_group_policy_rule", {"rule_id": 1001, "changes": changes}
    )
    assert result.is_error and not others.called


async def test_update_rule_no_change(settings, api, transport):
    rule_routes(api)
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(
            settings,
            transport,
            "ztb_update_group_policy_rule",
            {"rule_id": 1001, "changes": {"log": True}},
            elicitation=ask,
        )
    ).structured_content
    assert out["phase"] == "no_change" and not ask.messages and not others.called


async def test_update_rule_lost_response_reads_back(settings, api, transport):
    routes = rule_routes(api)
    routes["rule"].mock(
        side_effect=lambda r: httpx.Response(200, json={"result": rule(1001, 101, log=not write.called)})
    )
    write = api.put("/api/v2/group-policy-rules/1001").mock(side_effect=httpx.ReadTimeout("lost"))
    out = (
        await run(
            settings,
            transport,
            "ztb_update_group_policy_rule",
            {"rule_id": 1001, "changes": {"log": False}},
            elicitation=prompt(),
        )
    ).structured_content
    assert write.call_count == MAX_ATTEMPTS
    assert out["phase"] == "verified" and out["evidence"]["other_fields_unchanged"] is True


# ---- reorder ----------------------------------------------------------------------------------------


async def test_reorder_assigns_the_existing_sequence_numbers(settings, api, transport):
    flat, nested = site_state()
    swapped = copy.deepcopy(nested)
    swapped[0]["sequence_number"], swapped[1]["sequence_number"] = 2, 1
    swapped = [swapped[1], swapped[0]] + swapped[2:]
    routes = wire(api)
    routes["nested"].mock(
        side_effect=lambda r: httpx.Response(200, json={"result": swapped if write.called else nested})
    )
    write = api.post("/api/v2/group-policies/resequence").respond(json={})
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(
            settings,
            transport,
            "ztb_reorder_group_policies",
            {"site_id": SITE_ID, "ordered_policy_ids": [102, 101]},
            elicitation=ask,
        )
    ).structured_content
    assert sent(write) == {
        "policy_sequence": [
            {"policy_id": 102, "sequence_number": 1},
            {"policy_id": 101, "sequence_number": 2},
        ]
    }
    assert dict(write.calls[0].request.url.params) == {"site_id": SITE_ID}
    assert out["phase"] == "verified" and not others.called
    assert out["diff"][0]["before"][0].startswith("'allow-web'")


async def test_reorder_lost_response_is_not_resent(settings, api, transport):
    wire(api)
    write = api.post("/api/v2/group-policies/resequence").mock(side_effect=httpx.ReadTimeout("lost"))
    result = await run(
        settings,
        transport,
        "ztb_reorder_group_policies",
        {"site_id": SITE_ID, "ordered_policy_ids": [102, 101]},
        elicitation=prompt(),
    )
    assert result.is_error and "not applied" in text(result)
    assert write.call_count == 1  # resequence is an action: never retried


@pytest.mark.parametrize(
    ("ids", "blocker"),
    [([101], "missing"), ([101, 102, 201], "not user policies"), ([101, 102, 999], "not user policies")],
)
async def test_reorder_needs_exactly_the_sites_user_policies(settings, api, transport, ids, blocker):
    wire(api)
    others = other_writes(api)
    out = (
        await run(
            settings, transport, "ztb_reorder_group_policies", {"site_id": SITE_ID, "ordered_policy_ids": ids}
        )
    ).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"])
    assert not others.called


async def test_reorder_rejects_duplicates_and_sites_with_modules(settings, api, transport):
    flat, nested = site_state()
    wire(
        api,
        nested=nested[:1]
        + [{"module_id": 9, "module_name": "baseline", "is_module": True, "sequence_number": 2}]
        + nested[1:],
    )
    others = other_writes(api)
    assert (
        await run(
            settings,
            transport,
            "ztb_reorder_group_policies",
            {"site_id": SITE_ID, "ordered_policy_ids": [101, 101]},
        )
    ).is_error
    out = (
        await run(
            settings,
            transport,
            "ztb_reorder_group_policies",
            {"site_id": SITE_ID, "ordered_policy_ids": [102, 101]},
        )
    ).structured_content
    assert out["phase"] == "blocked" and any("module" in b for b in out["blockers"])
    assert not others.called


async def test_reorder_same_order_is_no_change(settings, api, transport):
    wire(api)
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_reorder_group_policies",
            {"site_id": SITE_ID, "ordered_policy_ids": [101, 102]},
        )
    ).structured_content
    assert out["phase"] == "no_change" and not others.called


# ---- delete -------------------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_delete_policy_verifies_and_hit_counts_never_reprompt(settings, api, transport, mode):
    flat, _ = site_state()
    reads = []

    def one(request):
        reads.append(1)
        if delete.called:
            return httpx.Response(404, json={"message": "not found"})
        return httpx.Response(
            200, json={"result": {**flat[0], "hit_count": len(reads)}}
        )  # traffic keeps counting

    wire(api)
    api.get("/api/v2/group-policies/101").mock(side_effect=one)
    delete = api.delete("/api/v2/group-policies/101").respond(json={})
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(
            settings, transport, "ztb_delete_group_policy", {"policy_id": 101}, elicitation=ask, mode=mode
        )
    ).structured_content
    assert len(ask.messages) == 1  # a moving counter doesn't change the question
    assert out["phase"] == "verified" and delete.call_count == 1 and not others.called
    assert "allow-web" in ask.messages[0] and "hit_count" not in ask.messages[0]
    assert "observed" in out


@pytest.mark.parametrize("pid", [201, 301])
async def test_delete_global_or_system_policy_is_blocked(settings, api, transport, pid):
    wire(api)
    others = other_writes(api)
    out = (await run(settings, transport, "ztb_delete_group_policy", {"policy_id": pid})).structured_content
    assert out["phase"] == "blocked" and not others.called


async def test_delete_policy_lost_response_is_read_back(settings, api, transport):
    flat, _ = site_state()
    wire(api)
    api.get("/api/v2/group-policies/101").mock(
        side_effect=lambda r: (
            httpx.Response(404, json={}) if delete.called else httpx.Response(200, json={"result": flat[0]})
        )
    )
    delete = api.delete("/api/v2/group-policies/101").mock(side_effect=httpx.ReadTimeout("lost"))
    out = (
        await run(settings, transport, "ztb_delete_group_policy", {"policy_id": 101}, elicitation=prompt())
    ).structured_content
    assert out["phase"] == "verified" and delete.call_count == 1


async def test_delete_policy_dry_run_and_decline_send_nothing(settings, api, transport):
    wire(api)
    others = other_writes(api)
    dry = (
        await run(settings, transport, "ztb_delete_group_policy", {"policy_id": 101, "dry_run": True})
    ).structured_content
    assert dry["phase"] == "preview" and dry["observed"] == {"hit_count": 5}
    declined = (
        await run(
            settings, transport, "ztb_delete_group_policy", {"policy_id": 101}, elicitation=prompt("decline")
        )
    ).structured_content
    assert declined["phase"] == "cancelled"
    assert not others.called


async def test_update_policy_without_a_readable_rks_is_blocked(settings, api, transport):
    """The set-based PUT carries rks: if the GET doesn't return it as an object, nothing is guessed."""
    flat, _ = site_state()
    wire(api)
    api.get("/api/v2/group-policies/101").respond(json={"result": flat[0]})  # rks is "" here
    others = other_writes(api)
    out = (
        await run(settings, transport, "ztb_update_group_policy", {"policy_id": 101, "log": False})
    ).structured_content
    assert out["phase"] == "blocked" and any(b.startswith("rks: missing") for b in out["blockers"])
    assert not others.called


# ---- review regressions ---------------------------------------------------------------------------


@pytest.mark.parametrize("flag", [{"template_id": 5}, {"is_recommended": True}, {"is_shadow_policy": True}])
async def test_reorder_refuses_to_move_template_recommended_or_shadow_policies(
    settings, api, transport, flag
):
    flat, nested = site_state()
    flat, nested = copy.deepcopy(flat), copy.deepcopy(nested)
    nested[0]["policy"].update(flag)
    flat[0]["policy"].update(flag)
    wire(api, flat, nested)
    write = api.post("/api/v2/group-policies/resequence").respond(json={})
    others = other_writes(api)
    result = await call(
        settings,
        transport,
        "policies",
        "ztb_reorder_group_policies",
        {"site_id": SITE_ID, "ordered_policy_ids": [102, 101]},
        elicitation=prompt(),
    )
    out = result.structured_content
    assert out["phase"] == "cancelled" or out["phase"] == "blocked", out
    assert any("can't be moved" in b for b in out.get("blockers") or []), out
    assert not write.called and not others.called


async def test_update_rule_keeps_dst_app_segment_id_a_string(settings, api, transport):
    segment = "216196257331281234"
    the_rule = rule(1001, 101, dst_app_segment_id=segment, dst_app_segment_name="app-1")
    rule_routes(api, the_rule=the_rule)
    write = api.put("/api/v2/group-policy-rules/1001").respond(json={"result": {}})
    await call(
        settings,
        transport,
        "policies",
        "ztb_update_group_policy_rule",
        {"rule_id": 1001, "changes": {"log": False}},
        elicitation=prompt(),
    )
    assert sent(write)["dst_app_segment_id"] == segment


# ---- "any" source/destination (lab-verified: group ID 0 there makes the policy POST answer 500) --


async def test_create_policy_any_endpoint_is_the_built_in_allow_all_group(settings, api, transport):
    wire(api)
    write = api.post("/api/v2/group-policies").respond(201, json={"result": {"policy": {"policy_id": 555}}})
    ask = prompt()
    result = await run(
        settings,
        transport,
        "ztb_create_group_policy",
        {**CREATE, "dst_group": "any", "dst_port_group": "any", "placement": "bottom"},
        elicitation=ask,
    )
    body = sent(write)
    assert body["src_group_id_set"] == [11] and body["dst_group_id_set"] == [4]
    assert body["dst_port_group_id"] == 0  # ports and zones keep 0
    assert "any (System-Allow-All-Group (id 4" in ask.messages[0]
    assert result.structured_content["status"] == "applied"


@pytest.mark.parametrize(
    "groups",
    [
        {"result": [g for g in GROUPS["result"] if g["group_id"] != 4]},
        {
            "result": [
                *GROUPS["result"][:-1],
                {**ALLOW_ALL, "member_attributes": {"ip_prefix": ["10.0.0.0/8"]}},
            ]
        },
        {"result": [*GROUPS["result"][:-1], {**ALLOW_ALL, "owner": "user"}]},
        {"result": [*GROUPS["result"], {**ALLOW_ALL, "group_id": 5}]},
    ],
)
async def test_create_policy_any_endpoint_blocks_without_a_valid_allow_all_group(
    settings, api, transport, groups
):
    wire(api, groups=groups)
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(
            settings,
            transport,
            "ztb_create_group_policy",
            {**CREATE, "src_group": "any", "placement": "bottom"},
            elicitation=ask,
        )
    ).structured_content
    assert out["phase"] == "blocked" and any("System-Allow-All-Group" in b for b in out["blockers"])
    assert not others.called and not ask.messages


async def test_negating_any_endpoint_is_blocked(settings, api, transport):
    wire(api)
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_create_group_policy",
            {**CREATE, "dst_group": "any", "dst_group_negate": True, "placement": "bottom"},
        )
    ).structured_content
    assert out["phase"] == "blocked" and any("negating 'any'" in b for b in out["blockers"])
    assert not others.called


async def test_update_rule_any_endpoint_is_the_allow_all_group(settings, api, transport):
    rule_routes(api)
    write = api.put("/api/v2/group-policy-rules/1001").respond(json={})
    await run(
        settings,
        transport,
        "ztb_update_group_policy_rule",
        {"rule_id": 1001, "changes": {"src_group": "any"}},
        elicitation=prompt(),
    )
    assert sent(write) == EXPECTED_RULE_BODY | {"src_group_id": 4}


def test_allow_all_group_counts_as_a_wildcard_in_the_shadowing_prediction():
    wide = {k: 0 for k in MATCH_IDS + MATCH_FIXED_IDS} | {"src_group_id": 4, "dst_group_id": 4}
    narrow = wide | {"src_group_id": 11, "dst_group_id": 12}
    assert covers(wide, narrow, frozenset({4})) and not covers(wide, narrow)


# ---- Ransomware Kill Switch levels (lab-verified: a policy POST without one is HTTP 400) ---------


def _created_entry(rks):
    return {
        "policy_id": 555,
        "name": "allow-db",
        "is_module": False,
        "sequence_number": 3,
        "policy": policy(555, "allow-db"),
        "rks": rks,
        "policy_rules": [
            rule(
                5001,
                555,
                dst_group_negate=False,
                dst_port_group_id=0,
                src_zone_group_id=0,
                src_zone_negate=False,
            )
        ],
    }


@pytest.mark.parametrize(
    ("stored", "phase"),
    [
        ({"green": False, "yellow": False, "orange": True, "red": True}, "verified"),
        ({"green": True, "yellow": False, "orange": False, "red": False}, "accepted"),
    ],
)
async def test_create_policy_sends_the_given_rks_levels_and_checks_them(
    settings, api, transport, stored, phase
):
    _flat, nested = site_state()
    after = nested[:2] + [_created_entry(stored)] + nested[2:]
    routes = wire(api)
    routes["nested"].mock(
        side_effect=lambda r: httpx.Response(200, json={"result": after if write.called else nested})
    )
    write = api.post("/api/v2/group-policies").respond(201, json={"result": {}})
    out = (
        await run(
            settings,
            transport,
            "ztb_create_group_policy",
            {**CREATE, "placement": "bottom", "rks_states": ["red", "orange"]},
            elicitation=prompt(),
        )
    ).structured_content
    assert sent(write)["rks"] == {"green": False, "yellow": False, "orange": True, "red": True}
    assert out["phase"] == phase


@pytest.mark.parametrize("rks_states", [[], ["blue"], "green"])
async def test_create_policy_rejects_bad_rks_levels(settings, api, transport, rks_states):
    wire(api)
    others = other_writes(api)
    result = await run(
        settings,
        transport,
        "ztb_create_group_policy",
        {**CREATE, "placement": "bottom", "rks_states": rks_states},
    )
    assert result.is_error and not others.called


async def test_reorder_blocks_a_policy_listed_in_more_than_one_slot(settings, api, transport):
    """A policy with two rules has two slots in the site order (lab-verified): no clean reorder."""
    flat, nested = site_state()
    second = copy.deepcopy(nested[0]) | {"sequence_number": 3}
    nested = nested[:2] + [second] + nested[2:]
    for i, entry in enumerate(nested):
        if i > 2 and entry.get("sequence_number"):
            entry["sequence_number"] += 1
    wire(api, nested=nested)
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_reorder_group_policies",
            {"site_id": SITE_ID, "ordered_policy_ids": [102, 101]},
        )
    ).structured_content
    assert out["phase"] == "blocked" and any("more than one position" in b for b in out["blockers"])
    assert not others.called


async def test_update_policy_reports_the_new_rule_id_ztb_assigns(settings, api, transport):
    """ZTB replaces the rule on a policy PUT (lab-verified): same match, new rule_id."""
    flat, _ = site_state()
    stored = {**flat[0], "rks": {"green": True, "orange": False, "red": False, "yellow": False}}
    updated = copy.deepcopy(stored)
    updated["policy"]["policy_description"] = "web tier"
    updated["policy_rules"][0]["rule_id"] = 9001
    routes = wire(api)
    routes[101].mock(
        side_effect=lambda r: httpx.Response(200, json={"result": updated if write.called else stored})
    )
    write = api.put("/api/v2/group-policies/101").respond(json={})
    ask = prompt()
    out = (
        await run(
            settings,
            transport,
            "ztb_update_group_policy",
            {"policy_id": 101, "description": "web tier"},
            elicitation=ask,
        )
    ).structured_content
    assert out["phase"] == "verified"
    assert out["evidence"]["rule_id_kept"] is False and out["evidence"]["rule_id_after"] == 9001
    assert "new rule_id" in ask.messages[0]
