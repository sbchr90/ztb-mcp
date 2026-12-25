import httpx

from tests.conftest import SITE_ID, query

GROUPS = {
    "count": 3,
    "result": [
        {"group_id": 2, "name": "lan", "display_name": "LAN Net"},
        {"group_id": 4, "name": "any4", "display_name": ""},
        {"group_id": 13, "name": "wan", "display_name": "WAN Zone"},
    ],
}
POLICY = {
    "policy": {"policy_id": 10, "name": "Block Guest", "type": "user", "rks": "x", "is_module": False},
    "policy_rules": [
        {"rule_id": 2, "sequence_number": 2, "action": "accept", "src_group_id": 0, "dst_group_id": 4},
        {
            "rule_id": 1,
            "sequence_number": 1,
            "action": "reject",
            "src_group_id": 2,
            "dst_group_id": 99,
            "dst_group_negate": True,
            "src_group_negate": False,
            "dst_zone_group_id": 13,
            "log": False,
        },
    ],
    "hit_count": 0,
}


async def test_list_policies_orders_rules_and_resolves_group_names(api, call):
    groups = api.get("/api/v2/groups").respond(json=GROUPS)
    api.get("/api/v2/groups/99").respond(404, json={"message": "group not found"})
    route = api.get("/api/v2/group-policies").respond(json={"count": 1, "result": [POLICY]})
    out = (
        await call("ztb_list_group_policies", {"site_id": SITE_ID, "gateway_type": "isolation"})
    ).structured_content
    assert query(route) == {"site_id": SITE_ID, "gateway_type": "isolation"}
    assert query(groups) == {"page": "0", "size": "1000"}  # site_id has no effect on /groups
    rules = out["policies"][0]["rules"]
    assert [r["rule_id"] for r in rules] == [1, 2]
    assert rules[0] == {
        "rule_id": 1,
        "sequence_number": 1,
        "action": "reject",
        "src_group": "LAN Net (id 2)",
        "src_group_id": 2,
        "dst_group": "group 99 (id 99)",  # unknown IDs stay visible
        "dst_group_id": 99,
        "dst_zone": "WAN Zone (id 13)",
        "dst_zone_group_id": 13,
        "dst_group_negate": True,
        "unresolved": ["dst_group"],
    }
    assert rules[1]["dst_group"] == "any4 (id 4)" and "src_group" not in rules[1]  # 0 means any
    assert rules[1]["any"] == ["src_group"]
    assert out["complete"] is False  # group 99 could not be resolved
    assert "rks" not in out["policies"][0]


def _rule(rule_id, seq, policy_id=10, **refs):
    return {"rule_id": rule_id, "policy_id": policy_id, "sequence_number": seq, "action": "accept", **refs}


async def test_api_names_are_used_first_and_zero_is_an_explicit_wildcard(api, call):
    groups = api.get("/api/v2/groups").respond(json=GROUPS)
    rule = _rule(
        1,
        1,
        src_group_id=2,
        src_group_name="LAN Net",
        dst_group_id=0,
        dst_group_name="",
        src_port_group_id=0,
        dst_port_group_id=0,
        dst_port_group_name="All",
        src_zone_group_id=0,
        src_zone_group_name="",
        ts_group_id=0,
        ts_group_name="None",
        src_zone_negate=False,
    )
    api.get("/api/v2/group-policy-rules/1").respond(json={"result": rule})
    out = (await call("ztb_get_group_policy_rule", {"rule_id": 1})).structured_content
    assert not groups.called  # every non-zero ID had a name in the rule itself
    assert out["src_group"] == "LAN Net (id 2)" and out["src_group_id"] == 2
    assert set(out["any"]) == {"dst_group", "src_port_group", "dst_port_group", "src_zone", "time_schedule"}
    assert "unresolved" not in out and out["complete"] is True
    assert out["src_zone_negate"] is False  # the detail read keeps every flag
    assert "dst_port_group_name" not in out  # folded into the "<name> (id N)" strings


async def test_get_rule_validates_and_reports_unknown(api, call):
    assert (await call("ztb_get_group_policy_rule", {"rule_id": 0})).is_error
    api.get("/api/v2/group-policy-rules/5").respond(404, json={"message": "rule not found"})
    result = await call("ztb_get_group_policy_rule", {"rule_id": 5})
    assert result.is_error and "ztb_list_group_policy_rules" in result.content[0].text


async def test_groups_on_late_pages_are_resolved(api, call):
    first = [{"group_id": 1000 + i, "name": f"g{i}"} for i in range(1000)]
    groups = api.get("/api/v2/groups")
    groups.side_effect = lambda request: httpx.Response(
        200,
        json={"result": first if request.url.params["page"] == "0" else [{"group_id": 7, "name": "late"}]},
    )
    api.get("/api/v2/group-policy-rules").respond(json={"result": [_rule(1, 1, src_group_id=7)]})
    out = (await call("ztb_list_group_policy_rules", {"policy_id": 10})).structured_content
    assert out["rules"][0]["src_group"] == "late (id 7)"
    assert [query(groups, n)["page"] for n in range(groups.call_count)] == ["0", "1"]
    assert out["complete"] is True and out["order"] == "single_policy"


async def test_repeated_group_pages_are_detected(api, call):
    same = [{"group_id": 1000 + i, "name": f"g{i}"} for i in range(1000)]
    groups = api.get("/api/v2/groups").respond(json={"result": same})  # ignores the page number
    api.get("/api/v2/groups/7").respond(json={"result": {"group_id": 7, "display_name": "by id"}})
    api.get("/api/v2/group-policy-rules").respond(json={"result": [_rule(1, 1, src_group_id=7)]})
    out = (await call("ztb_list_group_policy_rules", {"policy_id": 10})).structured_content
    assert groups.call_count == 2  # stopped at the first repeated page, not after 20
    assert out["rules"][0]["src_group"] == "by id (id 7)"  # found by the per-ID lookup
    assert any("repeated_page" in w for w in out["warnings"])


async def test_duplicate_group_names_keep_their_own_ids(api, call):
    api.get("/api/v2/groups").respond(
        json={
            "result": [
                {"group_id": 3, "display_name": "Printers"},
                {"group_id": 4, "display_name": "Printers"},
            ]
        }
    )
    api.get("/api/v2/group-policy-rules").respond(
        json={"result": [_rule(1, 1, src_group_id=3, dst_group_id=4)]}
    )
    rule = (await call("ztb_list_group_policy_rules", {"policy_id": 10})).structured_content["rules"][0]
    assert rule["src_group"] == "Printers (id 3)" and rule["src_group_id"] == 3
    assert rule["dst_group"] == "Printers (id 4)" and rule["dst_group_id"] == 4


async def test_rules_follow_the_policy_order_then_sequence(api, call):
    rules = [_rule(1, 2, 10), _rule(2, 1, 20), _rule(3, 1, 10), _rule(4, 1, 30)]
    api.get("/api/v2/group-policy-rules").respond(json={"result": rules})
    order = api.get("/api/v2/group-policies").respond(
        json={"result": [{"policy": {"policy_id": 20}}, {"policy": {"policy_id": 10}}]}
    )
    out = (
        await call("ztb_list_group_policy_rules", {"site_id": SITE_ID, "policy_type": "user"})
    ).structured_content
    assert query(order) == {"site_id": SITE_ID, "type": "user"}
    assert [r["rule_id"] for r in out["rules"]] == [2, 3, 1, 4]  # policy 20 before 10; 30 unknown, last
    assert [r.get("policy_sequence") for r in out["rules"]] == [1, 2, 2, None]
    assert out["order"] == "policy_list"
    assert any("not in the policy list" in w for w in out["warnings"])


async def test_rule_order_falls_back_when_the_policy_list_fails(api, call):
    api.get("/api/v2/group-policy-rules").respond(json={"result": [_rule(1, 1, 20), _rule(2, 1, 10)]})
    api.get("/api/v2/group-policies").respond(500, json={"message": "boom"})
    out = (await call("ztb_list_group_policy_rules", {})).structured_content
    assert [r["rule_id"] for r in out["rules"]] == [2, 1]
    assert out["order"] == "policy_id" and out["warnings"]


async def test_get_policy_returns_the_full_detail(api, call):
    entry = {
        "policy": {
            "policy_id": 10,
            "name": "Block Guest",
            "template_id": "tpl-1",
            "rks": {"state": "off"},
            "disable_log_throttling": False,
            "is_module": True,
            "updated_at": "2026-12-01T00:00:00Z",
        },
        "policy_rules": [
            _rule(1, 1, src_group_id=2, src_group_name="LAN Net", module_rule_id=5, updated_at="2026-12-01")
        ],
        "hit_count": 3,
    }
    api.get("/api/v2/group-policies/10").respond(json={"result": entry})
    out = (await call("ztb_get_group_policy", {"policy_id": 10})).structured_content
    assert out["template_id"] == "tpl-1" and out["rks"] == {"state": "off"} and out["is_module"] is True
    assert out["disable_log_throttling"] is False
    assert out["rules"][0]["module_rule_id"] == 5 and out["rules"][0]["updated_at"] == "2026-12-01"
    assert out["rules"][0]["src_group"] == "LAN Net (id 2)"
    assert out["hit_count"] == 3 and out["complete"] is True


async def test_get_group_includes_referencing_policies(api, call):
    api.get("/api/v2/groups/5").respond(json={"result": {"group_id": 5, "name": "cams", "members": None}})
    api.get("/api/v2/groups/5/policies").respond(
        json={"result": [{"type": "user", "policies": ["Block Cams"]}]}
    )
    out = (await call("ztb_get_group", {"group_id": 5})).structured_content
    assert out == {
        "group_id": 5,
        "name": "cams",
        "referenced_by_policies": [{"type": "user", "policies": ["Block Cams"]}],
        "availability": {"referenced_by_policies": "ok"},
    }


async def test_get_group_marks_truncated_members_and_failed_references(api, call):
    api.get("/api/v2/groups/5").respond(
        json={"result": {"group_id": 5, "name": "cams", "members": ["10.0.0.1"], "members_count": 40}}
    )
    api.get("/api/v2/groups/5/policies").respond(500, json={"message": "busy"})
    out = (await call("ztb_get_group", {"group_id": 5})).structured_content
    assert out["members_truncated"] is True
    assert out["referenced_by_policies"] == []
    assert out["availability"] == {"referenced_by_policies": "unavailable"}


async def test_list_groups_truncates_long_member_lists(api, call):
    route = api.get("/api/v2/groups").respond(
        json={
            "count": 1,
            "result": [{"group_id": 1, "name": "big", "members": [f"10.0.0.{i}" for i in range(30)]}],
        }
    )
    out = (await call("ztb_list_groups", {"recommended": False, "page": 2, "limit": 10})).structured_content
    assert query(route) == {"recommended": "false", "page": "1", "size": "10"}
    assert len(out["items"][0]["members"]) == 20 and out["items"][0]["members_truncated"] is True


async def test_find_groups_for_ip(api, call):
    route = api.get("/api/v2/group-membership/groups").respond(
        json={"count": 0, "result": [{"group_id": 1, "name": "Private", "type": "network", "members": None}]}
    )
    out = (
        await call("ztb_find_groups_for_ip", {"device_ip": "10.0.0.1", "port": 443, "exact_match": True})
    ).structured_content
    assert query(route) == {"device_ip": "10.0.0.1", "l4_port": "443", "exact_match": "1"}
    assert out["count"] == 1  # counted locally: the API's count is 0 here
    assert (await call("ztb_find_groups_for_ip", {"device_ip": "nope"})).is_error
