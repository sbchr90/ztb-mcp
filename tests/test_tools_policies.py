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
    api.get("/api/v2/groups").respond(json=GROUPS)
    route = api.get("/api/v2/group-policies").respond(json={"count": 1, "result": [POLICY]})
    out = (
        await call("ztb_list_group_policies", {"site_id": SITE_ID, "gateway_type": "isolation"})
    ).structured_content
    assert query(route) == {"site_id": SITE_ID, "gateway_type": "isolation"}
    rules = out["policies"][0]["rules"]
    assert [r["rule_id"] for r in rules] == [1, 2]
    assert rules[0] == {
        "rule_id": 1,
        "sequence_number": 1,
        "action": "reject",
        "src_group": "LAN Net (id 2)",
        "dst_group": "group 99 (id 99)",  # unknown IDs stay visible
        "dst_zone": "WAN Zone (id 13)",
        "dst_group_negate": True,
    }
    assert rules[1]["dst_group"] == "any4 (id 4)" and "src_group" not in rules[1]  # 0 means any
    assert "rks" not in out["policies"][0]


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
    }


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
