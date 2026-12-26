"""Composite reads: site health report, configuration snapshot and diff, local policy prediction."""

from tests.conftest import SITE_ID
from tests.test_tools_upgrades import mock_cluster, pair

PSK = "plaintext-bgp-secret-2"


def health_routes(api, members, **kw):
    mock_cluster(api, members, **kw)
    api.get(f"/api/v2/Site/siteByID/{SITE_ID}").respond(
        json={
            "result": {
                "id": SITE_ID,
                "name": "branch-1",
                "site_status": "up",
                "clusters": [{"cluster_id": 7}],
            }
        }
    )
    api.get("/api/v3/vrrp/vrrpstatus/7").respond(json={"status": "master"})
    api.get("/api/v2/dashboard/site-info").respond(
        json={
            "updates_count": 2,
            "access_gw_updates_count": 2,
            "isolation_gw_updates_count": 0,
            "gateways_count": 2,
        }
    )


async def test_health_report_ok(api, call):
    health_routes(api, pair(), bgp="Established", tunnels=["Established"])
    result = await call("ztb_get_site_health_report", {"site_id": SITE_ID})
    assert not result.is_error, result.content
    out = result.structured_content
    sections = out["sections"]
    assert {k: v["status"] for k, v in sections.items()} == {
        "site": "ok",
        "gateways": "ok",
        "ha": "ok",
        "tunnels": "degraded",  # the site's DTLS list has another gateway's tunnel down
        "routing": "ok",
        "alarms": "ok",
        "updates": "ok",
    }
    assert out["overall"] == "degraded"
    assert sections["updates"]["evidence"]["updates_count"] == 2


async def test_health_report_failed_sections_are_unknown_never_ok(api, call):
    health_routes(api, pair(b={"health_color": "red"}), alarms=["critical"])
    api.get("/api/v2/dashboard/site-info").respond(500, json={"message": "boom"})
    api.get("/api/v3/Bgp/bgpstatus/7").respond(503, json={"message": "down"})
    out = (await call("ztb_get_site_health_report", {"site_id": SITE_ID})).structured_content
    s = {k: v["status"] for k, v in out["sections"].items()}
    assert s["updates"] == "unknown" and s["routing"] == "unknown"
    assert s["gateways"] == "degraded" and s["ha"] == "degraded" and s["alarms"] == "degraded"
    assert out["availability"]["updates"] == "unavailable"


def snapshot_routes(api, *, psk=PSK, ntp="10.0.0.123"):
    mock_cluster(api, pair())
    api.get(f"/api/v2/Site/siteByID/{SITE_ID}").respond(
        json={"result": {"id": SITE_ID, "name": "branch-1", "secret_key": "site-secret", "site_status": "up"}}
    )
    api.get(f"/api/v2/Site/siteByID/{SITE_ID}/overview").respond(
        json={"result": {"clusters": [{"cluster_id": 7, "cluster_name": "c-1"}]}}
    )
    api.get("/api/v2/cluster/clusterByName/get").respond(
        json={"result": {"cluster_id": 7, "nat_enabled": True, "updated_at": "2026-12-01T00:00:00Z"}}
    )
    api.get("/api/v2/cluster/ntp-servers/7").respond(json={"response": {"cluster_id": 7, "ntp_servers": ntp}})
    api.get("/api/v2/Network/").respond(
        json={
            "result": {
                "count": 1,
                "rows": [{"id": "n1", "cluster_id": 7, "tag": "40", "status": "provisioned"}],
            }
        }
    )
    api.get("/api/v3/Staticroute/").respond(json={"result": {"count": 0, "rows": []}})
    api.get("/api/v3/Bgp/").respond(
        json={
            "result": {
                "count": 1,
                "rows": [{"bgp_id": "p", "id": "p-7", "cluster_id": 7, "psk": psk, "status": "red"}],
            }
        }
    )
    api.get("/api/v3/Ospf/config/7").respond(json={"statusCode": 204})
    api.get("/api/v3/vrrp/config/7").respond(json={"result": {"priority": 254}})
    api.get("/api/v2/group-policies").respond(
        json={
            "result": [
                {
                    "policy": {"policy_id": 1, "name": "p1", "type": "user"},
                    "policy_rules": [{"rule_id": 11, "action": "accept", "sequence_number": 1}],
                    "hit_count": 99,
                }
            ]
        }
    )


async def test_snapshot_is_redacted_and_hash_ignores_volatile_values(api, call):
    snapshot_routes(api)
    first = await call("ztb_get_configuration_snapshot", {"cluster_id": 7})
    assert not first.is_error, first.content
    out = first.structured_content
    assert out["incomplete"] == []
    text = first.content[0].text
    assert PSK not in text and "site-secret" not in text and "hit_count" not in text
    assert out["snapshot"]["bgp_peers"][0]["authentication_configured"] is True
    assert out["snapshot"]["ospf"] == {"configured": False}
    assert "status" not in out["snapshot"]["networks"][0]
    # the same configuration with other live values hashes the same
    api.get("/api/v3/Bgp/").respond(
        json={
            "result": {
                "count": 1,
                "rows": [{"bgp_id": "p", "id": "p-7", "cluster_id": 7, "psk": PSK, "status": "green"}],
            }
        }
    )
    again = (await call("ztb_get_configuration_snapshot", {"cluster_id": 7})).structured_content
    assert again["content_hash"] == out["content_hash"]


async def test_snapshot_marks_failed_sections_incomplete(api, call):
    snapshot_routes(api)
    api.get("/api/v3/vrrp/config/7").respond(500, json={"message": "boom"})
    out = (
        await call("ztb_get_configuration_snapshot", {"cluster_id": 7, "sections": ["ntp", "vrrp_config"]})
    ).structured_content
    assert out["sections"] == ["ntp", "vrrp_config"] and out["incomplete"] == ["vrrp_config"]
    assert set(out["snapshot"]) == {"ntp"}


async def test_diff_against_a_snapshot_and_a_hash(api, call):
    snapshot_routes(api)
    base = (await call("ztb_get_configuration_snapshot", {"cluster_id": 7})).structured_content
    same = (await call("ztb_get_configuration_diff", {"cluster_id": 7, "baseline": base})).structured_content
    assert same["changed"] is False and same["diff"] == []
    api.get("/api/v2/cluster/ntp-servers/7").respond(
        json={"response": {"cluster_id": 7, "ntp_servers": "10.0.0.123,10.0.0.124"}}
    )
    diff = (await call("ztb_get_configuration_diff", {"cluster_id": 7, "baseline": base})).structured_content
    assert diff["changed"] is True and diff["sections"]["ntp"] == "changed"
    assert diff["diff"] == [{"path": "ntp.ntp_servers[1]", "change": "added", "after": "10.0.0.124"}]
    by_hash = (
        await call("ztb_get_configuration_diff", {"cluster_id": 7, "baseline_hash": base["content_hash"]})
    ).structured_content
    assert by_hash["changed"] is True


async def test_diff_input_limits(api, call):
    snapshot_routes(api)
    neither = await call("ztb_get_configuration_diff", {"cluster_id": 7})
    assert neither.is_error
    huge = {"snapshot": {"ntp": {"x": "a" * 600_000}}}
    assert (await call("ztb_get_configuration_diff", {"cluster_id": 7, "baseline": huge})).is_error
    other = {"cluster_id": 8, "snapshot": {"ntp": {}}}
    assert (await call("ztb_get_configuration_diff", {"cluster_id": 7, "baseline": other})).is_error


# ---- policy prediction --------------------------------------------------------------------------


def rule(rule_id, action, src=0, dst=0, port=0, **extra):
    return {
        "rule_id": rule_id,
        "action": action,
        "sequence_number": rule_id,
        "src_group_id": src,
        "dst_group_id": dst,
        "dst_port_group_id": port,
        "src_zone_group_id": 0,
        "dst_zone_group_id": 0,
        "ts_group_id": 0,
        "src_port_group_id": 0,
        **extra,
    }


def policy_routes(api, rules, src_groups=(), dst_groups=()):
    api.get("/api/v2/group-policies").respond(
        json={"result": [{"policy": {"policy_id": 1, "name": "p1", "type": "user"}, "policy_rules": rules}]}
    )

    def membership(request):
        import httpx

        ip = request.url.params["device_ip"]
        ids = src_groups if ip == "10.0.0.1" else dst_groups
        return httpx.Response(200, json={"result": [{"group_id": g} for g in ids], "count": 0})

    api.get("/api/v2/group-membership/groups").mock(side_effect=membership)
    api.get(f"/api/v2/group-policies/{SITE_ID}/hitcount").respond(json={"result": []})
    api.get("/api/v2/groups").respond(
        json={
            "result": [
                {"group_id": 5, "name": "servers", "type": "network"},
                {"group_id": 6, "name": "cams", "type": "network"},
                {
                    "group_id": 7,
                    "name": "web",
                    "type": "l4port",
                    "member_attributes": {"port_group": ["tcp:443", "tcp:8000-8100"]},
                },
                {"group_id": 8, "name": "phones", "type": "device"},
            ]
        }
    )


async def predict(call, **kw):
    args = {"site_id": SITE_ID, "src_ip": "10.0.0.1", "dst_ip": "10.0.0.2", **kw}
    return (await call("ztb_predict_policy_decision", args)).structured_content


async def test_prediction_walks_rules_in_order(api, call):
    policy_routes(
        api, [rule(1, "drop", src=6), rule(2, "accept", dst=5, port=7), rule(3, "reject")], dst_groups=[5]
    )
    out = await predict(call, protocol="tcp", dst_port=8080)
    assert out["prediction"] == "local" and out["decision"] == "accept"
    assert out["matched_rule"]["rule_id"] == 2 and out["considered"] == 2
    miss = await predict(call, protocol="tcp", dst_port=22)
    assert miss["decision"] == "reject" and miss["matched_rule"]["rule_id"] == 3


async def test_prediction_is_indeterminate_for_unknowable_conditions(api, call):
    policy_routes(api, [rule(1, "accept", dst=5, port=7)], dst_groups=[5])
    out = await predict(call)  # protocol any with a port group
    assert out["decision"] == "indeterminate" and "port group" in out["indeterminate_because"][0]
    policy_routes(api, [rule(1, "accept", src_zone_group_id=30)])
    zoned = await predict(call)
    assert zoned["decision"] == "indeterminate" and "zone" in zoned["indeterminate_because"][0]
    policy_routes(api, [rule(1, "accept", src=8)])
    device = await predict(call)
    assert device["decision"] == "indeterminate"


async def test_prediction_negation_and_no_match(api, call):
    policy_routes(api, [rule(1, "drop", src=6, src_group_negate=True)], src_groups=[6])
    assert (await predict(call))["decision"] == "no_match"
    policy_routes(api, [rule(1, "drop", src=6, src_group_negate=True)])
    out = await predict(call)
    assert out["decision"] == "drop" and out["matched_rule"]["rule_id"] == 1
    bad = await call("ztb_predict_policy_decision", {"site_id": SITE_ID, "src_ip": "x", "dst_ip": "10.0.0.2"})
    assert bad.is_error


async def test_diff_is_unknown_not_changed_when_a_section_failed_to_load(api, call):
    snapshot_routes(api)
    base = (await call("ztb_get_configuration_snapshot", {"cluster_id": 7})).structured_content
    assert base["incomplete"] == []
    api.get("/api/v3/vrrp/config/7").respond(500, json={"message": "transient"})
    by_hash = (
        await call("ztb_get_configuration_diff", {"cluster_id": 7, "baseline_hash": base["content_hash"]})
    ).structured_content
    assert by_hash["changed"] is None and by_hash["incomplete"] == ["vrrp_config"]
    full = (await call("ztb_get_configuration_diff", {"cluster_id": 7, "baseline": base})).structured_content
    assert full["changed"] is None and full["sections"]["vrrp_config"] == "unknown"


async def test_diff_is_unknown_when_the_same_section_failed_for_the_baseline_too(api, call):
    snapshot_routes(api)
    api.get("/api/v3/vrrp/config/7").respond(500, json={"message": "transient"})
    base = (await call("ztb_get_configuration_snapshot", {"cluster_id": 7})).structured_content
    assert base["incomplete"] == ["vrrp_config"]
    by_hash = (
        await call("ztb_get_configuration_diff", {"cluster_id": 7, "baseline_hash": base["content_hash"]})
    ).structured_content
    assert by_hash["changed"] is None
    full = (await call("ztb_get_configuration_diff", {"cluster_id": 7, "baseline": base})).structured_content
    assert full["changed"] is None and full["sections"]["vrrp_config"] == "unknown"
