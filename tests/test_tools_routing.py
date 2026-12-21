from tests.conftest import GW_ID, SITE_ID, query


def _not_configured(api, cid=7):
    api.get(f"/api/v3/Bgp/bgpstatus/{cid}").respond(
        400, json={"message": "No bgp config found for the given GW name!"}
    )
    api.get(f"/api/v3/Bgp/config/{cid}").respond(json={"statusCode": 204, "message": "No BGP config"})
    api.get(f"/api/v3/Bgp/s2s_bgp_status/{cid}").respond(json={"result": {"count": 0, "rows": []}})
    api.get(f"/api/v3/Ospf/config/{cid}").respond(json={"statusCode": 204, "message": "No OSPF config"})
    api.get(f"/api/v3/CloudGateway/s2s/{cid}").respond(
        json={"result": {"connect_to_hub": False, "gateways": []}}
    )


async def test_routing_status_reports_unconfigured_features(api, call):
    _not_configured(api)
    result = await call("ztb_get_routing_status", {"cluster_id": 7})
    assert not result.is_error
    out = result.structured_content
    assert out["bgp"] == {"configured": False}
    assert out["ospf"] == {"configured": False}
    assert out["site_to_site_vpn"] == {"connect_to_hub": False}


async def test_routing_status_redacts_bgp_psk(api, call):
    _not_configured(api)
    api.get("/api/v3/Bgp/bgpstatus/7").respond(json={"cluster_id": 7, "status": "Established"})
    api.get("/api/v3/Bgp/config/7").respond(
        json={"result": [{"bgp_id": 1, "neigh_as_number": 65001, "psk": "do-not-leak", "enabled": True}]}
    )
    result = await call("ztb_get_routing_status", {"cluster_id": 7})
    assert result.structured_content["bgp"] == {
        "configured": True,
        "status": "Established",
        "peers": [{"bgp_id": 1, "neigh_as_number": 65001, "enabled": True}],
    }
    assert "do-not-leak" not in result.content[0].text


async def test_routing_status_surfaces_real_errors(api, call):
    _not_configured(api)
    api.get("/api/v3/Bgp/bgpstatus/7").respond(500, json={"message": "boom"})
    result = await call("ztb_get_routing_status", {"cluster_id": 7})
    assert result.is_error and "boom" in result.content[0].text


async def test_ha_status_lists_cluster_members_and_redacts_password(api, call):
    api.get("/api/v3/vrrp/vrrpstatus/7").respond(json={"status": "master"})
    api.get("/api/v3/vrrp/config/7").respond(
        json={"result": {"priority": 254, "authentication_password": "pw", "authentication_type": "PASS"}}
    )
    api.get("/api/v2/Gateway/").respond(
        json={
            "result": {
                "rows": [
                    {"gateway_id": GW_ID, "cluster_id": 7, "vrrp_state": "master", "activation_link": "x"},
                    {"gateway_id": "other", "cluster_id": 8, "vrrp_state": "master"},
                ]
            }
        }
    )
    out = (await call("ztb_get_ha_status", {"cluster_id": 7})).structured_content
    assert out["vrrp_status"] == "master"
    assert out["vrrp"] == {"configured": True, "priority": 254, "authentication_type": "PASS"}
    assert out["gateways"] == [{"gateway_id": GW_ID, "vrrp_state": "master"}]


async def test_tunnel_status_queries_ipsec_per_cluster(api, call):
    api.get(f"/api/v2/Site/siteByID/{SITE_ID}").respond(
        json={"result": {"id": SITE_ID, "name": "b1", "clusters": [{"cluster_id": 7}, {"cluster_id": 8}]}}
    )
    api.get(f"/api/v3/Gateway/dtls/stats/{SITE_ID}").respond(
        json={"result": [{"gateway_name": "gw-1", "tun_mode": "DTLS", "status": "up", "uptime": 5}]}
    )
    ipsec = api.get("/api/v2/cluster/ipsec-status").respond(
        json={"cluster_id": 7, "tun_status": [{"child_sa_status": "Established"}]}
    )
    out = (await call("ztb_get_tunnel_status", {"site_id": SITE_ID})).structured_content
    assert out["dtls_tunnels"] == [{"gateway_name": "gw-1", "tun_mode": "DTLS", "status": "up", "uptime": 5}]
    assert sorted(query(ipsec, n)["cluster_id"] for n in range(2)) == ["7", "8"]
    assert out["ipsec"][0]["tunnels"] == [{"child_sa_status": "Established"}]


async def test_tunnel_status_parses_ipsec_text(api, call):
    from tests.test_ipsec import ONE_SA

    api.get(f"/api/v2/Site/siteByID/{SITE_ID}").respond(
        json={"result": {"name": "b1", "clusters": [{"cluster_id": 7}]}}
    )
    api.get(f"/api/v3/Gateway/dtls/stats/{SITE_ID}").respond(json={"result": []})
    api.get("/api/v2/cluster/ipsec-status").respond(
        json={
            "cluster_id": 7,
            "tun_status": [
                {
                    "time_stamp": "2026-10-25T17:34:27Z",
                    "user_id": "branch-1@example.com",
                    "status": ONE_SA,
                    "child_sa_status": "Established",
                },
                {
                    "time_stamp": "2026-10-25T17:34:27Z",
                    "status": "some other format",
                    "child_sa_status": "Down",
                },
            ],
        }
    )
    tunnels = (await call("ztb_get_tunnel_status", {"site_id": SITE_ID})).structured_content["ipsec"][0][
        "tunnels"
    ]
    parsed, unparsed = tunnels
    assert parsed["child_sa_status"] == "Established" and parsed["identity"] == "branch-1@example.com"
    assert parsed["security_associations"][0]["child_sas"][0]["expires_in_seconds"] == 3000
    assert "raw_status" not in parsed
    assert unparsed == {
        "child_sa_status": "Down",
        "status_since": "2026-10-25T17:34:27Z",
        "raw_status": "some other format",
    }

    with_raw = (
        await call("ztb_get_tunnel_status", {"site_id": SITE_ID, "include_raw": True})
    ).structured_content
    assert with_raw["ipsec"][0]["tunnels"][0]["raw_status"] == ONE_SA
