import httpx

from tests.conftest import GW_ID, SITE_ID, query

SITES = {
    "result": {
        "count": 1,
        "rows": [
            {"id": SITE_ID, "name": "branch-1", "gateway_type": "isolation", "clusters": [{"cluster_id": 7}]}
        ],
    }
}
GATEWAY = {
    "gateway_id": GW_ID,
    "gateway_name": "gw-1",
    "cluster_id": 7,
    "health_color": "green",
    "vrrp_state": "master",
    "running_version": "8.1.2",
    "activation_link": "https://activate/secret",
    "terminal_broker_token": "tok",
    "bastion_wireguard_public_key": "wg",
    "public_ip": "",
}


async def test_list_gateways_adds_site_and_redacts(api, call):
    api.get("/api/v2/Site/").respond(json=SITES)
    route = api.get("/api/v2/Gateway/").respond(json={"result": {"count": 1, "rows": [GATEWAY]}})
    result = await call(
        "ztb_list_gateways", {"site_id": SITE_ID, "gateway_type": "isolation", "page": 3, "limit": 5}
    )
    assert query(route) == {"siteID": SITE_ID, "gateway_type": "isolation", "page": "2", "limit": "5"}
    item = result.structured_content["items"][0]
    assert item["site_name"] == "branch-1" and item["site_id"] == SITE_ID
    text = result.content[0].text
    assert "activate" not in text and "tok" not in text and "wg" not in text
    assert "public_ip" not in item  # empty values are dropped


async def test_get_gateway_by_name_encodes_path(api, call):
    route = api.get("/api/v3/Gateway/name/gw%2F1").respond(json={"result": GATEWAY})
    result = await call("ztb_get_gateway", {"gateway_name": "gw/1"})
    assert route.called and not result.is_error
    assert "activation_link" not in result.structured_content


async def test_get_gateway_requires_exactly_one_identifier(call):
    assert (await call("ztb_get_gateway", {})).is_error
    assert (await call("ztb_get_gateway", {"gateway_id": GW_ID, "gateway_name": "gw-1"})).is_error
    assert (await call("ztb_get_gateway", {"gateway_id": "../../api-key-auth/list"})).is_error


async def test_list_interfaces_filters_type_and_flattens_stats(api, call):
    api.get("/api/v2/Gateway/interfaces").respond(
        json=[
            {
                "gateway_id": GW_ID,
                "gateway_name": "gw-1",
                "interfaces": [
                    {
                        "name": "ge5",
                        "interface_type": "wan",
                        "operational_state": "up",
                        "if_stats": {"rx_bytes": 9},
                    },
                    {"name": "ge3", "interface_type": "lan", "operational_state": "up"},
                ],
            }
        ]
    )
    out = (
        await call("ztb_list_gateway_interfaces", {"gateway_id": GW_ID, "interface_type": "wan"})
    ).structured_content
    assert out["count"] == 1
    assert out["interfaces"] == [
        {"name": "ge5", "interface_type": "wan", "operational_state": "up", "rx_bytes": 9}
    ]


async def test_releases_sorted_newest_first(api, call):
    api.get("/api/v2/Gateway/releases").respond(
        json={
            "result": [
                {"version_number": "8.0", "release_date": "2025-01-01"},
                {"version_number": "8.3", "release_date": "2026-12-01"},
            ]
        }
    )
    out = (await call("ztb_list_gateway_releases", {"limit": 1})).structured_content
    assert out == {"total": 2, "releases": [{"version_number": "8.3", "release_date": "2026-12-01"}]}


async def test_get_cluster_reports_empty_result_as_not_found(api, call):
    api.get("/api/v2/cluster/clusterByName/get").respond(
        json={"result": {"cluster_id": 0, "cluster_name": ""}}
    )
    result = await call("ztb_get_cluster", {"cluster_name": "c1", "site_name": "branch-1"})
    assert result.is_error and "not found" in result.content[0].text


async def test_get_cluster_redacts_secure_dns_password(api, call):
    api.get("/api/v2/cluster/clusterByName/get").respond(
        json={"result": {"cluster_id": 7, "secure_dns_password": "pw", "ntp_servers": "pool.ntp.org"}}
    )
    out = (await call("ztb_get_cluster", {"cluster_name": "c1", "site_name": "branch-1"})).structured_content
    assert out == {"cluster_id": 7, "ntp_servers": "pool.ntp.org"}


async def test_appliances_use_offset_paging(api, call):
    route = api.get("/api/v2/appliance/").respond(json={"count": 0, "result": []})
    await call("ztb_list_appliances", {"page": 3, "limit": 10, "unassigned_only": True})
    assert query(route) == {"offset": "20", "pageSize": "10", "unassigned": "true"}


OVERVIEW = {
    "result": {"clusters": [{"cluster_id": 7, "cluster_name": "c1"}, {"cluster_id": 9, "cluster_name": "c9"}]}
}


async def test_get_cluster_by_id_resolves_site_and_name(api, call):
    api.get("/api/v2/Site/").respond(json=SITES)
    api.get(f"/api/v2/Site/siteByID/{SITE_ID}/overview").respond(json=OVERVIEW)
    by_name = api.get("/api/v2/cluster/clusterByName/get").respond(
        json={"result": {"cluster_id": 7, "cluster_name": "c1", "dns_override": False}}
    )
    out = (await call("ztb_get_cluster", {"cluster_id": 7})).structured_content
    assert query(by_name) == {"cluster_name": "c1", "site_name": "branch-1"}
    assert out == {
        "cluster_id": 7,
        "cluster_name": "c1",
        "dns_override": False,
        "site_id": SITE_ID,
        "site_name": "branch-1",
    }


async def test_get_cluster_by_id_verifies_the_result(api, call):
    api.get("/api/v2/Site/").respond(json=SITES)
    api.get(f"/api/v2/Site/siteByID/{SITE_ID}/overview").respond(json=OVERVIEW)
    api.get("/api/v2/cluster/clusterByName/get").respond(json={"result": {"cluster_id": 9}})
    result = await call("ztb_get_cluster", {"cluster_id": 7})
    assert result.is_error and "could not be verified" in result.content[0].text


async def test_get_cluster_by_id_rejects_unknown_and_conflicting_clusters(api, call):
    sites = api.get("/api/v2/Site/").respond(json=SITES)
    assert "not found" in (await call("ztb_get_cluster", {"cluster_id": 8})).content[0].text
    other = {
        "id": "33333333-3333-3333-3333-333333333333",
        "name": "branch-2",
        "clusters": [{"cluster_id": 7}],
    }
    sites.respond(json={"result": {"count": 2, "rows": [SITES["result"]["rows"][0], other]}})
    result = await call("ztb_get_cluster", {"cluster_id": 7})
    assert result.is_error and "more than one site" in result.content[0].text


async def test_get_cluster_needs_exactly_one_form(call):
    assert (await call("ztb_get_cluster", {})).is_error
    assert (await call("ztb_get_cluster", {"cluster_name": "c1"})).is_error
    assert (await call("ztb_get_cluster", {"cluster_id": 7, "cluster_name": "c1"})).is_error
    assert (await call("ztb_get_cluster", {"cluster_id": 0})).is_error


async def test_list_gateways_reads_every_site_page_and_warns_on_conflicts(api, call):
    rows = [
        {"id": f"00000000-0000-0000-0000-{i:012d}", "name": f"s{i}", "clusters": [{"cluster_id": 1000 + i}]}
        for i in range(200)
    ]
    late = {"id": SITE_ID, "name": "branch-1", "clusters": [{"cluster_id": 7}]}
    dup = {
        "id": "44444444-4444-4444-4444-444444444444",
        "name": "branch-x",
        "clusters": [{"cluster_id": 1003}],
    }

    def sites(request):
        page = request.url.params["page"]
        body = rows if page == "0" else [late, dup]
        return httpx.Response(200, json={"result": {"count": 202, "rows": body}})

    route = api.get("/api/v2/Site/").mock(side_effect=sites)
    api.get("/api/v2/Gateway/").respond(
        json={"result": {"count": 2, "rows": [GATEWAY, {"gateway_id": "g3", "cluster_id": 1003}]}}
    )
    out = (await call("ztb_list_gateways", {})).structured_content
    assert route.call_count == 2
    first, second = out["items"]
    assert first["site_name"] == "branch-1"  # cluster 7 is on the second page of sites
    assert "site_id" not in second  # cluster 1003 is under two sites: left unresolved
    assert any("cluster 1003" in w for w in out["warnings"])


async def test_list_interfaces_adds_id_and_speed_test_summary(api, call):
    from datetime import UTC, datetime, timedelta

    now = datetime.now(UTC)
    recent, old = (now - timedelta(hours=2)).isoformat(), (now - timedelta(days=3)).isoformat()
    api.get("/api/v2/Gateway/interfaces").respond(
        json=[
            {
                "gateway_id": GW_ID,
                "gateway_name": "gw-1",
                "interfaces": [
                    {
                        "id": "iface-wan-1",
                        "name": "ge1",
                        "interface_type": "wan",
                        "operational_state": "up",
                        "if_stats": {
                            "rx_bytes": 1,
                            "download_speed": 912.5,
                            "upload_speed": 101.2,
                            "server_url": "speedtest.example.net",
                            "isp_speedtest_history": {
                                recent: {"download_speed": 912.5, "upload_speed": 101.2},
                                old: {"download_speed": 800.0, "upload_speed": 99.0},
                            },
                        },
                    },
                    {
                        "id": "iface-lan-1",
                        "name": "ge2",
                        "interface_type": "lan",
                        "if_stats": {"tx_bytes": 2},
                    },
                ],
            }
        ]
    )
    out = (await call("ztb_list_gateway_interfaces", {"gateway_id": GW_ID})).structured_content
    wan, lan = out["interfaces"]
    assert wan["id"] == "iface-wan-1" and wan["rx_bytes"] == 1
    assert wan["speed_test"] == {
        "last": {
            "download_speed": 912.5,
            "upload_speed": 101.2,
            "server_url": "speedtest.example.net",
            "at": recent,
        },
        "tests_last_24h": 1,
    }
    assert lan == {"name": "ge2", "interface_type": "lan", "tx_bytes": 2, "id": "iface-lan-1"}
