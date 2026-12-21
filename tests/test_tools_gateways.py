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
