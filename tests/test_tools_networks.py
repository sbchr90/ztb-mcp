"""Network (VLAN) read tools: siteId paging, local cluster filter, list row enrichment, redaction."""

import httpx

from tests.conftest import SITE_ID, query

SITES = {
    "result": {"count": 1, "rows": [{"id": SITE_ID, "name": "branch-1", "clusters": [{"cluster_id": 7}]}]}
}
NET_ID = "aaaaaaaa-0000-0000-0000-000000000001"
GW_A, GW_B = "gw-a", "gw-b"


def row(net_id=NET_ID, cluster_id=7, name="lan-1", tag="40", **extra):
    return {
        "id": net_id,
        "name": name,
        "display_name": name.upper(),
        "cluster_id": cluster_id,
        "gateway_id": f"{GW_A},{GW_B}",
        "interface": "ge2,ge2",
        "interface_id": "iface-1,iface-2",
        "zone": "Corp Zone",
        "tag": tag,
        "ip_range": "10.0.40.0",
        "subnet": "24",
        "default_gateway": "10.0.40.1",
        "dhcp_service": "no_dhcp",
        "current_state": "protected",
        "enforcement_on": True,
        "status": "provisioned",
        "nat": False,
        "wan_nexthop_ip": "",
        "rfw_url": None,
        **extra,
    }


def envelope(rows, count=None):
    return {
        "token": "tok-should-not-leak",
        "refresh_token": "refresh-should-not-leak",
        "result": {"count": len(rows) if count is None else count, "md5": "x", "rows": rows},
    }


async def test_list_networks_pages_by_site_and_shapes_rows(api, call):
    route = api.get("/api/v2/Network/").respond(json=envelope([row()], count=3))
    result = await call("ztb_list_networks", {"site_id": SITE_ID, "page": 2, "limit": 1})
    assert not result.is_error, result.content
    assert query(route) == {"siteId": SITE_ID, "page": "1", "limit": "1"}
    out = result.structured_content
    assert out["count"] == 3 and out["has_more"] is True
    item = out["items"][0]
    assert item["vlan_id"] == 40 and item["prefix_length"] == 24
    assert item["interface"] == "ge2,ge2" and item["gateway_id"] == f"{GW_A},{GW_B}"
    assert "tag" not in item and "interface_id" not in item and item["nat"] is False
    assert "should-not-leak" not in result.content[0].text


async def test_list_networks_filters_a_cluster_locally_and_never_sends_cluster_id(api, call):
    rows = [row(net_id=f"n{i}", cluster_id=7 if i % 2 else 8, name=f"lan-{i}") for i in range(5)]

    def respond(request):
        page = int(request.url.params["page"])
        return httpx.Response(200, json=envelope(rows if page == 0 else [], count=5))

    route = api.get("/api/v2/Network/").mock(side_effect=respond)
    out = (await call("ztb_list_networks", {"site_id": SITE_ID, "cluster_id": 7})).structured_content
    assert "cluster_id" not in query(route) and query(route)["siteId"] == SITE_ID
    assert [i["id"] for i in out["items"]] == ["n1", "n3"]
    assert out["count"] == 2 and out["complete"] is True and out["has_more"] is False


async def test_get_network_adds_interface_names_from_the_list_row(api, call):
    api.get("/api/v2/Site/").respond(json=SITES)
    stored = {k: v for k, v in row().items() if k not in ("gateway_id", "interface_id")}
    stored["interface"] = "iface-1,iface-2"  # the GET by ID lists interface IDs
    api.get(f"/api/v2/Network/get/{NET_ID}").respond(json={"result": stored, "token": "tok-should-not-leak"})
    api.get("/api/v2/Network/").respond(json=envelope([row()]))
    result = await call("ztb_get_network", {"network_id": NET_ID})
    out = result.structured_content
    assert out["interface"] == "ge2,ge2" and out["interface_ids"] == "iface-1,iface-2"
    assert out["gateway_id"] == f"{GW_A},{GW_B}" and out["vlan_id"] == 40 and out["prefix_length"] == 24
    assert "warnings" not in out and "should-not-leak" not in result.content[0].text


async def test_get_network_without_a_list_row_warns(api, call):
    api.get("/api/v2/Site/").respond(json=SITES)
    api.get(f"/api/v2/Network/get/{NET_ID}").respond(json={"result": row()})
    api.get("/api/v2/Network/").respond(json=envelope([]))
    out = (await call("ztb_get_network", {"network_id": NET_ID})).structured_content
    assert "interface names and gateway IDs are missing" in out["warnings"][0]


async def test_get_network_rejects_path_tricks(api, call):
    result = await call("ztb_get_network", {"network_id": "../api-key-auth"})
    assert result.is_error
