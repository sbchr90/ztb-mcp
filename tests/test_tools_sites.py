from mcp import Client

from ztb_mcp.server import build_server

SITE = {
    "id": "s1",
    "name": "branch-1",
    "display_name": "Branch 1",
    "gateway_type": "isolation",
    "site_status": "active",
    "public_ip": "",
    "secret_key": "do-not-leak",
    "dns_proxy_mode": 0,
    "clusters": [{"cluster_id": "c1", "nat_enabled": False}],
}


async def test_list_sites_maps_params_and_shapes_output(settings, api, transport):
    route = api.get("/api/v2/Site/").respond(
        json={"result": {"count": 3, "md5": "x", "rows": [SITE]}, "token": "leak"}
    )
    async with Client(build_server(settings, http_transport=transport)) as client:
        result = await client.call_tool(
            "ztb_list_sites", {"search": "branch", "gateway_type": "isolation", "page": 2, "limit": 1}
        )
    assert not result.is_error
    query = dict(route.calls[0].request.url.params)
    assert query == {"search": "branch", "gatewayType": "isolation", "page": "1", "limit": "1"}

    out = result.structured_content
    assert out["items"] == [
        {
            "id": "s1",
            "name": "branch-1",
            "display_name": "Branch 1",
            "gateway_type": "isolation",
            "site_status": "active",
            "clusters": [{"cluster_id": "c1", "nat_enabled": False}],
        }
    ]
    assert (out["count"], out["page"], out["has_more"]) == (3, 2, True)
    assert "do-not-leak" not in result.content[0].text and "leak" not in result.content[0].text


async def test_list_sites_defaults_send_first_page(settings, api, transport):
    route = api.get("/api/v2/Site/").respond(json={"result": {"count": 0, "rows": []}})
    async with Client(build_server(settings, http_transport=transport)) as client:
        await client.call_tool("ztb_list_sites", {})
    assert dict(route.calls[0].request.url.params) == {"page": "0", "limit": "50"}


async def test_list_sites_rejects_bad_gateway_type(settings, api, transport):
    async with Client(build_server(settings, http_transport=transport)) as client:
        result = await client.call_tool("ztb_list_sites", {"gateway_type": "nope"})
    assert result.is_error


async def test_get_site_by_name_merges_settings_and_overview(api, call):
    from tests.conftest import SITE_ID

    api.get("/api/v2/Site/siteByName/branch%201").respond(json={"result": {"id": SITE_ID}})
    api.get(f"/api/v2/Site/siteByID/{SITE_ID}").respond(
        json={
            "result": {
                "id": SITE_ID,
                "name": "branch 1",
                "dns": ["1.1.1.1"],
                "secret_key": "s",
                "createdAt": "0001",
            }
        }
    )
    api.get(f"/api/v2/Site/siteByID/{SITE_ID}/overview").respond(
        json={"result": {"id": SITE_ID, "name": "branch 1", "clusters": [{"cluster_id": 7, "gateways": []}]}}
    )
    result = await call("ztb_get_site", {"site_name": "branch 1"})
    assert result.structured_content == {
        "dns": ["1.1.1.1"],
        "id": SITE_ID,
        "name": "branch 1",
        "clusters": [{"cluster_id": 7}],
        "availability": {"overview": "ok"},
    }


async def test_get_site_survives_a_failing_overview(api, call):
    from tests.conftest import SITE_ID

    api.get(f"/api/v2/Site/siteByID/{SITE_ID}").respond(json={"result": {"id": SITE_ID, "name": "branch-1"}})
    api.get(f"/api/v2/Site/siteByID/{SITE_ID}/overview").respond(500, json={"message": "boom"})
    result = await call("ztb_get_site", {"site_id": SITE_ID})
    assert not result.is_error
    out = result.structured_content
    assert out["name"] == "branch-1"
    assert out["availability"] == {"overview": "unavailable"}
    assert "boom" in out["errors"]["overview"]


async def test_get_site_rejects_path_traversal(call):
    result = await call("ztb_get_site", {"site_id": "../../api/v3/api-key-auth/list"})
    assert result.is_error and "pattern" in result.content[0].text
