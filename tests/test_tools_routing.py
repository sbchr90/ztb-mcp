import httpx

from tests.conftest import GW_ID, SITE_ID, query

OTHER_SITE = "33333333-3333-3333-3333-333333333333"


def _sites(*rows):
    return {"result": {"count": len(rows), "rows": list(rows)}}


def _site(site_id=SITE_ID, name="branch-1", clusters=(7,)):
    return {"id": site_id, "name": name, "clusters": [{"cluster_id": c} for c in clusters]}


def _paged(pages, count=None):
    """A respx side effect serving `pages[n]` for page=n (0-based), [] past the end."""

    def respond(request):
        n = int(request.url.params.get("page", 0))
        rows = pages[n] if n < len(pages) else []
        total = count if count is not None else sum(len(p) for p in pages)
        return httpx.Response(200, json={"result": {"count": total, "rows": rows}})

    return respond


def _vrrp(api, cid=7):
    api.get(f"/api/v3/vrrp/vrrpstatus/{cid}").respond(json={"status": "master"})
    api.get(f"/api/v3/vrrp/config/{cid}").respond(json={"result": {"priority": 254}})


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


async def test_routing_status_shows_ospf_rows_without_their_key(api, call):
    _not_configured(api)
    rows = [
        {
            "id": "o-1",
            "area": "0.0.0.0",
            "network": "10.0.40.0/24",
            "authentication_enabled": True,
            "authentication_type": "MD5",
            "authentication_password": "ospf-do-not-leak",
            "key_id": 1,
            "interface": {"gw-1": "ge2"},
            "cost": 0,
        },
        {
            "id": "o-2",
            "area": "1",
            "network": "10.0.50.0/24",
            "authentication_enabled": False,
            "authentication_password": None,
        },
    ]
    api.get("/api/v3/Ospf/config/7").respond(json={"cluster_id": "7", "result": rows})
    result = await call("ztb_get_routing_status", {"cluster_id": 7})
    ospf = result.structured_content["ospf"]
    assert ospf["configured"] is True
    assert [r["id"] for r in ospf["config"]] == ["o-1", "o-2"]
    assert [r["authentication_configured"] for r in ospf["config"]] == [True, False]
    assert ospf["config"][0]["interface"] == {"gw-1": "ge2"} and ospf["config"][0]["cost"] == 0
    assert "ospf-do-not-leak" not in result.content[0].text
    assert "authentication_password" not in result.content[0].text


async def test_routing_status_reports_a_failing_section_without_failing(api, call):
    _not_configured(api)
    api.get("/api/v3/Bgp/bgpstatus/7").respond(500, json={"message": "boom"})
    api.get("/api/v3/Bgp/config/7").respond(500, json={"message": "boom too"})
    result = await call("ztb_get_routing_status", {"cluster_id": 7})
    assert not result.is_error
    out = result.structured_content
    assert out["bgp"] == {"availability": "unavailable"}
    assert out["ospf"] == {"configured": False}  # the other sections are still answered
    assert out["availability"] == {
        "bgp_status": "unavailable",
        "bgp_peers": "unavailable",
        "site_to_site_bgp_peers": "empty",
        "ospf": "not_configured",
        "site_to_site_vpn": "ok",
    }
    assert "boom" in out["errors"]["bgp_status"]


async def test_missing_route_is_unsupported(api, call):
    _not_configured(api)
    api.get("/api/v3/Ospf/config/7").respond(404, text="404 page not found")
    out = (await call("ztb_get_routing_status", {"cluster_id": 7})).structured_content
    assert out["availability"]["ospf"] == "unsupported"
    assert out["ospf"] == {"availability": "unsupported"}


async def test_ha_status_lists_cluster_members_and_redacts_password(api, call):
    api.get("/api/v2/Site/").respond(json=_sites(_site()))
    api.get("/api/v3/vrrp/vrrpstatus/7").respond(json={"status": "master"})
    api.get("/api/v3/vrrp/config/7").respond(
        json={"result": {"priority": 254, "authentication_password": "pw", "authentication_type": "PASS"}}
    )
    gateways = api.get("/api/v2/Gateway/").respond(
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
    assert query(gateways) == {"siteID": SITE_ID, "page": "0", "limit": "200"}  # scoped to the site
    assert out["vrrp_status"] == "master"
    assert out["vrrp"] == {"configured": True, "priority": 254, "authentication_type": "PASS"}
    assert out["gateways"] == [{"gateway_id": GW_ID, "vrrp_state": "master"}]
    assert out["meta"]["complete"] is True and out["meta"]["retrieved_at"].endswith("Z")
    assert out["availability"] == {"vrrp_status": "ok", "vrrp_config": "ok"}


async def test_ha_status_finds_members_past_the_first_200_gateways(api, call):
    api.get("/api/v2/Site/").respond(json=_sites(_site()))
    _vrrp(api)
    filler = [{"gateway_id": f"gw-{i}", "cluster_id": 8} for i in range(200)]
    late = [
        {
            "gateway_id": "gw-a",
            "cluster_id": 7,
            "vrrp_state": "master",
            "last_poll_updated": "2026-12-25T10:05:00Z",
        },
        {
            "gateway_id": "gw-b",
            "cluster_id": 7,
            "vrrp_state": "backup",
            "last_poll_updated": "2026-12-25T10:01:00Z",
        },
    ]
    gateways = api.get("/api/v2/Gateway/").mock(side_effect=_paged([filler, late]))
    out = (await call("ztb_get_ha_status", {"cluster_id": 7})).structured_content
    assert [query(gateways, n)["page"] for n in range(gateways.call_count)] == ["0", "1"]
    assert [g["gateway_id"] for g in out["gateways"]] == ["gw-a", "gw-b"]
    assert out["gateway_count"] == 2
    assert out["meta"]["complete"] is True
    assert out["meta"]["source_time"] == "2026-12-25T10:01:00Z"  # the oldest observation


async def test_ha_status_rejects_an_unknown_cluster(api, call):
    api.get("/api/v2/Site/").respond(json=_sites(_site(clusters=(8,))))
    _vrrp(api, 7)
    gateways = api.get("/api/v2/Gateway/").respond(json={"result": {"rows": []}})
    result = await call("ztb_get_ha_status", {"cluster_id": 7})
    assert result.is_error and "not found" in result.content[0].text
    assert not gateways.called


async def test_ha_status_flags_a_cluster_listed_under_two_sites(api, call):
    api.get("/api/v2/Site/").respond(json=_sites(_site(), _site(OTHER_SITE, "branch-2")))
    _vrrp(api)
    gateways = api.get("/api/v2/Gateway/").respond(
        json={"result": {"count": 1, "rows": [{"gateway_id": GW_ID, "cluster_id": 7}]}}
    )
    out = (await call("ztb_get_ha_status", {"cluster_id": 7})).structured_content
    assert sorted(query(gateways, n)["siteID"] for n in range(2)) == sorted([SITE_ID, OTHER_SITE])
    assert out["gateway_count"] == 1  # the same gateway from both reads counts once
    assert out["meta"]["complete"] is False
    assert any("listed under 2 sites" in w for w in out["warnings"])


async def test_ha_status_detects_a_site_list_that_ignores_paging(api, call):
    rows = [_site(f"00000000-0000-0000-0000-{i:012d}", f"s{i}", (1000 + i,)) for i in range(200)]
    sites = api.get("/api/v2/Site/").respond(json={"result": {"count": 400, "rows": rows}})
    _vrrp(api, 1005)
    api.get("/api/v2/Gateway/").respond(
        json={"result": {"count": 1, "rows": [{"gateway_id": GW_ID, "cluster_id": 1005}]}}
    )
    out = (await call("ztb_get_ha_status", {"cluster_id": 1005})).structured_content
    assert sites.call_count == 2  # page 1 repeated page 0: stop instead of reading 50 pages
    assert out["gateway_count"] == 1
    assert out["meta"]["complete"] is False
    assert any("repeated_page" in w for w in out["warnings"])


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


async def test_tunnel_status_reports_a_failing_cluster_section(api, call):
    api.get(f"/api/v2/Site/siteByID/{SITE_ID}").respond(
        json={"result": {"name": "b1", "clusters": [{"cluster_id": 7}, {"cluster_id": 8}]}}
    )
    api.get(f"/api/v3/Gateway/dtls/stats/{SITE_ID}").respond(json={"result": []})
    api.get("/api/v2/cluster/ipsec-status", params={"cluster_id": "7"}).respond(500, json={"message": "boom"})
    api.get("/api/v2/cluster/ipsec-status", params={"cluster_id": "8"}).respond(
        json={"tun_status": [{"child_sa_status": "Established"}]}
    )
    out = (await call("ztb_get_tunnel_status", {"site_id": SITE_ID})).structured_content
    assert out["availability"] == {"dtls": "empty", "ipsec_cluster_7": "unavailable", "ipsec_cluster_8": "ok"}
    assert out["ipsec"][0] == {"cluster_id": 7, "tunnels": [], "availability": "unavailable"}
    assert out["ipsec"][1]["tunnels"] == [{"child_sa_status": "Established"}]


# ---- static routes and BGP peers ---------------------------------------------------------------

ROUTE_ID = "bbbbbbbb-0000-0000-0000-000000000001"
PSK = "plaintext-bgp-secret-1"


def _route(route_id=ROUTE_ID, cluster_id=7, **extra):
    return {
        "id": route_id,
        "static_route_id": "",
        "cluster_id": cluster_id,
        "site_id": SITE_ID,
        "site_name": "",
        "subnet": "10.0.50.0/24",
        "nexthop": "10.0.40.254",
        "nexthop_type": "ip",
        "interface": "ge2",
        "metrics": 1,
        "enabled": True,
        "share_over_rt": False,
        "enable_nexthop_per_gateway": False,
        "nexthop_per_gateway": None,
        "description": "to lab",
        **extra,
    }


def _peer(bgp_id="peer-a", cluster_id=7, psk=PSK, **extra):
    return {
        "bgp_id": bgp_id,
        "id": f"{bgp_id}-{cluster_id}",
        "cluster_id": cluster_id,
        "site_id": SITE_ID,
        "site_name": "",
        "neigh_router_id": "10.0.40.2",
        "neigh_as_number": 65010,
        "local_as_number": 65001,
        "local_router_id": "10.0.40.1",
        "router_id": "10.0.40.1",
        "ebgp_multihop": 1,
        "hold_time": 180,
        "graceful_restart_enabled": False,
        "graceful_restart_time": 120,
        "enabled": True,
        "share_over_rt": False,
        "route_filter_enabled": False,
        "psk": psk,
        "status": "red",
        **extra,
    }


async def test_list_static_routes_sends_site_and_zero_based_page(api, call):
    route = api.get("/api/v3/Staticroute/").respond(json={"result": {"count": 1, "rows": [_route()]}})
    out = (await call("ztb_list_static_routes", {"site_id": SITE_ID})).structured_content
    assert query(route) == {"siteId": SITE_ID, "page": "0", "limit": "50"}
    (item,) = out["items"]
    assert item["id"] == ROUTE_ID and item["metrics"] == 1 and item["enabled"] is True
    assert "static_route_id" not in item and "site_name" not in item


async def test_list_static_routes_by_cluster_filters_locally(api, call):
    rows = [_route(f"r-{i}", cluster_id=7 if i < 2 else 8) for i in range(3)]
    route = api.get("/api/v3/Staticroute/").mock(side_effect=_paged([rows]))
    out = (await call("ztb_list_static_routes", {"site_id": SITE_ID, "cluster_id": 8})).structured_content
    assert "cluster_id" not in query(route)
    assert [r["id"] for r in out["items"]] == ["r-2"] and out["count"] == 1


async def test_bgp_peers_never_return_the_password(api, call):
    rows = [
        _peer(
            route_filter_enabled=True,
            route_filter={"import": [{"network_object_group": 41, "action": "include"}]},
        ),
        _peer(bgp_id="", psk=""),
    ]
    api.get("/api/v3/Bgp/").mock(side_effect=_paged([rows]))
    api.get("/api/v3/Bgp/bgpstatus/7").respond(json={"cluster_id": "7", "status": "Established"})
    api.get("/api/v2/groups").respond(json={"result": [{"group_id": 41, "name": "lab-prefixes"}]})
    result = await call("ztb_list_bgp_peers", {"cluster_id": 7})
    assert not result.is_error, result.content
    text = result.content[0].text
    assert PSK not in text and "psk" not in text and "password" not in text
    out = result.structured_content
    first, second = out["peers"]
    assert first["authentication_configured"] is True and first["addressable"] is True
    assert first["route_filter"]["import"][0]["group_name"] == "lab-prefixes"
    assert (
        second["bgp_id"] == ""
        and second["addressable"] is False
        and second["authentication_configured"] is False
    )
    assert out["session_status"] == {"configured": True, "status": "Established", "state": "up"}


async def test_get_bgp_peer_by_bgp_id_or_peer_id(api, call):
    api.get("/api/v3/Bgp/").mock(side_effect=_paged([[_peer(), _peer(bgp_id="", psk="")]]))
    api.get("/api/v3/Bgp/bgpstatus/7").respond(400, json={"message": "No bgp config found"})
    out = (await call("ztb_get_bgp_peer", {"cluster_id": 7, "bgp_id": "peer-a"})).structured_content
    assert out["id"] == "peer-a-7" and out["session_status"] == {"configured": False}
    empty = (await call("ztb_get_bgp_peer", {"cluster_id": 7, "peer_id": "-7"})).structured_content
    assert empty["addressable"] is False
    missing = await call("ztb_get_bgp_peer", {"cluster_id": 7, "bgp_id": "nope"})
    assert missing.is_error and "ztb_list_bgp_peers" in missing.content[0].text
    both = await call("ztb_get_bgp_peer", {"cluster_id": 7, "bgp_id": "peer-a", "peer_id": "peer-a-7"})
    assert both.is_error
