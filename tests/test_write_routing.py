"""Routing write tools: static routes, BGP peers and networks. Exact requests, blockers, read-back,
password preservation, and no resends."""

import json

import httpx
import pytest

from tests._write import call, other_writes, prompt, sent, text, tool_schemas
from tests.conftest import SITE_ID
from ztb_mcp.tools.write.routing import bgp_id_for, delete_bgp_request

pytestmark = pytest.mark.usefixtures("no_retry_sleep")

GW_A = "aaaaaaaa-1111-1111-1111-111111111111"
GW_B = "bbbbbbbb-2222-2222-2222-222222222222"
ROUTE_ID = "cccccccc-0000-0000-0000-000000000001"
NEW_ROUTE = "cccccccc-0000-0000-0000-000000000002"
NET_ID = "dddddddd-0000-0000-0000-000000000001"
PSK = "plaintext-bgp-secret-3"


def sites(clusters=(7,)):
    return {
        "result": {
            "count": 1,
            "rows": [{"id": SITE_ID, "name": "branch-1", "clusters": [{"cluster_id": c} for c in clusters]}],
        }
    }


async def run(settings, transport, name, args, **kw):
    return await call(settings, transport, "routing", name, args, **kw)


async def test_routing_tools_are_registered(settings, transport):
    tools = await tool_schemas(settings, transport, "routing")
    assert set(tools) == {
        "ztb_create_static_route",
        "ztb_update_static_route",
        "ztb_delete_static_route",
        "ztb_create_bgp_peer",
        "ztb_update_bgp_peer",
        "ztb_delete_bgp_peer",
        "ztb_create_network",
        "ztb_update_network",
        "ztb_delete_network",
        "ztb_create_ospf_config",
        "ztb_update_ospf_config",
    }
    for tool in tools.values():
        props = tool.input_schema["properties"]
        assert "plan" not in props and "answer" not in props
        assert not any("passw" in p or "psk" in p for p in json.dumps(tool.input_schema).lower().split('"'))
    hints = {n: (t.annotations.destructive_hint, t.annotations.idempotent_hint) for n, t in tools.items()}
    assert hints["ztb_create_static_route"] == (False, False)
    assert hints["ztb_update_bgp_peer"] == (True, True)
    assert hints["ztb_delete_network"] == (True, True)


# ---- static routes -------------------------------------------------------------------------------


def route(route_id=ROUTE_ID, subnet="10.0.50.0/24", nexthop="10.0.40.254", **extra):
    return {
        "id": route_id,
        "static_route_id": "",
        "cluster_id": 7,
        "site_id": SITE_ID,
        "site_name": "",
        "subnet": subnet,
        "nexthop": nexthop,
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


def interfaces(names=(("ge1", "wan"), ("ge2", "lan")), gateways=(GW_A, GW_B)):
    return [
        {
            "gateway_id": gid,
            "gateway_name": f"gw-{i}",
            "interfaces": [
                {"id": f"{gid}-{n}", "name": n, "interface_type": t, "operational_state": "up"}
                for n, t in names
            ],
        }
        for i, gid in enumerate(gateways)
    ]


def route_routes(api, rows, after=None):
    """The site's route list: `rows`, then `after` once a write was made."""
    api.get("/api/v2/Site/").respond(json=sites())
    api.get("/api/v2/Gateway/interfaces").respond(json=interfaces())
    state = {"written": False}

    def listing(request):
        current = after if state["written"] and after is not None else rows
        return httpx.Response(200, json={"result": {"count": len(current), "rows": current}})

    api.get("/api/v3/Staticroute/").mock(side_effect=listing)
    return state


async def test_create_static_route_sends_the_normalized_route_and_reads_back_its_id(settings, api, transport):
    state = route_routes(
        api, [route()], after=[route(), route(NEW_ROUTE, subnet="10.0.60.0/24", interface="ge1")]
    )

    def created(request):
        state["written"] = True
        return httpx.Response(200, json={"message": "Static route added"})

    write = api.post("/api/v3/Staticroute/config").mock(side_effect=created)
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(
            settings,
            transport,
            "ztb_create_static_route",
            {"site_id": SITE_ID, "subnet": "10.0.60.0/24", "nexthop": "10.0.40.254", "interface": "ge1"},
            elicitation=ask,
        )
    ).structured_content
    assert sent(write) == {
        "site_id": SITE_ID,
        "nexthop_type": "ip",
        "subnet": "10.0.60.0/24",
        "nexthop": "10.0.40.254",
        "interface": "ge1",
        "metrics": 1,
        "enabled": True,
        "share_over_rt": False,
        "description": "",
    }
    assert write.call_count == 1 and not others.called and len(ask.messages) == 1
    assert out["phase"] == "verified" and out["created_ids"] == [NEW_ROUTE]


@pytest.mark.parametrize(
    ("args", "blocker"),
    [
        ({"subnet": "10.0.50.0/24", "nexthop": "10.0.40.254", "interface": "ge2"}, "already has a route"),
        ({"subnet": "10.0.70.0/24", "nexthop": "10.0.40.254", "interface": "ge9"}, "interface 'ge9'"),
    ],
)
async def test_create_static_route_blockers(settings, api, transport, args, blocker):
    route_routes(api, [route()])
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(
            settings, transport, "ztb_create_static_route", {"site_id": SITE_ID, **args}, elicitation=ask
        )
    ).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not others.called and not ask.messages


@pytest.mark.parametrize(
    ("subnet", "nexthop"),
    [
        ("10.0.60.1/24", "10.0.40.254"),
        ("10.0.60.0", "10.0.40.254"),
        ("10.0.60.0/24", "2001:db8::1"),
        ("x", "y"),
    ],
)
async def test_create_static_route_rejects_invalid_addresses(settings, api, transport, subnet, nexthop):
    route_routes(api, [])
    others = other_writes(api)
    result = await run(
        settings,
        transport,
        "ztb_create_static_route",
        {"site_id": SITE_ID, "subnet": subnet, "nexthop": nexthop, "interface": "ge1"},
    )
    assert result.is_error and not others.called


async def test_create_static_route_lost_response_is_read_back_not_resent(settings, api, transport):
    state = route_routes(api, [], after=[route(NEW_ROUTE, subnet="10.0.60.0/24")])

    def lost(request):
        state["written"] = True
        raise httpx.ReadTimeout("lost")

    write = api.post("/api/v3/Staticroute/config").mock(side_effect=lost)
    out = (
        await run(
            settings,
            transport,
            "ztb_create_static_route",
            {"site_id": SITE_ID, "subnet": "10.0.60.0/24", "nexthop": "10.0.40.254", "interface": "ge2"},
            elicitation=prompt(),
        )
    ).structured_content
    assert write.call_count == 1
    assert out["phase"] == "verified" and out["created_ids"] == [NEW_ROUTE]


async def test_update_static_route_sends_the_full_route_with_id(settings, api, transport):
    state = route_routes(api, [route()], after=[route(metrics=5, description="moved")])
    write = api.put("/api/v3/Staticroute/config").mock(
        side_effect=lambda r: (state.update(written=True), httpx.Response(200, json={"message": "ok"}))[1]
    )
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_update_static_route",
            {"site_id": SITE_ID, "route_id": ROUTE_ID, "changes": {"metric": 5, "description": "moved"}},
            elicitation=prompt(),
        )
    ).structured_content
    assert sent(write) == {
        "id": ROUTE_ID,
        "site_id": SITE_ID,
        "subnet": "10.0.50.0/24",
        "nexthop": "10.0.40.254",
        "nexthop_type": "ip",
        "interface": "ge2",
        "metrics": 5,
        "enabled": True,
        "share_over_rt": False,
        "description": "moved",
    }
    assert not others.called and "body" not in out["request"]
    assert {d["field"] for d in out["diff"]} == {"metrics", "description"} and out["phase"] == "verified"


@pytest.mark.parametrize(
    ("rows", "changes", "blocker"),
    [
        ([route(enable_nexthop_per_gateway=True)], {"metric": 2}, "per-gateway"),
        ([route(), route(NEW_ROUTE, subnet="10.0.60.0/24")], {"subnet": "10.0.60.0/24"}, "another route"),
        ([route()], {"interface": "ge7"}, "interface 'ge7'"),
    ],
)
async def test_update_static_route_blockers(settings, api, transport, rows, changes, blocker):
    route_routes(api, rows)
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_update_static_route",
            {"site_id": SITE_ID, "route_id": ROUTE_ID, "changes": changes},
        )
    ).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not others.called


async def test_update_unknown_route_and_unknown_fields(settings, api, transport):
    route_routes(api, [route()])
    others = other_writes(api)
    missing = await run(
        settings,
        transport,
        "ztb_update_static_route",
        {"site_id": SITE_ID, "route_id": NEW_ROUTE, "changes": {"metric": 2}},
    )
    assert missing.is_error and "ztb_list_static_routes" in text(missing)
    extra = await run(
        settings,
        transport,
        "ztb_update_static_route",
        {"site_id": SITE_ID, "route_id": ROUTE_ID, "changes": {"nexthop_type": "interface"}},
    )
    assert extra.is_error and not others.called


async def test_delete_static_route(settings, api, transport):
    state = route_routes(api, [route()], after=[])
    write = api.delete(f"/api/v3/Staticroute/{ROUTE_ID}").mock(
        side_effect=lambda r: (state.update(written=True), httpx.Response(200, json={"message": "deleted"}))[
            1
        ]
    )
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(
            settings,
            transport,
            "ztb_delete_static_route",
            {"site_id": SITE_ID, "route_id": ROUTE_ID},
            elicitation=ask,
        )
    ).structured_content
    assert write.call_count == 1 and not others.called
    assert out["phase"] == "verified" and "10.0.50.0/24" in ask.messages[0]


# ---- BGP peers -----------------------------------------------------------------------------------


def peer(bgp_id="peer-a", psk=PSK, **extra):
    return {
        "bgp_id": bgp_id,
        "id": f"{bgp_id}-7",
        "cluster_id": 7,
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
        "route_filter_enabled": True,
        "route_filter": {"import": [{"network_object_group": 41, "action": "include"}], "export": None},
        "psk": psk,
        "status": "red",
        "status_updated_at": "2026-12-01T00:00:00Z",
        **extra,
    }


GROUPS = {
    "result": [
        {
            "group_id": 41,
            "name": "lab-prefixes",
            "type": "network",
            "owner": "user",
            "member_attributes": {"ip_prefix": ["10.9.0.0/16"], "ip_prefix_local": ["10.9.0.0/16"]},
        },
        {
            "group_id": 42,
            "name": "System-Allow-All-Group",
            "type": "network",
            "owner": "system",
            "member_attributes": {"ip_prefix": ["0.0.0.0/0"]},
        },
        {
            "group_id": 43,
            "name": "fqdn-group",
            "type": "network",
            "owner": "user",
            "member_attributes": {"fqdn": ["a.example.com"]},
        },
    ]
}


def bgp_routes(api, rows, after=None, clusters=(7,)):
    api.get("/api/v2/Site/").respond(json=sites(clusters))
    api.get("/api/v2/groups").respond(json=GROUPS)
    state = {"written": False}

    def listing(request):
        current = after if state["written"] and after is not None else rows
        return httpx.Response(200, json={"result": {"count": len(current), "rows": current}})

    api.get("/api/v3/Bgp/").mock(side_effect=listing)
    return state


def writes(state, status=200):
    def respond(request):
        state["written"] = True
        return httpx.Response(status, json={"message": "ok"})

    return respond


CREATE = {
    "cluster_id": 7,
    "neighbor_ip": "10.0.40.9",
    "neighbor_asn": 65020,
    "local_asn": 65001,
    "local_router_id": "10.0.40.1",
}


async def test_create_bgp_peer_sends_a_deterministic_bgp_id_and_no_password(settings, api, transport):
    new_id = bgp_id_for(7, "10.0.40.9")
    state = bgp_routes(
        api,
        [peer()],
        after=[
            peer(),
            peer(
                new_id,
                psk="",
                neigh_router_id="10.0.40.9",
                neigh_as_number=65020,
                route_filter_enabled=False,
                route_filter=None,
            ),
        ],
    )
    write = api.post("/api/v3/Bgp/config").mock(side_effect=writes(state))
    others = other_writes(api)
    dry = (
        await run(settings, transport, "ztb_create_bgp_peer", {**CREATE, "dry_run": True})
    ).structured_content
    assert dry["phase"] == "preview"
    out = (
        await run(
            settings,
            transport,
            "ztb_create_bgp_peer",
            {**CREATE, "expected_plan_id": dry["plan_id"]},
            elicitation=prompt(),
        )
    ).structured_content
    body = sent(write)
    assert body == {
        "bgp_id": new_id,
        "site_id": SITE_ID,
        "neigh_as_number": 65020,
        "neigh_router_id": "10.0.40.9",
        "local_as_number": 65001,
        "local_router_id": "10.0.40.1",
        "router_id": "10.0.40.1",  # defaults to local_router_id
        "ebgp_multihop": 1,
        "hold_time": 180,
        "graceful_restart_enabled": False,
        "graceful_restart_time": 120,
        "enabled": True,
        "share_over_rt": False,
        "route_filter_enabled": False,
    }
    assert not others.called and out["phase"] == "verified" and out["created_ids"] == [new_id]
    assert any("admin UI" in w for w in out["warnings"])


@pytest.mark.parametrize(
    ("args", "clusters", "blocker"),
    [
        ({"neighbor_ip": "10.0.40.2"}, (7,), "already has a peer with neighbor"),
        ({}, (7, 8), "has 2 clusters"),
        ({"route_filter": {"import": [{"group_id": 42, "action": "include"}]}}, (7,), "not a user network"),
        ({"route_filter": {"export": [{"group_id": 43, "action": "exclude"}]}}, (7,), "IP prefixes only"),
        ({"route_filter": {"import": [{"group_id": 99, "action": "include"}]}}, (7,), "does not exist"),
        ({"route_filter": {}}, (7,), "at least one"),
    ],
)
async def test_create_bgp_peer_blockers(settings, api, transport, args, clusters, blocker):
    bgp_routes(api, [peer()], clusters=clusters)
    others = other_writes(api)
    out = (await run(settings, transport, "ztb_create_bgp_peer", {**CREATE, **args})).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not others.called


async def test_create_bgp_peer_sends_a_valid_route_filter(settings, api, transport):
    state = bgp_routes(api, [])
    write = api.post("/api/v3/Bgp/config").mock(side_effect=writes(state))
    rf = {"import": [{"group_id": 41, "action": "include"}]}
    await run(
        settings, transport, "ztb_create_bgp_peer", {**CREATE, "route_filter": rf}, elicitation=prompt()
    )
    body = sent(write)
    assert body["route_filter_enabled"] is True
    assert body["route_filter"] == {
        "import": [{"network_object_group": 41, "action": "include"}],
        "export": None,
    }


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_update_bgp_peer_keeps_password_and_route_filter_server_side(settings, api, transport, mode):
    state = bgp_routes(api, [peer()], after=[peer(hold_time=90)])
    write = api.put("/api/v3/Bgp/config").mock(side_effect=writes(state))
    others = other_writes(api)
    ask = prompt()
    result = await run(
        settings,
        transport,
        "ztb_update_bgp_peer",
        {"cluster_id": 7, "bgp_id": "peer-a", "changes": {"hold_time": 90}},
        elicitation=ask,
        mode=mode,
    )
    out = result.structured_content
    body = sent(write)
    assert body["password"] == PSK  # on the wire only
    assert body["hold_time"] == 90 and body["route_filter_enabled"] is True
    assert body["route_filter"] == {
        "import": [{"network_object_group": 41, "action": "include"}],
        "export": None,
    }
    assert set(body) == {
        "bgp_id",
        "site_id",
        "neigh_as_number",
        "neigh_router_id",
        "local_as_number",
        "local_router_id",
        "router_id",
        "ebgp_multihop",
        "hold_time",
        "graceful_restart_enabled",
        "graceful_restart_time",
        "enabled",
        "share_over_rt",
        "route_filter_enabled",
        "route_filter",
        "password",
    }
    assert PSK not in text(result) and all(PSK not in m for m in ask.messages) and len(ask.messages) == 1
    assert out["diff"] == [{"field": "hold_time", "before": 180, "after": 90}]
    assert out["phase"] == "verified" and out["evidence"]["authentication_preserved"] is True
    assert "body" not in out["request"] and not others.called


async def test_update_bgp_peer_reports_a_lost_password(settings, api, transport):
    state = bgp_routes(api, [peer()], after=[peer(hold_time=90, psk="")])
    api.put("/api/v3/Bgp/config").mock(side_effect=writes(state))
    out = (
        await run(
            settings,
            transport,
            "ztb_update_bgp_peer",
            {"cluster_id": 7, "bgp_id": "peer-a", "changes": {"hold_time": 90}},
            elicitation=prompt(),
        )
    ).structured_content
    assert out["phase"] == "accepted" and out["evidence"]["authentication_preserved"] is False
    assert "admin UI" in out["evidence"]["warning"]


async def test_update_bgp_peer_clears_the_route_filter(settings, api, transport):
    state = bgp_routes(api, [peer()], after=[peer(route_filter_enabled=False, route_filter=None)])
    write = api.put("/api/v3/Bgp/config").mock(side_effect=writes(state))
    out = (
        await run(
            settings,
            transport,
            "ztb_update_bgp_peer",
            {"cluster_id": 7, "bgp_id": "peer-a", "changes": {}, "clear_fields": ["route_filter"]},
            elicitation=prompt(),
        )
    ).structured_content
    body = sent(write)
    assert body["route_filter_enabled"] is False and body["route_filter"] is None and body["password"] == PSK
    assert out["phase"] == "verified"


async def test_update_bgp_peer_replaces_the_route_filter_as_a_whole(settings, api, transport):
    stored_filter = {
        "import": [{"network_object_group": 41, "action": "include"}],
        "export": [{"network_object_group": 41, "action": "exclude"}],
    }
    new = {"import": [{"network_object_group": 41, "action": "exclude"}], "export": None}
    state = bgp_routes(api, [peer(route_filter=stored_filter)], after=[peer(route_filter=new)])
    write = api.put("/api/v3/Bgp/config").mock(side_effect=writes(state))
    out = (
        await run(
            settings,
            transport,
            "ztb_update_bgp_peer",
            {
                "cluster_id": 7,
                "bgp_id": "peer-a",
                "changes": {"route_filter": {"import": [{"group_id": 41, "action": "exclude"}]}},
            },
            elicitation=prompt(),
        )
    ).structured_content
    body = sent(write)
    assert body["route_filter"] == new and body["route_filter_enabled"] is True and body["password"] == PSK
    assert out["phase"] == "verified" and out["evidence"]["route_filter_as_requested"] is True
    assert {d["field"] for d in out["diff"]} == {"route_filter.import", "route_filter.export"}


@pytest.mark.parametrize(
    ("rows", "bgp_id", "changes", "blocker"),
    [
        ([peer(bgp_id="")], "", {"hold_time": 90}, "no bgp_id"),
        ([peer(psk="****")], "peer-a", {"hold_time": 90}, "masked"),
        ([{k: v for k, v in peer().items() if k != "psk"}], "peer-a", {"hold_time": 90}, "can't be read"),
        (
            [peer(), peer("peer-b", neigh_router_id="10.0.40.3")],
            "peer-a",
            {"neighbor_ip": "10.0.40.3"},
            "another peer",
        ),
    ],
)
async def test_update_bgp_peer_blockers(settings, api, transport, rows, bgp_id, changes, blocker):
    bgp_routes(api, rows)
    others = other_writes(api)
    result = await run(
        settings, transport, "ztb_update_bgp_peer", {"cluster_id": 7, "bgp_id": bgp_id, "changes": changes}
    )
    out = result.structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not others.called and PSK not in text(result)


async def test_update_bgp_peer_rejects_password_fields(settings, api, transport):
    bgp_routes(api, [peer()])
    others = other_writes(api)
    for changes in ({"password": "x"}, {"psk": "x"}, {"route_filter": None}):
        result = await run(
            settings,
            transport,
            "ztb_update_bgp_peer",
            {"cluster_id": 7, "bgp_id": "peer-a", "changes": changes},
        )
        assert result.is_error, changes
    assert not others.called


async def test_bgp_plan_id_does_not_reveal_the_password_but_tracks_it(settings, api, transport):
    bgp_routes(api, [peer()])
    args = {"cluster_id": 7, "bgp_id": "peer-a", "changes": {"hold_time": 90}, "dry_run": True}
    first = (await run(settings, transport, "ztb_update_bgp_peer", args)).structured_content
    bgp_routes(api, [peer(psk="another-secret")])
    second = (await run(settings, transport, "ztb_update_bgp_peer", args)).structured_content
    assert first["plan_id"] != second["plan_id"]  # a changed password is drift


async def test_delete_bgp_peer_uses_the_bgp_id_query(settings, api, transport):
    state = bgp_routes(api, [peer()], after=[])
    write = api.delete("/api/v3/Bgp/config/7").mock(side_effect=writes(state))
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_delete_bgp_peer",
            {"cluster_id": 7, "bgp_id": "peer-a"},
            elicitation=prompt(),
        )
    ).structured_content
    assert dict(write.calls[0].request.url.params) == {"bgp_id": "peer-a"}
    assert out["phase"] == "verified" and not others.called


async def test_delete_bgp_peer_without_bgp_id_is_never_sent(settings, api, transport):
    assert delete_bgp_request(7, "") == ("/api/v3/Bgp/config/7", None)
    bgp_routes(api, [peer(bgp_id="")])
    others = other_writes(api)
    out = (
        await run(
            settings, transport, "ztb_delete_bgp_peer", {"cluster_id": 7, "bgp_id": ""}, elicitation=prompt()
        )
    ).structured_content
    assert out["phase"] == "blocked" and any("no bgp_id" in b for b in out["blockers"])
    assert not others.called


# ---- networks ------------------------------------------------------------------------------------


def lan(net_id=NET_ID, name="lan-1", tag="40", ip_range="10.0.40.0", zone="Corp Zone", **extra):
    return {
        "id": net_id,
        "name": name,
        "display_name": name,
        "cluster_id": 7,
        "gateway_id": f"{GW_A},{GW_B}",
        "interface": "ge2,ge2",
        "zone": zone,
        "tag": tag,
        "ip_range": ip_range,
        "subnet": "24",
        "default_gateway": "10.0.40.1",
        "dhcp_service": "no_dhcp",
        "wan_nexthop_ip": "",
        **extra,
    }


WAN = lan("wan-net", name="wan-1", tag="0", ip_range="192.0.2.0", zone="WAN Zone", wan_nexthop_ip="192.0.2.1")


def network_routes(api, rows, *, vlan=False, overlap=False, after=None):
    api.get("/api/v2/Site/").respond(json=sites())
    api.get("/api/v2/Gateway/").respond(
        json={
            "result": {
                "count": 2,
                "rows": [{"gateway_id": GW_A, "cluster_id": 7}, {"gateway_id": GW_B, "cluster_id": 7}],
            }
        }
    )
    api.get("/api/v2/Gateway/interfaces").respond(json=interfaces())
    state = {"written": False}

    def listing(request):
        current = after if state["written"] and after is not None else rows
        return httpx.Response(200, json={"result": {"count": len(current), "rows": current}})

    api.get("/api/v2/Network/").mock(side_effect=listing)
    vlan_route = api.get("/api/v2/Network/vlan-validation").respond(json={"result": {"vlanExists": vlan}})
    range_route = api.get("/api/v2/Network/ip-range-validation").respond(
        json={"result": {"ipRangeExists": overlap}}
    )
    return state, vlan_route, range_route


NEW_NET = {
    "cluster_id": 7,
    "name": "lab-net",
    "vlan_id": 3901,
    "interface": "ge2",
    "network": "10.254.1.0/24",
    "default_gateway": "10.254.1.1",
    "zone": "Corp Zone",
}


async def test_create_network_validates_then_posts(settings, api, transport):
    created = lan("new-net", name="lab-net", tag="3901", ip_range="10.254.1.0")
    state, vlan_route, range_route = network_routes(api, [lan(), WAN], after=[lan(), WAN, created])
    write = api.post("/api/v2/Network/").mock(
        side_effect=lambda r: (state.update(written=True), httpx.Response(200, json={"result": created}))[1]
    )
    api.get("/api/v2/Network/get/new-net").respond(
        json={"result": {**created, "current_state": "protected", "enforcement_on": True}}
    )
    others = other_writes(api)
    out = (
        await run(settings, transport, "ztb_create_network", NEW_NET, elicitation=prompt())
    ).structured_content
    assert dict(vlan_route.calls[0].request.url.params) == {"site_id": SITE_ID, "vlan_tag": "3901"}
    assert dict(range_route.calls[0].request.url.params) == {
        "site_id": SITE_ID,
        "ip": "10.254.1.0",
        "subnet": "24",
    }
    assert sent(write) == {
        "name": "lab-net",
        "display_name": "lab-net",
        "cluster_id": 7,
        "interface": "ge2,ge2",
        "gateways": f"{GW_A},{GW_B}",
        "tag": "3901",
        "ip_range": "10.254.1.0",
        "subnet": "24",
        "default_gateway": "10.254.1.1",
        "zone": "Corp Zone",
        "network_type": "slash32",
        "dhcp_service": "no_dhcp",
        "description": "",
    }
    assert not others.called and out["phase"] == "verified" and out["created_ids"] == ["new-net"]
    assert any("enforcement on" in w for w in out["warnings"])


@pytest.mark.parametrize(
    ("kw", "args", "blocker"),
    [
        ({"vlan": True}, {}, "VLAN 3901 is already used"),
        ({"overlap": True}, {}, "overlaps"),
        ({}, {"zone": "WAN Zone"}, "WAN or HA zone"),
        ({}, {"zone": "Guest Zone"}, "not used by any LAN network"),
        ({}, {"interface": "ge1"}, "no LAN interface named 'ge1'"),
        ({}, {"name": "lan-1"}, "already has a network named"),
    ],
)
async def test_create_network_blockers(settings, api, transport, kw, args, blocker):
    network_routes(api, [lan(), WAN], **kw)
    others = other_writes(api)
    out = (await run(settings, transport, "ztb_create_network", {**NEW_NET, **args})).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not others.called


@pytest.mark.parametrize(
    "args",
    [
        {"network": "10.254.1.5/24"},
        {"default_gateway": "10.254.2.1"},
        {"default_gateway": "10.254.1.0"},
        {"default_gateway": "10.254.1.255"},
        {"network": "10.254.1.0/31", "default_gateway": "10.254.1.1"},
        {"name": "a-name-longer-than-16"},
        {"vlan_id": 4095},
    ],
)
async def test_create_network_rejects_bad_input(settings, api, transport, args):
    network_routes(api, [lan()])
    others = other_writes(api)
    assert (await run(settings, transport, "ztb_create_network", {**NEW_NET, **args})).is_error
    assert not others.called


def stored(net=None):
    record = {k: v for k, v in (net or lan()).items() if k not in ("gateway_id",)}
    record.update(
        {
            "interface": "iface-a,iface-b",
            "max_devices": "100",
            "status": "provisioned",
            "airgap_plus_mask": 0,
            "broadcast_relay_port": 0,
            "dhcp_client": False,
            "dhcp_profile_id": None,
            "dns_forwarding": False,
            "nat": False,
            "per_network_dns": "",
            "slash30_range": "",
            "vrrp_enabled": False,
            "vrrp_virtual_ip": "",
            "vrrp_virtual_router_id": 0,
        }
    )
    return record


async def test_update_network_changes_only_the_name(settings, api, transport):
    network_routes(api, [lan()])
    get = api.get(f"/api/v2/Network/get/{NET_ID}").respond(json={"result": stored()})
    write = api.put(f"/api/v2/Network/update/{NET_ID}").mock(
        side_effect=lambda r: (
            get.respond(json={"result": {**stored(), "display_name": "Lab"}}),
            httpx.Response(200, json={}),
        )[1]
    )
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_update_network",
            {"network_id": NET_ID, "changes": {"display_name": "Lab"}},
            elicitation=prompt(),
        )
    ).structured_content
    body = sent(write)
    assert body["display_name"] == "Lab" and body["name"] == "lan-1" and body["gateways"] == f"{GW_A},{GW_B}"
    assert out["diff"] == [{"field": "display_name", "before": "lan-1", "after": "Lab"}]
    assert out["phase"] == "verified" and not others.called


async def test_update_network_refuses_wan(settings, api, transport):
    network_routes(api, [WAN])
    api.get("/api/v2/Network/get/wan-net").respond(json={"result": stored(WAN)})
    others = other_writes(api)
    out = (
        await run(
            settings, transport, "ztb_update_network", {"network_id": "wan-net", "changes": {"name": "x"}}
        )
    ).structured_content
    assert out["phase"] == "blocked" and any("only LAN networks" in b for b in out["blockers"])
    assert not others.called


async def test_delete_network_blocks_on_routes_into_it_and_counts_devices(settings, api, transport):
    network_routes(api, [lan()])
    api.get(f"/api/v2/Network/get/{NET_ID}").respond(json={"result": stored()})
    api.get("/api/v3/Staticroute/").respond(
        json={"result": {"count": 1, "rows": [route(nexthop="10.0.40.254")]}}
    )
    api.get(f"/api/v2/Network/assignments/{NET_ID}").respond(json={"result": {"count": 12, "rows": []}})
    others = other_writes(api)
    out = (await run(settings, transport, "ztb_delete_network", {"network_id": NET_ID})).structured_content
    assert out["phase"] == "blocked" and any(ROUTE_ID in b for b in out["blockers"])
    assert out["observed"] == {"assigned_devices": 12} and not others.called
    assert not any("12" in w for w in out["warnings"])


async def test_delete_network_reads_back_404(settings, api, transport):
    network_routes(api, [lan()])
    get = api.get(f"/api/v2/Network/get/{NET_ID}").respond(json={"result": stored()})
    api.get("/api/v3/Staticroute/").respond(json={"result": {"count": 0, "rows": []}})
    api.get(f"/api/v2/Network/assignments/{NET_ID}").respond(json={"result": {"count": 0, "rows": []}})
    write = api.delete(f"/api/v2/Network/delete/{NET_ID}").mock(
        side_effect=lambda r: (
            get.respond(404, json={"message": "not found"}),
            httpx.Response(200, json={"message": "Network deleted Successfully!"}),
        )[1]
    )
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(settings, transport, "ztb_delete_network", {"network_id": NET_ID}, elicitation=ask)
    ).structured_content
    assert write.call_count == 1 and not others.called
    assert out["phase"] == "verified" and "10.0.40.0/24" in ask.messages[0]


# ---- review regressions --------------------------------------------------------------------------


async def test_update_bgp_peer_is_blocked_on_a_site_with_several_clusters(settings, api, transport):
    # The PUT names only site_id + bgp_id, so on a multi-cluster site it could hit another cluster.
    bgp_routes(api, [peer()], clusters=(7, 8))
    others = other_writes(api)
    args = {"cluster_id": 7, "bgp_id": "peer-a", "changes": {"hold_time": 90}}
    out = (await run(settings, transport, "ztb_update_bgp_peer", args)).structured_content
    assert out["phase"] == "blocked" and not others.called
    assert any("clusters" in b for b in out["blockers"])


def ticking_peers(api):
    """Every peer list read reports a newer session status time, like a live gateway would."""
    api.get("/api/v2/Site/").respond(json=sites())
    api.get("/api/v2/groups").respond(json=GROUPS)
    tick = iter(range(10_000))

    def listing(request):
        row = peer(status_updated_at=f"2026-12-26T10:{next(tick) % 60:02d}:00Z")
        return httpx.Response(200, json={"result": {"count": 1, "rows": [row]}})

    api.get("/api/v3/Bgp/").mock(side_effect=listing)


@pytest.mark.parametrize("mode", ["legacy", None])
async def test_bgp_update_prompt_is_stable_while_the_session_status_moves(settings, api, transport, mode):
    ticking_peers(api)
    put = api.put("/api/v3/Bgp/config").respond(json={"message": "ok"})
    other_writes(api)
    ask = prompt()
    kw = {"mode": mode} if mode else {}
    args = {"cluster_id": 7, "bgp_id": "peer-a", "changes": {"hold_time": 90}}
    out = (
        await run(settings, transport, "ztb_update_bgp_peer", args, elicitation=ask, **kw)
    ).structured_content
    assert put.call_count == 1 and len(ask.messages) == 1, out
    assert "status_updated_at" not in ask.messages[0]


async def test_create_network_blocks_a_range_containing_an_existing_network(settings, api, transport):
    # ZTB's ip-range-validation is only verified for ranges equal to or inside an existing one.
    network_routes(api, [lan(ip_range="10.0.40.0", subnet="24")], overlap=False)
    others = other_writes(api)
    args = {**NEW_NET, "network": "10.0.0.0/16", "default_gateway": "10.0.0.1"}
    out = (await run(settings, transport, "ztb_create_network", args)).structured_content
    assert out["phase"] == "blocked" and not others.called
    assert any("overlaps network 'lan-1'" in b for b in out["blockers"])


async def test_update_network_refuses_a_name_another_network_uses(settings, api, transport):
    other = lan("eeeeeeee-0000-0000-0000-000000000009", name="lan-2", tag="41", ip_range="10.0.41.0")
    network_routes(api, [lan(), other])
    api.get(f"/api/v2/Network/get/{NET_ID}").respond(json={"result": stored()})
    others = other_writes(api)
    args = {"network_id": NET_ID, "changes": {"name": "LAN-2"}}
    out = (await run(settings, transport, "ztb_update_network", args)).structured_content
    assert out["phase"] == "blocked" and not others.called
    assert any("another network named" in b for b in out["blockers"])


async def test_delete_network_plan_id_ignores_devices_coming_and_going(settings, api, transport):
    network_routes(api, [lan()])
    api.get(f"/api/v2/Network/get/{NET_ID}").respond(json={"result": stored()})
    api.get("/api/v3/Staticroute/").respond(json={"result": {"count": 0, "rows": []}})
    counts = api.get(f"/api/v2/Network/assignments/{NET_ID}").respond(json={"result": {"count": 3}})
    delete = api.delete(f"/api/v2/Network/delete/{NET_ID}").respond(json={"message": "ok"})
    api.get(f"/api/v2/Network/get/{NET_ID}").mock(
        side_effect=lambda r: (
            httpx.Response(404, json={}) if delete.called else httpx.Response(200, json={"result": stored()})
        )
    )
    dry = (
        await run(settings, transport, "ztb_delete_network", {"network_id": NET_ID, "dry_run": True})
    ).structured_content
    counts.respond(json={"result": {"count": 4}})
    args = {"network_id": NET_ID, "expected_plan_id": dry["plan_id"]}
    out = (
        await run(settings, transport, "ztb_delete_network", args, elicitation=prompt())
    ).structured_content
    assert delete.call_count == 1 and out["observed"] == {"assigned_devices": 4}, out


# ---- network range, gateway and zone changes -----------------------------------------------------


def update_network(api, rows, after_put):
    """Mocks for ztb_update_network: the GET returns `after_put` once the PUT was sent."""
    network_routes(api, rows)
    get = api.get(f"/api/v2/Network/get/{NET_ID}").respond(json={"result": stored()})
    write = api.put(f"/api/v2/Network/update/{NET_ID}").mock(
        side_effect=lambda r: (
            get.respond(json={"result": {**stored(), **after_put}}),
            httpx.Response(200, json={}),
        )[1]
    )
    return write


async def test_update_network_widens_the_range(settings, api, transport):
    neighbour = lan("eeeeeeee-0000-0000-0000-000000000009", name="lan-2", tag="42", ip_range="10.0.42.0")
    write = update_network(api, [lan(), neighbour], {"subnet": "23"})
    others = other_writes(api)
    ask = prompt()
    args = {"network_id": NET_ID, "changes": {"prefix_length": 23}}
    out = (await run(settings, transport, "ztb_update_network", args, elicitation=ask)).structured_content
    body = sent(write)
    assert body["subnet"] == "23" and body["ip_range"] == "10.0.40.0" and "prefix_length" not in body
    assert out["diff"] == [{"field": "subnet", "before": "24", "after": "23"}]
    assert out["phase"] == "verified" and not others.called
    assert (
        "can't narrow a network again" in ask.messages[0] and "DHCP range is not widened" in ask.messages[0]
    )


@pytest.mark.parametrize(
    ("changes", "rows", "blocker"),
    [
        ({"prefix_length": 25}, [], "can't narrow a network"),
        ({"prefix_length": 20}, [], "is not the start of a /20 (that would be 10.0.32.0)"),
        (
            {"prefix_length": 23},
            [lan("eeeeeeee-0000-0000-0000-000000000009", name="lan-2", tag="41", ip_range="10.0.41.0")],
            "overlaps network 'lan-2'",
        ),
        ({"default_gateway": "10.0.50.1"}, [], "host address inside 10.0.40.0/24"),
        ({"default_gateway": "10.0.40.0"}, [], "host address inside"),
        ({"default_gateway": "10.0.40.255"}, [], "host address inside"),
        ({"zone": "WAN Zone"}, [], "WAN or HA zone"),
        ({"zone": "Nowhere Zone"}, [], "not used by any LAN network of this site"),
    ],
)
async def test_update_network_range_gateway_and_zone_blockers(
    settings, api, transport, changes, rows, blocker
):
    network_routes(api, [lan(), *rows])
    api.get(f"/api/v2/Network/get/{NET_ID}").respond(json={"result": stored()})
    others = other_writes(api)
    args = {"network_id": NET_ID, "changes": changes}
    out = (await run(settings, transport, "ztb_update_network", args)).structured_content
    assert out["phase"] == "blocked" and not others.called, out
    assert any(blocker in b for b in out["blockers"]), out["blockers"]


async def test_update_network_gateway_inside_a_widened_range(settings, api, transport):
    write = update_network(api, [lan()], {"subnet": "23", "default_gateway": "10.0.41.254"})
    args = {"network_id": NET_ID, "changes": {"prefix_length": 23, "default_gateway": "10.0.41.254"}}
    out = (
        await run(settings, transport, "ztb_update_network", args, elicitation=prompt())
    ).structured_content
    assert sent(write)["default_gateway"] == "10.0.41.254" and out["phase"] == "verified", out


async def test_update_network_moves_to_a_zone_the_site_uses(settings, api, transport):
    guest = lan(
        "eeeeeeee-0000-0000-0000-000000000009",
        name="guest",
        tag="50",
        ip_range="10.0.50.0",
        zone="Guest Zone",
    )
    write = update_network(api, [lan(), guest, WAN], {"zone": "Guest Zone"})
    ask = prompt()
    args = {"network_id": NET_ID, "changes": {"zone": "guest zone"}}
    out = (await run(settings, transport, "ztb_update_network", args, elicitation=ask)).structured_content
    assert sent(write)["zone"] == "Guest Zone"  # the stored spelling, not the caller's
    assert out["phase"] == "verified" and "policies of the new zone apply" in ask.messages[0]


async def test_update_network_same_prefix_is_no_change(settings, api, transport):
    network_routes(api, [lan()])
    api.get(f"/api/v2/Network/get/{NET_ID}").respond(json={"result": stored()})
    others = other_writes(api)
    args = {"network_id": NET_ID, "changes": {"prefix_length": 24}}
    out = (await run(settings, transport, "ztb_update_network", args)).structured_content
    assert out["phase"] == "no_change" and not others.called
