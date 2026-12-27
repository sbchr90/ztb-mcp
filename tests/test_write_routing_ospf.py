"""Routing write tools, OSPF: exact requests, blockers, key preservation, read-back, no resends."""

import httpx
import pytest

from tests._write import call, other_writes, prompt, sent, text
from tests.conftest import SITE_ID

pytestmark = pytest.mark.usefixtures("no_retry_sleep")

GW_A = "aaaaaaaa-1111-1111-1111-111111111111"
GW_B = "bbbbbbbb-2222-2222-2222-222222222222"
OSPF_ID = "eeeeeeee-0000-0000-0000-000000000001"
OTHER_ID = "eeeeeeee-0000-0000-0000-000000000002"
NEW_ID = "eeeeeeee-0000-0000-0000-000000000003"
KEY = "plaintext-ospf-key-7"


def sites(clusters=(7,)):
    return {
        "result": {
            "count": 1,
            "rows": [{"id": SITE_ID, "name": "branch-1", "clusters": [{"cluster_id": c} for c in clusters]}],
        }
    }


def interfaces(gateways=(GW_A, GW_B)):
    names = (("ge1", "wan"), ("ge2", "lan"), ("ge3", "lan"), ("lo", "internal"))
    return [
        {
            "gateway_id": gid,
            "gateway_name": f"gw-{i}",
            "interfaces": [{"id": f"{gid}-{n}", "name": n, "interface_type": t} for n, t in names],
        }
        for i, gid in enumerate(gateways)
    ]


NETWORKS = [
    {
        "id": "n-1",
        "name": "lan-1",
        "ip_range": "10.0.40.0",
        "subnet": "24",
        "zone": "Corp Zone",
        "cluster_id": 7,
    },
    {
        "id": "n-2",
        "name": "lan-2",
        "ip_range": "10.0.50.0",
        "subnet": "24",
        "zone": "Corp Zone",
        "cluster_id": 7,
    },
    {
        "id": "n-3",
        "name": "wan-1",
        "ip_range": "192.0.2.0",
        "subnet": "24",
        "zone": "WAN Zone",
        "cluster_id": 7,
        "wan_nexthop_ip": "192.0.2.1",
    },
    {
        "id": "n-4",
        "name": "lan-8",
        "ip_range": "10.0.60.0",
        "subnet": "24",
        "zone": "Corp Zone",
        "cluster_id": 8,
    },
]


def row(ospf_id=OSPF_ID, network="10.0.40.0/24", key=KEY, **extra):
    """A stored OSPF row, as GET /api/v3/Ospf/config/{cluster_id} returns it."""
    return {
        "id": ospf_id,
        "cluster_id": 7,
        "site_id": SITE_ID,
        "network": network,
        "router_id": "10.0.40.1",
        "bandwidth": 100,
        "cost": 0,
        "dead_interval": 40,
        "hello_interval": 10,
        "mtu_ignore": False,
        "priority": 1,
        "retransmit_interval": 5,
        "transmit_delay": 0,
        "version": 2,
        "created_at": "2026-12-01T00:00:00Z",
        "updated_at": "2026-12-01T00:00:00Z",
        "enabled": True,
        "interface": {GW_A: "ge2", GW_B: "ge2"},
        "vrf_id": 0,
        "area": "0.0.0.0",
        "authentication_enabled": key is not None,
        "authentication_type": "MD5",
        "authentication_password": key,
        "key_id": 1,
        "redistribute": "",
        "enable_router_id_per_gateway": False,
        "gateway_router_id": "",
        **extra,
    }


def routes(api, rows, after=None, clusters=(7,)):
    api.get("/api/v2/Site/").respond(json=sites(clusters))
    api.get("/api/v2/Gateway/").respond(
        json={
            "result": {
                "count": 2,
                "rows": [{"gateway_id": GW_A, "cluster_id": 7}, {"gateway_id": GW_B, "cluster_id": 7}],
            }
        }
    )
    api.get("/api/v2/Gateway/interfaces").respond(json=interfaces())
    api.get("/api/v2/Network/").respond(json={"result": {"count": len(NETWORKS), "rows": NETWORKS}})
    state = {"written": False}

    def listing(request):
        current = after if state["written"] and after is not None else rows
        if not current:
            return httpx.Response(200, json={"statusCode": 204, "message": "No ospf config found"})
        return httpx.Response(200, json={"cluster_id": "7", "result": current})

    api.get("/api/v3/Ospf/config/7").mock(side_effect=listing)
    return state


def writes(state, status=200):
    def respond(request):
        state["written"] = True
        return httpx.Response(status, json={"message": "Successfully updated ospf config"})

    return respond


async def run(settings, transport, name, args, **kw):
    return await call(settings, transport, "routing", name, args, **kw)


CREATE = {"cluster_id": 7, "area": "0", "networks": ["10.0.50.0/24"], "interfaces": ["ge3"]}


def created(network="10.0.50.0/24", **extra):
    return row(
        NEW_ID, network=network, key=None, **{"area": "0", "interface": {GW_A: "ge3", GW_B: "ge3"}, **extra}
    )


async def test_create_ospf_config_sends_the_ui_shape_and_reads_back_its_id(settings, api, transport):
    state = routes(api, [row()], after=[row(), created()])
    write = api.post("/api/v3/Ospf/config").mock(side_effect=writes(state))
    others = other_writes(api)
    dry = (
        await run(settings, transport, "ztb_create_ospf_config", {**CREATE, "dry_run": True})
    ).structured_content
    assert dry["phase"] == "preview" and not write.called
    ask = prompt()
    result = await run(settings, transport, "ztb_create_ospf_config", CREATE, elicitation=ask)
    out = result.structured_content
    assert sent(write) == {
        "site_id": SITE_ID,
        "area": "0",
        "network": "10.0.50.0/24",
        "router_id": "10.0.40.1",  # the cluster's router ID: ZTB keeps one per VRF
        "interface": {GW_A: "ge3", GW_B: "ge3"},
        "hello_interval": 10,
        "dead_interval": 40,
        "retransmit_interval": 5,
        "priority": 1,
        "bandwidth": 100,
        "mtu_ignore": False,
        "redistribute": "",
        "enabled": True,
        "version": 2,
        "vrf_id": 0,
        "authentication_enabled": False,
        "enable_router_id_per_gateway": False,
        "gateway_router_id": "",
    }
    assert write.call_count == 1 and not others.called and len(ask.messages) == 1
    assert out["phase"] == "verified" and out["created_ids"] == [NEW_ID]
    assert KEY not in text(result) and KEY not in ask.messages[0]
    assert "admin UI" in ask.messages[0]  # authentication can't be set here


async def test_create_ospf_config_on_a_cluster_without_ospf(settings, api, transport):
    after = created(
        "10.0.50.0/25,10.0.40.0/24",
        router_id="10.0.50.1",
        interface={GW_A: "ge2,ge3", GW_B: "ge2,ge3"},
        enabled=False,
    )
    state = routes(api, [], after=[after])
    write = api.post("/api/v3/Ospf/config").mock(side_effect=writes(state))
    args = {
        **CREATE,
        "networks": ["10.0.50.0/25", "10.0.40.0/24"],
        "interfaces": ["ge2", "ge3"],
        "router_id": "10.0.50.1",
        "cost": 20,
        "redistribute": "connected",
        "enabled": False,
    }
    out = (
        await run(settings, transport, "ztb_create_ospf_config", args, elicitation=prompt())
    ).structured_content
    body = sent(write)
    assert body["network"] == "10.0.50.0/25,10.0.40.0/24" and body["router_id"] == "10.0.50.1"
    assert body["interface"] == {GW_A: "ge2,ge3", GW_B: "ge2,ge3"}
    assert body["cost"] == 20 and body["redistribute"] == "connected" and body["enabled"] is False
    assert "transmit_delay" not in body
    assert out["phase"] == "verified" and out["created_ids"] == [NEW_ID]


@pytest.mark.parametrize(
    ("args", "rows", "clusters", "blocker"),
    [
        ({"networks": ["10.0.99.0/24"]}, [], (7,), "not inside a LAN network"),
        ({"networks": ["10.0.60.0/24"]}, [], (7,), "not inside a LAN network"),  # another cluster's LAN
        ({"networks": ["192.0.2.0/25"]}, [], (7,), "WAN or HA network"),
        ({"interfaces": ["ge1"]}, [], (7,), "no LAN interface named 'ge1'"),
        ({"interfaces": ["lo"]}, [], (7,), "no LAN interface named 'lo'"),
        ({"networks": ["10.0.40.0/25"]}, [row()], (7,), "of OSPF configuration"),
        ({"router_id": "10.0.50.9"}, [row()], (7,), "one router ID per VRF"),
        ({}, [row(), row(OTHER_ID, network="10.0.60.0/24", router_id="10.0.60.1")], (7,), "different router"),
        ({}, [], (7, 8), "clusters"),
    ],
)
async def test_create_ospf_config_blockers(settings, api, transport, args, rows, clusters, blocker):
    routes(api, rows, clusters=clusters)
    others = other_writes(api)
    result = await run(
        settings, transport, "ztb_create_ospf_config", {**CREATE, **args}, elicitation=prompt()
    )
    out = result.structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not others.called and KEY not in text(result)


@pytest.mark.parametrize(
    "args",
    [
        {"networks": ["10.0.50.1/24"]},  # host bits
        {"networks": ["10.0.50.0"]},  # no prefix
        {"networks": ["2001:db8::/64"]},
        {"networks": ["10.0.50.0/24", "10.0.50.0/24"]},
        {"networks": []},
        {"area": "1.2.3"},
        {"area": "4294967296"},
        {"area": "0x1"},
        {"router_id": "0.0.0.0"},
        {"router_id": "router-1"},
        {"hello_interval": 40, "dead_interval": 40},
        {"interfaces": ["ge2", "ge2"]},
        {"redistribute": "static"},
        {"authentication_password": "x"},
    ],
)
async def test_create_ospf_config_rejects_bad_input(settings, api, transport, args):
    routes(api, [])
    others = other_writes(api)
    result = await run(settings, transport, "ztb_create_ospf_config", {**CREATE, **args})
    assert result.is_error, args
    assert not others.called


async def test_create_ospf_config_lost_response_is_read_back_not_resent(settings, api, transport):
    state = routes(api, [], after=[created(router_id="")])  # no router ID in use: none is sent

    def lost(request):
        state["written"] = True
        raise httpx.ReadTimeout("lost")

    write = api.post("/api/v3/Ospf/config").mock(side_effect=lost)
    result = await run(settings, transport, "ztb_create_ospf_config", CREATE, elicitation=prompt())
    assert write.call_count == 1  # a POST that may have arrived is never resent
    assert not result.is_error and result.structured_content["phase"] == "verified"


# ---- update --------------------------------------------------------------------------------------


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_update_ospf_config_keeps_the_key_server_side(settings, api, transport, mode):
    state = routes(api, [row()], after=[row(hello_interval=5, dead_interval=20)])
    write = api.put("/api/v3/Ospf/config").mock(side_effect=writes(state))
    others = other_writes(api)
    ask = prompt()
    args = {"cluster_id": 7, "ospf_id": OSPF_ID, "changes": {"hello_interval": 5, "dead_interval": 20}}
    result = await run(settings, transport, "ztb_update_ospf_config", args, elicitation=ask, mode=mode)
    out = result.structured_content
    body = sent(write)
    assert body["authentication_password"] == KEY  # on the wire only
    expected = {k: v for k, v in row().items() if k not in ("cluster_id", "created_at", "updated_at")}
    assert body == {**expected, "hello_interval": 5, "dead_interval": 20}
    assert KEY not in text(result) and all(KEY not in m for m in ask.messages) and len(ask.messages) == 1
    assert out["diff"] == [
        {"field": "hello_interval", "before": 10, "after": 5},
        {"field": "dead_interval", "before": 40, "after": 20},
    ]
    assert out["phase"] == "verified" and out["evidence"]["authentication_preserved"] is True
    assert "body" not in out["request"] and write.call_count == 1 and not others.called


async def test_update_ospf_config_reports_a_lost_key(settings, api, transport):
    state = routes(api, [row()], after=[row(enabled=False, key=None)])
    api.put("/api/v3/Ospf/config").mock(side_effect=writes(state))
    args = {"cluster_id": 7, "ospf_id": OSPF_ID, "changes": {"enabled": False}}
    out = (
        await run(settings, transport, "ztb_update_ospf_config", args, elicitation=prompt())
    ).structured_content
    assert out["phase"] == "accepted" and out["evidence"]["authentication_preserved"] is False
    assert "admin UI" in out["evidence"]["warning"]


async def test_update_ospf_config_read_back_ignores_the_nulled_auth_type(settings, api, transport):
    # Lab-verified: with authentication off, ZTB stores the PUT's authentication_type as null.
    stored = row(key=None, authentication_enabled=False)
    state = routes(api, [stored], after=[{**stored, "hello_interval": 5, "authentication_type": None}])
    api.put("/api/v3/Ospf/config").mock(side_effect=writes(state))
    args = {"cluster_id": 7, "ospf_id": OSPF_ID, "changes": {"hello_interval": 5}}
    out = (
        await run(settings, transport, "ztb_update_ospf_config", args, elicitation=prompt())
    ).structured_content
    assert out["phase"] == "verified"


async def test_update_ospf_config_without_authentication_sends_the_stored_null(settings, api, transport):
    state = routes(api, [row(key=None)], after=[row(key=None, area="1")])
    write = api.put("/api/v3/Ospf/config").mock(side_effect=writes(state))
    args = {"cluster_id": 7, "ospf_id": OSPF_ID, "changes": {"area": "1"}}
    out = (
        await run(settings, transport, "ztb_update_ospf_config", args, elicitation=prompt())
    ).structured_content
    assert sent(write)["authentication_password"] is None and sent(write)["area"] == "1"
    assert out["phase"] == "verified"


async def test_update_ospf_config_networks_interfaces_and_clear(settings, api, transport):
    stored = row(cost=30, interface={GW_A: "ge2", "cccccccc-0000-0000-0000-000000000009": "ge2"})
    state = routes(api, [stored], after=[stored])
    write = api.put("/api/v3/Ospf/config").mock(side_effect=writes(state))
    args = {
        "cluster_id": 7,
        "ospf_id": OSPF_ID,
        "changes": {
            "networks": ["10.0.40.0/24", "10.0.50.0/24"],
            "interfaces": ["ge3"],
            "redistribute": "none",
        },
        "clear_fields": ["cost"],
    }
    await run(settings, transport, "ztb_update_ospf_config", args, elicitation=prompt())
    body = sent(write)
    assert body["network"] == "10.0.40.0/24,10.0.50.0/24" and body["cost"] == 0
    # nested objects merge: the cluster's gateways get the new interfaces, other keys stay
    assert body["interface"] == {GW_A: "ge3", GW_B: "ge3", "cccccccc-0000-0000-0000-000000000009": "ge2"}


@pytest.mark.parametrize(
    ("rows", "changes", "blocker"),
    [
        ([row(key=None, authentication_enabled=True)], {"enabled": False}, "can't be read"),
        ([row(key="****")], {"enabled": False}, "masked"),
        ([row(vrf_id=2)], {"enabled": False}, "VRF"),
        (
            [row(), row(OTHER_ID, network="10.0.50.0/24")],
            {"networks": ["10.0.50.0/25"]},
            "of OSPF configuration",
        ),
        ([row()], {"networks": ["10.0.99.0/24"]}, "not inside a LAN network"),
        ([row()], {"interfaces": ["ge1"]}, "no LAN interface"),
        ([row()], {"dead_interval": 10}, "must be longer than hello_interval"),
        ([row(authentication_type="****")], {"enabled": False}, "masked"),
    ],
)
async def test_update_ospf_config_blockers(settings, api, transport, rows, changes, blocker):
    routes(api, rows)
    others = other_writes(api)
    args = {"cluster_id": 7, "ospf_id": OSPF_ID, "changes": changes}
    result = await run(settings, transport, "ztb_update_ospf_config", args, elicitation=prompt())
    out = result.structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not others.called and KEY not in text(result)


async def test_update_ospf_config_is_blocked_on_a_site_with_several_clusters(settings, api, transport):
    routes(api, [row()], clusters=(7, 8))
    others = other_writes(api)
    args = {"cluster_id": 7, "ospf_id": OSPF_ID, "changes": {"enabled": False}}
    out = (await run(settings, transport, "ztb_update_ospf_config", args)).structured_content
    assert out["phase"] == "blocked" and any("clusters" in b for b in out["blockers"])
    assert not others.called


@pytest.mark.parametrize(
    "changes",
    [
        {"router_id": "10.0.40.9"},
        {"authentication_password": "x"},
        {"authentication_enabled": True},
        {"vrf_id": 1},
        {"enabled": None},
        {"networks": None},
        {},
    ],
)
async def test_update_ospf_config_rejects_fields_it_cant_change(settings, api, transport, changes):
    routes(api, [row()])
    others = other_writes(api)
    args = {"cluster_id": 7, "ospf_id": OSPF_ID, "changes": changes}
    result = await run(settings, transport, "ztb_update_ospf_config", args)
    assert result.is_error, changes
    assert not others.called and KEY not in text(result)


async def test_update_unknown_ospf_config_and_no_change(settings, api, transport):
    routes(api, [row()])
    others = other_writes(api)
    unknown = await run(
        settings,
        transport,
        "ztb_update_ospf_config",
        {"cluster_id": 7, "ospf_id": NEW_ID, "changes": {"enabled": False}},
    )
    assert unknown.is_error and "ztb_get_routing_status" in text(unknown)
    same = await run(
        settings,
        transport,
        "ztb_update_ospf_config",
        {"cluster_id": 7, "ospf_id": OSPF_ID, "changes": {"enabled": True}},
        elicitation=prompt(),
    )
    assert same.structured_content["phase"] == "no_change" and not others.called


async def test_ospf_plan_id_does_not_reveal_the_key_but_tracks_it(settings, api, transport):
    routes(api, [row()])
    args = {"cluster_id": 7, "ospf_id": OSPF_ID, "changes": {"enabled": False}, "dry_run": True}
    first = (await run(settings, transport, "ztb_update_ospf_config", args)).structured_content
    routes(api, [row(key="another-key")])
    second = (await run(settings, transport, "ztb_update_ospf_config", args)).structured_content
    assert first["plan_id"] != second["plan_id"]  # a changed key is drift
    assert KEY not in str(first) and "another-key" not in str(second)
