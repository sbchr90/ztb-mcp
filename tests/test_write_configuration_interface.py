"""ztb_update_gateway_interface (configuration group): LAN-only admin state and MTU. Exact bodies,
LAN classification, network-aware blockers, telemetry kept out of the prompt, and read-back."""

import copy

import httpx
import pytest

from tests._write import call, other_writes, prompt, sent, text
from tests.conftest import GW_ID, SITE_ID, query
from ztb_mcp.client import MAX_ATTEMPTS

pytestmark = pytest.mark.usefixtures("no_retry_sleep")

TOOL = "ztb_update_gateway_interface"
GE1, GE1_10, GE2, GE3 = (f"aaaaaaaa-0000-0000-0000-00000000000{i}" for i in range(1, 5))
LO0, GE4, GE5 = (f"aaaaaaaa-0000-0000-0000-00000000000{i}" for i in range(5, 8))
SITES = {
    "result": {"count": 1, "rows": [{"id": SITE_ID, "name": "branch-1", "clusters": [{"cluster_id": 7}]}]}
}
GATEWAY = {"result": {"gateway_id": GW_ID, "cluster_id": 7, "activation_link": "https://act.example/s3cr3t"}}


def iface(id_, name, kind="lan", **extra):
    return {
        "id": id_,
        "name": name,
        "description": "",
        "bonding_parent": "",
        "interface_type": kind,
        "admin_state": "up",
        "operational_state": "up",
        "ip": "",
        "subnet": "",
        "netmask": 0,
        "nexthop": "",
        "mac": "02:00:00:00:00:01",
        "wan_nexthop_ip": "",
        "if_mtu": 1500,
        "if_speed": "Auto",
        "if_duplex": "Auto",
        "auto_neg": True,
        "if_stats": {"rx_bytes": 100, "tx_bytes": 200, "rx_packets": 1, "if_mtu": 1500},
        **extra,
    }


INTERFACES = [
    {
        "gateway_id": GW_ID,
        "gateway_name": "gw-1",
        "interfaces": [
            iface(GE1, "ge1"),
            iface(GE1_10, "ge1.10"),
            iface(GE2, "ge2", "wan"),
            iface(GE3, "ge3"),
            iface(LO0, "lo0", "management"),
            iface(GE4, "ge4", bonding_parent="bond0"),
            iface(GE5, "ge5"),
        ],
    }
]
NETWORKS = {
    "result": {
        "count": 3,
        "rows": [
            {
                "id": "net-10",
                "name": "corp",
                "zone": "CORP",
                "interface": "ge1",
                "tag": "10",
                "gateway_id": GW_ID,
            },
            {
                "id": "net-w",
                "name": "wan",
                "zone": "WAN Zone",
                "interface": "ge2",
                "tag": "1",
                "gateway_id": GW_ID,
            },
            {
                "id": "net-x",
                "name": "odd",
                "zone": "WAN Zone",
                "interface": "ge5",
                "tag": "1",
                "gateway_id": GW_ID,
            },
        ],
    }
}


def body_of(interfaces, id_, **changes):
    record = next(i for i in interfaces[0]["interfaces"] if i["id"] == id_)
    stored = {k: v for k, v in record.items() if k not in ("operational_state", "if_stats")}
    return {"gateway_id": GW_ID, "gateway_name": "gw-1", "interface": {**stored, **changes}}


def with_changes(id_, **changes):
    out = copy.deepcopy(INTERFACES)
    for i in out[0]["interfaces"]:
        if i["id"] == id_:
            i.update(changes)
    return out


STATIC_ROUTES = {"result": {"count": 0, "rows": []}}
NO_OSPF = {"statusCode": 204}


def routes(
    api, interfaces=INTERFACES, networks=NETWORKS, gateway=GATEWAY, static=STATIC_ROUTES, ospf=NO_OSPF
):
    out = {"interfaces": api.get("/api/v2/Gateway/interfaces").respond(json=interfaces)}
    api.get(f"/api/v3/Gateway/id/{GW_ID}").respond(json=gateway)
    api.get("/api/v2/Site/").respond(json=SITES)
    out["networks"] = api.get("/api/v2/Network/").respond(json=networks)
    out["static"] = api.get("/api/v3/Staticroute/").respond(json=static)
    out["ospf"] = api.get("/api/v3/Ospf/config/7").respond(json=ospf)
    return out


async def run(settings, transport, args, **kw):
    return await call(settings, transport, "configuration", TOOL, args, **kw)


def args(id_, **changes):
    return {"gateway_id": GW_ID, "interface_id": id_, "changes": changes}


async def test_mtu_change_sends_the_whole_interface_and_reads_back(settings, api, transport):
    r = routes(api)
    write = api.put(f"/api/v2/Gateway/interface/{GE3}").respond(json={"statusCode": 200, "message": "ok"})
    r["interfaces"].mock(
        side_effect=lambda req: httpx.Response(
            200, json=with_changes(GE3, if_mtu=1400) if write.called else INTERFACES
        )
    )
    others = other_writes(api)
    ask = prompt()
    result = await run(settings, transport, args(GE3, if_mtu=1400), elicitation=ask)
    out = result.structured_content
    assert sent(write) == body_of(INTERFACES, GE3, if_mtu=1400)
    assert write.call_count == 1 and not others.called and len(ask.messages) == 1
    assert out["status"] == "applied" and out["phase"] == "verified"
    assert out["diff"] == [{"field": "if_mtu", "before": 1500, "after": 1400}]
    assert query(r["interfaces"]) == {"gatewayId": GW_ID}
    assert query(r["networks"])["siteId"] == SITE_ID
    assert "s3cr3t" not in text(result) and "rx_bytes" not in ask.messages[0]
    assert "body" not in out["request"]  # only the diff reaches the LLM


async def test_admin_down_without_networks_warns_and_asks(settings, api, transport):
    r = routes(api)
    write = api.put(f"/api/v2/Gateway/interface/{GE3}").respond(json={"statusCode": 200})
    r["interfaces"].mock(
        side_effect=lambda req: httpx.Response(
            200, json=with_changes(GE3, admin_state="down") if write.called else INTERFACES
        )
    )
    dry = (
        await run(settings, transport, {**args(GE3, admin_state="down"), "dry_run": True})
    ).structured_content
    assert dry["phase"] == "preview" and r["static"].called and r["ospf"].called  # read, nothing uses it
    ask = prompt()
    out = (await run(settings, transport, args(GE3, admin_state="down"), elicitation=ask)).structured_content
    assert sent(write)["interface"]["admin_state"] == "down"
    assert len(ask.messages) == 1 and any("stops passing traffic" in w for w in out["warnings"])
    assert out["phase"] == "verified"


@pytest.mark.parametrize(
    ("interface_id", "changes", "blocker"),
    [
        (GE1_10, {"admin_state": "down"}, "cut off every device on the 1 network"),  # parent ge1, tag 10
        (GE1, {"admin_state": "down"}, "cut off every device on the 1 network"),
        (GE2, {"if_mtu": 1400}, "only LAN interfaces"),
        (LO0, {"admin_state": "down"}, "only LAN interfaces"),
        (GE4, {"if_mtu": 1400}, "member of a bond"),
        (GE5, {"if_mtu": 1400}, "WAN or HA network"),  # typed lan, but carries a WAN network
        (GE1_10, {"if_mtu": 1600}, "can't exceed its parent's (1500)"),
        (GE1, {"if_mtu": 1400}, "lower theirs first"),
    ],
)
async def test_blockers_send_nothing_and_ask_nobody(settings, api, transport, interface_id, changes, blocker):
    routes(api)
    others = other_writes(api)
    ask = prompt()
    out = (await run(settings, transport, args(interface_id, **changes), elicitation=ask)).structured_content
    assert out["phase"] == "blocked" and out["status"] == "cancelled", out
    assert any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not others.called and not ask.messages


async def test_lower_mtu_on_an_interface_with_networks_warns(settings, api, transport):
    routes(api)
    others = other_writes(api)
    out = (await run(settings, transport, {**args(GE1_10, if_mtu=1400), "dry_run": True})).structured_content
    assert out["phase"] == "preview" and not out.get("blockers")
    assert any("drops frames larger than 1400" in w for w in out["warnings"])
    assert out["current"]["networks"] == [{"id": "net-10", "name": "corp", "zone": "CORP", "vlan_id": "10"}]
    assert out["current"]["parent"] == {"name": "ge1", "if_mtu": 1500}
    assert not others.called


async def test_gateway_without_cluster_or_incomplete_network_list_blocks(settings, api, transport):
    routes(api, gateway={"result": {"gateway_id": GW_ID}})
    out = (await run(settings, transport, {**args(GE3, if_mtu=1400), "dry_run": True})).structured_content
    assert out["phase"] == "blocked" and any("cluster" in b for b in out["blockers"])


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"if_mtu": 575},
        {"if_mtu": 9001},
        {"admin_state": "disabled"},
        {"description": "x"},
        {"interface_type": "wan"},
        {"ip": "10.0.0.1"},
        {"if_mtu": None},
    ],
)
async def test_invalid_changes_are_refused(settings, api, transport, changes):
    routes(api)
    others = other_writes(api)
    result = await run(settings, transport, args(GE3, **changes))
    assert result.is_error, changes
    assert not others.called


@pytest.mark.parametrize("interface_id", ["../../api-key-auth/list", "ge3", GE3 + "/x"])
async def test_interface_id_must_be_a_uuid(settings, api, transport, interface_id):
    others = other_writes(api)
    result = await run(settings, transport, args(interface_id, if_mtu=1400))
    assert result.is_error and not others.called


async def test_unknown_interface_and_no_change(settings, api, transport):
    routes(api)
    others = other_writes(api)
    missing = await run(settings, transport, args("bbbbbbbb-0000-0000-0000-000000000000", if_mtu=1400))
    assert missing.is_error and "not found" in text(missing)
    same = (await run(settings, transport, {**args(GE3, if_mtu=1500), "dry_run": True})).structured_content
    assert same["phase"] == "no_change" and same["status"] == "dry_run"
    assert not others.called


async def test_ignored_write_fails_and_is_not_resent(settings, api, transport, caplog):
    """ZTB answers 200 but keeps the stored value for values it doesn't accept (lab-verified): the
    plan sets ok_may_be_ignored, so the read-back makes the call fail instead of "applied"."""
    import json
    import logging

    routes(api)
    write = api.put(f"/api/v2/Gateway/interface/{GE3}").respond(json={"statusCode": 200})
    with caplog.at_level(logging.INFO, logger="ztb_mcp.audit"):
        result = await run(settings, transport, args(GE3, if_mtu=9000), elicitation=prompt())
    assert result.is_error and write.call_count == 1
    assert "phase failed" in text(result) and "not applied" in text(result)
    audit = [json.loads(r.getMessage()) for r in caplog.records if r.name == "ztb_mcp.audit"]
    assert audit[-1]["phase"] == "failed" and audit[-1]["reason"] == "not_applied_after_ok"


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_live_telemetry_never_reprompts(settings, api, transport, mode):
    reads = []

    def interfaces(request):
        reads.append(1)
        body = copy.deepcopy(INTERFACES)
        for i in body[0]["interfaces"]:
            i["if_stats"]["rx_bytes"] += len(reads)
            i["operational_state"] = "up" if len(reads) % 2 else "down"
        if write.called:
            body = [
                {
                    **body[0],
                    "interfaces": [
                        {**i, "if_mtu": 1400} if i["id"] == GE3 else i for i in body[0]["interfaces"]
                    ],
                }
            ]
        return httpx.Response(200, json=body)

    r = routes(api)
    write = api.put(f"/api/v2/Gateway/interface/{GE3}").respond(json={"statusCode": 200})
    r["interfaces"].mock(side_effect=interfaces)
    ask = prompt()
    out = (
        await run(settings, transport, args(GE3, if_mtu=1400), elicitation=ask, mode=mode)
    ).structured_content
    assert len(ask.messages) == 1 and write.call_count == 1
    assert out["phase"] == "verified" and "operational_state" not in sent(write)["interface"]
    assert "if_stats" not in sent(write)["interface"]


async def test_lost_response_is_retried_then_read_back(settings, api, transport):
    r = routes(api)
    write = api.put(f"/api/v2/Gateway/interface/{GE3}").mock(side_effect=httpx.ReadTimeout("lost"))
    r["interfaces"].mock(
        side_effect=lambda req: httpx.Response(
            200, json=with_changes(GE3, admin_state="down") if write.called else INTERFACES
        )
    )
    out = (
        await run(settings, transport, args(GE3, admin_state="down"), elicitation=prompt())
    ).structured_content
    assert write.call_count == MAX_ATTEMPTS and out["phase"] == "verified"


async def test_dry_run_and_decline_send_nothing(settings, api, transport):
    routes(api)
    others = other_writes(api)
    dry = (await run(settings, transport, {**args(GE3, if_mtu=1400), "dry_run": True})).structured_content
    assert dry["phase"] == "preview" and dry["plan_id"].startswith("p_")
    assert dry["observed"] == {"operational_state": "up", "gateway_reported_mtu": 1500}
    declined = (
        await run(settings, transport, args(GE3, if_mtu=1400), elicitation=prompt("decline"))
    ).structured_content
    assert declined["phase"] == "cancelled" and not others.called


def test_carried_networks_follow_the_gateway_order_of_multi_gateway_rows():
    from ztb_mcp.tools.write._interface import carried_networks, parent_name

    other = "33333333-3333-3333-3333-333333333333"
    row = {"id": "n1", "name": "lan", "zone": "CORP", "interface": "ge2,ge3", "tag": "20"}
    assert carried_networks([{**row, "gateway_id": f"{other},{GW_ID}"}], GW_ID, "ge3")
    assert not carried_networks([{**row, "gateway_id": f"{other},{GW_ID}"}], GW_ID, "ge2")
    assert carried_networks([{**row, "gateway_id": f"{other},{GW_ID}"}], GW_ID, "ge3.20")
    assert not carried_networks([{**row, "gateway_id": f"{other},{GW_ID}"}], GW_ID, "ge3.30")
    # gateway and interface lists that don't line up: any matching name counts
    assert carried_networks([{**row, "gateway_id": GW_ID}], GW_ID, "ge2")
    # a network on a subinterface is carried by its parent, not by a look-alike name
    sub = {"id": "n2", "zone": "CORP", "interface": "ge1.40", "tag": "40", "gateway_id": GW_ID}
    assert carried_networks([sub], GW_ID, "ge1") and not carried_networks([sub], GW_ID, "ge10")
    assert parent_name("ge1.40") == "ge1" and parent_name("ge1") is None and parent_name("eth.x") is None


# ---- what else uses an interface that is to go down -------------------------------------------------

OTHER_GW = "abcdefab-0000-0000-0000-000000000000"


async def down(settings, api, transport, interface_id=GE3, **kw):
    r = routes(api, **kw)
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(settings, transport, args(interface_id, admin_state="down"), elicitation=ask)
    ).structured_content
    assert not others.called
    return out, ask, r


async def test_down_is_blocked_while_the_interface_has_an_ip(settings, api, transport):
    ifs = with_changes(GE3, ip="10.0.0.1", subnet="10.0.0.0/30", netmask=30, nexthop="10.0.0.2")
    out, ask, _ = await down(settings, api, transport, interfaces=ifs)
    assert out["phase"] == "blocked" and any("IP address of its own" in b for b in out["blockers"])
    assert out["current"]["ip_configured"] is True and not ask.messages


async def test_down_is_blocked_while_a_subinterface_has_an_ip(settings, api, transport):
    ifs = with_changes(GE1_10, ip="10.0.10.1")
    out, _, _ = await down(
        settings, api, transport, interface_id=GE1, interfaces=ifs, networks={"result": {}}
    )
    assert any("IP address of its own" in b for b in out["blockers"])


@pytest.mark.parametrize(
    "route",
    [
        {"id": "r-1", "subnet": "198.51.100.0/24", "nexthop": "10.0.0.2", "interface": "ge3"},
        {"id": "r-1", "interface": "", "nexthop_per_gateway": [{"gateway_id": OTHER_GW, "interface": "ge3"}]},
    ],
)
async def test_down_is_blocked_while_a_static_route_uses_the_interface(settings, api, transport, route):
    out, ask, r = await down(settings, api, transport, static={"result": {"count": 1, "rows": [route]}})
    assert out["phase"] == "blocked" and any("1 static route(s)" in b for b in out["blockers"])
    assert out["current"]["used_by"]["static_routes"] == ["r-1"] and not ask.messages
    assert query(r["static"])["siteId"] == SITE_ID


async def test_down_is_blocked_while_ospf_runs_on_the_interface_of_this_gateway(settings, api, transport):
    ospf = {
        "cluster_id": 7,
        "result": [
            {
                "id": "o-1",
                "cluster_id": 7,
                "interface": {GW_ID.upper(): "ge1,ge3"},
                "authentication_password": "k",
            },
            {"id": "o-2", "cluster_id": 7, "interface": {OTHER_GW: "ge3"}},
        ],
    }
    out, _, _ = await down(settings, api, transport, ospf=ospf)
    assert out["phase"] == "blocked" and any("1 OSPF configuration(s)" in b for b in out["blockers"])
    assert out["current"]["used_by"]["ospf_configs"] == ["o-1"]


async def test_down_of_a_parent_counts_routes_on_its_subinterfaces(settings, api, transport):
    static = {"result": {"count": 1, "rows": [{"id": "r-1", "interface": "ge1.10"}]}}
    out, _, _ = await down(settings, api, transport, interface_id=GE1, networks={"result": {}}, static=static)
    assert out["current"]["used_by"]["static_routes"] == ["r-1"]


@pytest.mark.parametrize("source", ["static", "ospf"])
async def test_down_fails_closed_when_a_source_cannot_be_read(settings, api, transport, source):
    r = routes(api)
    r[source].respond(500, json={"message": "boom"})
    others = other_writes(api)
    ask = prompt()
    out = (await run(settings, transport, args(GE3, admin_state="down"), elicitation=ask)).structured_content
    assert out["phase"] == "blocked" and any("read" in b for b in out["blockers"]), out
    assert not others.called and not ask.messages


async def test_down_fails_closed_on_an_incomplete_route_list(settings, api, transport):
    static = {"result": {"count": 5, "rows": [{"id": "r-1", "interface": "ge9"}]}}
    out, _, _ = await down(settings, api, transport, static=static)
    assert out["phase"] == "blocked" and any("static routes read" in b for b in out["blockers"])


async def test_mtu_changes_do_not_read_routes(settings, api, transport):
    r = routes(api)
    out = (await run(settings, transport, {**args(GE3, if_mtu=1400), "dry_run": True})).structured_content
    assert out["phase"] == "preview" and not r["static"].called and not r["ospf"].called


async def test_carried_networks_compare_gateway_ids_case_insensitively(settings, api, transport):
    from ztb_mcp.tools.write._interface import carried_networks

    row = {"id": "n", "zone": "CORP", "interface": "ge3,ge3", "tag": "30"}
    gw = "abcdefab-2222-2222-2222-222222222222"
    assert carried_networks([{**row, "gateway_id": f"{gw.upper()},{OTHER_GW}"}], gw, "ge3")
