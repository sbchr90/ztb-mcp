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


def routes(api, interfaces=INTERFACES, networks=NETWORKS, gateway=GATEWAY):
    out = {"interfaces": api.get("/api/v2/Gateway/interfaces").respond(json=interfaces)}
    api.get(f"/api/v3/Gateway/id/{GW_ID}").respond(json=gateway)
    api.get("/api/v2/Site/").respond(json=SITES)
    out["networks"] = api.get("/api/v2/Network/").respond(json=networks)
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
    routes(api)
    write = api.put(f"/api/v2/Gateway/interface/{GE3}").respond(json={"statusCode": 200})
    ask = prompt()
    out = (await run(settings, transport, args(GE3, admin_state="down"), elicitation=ask)).structured_content
    assert sent(write)["interface"]["admin_state"] == "down"
    assert len(ask.messages) == 1 and any("stops passing traffic" in w for w in out["warnings"])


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


async def test_ignored_write_is_reported_as_not_persisted(settings, api, transport):
    """ZTB answers 200 but keeps the stored value for values it doesn't accept (lab-verified). The
    guard reports a 200 as accepted; the read-back evidence says it did not persist."""
    routes(api)
    write = api.put(f"/api/v2/Gateway/interface/{GE3}").respond(json={"statusCode": 200})
    out = (await run(settings, transport, args(GE3, if_mtu=9000), elicitation=prompt())).structured_content
    assert write.call_count == 1 and out["phase"] == "accepted"
    assert out["evidence"]["persisted"] is False and "kept the stored values" in out["evidence"]["detail"]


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
