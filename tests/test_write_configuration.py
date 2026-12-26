"""Configuration write tools: NTP, site settings and DNS, network DHCP and DNS, reservations and
interface monitoring. Exact bodies, GET->PUT mapping, blockers, read-back and no resends."""

import copy
import json

import httpx
import pytest

from tests._write import call, other_writes, prompt, sent, text, tool_schemas
from tests.conftest import GW_ID, SITE_ID
from ztb_mcp.client import MAX_ATTEMPTS

pytestmark = pytest.mark.usefixtures("no_retry_sleep")

SITES = {
    "result": {
        "count": 1,
        "rows": [{"id": SITE_ID, "name": "branch-1", "clusters": [{"cluster_id": 7}, {"cluster_id": 8}]}],
    }
}
SITE = {
    "id": SITE_ID,
    "name": "branch-1",
    "display_name": "Branch 1",
    "dns": ["10.0.0.53", "10.0.0.54"],
    "dns_proxy_mode": 1,
    "dnsproxy_ddns_enabled": False,
    "dnssec_mode": "off",
    "doh_enabled": False,
    "doh_upstreams": "",
    "prealloc_ip_range": "100.64.0.0/16",
    "proxy_rt_vlan": "",
    "public_ip": "203.0.113.10",
    "synthetic_ip_range": "198.18.0.0/16",
    "secret_key": "s3cr3t-site-key",
    "template_id": None,
    "site_status": "up",
}
CLUSTER_VALUES = {
    "nat_enabled": True,
    "connect_to_hub": False,
    "share_bgp_route_over_vpn": False,
    "share_ospf_route_over_vpn": True,
}
SITE_BODY = {
    "name": "branch-1",
    "display_name": "Branch 1",
    "dns": "10.0.0.53,10.0.0.54",
    "dns_proxy_mode": 1,
    "dnsproxy_ddns_enabled": False,
    "dnssec_mode": "off",
    "doh_enabled": False,
    "doh_upstreams": "",
    "prealloc_ip_range": "100.64.0.0/16",
    "proxy_rt_vlan": "",
    "public_ip": "203.0.113.10",
    "synthetic_ip_range": "198.18.0.0/16",
    **CLUSTER_VALUES,
}


async def run(settings, transport, name, args, **kw):
    return await call(settings, transport, "configuration", name, args, **kw)


async def test_configuration_tools_are_registered(settings, transport):
    tools = await tool_schemas(settings, transport, "configuration")
    assert len(tools) == 6
    assert tools["ztb_add_dhcp_reservations"].annotations.destructive_hint is False
    dns = tools["ztb_update_dns_settings"].input_schema["properties"]["scope"]
    assert "cluster" not in json.dumps(dns)
    for tool in tools.values():
        assert "plan" not in tool.input_schema["properties"]


# ---- NTP ---------------------------------------------------------------------------------------------


def ntp_routes(api, servers="time1.example.com,time2.example.com"):
    api.get("/api/v2/Site/").respond(json=SITES)
    return api.get("/api/v2/cluster/ntp-servers/7").respond(
        json={"response": {"cluster_id": 7, "ntp_servers": servers}}
    )


async def test_ntp_posts_the_ordered_list_and_reads_it_back(settings, api, transport):
    route = ntp_routes(api)
    route.mock(
        side_effect=lambda r: httpx.Response(
            200,
            json={
                "response": {
                    "cluster_id": 7,
                    "ntp_servers": "10.0.0.123,pool.example.org" if write.called else "time1.example.com",
                }
            },
        )
    )
    write = api.post("/api/v2/cluster/ntp-servers").respond(json={"statusCode": 200})
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(
            settings,
            transport,
            "ztb_set_cluster_ntp_servers",
            {"cluster_id": 7, "servers": ["10.0.0.123", "Pool.Example.org."]},
            elicitation=ask,
        )
    ).structured_content
    assert sent(write) == {"cluster_id": 7, "ntp_servers": "10.0.0.123,pool.example.org"}
    assert write.call_count == 1 and not others.called
    assert out["phase"] == "verified" and out["evidence"]["persisted"] is True
    assert out["diff"] == [
        {"field": "ntp_servers", "before": ["time1.example.com"], "after": ["10.0.0.123", "pool.example.org"]}
    ]
    assert len(ask.messages) == 1


async def test_ntp_no_change_unknown_cluster_and_bad_input(settings, api, transport):
    ntp_routes(api)
    api.get("/api/v2/cluster/ntp-servers/9").respond(json={"response": {"cluster_id": 9, "ntp_servers": ""}})
    others = other_writes(api)
    same = (
        await run(
            settings,
            transport,
            "ztb_set_cluster_ntp_servers",
            {"cluster_id": 7, "servers": ["time1.example.com", "time2.example.com"]},
        )
    ).structured_content
    assert same["phase"] == "no_change"
    unknown = (
        await run(
            settings, transport, "ztb_set_cluster_ntp_servers", {"cluster_id": 9, "servers": ["10.0.0.1"]}
        )
    ).structured_content
    assert unknown["phase"] == "blocked" and any("cluster exists" in b for b in unknown["blockers"])
    for servers in (
        ["a.example.com", "A.example.com"],
        ["bad host"],
        ["x,y"],
        [f"t{i}.example.com" for i in range(6)],
        [],
    ):
        result = await run(
            settings, transport, "ztb_set_cluster_ntp_servers", {"cluster_id": 7, "servers": servers}
        )
        assert result.is_error, servers
    assert not others.called


async def test_ntp_dry_run_and_decline_send_nothing(settings, api, transport):
    ntp_routes(api)
    others = other_writes(api)
    args = {"cluster_id": 7, "servers": ["10.0.0.123"]}
    dry = (
        await run(settings, transport, "ztb_set_cluster_ntp_servers", {**args, "dry_run": True})
    ).structured_content
    assert dry["phase"] == "preview" and dry["request"]["body"] == {
        "cluster_id": 7,
        "ntp_servers": "10.0.0.123",
    }
    declined = (
        await run(settings, transport, "ztb_set_cluster_ntp_servers", args, elicitation=prompt("decline"))
    ).structured_content
    assert declined["phase"] == "cancelled"
    assert not others.called


async def test_ntp_lost_response_reads_back(settings, api, transport):
    route = ntp_routes(api, "time1.example.com")
    route.mock(
        side_effect=lambda r: httpx.Response(
            200,
            json={
                "response": {
                    "cluster_id": 7,
                    "ntp_servers": "10.0.0.123" if write.called else "time1.example.com",
                }
            },
        )
    )
    write = api.post("/api/v2/cluster/ntp-servers").mock(side_effect=httpx.ReadTimeout("lost"))
    out = (
        await run(
            settings,
            transport,
            "ztb_set_cluster_ntp_servers",
            {"cluster_id": 7, "servers": ["10.0.0.123"]},
            elicitation=prompt(),
        )
    ).structured_content
    assert write.call_count == MAX_ATTEMPTS  # safe_to_repeat (sets the whole list); then read back, no resend
    assert out["phase"] == "verified"


# ---- site ----------------------------------------------------------------------------------------------


def site_routes(api, site=SITE, clusters=(CLUSTER_VALUES, CLUSTER_VALUES)):
    api.get("/api/v2/Site/").respond(json=SITES)
    routes = {"site": api.get(f"/api/v2/Site/siteByID/{SITE_ID}").respond(json={"result": site})}
    api.get(f"/api/v2/Site/siteByID/{SITE_ID}/overview").respond(
        json={
            "result": {
                "clusters": [{"cluster_id": 7, "cluster_name": "c1"}, {"cluster_id": 8, "cluster_name": "c2"}]
            }
        }
    )
    for cid, name, values in zip((7, 8), ("c1", "c2"), clusters, strict=True):
        routes[cid] = api.get("/api/v2/cluster/clusterByName/get", params={"cluster_name": name}).respond(
            json={"result": {"cluster_id": cid, "name": name, **values}}
        )
    return routes


async def test_site_settings_change_dns_and_keep_everything_else(settings, api, transport):
    site_routes(api)
    write = api.put(f"/api/v2/Site/{SITE_ID}").respond(json={"result": {}})
    others = other_writes(api)
    ask = prompt()
    result = await run(
        settings,
        transport,
        "ztb_update_site_settings",
        {"site_id": SITE_ID, "changes": {"dns_servers": ["10.0.0.1", "10.0.0.2"], "doh_enabled": True}},
        elicitation=ask,
    )
    out = result.structured_content
    assert sent(write) == SITE_BODY | {"dns": "10.0.0.1,10.0.0.2", "doh_enabled": True}
    assert "secret_key" not in sent(write)  # never sent
    assert write.call_count == 1 and not others.called
    assert {d["field"] for d in out["diff"]} == {"dns", "doh_enabled"}
    assert any("secret_key" in w for w in out["warnings"])
    assert "s3cr3t-site-key" not in text(result) and "s3cr3t-site-key" not in ask.messages[0]
    assert "body" not in out["request"]


@pytest.mark.parametrize(
    ("site", "clusters", "blocker"),
    [
        (SITE, (CLUSTER_VALUES, {**CLUSTER_VALUES, "nat_enabled": False}), "disagree on nat_enabled"),
        (
            SITE,
            (CLUSTER_VALUES, {k: v for k, v in CLUSTER_VALUES.items() if k != "connect_to_hub"}),
            "connect_to_hub",
        ),
        ({k: v for k, v in SITE.items() if k != "public_ip"}, (CLUSTER_VALUES, CLUSTER_VALUES), "public_ip"),
        ({**SITE, "dnssec_mode": "****"}, (CLUSTER_VALUES, CLUSTER_VALUES), "masked"),
    ],
)
async def test_site_settings_blockers(settings, api, transport, site, clusters, blocker):
    site_routes(api, site=site, clusters=clusters)
    others = other_writes(api)
    ask = prompt()
    out = (
        await run(
            settings,
            transport,
            "ztb_update_site_settings",
            {"site_id": SITE_ID, "changes": {"doh_enabled": True}},
            elicitation=ask,
        )
    ).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not ask.messages and not others.called


async def test_site_settings_cluster_lookup_mismatch_blocks(settings, api, transport):
    routes = site_routes(api)
    routes[8].respond(json={"result": {"cluster_id": 99, **CLUSTER_VALUES}})
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_update_site_settings",
            {"site_id": SITE_ID, "changes": {"doh_enabled": True}},
        )
    ).structured_content
    assert out["phase"] == "blocked" and any("another cluster" in b for b in out["blockers"])
    assert not others.called


@pytest.mark.parametrize(
    "changes",
    [
        {},
        {"dns_servers": ["dns.example.com"]},
        {"dns_servers": ["10.0.0.1", "10.0.0.1"]},
        {"dns_servers": ["10.0.0.1"] * 5},
        {"secret_key": "x"},
        {"nat_enabled": False},
        {"doh_enabled": None},
    ],
)
async def test_site_settings_reject_bad_changes(settings, api, transport, changes):
    site_routes(api)
    others = other_writes(api)
    result = await run(
        settings, transport, "ztb_update_site_settings", {"site_id": SITE_ID, "changes": changes}
    )
    assert result.is_error and not others.called


async def test_site_settings_no_change_dry_run_and_decline(settings, api, transport):
    site_routes(api)
    others = other_writes(api)
    same = (
        await run(
            settings,
            transport,
            "ztb_update_site_settings",
            {"site_id": SITE_ID, "changes": {"doh_enabled": False}},
        )
    ).structured_content
    assert same["phase"] == "no_change"
    args = {"site_id": SITE_ID, "changes": {"display_name": "Branch One"}}
    dry = (
        await run(settings, transport, "ztb_update_site_settings", {**args, "dry_run": True})
    ).structured_content
    assert dry["phase"] == "preview" and dry["current"]["dns"] == ["10.0.0.53", "10.0.0.54"]
    declined = (
        await run(settings, transport, "ztb_update_site_settings", args, elicitation=prompt("decline"))
    ).structured_content
    assert declined["phase"] == "cancelled"
    assert not others.called


async def test_site_settings_read_back_reports_changed_cluster_values(settings, api, transport):
    routes = site_routes(api)
    routes[8].mock(
        side_effect=lambda r: httpx.Response(
            200, json={"result": {"cluster_id": 8, **CLUSTER_VALUES, "nat_enabled": not write.called}}
        )
    )
    updated = {**SITE, "display_name": "Branch One"}
    routes["site"].mock(
        side_effect=lambda r: httpx.Response(200, json={"result": updated if write.called else SITE})
    )
    write = api.put(f"/api/v2/Site/{SITE_ID}").respond(json={})
    out = (
        await run(
            settings,
            transport,
            "ztb_update_site_settings",
            {"site_id": SITE_ID, "changes": {"display_name": "Branch One"}},
            elicitation=prompt(),
        )
    ).structured_content
    assert out["phase"] == "accepted"  # not verified: a cluster value moved
    assert out["evidence"]["cluster_values_changed"] == [
        {"cluster_id": 8, "field": "nat_enabled", "before": True, "after": False}
    ]


async def test_site_settings_lost_response_reads_back(settings, api, transport):
    routes = site_routes(api)
    updated = {**SITE, "display_name": "Branch One"}
    routes["site"].mock(
        side_effect=lambda r: httpx.Response(200, json={"result": updated if write.called else SITE})
    )
    write = api.put(f"/api/v2/Site/{SITE_ID}").mock(side_effect=httpx.ReadTimeout("lost"))
    out = (
        await run(
            settings,
            transport,
            "ztb_update_site_settings",
            {"site_id": SITE_ID, "changes": {"display_name": "Branch One"}},
            elicitation=prompt(),
        )
    ).structured_content
    assert write.call_count == MAX_ATTEMPTS
    assert out["phase"] == "verified" and out["evidence"]["cluster_values_unchanged"] is True


# ---- networks -----------------------------------------------------------------------------------------

NETWORK = {
    "id": "net-1",
    "name": "lan-1",
    "display_name": "LAN 1",
    "cluster_id": "7",
    "zone": "lan",
    "interface": "ge2",
    "ip_range": "10.1.0.0",
    "subnet": "24",
    "default_gateway": "10.1.0.1",
    "dhcp_service": "inherit",
    "dhcp_profile_id": None,
    "dhcp_client": False,
    "dhcp_range": "10.1.0.100-10.1.0.200",
    "dns_forwarding": "true",
    "per_network_dns": "",
    "nat": True,
    "status": "enabled",
    "airgap_plus_mask": 0,
    "broadcast_relay_port": "",
    "max_devices": "254",
    "slash30_range": "",
    "vrrp_enabled": False,
    "vrrp_virtual_ip": "",
    "vrrp_virtual_router_id": "",
    "wan_nexthop_ip": "",
    "secondary_wan_mode": "",
    "publish_as_zpa": False,
    "current_state": "up",
    "updated_at": "2026-01-02T00:00:00Z",
}
NETWORK_BODY = {
    "airgap_plus_mask": 0,
    "broadcast_relay_port": None,
    "default_gateway": "10.1.0.1",
    "dhcp_client": False,
    "dhcp_profile_id": None,
    "dhcp_service": "inherit",
    "display_name": "LAN 1",
    "dns_forwarding": True,
    "gateways": "33333333-3333-3333-3333-333333333333,44444444-4444-4444-4444-444444444444",
    "interface": "ge2",
    "ip_range": "10.1.0.0",
    "max_devices": "254",
    "name": "lan-1",
    "nat": True,
    "per_network_dns": "",
    "publish_as_zpa": False,
    "secondary_wan_mode": "",
    "slash30_range": "",
    "status": "enabled",
    "subnet": "24",
    "vrrp_enabled": False,
    "vrrp_virtual_ip": "",
    "vrrp_virtual_router_id": "",
    "wan_nexthop_ip": "",
    "zone": "lan",
}
ROWS = {"result": {"count": 1, "rows": [{"id": "net-1", "gateway_id": NETWORK_BODY["gateways"]}]}}


def network_routes(api, network=NETWORK, rows=ROWS):
    api.get("/api/v2/Site/").respond(json=SITES)
    routes = {"network": api.get("/api/v2/Network/get/net-1").respond(json={"result": network})}
    routes["list"] = api.get("/api/v2/Network/").respond(json=rows)
    api.get("/api/v2/cluster/dhcp-profile/7").respond(
        json={"result": [{"profile_id": 3, "profile_name": "default"}]}
    )
    return routes


async def test_network_dhcp_sends_the_full_network_with_gateways_from_the_list(settings, api, transport):
    routes = network_routes(api)
    write = api.put("/api/v2/Network/update/net-1").respond(json={"result": {}})
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_update_network_dhcp",
            {"network_id": "net-1", "dhcp_service": "no_dhcp", "dhcp_profile_id": 3},
            elicitation=prompt(),
        )
    ).structured_content
    body = sent(write)
    assert body == NETWORK_BODY | {"dhcp_service": "no_dhcp", "dhcp_profile_id": 3}
    assert "dhcp_range" not in body and "current_state" not in body
    assert dict(routes["list"].calls[0].request.url.params)["cluster_id"] == "7"
    assert write.call_count == 1 and not others.called
    assert {d["field"] for d in out["diff"]} == {"dhcp_service", "dhcp_profile_id"}


@pytest.mark.parametrize(
    ("network", "rows", "args", "blocker"),
    [
        (NETWORK, ROWS, {"dhcp_profile_id": 4}, "does not exist"),
        (NETWORK, {"result": {"count": 0, "rows": []}}, {"dhcp_service": "no_dhcp"}, "network listed"),
        ({**NETWORK, "nat": "maybe"}, ROWS, {"dhcp_service": "no_dhcp"}, "nat: the stored value"),
        (
            {k: v for k, v in NETWORK.items() if k != "zone"},
            ROWS,
            {"dhcp_service": "no_dhcp"},
            "zone: missing",
        ),
        ({**NETWORK, "cluster_id": "9"}, ROWS, {"dhcp_service": "no_dhcp"}, "cluster exists"),
    ],
)
async def test_network_dhcp_blockers(settings, api, transport, network, rows, args, blocker):
    network_routes(api, network=network, rows=rows)
    api.get("/api/v2/cluster/dhcp-profile/9").respond(json={"result": []})
    others = other_writes(api)
    out = (
        await run(settings, transport, "ztb_update_network_dhcp", {"network_id": "net-1", **args})
    ).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not others.called


async def test_network_dhcp_input_no_change_and_dry_run(settings, api, transport):
    network_routes(api)
    others = other_writes(api)
    for args in ({}, {"dhcp_service": "dhcp"}, {"network_id": "../x"}):
        result = await run(settings, transport, "ztb_update_network_dhcp", {"network_id": "net-1", **args})
        assert result.is_error, args
    same = (
        await run(
            settings, transport, "ztb_update_network_dhcp", {"network_id": "net-1", "dhcp_service": "inherit"}
        )
    ).structured_content
    assert same["phase"] == "no_change"
    dry = (
        await run(
            settings,
            transport,
            "ztb_update_network_dhcp",
            {"network_id": "net-1", "dhcp_service": "no_dhcp", "dry_run": True},
        )
    ).structured_content
    assert dry["phase"] == "preview" and "dhcp_range" not in json.dumps(dry)
    assert not others.called


async def test_network_dhcp_lost_response_reads_back(settings, api, transport):
    routes = network_routes(api)
    changed = {**NETWORK, "dhcp_service": "no_dhcp"}
    routes["network"].mock(
        side_effect=lambda r: httpx.Response(200, json={"result": changed if write.called else NETWORK})
    )
    write = api.put("/api/v2/Network/update/net-1").mock(side_effect=httpx.ReadTimeout("lost"))
    out = (
        await run(
            settings,
            transport,
            "ztb_update_network_dhcp",
            {"network_id": "net-1", "dhcp_service": "no_dhcp"},
            elicitation=prompt(),
        )
    ).structured_content
    assert write.call_count == MAX_ATTEMPTS and out["phase"] == "verified"


# ---- DNS -----------------------------------------------------------------------------------------------


async def test_dns_site_scope_uses_the_site_update(settings, api, transport):
    site_routes(api)
    write = api.put(f"/api/v2/Site/{SITE_ID}").respond(json={})
    out = (
        await run(
            settings,
            transport,
            "ztb_update_dns_settings",
            {"scope": "site", "target_id": SITE_ID, "servers": ["10.0.0.9"]},
            elicitation=prompt(),
        )
    ).structured_content
    assert sent(write) == SITE_BODY | {"dns": "10.0.0.9"}
    assert out["status"] == "applied"


async def test_dns_network_scope_sets_per_network_dns(settings, api, transport):
    network_routes(api)
    write = api.put("/api/v2/Network/update/net-1").respond(json={})
    await run(
        settings,
        transport,
        "ztb_update_dns_settings",
        {"scope": "network", "target_id": "net-1", "servers": ["10.0.0.53", "10.0.0.54"]},
        elicitation=prompt(),
    )
    assert sent(write) == NETWORK_BODY | {"per_network_dns": "10.0.0.53,10.0.0.54"}


@pytest.mark.parametrize(
    "args",
    [
        {"scope": "cluster", "target_id": "7", "servers": ["10.0.0.1"]},
        {"scope": "site", "target_id": "net-1", "servers": ["10.0.0.1"]},
        {"scope": "network", "target_id": "net-1", "servers": ["dns.example.com"]},
        {"scope": "network", "target_id": "net-1", "servers": []},
    ],
)
async def test_dns_input_is_validated(settings, api, transport, args):
    network_routes(api)
    others = other_writes(api)
    result = await run(settings, transport, "ztb_update_dns_settings", args)
    assert result.is_error and not others.called


# ---- DHCP reservations ---------------------------------------------------------------------------------

RESERVATION = {"ip_address": "10.1.0.50", "mac_address": "AA:BB:CC:DD:EE:01", "hostname": "printer-1"}


def reservation_routes(api, existing=None):
    network_routes(api)
    return api.get("/api/v2/Network/ip-reservations/net-1").respond(json={"result": existing or []})


async def test_reservations_post_validated_entries_and_read_back(settings, api, transport):
    route = reservation_routes(api)
    route.mock(
        side_effect=lambda r: httpx.Response(
            200,
            json={
                "result": [{"id": 1, "static_ip": "10.1.0.50", "mac_address": "aa:bb:cc:dd:ee:01"}]
                if write.called
                else []
            },
        )
    )
    write = api.post("/api/v2/Network/reserveIPByNetwork/net-1").respond(json={"token": "tok-secret"})
    others = other_writes(api)
    result = await run(
        settings,
        transport,
        "ztb_add_dhcp_reservations",
        {"network_id": "net-1", "reservations": [RESERVATION]},
        elicitation=prompt(),
    )
    out = result.structured_content
    assert sent(write) == {
        "ip_reservations": [
            {"ip_address": "10.1.0.50", "mac_address": "aa:bb:cc:dd:ee:01", "hostname": "printer-1"}
        ]
    }
    assert write.call_count == 1 and not others.called
    assert out["phase"] == "verified" and out["results"] == [{"id": "10.1.0.50", "phase": "verified"}]
    assert "tok-secret" not in text(result)


@pytest.mark.parametrize(
    ("entry", "existing", "blocker"),
    [
        ({"ip_address": "10.2.0.5"}, [], "outside the network"),
        ({"ip_address": "10.1.0.1"}, [], "default gateway"),
        ({"ip_address": "10.1.0.255"}, [], "broadcast"),
        ({}, [{"static_ip": "10.1.0.50", "mac_address": "aa:bb:cc:dd:ee:99"}], "already reserved"),
        ({}, [{"static_ip": "10.1.0.60", "mac_address": "aa:bb:cc:dd:ee:01"}], "already has a reservation"),
    ],
)
async def test_reservation_blockers(settings, api, transport, entry, existing, blocker):
    reservation_routes(api, existing)
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_add_dhcp_reservations",
            {"network_id": "net-1", "reservations": [RESERVATION | entry]},
        )
    ).structured_content
    assert out["phase"] == "blocked" and any(blocker in b for b in out["blockers"]), out["blockers"]
    assert not others.called


async def test_reservations_unreadable_existing_list_blocks(settings, api, transport):
    network_routes(api)
    api.get("/api/v2/Network/ip-reservations/net-1").respond(json={"result": "unexpected"})
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_add_dhcp_reservations",
            {"network_id": "net-1", "reservations": [RESERVATION]},
        )
    ).structured_content
    assert out["phase"] == "blocked" and any("existing reservations" in b for b in out["blockers"])
    assert not others.called


@pytest.mark.parametrize(
    "reservations",
    [
        [RESERVATION, RESERVATION | {"mac_address": "aa:bb:cc:dd:ee:02"}],  # same IP twice
        [RESERVATION, RESERVATION | {"ip_address": "10.1.0.51"}],  # same MAC twice
        [RESERVATION | {"mac_address": "nope"}],
        [RESERVATION | {"ip_address": "printer"}],
        [RESERVATION | {"tags": "x"}],
        [],
    ],
)
async def test_reservation_input_is_validated(settings, api, transport, reservations):
    reservation_routes(api)
    others = other_writes(api)
    result = await run(
        settings,
        transport,
        "ztb_add_dhcp_reservations",
        {"network_id": "net-1", "reservations": reservations},
    )
    assert result.is_error and not others.called


async def test_reservations_lost_response_reads_back_partial_without_resending(settings, api, transport):
    route = reservation_routes(api)
    route.mock(
        side_effect=lambda r: httpx.Response(
            200,
            json={
                "result": [{"static_ip": "10.1.0.50", "mac_address": "aa:bb:cc:dd:ee:01"}]
                if write.called
                else []
            },
        )
    )
    write = api.post("/api/v2/Network/reserveIPByNetwork/net-1").mock(side_effect=httpx.ReadTimeout("lost"))
    two = [RESERVATION, {"ip_address": "10.1.0.51", "mac_address": "aa:bb:cc:dd:ee:02"}]
    out = (
        await run(
            settings,
            transport,
            "ztb_add_dhcp_reservations",
            {"network_id": "net-1", "reservations": two},
            elicitation=prompt(),
        )
    ).structured_content
    assert write.call_count == 1  # a POST is never resent
    assert out["phase"] == "partial" and [r["phase"] for r in out["results"]] == ["verified", "failed"]


# ---- interface monitoring -------------------------------------------------------------------------------

INTERFACES = {
    "gateway_id": GW_ID,
    "interfaces": [
        {
            "interface_name": "ge1",
            "name": "wan-1",
            "probe_address": "",
            "retry_count": 0,
            "retry_interval": 0,
            "status": '{"loss":"0"}',
        },
        {
            "interface_name": "ge3",
            "name": "wan-2",
            "probe_address": "",
            "retry_count": 0,
            "retry_interval": 0,
            "status": "",
        },
    ],
}


async def test_interface_monitoring_put_keeps_the_rest_and_never_sends_status(settings, api, transport):
    api.get("/api/v3/pbr/interface-monitoring").respond(json=INTERFACES)
    write = api.put("/api/v3/pbr/interface-monitoring").respond(json={})
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_update_interface_monitoring",
            {
                "gateway_id": GW_ID,
                "interface_name": "ge1",
                "changes": {"probe_address": "8.8.8.8", "retry_count": 3},
            },
            elicitation=prompt(),
        )
    ).structured_content
    assert sent(write) == {
        "gateway_id": GW_ID,
        "interface_name": "ge1",
        "name": "wan-1",
        "probe_address": "8.8.8.8",
        "retry_count": 3,
        "retry_interval": 0,
    }
    assert write.call_count == 1 and not others.called
    assert {d["field"] for d in out["diff"]} == {"probe_address", "retry_count"}


@pytest.mark.parametrize("mode", ["auto", "legacy"])
async def test_interface_monitoring_live_status_never_reprompts(settings, api, transport, mode):
    reads = []

    def interfaces(request):
        reads.append(1)
        body = copy.deepcopy(INTERFACES)
        body["interfaces"][0]["status"] = json.dumps({"loss": str(len(reads)), "latency": "12"})
        return httpx.Response(200, json=body)

    api.get("/api/v3/pbr/interface-monitoring").mock(side_effect=interfaces)
    write = api.put("/api/v3/pbr/interface-monitoring").respond(json={})
    ask = prompt()
    out = (
        await run(
            settings,
            transport,
            "ztb_update_interface_monitoring",
            {"gateway_id": GW_ID, "interface_name": "ge1", "changes": {"retry_interval": 5}},
            elicitation=ask,
            mode=mode,
        )
    ).structured_content
    assert len(ask.messages) == 1 and write.call_count == 1
    assert out["status"] == "applied" and "latency" not in ask.messages[0]


async def test_interface_monitoring_blockers_and_input(settings, api, transport):
    api.get("/api/v3/pbr/interface-monitoring").respond(json=INTERFACES)
    others = other_writes(api)
    out = (
        await run(
            settings,
            transport,
            "ztb_update_interface_monitoring",
            {"gateway_id": GW_ID, "interface_name": "ge9", "changes": {"retry_count": 3}},
        )
    ).structured_content
    assert out["phase"] == "blocked" and "ge1" in out["blockers"][0]
    same = await run(
        settings,
        transport,
        "ztb_update_interface_monitoring",
        {"gateway_id": GW_ID, "interface_name": "ge1", "changes": {"retry_count": 0}},
    )
    assert same.is_error  # 0 is outside 1..10
    for changes in (
        {},
        {"retry_count": 11},
        {"retry_interval": 61},
        {"probe_address": "bad host"},
        {"status": "x"},
    ):
        result = await run(
            settings,
            transport,
            "ztb_update_interface_monitoring",
            {"gateway_id": GW_ID, "interface_name": "ge1", "changes": changes},
        )
        assert result.is_error, changes
    assert not others.called


async def test_interface_monitoring_lost_response_reads_back(settings, api, transport):
    changed = copy.deepcopy(INTERFACES)
    changed["interfaces"][0]["retry_count"] = 3
    api.get("/api/v3/pbr/interface-monitoring").mock(
        side_effect=lambda r: httpx.Response(200, json=changed if write.called else INTERFACES)
    )
    write = api.put("/api/v3/pbr/interface-monitoring").mock(side_effect=httpx.ReadTimeout("lost"))
    out = (
        await run(
            settings,
            transport,
            "ztb_update_interface_monitoring",
            {"gateway_id": GW_ID, "interface_name": "ge1", "changes": {"retry_count": 3}},
            elicitation=prompt(),
        )
    ).structured_content
    assert write.call_count == MAX_ATTEMPTS and out["phase"] == "verified"


async def test_interface_monitoring_dry_run_and_decline(settings, api, transport):
    api.get("/api/v3/pbr/interface-monitoring").respond(json=INTERFACES)
    others = other_writes(api)
    args = {"gateway_id": GW_ID, "interface_name": "ge1", "changes": {"retry_count": 3}}
    dry = (
        await run(settings, transport, "ztb_update_interface_monitoring", {**args, "dry_run": True})
    ).structured_content
    assert dry["phase"] == "preview" and "status" not in dry["current"]
    declined = (
        await run(settings, transport, "ztb_update_interface_monitoring", args, elicitation=prompt("decline"))
    ).structured_content
    assert declined["phase"] == "cancelled"
    assert not others.called


# ---- review regressions ---------------------------------------------------------------------------


async def test_site_verify_is_not_verified_when_cluster_values_cannot_be_reread(settings, api, transport):
    routes = site_routes(api)
    changed = {**SITE, "doh_enabled": True}
    write = api.put(f"/api/v2/Site/{SITE_ID}").respond(json={"result": {}})
    routes["site"].mock(
        side_effect=lambda r: httpx.Response(200, json={"result": changed if write.called else SITE})
    )
    for cid, name in ((7, "c1"), (8, "c2")):
        routes[cid].mock(
            side_effect=lambda r, cid=cid, name=name: httpx.Response(
                200,
                json={
                    "result": {"cluster_id": 0}
                    if write.called
                    else {"cluster_id": cid, "name": name, **CLUSTER_VALUES}
                },
            )
        )
    result = await call(
        settings,
        transport,
        "configuration",
        "ztb_update_site_settings",
        {"site_id": SITE_ID, "changes": {"doh_enabled": True}},
        elicitation=prompt(),
    )
    assert write.call_count == 1
    out = result.structured_content
    assert result.is_error or not (
        out["phase"] == "verified" and out["evidence"].get("cluster_values_unchanged")
    )
    if not result.is_error:
        assert out["evidence"].get("cluster_values_unchanged") is None
