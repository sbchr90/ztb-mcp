"""Live WRITE test of the OSPF tools against a lab site. Run only with the maintainer's approval:

    ZTB_LAB_SITE_ID=<lab site UUID> uv run pytest -m live_write -s tests/test_live_writes_ospf.py

Deselected by default, and it refuses to run without ZTB_LAB_SITE_ID. It runs only if the lab site
has exactly one cluster and that cluster has no OSPF configuration yet (otherwise it skips), so the
end state can be checked exactly: "not configured" again.

It creates one OSPF configuration, **disabled** (no OSPF packets on the lab LAN), on one LAN network
of the cluster, changes its timers, area and redistribution through the tools, and then deletes it.

Cleanup: ZTB has no OSPF delete tool on purpose (the cluster-wide delete is denylisted). The test
removes its configuration with `_lab_delete_ospf_config`, a LAB-ONLY helper that lives here in
tests/, sends `DELETE /api/v3/Ospf/{id}` (one row) straight through the client, and refuses any ID
this test didn't create. If the new row's ID can't be found, it deletes only rows on the lab cluster
that carry the test's network (the cluster had none before). The last step asserts that the cluster
is back to "not configured" (statusCode 204).
"""

import ipaddress
import re
from typing import Any

import pytest
from mcp import Client

from tests.test_live_writes import LEAK, _yes, lab  # noqa: F401 - lab is a fixture
from ztb_mcp.client import ZTBClient
from ztb_mcp.config import Settings
from ztb_mcp.server import build_server
from ztb_mcp.tools.write import resolve

pytestmark = pytest.mark.live_write

_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


async def _lab_delete_ospf_config(
    settings: Settings, cluster_id: int, ospf_id: str, created: set[str]
) -> None:
    """LAB-ONLY cleanup: delete one OSPF row this test created. Never used by the server."""
    assert ospf_id in created and _UUID.match(ospf_id), (
        "refusing to delete an OSPF row this test didn't create"
    )
    async with ZTBClient(settings) as client:
        body = await client.get(f"/api/v3/Ospf/config/{cluster_id}")
        rows = body.get("result") if isinstance(body, dict) else None
        if not any(isinstance(r, dict) and r.get("id") == ospf_id for r in rows or []):
            return  # already gone
        await client.write("DELETE", f"/api/v3/Ospf/{ospf_id}")


async def _ospf_rows(settings: Settings, cluster_id: int) -> list[dict[str, Any]] | None:
    """The cluster's OSPF rows (raw: never print them), or None when it has none (statusCode 204)."""
    async with ZTBClient(settings) as client:
        body = await client.get(f"/api/v3/Ospf/config/{cluster_id}")
    if isinstance(body, dict) and body.get("statusCode") == 204:
        return None
    return [r for r in (body.get("result") or []) if isinstance(r, dict)]


def lab_network(lans: list[dict[str, Any]]) -> tuple[str, str]:
    """(CIDR, interface name) of a LAN network on a single interface."""
    for lan in lans:
        names = [n for n in str(lan.get("interface") or "").split(",") if n]
        if len(set(names)) == 1 and lan.get("ip_range") and lan.get("prefix_length"):
            net = ipaddress.ip_network(f"{lan['ip_range']}/{lan['prefix_length']}", strict=False)
            return str(net), names[0]
    raise AssertionError("the lab cluster has no LAN network on one interface")


async def ospf_cycle(call, cleanup, cluster_id: int, network: str, interface: str) -> None:
    """Create, update twice, check the read side, and always clean up (cleanup(ids, network))."""
    created: set[str] = set()
    try:
        args = {
            "cluster_id": cluster_id,
            "area": "0.0.0.0",
            "networks": [network],
            "interfaces": [interface],
            "enabled": False,
        }
        preview = await call("ztb_create_ospf_config", {**args, "dry_run": True})
        assert preview["phase"] == "preview", preview.get("blockers")
        out = await call("ztb_create_ospf_config", args)
        created.update(str(i) for i in out.get("created_ids") or [])
        assert out["phase"] == "verified", out
        (ospf_id,) = out["created_ids"]

        out = await call(
            "ztb_update_ospf_config",
            {
                "cluster_id": cluster_id,
                "ospf_id": ospf_id,
                "changes": {"hello_interval": 5, "dead_interval": 20},
            },
        )
        assert out["phase"] == "verified" and out["evidence"]["authentication_preserved"] is True, out
        assert {d["field"] for d in out["diff"]} == {"hello_interval", "dead_interval"}

        out = await call(
            "ztb_update_ospf_config",
            {
                "cluster_id": cluster_id,
                "ospf_id": ospf_id,
                "changes": {"area": "1", "redistribute": "connected", "cost": 20},
            },
        )
        assert out["phase"] == "verified", out
        again = await call(
            "ztb_update_ospf_config",
            {"cluster_id": cluster_id, "ospf_id": ospf_id, "changes": {"area": "0.0.0.1"}, "dry_run": True},
        )
        assert again["phase"] == "no_change"

        status = await call("ztb_get_routing_status", {"cluster_id": cluster_id})
        rows = [r for r in status["ospf"]["config"] if r.get("id") == ospf_id]
        assert len(rows) == 1 and rows[0]["authentication_configured"] is False
        assert rows[0]["area"] == "1" and rows[0]["hello_interval"] == 5 and rows[0]["enabled"] is False
    finally:
        await cleanup(created, network)


async def test_lab_ospf_writes(lab):  # noqa: F811 - the fixture
    settings, site_id = lab
    server = build_server(settings, write_tools=resolve("routing"))
    async with Client(server, elicitation_callback=_yes) as client:

        async def call(name: str, args: dict[str, Any]) -> dict[str, Any]:
            result = await client.call_tool(name, args)
            text = result.content[0].text if result.content else ""
            assert not result.is_error, f"{name} failed: {text[:300]}"
            assert not LEAK.search(text), f"{name} returned a sensitive key"
            return result.structured_content

        site = await call("ztb_get_site", {"site_id": site_id})
        clusters = [c["cluster_id"] for c in site.get("clusters") or [] if c.get("cluster_id")]
        if len(clusters) != 1:
            pytest.skip("the OSPF tools refuse sites with more than one cluster")
        cluster_id = clusters[0]
        if await _ospf_rows(settings, cluster_id) is not None:
            pytest.skip("the lab cluster already has OSPF: this test only runs on a cluster without it")
        listing = await call(
            "ztb_list_networks", {"site_id": site_id, "cluster_id": cluster_id, "limit": 200}
        )
        lans = [
            n for n in listing["items"] if n.get("zone") not in (None, "WAN Zone", "HA Zone", "HA Data Zone")
        ]
        network, interface = lab_network(lans)

        async def cleanup(created: set[str], network: str) -> None:
            rows = await _ospf_rows(settings, cluster_id) or []
            ours = set(created)
            if not ours:  # the create may have landed without a read-back: find it by its network
                ours = {str(r.get("id")) for r in rows if str(r.get("network")) == network}
            for ospf_id in sorted(ours):
                await _lab_delete_ospf_config(settings, cluster_id, ospf_id, ours)

        await ospf_cycle(call, cleanup, cluster_id, network, interface)
    assert await _ospf_rows(settings, cluster_id) is None, "the lab cluster still has an OSPF configuration"
