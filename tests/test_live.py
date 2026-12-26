"""Read-only smoke test against the real tenant: `uv run pytest -m live`.

Calls every tool once through an MCP client, chaining real IDs, and checks that each call
succeeds and that no sensitive key appears in any result. Needs ZTB_API_URL and ZTB_API_KEY.
"""

import os
import re

import pytest
from mcp import Client

from ztb_mcp.config import Settings
from ztb_mcp.server import build_server

pytestmark = pytest.mark.live

LEAK = re.compile(
    r'"[^"]*(token|secret|passw|api_?key|private_?key|activation_link|psk|wireguard[^"]*key)[^"]*"\s*:', re.I
)


@pytest.fixture
def live_settings():
    try:
        return Settings()
    except Exception:  # noqa: BLE001 - any config problem means "can't run live"
        pytest.skip("ZTB_API_URL / ZTB_API_KEY not configured")


async def test_every_tool_against_tenant(live_settings):
    calls: list[str] = []

    async with Client(build_server(live_settings)) as client:

        async def call(name: str, args: dict | None = None) -> dict:
            result = await client.call_tool(name, args or {})
            text = result.content[0].text if result.content else ""
            assert not result.is_error, f"{name} failed: {text[:300]}"
            assert not LEAK.search(text), f"{name} returned a sensitive key"
            calls.append(name)
            return result.structured_content

        await call("ztb_check_connection")
        sites = (await call("ztb_list_sites"))["items"]
        assert sites, "tenant has no sites"
        site = next((s for s in sites if s.get("clusters")), sites[0])
        detail = await call("ztb_get_site", {"site_id": site["id"]})
        await call("ztb_get_site", {"site_name": site["name"]})
        await call("ztb_list_site_sublocations", {"site_id": site["id"]})
        await call("ztb_get_tunnel_status", {"site_id": site["id"]})

        gateways = (await call("ztb_list_gateways"))["items"]
        await call("ztb_list_gateway_releases")
        await call("ztb_list_appliances")
        if gateways:
            gw = gateways[0]
            await call("ztb_get_gateway", {"gateway_id": gw["gateway_id"]})
            await call("ztb_list_gateway_interfaces", {"gateway_id": gw["gateway_id"]})
            await call("ztb_get_routing_status", {"cluster_id": gw["cluster_id"]})
            await call("ztb_get_ha_status", {"cluster_id": gw["cluster_id"]})
            await call("ztb_get_gateway_metrics", {"gateway_id": gw["gateway_id"]})
        clusters = [c for c in detail.get("clusters") or [] if c.get("cluster_name")]
        if clusters:
            await call(
                "ztb_get_cluster", {"cluster_name": clusters[0]["cluster_name"], "site_name": site["name"]}
            )
            await call("ztb_get_cluster", {"cluster_id": clusters[0]["cluster_id"]})

        await call("ztb_summarize_alarms")
        await call("ztb_list_alarms", {"limit": 5})

        devices = (await call("ztb_list_devices", {"limit": 5}))["items"]
        await call("ztb_list_device_filter_values", {"field": "category"})
        await call("ztb_summarize_devices", {"group_by": "Category"})
        await call("ztb_list_compromised_devices")
        if devices:
            await call("ztb_get_device", {"device_id": devices[0]["device_id"]})
            if devices[0].get("ip_address"):
                await call("ztb_get_device_attributes", {"device_ip": devices[0]["ip_address"]})
                await call("ztb_find_groups_for_ip", {"device_ip": devices[0]["ip_address"]})

        policies = (await call("ztb_list_group_policies", {"site_id": site["id"]}))["policies"]
        if policies:
            await call("ztb_get_group_policy", {"policy_id": policies[0]["policy_id"]})
        rules = (await call("ztb_list_group_policy_rules", {"site_id": site["id"]}))["rules"]
        if rules:
            await call("ztb_get_group_policy_rule", {"rule_id": rules[0]["rule_id"]})
        groups = (await call("ztb_list_groups", {"limit": 5}))["items"]
        if groups:
            await call("ztb_get_group", {"group_id": groups[0]["group_id"]})
        await call("ztb_list_policy_modules")

        recs = (await call("ztb_list_policy_recommendations", {"limit": 5}))["items"]
        if recs:
            await call("ztb_get_policy_recommendation", {"recommendation_id": recs[0]["id"]})
        group_recs = (await call("ztb_list_group_recommendations", {"limit": 5}))["items"]
        if group_recs:
            await call("ztb_get_group_recommendation", {"recommendation_id": group_recs[0]["id"]})
        await call("ztb_get_recommendation_metrics")

    print(f"\n{len(calls)} live tool calls OK ({os.environ.get('ZTB_API_URL', 'from .env')})")
