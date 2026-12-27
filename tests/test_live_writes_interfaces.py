"""Live WRITE test of ztb_update_gateway_interface on a lab site. Run only with the maintainer's
explicit approval:

    ZTB_LAB_SITE_ID=<lab site UUID> uv run pytest -m live_write tests/test_live_writes_interfaces.py -s

It changes one thing: the MTU of one LAN VLAN subinterface (`<parent>.<vlan>`) of the lab site's
first gateway, lowered by 100 bytes and restored in `finally` (a lower MTU on a lab VLAN is
harmless; nothing is taken down). Everything else is a dry run: taking that subinterface down
(blocked while it carries a network), an MTU above its parent's, and WAN and management
interfaces (all blocked). The confirmation is answered "yes" by the test's own callback.
"""

from typing import Any

import pytest
from mcp import Client

from tests.test_live_writes import LEAK, _yes, lab  # noqa: F401 - lab is a fixture
from ztb_mcp.server import build_server
from ztb_mcp.tools.write import resolve
from ztb_mcp.tools.write._interface import parent_name

pytestmark = pytest.mark.live_write
TOOL = "ztb_update_gateway_interface"


async def test_lab_interface_mtu_change_and_blockers(lab):  # noqa: F811
    settings, site_id = lab
    server = build_server(settings, write_tools=resolve(TOOL))
    async with Client(server, elicitation_callback=_yes) as client:

        async def call(name: str, args: dict[str, Any]) -> dict[str, Any]:
            result = await client.call_tool(name, args)
            text = result.content[0].text if result.content else ""
            assert not result.is_error, f"{name} failed: {text[:300]}"
            assert not LEAK.search(text), f"{name} returned a sensitive key"
            return result.structured_content

        gateways = await call("ztb_list_gateways", {"site_id": site_id, "limit": 50})
        assert gateways["items"], "the lab site has no gateway"
        gateway_id = gateways["items"][0]["gateway_id"]
        await _interface(call, gateway_id)


async def _interface(call, gateway_id: str) -> None:
    listing = await call("ztb_list_gateway_interfaces", {"gateway_id": gateway_id})
    interfaces = listing["interfaces"]
    by_name = {i["name"]: i for i in interfaces}
    target = next(
        (
            i
            for i in interfaces
            if i.get("interface_type") == "lan"
            and parent_name(i["name"]) in by_name
            and isinstance(i.get("if_mtu"), int)
            and i["if_mtu"] - 100 >= 576
        ),
        None,
    )
    if target is None:
        pytest.skip("the lab gateway has no LAN VLAN subinterface")
    original = target["if_mtu"]
    parent_mtu = by_name[parent_name(target["name"])]["if_mtu"]
    base = {"gateway_id": gateway_id, "interface_id": target["id"]}

    # Dry runs: what the tool must refuse.
    down = await call(TOOL, {**base, "changes": {"admin_state": "down"}, "dry_run": True})
    if down["current"]["networks"]:
        assert down["phase"] == "blocked", down
    if parent_mtu < 9000:
        above = await call(TOOL, {**base, "changes": {"if_mtu": parent_mtu + 1}, "dry_run": True})
        assert above["phase"] == "blocked", above
    for kind in ("wan", "management"):
        other = next((i for i in interfaces if i.get("interface_type") == kind), None)
        if other is not None:
            refused = await call(
                TOOL,
                {
                    "gateway_id": gateway_id,
                    "interface_id": other["id"],
                    "changes": {"if_mtu": 1400},
                    "dry_run": True,
                },
            )
            assert refused["phase"] == "blocked", refused

    lowered = original - 100
    changed = False
    try:
        preview = await call(TOOL, {**base, "changes": {"if_mtu": lowered}, "dry_run": True})
        assert preview["phase"] == "preview", preview
        changed = True  # from here on, restore: the write may have landed even if the call raises
        applied = await call(
            TOOL, {**base, "changes": {"if_mtu": lowered}, "expected_plan_id": preview["plan_id"]}
        )
        assert applied["phase"] == "verified", applied
        now = await call("ztb_list_gateway_interfaces", {"gateway_id": gateway_id})
        assert next(i for i in now["interfaces"] if i["id"] == target["id"])["if_mtu"] == lowered
    finally:
        if changed:
            restored = await call(TOOL, {**base, "changes": {"if_mtu": original}})
            assert restored["phase"] in ("verified", "no_change"), restored
            now = await call("ztb_list_gateway_interfaces", {"gateway_id": gateway_id})
            assert next(i for i in now["interfaces"] if i["id"] == target["id"])["if_mtu"] == original
