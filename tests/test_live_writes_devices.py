"""Live WRITE test of the `devices` group against a lab site. Run only with the maintainer's approval:

    ZTB_LAB_SITE_ID=<lab site UUID> uv run pytest tests/test_live_writes_devices.py -m live_write -s

Deselected by default, and it refuses to run without ZTB_LAB_SITE_ID. It picks one device whose
network belongs to the lab site and changes only:
- its user tags: adds one tag `ztb-mcp-test-<random>` (no device group matches it, checked in the
  dry run) and removes it again in `finally`;
- its `model` attribute: sets `ztb-mcp-test-<random>` and restores the original value in `finally`.
  Only a device with a non-empty model is used (ZTB can't empty an attribute again), and only if no
  device group matches the model or its derived tag.
The device's user tags and attributes are compared with the originals at the end. Confirmation
prompts are answered "yes" by the test's own elicitation callback.
"""

import uuid
from typing import Any

import pytest
from mcp import Client

from tests.test_live_writes import LEAK, PREFIX, _yes, lab  # noqa: F401 - lab is a fixture
from ztb_mcp.server import build_server
from ztb_mcp.tools.write import resolve

pytestmark = pytest.mark.live_write


def _user_tags(device: dict[str, Any]) -> list[str]:
    tags = (device.get("device_base_attributes") or {}).get("tags") or []
    return sorted(t for t in tags if t and ":" not in t)


def _attributes(device: dict[str, Any]) -> dict[str, Any]:
    return dict(device.get("curated_attributes") or {})


async def test_lab_device_writes(lab):  # noqa: F811 - the imported fixture
    settings, site_id = lab
    server = build_server(settings, write_tools=resolve("devices"))
    async with Client(server, elicitation_callback=_yes) as client:

        async def call(name: str, args: dict[str, Any]) -> dict[str, Any]:
            result = await client.call_tool(name, args)
            text = result.content[0].text if result.content else ""
            assert not result.is_error, f"{name} failed: {text[:300]}"
            assert not LEAK.search(text), f"{name} returned a sensitive key"
            return result.structured_content

        device_id, original = await _lab_device(call, site_id)
        await _tag_and_untag(call, device_id, original)
        await _model_change_and_restore(call, device_id, original)
        final = await call("ztb_get_device", {"device_id": device_id})
        assert _user_tags(final) == _user_tags(original), "user tags differ from the original"
        assert _attributes(final) == _attributes(original), "attributes differ from the original"


async def _lab_device(call, site_id: str) -> tuple[str, dict[str, Any]]:
    """The first device on a lab-site network with a non-empty model (never another site's)."""
    networks = await call("ztb_list_networks", {"site_id": site_id, "limit": 100})
    lab_networks = {n.get("id") for n in networks.get("items") or [] if n.get("id")}
    assert lab_networks, "the lab site has no networks"
    devices = await call("ztb_list_devices", {"limit": 100})
    for row in devices.get("items") or []:
        device = await call("ztb_get_device", {"device_id": row["device_id"]})
        network_id = (device.get("network_information") or {}).get("network_id")
        tags = (device.get("device_base_attributes") or {}).get("tags") or []
        if any(not str(t).strip() for t in tags):
            continue  # replacing its tags would drop the empty tag: not this test's change to make
        if network_id in lab_networks and _attributes(device).get("Model"):
            return row["device_id"], device
    pytest.fail("no device with a model on the lab site's networks")


async def _tag_and_untag(call, device_id: str, original: dict[str, Any]) -> None:
    tag = f"{PREFIX}{uuid.uuid4().hex[:6]}"
    args = {"device_ids": [device_id], "tags": [tag]}
    preview = await call("ztb_tag_devices", {**args, "dry_run": True})
    assert preview["phase"] == "preview", preview.get("blockers")
    assert not preview.get("dependencies"), "a device group matches the test tag"
    try:
        out = await call("ztb_tag_devices", {**args, "expected_plan_id": preview["plan_id"]})
        assert out["status"] == "applied" and out["phase"] == "verified", out
        tagged = await call("ztb_get_device", {"device_id": device_id})
        assert _user_tags(tagged) == sorted({*_user_tags(original), tag})
    finally:
        out = await call("ztb_untag_devices", args)
        assert out["phase"] in ("verified", "no_change"), out
    again = await call("ztb_tag_devices", {**args, "dry_run": True})
    assert again["phase"] == "preview"  # the tag is gone again, so adding it would change something


async def _model_change_and_restore(call, device_id: str, original: dict[str, Any]) -> None:
    model = _attributes(original)["Model"]
    changed = f"{PREFIX}{uuid.uuid4().hex[:6]}"
    preview = await call(
        "ztb_update_device_attributes",
        {"device_id": device_id, "changes": {"model": changed}, "dry_run": True},
    )
    assert preview["phase"] == "preview", preview.get("blockers")
    if preview.get("dependencies"):
        pytest.skip("a device group matches this device's model: not changing it")
    try:
        out = await call(
            "ztb_update_device_attributes",
            {"device_id": device_id, "changes": {"model": changed}, "expected_plan_id": preview["plan_id"]},
        )
        assert out["phase"] == "verified", out
        assert f"model:{changed}" in out["evidence"]["derived_tags"]
    finally:
        out = await call(
            "ztb_update_device_attributes", {"device_id": device_id, "changes": {"model": model}}
        )
        assert out["phase"] in ("verified", "no_change"), out
    restored = await call("ztb_get_device", {"device_id": device_id})
    tags = (restored.get("device_base_attributes") or {}).get("tags") or []
    assert f"model:{model.lower()}" in tags and f"model:{changed}" not in tags
