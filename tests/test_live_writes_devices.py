"""Live WRITE test of the `devices` group against a lab site. Run only with the maintainer's approval:

    ZTB_LAB_SITE_ID=<lab site UUID> uv run pytest tests/test_live_writes_devices.py -m live_write -s

Deselected by default, and it refuses to run without ZTB_LAB_SITE_ID. It picks one device whose
network belongs to the lab site and changes only:
- its user tags: adds one tag `ztb-mcp-test-<random>` (no device group matches it, checked in the
  dry run) and removes it again in `finally`;
- its `model` attribute: sets `ztb-mcp-test-<random>` and restores the original value in `finally`.
  Only a device with a non-empty model is used (ZTB can't empty an attribute again), and only if no
  device group matches the model or its derived tag.
The device must pass the tools' own checks unchanged (its tags can be sent back exactly, its model
is a value the tool accepts), otherwise the next device is tried. The device's user tags, derived
tags and attributes are compared with the originals at the end. A failed restore never hides the
error that made the test fail; it is printed as a leftover. Confirmation
prompts are answered "yes" by the test's own elicitation callback.
"""

import sys
import uuid
from typing import Any

import pytest
from mcp import Client

from tests.test_live_writes import LEAK, PREFIX, _yes, lab  # noqa: F401 - lab is a fixture
from ztb_mcp.server import build_server
from ztb_mcp.tools.write import resolve
from ztb_mcp.tools.write.devices import MAX_VALUE_CHARS, has_hidden_characters

pytestmark = pytest.mark.live_write


def _tags(device: dict[str, Any]) -> list[str]:
    return list((device.get("device_base_attributes") or {}).get("tags") or [])


def _user_tags(device: dict[str, Any]) -> list[str]:
    return sorted(t for t in _tags(device) if t and ":" not in t)


def _derived_tags(device: dict[str, Any]) -> list[str]:
    return sorted(t for t in _tags(device) if ":" in t)


def _attributes(device: dict[str, Any]) -> dict[str, Any]:
    return dict(device.get("curated_attributes") or {})


def _usable_model(value: Any) -> bool:
    """A model the tool accepts as it is, so restoring it sends exactly the original value."""
    return (
        isinstance(value, str)
        and 0 < len(value) <= MAX_VALUE_CHARS
        and value == value.strip()
        and not has_hidden_characters(value)
    )


async def _restore(call, name: str, args: dict[str, Any], *, failing: bool) -> None:
    """Undo a change. While another error is on its way out, a failed undo is printed (a leftover
    to clean up by hand) instead of replacing that error."""
    try:
        out = await call(name, args)
        assert out["phase"] in ("verified", "no_change"), f"{name} restore ended in phase {out['phase']}"
    except AssertionError as exc:
        if not failing:
            raise
        print(f"LEFTOVER: {name} restore failed: {exc}", file=sys.stderr)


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
        assert _derived_tags(final) == _derived_tags(original), "derived tags differ from the original"
        assert _attributes(final) == _attributes(original), "attributes differ from the original"


async def _lab_device(call, site_id: str) -> tuple[str, dict[str, Any]]:
    """The first device on a lab-site network (never another site's) that the tools can change and
    restore exactly: a usable model, and tags the tag tools accept as they are (a dry run that isn't
    blocked: no unmatched name:value tags, commas or unnormalized tags)."""
    networks = await call("ztb_list_networks", {"site_id": site_id, "limit": 100})
    lab_networks = {n.get("id") for n in networks.get("items") or [] if n.get("id")}
    assert lab_networks, "the lab site has no networks"
    devices = await call("ztb_list_devices", {"limit": 100})
    for row in devices.get("items") or []:
        device = await call("ztb_get_device", {"device_id": row["device_id"]})
        if (device.get("network_information") or {}).get("network_id") not in lab_networks:
            continue
        if any(not str(t).strip() for t in _tags(device)):
            continue  # replacing its tags would drop the empty tag: not this test's change to make
        if not _usable_model(_attributes(device).get("Model")):
            continue
        probe = await call(
            "ztb_tag_devices", {"device_ids": [row["device_id"]], "tags": [f"{PREFIX}probe"], "dry_run": True}
        )
        if probe["phase"] != "preview":
            continue  # blocked (e.g. a name:value tag matching no attribute): skip, don't fail
        return row["device_id"], device
    pytest.skip("no device on the lab site's networks can be changed and restored exactly")


async def _tag_and_untag(call, device_id: str, original: dict[str, Any]) -> None:
    tag = f"{PREFIX}{uuid.uuid4().hex[:6]}"
    args = {"device_ids": [device_id], "tags": [tag]}
    preview = await call("ztb_tag_devices", {**args, "dry_run": True})
    assert preview["phase"] == "preview", preview.get("blockers")
    assert not preview.get("dependencies"), "a device group matches the test tag"
    failing = True
    try:
        out = await call("ztb_tag_devices", {**args, "expected_plan_id": preview["plan_id"]})
        assert out["status"] == "applied" and out["phase"] == "verified", out
        tagged = await call("ztb_get_device", {"device_id": device_id})
        assert _user_tags(tagged) == sorted({*_user_tags(original), tag})
        failing = False
    finally:
        await _restore(call, "ztb_untag_devices", args, failing=failing)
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
    failing = True
    try:
        out = await call(
            "ztb_update_device_attributes",
            {"device_id": device_id, "changes": {"model": changed}, "expected_plan_id": preview["plan_id"]},
        )
        assert out["phase"] == "verified", out
        assert f"model:{changed}" in out["evidence"]["derived_tags"]
        failing = False
    finally:
        await _restore(
            call,
            "ztb_update_device_attributes",
            {"device_id": device_id, "changes": {"model": model}},
            failing=failing,
        )
    restored = await call("ztb_get_device", {"device_id": device_id})
    assert f"model:{model.lower()}" in _tags(restored) and f"model:{changed}" not in _tags(restored)
