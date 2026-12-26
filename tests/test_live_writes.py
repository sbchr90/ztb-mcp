"""Live WRITE test against a lab site. Run only with the maintainer's explicit approval:

    ZTB_LAB_SITE_ID=<lab site UUID> uv run pytest -m live_write -s

Deselected by default, and it refuses to run without ZTB_LAB_SITE_ID. It changes only:
- objects it creates itself, named `ztb-mcp-test-<random>` (one network group, one policy at the
  bottom of the lab site's user policies), deleted again in `finally`;
- the NTP server list of the lab site's first cluster, restored in `finally`.
Nothing else is created, changed or deleted. The confirmation prompts are answered "yes" by this
test's own elicitation callback, so the full confirmation path runs (no --write-confirmation client).
"""

import os
import re
import uuid
from typing import Any

import pytest
from mcp import Client
from mcp.types import ElicitResult

from ztb_mcp.config import Settings
from ztb_mcp.server import build_server
from ztb_mcp.tools.write import resolve

pytestmark = pytest.mark.live_write

PREFIX = "ztb-mcp-test-"
EXTRA_NTP = "time.cloudflare.com"
# Documentation ranges (RFC 5737): no real device is ever in them.
MEMBERS, ADDED = ["192.0.2.0/24"], ["198.51.100.0/24"]
LEAK = re.compile(
    r'"[^"]*(token|secret|passw|api_?key|private_?key|activation_link|psk|wireguard[^"]*key)[^"]*"\s*:', re.I
)
# sequence_number is a slot in the whole site's order: a new policy shifts every later one by one
# (lab-verified), so neighbours are compared by their order, not their numbers.
VOLATILE = re.compile(
    r"(hit_?count|hits|updated_at|last_\w*|uptime|\w*_seen|retrieved_at|sequence_number)$", re.I
)
NTP_KEYS = re.compile(r"ntp", re.I)


@pytest.fixture
def lab() -> tuple[Settings, str]:
    site_id = os.environ.get("ZTB_LAB_SITE_ID", "").strip()
    if not site_id:
        pytest.fail("ZTB_LAB_SITE_ID is not set: refusing to run live write tests without a named lab site")
    try:
        settings = Settings()
    except Exception:  # noqa: BLE001 - any config problem means "can't run live"
        pytest.fail("ZTB_API_URL / ZTB_API_KEY are not configured")
    return settings, site_id


async def _yes(_context, _params):
    return ElicitResult(action="accept", content={"confirm": True})


def stable(value: Any) -> Any:
    """`value` without keys that change on their own."""
    if isinstance(value, dict):
        return {k: stable(v) for k, v in value.items() if not VOLATILE.match(str(k))}
    if isinstance(value, list):
        return [stable(v) for v in value]
    return value


def neighbours(listing: dict[str, Any], exclude: Any = None) -> list[Any]:
    """Every other policy of the site, in order, with its rules (volatile fields dropped)."""
    return [
        (p.get("policy_id"), p.get("name"), stable(p.get("rules")))
        for p in listing.get("policies") or []
        if p.get("policy_id") != exclude
    ]


def changed_fields(before: dict[str, Any], after: dict[str, Any], exclude: Any) -> str:
    """Which policy IDs and field names differ (names only, no values: the output is tenant data)."""
    old = {p[0]: p for p in neighbours(before)}
    new = {p[0]: p for p in neighbours(after, exclude=exclude)}
    out = []
    if list(old) != list(new):
        out.append("order or set of policies differs")
    for pid in old.keys() & new.keys():
        rules_old, rules_new = old[pid][2] or [], new[pid][2] or []
        for a, b in zip(rules_old, rules_new, strict=False):
            if isinstance(a, dict) and isinstance(b, dict):
                keys = sorted(k for k in a.keys() | b.keys() if a.get(k) != b.get(k))
                if keys:
                    out.append(f"policy {pid}: {', '.join(keys)}")
        if old[pid][1] != new[pid][1] or len(rules_old) != len(rules_new):
            out.append(f"policy {pid}: name or rule count")
    return "; ".join(out) or "unknown"


async def test_lab_writes(lab):
    settings, site_id = lab
    server = build_server(settings, write_tools=resolve("groups,policies,configuration"))
    async with Client(server, elicitation_callback=_yes) as client:

        async def call(name: str, args: dict[str, Any]) -> dict[str, Any]:
            result = await client.call_tool(name, args)
            text = result.content[0].text if result.content else ""
            assert not result.is_error, f"{name} failed: {text[:300]}"
            assert not LEAK.search(text), f"{name} returned a sensitive key"
            return result.structured_content

        site = await call("ztb_get_site", {"site_id": site_id})
        clusters = [c for c in site.get("clusters") or [] if c.get("cluster_id")]
        assert clusters, "the lab site has no cluster"
        await _ntp_change_and_restore(call, clusters[0]["cluster_id"])
        await _group_and_policy(call, site_id)


async def _ntp_change_and_restore(call, cluster_id: int) -> None:
    preview = await call(
        "ztb_set_cluster_ntp_servers", {"cluster_id": cluster_id, "servers": [EXTRA_NTP], "dry_run": True}
    )
    original = preview["current"]["ntp_servers"]
    if not original:
        pytest.fail("the lab cluster has no NTP servers, so the original list could not be restored")
    if EXTRA_NTP not in original and len(original) < 5:
        changed = [*original, EXTRA_NTP]
    else:
        changed = list(reversed(original))
    assert changed != original, "no harmless NTP change available for this cluster"
    before = await call("ztb_get_cluster", {"cluster_id": cluster_id})
    try:
        out = await call("ztb_set_cluster_ntp_servers", {"cluster_id": cluster_id, "servers": changed})
        assert out["status"] == "applied" and out["phase"] == "verified", out
        after = await call("ztb_get_cluster", {"cluster_id": cluster_id})
        unrelated = {k: v for k, v in stable(before).items() if not NTP_KEYS.search(k)}
        assert unrelated == {k: v for k, v in stable(after).items() if not NTP_KEYS.search(k)}
    finally:
        restored = await call("ztb_set_cluster_ntp_servers", {"cluster_id": cluster_id, "servers": original})
        assert restored["phase"] in ("verified", "no_change"), restored


async def _group_and_policy(call, site_id: str) -> None:
    name = PREFIX + uuid.uuid4().hex[:8]
    group_id = policy_id = None
    try:
        created = await call("ztb_create_group", {"name": name, "group_type": "network", "members": MEMBERS})
        group_id = (created.get("evidence") or {}).get("group_id")  # before the assert: cleanup needs it
        assert created["phase"] == "verified" and group_id, created
        updated = await call("ztb_update_group", {"group_id": group_id, "add": ADDED})
        assert updated["phase"] == "verified", updated

        before = await call("ztb_list_group_policies", {"site_id": site_id})
        policy = await call(
            "ztb_create_group_policy",
            {
                "site_id": site_id,
                "name": name,
                "action": "drop",
                "src_group": group_id,
                "dst_group": "any",
                "placement": "bottom",
            },
        )
        policy_id = (policy.get("evidence") or {}).get("policy_id")
        assert policy["phase"] == "verified" and policy_id, policy
        assert policy["evidence"]["position_as_requested"], policy["evidence"]

        detail = await call("ztb_get_group_policy", {"policy_id": policy_id})
        (rule,) = detail["rules"]
        changed = await call(
            "ztb_update_group_policy_rule", {"rule_id": rule["rule_id"], "changes": {"log": True}}
        )
        assert changed["phase"] == "verified", changed

        after = await call("ztb_list_group_policies", {"site_id": site_id})
        assert neighbours(after, exclude=policy_id) == neighbours(before), (
            "other policies or their order changed: " + changed_fields(before, after, policy_id)
        )
    finally:
        if policy_id is None:  # created but not confirmed: find it by its unique test name
            listing = await call("ztb_list_group_policies", {"site_id": site_id})
            policy_id = next((p["policy_id"] for p in listing["policies"] if p.get("name") == name), None)
        if policy_id is not None:
            current = await call("ztb_get_group_policy", {"policy_id": policy_id})
            assert current["name"].startswith(PREFIX), "refusing to delete a policy this test didn't create"
            gone = await call("ztb_delete_group_policy", {"policy_id": policy_id})
            assert gone["phase"] == "verified", gone
        if group_id is None:  # created but not confirmed: find it by its unique test name
            listing = await call("ztb_list_groups", {"search": name, "group_type": "network"})
            group_id = next((g["group_id"] for g in listing["items"] if g.get("name") == name), None)
        if group_id is not None:
            group = await call("ztb_get_group", {"group_id": group_id})
            group_name = str(group.get("name") or group.get("display_name") or "")
            assert group_name.startswith(PREFIX), "refusing to delete a group this test didn't create"
            gone = await call("ztb_delete_group", {"group_id": group_id})
            assert gone["phase"] == "verified", gone
