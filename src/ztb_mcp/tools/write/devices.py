"""Device write tools: a discovered device's editable attributes, and its user tags.

Live-verified (lab writes 2026-12-27):
- `POST /api/v3/device/details/{id}` with `{curated_attributes: [{attribute_id, value}]}` changes only
  the named attributes (protection, quarantine, IP assignment and the other attributes stay as they
  were). An attribute with a `tag_name` also gets a *derived tag* `<tag_name>:<value, lowercased>`,
  which replaces every tag with that prefix. An empty value or `reset: true` empties the attribute
  but leaves its derived tag behind, and no tag endpoint removes it (reset doesn't bring the
  discovered value back either), so these tools never clear an attribute: an empty attribute that
  gets a value can't be emptied again. Setting a value probably marks the attribute as set by a user
  (so discovery may stop updating it); the API doesn't show this, so it is suspected, not verified.
- `PUT /api/v2/devices/tags` with `{result: [{device_id, Tags: "a,b"}]}` replaces each device's user
  tags. ZTB trims, lowercases, de-duplicates and sorts them, keeps the derived tags whatever is sent,
  and answers 200 with a per-device `{device_id, is_error, message}` (an unknown device is an error
  there): a 200 is not proof, so the read-back checks every device and reads those rows. Tags are not
  objects: `GET /api/v2/devices/tags` lists what devices carry, and a tag no device has any more
  disappears from it, so there is nothing to create or delete.
- Dynamic device groups (`type: device`) select devices by `member_attributes.device_attribute` and
  `attribute_value` (e.g. `Tags` = a tag, `Operating System` = a value), and policies use them,
  directly or through the groups they are nested in (`parent_groups`, group names). So a tag or
  attribute change can move a device into or out of a policy's scope: every tool here asks for
  confirmation and lists the device groups, their parent groups and the policies involved in
  `dependencies`. When ZTB recomputes the membership is not observable through the API.

Text from the API (group, policy and device names, tag and condition values) never goes into
warning or blocker prose; it is returned as JSON values in `current` and `dependencies`.

Not offered: quarantine, protection (enforcement) or IP assignment changes, device delete, CSV
import, and the bulk `PATCH /api/v3/device`, which carries quarantine and protection in the same
body (all denylisted). No `from __future__ import annotations` (see _guard.py).
"""

import unicodedata
from dataclasses import replace
from typing import Annotated, Any

from mcp.server.mcpserver import Context, MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.mcpserver.resolve import Resolve
from pydantic import Field

from .._common import UUID_PATTERN, api_get_section, fetch_all, gather, seg
from ._guard import (
    MAX_IDS,
    Check,
    DryRun,
    ExpectedPlanId,
    Plan,
    WriteOptions,
    WriteResult,
    check_ids,
    execute,
    tenant_of,
)
from ._merge import Patch
from ._support import TEXT_PATTERN, get_or_status, readback, result_of
from .groups import GROUP_PAGE_SIZE, MAX_GROUP_PAGES, _parent_groups, _referencing_policies

GROUP = "devices"
TOOLS = ("ztb_update_device_attributes", "ztb_tag_devices", "ztb_untag_devices")

DEVICE_HINT = "Use ztb_list_devices to find valid device IDs"
MAX_TAGS = 20
MAX_TAG_CHARS = 64
MAX_VALUE_CHARS = 64
MAX_NESTING = 10  # parent group levels followed before the plan is blocked
# No commas (the bulk tag request joins tags with commas) and no control characters.
TAG_PATTERN = r"^[^,\x00-\x1f\x7f]+$"
# Tool field -> ZTB curated attribute_id (lab-verified editable: disallow_edit false).
ATTRIBUTE_IDS: dict[str, str] = {
    "manufacturer": "manufacturer",
    "model": "model",
    "category": "category",
    "device_type": "type",
    "operating_system": "operating_system",
    "domain": "domain",
}
# Attributes whose value should normally be one the tenant already uses (filters endpoint field).
KNOWN_VALUES_FIELD = {"category": "category", "type": "type"}
# One compact line per device in the confirmation: what changes is in the diff (added/removed only).
DEVICE_PREVIEW = ("device_id", "device_name", "network_name", "location_name")

DeviceId = Annotated[str, Field(pattern=UUID_PATTERN, description="Device ID (UUID), from ztb_list_devices")]
DeviceIds = Annotated[
    list[Annotated[str, Field(pattern=UUID_PATTERN)]],
    Field(
        min_length=1,
        max_length=MAX_IDS,
        description=f"Device IDs (UUIDs) from ztb_list_devices, at most {MAX_IDS}",
    ),
]
Tags = Annotated[
    list[Annotated[str, Field(min_length=1, max_length=MAX_TAG_CHARS, pattern=TAG_PATTERN)]],
    Field(
        min_length=1,
        max_length=MAX_TAGS,
        description="User tags, e.g. kiosk. ZTB stores them trimmed and lowercased; no commas, and no "
        "'name:value' tags (those are derived from device attributes)",
    ),
]
AttributeValue = Annotated[
    str, Field(min_length=1, max_length=MAX_VALUE_CHARS, pattern=TEXT_PATTERN, description="New value")
]


class DeviceAttributesPatch(Patch):
    """The attributes to set. Omitted ones stay as they are; none can be cleared (see the tool)."""

    manufacturer: AttributeValue | None = None
    model: AttributeValue | None = None
    category: Annotated[
        str | None,
        Field(
            min_length=1,
            max_length=MAX_VALUE_CHARS,
            pattern=TEXT_PATTERN,
            description="e.g. Computers (existing values: ztb_list_device_filter_values field=category)",
        ),
    ] = None
    device_type: Annotated[
        str | None,
        Field(
            min_length=1,
            max_length=MAX_VALUE_CHARS,
            pattern=TEXT_PATTERN,
            description="Device type, e.g. Personal Computer (existing values: "
            "ztb_list_device_filter_values field=type)",
        ),
    ] = None
    operating_system: AttributeValue | None = None
    domain: AttributeValue | None = None


def has_hidden_characters(text: str) -> bool:
    """Control characters (Cc) or invisible formatting ones (Cf: zero-width, bidi controls)."""
    return any(unicodedata.category(ch) in ("Cc", "Cf") for ch in text)


# ---- reads --------------------------------------------------------------------------------------


async def _device(ctx: Context, device_id: str) -> dict[str, Any] | None:
    """The device record from /device/details, or None if ZTB doesn't know the ID (HTTP 404)."""
    body, status = await get_or_status(ctx, f"/api/v3/device/details/{seg(device_id)}", hint=DEVICE_HINT)
    if status is not None:
        if status == 404:
            return None
        raise ToolError(f"Device {device_id} could not be read (HTTP {status})")
    result = result_of(body)
    device = result.get("device") if isinstance(result, dict) else None
    if not isinstance(device, dict) or not device.get("device_id"):
        return None
    return device


def _tags(device: dict[str, Any]) -> list[str] | None:
    """The stored tags, or None if `tags` is there but not a list of strings (then nothing is
    known about them, and replacing them would be a guess)."""
    tags = (device.get("device_base_attributes") or {}).get("tags")
    if tags is None:
        return []
    if not isinstance(tags, list) or not all(isinstance(t, str) for t in tags):
        return None
    return list(tags)


def _curated(device: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {
        str(a.get("attribute_id")): a
        for a in device.get("curated_attributes") or []
        if isinstance(a, dict) and a.get("attribute_id")
    }


def _tag_names(device: dict[str, Any]) -> set[str]:
    """The prefixes of the device's derived tags (`<tag_name>:<value>`)."""
    return {str(a.get("tag_name")) for a in _curated(device).values() if a.get("tag_name")}


def _user_tags(device: dict[str, Any]) -> list[str]:
    """Tags a user set: everything but derived `name:value` tags and empty entries."""
    return sorted({t for t in _tags(device) or [] if t.strip() and ":" not in t})


def _stored_tag_blockers(device_id: str, device: dict[str, Any]) -> list[str]:
    """Why this device's stored tags can't be sent back safely (generic text: the tags are in current)."""
    tags = _tags(device)
    if tags is None:
        return [f"device {device_id}: its stored tags are not a list, so they can't be kept as they are"]
    out = []
    prefixes = _tag_names(device)
    if any(":" in t and t.split(":", 1)[0] not in prefixes for t in tags):
        out.append(
            f"device {device_id} has a tag that looks derived (name:value) but matches none of its "
            "attributes: ZTB may drop it when the user tags are replaced (see current)"
        )
    user = [t for t in tags if t.strip() and ":" not in t]
    if any("," in t for t in user):
        out.append(
            f"device {device_id} has a stored tag containing a comma: sending its tags back would split it "
            "into two tags (see current)"
        )
    if any(t != t.strip().lower() or has_hidden_characters(t) for t in user):
        out.append(
            f"device {device_id} has a stored tag that isn't trimmed and lowercase (or has hidden "
            "characters): it can't be matched or kept exactly; fix it in the ZTB admin UI (see current)"
        )
    return out


def _summary(device: dict[str, Any] | None, device_id: str) -> dict[str, Any]:
    if device is None:
        return {"device_id": device_id, "found": False}
    network = device.get("network_information") or {}
    location = device.get("location_information") or {}
    tags = _tags(device)
    out = {
        "device_id": device.get("device_id"),
        "device_name": network.get("device_name"),
        "network_name": network.get("network_name"),
        "location_name": location.get("location_name"),
    }
    if tags is None:
        out["stored_tags"] = (device.get("device_base_attributes") or {}).get("tags")
    else:
        out["user_tags"] = _user_tags(device)
        out["derived_tags"] = sorted(t for t in tags if ":" in t)
        odd = [t for t in tags if ":" not in t and (t != t.strip().lower() or "," in t)]
        if odd:
            out["unusual_tags"] = odd
    return out


# ---- device groups --------------------------------------------------------------------------------


def _norm(name: Any) -> str:
    text = str(name or "").strip().lower().replace("_", " ").replace("-", " ")
    return text[:-1] if text.endswith("s") else text


def _conditions(group: dict[str, Any]) -> list[tuple[str, str, str]]:
    """A device group's (attribute, value, operator) conditions, from its parallel lists."""
    attributes = group.get("member_attributes")
    if not isinstance(attributes, dict):
        return []
    names = attributes.get("device_attribute") or []
    values = attributes.get("attribute_value") or []
    operators = attributes.get("operator") or []
    out = []
    for i, name in enumerate(names if isinstance(names, list) else []):
        value = values[i] if isinstance(values, list) and i < len(values) else ""
        operator = operators[i] if isinstance(operators, list) and i < len(operators) else ""
        out.append((str(name), str(value or ""), str(operator or "")))
    return out


async def _all_groups(ctx: Context) -> tuple[list[dict[str, Any]], Check]:
    """Every group, from every page of the group list (device groups and their parents)."""
    fetched = await fetch_all(
        ctx,
        "/api/v2/groups",
        key="group_id",
        size_key="size",
        size=GROUP_PAGE_SIZE,
        max_pages=MAX_GROUP_PAGES,
    )
    groups = [g for g in fetched.rows if isinstance(g, dict) and g.get("group_id") is not None]
    return groups, Check("group list complete", fetched.complete, True, fetched.reason)


def _matching(
    groups: list[dict[str, Any]], *, tags: set[str] = frozenset(), attributes: set[str] = frozenset()
) -> dict[Any, list[dict[str, str]]]:
    """group_id -> matching conditions, for every device group with a condition on one of `tags`
    (Tags = tag, compared trimmed and lowercased) or on one of the attribute names in `attributes`."""
    wanted_attributes = {_norm(a) for a in attributes}
    out: dict[Any, list[dict[str, str]]] = {}
    for group in groups:
        if group.get("type") != "device":
            continue
        reasons = []
        for name, value, operator in _conditions(group):
            if (_norm(name) == "tag" and value.strip().lower() in tags) or _norm(name) in wanted_attributes:
                reasons.append({"attribute": name, "operator": operator, "value": value})
        if reasons:
            out[group["group_id"]] = reasons
    return out


def _with_parents(
    groups: list[dict[str, Any]], matches: dict[Any, list[dict[str, str]]]
) -> tuple[list[dict[str, Any]], Check]:
    """The matched device groups plus every group they are nested in (parent_groups holds names),
    sorted by group_id. A parent that can't be found, a name used by several groups or nesting
    deeper than MAX_NESTING fails the check: "couldn't read" is never "not nested"."""
    by_id = {g["group_id"]: g for g in groups}
    by_name: dict[str, list[dict[str, Any]]] = {}
    for group in groups:
        by_name.setdefault(str(group.get("name")), []).append(group)
    entries: dict[Any, dict[str, Any]] = {}
    problems: list[str] = []
    queue = [(gid, 0) for gid in sorted(matches, key=str)]
    while queue:
        gid, depth = queue.pop(0)
        if gid in entries:
            continue
        group = by_id[gid]
        entry: dict[str, Any] = {"group_id": gid, "group_name": group.get("name"), "type": group.get("type")}
        if gid in matches:
            entry["matches"] = matches[gid]
        parent_ids = []
        for name in _parent_groups(group):
            found = by_name.get(name) or []
            if len(found) != 1:
                problems.append(
                    f"a parent of group {gid} is {'ambiguous' if found else 'not in the group list'}"
                )
                continue
            parent_ids.append(found[0]["group_id"])
            if depth + 1 > MAX_NESTING:
                problems.append(f"group nesting deeper than {MAX_NESTING} levels")
                continue
            queue.append((found[0]["group_id"], depth + 1))
        if parent_ids:
            entry["nested_in"] = sorted(parent_ids, key=str)
        entries[gid] = entry
    ordered = [entries[k] for k in sorted(entries, key=_id_key)]
    detail = "; ".join(dict.fromkeys(problems)) or None
    return ordered, Check("parent groups resolved", not problems, True, detail)


def _id_key(value: Any) -> tuple[int, Any]:
    return (0, value) if isinstance(value, int) else (1, str(value))


def _ref_key(ref: dict[str, Any]) -> tuple[str, tuple[int, Any]]:
    return (str(ref.get("policy_type")), _id_key(ref.get("policy_id")))


async def _affected(ctx: Context, entries: list[dict[str, Any]]) -> tuple[list[dict[str, Any]], list[Check]]:
    """The entries with the policies that reference each group (sorted), and whether those were read."""
    found = await gather(*(_referencing_policies(ctx, int(e["group_id"])) for e in entries))
    out, unread = [], []
    for entry, (refs, check) in zip(entries, found, strict=True):
        out.append({**entry, "policies": sorted(refs, key=_ref_key)})
        if not check.passed:
            unread.append(str(entry["group_id"]))
    checks = []
    if unread:
        checks.append(
            Check(
                "policies of affected groups read",
                False,
                True,
                f"not readable for group(s) {', '.join(unread)}",
            )
        )
    return out, checks


async def _groups_affected(
    ctx: Context, *, tags: set[str] = frozenset(), attributes: set[str] = frozenset(), active: bool
) -> tuple[list[dict[str, Any]], list[Check], list[Any]]:
    """(affected groups with parents and policies, checks, identity of the group state)."""
    groups, groups_check = await _all_groups(ctx)
    matches = _matching(groups, tags=tags, attributes=attributes) if active else {}
    entries, parents_check = _with_parents(groups, matches)
    affected, ref_checks = await _affected(ctx, entries)
    identity = [
        sorted(((g["group_id"], _conditions(g)) for g in groups if g.get("type") == "device"), key=str),
        [(a["group_id"], a.get("nested_in"), a["policies"]) for a in affected],
    ]
    return affected, [groups_check, parents_check, *ref_checks], identity


def _group_warnings(affected: list[dict[str, Any]]) -> list[str]:
    """Generic text only: which groups and policies, by name, is in `dependencies`."""
    if not affected:
        return []
    direct = sum(1 for a in affected if "matches" in a)
    parents = len(affected) - direct
    policies = {(p.get("policy_type"), p.get("policy_id")) for a in affected for p in a["policies"]}
    text = f"{direct} device group(s) match the changed tags or attributes and can gain or lose devices"
    if parents:
        text += f", which changes {parents} group(s) they are nested in"
    if policies:
        text += f"; {len(policies)} policy(ies) use these groups"
    else:
        text += "; no policy uses these groups today"
    return [
        text + " (see dependencies)",
        "ZTB recomputes device group membership itself; the API doesn't show when",
    ]


# ---- attributes -----------------------------------------------------------------------------------


async def _known_values(ctx: Context, field: str) -> list[str] | None:
    """The values the tenant's devices have for `field`, or None if they couldn't be read."""
    section = await api_get_section(
        ctx, f"/api/v3/device/filters/{seg(field)}/values", {"limit": 200, "page": 0}
    )
    values = (
        ((section.body or {}).get("result") or {}).get("values") if section.availability == "ok" else None
    )
    return [str(v) for v in values] if isinstance(values, list) else None


def _attribute_values(changes: DeviceAttributesPatch) -> dict[str, str]:
    wanted = changes.model_dump(exclude_unset=True)
    nulls = sorted(k for k, v in wanted.items() if v is None)
    if nulls:
        raise ToolError(
            f"null is not a value here ({', '.join(nulls)}): omit a field to keep it. ZTB can't clear an "
            "attribute through the API"
        )
    hidden = sorted(k for k, v in wanted.items() if has_hidden_characters(v))
    if hidden:
        raise ToolError(f"Invisible or control characters are not allowed ({', '.join(hidden)})")
    values = {k: v.strip() for k, v in wanted.items()}
    empty = sorted(k for k, v in values.items() if not v)
    if empty:
        raise ToolError(f"Empty values are not allowed ({', '.join(empty)}): ZTB can't clear an attribute")
    if not values:
        raise ToolError("Nothing to change: set at least one attribute in changes")
    return values


async def _plan_update_device_attributes(
    ctx: Context, device_id: str, changes: DeviceAttributesPatch
) -> Plan:
    values = _attribute_values(changes)
    device = await _device(ctx, device_id)
    if device is None:
        raise ToolError(f"Device {device_id} not found. {DEVICE_HINT}")
    curated = _curated(device)
    tags = _tags(device)
    blockers: list[str] = []
    warnings: list[str] = []
    diff: list[dict[str, Any]] = []
    body_items: list[dict[str, Any]] = []
    expected: dict[str, tuple[str, str]] = {}  # attribute_id -> (before, after)
    derived: set[str] = set()
    old_tags: set[str] = set()
    names: set[str] = set()
    similar: dict[str, list[str]] = {}
    if tags is None:
        blockers.append("the device's stored tags are not a list, so the derived tag change can't be shown")
    for field_name, value in values.items():
        attribute_id = ATTRIBUTE_IDS[field_name]
        attribute = curated.get(attribute_id)
        if attribute is None:
            blockers.append(f"{field_name}: the device has no such attribute")
            continue
        if attribute.get("disallow_edit"):
            blockers.append(f"{field_name}: ZTB doesn't allow editing this attribute")
            continue
        before = str(attribute.get("value") or "")
        if before == value:
            continue
        names |= {n for n in (str(attribute.get("display_name") or ""), attribute_id) if n}
        expected[attribute_id] = (before, value)
        body_items.append({"attribute_id": attribute_id, "value": value})
        diff.append({"field": field_name, "before": before, "after": value})
        if not before:
            warnings.append(
                f"{field_name} is empty today: once set, it can't be emptied again through the ZTB API "
                "(only changed to another value)"
            )
        tag_name = str(attribute.get("tag_name") or "")
        if tag_name:
            replaced = sorted(t for t in tags or [] if t.startswith(f"{tag_name}:"))
            new_tag = f"{tag_name}:{value.lower()}"
            derived.add(new_tag)
            old_tags |= set(replaced)
            diff.append(
                {"field": f"derived tag ({tag_name})", "before": replaced or None, "after": [new_tag]}
            )
        known_field = KNOWN_VALUES_FIELD.get(attribute_id)
        if known_field:
            known = await _known_values(ctx, known_field)
            if known is not None and value not in known:
                close = sorted(k for k in known if k.lower() == value.lower())
                warning = f"{field_name}: no device has this value today"
                if close:
                    similar[field_name] = close
                    warning += "; a value differing only in case exists (see current.similar_values)"
                warnings.append(warning)
    if body_items:
        warnings.append(
            "ZTB probably marks a set attribute as set by a user, so discovery may stop updating it "
            "(suspected; the API doesn't show it)"
        )
    affected, checks, group_identity = await _groups_affected(
        ctx, tags=old_tags | derived, attributes=names, active=bool(body_items)
    )
    warnings += _group_warnings(affected)

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh = await _device(ctx, device_id)
        if fresh is None:
            return readback("unknown", read_back="device not found")
        now = {k: str(v.get("value") or "") for k, v in _curated(fresh).items()}
        states = [
            "done" if now.get(a) == after else "before" if now.get(a) == before else "other"
            for a, (before, after) in expected.items()
        ]
        evidence = {"derived_tags": sorted(t for t in _tags(fresh) or [] if ":" in t)}
        if states and all(s == "done" for s in states):
            return readback("verified", **evidence)
        if states and all(s == "before" for s in states):
            return readback("failed", **evidence)
        return readback("unknown", **evidence)

    editable = {k: v.get("value") for k, v in curated.items() if not v.get("disallow_edit")}
    current = _summary(device, device_id) | {
        "attributes": {str(curated[a].get("display_name") or a): curated[a].get("value") for a in editable}
    }
    if similar:
        current["similar_values"] = similar
    return Plan(
        tool="ztb_update_device_attributes",
        action=f"change {len(body_items)} attribute(s) of device {device_id}",
        method="POST",
        path=f"/api/v3/device/details/{seg(device_id)}",
        body={"curated_attributes": body_items},
        current=current,
        identity={"attributes": editable, "tags": sorted(tags or []), "groups": group_identity},
        targets=[device_id],
        tenant_ref=await tenant_of(ctx),
        diff=tuple(diff),
        blockers=tuple(blockers),
        checks=tuple(checks),
        warnings=tuple(warnings),
        dependencies=tuple(affected),
        no_change=not blockers and not body_items,
        safe_to_repeat=True,  # sets absolute values: sending it twice is the same
        ok_may_be_ignored=True,  # a 200 with nothing stored is an error, not "accepted"
        verify=verify,
        verify_with={"tool": "ztb_get_device", "arguments": {"device_id": device_id}},
        recovery=(
            "Set the previous values again with ztb_update_device_attributes (diff.before); an "
            "attribute that was empty can't be emptied again.",
        ),
    )


# ---- tags ---------------------------------------------------------------------------------------


def _normalize_tags(tags: list[str]) -> list[str]:
    """Tags as ZTB stores them (trimmed, lowercased), de-duplicated in order."""
    out: list[str] = []
    for tag in tags:
        text = tag.strip().lower()
        if not text:
            raise ToolError("Empty tags are not allowed")
        if has_hidden_characters(tag):
            raise ToolError("Tags can't contain invisible or control characters (zero-width, bidi controls)")
        if ":" in text:
            raise ToolError(
                "'name:value' tags are derived by ZTB from device attributes and can't be set or removed "
                "as tags; change the attribute with ztb_update_device_attributes instead"
            )
        if text not in out:
            out.append(text)
    return out


def _error_rows(response: Any) -> dict[str, Any] | None:
    """device_id -> ZTB's message for every row the bulk tag PUT reported as an error (None if the
    response has no per-device rows)."""
    rows = response.get("result") if isinstance(response, dict) else None
    if not isinstance(rows, list):
        return None
    return {
        str(r.get("device_id")).lower(): r.get("message")
        for r in rows
        if isinstance(r, dict) and r.get("is_error") is True
    }


async def _plan_tags(ctx: Context, tool: str, device_ids: list[str], tags: list[str], *, add: bool) -> Plan:
    ids = check_ids([d.lower() for d in device_ids], "device")
    wanted = _normalize_tags(tags)
    devices = dict(zip(ids, await gather(*(_device(ctx, d) for d in ids)), strict=True))
    blockers: list[str] = []
    warnings: list[str] = []
    diff: list[dict[str, Any]] = []
    body_rows: list[dict[str, Any]] = []
    expected: dict[str, tuple[list[str], list[str]]] = {}
    unknown = [d for d, dev in devices.items() if dev is None]
    if unknown:
        blockers.append(f"device(s) not found: {', '.join(unknown)}. {DEVICE_HINT}")
    empty_tags = 0
    for device_id, device in devices.items():
        if device is None:
            continue
        problems = _stored_tag_blockers(device_id, device)
        if problems:
            blockers += problems
            continue
        if any(not t.strip() for t in _tags(device) or []):
            empty_tags += 1
        before = _user_tags(device)
        if add:
            after = sorted(set(before) | set(wanted))
        else:
            after = sorted(set(before) - set(wanted))
        if after == before:
            continue
        expected[device_id] = (before, after)
        body_rows.append({"device_id": device_id, "Tags": ",".join(after)})
        added, removed = sorted(set(after) - set(before)), sorted(set(before) - set(after))
        if added:
            diff.append({"field": f"tags added ({device_id})", "before": None, "after": added})
        if removed:
            diff.append({"field": f"tags removed ({device_id})", "before": removed, "after": None})
    if empty_tags:
        warnings.append(f"{empty_tags} device(s) have an empty tag; replacing their tags drops it")
    if not add and devices and not unknown and not blockers:
        held = {t for d in devices.values() if d is not None for t in _user_tags(d)}
        absent = sum(1 for t in wanted if t not in held)
        if absent:
            warnings.append(f"{absent} of the tag(s) to remove are on none of the listed devices")
    affected, checks, group_identity = await _groups_affected(ctx, tags=set(wanted), active=bool(body_rows))
    warnings += _group_warnings(affected)

    async def verify(ctx: Context, plan: Plan, response: Any = None) -> Any:
        errors = _error_rows(response) or {}
        fresh = await gather(*(_device(ctx, d) for d in expected))
        results = []
        for (device_id, (before, after)), device in zip(expected.items(), fresh, strict=True):
            now = _user_tags(device) if device is not None else None
            phase = "verified" if now == after else "failed" if now == before else "unknown"
            entry: dict[str, Any] = {"device_id": device_id, "phase": phase, "user_tags": now}
            if device_id in errors:
                entry["ztb_error"] = True
                entry["ztb_message"] = errors[device_id]  # API text, a JSON value only
            results.append(entry)
        phases = [r["phase"] for r in results]
        evidence = {
            "devices": len(results),
            "verified": phases.count("verified"),
            "not_applied": phases.count("failed"),
            "ztb_errors": sum(1 for r in results if r.get("ztb_error")),
        }
        message = None
        if evidence["ztb_errors"]:
            message = f"ZTB reported an error for {evidence['ztb_errors']} device(s): see results"
        if set(phases) == {"verified"}:
            phase = "verified"
        elif set(phases) == {"failed"}:
            phase = "failed"
        elif "verified" in phases:
            phase = "partial"
        else:
            phase = "unknown"
        return replace(readback(phase, results=results, **evidence), message=message)

    changed = len(body_rows)
    return Plan(
        tool=tool,
        action=f"{'add' if add else 'remove'} {len(wanted)} tag(s) {'to' if add else 'from'} "
        f"{changed} device(s)",
        method="PUT",
        path="/api/v2/devices/tags",
        body={"result": body_rows},
        current=[_summary(devices[d], d) for d in ids],
        identity={
            "tags": wanted,
            "devices": [(d, sorted(_tags(dev) or []) if dev else None) for d, dev in devices.items()],
            "groups": group_identity,
        },
        targets=ids,
        tenant_ref=await tenant_of(ctx),
        diff=tuple(diff),
        blockers=tuple(blockers),
        checks=tuple(checks),
        warnings=tuple(warnings),
        dependencies=tuple(affected),
        no_change=not blockers and not body_rows,
        show_body=False,  # the diff shows each device's added and removed tags
        preview_fields=DEVICE_PREVIEW,
        safe_to_repeat=True,  # each device's complete user tag list: sending it twice is the same
        ok_may_be_ignored=True,  # a 200 can carry per-device errors: nothing applied is an error
        verify=verify,
        verify_with={"tool": "ztb_get_device", "arguments": {"device_id": ids[0]}},
        recovery=(
            f"Undo with {'ztb_untag_devices' if add else 'ztb_tag_devices'}, same device IDs and tags.",
        ),
    )


async def _plan_tag_devices(ctx: Context, device_ids: list[str], tags: list[str]) -> Plan:
    return await _plan_tags(ctx, "ztb_tag_devices", device_ids, tags, add=True)


async def _plan_untag_devices(ctx: Context, device_ids: list[str], tags: list[str]) -> Plan:
    return await _plan_tags(ctx, "ztb_untag_devices", device_ids, tags, add=False)


# ---- tools ----------------------------------------------------------------------------------------


def register(mcp: MCPServer, options: WriteOptions) -> None:
    tool, confirmation = options.tool, options.confirmation_for

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_update_device_attributes(
        ctx: Context,
        device_id: DeviceId,
        changes: Annotated[
            DeviceAttributesPatch,
            Field(description="Attributes to set; omitted ones stay as they are"),
        ],
        plan: Annotated[Plan, Resolve(_plan_update_device_attributes)],
        answer: confirmation(_plan_update_device_attributes),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Correct a discovered device's attributes: manufacturer, model, category, device_type,
        operating_system or domain. Only the attributes you set change. ZTB also replaces the
        attribute's derived tag (e.g. category:computers), so device groups that match the attribute
        or that tag, the groups they are nested in, and the policies using them can change: the
        preview lists them in dependencies. Attributes can't be cleared (ZTB leaves the old derived
        tag behind), and ZTB probably stops updating a set attribute from discovery. Asks the user
        to confirm. ID from ztb_list_devices; current values from ztb_get_device."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=False, idempotent=True)
    async def ztb_tag_devices(
        ctx: Context,
        device_ids: DeviceIds,
        tags: Tags,
        plan: Annotated[Plan, Resolve(_plan_tag_devices)],
        answer: confirmation(_plan_tag_devices),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Add user tags to up to 100 devices; tags a device already has are kept. Dynamic device
        groups that match a tag (and the groups they are nested in, and the policies using them)
        pick the devices up: the preview lists them in dependencies. Devices that already have every
        tag are left out; an unknown device ID stops the call. Asks the user to confirm. IDs from
        ztb_list_devices."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)

    @tool(mcp, TOOLS, destructive=True, idempotent=True)
    async def ztb_untag_devices(
        ctx: Context,
        device_ids: DeviceIds,
        tags: Tags,
        plan: Annotated[Plan, Resolve(_plan_untag_devices)],
        answer: confirmation(_plan_untag_devices),
        dry_run: DryRun = False,
        expected_plan_id: ExpectedPlanId = None,
    ) -> WriteResult:
        """Remove user tags from up to 100 devices; their other tags are kept. Devices leave dynamic
        device groups that match a removed tag (the preview lists those groups, their parent groups
        and their policies). Derived name:value tags can't be removed (change the attribute
        instead). Devices without the tags are left out; an unknown device ID stops the call. Asks
        the user to confirm."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)
