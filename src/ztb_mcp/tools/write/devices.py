"""Device write tools: a discovered device's editable attributes, and its user tags.

Live-verified (lab writes 2026-12-27):
- `POST /api/v3/device/details/{id}` with `{curated_attributes: [{attribute_id, value}]}` changes only
  the named attributes (protection, quarantine, IP assignment and the other attributes stay as they
  were). An attribute with a `tag_name` also gets a *derived tag* `<tag_name>:<value, lowercased>`,
  which replaces every tag with that prefix. An empty value or `reset: true` empties the attribute
  but leaves its derived tag behind, and no tag endpoint removes it (reset doesn't bring the
  discovered value back either), so these tools never clear an attribute: an empty attribute that
  gets a value can't be emptied again.
- `PUT /api/v2/devices/tags` with `{result: [{device_id, Tags: "a,b"}]}` replaces each device's user
  tags. ZTB trims, lowercases, de-duplicates and sorts them, keeps the derived tags whatever is sent,
  and answers 200 with a per-device `{device_id, is_error, message}` (an unknown device is an error
  there). Tags are not objects: `GET /api/v2/devices/tags` lists what devices carry, and a tag no
  device has any more disappears from it, so there is nothing to create or delete.
- Dynamic device groups (`type: device`) select devices by `member_attributes.device_attribute` and
  `attribute_value` (e.g. `Tags` = a tag, `Operating System` = a value), and policies use them. So a
  tag or attribute change can move a device into or out of a policy's scope: every tool here asks
  for confirmation and names the device groups and policies involved. When ZTB recomputes the
  membership is not observable through the API.

Not offered: quarantine, protection (enforcement) or IP assignment changes, device delete, CSV
import, and the bulk `PATCH /api/v3/device`, which carries quarantine and protection in the same
body (all denylisted). No `from __future__ import annotations` (see _guard.py).
"""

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
from .groups import GROUP_PAGE_SIZE, MAX_GROUP_PAGES, _referencing_policies

GROUP = "devices"
TOOLS = ("ztb_update_device_attributes", "ztb_tag_devices", "ztb_untag_devices")

DEVICE_HINT = "Use ztb_list_devices to find valid device IDs"
MAX_TAGS = 20
MAX_TAG_CHARS = 64
MAX_VALUE_CHARS = 64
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
DEVICE_PREVIEW = ("device_id", "device_name", "network_name", "location_name", "user_tags")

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


def _tags(device: dict[str, Any]) -> list[str]:
    tags = (device.get("device_base_attributes") or {}).get("tags")
    return [str(t) for t in tags] if isinstance(tags, list) else []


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
    return sorted({t.strip() for t in _tags(device) if t.strip() and ":" not in t})


def _summary(device: dict[str, Any] | None, device_id: str) -> dict[str, Any]:
    if device is None:
        return {"device_id": device_id, "found": False}
    network = device.get("network_information") or {}
    location = device.get("location_information") or {}
    tags = _tags(device)
    return {
        "device_id": device.get("device_id"),
        "device_name": network.get("device_name"),
        "network_name": network.get("network_name"),
        "location_name": location.get("location_name"),
        "user_tags": _user_tags(device),
        "derived_tags": sorted(t for t in tags if ":" in t),
    }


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


async def _device_groups(ctx: Context) -> tuple[list[dict[str, Any]], Check]:
    """Every dynamic device group (type `device`), from every page of the group list."""
    fetched = await fetch_all(
        ctx,
        "/api/v2/groups",
        key="group_id",
        size_key="size",
        size=GROUP_PAGE_SIZE,
        max_pages=MAX_GROUP_PAGES,
    )
    groups = [g for g in fetched.rows if isinstance(g, dict) and g.get("type") == "device"]
    return groups, Check("group list complete", fetched.complete, True, fetched.reason)


def _matching(
    groups: list[dict[str, Any]], *, tags: set[str] = frozenset(), attributes: set[str] = frozenset()
) -> list[tuple[dict[str, Any], list[str]]]:
    """(group, why) for every device group with a condition on one of `tags` (Tags = tag, compared
    trimmed and lowercased) or on one of the attribute names in `attributes`."""
    wanted_attributes = {_norm(a) for a in attributes}
    out = []
    for group in groups:
        reasons = []
        for name, value, operator in _conditions(group):
            if _norm(name) == "tag" and value.strip().lower() in tags:
                reasons.append(
                    f"Tags = {value.strip().lower()}" + (f" (operator {operator})" if operator else "")
                )
            elif _norm(name) in wanted_attributes:
                reasons.append(f"{name} {operator or '='} {value}")
        if reasons:
            out.append((group, reasons))
    return out


async def _affected(
    ctx: Context, matches: list[tuple[dict[str, Any], list[str]]]
) -> tuple[list[dict[str, Any]], list[Check]]:
    """The affected device groups with the policies referencing each, and whether those were read."""
    found = await gather(*(_referencing_policies(ctx, int(g["group_id"])) for g, _ in matches))
    out, checks = [], []
    for (group, reasons), (refs, check) in zip(matches, found, strict=True):
        out.append(
            {
                "group_id": group.get("group_id"),
                "group_name": group.get("name"),
                "matches": reasons,
                "policies": refs,
            }
        )
        if not check.passed:
            checks.append(Check(f"policies of group {group.get('group_id')} read", False, True, check.detail))
    return out, checks


def _group_warnings(affected: list[dict[str, Any]], what: str) -> list[str]:
    out = []
    for group in affected:
        policies = group["policies"]
        used = (
            f"used by {len(policies)} policy(ies): "
            + ", ".join(sorted({str(p.get("name")) for p in policies if p.get("name")})[:10])
            if policies
            else "not used by any policy"
        )
        out.append(
            f"{what} can change the members of device group {group['group_name']!r} "
            f"(group_id {group['group_id']}, matches {'; '.join(group['matches'])}), {used}"
        )
    if affected:
        out.append("ZTB recomputes device group membership itself; the API doesn't show when")
    return out


def _group_identity(groups: list[dict[str, Any]], affected: list[dict[str, Any]]) -> list[Any]:
    return [
        sorted((g.get("group_id"), _conditions(g)) for g in groups),
        [(a["group_id"], a["policies"]) for a in affected],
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


async def _plan_update_device_attributes(
    ctx: Context, device_id: str, changes: DeviceAttributesPatch
) -> Plan:
    wanted = changes.model_dump(exclude_unset=True)
    nulls = sorted(k for k, v in wanted.items() if v is None)
    if nulls:
        raise ToolError(
            f"null is not a value here ({', '.join(nulls)}): omit a field to keep it. ZTB can't clear an "
            "attribute through the API"
        )
    values = {k: v.strip() for k, v in wanted.items()}
    empty = sorted(k for k, v in values.items() if not v)
    if empty:
        raise ToolError(f"Empty values are not allowed ({', '.join(empty)}): ZTB can't clear an attribute")
    if not values:
        raise ToolError("Nothing to change: set at least one attribute in changes")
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
    derived: dict[str, str] = {}  # tag_name -> new derived tag
    old_tags: set[str] = set()
    names: set[str] = set()
    for field_name, value in values.items():
        attribute_id = ATTRIBUTE_IDS[field_name]
        attribute = curated.get(attribute_id)
        if attribute is None:
            blockers.append(f"{field_name}: the device has no {attribute_id!r} attribute")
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
            replaced = sorted(t for t in tags if t.startswith(f"{tag_name}:"))
            new_tag = f"{tag_name}:{value.lower()}"
            derived[tag_name] = new_tag
            old_tags |= set(replaced)
            diff.append(
                {"field": f"derived tag ({tag_name})", "before": replaced or None, "after": [new_tag]}
            )
        known_field = KNOWN_VALUES_FIELD.get(attribute_id)
        if known_field:
            known = await _known_values(ctx, known_field)
            if known is not None and value not in known:
                close = [k for k in known if k.lower() == value.lower()]
                warnings.append(
                    f"{field_name} {value!r} is not a value any device has today"
                    + (f" (did you mean {close[0]!r}?)" if close else "")
                )
    groups, groups_check = await _device_groups(ctx)
    matches = _matching(groups, tags=old_tags | set(derived.values()), attributes=names) if body_items else []
    affected, ref_checks = await _affected(ctx, matches)
    warnings += _group_warnings(affected, "this change")

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh = await _device(ctx, device_id)
        if fresh is None:
            return readback("unknown", read_back="device not found")
        now = {k: str(v.get("value") or "") for k, v in _curated(fresh).items()}
        states = [
            "done" if now.get(a) == after else "before" if now.get(a) == before else "other"
            for a, (before, after) in expected.items()
        ]
        fresh_tags = _tags(fresh)
        evidence = {"derived_tags": sorted(t for t in fresh_tags if ":" in t)}
        if states and all(s == "done" for s in states):
            return readback("verified", **evidence)
        if states and all(s == "before" for s in states):
            return readback("failed", **evidence)
        return readback("unknown", **evidence)

    editable = {k: v.get("value") for k, v in curated.items() if not v.get("disallow_edit")}
    current = _summary(device, device_id) | {
        "attributes": {str(curated[a].get("display_name") or a): curated[a].get("value") for a in editable}
    }
    return Plan(
        tool="ztb_update_device_attributes",
        action=f"change {len(body_items)} attribute(s) of device {device_id}",
        method="POST",
        path=f"/api/v3/device/details/{seg(device_id)}",
        body={"curated_attributes": body_items},
        current=current,
        identity={"attributes": editable, "tags": sorted(tags), "groups": _group_identity(groups, affected)},
        targets=[device_id],
        tenant_ref=await tenant_of(ctx),
        diff=tuple(diff),
        blockers=tuple(blockers),
        checks=(groups_check, *ref_checks),
        warnings=tuple(warnings),
        dependencies=tuple(affected),
        no_change=not blockers and not body_items,
        safe_to_repeat=True,  # sets absolute values: sending it twice is the same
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
        if ":" in text:
            raise ToolError(
                f"{tag!r}: 'name:value' tags are derived by ZTB from device attributes and can't be set or "
                "removed as tags; change the attribute with ztb_update_device_attributes instead"
            )
        if text not in out:
            out.append(text)
    return out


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
    for device_id, device in devices.items():
        if device is None:
            continue
        stored = _tags(device)
        prefixes = _tag_names(device)
        unclear = [t for t in stored if ":" in t and t.split(":", 1)[0] not in prefixes]
        if unclear:
            blockers.append(
                f"device {device_id} has tag(s) {', '.join(repr(t) for t in unclear)} that look derived but "
                "match none of its attributes: ZTB may drop them when the user tags are replaced"
            )
            continue
        if any(not t.strip() for t in stored):
            warnings.append(f"device {device_id} has an empty tag; replacing its tags drops it")
        before = _user_tags(device)
        if add:
            after = sorted(set(before) | set(wanted))
        else:
            after = sorted(set(before) - set(wanted))
        if after == before:
            continue
        expected[device_id] = (before, after)
        body_rows.append({"device_id": device_id, "Tags": ",".join(after)})
        diff.append({"field": f"tags ({device_id})", "before": before, "after": after})
    if not add and devices and not unknown:
        absent = [t for t in wanted if not any(t in _user_tags(d) for d in devices.values() if d is not None)]
        if absent:
            warnings.append(f"no listed device has tag(s) {', '.join(absent)}")
    groups, groups_check = await _device_groups(ctx)
    affected, ref_checks = await _affected(ctx, _matching(groups, tags=set(wanted)) if body_rows else [])
    verb = "adding" if add else "removing"
    warnings += _group_warnings(affected, f"{verb} the tag(s)")

    async def verify(ctx: Context, plan: Plan) -> Any:
        fresh = await gather(*(_device(ctx, d) for d in expected))
        results = []
        for (device_id, (before, after)), device in zip(expected.items(), fresh, strict=True):
            now = _user_tags(device) if device is not None else None
            phase = "verified" if now == after else "failed" if now == before else "unknown"
            results.append({"device_id": device_id, "phase": phase, "user_tags": now})
        phases = {r["phase"] for r in results}
        if phases == {"verified"}:
            return readback("verified", results=results)
        if phases == {"failed"}:
            return readback("failed", results=results)
        return readback("partial" if "verified" in phases else "unknown", results=results)

    changed = len(body_rows)
    return Plan(
        tool=tool,
        action=f"{'add' if add else 'remove'} tag(s) {', '.join(wanted)} "
        f"{'to' if add else 'from'} {changed} device(s)",
        method="PUT",
        path="/api/v2/devices/tags",
        body={"result": body_rows},
        current=[_summary(devices[d], d) for d in ids],
        identity={
            "devices": [(d, sorted(_tags(dev)) if dev else None) for d, dev in devices.items()],
            "groups": _group_identity(groups, affected),
        },
        targets=ids,
        tenant_ref=await tenant_of(ctx),
        diff=tuple(diff),
        blockers=tuple(blockers),
        checks=(groups_check, *ref_checks),
        warnings=tuple(warnings),
        dependencies=tuple(affected),
        no_change=not blockers and not body_rows,
        show_body=False,  # the diff shows each device's tags before and after
        preview_fields=DEVICE_PREVIEW,
        safe_to_repeat=True,  # each device's complete user tag list: sending it twice is the same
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
        or that tag, and the policies using them, can change: the preview lists them. Attributes
        can't be cleared (ZTB leaves the old derived tag behind). Asks the user to confirm. ID from
        ztb_list_devices; current values from ztb_get_device."""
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
        groups that match a tag (and so the policies using them) pick the devices up: the preview
        lists those groups and policies. Devices that already have every tag are left out; an unknown
        device ID stops the call. Asks the user to confirm. IDs from ztb_list_devices."""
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
        device groups that match a removed tag (the preview lists those groups and their policies).
        Derived name:value tags can't be removed (change the attribute instead). Devices without
        the tags are left out; an unknown device ID stops the call. Asks the user to confirm."""
        return await execute(ctx, options, plan, answer, dry_run, expected_plan_id)
