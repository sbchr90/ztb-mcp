"""Read-modify-write updates (merge_update v2).

An update tool takes the target's ID plus a `changes: <Resource>Patch` model and, optionally,
`clear_fields: list[Literal[...]]`. Its plan function GETs the raw stored object and calls
`merge_update(raw, changes, contract, clear=...)`, which:
- uses only the fields the caller actually set (`exclude_unset`): omitted fields are untouched,
  explicit `false` and `0` are kept, and clearing a field needs `clear_fields` (an explicit null
  is rejected as ambiguous);
- merges nested objects deeply (lists are replaced as a whole);
- maps GET field names to the PUT body's names (`UpdateContract.get_names`), so for example a
  rule's `dst_zone_negate` is sent as `dst_zone_group_negate` (a stored secret the PUT must carry,
  such as a BGP `psk` sent as `password`, is not handled here: the plan adds it on the wire only,
  in Plan.finalize, so it never enters the diff or the plan hash);
- blocks the send if a body field the caller isn't changing is missing from the GET (a Go backend
  would reset it to its zero value), or if any value copied from the stored object, at any nesting
  depth, looks masked (`****`), because sending it back would overwrite the real value;
- returns the redacted field-level diff (nested objects and lists in it are redacted too), which is
  all the LLM sees (plans set show_body=False).

Patch models subclass `Patch` (extra="forbid"), so unknown keys inside `changes` are rejected.
No `from __future__ import annotations` (see _guard.py).
"""

import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from typing import Any

from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel, ConfigDict

from ...shaping import is_sensitive, redact

MASKED = re.compile(r"^(\*+|x{4,}|•+|<?(hidden|redacted|masked|encrypted)>?)$", re.IGNORECASE)
REDACTED = "<redacted>"


class Patch(BaseModel):
    """Base for `changes` models: typed, allowlisted fields; unknown keys are an error."""

    model_config = ConfigDict(extra="forbid")


@dataclass(frozen=True)
class UpdateContract:
    """How one update endpoint's PUT body relates to its GET record.

    `fields` are the PUT body's field names: the body is built from exactly these, so read-only
    GET fields (IDs, timestamps, running versions) are never sent back. `get_names` maps a PUT name
    to the GET name it is read from when they differ. `secret` fields are copied from the stored
    object and never set by a caller or shown. `clearable` maps a field to the value that clears it.
    `optional` fields may be missing from the GET without blocking (the API's default is fine).
    """

    fields: tuple[str, ...]
    get_names: Mapping[str, str] = field(default_factory=dict)
    secret: frozenset[str] = frozenset()
    clearable: Mapping[str, Any] = field(default_factory=dict)
    optional: frozenset[str] = frozenset()


@dataclass(frozen=True)
class Update:
    body: dict[str, Any]
    diff: tuple[dict[str, Any], ...]
    blockers: tuple[str, ...]

    @property
    def no_change(self) -> bool:
        return not self.diff


def is_masked(value: Any) -> bool:
    return isinstance(value, str) and bool(MASKED.match(value.strip()))


def deep_merge(base: Any, change: Any) -> Any:
    """`change` on top of `base`: dicts merge key by key, anything else is replaced."""
    if isinstance(base, dict) and isinstance(change, dict):
        out = dict(base)
        for key, value in change.items():
            out[key] = deep_merge(base.get(key), value)
        return out
    return change


def _shown(path: str, value: Any, secret: bool) -> Any:
    if secret or is_sensitive(path.rsplit(".", 1)[-1]):
        return REDACTED
    if isinstance(value, (dict, list)):
        return redact(value)  # a whole object or list in the diff: drop secrets nested inside it
    return value


def masked_paths(value: Any, path: str) -> list[str]:
    """Paths of every masked leaf in `value` (nested dicts and lists included)."""
    if isinstance(value, dict):
        return [p for k, v in value.items() for p in masked_paths(v, f"{path}.{k}")]
    if isinstance(value, list):
        return [p for i, v in enumerate(value) for p in masked_paths(v, f"{path}[{i}]")]
    return [path] if is_masked(value) else []


def field_diff(path: str, before: Any, after: Any, *, secret: bool = False) -> list[dict[str, Any]]:
    """Leaf-level differences between two values, as [{field, before, after}]."""
    if before == after:
        return []
    if isinstance(before, dict) and isinstance(after, dict):
        out = []
        for key in list(before) + [k for k in after if k not in before]:
            out += field_diff(f"{path}.{key}", before.get(key), after.get(key), secret=secret)
        return out
    return [{"field": path, "before": _shown(path, before, secret), "after": _shown(path, after, secret)}]


def _null_paths(value: Any, path: str = "") -> list[str]:
    if isinstance(value, dict):
        return [p for k, v in value.items() for p in _null_paths(v, f"{path}.{k}" if path else str(k))]
    return [path] if value is None else []


def merge_update(
    raw: Mapping[str, Any],
    changes: BaseModel | None,
    contract: UpdateContract,
    *,
    clear: tuple[str, ...] | list[str] = (),
) -> Update:
    """Build the PUT body from the raw stored object plus the caller's changes. See module doc."""
    patch = changes.model_dump(exclude_unset=True) if changes is not None else {}
    clear = tuple(dict.fromkeys(clear))
    nulls = _null_paths(patch)
    if nulls:
        raise ToolError(
            f"null is not a value here ({', '.join(nulls)}): omit a field to keep it, "
            "or name it in clear_fields"
        )
    if not patch and not clear:
        raise ToolError("Nothing to change: set at least one field (or name fields in clear_fields).")
    unknown = sorted(set(patch) - set(contract.fields))
    if unknown:
        raise ToolError(f"These fields can't be changed with this tool: {', '.join(unknown)}")
    secret_set = sorted(set(patch) & contract.secret)
    if secret_set:
        raise ToolError(f"Secrets are set in the ZTB admin UI, never through tools: {', '.join(secret_set)}")
    both = sorted(set(patch) & set(clear))
    if both:
        raise ToolError(f"A field can't be both changed and cleared: {', '.join(both)}")
    not_clearable = sorted(set(clear) - set(contract.clearable))
    if not_clearable:
        raise ToolError(f"These fields can't be cleared: {', '.join(not_clearable)}")

    body: dict[str, Any] = {}
    diff: list[dict[str, Any]] = []
    blockers: list[str] = []
    for name in contract.fields:
        source = contract.get_names.get(name, name)
        present = source in raw
        before = raw.get(source)
        touched = name in patch or name in clear
        if not touched:
            if not present:
                if name not in contract.optional:
                    blockers.append(
                        f"{name}: missing from the current object, and sending the update would reset it"
                    )
                continue
            for masked in masked_paths(before, name):
                blockers.append(
                    f"{masked}: the stored value is masked, and sending it back would overwrite it"
                )
            body[name] = before
            continue
        if name in clear:
            after = contract.clearable[name]
        else:
            after = deep_merge(before, patch[name])
            # Nested values the caller didn't set come from the stored object: a masked one there
            # would overwrite the real value. (A mask the caller typed in is their own value.)
            for masked in masked_paths(after, name):
                if masked not in masked_paths(patch[name], name):
                    blockers.append(
                        f"{masked}: the stored value is masked, and sending it back would overwrite it"
                    )
        body[name] = after
        diff += field_diff(name, before, after, secret=name in contract.secret)
    return Update(body, tuple(diff), tuple(blockers))
