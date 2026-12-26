"""Helpers shared by the configuration, group and policy write modules (not a write module itself).

- `readback()` builds a Plan.verify result that says what a fresh read showed: `persisted` (the
  stored object has the new values) and `deployment`, which the ZTB API does not expose.
- `get_or_status()` tells "absent" (404) and "not readable through the API" (406) apart from other
  errors, which plan functions need to turn into blockers rather than tool errors.
- Validators for server lists (IP addresses or host names), MAC addresses and short labels.

No `from __future__ import annotations` (see _guard.py).
"""

import ipaddress
import re
from typing import Any

from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from pydantic import BaseModel

from ...client import ZTBError
from .._common import get_client
from ._guard import Verification

DEPLOYMENT = "not observable via the ZTB API"
NAME_PATTERN = r"^[A-Za-z0-9 _.-]{1,64}$"
# Free text (descriptions): no control characters, which could hide content in prompts.
TEXT_PATTERN = r"^[^\x00-\x1f\x7f]*$"
_HOSTNAME = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$")
_MAC = re.compile(r"^([0-9a-f]{2}[:-]){5}[0-9a-f]{2}$", re.IGNORECASE)


def readback(
    phase: str,
    *,
    results: list[dict[str, Any]] | None = None,
    created_ids: list[Any] | None = None,
    **evidence: Any,
) -> Verification:
    """A read-back result. `persisted` is true only when the fresh read shows the requested state
    (None when it could not tell); whether the gateways run the change is never observable.
    `created_ids` names the objects a create made (the result's `created_ids`)."""
    persisted: bool | None
    if phase == "verified":
        persisted = True
    elif phase == "failed":
        persisted = False
    else:
        persisted = None
    return Verification(
        phase,  # type: ignore[arg-type]
        {"persisted": persisted, "deployment": DEPLOYMENT, **evidence},
        results,
        created_ids,
    )


async def get_or_status(
    ctx: Context, path: str, params: dict[str, Any] | None = None, *, hint: str = ""
) -> tuple[Any, int | None]:
    """(body, None) on success, (None, 404 or 406) for an absent or unreadable object; any other
    API error becomes a ToolError (nothing is planned on a failed read)."""
    try:
        return await get_client(ctx).get(path, params), None
    except ZTBError as exc:
        if exc.status in (404, 406):
            return None, exc.status
        message = str(exc)
        if hint and exc.status == 400:
            message += f". {hint}"
        raise ToolError(message) from exc


def result_of(body: Any) -> Any:
    """The `result` of an envelope (or the body itself if it has none)."""
    if isinstance(body, dict) and "result" in body:
        return body["result"]
    return body


def constructed(model: type[BaseModel], values: dict[str, Any]) -> BaseModel:
    """A Patch instance whose set fields are exactly `values` (already validated by the caller):
    used to hand server-side converted values (e.g. "any" -> 0) to merge_update."""
    return model.model_construct(_fields_set=set(values), **values)


# ---- validators ---------------------------------------------------------------------------------


def ip_address(value: str) -> str:
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ToolError(f"{value!r} is not a valid IP address") from exc


def server_address(value: str) -> str:
    """An IP address or a host name (normalized: IPs canonical, host names lowercase)."""
    text = value.strip()
    try:
        return str(ipaddress.ip_address(text))
    except ValueError:
        pass
    if _HOSTNAME.match(text) and not text.replace(".", "").isdigit():
        return text.lower().rstrip(".")
    raise ToolError(f"{value!r} is not a valid IP address or host name")


def unique_servers(values: list[str], *, what: str, ips_only: bool = False) -> list[str]:
    """Validated, normalized servers in the given order; duplicates are an error (order matters)."""
    out: list[str] = []
    for value in values:
        server = ip_address(value) if ips_only else server_address(value)
        if server in out:
            raise ToolError(f"{what}: {server} is listed twice")
        out.append(server)
    if not out:
        raise ToolError(f"Give at least one {what} entry")
    return out


def mac_address(value: str) -> str:
    """Lowercase, colon-separated (aa:bb:cc:dd:ee:ff)."""
    text = value.strip()
    if not _MAC.match(text):
        raise ToolError(f"{value!r} is not a valid MAC address (use aa:bb:cc:dd:ee:ff)")
    return text.lower().replace("-", ":")


def split_list(value: Any) -> list[str]:
    """A stored server list: "a,b" (ZTB's comma-separated strings) or a list; empties dropped."""
    if value is None:
        return []
    if isinstance(value, list):
        parts = [str(v) for v in value]
    else:
        parts = str(value).split(",")
    return [p.strip() for p in parts if p is not None and p.strip()]
