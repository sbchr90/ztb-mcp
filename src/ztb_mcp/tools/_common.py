"""Helpers shared by all tool modules."""

from __future__ import annotations

import asyncio
import json
from collections import OrderedDict
from collections.abc import Awaitable, Callable, Hashable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from urllib.parse import quote

from mcp.server.mcpserver import Context
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import ToolAnnotations
from pydantic import Field

from ..client import ZTBClient, ZTBError
from ..shaping import DEFAULT_LIMIT, MAX_LIMIT, extract_rows

# Every v1 tool only reads data from the ZTB API.
READ_ONLY = ToolAnnotations(read_only_hint=True, idempotent_hint=True, open_world_hint=True)

# ---- reusable parameter types (the descriptions are what the LLM sees) -----------------------

UUID_PATTERN = r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"

SiteId = Annotated[str, Field(pattern=UUID_PATTERN, description="Site ID (UUID), from ztb_list_sites")]
OptSiteId = Annotated[
    str | None, Field(pattern=UUID_PATTERN, description="Only this site (site ID UUID, from ztb_list_sites)")
]
GatewayId = Annotated[
    str, Field(pattern=UUID_PATTERN, description="Gateway ID (UUID), from ztb_list_gateways")
]
ClusterId = Annotated[
    int,
    Field(ge=1, description="Cluster ID (integer), from ztb_list_sites, ztb_get_site or ztb_list_gateways"),
]
Page = Annotated[int, Field(ge=1, description="Page number, starting at 1")]
Limit = Annotated[int, Field(ge=1, le=MAX_LIMIT, description=f"Results per page (max {MAX_LIMIT})")]
DEFAULT_PAGE = 1
DEFAULT_PAGE_SIZE = DEFAULT_LIMIT


@dataclass
class AppContext:
    """State created once at server startup (see server.lifespan) and shared by all tools."""

    client: ZTBClient


def get_client(ctx: Context) -> ZTBClient:
    app: AppContext = ctx.request_context.lifespan_context
    return app.client


def seg(value: object) -> str:
    """Encode a value for use as one URL path segment, so it can't add path components.

    "." and ".." are rejected: quote() leaves dots alone, and the URL layer would resolve them,
    turning "/groups/.." into a request on the parent path.
    """
    text = str(value)
    if text.strip(".") == "" and text:
        raise ToolError(f"{text!r} is not a valid ID")
    return quote(text, safe="")


def _tool_error(exc: ZTBError, hint: str) -> ToolError:
    message = str(exc)
    if exc.status in (400, 404) and hint:
        message += f". {hint}"
    return ToolError(message)


async def api_get(ctx: Context, path: str, params: dict[str, Any] | None = None, *, hint: str = "") -> Any:
    """GET from the ZTB API, turning API failures into MCP tool errors the LLM can act on."""
    try:
        return await get_client(ctx).get(path, params)
    except ZTBError as exc:
        raise _tool_error(exc, hint) from exc


def _not_configured(exc: ZTBError) -> bool:
    return exc.status == 404 or (exc.status == 400 and "no " in exc.message.lower())


async def api_get_optional(ctx: Context, path: str, params: dict[str, Any] | None = None) -> Any | None:
    """GET that returns None when ZTB reports the thing as absent or not configured.

    ZTB signals "nothing configured" inconsistently: HTTP 404, HTTP 400 ("No bgp config found"),
    or a 200 envelope with statusCode 204. Other errors still raise.
    """
    try:
        body = await get_client(ctx).get(path, params)
    except ZTBError as exc:
        if _not_configured(exc):
            return None
        raise _tool_error(exc, "") from exc
    if isinstance(body, dict) and body.get("statusCode") == 204:
        return None
    return body


# ---- sections of combined tools ---------------------------------------------------------------

Availability = Literal["ok", "empty", "not_configured", "unsupported", "unavailable"]
# Go's default router answer for a path that doesn't exist (an older controller, a missing feature).
# Any other 404 keeps meaning "not configured", as ZTB uses it for absent objects.
_NO_ROUTE = ("404 page not found",)


@dataclass
class Section:
    """One part of a combined tool's answer: the body plus whether it could be read."""

    body: Any
    availability: Availability
    error: str | None = None


async def api_get_section(ctx: Context, path: str, params: dict[str, Any] | None = None) -> Section:
    """GET one section of a combined tool. Never raises for API errors: one failing endpoint must
    not fail the whole tool. Availability:
    - not_configured: 200 envelope with statusCode 204, HTTP 400 "No ... found", or a 404 that names
      a missing object;
    - unsupported: the controller has no such route (HTTP 404 "page not found", 405, 501);
    - unavailable: any other error (the message is kept, without secrets, in `error`);
    - ok otherwise. Tools turn "ok" into "empty" when the section has no rows.
    """
    try:
        body = await get_client(ctx).get(path, params)
    except ZTBError as exc:
        message = exc.message.strip().lower()
        if exc.status in (405, 501) or (exc.status == 404 and message in _NO_ROUTE):
            return Section(None, "unsupported", str(exc)[:200])
        if _not_configured(exc):
            return Section(None, "not_configured")
        return Section(None, "unavailable", str(exc)[:200])
    if isinstance(body, dict) and body.get("statusCode") == 204:
        return Section(None, "not_configured")
    return Section(body, "ok")


def section_report(sections: dict[str, Section], empty: set[str] = frozenset()) -> dict[str, Any]:
    """Additive fields for a combined tool: {availability: {name: ...}, errors: {name: ...}}."""
    availability: dict[str, str] = {}
    errors: dict[str, str] = {}
    for name, section in sections.items():
        value = section.availability
        if value == "ok" and name in empty:
            value = "empty"
        availability[name] = value
        if section.error:
            errors[name] = section.error
    out: dict[str, Any] = {"availability": availability}
    if errors:
        out["errors"] = errors
    return out


async def gather(*calls: Awaitable[Any]) -> list[Any]:
    """Run independent API calls concurrently."""
    return list(await asyncio.gather(*calls))


def now_iso() -> str:
    """The server's current time, ISO 8601 UTC (the `retrieved_at` of a read)."""
    return datetime.now(UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


# ---- per-request memo -------------------------------------------------------------------------

_MEMO: OrderedDict[int, tuple[Any, dict[Hashable, asyncio.Future[Any]]]] = OrderedDict()
_MEMO_SIZE = 32


async def memoized(ctx: Context, key: Hashable, factory: Callable[[], Awaitable[Any]]) -> Any:
    """Run `factory` once per tool call (request) and key; later callers share the result."""
    request = ctx.request_context
    slot = _MEMO.get(id(request))
    if slot is None or slot[0] is not request:  # a new request (ids can be reused after GC)
        slot = (request, {})
        _MEMO[id(request)] = slot
        while len(_MEMO) > _MEMO_SIZE:
            _MEMO.popitem(last=False)
    futures = slot[1]
    if key not in futures:
        futures[key] = asyncio.ensure_future(factory())
    return await asyncio.shield(futures[key])


# ---- reading every page ---------------------------------------------------------------------

RowsOf = Callable[[Any], tuple[list[Any], int | None]]


@dataclass
class Fetched:
    """All rows of a paged endpoint, plus how sure we are that they are all of them.

    `complete` is False if paging stopped for any reason other than reaching the end:
    `reason` is "max_pages", "repeated_page" (the API ignored the page number), "conflicting_duplicate"
    (one key with two different records), or "count_mismatch" (fewer rows than the API's own count).
    """

    rows: list[Any]
    complete: bool
    pages: int
    reason: str | None = None
    count: int | None = None
    conflicts: list[Any] = field(default_factory=list)

    def meta(self) -> dict[str, Any]:
        out: dict[str, Any] = {"complete": self.complete, "pages": self.pages}
        if self.reason:
            out["reason"] = self.reason
        return out


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, default=str)


async def fetch_all(
    ctx: Context,
    path: str,
    params: dict[str, Any] | None = None,
    *,
    key: str = "id",
    page_key: str = "page",
    size_key: str = "limit",
    size: int = MAX_LIMIT,
    max_pages: int = 50,
    rows_of: RowsOf = extract_rows,
    until: Callable[[list[Any]], bool] | None = None,
    hint: str = "",
) -> Fetched:
    """Read every page of a 0-based paged endpoint (`page_key`, page size `size_key`).

    Stops at a short page, at the API's count, or when `until(rows so far)` is true. Detects pages
    the API repeats (it ignored the page number) and rows that appear twice with different content.
    Exact duplicates (a row that moved across a page boundary while paging) are kept once.
    """
    rows: list[Any] = []
    seen: dict[Any, str] = {}
    conflicts: list[Any] = []
    previous_keys: list[Any] | None = None
    count: int | None = None
    for page in range(max_pages):
        body = await api_get(ctx, path, {**(params or {}), page_key: page, size_key: size}, hint=hint)
        page_rows, page_count = rows_of(body)
        if page_count is not None:
            count = page_count
        page_keys = [r.get(key) for r in page_rows if isinstance(r, dict) and r.get(key) is not None]
        new = 0
        for row in page_rows:
            row_key = row.get(key) if isinstance(row, dict) else None
            if row_key is None:
                rows.append(row)
                new += 1
                continue
            text = _canonical(row)
            if row_key in seen:
                if seen[row_key] != text:
                    conflicts.append(row_key)
                continue
            seen[row_key] = text
            rows.append(row)
            new += 1
        pages = page + 1
        if conflicts:
            return Fetched(rows, False, pages, "conflicting_duplicate", count, conflicts)
        if page_rows and (page_keys == previous_keys or new == 0):
            return Fetched(rows, False, pages, "repeated_page", count)
        previous_keys = page_keys
        if until is not None and until(rows):
            return Fetched(rows, True, pages, None, count)
        if len(page_rows) < size or (count is not None and len(seen) >= count):
            if count is not None and len(rows) < count and len(page_rows) < size:
                return Fetched(rows, False, pages, "count_mismatch", count)
            return Fetched(rows, True, pages, None, count)
    return Fetched(rows, False, max_pages, "max_pages", count)


# ---- cluster -> site index --------------------------------------------------------------------


@dataclass
class ClusterIndex:
    """cluster_id -> site, built from every page of the site list.

    A cluster listed under two different sites is a conflict: it is left out of `sites` and named in
    `conflicts` (cluster_id -> the site IDs), so nobody silently picks one of them.
    """

    sites: dict[int, dict[str, Any]]
    complete: bool
    reason: str | None = None
    conflicts: dict[int, list[Any]] = field(default_factory=dict)
    site_rows: list[dict[str, Any]] = field(default_factory=list)

    def warnings(self) -> list[str]:
        out = []
        if not self.complete:
            out.append(f"the site index is incomplete ({self.reason}); some site names may be missing")
        for cid, site_ids in sorted(self.conflicts.items()):
            out.append(f"cluster {cid} is listed under {len(site_ids)} sites; its site is left unresolved")
        return out


async def _build_cluster_index(ctx: Context) -> ClusterIndex:
    fetched = await fetch_all(ctx, "/api/v2/Site/", key="id", size=MAX_LIMIT)
    sites: dict[int, dict[str, Any]] = {}
    owners: dict[int, list[Any]] = {}
    for site in fetched.rows:
        if not isinstance(site, dict):
            continue
        for cluster in site.get("clusters") or []:
            cid = cluster.get("cluster_id") if isinstance(cluster, dict) else None
            if cid is None:
                continue
            if site.get("id") not in owners.setdefault(cid, []):
                owners[cid].append(site.get("id"))
            sites.setdefault(
                cid,
                {
                    "site_id": site.get("id"),
                    "site_name": site.get("name"),
                    "gateway_type": site.get("gateway_type"),
                },
            )
    conflicts = {cid: ids for cid, ids in owners.items() if len(ids) > 1}
    for cid in conflicts:
        sites.pop(cid, None)
    return ClusterIndex(sites, fetched.complete, fetched.reason, conflicts, list(fetched.rows))


async def cluster_index(ctx: Context) -> ClusterIndex:
    """The complete cluster -> site index (read once per tool call)."""
    return await memoized(ctx, "cluster_index", lambda: _build_cluster_index(ctx))


async def cluster_sites(ctx: Context) -> dict[int, dict[str, Any]]:
    """Map cluster_id -> {site_id, site_name, gateway_type}. Gateways only carry a cluster_id.

    Clusters with conflicting sites are left out; use cluster_index() to see them.
    """
    return (await cluster_index(ctx)).sites


def require_one(**named: Any) -> tuple[str, Any]:
    """Exactly one of the given arguments must be set; returns (name, value)."""
    given = [(k, v) for k, v in named.items() if v not in (None, "")]
    if len(given) != 1:
        raise ToolError(f"Provide exactly one of: {', '.join(named)}")
    return given[0]
