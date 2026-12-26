"""Turn raw ZTB API responses into compact, secret-free tool results.

- `redact` removes credentials and tokens anywhere in a response.
- `extract_rows` finds the list of records and the total count in ZTB's varied envelopes.
- `pick` keeps only the fields a list tool should show.
- `list_result` builds the uniform output every list tool returns.
"""

from __future__ import annotations

import re
from typing import Any, NotRequired, TypedDict

DEFAULT_LIMIT = 50
MAX_LIMIT = 200

# Keys whose values must never reach the LLM: auth tokens echoed in envelopes (token,
# refresh_token, id_token, cluster_token), site secret_key, gateway activation links, VPN keys.
_SENSITIVE_KEY = re.compile(
    r"token|secret|passw(or)?d|api_?key|private_?key|activation_(link|code)|psk|pre_?shared|"
    r"wireguard.*key|credential",
    re.IGNORECASE,
)
# Exact keys that may carry presigned download links (gateway software images): a substring match
# on "url" would also drop harmless fields such as a speed test's server_url.
_SENSITIVE_EXACT = re.compile(r"^(url|image_url|download_url|signed_url|presigned_url)$", re.IGNORECASE)


def is_sensitive(key: str) -> bool:
    return bool(_SENSITIVE_KEY.search(key) or _SENSITIVE_EXACT.match(key))


def redact(value: Any) -> Any:
    """Recursively drop sensitive keys from dicts (and dicts inside lists)."""
    if isinstance(value, dict):
        return {k: redact(v) for k, v in value.items() if not is_sensitive(str(k))}
    if isinstance(value, list):
        return [redact(v) for v in value]
    return value


def extract_rows(body: Any) -> tuple[list[Any], int | None]:
    """Return (rows, total_count) from the envelope shapes ZTB uses.

    Handles {result: {rows, count}}, {result: [...], count|total}, {rows, count} and bare lists.
    """
    if isinstance(body, list):
        return body, len(body)
    if not isinstance(body, dict):
        return [], None
    result = body.get("result", body)
    count = None
    if isinstance(result, dict):
        rows = result.get("rows", result.get("data", []))
        count = result.get("count", result.get("total"))
    elif isinstance(result, list):
        rows = result
    else:
        rows = []
    if count is None:
        count = body.get("count", body.get("total"))
    return (rows if isinstance(rows, list) else []), (count if isinstance(count, int) else None)


def pick(item: Any, fields: tuple[str, ...]) -> Any:
    """Keep only `fields` (in that order) that are present and non-empty in `item`.

    Empty values (None, "", [], {}) are dropped: in list results they only cost tokens.
    """
    if not isinstance(item, dict):
        return item
    return {f: item[f] for f in fields if item.get(f) not in (None, "", [], {})}


_EMPTY = (None, "", [], {})


def compact(value: Any) -> Any:
    """Recursively drop empty values (None, "", [], {}), keeping False and 0."""
    if isinstance(value, dict):
        out = {k: compact(v) for k, v in value.items()}
        return {k: v for k, v in out.items() if v not in _EMPTY}
    if isinstance(value, list):
        return [v for v in (compact(x) for x in value) if v not in _EMPTY]
    return value


def clean(value: Any) -> Any:
    """Redact then compact: the standard treatment for full records returned by get tools."""
    return compact(redact(value))


def clamp_limit(limit: int) -> int:
    return max(1, min(limit, MAX_LIMIT))


class ListResult(TypedDict):
    items: list[dict[str, Any]]
    count: int | None
    page: int
    limit: int
    has_more: bool
    warnings: NotRequired[list[str]]


def list_result(
    body: Any,
    *,
    fields: tuple[str, ...],
    page: int,
    limit: int,
    rows: list[Any] | None = None,
    count: int | None = None,
) -> ListResult:
    """Uniform output for list tools: redacted, trimmed rows plus paging info.

    `page` is 1-based here, whatever the endpoint itself uses. Pass `rows`/`count` for
    envelopes `extract_rows` doesn't know.
    """
    if rows is None:
        rows, count = extract_rows(body)
    items = [compact(pick(redact(row), fields)) for row in rows]
    if count is not None:
        has_more = page * limit < count
    else:
        has_more = len(rows) >= limit
    return {"items": items, "count": count, "page": page, "limit": limit, "has_more": has_more}
