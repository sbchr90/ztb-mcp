"""Alarm tools.

Live-verified values: tab is "active" or "acknowledged"; severity is critical, error,
warning or informational (other values are rejected); page is 0-based; page size is `size`.
"""

from collections import Counter
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from pydantic import Field

from ..shaping import ListResult, clamp_limit, list_result
from ._common import DEFAULT_PAGE, DEFAULT_PAGE_SIZE, READ_ONLY, Limit, OptSiteId, Page, api_get

Severity = Literal["critical", "error", "warning", "informational"]
AlarmState = Literal["active", "acknowledged"]

ALARM_FIELDS = (
    "alarm_id",
    "severity",
    "service",
    "description",
    "recommended_action",
    "status",
    "site_name",
    "site_id",
    "gateway_name",
    "gateway_id",
    "network_name",
    "createdAt",
    "action_taken_time",
    "action_taken_user",
)
SUMMARY_FETCH_SIZE = 1000  # one request covers typical tenants; the API accepts this page size
SEVERITY_ORDER = {"critical": 0, "error": 1, "warning": 2, "informational": 3}


def _alarm_rows(body: Any) -> tuple[list[dict[str, Any]], int | None]:
    result = (body or {}).get("result") or {}
    return result.get("alarms") or [], result.get("totalAlarmsCount")


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_alarms(
        ctx: Context,
        site_id: OptSiteId = None,
        severity: Annotated[Severity | None, Field(description="Only alarms of this severity")] = None,
        state: Annotated[AlarmState, Field(description="active (default) or acknowledged alarms")] = "active",
        search: Annotated[str | None, Field(description="Text to search for in the alarms")] = None,
        page: Page = DEFAULT_PAGE,
        limit: Limit = DEFAULT_PAGE_SIZE,
    ) -> ListResult:
        """List alarms, newest first: severity, service (e.g. Network, gateway, Kill Switch),
        description, recommended action, and the site, gateway and network they concern.

        For an overview of many alarms, call ztb_summarize_alarms first.
        """
        limit = clamp_limit(limit)
        body = await api_get(
            ctx,
            "/api/v2/alarm",
            {
                "tab": state,
                "siteId": site_id,
                "severity": severity,
                "search": search,
                "sort": "createdAt",
                "sortdir": "desc",
                "page": page - 1,  # 0-based in the API
                "size": limit,
            },
        )
        rows, count = _alarm_rows(body)
        return list_result(body, fields=ALARM_FIELDS, page=page, limit=limit, rows=rows, count=count)

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_summarize_alarms(
        ctx: Context,
        site_id: OptSiteId = None,
        state: Annotated[AlarmState, Field(description="active (default) or acknowledged alarms")] = "active",
    ) -> dict[str, Any]:
        """Count alarms by severity, service, site and gateway, and list the most frequent alarm
        descriptions. Use this before ztb_list_alarms to see where the problems are."""
        body = await api_get(
            ctx, "/api/v2/alarm", {"tab": state, "siteId": site_id, "page": 0, "size": SUMMARY_FETCH_SIZE}
        )
        rows, total = _alarm_rows(body)
        by_severity = Counter(r.get("severity") for r in rows)
        top_descriptions = Counter((r.get("severity"), r.get("service"), r.get("description")) for r in rows)
        return {
            "state": state,
            "total": total if total is not None else len(rows),
            "counted": len(rows),
            "by_severity": dict(sorted(by_severity.items(), key=lambda kv: SEVERITY_ORDER.get(kv[0], 9))),
            "by_service": dict(Counter(r.get("service") for r in rows).most_common()),
            "by_site": dict(Counter(r.get("site_name") or "(no site)" for r in rows).most_common()),
            "by_gateway": dict(
                Counter(r.get("gateway_name") for r in rows if r.get("gateway_name")).most_common(10)
            ),
            "most_frequent": [
                {"severity": sev, "service": svc, "description": desc, "count": n}
                for (sev, svc, desc), n in top_descriptions.most_common(10)
            ],
            "newest_at": max((r.get("createdAt") or "" for r in rows), default=None) or None,
        }
