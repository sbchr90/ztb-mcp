"""Policy Recommender tools (suggested deny policies and allow/deny groups). Read-only:
approving, rejecting or snoozing recommendations will be write tools behind a flag."""

from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from pydantic import Field

from ..shaping import ListResult, clamp_limit, clean, list_result
from ._common import DEFAULT_PAGE, DEFAULT_PAGE_SIZE, READ_ONLY, Limit, OptSiteId, Page, api_get, gather, seg

RecStatus = Literal["pending", "approved", "pushed", "failed", "dismissed", "snoozed", "stale"]
RecId = Annotated[
    str, Field(pattern=r"^[A-Za-z0-9_-]{1,64}$", description="Recommendation ID, from the list tool")
]

POLICY_REC_FIELDS = (
    "id",
    "display_name",
    "rule_name",
    "status",
    "tier",
    "kind",
    "confidence",
    "service_name",
    "justification",
    "site_id",
    "src_group",
    "dst_group",
    "dst_port_group",
    "snooze_until",
    "created_at",
    "pushed_at",
)
GROUP_REC_FIELDS = (
    "id",
    "group_name",
    "group_type",
    "kind",
    "status",
    "service_name",
    "policy_count",
    "members",
    "ztb_ref",
    "created_at",
    "updated_at",
)
REC_HINT = "Use the matching ztb_list_*_recommendations tool to find valid IDs"


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_policy_recommendations(
        ctx: Context,
        status: Annotated[RecStatus | None, Field(description="Only recommendations in this status")] = None,
        tier: Annotated[
            Literal["risky", "deprecated"] | None, Field(description="risky or deprecated services/ports")
        ] = None,
        site_id: OptSiteId = None,
        service_name: Annotated[
            str | None, Field(description="Only recommendations for this service")
        ] = None,
        page: Page = DEFAULT_PAGE,
        limit: Limit = DEFAULT_PAGE_SIZE,
    ) -> ListResult:
        """List deny-policy recommendations from the ZTB Policy Recommender: which source group
        should be blocked from which destination/port group, why (justification, risky or
        deprecated service), confidence and status (pending, pushed, dismissed, ...)."""
        limit = clamp_limit(limit)
        body = await api_get(
            ctx,
            "/api/v3/recommendations/policies",
            {
                "status": status,
                "tier": tier,
                "site_id": site_id,
                "service_name": service_name,
                "offset": (page - 1) * limit,
                "limit": limit,
            },
        )
        return list_result(body, fields=POLICY_REC_FIELDS, page=page, limit=limit)

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_policy_recommendation(ctx: Context, recommendation_id: RecId) -> dict[str, Any]:
        """Get one deny-policy recommendation in full, including who approved or dismissed it and when."""
        body = await api_get(ctx, f"/api/v3/recommendations/policies/{seg(recommendation_id)}", hint=REC_HINT)
        return clean((body or {}).get("result") or {})

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_list_group_recommendations(
        ctx: Context,
        status: Annotated[RecStatus | None, Field(description="Only groups in this status")] = None,
        kind: Annotated[Literal["deny", "allow"] | None, Field(description="deny or allow groups")] = None,
        group_type: Annotated[
            Literal["device", "port"] | None, Field(description="device or port groups")
        ] = None,
        service_name: Annotated[str | None, Field(description="Only groups for this service")] = None,
        search: Annotated[str | None, Field(description="Case-insensitive text in the group name")] = None,
        churn_only: Annotated[
            bool, Field(description="Only groups with pending membership changes at some site")
        ] = False,
        page: Page = DEFAULT_PAGE,
        limit: Limit = DEFAULT_PAGE_SIZE,
    ) -> ListResult:
        """List recommended groups (device or port groups the Policy Recommender suggests) with
        kind (allow/deny), status, members and how many policies use them."""
        limit = clamp_limit(limit)
        body = await api_get(
            ctx,
            "/api/v3/recommendations/groups",
            {
                "status": status,
                "kind": kind,
                "group_type": group_type,
                "service_name": service_name,
                "search": search,
                "churn_only": "true" if churn_only else None,
                "offset": (page - 1) * limit,
                "limit": limit,
            },
        )
        return list_result(body, fields=GROUP_REC_FIELDS, page=page, limit=limit)

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_group_recommendation(ctx: Context, recommendation_id: RecId) -> dict[str, Any]:
        """Get one recommended group in full: members per site and the rules that reference it."""
        body = await api_get(ctx, f"/api/v3/recommendations/groups/{seg(recommendation_id)}", hint=REC_HINT)
        return clean((body or {}).get("result") or {})

    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_recommendation_metrics(
        ctx: Context,
        since: Annotated[
            str | None,
            Field(description="RFC 3339 timestamp; counts of acted-on recommendations start here"),
        ] = None,
    ) -> dict[str, Any]:
        """Get Policy Recommender counts: suggested policies and groups by status (pending,
        pushed, dismissed, ...), what has been acted on, and pending group membership changes."""
        metrics, summary = await gather(
            api_get(ctx, "/api/v3/recommendations/metrics", {"since": since}),
            api_get(ctx, "/api/v3/recommendations/groups/summary"),
        )
        return {
            "policies": ((metrics or {}).get("result") or {}).get("suggested"),
            "groups": ((metrics or {}).get("result") or {}).get("groups"),
            "acted": ((metrics or {}).get("result") or {}).get("acted"),
            "group_membership": clean(
                {k: v for k, v in ((summary or {}).get("result") or {}).items() if k != "by_status"}
            ),
        }
