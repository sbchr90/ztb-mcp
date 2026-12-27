"""MCP resources: static, server-owned reference text.

Nothing here reads the ZTB API. Tenant data stays behind tools, which carry annotations and (for
writes) a confirmation; a resource has neither. The texts are built from fixed guidance and the
names and input schemas of the tools registered on this server.
"""

from collections.abc import Iterable

from mcp.server.mcpserver import MCPServer

from .tools.write import GROUPS

WRITE_SAFETY_URI = "ztb://guide/write-safety"
TOOL_MAP_URI = "ztb://guide/tool-map"
MARKDOWN = "text/markdown"

# Which read tools supply the value of an ID-like parameter. The consumers are not listed here:
# they come from the registered tools' input schemas when the resource is read.
ID_SOURCES: dict[str, tuple[tuple[str, ...], str]] = {
    "site_id": (("ztb_list_sites", "ztb_get_site"), "UUID; ztb_get_site also finds it by site_name"),
    "site_name": (("ztb_list_sites",), ""),
    "cluster_id": (("ztb_list_sites", "ztb_get_site", "ztb_list_gateways"), "integer"),
    "cluster_name": (("ztb_get_site",), "ztb_get_cluster needs it together with site_name"),
    "gateway_id": (("ztb_list_gateways", "ztb_get_site"), "UUID"),
    "gateway_name": (("ztb_list_gateways",), ""),
    "interface_name": (("ztb_list_gateway_interfaces",), "per gateway"),
    "interface_id": (("ztb_list_gateway_interfaces",), "the interface's `id`, per gateway"),
    "network_id": (("ztb_list_networks",), "the API's name for a VLAN"),
    "route_id": (("ztb_list_static_routes",), "the route's `id`"),
    "bgp_id": (("ztb_list_bgp_peers",), "empty for peers the API can't change"),
    "peer_id": (("ztb_list_bgp_peers",), "the synthetic `id`"),
    "target_version": (("ztb_list_gateway_releases", "ztb_get_upgrade_options"), "`version_number`"),
    "baseline": (("ztb_get_configuration_snapshot",), "the whole snapshot object"),
    "baseline_hash": (("ztb_get_configuration_snapshot",), "its `content_hash`"),
    "policy_id": (("ztb_list_group_policies",), ""),
    "ordered_policy_ids": (("ztb_list_group_policies",), "user policies, in the new order"),
    "before_policy_id": (("ztb_list_group_policies",), ""),
    "after_policy_id": (("ztb_list_group_policies",), ""),
    "rule_id": (("ztb_list_group_policy_rules",), ""),
    "group_id": (("ztb_list_groups", "ztb_find_groups_for_ip"), ""),
    "device_id": (("ztb_list_devices",), ""),
    "device_ids": (("ztb_list_devices",), "`device_id` values"),
    "ospf_id": (("ztb_get_routing_status",), "the `id` of a row in the cluster's OSPF section"),
    "device_ip": (("ztb_list_devices",), ""),
    "alarm_ids": (("ztb_list_alarms",), "`alarm_id` values"),
    "ids": (("ztb_list_compromised_devices",), "compromised-device IDs"),
    "recommendation_id": (
        ("ztb_list_policy_recommendations", "ztb_list_group_recommendations"),
        "from the list matching the tool: policy or group recommendations",
    ),
    "recommendation_ids": (("ztb_list_policy_recommendations",), ""),
    "dhcp_profile_id": (("ztb_get_cluster",), "a DHCP profile of the network's cluster"),
    "target_id": (
        ("ztb_list_sites", "ztb_list_networks"),
        "a site_id for scope=site, a network_id for scope=network",
    ),
    "expected_plan_id": ((), "the `plan_id` of a dry run of the same call; see ztb://guide/write-safety"),
}
# ID-like parameters whose value the caller chooses rather than looks up.
CHOSEN = frozenset({"vlan_id", "router_id", "local_router_id"})


def _id_like(name: str) -> bool:
    return name.endswith(("_id", "_ids")) or name == "ids"


def _code(names: Iterable[str]) -> str:
    return ", ".join(f"`{n}`" for n in names)


def tool_map(tools: list[tuple[str, list[str], bool]]) -> str:
    """Markdown: for each ID parameter, the tools that supply it and the registered tools that take it.

    `tools` is (name, input parameter names, read_only) per registered tool.
    """
    registered = {name for name, _params, _ro in tools}
    consumers: dict[str, list[str]] = {}
    for name, params, _ro in tools:
        for param in params:
            if param in ID_SOURCES or (_id_like(param) and param not in CHOSEN):
                consumers.setdefault(param, []).append(name)
    writes = sorted(name for name, _params, ro in tools if not ro)
    lines = [
        "# Where IDs come from",
        "",
        f"Generated from the {len(tools)} tools registered on this server "
        f"({len(tools) - len(writes)} read, {len(writes)} write). Look an ID up with the tool that",
        "supplies it instead of guessing. A site contains clusters, a cluster contains gateways;",
        "devices, groups and policies are scoped to a site.",
        "",
    ]
    for param in sorted(consumers):
        sources, note = ID_SOURCES.get(param, ((), ""))
        sources = tuple(s for s in sources if s in registered)
        if sources:
            lines.append(f"## `{param}`" + (f" ({note})" if note else ""))
            lines.append(f"- Get it from: {_code(sources)}")
        elif note:
            lines.append(f"## `{param}`")
            lines.append(f"- Get it from: {note}")
        else:
            lines.append(f"## `{param}`")
            lines.append("- Get it from: see the parameter description of the tools below")
        lines.append(f"- Used by: {_code(sorted(consumers[param]))}")
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def write_safety(enabled: set[str]) -> str:
    """Markdown: how the write tools are gated, plus which ones are enabled on this server."""
    if enabled:
        groups = []
        for group, tools in GROUPS.items():
            names = [t for t in tools if t in enabled]
            if names:
                groups.append(f"- `{group}`: {_code(names)}")
        status = "Write tools enabled on this server, by group:\n" + "\n".join(groups)
    else:
        status = "No write tools are enabled on this server: it is read-only."
    return f"""# Write safety

{status}

## How writes are enabled
- The server is read-only by default. The operator enables write tools when starting it, by group
  or tool name: `--enable-write-tools triage,groups`. There is no "all".
- Write tools are annotated `read_only_hint=false`. Call one only when the user asked for that change.

## How to call a write tool
1. Call it with `dry_run=true`. Nothing is sent to ZTB. The result shows the planned request (or a
   redacted diff for updates), `blockers`, `checks`, `warnings` and a `plan_id`.
2. Tell the user what will change. Resolve blockers first; a blocked plan never writes.
3. Call it again with `dry_run=false` and `expected_plan_id` set to the dry run's `plan_id`. If the
   object changed in between, the plan ID differs and the call is refused, so the change applied is
   the one that was reviewed.
4. Impactful changes then show the user a confirmation prompt built by the server from a fresh read.
   Only the user can answer it; there is no parameter that skips it. A client that can't show the
   prompt makes the call fail, unless the operator chose `--write-confirmation client`.

## Reading the result
- `status` is `applied`, `dry_run` or `cancelled`; `phase` says more.
- `cancelled` with phase `cancelled`: the user declined. Don't retry unless they ask again.
- phase `blocked`: fix the listed blockers. phase `no_change`: nothing needed to change.
- phase `verified`: a fresh read-back confirmed the change. `partial`: a multi-step change stopped
  part way; `created_ids` lists what was created.
- An error with an unknown outcome is read back, never resent: follow `verify_with` before retrying.
- Every write is logged by the server as one audit line, without request bodies.
"""


def register(mcp: MCPServer) -> None:
    async def registered() -> list[tuple[str, list[str], bool]]:
        out = []
        for tool in await mcp.list_tools():
            hints = tool.annotations
            read_only = bool(hints and hints.read_only_hint)
            out.append((tool.name, list((tool.input_schema or {}).get("properties", {})), read_only))
        return out

    @mcp.resource(WRITE_SAFETY_URI, name="write-safety", title="Write tool safety guide", mime_type=MARKDOWN)
    async def write_safety_guide() -> str:
        """How write tools are enabled, dry-run, plan IDs and user confirmation work, and which write
        tools this server has enabled."""
        return write_safety({name for name, _params, ro in await registered() if not ro})

    @mcp.resource(TOOL_MAP_URI, name="tool-map", title="Which tool supplies which ID", mime_type=MARKDOWN)
    async def tool_map_guide() -> str:
        """For each ID parameter (site_id, cluster_id, gateway_id, ...), the tools that supply it and
        the registered tools that take it."""
        return tool_map(await registered())
