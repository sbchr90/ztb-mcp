"""Run every ZTB MCP tool against the real tenant and write an input/output protocol.

Each tool is called once through an in-process MCP client, with real IDs chained from
earlier results, followed by a set of deliberate error cases. The Markdown report holds the
exact arguments and the exact text the model receives, plus timings, sizes and a check that
no sensitive key appears in any output.

The report contains real tenant data. Write it under protocols/, which is git-ignored.

Usage:
  uv run python scripts/tool_protocol.py                  # -> protocols/tool-protocol-<date>.md
  uv run python scripts/tool_protocol.py -o some/file.md
"""

import argparse
import asyncio
import json
import re
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from mcp import Client

from ztb_mcp.config import Settings
from ztb_mcp.server import build_server

LEAK = re.compile(
    r'"[^"]*(token|secret|passw|api_?key|private_?key|activation_link|psk|wireguard[^"]*key)[^"]*"\s*:', re.I
)
REPO = Path(__file__).resolve().parent.parent


class Recorder:
    """Calls tools and records input, output, timing and a leak check for each call."""

    def __init__(self, client: Client, tools: dict[str, Any]):
        self.client = client
        self.tools = tools
        self.calls: list[dict[str, Any]] = []
        self.errors: list[dict[str, Any]] = []

    async def call(
        self, name: str, args: dict[str, Any], note: str = "", *, error_case: bool = False
    ) -> dict:
        start = time.perf_counter()
        result = await self.client.call_tool(name, args)
        ms = (time.perf_counter() - start) * 1000
        text = result.content[0].text if result.content else ""
        try:
            output: Any = json.loads(text)
        except ValueError:
            output = text
        (self.errors if error_case else self.calls).append(
            {
                "tool": name,
                "description": " ".join((self.tools[name].description or "").split("\n\n")[0].split()),
                "input": args,
                "ok": not result.is_error,
                "ms": ms,
                "chars": len(text),
                "leak": bool(LEAK.search(text)),
                "output": output,
                "note": note,
            }
        )
        return result.structured_content or {}

    async def expect_error(self, name: str, args: dict[str, Any], why: str) -> None:
        await self.call(name, args, why, error_case=True)


async def exercise(rec: Recorder) -> None:
    """Call every tool once, chaining real IDs. Tools whose prerequisites are missing are skipped."""
    await rec.call("ztb_check_connection", {})
    sites = (await rec.call("ztb_list_sites", {}))["items"]
    if not sites:
        return
    gateways = (await rec.client.call_tool("ztb_list_gateways", {})).structured_content["items"]
    per_site: dict[str, int] = {}
    for g in gateways:
        per_site[g.get("site_id")] = per_site.get(g.get("site_id"), 0) + 1
    # The most interesting site is the one with the most gateways (an HA pair, if there is one).
    site = max(sites, key=lambda s: per_site.get(s["id"], 0))
    detail = await rec.call("ztb_get_site", {"site_id": site["id"]})
    await rec.call("ztb_list_site_sublocations", {"site_id": site["id"]})
    await rec.call("ztb_get_tunnel_status", {"site_id": site["id"]})

    site_gws = (await rec.call("ztb_list_gateways", {"site_id": site["id"]}))["items"]
    await rec.call("ztb_list_gateway_releases", {"limit": 5})
    await rec.call("ztb_list_appliances", {})
    clusters = [c for c in detail.get("clusters") or [] if c.get("cluster_name")]
    if clusters:
        await rec.call(
            "ztb_get_cluster", {"cluster_name": clusters[0]["cluster_name"], "site_name": site["name"]}
        )
        await rec.call("ztb_get_cluster", {"cluster_id": clusters[0]["cluster_id"]})
    if site_gws:
        gw = next((g for g in site_gws if g.get("vrrp_state") == "master"), site_gws[0])
        await rec.call("ztb_get_gateway", {"gateway_name": gw["gateway_name"]})
        await rec.call(
            "ztb_list_gateway_interfaces", {"gateway_id": gw["gateway_id"], "interface_type": "wan"}
        )
        await rec.call("ztb_get_routing_status", {"cluster_id": gw["cluster_id"]})
        await rec.call("ztb_get_ha_status", {"cluster_id": gw["cluster_id"]})
        await rec.call("ztb_get_gateway_metrics", {"gateway_id": gw["gateway_id"], "hours": 6})

    await rec.call("ztb_list_alarms", {"site_id": site["id"], "severity": "critical", "limit": 5})
    await rec.call("ztb_summarize_alarms", {})

    devices = (await rec.call("ztb_list_devices", {"limit": 5}))["items"]
    await rec.call("ztb_list_device_filter_values", {"field": "category"})
    await rec.call("ztb_summarize_devices", {"group_by": "Category"})
    await rec.call("ztb_list_compromised_devices", {})
    device = devices[0] if devices else None
    if device:
        await rec.call("ztb_get_device", {"device_id": device["device_id"]})
        if device.get("ip_address"):
            await rec.call("ztb_get_device_attributes", {"device_ip": device["ip_address"]})
            await rec.call(
                "ztb_find_groups_for_ip", {"device_ip": device["ip_address"], "site_id": site["id"]}
            )

    policies = (await rec.call("ztb_list_group_policies", {"site_id": site["id"]}))["policies"]
    if policies:
        await rec.call("ztb_get_group_policy", {"policy_id": policies[0]["policy_id"]})
    rules = (await rec.call("ztb_list_group_policy_rules", {"site_id": site["id"]}))["rules"]
    if rules:
        await rec.call("ztb_get_group_policy_rule", {"rule_id": rules[0]["rule_id"]})
    groups = (await rec.call("ztb_list_groups", {"site_id": site["id"], "limit": 5}))["items"]
    if groups:
        await rec.call("ztb_get_group", {"group_id": groups[0]["group_id"]})
    await rec.call("ztb_list_policy_modules", {})

    no_data = (
        "The tenant has none, so this used a placeholder ID; the error shows how a missing ID is reported."
    )
    recs = (await rec.call("ztb_list_policy_recommendations", {}))["items"]
    await rec.call(
        "ztb_get_policy_recommendation",
        {"recommendation_id": recs[0]["id"] if recs else "no-recommendation"},
        "" if recs else no_data,
    )
    group_recs = (await rec.call("ztb_list_group_recommendations", {}))["items"]
    await rec.call(
        "ztb_get_group_recommendation",
        {"recommendation_id": group_recs[0]["id"] if group_recs else "no-recommendation"},
        "" if group_recs else no_data,
    )
    await rec.call("ztb_get_recommendation_metrics", {})

    # Deliberate error cases: input validation and not-found handling.
    await rec.expect_error(
        "ztb_get_site",
        {"site_id": "../../api/v3/api-key-auth/list"},
        "Path traversal attempt: should be rejected by input validation, before any request.",
    )
    await rec.expect_error("ztb_get_site", {}, "Neither site_id nor site_name given.")
    await rec.expect_error(
        "ztb_get_site",
        {"site_id": "00000000-0000-0000-0000-000000000000"},
        "Well-formed but unknown site ID.",
    )
    await rec.expect_error(
        "ztb_get_cluster", {"cluster_name": "does-not-exist", "site_name": site["name"]}, "Unknown cluster."
    )
    await rec.expect_error("ztb_list_alarms", {"severity": "high"}, "Severity value the API does not accept.")
    await rec.expect_error("ztb_get_device_attributes", {"device_ip": "not-an-ip"}, "Invalid IP address.")
    await rec.expect_error(
        "ztb_list_device_filter_values", {"field": "osname"}, "Filter field the API rejects."
    )
    if site_gws:
        gw = site_gws[0]
        await rec.expect_error(
            "ztb_get_gateway",
            {"gateway_id": gw["gateway_id"], "gateway_name": gw["gateway_name"]},
            "Both identifiers given.",
        )
        await rec.expect_error(
            "ztb_get_gateway_metrics",
            {"gateway_id": gw["gateway_id"], "hours": 24},
            "More than the 12-hour maximum.",
        )


def _json_block(value: Any) -> str:
    body = value if isinstance(value, str) else json.dumps(value, indent=2, ensure_ascii=False)
    return f"```json\n{body}\n```"


def render(rec: Recorder, api_url: str) -> str:
    calls, errors = rec.calls, rec.errors
    tested = {c["tool"] for c in calls}
    not_tested = sorted(set(rec.tools) - tested)
    leaks = [c["tool"] for c in calls + errors if c["leak"]]
    unexpected_ok = [e["tool"] for e in errors if e["ok"]]
    lines = [
        "# ZTB MCP server: tool input/output protocol",
        "",
        f"- **Run:** {datetime.now(UTC):%Y-%m-%d %H:%M} UTC",
        f"- **Tenant API:** {api_url}",
        f"- **Tools:** {len(rec.tools)} registered, {len(tested)} exercised",
        f"- **Calls:** {len(calls)} regular ({sum(c['ok'] for c in calls)} succeeded), "
        f"{len(errors)} deliberate error cases ({len(errors) - len(unexpected_ok)} failed as expected)",
        "- **Sensitive-key check** (token, secret, password, api_key, private_key, psk, activation_link, "
        f"WireGuard keys): {'LEAK in ' + ', '.join(leaks) if leaks else 'none found'}",
        "- Calls go through a real MCP client to the live tenant. Inputs are the exact tool arguments; "
        "outputs are the exact text the model receives.",
        "",
        "> Contains real tenant data. Keep it local: `protocols/` is git-ignored.",
        "",
        "## Summary",
        "",
        "| # | Tool | Result | Time | Size |",
        "|---|---|---|---|---|",
    ]
    for i, c in enumerate(calls, 1):
        result = "ok" if c["ok"] else ("error (expected, see note)" if c["note"] else "**error**")
        lines.append(
            f"| {i} | [`{c['tool']}`](#{i}-{c['tool']}) | {result} "
            f"| {c['ms']:.0f} ms | {c['chars']:,} chars |"
        )
    if not_tested:
        lines += ["", f"**Not exercised** (the tenant lacks the data they need): {', '.join(not_tested)}"]
    if unexpected_ok:
        lines += ["", f"**Error cases that unexpectedly succeeded:** {', '.join(unexpected_ok)}"]

    lines += ["", "## Calls", ""]
    for i, c in enumerate(calls, 1):
        lines += [f"### {i}. `{c['tool']}`", "", f"_{c['description']}_", ""]
        lines += [f"**Result:** {'ok' if c['ok'] else 'error'} · {c['ms']:.0f} ms · {c['chars']:,} chars", ""]
        if c["note"]:
            lines += [f"**Note:** {c['note']}", ""]
        lines += [
            "**Input**",
            "",
            _json_block(c["input"]),
            "",
            "**Output**",
            "",
            _json_block(c["output"]),
            "",
        ]

    lines += ["## Deliberate error cases", "", "| # | Tool | Input | Why | Result |", "|---|---|---|---|---|"]
    for i, e in enumerate(errors, 1):
        text = e["output"] if isinstance(e["output"], str) else json.dumps(e["output"])
        text = " ".join(text.split()).replace("|", "\\|")
        text = text[:220] + "…" if len(text) > 220 else text
        result = "UNEXPECTED SUCCESS" if e["ok"] else "error"
        lines.append(f"| {i} | `{e['tool']}` | `{json.dumps(e['input'])}` | {e['note']} | {result}: {text} |")
    return "\n".join(lines) + "\n"


async def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    default = REPO / "protocols" / f"tool-protocol-{datetime.now(UTC):%Y-%m-%d}.md"
    parser.add_argument(
        "-o", "--output", type=Path, default=default, help=f"default: {default.relative_to(REPO)}"
    )
    args = parser.parse_args()

    settings = Settings()
    async with Client(build_server(settings)) as client:
        tools = {t.name: t for t in (await client.list_tools()).tools}
        rec = Recorder(client, tools)
        await exercise(rec)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render(rec, settings.api_url))
    failed = [c["tool"] for c in rec.calls if not c["ok"] and not c["note"]]
    print(f"Wrote {args.output} ({len(rec.calls)} calls, {len(rec.errors)} error cases)")
    if failed:
        print(f"Failed calls: {', '.join(failed)}")


if __name__ == "__main__":
    asyncio.run(main())
