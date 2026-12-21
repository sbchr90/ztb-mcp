"""Gateway telemetry (the "argus" metrics API).

Raw series are 1 point per minute (QoS: per 10 minutes) for up to 12 hours: far too much for
an LLM. The tool summarizes each series per column (min/avg/max/latest; for up/down columns,
how often they were down) and only includes downsampled raw points on request.
"""

import time
from typing import Annotated, Any, Literal

from mcp.server.mcpserver import Context, MCPServer
from pydantic import Field

from ..shaping import compact, redact
from ._common import READ_ONLY, GatewayId, api_get, gather

Metric = Literal[
    "cpu",
    "memory",
    "disk_io",
    "disk_ops",
    "filesystem",
    "interface_traffic",
    "wan_quality",
    "tunnels",
    "processes",
    "branch_links",
    "temperature",
    "qos_traffic",
    "qos_queue_stress",
    "qos_snapshot",
]

# metric -> (endpoint, needs an interface list)
ENDPOINTS: dict[str, tuple[str, bool]] = {
    "cpu": ("cpu", False),
    "memory": ("memory", False),
    "disk_io": ("disk/io", False),
    "disk_ops": ("disk/operations", False),
    "filesystem": ("filesystem/usage", False),
    "interface_traffic": ("interface/stats", True),
    "wan_quality": ("interface/wan/status", True),
    "tunnels": ("interface/tunnel/status", False),
    "processes": ("process/status", False),
    "branch_links": ("interface/stats/lvzbranch", False),
    "temperature": ("temperature/lvzbranch", False),
    "qos_traffic": ("qos/traffic", True),
    "qos_queue_stress": ("qos/queue-stress", True),
    "qos_snapshot": ("qos/snapshot", True),
}
DEFAULT_METRICS: list[Metric] = ["cpu", "memory", "filesystem", "wan_quality", "tunnels", "processes"]
STATUS_COLUMNS = {"status", "bfd_up"}
MAX_HOURS = 12  # the API rejects longer ranges


def _summarize_column(name: str, values: list[Any]) -> dict[str, Any] | None:
    numbers = [v for v in values if isinstance(v, int | float) and not isinstance(v, bool)]
    if not numbers:
        return None
    if name in STATUS_COLUMNS:
        down = sum(1 for v in numbers if v == 0)
        return {"latest": numbers[-1], "down_samples": down, "samples": len(numbers)}
    return {
        "latest": round(numbers[-1], 3),
        "min": round(min(numbers), 3),
        "avg": round(sum(numbers) / len(numbers), 3),
        "max": round(max(numbers), 3),
    }


def _downsample(values: list[Any], n: int) -> list[Any]:
    if n <= 0 or not values:
        return []
    if len(values) <= n:
        return values
    step = (len(values) - 1) / (n - 1) if n > 1 else 0
    return [values[round(i * step)] for i in range(n)]


# Byte-valued columns per metric: summarized in GiB (raw points keep bytes).
BYTE_COLUMNS = {
    "memory": {"free_memory", "total_memory", "used_memory"},
    "filesystem": {"free", "reserved", "used"},
}
GIB = 2**30


def _ratio_pct(used: Any, total: Any) -> float | None:
    if isinstance(used, int | float) and isinstance(total, int | float) and total > 0:
        return used / total * 100
    return None


def _used_pct(metric: str | None, row: dict[str, Any]) -> float | None:
    """Percent used, derived from each sample (memory: used/total; filesystem: used/(used+free))."""
    if metric == "memory":
        return _ratio_pct(row.get("used_memory"), row.get("total_memory"))
    if metric == "filesystem":
        used, free = row.get("used"), row.get("free")
        if isinstance(used, int | float) and isinstance(free, int | float):
            return _ratio_pct(used, used + free)
    return None


def summarize_series(series: dict[str, Any], points: int, metric: str | None = None) -> dict[str, Any]:
    columns = series.get("columns") or []
    rows = series.get("values") or []
    out: dict[str, Any] = {}
    if series.get("meta"):
        out.update(series["meta"])
    byte_columns = BYTE_COLUMNS.get(metric or "", set())
    stats = {}
    for idx, col in enumerate(columns):
        if col == "timestamp":
            continue
        values = [row[idx] for row in rows if idx < len(row)]
        if col in byte_columns:
            values = [v / GIB if isinstance(v, int | float) else v for v in values]
            col = f"{col}_gib"
        summary = _summarize_column(col, values)
        if summary:
            stats[col] = summary
    if metric in BYTE_COLUMNS:
        pct = [_used_pct(metric, dict(zip(columns, row, strict=False))) for row in rows]
        summary = _summarize_column("used_pct", pct)
        if summary:
            stats["used_pct"] = summary
    out["stats"] = stats or "no data in this time range"
    if points and stats:
        out["columns"] = columns
        out["points"] = _downsample(rows, points)
    return out


def summarize_processes(series: list[dict[str, Any]]) -> dict[str, Any]:
    """Condense per-process up/down series: count what is up, list only what was not."""
    up, not_up, no_data = [], [], []
    for s in series:
        name = (s.get("meta") or {}).get("process_executable_name") or "unknown"
        summary = summarize_series(s, 0)["stats"]
        status = summary.get("status") if isinstance(summary, dict) else None
        if not status:
            no_data.append(name)
        elif status["latest"] == 1 and status["down_samples"] == 0:
            up.append(name)
        else:
            not_up.append({"process": name, **status})
    return compact(
        {
            "processes": len(series),
            "up": len(up),
            "down_or_flapping": not_up,
            "no_data": no_data,
            "up_processes": up,
        }
    )


def register(mcp: MCPServer) -> None:
    @mcp.tool(annotations=READ_ONLY)
    async def ztb_get_gateway_metrics(
        ctx: Context,
        gateway_id: GatewayId,
        metrics: Annotated[
            list[Metric] | None,
            Field(
                description=(
                    "Which metrics to fetch. Default: cpu, memory, filesystem, wan_quality, tunnels, "
                    "processes. cpu=% busy/idle; memory and filesystem in GiB plus used_pct; "
                    "interface_traffic=bytes/s, packets, errors, drops; wan_quality=latency/jitter (ms), "
                    "loss (%), score; tunnels=ZIA tunnel latency/loss/up; processes=how many gateway "
                    "services are up, listing any that were down; branch_links=WAN link usage and BFD; "
                    "qos_*=QoS queues per priority."
                )
            ),
        ] = None,
        hours: Annotated[
            int, Field(ge=1, le=MAX_HOURS, description="Look back this many hours (max 12)")
        ] = 1,
        interfaces: Annotated[
            list[str] | None,
            Field(
                description=(
                    "Interface names for interface_traffic, wan_quality and qos_* (e.g. ge5). "
                    "Default: the gateway's WAN interfaces."
                )
            ),
        ] = None,
        points: Annotated[
            int, Field(ge=0, le=60, description="Also return this many evenly spaced raw points per series")
        ] = 0,
    ) -> dict[str, Any]:
        """Get gateway health telemetry over the last few hours, summarized per series as
        latest/min/avg/max (for up/down columns: how many samples were down).

        Use it to answer "is this gateway overloaded?", "is the WAN link lossy?", "did the ZIA
        tunnels flap?" or "are all gateway services running?".
        """
        wanted = list(dict.fromkeys(metrics or DEFAULT_METRICS))
        needs_interfaces = any(ENDPOINTS[m][1] for m in wanted)
        if needs_interfaces and not interfaces:
            interfaces = await _wan_interfaces(ctx, gateway_id)
        end = int(time.time())
        base = {"gatewayId": gateway_id, "start": end - hours * 3600, "end": end}

        async def fetch(metric: str) -> Any:
            path, per_interface = ENDPOINTS[metric]
            params = dict(base)
            if per_interface:
                if not interfaces:
                    return {"error": "no interface given and the gateway has no WAN interface"}
                params["interface"] = ",".join(interfaces)
            return await api_get(ctx, f"/api/argus/v1/{path}", params)

        bodies = await gather(*(fetch(m) for m in wanted))
        result: dict[str, Any] = {"gateway_id": gateway_id, "hours": hours, "metrics": {}}
        for metric, body in zip(wanted, bodies, strict=True):
            body = redact(body)
            if "error" in body:
                result["metrics"][metric] = body
                continue
            data = body.get("data") or []
            if metric == "processes" and not points and data:
                result["metrics"][metric] = summarize_processes(data)
                continue
            series = [summarize_series(s, points, metric) for s in data]
            result["metrics"][metric] = compact(
                {"step_seconds": body.get("step_seconds"), "series": series or "no data"}
            )
        return result


async def _wan_interfaces(ctx: Context, gateway_id: str) -> list[str]:
    body = await api_get(ctx, "/api/v2/Gateway/interfaces", {"gatewayId": gateway_id})
    names = []
    for gw in body if isinstance(body, list) else []:
        for iface in gw.get("interfaces") or []:
            if iface.get("interface_type") == "wan":
                names.append(iface["name"])
    return names
