from tests.conftest import GW_ID, query
from ztb_mcp.tools.telemetry import summarize_series


def test_summarize_series_numeric_and_status_columns():
    series = {
        "columns": ["timestamp", "latency", "status"],
        "meta": {"interface": "zia0"},
        "values": [[1, 10.0, 1], [2, 20.0, 0], [3, 30.0, 1], [4, None, 1]],
    }
    out = summarize_series(series, points=0)
    assert out == {
        "interface": "zia0",
        "stats": {
            "latency": {"latest": 30.0, "min": 10.0, "avg": 20.0, "max": 30.0},
            "status": {"latest": 1, "down_samples": 1, "samples": 4},
        },
    }


def test_summarize_series_downsamples_and_skips_points_without_data():
    rows = [[i, float(i)] for i in range(61)]
    out = summarize_series({"columns": ["timestamp", "v"], "values": rows}, points=3)
    assert out["points"] == [[0, 0.0], [30, 30.0], [60, 60.0]]
    empty = summarize_series({"columns": ["timestamp", "v"], "values": [[1, None]]}, points=3)
    assert empty == {"stats": "no data in this time range"}


async def test_metrics_default_wan_interface_and_time_window(api, call):
    api.get("/api/v2/Gateway/interfaces").respond(
        json=[
            {
                "interfaces": [
                    {"name": "ge5", "interface_type": "wan"},
                    {"name": "ge3", "interface_type": "lan"},
                ]
            }
        ]
    )
    wan = api.get("/api/argus/v1/interface/wan/status").respond(
        json={
            "step_seconds": 60,
            "data": [{"columns": ["timestamp", "loss"], "meta": {"interface": "ge5"}, "values": [[1, 0]]}],
        }
    )
    cpu = api.get("/api/argus/v1/cpu").respond(json={"step_seconds": 60, "data": []})
    result = await call(
        "ztb_get_gateway_metrics", {"gateway_id": GW_ID, "metrics": ["wan_quality", "cpu"], "hours": 2}
    )
    q = query(wan)
    assert q["interface"] == "ge5" and q["gatewayId"] == GW_ID
    assert int(q["end"]) - int(q["start"]) == 7200
    out = result.structured_content["metrics"]
    assert out["wan_quality"]["series"][0]["stats"]["loss"]["max"] == 0
    assert out["cpu"]["series"] == "no data"
    assert cpu.called


async def test_metrics_rejects_more_than_12_hours(call):
    assert (await call("ztb_get_gateway_metrics", {"gateway_id": GW_ID, "hours": 13})).is_error


def test_memory_summarized_in_gib_with_used_pct():
    gib = 2**30
    series = {
        "columns": ["timestamp", "free_memory", "total_memory", "used_memory"],
        "values": [[1, 24 * gib, 32 * gib, 8 * gib], [2, 16 * gib, 32 * gib, 16 * gib]],
    }
    stats = summarize_series(series, points=0, metric="memory")["stats"]
    assert stats["total_memory_gib"] == {"latest": 32.0, "min": 32.0, "avg": 32.0, "max": 32.0}
    assert stats["used_memory_gib"]["max"] == 16.0
    assert stats["used_pct"] == {"latest": 50.0, "min": 25.0, "avg": 37.5, "max": 50.0}
    assert "used_memory" not in stats


def test_filesystem_used_pct_and_raw_points_keep_bytes():
    series = {
        "columns": ["timestamp", "free", "reserved", "used"],
        "meta": {"device": "/dev/sda1"},
        "values": [[1, 3 * 2**30, 0, 1 * 2**30]],
    }
    out = summarize_series(series, points=1, metric="filesystem")
    assert out["device"] == "/dev/sda1" and out["stats"]["used_pct"]["latest"] == 25.0
    assert out["points"] == [[1, 3 * 2**30, 0, 2**30]]  # raw values stay in bytes


def test_processes_condensed_to_counts_and_failures():
    from ztb_mcp.tools.telemetry import summarize_processes

    def proc(name, values):
        return {
            "columns": ["timestamp", "status"],
            "meta": {"process_executable_name": name},
            "values": values,
        }

    out = summarize_processes(
        [
            proc("coredns", [[1, 1], [2, 1]]),
            proc("zeek", [[1, 1], [2, 0]]),
            proc("dhcp", [[1, 0], [2, 1]]),
            proc("idle", [[1, None]]),
        ]
    )
    assert out == {
        "processes": 4,
        "up": 1,
        "down_or_flapping": [
            {"process": "zeek", "latest": 0, "down_samples": 1, "samples": 2},
            {"process": "dhcp", "latest": 1, "down_samples": 1, "samples": 2},
        ],
        "no_data": ["idle"],
        "up_processes": ["coredns"],
    }


async def test_metrics_tool_uses_process_summary(api, call):
    api.get("/api/argus/v1/process/status").respond(
        json={
            "step_seconds": 60,
            "data": [
                {
                    "columns": ["timestamp", "status"],
                    "meta": {"process_executable_name": "coredns"},
                    "values": [[1, 1]],
                }
            ],
        }
    )
    out = (
        await call("ztb_get_gateway_metrics", {"gateway_id": GW_ID, "metrics": ["processes"]})
    ).structured_content
    assert out["metrics"]["processes"] == {"processes": 1, "up": 1, "up_processes": ["coredns"]}
