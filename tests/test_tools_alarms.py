from tests.conftest import SITE_ID, query

ALARMS = [
    {
        "alarm_id": 3,
        "severity": "critical",
        "service": "gateway",
        "description": "down",
        "site_name": "B1",
        "gateway_name": "gw-1",
    },
    {
        "alarm_id": 2,
        "severity": "warning",
        "service": "gateway",
        "description": "orange",
        "site_name": "B1",
        "gateway_name": "gw-1",
    },
    {
        "alarm_id": 1,
        "severity": "warning",
        "service": "Kill Switch",
        "description": "orange",
        "site_name": "",
    },
]


async def test_list_alarms_maps_params(api, call):
    route = api.get("/api/v2/alarm").respond(json={"result": {"alarms": ALARMS[:1], "totalAlarmsCount": 9}})
    result = await call(
        "ztb_list_alarms", {"site_id": SITE_ID, "severity": "critical", "page": 2, "limit": 1}
    )
    assert query(route) == {
        "tab": "active",
        "siteId": SITE_ID,
        "severity": "critical",
        "sort": "createdAt",
        "sortdir": "desc",
        "page": "1",
        "size": "1",
    }
    out = result.structured_content
    assert (out["count"], out["has_more"]) == (9, True)
    assert out["items"][0]["alarm_id"] == 3


async def test_list_alarms_rejects_unknown_severity(call):
    assert (await call("ztb_list_alarms", {"severity": "high"})).is_error


async def test_summarize_alarms_counts(api, call):
    api.get("/api/v2/alarm").respond(json={"result": {"alarms": ALARMS, "totalAlarmsCount": 3}})
    out = (await call("ztb_summarize_alarms", {})).structured_content
    assert out["by_severity"] == {"critical": 1, "warning": 2}
    assert out["by_site"] == {"B1": 2, "(no site)": 1}
    assert out["by_gateway"] == {"gw-1": 2}
    assert out["most_frequent"][0]["count"] == 1 and len(out["most_frequent"]) == 3
