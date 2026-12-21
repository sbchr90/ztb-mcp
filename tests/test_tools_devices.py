from tests.conftest import query

DEVICE_ID = "33333333-3333-3333-3333-333333333333"


async def test_list_devices_maps_params(api, call):
    route = api.get("/api/v3/device").respond(
        json={
            "result": {"count": 1, "rows": [{"device_id": DEVICE_ID, "device_name": "pc1", "channels": None}]}
        }
    )
    result = await call(
        "ztb_list_devices",
        {"category": "Computers", "device_type": "Personal Computer", "os_name": "Linux", "page": 2},
    )
    assert query(route) == {
        "category": "Computers",
        "type": "Personal Computer",
        "osname": "Linux",
        "page": "1",
        "limit": "50",
    }
    assert result.structured_content["items"] == [{"device_id": DEVICE_ID, "device_name": "pc1"}]


async def test_get_device_flattens_curated_attributes(api, call):
    api.get(f"/api/v3/device/details/{DEVICE_ID}").respond(
        json={
            "result": {
                "device": {
                    "device_id": DEVICE_ID,
                    "security_attributes": {"risk_score": 0, "is_quarantined": False},
                    "curated_attributes": [
                        {"display_name": "Manufacturer", "value": "Acme", "disallow_edit": True},
                        {"display_name": "Serial", "value": ""},
                    ],
                }
            }
        }
    )
    out = (await call("ztb_get_device", {"device_id": DEVICE_ID})).structured_content
    assert out["curated_attributes"] == {"Manufacturer": "Acme"}
    assert out["security_attributes"] == {"risk_score": 0, "is_quarantined": False}


async def test_summarize_devices_encodes_group_name_and_counts(api, call):
    route = api.get("/api/v3/device/group-by/OS%20Name").respond(
        json={"result": {"count": 1, "rows": [{"name": "Linux", "count": 1}, {"name": "Other", "count": 7}]}}
    )
    out = (await call("ztb_summarize_devices", {"group_by": "OS Name", "top": 5})).structured_content
    assert route.called and query(route)["top"] == "5"
    assert (out["group_count"], out["device_count"]) == (2, 8)


async def test_filter_values_rejects_unknown_field(call):
    assert (await call("ztb_list_device_filter_values", {"field": "osname"})).is_error


async def test_compromised_devices_use_active_tab(api, call):
    route = api.get("/api/v2/compromised-device/get/Active").respond(
        json={"result": {"count": 0, "rows": []}}
    )
    result = await call("ztb_list_compromised_devices", {})
    assert route.called and result.structured_content["count"] == 0


async def test_device_attributes_validates_ip(api, call):
    assert (await call("ztb_get_device_attributes", {"device_ip": "../../x"})).is_error
    api.get("/api/v2/device-attributes/device_ip/10.0.0.1").respond(json=None)
    out = (await call("ztb_get_device_attributes", {"device_ip": " 10.0.0.1 "})).structured_content
    assert out == {"device_ip": "10.0.0.1", "attributes": []}
