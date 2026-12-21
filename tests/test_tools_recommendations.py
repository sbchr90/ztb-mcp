from tests.conftest import query


async def test_policy_recommendations_offset_paging(api, call):
    route = api.get("/api/v3/recommendations/policies").respond(
        json={
            "result": [{"id": "r1", "status": "pending", "confidence": 0.9}],
            "total": 120,
            "limit": 50,
            "offset": 50,
        }
    )
    out = (await call("ztb_list_policy_recommendations", {"status": "pending", "page": 2})).structured_content
    assert query(route) == {"status": "pending", "offset": "50", "limit": "50"}
    assert (out["count"], out["has_more"]) == (120, True)


async def test_recommendation_id_is_validated(call):
    assert (await call("ztb_get_policy_recommendation", {"recommendation_id": "../x"})).is_error


async def test_recommendation_metrics_combines_endpoints(api, call):
    api.get("/api/v3/recommendations/metrics").respond(
        json={"result": {"suggested": {"pending": 2}, "groups": {"pending": 1}, "acted": {"approved": 0}}}
    )
    api.get("/api/v3/recommendations/groups/summary").respond(
        json={
            "result": {
                "by_status": {"pending": 1},
                "pending_additions": 3,
                "pushed_without_pending_additions": 0,
            }
        }
    )
    out = (await call("ztb_get_recommendation_metrics", {})).structured_content
    assert out == {
        "policies": {"pending": 2},
        "groups": {"pending": 1},
        "acted": {"approved": 0},
        "group_membership": {"pending_additions": 3, "pushed_without_pending_additions": 0},
    }
