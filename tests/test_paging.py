"""fetch_all: every page, or an honest `complete: false` with the reason."""

from types import SimpleNamespace

import httpx

from ztb_mcp.client import ZTBClient
from ztb_mcp.tools._common import AppContext, fetch_all


def ctx_for(client):
    return SimpleNamespace(
        request_context=SimpleNamespace(lifespan_context=AppContext(client=client), params={})
    )


def pages(*pages, count=None):
    def respond(request):
        n = int(request.url.params["page"])
        rows = pages[n] if n < len(pages) else []
        return httpx.Response(200, json={"result": {"count": count, "rows": rows}})

    return respond


def rows(start, n):
    return [{"id": i, "name": f"row-{i}"} for i in range(start, start + n)]


async def fetch(settings, api, side_effect, **kwargs):
    route = api.get("/x").mock(side_effect=side_effect)
    async with ZTBClient(settings) as client:
        return await fetch_all(ctx_for(client), "/x", size=3, **kwargs), route


async def test_reads_until_a_short_page(settings, api):
    out, route = await fetch(settings, api, pages(rows(0, 3), rows(3, 2)))
    assert [r["id"] for r in out.rows] == [0, 1, 2, 3, 4]
    assert out.complete and out.pages == 2 and route.call_count == 2
    assert [c.request.url.params["page"] for c in route.calls] == ["0", "1"]


async def test_stops_at_the_count(settings, api):
    out, route = await fetch(settings, api, pages(rows(0, 3), rows(3, 3), count=6))
    assert out.complete and route.call_count == 2


async def test_repeated_page_is_incomplete(settings, api):
    out, route = await fetch(settings, api, pages(rows(0, 3), rows(0, 3), rows(0, 3)))
    assert not out.complete and out.reason == "repeated_page"
    assert len(out.rows) == 3 and route.call_count == 2


async def test_conflicting_duplicate_is_incomplete(settings, api):
    changed = [{"id": 2, "name": "renamed"}, *rows(3, 2)]
    out, _ = await fetch(settings, api, pages(rows(0, 3), changed))
    assert not out.complete and out.reason == "conflicting_duplicate" and out.conflicts == [2]


async def test_exact_duplicate_across_pages_is_kept_once(settings, api):
    out, _ = await fetch(settings, api, pages(rows(0, 3), rows(2, 3), rows(5, 1)))
    assert out.complete and [r["id"] for r in out.rows] == [0, 1, 2, 3, 4, 5]


async def test_fewer_rows_than_the_count_is_incomplete(settings, api):
    out, _ = await fetch(settings, api, pages(rows(0, 3), rows(3, 1), count=9))
    assert not out.complete and out.reason == "count_mismatch"


async def test_max_pages(settings, api):
    out, route = await fetch(settings, api, pages(*[rows(i * 3, 3) for i in range(10)]), max_pages=4)
    assert not out.complete and out.reason == "max_pages" and route.call_count == 4


async def test_until_stops_early(settings, api):
    out, route = await fetch(
        settings, api, pages(rows(0, 3), rows(3, 3), rows(6, 3)), until=lambda r: len(r) >= 4
    )
    assert out.complete and route.call_count == 2
