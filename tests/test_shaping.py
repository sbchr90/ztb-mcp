from ztb_mcp.shaping import extract_rows, list_result, pick, redact


def test_redact_drops_secrets_and_tokens_recursively():
    body = {
        "token": "t",
        "refresh_token": "r",
        "id_token": "i",
        "cluster_token": "c",
        "result": {
            "rows": [
                {
                    "id": "1",
                    "secret_key": "s",
                    "activation_link": "https://x",
                    "bastion_wireguard_public_key": "k",
                    "nested": [{"api_key": "a", "password": "p", "name": "keep"}],
                }
            ]
        },
    }
    assert redact(body) == {"result": {"rows": [{"id": "1", "nested": [{"name": "keep"}]}]}}


def test_extract_rows_envelope_shapes():
    assert extract_rows({"result": {"rows": [1, 2], "count": 9}}) == ([1, 2], 9)
    assert extract_rows({"result": [1], "total": 5}) == ([1], 5)
    assert extract_rows({"result": [1, 2], "count": 2}) == ([1, 2], 2)
    assert extract_rows([1, 2, 3]) == ([1, 2, 3], 3)
    assert extract_rows({"result": None}) == ([], None)


def test_pick_keeps_order_and_drops_empty_values():
    item = {"b": "", "a": 1, "c": [], "d": False, "e": 0, "f": None}
    assert pick(item, ("e", "a", "b", "c", "d", "f", "missing")) == {"e": 0, "a": 1, "d": False}


def test_list_result_paging():
    body = {"result": {"rows": [{"id": i} for i in range(2)], "count": 5}}
    out = list_result(body, fields=("id",), page=2, limit=2)
    assert out == {"items": [{"id": 0}, {"id": 1}], "count": 5, "page": 2, "limit": 2, "has_more": True}
    assert list_result(body, fields=("id",), page=3, limit=2)["has_more"] is False


def test_redact_drops_image_and_download_urls_but_keeps_other_url_fields():
    gateway = {
        "sw_image_status": {"images": [{"version": "1.2.3", "url": "https://dl.example/x?sig=abc"}]},
        "cluster_info": {"image_url": "https://dl.example/y?sig=def", "download_url": "https://z"},
        "if_stats": {"server_url": "speedtest.example.net"},
    }
    assert redact(gateway) == {
        "sw_image_status": {"images": [{"version": "1.2.3"}]},
        "cluster_info": {},
        "if_stats": {"server_url": "speedtest.example.net"},
    }
