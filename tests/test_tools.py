from dalao.worker.tools import (
    extract_js_endpoints,
    extract_links,
    parse_target,
    with_param,
)


def test_parse_target_single():
    assert parse_target("GET /search?q=1") == ("GET", ["/search?q=1"])


def test_parse_target_multi():
    assert parse_target("HEAD /a /b") == ("HEAD", ["/a", "/b"])


def test_parse_target_rejects_unstructured_target():
    # 自由文本方向解析不出来，Worker 应记为「未执行」而不是瞎猜
    assert parse_target("对象接口的 id 参数（id=1..3）") == ("", [])


def test_parse_target_normalizes_method_case():
    assert parse_target("get /x")[0] == "GET"


def test_with_param_replaces_only_named_param():
    url = with_param("http://127.0.0.1:8000/item?id=1&page=2", "id", "'")
    assert "id=%27" in url
    assert "page=2" in url


def test_extract_links_filters_other_origin():
    page = '<a href="/a">a</a><a href="http://evil.test/b">b</a>'
    links = extract_links("http://127.0.0.1:8000/", page)
    assert links == ["http://127.0.0.1:8000/a"]


def test_extract_links_skips_javascript_scheme():
    page = '<a href="javascript:void(0)">x</a><a href="/ok">ok</a>'
    assert extract_links("http://127.0.0.1:8000/", page) == [
        "http://127.0.0.1:8000/ok"
    ]


def test_extract_js_endpoints():
    assert extract_js_endpoints('fetch("/api/users")') == ["/api/users"]


def test_extract_js_endpoints_ignores_plain_paths():
    assert extract_js_endpoints('href="/static/app.css"') == []
