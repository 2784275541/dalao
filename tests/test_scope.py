import pytest

from dalao.egress import Scope, redact_headers, redact_url


@pytest.fixture()
def scope() -> Scope:
    return Scope(
        allow_hosts=["127.0.0.1", "*.internal.test"],
        allow_ports=[8000, 8777],
        allow_schemes=["http"],
        allow_private_ranges=True,
        methods=["GET", "HEAD", "POST", "OPTIONS"],
        deny_path_regex=["(?i)/(logout|delete-account)"],
    )


def test_allows_in_scope_url(scope):
    allowed, reason = scope.check("GET", "http://127.0.0.1:8000/search?q=1")
    assert allowed, reason


def test_allows_wildcard_subdomain(scope):
    allowed, reason = scope.check("GET", "http://api.internal.test:8777/x")
    assert allowed, reason


def test_rejects_unknown_host(scope):
    allowed, reason = scope.check("GET", "http://example.com/")
    assert not allowed
    assert "HOST" in reason


def test_rejects_unknown_port(scope):
    allowed, reason = scope.check("GET", "http://127.0.0.1:9999/")
    assert not allowed
    assert "PORT" in reason


def test_rejects_unknown_scheme(scope):
    allowed, reason = scope.check("GET", "https://127.0.0.1:8000/")
    assert not allowed
    assert "SCHEME" in reason


def test_rejects_unknown_method(scope):
    allowed, reason = scope.check("DELETE", "http://127.0.0.1:8000/x")
    assert not allowed
    assert "METHOD" in reason


def test_rejects_deny_path(scope):
    allowed, reason = scope.check("GET", "http://127.0.0.1:8000/logout")
    assert not allowed
    assert "deny_path_regex" in reason


def test_rejects_metadata_even_if_allowlisted():
    scope = Scope(
        allow_hosts=["169.254.169.254"],
        allow_private_ranges=True,
        allow_schemes=["http"],
    )
    allowed, reason = scope.check("GET", "http://169.254.169.254/latest/meta-data/")
    assert not allowed
    assert "元数据" in reason


def test_rejects_private_ip_when_not_authorized():
    scope = Scope(allow_hosts=["10.0.0.5"], allow_schemes=["http"])
    allowed, reason = scope.check("GET", "http://10.0.0.5/")
    assert not allowed
    assert "内网" in reason


def test_redact_url_masks_sensitive_query():
    masked = redact_url("http://127.0.0.1:8000/login?user=a&token=abc123&p=1")
    assert "abc123" not in masked
    assert "user=a" in masked


def test_redact_headers_masks_authorization():
    masked = redact_headers({"Authorization": "Bearer abc", "X-Test": "1"})
    assert masked["Authorization"] == "***"
    assert masked["X-Test"] == "1"
