import pytest
from fastapi import HTTPException
from starlette.requests import Request

import engine.server as server


def make_request(headers):
    raw = [(k.lower().encode(), v.encode()) for k, v in headers.items()]
    return Request({"type": "http", "method": "POST", "path": "/api/v1/alerts/wazuh", "headers": raw})


@pytest.fixture
def configured(monkeypatch):
    monkeypatch.setattr(server, "API_TOKENS", ["wazuh-token", "pi-token"])
    monkeypatch.setattr(server, "PROXY_SECRET", "proxy-secret")
    monkeypatch.setattr(server, "AUTH_DISABLED", False)


def status_for(headers):
    try:
        server.require_auth(make_request(headers))
        return 200
    except HTTPException as exc:
        return exc.status_code


def test_valid_bearer_token_is_accepted(configured):
    assert status_for({"Authorization": "Bearer pi-token"}) == 200


def test_proxy_secret_is_accepted(configured):
    assert status_for({"X-Soar-Proxy-Secret": "proxy-secret"}) == 200


@pytest.mark.parametrize("headers", [
    {},
    {"Authorization": "Bearer wrong"},
    {"Authorization": "Basic pi-token"},
    {"Authorization": "Bearer "},
    {"X-Soar-Proxy-Secret": "wrong"},
    {"X-Soar-Proxy-Secret": ""},
])
def test_missing_or_wrong_credentials_are_rejected(configured, headers):
    assert status_for(headers) == 401


def test_fails_closed_when_unconfigured(monkeypatch):
    monkeypatch.setattr(server, "API_TOKENS", [])
    monkeypatch.setattr(server, "PROXY_SECRET", "")
    monkeypatch.setattr(server, "AUTH_DISABLED", False)
    assert status_for({"Authorization": "Bearer anything"}) == 503


def test_explicit_disable_allows_requests(monkeypatch):
    monkeypatch.setattr(server, "API_TOKENS", [])
    monkeypatch.setattr(server, "PROXY_SECRET", "")
    monkeypatch.setattr(server, "AUTH_DISABLED", True)
    assert status_for({}) == 200


def test_every_api_route_requires_auth():
    api_routes = [r for r in server.app.routes if getattr(r, "path", "").startswith("/api/")]
    assert api_routes
    for route in api_routes:
        assert any(dep.call is server.require_auth for dep in route.dependant.dependencies), route.path
