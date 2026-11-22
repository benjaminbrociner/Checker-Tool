from __future__ import annotations

from collections.abc import Callable, Iterator

import pytest
from fastapi.testclient import TestClient

from checker.checkers.heuristics import HeuristicsChecker
from checker.config import Settings
from checker.pipeline import Pipeline
from checker.web.app import CSRF_HEADER, CSRF_VALUE, create_app

BASE = "http://127.0.0.1:8765"
OK_HEADERS = {CSRF_HEADER: CSRF_VALUE}


@pytest.fixture
def client(settings: Settings, make_pipeline: Callable[..., Pipeline]) -> Iterator[TestClient]:
    app = create_app(settings, pipeline=make_pipeline([HeuristicsChecker]))
    with TestClient(app, base_url=BASE) as tc:
        yield tc


def test_index_has_security_headers(client: TestClient) -> None:
    resp = client.get("/")
    assert resp.status_code == 200
    csp = resp.headers["content-security-policy"]
    assert "script-src 'self'" in csp and "unsafe-inline" not in csp
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["x-content-type-options"] == "nosniff"


def test_static_assets_served(client: TestClient) -> None:
    assert client.get("/static/app.js").status_code == 200
    assert client.get("/static/style.css").status_code == 200


def test_hud_assets_revalidate(client: TestClient) -> None:
    # no-cache so a code update always shows on reopen (no stale cached app.js).
    for path in ("/", "/static/app.js", "/static/style.css"):
        assert client.get(path).headers.get("cache-control") == "no-cache"


def test_docs_disabled(client: TestClient) -> None:
    assert client.get("/docs").status_code == 404
    assert client.get("/openapi.json").status_code == 404


def test_dns_rebinding_host_rejected(client: TestClient) -> None:
    resp = client.get("/api/status", headers={"Host": "attacker.example"})
    assert resp.status_code == 400


def test_status(client: TestClient) -> None:
    data = client.get("/api/status").json()
    assert data["app"] == "Checker-Tool"
    assert data["sources"][0]["name"] == "heuristics"
    assert client.get("/api/status").headers["cache-control"] == "no-store"


def test_scan_requires_csrf_header(client: TestClient) -> None:
    resp = client.post("/api/scan", json={"indicator": "evil.com"})
    assert resp.status_code == 403


def test_scan_rejects_cross_origin(client: TestClient) -> None:
    resp = client.post(
        "/api/scan",
        json={"indicator": "evil.com"},
        headers={**OK_HEADERS, "Origin": "https://attacker.example"},
    )
    assert resp.status_code == 403


def test_scan_returns_defanged_report(client: TestClient) -> None:
    resp = client.post(
        "/api/scan",
        json={"indicator": "hxxp://admin@evil[.]com:8080/x"},
        headers={**OK_HEADERS, "Origin": BASE},
    )
    assert resp.status_code == 200
    data = resp.json()
    assert data["indicator"]["value"] == "hxxp://admin[@]evil[.]com:8080/x"
    assert data["verdict"] in {"Suspicious", "Unknown"}
    assert {s["id"] for s in data["signals"]} == {
        "heuristic.userinfo_in_url",
        "heuristic.non_standard_port",
    }


def test_scan_invalid_indicator(client: TestClient) -> None:
    resp = client.post("/api/scan", json={"indicator": "javascript:alert(1)"}, headers=OK_HEADERS)
    assert resp.status_code == 400
    assert "http" in resp.json()["detail"]


def test_scan_rejects_unknown_fields_and_huge_input(client: TestClient) -> None:
    extra = client.post(
        "/api/scan", json={"indicator": "a.com", "upload": True}, headers=OK_HEADERS
    )
    assert extra.status_code == 422
    huge = client.post("/api/scan", json={"indicator": "a" * 20000}, headers=OK_HEADERS)
    assert huge.status_code == 422


def test_history_flow(client: TestClient) -> None:
    client.post("/api/scan", json={"indicator": "http://8.8.8.8/x"}, headers=OK_HEADERS)
    items = client.get("/api/history").json()["items"]
    assert items[0]["indicator"] == "hxxp://8[.]8[.]8[.]8/x"
    entry = client.get(f"/api/history/{items[0]['id']}").json()
    assert entry["indicator"]["type"] == "url"
    assert client.get("/api/history/999999").status_code == 404
    assert client.delete("/api/history").status_code == 403  # CSRF header required
    assert client.delete("/api/history", headers=OK_HEADERS).status_code == 200
    assert client.get("/api/history").json()["items"] == []
