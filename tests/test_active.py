"""Opt-in active lookup (urlscan submission) — off by default, not passive."""

from __future__ import annotations

import pytest
import respx
from typer.testing import CliRunner

from checker import cli
from checker.active.submit import SUBMIT_URL, ActiveSubmitError, submit_url
from tests.conftest import make_settings

runner = CliRunner()


@pytest.fixture(autouse=True)
def _fast_poll(monkeypatch):  # type: ignore[no-untyped-def]
    import checker.active.submit as mod

    monkeypatch.setattr(mod, "POLL_INTERVAL", 0)


UUID = "0b1c2d3e-0000-4000-8000-123456789abc"
RESULT = f"https://urlscan.io/api/v1/result/{UUID}/"


def result_payload(malicious: bool = True) -> dict:
    return {
        "page": {"title": "Fake Login", "url": "https://evil.test/login"},
        "task": {"screenshotURL": f"https://urlscan.io/screenshots/{UUID}.png"},
        "verdicts": {"overall": {"malicious": malicious, "score": 80 if malicious else 0}},
        "lists": {"domains": ["evil.test", "collect.evil-cdn.example"], "ips": ["203.0.113.9"]},
    }


def enabled_settings(tmp_path):  # type: ignore[no-untyped-def]
    return make_settings(
        tmp_path,
        allow_active_submit=True,
        active_submit_timeout=10,
        urlscan_api_key="urlscan-test-key",
    )


# --- the gate -----------------------------------------------------------------------
async def test_disabled_by_default(tmp_path) -> None:  # type: ignore[no-untyped-def]
    settings = make_settings(tmp_path)  # allow_active_submit defaults to False
    assert settings.allow_active_submit is False
    with pytest.raises(ActiveSubmitError, match="disabled"):
        await submit_url(settings, "https://evil.test/x")


async def test_needs_api_key(tmp_path) -> None:  # type: ignore[no-untyped-def]
    settings = enabled_settings(tmp_path)
    settings.urlscan_api_key = None
    with pytest.raises(ActiveSubmitError, match="URLSCAN_API_KEY"):
        await submit_url(settings, "https://evil.test/x")


# --- submission + polling -----------------------------------------------------------
async def test_submit_and_poll(api: respx.MockRouter, tmp_path) -> None:  # type: ignore[no-untyped-def]
    settings = enabled_settings(tmp_path)
    submit_route = api.post(SUBMIT_URL).respond(
        200, json={"uuid": UUID, "result": RESULT, "visibility": "unlisted"}
    )
    api.get(RESULT).mock(
        side_effect=[
            __import__("httpx").Response(404),  # not ready
            __import__("httpx").Response(200, json=result_payload()),
        ]
    )
    result = await submit_url(settings, "https://evil.test/login", visibility="unlisted")
    assert submit_route.calls.last.request.headers["API-Key"] == "urlscan-test-key"
    import json

    body = json.loads(submit_route.calls.last.request.content)
    assert body == {"url": "https://evil.test/login", "visibility": "unlisted"}
    assert result.ready and result.malicious and result.score == 80
    assert result.page_title == "Fake Login"
    assert result.screenshot_url.endswith(".png")
    assert "evil.test" in result.contacted_domains and "203.0.113.9" in result.contacted_ips
    assert result.result_url == f"https://urlscan.io/result/{UUID}/"


async def test_submit_pending_when_slow(api: respx.MockRouter, tmp_path) -> None:  # type: ignore[no-untyped-def]
    settings = enabled_settings(tmp_path)
    settings.active_submit_timeout = 0.05  # deadline passes almost at once (POLL_INTERVAL=0)
    api.post(SUBMIT_URL).respond(200, json={"uuid": UUID})
    route = api.get(RESULT).respond(404)  # never ready
    result = await submit_url(settings, "https://evil.test/x")
    assert not result.ready and result.note
    assert route.called  # it did poll


async def test_rejected_submission(api: respx.MockRouter, tmp_path) -> None:  # type: ignore[no-untyped-def]
    api.post(SUBMIT_URL).respond(400, json={"message": "Blacklisted domain"})
    with pytest.raises(ActiveSubmitError, match="Blacklisted"):
        await submit_url(enabled_settings(tmp_path), "https://evil.test/x")


# --- the active path is never part of passive checkers ------------------------------
def test_submit_is_not_a_checker() -> None:
    from checker.checkers.base import discover_checkers

    names = {c.name for c in discover_checkers()}
    assert "submit" not in names and "active" not in names


# --- CLI ----------------------------------------------------------------------------
def test_cli_submit_disabled(monkeypatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("CHECKER_DATA_DIR", str(tmp_path))
    monkeypatch.delenv("CHECKER_ALLOW_ACTIVE_SUBMIT", raising=False)
    cli.get_settings.cache_clear()
    result = runner.invoke(cli.app, ["submit", "https://evil.test/x", "--yes"])
    cli.get_settings.cache_clear()
    assert result.exit_code == 1 and "disabled" in result.stdout.lower() + result.output.lower()


def test_cli_submit_requires_confirmation(monkeypatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("CHECKER_ALLOW_ACTIVE_SUBMIT", "true")
    monkeypatch.setenv("CHECKER_DATA_DIR", str(tmp_path))
    cli.get_settings.cache_clear()
    # Answer "n" to the confirmation prompt -> aborts, never submits.
    result = runner.invoke(cli.app, ["submit", "https://evil.test/x"], input="n\n")
    cli.get_settings.cache_clear()
    assert result.exit_code != 0  # aborted


def test_cli_submit_rejects_non_url(monkeypatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    monkeypatch.setenv("CHECKER_ALLOW_ACTIVE_SUBMIT", "true")
    monkeypatch.setenv("CHECKER_DATA_DIR", str(tmp_path))
    cli.get_settings.cache_clear()
    result = runner.invoke(cli.app, ["submit", "44d88612fea8a8f36de82e1278abb02f", "--yes"])
    cli.get_settings.cache_clear()
    assert result.exit_code == 2


# --- HUD endpoint -------------------------------------------------------------------
def test_web_submit_disabled_by_default(crack_web) -> None:  # type: ignore[no-untyped-def]
    # The default test settings have allow_active_submit=False.
    resp = crack_web.post("/api/submit", json={"url": "https://evil.test/x"})
    assert resp.status_code == 403
    assert crack_web.get("/api/status").json()["active_submit"] is False


def test_web_submit_requires_csrf(crack_web) -> None:  # type: ignore[no-untyped-def]
    resp = crack_web.post(
        "/api/submit", json={"url": "https://evil.test/x"}, headers={"x-requested-with": ""}
    )
    assert resp.status_code == 403


def test_web_submit_enabled(settings, make_pipeline, api: respx.MockRouter) -> None:  # type: ignore[no-untyped-def]
    from fastapi.testclient import TestClient

    import checker.active.submit as mod
    from checker.checkers.heuristics import HeuristicsChecker
    from checker.web.app import CSRF_HEADER, CSRF_VALUE, create_app

    mod.POLL_INTERVAL = 0  # don't really wait
    on = settings.model_copy(
        update={"allow_active_submit": True, "urlscan_api_key": settings.urlscan_api_key}
    )
    on.allow_active_submit = True
    on.urlscan_api_key = (
        type(settings).model_validate({"urlscan_api_key": "urlscan-test-key"}).urlscan_api_key
    )
    api.post(SUBMIT_URL).respond(200, json={"uuid": UUID})
    api.get(RESULT).respond(200, json=result_payload())
    app = create_app(on, pipeline=make_pipeline([HeuristicsChecker], settings_override=on))
    with TestClient(app, base_url="http://127.0.0.1:8765") as tc:
        tc.headers.update({CSRF_HEADER: CSRF_VALUE})
        data = tc.post("/api/submit", json={"url": "https://evil.test/login"}).json()
    assert data["ready"] and data["malicious"]
    assert "evil[.]test" in " ".join(data["contacted_domains"])  # defanged
