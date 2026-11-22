"""`checker doctor` / /api/doctor: environment self-check. Must contact nothing, leak no keys."""

from __future__ import annotations

from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
import respx
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from checker import cli
from checker.checkers.heuristics import HeuristicsChecker
from checker.config import Settings
from checker.doctor import run_doctor
from checker.pipeline import Pipeline
from checker.web.app import create_app

from .conftest import make_settings


async def test_report_structure_and_no_secret_values(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, vt_api_key="supersecretvalue1234567890")
    report = await run_doctor(settings)
    groups = report.groups
    assert set(groups) == {"core", "sandbox", "api keys", "storage", "optional tools"}
    # The passive-only guarantee and the active-submit-off default are reported.
    core = {c.name: c for c in groups["core"]}
    assert core["passive-only"].status == "ok"
    assert core["active submit"].status == "ok"
    # Keys are reported present/absent only — never the value.
    blob = str(report.as_dict())
    assert "supersecretvalue1234567890" not in blob
    vt = next(c for c in groups["api keys"] if c.name == "VirusTotal")
    assert vt.status == "ok" and "set" in vt.detail


async def test_missing_key_is_info_with_hint(tmp_path: Path) -> None:
    settings = make_settings(tmp_path)
    settings = settings.model_copy(update={"abuseipdb_api_key": None})
    report = await run_doctor(settings)
    check = next(c for c in report.groups["api keys"] if c.name == "AbuseIPDB")
    assert check.status == "info" and check.hint == "add ABUSEIPDB_API_KEY to .env"


async def test_unwritable_data_dir_is_error(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, data_dir="/proc/nonexistent/cannot/write")
    report = await run_doctor(settings)
    storage = next(c for c in report.groups["storage"] if c.name == "data directory")
    assert storage.status == "error"
    assert report.worst == "error"


async def test_active_submit_enabled_warns(tmp_path: Path) -> None:
    settings = make_settings(tmp_path, allow_active_submit=True)
    report = await run_doctor(settings)
    check = next(c for c in report.groups["core"] if c.name == "active submit")
    assert check.status == "warn" and "ENABLED" in check.detail


async def test_doctor_contacts_nothing(api: respx.MockRouter, tmp_path: Path) -> None:
    # The autouse respx router fails any unmocked request; run_doctor must make none.
    await run_doctor(make_settings(tmp_path))
    assert not api.calls


def test_cli_doctor_text_and_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHECKER_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("VT_API_KEY", "abc123def456")
    monkeypatch.chdir(tmp_path)
    cli.get_settings.cache_clear()
    text = CliRunner().invoke(cli.app, ["doctor"])
    js = CliRunner().invoke(cli.app, ["doctor", "--json"])
    cli.get_settings.cache_clear()
    assert text.exit_code == 0 and "self-check" in text.stdout
    assert "abc123def456" not in text.stdout  # never prints the key value
    import json

    data = json.loads(js.stdout)
    assert data["app"] == "Checker-Tool" and "core" in data["groups"]


@pytest.fixture
def client(settings: Settings, make_pipeline: Callable[..., Pipeline]) -> Iterator[TestClient]:
    app = create_app(settings, pipeline=make_pipeline([HeuristicsChecker]))
    with TestClient(app, base_url="http://127.0.0.1:8765") as tc:
        yield tc


def test_api_doctor(client: TestClient) -> None:
    resp = client.get("/api/doctor")
    assert resp.status_code == 200
    data = resp.json()
    assert data["app"] == "Checker-Tool" and data["worst"] in ("ok", "warn", "info", "error")
    assert {"core", "sandbox", "api keys"} <= set(data["groups"])
