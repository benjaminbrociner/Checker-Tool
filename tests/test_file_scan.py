"""File scanning end to end: file verdicts, lookups of contents, email integration, HUD, CLI."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from email.message import EmailMessage
from email.policy import SMTP
from pathlib import Path
from typing import Any

import pytest
import respx
from fastapi.testclient import TestClient
from pydantic import ValidationError
from typer.testing import CliRunner

from checker import cli
from checker.checkers.base import Checker
from checker.config import Settings
from checker.files.protocol import WorkerResponse
from checker.files.sandbox import SandboxFailedError, SandboxUnavailableError
from checker.models import CheckResult, CheckStatus, Indicator, IndicatorType, Verdict
from checker.pipeline import Pipeline
from checker.report.serialize import report_to_dict
from checker.web.app import CSRF_HEADER, CSRF_VALUE, create_app

from . import file_samples as fs
from .conftest import make_settings

MakePipeline = Callable[..., Pipeline]


class FakeHashIntel(Checker):
    """Stands in for VirusTotal: knows EICAR as malicious and one hash as clean."""

    name = "test_hashintel"
    display_name = "HashIntel"
    supported_types = frozenset({IndicatorType.HASH})
    known_bad: frozenset[str] = frozenset()
    known_good: frozenset[str] = frozenset()

    async def check(self, indicator: Indicator) -> CheckResult:
        if indicator.value in self.known_bad:
            return self.result(
                CheckStatus.OK,
                "known bad",
                signals=[self.signal("vt.malicious_detections", "60 engines")],
            )
        if indicator.value in self.known_good:
            return self.result(CheckStatus.OK, "known good", vouches=True)
        return self.result(CheckStatus.NOT_FOUND, "unknown hash")


def intel(bad: set[str] | None = None, good: set[str] | None = None) -> type[Checker]:
    return type(
        "Intel",
        (FakeHashIntel,),
        {"known_bad": frozenset(bad or ()), "known_good": frozenset(good or ())},
    )


def sha256(data: bytes) -> str:
    import hashlib

    return hashlib.sha256(data).hexdigest()


# --- verdicts --------------------------------------------------------------------
async def test_unknown_file_with_no_findings_is_unknown(make_pipeline: MakePipeline) -> None:
    report = await make_pipeline([intel()]).scan_file(
        b"plain notes, nothing else", filename="notes.txt"
    )
    assert report.verdict is Verdict.UNKNOWN
    assert report.indicator.type is IndicatorType.FILE and report.indicator.value == "notes.txt"
    assert report.file is not None and report.file.sandbox == "test"


async def test_known_clean_hash_is_clean(make_pipeline: MakePipeline) -> None:
    data = b"harmless text file"
    report = await make_pipeline([intel(good={sha256(data)})]).scan_file(data, filename="a.txt")
    assert report.verdict is Verdict.CLEAN


async def test_static_findings_alone_make_it_malicious(make_pipeline: MakePipeline) -> None:
    report = await make_pipeline([intel()]).scan_file(fs.malicious_bat(), filename="update.bat")
    assert report.verdict is Verdict.MALICIOUS
    static = next(c for c in report.checks if c.source == "Static analysis")
    assert static.status is CheckStatus.OK and static.signals
    # Findings are grouped by id: one signal each.
    ids = [s.id for s in report.signals]
    assert len(ids) == len(set(ids))


async def test_eicar_yara_signal(make_pipeline: MakePipeline) -> None:
    report = await make_pipeline([intel()]).scan_file(fs.EICAR, filename="eicar.com")
    yara = next(s for s in report.signals if s.id == "file.yara_match")
    assert yara.strength == 0.75 and "CT_EICAR_Test_File" in yara.detail


async def test_member_hash_lookup_drives_verdict(make_pipeline: MakePipeline) -> None:
    inner = b"inner payload bytes"
    data = fs.zip_bytes({"readme.txt": inner})
    report = await make_pipeline([intel(bad={sha256(inner)})]).scan_file(data, filename="pack.zip")
    assert report.verdict is Verdict.MALICIOUS
    assert any(s.id == "file.contains_malicious" for s in report.signals)
    assert report.children[0].indicator.value == sha256(inner)


async def test_iocs_inside_are_looked_up_offline_mode_skips(make_pipeline: MakePipeline) -> None:
    pipeline = make_pipeline([intel()])
    report = await pipeline.scan_file(fs.malicious_bat(), filename="u.bat", lookups=False)
    urls = [c.indicator.value for c in report.children if c.indicator.type is IndicatorType.URL]
    assert "https://stage2.evil-cdn.example/a.ps1" in urls
    hash_check = next(c for c in report.checks if c.source == "HashIntel")
    assert hash_check.status is CheckStatus.SKIPPED
    assert any("Offline mode" in n for n in report.notes)


async def test_no_sandbox_means_no_parsing(make_pipeline: MakePipeline) -> None:
    async def unavailable(*_: Any) -> Any:
        raise SandboxUnavailableError("No sandbox available: test.")

    pipeline = make_pipeline([intel()])
    pipeline.worker_runner = unavailable
    report = await pipeline.scan_file(fs.malicious_bat(), filename="u.bat")
    static = next(c for c in report.checks if c.source == "Static analysis")
    assert static.status is CheckStatus.SKIPPED
    assert report.verdict is Verdict.UNKNOWN  # hash unknown + nothing parsed
    assert any("NOT parsed" in n for n in report.notes)


async def test_sandbox_failure_is_reported(make_pipeline: MakePipeline) -> None:
    async def broken(*_: Any) -> Any:
        raise SandboxFailedError("analysis timed out after 60s")

    pipeline = make_pipeline([intel()])
    pipeline.worker_runner = broken
    report = await pipeline.scan_file(b"x", filename="x.bin")
    static = next(c for c in report.checks if c.source == "Static analysis")
    assert static.status is CheckStatus.ERROR and "timed out" in static.message


async def test_too_large(tmp_path: Path, make_pipeline: MakePipeline) -> None:
    from checker.files.scan import FileTooLargeError

    settings = make_settings(tmp_path, max_file_bytes=1024)
    with pytest.raises(FileTooLargeError):
        await make_pipeline([intel()], settings_override=settings).scan_file(b"x" * 2000)


async def test_output_is_defanged_and_names_readable(make_pipeline: MakePipeline) -> None:
    report = await make_pipeline([intel()]).scan_file(
        fs.malicious_bat(), filename="Invoice.pdf.bat"
    )
    out = report_to_dict(report)
    text = json.dumps(out)
    assert out["indicator"]["value"] == "Invoice.pdf.bat"
    assert "https://stage2" not in text and "hxxps://stage2[.]evil-cdn[.]example" in text
    assert out["file"]["code_preview"] and "\n" in out["file"]["code_preview"]
    assert out["file"]["sha256"] == sha256(fs.malicious_bat())


async def test_history_records_file(make_pipeline: MakePipeline) -> None:
    pipeline = make_pipeline([intel()])
    await pipeline.scan_file(fs.EICAR, filename="eicar.com")
    assert pipeline.store is not None
    item = pipeline.store.history_list()[0]
    # ".com" reads as a domain, so the name is defanged
    assert item["type"] == "file" and item["indicator"] == "eicar[.]com"


# --- worker output is untrusted ------------------------------------------------------
@pytest.mark.parametrize(
    "payload",
    [
        {"ok": True, "result": {"findings": [{"id": "vt.malicious_detections", "detail": "x"}]}},
        {"ok": True, "result": {"findings": [{"id": "file.x", "detail": "x", "strength": 5}]}},
        {"ok": True, "result": {"unexpected": 1}},
        {"ok": True, "result": {"iocs": ["x" * 5000]}},
    ],
)
def test_worker_response_is_strictly_validated(payload: dict[str, Any]) -> None:
    with pytest.raises(ValidationError):
        WorkerResponse.model_validate_json(json.dumps(payload))


# --- email integration ----------------------------------------------------------------
def email_with_attachment(data: bytes, name: str, body: str) -> bytes:
    msg = EmailMessage()
    msg["From"] = "billing@partner-example.com"
    msg["To"] = "victim@corp.example"
    msg["Subject"] = "Invoice"
    msg["Authentication-Results"] = "mx.corp.example; spf=pass; dkim=pass; dmarc=pass"
    msg.set_content(body)
    msg.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return msg.as_bytes(policy=SMTP)


async def test_email_attachment_gets_full_analysis_with_body_password(
    tmp_path: Path, make_pipeline: MakePipeline
) -> None:
    archive = fs.encrypted_zip(
        tmp_path, {"Invoice.vbs": b'CreateObject("WScript.Shell").Run "x"'}, "Inv-2026"
    )
    if archive is None:
        pytest.skip("zip CLI not available")
    data = email_with_attachment(
        archive, "Invoice.zip", "The archive password is: Inv-2026\nThanks"
    )
    report = await make_pipeline([intel()]).scan_eml(data, lookups=False)
    child = next(c for c in report.children if c.indicator.type is IndicatorType.FILE)
    assert child.file is not None
    member = child.file.members[0]
    assert member.sha256 and "opened_with_password" in member.flags
    assert child.verdict in (Verdict.SUSPICIOUS, Verdict.MALICIOUS)
    assert any(s.id.startswith("email.contains_") for s in report.signals)


async def test_email_unknown_attachment_blocks_clean(make_pipeline: MakePipeline) -> None:
    data = email_with_attachment(b"%PDF-1.4\n%%EOF\n", "doc.pdf", "See attached.")
    report = await make_pipeline([intel()]).scan_eml(data)
    assert report.verdict is Verdict.UNKNOWN  # DMARC passed, but the attachment is unassessed


# --- HUD ------------------------------------------------------------------------------
@pytest.fixture
def web(settings: Settings, make_pipeline: MakePipeline) -> Iterator[TestClient]:
    app = create_app(settings, pipeline=make_pipeline([intel()]))
    with TestClient(app, base_url="http://127.0.0.1:8765") as tc:
        yield tc


def post_file(client: TestClient, data: bytes, ctype: str = "application/octet-stream") -> Any:
    return client.post(
        "/api/scan-file?filename=update.bat&lookups=false",
        content=data,
        headers={CSRF_HEADER: CSRF_VALUE, "Content-Type": ctype},
    )


def test_web_scan_file(web: TestClient) -> None:
    resp = post_file(web, fs.malicious_bat())
    assert resp.status_code == 200
    data = resp.json()
    assert data["indicator"]["type"] == "file" and data["file"]["filename"] == "update.bat"


def test_web_scan_file_guards(web: TestClient, settings: Settings) -> None:
    assert web.post("/api/scan-file", content=b"x").status_code == 403  # no CSRF header
    assert post_file(web, b"a=b", "application/x-www-form-urlencoded").status_code == 415
    assert post_file(web, b"").status_code == 400
    assert post_file(web, b"x" * (settings.max_file_bytes + 1)).status_code == 413
    assert web.get("/api/status").json()["max_file_bytes"] == settings.max_file_bytes


def post_upload(client: TestClient, data: bytes, name: str) -> Any:
    return client.post(
        f"/api/scan-upload?filename={name}&lookups=false",
        content=data,
        headers={CSRF_HEADER: CSRF_VALUE, "Content-Type": "application/octet-stream"},
    )


@pytest.mark.parametrize("name", ["phish.eml", "message.txt", "noname"])
def test_web_upload_routes_emails_by_content(web: TestClient, name: str) -> None:
    data = email_with_attachment(b"hello", "a.txt", "Hi there")
    resp = post_upload(web, data, name)
    assert resp.status_code == 200
    assert resp.json()["indicator"]["type"] == "eml"


def test_web_upload_program_named_eml_goes_to_sandbox(web: TestClient) -> None:
    resp = post_upload(web, fs.fake_pe(), "invoice.eml")
    assert resp.status_code == 200
    assert resp.json()["indicator"]["type"] == "file"


def test_web_upload_file(web: TestClient) -> None:
    resp = post_upload(web, fs.malicious_bat(), "update.bat")
    assert resp.json()["indicator"]["type"] == "file"


def test_heartbeat_needs_hud_header(web: TestClient) -> None:
    app = web.app
    app.state.last_activity = 0.0  # type: ignore[attr-defined]
    assert web.get("/api/heartbeat").status_code == 403
    assert app.state.last_activity == 0.0  # type: ignore[attr-defined]  # not kept alive
    assert web.get("/api/heartbeat", headers={CSRF_HEADER: CSRF_VALUE}).status_code == 200
    assert app.state.last_activity > 0  # type: ignore[attr-defined]


def test_looks_like_email() -> None:
    from checker.filetypes import looks_like_email

    assert looks_like_email(email_with_attachment(b"x", "a.txt", "hi"))
    assert looks_like_email(b"From x@y Mon Jan 1\nReceived: a\nFrom: b\nSubject: c\n\nbody")
    assert not looks_like_email(b"Subject: notes\nThis is just text with a colon: here\n")
    assert not looks_like_email(fs.malicious_bat())


# --- CLI ------------------------------------------------------------------------------
def test_cli_scan_file_requires_sandbox_or_reports_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, api: respx.MockRouter
) -> None:
    monkeypatch.setenv("CHECKER_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("COLUMNS", "200")
    for key in ("VT_API_KEY", "ABUSEIPDB_API_KEY", "ABUSECH_AUTH_KEY"):
        monkeypatch.setenv(key, "")
    monkeypatch.chdir(tmp_path)

    async def unavailable(*_: Any) -> Any:
        raise SandboxUnavailableError("No sandbox available: test.")

    monkeypatch.setattr("checker.files.scan.default_runner", unavailable)
    cli.get_settings.cache_clear()
    path = tmp_path / "update.bat"
    path.write_bytes(fs.malicious_bat())
    result = CliRunner().invoke(cli.app, ["scan-file", str(path), "--offline", "--json"])
    missing = CliRunner().invoke(cli.app, ["scan-file", str(tmp_path / "nope.bin")])
    cli.get_settings.cache_clear()
    assert result.exit_code == 30, result.output  # Unknown: nothing could be parsed
    assert json.loads(result.stdout)["indicator"]["type"] == "file"
    assert missing.exit_code == 2


# --- encrypted archives: default and supplied passwords -------------------------------
async def test_standalone_archive_tries_default_passwords(make_pipeline: MakePipeline) -> None:
    # Malware is conventionally shared as an archive locked with "infected".
    data = fs.encrypted_7z({"stage.bat": fs.malicious_bat()}, "infected")
    report = await make_pipeline([intel()]).scan_file(data, filename="sample.7z")
    assert report.file is not None
    member = next(m for m in report.file.members if m.path.endswith("stage.bat"))
    assert member.sha256 and "opened_with_password" in member.flags


async def test_standalone_archive_uses_supplied_password(make_pipeline: MakePipeline) -> None:
    data = fs.encrypted_7z({"stage.bat": fs.malicious_bat()}, "Acme2026!")
    pipeline = make_pipeline([intel()])
    locked = await pipeline.scan_file(data, filename="a.7z", record=False)
    opened = await pipeline.scan_file(data, filename="a.7z", passwords=["Acme2026!"])
    assert locked.file is not None and opened.file is not None
    assert not any(m.sha256 for m in locked.file.members)
    assert any("opened_with_password" in m.flags for m in opened.file.members)


def test_archive_password_list_order() -> None:
    from checker.files.scan import archive_password_list

    assert archive_password_list(None) == ["infected", "malware", "virus"]
    expected = ["s3cret", "virus", "infected", "malware"]
    assert archive_password_list(["s3cret", "virus", ""]) == expected


def test_web_scan_file_password(web: TestClient) -> None:
    data = fs.encrypted_7z({"stage.bat": fs.malicious_bat()}, "Acme2026!")
    resp = web.post(
        "/api/scan-upload?filename=a.7z&lookups=false&password=Acme2026!",
        content=data,
        headers={CSRF_HEADER: CSRF_VALUE, "Content-Type": "application/octet-stream"},
    )
    assert resp.status_code == 200
    assert any("opened_with_password" in m["flags"] for m in resp.json()["file"]["members"])


def test_cli_scan_file_password_and_tlp(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, api: respx.MockRouter
) -> None:
    monkeypatch.setenv("CHECKER_DATA_DIR", str(tmp_path / "data"))
    for key in ("VT_API_KEY", "ABUSEIPDB_API_KEY", "ABUSECH_AUTH_KEY"):
        monkeypatch.setenv(key, "")
    monkeypatch.delenv("CHECKER_TLP", raising=False)
    monkeypatch.chdir(tmp_path)
    seen: dict[str, Any] = {}

    async def runner(request: Any, *_: Any) -> Any:
        seen["passwords"] = list(request.passwords)
        raise SandboxUnavailableError("No sandbox available: test.")

    monkeypatch.setattr("checker.files.scan.default_runner", runner)
    cli.get_settings.cache_clear()
    path = tmp_path / "a.7z"
    path.write_bytes(b"7z-ish bytes")
    result = CliRunner().invoke(
        cli.app,
        ["scan-file", str(path), "--offline", "-p", "Acme2026!", "-f", "md", "--tlp", "amber"],
    )
    cli.get_settings.cache_clear()
    assert result.exit_code == 30, result.output
    assert seen["passwords"][:2] == ["Acme2026!", "infected"]
    assert "TLP:AMBER" in result.stdout
