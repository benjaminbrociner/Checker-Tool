""".eml analysis: parsing, evidence, verdicts, HUD endpoint and CLI."""

from __future__ import annotations

import json
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
import respx
from fastapi.testclient import TestClient
from typer.testing import CliRunner

from checker import cli
from checker.checkers.base import Checker
from checker.checkers.emailchecks import EmailChecksChecker
from checker.checkers.heuristics import HeuristicsChecker
from checker.checkers.lookalike import LookalikeChecker
from checker.config import Settings
from checker.eml.analyze import attachment_checks, header_checks, lookup_candidates
from checker.eml.parse import (
    InvalidEmailError,
    attachment_flags,
    parse_authentication_results,
    parse_eml,
    select_auth,
    sniff,
    unwrap,
)
from checker.models import CheckStatus, IndicatorType, Verdict
from checker.pipeline import Pipeline
from checker.report.serialize import report_to_dict
from checker.scoring import ScoringConfig
from checker.web.app import CSRF_HEADER, CSRF_VALUE, create_app

from .conftest import make_settings
from .eml_samples import FAKE_PE, clean_email, phishing_email, text_only_email

LOCAL = [HeuristicsChecker, EmailChecksChecker, LookalikeChecker]


# --- parsing -----------------------------------------------------------------
def test_parse_phishing_headers() -> None:
    s = parse_eml(phishing_email(), filename="C:\\Users\\me\\phish.eml").summary
    assert s.filename == "phish.eml"
    assert s.subject == "Your account has been limited"
    assert (s.from_name, s.from_address) == ("PayPal Service", "service@paypa1-secure.com")
    assert s.reply_to == "paypal.help.desk@gmail.com"
    assert s.return_path == "bounce@mailer.evil.net"
    assert s.auth.spf == "softfail" and s.auth.dmarc == "fail" and s.auth.dkim == "none"
    assert s.auth.authserv_id == "mx.google.com" and not s.auth.verified
    assert s.sender_ip == "93.184.216.34"  # from "designates ... as permitted sender"
    assert s.origin_ip == "93.184.215.14"  # bottom-most Received hop
    assert len(s.hops) == 2 and s.hops[0].by_host == "mx.google.com"


def test_parse_phishing_links_and_body() -> None:
    s = parse_eml(phishing_email()).summary
    by_url = {link.url: link for link in s.links}
    login = by_url["https://paypa1-secure.com/login?id=victim"]
    assert login.mismatch and login.text_domain == "www.paypal.com"
    assert by_url["https://collect.evil-cdn.example/p"].unwrapped_from == "safelinks"
    assert "https://paypa1-secure.com/post" in by_url  # form action
    assert s.has_form and s.has_html
    assert s.remote_images == 1 and s.remote_image_hosts == ["track.evil-cdn.example"]
    assert "alert(1)" not in s.body_preview  # script content never becomes "text"


def test_parse_attachments_hashed_and_flagged() -> None:
    parsed = parse_eml(phishing_email())
    atts = {a.filename: a for a in parsed.summary.attachments}
    exe = atts["Invoice_8812.pdf.exe"]
    assert exe.detected_type == "pe" and exe.size == len(FAKE_PE)
    assert {"executable", "double_extension"} <= set(exe.flags)
    assert len(exe.sha256) == 64 and len(exe.md5) == 32
    fake_pdf = atts["statement.pdf"]
    assert fake_pdf.detected_type == "html" and "type_mismatch" in fake_pdf.flags
    rlo = next(a for a in parsed.summary.attachments if a.filename and "\u202e" in a.filename)
    assert "bidi_name" in rlo.flags


@pytest.mark.parametrize(
    "data",
    [b"", b"   \n", b"just some text\nwith no headers", b"\x89PNG\r\n\x1a\n binary"],
)
def test_rejects_non_email(data: bytes) -> None:
    with pytest.raises(InvalidEmailError):
        parse_eml(data)


def test_mbox_from_line_and_malformed_headers() -> None:
    data = b"From someone Mon Nov 16 2026\n" + text_only_email(
        From="=?utf-8?q?broken", To="", Subject="=?bad?=", Date="not a date"
    )
    s = parse_eml(data).summary
    assert s.from_address is None and s.date in (None, "not a date")
    assert s.body_preview.startswith("Please call me back")


def test_part_limit_and_deep_nesting_are_bounded() -> None:
    boundary = b"b"
    parts = b"".join(b"--b\r\nContent-Type: text/plain\r\n\r\nx\r\n" for _ in range(400))
    data = (
        b"From: a@b.example.com\r\nSubject: many\r\nMIME-Version: 1.0\r\n"
        b'Content-Type: multipart/mixed; boundary="'
        + boundary
        + b'"\r\n\r\n'
        + parts
        + b"--b--\r\n"
    )
    s = parse_eml(data).summary
    assert s.truncated and s.parts == 300


def test_auth_results_formats() -> None:
    microsoft = parse_authentication_results(
        "spf=pass (sender IP is 40.107.1.1) smtp.mailfrom=contoso.com; dkim=pass "
        "(signature was verified) header.d=contoso.com;dmarc=pass action=none "
        "header.from=contoso.com;compauth=pass reason=100"
    )
    assert microsoft.authserv_id is None
    assert (microsoft.spf, microsoft.dkim, microsoft.dmarc) == ("pass", "pass", "pass")
    assert microsoft.header_from == "contoso.com"
    multi_dkim = parse_authentication_results("mx.example; dkim=fail; dkim=pass; spf=none")
    assert multi_dkim.dkim == "pass"


def test_trusted_authserv_id_selects_and_verifies() -> None:
    forged = "mx.corp.example; spf=pass; dkim=pass; dmarc=pass"
    real = "mx.google.com; spf=fail; dmarc=fail"
    # Attackers can put a fake "pass" header in the message; only the trusted one counts.
    auth, _ = select_auth([forged, real], [], ["mx.google.com"])
    assert auth.verified and auth.dmarc == "fail"
    untrusted, _ = select_auth([forged, real], [], [])
    assert not untrusted.verified and untrusted.authserv_id == "mx.corp.example"
    spf_only, ip = select_auth([], ["Pass (domain of x) client-ip=8.8.4.4;"], [])
    assert spf_only.source == "received-spf" and spf_only.spf == "pass" and ip == "8.8.4.4"


@pytest.mark.parametrize(
    ("url", "target", "wrapper"),
    [
        (
            "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Fa&data=1",
            "https://evil.example/a",
            "safelinks",
        ),
        (
            "https://urldefense.com/v3/__https://evil.example/b__;!!abc$",
            "https://evil.example/b",
            "proofpoint",
        ),
        (
            "https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.example_c&d=x",
            "https://evil.example/c",
            "proofpoint",
        ),
        (
            "https://www.google.com/url?q=https://evil.example/d",
            "https://evil.example/d",
            "google-redirect",
        ),
        ("https://plain.example/", "https://plain.example/", None),
    ],
)
def test_unwrap_rewritten_links(url: str, target: str, wrapper: str | None) -> None:
    assert unwrap(url) == (target, wrapper)


def test_sniff_and_flags() -> None:
    assert sniff(b"%PDF-1.7") == "pdf"
    assert sniff(b"\x00" * 0x8001 + b"CD001") == "iso"
    assert sniff(b"\xef\xbb\xbf  <HTML>") == "html"
    assert attachment_flags("invoice.pdf   .exe", None, b"x") == ["executable", "double_extension"]
    assert "encrypted_archive" in attachment_flags("a.zip", "zip", b"PK\x03\x04\x14\x00\x01\x00x")
    assert attachment_flags("report.docx", "zip", b"PK\x03\x04\x14\x00\x00\x00x") == []
    assert attachment_flags("photo.jpg", "jpeg", b"\xff\xd8\xff") == []


# --- evidence ----------------------------------------------------------------
def test_header_evidence(scoring: ScoringConfig) -> None:
    s = parse_eml(phishing_email()).summary
    params = scoring.params_for("lookalike")
    result = header_checks(
        s,
        free_params=scoring.params_for("emailchecks"),
        protected=params["protected_domains"],
        known_legitimate=params["known_legitimate"],
    )
    ids = {sig.id for sig in result.signals}
    assert {
        "email.dmarc_fail",
        "email.spf_fail",
        "email.reply_to_mismatch",
        "email.return_path_mismatch",
        "email.display_name_spoof",
    } <= ids
    assert not result.vouches


@pytest.mark.parametrize(
    ("from_header", "spoof"),
    [
        ('"support@paypal.com" <x@evil-site.com>', True),
        ('"DHL Express" <noreply@dhl.de>', False),  # the brand's own country domain
        ('"Microsoft account" <account-security-noreply@accountprotection.microsoft.com>', False),
        ('"Jane Doe" <jane@example.org>', False),
    ],
)
def test_display_name_spoof(scoring: ScoringConfig, from_header: str, spoof: bool) -> None:
    s = parse_eml(text_only_email(From=from_header, Subject="x")).summary
    params = scoring.params_for("lookalike")
    result = header_checks(
        s,
        free_params=scoring.params_for("emailchecks"),
        protected=params["protected_domains"],
        known_legitimate=params["known_legitimate"],
    )
    assert any(sig.id == "email.display_name_spoof" for sig in result.signals) is spoof


def test_attachment_evidence_grouped() -> None:
    result = attachment_checks(parse_eml(phishing_email()).summary)
    ids = {sig.id for sig in result.signals}
    assert {
        "email.executable_attachment",
        "email.double_extension",
        "email.filename_spoofing",
        "email.attachment_type_mismatch",
    } <= ids


def test_lookup_priority() -> None:
    cands = lookup_candidates(parse_eml(phishing_email()).summary)
    kinds = [c.kind for c in cands]
    assert kinds[:3] == [IndicatorType.FILE] * 3  # attachments first (full analysis)
    assert [c.attachment for c in cands[:3]] == [0, 1, 2]
    assert cands[3].value == "service@paypa1-secure.com"
    assert cands[4].value == "paypal.help.desk@gmail.com"  # Reply-To on another domain
    assert cands[5].reason == "link with misleading text"
    ips = [c.value for c in cands if c.kind is IndicatorType.IP]
    assert ips == ["93.184.216.34", "93.184.215.14"]
    assert kinds[-2:] == [IndicatorType.IP, IndicatorType.IP]  # relay IPs last (context)
    assert "https://track.evil-cdn.example/pixel.gif?u=victim" not in {c.value for c in cands}


# --- whole-email verdicts ------------------------------------------------------
async def test_phishing_email_offline_is_malicious(make_pipeline: Callable[..., Pipeline]) -> None:
    pipeline = make_pipeline()
    report = await pipeline.scan_eml(phishing_email(), filename="phish.eml", lookups=False)
    assert report.verdict is Verdict.MALICIOUS
    assert report.indicator.type is IndicatorType.EML
    assert report.email is not None and not report.email.lookups
    assert report.children and all(
        c.status is CheckStatus.SKIPPED
        for child in report.children
        for c in child.checks
        if c.external
    )
    assert any("Offline mode" in n for n in report.notes)
    assert report.confidence.value == "low"  # nothing external corroborated it


async def test_unassessed_link_blocks_clean(make_pipeline: Callable[..., Pipeline]) -> None:
    report = await make_pipeline(LOCAL).scan_eml(clean_email(), lookups=False)
    # The link and sender can't be assessed offline, so it must not be called Clean.
    assert report.verdict is Verdict.UNKNOWN
    assert "couldn't be assessed" in report.summary


async def test_dmarc_pass_vouches_only_from_trusted_server(
    tmp_path: Path, make_pipeline: Callable[..., Pipeline]
) -> None:
    data = text_only_email(
        From="Partner <ops@partner-example.com>",
        Subject="Call",
        Authentication_Results="mx.corp.example; spf=pass; dkim=pass; dmarc=pass "
        "header.from=partner-example.com",
    )
    # Unverified (anyone can write this header into an email): never Clean.
    forged = await make_pipeline([]).scan_eml(data, lookups=False)
    assert forged.verdict is Verdict.UNKNOWN
    assert "unverified" in forged.summary
    # From the analyst's own mail server: it vouches.
    trusted = make_settings(tmp_path, trusted_authserv_ids=["mx.corp.example"])
    report = await make_pipeline([], settings_override=trusted).scan_eml(data, lookups=False)
    assert report.verdict is Verdict.CLEAN
    assert "DMARC" in report.summary and "not proof" in report.summary


async def test_free_mail_dmarc_pass_does_not_vouch(make_pipeline: Callable[..., Pipeline]) -> None:
    data = text_only_email(
        From="CEO <ceo.urgent@gmail.com>",
        Subject="Wire transfer",
        Authentication_Results=(
            "mx.google.com; dkim=pass; spf=pass; dmarc=pass header.from=gmail.com"
        ),
    )
    report = await make_pipeline([]).scan_eml(data, lookups=False)
    assert report.verdict is Verdict.UNKNOWN


async def test_malicious_child_drives_verdict(
    api: respx.MockRouter, make_pipeline: Callable[..., Pipeline]
) -> None:
    class FakeIntel(Checker):
        name = "test_intel"
        display_name = "FakeIntel"
        supported_types = frozenset({IndicatorType.URL})

        async def check(self, indicator):  # type: ignore[no-untyped-def]
            if "evil" in indicator.value:
                return self.result(
                    CheckStatus.OK,
                    signals=[self.signal("urlhaus.url_listed", "listed")],
                )
            return self.result(CheckStatus.OK, vouches=True)

    data = text_only_email(
        From="a@partner-example.com",
        Subject="docs",
        Authentication_Results="mx.corp.example; dmarc=pass",
    ).replace(b"Please call me back", b"See https://evil-site.com/doc and https://ok-site.com/")
    report = await make_pipeline([FakeIntel]).scan_eml(data)
    assert report.verdict is Verdict.MALICIOUS  # despite DMARC pass
    top = report.signals[0]
    assert top.id == "email.contains_malicious" and "evil-site.com/doc" in top.detail
    verdicts = {c.indicator.value: c.verdict for c in report.children}
    assert verdicts["https://ok-site.com/"] is Verdict.CLEAN


async def test_indicator_limit_note(tmp_path: Path, make_pipeline: Callable[..., Pipeline]) -> None:
    settings = make_settings(tmp_path, eml_max_indicators=2)
    report = await make_pipeline(LOCAL, settings_override=settings).scan_eml(
        phishing_email(), lookups=False
    )
    assert len(report.children) == 2
    assert any("were not looked up" in n for n in report.notes)


async def test_too_large_rejected(tmp_path: Path, make_pipeline: Callable[..., Pipeline]) -> None:
    settings = make_settings(tmp_path, max_eml_bytes=1024)
    with pytest.raises(InvalidEmailError):
        await make_pipeline(LOCAL, settings_override=settings).scan_eml(b"x" * 2000)


async def test_output_defanged_but_filenames_readable(
    make_pipeline: Callable[..., Pipeline],
) -> None:
    report = await make_pipeline(LOCAL).scan_eml(phishing_email(), lookups=False)
    out = report_to_dict(report)
    text = json.dumps(out)
    assert "https://paypa1" not in text and "hxxps://paypa1-secure[.]com" in text
    names = [a["filename"] for a in out["email"]["attachments"]]
    assert "Invoice_8812.pdf.exe" in names
    assert "reportfdp.scr" in names  # bidi override stripped from display
    assert "\u202e" not in text
    assert "\n" in out["email"]["body_preview"] or out["email"]["body_preview"]
    assert out["children"] and out["children"][0]["schema_version"] == 1


async def test_history_records_email(
    make_pipeline: Callable[..., Pipeline], tmp_path: Path
) -> None:
    pipeline = make_pipeline(LOCAL)
    await pipeline.scan_eml(phishing_email(), lookups=False)
    assert pipeline.store is not None
    item = pipeline.store.history_list()[0]
    assert item["type"] == "eml" and item["indicator"] == "Your account has been limited"
    full = pipeline.store.history_get(item["id"])
    assert full is not None and full["email"]["subject"] == "Your account has been limited"


# --- web endpoint --------------------------------------------------------------
@pytest.fixture
def web(settings: Settings, make_pipeline: Callable[..., Pipeline]) -> Iterator[TestClient]:
    app = create_app(settings, pipeline=make_pipeline(LOCAL))
    with TestClient(app, base_url="http://127.0.0.1:8765") as tc:
        yield tc


def post_eml(client: TestClient, data: bytes, **headers: str) -> object:
    return client.post(
        "/api/scan-eml?filename=phish.eml&lookups=false",
        content=data,
        headers={CSRF_HEADER: CSRF_VALUE, "Content-Type": "application/octet-stream", **headers},
    )


def test_web_scan_eml(web: TestClient) -> None:
    resp = post_eml(web, phishing_email())
    assert resp.status_code == 200  # type: ignore[attr-defined]
    data = resp.json()  # type: ignore[attr-defined]
    assert data["verdict"] == "Malicious" and data["email"]["filename"] == "phish.eml"


def test_web_scan_eml_requires_csrf(web: TestClient) -> None:
    resp = web.post(
        "/api/scan-eml", content=phishing_email(), headers={"Content-Type": "message/rfc822"}
    )
    assert resp.status_code == 403


def test_web_scan_eml_rejects_form_posts(web: TestClient) -> None:
    resp = post_eml(web, b"a=b", **{"Content-Type": "application/x-www-form-urlencoded"})
    assert resp.status_code == 415  # type: ignore[attr-defined]


def test_web_scan_eml_errors(web: TestClient, settings: Settings) -> None:
    assert post_eml(web, b"not an email").status_code == 400  # type: ignore[attr-defined]
    huge = b"x" * (settings.max_eml_bytes + 1)
    assert post_eml(web, huge).status_code == 413  # type: ignore[attr-defined]
    assert post_eml(web, b"").status_code == 400  # type: ignore[attr-defined]


def test_status_reports_upload_limit(web: TestClient, settings: Settings) -> None:
    assert web.get("/api/status").json()["max_eml_bytes"] == settings.max_eml_bytes


# --- CLI -----------------------------------------------------------------------
def test_cli_scan_eml_offline_json(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHECKER_DATA_DIR", str(tmp_path / "data"))
    for key in ("VT_API_KEY", "ABUSEIPDB_API_KEY", "ABUSECH_AUTH_KEY"):
        monkeypatch.setenv(key, "")
    monkeypatch.chdir(tmp_path)  # no project .env
    cli.get_settings.cache_clear()
    path = tmp_path / "phish.eml"
    path.write_bytes(phishing_email())
    result = CliRunner().invoke(cli.app, ["scan-eml", str(path), "--offline", "--json"])
    cli.get_settings.cache_clear()
    assert result.exit_code == 20, result.output
    data = json.loads(result.stdout)
    assert data["indicator"]["type"] == "eml" and data["verdict"] == "Malicious"


def test_cli_scan_eml_text_and_errors(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("CHECKER_DATA_DIR", str(tmp_path / "data"))
    monkeypatch.setenv("COLUMNS", "200")
    monkeypatch.chdir(tmp_path)
    cli.get_settings.cache_clear()
    path = tmp_path / "phish.eml"
    path.write_bytes(phishing_email())
    ok = CliRunner().invoke(cli.app, ["scan-eml", str(path), "--offline"])
    missing = CliRunner().invoke(cli.app, ["scan-eml", str(tmp_path / "nope.eml")])
    bad = tmp_path / "bad.eml"
    bad.write_bytes(b"\x00\x01binary")
    invalid = CliRunner().invoke(cli.app, ["scan-eml", str(bad)])
    cli.get_settings.cache_clear()
    assert ok.exit_code == 20 and "Invoice_8812.pdf.exe" in ok.stdout
    assert missing.exit_code == 2 and invalid.exit_code == 2


def test_bare_urls_in_html_only_body() -> None:
    raw = (
        b"From: a@b.example\r\nTo: c@d.example\r\nSubject: x\r\nMIME-Version: 1.0\r\n"
        b"Content-Type: text/html; charset=utf-8\r\n\r\n"
        b"<p>Copy this into your browser: https://bare-link.evil.example/pay</p>"
        b'<p><a href="https://real-target.example/x">https://shown-only.example/</a></p>'
    )
    urls = {link.url for link in parse_eml(raw).summary.links}
    assert "https://bare-link.evil.example/pay" in urls
    assert "https://real-target.example/x" in urls
    assert "https://shown-only.example/" not in urls  # anchor text isn't a link target
