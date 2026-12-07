"""Feature-parity additions: urlscan.io search, exports (Markdown/CSV/STIX), IOC extraction."""

from __future__ import annotations

import csv
import io
import json
from collections.abc import Callable

import respx

from checker.checkers.base import Checker
from checker.checkers.urlscan import SEARCH_URL, UrlscanChecker, escape
from checker.detect import detect
from checker.extract import extract_indicators
from checker.models import CheckStatus, IndicatorType, Verdict
from checker.pipeline import Pipeline
from checker.report.export import to_ioc_csv, to_markdown, to_stix
from checker.report.serialize import report_to_dict

from .conftest import sample_report


# --- urlscan.io -------------------------------------------------------------------
def scan_item(**page: object) -> dict[str, object]:
    return {
        "task": {
            "time": "2026-11-10T08:00:00.000Z",
            "url": "https://login-example.com/a",
            "uuid": "0b1c2d3e-0000-4000-8000-123456789abc",
        },
        "page": {"domain": "login-example.com", "ip": "203.0.113.9", "title": "Sign in", **page},
    }


async def test_urlscan_seen_before(
    api: respx.MockRouter, make_checker: Callable[..., Checker]
) -> None:
    route = api.get(SEARCH_URL).respond(
        200, json={"results": [scan_item(tlsAgeDays=2, asnname="AS-EXAMPLE")], "total": 3}
    )
    result = await make_checker(UrlscanChecker).check(detect("https://login-example.com/a"))
    assert route.calls[0].request.url.params["q"] == "page.domain:login\\-example.com"
    assert "API-Key" not in route.calls[0].request.headers  # anonymous by default
    assert result.status is CheckStatus.OK and result.facts["host_scans"] == 3
    assert result.facts["exact_url_scans"] == 1
    assert result.facts["scope"] == "this exact URL"
    assert result.facts["latest_scan"].startswith("https://urlscan.io/result/")
    assert [s.id for s in result.signals] == ["urlscan.new_tls_certificate"]
    assert not result.vouches  # context only


async def test_urlscan_prefers_exact_url_scan_and_labels_host_level(
    api: respx.MockRouter, make_checker: Callable[..., Checker]
) -> None:
    other = scan_item(title="Home page")
    other["task"] = {**other["task"], "url": "https://login-example.com/"}  # type: ignore[dict-item]
    exact = scan_item(title="Fake login")
    api.get(SEARCH_URL).respond(200, json={"results": [other, exact], "total": 2})
    checker = make_checker(UrlscanChecker)
    hit = await checker.check(detect("https://login-example.com/a"))
    assert hit.facts["page_title"] == "Fake login"  # the URL's own page, not the newest
    miss = await checker.check(detect("https://login-example.com/never-scanned"))
    assert "another page on login-example.com" in str(miss.facts["scope"])
    assert miss.facts["exact_url_scans"] == 0 and "this exact URL in 0" in miss.message


async def test_urlscan_never_seen_and_ip_query(
    api: respx.MockRouter, make_checker: Callable[..., Checker]
) -> None:
    route = api.get(SEARCH_URL).respond(200, json={"results": [], "total": 0})
    result = await make_checker(UrlscanChecker).check(detect("8.8.8.8"))
    assert route.calls[0].request.url.params["q"] == "page.ip:8.8.8.8"
    assert result.status is CheckStatus.NOT_FOUND


async def test_urlscan_quota(api: respx.MockRouter, make_checker: Callable[..., Checker]) -> None:
    api.get(SEARCH_URL).respond(429)
    result = await make_checker(UrlscanChecker).check(detect("example.org"))
    assert result.status is CheckStatus.RATE_LIMITED


def test_urlscan_escaping() -> None:
    assert escape('a-b.c/d:e"f') == 'a\\-b.c\\/d\\:e\\"f'


# --- IOC extraction -------------------------------------------------------------------
def test_extract_from_alert_text() -> None:
    text = """Alert: user clicked hxxps://login-micros0ft[.]com/auth?u=bob from 198.51.100.20.
    Sender: ceo@acme-payments[.]co. Attachment invoice.pdf (sha256
    E3B0C44298FC1C149AFBF4C8996FB92427AE41E4649B934CA495991B7852B855). Also see evil.zip and
    report.docx; internal host 10.0.0.5. Version 1.2.3.4 is not an IOC here? (it is an IP)."""
    found = {(f.kind, f.value) for f in extract_indicators(text)}
    assert (IndicatorType.URL, "https://login-micros0ft.com/auth?u=bob") in found
    assert (IndicatorType.EMAIL, "ceo@acme-payments.co") in found
    assert (IndicatorType.IP, "198.51.100.20") in found
    assert (
        IndicatorType.HASH,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    ) in found
    assert (IndicatorType.DOMAIN, "evil.zip") in found  # .zip is a real TLD
    values = {v for _, v in found}
    assert "invoice.pdf" not in values and "report.docx" not in values
    assert "login-micros0ft.com" not in values  # already covered by the URL
    assert "acme-payments.co" not in values  # already covered by the email


def test_extract_limit_and_dedup() -> None:
    text = " ".join(f"host{i}.example.com" for i in range(300)) + " HOST1.example.com"
    found = extract_indicators(text, limit=50)
    assert len(found) == 50 and len({f.value for f in found}) == 50


# --- exports ---------------------------------------------------------------------------
def test_markdown_is_ticket_safe() -> None:
    report = sample_report()
    report = report.model_copy(update={"summary": "x | y [click](https://evil.example) <b>"})
    md = to_markdown(report_to_dict(report))
    assert "## Checker-Tool: Malicious" in md
    assert "https://evil" not in md  # defanged
    assert "\\[click\\]" in md and "\\|" in md and "\\<b\\>" in md  # neutralized markup


def test_ioc_csv_includes_children() -> None:
    parent = sample_report().model_copy(update={"children": [sample_report()]})
    rows = list(csv.DictReader(io.StringIO(to_ioc_csv(report_to_dict(parent)))))
    assert len(rows) == 2 and rows[0]["value"] == "hxxps://evil[.]example/payload"
    assert rows[0]["context"] == "" and rows[1]["context"]


def test_csv_formula_guard() -> None:
    from checker.report.export import to_ioc_csv as export

    data = report_to_dict(sample_report())
    data["indicator"]["value"] = "=HYPERLINK(1)"
    assert export(data).splitlines()[1].startswith("url,'=HYPERLINK")


def test_stix_bundle() -> None:
    bundle = to_stix(report_to_dict(sample_report()))
    assert bundle["type"] == "bundle" and len(bundle["objects"]) == 1
    obj = bundle["objects"][0]
    assert obj["spec_version"] == "2.1" and obj["pattern_type"] == "stix"
    assert obj["pattern"] == "[url:value = 'https://evil.example/payload']"  # raw, machine-usable
    assert obj["indicator_types"] == ["malicious-activity"]
    again = to_stix(report_to_dict(sample_report()))["objects"][0]
    assert again["id"] != obj["id"]  # a new export is a new object, not a re-versioned one
    clean = to_stix(report_to_dict(sample_report(Verdict.CLEAN, 0)))
    assert clean["objects"] == []  # only Suspicious/Malicious by default
    json.dumps(bundle)


def test_stix_escapes_quotes() -> None:
    report = sample_report().model_copy(
        update={"indicator": detect("https://evil-site.com/a'b\\c", forced_type=IndicatorType.URL)}
    )
    pattern = to_stix(report_to_dict(report, raw_iocs=True))["objects"][0]["pattern"]
    assert pattern == "[url:value = 'https://evil-site.com/a\\'b\\\\c']"


async def test_pipeline_still_discovers_all(make_pipeline: Callable[..., Pipeline]) -> None:
    names = {c["name"] for c in make_pipeline().source_status()}
    assert "urlscan" in names


def test_stix_from_defanged_history_form() -> None:
    data = report_to_dict(sample_report())  # what history stores (defanged)
    assert data["indicator"]["value"].startswith("hxxps://")
    pattern = to_stix(data)["objects"][0]["pattern"]
    assert pattern == "[url:value = 'https://evil.example/payload']"


def test_stix_dedups_and_walks_children() -> None:
    parent = sample_report().model_copy(update={"children": [sample_report(), sample_report()]})
    assert len(to_stix(report_to_dict(parent))["objects"]) == 1


def test_stix_skips_internal_and_truncated() -> None:
    internal = sample_report().model_copy(
        update={"indicator": sample_report().indicator.model_copy(update={"is_internal": True})}
    )
    assert to_stix(report_to_dict(internal))["objects"] == []
    long_url = "https://evil-site.com/" + "a" * 3000
    base = sample_report()
    report = base.model_copy(
        update={"indicator": base.indicator.model_copy(update={"value": long_url})}
    )
    assert to_stix(report_to_dict(report, raw_iocs=True))["objects"] == []


def test_extract_is_linear() -> None:
    import time

    text = " ".join(f"10.0.{i // 256}.{i % 256}" for i in range(60_000))
    started = time.perf_counter()
    found = extract_indicators(text, limit=1000)
    assert len(found) == 1000 and time.perf_counter() - started < 3
