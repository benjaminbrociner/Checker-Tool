from __future__ import annotations

import json

import pytest
from typer.testing import CliRunner

from checker import cli
from checker.detect import InvalidIndicatorError
from checker.models import IndicatorType, Report, Verdict
from tests.conftest import sample_report

runner = CliRunner()


@pytest.fixture
def fake_scan(monkeypatch: pytest.MonkeyPatch) -> dict[str, Report]:
    holder = {"report": sample_report()}

    async def _fake(indicator: str, forced: IndicatorType | None, use_cache: bool) -> Report:
        if indicator == "bad input":
            raise InvalidIndicatorError("Not a valid domain name.")
        return holder["report"]

    monkeypatch.setattr(cli, "_scan", _fake)
    return holder


@pytest.mark.parametrize(
    ("verdict", "code"),
    [(Verdict.CLEAN, 0), (Verdict.SUSPICIOUS, 10), (Verdict.MALICIOUS, 20), (Verdict.UNKNOWN, 30)],
)
def test_exit_code_per_verdict(fake_scan: dict[str, Report], verdict: Verdict, code: int) -> None:
    fake_scan["report"] = sample_report(verdict)
    result = runner.invoke(cli.app, ["scan", "evil.example"])
    assert result.exit_code == code


def test_json_output_is_defanged(fake_scan: dict[str, Report]) -> None:
    result = runner.invoke(cli.app, ["scan", "evil.example", "--json"])
    data = json.loads(result.stdout)
    assert data["indicator"]["value"] == "hxxps://evil[.]example/payload"
    assert "raw_value" not in data["indicator"]
    assert data["signals"][0]["detail"] == "URL listed; also seen on evil[.]example"
    assert data["signals"][0]["evidence"] == {"host": "evil[.]example"}
    assert data["checks"][0]["facts"] == {"host": "evil[.]example"}
    assert "https://" not in result.stdout


def test_raw_iocs_flag(fake_scan: dict[str, Report]) -> None:
    result = runner.invoke(cli.app, ["scan", "x.example", "--json", "--raw-iocs"])
    data = json.loads(result.stdout)
    assert data["indicator"]["raw_value"] == "https://evil.example/payload"
    # Evidence stays defanged even with --raw-iocs.
    assert data["signals"][0]["detail"] == "URL listed; also seen on evil[.]example"


def test_text_output(fake_scan: dict[str, Report]) -> None:
    result = runner.invoke(cli.app, ["scan", "evil.example"])
    assert "MALICIOUS" in result.stdout
    assert "hxxps://evil[.]example/payload" in result.stdout
    assert "urlhaus.url_listed" in result.stdout


def test_invalid_input_exit_2(fake_scan: dict[str, Report]) -> None:
    result = runner.invoke(cli.app, ["scan", "bad input"])
    assert result.exit_code == 2
    assert "Invalid indicator" in result.output


def test_markup_in_third_party_text_is_not_interpreted(fake_scan: dict[str, Report]) -> None:
    report = sample_report()
    report.signals[0].detail = "[bold red]pwned[/bold red] \x1b[2J"
    fake_scan["report"] = report
    result = runner.invoke(cli.app, ["scan", "evil.example"])
    assert "[bold red]pwned[/bold red]" in result.stdout
    assert "\x1b[2J" not in result.stdout


@pytest.mark.parametrize(
    ("fmt", "needle"),
    [("md", "## Checker-Tool: Malicious"), ("csv", "type,value,verdict"), ("stix", '"bundle"')],
)
def test_format_option(fake_scan: dict[str, Report], fmt: str, needle: str) -> None:
    result = runner.invoke(cli.app, ["scan", "evil.example", "--format", fmt])
    assert result.exit_code == 20 and needle in result.stdout


def test_format_and_json_conflict(fake_scan: dict[str, Report]) -> None:
    result = runner.invoke(cli.app, ["scan", "evil.example", "--json", "-f", "md"])
    assert result.exit_code == 2


@pytest.fixture
def fake_bulk(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    seen: list[str] = []

    async def _fake(found: list[object], use_cache: bool) -> list[Report | str]:
        out: list[Report | str] = []
        for f in found:
            value = f.value  # type: ignore[attr-defined]
            seen.append(value)
            if value == "10.9.9.9":
                out.append("Not allowed.")
            elif "evil" in value:
                out.append(sample_report(Verdict.MALICIOUS))
            else:
                out.append(sample_report(Verdict.CLEAN, 0))
        return out

    monkeypatch.setattr(cli, "_scan_bulk", _fake)
    return seen


def test_scan_bulk_from_stdin(fake_bulk: list[str]) -> None:
    text = "Alert: beacon to hxxps://evil[.]com/x from 10.9.9.9; also good.org"
    result = runner.invoke(cli.app, ["scan-bulk", "-", "--json"], input=text)
    assert result.exit_code == 20  # worst verdict wins
    items = json.loads(result.stdout)["items"]
    assert fake_bulk == ["https://evil.com/x", "10.9.9.9", "good.org"]
    assert [i["verdict"] for i in items] == ["Malicious", "Error", "Clean"]
    assert items[1]["indicator"] == "10[.]9[.]9[.]9"


def test_scan_bulk_csv_and_errors(fake_bulk: list[str], tmp_path: object) -> None:
    from pathlib import Path

    path = Path(str(tmp_path)) / "alert.txt"
    path.write_text("only good.org here")
    result = runner.invoke(cli.app, ["scan-bulk", str(path), "-f", "csv"])
    assert result.exit_code == 0 and result.stdout.startswith("type,indicator,verdict")
    assert runner.invoke(cli.app, ["scan-bulk", "-"], input="nothing").exit_code == 2
    assert runner.invoke(cli.app, ["scan-bulk", str(path) + ".missing"]).exit_code == 2
    assert runner.invoke(cli.app, ["scan-bulk", str(path), "-f", "stix"]).exit_code == 2


def test_scan_bulk_tolerates_non_utf8_stdin(fake_bulk: list[str]) -> None:
    result = runner.invoke(cli.app, ["scan-bulk", "-"], input=b"good.org \xff\xfa\n")
    assert result.exit_code == 0 and fake_bulk == ["good.org"]


@pytest.mark.parametrize(
    ("fmt", "needle"),
    [
        ("blocklist", "# Checker-Tool"),
        ("suricata", "Suricata/Snort rules"),
        ("attack", '"domain": "enterprise-attack"'),
    ],
)
def test_defensive_export_formats(fake_scan: dict[str, Report], fmt: str, needle: str) -> None:
    fake_scan["report"] = sample_report(Verdict.MALICIOUS)
    result = runner.invoke(cli.app, ["scan", "evil.example", "--format", fmt])
    assert result.exit_code == 20 and needle in result.stdout


@pytest.mark.parametrize("fmt", ["md", "stix", "blocklist", "suricata", "attack", "sigma", "yara"])
def test_scan_bulk_rejects_report_only_formats(fmt: str, tmp_path) -> None:  # type: ignore[no-untyped-def]
    path = tmp_path / "iocs.txt"
    path.write_text("evil.example 203.0.113.9\n")
    result = runner.invoke(cli.app, ["scan-bulk", str(path), "--format", fmt])
    assert result.exit_code == 2
    assert "supports text, json and csv" in result.output


def test_scan_eml_accepts_tlp(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:  # type: ignore[no-untyped-def]
    async def _fake(data: bytes, name: str, use_cache: bool, lookups: bool) -> Report:
        return sample_report()

    monkeypatch.setattr(cli, "_scan_eml", _fake)
    path = tmp_path / "m.eml"
    path.write_bytes(b"From: a@b.example\n\nhi\n")
    result = runner.invoke(cli.app, ["scan-eml", str(path), "--format", "md", "--tlp", "red"])
    assert "TLP:RED" in result.stdout
