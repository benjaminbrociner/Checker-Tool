from __future__ import annotations

from pathlib import Path

import pytest
from pydantic import ValidationError

from checker.models import (
    CheckResult,
    CheckStatus,
    Confidence,
    Indicator,
    IndicatorType,
    Signal,
    Verdict,
)
from checker.scoring import ScoringConfig, load_scoring_config, score_results

IND = Indicator(raw="8.8.8.8", value="8.8.8.8", type=IndicatorType.IP, host_is_ip=True)


def result(
    source: str,
    status: CheckStatus = CheckStatus.OK,
    signals: list[Signal] | None = None,
    vouches: bool = False,
    external: bool = True,
) -> CheckResult:
    return CheckResult(
        source=source, status=status, signals=signals or [], vouches=vouches, external=external
    )


def sig(signal_id: str, strength: float = 1.0) -> Signal:
    return Signal(id=signal_id, source="test", detail=signal_id, strength=strength)


def test_default_config_loads() -> None:
    cfg = load_scoring_config()
    assert cfg.thresholds.malicious > cfg.thresholds.suspicious
    assert cfg.weight_for("malwarebazaar.known_sample") > 0


def test_malicious(scoring: ScoringConfig) -> None:
    report = score_results(
        IND, [result("MB", signals=[sig("malwarebazaar.known_sample")])], scoring
    )
    assert report.verdict is Verdict.MALICIOUS
    assert report.score == 90
    assert report.signals[0].contribution == 90


def test_suspicious_from_partial_strength(scoring: ScoringConfig) -> None:
    report = score_results(
        IND,
        [result("AbuseIPDB", signals=[sig("abuseipdb.abuse_confidence", 0.5)], vouches=True)],
        scoring,
    )
    assert report.score == 37.5
    assert report.verdict is Verdict.SUSPICIOUS


def test_no_data_is_unknown_not_clean(scoring: ScoringConfig) -> None:
    results = [
        result("VirusTotal", CheckStatus.NOT_FOUND),
        result("URLhaus", CheckStatus.NOT_FOUND),
        result("AbuseIPDB", CheckStatus.SKIPPED),
    ]
    report = score_results(IND, results, scoring)
    assert report.verdict is Verdict.UNKNOWN
    assert report.confidence is Confidence.LOW
    assert "not enough data" in report.summary.lower()


def test_clean_requires_vouching_source(scoring: ScoringConfig) -> None:
    results = [
        result("VirusTotal", vouches=True),
        result("AbuseIPDB", vouches=True),
        result("URLhaus", CheckStatus.NOT_FOUND),
    ]
    report = score_results(IND, results, scoring)
    assert report.verdict is Verdict.CLEAN
    assert report.confidence is Confidence.HIGH
    assert "not proof" in report.summary


def test_vouching_from_errored_source_does_not_count(scoring: ScoringConfig) -> None:
    report = score_results(IND, [result("VT", CheckStatus.ERROR, vouches=True)], scoring)
    assert report.verdict is Verdict.UNKNOWN


def test_local_checks_dont_raise_confidence(scoring: ScoringConfig) -> None:
    results = [result("VT", vouches=True), result("Heuristics", external=False)]
    assert score_results(IND, results, scoring).confidence is Confidence.LOW


def test_negative_weight_clamps_at_zero(scoring: ScoringConfig) -> None:
    report = score_results(
        IND, [result("AbuseIPDB", signals=[sig("abuseipdb.whitelisted")], vouches=True)], scoring
    )
    assert report.score == 0
    assert report.signals[0].contribution == -20


def test_score_capped_at_100(scoring: ScoringConfig) -> None:
    signals = [sig("malwarebazaar.known_sample"), sig("urlhaus.payload_known")]
    assert score_results(IND, [result("x", signals=signals)], scoring).score == 100


def test_unweighted_signal_is_listed_with_zero(scoring: ScoringConfig) -> None:
    report = score_results(IND, [result("x", signals=[sig("new.unknown_signal")])], scoring)
    assert report.signals[0].weight == 0
    assert report.signals[0].id == "new.unknown_signal"


def test_signals_sorted_by_contribution(scoring: ScoringConfig) -> None:
    signals = [sig("heuristic.non_standard_port"), sig("urlhaus.url_listed")]
    report = score_results(IND, [result("x", signals=signals)], scoring)
    assert [s.id for s in report.signals] == ["urlhaus.url_listed", "heuristic.non_standard_port"]


def test_custom_config_file(tmp_path: Path) -> None:
    path = tmp_path / "custom.yaml"
    path.write_text(
        "thresholds: {malicious: 50, suspicious: 10}\n"
        "signals:\n  heuristic.ip_literal_host: {weight: 60}\n",
        encoding="utf-8",
    )
    cfg = load_scoring_config(path)
    report = score_results(IND, [result("H", signals=[sig("heuristic.ip_literal_host")])], cfg)
    assert report.verdict is Verdict.MALICIOUS


def test_invalid_thresholds_rejected(tmp_path: Path) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("thresholds: {malicious: 20, suspicious: 50}\n", encoding="utf-8")
    with pytest.raises(ValidationError):
        load_scoring_config(path)


def test_yaml_cannot_construct_objects(tmp_path: Path) -> None:
    path = tmp_path / "evil.yaml"
    path.write_text("!!python/object/apply:os.system ['echo pwned']\n", encoding="utf-8")
    with pytest.raises(Exception):  # noqa: B017 - any refusal is fine; executing is not
        load_scoring_config(path)
