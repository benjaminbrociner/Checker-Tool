"""Weighted, transparent scoring: signals x YAML weights -> score, verdict, confidence."""

from __future__ import annotations

from datetime import UTC, datetime
from importlib import resources
from pathlib import Path
from typing import Annotated, Any

import structlog
import yaml
from pydantic import BaseModel, Field, StringConstraints, model_validator

from checker import __version__
from checker.models import (
    ANSWERED_STATUSES,
    CheckResult,
    CheckStatus,
    Confidence,
    Indicator,
    Report,
    ScoredSignal,
    Verdict,
)

log = structlog.get_logger(__name__)


class Thresholds(BaseModel):
    malicious: float = Field(ge=0, le=100)
    suspicious: float = Field(ge=0, le=100)

    @model_validator(mode="after")
    def _ordered(self) -> Thresholds:
        if self.suspicious > self.malicious:
            raise ValueError("thresholds.suspicious must be <= thresholds.malicious")
        return self


class CleanRule(BaseModel):
    min_vouching_sources: int = Field(default=1, ge=1)


class ConfidenceRule(BaseModel):
    medium_at: int = Field(default=2, ge=1)
    high_at: int = Field(default=3, ge=1)


AttackId = Annotated[str, StringConstraints(pattern=r"^T\d{4}(?:\.\d{3})?$")]


class SignalWeight(BaseModel):
    weight: float = Field(ge=-100, le=100)
    description: str = ""
    attack: list[AttackId] = Field(default_factory=list)


class SourceConfig(BaseModel):
    cache_ttl: int = Field(default=3600, ge=0)
    rate_limit_per_minute: int = Field(default=0, ge=0)


class ScoringConfig(BaseModel):
    version: int = 1
    thresholds: Thresholds
    clean: CleanRule = CleanRule()
    confidence: ConfidenceRule = ConfidenceRule()
    signals: dict[str, SignalWeight] = Field(default_factory=dict)
    params: dict[str, dict[str, Any]] = Field(default_factory=dict)
    sources: dict[str, SourceConfig] = Field(default_factory=dict)

    def weight_for(self, signal_id: str) -> float:
        entry = self.signals.get(signal_id)
        if entry is None:
            # Unknown signals still appear in the report (weight 0) so nothing is hidden.
            log.warning("scoring.unweighted_signal", signal_id=signal_id)
            return 0.0
        return entry.weight

    def attack_for(self, signal_id: str) -> list[str]:
        entry = self.signals.get(signal_id)
        return list(entry.attack) if entry else []

    def params_for(self, source: str) -> dict[str, Any]:
        return self.params.get(source, {})

    def source_config(self, source: str) -> SourceConfig:
        return self.sources.get(source, SourceConfig())


def load_scoring_config(path: Path | None = None) -> ScoringConfig:
    """Load the scoring profile from `path`, or the packaged default."""
    if path is not None:
        text = path.read_text(encoding="utf-8")
    else:
        text = resources.files("checker.data").joinpath("scoring.yaml").read_text("utf-8")
    # safe_load: the YAML must never be able to construct Python objects.
    raw = yaml.safe_load(text)
    if not isinstance(raw, dict):
        raise ValueError("scoring config must be a YAML mapping")
    return ScoringConfig.model_validate(raw)


def confidence_for(answered: int, cfg: ScoringConfig) -> Confidence:
    if answered >= cfg.confidence.high_at:
        return Confidence.HIGH
    if answered >= cfg.confidence.medium_at:
        return Confidence.MEDIUM
    return Confidence.LOW


def decide(score: float, vouching: int, cfg: ScoringConfig) -> Verdict:
    if score >= cfg.thresholds.malicious:
        return Verdict.MALICIOUS
    if score >= cfg.thresholds.suspicious:
        return Verdict.SUSPICIOUS
    if vouching >= cfg.clean.min_vouching_sources:
        return Verdict.CLEAN
    return Verdict.UNKNOWN


def _summary(
    verdict: Verdict,
    score: float,
    confidence: Confidence,
    signals: list[ScoredSignal],
    checks: list[CheckResult],
) -> str:
    driver_text = drivers_text(signals)
    answered = sum(1 for c in checks if c.external and c.status in ANSWERED_STATUSES)
    unavailable = sum(
        1
        for c in checks
        if c.external
        and c.status in (CheckStatus.SKIPPED, CheckStatus.ERROR, CheckStatus.RATE_LIMITED)
    )
    head = f"{verdict.value} (score {score:g}/100, {confidence.value} confidence)"
    if verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
        return f"{head}. Main drivers: {driver_text}."
    if verdict is Verdict.CLEAN:
        tail = f" Minor signals: {driver_text}." if driver_text else ""
        return (
            f"{head}. No significant risk signals from {answered} source(s) that answered; "
            f"this is not proof the indicator is safe.{tail}"
        )
    reason = f"{answered} source(s) answered, {unavailable} unavailable"
    tail = f" Signals seen: {driver_text}." if driver_text else ""
    return f"{head}. Not enough data to call it clean: {reason}.{tail}"


def score_signals(
    results: list[CheckResult], cfg: ScoringConfig
) -> tuple[list[ScoredSignal], float]:
    """Weight every signal; return them (strongest first) and the clamped total."""
    scored: list[ScoredSignal] = []
    for result in results:
        for sig in result.signals:
            weight = cfg.weight_for(sig.id)
            scored.append(
                ScoredSignal(
                    id=sig.id,
                    source=sig.source,
                    detail=sig.detail,
                    evidence=dict(sig.evidence),
                    strength=round(sig.strength, 3),
                    weight=weight,
                    contribution=round(weight * sig.strength, 1),
                    attack=cfg.attack_for(sig.id),
                )
            )
    scored.sort(key=lambda s: s.contribution, reverse=True)
    total = round(min(100.0, max(0.0, sum(s.contribution for s in scored))), 1)
    return scored, total


def drivers_text(signals: list[ScoredSignal], limit: int = 3) -> str:
    drivers = [s for s in signals if s.contribution > 0][:limit]
    return "; ".join(f"{s.source}: {s.detail}" for s in drivers)


def score_results(
    indicator: Indicator,
    results: list[CheckResult],
    cfg: ScoringConfig,
    notes: list[str] | None = None,
) -> Report:
    scored, total = score_signals(results, cfg)
    vouching = sum(1 for r in results if r.vouches and r.status is CheckStatus.OK)
    answered = sum(1 for r in results if r.external and r.status in ANSWERED_STATUSES)

    verdict = decide(total, vouching, cfg)
    # Unknown means "we don't know"; claiming high confidence in that would mislead.
    confidence = Confidence.LOW if verdict is Verdict.UNKNOWN else confidence_for(answered, cfg)

    return Report(
        indicator=indicator,
        score=total,
        verdict=verdict,
        confidence=confidence,
        summary=_summary(verdict, total, confidence, scored, results),
        signals=scored,
        checks=results,
        notes=list(notes or []),
        generated_at=datetime.now(UTC),
        tool_version=__version__,
    )
