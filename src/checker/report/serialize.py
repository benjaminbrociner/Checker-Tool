"""Convert a Report into its output form: sanitized and defanged.

This is the single choke point for every output (CLI text, JSON, web HUD,
history), so defanging and sanitizing can't be forgotten in one of them.
"""

from __future__ import annotations

from typing import Any

from checker.defang import defang, defang_filename
from checker.models import EmailSummary, FileSummary, IndicatorType, Report
from checker.sanitize import clean_text, deep_clean

SCHEMA_VERSION = 1
DISCLAIMER = (
    "Automated risk assessment, not a certainty. Verdicts reflect the evidence listed; "
    "verify before taking action."
)


# Indicators keep their full length (URLs with long query strings) so exports stay exact.
INDICATOR_MAX = 2048


def _safe(text: str | None, limit: int = 1000) -> str | None:
    return None if text is None else defang(clean_text(text, limit))


def _filename(name: str | None, limit: int = 255) -> str | None:
    # File names stay readable ("invoice.pdf.exe", not "invoice[.]pdf[.]exe"), but
    # URLs/domains/addresses inside them are defanged; sanitizing strips the
    # bidi/invisible characters used to fake extensions.
    return defang_filename(clean_text(name, limit)) if name else None


def email_to_dict(email: EmailSummary) -> dict[str, Any]:
    data = email.model_dump(exclude={"filename", "attachments", "body_preview"})
    out: dict[str, Any] = deep_clean(data, defang)
    out["filename"] = _filename(email.filename)
    out["body_preview"] = defang(clean_text(email.body_preview, 4000, keep_newlines=True))
    out["attachments"] = [
        {
            **deep_clean(att.model_dump(exclude={"filename"}), defang),
            "filename": _filename(att.filename),
        }
        for att in email.attachments
    ]
    return out


def file_to_dict(summary: FileSummary) -> dict[str, Any]:
    data = summary.model_dump(exclude={"filename", "members", "code_preview", "facts"})
    out: dict[str, Any] = deep_clean(data, defang)
    out["filename"] = _filename(summary.filename)
    # Facts can carry URLs (LNK arguments, PDF keywords): defanged like everything else.
    out["facts"] = deep_clean(summary.facts, defang)
    out["members"] = [
        {**deep_clean(m.model_dump(exclude={"path"}), defang), "path": _filename(m.path, 1000)}
        for m in summary.members
    ]
    out["code_preview"] = (
        defang(clean_text(summary.code_preview, 20_000, keep_newlines=True))
        if summary.code_preview
        else None
    )
    return out


def report_to_dict(report: Report, *, raw_iocs: bool = False) -> dict[str, Any]:
    """Output dict for a report.

    raw_iocs=True adds the un-defanged primary indicator (for SOAR actions such
    as blocking). Evidence text stays defanged either way.
    """
    ind = report.indicator
    # A file is shown by its name (readable, not defanged); everything else is defanged.
    shown = (
        _filename(ind.value) if ind.type is IndicatorType.FILE else _safe(ind.value, INDICATOR_MAX)
    )
    indicator: dict[str, Any] = {
        "value": shown,
        "type": ind.type.value,
        "hash_type": ind.hash_type.value if ind.hash_type else None,
        "host": _safe(ind.host),
        "registered_domain": _safe(ind.registered_domain),
        "is_internal": ind.is_internal,
        "internal_reason": ind.internal_reason,
    }
    if raw_iocs:
        indicator["raw_value"] = clean_text(ind.value, INDICATOR_MAX)
        indicator["raw_host"] = clean_text(ind.host) if ind.host else None

    signals = [
        {
            "id": clean_text(s.id, 120),
            "source": clean_text(s.source, 120),
            "detail": _safe(s.detail),
            "evidence": deep_clean(s.evidence, defang),
            "strength": s.strength,
            "weight": s.weight,
            "contribution": s.contribution,
            "attack": [clean_text(t, 20) for t in s.attack],
        }
        for s in report.signals
    ]
    checks = [
        {
            "source": clean_text(c.source, 120),
            "status": c.status.value,
            "message": _safe(c.message),
            "facts": deep_clean(c.facts, defang),
            "vouches": c.vouches,
            "cached": c.cached,
            "duration_ms": c.duration_ms,
            "external": c.external,
        }
        for c in report.checks
    ]
    return {
        "schema_version": SCHEMA_VERSION,
        "indicator": indicator,
        "verdict": report.verdict.value,
        "score": report.score,
        "confidence": report.confidence.value,
        "summary": _safe(report.summary),
        "signals": signals,
        "checks": checks,
        "notes": [_safe(n) for n in report.notes],
        "generated_at": report.generated_at.isoformat(),
        "tool_version": report.tool_version,
        "disclaimer": DISCLAIMER,
        "email": email_to_dict(report.email) if report.email is not None else None,
        "file": file_to_dict(report.file) if report.file is not None else None,
        "children": [report_to_dict(c, raw_iocs=raw_iocs) for c in report.children],
        "history_id": report.history_id,
        "sightings": _sightings(report.sightings),
    }


def _sightings(seen: dict[str, Any] | None) -> dict[str, Any] | None:
    """Earlier local scans of this IOC; only known keys with plain values pass."""
    if not seen:
        return None
    return {
        "count": int(seen.get("count") or 0),
        "first_seen": float(seen.get("first_seen") or 0),
        "last_seen": float(seen.get("last_seen") or 0),
        "last_verdict": clean_text(str(seen.get("last_verdict") or ""), 20),
        "last_score": float(seen.get("last_score") or 0),
        "last_id": int(seen.get("last_id") or 0),
        "verdicts": {
            clean_text(str(k), 20): int(v) for k, v in (seen.get("verdicts") or {}).items()
        },
    }
