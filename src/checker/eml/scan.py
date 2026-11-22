"""Scan an .eml: parse it in the sandbox, look up what's inside, combine into one verdict.

The message is hostile input, so it's parsed by the sandbox worker, which also
statically analyzes the attachments in the same pass. If no sandbox exists,
headers and structure are parsed in a restricted subprocess (cleared
environment, rlimits, timeout) and attachments are only hashed.

Verdict for an email:
  score    = header + content + (un-analyzed) attachment signals
             + email.contains_*  (a link/attachment assessed Malicious/Suspicious)
             + email.context_*   (sender address / relay IP assessed bad: weaker)
  Clean    only if nothing scores and something vouches: DMARC passed in a
           header from YOUR mail server (CHECKER_TRUSTED_AUTHSERV_IDS) for a
           non-free-mail sender, or every link/attachment was assessed Clean.
           Any link or attachment we couldn't assess, or didn't look up (limit,
           invalid), makes it Unknown, never Clean.
"""

from __future__ import annotations

import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from functools import partial
from typing import TYPE_CHECKING

from checker import __version__
from checker.aggregate import children_result, gather_limited
from checker.config import human_bytes
from checker.detect import InvalidIndicatorError
from checker.eml.analyze import (
    Candidate,
    attachment_checks,
    content_checks,
    header_checks,
    lookup_candidates,
)
from checker.eml.parse import InvalidEmailError
from checker.files.protocol import EmailResult, WorkerRequest, WorkerResult
from checker.files.sandbox import SandboxFailedError, SandboxUnavailableError, default_limits
from checker.models import (
    ANSWERED_STATUSES,
    CheckResult,
    CheckStatus,
    Confidence,
    EmailSummary,
    FileSummary,
    Indicator,
    IndicatorType,
    Report,
    Verdict,
)
from checker.scoring import confidence_for, decide, drivers_text, score_signals

if TYPE_CHECKING:
    from checker.pipeline import Pipeline

PAYLOAD_TYPES = frozenset({IndicatorType.URL, IndicatorType.HASH, IndicatorType.FILE})


def _payload(children: list[Report]) -> list[Report]:
    return [c for c in children if c.indicator.type in PAYLOAD_TYPES]


def _context(children: list[Report]) -> list[Report]:
    return [c for c in children if c.indicator.type not in PAYLOAD_TYPES]


async def _parse(pipeline: Pipeline, data: bytes, filename: str | None) -> tuple[EmailResult, str]:
    """Parse in the sandbox (attachments analyzed too); without one, headers only."""
    from checker.files.scan import default_runner

    settings = pipeline.settings
    runner = pipeline.worker_runner or default_runner
    request = WorkerRequest(
        mode="eml",
        filename=filename[:300] if filename else None,
        size=len(data),
        trusted_authserv_ids=[t[:300] for t in settings.trusted_authserv_ids[:20]],
        limits=default_limits(settings),
    )
    try:
        try:
            async with pipeline.sandbox_slots:
                response, mode = await runner(request, data, settings, False)
        except SandboxUnavailableError:
            request = request.model_copy(update={"analyze_attachments": False})
            async with pipeline.sandbox_slots:
                response, mode = await runner(request, data, settings, True)
    except SandboxFailedError as exc:
        message = str(exc)
        if message.startswith("invalid email: "):
            raise InvalidEmailError(message.removeprefix("invalid email: ")) from None
        raise InvalidEmailError(f"The email could not be analyzed safely ({message}).") from None
    if response.email is None:
        raise InvalidEmailError("The email could not be analyzed (no result).")
    return response.email, mode


async def scan_eml(
    pipeline: Pipeline,
    data: bytes,
    *,
    filename: str | None = None,
    use_cache: bool = True,
    lookups: bool = True,
) -> Report:
    """Raises InvalidEmailError for unusable input; never raises for source failures."""
    settings = pipeline.settings
    if len(data) > settings.max_eml_bytes:
        raise InvalidEmailError(
            f"The file is larger than the {human_bytes(settings.max_eml_bytes)} limit."
        )
    parsed, mode = await _parse(pipeline, data, filename)
    summary = parsed.summary.model_copy(update={"lookups": lookups})
    analyzed = {i for i, r in enumerate(parsed.attachments) if r is not None}

    lookalike = pipeline.scoring.params_for("lookalike")
    protected = [str(d) for d in lookalike.get("protected_domains", []) or []]
    protected += list(settings.protected_domains)
    results = [
        header_checks(
            summary,
            free_params=pipeline.scoring.params_for("emailchecks"),
            protected=protected,
            known_legitimate=[str(d) for d in lookalike.get("known_legitimate", []) or []],
        ),
        content_checks(summary),
        attachment_checks(summary, analyzed),
    ]

    candidates = lookup_candidates(summary)
    limit = settings.eml_max_indicators
    started = time.perf_counter()
    children, skipped_payload = await _scan_children(
        pipeline, summary, parsed, mode, candidates, limit, use_cache, lookups
    )
    payload = _payload(children)
    results.append(
        children_result(
            children,
            prefix="email",
            duration_ms=int((time.perf_counter() - started) * 1000),
            lookups=lookups,
            vouches=bool(payload)
            and not skipped_payload
            and all(c.verdict is Verdict.CLEAN for c in payload),
            context=_context(children),
        )
    )

    notes = _notes(summary, children, len(candidates), limit, mode)
    return _build_report(pipeline, summary, results, children, notes, skipped_payload)


async def _scan_children(
    pipeline: Pipeline,
    summary: EmailSummary,
    parsed: EmailResult,
    mode: str,
    candidates: list[Candidate],
    limit: int,
    use_cache: bool,
    lookups: bool,
) -> tuple[list[Report], int]:
    """Returns (child reports, number of payload candidates NOT assessed)."""
    from checker.files.scan import scan_analyzed

    jobs: list[Callable[[], Awaitable[Report]]] = []
    skipped = sum(1 for c in candidates[limit:] if c.payload)
    for cand in candidates[:limit]:
        if cand.kind is IndicatorType.FILE and cand.attachment is not None:
            att = summary.attachments[cand.attachment]
            result: WorkerResult | None = (
                parsed.attachments[cand.attachment]
                if cand.attachment < len(parsed.attachments)
                else None
            )
            file_summary = FileSummary(
                filename=att.filename,
                size=att.size,
                md5=att.md5,
                sha1=att.sha1,
                sha256=att.sha256,
                lookups=lookups,
            )
            reason = (
                "No sandbox available: the attachment was hashed but not opened."
                if mode == "restricted"
                else "Not analyzed (time or size limit reached)."
            )
            jobs.append(
                partial(
                    scan_analyzed, pipeline, file_summary, result, mode=mode,
                    skipped_reason=reason, use_cache=use_cache, lookups=lookups,
                )
            )  # fmt: skip
            continue
        try:
            ind = pipeline.detect(cand.value, cand.kind)
        except InvalidIndicatorError:
            skipped += 1 if cand.payload else 0  # e.g. an over-long URL: unassessed
            continue
        jobs.append(
            partial(
                pipeline.scan_indicator, ind, use_cache=use_cache, record=False,
                local_only=not lookups,
            )
        )  # fmt: skip
    return await gather_limited(jobs), skipped


def _notes(
    s: EmailSummary, children: list[Report], candidate_count: int, limit: int, mode: str
) -> list[str]:
    notes: list[str] = []
    if mode == "restricted":
        notes.append(
            "No sandbox is available: the email was parsed in a restricted subprocess and "
            "its attachments were hashed but NOT opened. Install bubblewrap for full analysis."
        )
    if s.auth.source != "none" and not s.auth.verified:
        notes.append(
            "Authentication results are unverified (anyone can write them into an email), so "
            "they can't make it Clean. Set CHECKER_TRUSTED_AUTHSERV_IDS to your mail "
            "server's ID to trust its header."
        )
    if not s.lookups:
        notes.append(
            "Offline mode: nothing from this email was sent to any service; only local "
            "checks ran on the extracted indicators."
        )
    if candidate_count > limit:
        notes.append(
            f"{candidate_count - limit} more indicator(s) were not looked up "
            f"(limit {limit} per email, CHECKER_EML_MAX_INDICATORS)."
        )
    if any(c.status.value == "rate_limited" for r in children for c in r.checks):
        notes.append(
            "Some lookups hit a rate limit (VirusTotal allows 4/minute). Rescan in a minute; "
            "answers already received are cached."
        )
    if s.truncated:
        notes.append("The message has too many parts; only the first ones were analyzed.")
    if s.remote_images:
        notes.append(
            f"{s.remote_images} remote image(s) (possible tracking pixels) were listed but "
            "never loaded."
        )
    return notes


def _build_report(
    pipeline: Pipeline,
    s: EmailSummary,
    results: list[CheckResult],
    children: list[Report],
    notes: list[str],
    skipped_payload: int,
) -> Report:
    cfg = pipeline.scoring
    scored, total = score_signals(results, cfg)
    vouching = sum(1 for r in results if r.vouches and r.status in ANSWERED_STATUSES)
    verdict = decide(total, vouching, cfg)
    unassessed = [c for c in _payload(children) if c.verdict is Verdict.UNKNOWN]
    if verdict is Verdict.CLEAN and (unassessed or skipped_payload):
        verdict = Verdict.UNKNOWN

    # Confidence = independent corroboration: children an external service actually
    # had data on (not just "not on a blocklist"), plus a VERIFIED auth header.
    basis = sum(
        1 for c in children if any(r.external and r.status is CheckStatus.OK for r in c.checks)
    )
    basis += 1 if s.auth.verified else 0
    confidence = Confidence.LOW if verdict is Verdict.UNKNOWN else confidence_for(basis, cfg)

    subject = (s.subject or "(no subject)")[:200]
    return Report(
        indicator=Indicator(raw=s.filename or "", value=subject, type=IndicatorType.EML),
        score=total,
        verdict=verdict,
        confidence=confidence,
        summary=_summary(verdict, total, confidence, scored, s, results, children, skipped_payload),
        signals=scored,
        checks=results,
        notes=notes,
        generated_at=datetime.now(UTC),
        tool_version=__version__,
        email=s,
        children=children,
    )


def _summary(
    verdict: Verdict,
    score: float,
    confidence: Confidence,
    scored: list,  # type: ignore[type-arg]
    s: EmailSummary,
    results: list[CheckResult],
    children: list[Report],
    skipped_payload: int = 0,
) -> str:
    head = f"{verdict.value} (score {score:g}/100, {confidence.value} confidence)"
    drivers = drivers_text(scored)
    if verdict in (Verdict.MALICIOUS, Verdict.SUSPICIOUS):
        return f"{head}. Main drivers: {drivers}."
    if verdict is Verdict.CLEAN:
        reasons = []
        if results[0].vouches:
            reasons.append("sender authentication (DMARC) passed")
        payload = _payload(children)
        if payload and all(c.verdict is Verdict.CLEAN for c in payload):
            reasons.append(f"all {len(payload)} link(s)/attachment(s) assessed clean")
        tail = f" Minor signals: {drivers}." if drivers else ""
        because = "; ".join(reasons)
        because = because[:1].upper() + because[1:]
        return f"{head}. {because}. This is not proof the email is safe.{tail}"
    reasons = []
    payload = _payload(children)
    unassessed = sum(1 for c in payload if c.verdict is Verdict.UNKNOWN)
    if unassessed:
        reasons.append(f"{unassessed} of {len(payload)} link(s)/attachment(s) couldn't be assessed")
    if skipped_payload:
        reasons.append(f"{skipped_payload} link(s)/attachment(s) weren't looked up")
    if s.auth.source == "none":
        reasons.append("no sender authentication results")
    elif s.auth.dmarc != "pass":
        reasons.append(f"DMARC result: {s.auth.dmarc or 'none'}")
    elif not s.auth.verified:
        reasons.append("DMARC passed, but the header is unverified")
    if not s.lookups:
        reasons.append("offline mode (nothing looked up)")
    if not payload:
        reasons.append("no links or attachments to assess")
    tail = f" Signals seen: {drivers}." if drivers else ""
    because = "; ".join(reasons) or "no vouching evidence"
    return f"{head}. Not enough data to call it clean: {because}.{tail}"


__all__ = ["InvalidEmailError", "scan_eml"]
