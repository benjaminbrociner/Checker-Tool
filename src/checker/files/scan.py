"""Scan a file: hash reputation + sandboxed static analysis + lookups of what's inside.

The file itself never leaves this machine: only its hashes (and URLs/IPs/
member hashes found inside it) are looked up. It is never executed, and its
contents are only parsed inside the sandbox.

Verdict: the usual weighted score. Clean needs a source that actually vouches
(VirusTotal knows the hash and enough engines scanned it); a file nobody has
seen with no static findings is Unknown, because static analysis can't prove
a file is safe.
"""

from __future__ import annotations

import hashlib
import time
from collections.abc import Awaitable, Callable
from functools import partial
from typing import TYPE_CHECKING

import structlog

from checker.aggregate import children_result, gather_limited
from checker.config import human_bytes
from checker.detect import InvalidIndicatorError
from checker.files.protocol import Finding, WorkerRequest, WorkerResponse, WorkerResult
from checker.files.sandbox import (
    SandboxFailedError,
    SandboxUnavailableError,
    default_limits,
    describe,
    run_worker,
)
from checker.models import (
    ArchiveMember,
    CheckResult,
    CheckStatus,
    FactValue,
    FileSummary,
    Indicator,
    IndicatorType,
    Report,
    Signal,
    YaraMatch,
)
from checker.scoring import score_results

if TYPE_CHECKING:
    from checker.config import Settings
    from checker.pipeline import Pipeline

log = structlog.get_logger(__name__)

STATIC_SOURCE = "Static analysis"
YARA_DEFAULT_SCORE = 75
NO_SANDBOX_NOTE = (
    "No sandbox is available, so the file's contents were NOT parsed (hostile files are "
    "only ever parsed in isolation). Install bubblewrap: sudo apt install bubblewrap"
)

# (request, data, settings, allow_restricted) -> (validated response, mode).
# Production: sandbox.run_worker. Tests inject the same worker code in-process.
Runner = Callable[[WorkerRequest, bytes, "Settings", bool], Awaitable[tuple[WorkerResponse, str]]]


class FileTooLargeError(ValueError):
    pass


async def default_runner(
    request: WorkerRequest, data: bytes, settings: Settings, allow_restricted: bool
) -> tuple[WorkerResponse, str]:
    return await run_worker(request, data, settings, allow_restricted=allow_restricted)


def archive_password_list(passwords: list[str] | None) -> list[str]:
    """Passwords to try on encrypted archives/documents: the caller's first, then the
    conventional malware-sharing ones (infected/malware/virus)."""
    from checker.eml.parse import DEFAULT_ARCHIVE_PASSWORDS

    explicit = [p[:300] for p in (passwords or []) if p]
    return list(dict.fromkeys([*explicit, *DEFAULT_ARCHIVE_PASSWORDS]))[:20]


def summarize(data: bytes, filename: str | None, lookups: bool) -> FileSummary:
    return FileSummary(
        filename=_basename(filename),
        size=len(data),
        md5=hashlib.md5(data, usedforsecurity=False).hexdigest(),
        sha1=hashlib.sha1(data, usedforsecurity=False).hexdigest(),
        sha256=hashlib.sha256(data).hexdigest(),
        lookups=lookups,
    )


async def scan_file(
    pipeline: Pipeline,
    data: bytes,
    *,
    filename: str | None = None,
    use_cache: bool = True,
    lookups: bool = True,
    passwords: list[str] | None = None,
    runner: Runner | None = None,
) -> Report:
    settings = pipeline.settings
    if len(data) > settings.max_file_bytes:
        raise FileTooLargeError(
            f"The file is larger than the {human_bytes(settings.max_file_bytes)} limit."
        )
    summary = summarize(data, filename, lookups)
    started = time.perf_counter()
    result: WorkerResult | None = None
    mode = "none"
    failure: str | None = None
    if data:
        request = WorkerRequest(
            mode="file",
            filename=summary.filename,
            size=len(data),
            passwords=archive_password_list(passwords),
            limits=default_limits(settings),
        )
        try:
            async with pipeline.sandbox_slots:
                response, mode = await (runner or default_runner)(request, data, settings, False)
            result = response.result
        except SandboxUnavailableError as exc:
            failure = f"unavailable:{exc}"
        except SandboxFailedError as exc:
            failure = f"failed:{exc}"
    return await scan_analyzed(
        pipeline,
        summary,
        result,
        mode=mode,
        failure=failure,
        use_cache=use_cache,
        lookups=lookups,
        elapsed_ms=int((time.perf_counter() - started) * 1000),
    )


async def scan_analyzed(
    pipeline: Pipeline,
    summary: FileSummary,
    result: WorkerResult | None,
    *,
    mode: str,
    failure: str | None = None,
    skipped_reason: str | None = None,
    use_cache: bool = True,
    lookups: bool = True,
    elapsed_ms: int = 0,
) -> Report:
    """Build the report for a file whose static analysis already ran (or couldn't).

    Used directly for email attachments, which the email's worker analyzes in the
    same sandboxed pass.
    """
    notes: list[str] = []
    # 1. Hash reputation (lookup only; the file is never uploaded).
    hash_ind = pipeline.detect(summary.sha256, IndicatorType.HASH)
    hash_report = await pipeline.scan_indicator(
        hash_ind, use_cache=use_cache, record=False, local_only=not lookups
    )

    # 2. Static analysis results (untrusted: any processing problem = analysis error).
    if result is not None:
        try:
            summary.sandbox = mode
            summary.sandbox_note = describe(mode)
            _fill_summary(summary, result)
            static = _static_result(result, mode)
        except Exception as exc:
            log.warning("file.result_rejected", error_type=type(exc).__name__)
            static = _static_error("The analysis result was malformed and was discarded.")
            result = None
    elif failure and failure.startswith("unavailable:"):
        summary.sandbox_note = failure.split(":", 1)[1]
        static = _static_skipped(f"{summary.sandbox_note} File contents were not analyzed.")
        notes.append(NO_SANDBOX_NOTE)
    elif failure:
        summary.sandbox_note = failure.split(":", 1)[1]
        static = _static_error(f"Analysis failed: {summary.sandbox_note}.")
    elif summary.size == 0:
        static = _static_skipped("Empty file: nothing to analyze.")
    else:
        static = _static_skipped(skipped_reason or "Contents were not analyzed.")
    static = static.model_copy(update={"duration_ms": elapsed_ms})

    # 3. Look up what was found inside (member hashes, URLs, IPs).
    started = time.perf_counter()
    candidates = _candidates(summary)
    limit = pipeline.settings.file_max_indicators
    children = await _scan_children(pipeline, candidates[:limit], use_cache, not lookups)
    lookup = children_result(
        children,
        prefix="file",
        duration_ms=int((time.perf_counter() - started) * 1000),
        lookups=lookups,
    )

    notes += _notes(summary, result, len(candidates), limit, hash_report)
    results = [*hash_report.checks, static, lookup]
    indicator = Indicator(
        raw=summary.filename or "",
        value=summary.filename or summary.sha256,
        type=IndicatorType.FILE,
    )
    report = score_results(indicator, results, pipeline.scoring, notes)
    return report.model_copy(update={"file": summary, "children": children})


def _basename(name: str | None) -> str | None:
    if not name:
        return None
    base = name.replace("\\", "/").rsplit("/", 1)[-1].strip()
    return base[:255] or None


# --- static analysis -> evidence -------------------------------------------------
def _static_skipped(message: str) -> CheckResult:
    return CheckResult(
        source=STATIC_SOURCE, status=CheckStatus.SKIPPED, message=message, external=False
    )


def _static_error(message: str) -> CheckResult:
    return CheckResult(
        source=STATIC_SOURCE, status=CheckStatus.ERROR, message=message, external=False
    )


def _fill_summary(summary: FileSummary, result: WorkerResult) -> None:
    summary.detected_type = result.detected_type
    summary.analyzers = list(result.analyzers)
    summary.facts = dict(result.facts)
    summary.members = [ArchiveMember.model_validate(m.model_dump()) for m in result.members]
    summary.yara = [YaraMatch.model_validate(m.model_dump()) for m in result.yara]
    summary.iocs = list(result.iocs)
    summary.code_preview = result.code_preview
    summary.errors = list(result.errors)


def group_findings(findings: list[Finding]) -> list[Signal]:
    """One signal per finding id: strongest instance, others counted in the detail."""
    grouped: dict[str, list[Finding]] = {}
    for finding in findings:
        grouped.setdefault(finding.id, []).append(finding)
    signals = []
    for finding_id, items in grouped.items():
        items.sort(key=lambda f: f.strength, reverse=True)
        top = items[0]
        more = f" (+{len(items) - 1} more)" if len(items) > 1 else ""
        evidence: list[str] = []
        for item in items:
            evidence += [e for e in item.evidence if e not in evidence]
        signals.append(
            Signal(
                id=finding_id,
                source=STATIC_SOURCE,
                strength=top.strength,
                detail=top.detail + more,
                evidence={"items": evidence[:15]} if evidence else {},
            )
        )
    return signals


def _yara_signal(result: WorkerResult) -> Signal | None:
    if not result.yara:
        return None
    scores = [m.score if m.score is not None else YARA_DEFAULT_SCORE for m in result.yara]
    best = max(range(len(scores)), key=lambda i: scores[i])
    top = result.yara[best]
    where = f" in {top.where}" if top.where else ""
    more = f" (+{len(result.yara) - 1} more)" if len(result.yara) > 1 else ""
    label = f"{top.rule}" + (f": {top.description}" if top.description else "")
    return Signal(
        id="file.yara_match",
        source=STATIC_SOURCE,
        strength=scores[best] / 100,
        detail=f"YARA {label}{where}{more}",
        evidence={"rules": [m.rule for m in result.yara][:15]},
    )


def _static_result(result: WorkerResult, mode: str) -> CheckResult:
    signals = group_findings(result.findings)
    yara_signal = _yara_signal(result)
    if yara_signal is not None:
        signals.append(yara_signal)
    facts: dict[str, FactValue] = {
        "type": result.detected_type,
        "sandbox": mode,
        "yara_matches": len(result.yara),
        "embedded_items": len(result.members),
    }
    if result.errors:
        facts["parser_warnings"] = len(result.errors)
    found = len(signals)
    message = (
        f"{found} finding(s); parsed in the {mode} sandbox, never executed."
        if found
        else f"No static findings (parsed in the {mode} sandbox, never executed)."
    )
    return CheckResult(
        source=STATIC_SOURCE,
        status=CheckStatus.OK,
        message=message,
        signals=signals,
        facts=facts,
        external=False,
    )


# --- lookups of what's inside ----------------------------------------------------
def _candidates(summary: FileSummary) -> list[tuple[str, IndicatorType]]:
    """Member hashes (programs first), then URLs, then IPs."""
    out: list[tuple[str, IndicatorType]] = []
    seen: set[str] = set()

    def add(value: str | None, kind: IndicatorType) -> None:
        if value and value not in seen and value != summary.sha256:
            seen.add(value)
            out.append((value, kind))

    risky = {"pe", "elf", "lnk", "script", "hta", "ole", "ooxml", "pdf", "onenote", "html", "svg"}
    members = sorted(summary.members, key=lambda m: m.detected_type not in risky)
    for member in members:
        add(member.sha256, IndicatorType.HASH)
    ips = [v for v in summary.iocs if "://" not in v]
    for value in summary.iocs:
        if "://" in value:
            add(value, IndicatorType.URL)
    for value in ips:
        add(value, IndicatorType.IP)
    return out


async def _scan_children(
    pipeline: Pipeline,
    candidates: list[tuple[str, IndicatorType]],
    use_cache: bool,
    local_only: bool,
) -> list[Report]:
    jobs: list[Callable[[], Awaitable[Report]]] = []
    for value, kind in candidates:
        try:
            ind = pipeline.detect(value, kind)
        except InvalidIndicatorError:
            continue
        jobs.append(
            partial(
                pipeline.scan_indicator, ind, use_cache=use_cache, record=False,
                local_only=local_only,
            )
        )  # fmt: skip
    return await gather_limited(jobs)


def _notes(
    summary: FileSummary,
    result: WorkerResult | None,
    candidate_count: int,
    limit: int,
    hash_report: Report,
) -> list[str]:
    notes = [
        "The file was never executed or uploaded: only its hashes (and indicators found "
        "inside it) were looked up."
    ]
    if not summary.lookups:
        notes.append("Offline mode: nothing was looked up; only the local analysis ran.")
    if result is not None and result.partial:
        notes.append("The analysis hit a time or size limit, so its results are partial.")
    if result is not None and result.errors:
        notes.append(
            f"{len(result.errors)} parser warning(s): parts of the file were malformed or "
            "unsupported, so the analysis may be incomplete."
        )
    if any("encrypted" in m.flags and m.sha256 is None for m in summary.members):
        notes.append(
            "Some archive contents are password-protected and could not be opened. If the "
            "password came with the file (e.g. in the email), scan the email instead."
        )
    if candidate_count > limit:
        notes.append(
            f"{candidate_count - limit} more indicator(s) found inside were not looked up "
            f"(limit {limit}, CHECKER_FILE_MAX_INDICATORS)."
        )
    if any(c.status is CheckStatus.RATE_LIMITED for c in hash_report.checks):
        notes.append("A hash lookup hit a rate limit; rescan in a minute.")
    return notes
