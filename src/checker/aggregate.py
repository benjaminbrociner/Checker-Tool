"""Roll extracted-indicator reports (from an email or a file) up into one check."""

from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable

from checker.models import CheckResult, CheckStatus, Report, Signal, Verdict

LOOKUPS_SOURCE = "Extracted indicators"
CHILD_CONCURRENCY = 4


def _verdict_signals(children: list[Report], signal_prefix: str) -> list[Signal]:
    signals: list[Signal] = []
    for verdict, suffix in ((Verdict.MALICIOUS, "malicious"), (Verdict.SUSPICIOUS, "suspicious")):
        hits = [c for c in children if c.verdict is verdict]
        if hits:
            first = hits[0].indicator
            more = f" (+{len(hits) - 1} more)" if len(hits) > 1 else ""
            signals.append(
                Signal(
                    id=f"{signal_prefix}_{suffix}",
                    source=LOOKUPS_SOURCE,
                    detail=f"{first.type.value} {first.value} assessed {verdict.value}{more}",
                    evidence={"indicators": [h.indicator.value for h in hits][:10]},
                )
            )
    return signals


def children_result(
    children: list[Report],
    *,
    prefix: str,
    duration_ms: int,
    lookups: bool,
    vouches: bool = False,
    context: list[Report] | None = None,
) -> CheckResult:
    """Roll children up into `<prefix>.contains_*` signals plus a summary.

    `context` children (e.g. an email's sender address and relay IPs) get the
    weaker `<prefix>.context_*` signals instead: a bad relay IP is a hint, not
    the payload.
    """
    context_ids = {id(c) for c in context or []}
    payload = [c for c in children if id(c) not in context_ids]
    signals = _verdict_signals(payload, f"{prefix}.contains")
    signals += _verdict_signals([c for c in children if id(c) in context_ids], f"{prefix}.context")
    counts = {v: sum(1 for c in children if c.verdict is v) for v in Verdict}
    verb = "looked up" if lookups else "checked locally (offline)"
    message = (
        f"{len(children)} {verb}: "
        + ", ".join(f"{n} {v.value.lower()}" for v, n in counts.items() if n)
        + "."
        if children
        else "Nothing to look up."
    )
    return CheckResult(
        source=LOOKUPS_SOURCE,
        status=CheckStatus.OK,
        message=message,
        signals=signals,
        vouches=vouches,
        facts={"looked_up": len(children)},
        duration_ms=duration_ms,
        external=False,
    )


async def gather_limited(jobs: list[Callable[[], Awaitable[Report]]]) -> list[Report]:
    """Run jobs with bounded concurrency, *started in list order*.

    Order matters: per-source rate guards are taken when a job starts, so the
    most valuable lookups (listed first) get the scarce VirusTotal slots.
    """
    slots = asyncio.Semaphore(CHILD_CONCURRENCY)

    async def run(job: Callable[[], Awaitable[Report]]) -> Report:
        async with slots:
            return await job()

    return list(await asyncio.gather(*(run(job) for job in jobs)))
