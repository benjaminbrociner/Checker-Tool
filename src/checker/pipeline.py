"""Scan pipeline: detect -> run applicable checkers concurrently -> score -> record."""

from __future__ import annotations

import asyncio
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from typing import Any

import httpx
import structlog

from checker.checkers.base import Checker, CheckerContext, discover_checkers
from checker.config import Settings, get_settings
from checker.detect import detect
from checker.eml.scan import scan_eml
from checker.files.scan import Runner, scan_file
from checker.http import (
    EgressBlockedError,
    EgressPolicy,
    RateGuard,
    ResponseTooLargeError,
    build_client,
)
from checker.maillists import is_free_provider
from checker.models import (
    ANSWERED_STATUSES,
    CheckResult,
    CheckStatus,
    Indicator,
    IndicatorType,
    Report,
)
from checker.report.serialize import report_to_dict
from checker.scoring import ScoringConfig, load_scoring_config, score_results
from checker.store import Store, StoreError, cache_key

log = structlog.get_logger(__name__)


class Pipeline:
    def __init__(
        self,
        settings: Settings,
        scoring: ScoringConfig,
        client: httpx.AsyncClient,
        store: Store | None,
        egress: EgressPolicy,
        checker_classes: list[type[Checker]] | None = None,
    ) -> None:
        """`egress` must be the same policy object `client` was built with."""
        self.settings = settings
        self.scoring = scoring
        self.store = store
        self.egress = egress
        classes = checker_classes if checker_classes is not None else discover_checkers()
        for cls in classes:
            egress.allow(cls.egress_hosts)
        self._guards = {
            cls.name: RateGuard(scoring.source_config(cls.name).rate_limit_per_minute)
            for cls in classes
        }
        self.checkers: list[Checker] = [
            cls(
                CheckerContext(
                    settings, client, scoring.params_for(cls.name), egress, self._guards[cls.name]
                )
            )
            for cls in classes
        ]
        # Each sandboxed analysis may use up to CHECKER_SANDBOX_MEMORY_MB.
        self.sandbox_slots = asyncio.Semaphore(2)
        # Runs sandbox worker requests; None = the real sandbox (tests inject one).
        self.worker_runner: Runner | None = None

    def detect(self, raw: str, forced_type: IndicatorType | None = None) -> Indicator:
        return detect(
            raw,
            max_length=self.settings.max_input_length,
            internal_suffixes=self.settings.internal_domain_suffixes,
            forced_type=forced_type,
        )

    def source_status(self) -> list[dict[str, Any]]:
        return [
            {
                "name": c.name,
                "display_name": c.display_name,
                "configured": c.is_configured(),
                "key_env": c.key_env,
                "external": c.external,
                "types": sorted(t.value for t in c.supported_types),
            }
            for c in self.checkers
        ]

    async def scan(
        self, raw: str, *, forced_type: IndicatorType | None = None, use_cache: bool = True
    ) -> Report:
        """Raises InvalidIndicatorError for bad input; never raises for source failures."""
        return await self.scan_indicator(self.detect(raw, forced_type), use_cache=use_cache)

    async def scan_indicator(
        self,
        indicator: Indicator,
        *,
        use_cache: bool = True,
        record: bool = True,
        local_only: bool = False,
    ) -> Report:
        """`local_only` runs only checks that never touch the network (offline mode)."""
        notes: list[str] = []
        if indicator.is_internal:
            notes.append(
                f"Internal indicator ({indicator.internal_reason}): it was not sent to any "
                "third-party service."
            )
        applicable = [c for c in self.checkers if c.applies_to(indicator)]
        if not applicable:
            notes.append("No checks are available for this indicator type yet.")

        results = list(
            await asyncio.gather(
                *(self._timed(c, indicator, use_cache, local_only) for c in applicable)
            )
        )
        if self._is_free_mailbox(indicator):
            # gmail.com's spotless reputation says nothing about one gmail account.
            results = [r.model_copy(update={"vouches": False}) for r in results]
            notes.append(
                f"{indicator.host} is a public mail provider: its domain reputation can't vouch "
                "for this address, so it is never rated Clean on that basis."
            )
        report = score_results(indicator, results, self.scoring, notes)
        return self._record(report) if record else report

    async def scan_eml(
        self,
        data: bytes,
        *,
        filename: str | None = None,
        use_cache: bool = True,
        lookups: bool = True,
    ) -> Report:
        """Analyze an email file. Raises InvalidEmailError for unusable input."""
        report = await scan_eml(self, data, filename=filename, use_cache=use_cache, lookups=lookups)
        return self._record(report)

    async def scan_file(
        self,
        data: bytes,
        *,
        filename: str | None = None,
        use_cache: bool = True,
        lookups: bool = True,
        passwords: list[str] | None = None,
        record: bool = True,
    ) -> Report:
        """Static analysis of a file. Raises FileTooLargeError for oversized input."""
        report = await scan_file(
            self,
            data,
            filename=filename,
            use_cache=use_cache,
            lookups=lookups,
            passwords=passwords,
            runner=self.worker_runner,
        )
        return self._record(report) if record else report

    def _is_free_mailbox(self, indicator: Indicator) -> bool:
        return (
            indicator.type is IndicatorType.EMAIL
            and indicator.host is not None
            and is_free_provider(
                indicator.host,
                indicator.registered_domain,
                self.scoring.params_for("emailchecks"),
            )
        )

    def _with_sightings(self, report: Report) -> Report:
        """Attach earlier local sightings of this IOC (and of every child IOC)."""
        assert self.store is not None
        store = self.store
        children = [self._with_sightings(c) for c in report.children]
        key = ioc_key(report)
        seen = None
        if key is not None:
            try:
                seen = store.sightings(key, report.indicator.type.value, report.indicator.value)
            except StoreError:
                seen = None
        return report.model_copy(update={"sightings": seen, "children": children})

    def _record(self, report: Report) -> Report:
        """Save to history; returns the report with its history_id (if saved)."""
        if self.store is None:
            return report
        try:
            report = self._with_sightings(report)
        except Exception as exc:  # correlation is a convenience too
            log.warning("history.sightings_failed", error_type=type(exc).__name__)
        try:
            # The stored form is the output form (defanged), including its own id.
            entry_id = self.store.history_record(
                report_to_dict(report)["indicator"]["value"],
                report.indicator.type.value,
                report.verdict.value,
                report.score,
                lambda new_id: report_to_dict(report.model_copy(update={"history_id": new_id})),
                ioc_key=ioc_key(report),
            )
            if not entry_id:
                return report
            return report.model_copy(update={"history_id": entry_id})
        except Exception as exc:  # history is a convenience; never fail a scan over it
            log.warning("history.write_failed", error_type=type(exc).__name__)
            return report

    async def _timed(
        self, checker: Checker, indicator: Indicator, use_cache: bool, local_only: bool = False
    ) -> CheckResult:
        started = time.perf_counter()
        result = await self._run(checker, indicator, use_cache, local_only)
        elapsed = int((time.perf_counter() - started) * 1000)
        return result.model_copy(update={"duration_ms": elapsed})

    async def _run(
        self, checker: Checker, indicator: Indicator, use_cache: bool, local_only: bool = False
    ) -> CheckResult:
        if local_only and checker.external:
            return checker.result(CheckStatus.SKIPPED, "Offline mode: not looked up.")
        if not checker.is_configured():
            return checker.result(
                CheckStatus.SKIPPED, f"No API key configured (set {checker.key_env})."
            )
        if indicator.is_internal and checker.external:
            return checker.result(CheckStatus.SKIPPED, "Not sent: internal/non-public indicator.")

        ttl = self.scoring.source_config(checker.name).cache_ttl
        key = cache_key(checker.name, checker.cache_query(indicator))
        cacheable = self.store is not None and self.settings.cache_enabled and ttl > 0
        if cacheable and use_cache:
            cached = self._cache_read(key)
            if cached is not None:
                return cached

        if not self._guards[checker.name].try_acquire():
            per_min = self._guards[checker.name].per_minute
            return checker.result(
                CheckStatus.RATE_LIMITED,
                f"Local guard: {per_min} {checker.display_name} lookups/minute reached; "
                "try again shortly.",
            )

        result = await self._invoke(checker, indicator)
        if cacheable and result.status in ANSWERED_STATUSES and self.store is not None:
            self.store.cache_set(key, result.model_dump_json(), ttl)
        return result

    def _cache_read(self, key: str) -> CheckResult | None:
        assert self.store is not None
        raw = self.store.cache_get(key)
        if raw is None:
            return None
        try:
            return CheckResult.model_validate_json(raw).model_copy(update={"cached": True})
        except ValueError:
            return None  # schema changed between versions; treat as a miss

    async def _invoke(self, checker: Checker, indicator: Indicator) -> CheckResult:
        timeout = self.settings.check_timeout
        try:
            return await asyncio.wait_for(checker.check(indicator), timeout=timeout)
        except TimeoutError:
            return checker.result(CheckStatus.ERROR, f"Timed out after {timeout:g}s.")
        except ResponseTooLargeError:
            return checker.result(CheckStatus.ERROR, "Response exceeded the size limit.")
        except EgressBlockedError:
            # A bug, never a normal outcome: a checker tried to reach a host that
            # isn't an approved intel service (possibly the target itself).
            log.error("egress.blocked", source=checker.name)
            return checker.result(
                CheckStatus.ERROR,
                "Blocked: tried to contact a non-approved host (passive-only rule).",
            )
        except httpx.TransportError as exc:
            return checker.result(CheckStatus.ERROR, f"Network error ({type(exc).__name__}).")
        except Exception as exc:
            # Graceful degradation: one broken source never sinks the scan.
            log.warning(
                "checker.failed",
                source=checker.name,
                error_type=type(exc).__name__,
                error=str(exc),
            )
            return checker.result(CheckStatus.ERROR, f"Unexpected error ({type(exc).__name__}).")


def open_store(settings: Settings) -> Store | None:
    try:
        return Store(settings.data_dir / "checker.db", history_limit=settings.history_limit)
    except (OSError, StoreError) as exc:
        log.warning("store.unavailable", error_type=type(exc).__name__, error=str(exc))
        return None


@asynccontextmanager
async def open_pipeline(
    settings: Settings | None = None, scoring: ScoringConfig | None = None
) -> AsyncIterator[Pipeline]:
    settings = settings or get_settings()
    scoring = scoring or load_scoring_config(settings.scoring_config)
    store = open_store(settings)
    egress = EgressPolicy()
    async with build_client(settings, egress) as client:
        try:
            yield Pipeline(settings, scoring, client, store, egress)
        finally:
            if store is not None:
                store.close()


def ioc_key(report: Report) -> str | None:
    """Canonical key for matching earlier sightings of the same IOC.

    A hash scan and a file scan of the same sample share "sha256:<hex>" (likewise
    md5/sha1), so a hash you looked up last week matches the attachment today."""
    ind = report.indicator
    if ind.type is IndicatorType.FILE:
        return f"sha256:{report.file.sha256.lower()}" if report.file else None
    if ind.type is IndicatorType.EML:
        return None
    if ind.type is IndicatorType.HASH and ind.hash_type is not None:
        return f"{ind.hash_type.value}:{ind.value.lower()}"
    return f"{ind.type.value}:{ind.value.casefold()}"
