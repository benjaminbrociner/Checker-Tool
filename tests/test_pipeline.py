from __future__ import annotations

import asyncio
import os
import stat
import time
from collections.abc import Callable
from pathlib import Path
from typing import ClassVar

import httpx
import pytest
import respx

from checker.checkers.base import Checker
from checker.checkers.heuristics import HeuristicsChecker
from checker.checkers.virustotal import BASE_URL as VT_URL
from checker.checkers.virustotal import VirusTotalChecker
from checker.detect import InvalidIndicatorError
from checker.http import RateGuard, ResponseTooLargeError, request_json
from checker.models import CheckResult, CheckStatus, Indicator, IndicatorType, Verdict
from checker.pipeline import Pipeline
from checker.store import Store
from tests.conftest import make_settings

MakePipeline = Callable[..., Pipeline]
VT_IP = f"{VT_URL}/ip_addresses/8.8.8.8"
VT_OK = {
    "data": {
        "attributes": {
            "last_analysis_stats": {
                "malicious": 0,
                "suspicious": 0,
                "harmless": 70,
                "undetected": 20,
            }
        }
    }
}


class SlowChecker(Checker):
    name = "test_slow"
    display_name = "Slow"
    supported_types: ClassVar[frozenset[IndicatorType]] = frozenset({IndicatorType.IP})

    async def check(self, indicator: Indicator) -> CheckResult:
        await asyncio.sleep(10)
        raise AssertionError("unreachable")


class BrokenChecker(Checker):
    name = "test_broken"
    display_name = "Broken"
    supported_types: ClassVar[frozenset[IndicatorType]] = frozenset({IndicatorType.IP})

    async def check(self, indicator: Indicator) -> CheckResult:
        raise KeyError("unexpected field")


async def test_missing_key_is_skipped(make_pipeline: MakePipeline, tmp_path: Path) -> None:
    settings = make_settings(tmp_path, vt_api_key=None)
    report = await make_pipeline([VirusTotalChecker], settings_override=settings).scan("8.8.8.8")
    assert report.checks[0].status is CheckStatus.SKIPPED
    assert "VT_API_KEY" in report.checks[0].message
    assert report.verdict is Verdict.UNKNOWN


async def test_internal_indicator_never_sent(
    make_pipeline: MakePipeline, api: respx.MockRouter
) -> None:
    route = api.get(f"{VT_URL}/ip_addresses/10.0.0.5").respond(200, json=VT_OK)
    report = await make_pipeline([VirusTotalChecker]).scan("10.0.0.5")
    assert not route.called
    assert report.checks[0].status is CheckStatus.SKIPPED
    assert report.verdict is Verdict.UNKNOWN
    assert any("not sent" in n for n in report.notes)


async def test_local_checks_still_run_for_internal(make_pipeline: MakePipeline) -> None:
    report = await make_pipeline([HeuristicsChecker]).scan("http://admin@intranet.corp/")
    assert report.checks[0].status is CheckStatus.OK
    assert report.signals[0].id == "heuristic.userinfo_in_url"


async def test_timeout_becomes_error(make_pipeline: MakePipeline, tmp_path: Path) -> None:
    settings = make_settings(tmp_path, check_timeout=0.05)
    report = await make_pipeline([SlowChecker], settings_override=settings).scan("8.8.8.8")
    assert report.checks[0].status is CheckStatus.ERROR
    assert "Timed out" in report.checks[0].message


async def test_exception_becomes_error(make_pipeline: MakePipeline) -> None:
    report = await make_pipeline([BrokenChecker]).scan("8.8.8.8")
    assert report.checks[0].status is CheckStatus.ERROR
    assert "KeyError" in report.checks[0].message


async def test_transport_error_becomes_error(
    make_pipeline: MakePipeline, api: respx.MockRouter
) -> None:
    api.get(VT_IP).mock(side_effect=httpx.ConnectError("refused"))
    report = await make_pipeline([VirusTotalChecker]).scan("8.8.8.8")
    assert report.checks[0].status is CheckStatus.ERROR
    assert "Network error" in report.checks[0].message


async def test_one_failure_does_not_sink_others(
    make_pipeline: MakePipeline, api: respx.MockRouter
) -> None:
    api.get(VT_IP).respond(200, json=VT_OK)
    report = await make_pipeline([VirusTotalChecker, BrokenChecker]).scan("8.8.8.8")
    statuses = {c.source: c.status for c in report.checks}
    assert statuses == {"VirusTotal": CheckStatus.OK, "Broken": CheckStatus.ERROR}
    assert report.verdict is Verdict.CLEAN


async def test_cache_hit_avoids_second_call(
    make_pipeline: MakePipeline, api: respx.MockRouter
) -> None:
    route = api.get(VT_IP).respond(200, json=VT_OK)
    pipeline = make_pipeline([VirusTotalChecker])
    first = await pipeline.scan("8.8.8.8")
    second = await pipeline.scan("8.8.8.8")
    assert route.call_count == 1
    assert not first.checks[0].cached and second.checks[0].cached
    third = await pipeline.scan("8.8.8.8", use_cache=False)
    assert route.call_count == 2 and not third.checks[0].cached


async def test_errors_are_not_cached(make_pipeline: MakePipeline, api: respx.MockRouter) -> None:
    route = api.get(VT_IP).respond(500)
    pipeline = make_pipeline([VirusTotalChecker])
    await pipeline.scan("8.8.8.8")
    await pipeline.scan("8.8.8.8")
    assert route.call_count == 4  # 2 scans x (1 try + 1 retry on 5xx)


async def test_local_rate_guard(make_pipeline: MakePipeline, api: respx.MockRouter) -> None:
    api.get(VT_IP).respond(200, json=VT_OK)
    pipeline = make_pipeline([VirusTotalChecker])
    results = [await pipeline.scan("8.8.8.8", use_cache=False) for _ in range(5)]
    assert [r.checks[0].status for r in results].count(CheckStatus.RATE_LIMITED) == 1


async def test_history_is_recorded_defanged(make_pipeline: MakePipeline, store: Store) -> None:
    await make_pipeline([HeuristicsChecker]).scan("http://evil.com/x")
    items = store.history_list()
    assert items[0]["indicator"] == "hxxp://evil[.]com/x"
    full = store.history_get(items[0]["id"])
    assert full is not None and full["indicator"]["value"] == "hxxp://evil[.]com/x"


async def test_invalid_input_raises(make_pipeline: MakePipeline) -> None:
    with pytest.raises(InvalidIndicatorError):
        await make_pipeline([HeuristicsChecker]).scan("not valid at all")


async def test_email_runs_domain_checks(make_pipeline: MakePipeline) -> None:
    report = await make_pipeline([HeuristicsChecker]).scan("ceo@xn--pypal-4ve.com")
    assert report.indicator.type is IndicatorType.EMAIL
    assert any(s.id == "heuristic.punycode_domain" for s in report.signals)


def test_discovery_finds_all_sources(make_pipeline: MakePipeline) -> None:
    names = {c["name"] for c in make_pipeline().source_status()}
    assert {
        "virustotal",
        "abuseipdb",
        "urlhaus",
        "malwarebazaar",
        "rdap",
        "heuristics",
        "maildns",
        "emailchecks",
        "lookalike",
    } <= names


# --- HTTP layer --------------------------------------------------------------
async def test_response_size_limit(api: respx.MockRouter, raw_client: httpx.AsyncClient) -> None:
    api.get("https://big.test/").respond(200, content=b"x" * 2000)
    with pytest.raises(ResponseTooLargeError):
        await request_json(raw_client, "GET", "https://big.test/", max_bytes=1000)


async def test_retry_once_on_5xx(api: respx.MockRouter, raw_client: httpx.AsyncClient) -> None:
    route = api.get("https://flaky.test/").mock(
        side_effect=[httpx.Response(503), httpx.Response(200, json={"ok": True})]
    )
    resp = await request_json(raw_client, "GET", "https://flaky.test/", max_bytes=1000)
    assert resp.payload == {"ok": True} and route.call_count == 2


async def test_no_retry_on_429(api: respx.MockRouter, raw_client: httpx.AsyncClient) -> None:
    route = api.get("https://quota.test/").respond(429)
    resp = await request_json(raw_client, "GET", "https://quota.test/", max_bytes=1000)
    assert resp.status_code == 429 and route.call_count == 1


def test_rate_guard_window() -> None:
    guard = RateGuard(2, window=0.05)
    assert guard.try_acquire() and guard.try_acquire()
    assert not guard.try_acquire()
    time.sleep(0.06)
    assert guard.try_acquire()
    assert RateGuard(0).try_acquire()  # 0 = unlimited


# --- store -------------------------------------------------------------------
def test_store_file_permissions(store: Store) -> None:
    assert stat.S_IMODE(os.stat(store.path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(store.path.parent).st_mode) == 0o700


def test_cache_ttl_expiry(store: Store) -> None:
    store.cache_set("k", "v", ttl=1)
    assert store.cache_get("k") == "v"
    store._conn.execute("UPDATE cache SET expires_at = 0")
    assert store.cache_get("k") is None
    store.cache_set("zero", "v", ttl=0)
    assert store.cache_get("zero") is None


def test_history_trimmed_to_limit(tmp_path: Path) -> None:
    s = Store(tmp_path / "h.db", history_limit=3)
    for i in range(5):
        s.history_add(f"ioc{i}", "domain", "Clean", 0, {"i": i})
    assert [h["indicator"] for h in s.history_list()] == ["ioc4", "ioc3", "ioc2"]
    s.close()


def test_cached_result_round_trip(store: Store) -> None:
    original = CheckResult(source="X", status=CheckStatus.OK, facts={"a": 1})
    store.cache_set("k", original.model_dump_json(), 60)
    restored = CheckResult.model_validate_json(store.cache_get("k") or "")
    assert restored == original


def test_history_search_and_transactional_record(tmp_path: Path) -> None:
    s = Store(tmp_path / "s.db", history_limit=10)
    s.history_add("evil[.]com", "domain", "Malicious", 90, {"a": 1})
    s.history_add("hxxps://good[.]example/", "url", "Clean", 0, {"a": 2})
    assert [i["indicator"] for i in s.history_list(query="evil.com")] == ["evil[.]com"]
    assert len(s.history_list(query="MALICIOUS")) == 1
    assert s.history_list(query="%") == []  # wildcards are literal

    def boom(_id: int) -> dict[str, object]:
        raise RuntimeError("report failed")

    with pytest.raises(RuntimeError):
        s.history_record("x[.]org", "domain", "Clean", 0, boom)
    assert len(s.history_list()) == 2  # rolled back: no empty half-written entry
    entry = s.history_record("y[.]org", "domain", "Clean", 0, lambda i: {"history_id": i})
    assert s.history_get(entry) == {"history_id": entry}
    s.close()


def test_store_errors_degrade_gracefully(tmp_path: Path) -> None:
    from checker.store import StoreError

    bad = tmp_path / "corrupt.db"
    bad.write_bytes(b"this is not a database" * 100)
    with pytest.raises(StoreError):
        Store(bad)
    s = Store(tmp_path / "ok.db")
    s._conn.execute("DROP TABLE cache")
    assert s.cache_get("k") is None  # a broken cache is a miss, not a crash
    s.cache_set("k", "v", 60)
    s._conn.execute("DROP TABLE history")
    with pytest.raises(StoreError):
        s.history_list()
    s.close()


def test_failed_commit_does_not_leave_a_transaction_open(tmp_path: Path) -> None:
    import sqlite3

    from checker.store import StoreError

    s = Store(tmp_path / "busy.db")
    s._conn.execute("PRAGMA busy_timeout = 0")
    s.history_add("a[.]com", "domain", "Clean", 0, {"x": 1})
    reader = sqlite3.connect(tmp_path / "busy.db", isolation_level=None)
    reader.execute("BEGIN")
    cursor = reader.execute("SELECT * FROM history")
    cursor.fetchone()  # holds a read lock: COMMIT can't get its exclusive lock
    try:
        with pytest.raises(StoreError):
            s.history_add("b[.]com", "domain", "Clean", 0, {"x": 2})
        assert not s._conn.in_transaction  # rolled back, not stuck
    finally:
        reader.execute("ROLLBACK")
        reader.close()
    assert s.history_add("c[.]com", "domain", "Clean", 0, {"x": 3})  # works again
    assert {i["indicator"] for i in s.history_list()} == {"a[.]com", "c[.]com"}
    s.close()


@pytest.mark.parametrize(
    ("query", "hit"),
    [("1.2.3", "1[.]2[.]3[.]4"), ("evil.", "evil[.]com"), ("über", "hxxps://ÜBER[.]example/x")],
)
def test_history_search_partial_and_unicode(tmp_path: Path, query: str, hit: str) -> None:
    s = Store(tmp_path / "q.db")
    for value in ("evil[.]com", "1[.]2[.]3[.]4", "hxxps://ÜBER[.]example/x"):
        s.history_add(value, "domain", "Malicious", 90, {})
    assert [i["indicator"] for i in s.history_list(query=query)] == [hit]
    s.close()


def test_checkers_share_the_pipeline_rate_guard(make_pipeline) -> None:  # type: ignore[no-untyped-def]
    pipeline = make_pipeline()
    for checker in pipeline.checkers:
        assert checker.ctx.rate_guard is pipeline._guards[checker.name]
